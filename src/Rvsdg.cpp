// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Rvsdg.h"
#include "Lexer.h"

#include <algorithm>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace Stria {

RvsdgGraph::RvsdgGraph()
{
    // Index 0 is the invalid sentinel for both nodes and regions.
    nodeOps.push_back(RvsdgOp::Invalid);
    nodeTypes.push_back(kErrorType);
    nodeSpans.push_back(Span{});
    nodeAstIds.push_back(kInvalidNode);
    nodeRegions.push_back(kInvalidRvsdgRegion);
    nodeInputStart.push_back(0);
    nodeInputCount.push_back(0);
    nodeImmU64.push_back(0);
    nodeAux.push_back(0);
    nodeAux2.push_back(0);
    nodeFlags.push_back(0);
    nodeNextInRegion.push_back(kInvalidRvsdgNode);
    nodePrevInRegion.push_back(kInvalidRvsdgNode);

    regionKinds.push_back(RvsdgRegionKind::Invalid);
    regionParents.push_back(kInvalidRvsdgRegion);
    regionOwnerNodes.push_back(kInvalidRvsdgNode);
    regionFirstNode.push_back(kInvalidRvsdgNode);
    regionLastNode.push_back(kInvalidRvsdgNode);
    regionArgStart.push_back(0);
    regionArgCount.push_back(0);
    regionResultStart.push_back(0);
    regionResultCount.push_back(0);
    regionSubStart.push_back(0);
    regionSubCount.push_back(0);
    regionPredNode.push_back(kInvalidRvsdgNode);
    regionLoopStart.push_back(kInvalidRvsdgNode);
    regionLoopEnd.push_back(kInvalidRvsdgNode);
    regionLoopVarNode.push_back(kInvalidRvsdgNode);
    regionLoopLocalId.push_back(0);
    regionLoopInclusive.push_back(0);
    regionLoopIsCounted.push_back(0);
    regionTerminates.push_back(0);
}

RvsdgRegionId RvsdgGraph::addRegion(RvsdgRegionKind kind, RvsdgRegionId parent, RvsdgNodeId owner)
{
    const auto id = static_cast<RvsdgRegionId>(regionKinds.size());
    regionKinds.push_back(kind);
    regionParents.push_back(parent);
    regionOwnerNodes.push_back(owner);
    regionFirstNode.push_back(kInvalidRvsdgNode);
    regionLastNode.push_back(kInvalidRvsdgNode);
    regionArgStart.push_back(0);
    regionArgCount.push_back(0);
    regionResultStart.push_back(0);
    regionResultCount.push_back(0);
    regionSubStart.push_back(0);
    regionSubCount.push_back(0);
    regionPredNode.push_back(kInvalidRvsdgNode);
    regionLoopStart.push_back(kInvalidRvsdgNode);
    regionLoopEnd.push_back(kInvalidRvsdgNode);
    regionLoopVarNode.push_back(kInvalidRvsdgNode);
    regionLoopLocalId.push_back(0);
    regionLoopInclusive.push_back(0);
    regionLoopIsCounted.push_back(0);
    regionTerminates.push_back(0);
    return id;
}

RvsdgNodeId RvsdgGraph::addNode(RvsdgRegionId region, RvsdgOp op, TypeId type, Span span, NodeId astNode,
                                const std::vector<RvsdgNodeId>& inputs, uint64_t immU64, uint32_t aux, uint32_t aux2,
                                uint8_t flags)
{
    const auto id = static_cast<RvsdgNodeId>(nodeOps.size());
    const auto inStart = static_cast<uint32_t>(inputPool.size());
    inputPool.insert(inputPool.end(), inputs.begin(), inputs.end());

    nodeOps.push_back(op);
    nodeTypes.push_back(type);
    nodeSpans.push_back(span);
    nodeAstIds.push_back(astNode);
    nodeRegions.push_back(region);
    nodeInputStart.push_back(inStart);
    nodeInputCount.push_back(static_cast<uint32_t>(inputs.size()));
    nodeImmU64.push_back(immU64);
    nodeAux.push_back(aux);
    nodeAux2.push_back(aux2);
    nodeFlags.push_back(flags);
    nodeNextInRegion.push_back(kInvalidRvsdgNode);
    nodePrevInRegion.push_back(kInvalidRvsdgNode);

    if (region != kInvalidRvsdgRegion && region < regionFirstNode.size()) {
        const RvsdgNodeId prev = regionLastNode[region];
        nodePrevInRegion[id] = prev;
        if (prev != kInvalidRvsdgNode) {
            nodeNextInRegion[prev] = id;
        } else {
            regionFirstNode[region] = id;
        }
        regionLastNode[region] = id;
    }
    return id;
}

void RvsdgGraph::setRegionArgs(RvsdgRegionId region, const std::vector<RvsdgNodeId>& args)
{
    regionArgStart[region] = static_cast<uint32_t>(portPool.size());
    regionArgCount[region] = static_cast<uint32_t>(args.size());
    portPool.insert(portPool.end(), args.begin(), args.end());
}

void RvsdgGraph::setRegionResults(RvsdgRegionId region, const std::vector<RvsdgNodeId>& results)
{
    regionResultStart[region] = static_cast<uint32_t>(portPool.size());
    regionResultCount[region] = static_cast<uint32_t>(results.size());
    portPool.insert(portPool.end(), results.begin(), results.end());
}

void RvsdgGraph::setRegionSubregions(RvsdgRegionId region, const std::vector<RvsdgRegionId>& subs)
{
    regionSubStart[region] = static_cast<uint32_t>(subregionPool.size());
    regionSubCount[region] = static_cast<uint32_t>(subs.size());
    subregionPool.insert(subregionPool.end(), subs.begin(), subs.end());
}

uint32_t RvsdgGraph::addFieldPath(const std::vector<uint32_t>& fields)
{
    const auto start = static_cast<uint32_t>(fieldPathPool.size());
    fieldPathPool.insert(fieldPathPool.end(), fields.begin(), fields.end());
    return start;
}

uint32_t RvsdgGraph::addSwitchCases(const std::vector<uint32_t>& vals, const std::vector<uint32_t>& arms)
{
    const auto start = static_cast<uint32_t>(switchCaseValPool.size());
    switchCaseValPool.insert(switchCaseValPool.end(), vals.begin(), vals.end());
    switchCaseArmPool.insert(switchCaseArmPool.end(), arms.begin(), arms.end());
    return start;
}

void RvsdgGraph::unlinkNode(RvsdgNodeId node)
{
    if (node == kInvalidRvsdgNode || node >= nodeRegions.size()) {
        return;
    }
    const RvsdgRegionId reg = nodeRegions[node];
    if (reg == kInvalidRvsdgRegion) {
        return;
    }
    const RvsdgNodeId prev = nodePrevInRegion[node];
    const RvsdgNodeId next = nodeNextInRegion[node];
    if (prev != kInvalidRvsdgNode) {
        nodeNextInRegion[prev] = next;
    } else if (regionFirstNode[reg] == node) {
        regionFirstNode[reg] = next;
    }
    if (next != kInvalidRvsdgNode) {
        nodePrevInRegion[next] = prev;
    } else if (regionLastNode[reg] == node) {
        regionLastNode[reg] = prev;
    }
    nodePrevInRegion[node] = kInvalidRvsdgNode;
    nodeNextInRegion[node] = kInvalidRvsdgNode;
}

const char* rvsdgOpName(RvsdgOp op)
{
    switch (op) {
    case RvsdgOp::Invalid:
        return "Invalid";
    case RvsdgOp::StateToken:
        return "StateToken";
    case RvsdgOp::RegionArg:
        return "RegionArg";
    case RvsdgOp::Gamma:
        return "Gamma";
    case RvsdgOp::Theta:
        return "Theta";
    case RvsdgOp::Switch:
        return "Switch";
    case RvsdgOp::ConstInt:
        return "ConstInt";
    case RvsdgOp::ConstFloat:
        return "ConstFloat";
    case RvsdgOp::ConstBool:
        return "ConstBool";
    case RvsdgOp::ConstZero:
        return "ConstZero";
    case RvsdgOp::SpecConst:
        return "SpecConst";
    case RvsdgOp::StructConstruct:
        return "StructConstruct";
    case RvsdgOp::TupleConstruct:
        return "TupleConstruct";
    case RvsdgOp::ArrayConstruct:
        return "ArrayConstruct";
    case RvsdgOp::SimdConstruct:
        return "SimdConstruct";
    case RvsdgOp::SimdSplat:
        return "SimdSplat";
    case RvsdgOp::MatConstruct:
        return "MatConstruct";
    case RvsdgOp::MatDiag:
        return "MatDiag";
    case RvsdgOp::MatMul:
        return "MatMul";
    case RvsdgOp::MatVecMul:
        return "MatVecMul";
    case RvsdgOp::VecMatMul:
        return "VecMatMul";
    case RvsdgOp::MatScale:
        return "MatScale";
    case RvsdgOp::FieldProj:
        return "FieldProj";
    case RvsdgOp::TupleProj:
        return "TupleProj";
    case RvsdgOp::SimdLane:
        return "SimdLane";
    case RvsdgOp::SliceLen:
        return "SliceLen";
    case RvsdgOp::Neg:
        return "Neg";
    case RvsdgOp::Not:
        return "Not";
    case RvsdgOp::BitNot:
        return "BitNot";
    case RvsdgOp::CastFrom:
        return "CastFrom";
    case RvsdgOp::CastTrunc:
        return "CastTrunc";
    case RvsdgOp::CastSat:
        return "CastSat";
    case RvsdgOp::Bitcast:
        return "Bitcast";
    case RvsdgOp::Add:
        return "Add";
    case RvsdgOp::Sub:
        return "Sub";
    case RvsdgOp::Mul:
        return "Mul";
    case RvsdgOp::Div:
        return "Div";
    case RvsdgOp::Rem:
        return "Rem";
    case RvsdgOp::WrapAdd:
        return "WrapAdd";
    case RvsdgOp::WrapSub:
        return "WrapSub";
    case RvsdgOp::WrapMul:
        return "WrapMul";
    case RvsdgOp::SatAdd:
        return "SatAdd";
    case RvsdgOp::SatSub:
        return "SatSub";
    case RvsdgOp::DivOr:
        return "DivOr";
    case RvsdgOp::RemOr:
        return "RemOr";
    case RvsdgOp::BitAnd:
        return "BitAnd";
    case RvsdgOp::BitOr:
        return "BitOr";
    case RvsdgOp::BitXor:
        return "BitXor";
    case RvsdgOp::Shl:
        return "Shl";
    case RvsdgOp::Shr:
        return "Shr";
    case RvsdgOp::Eq:
        return "Eq";
    case RvsdgOp::Ne:
        return "Ne";
    case RvsdgOp::Lt:
        return "Lt";
    case RvsdgOp::Le:
        return "Le";
    case RvsdgOp::Gt:
        return "Gt";
    case RvsdgOp::Ge:
        return "Ge";
    case RvsdgOp::LogAnd:
        return "LogAnd";
    case RvsdgOp::LogOr:
        return "LogOr";
    case RvsdgOp::FloatFma:
        return "FloatFma";
    case RvsdgOp::FloatMin:
        return "FloatMin";
    case RvsdgOp::FloatMax:
        return "FloatMax";
    case RvsdgOp::FloatSqrt:
        return "FloatSqrt";
    case RvsdgOp::SimdAbs:
        return "SimdAbs";
    case RvsdgOp::SimdDot:
        return "SimdDot";
    case RvsdgOp::SimdSum:
        return "SimdSum";
    case RvsdgOp::SimdScale:
        return "SimdScale";
    case RvsdgOp::SimdSwizzle:
        return "SimdSwizzle";
    case RvsdgOp::SimdExtract:
        return "SimdExtract";
    case RvsdgOp::SimdInsert:
        return "SimdInsert";
    case RvsdgOp::SimdFloor:
        return "SimdFloor";
    case RvsdgOp::SimdCeil:
        return "SimdCeil";
    case RvsdgOp::GpuMath:
        return "GpuMath";
    case RvsdgOp::GpuDiscard:
        return "GpuDiscard";
    case RvsdgOp::GpuBarrier:
        return "GpuBarrier";
    case RvsdgOp::GpuMemoryBarrier:
        return "GpuMemoryBarrier";
    case RvsdgOp::GpuAtomic:
        return "GpuAtomic";
    case RvsdgOp::GpuNonUniform:
        return "GpuNonUniform";
    case RvsdgOp::WorkgroupRef:
        return "WorkgroupRef";
    case RvsdgOp::SamplerSample:
        return "SamplerSample";
    case RvsdgOp::SamplerSampleLod:
        return "SamplerSampleLod";
    case RvsdgOp::SamplerSampleGrad:
        return "SamplerSampleGrad";
    case RvsdgOp::SamplerSampleBias:
        return "SamplerSampleBias";
    case RvsdgOp::SamplerGather:
        return "SamplerGather";
    case RvsdgOp::SamplerSize:
        return "SamplerSize";
    case RvsdgOp::SamplerTexelFetch:
        return "SamplerTexelFetch";
    case RvsdgOp::SamplerQueryLevels:
        return "SamplerQueryLevels";
    case RvsdgOp::SamplerSampleCompare:
        return "SamplerSampleCompare";
    case RvsdgOp::SamplerSampleCompareLod:
        return "SamplerSampleCompareLod";
    case RvsdgOp::SamplerGatherCompare:
        return "SamplerGatherCompare";
    case RvsdgOp::StorageImageLoad:
        return "StorageImageLoad";
    case RvsdgOp::StorageImageStore:
        return "StorageImageStore";
    case RvsdgOp::StorageImageSize:
        return "StorageImageSize";
    case RvsdgOp::LocalAlloc:
        return "LocalAlloc";
    case RvsdgOp::LocalLoad:
        return "LocalLoad";
    case RvsdgOp::LocalStore:
        return "LocalStore";
    case RvsdgOp::LocalRef:
        return "LocalRef";
    case RvsdgOp::MoveLocal:
        return "MoveLocal";
    case RvsdgOp::DropValue:
        return "DropValue";
    case RvsdgOp::IndexLoad:
        return "IndexLoad";
    case RvsdgOp::IndexStore:
        return "IndexStore";
    case RvsdgOp::ConstAddr:
        return "ConstAddr";
    case RvsdgOp::ConstStr:
        return "ConstStr";
    case RvsdgOp::VecNew:
        return "VecNew";
    case RvsdgOp::VecWithCap:
        return "VecWithCap";
    case RvsdgOp::VecCap:
        return "VecCap";
    case RvsdgOp::VecReserve:
        return "VecReserve";
    case RvsdgOp::VecClear:
        return "VecClear";
    case RvsdgOp::VecTruncate:
        return "VecTruncate";
    case RvsdgOp::VecPop:
        return "VecPop";
    case RvsdgOp::VecAsSlice:
        return "VecAsSlice";
    case RvsdgOp::VecAsMutSlice:
        return "VecAsMutSlice";
    case RvsdgOp::VecLen:
        return "VecLen";
    case RvsdgOp::VecPush:
        return "VecPush";
    case RvsdgOp::StringNew:
        return "StringNew";
    case RvsdgOp::StringWithCap:
        return "StringWithCap";
    case RvsdgOp::StringFromStr:
        return "StringFromStr";
    case RvsdgOp::StringPushStr:
        return "StringPushStr";
    case RvsdgOp::StringPushChar:
        return "StringPushChar";
    case RvsdgOp::StringClear:
        return "StringClear";
    case RvsdgOp::StringCap:
        return "StringCap";
    case RvsdgOp::StringReserve:
        return "StringReserve";
    case RvsdgOp::StringLen:
        return "StringLen";
    case RvsdgOp::StringAsStr:
        return "StringAsStr";
    case RvsdgOp::SliceSub:
        return "SliceSub";
    case RvsdgOp::EnumConstruct:
        return "EnumConstruct";
    case RvsdgOp::EnumTag:
        return "EnumTag";
    case RvsdgOp::EnumPayload:
        return "EnumPayload";
    case RvsdgOp::Call:
        return "Call";
    case RvsdgOp::Try:
        return "Try";
    case RvsdgOp::Fail:
        return "Fail";
    case RvsdgOp::Catch:
        return "Catch";
    case RvsdgOp::Scope:
        return "Scope";
    case RvsdgOp::Defer:
        return "Defer";
    case RvsdgOp::ErrDefer:
        return "ErrDefer";
    case RvsdgOp::WithAlloc:
        return "WithAlloc";
    case RvsdgOp::WithScratch:
        return "WithScratch";
    case RvsdgOp::Assert:
        return "Assert";
    case RvsdgOp::SliceFromArray:
        return "SliceFromArray";
    case RvsdgOp::VecResize:
        return "VecResize";
    case RvsdgOp::VecExtendSlice:
        return "VecExtendSlice";
    case RvsdgOp::VecInsert:
        return "VecInsert";
    case RvsdgOp::VecRemove:
        return "VecRemove";
    case RvsdgOp::FmtCall:
        return "FmtCall";
    case RvsdgOp::BumpArenaNew:
        return "BumpArenaNew";
    case RvsdgOp::BumpArenaReset:
        return "BumpArenaReset";
    case RvsdgOp::BumpArenaQuery:
        return "BumpArenaQuery";
    case RvsdgOp::TableNew:
        return "TableNew";
    case RvsdgOp::TableQuery:
        return "TableQuery";
    case RvsdgOp::TableClear:
        return "TableClear";
    case RvsdgOp::TableReserve:
        return "TableReserve";
    case RvsdgOp::TableInsert:
        return "TableInsert";
    case RvsdgOp::TableRemove:
        return "TableRemove";
    case RvsdgOp::TableGet:
        return "TableGet";
    case RvsdgOp::TableCol:
        return "TableCol";
    case RvsdgOp::IndexRef:
        return "IndexRef";
    case RvsdgOp::FieldRef:
        return "FieldRef";
    case RvsdgOp::ConstEmbed:
        return "ConstEmbed";
    case RvsdgOp::ReflectSlice:
        return "ReflectSlice";
    case RvsdgOp::KernelSpirv:
        return "KernelSpirv";
    case RvsdgOp::IntBitOp:
        return "IntBitOp";
    case RvsdgOp::IntCheckedOp:
        return "IntCheckedOp";
    case RvsdgOp::IntDivOp:
        return "IntDivOp";
    case RvsdgOp::IntMulWide:
        return "IntMulWide";
    case RvsdgOp::FloatClassify:
        return "FloatClassify";
    case RvsdgOp::FloatRound:
        return "FloatRound";
    case RvsdgOp::CastTryFrom:
        return "CastTryFrom";
    case RvsdgOp::EndianConv:
        return "EndianConv";
    case RvsdgOp::IoPrint:
        return "IoPrint";
    case RvsdgOp::SliceOp:
        return "SliceOp";
    case RvsdgOp::ContExtOp:
        return "ContExtOp";
    case RvsdgOp::MemOp:
        return "MemOp";
    case RvsdgOp::SysSyscall:
        return "SysSyscall";
    case RvsdgOp::SysOp:
        return "SysOp";
    case RvsdgOp::SimdLoad:
        return "SimdLoad";
    case RvsdgOp::SimdStore:
        return "SimdStore";
    case RvsdgOp::SimdSelect:
        return "SimdSelect";
    case RvsdgOp::SimdBitmask:
        return "SimdBitmask";
    case RvsdgOp::SimdAnyAll:
        return "SimdAnyAll";
    case RvsdgOp::SimdReduceMinMax:
        return "SimdReduceMinMax";
    case RvsdgOp::SimdRound:
        return "SimdRound";
    case RvsdgOp::SimdShift:
        return "SimdShift";
    case RvsdgOp::SimdShuffle:
        return "SimdShuffle";
    case RvsdgOp::AtomicOp:
        return "AtomicOp";
    case RvsdgOp::SysAtomicOp:
        return "SysAtomicOp";
    case RvsdgOp::ArcOp:
        return "ArcOp";
    case RvsdgOp::ArcWith:
        return "ArcWith";
    case RvsdgOp::WeakLock:
        return "WeakLock";
    case RvsdgOp::Lambda:
        return "Lambda";
    case RvsdgOp::FnRef:
        return "FnRef";
    case RvsdgOp::ClosureCall:
        return "ClosureCall";
    case RvsdgOp::CapHandler:
        return "CapHandler";
    case RvsdgOp::CapCall:
        return "CapCall";
    case RvsdgOp::RngOp:
        return "RngOp";
    case RvsdgOp::WithCap:
        return "WithCap";
    case RvsdgOp::CPtrOp:
        return "CPtrOp";
    case RvsdgOp::CFnOp:
        return "CFnOp";
    case RvsdgOp::CStrOp:
        return "CStrOp";
    case RvsdgOp::CAbiCall:
        return "CAbiCall";
    case RvsdgOp::ParScope:
        return "ParScope";
    case RvsdgOp::ConcOp:
        return "ConcOp";
    case RvsdgOp::TableEach:
        return "TableEach";
    case RvsdgOp::KernelDispatchCpu:
        return "KernelDispatchCpu";
    case RvsdgOp::Return:
        return "Return";
    case RvsdgOp::Break:
        return "Break";
    case RvsdgOp::Continue:
        return "Continue";
    case RvsdgOp::OpaqueExpr:
        return "OpaqueExpr";
    case RvsdgOp::OpaqueStmt:
        return "OpaqueStmt";
    }
    return "Invalid";
}

const char* rvsdgRegionKindName(RvsdgRegionKind kind)
{
    switch (kind) {
    case RvsdgRegionKind::Invalid:
        return "Invalid";
    case RvsdgRegionKind::Lambda:
        return "Lambda";
    case RvsdgRegionKind::Gamma:
        return "Gamma";
    case RvsdgRegionKind::Theta:
        return "Theta";
    case RvsdgRegionKind::Switch:
        return "Switch";
    case RvsdgRegionKind::Catch:
        return "Catch";
    case RvsdgRegionKind::Scope:
        return "Scope";
    case RvsdgRegionKind::Defer:
        return "Defer";
    case RvsdgRegionKind::ErrDefer:
        return "ErrDefer";
    case RvsdgRegionKind::WithAlloc:
        return "WithAlloc";
    case RvsdgRegionKind::WithScratch:
        return "WithScratch";
    case RvsdgRegionKind::ArcWith:
        return "ArcWith";
    case RvsdgRegionKind::WeakLock:
        return "WeakLock";
    case RvsdgRegionKind::WithCap:
        return "WithCap";
    case RvsdgRegionKind::ParScope:
        return "ParScope";
    }
    return "Invalid";
}

namespace {

bool parseIntLiteralU128(std::string_view raw, uint64_t& outLo, uint64_t& outHi)
{
    uint64_t base = 10ULL;
    size_t i = 0;
    if (raw.size() >= 2 && raw[0] == '0') {
        if (raw[1] == 'x' || raw[1] == 'X') {
            base = 16ULL;
            i = 2;
        } else if (raw[1] == 'b' || raw[1] == 'B') {
            base = 2ULL;
            i = 2;
        } else if (raw[1] == 'o' || raw[1] == 'O') {
            base = 8ULL;
            i = 2;
        }
    }
    uint64_t lo = 0ULL;
    uint64_t hi = 0ULL;
    bool sawDigit = false;
    while (i < raw.size()) {
        const char ch = raw[i++];
        if (ch == '_') {
            continue;
        }
        uint64_t d = 99ULL;
        if (ch >= '0' && ch <= '9') {
            d = static_cast<uint64_t>(ch - '0');
        } else if (base == 16ULL && ch >= 'a' && ch <= 'f') {
            d = static_cast<uint64_t>(ch - 'a' + 10);
        } else if (base == 16ULL && ch >= 'A' && ch <= 'F') {
            d = static_cast<uint64_t>(ch - 'A' + 10);
        }
        if (d >= base) {
            break;
        }
        sawDigit = true;
        const uint64_t loL = lo & 0xFFFFFFFFULL;
        const uint64_t loH = lo >> 32U;
        const uint64_t p0 = loL * base + d;
        const uint64_t p1 = loH * base + (p0 >> 32U);
        const uint64_t carry = p1 >> 32U;
        hi = hi * base + carry;
        lo = (p0 & 0xFFFFFFFFULL) | ((p1 & 0xFFFFFFFFULL) << 32U);
    }
    if (!sawDigit) {
        return false;
    }
    outLo = lo;
    outHi = hi;
    return true;
}

bool parseIntLiteralU64(std::string_view raw, uint64_t& out)
{
    std::string cleaned;
    cleaned.reserve(raw.size());
    for (char c : raw) {
        if (c == '_') {
            continue;
        }
        cleaned.push_back(c);
    }
    int base = 10;
    size_t start = 0;
    if (cleaned.size() > 2 && cleaned[0] == '0' && (cleaned[1] == 'x' || cleaned[1] == 'X')) {
        base = 16;
        start = 2;
    } else if (cleaned.size() > 2 && cleaned[0] == '0' && (cleaned[1] == 'b' || cleaned[1] == 'B')) {
        base = 2;
        start = 2;
    } else if (cleaned.size() > 2 && cleaned[0] == '0' && (cleaned[1] == 'o' || cleaned[1] == 'O')) {
        base = 8;
        start = 2;
    }
    size_t end = start;
    while (end < cleaned.size()) {
        const char ch = cleaned[end];
        bool ok = false;
        if (base == 16) {
            ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
        } else if (base == 2) {
            ok = (ch == '0' || ch == '1');
        } else if (base == 8) {
            ok = (ch >= '0' && ch <= '7');
        } else {
            ok = (ch >= '0' && ch <= '9');
        }
        if (!ok) {
            break;
        }
        ++end;
    }
    if (end == start) {
        return false;
    }
    uint64_t val = 0;
    const auto [ptr, ec] = std::from_chars(cleaned.data() + start, cleaned.data() + end, val, base);
    if (ec != std::errc{} || ptr != cleaned.data() + end) {
        return false;
    }
    out = val;
    return true;
}

bool parseFloatLiteralF64(std::string_view raw, double& out)
{
    std::string cleaned;
    cleaned.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (c == '_') {
            continue;
        }
        if (c == 'f' && i + 2 < raw.size()
            && ((raw[i + 1] == '3' && raw[i + 2] == '2') || (raw[i + 1] == '6' && raw[i + 2] == '4'))) {
            break;
        }
        cleaned.push_back(c);
    }
    char* endPtr = nullptr;
    const double val = std::strtod(cleaned.c_str(), &endPtr);
    if (endPtr == nullptr || endPtr == cleaned.c_str()) {
        return false;
    }
    out = val;
    return true;
}

uint32_t intBitWidth(const TypePool& types, TypeId ty)
{
    switch (types.kindOf(ty)) {
    case TypeKind::I8:
    case TypeKind::U8:
        return 8U;
    case TypeKind::I16:
    case TypeKind::U16:
        return 16U;
    case TypeKind::I32:
    case TypeKind::U32:
        return 32U;
    case TypeKind::I64:
    case TypeKind::U64:
        return 64U;
    case TypeKind::ISize:
    case TypeKind::USize:
        return static_cast<uint32_t>(sizeof(size_t) * 8U);
    default:
        return 0U;
    }
}

uint64_t maskForBits(uint32_t bits)
{
    if (bits >= 64U) {
        return std::numeric_limits<uint64_t>::max();
    }
    return (1ULL << bits) - 1ULL;
}

int64_t signExtend(uint64_t raw, uint32_t bits)
{
    if (bits == 0U || bits >= 64U) {
        return static_cast<int64_t>(raw);
    }
    const uint64_t masked = raw & maskForBits(bits);
    const uint64_t signBit = 1ULL << (bits - 1U);
    if ((masked & signBit) != 0ULL) {
        return static_cast<int64_t>(masked | ~maskForBits(bits));
    }
    return static_cast<int64_t>(masked);
}

bool isCommutativeOp(RvsdgOp op)
{
    switch (op) {
    case RvsdgOp::Add:
    case RvsdgOp::Mul:
    case RvsdgOp::WrapAdd:
    case RvsdgOp::WrapMul:
    case RvsdgOp::SatAdd:
    case RvsdgOp::BitAnd:
    case RvsdgOp::BitOr:
    case RvsdgOp::BitXor:
    case RvsdgOp::Eq:
    case RvsdgOp::Ne:
    case RvsdgOp::LogAnd:
    case RvsdgOp::LogOr:
    case RvsdgOp::FloatMin:
    case RvsdgOp::FloatMax:
    case RvsdgOp::SimdDot:
        return true;
    default:
        return false;
    }
}

bool isConstOp(RvsdgOp op)
{
    return op == RvsdgOp::ConstInt || op == RvsdgOp::ConstFloat || op == RvsdgOp::ConstBool || op == RvsdgOp::ConstZero;
}

bool mayTrap(const TypePool& types, RvsdgOp op, TypeId ty, uint8_t flags)
{
    if (op == RvsdgOp::IndexLoad) {
        return (flags & kRvsdgFlagProvenInBounds) == 0;
    }
    if (types.isInt(ty)) {
        switch (op) {
        case RvsdgOp::Add:
        case RvsdgOp::Sub:
        case RvsdgOp::Mul:
        case RvsdgOp::Div:
        case RvsdgOp::Rem:
        case RvsdgOp::Neg:
            return true;
        default:
            return false;
        }
    }
    return false;
}

class RvsdgBuilder
{
public:
    RvsdgBuilder(const AstPool& ast, const StringPool& strings, const SemaResult& sema, RvsdgGraph& graph)
        : m_ast(ast)
        , m_strings(strings)
        , m_sema(sema)
        , m_graph(graph)
        , m_localSsa(sema.locals.size(), kInvalidRvsdgNode)
        , m_mutableLocals(sema.locals.size(), 0)
        , m_localAllocNode(sema.locals.size(), kInvalidRvsdgNode)
    {
    }

    RvsdgFunction lowerFunction(uint32_t fnIdx)
    {
        const auto& fn = m_sema.fns[fnIdx];
        m_curFnIdx = fnIdx;
        m_isKernel = fn.isKernel;
        m_exactFp = fn.isKernel && (m_sema.kernels[fn.kernelIdx].fpMode == KernelFpMode::Exact);
        resetPerFunctionState();

        RvsdgFunction rf;
        rf.fnIdx = fnIdx;
        rf.name = fn.name;
        rf.moduleId = fn.moduleId;
        rf.isKernel = fn.isKernel;
        rf.kernelIdx = fn.kernelIdx;

        const RvsdgRegionId root = m_graph.addRegion(RvsdgRegionKind::Lambda, kInvalidRvsdgRegion);
        rf.rootRegion = root;
        m_rootRegion = root;

        const NodeId decl = fn.declNode;
        m_state = m_graph.addNode(root, RvsdgOp::StateToken, kUnitType, m_ast.spans[decl], decl, {});

        // Collect all locals mutated inside this function so we know which locals need LocalAlloc slots.
        collectMutatedLocals(m_ast.d[decl]);

        std::vector<RvsdgNodeId> argNodes;
        argNodes.push_back(m_state);
        for (size_t i = 0; i < fn.params.size(); ++i) {
            const auto& p = fn.params[i];
            const RvsdgNodeId argNode = m_graph.addNode(root, RvsdgOp::RegionArg, p.type, m_ast.spans[decl], decl, {},
                                                        static_cast<uint64_t>(i), p.localId, 0, kRvsdgFlagPure);
            argNodes.push_back(argNode);
            if (p.mode == ParamMode::Inout || isMutLocal(p.localId)
                || (!m_isKernel && m_sema.types.isInteriorMut(p.type))
                || (!m_isKernel && p.mode != ParamMode::InBorrow && m_sema.types.needsDrop(p.type))) {
                markMutLocal(p.localId);
                const RvsdgNodeId slot =
                    m_graph.addNode(root, RvsdgOp::LocalAlloc, p.type, m_ast.spans[decl], decl, {}, 0, p.localId, 0, 0);
                setLocalAlloc(p.localId, slot);
                const uint8_t stFl = (!m_isKernel && p.mode != ParamMode::Inout && p.mode != ParamMode::InBorrow
                                      && (p.mode == ParamMode::Move || !m_sema.types.isInteriorMut(p.type))
                                      && m_sema.types.needsDrop(p.type))
                    ? kRvsdgFlagInit
                    : 0U;
                m_state = m_graph.addNode(root, RvsdgOp::LocalStore, kUnitType, m_ast.spans[decl], decl,
                                          {m_state, argNode}, 0, p.localId, 0, stFl);
            } else {
                setLocalSsa(p.localId, argNode);
            }
        }
        m_graph.setRegionArgs(root, argNodes);

        if (!m_isKernel) {
            for (NodeId reqExpr : fn.requiresExprs) {
                const RvsdgNodeId cond = lowerExpr(root, reqExpr);
                if (cond != kInvalidRvsdgNode) {
                    const RvsdgNodeId an = m_graph.addNode(root, RvsdgOp::Assert, kUnitType, m_ast.spans[reqExpr],
                                                           reqExpr, {m_state, cond}, 0, 1U, 0, 0);
                    m_state = an;
                }
            }
        }

        const NodeId body = m_ast.d[decl];
        const bool fnWantVal = (fn.returnType != kUnitType && fn.returnType != kNeverType);
        const RvsdgNodeId tailVal = lowerBlock(root, body, fnWantVal);
        if (!m_isKernel && m_graph.regionTerminates[root] == 0 && !fn.ensuresExprs.empty()) {
            emitFnEnsures(root, tailVal);
        }
        std::vector<RvsdgNodeId> results;
        results.push_back(m_state);
        if (fn.returnType != kUnitType && tailVal != kInvalidRvsdgNode) {
            results.push_back(tailVal);
        }
        m_graph.setRegionResults(root, results);
        return rf;
    }

    const std::vector<uint8_t>& mutatedLocals() const
    {
        return m_mutableLocals;
    }

private:
    const AstPool& m_ast;
    const StringPool& m_strings;
    const SemaResult& m_sema;
    RvsdgGraph& m_graph;
    RvsdgRegionId m_rootRegion = kInvalidRvsdgRegion;
    RvsdgNodeId m_state = kInvalidRvsdgNode;
    uint32_t m_curFnIdx = 0;
    bool m_isKernel = false;
    bool m_exactFp = false;
    std::vector<RvsdgNodeId> m_localSsa;
    std::vector<uint8_t> m_mutableLocals;
    std::vector<RvsdgNodeId> m_localAllocNode;
    std::vector<std::pair<uint32_t, RvsdgNodeId>> m_ssaTrail;
    std::vector<uint32_t> m_touchedSsa;
    std::vector<uint32_t> m_touchedMut;
    std::vector<uint32_t> m_touchedAlloc;
    std::vector<TypeId> m_defaultWalkStructs;
    uint32_t m_nextTempLocal = 0;

    void resetPerFunctionState()
    {
        m_nextTempLocal = 0;
        for (uint32_t lid : m_touchedSsa) {
            m_localSsa[lid] = kInvalidRvsdgNode;
        }
        m_touchedSsa.clear();
        m_ssaTrail.clear();
        for (uint32_t lid : m_touchedMut) {
            m_mutableLocals[lid] = 0;
        }
        m_touchedMut.clear();
        for (uint32_t lid : m_touchedAlloc) {
            m_localAllocNode[lid] = kInvalidRvsdgNode;
        }
        m_touchedAlloc.clear();
    }

    void markMutLocal(uint32_t lid)
    {
        if (lid != 0 && lid < m_mutableLocals.size() && m_mutableLocals[lid] == 0) {
            m_mutableLocals[lid] = 1;
            m_touchedMut.push_back(lid);
        }
    }

    bool isMutLocal(uint32_t lid) const
    {
        return lid != 0 && lid < m_mutableLocals.size() && m_mutableLocals[lid] != 0;
    }

    void setLocalAlloc(uint32_t lid, RvsdgNodeId slot)
    {
        if (lid < m_localAllocNode.size()) {
            if (m_localAllocNode[lid] == kInvalidRvsdgNode) {
                m_touchedAlloc.push_back(lid);
            }
            m_localAllocNode[lid] = slot;
        }
    }

    void setLocalSsa(uint32_t lid, RvsdgNodeId val)
    {
        if (lid < m_localSsa.size()) {
            const RvsdgNodeId prev = m_localSsa[lid];
            if (prev != val) {
                if (prev == kInvalidRvsdgNode) {
                    m_touchedSsa.push_back(lid);
                }
                m_ssaTrail.emplace_back(lid, prev);
                m_localSsa[lid] = val;
            }
        }
    }

    void unwindLocalSsa(size_t mark)
    {
        while (m_ssaTrail.size() > mark) {
            const auto [lid, prev] = m_ssaTrail.back();
            m_ssaTrail.pop_back();
            m_localSsa[lid] = prev;
        }
    }

    NodeId listItem(uint32_t start, uint32_t idx) const
    {
        return m_ast.listPool[start + idx];
    }

    uint8_t fpFlags(TypeId ty) const
    {
        uint8_t f = kRvsdgFlagPure;
        if (m_exactFp
            && (m_sema.types.isFloat(ty) || m_sema.types.isMatrix(ty)
                || (m_sema.types.isSimdVec(ty) && m_sema.types.isFloat(m_sema.types.simdVecInfo(ty).elem)))) {
            f |= kRvsdgFlagNoContraction;
        }
        return f;
    }

    uint32_t rootLocalOf(NodeId n) const
    {
        while (n != kInvalidNode) {
            const NodeKind k = m_ast.kinds[n];
            if (k == NodeKind::IdentExpr && m_sema.nodeTargetKinds[n] == TargetKind::Local) {
                return m_sema.nodeTargets[n];
            }
            if (k == NodeKind::FieldExpr || k == NodeKind::TupleIndexExpr || k == NodeKind::IndexExpr
                || k == NodeKind::MoveExpr) {
                n = m_ast.a[n];
                continue;
            }
            break;
        }
        return 0;
    }

    void markAllLocalRefsMutated(NodeId n)
    {
        if (n == kInvalidNode || n >= m_ast.kinds.size()) {
            return;
        }
        const NodeKind k = m_ast.kinds[n];
        if (k == NodeKind::IdentExpr && m_sema.nodeTargetKinds[n] == TargetKind::Local) {
            markMutLocal(m_sema.nodeTargets[n]);
            return;
        }
        switch (k) {
        case NodeKind::VarStmt:
            markAllLocalRefsMutated(m_ast.b[n]);
            break;
        case NodeKind::AssignStmt:
            markAllLocalRefsMutated(m_ast.a[n]);
            markAllLocalRefsMutated(m_ast.b[n]);
            break;
        case NodeKind::CallArg:
        case NodeKind::FieldInit:
            markAllLocalRefsMutated(m_ast.a[n]);
            break;
        case NodeKind::Block:
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr:
        case NodeKind::RaceExpr:
        case NodeKind::CallExpr: {
            if (k == NodeKind::CallExpr) {
                markAllLocalRefsMutated(m_ast.c[n]);
            }
            const uint32_t s = m_ast.a[n];
            const uint32_t c = m_ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                markAllLocalRefsMutated(listItem(s, i));
            }
            break;
        }
        case NodeKind::LetStmt:
            markAllLocalRefsMutated(m_ast.c[n]);
            break;
        case NodeKind::ExprStmt:
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
        case NodeKind::TryExpr:
        case NodeKind::FailExpr:
        case NodeKind::LoopExpr:
        case NodeKind::TrustExpr:
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt:
        case NodeKind::ScopeStmt:
            markAllLocalRefsMutated(m_ast.a[n]);
            break;
        case NodeKind::BinaryExpr:
        case NodeKind::RangeExpr:
        case NodeKind::CoalesceExpr:
        case NodeKind::IndexExpr:
        case NodeKind::CatchExpr:
            markAllLocalRefsMutated(m_ast.a[n]);
            markAllLocalRefsMutated(m_ast.b[n]);
            break;
        case NodeKind::IfExpr:
        case NodeKind::ForStmt:
        case NodeKind::WeakStmt:
            markAllLocalRefsMutated(m_ast.a[n]);
            markAllLocalRefsMutated(m_ast.b[n]);
            markAllLocalRefsMutated(m_ast.c[n]);
            break;
        case NodeKind::WithStmt: {
            const uint32_t bs = m_ast.a[n];
            const uint32_t bc = m_ast.b[n];
            for (uint32_t i = 0; i < bc; ++i) {
                const NodeId bind = listItem(bs, i);
                if (bind != kInvalidNode && m_ast.kinds[bind] == NodeKind::CapBind) {
                    markAllLocalRefsMutated(m_ast.d[bind]);
                    markAllLocalRefsMutated(m_ast.a[bind]);
                }
            }
            markAllLocalRefsMutated(m_ast.c[n]);
            break;
        }
        case NodeKind::MatchExpr: {
            markAllLocalRefsMutated(m_ast.c[n]);
            const uint32_t s = m_ast.a[n];
            const uint32_t c = m_ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arm = listItem(s, i);
                markAllLocalRefsMutated(m_ast.b[arm]);
                markAllLocalRefsMutated(m_ast.c[arm]);
            }
            break;
        }
        case NodeKind::StructLitExpr: {
            const uint32_t s = m_ast.a[n];
            const uint32_t c = m_ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                markAllLocalRefsMutated(m_ast.a[listItem(s, i)]);
            }
            if (m_ast.d[n] != kInvalidNode) {
                markAllLocalRefsMutated(m_ast.d[n]);
            } else if ((m_ast.flags[n] & kFlagZeroed) == 0U && n < m_sema.nodeTypes.size()) {
                const TypeId sty = m_sema.nodeTypes[n];
                if (m_sema.types.kindOf(sty) == TypeKind::Struct && !std::ranges::contains(m_defaultWalkStructs, sty)) {
                    m_defaultWalkStructs.push_back(sty);
                    const auto& si = m_sema.types.structInfo(sty);
                    for (const auto& f : si.fields) {
                        if (f.defaultExpr == kInvalidNode) {
                            continue;
                        }
                        bool isSet = false;
                        for (uint32_t i = 0; i < c; ++i) {
                            const NodeId fi = listItem(s, i);
                            if (fi != kInvalidNode && m_ast.names[fi] == f.name) {
                                isSet = true;
                                break;
                            }
                        }
                        if (!isSet) {
                            markAllLocalRefsMutated(f.defaultExpr);
                        }
                    }
                    m_defaultWalkStructs.pop_back();
                }
            }
            break;
        }
        case NodeKind::LambdaExpr:
            markAllLocalRefsMutated(m_ast.d[n]);
            break;
        default:
            break;
        }
    }

    void collectMutatedLocals(NodeId n)
    {
        if (n == kInvalidNode || n >= m_ast.kinds.size()) {
            return;
        }
        const NodeKind k = m_ast.kinds[n];
        if (k == NodeKind::VarStmt) {
            if (m_sema.nodeTargetKinds[n] == TargetKind::Local) {
                markMutLocal(m_sema.nodeTargets[n]);
            }
            collectMutatedLocals(m_ast.b[n]);
            return;
        }
        if (k == NodeKind::AssignStmt) {
            const NodeId lhs = m_ast.a[n];
            if (lhs != kInvalidNode && m_ast.kinds[lhs] == NodeKind::IdentExpr
                && m_sema.nodeTargetKinds[lhs] == TargetKind::Local) {
                markMutLocal(m_sema.nodeTargets[lhs]);
            } else if (lhs != kInvalidNode && m_ast.kinds[lhs] != NodeKind::IndexExpr) {
                // Struct/tuple/array field mutation on a local variable mutates the local slot.
                const uint32_t root = rootLocalOf(lhs);
                if (root != 0 && m_sema.types.kindOf(m_sema.locals[root].type) != TypeKind::ViewSlice) {
                    markMutLocal(root);
                }
            }
            collectMutatedLocals(lhs);
            collectMutatedLocals(m_ast.b[n]);
            return;
        }
        if (k == NodeKind::CallArg) {
            if ((m_ast.flags[n] & kFlagInout) != 0) {
                const NodeId argExpr = m_ast.a[n];
                const uint32_t root = rootLocalOf(argExpr);
                if (root != 0 && root < m_sema.locals.size()
                    && (argExpr == kInvalidNode || m_ast.kinds[argExpr] == NodeKind::IdentExpr
                        || m_sema.types.kindOf(m_sema.locals[root].type) != TypeKind::ViewSlice)) {
                    markMutLocal(root);
                }
            }
            collectMutatedLocals(m_ast.a[n]);
            return;
        }
        switch (k) {
        case NodeKind::Block:
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr:
        case NodeKind::RaceExpr:
        case NodeKind::CallExpr: {
            bool skipArcWithLam = false;
            if (k == NodeKind::CallExpr) {
                collectMutatedLocals(m_ast.c[n]);
                const TargetKind ctk = m_sema.nodeTargetKinds[n];
                if (!m_isKernel && (ctk == TargetKind::ArcBoxWithRef || ctk == TargetKind::ArcBoxWithMut)
                    && m_ast.b[n] == 2U) {
                    const NodeId fnArg = listItem(m_ast.a[n], 1U);
                    const NodeId fnExpr = (fnArg != kInvalidNode) ? m_ast.a[fnArg] : kInvalidNode;
                    if (fnExpr != kInvalidNode && m_ast.kinds[fnExpr] == NodeKind::LambdaExpr) {
                        collectMutatedLocals(m_ast.d[fnExpr]);
                        skipArcWithLam = true;
                    }
                }
            }
            const uint32_t s = m_ast.a[n];
            const uint32_t c = m_ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                if (skipArcWithLam && i == 1U) {
                    continue;
                }
                collectMutatedLocals(listItem(s, i));
            }
            break;
        }
        case NodeKind::LetStmt:
            collectMutatedLocals(m_ast.c[n]);
            break;
        case NodeKind::ExprStmt:
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
        case NodeKind::TryExpr:
        case NodeKind::FailExpr:
        case NodeKind::LoopExpr:
        case NodeKind::TrustExpr:
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt:
            collectMutatedLocals(m_ast.a[n]);
            break;
        case NodeKind::BinaryExpr:
        case NodeKind::RangeExpr:
        case NodeKind::CoalesceExpr:
        case NodeKind::IndexExpr:
            collectMutatedLocals(m_ast.a[n]);
            collectMutatedLocals(m_ast.b[n]);
            break;
        case NodeKind::IfExpr:
        case NodeKind::ForStmt:
            if ((m_ast.flags[n] & kFlagInout) != 0) {
                const uint32_t root = rootLocalOf(m_ast.b[n]);
                if (root != 0) {
                    markMutLocal(root);
                }
            }
            collectMutatedLocals(m_ast.a[n]);
            collectMutatedLocals(m_ast.b[n]);
            collectMutatedLocals(m_ast.c[n]);
            break;
        case NodeKind::CatchExpr:
            collectMutatedLocals(m_ast.a[n]);
            collectMutatedLocals(m_ast.b[n]);
            break;
        case NodeKind::WithStmt: {
            const uint32_t bs = m_ast.a[n];
            const uint32_t bc = m_ast.b[n];
            for (uint32_t i = 0; i < bc; ++i) {
                const NodeId bind = listItem(bs, i);
                if (bind != kInvalidNode && m_ast.kinds[bind] == NodeKind::CapBind) {
                    if ((m_ast.flags[bind] & kFlagInout) != 0) {
                        const uint32_t root = rootLocalOf(m_ast.a[bind]);
                        if (root != 0) {
                            markMutLocal(root);
                        }
                    }
                    collectMutatedLocals(m_ast.d[bind]);
                    collectMutatedLocals(m_ast.a[bind]);
                }
            }
            collectMutatedLocals(m_ast.c[n]);
            break;
        }
        case NodeKind::ScopeStmt:
            collectMutatedLocals(m_ast.a[n]);
            break;
        case NodeKind::WeakStmt:
            collectMutatedLocals(m_ast.a[n]);
            collectMutatedLocals(m_ast.b[n]);
            collectMutatedLocals(m_ast.c[n]);
            break;
        case NodeKind::MatchExpr: {
            collectMutatedLocals(m_ast.c[n]);
            const uint32_t s = m_ast.a[n];
            const uint32_t c = m_ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arm = listItem(s, i);
                collectMutatedLocals(m_ast.b[arm]);
                collectMutatedLocals(m_ast.c[arm]);
            }
            break;
        }
        case NodeKind::StructLitExpr: {
            const uint32_t s = m_ast.a[n];
            const uint32_t c = m_ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                collectMutatedLocals(m_ast.a[listItem(s, i)]);
            }
            if (m_ast.d[n] != kInvalidNode) {
                collectMutatedLocals(m_ast.d[n]);
            } else if ((m_ast.flags[n] & kFlagZeroed) == 0U && n < m_sema.nodeTypes.size()) {
                const TypeId sty = m_sema.nodeTypes[n];
                if (m_sema.types.kindOf(sty) == TypeKind::Struct && !std::ranges::contains(m_defaultWalkStructs, sty)) {
                    m_defaultWalkStructs.push_back(sty);
                    const auto& si = m_sema.types.structInfo(sty);
                    for (const auto& f : si.fields) {
                        if (f.defaultExpr == kInvalidNode) {
                            continue;
                        }
                        bool isSet = false;
                        for (uint32_t i = 0; i < c; ++i) {
                            const NodeId fi = listItem(s, i);
                            if (fi != kInvalidNode && m_ast.names[fi] == f.name) {
                                isSet = true;
                                break;
                            }
                        }
                        if (!isSet) {
                            collectMutatedLocals(f.defaultExpr);
                        }
                    }
                    m_defaultWalkStructs.pop_back();
                }
            }
            break;
        }
        case NodeKind::LambdaExpr:
            if (!m_isKernel) {
                markAllLocalRefsMutated(m_ast.d[n]);
            }
            break;
        default:
            break;
        }
    }

    RvsdgNodeId ensureLocalAlloc(uint32_t localId, TypeId ty, Span sp, NodeId astNode)
    {
        if (localId < m_localAllocNode.size() && m_localAllocNode[localId] != kInvalidRvsdgNode) {
            return m_localAllocNode[localId];
        }
        const RvsdgNodeId slot =
            m_graph.addNode(m_rootRegion, RvsdgOp::LocalAlloc, ty, sp, astNode, {}, 0, localId, 0, 0);
        setLocalAlloc(localId, slot);
        return slot;
    }

    RvsdgNodeId tryLowerWorkgroupRef(RvsdgRegionId region, NodeId expr)
    {
        if (expr == kInvalidNode) {
            return kInvalidRvsdgNode;
        }
        std::vector<uint32_t> fieldPathRev;
        NodeId cur = expr;
        while (cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::FieldExpr) {
            const NodeId base = m_ast.a[cur];
            const TypeId bt = m_sema.nodeTypes[base];
            if (m_sema.types.kindOf(bt) != TypeKind::Struct) {
                return kInvalidRvsdgNode;
            }
            const auto& si = m_sema.types.structInfo(bt);
            uint32_t fIdx = std::numeric_limits<uint32_t>::max();
            for (uint32_t fi = 0; fi < si.fields.size(); ++fi) {
                if (si.fields[fi].name == m_ast.names[cur]) {
                    fIdx = fi;
                    break;
                }
            }
            if (fIdx == std::numeric_limits<uint32_t>::max()) {
                return kInvalidRvsdgNode;
            }
            fieldPathRev.push_back(fIdx);
            cur = base;
        }
        if (cur == kInvalidNode || m_ast.kinds[cur] != NodeKind::IdentExpr
            || m_sema.nodeTargetKinds[cur] != TargetKind::Local) {
            return kInvalidRvsdgNode;
        }
        const uint32_t lid = m_sema.nodeTargets[cur];
        if (lid >= m_sema.locals.size() || !m_sema.locals[lid].isWorkgroup) {
            return kInvalidRvsdgNode;
        }
        std::reverse(fieldPathRev.begin(), fieldPathRev.end());
        uint32_t fpStart = 0U;
        const auto fpCount = static_cast<uint32_t>(fieldPathRev.size());
        if (fpCount > 0U) {
            fpStart = m_graph.addFieldPath(fieldPathRev);
        }
        return m_graph.addNode(region, RvsdgOp::WorkgroupRef, m_sema.nodeTypes[expr], m_ast.spans[expr], expr, {},
                               static_cast<uint64_t>(fpStart), lid, fpCount, kRvsdgFlagPure);
    }

    bool isPlaceExprNode(NodeId id) const
    {
        if (id == kInvalidNode || id >= m_ast.kinds.size()) {
            return false;
        }
        const NodeKind nk = m_ast.kinds[id];
        return nk == NodeKind::IdentExpr || nk == NodeKind::FieldExpr || nk == NodeKind::TupleIndexExpr
            || nk == NodeKind::IndexExpr;
    }

    bool patternHasDropBinding(NodeId pat) const
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return false;
        }
        const NodeKind pk = m_ast.kinds[pat];
        if (pk == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
            const uint32_t lid = m_sema.nodeTargets[pat];
            return lid < m_sema.locals.size() && m_sema.types.needsDrop(m_sema.locals[lid].type);
        }
        if (pk == NodeKind::PatternTuple || pk == NodeKind::PatternOr) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                if (patternHasDropBinding(listItem(s, i))) {
                    return true;
                }
            }
        } else if (pk == NodeKind::PatternStruct) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fp = listItem(s, i);
                if (fp != kInvalidNode && patternHasDropBinding(m_ast.a[fp])) {
                    return true;
                }
            }
        } else if (pk == NodeKind::PatternPath || pk == NodeKind::PatternDotVariant) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                if (patternHasDropBinding(listItem(s, i))) {
                    return true;
                }
            }
        }
        return false;
    }

    bool patternHasNestedOrDropBinding(NodeId pat, bool isTopLevel) const
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return false;
        }
        const NodeKind pk = m_ast.kinds[pat];
        if (pk == NodeKind::PatternOr) {
            if (!isTopLevel && patternHasDropBinding(pat)) {
                return true;
            }
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                if (patternHasNestedOrDropBinding(listItem(s, i), false)) {
                    return true;
                }
            }
            return false;
        }
        if (pk == NodeKind::PatternTuple || pk == NodeKind::PatternPath || pk == NodeKind::PatternDotVariant) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                if (patternHasNestedOrDropBinding(listItem(s, i), false)) {
                    return true;
                }
            }
            return false;
        }
        if (pk == NodeKind::PatternStruct) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fp = listItem(s, i);
                if (fp != kInvalidNode && patternHasNestedOrDropBinding(m_ast.a[fp], false)) {
                    return true;
                }
            }
        }
        return false;
    }

    bool blockNeedsScope(NodeId blk) const
    {
        if (blk == kInvalidNode || blk >= m_ast.kinds.size() || m_ast.kinds[blk] != NodeKind::Block) {
            return false;
        }
        const uint32_t s = m_ast.a[blk];
        const uint32_t c = m_ast.b[blk];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = listItem(s, i);
            if (st == kInvalidNode || st >= m_ast.kinds.size()) {
                continue;
            }
            const NodeKind sk = m_ast.kinds[st];
            if (sk == NodeKind::DeferStmt || sk == NodeKind::ErrDeferStmt || sk == NodeKind::WithStmt) {
                return true;
            }
            if (sk == NodeKind::VarStmt && m_sema.nodeTargetKinds[st] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[st];
                if (lid < m_sema.locals.size() && m_sema.types.needsDrop(m_sema.locals[lid].type)) {
                    return true;
                }
            }
            if (sk == NodeKind::LetStmt && patternHasDropBinding(m_ast.a[st])) {
                return true;
            }
        }
        return false;
    }

    void emitFnEnsures(RvsdgRegionId region, RvsdgNodeId valNode)
    {
        if (m_isKernel || m_curFnIdx >= m_sema.fns.size()) {
            return;
        }
        const auto& fn = m_sema.fns[m_curFnIdx];
        if (fn.ensuresExprs.empty()) {
            return;
        }
        const size_t ssaMark = m_ssaTrail.size();
        if (fn.ensuresResultLocalId != 0 && valNode != kInvalidRvsdgNode) {
            setLocalSsa(fn.ensuresResultLocalId, valNode);
        }
        for (NodeId ensExpr : fn.ensuresExprs) {
            const RvsdgNodeId cond = lowerExpr(region, ensExpr);
            if (cond != kInvalidRvsdgNode) {
                const RvsdgNodeId an = m_graph.addNode(region, RvsdgOp::Assert, kUnitType, m_ast.spans[ensExpr],
                                                       ensExpr, {m_state, cond}, 0, 2U, 0, 0);
                m_state = an;
            }
        }
        unwindLocalSsa(ssaMark);
    }

    bool resolveFieldOrTupleIndex(NodeId expr, uint32_t& outIdx) const
    {
        const NodeKind ck = m_ast.kinds[expr];
        const NodeId base = m_ast.a[expr];
        TypeId bt = m_sema.nodeTypes[base];
        while (m_sema.types.kindOf(bt) == TypeKind::Distinct) {
            bt = m_sema.types.distinctInfo(bt).underlying;
        }
        if (ck == NodeKind::FieldExpr && m_sema.types.kindOf(bt) == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(bt);
            for (uint32_t fi = 0; fi < si.fields.size(); ++fi) {
                if (si.fields[fi].name == m_ast.names[expr]) {
                    outIdx = fi;
                    return true;
                }
            }
            return false;
        }
        if (ck == NodeKind::FieldExpr && m_sema.types.kindOf(bt) == TypeKind::TableRow) {
            const TypeId tblTy = m_sema.types.tableRowTarget(bt);
            const auto& cols = m_sema.types.tableInfo(tblTy).cols;
            for (uint32_t fi = 0; fi < cols.size(); ++fi) {
                if (cols[fi].name == m_ast.names[expr]) {
                    outIdx = fi;
                    return true;
                }
            }
            return false;
        }
        if (ck == NodeKind::TupleIndexExpr) {
            uint64_t idx = 0;
            if (!parseIntLiteralU64(m_strings.view(m_ast.names[expr]), idx)) {
                return false;
            }
            outIdx = static_cast<uint32_t>(idx);
            return true;
        }
        return false;
    }

    bool placeExprContainsIndex(NodeId expr) const
    {
        NodeId cur = expr;
        while (cur != kInvalidNode) {
            const NodeKind ck = m_ast.kinds[cur];
            if (ck == NodeKind::IndexExpr) {
                return true;
            }
            if (ck == NodeKind::FieldExpr || ck == NodeKind::TupleIndexExpr) {
                cur = m_ast.a[cur];
                continue;
            }
            break;
        }
        return false;
    }

    bool isLowerablePlaceRef(NodeId expr) const
    {
        if (expr == kInvalidNode || expr >= m_ast.kinds.size()) {
            return false;
        }
        const NodeKind ck = m_ast.kinds[expr];
        if (ck == NodeKind::IdentExpr) {
            if (m_sema.nodeTargetKinds[expr] != TargetKind::Local) {
                return false;
            }
            const uint32_t lid = m_sema.nodeTargets[expr];
            if (lid < m_localSsa.size() && m_localSsa[lid] != kInvalidRvsdgNode) {
                return false;
            }
            return lid < m_sema.locals.size() && !m_sema.locals[lid].isWorkgroup && isMutLocal(lid);
        }
        if (ck == NodeKind::FieldExpr || ck == NodeKind::TupleIndexExpr) {
            uint32_t fidx = 0;
            if (!resolveFieldOrTupleIndex(expr, fidx)) {
                return false;
            }
            return isLowerablePlaceRef(m_ast.a[expr]);
        }
        if (ck == NodeKind::IndexExpr && !m_isKernel) {
            const NodeId base = m_ast.a[expr];
            if (base == kInvalidNode || base >= m_sema.nodeTypes.size()) {
                return false;
            }
            TypeId bt = m_sema.nodeTypes[base];
            while (m_sema.types.kindOf(bt) == TypeKind::Distinct) {
                bt = m_sema.types.distinctInfo(bt).underlying;
            }
            const TypeKind bk = m_sema.types.kindOf(bt);
            if (bk == TypeKind::ViewSlice) {
                const auto& vsi = m_sema.types.viewSliceInfo(bt);
                return vsi.isMut || m_sema.types.isInteriorMut(vsi.elem);
            }
            if (bk == TypeKind::Vec || bk == TypeKind::TempVec || bk == TypeKind::Array) {
                return isLowerablePlaceRef(base);
            }
            return false;
        }
        return false;
    }

    RvsdgNodeId lowerIndexedPlaceRef(RvsdgRegionId region, NodeId expr)
    {
        if (!placeExprContainsIndex(expr)) {
            return tryLowerPlaceRef(region, expr);
        }
        const NodeKind ck = m_ast.kinds[expr];
        if (ck == NodeKind::FieldExpr || ck == NodeKind::TupleIndexExpr) {
            uint32_t fidx = 0;
            if (!resolveFieldOrTupleIndex(expr, fidx)) {
                return kInvalidRvsdgNode;
            }
            const RvsdgNodeId baseRef = lowerIndexedPlaceRef(region, m_ast.a[expr]);
            if (baseRef == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            return m_graph.addNode(region, RvsdgOp::FieldRef, m_sema.nodeTypes[expr], m_ast.spans[expr], expr,
                                   {baseRef}, 0, fidx, 0, kRvsdgFlagPure);
        }
        if (ck == NodeKind::IndexExpr) {
            const NodeId base = m_ast.a[expr];
            const NodeId idxNode = m_ast.b[expr];
            RvsdgNodeId baseRef =
                isLowerablePlaceRef(base) ? lowerIndexedPlaceRef(region, base) : lowerExpr(region, base);
            if (baseRef == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const RvsdgNodeId idxVal = lowerExpr(region, idxNode);
            if (idxVal == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const RvsdgNodeId ir = m_graph.addNode(region, RvsdgOp::IndexRef, m_sema.nodeTypes[expr], m_ast.spans[expr],
                                                   expr, {m_state, baseRef, idxVal}, 0, 0, 0, 0);
            m_state = ir;
            return ir;
        }
        return kInvalidRvsdgNode;
    }

    RvsdgNodeId tryLowerPlaceRef(RvsdgRegionId region, NodeId placeExpr)
    {
        return tryLowerPlaceRefEx(region, placeExpr, false);
    }

    RvsdgNodeId tryLowerPlaceRefEx(RvsdgRegionId region, NodeId placeExpr, bool allowRo)
    {
        if (!m_isKernel && placeExprContainsIndex(placeExpr)) {
            if (!isLowerablePlaceRef(placeExpr)) {
                return kInvalidRvsdgNode;
            }
            return lowerIndexedPlaceRef(region, placeExpr);
        }
        std::vector<uint32_t> fpRev;
        NodeId cur = placeExpr;
        while (cur != kInvalidNode
               && (m_ast.kinds[cur] == NodeKind::FieldExpr || m_ast.kinds[cur] == NodeKind::TupleIndexExpr)) {
            const NodeId base = m_ast.a[cur];
            TypeId bt = m_sema.nodeTypes[base];
            while (m_sema.types.kindOf(bt) == TypeKind::Distinct) {
                bt = m_sema.types.distinctInfo(bt).underlying;
            }
            if (m_ast.kinds[cur] == NodeKind::FieldExpr && m_sema.types.kindOf(bt) == TypeKind::Struct) {
                const auto& si = m_sema.types.structInfo(bt);
                uint32_t fIdx = std::numeric_limits<uint32_t>::max();
                for (uint32_t fi = 0; fi < si.fields.size(); ++fi) {
                    if (si.fields[fi].name == m_ast.names[cur]) {
                        fIdx = fi;
                        break;
                    }
                }
                if (fIdx == std::numeric_limits<uint32_t>::max()) {
                    return kInvalidRvsdgNode;
                }
                fpRev.push_back(fIdx);
            } else if (m_ast.kinds[cur] == NodeKind::FieldExpr && m_sema.types.kindOf(bt) == TypeKind::TableRow) {
                const TypeId tblTy = m_sema.types.tableRowTarget(bt);
                const auto& cols = m_sema.types.tableInfo(tblTy).cols;
                uint32_t fIdx = std::numeric_limits<uint32_t>::max();
                for (uint32_t fi = 0; fi < cols.size(); ++fi) {
                    if (cols[fi].name == m_ast.names[cur]) {
                        fIdx = fi;
                        break;
                    }
                }
                if (fIdx == std::numeric_limits<uint32_t>::max()) {
                    return kInvalidRvsdgNode;
                }
                fpRev.push_back(fIdx);
            } else if (m_ast.kinds[cur] == NodeKind::TupleIndexExpr) {
                uint64_t idx = 0;
                if (!parseIntLiteralU64(m_strings.view(m_ast.names[cur]), idx)) {
                    return kInvalidRvsdgNode;
                }
                fpRev.push_back(static_cast<uint32_t>(idx));
            } else {
                return kInvalidRvsdgNode;
            }
            cur = base;
        }
        if (cur == kInvalidNode || m_ast.kinds[cur] != NodeKind::IdentExpr
            || m_sema.nodeTargetKinds[cur] != TargetKind::Local) {
            return kInvalidRvsdgNode;
        }
        const uint32_t lid = m_sema.nodeTargets[cur];
        if (lid < m_localSsa.size() && m_localSsa[lid] != kInvalidRvsdgNode) {
            return kInvalidRvsdgNode;
        }
        const bool hasRoSlot = allowRo && lid < m_localAllocNode.size() && m_localAllocNode[lid] != kInvalidRvsdgNode;
        if (lid >= m_sema.locals.size() || m_sema.locals[lid].isWorkgroup || (!isMutLocal(lid) && !hasRoSlot)) {
            return kInvalidRvsdgNode;
        }
        if (!hasRoSlot) {
            (void)ensureLocalAlloc(lid, m_sema.locals[lid].type, m_ast.spans[cur], cur);
        }
        std::reverse(fpRev.begin(), fpRev.end());
        uint32_t fpStart = 0U;
        const uint32_t fpCount = static_cast<uint32_t>(fpRev.size());
        if (fpCount > 0U) {
            fpStart = m_graph.addFieldPath(fpRev);
        }
        return m_graph.addNode(region, RvsdgOp::LocalRef, m_sema.nodeTypes[placeExpr], m_ast.spans[placeExpr],
                               placeExpr, {}, static_cast<uint64_t>(fpStart), lid, fpCount, kRvsdgFlagPure);
    }

    RvsdgNodeId lowerMoveOrExpr(RvsdgRegionId region, NodeId id)
    {
        if (id == kInvalidNode || id >= m_ast.kinds.size()) {
            return kInvalidRvsdgNode;
        }
        const NodeId inner = (m_ast.kinds[id] == NodeKind::MoveExpr) ? m_ast.a[id] : id;
        if (!m_isKernel && inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::IdentExpr
            && m_sema.nodeTargetKinds[inner] == TargetKind::Local) {
            const TypeId ty = m_sema.nodeTypes[inner];
            if (m_sema.types.needsDrop(ty)) {
                const uint32_t lid = m_sema.nodeTargets[inner];
                markMutLocal(lid);
                (void)ensureLocalAlloc(lid, m_sema.locals[lid].type, m_ast.spans[inner], inner);
                const RvsdgNodeId mn =
                    m_graph.addNode(region, RvsdgOp::MoveLocal, ty, m_ast.spans[id], id, {m_state}, 0, lid, 0, 0);
                m_state = mn;
                return mn;
            }
        }
        return lowerExpr(region, inner);
    }

    RvsdgNodeId lowerScopedBlock(RvsdgRegionId region, NodeId blk, bool wantVal)
    {
        if (!m_isKernel && blockNeedsScope(blk)) {
            const TypeId bTy = m_sema.nodeTypes[blk];
            const bool hasVal = wantVal && (bTy != kUnitType && bTy != kNeverType);
            const RvsdgRegionId sReg = m_graph.addRegion(RvsdgRegionKind::Scope, region);
            const RvsdgNodeId sSt = m_graph.addNode(sReg, RvsdgOp::StateToken, kUnitType, m_ast.spans[blk], blk, {});
            m_graph.setRegionArgs(sReg, {sSt});
            const RvsdgNodeId savedState = m_state;
            const size_t ssaMark = m_ssaTrail.size();
            m_state = sSt;
            const RvsdgNodeId sVal = lowerBlock(sReg, blk, hasVal);
            std::vector<RvsdgNodeId> sRes = {m_state};
            if (hasVal && sVal != kInvalidRvsdgNode) {
                sRes.push_back(sVal);
            }
            m_graph.setRegionResults(sReg, sRes);
            unwindLocalSsa(ssaMark);
            const RvsdgNodeId sNode = m_graph.addNode(region, RvsdgOp::Scope, hasVal ? bTy : kUnitType,
                                                      m_ast.spans[blk], blk, {savedState}, 0, sReg, 0, 0);
            m_graph.regionOwnerNodes[sReg] = sNode;
            m_state = sNode;
            if (m_graph.regionTerminates[sReg] != 0) {
                m_graph.regionTerminates[region] = 1;
            }
            return hasVal ? sNode : kInvalidRvsdgNode;
        }
        return lowerBlock(region, blk, wantVal);
    }

    RvsdgNodeId lowerValueExpr(RvsdgRegionId region, NodeId expr, bool wantVal)
    {
        if (expr == kInvalidNode) {
            return kInvalidRvsdgNode;
        }
        if (m_ast.kinds[expr] == NodeKind::Block) {
            return lowerScopedBlock(region, expr, wantVal);
        }
        if (wantVal) {
            return lowerMoveOrExpr(region, expr);
        }
        const RvsdgNodeId v = lowerExpr(region, expr);
        if (!m_isKernel && v != kInvalidRvsdgNode) {
            const TypeId ety = m_sema.nodeTypes[expr];
            if (m_sema.types.needsDrop(ety) && !isPlaceExprNode(expr)) {
                m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[expr], expr, {m_state, v});
            }
        }
        return v;
    }

    RvsdgNodeId lowerBlock(RvsdgRegionId region, NodeId blk, bool wantVal = false)
    {
        if (blk == kInvalidNode || m_ast.kinds[blk] != NodeKind::Block) {
            return kInvalidRvsdgNode;
        }
        const uint32_t s = m_ast.a[blk];
        const uint32_t c = m_ast.b[blk];
        RvsdgNodeId lastVal = kInvalidRvsdgNode;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = listItem(s, i);
            const bool isTail = wantVal && (i + 1U == c);
            lastVal = lowerStmt(region, st, isTail);
            if (m_graph.regionTerminates[region] != 0) {
                break;
            }
        }
        return lastVal;
    }

    bool patternHasBinding(NodeId pat) const
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return false;
        }
        const NodeKind pk = m_ast.kinds[pat];
        if (pk == NodeKind::PatternPath || pk == NodeKind::PatternDotVariant) {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (pk == NodeKind::PatternPath && tk == TargetKind::Local) {
                return true;
            }
            if ((tk == TargetKind::OptionSome && m_ast.b[pat] == 1U)
                || ((tk == TargetKind::EnumVariant || tk == TargetKind::ErrorUnionVariant) && m_ast.b[pat] > 0U)) {
                const uint32_t s = m_ast.a[pat];
                const uint32_t c = m_ast.b[pat];
                for (uint32_t i = 0; i < c; ++i) {
                    if (patternHasBinding(listItem(s, i))) {
                        return true;
                    }
                }
            }
            return false;
        }
        if (pk == NodeKind::PatternOr || pk == NodeKind::PatternTuple) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                if (patternHasBinding(listItem(s, i))) {
                    return true;
                }
            }
            return false;
        }
        if (pk == NodeKind::PatternStruct) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fp = listItem(s, i);
                if (patternHasBinding(m_ast.a[fp])) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }

    void collectPatternBoundLocals(NodeId pat, std::vector<uint32_t>& outLids) const
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return;
        }
        const NodeKind pk = m_ast.kinds[pat];
        if (pk == NodeKind::PatternPath || pk == NodeKind::PatternDotVariant) {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (pk == NodeKind::PatternPath && tk == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                if (!std::ranges::contains(outLids, lid)) {
                    outLids.push_back(lid);
                }
                return;
            }
            if ((tk == TargetKind::OptionSome && m_ast.b[pat] == 1U)
                || ((tk == TargetKind::EnumVariant || tk == TargetKind::ErrorUnionVariant) && m_ast.b[pat] > 0U)) {
                const uint32_t s = m_ast.a[pat];
                const uint32_t c = m_ast.b[pat];
                for (uint32_t i = 0; i < c; ++i) {
                    collectPatternBoundLocals(listItem(s, i), outLids);
                }
            }
            return;
        }
        if (pk == NodeKind::PatternOr && m_ast.b[pat] > 0U) {
            collectPatternBoundLocals(listItem(m_ast.a[pat], 0U), outLids);
            return;
        }
        if (pk == NodeKind::PatternTuple) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                collectPatternBoundLocals(listItem(s, i), outLids);
            }
            return;
        }
        if (pk == NodeKind::PatternStruct) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                collectPatternBoundLocals(m_ast.a[listItem(s, i)], outLids);
            }
        }
    }

    RvsdgNodeId extractPatternLocalVal(RvsdgRegionId region, NodeId pat, RvsdgNodeId val, uint32_t targetLid)
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return kInvalidRvsdgNode;
        }
        const NodeKind pk = m_ast.kinds[pat];
        if (pk == NodeKind::PatternPath || pk == NodeKind::PatternDotVariant) {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (pk == NodeKind::PatternPath && tk == TargetKind::Local) {
                return (m_sema.nodeTargets[pat] == targetLid) ? val : kInvalidRvsdgNode;
            }
            if (tk == TargetKind::OptionSome && m_ast.b[pat] == 1U) {
                TypeId st = m_graph.nodeTypes[val];
                while (m_sema.types.kindOf(st) == TypeKind::Distinct) {
                    st = m_sema.types.distinctInfo(st).underlying;
                }
                if (m_sema.types.kindOf(st) == TypeKind::Option) {
                    const TypeId innerTy = m_sema.types.optionInfo(st).inner;
                    const NodeId subPat = listItem(m_ast.a[pat], 0U);
                    const RvsdgNodeId pval = m_graph.addNode(region, RvsdgOp::EnumPayload, innerTy, m_ast.spans[subPat],
                                                             subPat, {val}, 0, 1U, 0U, kRvsdgFlagPure);
                    return extractPatternLocalVal(region, subPat, pval, targetLid);
                }
                return kInvalidRvsdgNode;
            }
            if (tk == TargetKind::ErrorUnionVariant && m_ast.b[pat] == 1U) {
                TypeId st = m_graph.nodeTypes[val];
                while (m_sema.types.kindOf(st) == TypeKind::Distinct) {
                    st = m_sema.types.distinctInfo(st).underlying;
                }
                if (m_sema.types.kindOf(st) == TypeKind::ErrorUnion) {
                    const uint32_t vidx = m_sema.nodeTargets[pat];
                    const auto& eui = m_sema.types.errorUnionInfo(st);
                    if (vidx < eui.variants.size()) {
                        const TypeId varTy = eui.variants[vidx];
                        const NodeId subPat = listItem(m_ast.a[pat], 0U);
                        const RvsdgNodeId pval =
                            m_graph.addNode(region, RvsdgOp::EnumPayload, varTy, m_ast.spans[subPat], subPat, {val}, 0,
                                            vidx, 0U, kRvsdgFlagPure);
                        return extractPatternLocalVal(region, subPat, pval, targetLid);
                    }
                }
                return kInvalidRvsdgNode;
            }
            if (tk == TargetKind::EnumVariant && m_ast.b[pat] > 0U) {
                TypeId st = m_graph.nodeTypes[val];
                while (m_sema.types.kindOf(st) == TypeKind::Distinct) {
                    st = m_sema.types.distinctInfo(st).underlying;
                }
                if (m_sema.types.kindOf(st) == TypeKind::Enum) {
                    const uint32_t vidx = m_sema.nodeTargets[pat];
                    const auto& ei = m_sema.types.enumInfo(st);
                    if (vidx < ei.variants.size()) {
                        const auto& pays = ei.variants[vidx].payloads;
                        const uint32_t s = m_ast.a[pat];
                        const uint32_t c = m_ast.b[pat];
                        for (uint32_t i = 0; i < c && i < pays.size(); ++i) {
                            const NodeId subPat = listItem(s, i);
                            const RvsdgNodeId pval =
                                m_graph.addNode(region, RvsdgOp::EnumPayload, pays[i], m_ast.spans[subPat], subPat,
                                                {val}, 0, vidx, i, kRvsdgFlagPure);
                            const RvsdgNodeId found = extractPatternLocalVal(region, subPat, pval, targetLid);
                            if (found != kInvalidRvsdgNode) {
                                return found;
                            }
                        }
                    }
                }
                return kInvalidRvsdgNode;
            }
            return kInvalidRvsdgNode;
        }
        if (pk == NodeKind::PatternOr && m_ast.b[pat] > 0U) {
            return lowerPatternOrLocalVal(region, pat, 0U, val, targetLid);
        }
        if (pk == NodeKind::PatternTuple) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const TypeId tupTy = m_graph.nodeTypes[val];
            if (m_sema.types.kindOf(tupTy) == TypeKind::Tuple) {
                const auto& elems = m_sema.types.tupleInfo(tupTy).elems;
                for (uint32_t i = 0; i < c && i < elems.size(); ++i) {
                    const NodeId ep = listItem(s, i);
                    const RvsdgNodeId elemVal = m_graph.addNode(region, RvsdgOp::TupleProj, elems[i], m_ast.spans[ep],
                                                                ep, {val}, 0, i, 0, kRvsdgFlagPure);
                    const RvsdgNodeId found = extractPatternLocalVal(region, ep, elemVal, targetLid);
                    if (found != kInvalidRvsdgNode) {
                        return found;
                    }
                }
            }
            return kInvalidRvsdgNode;
        }
        if (pk == NodeKind::PatternStruct) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const TypeId stTy = m_graph.nodeTypes[val];
            if (m_sema.types.kindOf(stTy) == TypeKind::Struct) {
                const auto& fields = m_sema.types.structInfo(stTy).fields;
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId fp = listItem(s, i);
                    const uint32_t fidx = m_sema.nodeTargets[fp];
                    if (fidx < fields.size()) {
                        const RvsdgNodeId fval =
                            m_graph.addNode(region, RvsdgOp::FieldProj, fields[fidx].type, m_ast.spans[fp], fp, {val},
                                            0, fidx, 0, kRvsdgFlagPure);
                        const RvsdgNodeId found = extractPatternLocalVal(region, m_ast.a[fp], fval, targetLid);
                        if (found != kInvalidRvsdgNode) {
                            return found;
                        }
                    }
                }
            }
        }
        return kInvalidRvsdgNode;
    }

    RvsdgNodeId lowerPatternOrLocalVal(RvsdgRegionId region, NodeId orPat, uint32_t altIdx, RvsdgNodeId val,
                                       uint32_t targetLid)
    {
        const uint32_t s = m_ast.a[orPat];
        const uint32_t c = m_ast.b[orPat];
        const NodeId altPat = listItem(s, altIdx);
        if (altIdx + 1U >= c) {
            return extractPatternLocalVal(region, altPat, val, targetLid);
        }
        const TypeId valTy = m_graph.nodeTypes[val];
        const auto [ok, patCond] = buildPatternCond(region, altPat, val, valTy);
        if (!ok || patCond == kInvalidRvsdgNode) {
            return extractPatternLocalVal(region, altPat, val, targetLid);
        }
        const Span sp = m_ast.spans[orPat];
        const TypeId lidTy = m_sema.locals[targetLid].type;
        const RvsdgRegionId gReg = m_graph.addRegion(RvsdgRegionKind::Gamma, region);
        m_graph.regionPredNode[gReg] = patCond;
        const RvsdgRegionId tReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gReg);
        const RvsdgRegionId eReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gReg);
        m_graph.setRegionSubregions(gReg, {tReg, eReg});
        const RvsdgNodeId savedSt = m_state;

        const RvsdgNodeId tSt = m_graph.addNode(tReg, RvsdgOp::StateToken, kUnitType, sp, altPat, {});
        m_graph.setRegionArgs(tReg, {tSt});
        m_state = tSt;
        const RvsdgNodeId tv = extractPatternLocalVal(tReg, altPat, val, targetLid);
        m_graph.setRegionResults(tReg, {m_state, tv});

        const RvsdgNodeId eSt = m_graph.addNode(eReg, RvsdgOp::StateToken, kUnitType, sp, orPat, {});
        m_graph.setRegionArgs(eReg, {eSt});
        m_state = eSt;
        const RvsdgNodeId ev = lowerPatternOrLocalVal(eReg, orPat, altIdx + 1U, val, targetLid);
        m_graph.setRegionResults(eReg, {m_state, ev});

        const RvsdgNodeId gNode =
            m_graph.addNode(region, RvsdgOp::Gamma, lidTy, sp, orPat, {patCond, savedSt}, 0, gReg, 0, 0);
        m_graph.regionOwnerNodes[gReg] = gNode;
        m_state = gNode;
        return gNode;
    }

    void bindPattern(RvsdgRegionId region, NodeId pat, RvsdgNodeId val, bool isBorrow = false)
    {
        if (pat == kInvalidNode) {
            return;
        }
        const NodeKind pk = m_ast.kinds[pat];
        const TypeId valTy = m_graph.nodeTypes[val];
        const bool valDrop = !m_isKernel && !isBorrow && m_sema.types.needsDrop(valTy);
        if (pk == NodeKind::PatternWild) {
            if (valDrop) {
                m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat, {m_state, val});
            }
            return;
        }
        if (pk == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
            const uint32_t lid = m_sema.nodeTargets[pat];
            const TypeId lty = m_sema.locals[lid].type;
            if (isBorrow && !m_isKernel && m_sema.types.needsDrop(lty)) {
                setLocalSsa(lid, val);
                return;
            }
            if (!m_isKernel && (m_sema.types.needsDrop(lty) || m_sema.types.isInteriorMut(lty))) {
                markMutLocal(lid);
            }
            if (isMutLocal(lid)) {
                (void)ensureLocalAlloc(lid, lty, m_ast.spans[pat], pat);
                const uint8_t fl = (!m_isKernel && m_sema.types.needsDrop(lty)) ? kRvsdgFlagInit : 0U;
                m_state = m_graph.addNode(region, RvsdgOp::LocalStore, kUnitType, m_ast.spans[pat], pat, {m_state, val},
                                          0, lid, 0, fl);
            } else {
                setLocalSsa(lid, val);
            }
            return;
        }
        if (pk == NodeKind::PatternOr && m_ast.b[pat] > 0U) {
            if (!patternHasBinding(pat)) {
                if (valDrop) {
                    m_state =
                        m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat, {m_state, val});
                }
                return;
            }
            if (m_ast.b[pat] == 1U) {
                bindPattern(region, listItem(m_ast.a[pat], 0U), val, isBorrow);
                return;
            }
            std::vector<uint32_t> lids;
            collectPatternBoundLocals(listItem(m_ast.a[pat], 0U), lids);
            for (uint32_t lid : lids) {
                const RvsdgNodeId boundVal = lowerPatternOrLocalVal(region, pat, 0U, val, lid);
                if (boundVal != kInvalidRvsdgNode) {
                    if (isMutLocal(lid)) {
                        (void)ensureLocalAlloc(lid, m_sema.locals[lid].type, m_ast.spans[pat], pat);
                        m_state = m_graph.addNode(region, RvsdgOp::LocalStore, kUnitType, m_ast.spans[pat], pat,
                                                  {m_state, boundVal}, 0, lid, 0, 0);
                    } else {
                        setLocalSsa(lid, boundVal);
                    }
                }
            }
            return;
        }
        const uint8_t projFl = valDrop ? static_cast<uint8_t>(kRvsdgFlagPure | kRvsdgFlagDestructure) : kRvsdgFlagPure;
        if (pk == NodeKind::PatternTuple) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const TypeId tupTy = m_graph.nodeTypes[val];
            if (m_sema.types.kindOf(tupTy) == TypeKind::Tuple) {
                const auto& elems = m_sema.types.tupleInfo(tupTy).elems;
                for (uint32_t i = 0; i < c && i < elems.size(); ++i) {
                    const NodeId ep = listItem(s, i);
                    const RvsdgNodeId elemVal = m_graph.addNode(region, RvsdgOp::TupleProj, elems[i], m_ast.spans[ep],
                                                                ep, {val}, 0, i, 0, projFl);
                    bindPattern(region, ep, elemVal, isBorrow);
                }
                if (valDrop) {
                    m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat,
                                              {m_state, val}, 0, 1U, 0, 0);
                }
            }
            return;
        }
        if (pk == NodeKind::PatternPath || pk == NodeKind::PatternDotVariant) {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (tk == TargetKind::OptionNone) {
                if (valDrop) {
                    m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat,
                                              {m_state, val}, 0, 1U, 0, 0);
                }
                return;
            }
            if (tk == TargetKind::OptionSome && m_ast.b[pat] == 1U) {
                TypeId st = m_graph.nodeTypes[val];
                while (m_sema.types.kindOf(st) == TypeKind::Distinct) {
                    st = m_sema.types.distinctInfo(st).underlying;
                }
                if (m_sema.types.kindOf(st) == TypeKind::Option) {
                    const TypeId innerTy = m_sema.types.optionInfo(st).inner;
                    const NodeId subPat = listItem(m_ast.a[pat], 0U);
                    const RvsdgNodeId pval = m_graph.addNode(region, RvsdgOp::EnumPayload, innerTy, m_ast.spans[subPat],
                                                             subPat, {val}, 0, 1U, 0U, projFl);
                    bindPattern(region, subPat, pval, isBorrow);
                    if (valDrop) {
                        m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat,
                                                  {m_state, val}, 0, 1U, 0, 0);
                    }
                }
                return;
            }
            if (tk == TargetKind::ErrorUnionVariant) {
                TypeId st = m_graph.nodeTypes[val];
                while (m_sema.types.kindOf(st) == TypeKind::Distinct) {
                    st = m_sema.types.distinctInfo(st).underlying;
                }
                if (m_sema.types.kindOf(st) == TypeKind::ErrorUnion) {
                    const uint32_t vidx = m_sema.nodeTargets[pat];
                    const auto& eui = m_sema.types.errorUnionInfo(st);
                    if (vidx < eui.variants.size()) {
                        const TypeId varTy = eui.variants[vidx];
                        if (m_ast.b[pat] == 1U) {
                            const NodeId subPat = listItem(m_ast.a[pat], 0U);
                            const RvsdgNodeId pval =
                                m_graph.addNode(region, RvsdgOp::EnumPayload, varTy, m_ast.spans[subPat], subPat, {val},
                                                0, vidx, 0U, projFl);
                            bindPattern(region, subPat, pval, isBorrow);
                        } else if (valDrop && m_sema.types.needsDrop(varTy)) {
                            const RvsdgNodeId pval = m_graph.addNode(region, RvsdgOp::EnumPayload, varTy,
                                                                     m_ast.spans[pat], pat, {val}, 0, vidx, 0U, projFl);
                            m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat,
                                                      {m_state, pval});
                        }
                        if (valDrop) {
                            m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat,
                                                      {m_state, val}, 0, 1U, 0, 0);
                        }
                    }
                }
                return;
            }
            if (tk == TargetKind::EnumVariant) {
                TypeId st = m_graph.nodeTypes[val];
                while (m_sema.types.kindOf(st) == TypeKind::Distinct) {
                    st = m_sema.types.distinctInfo(st).underlying;
                }
                if (m_sema.types.kindOf(st) == TypeKind::Enum) {
                    const uint32_t vidx = m_sema.nodeTargets[pat];
                    const auto& ei = m_sema.types.enumInfo(st);
                    if (vidx < ei.variants.size()) {
                        const auto& pays = ei.variants[vidx].payloads;
                        const uint32_t s = m_ast.a[pat];
                        const uint32_t c = m_ast.b[pat];
                        for (uint32_t i = 0; i < c && i < pays.size(); ++i) {
                            const NodeId subPat = listItem(s, i);
                            const RvsdgNodeId pval =
                                m_graph.addNode(region, RvsdgOp::EnumPayload, pays[i], m_ast.spans[subPat], subPat,
                                                {val}, 0, vidx, i, projFl);
                            bindPattern(region, subPat, pval, isBorrow);
                        }
                        if (valDrop) {
                            for (uint32_t i = c; i < pays.size(); ++i) {
                                if (m_sema.types.needsDrop(pays[i])) {
                                    const RvsdgNodeId pval =
                                        m_graph.addNode(region, RvsdgOp::EnumPayload, pays[i], m_ast.spans[pat], pat,
                                                        {val}, 0, vidx, i, projFl);
                                    m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat],
                                                              pat, {m_state, pval});
                                }
                            }
                            m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat,
                                                      {m_state, val}, 0, 1U, 0, 0);
                        }
                    }
                }
                return;
            }
        }
        if (pk == NodeKind::PatternStruct) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const TypeId stTy = m_graph.nodeTypes[val];
            if (m_sema.types.kindOf(stTy) == TypeKind::Struct) {
                const auto& fields = m_sema.types.structInfo(stTy).fields;
                std::vector<uint8_t> seen(fields.size(), 0);
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId fp = listItem(s, i);
                    const uint32_t fidx = m_sema.nodeTargets[fp];
                    if (fidx < fields.size()) {
                        seen[fidx] = 1;
                        const RvsdgNodeId fval = m_graph.addNode(region, RvsdgOp::FieldProj, fields[fidx].type,
                                                                 m_ast.spans[fp], fp, {val}, 0, fidx, 0, projFl);
                        bindPattern(region, m_ast.a[fp], fval, isBorrow);
                    }
                }
                if (valDrop) {
                    for (uint32_t fi = 0; fi < fields.size(); ++fi) {
                        if (seen[fi] == 0 && m_sema.types.needsDrop(fields[fi].type)) {
                            const RvsdgNodeId fval = m_graph.addNode(region, RvsdgOp::FieldProj, fields[fi].type,
                                                                     m_ast.spans[pat], pat, {val}, 0, fi, 0, projFl);
                            m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat,
                                                      {m_state, fval});
                        }
                    }
                    m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, m_ast.spans[pat], pat,
                                              {m_state, val}, 0, 1U, 0, 0);
                }
            }
        }
    }

    RvsdgNodeId lowerStmt(RvsdgRegionId region, NodeId st, bool wantVal = false)
    {
        if (st == kInvalidNode) {
            return kInvalidRvsdgNode;
        }
        switch (m_ast.kinds[st]) {
        case NodeKind::LetStmt: {
            const NodeId pat = m_ast.a[st];
            const NodeId init = m_ast.c[st];
            const RvsdgNodeId val = lowerMoveOrExpr(region, init);
            if (val != kInvalidRvsdgNode) {
                bindPattern(region, pat, val);
            }
            return kInvalidRvsdgNode;
        }
        case NodeKind::VarStmt: {
            const NodeId init = m_ast.b[st];
            if (m_sema.nodeTargetKinds[st] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[st];
                if (lid < m_sema.locals.size() && m_sema.locals[lid].isWorkgroup) {
                    markMutLocal(lid);
                    (void)ensureLocalAlloc(lid, m_sema.locals[lid].type, m_ast.spans[st], st);
                    return kInvalidRvsdgNode;
                }
            }
            const RvsdgNodeId val = lowerMoveOrExpr(region, init);
            if (m_sema.nodeTargetKinds[st] == TargetKind::Local && val != kInvalidRvsdgNode) {
                const uint32_t lid = m_sema.nodeTargets[st];
                const TypeId lty = m_sema.locals[lid].type;
                markMutLocal(lid);
                (void)ensureLocalAlloc(lid, lty, m_ast.spans[st], st);
                const uint8_t fl = (!m_isKernel && m_sema.types.needsDrop(lty)) ? kRvsdgFlagInit : 0U;
                m_state = m_graph.addNode(region, RvsdgOp::LocalStore, kUnitType, m_ast.spans[st], st, {m_state, val},
                                          0, lid, 0, fl);
            }
            return kInvalidRvsdgNode;
        }
        case NodeKind::AssignStmt: {
            const NodeId lhs = m_ast.a[st];
            const NodeId rhs = m_ast.b[st];
            lowerAssignToLhs(region, lhs, rhs, kInvalidRvsdgNode, m_ast.spans[st], st);
            return kInvalidRvsdgNode;
        }
        case NodeKind::ForStmt: {
            const NodeId pat = m_ast.a[st];
            const NodeId iter = m_ast.b[st];
            const NodeId body = m_ast.c[st];
            if (iter != kInvalidNode && m_ast.kinds[iter] == NodeKind::RangeExpr) {
                const RvsdgNodeId startVal = lowerExpr(region, m_ast.a[iter]);
                const RvsdgNodeId endVal = lowerExpr(region, m_ast.b[iter]);
                const bool inclusive = (m_ast.flags[iter] & kFlagInclusive) != 0;
                const RvsdgRegionId thetaReg = m_graph.addRegion(RvsdgRegionKind::Theta, region);
                m_graph.regionLoopIsCounted[thetaReg] = 1;
                m_graph.regionLoopStart[thetaReg] = startVal;
                m_graph.regionLoopEnd[thetaReg] = endVal;
                m_graph.regionLoopInclusive[thetaReg] = inclusive ? 1 : 0;

                const TypeId idxTy = (startVal != kInvalidRvsdgNode) ? m_graph.nodeTypes[startVal] : kUSizeType;
                uint32_t patLocalId = 0;
                if (pat != kInvalidNode && m_ast.kinds[pat] == NodeKind::PatternPath
                    && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                    patLocalId = m_sema.nodeTargets[pat];
                }
                m_graph.regionLoopLocalId[thetaReg] = patLocalId;
                const RvsdgNodeId loopState =
                    m_graph.addNode(thetaReg, RvsdgOp::StateToken, kUnitType, m_ast.spans[st], st, {});
                const RvsdgNodeId indVar = m_graph.addNode(thetaReg, RvsdgOp::RegionArg, idxTy, m_ast.spans[pat], pat,
                                                           {}, 0, patLocalId, 0, kRvsdgFlagPure);
                m_graph.regionLoopVarNode[thetaReg] = indVar;
                m_graph.setRegionArgs(thetaReg, {loopState, indVar});

                const RvsdgNodeId savedState = m_state;
                const size_t ssaMark = m_ssaTrail.size();
                m_state = loopState;
                if (patLocalId != 0) {
                    if (isMutLocal(patLocalId)) {
                        (void)ensureLocalAlloc(patLocalId, idxTy, m_ast.spans[pat], pat);
                        m_state = m_graph.addNode(thetaReg, RvsdgOp::LocalStore, kUnitType, m_ast.spans[pat], pat,
                                                  {m_state, indVar}, 0, patLocalId, 0, 0);
                    } else {
                        setLocalSsa(patLocalId, indVar);
                    }
                }
                (void)lowerBlock(thetaReg, body);
                m_graph.setRegionResults(thetaReg, {m_state});
                unwindLocalSsa(ssaMark);

                std::vector<RvsdgNodeId> thetaInputs = {savedState};
                if (startVal != kInvalidRvsdgNode) {
                    thetaInputs.push_back(startVal);
                }
                if (endVal != kInvalidRvsdgNode) {
                    thetaInputs.push_back(endVal);
                }
                const RvsdgNodeId thetaNode = m_graph.addNode(region, RvsdgOp::Theta, kUnitType, m_ast.spans[st], st,
                                                              thetaInputs, 0, thetaReg, 0, 0);
                m_graph.regionOwnerNodes[thetaReg] = thetaNode;
                m_state = thetaNode;
                return kInvalidRvsdgNode;
            }
            // Lower non-range loops into an uncounted Theta region.
            // Mutable fixed arrays and vectors must pass a place reference so inout loops write in place.
            RvsdgNodeId iterVal = kInvalidRvsdgNode;
            const bool isInoutFor = (m_ast.flags[st] & kFlagInout) != 0;
            if (isInoutFor && iter != kInvalidNode) {
                TypeId ity = m_sema.nodeTypes[iter];
                while (m_sema.types.kindOf(ity) == TypeKind::Distinct) {
                    ity = m_sema.types.distinctInfo(ity).underlying;
                }
                const TypeKind ik = m_sema.types.kindOf(ity);
                if (ik == TypeKind::Array || ik == TypeKind::Vec || ik == TypeKind::TempVec) {
                    iterVal = tryLowerPlaceRef(region, iter);
                    if (iterVal == kInvalidRvsdgNode) {
                        const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueStmt, kUnitType, m_ast.spans[st],
                                                               st, {m_state}, 0, st, 0, 0);
                        m_state = on;
                        return kInvalidRvsdgNode;
                    }
                }
            }
            if (iterVal == kInvalidRvsdgNode) {
                iterVal = lowerExpr(region, iter);
            }
            if (iterVal != kInvalidRvsdgNode && m_graph.nodeOps[iterVal] == RvsdgOp::TableCol) {
                m_graph.nodeAux2[iterVal] = 1U;
            }
            const RvsdgRegionId thetaReg = m_graph.addRegion(RvsdgRegionKind::Theta, region);
            const RvsdgNodeId loopState =
                m_graph.addNode(thetaReg, RvsdgOp::StateToken, kUnitType, m_ast.spans[st], st, {});
            const RvsdgNodeId savedState = m_state;
            const size_t ssaMark = m_ssaTrail.size();
            m_state = loopState;
            if (pat != kInvalidNode && m_ast.kinds[pat] == NodeKind::PatternPath
                && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                const TypeId elemTy = m_sema.locals[lid].type;
                const RvsdgNodeId elemArg = m_graph.addNode(thetaReg, RvsdgOp::RegionArg, elemTy, m_ast.spans[pat], pat,
                                                            {}, 0, lid, 0, kRvsdgFlagPure);
                m_graph.regionLoopLocalId[thetaReg] = lid;
                m_graph.regionLoopVarNode[thetaReg] = elemArg;
                m_graph.setRegionArgs(thetaReg, {loopState, elemArg});
                if (isMutLocal(lid) || isInoutFor) {
                    (void)ensureLocalAlloc(lid, elemTy, m_ast.spans[pat], pat);
                    m_state = m_graph.addNode(thetaReg, RvsdgOp::LocalStore, kUnitType, m_ast.spans[pat], pat,
                                              {m_state, elemArg}, 0, lid, 0, 0);
                } else {
                    setLocalSsa(lid, elemArg);
                }
            } else if (pat != kInvalidNode && m_ast.kinds[pat] != NodeKind::PatternWild && pat < m_sema.nodeTypes.size()
                       && m_sema.nodeTypes[pat] != kErrorType) {
                const TypeId elemTy = m_sema.nodeTypes[pat];
                const RvsdgNodeId elemArg = m_graph.addNode(thetaReg, RvsdgOp::RegionArg, elemTy, m_ast.spans[pat], pat,
                                                            {}, 0, 0U, 0, kRvsdgFlagPure);
                m_graph.regionLoopVarNode[thetaReg] = elemArg;
                m_graph.setRegionArgs(thetaReg, {loopState, elemArg});
                bindPattern(thetaReg, pat, elemArg, true);
            } else {
                m_graph.setRegionArgs(thetaReg, {loopState});
            }
            (void)lowerBlock(thetaReg, body);
            m_graph.setRegionResults(thetaReg, {m_state});
            unwindLocalSsa(ssaMark);
            std::vector<RvsdgNodeId> thetaInputs = {savedState};
            if (iterVal != kInvalidRvsdgNode) {
                thetaInputs.push_back(iterVal);
            }
            const RvsdgNodeId thetaNode =
                m_graph.addNode(region, RvsdgOp::Theta, kUnitType, m_ast.spans[st], st, thetaInputs, 0, thetaReg, 0, 0);
            m_graph.regionOwnerNodes[thetaReg] = thetaNode;
            m_state = thetaNode;
            return kInvalidRvsdgNode;
        }
        case NodeKind::ReturnStmt: {
            const NodeId valNode = m_ast.a[st];
            RvsdgNodeId loweredVal = kInvalidRvsdgNode;
            if (valNode != kInvalidNode) {
                loweredVal = lowerMoveOrExpr(region, valNode);
            }
            if (m_graph.regionTerminates[region] != 0) {
                return kInvalidRvsdgNode;
            }
            emitFnEnsures(region, loweredVal);
            std::vector<RvsdgNodeId> ins = {m_state};
            if (loweredVal != kInvalidRvsdgNode) {
                ins.push_back(loweredVal);
            }
            m_state = m_graph.addNode(region, RvsdgOp::Return, kNeverType, m_ast.spans[st], st, ins);
            m_graph.regionTerminates[region] = 1;
            return kInvalidRvsdgNode;
        }
        case NodeKind::BreakStmt: {
            const uint32_t lbl = m_ast.names[st];
            if (m_ast.a[st] != kInvalidNode) {
                const RvsdgNodeId bv = lowerMoveOrExpr(region, m_ast.a[st]);
                if (m_graph.regionTerminates[region] != 0) {
                    return kInvalidRvsdgNode;
                }
                if (bv != kInvalidRvsdgNode) {
                    m_state = m_graph.addNode(region, RvsdgOp::Break, kNeverType, m_ast.spans[st], st, {m_state, bv}, 0,
                                              lbl, 1U, 0);
                } else {
                    m_state = m_graph.addNode(region, RvsdgOp::Break, kNeverType, m_ast.spans[st], st, {m_state}, 0,
                                              lbl, 1U, 0);
                }
            } else {
                m_state =
                    m_graph.addNode(region, RvsdgOp::Break, kNeverType, m_ast.spans[st], st, {m_state}, 0, lbl, 0U, 0);
            }
            m_graph.regionTerminates[region] = 1;
            return kInvalidRvsdgNode;
        }
        case NodeKind::ContinueStmt: {
            const uint32_t lbl = m_ast.names[st];
            m_state =
                m_graph.addNode(region, RvsdgOp::Continue, kNeverType, m_ast.spans[st], st, {m_state}, 0, lbl, 0U, 0);
            m_graph.regionTerminates[region] = 1;
            return kInvalidRvsdgNode;
        }
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt: {
            if (!m_isKernel) {
                const bool isErr = (m_ast.kinds[st] == NodeKind::ErrDeferStmt);
                const RvsdgRegionId dReg =
                    m_graph.addRegion(isErr ? RvsdgRegionKind::ErrDefer : RvsdgRegionKind::Defer, region);
                const RvsdgNodeId dSt = m_graph.addNode(dReg, RvsdgOp::StateToken, kUnitType, m_ast.spans[st], st, {});
                m_graph.setRegionArgs(dReg, {dSt});
                const RvsdgNodeId savedState = m_state;
                const size_t ssaMark = m_ssaTrail.size();
                m_state = dSt;
                if (m_ast.a[st] != kInvalidNode && m_ast.kinds[m_ast.a[st]] == NodeKind::Block) {
                    (void)lowerBlock(dReg, m_ast.a[st], false);
                } else {
                    (void)lowerValueExpr(dReg, m_ast.a[st], false);
                }
                m_graph.setRegionResults(dReg, {m_state});
                unwindLocalSsa(ssaMark);
                const RvsdgNodeId dNode = m_graph.addNode(region, isErr ? RvsdgOp::ErrDefer : RvsdgOp::Defer, kUnitType,
                                                          m_ast.spans[st], st, {savedState}, 0, dReg, 0, 0);
                m_graph.regionOwnerNodes[dReg] = dNode;
                m_state = dNode;
                return kInvalidRvsdgNode;
            }
            m_state = m_graph.addNode(region, RvsdgOp::OpaqueStmt, kUnitType, m_ast.spans[st], st, {m_state});
            return kInvalidRvsdgNode;
        }
        case NodeKind::WithStmt: {
            const uint32_t bs = m_ast.a[st];
            const uint32_t bc = m_ast.b[st];
            const NodeId body = m_ast.c[st];
            if (!m_isKernel && bc >= 1U) {
                struct WithSpec
                {
                    uint8_t kind = 0; // 0 = WithAlloc, 1 = WithScratch, 2 = WithCap
                    uint32_t auxId = 0;
                    NodeId bindNode = kInvalidNode;
                    RvsdgNodeId valNode = kInvalidRvsdgNode;
                };
                std::vector<WithSpec> specs;
                specs.reserve(bc);
                bool allOk = true;
                bool hasPreBlock = false;
                for (uint32_t bi = 0; bi < bc; ++bi) {
                    const NodeId bind = listItem(bs, bi);
                    if (bind == kInvalidNode || m_ast.kinds[bind] != NodeKind::CapBind) {
                        allOk = false;
                        break;
                    }
                    if (m_ast.d[bind] != kInvalidNode && m_ast.kinds[m_ast.d[bind]] == NodeKind::Block) {
                        hasPreBlock = true;
                    }
                    const TargetKind btk = m_sema.nodeTargetKinds[bind];
                    const uint32_t cid = m_sema.nodeTargets[bind];
                    if (btk == TargetKind::WithAllocBind) {
                        if (!isLowerablePlaceRef(m_ast.a[bind])) {
                            allOk = false;
                            break;
                        }
                        specs.push_back(WithSpec{0U, cid, bind, kInvalidRvsdgNode});
                    } else if ((btk == TargetKind::CapHandlerLit || btk == TargetKind::None) && cid == kCapScratch) {
                        if (!isLowerablePlaceRef(m_ast.a[bind])) {
                            allOk = false;
                            break;
                        }
                        specs.push_back(WithSpec{1U, 0U, bind, kInvalidRvsdgNode});
                    } else if (cid < m_sema.caps.size()
                               && (!m_sema.caps[cid].isBuiltin || cid == kCapClock || cid == kCapRng)) {
                        specs.push_back(WithSpec{2U, cid, bind, kInvalidRvsdgNode});
                    } else {
                        allOk = false;
                        break;
                    }
                }
                if (allOk) {
                    const TypeId wTy = m_sema.nodeTypes[st];
                    const bool wWant = wantVal && (wTy != kUnitType && wTy != kNeverType);
                    RvsdgRegionId evalReg = region;
                    RvsdgRegionId wrapScopeReg = kInvalidRvsdgRegion;
                    RvsdgNodeId wrapSavedState = kInvalidRvsdgNode;
                    size_t wrapSsaMark = 0;
                    if (hasPreBlock) {
                        wrapScopeReg = m_graph.addRegion(RvsdgRegionKind::Scope, region);
                        const RvsdgNodeId sSt =
                            m_graph.addNode(wrapScopeReg, RvsdgOp::StateToken, kUnitType, m_ast.spans[st], st, {});
                        m_graph.setRegionArgs(wrapScopeReg, {sSt});
                        wrapSavedState = m_state;
                        wrapSsaMark = m_ssaTrail.size();
                        m_state = sSt;
                        evalReg = wrapScopeReg;
                    }
                    bool preDiverged = false;
                    for (size_t bi = 0; bi < specs.size(); ++bi) {
                        const NodeId bind = specs[bi].bindNode;
                        const NodeId preBlock = m_ast.d[bind];
                        if (preBlock != kInvalidNode && m_ast.kinds[preBlock] == NodeKind::Block) {
                            const uint32_t ps = m_ast.a[preBlock];
                            const uint32_t pc = m_ast.b[preBlock];
                            for (uint32_t pi = 0; pi < pc; ++pi) {
                                const NodeId pst = listItem(ps, pi);
                                if (pst != kInvalidNode) {
                                    (void)lowerStmt(evalReg, pst, false);
                                    if (m_graph.regionTerminates[evalReg] != 0) {
                                        preDiverged = true;
                                        break;
                                    }
                                }
                            }
                            if (preDiverged) {
                                break;
                            }
                        }
                        if (specs[bi].kind == 0U || specs[bi].kind == 1U) {
                            specs[bi].valNode = tryLowerPlaceRef(evalReg, m_ast.a[bind]);
                            if (m_graph.regionTerminates[evalReg] != 0) {
                                preDiverged = true;
                                break;
                            }
                            if (specs[bi].valNode == kInvalidRvsdgNode) {
                                allOk = false;
                                break;
                            }
                        } else {
                            specs[bi].valNode = lowerExpr(evalReg, m_ast.a[bind]);
                            if (m_graph.regionTerminates[evalReg] != 0) {
                                preDiverged = true;
                                break;
                            }
                            if (specs[bi].valNode == kInvalidRvsdgNode) {
                                allOk = false;
                                break;
                            }
                        }
                    }
                    if (allOk && !preDiverged) {
                        std::vector<RvsdgRegionId> regs(specs.size(), kInvalidRvsdgRegion);
                        std::vector<RvsdgNodeId> savedStates(specs.size(), kInvalidRvsdgNode);
                        std::vector<size_t> ssaMarks(specs.size(), 0);
                        RvsdgRegionId curReg = evalReg;
                        for (size_t bi = 0; bi < specs.size(); ++bi) {
                            const RvsdgRegionKind rk = (specs[bi].kind == 0U)
                                ? RvsdgRegionKind::WithAlloc
                                : (specs[bi].kind == 1U ? RvsdgRegionKind::WithScratch : RvsdgRegionKind::WithCap);
                            const RvsdgRegionId wReg = m_graph.addRegion(rk, curReg);
                            const RvsdgNodeId wSt =
                                m_graph.addNode(wReg, RvsdgOp::StateToken, kUnitType, m_ast.spans[st], st, {});
                            m_graph.setRegionArgs(wReg, {wSt});
                            regs[bi] = wReg;
                            savedStates[bi] = m_state;
                            ssaMarks[bi] = m_ssaTrail.size();
                            m_state = wSt;
                            curReg = wReg;
                        }
                        RvsdgNodeId curVal = (body != kInvalidNode && m_ast.kinds[body] == NodeKind::Block)
                            ? lowerBlock(curReg, body, wWant)
                            : lowerValueExpr(curReg, body, wWant);
                        for (size_t bi = specs.size(); bi-- > 0;) {
                            const RvsdgRegionId wReg = regs[bi];
                            const RvsdgRegionId parentReg = (bi == 0) ? evalReg : regs[bi - 1U];
                            std::vector<RvsdgNodeId> wRes = {m_state};
                            if (wWant && curVal != kInvalidRvsdgNode) {
                                wRes.push_back(curVal);
                            }
                            m_graph.setRegionResults(wReg, wRes);
                            unwindLocalSsa(ssaMarks[bi]);
                            const RvsdgOp wOp = (specs[bi].kind == 0U)
                                ? RvsdgOp::WithAlloc
                                : (specs[bi].kind == 1U ? RvsdgOp::WithScratch : RvsdgOp::WithCap);
                            const RvsdgNodeId wNode =
                                m_graph.addNode(parentReg, wOp, wWant ? wTy : kUnitType, m_ast.spans[st], st,
                                                {savedStates[bi], specs[bi].valNode}, 0, wReg, specs[bi].auxId, 0);
                            m_graph.regionOwnerNodes[wReg] = wNode;
                            m_state = wNode;
                            if (m_graph.regionTerminates[wReg] != 0) {
                                m_graph.regionTerminates[parentReg] = 1;
                            }
                            curVal = wWant ? wNode : kInvalidRvsdgNode;
                        }
                        if (hasPreBlock) {
                            std::vector<RvsdgNodeId> sRes = {m_state};
                            if (wWant && curVal != kInvalidRvsdgNode) {
                                sRes.push_back(curVal);
                            }
                            m_graph.setRegionResults(wrapScopeReg, sRes);
                            unwindLocalSsa(wrapSsaMark);
                            const RvsdgNodeId sNode =
                                m_graph.addNode(region, RvsdgOp::Scope, wWant ? wTy : kUnitType, m_ast.spans[st], st,
                                                {wrapSavedState}, 0, wrapScopeReg, 0, 0);
                            m_graph.regionOwnerNodes[wrapScopeReg] = sNode;
                            m_state = sNode;
                            if (m_graph.regionTerminates[wrapScopeReg] != 0) {
                                m_graph.regionTerminates[region] = 1;
                            }
                            return wWant ? sNode : kInvalidRvsdgNode;
                        }
                        return curVal;
                    }
                    if (hasPreBlock) {
                        if (preDiverged) {
                            m_graph.setRegionResults(wrapScopeReg, {m_state});
                            unwindLocalSsa(wrapSsaMark);
                            const RvsdgNodeId sNode =
                                m_graph.addNode(region, RvsdgOp::Scope, kUnitType, m_ast.spans[st], st,
                                                {wrapSavedState}, 0, wrapScopeReg, 0, 0);
                            m_graph.regionOwnerNodes[wrapScopeReg] = sNode;
                            m_state = sNode;
                            m_graph.regionTerminates[region] = 1;
                            return kInvalidRvsdgNode;
                        }
                        m_graph.setRegionResults(wrapScopeReg, {m_state});
                        unwindLocalSsa(wrapSsaMark);
                        m_state = wrapSavedState;
                    } else if (preDiverged) {
                        return kInvalidRvsdgNode;
                    }
                }
            }
            m_state = m_graph.addNode(region, RvsdgOp::OpaqueStmt, kUnitType, m_ast.spans[st], st, {m_state});
            return kInvalidRvsdgNode;
        }
        case NodeKind::ScopeStmt: {
            if (!m_isKernel) {
                const NodeId body = m_ast.a[st];
                const uint32_t sIdx = m_sema.nodeTargets[st];
                const uint32_t handleLid =
                    (sIdx < m_sema.scopeStmts.size()) ? m_sema.scopeStmts[sIdx].handleLocalId : 0U;
                const TypeId sTy = m_sema.nodeTypes[st];
                const bool sWant = wantVal && (sTy != kUnitType && sTy != kNeverType);
                const RvsdgNodeId savedState = m_state;
                const RvsdgRegionId pReg = m_graph.addRegion(RvsdgRegionKind::ParScope, region);
                const RvsdgNodeId sSt = m_graph.addNode(pReg, RvsdgOp::StateToken, kUnitType, m_ast.spans[st], st, {});
                std::vector<RvsdgNodeId> pArgs = {sSt};
                const size_t ssaMark = m_ssaTrail.size();
                m_state = sSt;
                if (handleLid != 0U && handleLid < m_sema.locals.size()) {
                    const TypeId hty = m_sema.locals[handleLid].type;
                    const RvsdgNodeId hArg = m_graph.addNode(pReg, RvsdgOp::RegionArg, hty, m_ast.spans[st], st, {},
                                                             0ULL, handleLid, 0U, kRvsdgFlagPure);
                    pArgs.push_back(hArg);
                    markMutLocal(handleLid);
                    (void)ensureLocalAlloc(handleLid, hty, m_ast.spans[st], st);
                    m_state = m_graph.addNode(pReg, RvsdgOp::LocalStore, kUnitType, m_ast.spans[st], st,
                                              {m_state, hArg}, 0ULL, handleLid, 0U, 0U);
                }
                m_graph.setRegionArgs(pReg, pArgs);
                const RvsdgNodeId bodyVal = (body != kInvalidNode && m_ast.kinds[body] == NodeKind::Block)
                    ? lowerBlock(pReg, body, sWant)
                    : lowerValueExpr(pReg, body, sWant);
                std::vector<RvsdgNodeId> pRes = {m_state};
                if (sWant && bodyVal != kInvalidRvsdgNode) {
                    pRes.push_back(bodyVal);
                }
                m_graph.setRegionResults(pReg, pRes);
                unwindLocalSsa(ssaMark);
                const RvsdgNodeId pNode = m_graph.addNode(region, RvsdgOp::ParScope, sWant ? sTy : kUnitType,
                                                          m_ast.spans[st], st, {savedState}, 0ULL, pReg, handleLid, 0U);
                m_graph.regionOwnerNodes[pReg] = pNode;
                m_state = pNode;
                if (m_graph.regionTerminates[pReg] != 0) {
                    m_graph.regionTerminates[region] = 1;
                }
                return sWant ? pNode : kInvalidRvsdgNode;
            }
            m_state = m_graph.addNode(region, RvsdgOp::OpaqueStmt, kUnitType, m_ast.spans[st], st, {m_state});
            return kInvalidRvsdgNode;
        }
        case NodeKind::WeakStmt: {
            if (!m_isKernel) {
                const NodeId lockExpr = m_ast.a[st];
                const NodeId fastBlk = m_ast.b[st];
                const NodeId upgBlk = m_ast.c[st];
                const uint32_t wIdx = m_sema.nodeTargets[st];
                const uint32_t dataLid = (wIdx < m_sema.weakStmts.size()) ? m_sema.weakStmts[wIdx].dataLocalId : 0U;
                const RvsdgNodeId lockPlace = tryLowerPlaceRef(region, lockExpr);
                const bool isPlace = (lockPlace != kInvalidRvsdgNode);
                const RvsdgNodeId lockVal = isPlace ? lockPlace : lowerMoveOrExpr(region, lockExpr);
                if (lockVal != kInvalidRvsdgNode) {
                    const RvsdgNodeId savedState = m_state;
                    const RvsdgRegionId wlReg = m_graph.addRegion(RvsdgRegionKind::WeakLock, region);
                    std::vector<RvsdgRegionId> subRegs;
                    const bool hasFast = (fastBlk != kInvalidNode);
                    const bool hasUpg = (upgBlk != kInvalidNode);
                    bool fastTerm = false;
                    bool upgTerm = false;
                    {
                        const RvsdgRegionId fReg = m_graph.addRegion(RvsdgRegionKind::Scope, wlReg);
                        const RvsdgNodeId fSt =
                            m_graph.addNode(fReg, RvsdgOp::StateToken, kUnitType, m_ast.spans[st], st, {});
                        m_graph.setRegionArgs(fReg, {fSt});
                        const size_t ssaMark = m_ssaTrail.size();
                        m_state = fSt;
                        if (hasFast) {
                            (void)lowerBlock(fReg, fastBlk, false);
                        }
                        m_graph.setRegionResults(fReg, {m_state});
                        unwindLocalSsa(ssaMark);
                        fastTerm = (m_graph.regionTerminates[fReg] != 0);
                        subRegs.push_back(fReg);
                    }
                    if (hasUpg) {
                        const RvsdgRegionId uReg = m_graph.addRegion(RvsdgRegionKind::Scope, wlReg);
                        const RvsdgNodeId uSt =
                            m_graph.addNode(uReg, RvsdgOp::StateToken, kUnitType, m_ast.spans[st], st, {});
                        std::vector<RvsdgNodeId> uArgs = {uSt};
                        const size_t ssaMark = m_ssaTrail.size();
                        m_state = uSt;
                        if (dataLid != 0U && dataLid < m_sema.locals.size()) {
                            const TypeId dty = m_sema.locals[dataLid].type;
                            const RvsdgNodeId dArg = m_graph.addNode(uReg, RvsdgOp::RegionArg, dty, m_ast.spans[st], st,
                                                                     {}, 0ULL, dataLid, 0U, kRvsdgFlagPure);
                            uArgs.push_back(dArg);
                            markMutLocal(dataLid);
                            (void)ensureLocalAlloc(dataLid, dty, m_ast.spans[st], st);
                            m_state = m_graph.addNode(uReg, RvsdgOp::LocalStore, kUnitType, m_ast.spans[st], st,
                                                      {m_state, dArg}, 0ULL, dataLid, 0U, 0U);
                        }
                        m_graph.setRegionArgs(uReg, uArgs);
                        (void)lowerBlock(uReg, upgBlk, false);
                        m_graph.setRegionResults(uReg, {m_state});
                        unwindLocalSsa(ssaMark);
                        upgTerm = (m_graph.regionTerminates[uReg] != 0);
                        subRegs.push_back(uReg);
                    }
                    m_graph.setRegionSubregions(wlReg, subRegs);
                    const uint64_t wlImm = (isPlace ? 1ULL : 0ULL) | (hasFast ? 2ULL : 0ULL) | (hasUpg ? 4ULL : 0ULL);
                    const RvsdgNodeId wlNode = m_graph.addNode(region, RvsdgOp::WeakLock, kUnitType, m_ast.spans[st],
                                                               st, {savedState, lockVal}, wlImm, wlReg, dataLid, 0U);
                    m_graph.regionOwnerNodes[wlReg] = wlNode;
                    m_state = wlNode;
                    if (fastTerm || upgTerm) {
                        m_graph.regionTerminates[region] = 1;
                    }
                    return kInvalidRvsdgNode;
                }
            }
            m_state = m_graph.addNode(region, RvsdgOp::OpaqueStmt, kUnitType, m_ast.spans[st], st, {m_state});
            return kInvalidRvsdgNode;
        }
        case NodeKind::ExprStmt:
            return lowerValueExpr(region, m_ast.a[st], wantVal);
        default:
            m_state = m_graph.addNode(region, RvsdgOp::OpaqueStmt, kUnitType, m_ast.spans[st], st, {m_state});
            return kInvalidRvsdgNode;
        }
    }

    RvsdgNodeId lowerExpr(RvsdgRegionId region, NodeId id)
    {
        if (id == kInvalidNode || id >= m_ast.kinds.size()) {
            return kInvalidRvsdgNode;
        }
        const TypeId ty = m_sema.nodeTypes[id];
        const Span sp = m_ast.spans[id];
        switch (m_ast.kinds[id]) {
        case NodeKind::LiteralExpr: {
            const auto tk = static_cast<TokenKind>(m_ast.c[id]);
            if (tk == TokenKind::KwTrue || tk == TokenKind::KwFalse) {
                return m_graph.addNode(region, RvsdgOp::ConstBool, kBoolType, sp, id, {},
                                       (tk == TokenKind::KwTrue) ? 1ULL : 0ULL, 0, 0, kRvsdgFlagPure);
            }
            if (tk == TokenKind::ByteLit) {
                uint8_t bv = 0U;
                if (decodeByteLit(m_strings.view(m_ast.names[id]), bv)) {
                    return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, static_cast<uint64_t>(bv), 0, 0,
                                           kRvsdgFlagPure);
                }
            }
            if (tk == TokenKind::IntLit) {
                TypeId uLit = ty;
                while (m_sema.types.kindOf(uLit) == TypeKind::Distinct) {
                    uLit = m_sema.types.distinctInfo(uLit).underlying;
                }
                const TypeKind uLitK = m_sema.types.kindOf(uLit);
                if (uLitK == TypeKind::I128 || uLitK == TypeKind::U128) {
                    uint64_t lo = 0;
                    uint64_t hi = 0;
                    if (parseIntLiteralU128(m_strings.view(m_ast.names[id]), lo, hi)) {
                        uint8_t fl = kRvsdgFlagPure;
                        if (uLitK == TypeKind::I128) {
                            fl |= kRvsdgFlagSigned;
                        }
                        return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, lo,
                                               static_cast<uint32_t>(hi & 0xFFFFFFFFULL),
                                               static_cast<uint32_t>(hi >> 32U), fl);
                    }
                }
                uint64_t val = 0;
                if (parseIntLiteralU64(m_strings.view(m_ast.names[id]), val)) {
                    uint8_t fl = kRvsdgFlagPure;
                    if (m_sema.types.isSignedInt(ty)) {
                        fl |= kRvsdgFlagSigned;
                    }
                    return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, val, 0, 0, fl);
                }
            }
            if (tk == TokenKind::FloatLit) {
                double val = 0.0;
                if (parseFloatLiteralF64(m_strings.view(m_ast.names[id]), val)) {
                    const uint64_t bits = std::bit_cast<uint64_t>(val);
                    return m_graph.addNode(region, RvsdgOp::ConstFloat, ty, sp, id, {}, bits, 0, 0, kRvsdgFlagPure);
                }
            }
            if (tk == TokenKind::StringLit && (ty == kStrType || ty == kCStrType)) {
                return m_graph.addNode(region, RvsdgOp::ConstStr, ty, sp, id, {}, 0, m_ast.names[id], 0,
                                       kRvsdgFlagPure);
            }
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
        }
        case NodeKind::EmbedExpr: {
            return m_graph.addNode(region, RvsdgOp::ConstEmbed, ty, sp, id, {}, 0, m_sema.nodeTargets[id], 0U,
                                   kRvsdgFlagPure);
        }
        case NodeKind::IdentExpr: {
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            if (tk == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[id];
                if (lid < m_localSsa.size() && m_localSsa[lid] != kInvalidRvsdgNode) {
                    return m_localSsa[lid];
                }
                if (isMutLocal(lid)) {
                    return m_graph.addNode(region, RvsdgOp::LocalLoad, ty, sp, id, {m_state}, 0, lid, 0, 0);
                }
                return m_graph.addNode(region, RvsdgOp::LocalLoad, ty, sp, id, {m_state}, 0, lid, 0, 0);
            }
            if (tk == TargetKind::Const) {
                return lowerConstTarget(region, ty, sp, id, m_sema.nodeTargets[id]);
            }
            if (tk == TargetKind::ConstParam) {
                const uint64_t v = m_sema.constParamValues[m_sema.nodeTargets[id]];
                return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, v, 0, 0, kRvsdgFlagPure);
            }
            if (!m_isKernel && tk == TargetKind::FnValue) {
                const uint32_t fidx = m_sema.nodeTargets[id];
                if (fidx < m_sema.fns.size() && !m_sema.fns[fidx].isExternC && m_sema.fns[fidx].hasBody) {
                    return m_graph.addNode(region, RvsdgOp::FnRef, ty, sp, id, {}, 0, fidx, 0, kRvsdgFlagPure);
                }
            }
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
        }
        case NodeKind::MoveExpr:
            return lowerMoveOrExpr(region, id);
        case NodeKind::UnaryExpr: {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const RvsdgNodeId operand = lowerExpr(region, m_ast.a[id]);
            if (operand == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            RvsdgOp rop = RvsdgOp::Neg;
            uint8_t fl = kRvsdgFlagPure;
            if (op == TokenKind::Minus) {
                rop = RvsdgOp::Neg;
                fl = fpFlags(ty);
            } else if (op == TokenKind::Bang) {
                rop = RvsdgOp::Not;
            } else if (op == TokenKind::Tilde) {
                rop = RvsdgOp::BitNot;
            }
            return m_graph.addNode(region, rop, ty, sp, id, {operand}, 0, 0, 0, fl);
        }
        case NodeKind::BinaryExpr: {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId lhsNode = m_ast.a[id];
            const NodeId rhsNode = m_ast.b[id];
            if ((op == TokenKind::KwAnd || op == TokenKind::KwOr) && ty == kBoolType) {
                const RvsdgNodeId lv = lowerExpr(region, lhsNode);
                if (lv == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                const RvsdgRegionId gammaReg = m_graph.addRegion(RvsdgRegionKind::Gamma, region);
                m_graph.regionPredNode[gammaReg] = lv;
                const RvsdgRegionId thenReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gammaReg);
                const RvsdgRegionId elseReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gammaReg);
                m_graph.setRegionSubregions(gammaReg, {thenReg, elseReg});

                const RvsdgNodeId savedState = m_state;
                const size_t ssaMark = m_ssaTrail.size();

                const RvsdgNodeId thenSt = m_graph.addNode(thenReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
                m_graph.setRegionArgs(thenReg, {thenSt});
                m_state = thenSt;
                RvsdgNodeId thenVal = kInvalidRvsdgNode;
                if (op == TokenKind::KwAnd) {
                    thenVal = lowerExpr(thenReg, rhsNode);
                } else {
                    thenVal =
                        m_graph.addNode(thenReg, RvsdgOp::ConstBool, kBoolType, sp, id, {}, 1ULL, 0, 0, kRvsdgFlagPure);
                }
                std::vector<RvsdgNodeId> thenRes = {m_state};
                if (thenVal != kInvalidRvsdgNode) {
                    thenRes.push_back(thenVal);
                }
                m_graph.setRegionResults(thenReg, thenRes);

                unwindLocalSsa(ssaMark);
                const RvsdgNodeId elseSt = m_graph.addNode(elseReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
                m_graph.setRegionArgs(elseReg, {elseSt});
                m_state = elseSt;
                RvsdgNodeId elseVal = kInvalidRvsdgNode;
                if (op == TokenKind::KwAnd) {
                    elseVal =
                        m_graph.addNode(elseReg, RvsdgOp::ConstBool, kBoolType, sp, id, {}, 0ULL, 0, 0, kRvsdgFlagPure);
                } else {
                    elseVal = lowerExpr(elseReg, rhsNode);
                }
                std::vector<RvsdgNodeId> elseRes = {m_state};
                if (elseVal != kInvalidRvsdgNode) {
                    elseRes.push_back(elseVal);
                }
                m_graph.setRegionResults(elseReg, elseRes);

                unwindLocalSsa(ssaMark);
                const RvsdgNodeId gammaNode =
                    m_graph.addNode(region, RvsdgOp::Gamma, kBoolType, sp, id, {lv, savedState}, 0, gammaReg, 0, 0);
                m_graph.regionOwnerNodes[gammaReg] = gammaNode;
                m_state = gammaNode;
                return gammaNode;
            }
            const RvsdgNodeId lv = lowerExpr(region, lhsNode);
            const RvsdgNodeId rv = lowerExpr(region, rhsNode);
            if (lv == kInvalidRvsdgNode || rv == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const TypeId lt = m_sema.nodeTypes[lhsNode];
            const TypeId rt = m_sema.nodeTypes[rhsNode];
            if (op == TokenKind::Star && (m_sema.types.isMatrix(lt) || m_sema.types.isMatrix(rt))) {
                if (m_sema.types.isMatrix(lt) && m_sema.types.isMatrix(rt)) {
                    return m_graph.addNode(region, RvsdgOp::MatMul, ty, sp, id, {lv, rv}, 0, 0, 0, fpFlags(ty));
                }
                if (m_sema.types.isMatrix(lt) && m_sema.types.isSimdVec(rt)) {
                    return m_graph.addNode(region, RvsdgOp::MatVecMul, ty, sp, id, {lv, rv}, 0, 0, 0, fpFlags(ty));
                }
                if (m_sema.types.isSimdVec(lt) && m_sema.types.isMatrix(rt)) {
                    return m_graph.addNode(region, RvsdgOp::VecMatMul, ty, sp, id, {lv, rv}, 0, 0, 0, fpFlags(ty));
                }
                if (m_sema.types.isMatrix(lt)) {
                    return m_graph.addNode(region, RvsdgOp::MatScale, ty, sp, id, {lv, rv}, 0, 0, 0, fpFlags(ty));
                }
                return m_graph.addNode(region, RvsdgOp::MatScale, ty, sp, id, {rv, lv}, 0, 0, 0, fpFlags(ty));
            }
            if (op == TokenKind::Star && m_sema.types.isSimdVec(lt) && !m_sema.types.isSimdVec(rt)) {
                return m_graph.addNode(region, RvsdgOp::SimdScale, ty, sp, id, {lv, rv}, 0, 0, 0, fpFlags(ty));
            }
            if (op == TokenKind::Star && !m_sema.types.isSimdVec(lt) && m_sema.types.isSimdVec(rt)) {
                return m_graph.addNode(region, RvsdgOp::SimdScale, ty, sp, id, {rv, lv}, 0, 0, 0, fpFlags(ty));
            }
            if (m_sema.types.isBoolVec(ty) && (op == TokenKind::Amp || op == TokenKind::Pipe)) {
                const RvsdgOp rop = (op == TokenKind::Amp) ? RvsdgOp::LogAnd : RvsdgOp::LogOr;
                return m_graph.addNode(region, rop, ty, sp, id, {lv, rv}, 0, 0, 0, kRvsdgFlagPure);
            }
            RvsdgOp rop = RvsdgOp::Add;
            switch (op) {
            case TokenKind::Plus:
                rop = RvsdgOp::Add;
                break;
            case TokenKind::Minus:
                rop = RvsdgOp::Sub;
                break;
            case TokenKind::Star:
                rop = RvsdgOp::Mul;
                break;
            case TokenKind::Slash:
                rop = RvsdgOp::Div;
                break;
            case TokenKind::Percent:
                rop = RvsdgOp::Rem;
                break;
            case TokenKind::PlusPercent:
                rop = RvsdgOp::WrapAdd;
                break;
            case TokenKind::MinusPercent:
                rop = RvsdgOp::WrapSub;
                break;
            case TokenKind::StarPercent:
                rop = RvsdgOp::WrapMul;
                break;
            case TokenKind::PlusPipe:
                rop = RvsdgOp::SatAdd;
                break;
            case TokenKind::MinusPipe:
                rop = RvsdgOp::SatSub;
                break;
            case TokenKind::Amp:
                rop = RvsdgOp::BitAnd;
                break;
            case TokenKind::Pipe:
                rop = RvsdgOp::BitOr;
                break;
            case TokenKind::Caret:
                rop = RvsdgOp::BitXor;
                break;
            case TokenKind::Shl:
                rop = RvsdgOp::Shl;
                break;
            case TokenKind::Shr:
                rop = RvsdgOp::Shr;
                break;
            case TokenKind::EqEq:
                rop = RvsdgOp::Eq;
                break;
            case TokenKind::BangEq:
                rop = RvsdgOp::Ne;
                break;
            case TokenKind::Lt:
                rop = RvsdgOp::Lt;
                break;
            case TokenKind::LtEq:
                rop = RvsdgOp::Le;
                break;
            case TokenKind::Gt:
                rop = RvsdgOp::Gt;
                break;
            case TokenKind::GtEq:
                rop = RvsdgOp::Ge;
                break;
            case TokenKind::KwAnd:
                rop = RvsdgOp::LogAnd;
                break;
            case TokenKind::KwOr:
                rop = RvsdgOp::LogOr;
                break;
            default:
                return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state, lv, rv});
            }
            uint8_t fl = (rop == RvsdgOp::Add || rop == RvsdgOp::Sub || rop == RvsdgOp::Mul || rop == RvsdgOp::Div)
                ? fpFlags(ty)
                : kRvsdgFlagPure;
            if (m_sema.types.isSignedInt(lt)) {
                fl |= kRvsdgFlagSigned;
            }
            return m_graph.addNode(region, rop, ty, sp, id, {lv, rv}, 0, 0, 0, fl);
        }
        case NodeKind::DotVariantExpr: {
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            if (tk == TargetKind::OptionNone) {
                return m_graph.addNode(region, RvsdgOp::EnumConstruct, ty, sp, id, {}, 0, 0U, 0, kRvsdgFlagPure);
            }
            if (tk == TargetKind::EnumVariant) {
                if (isTagOnlyEnum(ty)) {
                    return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {},
                                           static_cast<uint64_t>(m_sema.nodeTargets[id]), 0, 0, kRvsdgFlagPure);
                }
                return m_graph.addNode(region, RvsdgOp::EnumConstruct, ty, sp, id, {}, 0, m_sema.nodeTargets[id], 0,
                                       kRvsdgFlagPure);
            }
            if (!m_isKernel && tk == TargetKind::FnValue) {
                const uint32_t fidx = m_sema.nodeTargets[id];
                if (fidx < m_sema.fns.size() && !m_sema.fns[fidx].isExternC && m_sema.fns[fidx].hasBody) {
                    return m_graph.addNode(region, RvsdgOp::FnRef, ty, sp, id, {}, 0, fidx, 0, kRvsdgFlagPure);
                }
            }
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
        }
        case NodeKind::FieldExpr: {
            const NodeId base = m_ast.a[id];
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            if (tk == TargetKind::Const) {
                return lowerConstTarget(region, ty, sp, id, m_sema.nodeTargets[id]);
            }
            if (tk == TargetKind::NumericConst) {
                TypeId pt = m_sema.nodeTargets[id];
                while (m_sema.types.kindOf(pt) == TypeKind::Distinct) {
                    pt = m_sema.types.distinctInfo(pt).underlying;
                }
                const TypeKind pk = m_sema.types.kindOf(pt);
                const std::string_view cname = m_strings.view(m_ast.names[id]);
                if (cname == "BITS") {
                    uint64_t bits = 64ULL;
                    if (pk == TypeKind::I8 || pk == TypeKind::U8) {
                        bits = 8ULL;
                    } else if (pk == TypeKind::I16 || pk == TypeKind::U16) {
                        bits = 16ULL;
                    } else if (pk == TypeKind::I32 || pk == TypeKind::U32 || pk == TypeKind::F32) {
                        bits = 32ULL;
                    } else if (pk == TypeKind::I128 || pk == TypeKind::U128) {
                        bits = 128ULL;
                    }
                    return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, bits, 0, 0, kRvsdgFlagPure);
                }
                if (pk == TypeKind::F32 || pk == TypeKind::F64) {
                    uint64_t f64Bits = 0ULL;
                    bool okNum = true;
                    if (pk == TypeKind::F32) {
                        uint32_t b32 = 0U;
                        if (cname == "MIN") {
                            b32 = 0xFF7FFFFFU;
                        } else if (cname == "MAX") {
                            b32 = 0x7F7FFFFFU;
                        } else if (cname == "INFINITY") {
                            b32 = 0x7F800000U;
                        } else if (cname == "NEG_INFINITY") {
                            b32 = 0xFF800000U;
                        } else if (cname == "NAN") {
                            b32 = 0x7FC00000U;
                        } else if (cname == "EPSILON") {
                            b32 = 0x34000000U;
                        } else {
                            okNum = false;
                        }
                        if (okNum) {
                            const double dv = static_cast<double>(std::bit_cast<float>(b32));
                            f64Bits = std::bit_cast<uint64_t>(dv);
                        }
                    } else {
                        if (cname == "MIN") {
                            f64Bits = 0xFFEFFFFFFFFFFFFFULL;
                        } else if (cname == "MAX") {
                            f64Bits = 0x7FEFFFFFFFFFFFFFULL;
                        } else if (cname == "INFINITY") {
                            f64Bits = 0x7FF0000000000000ULL;
                        } else if (cname == "NEG_INFINITY") {
                            f64Bits = 0xFFF0000000000000ULL;
                        } else if (cname == "NAN") {
                            f64Bits = 0x7FF8000000000000ULL;
                        } else if (cname == "EPSILON") {
                            f64Bits = 0x3CB0000000000000ULL;
                        } else {
                            okNum = false;
                        }
                    }
                    if (okNum) {
                        return m_graph.addNode(region, RvsdgOp::ConstFloat, ty, sp, id, {}, f64Bits, 0, 0,
                                               kRvsdgFlagPure);
                    }
                } else if (pk == TypeKind::I128 || pk == TypeKind::U128) {
                    uint64_t lo = 0ULL;
                    uint64_t hi = 0ULL;
                    bool okNum = true;
                    if (cname == "MIN") {
                        if (pk == TypeKind::I128) {
                            hi = 0x8000000000000000ULL;
                        }
                    } else if (cname == "MAX") {
                        lo = 0xFFFFFFFFFFFFFFFFULL;
                        hi = (pk == TypeKind::I128) ? 0x7FFFFFFFFFFFFFFFULL : 0xFFFFFFFFFFFFFFFFULL;
                    } else {
                        okNum = false;
                    }
                    if (okNum) {
                        uint8_t fl = kRvsdgFlagPure;
                        if (pk == TypeKind::I128) {
                            fl |= kRvsdgFlagSigned;
                        }
                        return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, lo,
                                               static_cast<uint32_t>(hi & 0xFFFFFFFFULL),
                                               static_cast<uint32_t>(hi >> 32U), fl);
                    }
                } else {
                    uint64_t v = 0ULL;
                    bool okNum = true;
                    if (cname == "MIN") {
                        if (pk == TypeKind::I8) {
                            v = static_cast<uint64_t>(static_cast<int64_t>(-128));
                        } else if (pk == TypeKind::I16) {
                            v = static_cast<uint64_t>(static_cast<int64_t>(-32768));
                        } else if (pk == TypeKind::I32) {
                            v = static_cast<uint64_t>(static_cast<int64_t>(-2147483648LL));
                        } else if (pk == TypeKind::I64 || pk == TypeKind::ISize) {
                            v = 0x8000000000000000ULL;
                        } else {
                            v = 0ULL;
                        }
                    } else if (cname == "MAX") {
                        if (pk == TypeKind::I8) {
                            v = 127ULL;
                        } else if (pk == TypeKind::I16) {
                            v = 32767ULL;
                        } else if (pk == TypeKind::I32) {
                            v = 2147483647ULL;
                        } else if (pk == TypeKind::I64 || pk == TypeKind::ISize) {
                            v = 0x7FFFFFFFFFFFFFFFULL;
                        } else if (pk == TypeKind::U8) {
                            v = 255ULL;
                        } else if (pk == TypeKind::U16) {
                            v = 65535ULL;
                        } else if (pk == TypeKind::U32) {
                            v = 4294967295ULL;
                        } else {
                            v = 0xFFFFFFFFFFFFFFFFULL;
                        }
                    } else {
                        okNum = false;
                    }
                    if (okNum) {
                        uint8_t fl = kRvsdgFlagPure;
                        if (m_sema.types.isSignedInt(ty)) {
                            fl |= kRvsdgFlagSigned;
                        }
                        return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, v, 0, 0, fl);
                    }
                }
            }
            if (tk == TargetKind::IdNull) {
                return m_graph.addNode(region, RvsdgOp::ConstZero, ty, sp, id, {}, 0, 0, 0, kRvsdgFlagPure);
            }
            if (tk == TargetKind::TableColField) {
                const NodeId tblNode = m_ast.a[base];
                RvsdgNodeId tblRef = tryLowerPlaceRef(region, tblNode);
                if (tblRef == kInvalidRvsdgNode) {
                    tblRef = lowerExpr(region, tblNode);
                }
                if (tblRef != kInvalidRvsdgNode) {
                    return m_graph.addNode(region, RvsdgOp::TableCol, ty, sp, id, {m_state, tblRef}, 0,
                                           m_sema.nodeTargets[id], 0, 0);
                }
                return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            }
            if (tk == TargetKind::OptionNone) {
                return m_graph.addNode(region, RvsdgOp::EnumConstruct, ty, sp, id, {}, 0, 0U, 0, kRvsdgFlagPure);
            }
            if (tk == TargetKind::EnumVariant) {
                if (isTagOnlyEnum(ty)) {
                    return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {},
                                           static_cast<uint64_t>(m_sema.nodeTargets[id]), 0, 0, kRvsdgFlagPure);
                }
                return m_graph.addNode(region, RvsdgOp::EnumConstruct, ty, sp, id, {}, 0, m_sema.nodeTargets[id], 0,
                                       kRvsdgFlagPure);
            }
            if (!m_isKernel && tk == TargetKind::FnValue) {
                const uint32_t fidx = m_sema.nodeTargets[id];
                if (fidx < m_sema.fns.size() && !m_sema.fns[fidx].isExternC && m_sema.fns[fidx].hasBody) {
                    return m_graph.addNode(region, RvsdgOp::FnRef, ty, sp, id, {}, 0, fidx, 0, kRvsdgFlagPure);
                }
            }
            if (tk == TargetKind::SimdLane) {
                const RvsdgNodeId bv = lowerExpr(region, base);
                if (bv == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                return m_graph.addNode(region, RvsdgOp::SimdLane, ty, sp, id, {bv}, 0, m_sema.nodeTargets[id], 0,
                                       kRvsdgFlagPure);
            }
            if (tk == TargetKind::SimdSwizzle) {
                const RvsdgNodeId bv = lowerExpr(region, base);
                if (bv == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                return m_graph.addNode(region, RvsdgOp::SimdSwizzle, ty, sp, id, {bv}, 0, m_sema.nodeTargets[id], 0,
                                       kRvsdgFlagPure);
            }
            TypeId bt = m_sema.nodeTypes[base];
            if (m_sema.types.kindOf(bt) == TypeKind::Uniform) {
                bt = m_sema.types.uniformInfo(bt).inner;
            }
            if (m_sema.types.kindOf(bt) == TypeKind::Struct) {
                const RvsdgNodeId bv = lowerExpr(region, base);
                if (bv == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                const auto& si = m_sema.types.structInfo(bt);
                for (uint32_t fi = 0; fi < si.fields.size(); ++fi) {
                    if (si.fields[fi].name == m_ast.names[id]) {
                        return m_graph.addNode(region, RvsdgOp::FieldProj, ty, sp, id, {bv}, 0, fi, 0, kRvsdgFlagPure);
                    }
                }
            }
            if (m_sema.types.kindOf(bt) == TypeKind::TableRow) {
                const RvsdgNodeId bv = lowerExpr(region, base);
                if (bv == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                const TypeId tblTy = m_sema.types.tableRowTarget(bt);
                const auto& cols = m_sema.types.tableInfo(tblTy).cols;
                for (uint32_t fi = 0; fi < cols.size(); ++fi) {
                    if (cols[fi].name == m_ast.names[id]) {
                        return m_graph.addNode(region, RvsdgOp::FieldProj, ty, sp, id, {bv}, 0, fi, 0, kRvsdgFlagPure);
                    }
                }
            }
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
        }
        case NodeKind::TupleIndexExpr: {
            const RvsdgNodeId bv = lowerExpr(region, m_ast.a[id]);
            uint64_t idx = 0;
            if (bv != kInvalidRvsdgNode && parseIntLiteralU64(m_strings.view(m_ast.names[id]), idx)) {
                return m_graph.addNode(region, RvsdgOp::TupleProj, ty, sp, id, {bv}, 0, static_cast<uint32_t>(idx), 0,
                                       kRvsdgFlagPure);
            }
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
        }
        case NodeKind::TupleExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            std::vector<RvsdgNodeId> elems;
            elems.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                const RvsdgNodeId ev = lowerMoveOrExpr(region, listItem(s, i));
                if (ev == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                elems.push_back(ev);
            }
            const uint8_t fl = (!m_isKernel && m_sema.types.needsDrop(ty)) ? 0U : kRvsdgFlagPure;
            return m_graph.addNode(region, RvsdgOp::TupleConstruct, ty, sp, id, elems, 0, 0, 0, fl);
        }
        case NodeKind::ArrayExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            std::vector<RvsdgNodeId> elems;
            elems.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                const RvsdgNodeId ev = lowerMoveOrExpr(region, listItem(s, i));
                if (ev == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                elems.push_back(ev);
            }
            const uint8_t fl = (!m_isKernel && m_sema.types.needsDrop(ty)) ? 0U : kRvsdgFlagPure;
            return m_graph.addNode(region, RvsdgOp::ArrayConstruct, ty, sp, id, elems, 0, 0, 0, fl);
        }
        case NodeKind::LambdaExpr: {
            if (!m_isKernel) {
                const uint32_t lamId = m_sema.nodeTargets[id];
                if (lamId < m_sema.lambdas.size()) {
                    const TypeId fty = m_sema.lambdas[lamId].fnType;
                    if (m_sema.types.kindOf(fty) == TypeKind::FnType) {
                        const ClosureKind ck = m_sema.types.fnTypeInfo(fty).kind;
                        if (ck != ClosureKind::OwnFn && ck != ClosureKind::OwnFnMut && ck != ClosureKind::OwnFnOnce) {
                            const RvsdgNodeId ln =
                                m_graph.addNode(region, RvsdgOp::Lambda, ty, sp, id, {m_state}, 0, lamId, 0, 0);
                            m_state = ln;
                            return ln;
                        }
                    }
                }
            }
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
        }
        case NodeKind::StructLitExpr: {
            if (!m_isKernel && m_sema.nodeTargetKinds[id] == TargetKind::CapHandlerLit) {
                const uint32_t cid = m_sema.nodeTargets[id];
                if (cid < m_sema.caps.size()) {
                    const auto& methods = m_sema.caps[cid].methods;
                    const uint32_t mn = static_cast<uint32_t>(methods.size());
                    std::vector<RvsdgNodeId> mvals(mn, kInvalidRvsdgNode);
                    const uint32_t s = m_ast.a[id];
                    const uint32_t c = m_ast.b[id];
                    for (uint32_t i = 0; i < c; ++i) {
                        const NodeId fiNode = listItem(s, i);
                        const SymId fnSym = m_ast.names[fiNode];
                        const RvsdgNodeId fv = lowerExpr(region, m_ast.a[fiNode]);
                        if (fv == kInvalidRvsdgNode) {
                            return kInvalidRvsdgNode;
                        }
                        for (uint32_t mi = 0; mi < mn; ++mi) {
                            if (methods[mi].name == fnSym) {
                                mvals[mi] = fv;
                                break;
                            }
                        }
                    }
                    bool allPresent = true;
                    for (uint32_t mi = 0; mi < mn; ++mi) {
                        if (mvals[mi] == kInvalidRvsdgNode) {
                            allPresent = false;
                            break;
                        }
                    }
                    if (allPresent) {
                        std::vector<RvsdgNodeId> ins;
                        ins.reserve(1U + mn);
                        ins.push_back(m_state);
                        ins.insert(ins.end(), mvals.begin(), mvals.end());
                        const RvsdgNodeId hn =
                            m_graph.addNode(region, RvsdgOp::CapHandler, ty, sp, id, ins, 0, cid, mn, 0);
                        m_state = hn;
                        return hn;
                    }
                }
                return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            }
            if (m_sema.types.kindOf(ty) == TypeKind::TableRow) {
                const TypeId tblTy = m_sema.types.tableRowTarget(ty);
                const auto& cols = m_sema.types.tableInfo(tblTy).cols;
                const uint32_t s = m_ast.a[id];
                const uint32_t c = m_ast.b[id];
                const NodeId baseExpr = m_ast.d[id];
                std::vector<RvsdgNodeId> fieldVals(cols.size(), kInvalidRvsdgNode);
                std::vector<bool> provided(cols.size(), false);
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId fiNode = listItem(s, i);
                    const SymId fnSym = m_ast.names[fiNode];
                    const RvsdgNodeId fv = lowerMoveOrExpr(region, m_ast.a[fiNode]);
                    for (size_t k = 0; k < cols.size(); ++k) {
                        if (cols[k].name == fnSym) {
                            fieldVals[k] = fv;
                            provided[k] = true;
                            break;
                        }
                    }
                }
                RvsdgNodeId baseVal = kInvalidRvsdgNode;
                if (baseExpr != kInvalidNode) {
                    baseVal = lowerMoveOrExpr(region, baseExpr);
                    for (size_t k = 0; k < cols.size(); ++k) {
                        if (fieldVals[k] == kInvalidRvsdgNode) {
                            const uint8_t pfl = m_sema.types.needsDrop(cols[k].type) ? 0U : kRvsdgFlagPure;
                            fieldVals[k] = m_graph.addNode(region, RvsdgOp::FieldProj, cols[k].type, sp, id, {baseVal},
                                                           0, static_cast<uint32_t>(k), 0, pfl);
                        }
                    }
                } else {
                    for (size_t k = 0; k < cols.size(); ++k) {
                        if (fieldVals[k] == kInvalidRvsdgNode) {
                            fieldVals[k] = m_graph.addNode(region, RvsdgOp::ConstZero, cols[k].type, sp, id, {}, 0, 0,
                                                           0, kRvsdgFlagPure);
                        }
                    }
                }
                const uint8_t fl = (!m_isKernel && m_sema.types.needsDrop(ty)) ? 0U : kRvsdgFlagPure;
                const RvsdgNodeId res =
                    m_graph.addNode(region, RvsdgOp::StructConstruct, ty, sp, id, fieldVals, 0, 0, 0, fl);
                if (baseVal != kInvalidRvsdgNode && !m_isKernel && m_sema.types.needsDrop(ty)) {
                    for (size_t k = 0; k < cols.size(); ++k) {
                        if (provided[k] && m_sema.types.needsDrop(cols[k].type)) {
                            const RvsdgNodeId oldFv = m_graph.addNode(region, RvsdgOp::FieldProj, cols[k].type, sp, id,
                                                                      {baseVal}, 0, static_cast<uint32_t>(k), 0, 0U);
                            m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, sp, id, {m_state, oldFv},
                                                      0, 0U, 0U, 0U);
                        }
                    }
                    m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, sp, id, {m_state, baseVal}, 0, 1U,
                                              0U, 0U);
                }
                return res;
            }
            if (m_sema.types.kindOf(ty) != TypeKind::Struct) {
                return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            }
            const auto& si = m_sema.types.structInfo(ty);
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            const NodeId baseExpr = m_ast.d[id];
            const bool hasZeroed = (m_ast.flags[id] & kFlagZeroed) != 0;
            if (si.isUnion) {
                uint32_t initIdx = 0U;
                RvsdgNodeId initVal = kInvalidRvsdgNode;
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId fiNode = listItem(s, i);
                    const SymId fnSym = m_ast.names[fiNode];
                    const RvsdgNodeId fv = lowerMoveOrExpr(region, m_ast.a[fiNode]);
                    for (size_t k = 0; k < si.fields.size(); ++k) {
                        if (si.fields[k].name == fnSym) {
                            initIdx = static_cast<uint32_t>(k);
                            initVal = fv;
                            break;
                        }
                    }
                }
                const uint8_t fl = (!m_isKernel && m_sema.types.needsDrop(ty)) ? 0U : kRvsdgFlagPure;
                if (initVal != kInvalidRvsdgNode) {
                    return m_graph.addNode(region, RvsdgOp::StructConstruct, ty, sp, id, {initVal}, 0, initIdx, 1U, fl);
                }
                return m_graph.addNode(region, RvsdgOp::StructConstruct, ty, sp, id, {}, 0, 0U, 0U, fl);
            }
            std::vector<RvsdgNodeId> fieldVals(si.fields.size(), kInvalidRvsdgNode);
            std::vector<bool> provided(si.fields.size(), false);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fiNode = listItem(s, i);
                const SymId fnSym = m_ast.names[fiNode];
                const RvsdgNodeId fv = lowerMoveOrExpr(region, m_ast.a[fiNode]);
                for (size_t k = 0; k < si.fields.size(); ++k) {
                    if (si.fields[k].name == fnSym) {
                        fieldVals[k] = fv;
                        provided[k] = true;
                        break;
                    }
                }
            }
            RvsdgNodeId baseVal = kInvalidRvsdgNode;
            if (baseExpr != kInvalidNode) {
                baseVal = lowerMoveOrExpr(region, baseExpr);
                for (size_t k = 0; k < si.fields.size(); ++k) {
                    if (fieldVals[k] == kInvalidRvsdgNode) {
                        const uint8_t pfl = m_sema.types.needsDrop(si.fields[k].type) ? 0U : kRvsdgFlagPure;
                        fieldVals[k] = m_graph.addNode(region, RvsdgOp::FieldProj, si.fields[k].type, sp, id, {baseVal},
                                                       0, static_cast<uint32_t>(k), 0, pfl);
                    }
                }
            } else {
                for (size_t k = 0; k < si.fields.size(); ++k) {
                    if (fieldVals[k] == kInvalidRvsdgNode) {
                        if (!hasZeroed && si.fields[k].defaultExpr != kInvalidNode) {
                            fieldVals[k] = lowerMoveOrExpr(region, si.fields[k].defaultExpr);
                        } else {
                            fieldVals[k] = m_graph.addNode(region, RvsdgOp::ConstZero, si.fields[k].type, sp, id, {}, 0,
                                                           0, 0, kRvsdgFlagPure);
                        }
                    }
                }
            }
            const uint8_t fl = (!m_isKernel && m_sema.types.needsDrop(ty)) ? 0U : kRvsdgFlagPure;
            const RvsdgNodeId res =
                m_graph.addNode(region, RvsdgOp::StructConstruct, ty, sp, id, fieldVals, 0, 0, 0, fl);
            if (baseVal != kInvalidRvsdgNode && !m_isKernel && m_sema.types.needsDrop(ty)) {
                for (size_t k = 0; k < si.fields.size(); ++k) {
                    if (provided[k] && m_sema.types.needsDrop(si.fields[k].type)) {
                        const RvsdgNodeId oldFv = m_graph.addNode(region, RvsdgOp::FieldProj, si.fields[k].type, sp, id,
                                                                  {baseVal}, 0, static_cast<uint32_t>(k), 0, 0U);
                        m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, sp, id, {m_state, oldFv}, 0,
                                                  0U, 0U, 0U);
                    }
                }
                m_state =
                    m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, sp, id, {m_state, baseVal}, 0, 1U, 0U, 0U);
            }
            return res;
        }
        case NodeKind::IndexExpr: {
            RvsdgNodeId baseVal = tryLowerWorkgroupRef(region, m_ast.a[id]);
            if (baseVal == kInvalidRvsdgNode) {
                baseVal = lowerExpr(region, m_ast.a[id]);
            }
            const RvsdgNodeId idxVal = lowerExpr(region, m_ast.b[id]);
            if (baseVal == kInvalidRvsdgNode || idxVal == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            if (m_graph.nodeOps[baseVal] == RvsdgOp::TableCol) {
                m_graph.nodeAux2[baseVal] = 1U;
            }
            return m_graph.addNode(region, RvsdgOp::IndexLoad, ty, sp, id, {m_state, baseVal, idxVal}, 0, 0, 0, 0);
        }
        case NodeKind::TrustExpr:
            return lowerExpr(region, m_ast.a[id]);
        case NodeKind::Block: {
            const bool wantVal = (ty != kUnitType && ty != kNeverType);
            if (!m_isKernel && blockNeedsScope(id)) {
                const RvsdgRegionId sReg = m_graph.addRegion(RvsdgRegionKind::Scope, region);
                const RvsdgNodeId sSt = m_graph.addNode(sReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
                m_graph.setRegionArgs(sReg, {sSt});
                const RvsdgNodeId savedState = m_state;
                const size_t ssaMark = m_ssaTrail.size();
                m_state = sSt;
                const RvsdgNodeId sVal = lowerBlock(sReg, id, wantVal);
                std::vector<RvsdgNodeId> sRes = {m_state};
                if (wantVal && sVal != kInvalidRvsdgNode) {
                    sRes.push_back(sVal);
                }
                m_graph.setRegionResults(sReg, sRes);
                unwindLocalSsa(ssaMark);
                const RvsdgNodeId sNode =
                    m_graph.addNode(region, RvsdgOp::Scope, ty, sp, id, {savedState}, 0, sReg, 0, 0);
                m_graph.regionOwnerNodes[sReg] = sNode;
                m_state = sNode;
                if (m_graph.regionTerminates[sReg] != 0) {
                    m_graph.regionTerminates[region] = 1;
                }
                return sNode;
            }
            return lowerBlock(region, id, wantVal);
        }
        case NodeKind::IfExpr: {
            const RvsdgNodeId condVal = lowerExpr(region, m_ast.a[id]);
            if (condVal == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const RvsdgRegionId gammaReg = m_graph.addRegion(RvsdgRegionKind::Gamma, region);
            m_graph.regionPredNode[gammaReg] = condVal;
            const RvsdgRegionId thenReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gammaReg);
            const RvsdgRegionId elseReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gammaReg);
            m_graph.setRegionSubregions(gammaReg, {thenReg, elseReg});

            const RvsdgNodeId savedState = m_state;
            const size_t ssaMark = m_ssaTrail.size();
            const bool wantVal = (ty != kUnitType && ty != kNeverType);

            const RvsdgNodeId thenSt = m_graph.addNode(thenReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
            m_graph.setRegionArgs(thenReg, {thenSt});
            m_state = thenSt;
            const RvsdgNodeId thenVal = lowerValueExpr(thenReg, m_ast.b[id], wantVal);
            std::vector<RvsdgNodeId> thenRes = {m_state};
            if (wantVal && thenVal != kInvalidRvsdgNode) {
                thenRes.push_back(thenVal);
            }
            m_graph.setRegionResults(thenReg, thenRes);

            unwindLocalSsa(ssaMark);
            const RvsdgNodeId elseSt = m_graph.addNode(elseReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
            m_graph.setRegionArgs(elseReg, {elseSt});
            m_state = elseSt;
            RvsdgNodeId elseVal = kInvalidRvsdgNode;
            if (m_ast.c[id] != kInvalidNode) {
                elseVal = lowerValueExpr(elseReg, m_ast.c[id], wantVal);
            }
            std::vector<RvsdgNodeId> elseRes = {m_state};
            if (wantVal && elseVal != kInvalidRvsdgNode) {
                elseRes.push_back(elseVal);
            }
            m_graph.setRegionResults(elseReg, elseRes);

            unwindLocalSsa(ssaMark);
            const RvsdgNodeId gammaNode =
                m_graph.addNode(region, RvsdgOp::Gamma, ty, sp, id, {condVal, savedState}, 0, gammaReg, 0, 0);
            m_graph.regionOwnerNodes[gammaReg] = gammaNode;
            m_state = gammaNode;
            if (m_graph.regionTerminates[thenReg] != 0 && m_graph.regionTerminates[elseReg] != 0) {
                m_graph.regionTerminates[region] = 1;
            }
            return gammaNode;
        }
        case NodeKind::CoalesceExpr: {
            const NodeId lhsNode = m_ast.a[id];
            const NodeId rhsNode = m_ast.b[id];
            const TypeId lhsTy = m_sema.nodeTypes[lhsNode];
            const RvsdgNodeId lhsVal = lowerMoveOrExpr(region, lhsNode);
            if (lhsVal == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const RvsdgNodeId tag =
                m_graph.addNode(region, RvsdgOp::EnumTag, kU32Type, sp, id, {lhsVal}, 0, 0, 0, kRvsdgFlagPure);
            const RvsdgNodeId zero =
                m_graph.addNode(region, RvsdgOp::ConstInt, kU32Type, sp, id, {}, 0ULL, 0, 0, kRvsdgFlagPure);
            const RvsdgNodeId condVal =
                m_graph.addNode(region, RvsdgOp::Ne, kBoolType, sp, id, {tag, zero}, 0, 0, 0, kRvsdgFlagPure);

            const RvsdgRegionId gammaReg = m_graph.addRegion(RvsdgRegionKind::Gamma, region);
            m_graph.regionPredNode[gammaReg] = condVal;
            const RvsdgRegionId thenReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gammaReg);
            const RvsdgRegionId elseReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gammaReg);
            m_graph.setRegionSubregions(gammaReg, {thenReg, elseReg});

            const RvsdgNodeId savedState = m_state;
            const size_t ssaMark = m_ssaTrail.size();
            const bool wantVal = (ty != kUnitType && ty != kNeverType);
            const bool lhsDrop = !m_isKernel && m_sema.types.needsDrop(lhsTy);

            const RvsdgNodeId thenSt = m_graph.addNode(thenReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
            m_graph.setRegionArgs(thenReg, {thenSt});
            m_state = thenSt;
            std::vector<RvsdgNodeId> thenRes = {m_state};
            if (wantVal) {
                const uint8_t pfl =
                    lhsDrop ? static_cast<uint8_t>(kRvsdgFlagPure | kRvsdgFlagDestructure) : kRvsdgFlagPure;
                const RvsdgNodeId pv =
                    m_graph.addNode(thenReg, RvsdgOp::EnumPayload, ty, sp, id, {lhsVal}, 0, 1U, 0, pfl);
                if (lhsDrop) {
                    m_state =
                        m_graph.addNode(thenReg, RvsdgOp::DropValue, kUnitType, sp, id, {m_state, lhsVal}, 0, 1U, 0, 0);
                }
                thenRes[0] = m_state;
                thenRes.push_back(pv);
            } else if (lhsDrop) {
                m_state =
                    m_graph.addNode(thenReg, RvsdgOp::DropValue, kUnitType, sp, id, {m_state, lhsVal}, 0, 1U, 0, 0);
                thenRes[0] = m_state;
            }
            m_graph.setRegionResults(thenReg, thenRes);

            unwindLocalSsa(ssaMark);
            const RvsdgNodeId elseSt = m_graph.addNode(elseReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
            m_graph.setRegionArgs(elseReg, {elseSt});
            m_state = elseSt;
            if (lhsDrop) {
                m_state =
                    m_graph.addNode(elseReg, RvsdgOp::DropValue, kUnitType, sp, id, {m_state, lhsVal}, 0, 1U, 0, 0);
            }
            const RvsdgNodeId elseVal = lowerValueExpr(elseReg, rhsNode, wantVal);
            std::vector<RvsdgNodeId> elseRes = {m_state};
            if (wantVal && elseVal != kInvalidRvsdgNode) {
                elseRes.push_back(elseVal);
            }
            m_graph.setRegionResults(elseReg, elseRes);

            unwindLocalSsa(ssaMark);
            const RvsdgNodeId gammaNode =
                m_graph.addNode(region, RvsdgOp::Gamma, ty, sp, id, {condVal, savedState}, 0, gammaReg, 0, 0);
            m_graph.regionOwnerNodes[gammaReg] = gammaNode;
            m_state = gammaNode;
            if (m_graph.regionTerminates[thenReg] != 0 && m_graph.regionTerminates[elseReg] != 0) {
                m_graph.regionTerminates[region] = 1;
            }
            return gammaNode;
        }
        case NodeKind::LoopExpr: {
            const RvsdgRegionId thetaReg = m_graph.addRegion(RvsdgRegionKind::Theta, region);
            const RvsdgNodeId loopState = m_graph.addNode(thetaReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
            m_graph.setRegionArgs(thetaReg, {loopState});
            const RvsdgNodeId savedState = m_state;
            const size_t ssaMark = m_ssaTrail.size();
            m_state = loopState;
            (void)lowerBlock(thetaReg, m_ast.a[id], false);
            m_graph.setRegionResults(thetaReg, {m_state});
            unwindLocalSsa(ssaMark);
            const RvsdgNodeId thetaNode =
                m_graph.addNode(region, RvsdgOp::Theta, ty, sp, id, {savedState}, 0, thetaReg, 0, 0);
            m_graph.regionOwnerNodes[thetaReg] = thetaNode;
            m_state = thetaNode;
            return thetaNode;
        }
        case NodeKind::FailExpr: {
            const RvsdgNodeId ev = lowerMoveOrExpr(region, m_ast.a[id]);
            if (ev == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const RvsdgNodeId fnNode = m_graph.addNode(region, RvsdgOp::Fail, ty, sp, id, {m_state, ev}, 0, 0, 0, 0);
            m_state = fnNode;
            m_graph.regionTerminates[region] = 1U;
            return fnNode;
        }
        case NodeKind::TryExpr: {
            const NodeId inner = m_ast.a[id];
            TypeId errTy = m_sema.nodeTargets[id];
            if (errTy == kErrorType) {
                const auto it = m_sema.fallibleErrTypes.find(inner);
                if (it != m_sema.fallibleErrTypes.end()) {
                    errTy = it->second;
                }
            }
            const RvsdgNodeId iv = lowerExpr(region, inner);
            if (iv == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            if (errTy == kErrorType) {
                return iv;
            }
            const RvsdgNodeId tn = m_graph.addNode(region, RvsdgOp::Try, ty, sp, id, {m_state, iv}, 0, errTy, 0, 0);
            m_state = tn;
            if (ty == kNeverType) {
                m_graph.regionTerminates[region] = 1;
            }
            return tn;
        }
        case NodeKind::CatchExpr: {
            const uint32_t catchIdx = m_sema.nodeTargets[id];
            if (catchIdx >= m_sema.catches.size()) {
                return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            }
            const auto& ci = m_sema.catches[catchIdx];
            const RvsdgNodeId lhsVal = lowerExpr(region, m_ast.a[id]);
            if (lhsVal == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const RvsdgNodeId savedState = m_state;
            const RvsdgRegionId catchReg = m_graph.addRegion(RvsdgRegionKind::Catch, region);
            const size_t ssaMark = m_ssaTrail.size();
            const RvsdgNodeId cSt = m_graph.addNode(catchReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
            m_graph.setRegionArgs(catchReg, {cSt});
            m_state = cSt;
            if (ci.errLocalId != 0U) {
                if (!m_isKernel && m_sema.types.needsDrop(ci.errType)) {
                    markMutLocal(ci.errLocalId);
                }
                (void)ensureLocalAlloc(ci.errLocalId, ci.errType, sp, id);
            }
            if (ci.traceLocalId != 0U && ci.traceLocalId < m_sema.locals.size()) {
                (void)ensureLocalAlloc(ci.traceLocalId, m_sema.locals[ci.traceLocalId].type, sp, id);
            }
            const NodeId handler = m_ast.b[id];
            const bool wantVal = (ty != kUnitType && ty != kNeverType);
            RvsdgNodeId hVal = kInvalidRvsdgNode;
            if (handler != kInvalidNode) {
                hVal = lowerValueExpr(catchReg, handler, wantVal);
            }
            std::vector<RvsdgNodeId> cRes = {m_state};
            if (wantVal && hVal != kInvalidRvsdgNode) {
                cRes.push_back(hVal);
            }
            m_graph.setRegionResults(catchReg, cRes);
            unwindLocalSsa(ssaMark);
            const RvsdgNodeId catchNode =
                m_graph.addNode(region, RvsdgOp::Catch, ty, sp, id, {savedState, lhsVal},
                                static_cast<uint64_t>(ci.errType), catchReg, ci.errLocalId, 0);
            m_graph.regionOwnerNodes[catchReg] = catchNode;
            m_state = catchNode;
            if (ty == kNeverType) {
                m_graph.regionTerminates[region] = 1;
            }
            return catchNode;
        }
        case NodeKind::MatchExpr:
            return lowerMatchExpr(region, id);
        case NodeKind::CallExpr:
            return lowerCallExpr(region, id);
        default:
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
        }
    }

    void lowerAssignToLhs(RvsdgRegionId region, NodeId lhs, NodeId rhsAst, RvsdgNodeId rhsValPre, Span sp, NodeId st)
    {
        std::vector<uint32_t> fieldPathRev;
        NodeId cur = lhs;
        bool pathValid = true;
        while (cur != kInvalidNode
               && (m_ast.kinds[cur] == NodeKind::FieldExpr || m_ast.kinds[cur] == NodeKind::TupleIndexExpr)) {
            const NodeId base = m_ast.a[cur];
            const TypeId bt = m_sema.nodeTypes[base];
            if (m_ast.kinds[cur] == NodeKind::FieldExpr && m_sema.nodeTargetKinds[cur] == TargetKind::SimdLane) {
                fieldPathRev.push_back(m_sema.nodeTargets[cur]);
            } else if (m_ast.kinds[cur] == NodeKind::FieldExpr && m_sema.types.kindOf(bt) == TypeKind::Struct) {
                const auto& si = m_sema.types.structInfo(bt);
                uint32_t fIdx = std::numeric_limits<uint32_t>::max();
                for (uint32_t fi = 0; fi < si.fields.size(); ++fi) {
                    if (si.fields[fi].name == m_ast.names[cur]) {
                        fIdx = fi;
                        break;
                    }
                }
                if (fIdx == std::numeric_limits<uint32_t>::max()) {
                    pathValid = false;
                    break;
                }
                fieldPathRev.push_back(fIdx);
            } else if (m_ast.kinds[cur] == NodeKind::TupleIndexExpr) {
                uint64_t idx = 0;
                if (!parseIntLiteralU64(m_strings.view(m_ast.names[cur]), idx)) {
                    pathValid = false;
                    break;
                }
                fieldPathRev.push_back(static_cast<uint32_t>(idx));
            } else {
                pathValid = false;
                break;
            }
            cur = base;
        }
        std::reverse(fieldPathRev.begin(), fieldPathRev.end());

        if (pathValid && cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::IndexExpr) {
            const NodeId baseNode = m_ast.a[cur];
            const NodeId idxNode = m_ast.b[cur];
            RvsdgNodeId baseVal = tryLowerWorkgroupRef(region, baseNode);
            if (baseVal == kInvalidRvsdgNode) {
                baseVal = lowerExpr(region, baseNode);
            }
            const RvsdgNodeId idxVal = lowerExpr(region, idxNode);
            const RvsdgNodeId rhsVal = (rhsValPre != kInvalidRvsdgNode) ? rhsValPre : lowerMoveOrExpr(region, rhsAst);
            if (baseVal != kInvalidRvsdgNode && idxVal != kInvalidRvsdgNode && rhsVal != kInvalidRvsdgNode) {
                if (m_graph.nodeOps[baseVal] == RvsdgOp::TableCol) {
                    m_graph.nodeAux2[baseVal] = 1U;
                }
                uint32_t fpStart = 0;
                const auto fpCount = static_cast<uint32_t>(fieldPathRev.size());
                if (fpCount > 0) {
                    fpStart = m_graph.addFieldPath(fieldPathRev);
                }
                m_state = m_graph.addNode(region, RvsdgOp::IndexStore, m_sema.nodeTypes[lhs], sp, cur,
                                          {m_state, baseVal, idxVal, rhsVal}, 0, fpStart, fpCount, 0);
            }
            return;
        }

        if (pathValid && cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::IdentExpr
            && m_sema.nodeTargetKinds[cur] == TargetKind::Local) {
            const uint32_t lid = m_sema.nodeTargets[cur];
            const RvsdgNodeId rhsVal = (rhsValPre != kInvalidRvsdgNode) ? rhsValPre : lowerMoveOrExpr(region, rhsAst);
            if (rhsVal != kInvalidRvsdgNode) {
                (void)ensureLocalAlloc(lid, m_sema.locals[lid].type, m_ast.spans[cur], cur);
                uint32_t fpStart = 0;
                const auto fpCount = static_cast<uint32_t>(fieldPathRev.size());
                if (fpCount > 0) {
                    fpStart = m_graph.addFieldPath(fieldPathRev);
                }
                m_state = m_graph.addNode(region, RvsdgOp::LocalStore, m_sema.nodeTypes[lhs], sp, st, {m_state, rhsVal},
                                          static_cast<uint64_t>(fpStart), lid, fpCount, 0);
            }
            return;
        }

        if (rhsValPre == kInvalidRvsdgNode) {
            (void)lowerExpr(region, lhs);
            (void)lowerExpr(region, rhsAst);
        }
        m_state = m_graph.addNode(region, RvsdgOp::OpaqueStmt, kUnitType, sp, st, {m_state});
    }

    RvsdgNodeId lowerConstTarget(RvsdgRegionId region, TypeId ty, Span sp, NodeId id, uint32_t cid)
    {
        if (cid >= m_sema.consts.size()) {
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
        }
        const auto& ci = m_sema.consts[cid];
        if (ci.isSpecConst) {
            return m_graph.addNode(region, RvsdgOp::SpecConst, ty, sp, id, {}, 0, cid, 0, kRvsdgFlagPure);
        }
        if (ci.foldedValue.kind == ConstValue::Kind::Bool) {
            return m_graph.addNode(region, RvsdgOp::ConstBool, kBoolType, sp, id, {},
                                   ci.foldedValue.boolVal ? 1ULL : 0ULL, 0, 0, kRvsdgFlagPure);
        }
        if (ci.foldedValue.kind == ConstValue::Kind::Signed) {
            return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {},
                                   static_cast<uint64_t>(ci.foldedValue.signedVal), 0, 0,
                                   static_cast<uint8_t>(kRvsdgFlagPure | kRvsdgFlagSigned));
        }
        if (ci.foldedValue.kind == ConstValue::Kind::Unsigned) {
            return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, ci.foldedValue.unsignedVal, 0, 0,
                                   kRvsdgFlagPure);
        }
        if (ci.foldedValue.kind == ConstValue::Kind::Float) {
            return m_graph.addNode(region, RvsdgOp::ConstFloat, ty, sp, id, {},
                                   std::bit_cast<uint64_t>(ci.foldedValue.floatVal), 0, 0, kRvsdgFlagPure);
        }
        if (ci.foldedValue.kind == ConstValue::Kind::Str) {
            return m_graph.addNode(region, RvsdgOp::ConstStr, ty, sp, id, {}, 0, cid, 1U, kRvsdgFlagPure);
        }
        if (ci.foldedValue.kind == ConstValue::Kind::Embed) {
            return m_graph.addNode(region, RvsdgOp::ConstEmbed, ty, sp, id, {}, 0, cid, 1U, kRvsdgFlagPure);
        }
        if (ci.foldedValue.kind == ConstValue::Kind::Array || ci.foldedValue.kind == ConstValue::Kind::Struct
            || ci.foldedValue.kind == ConstValue::Kind::CapHandler) {
            return m_graph.addNode(region, RvsdgOp::ConstAddr, ty, sp, id, {}, 0, cid, 0, kRvsdgFlagPure);
        }
        if (ci.declNode != kInvalidNode && ci.declNode < m_ast.b.size()) {
            const NodeId initExpr = m_ast.b[ci.declNode];
            if (initExpr != kInvalidNode) {
                return lowerExpr(region, initExpr);
            }
        }
        return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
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

    bool isSwitchScrutineeType(TypeId ty) const
    {
        while (m_sema.types.kindOf(ty) == TypeKind::Distinct) {
            ty = m_sema.types.distinctInfo(ty).underlying;
        }
        return ty == kI32Type || ty == kU32Type || isTagOnlyEnum(ty);
    }

    bool extractSwitchPattern(NodeId pat, std::vector<uint32_t>& outLits, bool& outIsWild) const
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return false;
        }
        const NodeKind pk = m_ast.kinds[pat];
        if (pk == NodeKind::PatternWild) {
            outIsWild = true;
            return true;
        }
        if (pk == NodeKind::PatternPath) {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (tk == TargetKind::Local) {
                outIsWild = true;
                return true;
            }
            if (tk == TargetKind::EnumVariant) {
                outLits.push_back(m_sema.nodeTargets[pat]);
                return true;
            }
            return false;
        }
        if (pk == NodeKind::PatternDotVariant) {
            if (m_sema.nodeTargetKinds[pat] == TargetKind::EnumVariant) {
                outLits.push_back(m_sema.nodeTargets[pat]);
                return true;
            }
            return false;
        }
        if (pk == NodeKind::PatternLit) {
            const auto tk = static_cast<TokenKind>(m_ast.c[pat]);
            if (tk != TokenKind::IntLit) {
                return false;
            }
            uint64_t mag = 0;
            if (!parseIntLiteralU64(m_strings.view(m_ast.names[pat]), mag)) {
                return false;
            }
            const bool isNeg = (m_ast.flags[pat] & kFlagNeg) != 0;
            const uint32_t val = isNeg ? static_cast<uint32_t>(0ULL - mag) : static_cast<uint32_t>(mag);
            outLits.push_back(val);
            return true;
        }
        if (pk == NodeKind::PatternOr) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                if (!extractSwitchPattern(listItem(s, i), outLits, outIsWild)) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    // Returns {ok, condNode}: condNode == kInvalidRvsdgNode when ok==true means unconditional match.
    std::pair<bool, RvsdgNodeId> buildPatternCond(RvsdgRegionId region, NodeId pat, RvsdgNodeId scrutVal,
                                                  TypeId scrutTy)
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return {false, kInvalidRvsdgNode};
        }
        const Span sp = m_ast.spans[pat];
        const NodeKind pk = m_ast.kinds[pat];
        if (pk == NodeKind::PatternWild) {
            return {true, kInvalidRvsdgNode};
        }
        if (pk == NodeKind::PatternPath || pk == NodeKind::PatternDotVariant) {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (pk == NodeKind::PatternPath && tk == TargetKind::Local) {
                return {true, kInvalidRvsdgNode};
            }
            if (tk == TargetKind::OptionNone) {
                const RvsdgNodeId tag =
                    m_graph.addNode(region, RvsdgOp::EnumTag, kU32Type, sp, pat, {scrutVal}, 0, 0, 0, kRvsdgFlagPure);
                const RvsdgNodeId zero =
                    m_graph.addNode(region, RvsdgOp::ConstInt, kU32Type, sp, pat, {}, 0ULL, 0, 0, kRvsdgFlagPure);
                return {true,
                        m_graph.addNode(region, RvsdgOp::Eq, kBoolType, sp, pat, {tag, zero}, 0, 0, 0, kRvsdgFlagPure)};
            }
            if (tk == TargetKind::OptionSome && m_ast.b[pat] == 1U) {
                TypeId st = scrutTy;
                while (m_sema.types.kindOf(st) == TypeKind::Distinct) {
                    st = m_sema.types.distinctInfo(st).underlying;
                }
                if (m_sema.types.kindOf(st) != TypeKind::Option) {
                    return {false, kInvalidRvsdgNode};
                }
                const RvsdgNodeId tag =
                    m_graph.addNode(region, RvsdgOp::EnumTag, kU32Type, sp, pat, {scrutVal}, 0, 0, 0, kRvsdgFlagPure);
                const RvsdgNodeId one =
                    m_graph.addNode(region, RvsdgOp::ConstInt, kU32Type, sp, pat, {}, 1ULL, 0, 0, kRvsdgFlagPure);
                RvsdgNodeId cond =
                    m_graph.addNode(region, RvsdgOp::Eq, kBoolType, sp, pat, {tag, one}, 0, 0, 0, kRvsdgFlagPure);
                const TypeId innerTy = m_sema.types.optionInfo(st).inner;
                const NodeId subPat = listItem(m_ast.a[pat], 0U);
                const RvsdgNodeId pval = m_graph.addNode(region, RvsdgOp::EnumPayload, innerTy, sp, subPat, {scrutVal},
                                                         0, 1U, 0U, kRvsdgFlagPure);
                const auto [subOk, subCond] = buildPatternCond(region, subPat, pval, innerTy);
                if (!subOk) {
                    return {false, kInvalidRvsdgNode};
                }
                if (subCond != kInvalidRvsdgNode) {
                    cond = m_graph.addNode(region, RvsdgOp::LogAnd, kBoolType, sp, pat, {cond, subCond}, 0, 0, 0,
                                           kRvsdgFlagPure);
                }
                return {true, cond};
            }
            if (tk == TargetKind::ErrorUnionVariant) {
                TypeId st = scrutTy;
                while (m_sema.types.kindOf(st) == TypeKind::Distinct) {
                    st = m_sema.types.distinctInfo(st).underlying;
                }
                if (m_sema.types.kindOf(st) != TypeKind::ErrorUnion) {
                    return {false, kInvalidRvsdgNode};
                }
                const uint32_t vidx = m_sema.nodeTargets[pat];
                const auto& eui = m_sema.types.errorUnionInfo(st);
                if (vidx >= eui.variants.size()) {
                    return {false, kInvalidRvsdgNode};
                }
                const RvsdgNodeId tag =
                    m_graph.addNode(region, RvsdgOp::EnumTag, kU32Type, sp, pat, {scrutVal}, 0, 0, 0, kRvsdgFlagPure);
                const RvsdgNodeId vc = m_graph.addNode(region, RvsdgOp::ConstInt, kU32Type, sp, pat, {},
                                                       static_cast<uint64_t>(vidx), 0, 0, kRvsdgFlagPure);
                RvsdgNodeId cond =
                    m_graph.addNode(region, RvsdgOp::Eq, kBoolType, sp, pat, {tag, vc}, 0, 0, 0, kRvsdgFlagPure);
                if (m_ast.b[pat] == 1U) {
                    const TypeId varTy = eui.variants[vidx];
                    const NodeId subPat = listItem(m_ast.a[pat], 0U);
                    const RvsdgNodeId pval = m_graph.addNode(region, RvsdgOp::EnumPayload, varTy, sp, subPat,
                                                             {scrutVal}, 0, vidx, 0U, kRvsdgFlagPure);
                    const auto [subOk, subCond] = buildPatternCond(region, subPat, pval, varTy);
                    if (!subOk) {
                        return {false, kInvalidRvsdgNode};
                    }
                    if (subCond != kInvalidRvsdgNode) {
                        cond = m_graph.addNode(region, RvsdgOp::LogAnd, kBoolType, sp, pat, {cond, subCond}, 0, 0, 0,
                                               kRvsdgFlagPure);
                    }
                }
                return {true, cond};
            }
            if (tk == TargetKind::EnumVariant) {
                if (isTagOnlyEnum(scrutTy)) {
                    const RvsdgNodeId cNode =
                        m_graph.addNode(region, RvsdgOp::ConstInt, scrutTy, sp, pat, {},
                                        static_cast<uint64_t>(m_sema.nodeTargets[pat]), 0, 0, kRvsdgFlagPure);
                    return {true,
                            m_graph.addNode(region, RvsdgOp::Eq, kBoolType, sp, pat, {scrutVal, cNode}, 0, 0, 0,
                                            kRvsdgFlagPure)};
                }
                TypeId st = scrutTy;
                while (m_sema.types.kindOf(st) == TypeKind::Distinct) {
                    st = m_sema.types.distinctInfo(st).underlying;
                }
                if (m_sema.types.kindOf(st) != TypeKind::Enum) {
                    return {false, kInvalidRvsdgNode};
                }
                const uint32_t vidx = m_sema.nodeTargets[pat];
                const auto& ei = m_sema.types.enumInfo(st);
                if (vidx >= ei.variants.size()) {
                    return {false, kInvalidRvsdgNode};
                }
                const RvsdgNodeId tag =
                    m_graph.addNode(region, RvsdgOp::EnumTag, kU32Type, sp, pat, {scrutVal}, 0, 0, 0, kRvsdgFlagPure);
                const RvsdgNodeId vc = m_graph.addNode(region, RvsdgOp::ConstInt, kU32Type, sp, pat, {},
                                                       static_cast<uint64_t>(vidx), 0, 0, kRvsdgFlagPure);
                RvsdgNodeId cond =
                    m_graph.addNode(region, RvsdgOp::Eq, kBoolType, sp, pat, {tag, vc}, 0, 0, 0, kRvsdgFlagPure);
                const auto& pays = ei.variants[vidx].payloads;
                const uint32_t ps = m_ast.a[pat];
                const uint32_t pc = m_ast.b[pat];
                for (uint32_t i = 0; i < pc && i < pays.size(); ++i) {
                    const NodeId subPat = listItem(ps, i);
                    const RvsdgNodeId pval = m_graph.addNode(region, RvsdgOp::EnumPayload, pays[i], sp, subPat,
                                                             {scrutVal}, 0, vidx, i, kRvsdgFlagPure);
                    const auto [subOk, subCond] = buildPatternCond(region, subPat, pval, pays[i]);
                    if (!subOk) {
                        return {false, kInvalidRvsdgNode};
                    }
                    if (subCond != kInvalidRvsdgNode) {
                        cond = m_graph.addNode(region, RvsdgOp::LogAnd, kBoolType, sp, pat, {cond, subCond}, 0, 0, 0,
                                               kRvsdgFlagPure);
                    }
                }
                return {true, cond};
            }
            return {false, kInvalidRvsdgNode};
        }
        if (pk == NodeKind::PatternLit) {
            const auto tk = static_cast<TokenKind>(m_ast.c[pat]);
            const bool isNeg = (m_ast.flags[pat] & kFlagNeg) != 0;
            if (tk == TokenKind::KwTrue) {
                return {true, scrutVal};
            }
            if (tk == TokenKind::KwFalse) {
                return {true,
                        m_graph.addNode(region, RvsdgOp::Not, kBoolType, sp, pat, {scrutVal}, 0, 0, 0, kRvsdgFlagPure)};
            }
            if (tk == TokenKind::IntLit) {
                uint64_t mag = 0;
                if (!parseIntLiteralU64(m_strings.view(m_ast.names[pat]), mag)) {
                    return {false, kInvalidRvsdgNode};
                }
                const uint64_t val = isNeg ? (0ULL - mag) : mag;
                uint8_t fl = kRvsdgFlagPure;
                if (m_sema.types.isSignedInt(scrutTy)) {
                    fl |= kRvsdgFlagSigned;
                }
                const RvsdgNodeId cNode =
                    m_graph.addNode(region, RvsdgOp::ConstInt, scrutTy, sp, pat, {}, val, 0, 0, fl);
                return {true, m_graph.addNode(region, RvsdgOp::Eq, kBoolType, sp, pat, {scrutVal, cNode}, 0, 0, 0, fl)};
            }
            if (tk == TokenKind::FloatLit) {
                double val = 0.0;
                if (!parseFloatLiteralF64(m_strings.view(m_ast.names[pat]), val)) {
                    return {false, kInvalidRvsdgNode};
                }
                if (isNeg) {
                    val = -val;
                }
                const RvsdgNodeId cNode = m_graph.addNode(region, RvsdgOp::ConstFloat, scrutTy, sp, pat, {},
                                                          std::bit_cast<uint64_t>(val), 0, 0, kRvsdgFlagPure);
                return {true,
                        m_graph.addNode(region, RvsdgOp::Eq, kBoolType, sp, pat, {scrutVal, cNode}, 0, 0, 0,
                                        kRvsdgFlagPure)};
            }
            if (tk == TokenKind::StringLit && scrutTy == kStrType) {
                const RvsdgNodeId cNode = m_graph.addNode(region, RvsdgOp::ConstStr, kStrType, sp, pat, {}, 0,
                                                          m_ast.names[pat], 0, kRvsdgFlagPure);
                return {true,
                        m_graph.addNode(region, RvsdgOp::Eq, kBoolType, sp, pat, {scrutVal, cNode}, 0, 0, 0,
                                        kRvsdgFlagPure)};
            }
            return {false, kInvalidRvsdgNode};
        }
        if (pk == NodeKind::PatternOr) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            RvsdgNodeId acc = kInvalidRvsdgNode;
            for (uint32_t i = 0; i < c; ++i) {
                const auto [ok, sub] = buildPatternCond(region, listItem(s, i), scrutVal, scrutTy);
                if (!ok) {
                    return {false, kInvalidRvsdgNode};
                }
                if (sub == kInvalidRvsdgNode) {
                    return {true, kInvalidRvsdgNode};
                }
                if (acc == kInvalidRvsdgNode) {
                    acc = sub;
                } else {
                    acc = m_graph.addNode(region, RvsdgOp::LogOr, kBoolType, sp, pat, {acc, sub}, 0, 0, 0,
                                          kRvsdgFlagPure);
                }
            }
            return {true, acc};
        }
        if (pk == NodeKind::PatternTuple && m_sema.types.kindOf(scrutTy) == TypeKind::Tuple) {
            const auto& elems = m_sema.types.tupleInfo(scrutTy).elems;
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            RvsdgNodeId acc = kInvalidRvsdgNode;
            for (uint32_t i = 0; i < c && i < elems.size(); ++i) {
                const NodeId ep = listItem(s, i);
                const RvsdgNodeId ev = m_graph.addNode(region, RvsdgOp::TupleProj, elems[i], m_ast.spans[ep], ep,
                                                       {scrutVal}, 0, i, 0, kRvsdgFlagPure);
                const auto [ok, sub] = buildPatternCond(region, ep, ev, elems[i]);
                if (!ok) {
                    return {false, kInvalidRvsdgNode};
                }
                if (sub != kInvalidRvsdgNode) {
                    acc = (acc == kInvalidRvsdgNode) ? sub
                                                     : m_graph.addNode(region, RvsdgOp::LogAnd, kBoolType, sp, pat,
                                                                       {acc, sub}, 0, 0, 0, kRvsdgFlagPure);
                }
            }
            return {true, acc};
        }
        if (pk == NodeKind::PatternStruct && m_sema.types.kindOf(scrutTy) == TypeKind::Struct) {
            const auto& fields = m_sema.types.structInfo(scrutTy).fields;
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            RvsdgNodeId acc = kInvalidRvsdgNode;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fp = listItem(s, i);
                const uint32_t fidx = m_sema.nodeTargets[fp];
                if (fidx >= fields.size()) {
                    return {false, kInvalidRvsdgNode};
                }
                const RvsdgNodeId fv = m_graph.addNode(region, RvsdgOp::FieldProj, fields[fidx].type, m_ast.spans[fp],
                                                       fp, {scrutVal}, 0, fidx, 0, kRvsdgFlagPure);
                const auto [ok, sub] = buildPatternCond(region, m_ast.a[fp], fv, fields[fidx].type);
                if (!ok) {
                    return {false, kInvalidRvsdgNode};
                }
                if (sub != kInvalidRvsdgNode) {
                    acc = (acc == kInvalidRvsdgNode) ? sub
                                                     : m_graph.addNode(region, RvsdgOp::LogAnd, kBoolType, sp, pat,
                                                                       {acc, sub}, 0, 0, 0, kRvsdgFlagPure);
                }
            }
            return {true, acc};
        }
        return {false, kInvalidRvsdgNode};
    }

    RvsdgNodeId lowerMatchArmPat(RvsdgRegionId region, NodeId matchId, NodeId arm, NodeId pat, NodeId guard,
                                 NodeId body, RvsdgNodeId scrutVal, TypeId scrutTy, uint32_t armIdx, uint32_t armCount,
                                 NodeId orPat, uint32_t orAltIdx, bool isBorrow)
    {
        const TypeId matchTy = m_sema.nodeTypes[matchId];
        const Span sp = m_ast.spans[matchId];

        const auto [ok, patCond] = buildPatternCond(region, pat, scrutVal, scrutTy);
        if (!ok) {
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, matchTy, sp, matchId, {m_state});
        }

        const bool isLastAlt = (orPat == kInvalidNode) || (orAltIdx + 1U >= m_ast.b[orPat]);
        const bool matchWantVal = (matchTy != kUnitType && matchTy != kNeverType);
        // Unconditional and unguarded arm, or exhaustive last unguarded arm/alt: lower directly.
        if (guard == kInvalidNode && (patCond == kInvalidRvsdgNode || (armIdx + 1U == armCount && isLastAlt))) {
            if (!m_isKernel && !isBorrow && patternHasDropBinding(pat)) {
                const RvsdgRegionId sReg = m_graph.addRegion(RvsdgRegionKind::Scope, region);
                const RvsdgNodeId sSt = m_graph.addNode(sReg, RvsdgOp::StateToken, kUnitType, sp, arm, {});
                m_graph.setRegionArgs(sReg, {sSt});
                const RvsdgNodeId savedState = m_state;
                const size_t ssaMark = m_ssaTrail.size();
                m_state = sSt;
                bindPattern(sReg, pat, scrutVal, isBorrow);
                const RvsdgNodeId sVal = lowerValueExpr(sReg, body, matchWantVal);
                std::vector<RvsdgNodeId> sRes = {m_state};
                if (matchWantVal && sVal != kInvalidRvsdgNode) {
                    sRes.push_back(sVal);
                }
                m_graph.setRegionResults(sReg, sRes);
                unwindLocalSsa(ssaMark);
                const RvsdgNodeId sNode = m_graph.addNode(region, RvsdgOp::Scope, matchWantVal ? matchTy : kUnitType,
                                                          sp, arm, {savedState}, 0, sReg, 0, 0);
                m_graph.regionOwnerNodes[sReg] = sNode;
                m_state = sNode;
                if (m_graph.regionTerminates[sReg] != 0) {
                    m_graph.regionTerminates[region] = 1;
                }
                return matchWantVal ? sNode : kInvalidRvsdgNode;
            }
            const size_t ssaMark = m_ssaTrail.size();
            bindPattern(region, pat, scrutVal, isBorrow);
            const RvsdgNodeId res = lowerValueExpr(region, body, matchWantVal);
            unwindLocalSsa(ssaMark);
            return res;
        }

        RvsdgNodeId condVal = patCond;
        if (guard != kInvalidNode) {
            if (patCond == kInvalidRvsdgNode) {
                const size_t gMark = m_ssaTrail.size();
                bindPattern(region, pat, scrutVal, true);
                condVal = lowerExpr(region, guard);
                unwindLocalSsa(gMark);
            } else {
                const RvsdgRegionId gReg = m_graph.addRegion(RvsdgRegionKind::Gamma, region);
                m_graph.regionPredNode[gReg] = patCond;
                const RvsdgRegionId gThen = m_graph.addRegion(RvsdgRegionKind::Gamma, gReg);
                const RvsdgRegionId gElse = m_graph.addRegion(RvsdgRegionKind::Gamma, gReg);
                m_graph.setRegionSubregions(gReg, {gThen, gElse});

                const RvsdgNodeId savedSt = m_state;
                const size_t ssaMark = m_ssaTrail.size();

                const RvsdgNodeId tSt = m_graph.addNode(gThen, RvsdgOp::StateToken, kUnitType, sp, guard, {});
                m_graph.setRegionArgs(gThen, {tSt});
                m_state = tSt;
                bindPattern(gThen, pat, scrutVal, true);
                const RvsdgNodeId gv = lowerExpr(gThen, guard);
                std::vector<RvsdgNodeId> tRes = {m_state};
                if (gv != kInvalidRvsdgNode) {
                    tRes.push_back(gv);
                }
                m_graph.setRegionResults(gThen, tRes);

                unwindLocalSsa(ssaMark);
                const RvsdgNodeId eSt = m_graph.addNode(gElse, RvsdgOp::StateToken, kUnitType, sp, guard, {});
                m_graph.setRegionArgs(gElse, {eSt});
                m_state = eSt;
                const RvsdgNodeId fv =
                    m_graph.addNode(gElse, RvsdgOp::ConstBool, kBoolType, sp, guard, {}, 0ULL, 0, 0, kRvsdgFlagPure);
                m_graph.setRegionResults(gElse, {m_state, fv});

                unwindLocalSsa(ssaMark);
                condVal =
                    m_graph.addNode(region, RvsdgOp::Gamma, kBoolType, sp, guard, {patCond, savedSt}, 0, gReg, 0, 0);
                m_graph.regionOwnerNodes[gReg] = condVal;
                m_state = condVal;
            }
        }
        if (condVal == kInvalidRvsdgNode) {
            return m_graph.addNode(region, RvsdgOp::OpaqueExpr, matchTy, sp, matchId, {m_state});
        }

        const RvsdgRegionId gammaReg = m_graph.addRegion(RvsdgRegionKind::Gamma, region);
        m_graph.regionPredNode[gammaReg] = condVal;
        const RvsdgRegionId thenReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gammaReg);
        const RvsdgRegionId elseReg = m_graph.addRegion(RvsdgRegionKind::Gamma, gammaReg);
        m_graph.setRegionSubregions(gammaReg, {thenReg, elseReg});

        const RvsdgNodeId savedState = m_state;
        const size_t ssaMark = m_ssaTrail.size();

        const RvsdgNodeId thenSt = m_graph.addNode(thenReg, RvsdgOp::StateToken, kUnitType, sp, arm, {});
        m_graph.setRegionArgs(thenReg, {thenSt});
        m_state = thenSt;
        bindPattern(thenReg, pat, scrutVal, isBorrow);
        const RvsdgNodeId thenVal = lowerValueExpr(thenReg, body, matchWantVal);
        std::vector<RvsdgNodeId> thenRes = {m_state};
        if (matchTy != kUnitType && matchTy != kNeverType && thenVal != kInvalidRvsdgNode) {
            thenRes.push_back(thenVal);
        }
        m_graph.setRegionResults(thenReg, thenRes);

        unwindLocalSsa(ssaMark);
        const RvsdgNodeId elseSt = m_graph.addNode(elseReg, RvsdgOp::StateToken, kUnitType, sp, matchId, {});
        m_graph.setRegionArgs(elseReg, {elseSt});
        m_state = elseSt;
        RvsdgNodeId elseVal = kInvalidRvsdgNode;
        if (!isLastAlt) {
            const NodeId nextAlt = listItem(m_ast.a[orPat], orAltIdx + 1U);
            elseVal = lowerMatchArmPat(elseReg, matchId, arm, nextAlt, guard, body, scrutVal, scrutTy, armIdx, armCount,
                                       orPat, orAltIdx + 1U, isBorrow);
        } else {
            elseVal = lowerMatchGammaChain(elseReg, matchId, scrutVal, scrutTy, armIdx + 1U, armCount, isBorrow);
        }
        std::vector<RvsdgNodeId> elseRes = {m_state};
        if (matchTy != kUnitType && matchTy != kNeverType && elseVal != kInvalidRvsdgNode) {
            elseRes.push_back(elseVal);
        }
        m_graph.setRegionResults(elseReg, elseRes);

        unwindLocalSsa(ssaMark);
        const RvsdgNodeId gammaNode =
            m_graph.addNode(region, RvsdgOp::Gamma, matchTy, sp, matchId, {condVal, savedState}, 0, gammaReg, 0, 0);
        m_graph.regionOwnerNodes[gammaReg] = gammaNode;
        m_state = gammaNode;
        if (m_graph.regionTerminates[thenReg] != 0 && m_graph.regionTerminates[elseReg] != 0) {
            m_graph.regionTerminates[region] = 1;
        }
        return gammaNode;
    }

    RvsdgNodeId lowerMatchGammaChain(RvsdgRegionId region, NodeId matchId, RvsdgNodeId scrutVal, TypeId scrutTy,
                                     uint32_t armIdx, uint32_t armCount, bool isBorrow)
    {
        const TypeId matchTy = m_sema.nodeTypes[matchId];
        const Span sp = m_ast.spans[matchId];
        const uint32_t s = m_ast.a[matchId];
        if (armIdx >= armCount) {
            if (matchTy != kUnitType && matchTy != kNeverType) {
                return m_graph.addNode(region, RvsdgOp::ConstZero, matchTy, sp, matchId, {}, 0, 0, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        }
        const NodeId arm = listItem(s, armIdx);
        const NodeId pat = m_ast.a[arm];
        const NodeId guard = m_ast.b[arm];
        const NodeId body = m_ast.c[arm];
        if (pat != kInvalidNode && m_ast.kinds[pat] == NodeKind::PatternOr && m_ast.b[pat] >= 2U
            && patternHasBinding(pat)) {
            const NodeId firstAlt = listItem(m_ast.a[pat], 0U);
            return lowerMatchArmPat(region, matchId, arm, firstAlt, guard, body, scrutVal, scrutTy, armIdx, armCount,
                                    pat, 0U, isBorrow);
        }
        return lowerMatchArmPat(region, matchId, arm, pat, guard, body, scrutVal, scrutTy, armIdx, armCount,
                                kInvalidNode, 0U, isBorrow);
    }

    RvsdgNodeId lowerMatchExpr(RvsdgRegionId region, NodeId id)
    {
        const TypeId ty = m_sema.nodeTypes[id];
        const Span sp = m_ast.spans[id];
        const NodeId scrut = m_ast.c[id];
        const TypeId scrutTy = m_sema.nodeTypes[scrut];
        const bool isBorrowMatch = (m_sema.nodeTargetKinds[id] == TargetKind::MatchBorrow);
        const bool scrutDrop = !m_isKernel && !isBorrowMatch && m_sema.types.needsDrop(scrutTy);
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        if (scrutDrop) {
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arm = listItem(s, i);
                const NodeId pat = m_ast.a[arm];
                if (patternHasNestedOrDropBinding(pat, true)) {
                    return m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
                }
            }
        }
        const RvsdgNodeId scrutVal = isBorrowMatch ? lowerExpr(region, scrut) : lowerMoveOrExpr(region, scrut);
        if (scrutVal == kInvalidRvsdgNode) {
            return kInvalidRvsdgNode;
        }
        if (c == 0U) {
            return kInvalidRvsdgNode;
        }
        const bool matchWantVal = (ty != kUnitType && ty != kNeverType);

        if (isSwitchScrutineeType(scrutTy)) {
            struct SwitchArmPlan
            {
                NodeId armNode = kInvalidNode;
                std::vector<uint32_t> uniqueLits;
            };
            std::vector<SwitchArmPlan> caseArms;
            std::unordered_set<uint32_t> seenLits;
            NodeId explicitDefaultArm = kInvalidNode;
            uint32_t tailStartIdx = c;

            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arm = listItem(s, i);
                if (m_ast.b[arm] != kInvalidNode) {
                    tailStartIdx = i;
                    break;
                }
                std::vector<uint32_t> lits;
                bool isWild = false;
                if (!extractSwitchPattern(m_ast.a[arm], lits, isWild)) {
                    tailStartIdx = i;
                    break;
                }
                if (isWild) {
                    explicitDefaultArm = arm;
                    tailStartIdx = c;
                    break;
                }
                SwitchArmPlan plan;
                plan.armNode = arm;
                for (uint32_t v : lits) {
                    if (seenLits.insert(v).second) {
                        plan.uniqueLits.push_back(v);
                    }
                }
                if (!plan.uniqueLits.empty()) {
                    caseArms.push_back(std::move(plan));
                }
            }

            // If no explicit wildcard/tail exists (exhaustive enum match), promote the last case arm to default.
            if (explicitDefaultArm == kInvalidNode && tailStartIdx == c && caseArms.size() >= 2U) {
                explicitDefaultArm = caseArms.back().armNode;
                caseArms.pop_back();
            }

            if (!caseArms.empty() && (explicitDefaultArm != kInvalidNode || tailStartIdx < c)) {
                const RvsdgRegionId switchReg = m_graph.addRegion(RvsdgRegionKind::Switch, region);
                m_graph.regionPredNode[switchReg] = scrutVal;

                const RvsdgNodeId savedState = m_state;
                const size_t ssaMark = m_ssaTrail.size();

                std::vector<RvsdgRegionId> subRegs;
                subRegs.reserve(caseArms.size() + 1U);
                std::vector<uint32_t> caseVals;
                std::vector<uint32_t> caseArmIndices;
                bool allTerminate = true;

                for (uint32_t ai = 0; ai < caseArms.size(); ++ai) {
                    const NodeId arm = caseArms[ai].armNode;
                    const RvsdgRegionId armReg = m_graph.addRegion(RvsdgRegionKind::Switch, switchReg);
                    subRegs.push_back(armReg);
                    for (uint32_t v : caseArms[ai].uniqueLits) {
                        caseVals.push_back(v);
                        caseArmIndices.push_back(ai);
                    }

                    unwindLocalSsa(ssaMark);
                    const RvsdgNodeId armSt = m_graph.addNode(armReg, RvsdgOp::StateToken, kUnitType, sp, arm, {});
                    m_graph.setRegionArgs(armReg, {armSt});
                    m_state = armSt;
                    bindPattern(armReg, m_ast.a[arm], scrutVal, isBorrowMatch);
                    const RvsdgNodeId armVal = lowerValueExpr(armReg, m_ast.c[arm], matchWantVal);
                    std::vector<RvsdgNodeId> armRes = {m_state};
                    if (ty != kUnitType && ty != kNeverType && armVal != kInvalidRvsdgNode) {
                        armRes.push_back(armVal);
                    }
                    m_graph.setRegionResults(armReg, armRes);
                    if (m_graph.regionTerminates[armReg] == 0) {
                        allTerminate = false;
                    }
                }

                // Default region is always the last subregion.
                const RvsdgRegionId defReg = m_graph.addRegion(RvsdgRegionKind::Switch, switchReg);
                subRegs.push_back(defReg);
                unwindLocalSsa(ssaMark);
                const RvsdgNodeId defSt = m_graph.addNode(defReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
                m_graph.setRegionArgs(defReg, {defSt});
                m_state = defSt;
                RvsdgNodeId defVal = kInvalidRvsdgNode;
                if (explicitDefaultArm != kInvalidNode) {
                    bindPattern(defReg, m_ast.a[explicitDefaultArm], scrutVal, isBorrowMatch);
                    defVal = lowerValueExpr(defReg, m_ast.c[explicitDefaultArm], matchWantVal);
                } else {
                    defVal = lowerMatchGammaChain(defReg, id, scrutVal, scrutTy, tailStartIdx, c, isBorrowMatch);
                }
                std::vector<RvsdgNodeId> defRes = {m_state};
                if (ty != kUnitType && ty != kNeverType && defVal != kInvalidRvsdgNode) {
                    defRes.push_back(defVal);
                }
                m_graph.setRegionResults(defReg, defRes);
                if (m_graph.regionTerminates[defReg] == 0) {
                    allTerminate = false;
                }

                unwindLocalSsa(ssaMark);
                m_graph.setRegionSubregions(switchReg, subRegs);
                const uint32_t caseStart = m_graph.addSwitchCases(caseVals, caseArmIndices);
                const RvsdgNodeId switchNode = m_graph.addNode(region, RvsdgOp::Switch, ty, sp, id,
                                                               {scrutVal, savedState}, static_cast<uint64_t>(caseStart),
                                                               switchReg, static_cast<uint32_t>(caseVals.size()), 0);
                m_graph.regionOwnerNodes[switchReg] = switchNode;
                m_state = switchNode;
                if (allTerminate) {
                    m_graph.regionTerminates[region] = 1;
                }
                return switchNode;
            }
        }

        const RvsdgNodeId res = lowerMatchGammaChain(region, id, scrutVal, scrutTy, 0U, c, isBorrowMatch);
        if (scrutDrop && m_graph.regionTerminates[region] == 0) {
            m_state = m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, sp, id, {m_state, scrutVal}, 0, 1U, 0, 0);
        }
        return res;
    }

    RvsdgNodeId lowerCallExpr(RvsdgRegionId region, NodeId id)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const TypeId ty = m_sema.nodeTypes[id];
        const Span sp = m_ast.spans[id];
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];

        if (tk == TargetKind::BuiltinStaticAssert) {
            return kInvalidRvsdgNode;
        }
        if (tk == TargetKind::BuiltinSizeOf || tk == TargetKind::BuiltinAlignOf) {
            const TypeLayout lay = m_sema.types.layoutOf(static_cast<TypeId>(m_sema.nodeTargets[id]));
            if (lay.valid) {
                const uint64_t v = (tk == TargetKind::BuiltinSizeOf) ? lay.size : lay.align;
                return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, v, 0, 0, kRvsdgFlagPure);
            }
        }
        if (tk == TargetKind::BuiltinOffsetOf || tk == TargetKind::BuiltinAbiHash) {
            const uint32_t idx = m_sema.nodeTargets[id];
            if (idx < m_sema.constBuiltinValues.size()) {
                return m_graph.addNode(region, RvsdgOp::ConstInt, ty, sp, id, {}, m_sema.constBuiltinValues[idx], 0, 0,
                                       kRvsdgFlagPure);
            }
        }
        if (tk == TargetKind::BuiltinHasAttr) {
            const uint64_t bv = (m_sema.nodeTargets[id] != 0U) ? 1ULL : 0ULL;
            return m_graph.addNode(region, RvsdgOp::ConstBool, kBoolType, sp, id, {}, bv, 0, 0, kRvsdgFlagPure);
        }
        if (tk == TargetKind::BuiltinReflectSlice) {
            return m_graph.addNode(region, RvsdgOp::ReflectSlice, ty, sp, id, {}, 0, m_sema.nodeTargets[id], 0,
                                   kRvsdgFlagPure);
        }
        if (tk == TargetKind::KernelSpirv) {
            return m_graph.addNode(region, RvsdgOp::KernelSpirv, ty, sp, id, {}, 0, m_sema.nodeTargets[id], 0,
                                   kRvsdgFlagPure);
        }

        if (tk == TargetKind::GpuBarrier) {
            const RvsdgNodeId bn = m_graph.addNode(region, RvsdgOp::GpuBarrier, kUnitType, sp, id, {m_state});
            m_state = bn;
            return bn;
        }
        if (tk == TargetKind::GpuMemoryBarrier) {
            const RvsdgNodeId bn = m_graph.addNode(region, RvsdgOp::GpuMemoryBarrier, kUnitType, sp, id, {m_state});
            m_state = bn;
            return bn;
        }
        if (tk == TargetKind::GpuAtomic && c >= 1U) {
            const NodeId targetArg = listItem(s, 0);
            const NodeId targetExpr = m_ast.a[targetArg];
            std::vector<uint32_t> innerFieldRev;
            NodeId cur = targetExpr;
            while (cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::FieldExpr) {
                const NodeId base = m_ast.a[cur];
                const TypeId bt = m_sema.nodeTypes[base];
                if (m_sema.types.kindOf(bt) != TypeKind::Struct) {
                    break;
                }
                const auto& si = m_sema.types.structInfo(bt);
                uint32_t fIdx = std::numeric_limits<uint32_t>::max();
                for (uint32_t fi = 0; fi < si.fields.size(); ++fi) {
                    if (si.fields[fi].name == m_ast.names[cur]) {
                        fIdx = fi;
                        break;
                    }
                }
                if (fIdx == std::numeric_limits<uint32_t>::max()) {
                    break;
                }
                innerFieldRev.push_back(fIdx);
                cur = base;
            }
            std::reverse(innerFieldRev.begin(), innerFieldRev.end());

            uint32_t fpStart = 0U;
            uint32_t fpCount = 0U;
            bool isIndexed = false;
            std::vector<RvsdgNodeId> ins;
            ins.push_back(kInvalidRvsdgNode);
            if (cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::IndexExpr) {
                isIndexed = true;
                RvsdgNodeId baseVal = tryLowerWorkgroupRef(region, m_ast.a[cur]);
                if (baseVal == kInvalidRvsdgNode) {
                    baseVal = lowerExpr(region, m_ast.a[cur]);
                }
                const RvsdgNodeId idxVal = lowerExpr(region, m_ast.b[cur]);
                if (baseVal == kInvalidRvsdgNode || idxVal == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                ins.push_back(baseVal);
                ins.push_back(idxVal);
                fpCount = static_cast<uint32_t>(innerFieldRev.size());
                if (fpCount > 0U) {
                    fpStart = m_graph.addFieldPath(innerFieldRev);
                }
            } else {
                const RvsdgNodeId wgRef = tryLowerWorkgroupRef(region, targetExpr);
                if (wgRef == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                ins.push_back(wgRef);
            }
            for (uint32_t i = 1U; i < c; ++i) {
                const RvsdgNodeId v = lowerExpr(region, m_ast.a[listItem(s, i)]);
                if (v == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                ins.push_back(v);
            }
            ins[0] = m_state;
            const uint64_t imm =
                static_cast<uint64_t>(m_sema.nodeTargets[id] & 0xFFU) | (isIndexed ? (1ULL << 8U) : 0ULL);
            const RvsdgNodeId an =
                m_graph.addNode(region, RvsdgOp::GpuAtomic, ty, sp, id, ins, imm, fpStart, fpCount, 0);
            m_state = an;
            return an;
        }

        if ((tk == TargetKind::VecNew || tk == TargetKind::TempVecNew) && c == 0U) {
            return m_graph.addNode(region, RvsdgOp::VecNew, ty, sp, id, {m_state}, 0, 0, 0, 0);
        }
        if ((tk == TargetKind::VecWithCapacity || tk == TargetKind::TempVecWithCapacity) && c == 1U) {
            const RvsdgNodeId cap = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
            if (cap != kInvalidRvsdgNode) {
                const RvsdgNodeId wn =
                    m_graph.addNode(region, RvsdgOp::VecWithCap, ty, sp, id, {m_state, cap}, 0, 0, 0, 0);
                m_state = wn;
                return wn;
            }
            return kInvalidRvsdgNode;
        }
        if ((tk == TargetKind::VecPush || tk == TargetKind::TempVecPush) && c == 2U) {
            const NodeId vecExpr = m_ast.a[listItem(s, 0U)];
            const NodeId valExpr = m_ast.a[listItem(s, 1U)];
            const RvsdgNodeId vref = tryLowerPlaceRef(region, vecExpr);
            const RvsdgNodeId val = lowerMoveOrExpr(region, valExpr);
            if (vref != kInvalidRvsdgNode && val != kInvalidRvsdgNode) {
                const RvsdgNodeId pn =
                    m_graph.addNode(region, RvsdgOp::VecPush, ty, sp, id, {m_state, vref, val}, 0, 0, 0, 0);
                m_state = pn;
                return pn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecAsMutSlice || tk == TargetKind::TempVecAsMutSlice) && c == 1U) {
            const NodeId vecExpr = m_ast.a[listItem(s, 0U)];
            const RvsdgNodeId vref = tryLowerPlaceRef(region, vecExpr);
            if (vref != kInvalidRvsdgNode) {
                return m_graph.addNode(region, RvsdgOp::VecAsMutSlice, ty, sp, id, {m_state, vref}, 0, 0, 0, 0);
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecReserve || tk == TargetKind::TempVecReserve) && c == 2U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId add = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (vref != kInvalidRvsdgNode && add != kInvalidRvsdgNode) {
                const RvsdgNodeId rn =
                    m_graph.addNode(region, RvsdgOp::VecReserve, ty, sp, id, {m_state, vref, add}, 0, 0, 0, 0);
                m_state = rn;
                return rn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecClear || tk == TargetKind::TempVecClear) && c == 1U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            if (vref != kInvalidRvsdgNode) {
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::VecClear, ty, sp, id, {m_state, vref}, 0, 0, 0, 0);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecTruncate || tk == TargetKind::TempVecTruncate) && c == 2U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId nlen = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (vref != kInvalidRvsdgNode && nlen != kInvalidRvsdgNode) {
                const RvsdgNodeId tn =
                    m_graph.addNode(region, RvsdgOp::VecTruncate, ty, sp, id, {m_state, vref, nlen}, 0, 0, 0, 0);
                m_state = tn;
                return tn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecPop || tk == TargetKind::TempVecPop) && c == 1U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            if (vref != kInvalidRvsdgNode) {
                const RvsdgNodeId pn =
                    m_graph.addNode(region, RvsdgOp::VecPop, ty, sp, id, {m_state, vref}, 0, 0, 0, 0);
                m_state = pn;
                return pn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecResize || tk == TargetKind::TempVecResize) && c == 3U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId nlen = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            const RvsdgNodeId fval = lowerExpr(region, m_ast.a[listItem(s, 2U)]);
            if (vref != kInvalidRvsdgNode && nlen != kInvalidRvsdgNode && fval != kInvalidRvsdgNode) {
                const RvsdgNodeId rn =
                    m_graph.addNode(region, RvsdgOp::VecResize, ty, sp, id, {m_state, vref, nlen, fval}, 0, 0, 0, 0);
                m_state = rn;
                return rn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecExtendFromSlice || tk == TargetKind::TempVecExtendFromSlice) && c == 2U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId sl = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (vref != kInvalidRvsdgNode && sl != kInvalidRvsdgNode) {
                const RvsdgNodeId en =
                    m_graph.addNode(region, RvsdgOp::VecExtendSlice, ty, sp, id, {m_state, vref, sl}, 0, 0, 0, 0);
                m_state = en;
                return en;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecInsert || tk == TargetKind::TempVecInsert) && c == 3U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId idxv = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            const RvsdgNodeId val = lowerMoveOrExpr(region, m_ast.a[listItem(s, 2U)]);
            if (vref != kInvalidRvsdgNode && idxv != kInvalidRvsdgNode && val != kInvalidRvsdgNode) {
                const RvsdgNodeId in =
                    m_graph.addNode(region, RvsdgOp::VecInsert, ty, sp, id, {m_state, vref, idxv, val}, 0, 0, 0, 0);
                m_state = in;
                return in;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecRemove || tk == TargetKind::VecSwapRemove || tk == TargetKind::TempVecRemove
             || tk == TargetKind::TempVecSwapRemove)
            && c == 2U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId idxv = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (vref != kInvalidRvsdgNode && idxv != kInvalidRvsdgNode) {
                const uint32_t isSwap =
                    (tk == TargetKind::VecSwapRemove || tk == TargetKind::TempVecSwapRemove) ? 1U : 0U;
                const RvsdgNodeId rn =
                    m_graph.addNode(region, RvsdgOp::VecRemove, ty, sp, id, {m_state, vref, idxv}, 0, isSwap, 0, 0);
                m_state = rn;
                return rn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::StringNew || tk == TargetKind::TempStrNew) && c == 0U) {
            return m_graph.addNode(region, RvsdgOp::StringNew, ty, sp, id, {m_state}, 0, 0, 0, 0);
        }
        if (tk == TargetKind::StringWithCapacity && c == 1U) {
            const RvsdgNodeId cap = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
            if (cap != kInvalidRvsdgNode) {
                const RvsdgNodeId wn =
                    m_graph.addNode(region, RvsdgOp::StringWithCap, ty, sp, id, {m_state, cap}, 0, 0, 0, 0);
                m_state = wn;
                return wn;
            }
            return kInvalidRvsdgNode;
        }
        if ((tk == TargetKind::StringFromStr || tk == TargetKind::TempStrFromStr) && c == 1U) {
            const RvsdgNodeId sv = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
            if (sv != kInvalidRvsdgNode) {
                const RvsdgNodeId sn =
                    m_graph.addNode(region, RvsdgOp::StringFromStr, ty, sp, id, {m_state, sv}, 0, 0, 0, 0);
                m_state = sn;
                return sn;
            }
            return kInvalidRvsdgNode;
        }
        if ((tk == TargetKind::StringPushStr || tk == TargetKind::TempStrPushStr) && c == 2U) {
            const RvsdgNodeId sref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId sv = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (sref != kInvalidRvsdgNode && sv != kInvalidRvsdgNode) {
                const RvsdgNodeId pn =
                    m_graph.addNode(region, RvsdgOp::StringPushStr, ty, sp, id, {m_state, sref, sv}, 0, 0, 0, 0);
                m_state = pn;
                return pn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::StringPushChar || tk == TargetKind::TempStrPushChar) && c == 2U) {
            const RvsdgNodeId sref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId ch = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (sref != kInvalidRvsdgNode && ch != kInvalidRvsdgNode) {
                const RvsdgNodeId pn =
                    m_graph.addNode(region, RvsdgOp::StringPushChar, ty, sp, id, {m_state, sref, ch}, 0, 0, 0, 0);
                m_state = pn;
                return pn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::StringClear || tk == TargetKind::TempStrClear) && c == 1U) {
            const RvsdgNodeId sref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            if (sref != kInvalidRvsdgNode) {
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::StringClear, ty, sp, id, {m_state, sref}, 0, 0, 0, 0);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::StringReserve && c == 2U) {
            const RvsdgNodeId sref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId add = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (sref != kInvalidRvsdgNode && add != kInvalidRvsdgNode) {
                const RvsdgNodeId rn =
                    m_graph.addNode(region, RvsdgOp::StringReserve, ty, sp, id, {m_state, sref, add}, 0, 0, 0, 0);
                m_state = rn;
                return rn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::BuiltinPrint || tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinEprint
            || tk == TargetKind::BuiltinEprintln) {
            const uint32_t fd = (tk == TargetKind::BuiltinEprint || tk == TargetKind::BuiltinEprintln) ? 2U : 1U;
            const uint32_t withNl = (tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinEprintln) ? 1U : 0U;
            std::vector<RvsdgNodeId> ins = {m_state};
            if (c >= 1U) {
                const RvsdgNodeId av = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
                if (av == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                ins[0] = m_state;
                ins.push_back(av);
            }
            const RvsdgNodeId pn = m_graph.addNode(region, RvsdgOp::IoPrint, ty, sp, id, ins, 0, fd, withNl, 0);
            m_state = pn;
            return pn;
        }
        if (tk == TargetKind::SliceIsEmpty && c == 1U) {
            const NodeId argExpr = m_ast.a[listItem(s, 0U)];
            TypeId argTy = m_sema.nodeTypes[argExpr];
            while (m_sema.types.kindOf(argTy) == TypeKind::Distinct) {
                argTy = m_sema.types.distinctInfo(argTy).underlying;
            }
            if (m_sema.types.kindOf(argTy) == TypeKind::Array) {
                const uint64_t alen = m_sema.types.arrayInfo(argTy).length;
                return m_graph.addNode(region, RvsdgOp::ConstBool, kBoolType, sp, id, {}, alen == 0ULL ? 1ULL : 0ULL, 0,
                                       0, kRvsdgFlagPure);
            }
            const RvsdgNodeId av = lowerExpr(region, argExpr);
            if (av == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const RvsdgNodeId ln =
                m_graph.addNode(region, RvsdgOp::SliceLen, kUSizeType, sp, id, {av}, 0, 0, 0, kRvsdgFlagPure);
            const RvsdgNodeId zr =
                m_graph.addNode(region, RvsdgOp::ConstInt, kUSizeType, sp, id, {}, 0ULL, 0, 0, kRvsdgFlagPure);
            return m_graph.addNode(region, RvsdgOp::Eq, kBoolType, sp, id, {ln, zr}, 0, 0, 0, kRvsdgFlagPure);
        }
        if ((tk == TargetKind::SliceCopy && c == 2U) || (tk == TargetKind::SliceCopyAt && c == 5U)
            || (tk == TargetKind::SliceFill && c == 2U) || (tk == TargetKind::SliceCopyWithin && c == 4U)
            || ((tk == TargetKind::SliceFirst || tk == TargetKind::SliceLast) && c == 1U)
            || ((tk == TargetKind::SliceGet || tk == TargetKind::SliceSplitAt || tk == TargetKind::SliceSplitAtMut)
                && c == 2U)) {
            uint32_t sop = 0U;
            bool advances = true;
            if (tk == TargetKind::SliceCopy) {
                sop = 0U;
            } else if (tk == TargetKind::SliceCopyAt) {
                sop = 1U;
            } else if (tk == TargetKind::SliceFill) {
                sop = 2U;
            } else if (tk == TargetKind::SliceCopyWithin) {
                sop = 3U;
            } else if (tk == TargetKind::SliceFirst) {
                sop = 4U;
                advances = false;
            } else if (tk == TargetKind::SliceLast) {
                sop = 5U;
                advances = false;
            } else if (tk == TargetKind::SliceGet) {
                sop = 6U;
                advances = false;
            } else {
                sop = 7U;
            }
            const bool isMutSliceOp = (sop <= 3U) || (tk == TargetKind::SliceSplitAtMut);
            std::vector<RvsdgNodeId> sins;
            sins.reserve(1U + c);
            sins.push_back(kInvalidRvsdgNode);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argExpr = m_ast.a[listItem(s, i)];
                RvsdgNodeId av = kInvalidRvsdgNode;
                if (i == 0U && (isMutSliceOp || tk == TargetKind::SliceSplitAt) && argExpr != kInvalidNode
                    && argExpr < m_sema.nodeTypes.size()) {
                    TypeId u0 = m_sema.nodeTypes[argExpr];
                    while (m_sema.types.kindOf(u0) == TypeKind::Distinct) {
                        u0 = m_sema.types.distinctInfo(u0).underlying;
                    }
                    if (m_sema.types.kindOf(u0) == TypeKind::Array) {
                        av = tryLowerPlaceRef(region, argExpr);
                        if (av == kInvalidRvsdgNode && isMutSliceOp) {
                            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
                            m_state = on;
                            return on;
                        }
                    }
                }
                if (av == kInvalidRvsdgNode) {
                    av = lowerExpr(region, argExpr);
                }
                if (av == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                sins.push_back(av);
            }
            sins[0] = m_state;
            const RvsdgNodeId sn = m_graph.addNode(region, RvsdgOp::SliceOp, ty, sp, id, sins, 0, sop, 0, 0);
            if (advances) {
                m_state = sn;
            }
            return sn;
        }
        if (((tk == TargetKind::VecFirst || tk == TargetKind::VecLast || tk == TargetKind::TempVecFirst
              || tk == TargetKind::TempVecLast)
             && c == 1U)
            || ((tk == TargetKind::VecGet || tk == TargetKind::TempVecGet) && c == 2U)) {
            const uint32_t isTemp =
                (tk == TargetKind::TempVecFirst || tk == TargetKind::TempVecLast || tk == TargetKind::TempVecGet) ? 1U
                                                                                                                  : 0U;
            const uint32_t cop = (tk == TargetKind::VecFirst || tk == TargetKind::TempVecFirst)
                ? 0U
                : ((tk == TargetKind::VecLast || tk == TargetKind::TempVecLast) ? 1U : 2U);
            const RvsdgNodeId v0 = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
            if (v0 == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            if (cop == 2U) {
                const RvsdgNodeId idxv = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
                if (idxv == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                return m_graph.addNode(region, RvsdgOp::ContExtOp, ty, sp, id, {m_state, v0, idxv}, 0, cop, isTemp, 0);
            }
            return m_graph.addNode(region, RvsdgOp::ContExtOp, ty, sp, id, {m_state, v0}, 0, cop, isTemp, 0);
        }
        if ((tk == TargetKind::VecShrinkToFit || tk == TargetKind::StringShrinkToFit) && c == 1U) {
            const RvsdgNodeId pref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            if (pref != kInvalidRvsdgNode) {
                const uint32_t cop = (tk == TargetKind::VecShrinkToFit) ? 3U : 7U;
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::ContExtOp, ty, sp, id, {m_state, pref}, 0, cop, 0, 0);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::VecTryPush && c == 2U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId val = lowerMoveOrExpr(region, m_ast.a[listItem(s, 1U)]);
            if (vref != kInvalidRvsdgNode && val != kInvalidRvsdgNode) {
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::ContExtOp, ty, sp, id, {m_state, vref, val}, 0, 4U, 0, 0);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::StringFromUtf8 || tk == TargetKind::StringIntoBytes) && c == 1U) {
            const RvsdgNodeId arg = lowerMoveOrExpr(region, m_ast.a[listItem(s, 0U)]);
            if (arg == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const uint32_t cop = (tk == TargetKind::StringFromUtf8) ? 5U : 6U;
            const RvsdgNodeId cn =
                m_graph.addNode(region, RvsdgOp::ContExtOp, ty, sp, id, {m_state, arg}, 0, cop, 0, 0);
            m_state = cn;
            return cn;
        }
        if ((tk == TargetKind::StringTruncate || tk == TargetKind::TempStrTruncate) && c == 2U) {
            const RvsdgNodeId sref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId nlen = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (sref != kInvalidRvsdgNode && nlen != kInvalidRvsdgNode) {
                const uint32_t isTemp = (tk == TargetKind::TempStrTruncate) ? 1U : 0U;
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::ContExtOp, ty, sp, id, {m_state, sref, nlen}, 0, 8U, isTemp, 0);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::StringPop || tk == TargetKind::TempStrPop) && c == 1U) {
            const RvsdgNodeId sref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            if (sref != kInvalidRvsdgNode) {
                const uint32_t isTemp = (tk == TargetKind::TempStrPop) ? 1U : 0U;
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::ContExtOp, ty, sp, id, {m_state, sref}, 0, 9U, isTemp, 0);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::VecRetain || tk == TargetKind::TempVecRetain) && c == 2U) {
            const RvsdgNodeId vref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId predVal = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (vref != kInvalidRvsdgNode && predVal != kInvalidRvsdgNode) {
                const uint32_t isTemp = (tk == TargetKind::TempVecRetain) ? 1U : 0U;
                const RvsdgNodeId cn = m_graph.addNode(region, RvsdgOp::ContExtOp, ty, sp, id, {m_state, vref, predVal},
                                                       0, 10U, isTemp, 0);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::OptionTake && c == 1U) {
            const RvsdgNodeId oref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            if (oref != kInvalidRvsdgNode) {
                const RvsdgNodeId mn = m_graph.addNode(region, RvsdgOp::MemOp, ty, sp, id, {m_state, oref}, 0, 0U,
                                                       m_sema.nodeTargets[id], 0);
                m_state = mn;
                return mn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::OptionReplace || tk == TargetKind::MemReplace) && c == 2U) {
            const RvsdgNodeId pref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId nv = lowerMoveOrExpr(region, m_ast.a[listItem(s, 1U)]);
            if (pref != kInvalidRvsdgNode && nv != kInvalidRvsdgNode) {
                const uint32_t mop = (tk == TargetKind::OptionReplace) ? 1U : 3U;
                const RvsdgNodeId mn = m_graph.addNode(region, RvsdgOp::MemOp, ty, sp, id, {m_state, pref, nv}, 0, mop,
                                                       m_sema.nodeTargets[id], 0);
                m_state = mn;
                return mn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::MemSwap && c == 2U) {
            const RvsdgNodeId pa = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId pb = tryLowerPlaceRef(region, m_ast.a[listItem(s, 1U)]);
            if (pa != kInvalidRvsdgNode && pb != kInvalidRvsdgNode) {
                const RvsdgNodeId mn = m_graph.addNode(region, RvsdgOp::MemOp, ty, sp, id, {m_state, pa, pb}, 0, 2U,
                                                       m_sema.nodeTargets[id], 0);
                m_state = mn;
                return mn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::SysSyscall && c >= 1U && c <= 7U) {
            std::vector<RvsdgNodeId> sins;
            sins.reserve(1U + c);
            sins.push_back(kInvalidRvsdgNode);
            for (uint32_t i = 0; i < c; ++i) {
                const RvsdgNodeId av = lowerExpr(region, m_ast.a[listItem(s, i)]);
                if (av == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                sins.push_back(av);
            }
            sins[0] = m_state;
            const RvsdgNodeId sn = m_graph.addNode(region, RvsdgOp::SysSyscall, ty, sp, id, sins, 0, c, 0, 0);
            m_state = sn;
            return sn;
        }
        if (((tk == TargetKind::SysSlicePtr || tk == TargetKind::SysMutSlicePtr || tk == TargetKind::SysCStrPtr
              || tk == TargetKind::SysSignalFlagInstall || tk == TargetKind::SysSignalFlagCheck
              || tk == TargetKind::SysSignalFlagTake || tk == TargetKind::SysSignalFlagRestore
              || tk == TargetKind::SysOsEntropy || tk == TargetKind::SysCaptureBacktrace)
             && c == 1U)
            || ((tk == TargetKind::SysRawCopyFrom || tk == TargetKind::SysRawCopyTo) && c == 3U)) {
            if (tk == TargetKind::SysCStrPtr) {
                const RvsdgNodeId av = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
                if (av == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                return m_graph.addNode(region, RvsdgOp::SysOp, ty, sp, id, {av}, 0, 1U, 0, kRvsdgFlagPure);
            }
            uint32_t sop = 0U;
            bool advances = true;
            if (tk == TargetKind::SysSlicePtr || tk == TargetKind::SysMutSlicePtr) {
                sop = 0U;
                advances = false;
            } else if (tk == TargetKind::SysRawCopyFrom) {
                sop = 2U;
            } else if (tk == TargetKind::SysRawCopyTo) {
                sop = 3U;
            } else if (tk == TargetKind::SysSignalFlagInstall) {
                sop = 4U;
            } else if (tk == TargetKind::SysSignalFlagCheck) {
                sop = 5U;
            } else if (tk == TargetKind::SysSignalFlagTake) {
                sop = 6U;
            } else if (tk == TargetKind::SysSignalFlagRestore) {
                sop = 7U;
            } else if (tk == TargetKind::SysOsEntropy) {
                sop = 8U;
            } else {
                sop = 9U;
            }
            std::vector<RvsdgNodeId> sins;
            sins.reserve(1U + c);
            sins.push_back(kInvalidRvsdgNode);
            for (uint32_t i = 0; i < c; ++i) {
                const RvsdgNodeId av = lowerExpr(region, m_ast.a[listItem(s, i)]);
                if (av == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                sins.push_back(av);
            }
            sins[0] = m_state;
            const RvsdgNodeId sn = m_graph.addNode(region, RvsdgOp::SysOp, ty, sp, id, sins, 0, sop, 0, 0);
            if (advances) {
                m_state = sn;
            }
            return sn;
        }
        if (!m_isKernel
            && (tk == TargetKind::SysAtomicLoadU32Acq || tk == TargetKind::SysAtomicStoreU32Rel
                || tk == TargetKind::SysAtomicU32Addr || tk == TargetKind::SysAtomicFetchAddU32SeqCst)) {
            uint32_t sop = 0U;
            uint32_t needArgs = 1U;
            if (tk == TargetKind::SysAtomicLoadU32Acq) {
                sop = 0U;
                needArgs = 1U;
            } else if (tk == TargetKind::SysAtomicStoreU32Rel) {
                sop = 1U;
                needArgs = 2U;
            } else if (tk == TargetKind::SysAtomicU32Addr) {
                sop = 2U;
                needArgs = 1U;
            } else {
                sop = 3U;
                needArgs = 2U;
            }
            if (c == needArgs) {
                std::vector<RvsdgNodeId> sins;
                sins.reserve(1U + c);
                sins.push_back(kInvalidRvsdgNode);
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId ae = m_ast.a[listItem(s, i)];
                    RvsdgNodeId av = kInvalidRvsdgNode;
                    if (sop == 2U && i == 0U) {
                        av = tryLowerPlaceRef(region, ae);
                    }
                    if (av == kInvalidRvsdgNode) {
                        av = lowerExpr(region, ae);
                    }
                    if (av == kInvalidRvsdgNode) {
                        return kInvalidRvsdgNode;
                    }
                    sins.push_back(av);
                }
                sins[0] = m_state;
                const RvsdgNodeId sn =
                    m_graph.addNode(region, RvsdgOp::SysAtomicOp, ty, sp, id, sins, 0ULL, sop, 0U, 0U);
                m_state = sn;
                return sn;
            }
        }
        if (!m_isKernel
            && (tk == TargetKind::AtomicNew || tk == TargetKind::AtomicLoad || tk == TargetKind::AtomicStore
                || tk == TargetKind::AtomicSwap || tk == TargetKind::AtomicFetchAdd || tk == TargetKind::AtomicFetchSub
                || tk == TargetKind::AtomicFetchAnd || tk == TargetKind::AtomicFetchOr
                || tk == TargetKind::AtomicFetchXor || tk == TargetKind::AtomicFetchMin
                || tk == TargetKind::AtomicFetchMax || tk == TargetKind::AtomicCompareExchange
                || tk == TargetKind::AtomicCompareExchangeWeak || tk == TargetKind::AtomicFence
                || tk == TargetKind::AtomicCompilerFence || tk == TargetKind::AtomicSpinLoopHint)) {
            uint32_t aop = 0U;
            uint32_t valArgCount = 0U;
            bool firstIsPlace = false;
            if (tk == TargetKind::AtomicNew) {
                aop = 0U;
                valArgCount = 1U;
            } else if (tk == TargetKind::AtomicLoad) {
                aop = 1U;
                valArgCount = 1U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicStore) {
                aop = 2U;
                valArgCount = 2U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicSwap) {
                aop = 3U;
                valArgCount = 2U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicFetchAdd) {
                aop = 4U;
                valArgCount = 2U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicFetchSub) {
                aop = 5U;
                valArgCount = 2U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicFetchAnd) {
                aop = 6U;
                valArgCount = 2U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicFetchOr) {
                aop = 7U;
                valArgCount = 2U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicFetchXor) {
                aop = 8U;
                valArgCount = 2U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicFetchMin) {
                aop = 9U;
                valArgCount = 2U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicFetchMax) {
                aop = 10U;
                valArgCount = 2U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicCompareExchange) {
                aop = 11U;
                valArgCount = 3U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicCompareExchangeWeak) {
                aop = 12U;
                valArgCount = 3U;
                firstIsPlace = true;
            } else if (tk == TargetKind::AtomicFence) {
                aop = 13U;
            } else if (tk == TargetKind::AtomicCompilerFence) {
                aop = 14U;
            } else {
                aop = 15U;
            }
            uint32_t ordCode = 0U;
            if (tk != TargetKind::AtomicNew && tk != TargetKind::AtomicSpinLoopHint) {
                const uint32_t opIdx = m_sema.nodeTargets[id];
                if (opIdx < m_sema.atomicOps.size()) {
                    ordCode = static_cast<uint32_t>(m_sema.atomicOps[opIdx].order);
                }
            }
            if (c >= valArgCount) {
                std::vector<RvsdgNodeId> ains;
                ains.reserve(1U + valArgCount);
                ains.push_back(kInvalidRvsdgNode);
                for (uint32_t i = 0; i < valArgCount; ++i) {
                    const NodeId ae = m_ast.a[listItem(s, i)];
                    RvsdgNodeId av = kInvalidRvsdgNode;
                    if (firstIsPlace && i == 0U) {
                        av = tryLowerPlaceRef(region, ae);
                    }
                    if (av == kInvalidRvsdgNode) {
                        av = lowerExpr(region, ae);
                    }
                    if (av == kInvalidRvsdgNode) {
                        return kInvalidRvsdgNode;
                    }
                    ains.push_back(av);
                }
                ains[0] = m_state;
                const RvsdgNodeId an =
                    m_graph.addNode(region, RvsdgOp::AtomicOp, ty, sp, id, ains, 0ULL, aop, ordCode, 0U);
                m_state = an;
                return an;
            }
        }
        if (!m_isKernel
            && (tk == TargetKind::ArcBoxNew || tk == TargetKind::ArcBoxClone || tk == TargetKind::ArcBoxDowngrade
                || tk == TargetKind::ArcBoxStrongCount || tk == TargetKind::ArcBoxWeakCount
                || tk == TargetKind::WeakBoxStrongCount || tk == TargetKind::WeakBoxWeakCount
                || tk == TargetKind::ArcBoxPtrEq || tk == TargetKind::WeakBoxPtrEq || tk == TargetKind::ArcBoxTryUnwrap
                || tk == TargetKind::WeakBoxNew || tk == TargetKind::WeakBoxClone || tk == TargetKind::WeakBoxUpgrade
                || tk == TargetKind::WeakLockNew || tk == TargetKind::BuiltinErrorTraceLen
                || tk == TargetKind::BuiltinErrorTracePrint)) {
            uint32_t aop = 0U;
            bool moveArg0 = false;
            bool placeArgs = false;
            if (tk == TargetKind::ArcBoxNew) {
                aop = 0U;
                moveArg0 = true;
            } else if (tk == TargetKind::ArcBoxClone) {
                aop = 1U;
                placeArgs = true;
            } else if (tk == TargetKind::ArcBoxDowngrade) {
                aop = 2U;
                placeArgs = true;
            } else if (tk == TargetKind::ArcBoxStrongCount || tk == TargetKind::WeakBoxStrongCount) {
                aop = 3U;
                placeArgs = true;
            } else if (tk == TargetKind::ArcBoxWeakCount) {
                aop = 4U;
                placeArgs = true;
            } else if (tk == TargetKind::WeakBoxWeakCount) {
                aop = 5U;
                placeArgs = true;
            } else if (tk == TargetKind::ArcBoxPtrEq || tk == TargetKind::WeakBoxPtrEq) {
                aop = 6U;
                placeArgs = true;
            } else if (tk == TargetKind::ArcBoxTryUnwrap) {
                aop = 7U;
                moveArg0 = true;
            } else if (tk == TargetKind::WeakBoxNew) {
                aop = 8U;
            } else if (tk == TargetKind::WeakBoxClone) {
                aop = 9U;
                placeArgs = true;
            } else if (tk == TargetKind::WeakBoxUpgrade) {
                aop = 10U;
                placeArgs = true;
            } else if (tk == TargetKind::WeakLockNew) {
                aop = 11U;
                moveArg0 = true;
            } else if (tk == TargetKind::BuiltinErrorTraceLen) {
                aop = 12U;
            } else {
                aop = 13U;
            }
            std::vector<RvsdgNodeId> ains;
            ains.reserve(1U + c);
            ains.push_back(kInvalidRvsdgNode);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId ae = m_ast.a[listItem(s, i)];
                RvsdgNodeId av = kInvalidRvsdgNode;
                if (moveArg0 && i == 0U) {
                    av = lowerMoveOrExpr(region, ae);
                } else {
                    if (placeArgs) {
                        av = tryLowerPlaceRef(region, ae);
                    }
                    if (av == kInvalidRvsdgNode) {
                        av = lowerExpr(region, ae);
                    }
                }
                if (av == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                ains.push_back(av);
            }
            ains[0] = m_state;
            const RvsdgNodeId an = m_graph.addNode(region, RvsdgOp::ArcOp, ty, sp, id, ains, 0ULL, aop, 0U, 0U);
            m_state = an;
            return an;
        }
        if (!m_isKernel && (tk == TargetKind::ArcBoxWithRef || tk == TargetKind::ArcBoxWithMut) && c == 2U) {
            const NodeId arcExpr = m_ast.a[listItem(s, 0U)];
            const NodeId fnExpr = m_ast.a[listItem(s, 1U)];
            if (fnExpr != kInvalidNode && m_ast.kinds[fnExpr] == NodeKind::LambdaExpr
                && (m_ast.flags[fnExpr] & kFlagOwn) == 0U && m_sema.nodeTargetKinds[fnExpr] == TargetKind::Lambda) {
                const uint32_t lamId = m_sema.nodeTargets[fnExpr];
                if (lamId < m_sema.lambdas.size()) {
                    const auto& lam = m_sema.lambdas[lamId];
                    if (lam.errorType == kErrorType && lam.params.size() == 1U) {
                        RvsdgNodeId arcVal = tryLowerPlaceRef(region, arcExpr);
                        if (arcVal == kInvalidRvsdgNode) {
                            arcVal = lowerExpr(region, arcExpr);
                        }
                        if (arcVal != kInvalidRvsdgNode) {
                            const bool isMut = (tk == TargetKind::ArcBoxWithMut);
                            const uint32_t paramLid = lam.params[0].localId;
                            const TypeId innerTy = lam.params[0].type;
                            const TypeId cbRetTy = lam.returnType;
                            const bool wantCbVal = (cbRetTy != kUnitType && cbRetTy != kNeverType);
                            const RvsdgNodeId savedState = m_state;
                            const RvsdgRegionId subReg = m_graph.addRegion(RvsdgRegionKind::ArcWith, region);
                            const RvsdgNodeId subSt =
                                m_graph.addNode(subReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
                            std::vector<RvsdgNodeId> subArgs = {subSt};
                            const size_t ssaMark = m_ssaTrail.size();
                            m_state = subSt;
                            if (paramLid != 0U && paramLid < m_sema.locals.size()) {
                                const RvsdgNodeId pArg =
                                    m_graph.addNode(subReg, RvsdgOp::RegionArg, innerTy, sp, fnExpr, {}, 0ULL, paramLid,
                                                    0U, kRvsdgFlagPure);
                                subArgs.push_back(pArg);
                                if (isMut || isMutLocal(paramLid) || m_sema.types.isInteriorMut(innerTy)
                                    || m_sema.types.needsDrop(innerTy)) {
                                    markMutLocal(paramLid);
                                    (void)ensureLocalAlloc(paramLid, innerTy, sp, fnExpr);
                                    m_state = m_graph.addNode(subReg, RvsdgOp::LocalStore, kUnitType, sp, fnExpr,
                                                              {m_state, pArg}, 0ULL, paramLid, 0U, 0U);
                                } else {
                                    setLocalSsa(paramLid, pArg);
                                }
                            }
                            m_graph.setRegionArgs(subReg, subArgs);
                            const NodeId lbody = m_ast.d[fnExpr];
                            const RvsdgNodeId bodyVal = (lbody != kInvalidNode && m_ast.kinds[lbody] == NodeKind::Block)
                                ? lowerBlock(subReg, lbody, wantCbVal)
                                : lowerValueExpr(subReg, lbody, wantCbVal);
                            std::vector<RvsdgNodeId> subRes = {m_state};
                            if (wantCbVal && bodyVal != kInvalidRvsdgNode) {
                                subRes.push_back(bodyVal);
                            }
                            m_graph.setRegionResults(subReg, subRes);
                            unwindLocalSsa(ssaMark);
                            const RvsdgNodeId awNode =
                                m_graph.addNode(region, RvsdgOp::ArcWith, ty, sp, id, {savedState, arcVal},
                                                isMut ? 1ULL : 0ULL, subReg, paramLid, 0U);
                            m_graph.regionOwnerNodes[subReg] = awNode;
                            m_state = awNode;
                            return awNode;
                        }
                    }
                }
            }
            RvsdgNodeId arcVal = tryLowerPlaceRef(region, arcExpr);
            if (arcVal == kInvalidRvsdgNode) {
                arcVal = lowerExpr(region, arcExpr);
            }
            const RvsdgNodeId fnVal = lowerExpr(region, fnExpr);
            if (arcVal != kInvalidRvsdgNode && fnVal != kInvalidRvsdgNode) {
                const bool isMut = (tk == TargetKind::ArcBoxWithMut);
                const RvsdgNodeId awNode =
                    m_graph.addNode(region, RvsdgOp::ArcWith, ty, sp, id, {m_state, arcVal, fnVal}, isMut ? 1ULL : 0ULL,
                                    kInvalidRvsdgRegion, 0U, 0U);
                m_state = awNode;
                return awNode;
            }
        }
        if (tk == TargetKind::LinearUnpack && c == 1U) {
            const RvsdgNodeId av = lowerMoveOrExpr(region, m_ast.a[listItem(s, 0U)]);
            if (av == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const TypeId stTy = m_sema.nodeTargets[id];
            if (m_sema.types.kindOf(stTy) == TypeKind::Struct) {
                const auto& fields = m_sema.types.structInfo(stTy).fields;
                const bool needDrop = (!m_isKernel) && m_sema.types.needsDrop(stTy);
                const uint8_t projFl =
                    needDrop ? static_cast<uint8_t>(kRvsdgFlagPure | kRvsdgFlagDestructure) : kRvsdgFlagPure;
                RvsdgNodeId res = kInvalidRvsdgNode;
                if (fields.empty()) {
                    res = m_graph.addNode(region, RvsdgOp::ConstZero, ty, sp, id, {}, 0ULL, 0U, 0U, kRvsdgFlagPure);
                } else if (fields.size() == 1U) {
                    res = m_graph.addNode(region, RvsdgOp::FieldProj, ty, sp, id, {av}, 0ULL, 0U, 0U, projFl);
                } else {
                    std::vector<RvsdgNodeId> fvals;
                    fvals.reserve(fields.size());
                    for (uint32_t fi = 0U; fi < fields.size(); ++fi) {
                        fvals.push_back(m_graph.addNode(region, RvsdgOp::FieldProj, fields[fi].type, sp, id, {av}, 0ULL,
                                                        fi, 0U, projFl));
                    }
                    const uint8_t tfl = (!m_isKernel && m_sema.types.needsDrop(ty)) ? 0U : kRvsdgFlagPure;
                    res = m_graph.addNode(region, RvsdgOp::TupleConstruct, ty, sp, id, fvals, 0ULL, 0U, 0U, tfl);
                }
                if (needDrop) {
                    m_state =
                        m_graph.addNode(region, RvsdgOp::DropValue, kUnitType, sp, id, {m_state, av}, 0ULL, 1U, 0U, 0U);
                }
                return res;
            }
        }
        if (tk == TargetKind::BuiltinAssert && c == 1U) {
            const RvsdgNodeId cond = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
            if (cond != kInvalidRvsdgNode) {
                const RvsdgNodeId an =
                    m_graph.addNode(region, RvsdgOp::Assert, ty, sp, id, {m_state, cond}, 0, 0, 0, 0);
                m_state = an;
                return an;
            }
            return kInvalidRvsdgNode;
        }
        if ((tk == TargetKind::SliceAsView || tk == TargetKind::SliceAsMut) && c == 1U) {
            const NodeId argExpr = m_ast.a[listItem(s, 0U)];
            TypeId argTy = m_sema.nodeTypes[argExpr];
            while (m_sema.types.kindOf(argTy) == TypeKind::Distinct) {
                argTy = m_sema.types.distinctInfo(argTy).underlying;
            }
            RvsdgNodeId aref = (m_sema.types.kindOf(argTy) == TypeKind::Array)
                ? tryLowerPlaceRefEx(region, argExpr, tk == TargetKind::SliceAsView)
                : kInvalidRvsdgNode;
            if (aref == kInvalidRvsdgNode) {
                aref = lowerExpr(region, argExpr);
            }
            if (aref != kInvalidRvsdgNode) {
                return m_graph.addNode(region, RvsdgOp::SliceFromArray, ty, sp, id, {aref}, 0, 0, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        }
        if (tk == TargetKind::FmtString || tk == TargetKind::FmtTempStr || tk == TargetKind::FmtTo) {
            const uint32_t fkind = (tk == TargetKind::FmtString) ? 0U : (tk == TargetKind::FmtTempStr ? 1U : 2U);
            const uint32_t argStart = (fkind == 2U) ? 2U : 1U;
            std::vector<RvsdgNodeId> fins;
            fins.reserve(1U + c);
            fins.push_back(kInvalidRvsdgNode);
            if (fkind == 2U && c >= 1U) {
                const NodeId dstExpr = m_ast.a[listItem(s, 0U)];
                RvsdgNodeId dst = kInvalidRvsdgNode;
                if (dstExpr != kInvalidNode && dstExpr < m_sema.nodeTypes.size()) {
                    TypeId u0 = m_sema.nodeTypes[dstExpr];
                    while (m_sema.types.kindOf(u0) == TypeKind::Distinct) {
                        u0 = m_sema.types.distinctInfo(u0).underlying;
                    }
                    if (m_sema.types.kindOf(u0) == TypeKind::Array) {
                        dst = tryLowerPlaceRef(region, dstExpr);
                        if (dst == kInvalidRvsdgNode) {
                            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
                            m_state = on;
                            return on;
                        }
                    }
                }
                if (dst == kInvalidRvsdgNode) {
                    dst = lowerExpr(region, dstExpr);
                }
                if (dst == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                fins.push_back(dst);
            }
            for (uint32_t ai = argStart; ai < c; ++ai) {
                const RvsdgNodeId av = lowerExpr(region, m_ast.a[listItem(s, ai)]);
                if (av == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                fins.push_back(av);
            }
            fins[0] = m_state;
            const RvsdgNodeId fnNode =
                m_graph.addNode(region, RvsdgOp::FmtCall, ty, sp, id, fins, 0, m_sema.nodeTargets[id], fkind, 0);
            m_state = fnNode;
            return fnNode;
        }
        if (tk == TargetKind::BumpArenaNew && c == 1U) {
            const RvsdgNodeId cap = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
            if (cap != kInvalidRvsdgNode) {
                const RvsdgNodeId bn =
                    m_graph.addNode(region, RvsdgOp::BumpArenaNew, ty, sp, id, {m_state, cap}, 0, 0, 0, 0);
                m_state = bn;
                return bn;
            }
            return kInvalidRvsdgNode;
        }
        if (tk == TargetKind::BumpArenaReset && c == 1U) {
            const RvsdgNodeId aref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            if (aref != kInvalidRvsdgNode) {
                const RvsdgNodeId rn =
                    m_graph.addNode(region, RvsdgOp::BumpArenaReset, ty, sp, id, {m_state, aref}, 0, 0, 0, 0);
                m_state = rn;
                return rn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::BumpArenaUsedBytes || tk == TargetKind::BumpArenaCapacity
             || tk == TargetKind::BumpArenaRemaining)
            && c == 1U) {
            const NodeId argExpr = m_ast.a[listItem(s, 0U)];
            RvsdgNodeId av = tryLowerPlaceRef(region, argExpr);
            if (av == kInvalidRvsdgNode) {
                av = lowerExpr(region, argExpr);
            }
            if (av != kInvalidRvsdgNode) {
                const uint32_t qk =
                    (tk == TargetKind::BumpArenaUsedBytes) ? 0U : (tk == TargetKind::BumpArenaCapacity ? 1U : 2U);
                return m_graph.addNode(region, RvsdgOp::BumpArenaQuery, ty, sp, id, {m_state, av}, 0, qk, 0, 0);
            }
            return kInvalidRvsdgNode;
        }
        if (tk == TargetKind::IdNull && c == 0U) {
            return m_graph.addNode(region, RvsdgOp::ConstZero, ty, sp, id, {}, 0, 0, 0, kRvsdgFlagPure);
        }
        if (tk == TargetKind::TableNew && c == 1U) {
            const RvsdgNodeId cap = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
            if (cap != kInvalidRvsdgNode) {
                const RvsdgNodeId tn =
                    m_graph.addNode(region, RvsdgOp::TableNew, ty, sp, id, {m_state, cap}, 0, 0, 0, 0);
                m_state = tn;
                return tn;
            }
            return kInvalidRvsdgNode;
        }
        if ((tk == TargetKind::TableLen || tk == TargetKind::TableCapacity || tk == TargetKind::TableIsEmpty)
            && c == 1U) {
            const NodeId tblExpr = m_ast.a[listItem(s, 0U)];
            RvsdgNodeId tref = tryLowerPlaceRef(region, tblExpr);
            if (tref == kInvalidRvsdgNode) {
                tref = lowerExpr(region, tblExpr);
            }
            if (tref != kInvalidRvsdgNode) {
                const uint32_t qk = (tk == TargetKind::TableLen) ? 0U : (tk == TargetKind::TableCapacity ? 1U : 2U);
                return m_graph.addNode(region, RvsdgOp::TableQuery, ty, sp, id, {m_state, tref}, 0, qk, 0, 0);
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::TableClear && c == 1U) {
            const RvsdgNodeId tref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            if (tref != kInvalidRvsdgNode) {
                const RvsdgNodeId cn = m_graph.addNode(region, RvsdgOp::TableClear, ty, sp, id, {m_state, tref}, 0,
                                                       m_sema.nodeTargets[id], 0, 0);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::TableReserve && c == 2U) {
            const RvsdgNodeId tref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId extra = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (tref != kInvalidRvsdgNode && extra != kInvalidRvsdgNode) {
                const RvsdgNodeId rn = m_graph.addNode(region, RvsdgOp::TableReserve, ty, sp, id,
                                                       {m_state, tref, extra}, 0, m_sema.nodeTargets[id], 0, 0);
                m_state = rn;
                return rn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::TableInsert || tk == TargetKind::TablePush) && c == 2U) {
            const RvsdgNodeId tref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId rowVal = lowerMoveOrExpr(region, m_ast.a[listItem(s, 1U)]);
            if (tref != kInvalidRvsdgNode && rowVal != kInvalidRvsdgNode) {
                const uint32_t isPush = (tk == TargetKind::TablePush) ? 1U : 0U;
                const RvsdgNodeId in = m_graph.addNode(region, RvsdgOp::TableInsert, ty, sp, id,
                                                       {m_state, tref, rowVal}, 0, m_sema.nodeTargets[id], isPush, 0);
                m_state = in;
                return in;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::TableRemove && c == 2U) {
            const RvsdgNodeId tref = tryLowerPlaceRef(region, m_ast.a[listItem(s, 0U)]);
            const RvsdgNodeId idv = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (tref != kInvalidRvsdgNode && idv != kInvalidRvsdgNode) {
                const RvsdgNodeId rn = m_graph.addNode(region, RvsdgOp::TableRemove, ty, sp, id, {m_state, tref, idv},
                                                       0, m_sema.nodeTargets[id], 0, 0);
                m_state = rn;
                return rn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if ((tk == TargetKind::TableIsAlive || tk == TargetKind::TableGet) && c == 2U) {
            const NodeId tblExpr = m_ast.a[listItem(s, 0U)];
            RvsdgNodeId tref = tryLowerPlaceRef(region, tblExpr);
            if (tref == kInvalidRvsdgNode) {
                tref = lowerExpr(region, tblExpr);
            }
            const RvsdgNodeId idv = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
            if (tref != kInvalidRvsdgNode && idv != kInvalidRvsdgNode) {
                const uint32_t isGet = (tk == TargetKind::TableGet) ? 1U : 0U;
                return m_graph.addNode(region, RvsdgOp::TableGet, ty, sp, id, {m_state, tref, idv}, 0,
                                       m_sema.nodeTargets[id], isGet, 0);
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (!m_isKernel && tk == TargetKind::ScopeSpawn) {
            const uint32_t sidx = m_sema.nodeTargets[id];
            if (sidx < m_sema.scopeSpawns.size() && c >= 1U) {
                const auto& spInfo = m_sema.scopeSpawns[sidx];
                const RvsdgNodeId scVal = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
                if (scVal == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                const bool isDirectLam = (spInfo.directLambdaId != std::numeric_limits<uint32_t>::max());
                if (isDirectLam) {
                    const RvsdgNodeId cn =
                        m_graph.addNode(region, RvsdgOp::ConcOp, ty, sp, id, {m_state, scVal}, 1ULL, 0U, sidx, 0U);
                    m_state = cn;
                    return cn;
                }
                const RvsdgNodeId fnVal = lowerExpr(region, spInfo.fnArgExpr);
                if (fnVal == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::ConcOp, ty, sp, id, {m_state, scVal, fnVal}, 0ULL, 0U, sidx, 0U);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (!m_isKernel && tk == TargetKind::TaskJoin && c == 1U) {
            const RvsdgNodeId tv = lowerMoveOrExpr(region, m_ast.a[listItem(s, 0U)]);
            if (tv == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const RvsdgNodeId cn = m_graph.addNode(region, RvsdgOp::ConcOp, ty, sp, id, {m_state, tv}, 0ULL, 1U,
                                                   m_sema.nodeTargets[id], 0U);
            m_state = cn;
            return cn;
        }
        if (!m_isKernel && (tk == TargetKind::ScopeCancel || tk == TargetKind::ScopeCancelled) && c == 1U) {
            const RvsdgNodeId sv = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
            if (sv == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const uint32_t sub = (tk == TargetKind::ScopeCancel) ? 2U : 3U;
            const RvsdgNodeId cn =
                m_graph.addNode(region, RvsdgOp::ConcOp, ty, sp, id, {m_state, sv}, 0ULL, sub, 0U, 0U);
            m_state = cn;
            return cn;
        }
        if (!m_isKernel && tk == TargetKind::ThreadSpawn) {
            const uint32_t tspIdx = m_sema.nodeTargets[id];
            if (tspIdx < m_sema.threadSpawns.size()) {
                const auto& tsp = m_sema.threadSpawns[tspIdx];
                RvsdgNodeId stSz = kInvalidRvsdgNode;
                if (tsp.stackSizeExpr != kInvalidNode) {
                    stSz = lowerExpr(region, tsp.stackSizeExpr);
                } else {
                    stSz = m_graph.addNode(region, RvsdgOp::ConstInt, kUSizeType, sp, id, {}, 0ULL, 0U, 0U,
                                           kRvsdgFlagPure);
                }
                if (stSz == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::ConcOp, ty, sp, id, {m_state, stSz}, 0ULL, 4U, tspIdx, 0U);
                m_state = cn;
                return cn;
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (!m_isKernel && (tk == TargetKind::JoinHandleJoin || tk == TargetKind::JoinHandleIsFinished) && c == 1U) {
            const RvsdgNodeId hv = (tk == TargetKind::JoinHandleJoin)
                ? lowerMoveOrExpr(region, m_ast.a[listItem(s, 0U)])
                : lowerExpr(region, m_ast.a[listItem(s, 0U)]);
            if (hv == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const uint32_t sub = (tk == TargetKind::JoinHandleJoin) ? 5U : 6U;
            const RvsdgNodeId cn = m_graph.addNode(region, RvsdgOp::ConcOp, ty, sp, id, {m_state, hv}, 0ULL, sub,
                                                   m_sema.nodeTargets[id], 0U);
            m_state = cn;
            return cn;
        }
        if (!m_isKernel && (tk == TargetKind::TableEach || tk == TargetKind::TableParEach)) {
            const uint32_t teIdx = m_sema.nodeTargets[id];
            if (teIdx < m_sema.tableEaches.size()) {
                const auto& te = m_sema.tableEaches[teIdx];
                const RvsdgNodeId tref = tryLowerPlaceRef(region, te.tableExpr);
                if (tref != kInvalidRvsdgNode && te.lambdaExpr != kInvalidNode
                    && m_sema.nodeTargetKinds[te.lambdaExpr] == TargetKind::Lambda) {
                    const uint32_t lamIdx = m_sema.nodeTargets[te.lambdaExpr];
                    if (lamIdx < m_sema.lambdas.size()) {
                        const RvsdgNodeId savedState = m_state;
                        const RvsdgRegionId bReg = m_graph.addRegion(RvsdgRegionKind::Scope, region);
                        const RvsdgNodeId bSt = m_graph.addNode(bReg, RvsdgOp::StateToken, kUnitType, sp, id, {});
                        std::vector<RvsdgNodeId> bArgs = {bSt};
                        const size_t ssaMark = m_ssaTrail.size();
                        m_state = bSt;
                        const auto& lparams = m_sema.lambdas[lamIdx].params;
                        for (size_t pi = 0; pi < lparams.size(); ++pi) {
                            const uint32_t plid = lparams[pi].localId;
                            const TypeId pty = lparams[pi].type;
                            const bool isInout = (lparams[pi].mode == ParamMode::Inout);
                            const RvsdgNodeId pArg = m_graph.addNode(bReg, RvsdgOp::RegionArg, pty, sp, id, {}, 0ULL,
                                                                     plid, static_cast<uint32_t>(pi), kRvsdgFlagPure);
                            bArgs.push_back(pArg);
                            if (plid != 0U && plid < m_sema.locals.size()) {
                                if (isInout || isMutLocal(plid) || m_sema.types.isInteriorMut(pty)
                                    || m_sema.types.needsDrop(pty)) {
                                    markMutLocal(plid);
                                    (void)ensureLocalAlloc(plid, pty, sp, id);
                                    m_state = m_graph.addNode(bReg, RvsdgOp::LocalStore, kUnitType, sp, id,
                                                              {m_state, pArg}, 0ULL, plid, 0U, 0U);
                                } else {
                                    setLocalSsa(plid, pArg);
                                }
                            }
                        }
                        m_graph.setRegionArgs(bReg, bArgs);
                        const NodeId lbody = m_ast.d[te.lambdaExpr];
                        if (lbody != kInvalidNode && m_ast.kinds[lbody] == NodeKind::Block) {
                            (void)lowerBlock(bReg, lbody, false);
                        } else {
                            (void)lowerValueExpr(bReg, lbody, false);
                        }
                        m_graph.setRegionResults(bReg, {m_state});
                        unwindLocalSsa(ssaMark);
                        const uint64_t isPar = (tk == TargetKind::TableParEach) ? 1ULL : 0ULL;
                        const RvsdgNodeId ten = m_graph.addNode(region, RvsdgOp::TableEach, kUnitType, sp, id,
                                                                {savedState, tref}, isPar, bReg, teIdx, 0U);
                        m_graph.regionOwnerNodes[bReg] = ten;
                        m_state = ten;
                        return ten;
                    }
                }
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (!m_isKernel && tk == TargetKind::KernelDispatchCpu) {
            const uint32_t kIdx = m_sema.nodeTargets[id];
            if (kIdx < m_sema.kernels.size() && c >= 2U) {
                const RvsdgNodeId gridVal = lowerExpr(region, m_ast.a[listItem(s, 1U)]);
                if (gridVal == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                std::vector<RvsdgNodeId> kdIns;
                kdIns.reserve(static_cast<size_t>(c));
                kdIns.push_back(kInvalidRvsdgNode);
                kdIns.push_back(gridVal);
                uint32_t callArgIdx = 2U;
                bool allKdOk = true;
                for (const auto& kb : m_sema.kernels[kIdx].bindings) {
                    if (kb.kind != KernelParamBinding::Kind::PushConstant
                        && kb.kind != KernelParamBinding::Kind::StorageRead
                        && kb.kind != KernelParamBinding::Kind::StorageReadWrite) {
                        continue;
                    }
                    if (callArgIdx >= c) {
                        allKdOk = false;
                        break;
                    }
                    const RvsdgNodeId av = lowerExpr(region, m_ast.a[listItem(s, callArgIdx)]);
                    ++callArgIdx;
                    if (av == kInvalidRvsdgNode) {
                        return kInvalidRvsdgNode;
                    }
                    kdIns.push_back(av);
                }
                if (allKdOk) {
                    kdIns[0] = m_state;
                    const RvsdgNodeId kdn = m_graph.addNode(region, RvsdgOp::KernelDispatchCpu, kUnitType, sp, id,
                                                            kdIns, 0ULL, kIdx, 0U, 0U);
                    m_state = kdn;
                    return kdn;
                }
            }
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
            m_state = on;
            return on;
        }
        if (tk == TargetKind::OptionSome && c == 1U) {
            const RvsdgNodeId pv = lowerMoveOrExpr(region, m_ast.a[listItem(s, 0U)]);
            if (pv == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            const uint8_t fl = (!m_isKernel && m_sema.types.needsDrop(ty)) ? 0U : kRvsdgFlagPure;
            return m_graph.addNode(region, RvsdgOp::EnumConstruct, ty, sp, id, {pv}, 0, 1U, 0, fl);
        }
        if (tk == TargetKind::EnumVariant) {
            std::vector<RvsdgNodeId> pvals;
            pvals.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                const RvsdgNodeId pv = lowerMoveOrExpr(region, m_ast.a[listItem(s, i)]);
                if (pv == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                pvals.push_back(pv);
            }
            const uint8_t fl = (!m_isKernel && m_sema.types.needsDrop(ty)) ? 0U : kRvsdgFlagPure;
            return m_graph.addNode(region, RvsdgOp::EnumConstruct, ty, sp, id, pvals, 0, m_sema.nodeTargets[id], 0, fl);
        }

        if (tk == TargetKind::Fn) {
            const uint32_t calleeFnIdx = m_sema.nodeTargets[id];
            if (!m_isKernel && calleeFnIdx < m_sema.fns.size() && m_sema.fns[calleeFnIdx].isExternC) {
                std::vector<RvsdgNodeId> callInputs;
                callInputs.reserve(1U + c);
                callInputs.push_back(kInvalidRvsdgNode);
                const auto& params = m_sema.fns[calleeFnIdx].params;
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId argExpr = m_ast.a[listItem(s, i)];
                    const ParamMode pmode = (i < params.size()) ? params[i].mode : ParamMode::In;
                    const TypeId pty = (i < params.size()) ? params[i].type : m_sema.nodeTypes[argExpr];
                    if (isParamPassedByPtr(m_sema.types, pty, pmode)) {
                        const RvsdgNodeId pref = tryLowerPlaceRef(region, argExpr);
                        if (pref == kInvalidRvsdgNode) {
                            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
                            m_state = on;
                            return on;
                        }
                        callInputs.push_back(pref);
                    } else {
                        const RvsdgNodeId v = lowerExpr(region, argExpr);
                        if (v == kInvalidRvsdgNode) {
                            return kInvalidRvsdgNode;
                        }
                        callInputs.push_back(v);
                    }
                }
                callInputs[0] = m_state;
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::CAbiCall, ty, sp, id, callInputs, 0ULL, calleeFnIdx, 0, 0);
                m_state = cn;
                return cn;
            }
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arg = listItem(s, i);
                const NodeId argExpr = m_ast.a[arg];
                const bool isInoutParam = (calleeFnIdx < m_sema.fns.size() && i < m_sema.fns[calleeFnIdx].params.size()
                                           && m_sema.fns[calleeFnIdx].params[i].mode == ParamMode::Inout);
                if (isInoutParam && argExpr != kInvalidNode && argExpr < m_sema.nodeTypes.size()
                    && m_sema.types.needsDrop(m_sema.nodeTypes[argExpr])) {
                    const bool isDirectLocal = m_ast.kinds[argExpr] == NodeKind::IdentExpr
                        && m_sema.nodeTargetKinds[argExpr] == TargetKind::Local
                        && m_sema.nodeTargets[argExpr] < m_sema.locals.size()
                        && !m_sema.locals[m_sema.nodeTargets[argExpr]].isWorkgroup;
                    const bool canRef = (!m_isKernel && isLowerablePlaceRef(argExpr)) || isDirectLocal;
                    if (!canRef) {
                        const RvsdgNodeId on =
                            m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state}, 0, 0, 0, 0);
                        m_state = on;
                        return on;
                    }
                }
            }
            struct CopyBack
            {
                NodeId lhsExpr = kInvalidNode;
                uint32_t tmpLid = 0;
                TypeId argTy = kErrorType;
                bool hasIndex = false;
                NodeId indexNode = kInvalidNode;
                RvsdgNodeId baseVal = kInvalidRvsdgNode;
                RvsdgNodeId idxVal = kInvalidRvsdgNode;
                std::vector<uint32_t> fieldPath;
            };
            std::vector<CopyBack> copyBacks;
            std::vector<RvsdgNodeId> callInputs;
            callInputs.reserve(1U + c);
            callInputs.push_back(kInvalidRvsdgNode);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arg = listItem(s, i);
                const NodeId argExpr = m_ast.a[arg];
                const bool isInoutParam = (calleeFnIdx < m_sema.fns.size() && i < m_sema.fns[calleeFnIdx].params.size()
                                           && m_sema.fns[calleeFnIdx].params[i].mode == ParamMode::Inout);
                const bool isInteriorMutParam = (!m_isKernel && !isInoutParam && calleeFnIdx < m_sema.fns.size()
                                                 && i < m_sema.fns[calleeFnIdx].params.size()
                                                 && m_sema.fns[calleeFnIdx].params[i].mode != ParamMode::Move
                                                 && m_sema.types.isInteriorMut(m_sema.fns[calleeFnIdx].params[i].type));
                if (isInteriorMutParam) {
                    const RvsdgNodeId placeRef = tryLowerPlaceRef(region, argExpr);
                    if (placeRef != kInvalidRvsdgNode) {
                        callInputs.push_back(placeRef);
                        continue;
                    }
                }
                if (isInoutParam) {
                    if (!m_isKernel) {
                        const RvsdgNodeId placeRef = tryLowerPlaceRef(region, argExpr);
                        if (placeRef != kInvalidRvsdgNode) {
                            callInputs.push_back(placeRef);
                            continue;
                        }
                        if (m_graph.regionTerminates[region] != 0) {
                            return kInvalidRvsdgNode;
                        }
                    }
                    if (argExpr != kInvalidNode && m_ast.kinds[argExpr] == NodeKind::IdentExpr
                        && m_sema.nodeTargetKinds[argExpr] == TargetKind::Local) {
                        const uint32_t lid = m_sema.nodeTargets[argExpr];
                        if (lid < m_sema.locals.size() && !m_sema.locals[lid].isWorkgroup) {
                            (void)ensureLocalAlloc(lid, m_sema.locals[lid].type, m_ast.spans[argExpr], argExpr);
                            callInputs.push_back(m_graph.addNode(region, RvsdgOp::LocalRef, m_sema.locals[lid].type,
                                                                 m_ast.spans[argExpr], argExpr, {}, 0, lid, 0,
                                                                 kRvsdgFlagPure));
                            continue;
                        }
                    }
                    // Peel outer field/tuple projections to check for an indexed lvalue and evaluate index once.
                    std::vector<uint32_t> fieldPathRev;
                    std::vector<NodeId> projNodesRev;
                    NodeId cur = argExpr;
                    bool pathValid = true;
                    while (
                        cur != kInvalidNode
                        && (m_ast.kinds[cur] == NodeKind::FieldExpr || m_ast.kinds[cur] == NodeKind::TupleIndexExpr)) {
                        const NodeId base = m_ast.a[cur];
                        const TypeId bt = m_sema.nodeTypes[base];
                        if (m_ast.kinds[cur] == NodeKind::FieldExpr
                            && m_sema.nodeTargetKinds[cur] == TargetKind::SimdLane) {
                            fieldPathRev.push_back(m_sema.nodeTargets[cur]);
                            projNodesRev.push_back(cur);
                        } else if (m_ast.kinds[cur] == NodeKind::FieldExpr
                                   && m_sema.types.kindOf(bt) == TypeKind::Struct) {
                            const auto& si = m_sema.types.structInfo(bt);
                            uint32_t fIdx = std::numeric_limits<uint32_t>::max();
                            for (uint32_t fi = 0; fi < si.fields.size(); ++fi) {
                                if (si.fields[fi].name == m_ast.names[cur]) {
                                    fIdx = fi;
                                    break;
                                }
                            }
                            if (fIdx == std::numeric_limits<uint32_t>::max()) {
                                pathValid = false;
                                break;
                            }
                            fieldPathRev.push_back(fIdx);
                            projNodesRev.push_back(cur);
                        } else if (m_ast.kinds[cur] == NodeKind::TupleIndexExpr) {
                            uint64_t tupIdx = 0;
                            if (!parseIntLiteralU64(m_strings.view(m_ast.names[cur]), tupIdx)) {
                                pathValid = false;
                                break;
                            }
                            fieldPathRev.push_back(static_cast<uint32_t>(tupIdx));
                            projNodesRev.push_back(cur);
                        } else {
                            pathValid = false;
                            break;
                        }
                        cur = base;
                    }
                    std::reverse(fieldPathRev.begin(), fieldPathRev.end());

                    RvsdgNodeId initVal = kInvalidRvsdgNode;
                    CopyBack cb;
                    cb.lhsExpr = argExpr;
                    cb.argTy = m_sema.nodeTypes[argExpr];
                    if (pathValid && cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::IndexExpr) {
                        const NodeId baseNode = m_ast.a[cur];
                        const NodeId idxNode = m_ast.b[cur];
                        RvsdgNodeId baseVal = tryLowerWorkgroupRef(region, baseNode);
                        if (baseVal == kInvalidRvsdgNode) {
                            baseVal = lowerExpr(region, baseNode);
                        }
                        const RvsdgNodeId idxVal = lowerExpr(region, idxNode);
                        if (baseVal == kInvalidRvsdgNode || idxVal == kInvalidRvsdgNode) {
                            return kInvalidRvsdgNode;
                        }
                        if (m_graph.nodeOps[baseVal] == RvsdgOp::TableCol) {
                            m_graph.nodeAux2[baseVal] = 1U;
                        }
                        initVal = m_graph.addNode(region, RvsdgOp::IndexLoad, m_sema.nodeTypes[cur], m_ast.spans[cur],
                                                  cur, {m_state, baseVal, idxVal}, 0, 0, 0, 0);
                        for (size_t pi = projNodesRev.size(); pi-- > 0;) {
                            const NodeId pn = projNodesRev[pi];
                            const uint32_t fIdx = fieldPathRev[projNodesRev.size() - 1U - pi];
                            const TypeId pTy = m_sema.nodeTypes[pn];
                            const Span pSp = m_ast.spans[pn];
                            if (m_ast.kinds[pn] == NodeKind::FieldExpr
                                && m_sema.nodeTargetKinds[pn] == TargetKind::SimdLane) {
                                initVal = m_graph.addNode(region, RvsdgOp::SimdExtract, pTy, pSp, pn, {initVal}, 0,
                                                          fIdx, 0, kRvsdgFlagPure);
                            } else if (m_ast.kinds[pn] == NodeKind::FieldExpr) {
                                initVal = m_graph.addNode(region, RvsdgOp::FieldProj, pTy, pSp, pn, {initVal}, 0, fIdx,
                                                          0, kRvsdgFlagPure);
                            } else {
                                initVal = m_graph.addNode(region, RvsdgOp::TupleProj, pTy, pSp, pn, {initVal}, 0, fIdx,
                                                          0, kRvsdgFlagPure);
                            }
                        }
                        cb.hasIndex = true;
                        cb.indexNode = cur;
                        cb.baseVal = baseVal;
                        cb.idxVal = idxVal;
                        cb.fieldPath = std::move(fieldPathRev);
                    } else {
                        initVal = lowerExpr(region, argExpr);
                    }
                    if (initVal == kInvalidRvsdgNode) {
                        return kInvalidRvsdgNode;
                    }
                    const uint32_t tmpLid = 0x80000000U + m_nextTempLocal++;
                    cb.tmpLid = tmpLid;
                    (void)m_graph.addNode(m_rootRegion, RvsdgOp::LocalAlloc, cb.argTy, sp, argExpr, {}, 0, tmpLid, 0,
                                          0);
                    m_state = m_graph.addNode(region, RvsdgOp::LocalStore, kUnitType, sp, argExpr, {m_state, initVal},
                                              0, tmpLid, 0, 0);
                    callInputs.push_back(m_graph.addNode(region, RvsdgOp::LocalRef, cb.argTy, sp, argExpr, {}, 0,
                                                         tmpLid, 0, kRvsdgFlagPure));
                    copyBacks.push_back(std::move(cb));
                    continue;
                }
                const bool isInBorrowParam =
                    (calleeFnIdx < m_sema.fns.size() && i < m_sema.fns[calleeFnIdx].params.size()
                     && m_sema.fns[calleeFnIdx].params[i].mode == ParamMode::InBorrow);
                const RvsdgNodeId v = isInBorrowParam ? lowerExpr(region, argExpr) : lowerMoveOrExpr(region, argExpr);
                if (v == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                callInputs.push_back(v);
            }
            callInputs[0] = m_state;
            const RvsdgNodeId cn = m_graph.addNode(region, RvsdgOp::Call, ty, sp, id, callInputs, 0, calleeFnIdx, 0, 0);
            m_state = cn;
            for (const auto& cb : copyBacks) {
                const RvsdgNodeId updatedVal = m_graph.addNode(region, RvsdgOp::LocalLoad, cb.argTy, sp, cb.lhsExpr,
                                                               {m_state}, 0, cb.tmpLid, 0, 0);
                if (cb.hasIndex) {
                    uint32_t fpStart = 0;
                    const auto fpCount = static_cast<uint32_t>(cb.fieldPath.size());
                    if (fpCount > 0) {
                        fpStart = m_graph.addFieldPath(cb.fieldPath);
                    }
                    m_state = m_graph.addNode(region, RvsdgOp::IndexStore, cb.argTy, sp, cb.indexNode,
                                              {m_state, cb.baseVal, cb.idxVal, updatedVal}, 0, fpStart, fpCount, 0);
                } else {
                    lowerAssignToLhs(region, cb.lhsExpr, kInvalidNode, updatedVal, sp, id);
                }
            }
            return cn;
        }

        if (!m_isKernel && tk == TargetKind::ClosureCall) {
            TypeId fnTy = m_sema.nodeTargets[id];
            while (m_sema.types.kindOf(fnTy) == TypeKind::Distinct) {
                fnTy = m_sema.types.distinctInfo(fnTy).underlying;
            }
            if (m_sema.types.kindOf(fnTy) == TypeKind::FnType) {
                const auto& fti = m_sema.types.fnTypeInfo(fnTy);
                const RvsdgNodeId calleeVal = lowerExpr(region, m_ast.c[id]);
                if (calleeVal == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                std::vector<RvsdgNodeId> callInputs;
                callInputs.reserve(2U + c);
                callInputs.push_back(kInvalidRvsdgNode);
                callInputs.push_back(calleeVal);
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId argExpr = m_ast.a[listItem(s, i)];
                    const ParamMode pmode = (i < fti.paramModes.size()) ? fti.paramModes[i] : ParamMode::In;
                    const TypeId pty = (i < fti.paramTypes.size()) ? fti.paramTypes[i] : m_sema.nodeTypes[argExpr];
                    const bool isInout = (pmode == ParamMode::Inout);
                    const bool isIntMut = (!isInout && pmode != ParamMode::Move && m_sema.types.isInteriorMut(pty));
                    if (isInout || isIntMut) {
                        const RvsdgNodeId pref = tryLowerPlaceRef(region, argExpr);
                        if (pref == kInvalidRvsdgNode) {
                            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
                            m_state = on;
                            return on;
                        }
                        callInputs.push_back(pref);
                    } else {
                        const bool isInBorrow = (pmode == ParamMode::InBorrow);
                        const RvsdgNodeId v =
                            isInBorrow ? lowerExpr(region, argExpr) : lowerMoveOrExpr(region, argExpr);
                        if (v == kInvalidRvsdgNode) {
                            return kInvalidRvsdgNode;
                        }
                        callInputs.push_back(v);
                    }
                }
                callInputs[0] = m_state;
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::ClosureCall, ty, sp, id, callInputs, 0ULL, fnTy, 0, 0);
                m_state = cn;
                return cn;
            }
        }
        if (!m_isKernel && tk == TargetKind::CFnCall) {
            TypeId cfnTy = m_sema.nodeTargets[id];
            while (m_sema.types.kindOf(cfnTy) == TypeKind::Distinct) {
                cfnTy = m_sema.types.distinctInfo(cfnTy).underlying;
            }
            if (m_sema.types.kindOf(cfnTy) == TypeKind::CFn) {
                const RvsdgNodeId fnPtr = lowerExpr(region, m_ast.c[id]);
                if (fnPtr == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                std::vector<RvsdgNodeId> callInputs;
                callInputs.reserve(2U + c);
                callInputs.push_back(kInvalidRvsdgNode);
                callInputs.push_back(fnPtr);
                for (uint32_t i = 0; i < c; ++i) {
                    const RvsdgNodeId v = lowerExpr(region, m_ast.a[listItem(s, i)]);
                    if (v == kInvalidRvsdgNode) {
                        return kInvalidRvsdgNode;
                    }
                    callInputs.push_back(v);
                }
                callInputs[0] = m_state;
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::CAbiCall, ty, sp, id, callInputs, 1ULL, cfnTy, 0, 0);
                m_state = cn;
                return cn;
            }
        }
        if (!m_isKernel && tk == TargetKind::CapCall) {
            const uint32_t ccIdx = m_sema.nodeTargets[id];
            if (ccIdx < m_sema.capCalls.size()) {
                const auto& cc = m_sema.capCalls[ccIdx];
                if (cc.capId == kCapClock || cc.capId == kCapRng
                    || (cc.capId < m_sema.caps.size() && !m_sema.caps[cc.capId].isBuiltin
                        && cc.methodIdx < m_sema.caps[cc.capId].methods.size())) {
                    std::vector<RvsdgNodeId> callInputs;
                    callInputs.reserve(1U + c);
                    callInputs.push_back(kInvalidRvsdgNode);
                    const bool hasMethods =
                        (cc.capId < m_sema.caps.size() && cc.methodIdx < m_sema.caps[cc.capId].methods.size());
                    for (uint32_t i = 0; i < c; ++i) {
                        const NodeId argExpr = m_ast.a[listItem(s, i)];
                        const ParamMode pmode =
                            (hasMethods && i < m_sema.caps[cc.capId].methods[cc.methodIdx].params.size())
                            ? m_sema.caps[cc.capId].methods[cc.methodIdx].params[i].mode
                            : ParamMode::In;
                        const TypeId pty = (hasMethods && i < m_sema.caps[cc.capId].methods[cc.methodIdx].params.size())
                            ? m_sema.caps[cc.capId].methods[cc.methodIdx].params[i].type
                            : m_sema.nodeTypes[argExpr];
                        const bool isInout = (pmode == ParamMode::Inout);
                        const bool isIntMut = (!isInout && pmode != ParamMode::Move && m_sema.types.isInteriorMut(pty));
                        if (isInout || isIntMut) {
                            const RvsdgNodeId pref = tryLowerPlaceRef(region, argExpr);
                            if (pref == kInvalidRvsdgNode) {
                                const RvsdgNodeId on =
                                    m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
                                m_state = on;
                                return on;
                            }
                            callInputs.push_back(pref);
                        } else {
                            const bool isInBorrow = (pmode == ParamMode::InBorrow);
                            const RvsdgNodeId v =
                                isInBorrow ? lowerExpr(region, argExpr) : lowerMoveOrExpr(region, argExpr);
                            if (v == kInvalidRvsdgNode) {
                                return kInvalidRvsdgNode;
                            }
                            callInputs.push_back(v);
                        }
                    }
                    callInputs[0] = m_state;
                    const RvsdgNodeId cn =
                        m_graph.addNode(region, RvsdgOp::CapCall, ty, sp, id, callInputs, 0ULL, ccIdx, 0, 0);
                    m_state = cn;
                    return cn;
                }
            }
        }
        if (!m_isKernel
            && (tk == TargetKind::RngRangeU64 || tk == TargetKind::RngUniformU64 || tk == TargetKind::RngUniformI64
                || tk == TargetKind::RngNextF64 || tk == TargetKind::RngNextBool || tk == TargetKind::RngFillBytes)) {
            uint32_t sub = 0U;
            if (tk == TargetKind::RngRangeU64) {
                sub = 0U;
            } else if (tk == TargetKind::RngUniformU64) {
                sub = 1U;
            } else if (tk == TargetKind::RngUniformI64) {
                sub = 2U;
            } else if (tk == TargetKind::RngNextF64) {
                sub = 3U;
            } else if (tk == TargetKind::RngNextBool) {
                sub = 4U;
            } else {
                sub = 5U;
            }
            std::vector<RvsdgNodeId> ins;
            ins.reserve(1U + c);
            ins.push_back(kInvalidRvsdgNode);
            for (uint32_t i = 0; i < c; ++i) {
                const RvsdgNodeId v = lowerExpr(region, m_ast.a[listItem(s, i)]);
                if (v == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                ins.push_back(v);
            }
            ins[0] = m_state;
            const RvsdgNodeId rn = m_graph.addNode(region, RvsdgOp::RngOp, ty, sp, id, ins, 0ULL, sub, 0, 0);
            m_state = rn;
            return rn;
        }
        if (!m_isKernel
            && (tk == TargetKind::CPtrNull || tk == TargetKind::CPtrIsNull || tk == TargetKind::CPtrFromAddr
                || tk == TargetKind::CPtrToAddr || tk == TargetKind::CPtrAsCStr || tk == TargetKind::CPtrOffset
                || tk == TargetKind::CPtrAdd || tk == TargetKind::CPtrSub || tk == TargetKind::CPtrCast
                || tk == TargetKind::CPtrRead || tk == TargetKind::CPtrWrite)) {
            uint32_t sub = 0U;
            uint32_t pty = 0U;
            if (tk == TargetKind::CPtrNull) {
                sub = 0U;
            } else if (tk == TargetKind::CPtrFromAddr || tk == TargetKind::CPtrToAddr || tk == TargetKind::CPtrAsCStr
                       || tk == TargetKind::CPtrCast) {
                sub = 1U;
            } else if (tk == TargetKind::CPtrIsNull) {
                sub = 2U;
            } else if (tk == TargetKind::CPtrOffset || tk == TargetKind::CPtrAdd) {
                sub = 3U;
            } else if (tk == TargetKind::CPtrSub) {
                sub = 4U;
            } else if (tk == TargetKind::CPtrRead) {
                sub = 5U;
            } else {
                sub = 6U;
            }
            if ((sub == 3U || sub == 4U || sub == 6U) && c >= 1U) {
                TypeId pArgTy = m_sema.nodeTypes[m_ast.a[listItem(s, 0U)]];
                while (m_sema.types.kindOf(pArgTy) == TypeKind::Distinct) {
                    pArgTy = m_sema.types.distinctInfo(pArgTy).underlying;
                }
                if (m_sema.types.kindOf(pArgTy) == TypeKind::CPtr) {
                    pty = m_sema.types.cPtrInfo(pArgTy).pointee;
                }
            }
            std::vector<RvsdgNodeId> ins;
            ins.reserve(1U + c);
            ins.push_back(kInvalidRvsdgNode);
            for (uint32_t i = 0; i < c; ++i) {
                const RvsdgNodeId v = lowerExpr(region, m_ast.a[listItem(s, i)]);
                if (v == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                ins.push_back(v);
            }
            ins[0] = m_state;
            const RvsdgNodeId cn = m_graph.addNode(region, RvsdgOp::CPtrOp, ty, sp, id, ins, 0ULL, sub, pty, 0);
            m_state = cn;
            return cn;
        }
        if (!m_isKernel
            && (tk == TargetKind::CFnFromFn || tk == TargetKind::CFnNull || tk == TargetKind::CFnIsNull
                || tk == TargetKind::CFnAddr || tk == TargetKind::CFnToPtr || tk == TargetKind::CFnFromPtr
                || tk == TargetKind::CFnFromAddr)) {
            uint32_t sub = 3U;
            uint32_t aux2 = 0U;
            std::vector<RvsdgNodeId> ins;
            ins.push_back(kInvalidRvsdgNode);
            if (tk == TargetKind::CFnFromFn) {
                sub = 0U;
                aux2 = m_sema.nodeTargets[id];
            } else if (tk == TargetKind::CFnNull) {
                sub = 1U;
            } else {
                sub = (tk == TargetKind::CFnIsNull) ? 2U : 3U;
                if (c >= 1U) {
                    const RvsdgNodeId v = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
                    if (v == kInvalidRvsdgNode) {
                        return kInvalidRvsdgNode;
                    }
                    ins.push_back(v);
                }
            }
            ins[0] = m_state;
            const RvsdgNodeId cn = m_graph.addNode(region, RvsdgOp::CFnOp, ty, sp, id, ins, 0ULL, sub, aux2, 0);
            m_state = cn;
            return cn;
        }
        if (!m_isKernel
            && (tk == TargetKind::CStrLen || tk == TargetKind::CStrAsBytes || tk == TargetKind::CStrAsBytesWithNul
                || tk == TargetKind::CStrToStr)) {
            uint32_t sub = 0U;
            if (tk == TargetKind::CStrLen) {
                sub = 0U;
            } else if (tk == TargetKind::CStrAsBytes) {
                sub = 1U;
            } else if (tk == TargetKind::CStrAsBytesWithNul) {
                sub = 2U;
            } else {
                sub = 3U;
            }
            if (c == 1U) {
                const RvsdgNodeId v = lowerExpr(region, m_ast.a[listItem(s, 0U)]);
                if (v == kInvalidRvsdgNode) {
                    return kInvalidRvsdgNode;
                }
                const RvsdgNodeId cn =
                    m_graph.addNode(region, RvsdgOp::CStrOp, ty, sp, id, {m_state, v}, 0ULL, sub, 0, 0);
                m_state = cn;
                return cn;
            }
        }

        const uint32_t lowerArgCount = (tk == TargetKind::SamplerGather && c > 0U) ? (c - 1U) : c;
        std::vector<RvsdgNodeId> argVals;
        argVals.reserve(lowerArgCount);
        for (uint32_t i = 0; i < lowerArgCount; ++i) {
            const NodeId arg = listItem(s, i);
            const NodeId argExpr = m_ast.a[arg];
            RvsdgNodeId v = kInvalidRvsdgNode;
            if (tk == TargetKind::SimdStore && i == 0U && argExpr != kInvalidNode
                && argExpr < m_sema.nodeTypes.size()) {
                TypeId u0 = m_sema.nodeTypes[argExpr];
                while (m_sema.types.kindOf(u0) == TypeKind::Distinct) {
                    u0 = m_sema.types.distinctInfo(u0).underlying;
                }
                const TypeKind k0 = m_sema.types.kindOf(u0);
                if (k0 == TypeKind::Array || k0 == TypeKind::Vec || k0 == TypeKind::TempVec) {
                    v = tryLowerPlaceRef(region, argExpr);
                    if (v == kInvalidRvsdgNode) {
                        const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, {m_state});
                        m_state = on;
                        return on;
                    }
                }
            }
            if (v == kInvalidRvsdgNode) {
                v = lowerExpr(region, argExpr);
            }
            if (v == kInvalidRvsdgNode) {
                return kInvalidRvsdgNode;
            }
            argVals.push_back(v);
        }

        switch (tk) {
        case TargetKind::SliceLen:
            return m_graph.addNode(region, RvsdgOp::SliceLen, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::SliceIsEmpty:
            if (argVals.size() == 1U) {
                const RvsdgNodeId ln = m_graph.addNode(region, RvsdgOp::SliceLen, kUSizeType, sp, id, {argVals[0]}, 0,
                                                       0, 0, kRvsdgFlagPure);
                const RvsdgNodeId zr =
                    m_graph.addNode(region, RvsdgOp::ConstInt, kUSizeType, sp, id, {}, 0ULL, 0, 0, kRvsdgFlagPure);
                return m_graph.addNode(region, RvsdgOp::Eq, ty, sp, id, {ln, zr}, 0, 0, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::BuiltinDivOr:
            return m_graph.addNode(
                region, RvsdgOp::DivOr, ty, sp, id, argVals, 0, 0, 0,
                static_cast<uint8_t>(kRvsdgFlagPure | (m_sema.types.isSignedInt(ty) ? kRvsdgFlagSigned : 0U)));
        case TargetKind::BuiltinRemOr:
            return m_graph.addNode(
                region, RvsdgOp::RemOr, ty, sp, id, argVals, 0, 0, 0,
                static_cast<uint8_t>(kRvsdgFlagPure | (m_sema.types.isSignedInt(ty) ? kRvsdgFlagSigned : 0U)));
        case TargetKind::FloatFma:
        case TargetKind::SimdFma:
            return m_graph.addNode(region, RvsdgOp::FloatFma, ty, sp, id, argVals, 0, 0, 0, fpFlags(ty));
        case TargetKind::FloatMin:
        case TargetKind::SimdMin:
            return m_graph.addNode(region, RvsdgOp::FloatMin, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::FloatMax:
        case TargetKind::SimdMax:
            return m_graph.addNode(region, RvsdgOp::FloatMax, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::FloatSqrt:
        case TargetKind::SimdSqrt:
            return m_graph.addNode(region, RvsdgOp::FloatSqrt, ty, sp, id, argVals, 0, 0, 0, fpFlags(ty));
        case TargetKind::FloatBitsOp:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::Bitcast, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
            }
            {
                std::vector<RvsdgNodeId> ins;
                ins.reserve(1 + argVals.size());
                ins.push_back(m_state);
                ins.insert(ins.end(), argVals.begin(), argVals.end());
                const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, ins);
                m_state = on;
                return on;
            }
        case TargetKind::SimdExtract:
            return m_graph.addNode(region, RvsdgOp::SimdExtract, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::SimdInsert:
            return m_graph.addNode(region, RvsdgOp::SimdInsert, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::SimdFloor:
            return m_graph.addNode(region, RvsdgOp::SimdFloor, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::SimdCeil:
            return m_graph.addNode(region, RvsdgOp::SimdCeil, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::SimdLoad:
            if (argVals.size() == 2U) {
                const RvsdgNodeId n = m_graph.addNode(region, RvsdgOp::SimdLoad, ty, sp, id,
                                                      {m_state, argVals[0], argVals[1]}, 0, 0, 0, 0);
                m_state = n;
                return n;
            }
            return kInvalidRvsdgNode;
        case TargetKind::SimdStore:
            if (argVals.size() == 3U) {
                const RvsdgNodeId n = m_graph.addNode(region, RvsdgOp::SimdStore, ty, sp, id,
                                                      {m_state, argVals[0], argVals[1], argVals[2]}, 0, 0, 0, 0);
                m_state = n;
                return n;
            }
            return kInvalidRvsdgNode;
        case TargetKind::SimdSelect:
            if (argVals.size() == 3U) {
                return m_graph.addNode(region, RvsdgOp::SimdSelect, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::SimdBitmask:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::SimdBitmask, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::SimdAny:
        case TargetKind::SimdAll:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::SimdAnyAll, ty, sp, id, argVals, 0,
                                       tk == TargetKind::SimdAll ? 1U : 0U, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::SimdReduceMin:
        case TargetKind::SimdReduceMax:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::SimdReduceMinMax, ty, sp, id, argVals, 0,
                                       tk == TargetKind::SimdReduceMax ? 1U : 0U, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::SimdTrunc:
        case TargetKind::SimdRound:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::SimdRound, ty, sp, id, argVals, 0,
                                       tk == TargetKind::SimdRound ? 3U : 0U, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::SimdShl:
        case TargetKind::SimdShr:
        case TargetKind::SimdRotl:
        case TargetKind::SimdRotr:
            if (argVals.size() == 2U) {
                const uint32_t sub = (tk == TargetKind::SimdShl) ? 0U
                    : (tk == TargetKind::SimdShr)                ? 1U
                    : (tk == TargetKind::SimdRotl)               ? 2U
                                                                 : 3U;
                return m_graph.addNode(region, RvsdgOp::SimdShift, ty, sp, id, argVals, 0, sub, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::SimdShuffle:
            if (argVals.size() == 2U) {
                return m_graph.addNode(region, RvsdgOp::SimdShuffle, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::GpuMath: {
            const auto mop = static_cast<GpuMathOp>(m_sema.nodeTargets[id]);
            const bool isDeriv = (mop == GpuMathOp::Dpdx || mop == GpuMathOp::Dpdy || mop == GpuMathOp::Fwidth);
            return m_graph.addNode(region, RvsdgOp::GpuMath, ty, sp, id, argVals, 0, m_sema.nodeTargets[id], 0,
                                   isDeriv ? 0U : fpFlags(ty));
        }
        case TargetKind::GpuDiscard: {
            const RvsdgNodeId dn = m_graph.addNode(region, RvsdgOp::GpuDiscard, kUnitType, sp, id, {m_state});
            m_state = dn;
            m_graph.regionTerminates[region] = 1;
            return kInvalidRvsdgNode;
        }
        case TargetKind::GpuNonUniform:
            return m_graph.addNode(region, RvsdgOp::GpuNonUniform, ty, sp, id, argVals, 0, 0, 0, 0);
        case TargetKind::SamplerSample:
            return m_graph.addNode(region, RvsdgOp::SamplerSample, ty, sp, id, argVals, 0, m_sema.nodeTargets[id], 0,
                                   0);
        case TargetKind::SamplerSampleLod:
            return m_graph.addNode(region, RvsdgOp::SamplerSampleLod, ty, sp, id, argVals, 0, m_sema.nodeTargets[id], 0,
                                   0);
        case TargetKind::SamplerSampleGrad:
            return m_graph.addNode(region, RvsdgOp::SamplerSampleGrad, ty, sp, id, argVals, 0, m_sema.nodeTargets[id],
                                   0, 0);
        case TargetKind::SamplerSampleBias:
            return m_graph.addNode(region, RvsdgOp::SamplerSampleBias, ty, sp, id, argVals, 0, m_sema.nodeTargets[id],
                                   0, 0);
        case TargetKind::SamplerGather:
            return m_graph.addNode(region, RvsdgOp::SamplerGather, ty, sp, id, argVals, 0,
                                   m_sema.nodeTargets[id] & 0xFFU, (m_sema.nodeTargets[id] >> 8U) & 0xFFU, 0);
        case TargetKind::SamplerSize:
            return m_graph.addNode(region, RvsdgOp::SamplerSize, ty, sp, id, argVals, 0, m_sema.nodeTargets[id], 0, 0);
        case TargetKind::SamplerTexelFetch:
            return m_graph.addNode(region, RvsdgOp::SamplerTexelFetch, ty, sp, id, argVals, 0, m_sema.nodeTargets[id],
                                   0, 0);
        case TargetKind::SamplerQueryLevels:
            return m_graph.addNode(region, RvsdgOp::SamplerQueryLevels, ty, sp, id, argVals, 0, m_sema.nodeTargets[id],
                                   0, 0);
        case TargetKind::SamplerSampleCompare:
            return m_graph.addNode(region, RvsdgOp::SamplerSampleCompare, ty, sp, id, argVals, 0,
                                   m_sema.nodeTargets[id], 0, 0);
        case TargetKind::SamplerSampleCompareLod:
            return m_graph.addNode(region, RvsdgOp::SamplerSampleCompareLod, ty, sp, id, argVals, 0,
                                   m_sema.nodeTargets[id], 0, 0);
        case TargetKind::SamplerGatherCompare:
            return m_graph.addNode(region, RvsdgOp::SamplerGatherCompare, ty, sp, id, argVals, 0,
                                   m_sema.nodeTargets[id], 0, 0);
        case TargetKind::StorageImageLoad: {
            std::vector<RvsdgNodeId> ins;
            ins.reserve(1U + argVals.size());
            ins.push_back(m_state);
            ins.insert(ins.end(), argVals.begin(), argVals.end());
            return m_graph.addNode(region, RvsdgOp::StorageImageLoad, ty, sp, id, ins, 0, m_sema.nodeTargets[id], 0, 0);
        }
        case TargetKind::StorageImageStore: {
            std::vector<RvsdgNodeId> ins;
            ins.reserve(1U + argVals.size());
            ins.push_back(m_state);
            ins.insert(ins.end(), argVals.begin(), argVals.end());
            const RvsdgNodeId sn = m_graph.addNode(region, RvsdgOp::StorageImageStore, kUnitType, sp, id, ins, 0,
                                                   m_sema.nodeTargets[id], 0, 0);
            m_state = sn;
            return sn;
        }
        case TargetKind::StorageImageSize:
            return m_graph.addNode(region, RvsdgOp::StorageImageSize, ty, sp, id, argVals, 0, m_sema.nodeTargets[id], 0,
                                   0);
        case TargetKind::UniformGet:
            if (argVals.size() == 1U) {
                return argVals[0];
            }
            return kInvalidRvsdgNode;
        case TargetKind::SimdAbs:
            return m_graph.addNode(region, RvsdgOp::SimdAbs, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::SimdDot:
            return m_graph.addNode(region, RvsdgOp::SimdDot, ty, sp, id, argVals, 0, 0, 0, fpFlags(ty));
        case TargetKind::SimdSum:
            return m_graph.addNode(region, RvsdgOp::SimdSum, ty, sp, id, argVals, 0, 0, 0, fpFlags(ty));
        case TargetKind::SimdNew:
            return m_graph.addNode(region, RvsdgOp::SimdConstruct, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::SimdSplat:
            return m_graph.addNode(region, RvsdgOp::SimdSplat, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::MatrixNew:
            return m_graph.addNode(region, RvsdgOp::MatConstruct, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::MatrixDiag:
            return m_graph.addNode(region, RvsdgOp::MatDiag, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::IntBitOp: {
            const NodeId calleeNode = m_ast.c[id];
            if (calleeNode != kInvalidNode && m_ast.kinds[calleeNode] == NodeKind::FieldExpr) {
                const std::string_view mname = m_strings.view(m_ast.names[calleeNode]);
                if (mname == "clz") {
                    return m_graph.addNode(region, RvsdgOp::GpuMath, ty, sp, id, argVals, 0,
                                           static_cast<uint32_t>(GpuMathOp::Clz), 0, kRvsdgFlagPure);
                }
                if (mname == "ctz") {
                    return m_graph.addNode(region, RvsdgOp::GpuMath, ty, sp, id, argVals, 0,
                                           static_cast<uint32_t>(GpuMathOp::Ctz), 0, kRvsdgFlagPure);
                }
                if (mname == "popcnt") {
                    return m_graph.addNode(region, RvsdgOp::GpuMath, ty, sp, id, argVals, 0,
                                           static_cast<uint32_t>(GpuMathOp::Popcnt), 0, kRvsdgFlagPure);
                }
                if (mname == "reverse_bits") {
                    return m_graph.addNode(region, RvsdgOp::GpuMath, ty, sp, id, argVals, 0,
                                           static_cast<uint32_t>(GpuMathOp::ReverseBits), 0, kRvsdgFlagPure);
                }
                const uint32_t primTy = m_sema.nodeTargets[id];
                if (mname == "ilog2" || mname == "next_power_of_two") {
                    const uint32_t sub = (mname == "ilog2") ? 0U : 4U;
                    std::vector<RvsdgNodeId> ins = {m_state};
                    ins.insert(ins.end(), argVals.begin(), argVals.end());
                    const RvsdgNodeId bn =
                        m_graph.addNode(region, RvsdgOp::IntBitOp, ty, sp, id, ins, 0, sub, primTy, 0);
                    m_state = bn;
                    return bn;
                }
                if (mname == "bswap" || mname == "rotl" || mname == "rotr") {
                    const uint32_t sub = (mname == "bswap") ? 1U : (mname == "rotl" ? 2U : 3U);
                    return m_graph.addNode(region, RvsdgOp::IntBitOp, ty, sp, id, argVals, 0, sub, primTy,
                                           kRvsdgFlagPure);
                }
            }
            std::vector<RvsdgNodeId> ins;
            ins.reserve(1 + argVals.size());
            ins.push_back(m_state);
            ins.insert(ins.end(), argVals.begin(), argVals.end());
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, ins);
            m_state = on;
            return on;
        }
        case TargetKind::IntCheckedOp: {
            const NodeId calleeNode = m_ast.c[id];
            if (calleeNode != kInvalidNode && m_ast.kinds[calleeNode] == NodeKind::FieldExpr) {
                const std::string_view mname = m_strings.view(m_ast.names[calleeNode]);
                uint32_t sub = 99U;
                if (mname == "checked_add") {
                    sub = 0U;
                } else if (mname == "checked_sub") {
                    sub = 1U;
                } else if (mname == "checked_mul") {
                    sub = 2U;
                } else if (mname == "checked_div") {
                    sub = 3U;
                } else if (mname == "checked_rem") {
                    sub = 4U;
                }
                if (sub != 99U) {
                    return m_graph.addNode(region, RvsdgOp::IntCheckedOp, ty, sp, id, argVals, 0, sub,
                                           m_sema.nodeTargets[id], kRvsdgFlagPure);
                }
            }
            std::vector<RvsdgNodeId> ins = {m_state};
            ins.insert(ins.end(), argVals.begin(), argVals.end());
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, ins);
            m_state = on;
            return on;
        }
        case TargetKind::IntDivOp: {
            const NodeId calleeNode = m_ast.c[id];
            if (calleeNode != kInvalidNode && m_ast.kinds[calleeNode] == NodeKind::FieldExpr) {
                const std::string_view mname = m_strings.view(m_ast.names[calleeNode]);
                uint32_t sub = 99U;
                if (mname == "div_ceil") {
                    sub = 0U;
                } else if (mname == "div_euclid") {
                    sub = 1U;
                } else if (mname == "rem_euclid") {
                    sub = 2U;
                }
                if (sub != 99U) {
                    std::vector<RvsdgNodeId> ins = {m_state};
                    ins.insert(ins.end(), argVals.begin(), argVals.end());
                    const RvsdgNodeId dn =
                        m_graph.addNode(region, RvsdgOp::IntDivOp, ty, sp, id, ins, 0, sub, m_sema.nodeTargets[id], 0);
                    m_state = dn;
                    return dn;
                }
            }
            std::vector<RvsdgNodeId> ins = {m_state};
            ins.insert(ins.end(), argVals.begin(), argVals.end());
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, ins);
            m_state = on;
            return on;
        }
        case TargetKind::IntMulWide:
            return m_graph.addNode(region, RvsdgOp::IntMulWide, ty, sp, id, argVals, 0, m_sema.nodeTargets[id], 0,
                                   kRvsdgFlagPure);
        case TargetKind::FloatClassifyOp: {
            const NodeId calleeNode = m_ast.c[id];
            if (calleeNode != kInvalidNode && m_ast.kinds[calleeNode] == NodeKind::FieldExpr) {
                const std::string_view mname = m_strings.view(m_ast.names[calleeNode]);
                const uint32_t sub = (mname == "is_nan") ? 0U : (mname == "is_infinite" ? 1U : 2U);
                return m_graph.addNode(region, RvsdgOp::FloatClassify, ty, sp, id, argVals, 0, sub,
                                       m_sema.nodeTargets[id], kRvsdgFlagPure);
            }
            std::vector<RvsdgNodeId> ins = {m_state};
            ins.insert(ins.end(), argVals.begin(), argVals.end());
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, ins);
            m_state = on;
            return on;
        }
        case TargetKind::FloatRoundOp: {
            const NodeId calleeNode = m_ast.c[id];
            if (calleeNode != kInvalidNode && m_ast.kinds[calleeNode] == NodeKind::FieldExpr) {
                const std::string_view mname = m_strings.view(m_ast.names[calleeNode]);
                const uint32_t sub = (mname == "trunc") ? 0U : (mname == "floor" ? 1U : (mname == "ceil" ? 2U : 3U));
                return m_graph.addNode(region, RvsdgOp::FloatRound, ty, sp, id, argVals, 0, sub, m_sema.nodeTargets[id],
                                       kRvsdgFlagPure);
            }
            std::vector<RvsdgNodeId> ins = {m_state};
            ins.insert(ins.end(), argVals.begin(), argVals.end());
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, ins);
            m_state = on;
            return on;
        }
        case TargetKind::BuiltinCastTryFrom:
            return m_graph.addNode(region, RvsdgOp::CastTryFrom, ty, sp, id, argVals, 0, m_sema.nodeTargets[id], 0,
                                   kRvsdgFlagPure);
        case TargetKind::EndianFrom:
            return m_graph.addNode(region, RvsdgOp::EndianConv, ty, sp, id, argVals, 0, 0U, m_sema.nodeTargets[id],
                                   kRvsdgFlagPure);
        case TargetKind::EndianToNative:
            return m_graph.addNode(region, RvsdgOp::EndianConv, ty, sp, id, argVals, 0, 1U, m_sema.nodeTargets[id],
                                   kRvsdgFlagPure);
        case TargetKind::BuiltinCastFrom:
            return m_graph.addNode(region, RvsdgOp::CastFrom, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::BuiltinCastTrunc:
            return m_graph.addNode(region, RvsdgOp::CastTrunc, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::BuiltinCastSat:
            return m_graph.addNode(region, RvsdgOp::CastSat, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::BuiltinBitcast:
            return m_graph.addNode(region, RvsdgOp::Bitcast, ty, sp, id, argVals, 0, 0, 0, kRvsdgFlagPure);
        case TargetKind::VecAsSlice:
        case TargetKind::TempVecAsSlice:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::VecAsSlice, ty, sp, id, {m_state, argVals[0]}, 0, 0, 0, 0);
            }
            return kInvalidRvsdgNode;
        case TargetKind::VecLen:
        case TargetKind::TempVecLen:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::VecLen, ty, sp, id, {m_state, argVals[0]}, 0, 0, 0, 0);
            }
            return kInvalidRvsdgNode;
        case TargetKind::VecCapacity:
        case TargetKind::TempVecCapacity:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::VecCap, ty, sp, id, {m_state, argVals[0]}, 0, 0, 0, 0);
            }
            return kInvalidRvsdgNode;
        case TargetKind::VecIsEmpty:
        case TargetKind::TempVecIsEmpty:
            if (argVals.size() == 1U) {
                const RvsdgNodeId ln =
                    m_graph.addNode(region, RvsdgOp::VecLen, kUSizeType, sp, id, {m_state, argVals[0]}, 0, 0, 0, 0);
                const RvsdgNodeId zr =
                    m_graph.addNode(region, RvsdgOp::ConstInt, kUSizeType, sp, id, {}, 0ULL, 0, 0, kRvsdgFlagPure);
                return m_graph.addNode(region, RvsdgOp::Eq, ty, sp, id, {ln, zr}, 0, 0, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::StringLen:
        case TargetKind::TempStrLen:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::StringLen, ty, sp, id, {m_state, argVals[0]}, 0, 0, 0, 0);
            }
            return kInvalidRvsdgNode;
        case TargetKind::StringCapacity:
        case TargetKind::TempStrCapacity:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::StringCap, ty, sp, id, {m_state, argVals[0]}, 0, 0, 0, 0);
            }
            return kInvalidRvsdgNode;
        case TargetKind::StringIsEmpty:
        case TargetKind::TempStrIsEmpty:
            if (argVals.size() == 1U) {
                const RvsdgNodeId ln =
                    m_graph.addNode(region, RvsdgOp::StringLen, kUSizeType, sp, id, {m_state, argVals[0]}, 0, 0, 0, 0);
                const RvsdgNodeId zr =
                    m_graph.addNode(region, RvsdgOp::ConstInt, kUSizeType, sp, id, {}, 0ULL, 0, 0, kRvsdgFlagPure);
                return m_graph.addNode(region, RvsdgOp::Eq, ty, sp, id, {ln, zr}, 0, 0, 0, kRvsdgFlagPure);
            }
            return kInvalidRvsdgNode;
        case TargetKind::StringAsStr:
        case TargetKind::StringAsBytes:
        case TargetKind::TempStrAsStr:
        case TargetKind::TempStrAsBytes:
            if (argVals.size() == 1U) {
                return m_graph.addNode(region, RvsdgOp::StringAsStr, ty, sp, id, {m_state, argVals[0]}, 0, 0, 0, 0);
            }
            return kInvalidRvsdgNode;
        case TargetKind::SliceSub:
            if (argVals.size() == 3U) {
                return m_graph.addNode(region, RvsdgOp::SliceSub, ty, sp, id,
                                       {m_state, argVals[0], argVals[1], argVals[2]}, 0, 0, 0, 0);
            }
            return kInvalidRvsdgNode;
        case TargetKind::DistinctNew:
        case TargetKind::DistinctRaw:
            if (argVals.size() == 1U) {
                return argVals[0];
            }
            return kInvalidRvsdgNode;
        case TargetKind::Fn: {
            std::vector<RvsdgNodeId> callInputs;
            callInputs.reserve(1 + argVals.size());
            callInputs.push_back(m_state);
            callInputs.insert(callInputs.end(), argVals.begin(), argVals.end());
            const RvsdgNodeId cn =
                m_graph.addNode(region, RvsdgOp::Call, ty, sp, id, callInputs, 0, m_sema.nodeTargets[id], 0, 0);
            m_state = cn;
            return cn;
        }
        default: {
            std::vector<RvsdgNodeId> ins;
            ins.reserve(1 + argVals.size());
            ins.push_back(m_state);
            ins.insert(ins.end(), argVals.begin(), argVals.end());
            const RvsdgNodeId on = m_graph.addNode(region, RvsdgOp::OpaqueExpr, ty, sp, id, ins);
            m_state = on;
            return on;
        }
        }
    }
};

struct GvnKey
{
    RvsdgOp op = RvsdgOp::Invalid;
    TypeId type = kErrorType;
    uint64_t imm = 0;
    uint32_t aux = 0;
    uint32_t aux2 = 0;
    std::vector<RvsdgNodeId> inputs;

    bool operator==(const GvnKey& o) const = default;
};

struct GvnKeyHash
{
    size_t operator()(const GvnKey& k) const noexcept
    {
        size_t h = 14695981039346656037ULL;
        auto mix = [&](uint64_t v) {
            h ^= static_cast<size_t>(v);
            h *= 1099511628211ULL;
        };
        mix(static_cast<uint64_t>(k.op));
        mix(k.type);
        mix(k.imm);
        mix(k.aux);
        mix(k.aux2);
        for (RvsdgNodeId in : k.inputs) {
            mix(in);
        }
        return h;
    }
};

class GvnConstFoldPass
{
public:
    GvnConstFoldPass(RvsdgGraph& graph, const TypePool& types)
        : m_graph(graph)
        , m_types(types)
    {
    }

    void run(RvsdgRegionId root, size_t nodeBase, bool exactFp, uint32_t& cseEliminated, uint32_t& constFolded)
    {
        m_exactFp = exactFp;
        m_nodeBase = nodeBase;
        const size_t count = m_graph.nodeOps.size() - nodeBase;
        m_repl.assign(count, kInvalidRvsdgNode);
        m_knownZero.assign(count, 0ULL);
        m_knownOne.assign(count, 0ULL);
        m_minSignBits.assign(count, 1U);
        std::vector<std::unordered_map<GvnKey, RvsdgNodeId, GvnKeyHash>> scopes;
        visitRegion(root, scopes, cseEliminated, constFolded);
    }

private:
    RvsdgGraph& m_graph;
    const TypePool& m_types;
    bool m_exactFp = false;
    size_t m_nodeBase = 0;
    std::vector<RvsdgNodeId> m_repl;
    std::vector<uint64_t> m_knownZero;
    std::vector<uint64_t> m_knownOne;
    std::vector<uint32_t> m_minSignBits;

    uint64_t kzOf(RvsdgNodeId n) const
    {
        if (n >= m_nodeBase) {
            const size_t rel = static_cast<size_t>(n) - m_nodeBase;
            if (rel < m_knownZero.size()) {
                return m_knownZero[rel];
            }
        }
        return 0ULL;
    }

    uint64_t koOf(RvsdgNodeId n) const
    {
        if (n >= m_nodeBase) {
            const size_t rel = static_cast<size_t>(n) - m_nodeBase;
            if (rel < m_knownOne.size()) {
                return m_knownOne[rel];
            }
        }
        return 0ULL;
    }

    uint32_t sbOf(RvsdgNodeId n) const
    {
        if (n >= m_nodeBase) {
            const size_t rel = static_cast<size_t>(n) - m_nodeBase;
            if (rel < m_minSignBits.size()) {
                return m_minSignBits[rel];
            }
        }
        return 1U;
    }

    void setRepl(RvsdgNodeId n, RvsdgNodeId target)
    {
        if (n >= m_nodeBase) {
            const size_t rel = static_cast<size_t>(n) - m_nodeBase;
            if (rel < m_repl.size()) {
                m_repl[rel] = target;
            }
        }
    }

    RvsdgNodeId resolve(RvsdgNodeId n) const
    {
        while (n != kInvalidRvsdgNode && n >= m_nodeBase) {
            const size_t rel = static_cast<size_t>(n) - m_nodeBase;
            if (rel >= m_repl.size() || m_repl[rel] == kInvalidRvsdgNode) {
                break;
            }
            n = m_repl[rel];
        }
        return n;
    }

    void rewriteRegionPorts(RvsdgRegionId reg)
    {
        if (m_graph.regionPredNode[reg] != kInvalidRvsdgNode) {
            m_graph.regionPredNode[reg] = resolve(m_graph.regionPredNode[reg]);
        }
        if (m_graph.regionLoopStart[reg] != kInvalidRvsdgNode) {
            m_graph.regionLoopStart[reg] = resolve(m_graph.regionLoopStart[reg]);
        }
        if (m_graph.regionLoopEnd[reg] != kInvalidRvsdgNode) {
            m_graph.regionLoopEnd[reg] = resolve(m_graph.regionLoopEnd[reg]);
        }
        const uint32_t rs = m_graph.regionResultStart[reg];
        const uint32_t rc = m_graph.regionResultCount[reg];
        for (uint32_t i = 0; i < rc; ++i) {
            m_graph.portPool[rs + i] = resolve(m_graph.portPool[rs + i]);
        }
    }

    bool tryFoldConstant(RvsdgNodeId n)
    {
        const RvsdgOp op = m_graph.nodeOps[n];
        if (isConstOp(op) || (m_graph.nodeFlags[n] & kRvsdgFlagPure) == 0) {
            return false;
        }
        const uint32_t is = m_graph.nodeInputStart[n];
        const uint32_t ic = m_graph.nodeInputCount[n];
        if (ic == 0) {
            return false;
        }
        const TypeId ty = m_graph.nodeTypes[n];
        const RvsdgNodeId in0 = m_graph.inputPool[is];

        // Unary constant folding.
        if (ic == 1U) {
            const RvsdgOp op0 = m_graph.nodeOps[in0];
            if (op == RvsdgOp::Not && op0 == RvsdgOp::ConstBool) {
                mutateToConstBool(n, m_graph.nodeImmU64[in0] == 0ULL);
                return true;
            }
            if (op == RvsdgOp::BitNot && op0 == RvsdgOp::ConstInt && m_types.isInt(ty)) {
                const uint32_t bits = intBitWidth(m_types, ty);
                if (bits == 0U) {
                    return false;
                }
                mutateToConstInt(n, (~m_graph.nodeImmU64[in0]) & maskForBits(bits), m_types.isSignedInt(ty));
                return true;
            }
            if (op == RvsdgOp::Neg && op0 == RvsdgOp::ConstInt && m_types.isSignedInt(ty)) {
                const uint32_t bits = intBitWidth(m_types, ty);
                if (bits == 0U) {
                    return false;
                }
                const int64_t v = signExtend(m_graph.nodeImmU64[in0], bits);
                const int64_t minV =
                    (bits == 64U) ? std::numeric_limits<int64_t>::min() : -static_cast<int64_t>(1ULL << (bits - 1U));
                if (v == minV) {
                    return false; // Preserve trapping INT_MIN negation.
                }
                mutateToConstInt(n, static_cast<uint64_t>(-v) & maskForBits(bits), true);
                return true;
            }
            if (op == RvsdgOp::Neg && op0 == RvsdgOp::ConstFloat && m_types.isFloat(ty)) {
                const double dv = std::bit_cast<double>(m_graph.nodeImmU64[in0]);
                mutateToConstFloat(n, -dv);
                return true;
            }
            if ((op == RvsdgOp::CastFrom || op == RvsdgOp::CastTrunc) && op0 == RvsdgOp::ConstInt
                && m_types.isInt(ty)) {
                const TypeId srcTy = m_graph.nodeTypes[in0];
                const uint32_t srcBits = intBitWidth(m_types, srcTy);
                const uint32_t dstBits = intBitWidth(m_types, ty);
                if (srcBits > 0 && dstBits > 0) {
                    uint64_t val = 0;
                    if (m_types.isSignedInt(srcTy)) {
                        val =
                            static_cast<uint64_t>(signExtend(m_graph.nodeImmU64[in0], srcBits)) & maskForBits(dstBits);
                    } else {
                        val = (m_graph.nodeImmU64[in0] & maskForBits(srcBits)) & maskForBits(dstBits);
                    }
                    mutateToConstInt(n, val, m_types.isSignedInt(ty));
                    return true;
                }
            }
            return false;
        }

        const RvsdgNodeId in1 = m_graph.inputPool[is + 1U];
        const RvsdgOp op0 = m_graph.nodeOps[in0];
        const RvsdgOp op1 = m_graph.nodeOps[in1];

        // Ternary constant folding (DivOr, RemOr).
        if (ic == 3U) {
            const RvsdgNodeId in2 = m_graph.inputPool[is + 2U];
            const RvsdgOp op2 = m_graph.nodeOps[in2];
            if ((op == RvsdgOp::DivOr || op == RvsdgOp::RemOr) && op0 == RvsdgOp::ConstInt && op1 == RvsdgOp::ConstInt
                && op2 == RvsdgOp::ConstInt && m_types.isInt(ty)) {
                const uint32_t bits = intBitWidth(m_types, ty);
                if (bits == 0U) {
                    return false;
                }
                const uint64_t mask = maskForBits(bits);
                if (m_types.isSignedInt(ty)) {
                    const int64_t a = signExtend(m_graph.nodeImmU64[in0], bits);
                    const int64_t b = signExtend(m_graph.nodeImmU64[in1], bits);
                    const int64_t fb = signExtend(m_graph.nodeImmU64[in2], bits);
                    const bool isMin = (bits == 64U) ? (a == std::numeric_limits<int64_t>::min())
                                                     : (a == -static_cast<int64_t>(1ULL << (bits - 1U)));
                    const int64_t res =
                        (b == 0 || (isMin && b == -1)) ? fb : ((op == RvsdgOp::DivOr) ? (a / b) : (a % b));
                    mutateToConstInt(n, static_cast<uint64_t>(res) & mask, true);
                    return true;
                }
                const uint64_t a = m_graph.nodeImmU64[in0] & mask;
                const uint64_t b = m_graph.nodeImmU64[in1] & mask;
                const uint64_t fb = m_graph.nodeImmU64[in2] & mask;
                const uint64_t res = (b == 0ULL) ? fb : ((op == RvsdgOp::DivOr) ? (a / b) : (a % b));
                mutateToConstInt(n, res & mask, false);
                return true;
            }
            return false;
        }

        if (ic != 2U) {
            return false;
        }

        // Boolean binary ops.
        if (op0 == RvsdgOp::ConstBool && op1 == RvsdgOp::ConstBool) {
            const bool a = (m_graph.nodeImmU64[in0] != 0ULL);
            const bool b = (m_graph.nodeImmU64[in1] != 0ULL);
            if (op == RvsdgOp::LogAnd) {
                mutateToConstBool(n, a && b);
                return true;
            }
            if (op == RvsdgOp::LogOr) {
                mutateToConstBool(n, a || b);
                return true;
            }
            if (op == RvsdgOp::Eq) {
                mutateToConstBool(n, a == b);
                return true;
            }
            if (op == RvsdgOp::Ne) {
                mutateToConstBool(n, a != b);
                return true;
            }
            return false;
        }

        // Integer binary ops.
        if (op0 == RvsdgOp::ConstInt && op1 == RvsdgOp::ConstInt) {
            const TypeId argTy = m_graph.nodeTypes[in0];
            if (!m_types.isInt(argTy)) {
                return false;
            }
            const uint32_t bits = intBitWidth(m_types, argTy);
            if (bits == 0U) {
                return false;
            }
            const uint64_t mask = maskForBits(bits);
            const bool isSigned = m_types.isSignedInt(argTy);
            const uint64_t ua = m_graph.nodeImmU64[in0] & mask;
            const uint64_t ub = m_graph.nodeImmU64[in1] & mask;
            const int64_t sa = signExtend(ua, bits);
            const int64_t sb = signExtend(ub, bits);

            switch (op) {
            case RvsdgOp::Eq:
                mutateToConstBool(n, ua == ub);
                return true;
            case RvsdgOp::Ne:
                mutateToConstBool(n, ua != ub);
                return true;
            case RvsdgOp::Lt:
                mutateToConstBool(n, isSigned ? (sa < sb) : (ua < ub));
                return true;
            case RvsdgOp::Le:
                mutateToConstBool(n, isSigned ? (sa <= sb) : (ua <= ub));
                return true;
            case RvsdgOp::Gt:
                mutateToConstBool(n, isSigned ? (sa > sb) : (ua > ub));
                return true;
            case RvsdgOp::Ge:
                mutateToConstBool(n, isSigned ? (sa >= sb) : (ua >= ub));
                return true;
            case RvsdgOp::BitAnd:
                mutateToConstInt(n, (ua & ub) & mask, isSigned);
                return true;
            case RvsdgOp::BitOr:
                mutateToConstInt(n, (ua | ub) & mask, isSigned);
                return true;
            case RvsdgOp::BitXor:
                mutateToConstInt(n, (ua ^ ub) & mask, isSigned);
                return true;
            case RvsdgOp::Shl: {
                const uint32_t sh = static_cast<uint32_t>(ub) & (bits - 1U);
                mutateToConstInt(n, (ua << sh) & mask, isSigned);
                return true;
            }
            case RvsdgOp::Shr: {
                const uint32_t sh = static_cast<uint32_t>(ub) & (bits - 1U);
                const uint64_t res = isSigned ? (static_cast<uint64_t>(sa >> sh) & mask) : ((ua >> sh) & mask);
                mutateToConstInt(n, res, isSigned);
                return true;
            }
            case RvsdgOp::WrapAdd:
                mutateToConstInt(n, (ua + ub) & mask, isSigned);
                return true;
            case RvsdgOp::WrapSub:
                mutateToConstInt(n, (ua - ub) & mask, isSigned);
                return true;
            case RvsdgOp::WrapMul:
                mutateToConstInt(n, (ua * ub) & mask, isSigned);
                return true;
            case RvsdgOp::SatAdd: {
                if (!isSigned) {
                    const uint64_t sum = (ua + ub) & mask;
                    mutateToConstInt(n, (sum < ua) ? mask : sum, false);
                    return true;
                }
                const int64_t minV =
                    (bits == 64U) ? std::numeric_limits<int64_t>::min() : -static_cast<int64_t>(1ULL << (bits - 1U));
                const int64_t maxV = (bits == 64U) ? std::numeric_limits<int64_t>::max()
                                                   : static_cast<int64_t>((1ULL << (bits - 1U)) - 1ULL);
                int64_t clamped = 0;
                if (sb > 0 && sa > maxV - sb) {
                    clamped = maxV;
                } else if (sb < 0 && sa < minV - sb) {
                    clamped = minV;
                } else {
                    clamped = sa + sb;
                }
                mutateToConstInt(n, static_cast<uint64_t>(clamped) & mask, true);
                return true;
            }
            case RvsdgOp::SatSub: {
                if (!isSigned) {
                    mutateToConstInt(n, (ua > ub) ? ((ua - ub) & mask) : 0ULL, false);
                    return true;
                }
                const int64_t minV =
                    (bits == 64U) ? std::numeric_limits<int64_t>::min() : -static_cast<int64_t>(1ULL << (bits - 1U));
                const int64_t maxV = (bits == 64U) ? std::numeric_limits<int64_t>::max()
                                                   : static_cast<int64_t>((1ULL << (bits - 1U)) - 1ULL);
                int64_t clamped = 0;
                if (sb < 0 && sa > maxV + sb) {
                    clamped = maxV;
                } else if (sb > 0 && sa < minV + sb) {
                    clamped = minV;
                } else {
                    clamped = sa - sb;
                }
                mutateToConstInt(n, static_cast<uint64_t>(clamped) & mask, true);
                return true;
            }
            case RvsdgOp::Add: {
                if (!isSigned) {
                    const uint64_t sum = (ua + ub) & mask;
                    if (sum < ua) {
                        return false;
                    }
                    mutateToConstInt(n, sum, false);
                    return true;
                }
                const int64_t minV =
                    (bits == 64U) ? std::numeric_limits<int64_t>::min() : -static_cast<int64_t>(1ULL << (bits - 1U));
                const int64_t maxV = (bits == 64U) ? std::numeric_limits<int64_t>::max()
                                                   : static_cast<int64_t>((1ULL << (bits - 1U)) - 1ULL);
                if ((sb > 0 && sa > maxV - sb) || (sb < 0 && sa < minV - sb)) {
                    return false;
                }
                mutateToConstInt(n, static_cast<uint64_t>(sa + sb) & mask, true);
                return true;
            }
            case RvsdgOp::Sub: {
                if (!isSigned) {
                    if (ua < ub) {
                        return false;
                    }
                    mutateToConstInt(n, (ua - ub) & mask, false);
                    return true;
                }
                const int64_t minV =
                    (bits == 64U) ? std::numeric_limits<int64_t>::min() : -static_cast<int64_t>(1ULL << (bits - 1U));
                const int64_t maxV = (bits == 64U) ? std::numeric_limits<int64_t>::max()
                                                   : static_cast<int64_t>((1ULL << (bits - 1U)) - 1ULL);
                if ((sb < 0 && sa > maxV + sb) || (sb > 0 && sa < minV + sb)) {
                    return false;
                }
                mutateToConstInt(n, static_cast<uint64_t>(sa - sb) & mask, true);
                return true;
            }
            case RvsdgOp::Mul: {
                if (!isSigned) {
                    if (ua != 0ULL && ub > mask / ua) {
                        return false;
                    }
                    mutateToConstInt(n, (ua * ub) & mask, false);
                    return true;
                }
                const int64_t minV =
                    (bits == 64U) ? std::numeric_limits<int64_t>::min() : -static_cast<int64_t>(1ULL << (bits - 1U));
                const int64_t maxV = (bits == 64U) ? std::numeric_limits<int64_t>::max()
                                                   : static_cast<int64_t>((1ULL << (bits - 1U)) - 1ULL);
                int64_t prod = 0;
                if (__builtin_mul_overflow(sa, sb, &prod) || prod < minV || prod > maxV) {
                    return false;
                }
                mutateToConstInt(n, static_cast<uint64_t>(prod) & mask, true);
                return true;
            }
            case RvsdgOp::Div:
            case RvsdgOp::Rem: {
                if (ub == 0ULL) {
                    return false;
                }
                if (isSigned) {
                    const int64_t minV = (bits == 64U) ? std::numeric_limits<int64_t>::min()
                                                       : -static_cast<int64_t>(1ULL << (bits - 1U));
                    if (sa == minV && sb == -1) {
                        return false;
                    }
                    const int64_t res = (op == RvsdgOp::Div) ? (sa / sb) : (sa % sb);
                    mutateToConstInt(n, static_cast<uint64_t>(res) & mask, true);
                    return true;
                }
                const uint64_t res = (op == RvsdgOp::Div) ? (ua / ub) : (ua % ub);
                mutateToConstInt(n, res & mask, false);
                return true;
            }
            default:
                return false;
            }
        }

        // Float binary ops (skip subnormals under exact GPU FP mode).
        if (op0 == RvsdgOp::ConstFloat && op1 == RvsdgOp::ConstFloat && m_types.isFloat(m_graph.nodeTypes[in0])) {
            const bool isF32 = (m_graph.nodeTypes[in0] == kF32Type);
            const double da = std::bit_cast<double>(m_graph.nodeImmU64[in0]);
            const double db = std::bit_cast<double>(m_graph.nodeImmU64[in1]);
            if (m_exactFp
                && (std::fpclassify(static_cast<float>(da)) == FP_SUBNORMAL
                    || std::fpclassify(static_cast<float>(db)) == FP_SUBNORMAL)) {
                return false;
            }
            if (isF32) {
                const float fa = static_cast<float>(da);
                const float fb = static_cast<float>(db);
                float fr = 0.0F;
                bool folded = true;
                switch (op) {
                case RvsdgOp::Add:
                    fr = fa + fb;
                    break;
                case RvsdgOp::Sub:
                    fr = fa - fb;
                    break;
                case RvsdgOp::Mul:
                    fr = fa * fb;
                    break;
                case RvsdgOp::Div:
                    if (fb == 0.0F) {
                        return false;
                    }
                    fr = fa / fb;
                    break;
                case RvsdgOp::FloatMin:
                    if (m_exactFp && fa == 0.0F && fb == 0.0F && std::signbit(fa) != std::signbit(fb)) {
                        return false;
                    }
                    fr = std::fmin(fa, fb);
                    break;
                case RvsdgOp::FloatMax:
                    if (m_exactFp && fa == 0.0F && fb == 0.0F && std::signbit(fa) != std::signbit(fb)) {
                        return false;
                    }
                    fr = std::fmax(fa, fb);
                    break;
                default:
                    folded = false;
                    break;
                }
                if (folded && std::isfinite(fr) && !(m_exactFp && std::fpclassify(fr) == FP_SUBNORMAL)) {
                    mutateToConstFloat(n, static_cast<double>(fr));
                    return true;
                }
            }
        }

        return false;
    }

    void mutateToConstInt(RvsdgNodeId n, uint64_t val, bool isSigned)
    {
        m_graph.nodeOps[n] = RvsdgOp::ConstInt;
        m_graph.nodeInputCount[n] = 0;
        m_graph.nodeImmU64[n] = val;
        m_graph.nodeAux[n] = 0;
        m_graph.nodeAux2[n] = 0;
        m_graph.nodeFlags[n] = static_cast<uint8_t>(kRvsdgFlagPure | (isSigned ? kRvsdgFlagSigned : 0U));
    }

    void mutateToConstBool(RvsdgNodeId n, bool val)
    {
        m_graph.nodeOps[n] = RvsdgOp::ConstBool;
        m_graph.nodeTypes[n] = kBoolType;
        m_graph.nodeInputCount[n] = 0;
        m_graph.nodeImmU64[n] = val ? 1ULL : 0ULL;
        m_graph.nodeAux[n] = 0;
        m_graph.nodeAux2[n] = 0;
        m_graph.nodeFlags[n] = kRvsdgFlagPure;
    }

    void mutateToConstFloat(RvsdgNodeId n, double val)
    {
        m_graph.nodeOps[n] = RvsdgOp::ConstFloat;
        m_graph.nodeInputCount[n] = 0;
        m_graph.nodeImmU64[n] = std::bit_cast<uint64_t>(val);
        m_graph.nodeAux[n] = 0;
        m_graph.nodeAux2[n] = 0;
        m_graph.nodeFlags[n] = kRvsdgFlagPure;
    }

    static uint32_t countLeadingSetBitsInWidth(uint64_t val, uint32_t bits)
    {
        uint32_t count = 0U;
        for (uint32_t i = bits; i > 0U; --i) {
            if (((val >> (i - 1U)) & 1ULL) == 0ULL) {
                break;
            }
            ++count;
        }
        return count;
    }

    static uint64_t knownZeroAboveMax(uint64_t maxVal, uint32_t bits)
    {
        const uint64_t mask = maskForBits(bits);
        const uint64_t v = maxVal & mask;
        if (v == 0ULL) {
            return mask;
        }
        for (uint32_t highest = bits; highest > 0U; --highest) {
            if (((v >> (highest - 1U)) & 1ULL) != 0ULL) {
                const uint64_t keep = maskForBits(highest);
                return mask & (~keep);
            }
        }
        return mask;
    }

    static bool isPowerOfTwoGt1(uint64_t v)
    {
        return v > 1ULL && (v & (v - 1ULL)) == 0ULL;
    }

    static uint32_t ctzU64(uint64_t v)
    {
        if (v == 0ULL) {
            return 0U;
        }
        return static_cast<uint32_t>(std::countr_zero(v));
    }

    static uint64_t topKMask(uint32_t bits, uint32_t k)
    {
        const uint64_t mask = maskForBits(bits);
        if (k == 0U) {
            return 0ULL;
        }
        if (k >= bits) {
            return mask;
        }
        return mask & (~(mask >> k));
    }

    RvsdgNodeId insertConstIntBefore(RvsdgRegionId reg, RvsdgNodeId beforeNode, TypeId ty, Span sp, uint64_t val,
                                     bool isSigned,
                                     std::vector<std::unordered_map<GvnKey, RvsdgNodeId, GvnKeyHash>>& scopes)
    {
        GvnKey key;
        key.op = RvsdgOp::ConstInt;
        key.type = ty;
        key.imm = val;
        for (auto it = scopes.rbegin(); it != scopes.rend(); ++it) {
            if (const auto fit = it->find(key); fit != it->end()) {
                return fit->second;
            }
        }

        const auto id = static_cast<RvsdgNodeId>(m_graph.nodeOps.size());
        const auto inStart = static_cast<uint32_t>(m_graph.inputPool.size());
        const uint8_t flags = static_cast<uint8_t>(kRvsdgFlagPure | (isSigned ? kRvsdgFlagSigned : 0U));
        m_graph.nodeOps.push_back(RvsdgOp::ConstInt);
        m_graph.nodeTypes.push_back(ty);
        m_graph.nodeSpans.push_back(sp);
        m_graph.nodeAstIds.push_back(kInvalidNode);
        m_graph.nodeRegions.push_back(reg);
        m_graph.nodeInputStart.push_back(inStart);
        m_graph.nodeInputCount.push_back(0U);
        m_graph.nodeImmU64.push_back(val);
        m_graph.nodeAux.push_back(0U);
        m_graph.nodeAux2.push_back(0U);
        m_graph.nodeFlags.push_back(flags);
        m_graph.nodeNextInRegion.push_back(beforeNode);

        const RvsdgNodeId prev = m_graph.nodePrevInRegion[beforeNode];
        m_graph.nodePrevInRegion.push_back(prev);
        m_graph.nodePrevInRegion[beforeNode] = id;
        if (prev != kInvalidRvsdgNode) {
            m_graph.nodeNextInRegion[prev] = id;
        } else {
            m_graph.regionFirstNode[reg] = id;
        }

        m_repl.push_back(kInvalidRvsdgNode);
        m_knownZero.push_back(0ULL);
        m_knownOne.push_back(0ULL);
        m_minSignBits.push_back(1U);
        scopes.back().emplace(std::move(key), id);
        return id;
    }

    void updateKnownBits(RvsdgNodeId n)
    {
        if (n < m_nodeBase) {
            return;
        }
        const size_t rel = static_cast<size_t>(n) - m_nodeBase;
        if (rel >= m_knownZero.size()) {
            return;
        }
        const TypeId ty = m_graph.nodeTypes[n];
        if (!m_types.isInt(ty)) {
            return;
        }
        const uint32_t bits = intBitWidth(m_types, ty);
        if (bits == 0U) {
            return;
        }
        const uint64_t mask = maskForBits(bits);
        const bool isSigned = m_types.isSignedInt(ty);
        const RvsdgOp op = m_graph.nodeOps[n];
        if (op == RvsdgOp::RegionArg) {
            return;
        }
        const uint32_t is = m_graph.nodeInputStart[n];
        const uint32_t ic = m_graph.nodeInputCount[n];

        uint64_t kz = 0ULL;
        uint64_t ko = 0ULL;
        uint32_t sb = 1U;

        if (op == RvsdgOp::ConstInt) {
            const uint64_t u = m_graph.nodeImmU64[n] & mask;
            kz = (~u) & mask;
            ko = u;
        } else if (op == RvsdgOp::BitAnd && ic == 2U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            kz = (kzOf(a) | kzOf(b)) & mask;
            ko = (koOf(a) & koOf(b)) & mask;
        } else if (op == RvsdgOp::BitOr && ic == 2U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            kz = (kzOf(a) & kzOf(b)) & mask;
            ko = (koOf(a) | koOf(b)) & mask;
        } else if (op == RvsdgOp::BitXor && ic == 2U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            const uint64_t kza = kzOf(a);
            const uint64_t kzb = kzOf(b);
            const uint64_t koa = koOf(a);
            const uint64_t kob = koOf(b);
            kz = ((kza & kzb) | (koa & kob)) & mask;
            ko = ((kza & kob) | (koa & kzb)) & mask;
        } else if (op == RvsdgOp::Shl && ic == 2U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            if (m_graph.nodeOps[b] == RvsdgOp::ConstInt) {
                const uint32_t sh = static_cast<uint32_t>(m_graph.nodeImmU64[b]) & (bits - 1U);
                const uint64_t lowM = (sh == 0U) ? 0ULL : ((1ULL << sh) - 1ULL);
                kz = ((kzOf(a) << sh) | lowM) & mask;
                ko = (koOf(a) << sh) & mask;
            }
        } else if (op == RvsdgOp::Shr && ic == 2U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            if (m_graph.nodeOps[b] == RvsdgOp::ConstInt) {
                const uint32_t sh = static_cast<uint32_t>(m_graph.nodeImmU64[b]) & (bits - 1U);
                const uint64_t hiM = topKMask(bits, sh);
                const uint64_t kza = kzOf(a);
                const uint64_t koa = koOf(a);
                if (!isSigned) {
                    kz = ((kza >> sh) | hiM) & mask;
                    ko = (koa >> sh) & mask;
                } else {
                    const uint64_t sbit = 1ULL << (bits - 1U);
                    const uint64_t fillZ = ((kza & sbit) != 0ULL) ? hiM : 0ULL;
                    const uint64_t fillO = ((koa & sbit) != 0ULL) ? hiM : 0ULL;
                    kz = ((kza >> sh) | fillZ) & mask;
                    ko = ((koa >> sh) | fillO) & mask;
                    sb = std::min(bits, sbOf(a) + sh);
                }
            }
        } else if (op == RvsdgOp::CastFrom && ic == 1U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const TypeId srcTy = m_graph.nodeTypes[a];
            if (m_types.isInt(srcTy)) {
                const uint32_t srcBits = intBitWidth(m_types, srcTy);
                if (srcBits > 0U && srcBits < bits) {
                    const uint64_t srcMask = maskForBits(srcBits);
                    const uint64_t hiM = mask & (~srcMask);
                    const uint64_t kza = kzOf(a);
                    const uint64_t koa = koOf(a);
                    if (!m_types.isSignedInt(srcTy)) {
                        kz = (kza & srcMask) | hiM;
                        ko = koa & srcMask;
                    } else {
                        const uint64_t sbit = 1ULL << (srcBits - 1U);
                        const uint64_t fillZ = ((kza & sbit) != 0ULL) ? hiM : 0ULL;
                        const uint64_t fillO = ((koa & sbit) != 0ULL) ? hiM : 0ULL;
                        kz = (kza & srcMask) | fillZ;
                        ko = (koa & srcMask) | fillO;
                        sb = std::min(bits, (bits - srcBits) + sbOf(a));
                    }
                }
            }
        } else if (op == RvsdgOp::BitNot && ic == 1U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            kz = koOf(a) & mask;
            ko = kzOf(a) & mask;
        } else if (op == RvsdgOp::CastTrunc && ic == 1U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const TypeId srcTy = m_graph.nodeTypes[a];
            if (m_types.isInt(srcTy)) {
                kz = kzOf(a) & mask;
                ko = koOf(a) & mask;
            }
        } else if (!isSigned && (op == RvsdgOp::Add || op == RvsdgOp::WrapAdd) && ic == 2U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            const uint64_t uMaxA = (~kzOf(a)) & mask;
            const uint64_t uMaxB = (~kzOf(b)) & mask;
            if (uMaxA <= mask - uMaxB) {
                kz = knownZeroAboveMax(uMaxA + uMaxB, bits);
                if ((uMaxA & uMaxB) == 0ULL) {
                    ko = (koOf(a) | koOf(b)) & mask;
                }
            }
        } else if (!isSigned && op == RvsdgOp::SatAdd && ic == 2U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            const uint64_t uMaxA = (~kzOf(a)) & mask;
            const uint64_t uMaxB = (~kzOf(b)) & mask;
            const uint64_t sumMax = (uMaxA > mask - uMaxB) ? mask : (uMaxA + uMaxB);
            kz = knownZeroAboveMax(sumMax, bits);
        } else if (!isSigned && op == RvsdgOp::SatSub && ic == 2U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            const uint64_t uMaxA = (~kzOf(a)) & mask;
            const uint64_t uMinB = koOf(b) & mask;
            const uint64_t diffMax = (uMaxA >= uMinB) ? (uMaxA - uMinB) : 0ULL;
            kz = knownZeroAboveMax(diffMax, bits);
        } else if (!isSigned && (op == RvsdgOp::Div || op == RvsdgOp::DivOr) && ic >= 2U) {
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            if (m_graph.nodeOps[b] == RvsdgOp::ConstInt) {
                const uint64_t c = m_graph.nodeImmU64[b] & mask;
                if (c > 0ULL) {
                    kz = knownZeroAboveMax(mask / c, bits);
                }
            }
        } else if (!isSigned && (op == RvsdgOp::Rem || op == RvsdgOp::RemOr) && ic >= 2U) {
            const RvsdgNodeId b = m_graph.inputPool[is + 1U];
            if (m_graph.nodeOps[b] == RvsdgOp::ConstInt) {
                const uint64_t c = m_graph.nodeImmU64[b] & mask;
                if (c > 0ULL) {
                    kz = knownZeroAboveMax(c - 1ULL, bits);
                }
            }
        }

        const uint32_t lz = countLeadingSetBitsInWidth(kz, bits);
        const uint32_t lo = countLeadingSetBitsInWidth(ko, bits);
        sb = std::max(sb, std::max(lz, lo));
        if (sb == 0U) {
            sb = 1U;
        }
        sb = std::min(sb, bits);

        m_knownZero[rel] = kz;
        m_knownOne[rel] = ko;
        m_minSignBits[rel] = sb;
    }

    void seedThetaKnownBits(RvsdgRegionId thetaReg)
    {
        if (m_graph.regionLoopIsCounted[thetaReg] == 0) {
            return;
        }
        const RvsdgNodeId startN = m_graph.regionLoopStart[thetaReg];
        const RvsdgNodeId endN = m_graph.regionLoopEnd[thetaReg];
        const RvsdgNodeId varN = m_graph.regionLoopVarNode[thetaReg];
        if (startN == kInvalidRvsdgNode || endN == kInvalidRvsdgNode || varN == kInvalidRvsdgNode
            || varN < m_nodeBase) {
            return;
        }
        const size_t vrel = static_cast<size_t>(varN) - m_nodeBase;
        if (vrel >= m_knownZero.size()) {
            return;
        }
        if (m_graph.nodeOps[startN] != RvsdgOp::ConstInt || m_graph.nodeOps[endN] != RvsdgOp::ConstInt) {
            return;
        }
        const TypeId ty = m_graph.nodeTypes[varN];
        if (!m_types.isInt(ty)) {
            return;
        }
        const uint32_t bits = intBitWidth(m_types, ty);
        if (bits == 0U) {
            return;
        }
        const uint64_t mask = maskForBits(bits);
        const bool inc = (m_graph.regionLoopInclusive[thetaReg] != 0);
        if (!m_types.isSignedInt(ty)) {
            const uint64_t su = m_graph.nodeImmU64[startN] & mask;
            const uint64_t eu = m_graph.nodeImmU64[endN] & mask;
            if (su > eu) {
                return;
            }
            const uint64_t maxV = inc ? eu : ((eu > 0ULL) ? (eu - 1ULL) : 0ULL);
            const uint64_t kz = knownZeroAboveMax(maxV, bits);
            m_knownZero[vrel] = kz;
            const uint32_t lz = countLeadingSetBitsInWidth(kz, bits);
            m_minSignBits[vrel] = std::max(1U, lz);
        } else {
            const int64_t ss = signExtend(m_graph.nodeImmU64[startN], bits);
            const int64_t es = signExtend(m_graph.nodeImmU64[endN], bits);
            if (ss < 0 || es < ss) {
                return;
            }
            const int64_t maxS = inc ? es : ((es > 0) ? (es - 1) : 0);
            const uint64_t kz = knownZeroAboveMax(static_cast<uint64_t>(maxS), bits);
            m_knownZero[vrel] = kz;
            const uint32_t lz = countLeadingSetBitsInWidth(kz, bits);
            m_minSignBits[vrel] = std::max(1U, lz);
        }
    }

    uint8_t replaceNodeWith(RvsdgNodeId cur, RvsdgNodeId target)
    {
        setRepl(cur, target);
        m_graph.nodeFlags[cur] |= kRvsdgFlagDead;
        m_graph.unlinkNode(cur);
        return 2U;
    }

    // Applies host-neutral algebraic, bit, shift-roundtrip, and power-of-two strength-reduction rewrites.
    // Returns 0 for no change, 1 for in-place mutation, or 2 when replaced with an existing node.
    uint8_t trySimplifyAlgebraic(RvsdgRegionId reg, RvsdgNodeId n,
                                 std::vector<std::unordered_map<GvnKey, RvsdgNodeId, GvnKeyHash>>& scopes)
    {
        const RvsdgOp op = m_graph.nodeOps[n];
        if (isConstOp(op) || (m_graph.nodeFlags[n] & kRvsdgFlagPure) == 0) {
            return 0U;
        }
        const TypeId ty = m_graph.nodeTypes[n];
        const uint32_t is = m_graph.nodeInputStart[n];
        const uint32_t ic = m_graph.nodeInputCount[n];

        // Boolean unary/binary identities and integer comparison folding.
        if (ty == kBoolType) {
            if (op == RvsdgOp::Not && ic == 1U) {
                const RvsdgNodeId a = m_graph.inputPool[is];
                if (m_graph.nodeOps[a] == RvsdgOp::Not && m_graph.nodeInputCount[a] == 1U) {
                    return replaceNodeWith(n, m_graph.inputPool[m_graph.nodeInputStart[a]]);
                }
                return 0U;
            }
            if ((op == RvsdgOp::LogAnd || op == RvsdgOp::LogOr) && ic == 2U) {
                const RvsdgNodeId lhs = m_graph.inputPool[is];
                const RvsdgNodeId rhs = m_graph.inputPool[is + 1U];
                const bool lhsConst = (m_graph.nodeOps[lhs] == RvsdgOp::ConstBool);
                const bool rhsConst = (m_graph.nodeOps[rhs] == RvsdgOp::ConstBool);
                const bool lb = lhsConst && (m_graph.nodeImmU64[lhs] != 0ULL);
                const bool rb = rhsConst && (m_graph.nodeImmU64[rhs] != 0ULL);
                if (lhs == rhs) {
                    return replaceNodeWith(n, lhs);
                }
                if (op == RvsdgOp::LogAnd) {
                    if ((lhsConst && !lb) || (rhsConst && !rb)) {
                        mutateToConstBool(n, false);
                        return 1U;
                    }
                    if (lhsConst && lb) {
                        return replaceNodeWith(n, rhs);
                    }
                    if (rhsConst && rb) {
                        return replaceNodeWith(n, lhs);
                    }
                } else {
                    if ((lhsConst && lb) || (rhsConst && rb)) {
                        mutateToConstBool(n, true);
                        return 1U;
                    }
                    if (lhsConst && !lb) {
                        return replaceNodeWith(n, rhs);
                    }
                    if (rhsConst && !rb) {
                        return replaceNodeWith(n, lhs);
                    }
                }
                return 0U;
            }
            if ((op == RvsdgOp::Eq || op == RvsdgOp::Ne || op == RvsdgOp::Lt || op == RvsdgOp::Le || op == RvsdgOp::Gt
                 || op == RvsdgOp::Ge)
                && ic == 2U) {
                const RvsdgNodeId lhs = m_graph.inputPool[is];
                const RvsdgNodeId rhs = m_graph.inputPool[is + 1U];
                const TypeId argTy = m_graph.nodeTypes[lhs];
                if (argTy == m_graph.nodeTypes[rhs] && (m_types.isInt(argTy) || argTy == kBoolType)) {
                    if (lhs == rhs) {
                        const bool res = (op == RvsdgOp::Eq || op == RvsdgOp::Le || op == RvsdgOp::Ge);
                        mutateToConstBool(n, res);
                        return 1U;
                    }
                    if (m_types.isInt(argTy)) {
                        const uint32_t abits = intBitWidth(m_types, argTy);
                        if (abits > 0U) {
                            const uint64_t amask = maskForBits(abits);
                            const uint64_t lkz = kzOf(lhs) & amask;
                            const uint64_t lko = koOf(lhs) & amask;
                            const uint64_t rkz = kzOf(rhs) & amask;
                            const uint64_t rko = koOf(rhs) & amask;
                            if ((op == RvsdgOp::Eq || op == RvsdgOp::Ne) && (((lkz & rko) | (lko & rkz)) != 0ULL)) {
                                mutateToConstBool(n, op == RvsdgOp::Ne);
                                return 1U;
                            }
                            if (!m_types.isSignedInt(argTy)) {
                                const uint64_t lMin = lko;
                                const uint64_t lMax = (~lkz) & amask;
                                const uint64_t rMin = rko;
                                const uint64_t rMax = (~rkz) & amask;
                                if (op == RvsdgOp::Lt) {
                                    if (lMax < rMin) {
                                        mutateToConstBool(n, true);
                                        return 1U;
                                    }
                                    if (lMin >= rMax) {
                                        mutateToConstBool(n, false);
                                        return 1U;
                                    }
                                } else if (op == RvsdgOp::Le) {
                                    if (lMax <= rMin) {
                                        mutateToConstBool(n, true);
                                        return 1U;
                                    }
                                    if (lMin > rMax) {
                                        mutateToConstBool(n, false);
                                        return 1U;
                                    }
                                } else if (op == RvsdgOp::Gt) {
                                    if (lMin > rMax) {
                                        mutateToConstBool(n, true);
                                        return 1U;
                                    }
                                    if (lMax <= rMin) {
                                        mutateToConstBool(n, false);
                                        return 1U;
                                    }
                                } else if (op == RvsdgOp::Ge) {
                                    if (lMin >= rMax) {
                                        mutateToConstBool(n, true);
                                        return 1U;
                                    }
                                    if (lMax < rMin) {
                                        mutateToConstBool(n, false);
                                        return 1U;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return 0U;
        }

        if (!m_types.isInt(ty)) {
            return 0U;
        }
        const uint32_t bits = intBitWidth(m_types, ty);
        if (bits == 0U) {
            return 0U;
        }
        const uint64_t mask = maskForBits(bits);
        const bool isSigned = m_types.isSignedInt(ty);

        if (op == RvsdgOp::BitNot && ic == 1U) {
            const RvsdgNodeId a = m_graph.inputPool[is];
            if (m_graph.nodeOps[a] == RvsdgOp::BitNot && m_graph.nodeInputCount[a] == 1U) {
                return replaceNodeWith(n, m_graph.inputPool[m_graph.nodeInputStart[a]]);
            }
            return 0U;
        }
        if (ic != 2U && ic != 3U) {
            return 0U;
        }

        const RvsdgNodeId lhs = m_graph.inputPool[is];
        const RvsdgNodeId rhs = m_graph.inputPool[is + 1U];
        const bool lhsConst = (m_graph.nodeOps[lhs] == RvsdgOp::ConstInt);
        const bool rhsConst = (m_graph.nodeOps[rhs] == RvsdgOp::ConstInt);
        const uint64_t lc = lhsConst ? (m_graph.nodeImmU64[lhs] & mask) : 0ULL;
        const uint64_t rc = rhsConst ? (m_graph.nodeImmU64[rhs] & mask) : 0ULL;
        const Span sp = m_graph.nodeSpans[n];

        if (op == RvsdgOp::Div || op == RvsdgOp::DivOr) {
            if (rhsConst && rc == 1ULL) {
                return replaceNodeWith(n, lhs);
            }
            if (!isSigned && rhsConst && isPowerOfTwoGt1(rc)) {
                const uint32_t k = ctzU64(rc);
                const RvsdgNodeId cnode = insertConstIntBefore(reg, n, ty, sp, k, false, scopes);
                updateKnownBits(cnode);
                m_graph.nodeOps[n] = RvsdgOp::Shr;
                m_graph.nodeInputCount[n] = 2U;
                m_graph.inputPool[is] = lhs;
                m_graph.inputPool[is + 1U] = cnode;
                m_graph.nodeFlags[n] = kRvsdgFlagPure;
                return 1U;
            }
            return 0U;
        }
        if (op == RvsdgOp::Rem || op == RvsdgOp::RemOr) {
            if (rhsConst && rc == 1ULL) {
                mutateToConstInt(n, 0ULL, isSigned);
                return 1U;
            }
            if (!isSigned && rhsConst && isPowerOfTwoGt1(rc)) {
                const uint64_t maskVal = (rc - 1ULL) & mask;
                const RvsdgNodeId cnode = insertConstIntBefore(reg, n, ty, sp, maskVal, false, scopes);
                updateKnownBits(cnode);
                m_graph.nodeOps[n] = RvsdgOp::BitAnd;
                m_graph.nodeInputCount[n] = 2U;
                m_graph.inputPool[is] = lhs;
                m_graph.inputPool[is + 1U] = cnode;
                m_graph.nodeFlags[n] = kRvsdgFlagPure;
                return 1U;
            }
            return 0U;
        }

        if (ic != 2U) {
            return 0U;
        }

        if (op == RvsdgOp::Add || op == RvsdgOp::WrapAdd || op == RvsdgOp::SatAdd) {
            if (rhsConst && rc == 0ULL) {
                return replaceNodeWith(n, lhs);
            }
            if (lhsConst && lc == 0ULL) {
                return replaceNodeWith(n, rhs);
            }
            if (op == RvsdgOp::SatAdd && !isSigned) {
                if ((rhsConst && rc == mask) || (lhsConst && lc == mask)) {
                    mutateToConstInt(n, mask, false);
                    return 1U;
                }
                const uint64_t uMaxL = (~kzOf(lhs)) & mask;
                const uint64_t uMaxR = (~kzOf(rhs)) & mask;
                if (uMaxL <= mask - uMaxR) {
                    m_graph.nodeOps[n] = RvsdgOp::WrapAdd;
                    return 1U;
                }
            }
            if (op == RvsdgOp::WrapAdd) {
                if (m_graph.nodeOps[lhs] == RvsdgOp::WrapSub && m_graph.nodeInputCount[lhs] == 2U
                    && m_graph.inputPool[m_graph.nodeInputStart[lhs] + 1U] == rhs) {
                    return replaceNodeWith(n, m_graph.inputPool[m_graph.nodeInputStart[lhs]]);
                }
                if (m_graph.nodeOps[rhs] == RvsdgOp::WrapSub && m_graph.nodeInputCount[rhs] == 2U
                    && m_graph.inputPool[m_graph.nodeInputStart[rhs] + 1U] == lhs) {
                    return replaceNodeWith(n, m_graph.inputPool[m_graph.nodeInputStart[rhs]]);
                }
            }
            return 0U;
        }

        if (op == RvsdgOp::Sub || op == RvsdgOp::WrapSub || op == RvsdgOp::SatSub) {
            if (rhsConst && rc == 0ULL) {
                return replaceNodeWith(n, lhs);
            }
            if (lhs == rhs) {
                mutateToConstInt(n, 0ULL, isSigned);
                return 1U;
            }
            if (op == RvsdgOp::SatSub && !isSigned) {
                if (lhsConst && lc == 0ULL) {
                    mutateToConstInt(n, 0ULL, false);
                    return 1U;
                }
                const uint64_t uMinL = koOf(lhs) & mask;
                const uint64_t uMaxR = (~kzOf(rhs)) & mask;
                if (uMinL >= uMaxR) {
                    m_graph.nodeOps[n] = RvsdgOp::WrapSub;
                    return 1U;
                }
            }
            if (op == RvsdgOp::WrapSub && m_graph.nodeOps[lhs] == RvsdgOp::WrapAdd
                && m_graph.nodeInputCount[lhs] == 2U) {
                const uint32_t lis = m_graph.nodeInputStart[lhs];
                if (m_graph.inputPool[lis + 1U] == rhs) {
                    return replaceNodeWith(n, m_graph.inputPool[lis]);
                }
                if (m_graph.inputPool[lis] == rhs) {
                    return replaceNodeWith(n, m_graph.inputPool[lis + 1U]);
                }
            }
            return 0U;
        }

        if (op == RvsdgOp::Mul || op == RvsdgOp::WrapMul) {
            if ((rhsConst && rc == 0ULL) || (lhsConst && lc == 0ULL)) {
                mutateToConstInt(n, 0ULL, isSigned);
                return 1U;
            }
            if (rhsConst && rc == 1ULL) {
                return replaceNodeWith(n, lhs);
            }
            if (lhsConst && lc == 1ULL) {
                return replaceNodeWith(n, rhs);
            }
            if (rhsConst && isPowerOfTwoGt1(rc)) {
                const uint32_t k = ctzU64(rc);
                const uint64_t topM = topKMask(bits, k);
                if (op == RvsdgOp::WrapMul || (!isSigned && (kzOf(lhs) & topM) == topM)) {
                    const RvsdgNodeId cnode = insertConstIntBefore(reg, n, ty, sp, k, isSigned, scopes);
                    updateKnownBits(cnode);
                    m_graph.nodeOps[n] = RvsdgOp::Shl;
                    m_graph.inputPool[is] = lhs;
                    m_graph.inputPool[is + 1U] = cnode;
                    m_graph.nodeFlags[n] = static_cast<uint8_t>(kRvsdgFlagPure | (isSigned ? kRvsdgFlagSigned : 0U));
                    return 1U;
                }
            }
            if (lhsConst && isPowerOfTwoGt1(lc)) {
                const uint32_t k = ctzU64(lc);
                const uint64_t topM = topKMask(bits, k);
                if (op == RvsdgOp::WrapMul || (!isSigned && (kzOf(rhs) & topM) == topM)) {
                    const RvsdgNodeId cnode = insertConstIntBefore(reg, n, ty, sp, k, isSigned, scopes);
                    updateKnownBits(cnode);
                    m_graph.nodeOps[n] = RvsdgOp::Shl;
                    m_graph.inputPool[is] = rhs;
                    m_graph.inputPool[is + 1U] = cnode;
                    m_graph.nodeFlags[n] = static_cast<uint8_t>(kRvsdgFlagPure | (isSigned ? kRvsdgFlagSigned : 0U));
                    return 1U;
                }
            }
            return 0U;
        }

        if (op == RvsdgOp::BitAnd) {
            if ((rhsConst && rc == 0ULL) || (lhsConst && lc == 0ULL)) {
                mutateToConstInt(n, 0ULL, isSigned);
                return 1U;
            }
            if (rhsConst && rc == mask) {
                return replaceNodeWith(n, lhs);
            }
            if (lhsConst && lc == mask) {
                return replaceNodeWith(n, rhs);
            }
            if (lhs == rhs) {
                return replaceNodeWith(n, lhs);
            }
            if (((kzOf(lhs) | kzOf(rhs)) & mask) == mask) {
                mutateToConstInt(n, 0ULL, isSigned);
                return 1U;
            }
            if (rhsConst && ((kzOf(lhs) & (~rc & mask)) == (~rc & mask))) {
                return replaceNodeWith(n, lhs);
            }
            if (lhsConst && ((kzOf(rhs) & (~lc & mask)) == (~lc & mask))) {
                return replaceNodeWith(n, rhs);
            }
            return 0U;
        }

        if (op == RvsdgOp::BitOr) {
            if (rhsConst && rc == 0ULL) {
                return replaceNodeWith(n, lhs);
            }
            if (lhsConst && lc == 0ULL) {
                return replaceNodeWith(n, rhs);
            }
            if ((rhsConst && rc == mask) || (lhsConst && lc == mask)) {
                mutateToConstInt(n, mask, isSigned);
                return 1U;
            }
            if (lhs == rhs) {
                return replaceNodeWith(n, lhs);
            }
            if (((koOf(lhs) | koOf(rhs)) & mask) == mask) {
                mutateToConstInt(n, mask, isSigned);
                return 1U;
            }
            if (rhsConst && ((koOf(lhs) & rc) == rc)) {
                return replaceNodeWith(n, lhs);
            }
            if (lhsConst && ((koOf(rhs) & lc) == lc)) {
                return replaceNodeWith(n, rhs);
            }
            return 0U;
        }

        if (op == RvsdgOp::BitXor) {
            if (rhsConst && rc == 0ULL) {
                return replaceNodeWith(n, lhs);
            }
            if (lhsConst && lc == 0ULL) {
                return replaceNodeWith(n, rhs);
            }
            if (lhs == rhs) {
                mutateToConstInt(n, 0ULL, isSigned);
                return 1U;
            }
            if (m_graph.nodeOps[lhs] == RvsdgOp::BitXor && m_graph.nodeInputCount[lhs] == 2U) {
                const uint32_t lis = m_graph.nodeInputStart[lhs];
                if (m_graph.inputPool[lis + 1U] == rhs) {
                    return replaceNodeWith(n, m_graph.inputPool[lis]);
                }
                if (m_graph.inputPool[lis] == rhs) {
                    return replaceNodeWith(n, m_graph.inputPool[lis + 1U]);
                }
            }
            if (m_graph.nodeOps[rhs] == RvsdgOp::BitXor && m_graph.nodeInputCount[rhs] == 2U) {
                const uint32_t ris = m_graph.nodeInputStart[rhs];
                if (m_graph.inputPool[ris + 1U] == lhs) {
                    return replaceNodeWith(n, m_graph.inputPool[ris]);
                }
                if (m_graph.inputPool[ris] == lhs) {
                    return replaceNodeWith(n, m_graph.inputPool[ris + 1U]);
                }
            }
            return 0U;
        }

        if (op == RvsdgOp::Shl) {
            if (rhsConst && (rc & (bits - 1U)) == 0ULL) {
                return replaceNodeWith(n, lhs);
            }
            if (lhsConst && lc == 0ULL) {
                mutateToConstInt(n, 0ULL, isSigned);
                return 1U;
            }
            if (rhsConst && m_graph.nodeOps[lhs] == RvsdgOp::Shl && m_graph.nodeInputCount[lhs] == 2U) {
                const uint32_t lis = m_graph.nodeInputStart[lhs];
                const RvsdgNodeId innerX = m_graph.inputPool[lis];
                const RvsdgNodeId innerSh = m_graph.inputPool[lis + 1U];
                if (m_graph.nodeOps[innerSh] == RvsdgOp::ConstInt && m_graph.nodeTypes[innerX] == ty) {
                    const uint32_t k0 = static_cast<uint32_t>(m_graph.nodeImmU64[innerSh]) & (bits - 1U);
                    const uint32_t k1 = static_cast<uint32_t>(rc) & (bits - 1U);
                    const uint32_t ksum = k0 + k1;
                    if (ksum >= bits) {
                        mutateToConstInt(n, 0ULL, isSigned);
                        return 1U;
                    }
                    const RvsdgNodeId cnode = insertConstIntBefore(reg, n, ty, sp, ksum, isSigned, scopes);
                    updateKnownBits(cnode);
                    m_graph.inputPool[is] = innerX;
                    m_graph.inputPool[is + 1U] = cnode;
                    return 1U;
                }
            }
            return 0U;
        }

        if (op == RvsdgOp::Shr) {
            if (rhsConst && (rc & (bits - 1U)) == 0ULL) {
                return replaceNodeWith(n, lhs);
            }
            if (lhsConst && lc == 0ULL) {
                mutateToConstInt(n, 0ULL, isSigned);
                return 1U;
            }
            if (rhsConst && m_graph.nodeOps[lhs] == RvsdgOp::Shr && m_graph.nodeInputCount[lhs] == 2U) {
                const uint32_t lis = m_graph.nodeInputStart[lhs];
                const RvsdgNodeId innerX = m_graph.inputPool[lis];
                const RvsdgNodeId innerSh = m_graph.inputPool[lis + 1U];
                if (m_graph.nodeOps[innerSh] == RvsdgOp::ConstInt && m_graph.nodeTypes[innerX] == ty) {
                    const uint32_t k0 = static_cast<uint32_t>(m_graph.nodeImmU64[innerSh]) & (bits - 1U);
                    const uint32_t k1 = static_cast<uint32_t>(rc) & (bits - 1U);
                    const uint32_t ksum = k0 + k1;
                    if (!isSigned && ksum >= bits) {
                        mutateToConstInt(n, 0ULL, false);
                        return 1U;
                    }
                    if (ksum < bits) {
                        const RvsdgNodeId cnode = insertConstIntBefore(reg, n, ty, sp, ksum, isSigned, scopes);
                        updateKnownBits(cnode);
                        m_graph.inputPool[is] = innerX;
                        m_graph.inputPool[is + 1U] = cnode;
                        return 1U;
                    }
                }
            }
            if (rhsConst && m_graph.nodeOps[lhs] == RvsdgOp::Shl && m_graph.nodeInputCount[lhs] == 2U) {
                const uint32_t lis = m_graph.nodeInputStart[lhs];
                const RvsdgNodeId innerX = m_graph.inputPool[lis];
                const RvsdgNodeId innerSh = m_graph.inputPool[lis + 1U];
                if (m_graph.nodeOps[innerSh] == RvsdgOp::ConstInt && m_graph.nodeTypes[innerX] == ty) {
                    const uint32_t k0 = static_cast<uint32_t>(m_graph.nodeImmU64[innerSh]) & (bits - 1U);
                    const uint32_t k1 = static_cast<uint32_t>(rc) & (bits - 1U);
                    if (k0 == k1 && k0 > 0U) {
                        if (!isSigned) {
                            const uint64_t topM = topKMask(bits, k0);
                            if ((kzOf(innerX) & topM) == topM) {
                                return replaceNodeWith(n, innerX);
                            }
                        } else if (sbOf(innerX) >= (k0 + 1U)) {
                            return replaceNodeWith(n, innerX);
                        }
                    }
                }
            }
            return 0U;
        }

        return 0U;
    }

    void visitRegion(RvsdgRegionId reg, std::vector<std::unordered_map<GvnKey, RvsdgNodeId, GvnKeyHash>>& scopes,
                     uint32_t& cseEliminated, uint32_t& constFolded)
    {
        scopes.emplace_back();
        RvsdgNodeId cur = m_graph.regionFirstNode[reg];
        while (cur != kInvalidRvsdgNode) {
            const RvsdgNodeId next = m_graph.nodeNextInRegion[cur];
            // 1. Substitute inputs through replacement map.
            const uint32_t is = m_graph.nodeInputStart[cur];
            const uint32_t ic = m_graph.nodeInputCount[cur];
            for (uint32_t i = 0; i < ic; ++i) {
                m_graph.inputPool[is + i] = resolve(m_graph.inputPool[is + i]);
            }

            const RvsdgOp op = m_graph.nodeOps[cur];
            if (op == RvsdgOp::Gamma || op == RvsdgOp::Switch || op == RvsdgOp::WeakLock) {
                const RvsdgRegionId gammaReg = m_graph.nodeAux[cur];
                rewriteRegionPorts(gammaReg);
                const uint32_t ss = m_graph.regionSubStart[gammaReg];
                const uint32_t sc = m_graph.regionSubCount[gammaReg];
                for (uint32_t si = 0; si < sc; ++si) {
                    visitRegion(m_graph.subregionPool[ss + si], scopes, cseEliminated, constFolded);
                }
                cur = next;
                continue;
            }
            if (op == RvsdgOp::Theta) {
                const RvsdgRegionId thetaReg = m_graph.nodeAux[cur];
                rewriteRegionPorts(thetaReg);
                seedThetaKnownBits(thetaReg);
                visitRegion(thetaReg, scopes, cseEliminated, constFolded);
                cur = next;
                continue;
            }
            if (op == RvsdgOp::Catch || op == RvsdgOp::Scope || op == RvsdgOp::Defer || op == RvsdgOp::ErrDefer
                || op == RvsdgOp::WithAlloc || op == RvsdgOp::WithScratch || op == RvsdgOp::ArcWith
                || op == RvsdgOp::WithCap || op == RvsdgOp::ParScope || op == RvsdgOp::TableEach) {
                const RvsdgRegionId subReg = m_graph.nodeAux[cur];
                if (subReg != kInvalidRvsdgRegion) {
                    rewriteRegionPorts(subReg);
                    visitRegion(subReg, scopes, cseEliminated, constFolded);
                }
                cur = next;
                continue;
            }

            // 2. Constant folding and algebraic rewrites for pure simple nodes.
            const bool wasConst = isConstOp(op);
            if (!wasConst && tryFoldConstant(cur)) {
                ++constFolded;
            } else if (!wasConst) {
                const uint8_t simp = trySimplifyAlgebraic(reg, cur, scopes);
                if (simp == 2U) {
                    ++constFolded;
                    cur = next;
                    continue;
                }
                if (simp == 1U) {
                    ++constFolded;
                }
            }
            updateKnownBits(cur);

            // 3. Region-scoped GVN / CSE for pure simple nodes (excluding RegionArg).
            const RvsdgOp curOp = m_graph.nodeOps[cur];
            if ((m_graph.nodeFlags[cur] & kRvsdgFlagPure) != 0 && curOp != RvsdgOp::RegionArg) {
                GvnKey key;
                key.op = curOp;
                key.type = m_graph.nodeTypes[cur];
                key.imm = m_graph.nodeImmU64[cur];
                key.aux = m_graph.nodeAux[cur];
                key.aux2 = m_graph.nodeAux2[cur];
                const uint32_t curIs = m_graph.nodeInputStart[cur];
                const uint32_t curIc = m_graph.nodeInputCount[cur];
                key.inputs.assign(m_graph.inputPool.begin() + curIs, m_graph.inputPool.begin() + curIs + curIc);
                const bool canSwap = isCommutativeOp(curOp)
                    && !(m_exactFp && (curOp == RvsdgOp::FloatMin || curOp == RvsdgOp::FloatMax));
                if (canSwap && key.inputs.size() == 2U && key.inputs[0] > key.inputs[1]) {
                    std::swap(key.inputs[0], key.inputs[1]);
                }

                RvsdgNodeId existing = kInvalidRvsdgNode;
                for (auto it = scopes.rbegin(); it != scopes.rend(); ++it) {
                    if (const auto fit = it->find(key); fit != it->end()) {
                        existing = fit->second;
                        break;
                    }
                }
                if (existing != kInvalidRvsdgNode) {
                    setRepl(cur, existing);
                    m_graph.nodeFlags[cur] |= kRvsdgFlagDead;
                    m_graph.unlinkNode(cur);
                    if (!isConstOp(curOp)) {
                        ++cseEliminated;
                    }
                } else {
                    scopes.back().emplace(std::move(key), cur);
                }
            }
            cur = next;
        }
        rewriteRegionPorts(reg);
        scopes.pop_back();
    }
};

struct BoundFact
{
    RvsdgNodeId varKey = kInvalidRvsdgNode;
    bool isSlice = false;
    uint32_t sliceLocal = 0;
    uint64_t constBound = 0;
    bool strict = true; // true: <, false: <=
};

class BcePass
{
public:
    BcePass(RvsdgGraph& graph, const TypePool& types, const std::vector<uint8_t>& mutatedLocals,
            std::unordered_set<NodeId>& provenAstNodes)
        : m_graph(graph)
        , m_types(types)
        , m_mutatedLocals(mutatedLocals)
        , m_provenAstNodes(provenAstNodes)
    {
    }

    void run(RvsdgRegionId root, size_t nodeBase, uint32_t& bceEliminated)
    {
        m_nodeBase = nodeBase;
        m_facts.clear();
        m_nonNeg.assign(m_graph.nodeOps.size() - nodeBase, 0);
        m_nonNegTrail.clear();
        visitRegion(root, bceEliminated);
    }

private:
    RvsdgGraph& m_graph;
    const TypePool& m_types;
    const std::vector<uint8_t>& m_mutatedLocals;
    std::unordered_set<NodeId>& m_provenAstNodes;
    size_t m_nodeBase = 0;
    std::vector<BoundFact> m_facts;
    std::vector<uint8_t> m_nonNeg;
    std::vector<std::pair<uint32_t, uint8_t>> m_nonNegTrail;

    void setNonNeg(RvsdgNodeId n, uint8_t val)
    {
        if (n >= m_nodeBase) {
            const size_t rel = static_cast<size_t>(n) - m_nodeBase;
            if (rel < m_nonNeg.size() && m_nonNeg[rel] != val) {
                m_nonNegTrail.emplace_back(static_cast<uint32_t>(rel), m_nonNeg[rel]);
                m_nonNeg[rel] = val;
            }
        }
    }

    void unwindNonNeg(size_t mark)
    {
        while (m_nonNegTrail.size() > mark) {
            const auto [rel, prev] = m_nonNegTrail.back();
            m_nonNegTrail.pop_back();
            m_nonNeg[rel] = prev;
        }
    }

    // Canonicalize an SSA index value by unwrapping widening unsigned casts.
    RvsdgNodeId canonicalVar(RvsdgNodeId n) const
    {
        while (n != kInvalidRvsdgNode && n < m_graph.nodeOps.size()) {
            if (m_graph.nodeOps[n] == RvsdgOp::CastFrom && m_graph.nodeInputCount[n] == 1U) {
                const RvsdgNodeId src = m_graph.inputPool[m_graph.nodeInputStart[n]];
                const TypeId dstTy = m_graph.nodeTypes[n];
                const TypeId srcTy = m_graph.nodeTypes[src];
                if (m_types.isUnsignedInt(dstTy) && m_types.isUnsignedInt(srcTy)
                    && intBitWidth(m_types, dstTy) >= intBitWidth(m_types, srcTy)) {
                    n = src;
                    continue;
                }
            }
            break;
        }
        return n;
    }

    RvsdgNodeId immutableSliceNodeOf(RvsdgNodeId base) const
    {
        if (base == kInvalidRvsdgNode || base >= m_graph.nodeOps.size()) {
            return kInvalidRvsdgNode;
        }
        const TypeId bt = m_graph.nodeTypes[base];
        const TypeKind bk = m_types.kindOf(bt);
        if (bk != TypeKind::ViewSlice && bt != kStrType) {
            return kInvalidRvsdgNode;
        }
        if (m_graph.nodeOps[base] == RvsdgOp::LocalLoad) {
            return kInvalidRvsdgNode;
        }
        if (m_graph.nodeOps[base] == RvsdgOp::RegionArg) {
            const uint32_t lid = m_graph.nodeAux[base];
            if (lid != 0 && lid < m_mutatedLocals.size() && m_mutatedLocals[lid] != 0) {
                return kInvalidRvsdgNode;
            }
        }
        return base;
    }

    RvsdgNodeId sliceLenNodeOf(RvsdgNodeId n) const
    {
        if (n == kInvalidRvsdgNode || n >= m_graph.nodeOps.size()) {
            return kInvalidRvsdgNode;
        }
        if (m_graph.nodeOps[n] == RvsdgOp::CastTrunc && m_graph.nodeInputCount[n] == 1U) {
            // u32.trunc(Slice.len(buf)) <= Slice.len(buf), so idx < trunc(len) still implies idx < len.
            const RvsdgNodeId inner = m_graph.inputPool[m_graph.nodeInputStart[n]];
            if (m_types.isUnsignedInt(m_graph.nodeTypes[n])) {
                n = inner;
            }
        }
        if (m_graph.nodeOps[n] == RvsdgOp::SliceLen && m_graph.nodeInputCount[n] == 1U) {
            return immutableSliceNodeOf(m_graph.inputPool[m_graph.nodeInputStart[n]]);
        }
        return kInvalidRvsdgNode;
    }

    bool isConstNonNeg(RvsdgNodeId n, uint64_t& valOut) const
    {
        if (n == kInvalidRvsdgNode || m_graph.nodeOps[n] != RvsdgOp::ConstInt) {
            return false;
        }
        const TypeId ty = m_graph.nodeTypes[n];
        const uint32_t bits = intBitWidth(m_types, ty);
        if (bits == 0U) {
            return false;
        }
        if (m_types.isSignedInt(ty)) {
            const int64_t sv = signExtend(m_graph.nodeImmU64[n], bits);
            if (sv < 0) {
                return false;
            }
            valOut = static_cast<uint64_t>(sv);
            return true;
        }
        valOut = m_graph.nodeImmU64[n] & maskForBits(bits);
        return true;
    }

    bool isNonNeg(RvsdgNodeId n) const
    {
        if (n == kInvalidRvsdgNode) {
            return false;
        }
        if (m_types.isUnsignedInt(m_graph.nodeTypes[n])) {
            return true;
        }
        uint64_t cv = 0;
        if (isConstNonNeg(n, cv)) {
            return true;
        }
        const RvsdgNodeId canon = canonicalVar(n);
        if (canon < m_nodeBase) {
            return false;
        }
        const size_t rel = static_cast<size_t>(canon) - m_nodeBase;
        return rel < m_nonNeg.size() && m_nonNeg[rel] != 0;
    }

    void extractCondFacts(RvsdgNodeId cond, bool positive, std::vector<BoundFact>& outFacts) const
    {
        if (cond == kInvalidRvsdgNode || cond >= m_graph.nodeOps.size()) {
            return;
        }
        const RvsdgOp op = m_graph.nodeOps[cond];
        const uint32_t is = m_graph.nodeInputStart[cond];
        const uint32_t ic = m_graph.nodeInputCount[cond];
        if (op == RvsdgOp::Not && ic == 1U) {
            extractCondFacts(m_graph.inputPool[is], !positive, outFacts);
            return;
        }
        if (op == RvsdgOp::Gamma) {
            const RvsdgRegionId gammaReg = m_graph.nodeAux[cond];
            const uint32_t ss = m_graph.regionSubStart[gammaReg];
            const uint32_t sc = m_graph.regionSubCount[gammaReg];
            if (sc >= 2U) {
                const RvsdgNodeId pred = m_graph.regionPredNode[gammaReg];
                const RvsdgRegionId thenReg = m_graph.subregionPool[ss];
                const RvsdgRegionId elseReg = m_graph.subregionPool[ss + 1U];
                const RvsdgNodeId thenVal = (m_graph.regionResultCount[thenReg] >= 2U)
                    ? m_graph.portPool[m_graph.regionResultStart[thenReg] + 1U]
                    : kInvalidRvsdgNode;
                const RvsdgNodeId elseVal = (m_graph.regionResultCount[elseReg] >= 2U)
                    ? m_graph.portPool[m_graph.regionResultStart[elseReg] + 1U]
                    : kInvalidRvsdgNode;
                if (positive && elseVal != kInvalidRvsdgNode && m_graph.nodeOps[elseVal] == RvsdgOp::ConstBool
                    && m_graph.nodeImmU64[elseVal] == 0ULL) {
                    extractCondFacts(pred, true, outFacts);
                    extractCondFacts(thenVal, true, outFacts);
                    return;
                }
                if (!positive && thenVal != kInvalidRvsdgNode && m_graph.nodeOps[thenVal] == RvsdgOp::ConstBool
                    && m_graph.nodeImmU64[thenVal] == 1ULL) {
                    extractCondFacts(pred, false, outFacts);
                    extractCondFacts(elseVal, false, outFacts);
                    return;
                }
            }
            return;
        }
        if (positive && op == RvsdgOp::LogAnd && ic == 2U) {
            extractCondFacts(m_graph.inputPool[is], true, outFacts);
            extractCondFacts(m_graph.inputPool[is + 1U], true, outFacts);
            return;
        }
        if (!positive && op == RvsdgOp::LogOr && ic == 2U) {
            extractCondFacts(m_graph.inputPool[is], false, outFacts);
            extractCondFacts(m_graph.inputPool[is + 1U], false, outFacts);
            return;
        }
        if (ic != 2U) {
            return;
        }
        RvsdgOp eff = op;
        if (!positive) {
            switch (op) {
            case RvsdgOp::Lt:
                eff = RvsdgOp::Ge;
                break;
            case RvsdgOp::Le:
                eff = RvsdgOp::Gt;
                break;
            case RvsdgOp::Gt:
                eff = RvsdgOp::Le;
                break;
            case RvsdgOp::Ge:
                eff = RvsdgOp::Lt;
                break;
            default:
                return;
            }
        }
        RvsdgNodeId lhs = m_graph.inputPool[is];
        RvsdgNodeId rhs = m_graph.inputPool[is + 1U];
        bool strict = false;
        if (eff == RvsdgOp::Lt) {
            strict = true;
        } else if (eff == RvsdgOp::Le) {
            strict = false;
        } else if (eff == RvsdgOp::Gt) {
            std::swap(lhs, rhs);
            strict = true;
        } else if (eff == RvsdgOp::Ge) {
            std::swap(lhs, rhs);
            strict = false;
        } else {
            return;
        }

        const RvsdgNodeId vkey = canonicalVar(lhs);
        if (const RvsdgNodeId sliceNode = sliceLenNodeOf(rhs); sliceNode != kInvalidRvsdgNode) {
            outFacts.push_back(BoundFact{vkey, true, sliceNode, 0, strict});
            return;
        }
        uint64_t cv = 0;
        if (isConstNonNeg(rhs, cv)) {
            outFacts.push_back(BoundFact{vkey, false, 0, cv, strict});
        }
    }

    bool hasSliceBound(RvsdgNodeId vkey, uint32_t sliceLid, bool requireStrict) const
    {
        for (const auto& f : m_facts) {
            if (f.isSlice && f.varKey == vkey && f.sliceLocal == sliceLid && (!requireStrict || f.strict)) {
                return true;
            }
        }
        return false;
    }

    bool hasConstBoundLessThan(RvsdgNodeId vkey, uint64_t limit) const
    {
        for (const auto& f : m_facts) {
            if (!f.isSlice && f.varKey == vkey) {
                if (f.strict && f.constBound <= limit) {
                    return true;
                }
                if (!f.strict && f.constBound < limit) {
                    return true;
                }
            }
        }
        return false;
    }

    bool checkAccessSafe(RvsdgNodeId base, RvsdgNodeId idx) const
    {
        if (!isNonNeg(idx)) {
            return false;
        }
        const TypeId bt = m_graph.nodeTypes[base];
        const RvsdgNodeId idxKey = canonicalVar(idx);

        if (m_types.kindOf(bt) == TypeKind::Array) {
            const uint64_t arrLen = m_types.arrayInfo(bt).length;
            uint64_t cv = 0;
            if (isConstNonNeg(idx, cv)) {
                return cv < arrLen;
            }
            return hasConstBoundLessThan(idxKey, arrLen);
        }

        const RvsdgNodeId sliceNode = immutableSliceNodeOf(base);
        if (sliceNode != kInvalidRvsdgNode) {
            return hasSliceBound(idxKey, sliceNode, /*requireStrict=*/true);
        }
        return false;
    }

    void visitRegion(RvsdgRegionId reg, uint32_t& bceEliminated)
    {
        const size_t savedFactSize = m_facts.size();
        const size_t savedNnSize = m_nonNegTrail.size();
        for (RvsdgNodeId cur = m_graph.regionFirstNode[reg]; cur != kInvalidRvsdgNode;
             cur = m_graph.nodeNextInRegion[cur]) {
            const RvsdgOp op = m_graph.nodeOps[cur];
            if (op == RvsdgOp::IndexLoad || op == RvsdgOp::IndexStore) {
                const uint32_t is = m_graph.nodeInputStart[cur];
                if (m_graph.nodeInputCount[cur] >= 3U) {
                    const RvsdgNodeId base = m_graph.inputPool[is + 1U];
                    const RvsdgNodeId idx = m_graph.inputPool[is + 2U];
                    if (checkAccessSafe(base, idx)) {
                        m_graph.nodeFlags[cur] |= kRvsdgFlagProvenInBounds;
                        if (m_graph.nodeAstIds[cur] != kInvalidNode) {
                            m_provenAstNodes.insert(m_graph.nodeAstIds[cur]);
                        }
                        ++bceEliminated;
                    }
                }
                continue;
            }
            if (op == RvsdgOp::Gamma) {
                const RvsdgRegionId gammaReg = m_graph.nodeAux[cur];
                const RvsdgNodeId cond = m_graph.regionPredNode[gammaReg];
                const uint32_t ss = m_graph.regionSubStart[gammaReg];
                const uint32_t sc = m_graph.regionSubCount[gammaReg];
                if (sc >= 2U) {
                    const RvsdgRegionId thenReg = m_graph.subregionPool[ss];
                    const RvsdgRegionId elseReg = m_graph.subregionPool[ss + 1U];
                    const size_t fmark = m_facts.size();
                    const size_t nmark = m_nonNegTrail.size();

                    extractCondFacts(cond, /*positive=*/true, m_facts);
                    visitRegion(thenReg, bceEliminated);
                    m_facts.resize(fmark);
                    unwindNonNeg(nmark);

                    extractCondFacts(cond, /*positive=*/false, m_facts);
                    visitRegion(elseReg, bceEliminated);
                    m_facts.resize(fmark);
                    unwindNonNeg(nmark);

                    // Propagate negated condition after an unconditionally terminating branch.
                    if (m_graph.regionTerminates[thenReg] != 0 && m_graph.regionTerminates[elseReg] == 0) {
                        extractCondFacts(cond, /*positive=*/false, m_facts);
                    } else if (m_graph.regionTerminates[elseReg] != 0 && m_graph.regionTerminates[thenReg] == 0) {
                        extractCondFacts(cond, /*positive=*/true, m_facts);
                    }
                }
                continue;
            }
            if (op == RvsdgOp::Switch || op == RvsdgOp::WeakLock) {
                const RvsdgRegionId switchReg = m_graph.nodeAux[cur];
                const uint32_t ss = m_graph.regionSubStart[switchReg];
                const uint32_t sc = m_graph.regionSubCount[switchReg];
                for (uint32_t si = 0; si < sc; ++si) {
                    const size_t fmark = m_facts.size();
                    const size_t nmark = m_nonNegTrail.size();
                    visitRegion(m_graph.subregionPool[ss + si], bceEliminated);
                    m_facts.resize(fmark);
                    unwindNonNeg(nmark);
                }
                continue;
            }
            if (op == RvsdgOp::Theta) {
                const RvsdgRegionId thetaReg = m_graph.nodeAux[cur];
                const size_t fmark = m_facts.size();
                const size_t nmark = m_nonNegTrail.size();
                if (m_graph.regionLoopIsCounted[thetaReg] != 0) {
                    const RvsdgNodeId startNode = m_graph.regionLoopStart[thetaReg];
                    const RvsdgNodeId endNode = m_graph.regionLoopEnd[thetaReg];
                    const RvsdgNodeId indVar = m_graph.regionLoopVarNode[thetaReg];
                    const bool inclusive = (m_graph.regionLoopInclusive[thetaReg] != 0);
                    if (indVar != kInvalidRvsdgNode && isNonNeg(startNode)) {
                        setNonNeg(indVar, 1);
                        const RvsdgNodeId endKey = canonicalVar(endNode);
                        if (!inclusive) {
                            if (const RvsdgNodeId sliceNode = sliceLenNodeOf(endNode); sliceNode != kInvalidRvsdgNode) {
                                m_facts.push_back(BoundFact{indVar, true, sliceNode, 0, true});
                            }
                            for (size_t fi = 0; fi < fmark; ++fi) {
                                const BoundFact f = m_facts[fi];
                                if (f.varKey == endKey) {
                                    if (f.isSlice) {
                                        // end <= len(buf) or end < len(buf) implies i < len(buf).
                                        m_facts.push_back(BoundFact{indVar, true, f.sliceLocal, 0, true});
                                    } else {
                                        m_facts.push_back(BoundFact{indVar, false, 0, f.constBound, true});
                                    }
                                }
                            }
                            uint64_t cv = 0;
                            if (isConstNonNeg(endNode, cv)) {
                                m_facts.push_back(BoundFact{indVar, false, 0, cv, true});
                            }
                        } else {
                            for (size_t fi = 0; fi < fmark; ++fi) {
                                const BoundFact f = m_facts[fi];
                                if (f.varKey == endKey && f.strict) {
                                    if (f.isSlice) {
                                        m_facts.push_back(BoundFact{indVar, true, f.sliceLocal, 0, true});
                                    } else {
                                        m_facts.push_back(BoundFact{indVar, false, 0, f.constBound, true});
                                    }
                                }
                            }
                            uint64_t cv = 0;
                            if (isConstNonNeg(endNode, cv) && cv < std::numeric_limits<uint64_t>::max()) {
                                m_facts.push_back(BoundFact{indVar, false, 0, cv + 1ULL, true});
                            }
                        }
                    }
                }
                visitRegion(thetaReg, bceEliminated);
                m_facts.resize(fmark);
                unwindNonNeg(nmark);
                continue;
            }
            if (op == RvsdgOp::Catch || op == RvsdgOp::Scope || op == RvsdgOp::WithAlloc || op == RvsdgOp::WithScratch
                || op == RvsdgOp::ArcWith || op == RvsdgOp::WithCap || op == RvsdgOp::ParScope
                || op == RvsdgOp::TableEach) {
                const RvsdgRegionId subReg = m_graph.nodeAux[cur];
                if (subReg != kInvalidRvsdgRegion) {
                    const size_t fmark = m_facts.size();
                    const size_t nmark = m_nonNegTrail.size();
                    visitRegion(subReg, bceEliminated);
                    m_facts.resize(fmark);
                    unwindNonNeg(nmark);
                }
                continue;
            }
            if (op == RvsdgOp::Defer || op == RvsdgOp::ErrDefer) {
                const RvsdgRegionId subReg = m_graph.nodeAux[cur];
                std::vector<BoundFact> savedFacts;
                savedFacts.swap(m_facts);
                const size_t nmark = m_nonNegTrail.size();
                visitRegion(subReg, bceEliminated);
                m_facts.swap(savedFacts);
                unwindNonNeg(nmark);
                continue;
            }
        }
        m_facts.resize(savedFactSize);
        unwindNonNeg(savedNnSize);
    }
};

struct DceScratch
{
    std::vector<uint8_t> live;
    std::vector<RvsdgNodeId> worklist;
    std::vector<RvsdgRegionId> regions;
};

void runDce(RvsdgGraph& graph, const TypePool& types, RvsdgRegionId root, size_t nodeBase, DceScratch& scratch,
            uint32_t& dceEliminated, uint32_t& liveNodeCount, uint32_t& regionCount)
{
    scratch.live.assign(graph.nodeOps.size() - nodeBase, 0);
    scratch.worklist.clear();
    scratch.regions.clear();

    auto mark = [&](RvsdgNodeId n) {
        if (n != kInvalidRvsdgNode && n >= nodeBase) {
            const size_t rel = static_cast<size_t>(n) - nodeBase;
            if (rel < scratch.live.size() && scratch.live[rel] == 0 && (graph.nodeFlags[n] & kRvsdgFlagDead) == 0) {
                scratch.live[rel] = 1;
                scratch.worklist.push_back(n);
            }
        }
    };

    auto collectRegions = [&](auto&& self, RvsdgRegionId reg) -> void {
        if (reg == kInvalidRvsdgRegion) {
            return;
        }
        scratch.regions.push_back(reg);
        const uint32_t as = graph.regionArgStart[reg];
        const uint32_t ac = graph.regionArgCount[reg];
        for (uint32_t i = 0; i < ac; ++i) {
            mark(graph.portPool[as + i]);
        }
        const uint32_t rs = graph.regionResultStart[reg];
        const uint32_t rc = graph.regionResultCount[reg];
        for (uint32_t i = 0; i < rc; ++i) {
            mark(graph.portPool[rs + i]);
        }
        mark(graph.regionPredNode[reg]);
        mark(graph.regionLoopStart[reg]);
        mark(graph.regionLoopEnd[reg]);
        mark(graph.regionLoopVarNode[reg]);

        for (RvsdgNodeId n = graph.regionFirstNode[reg]; n != kInvalidRvsdgNode; n = graph.nodeNextInRegion[n]) {
            const RvsdgOp op = graph.nodeOps[n];
            const bool isPure = (graph.nodeFlags[n] & kRvsdgFlagPure) != 0;
            if (!isPure || mayTrap(types, op, graph.nodeTypes[n], graph.nodeFlags[n]) || op == RvsdgOp::RegionArg
                || op == RvsdgOp::StateToken) {
                mark(n);
            }
            if (op == RvsdgOp::Gamma || op == RvsdgOp::Switch || op == RvsdgOp::WeakLock) {
                const RvsdgRegionId greg = graph.nodeAux[n];
                scratch.regions.push_back(greg);
                mark(graph.regionPredNode[greg]);
                const uint32_t ss = graph.regionSubStart[greg];
                const uint32_t sc = graph.regionSubCount[greg];
                for (uint32_t si = 0; si < sc; ++si) {
                    self(self, graph.subregionPool[ss + si]);
                }
            } else if (op == RvsdgOp::Theta || op == RvsdgOp::Catch || op == RvsdgOp::Scope || op == RvsdgOp::Defer
                       || op == RvsdgOp::ErrDefer || op == RvsdgOp::WithAlloc || op == RvsdgOp::WithScratch
                       || op == RvsdgOp::ArcWith || op == RvsdgOp::WithCap || op == RvsdgOp::ParScope
                       || op == RvsdgOp::TableEach) {
                self(self, graph.nodeAux[n]);
            }
        }
    };

    collectRegions(collectRegions, root);

    while (!scratch.worklist.empty()) {
        const RvsdgNodeId n = scratch.worklist.back();
        scratch.worklist.pop_back();
        const uint32_t is = graph.nodeInputStart[n];
        const uint32_t ic = graph.nodeInputCount[n];
        for (uint32_t i = 0; i < ic; ++i) {
            mark(graph.inputPool[is + i]);
        }
    }

    regionCount = static_cast<uint32_t>(scratch.regions.size());
    liveNodeCount = 0;
    for (RvsdgRegionId reg : scratch.regions) {
        RvsdgNodeId cur = graph.regionFirstNode[reg];
        while (cur != kInvalidRvsdgNode) {
            const RvsdgNodeId next = graph.nodeNextInRegion[cur];
            const bool isLive = (cur >= nodeBase) && ((static_cast<size_t>(cur) - nodeBase) < scratch.live.size())
                && (scratch.live[static_cast<size_t>(cur) - nodeBase] != 0);
            if (!isLive) {
                graph.nodeFlags[cur] |= kRvsdgFlagDead;
                graph.unlinkNode(cur);
                ++dceEliminated;
            } else {
                ++liveNodeCount;
            }
            cur = next;
        }
    }
}

} // namespace

RvsdgModule buildAndOptimizeRvsdg(const AstPool& ast, const StringPool& strings, const SemaResult& sema)
{
    RvsdgModule mod;
    RvsdgBuilder builder(ast, strings, sema, mod.graph);
    GvnConstFoldPass gvn(mod.graph, sema.types);
    BcePass bce(mod.graph, sema.types, builder.mutatedLocals(), mod.provenInBoundsAstNodes);
    DceScratch dceScratch;
    for (uint32_t fnIdx = 0; fnIdx < sema.fns.size(); ++fnIdx) {
        const auto& fn = sema.fns[fnIdx];
        if (!fn.hasBody || fn.declNode == kInvalidNode || fn.isExternC || fn.isCppBridge || fn.isOverlayWrapper) {
            continue;
        }
        const size_t fnNodeBase = mod.graph.nodeOps.size();
        RvsdgFunction rf = builder.lowerFunction(fnIdx);

        const bool exactFp = fn.isKernel && (sema.kernels[fn.kernelIdx].fpMode == KernelFpMode::Exact);
        gvn.run(rf.rootRegion, fnNodeBase, exactFp, rf.cseEliminated, rf.constFolded);

        bce.run(rf.rootRegion, fnNodeBase, rf.bceEliminated);

        runDce(mod.graph, sema.types, rf.rootRegion, fnNodeBase, dceScratch, rf.dceEliminated, rf.liveNodeCount,
               rf.regionCount);

        mod.totalCseEliminated += rf.cseEliminated;
        mod.totalConstFolded += rf.constFolded;
        mod.totalBceEliminated += rf.bceEliminated;
        mod.totalDceEliminated += rf.dceEliminated;
        mod.functions.push_back(std::move(rf));
    }
    return mod;
}

} // namespace Stria
