// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Lexer.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

using TypeId = uint32_t;

// Fixed primitive and sentinel TypeIds (0 = poison/error type).
inline constexpr TypeId kErrorType = 0;
inline constexpr TypeId kUnitType = 1;
inline constexpr TypeId kBoolType = 2;
inline constexpr TypeId kNeverType = 3;
inline constexpr TypeId kI8Type = 4;
inline constexpr TypeId kI16Type = 5;
inline constexpr TypeId kI32Type = 6;
inline constexpr TypeId kI64Type = 7;
inline constexpr TypeId kISizeType = 8;
inline constexpr TypeId kU8Type = 9;
inline constexpr TypeId kU16Type = 10;
inline constexpr TypeId kU32Type = 11;
inline constexpr TypeId kU64Type = 12;
inline constexpr TypeId kUSizeType = 13;
inline constexpr TypeId kF32Type = 14;
inline constexpr TypeId kF64Type = 15;
inline constexpr TypeId kStrType = 16;
inline constexpr TypeId kU16LeType = 17;
inline constexpr TypeId kU32LeType = 18;
inline constexpr TypeId kU64LeType = 19;
inline constexpr TypeId kU16BeType = 20;
inline constexpr TypeId kU32BeType = 21;
inline constexpr TypeId kU64BeType = 22;
inline constexpr TypeId kI16LeType = 23;
inline constexpr TypeId kI32LeType = 24;
inline constexpr TypeId kI64LeType = 25;
inline constexpr TypeId kI16BeType = 26;
inline constexpr TypeId kI32BeType = 27;
inline constexpr TypeId kI64BeType = 28;
inline constexpr TypeId kErrorTraceType = 29;
inline constexpr TypeId kCStrType = 30;
inline constexpr TypeId kScopeHandleType = 31;
inline constexpr TypeId kStringType = 32;
inline constexpr TypeId kBumpArenaType = 33;
inline constexpr TypeId kTempStrType = 34;
inline constexpr TypeId kI128Type = 35;
inline constexpr TypeId kU128Type = 36;
inline constexpr TypeId kSampler2DType = 37;
inline constexpr TypeId kSampler2DArrayType = 38;
inline constexpr TypeId kStorageImage2DType = 39;
inline constexpr TypeId kTexture2DType = 40;
inline constexpr TypeId kSamplerType = 41;
inline constexpr TypeId kSampler3DType = 42;
inline constexpr TypeId kSamplerCubeType = 43;
inline constexpr TypeId kSampler2DShadowType = 44;
inline constexpr TypeId kMat2Type = 45;
inline constexpr TypeId kMat3Type = 46;
inline constexpr TypeId kMat4Type = 47;

enum class TypeKind : uint8_t {
    Error = 0,
    Unit,
    Bool,
    Never,
    I8,
    I16,
    I32,
    I64,
    ISize,
    U8,
    U16,
    U32,
    U64,
    USize,
    F32,
    F64,
    Str,
    U16Le,
    U32Le,
    U64Le,
    U16Be,
    U32Be,
    U64Be,
    I16Le,
    I32Le,
    I64Le,
    I16Be,
    I32Be,
    I64Be,
    Struct,
    Table,
    TableRow,
    Enum,
    Distinct,
    Tuple,
    Array,
    Option,
    ViewSlice,
    ErrorTrace,
    CStr,
    ErrorUnion,
    CapHandler,
    FnType,
    BitUInt,
    SimdVec,
    Atomic,
    WeakLock,
    ScopeHandle,
    Task,
    JoinHandle,
    ArcBox,
    WeakBox,
    CPtr,
    String,
    BumpArena,
    TempStr,
    Vec,
    TempVec,
    Id,
    I128,
    U128,
    Sampler2D,
    Sampler2DArray,
    StorageImage2D,
    Texture2D,
    Sampler,
    Sampler3D,
    SamplerCube,
    Sampler2DShadow,
    Mat2,
    Mat3,
    Mat4,
    Uniform,
    CFn,
};

enum class StructLayoutKind : uint8_t {
    Default = 0,
    ReprC,
    Std140,
    Std430,
    Packed,
};

struct BitUIntInfo
{
    uint8_t bits = 0;
};

struct SimdVecInfo
{
    TypeId elem = kErrorType;
    uint32_t lanes = 0;
};

struct AtomicInfo
{
    TypeId elem = kErrorType;
};

struct WeakLockInfo
{
    TypeId inner = kErrorType;
};

struct TaskInfo
{
    TypeId ret = kUnitType;
    TypeId err = kErrorType;
};

struct JoinHandleInfo
{
    TypeId ret = kUnitType;
    TypeId err = kErrorType;
};

struct ArcBoxInfo
{
    TypeId inner = kErrorType;
};

struct WeakBoxInfo
{
    TypeId inner = kErrorType;
};

struct CPtrInfo
{
    TypeId pointee = kUnitType;
    bool isMut = false;
};

struct CFnInfo
{
    TypeId fnType = kErrorType;
};

struct VecInfo
{
    TypeId elem = kErrorType;
};

struct TempVecInfo
{
    TypeId elem = kErrorType;
};

struct IdInfo
{
    TypeId tableType = kErrorType;
};

struct UniformInfo
{
    TypeId inner = kErrorType;
};

enum class ClosureKind : uint8_t {
    Fn = 0,
    FnMut,
    ParFn,
    ParFnOnce,
    OwnFn,
    OwnFnMut,
    OwnFnOnce,
};

enum class ParamMode : uint8_t {
    In = 0,
    InBorrow,
    Inout,
    Move,
};

struct FieldInfo
{
    SymId name = kInvalidSym;
    TypeId type = kErrorType;
    bool isCold = false;
    NodeId defaultExpr = kInvalidNode;
    std::vector<uint32_t> defaultCaps = {};
};

struct GenericArgDisplay
{
    bool isConst = false;
    TypeId typeVal = kErrorType;
    uint64_t constVal = 0;
};

struct StructInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    bool isAttr = false;
    bool isFlat = false;
    bool isZeroPad = false;
    bool hasAbiHash = false;
    bool isLinear = false;
    bool isView = false;
    bool isThreadConfined = false;
    bool isGenericInst = false;
    bool isExternC = false;
    bool isUnion = false;
    bool isOpaque = false;
    bool isCppOpaque = false;
    bool isCppByValue = false;
    bool defaultsChecked = false;
    StructLayoutKind layoutKind = StructLayoutKind::Default;
    uint64_t explicitAlign = 0;
    std::string externCName;
    std::string cppFullName;
    std::string cppDestroySymbol;
    std::vector<GenericArgDisplay> genericArgs;
    std::vector<FieldInfo> fields;
};

struct TableInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    std::vector<FieldInfo> cols;
};

struct VariantInfo
{
    SymId name = kInvalidSym;
    std::vector<TypeId> payloads;
    int64_t value = 0;
    bool hasExplicitValue = false;
};

struct EnumInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    bool isFlat = false;
    bool isLinear = false;
    bool isGenericInst = false;
    bool isOpenExternC = false;
    bool isBitflags = false;
    std::string externCName;
    std::vector<GenericArgDisplay> genericArgs;
    std::vector<VariantInfo> variants;
};

struct DistinctInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    bool isGenericInst = false;
    std::vector<GenericArgDisplay> genericArgs;
    TypeId underlying = kErrorType;
};

struct TupleInfo
{
    std::vector<TypeId> elems;
};

struct ArrayInfo
{
    TypeId elem = kErrorType;
    uint64_t length = 0;
};

struct OptionInfo
{
    TypeId inner = kErrorType;
};

struct ViewSliceInfo
{
    TypeId elem = kErrorType;
    bool isMut = false;
};

struct ErrorUnionInfo
{
    std::vector<TypeId> variants;
};

struct CapHandlerInfo
{
    uint32_t capId = 0;
    std::string nameStr;
    uint32_t moduleId = 0;
};

struct FnTypeInfo
{
    ClosureKind kind = ClosureKind::Fn;
    std::vector<TypeId> paramTypes;
    std::vector<ParamMode> paramModes;
    TypeId retType = kUnitType;
    std::vector<uint32_t> needsCaps;
    TypeId errorType = kErrorType;
};

struct TypeLayout
{
    uint64_t size = 0;
    uint64_t align = 1;
    bool hasPadding = false;
    bool valid = false;
};

struct FieldLayout
{
    uint64_t byteOffset = 0;
    uint64_t byteSize = 0;
    uint64_t bitOffset = 0;
    uint64_t bitWidth = 0;
    uint64_t align = 1;
    uint64_t arrayStride = 0;
    bool isStridedStd140Array = false;
    bool isStridedStd140Matrix = false;
};

struct StructLayout
{
    uint64_t size = 0;
    uint64_t align = 1;
    uint64_t naturalAlign = 1;
    uint64_t totalBits = 0;
    bool hasPadding = false;
    bool valid = false;
    std::vector<FieldLayout> fields;
    std::vector<uint32_t> physicalOrder;
};

// Flat interned type pool indexed by TypeId.
class TypePool
{
public:
    TypePool();

    TypeKind kindOf(TypeId id) const;
    uint32_t payloadIndex(TypeId id) const;
    uint32_t count() const;

    bool isSignedInt(TypeId id) const;
    bool isUnsignedInt(TypeId id) const;
    bool isInt(TypeId id) const;
    bool isFloat(TypeId id) const;
    bool isNumeric(TypeId id) const;
    bool isBitUInt(TypeId id) const;
    uint8_t bitUIntBits(TypeId id) const;
    bool isSimdVec(TypeId id) const;
    bool isBoolVec(TypeId id) const;
    bool isMatrix(TypeId id) const;
    uint32_t matrixDim(TypeId id) const;
    static bool isValidSimdElem(TypeKind k);
    static bool isValidSimdLanes(uint32_t lanes);
    bool isValidSimd(TypeId elem, uint32_t lanes) const;
    bool isEndianInt(TypeId id) const;
    TypeId endianNativeType(TypeId id) const;
    bool isEndianBig(TypeId id) const;
    uint32_t endianByteWidth(TypeId id) const;

    bool isPlain(TypeId id) const;
    bool isView(TypeId id) const;
    bool isLinear(TypeId id) const;
    bool isAffine(TypeId id) const;
    bool isBitValid(TypeId id) const;
    bool isZeroValid(TypeId id) const;
    bool isArenaSafe(TypeId id) const;
    bool isFlat(TypeId id) const;
    bool needsDrop(TypeId id) const;
    bool isValidAtomicElem(TypeId id) const;
    bool isInteriorMut(TypeId id) const;
    bool isSend(TypeId id) const;
    bool isShare(TypeId id) const;
    bool containsShaderOnlyHandle(TypeId id) const;
    TypeLayout layoutOf(TypeId id) const;
    StructLayout structLayoutOf(TypeId id) const;
    bool hasFixedAbiLayout(TypeId id) const;
    bool supportsValueEq(TypeId id) const;
    bool supportsStructEq(TypeId id) const;
    uint64_t packedBitWidthOf(TypeId id) const;
    bool isGpuLegalType(TypeId id, StructLayoutKind layoutKind, std::string* reasonOut = nullptr) const;
    bool isKernelGpuLegalType(TypeId id, std::string* reasonOut = nullptr, bool insideArray = false) const;
    bool isShaderUboLegalType(TypeId id, std::string* reasonOut = nullptr) const;
    bool isShaderStageIoType(TypeId id) const;
    bool isShaderIntegerIoType(TypeId id) const;
    uint64_t abiHashOf(TypeId id, const StringPool& strings) const;
    bool satisfiesBound(TypeId id, std::string_view boundName) const;

    TypeId addStruct(StructInfo info);
    TypeId addTable(TableInfo info);
    TypeId internTableRow(TypeId tableType);
    TypeId addEnum(EnumInfo info);
    TypeId addDistinct(DistinctInfo info);
    TypeId internTuple(const std::vector<TypeId>& elems);
    TypeId internArray(TypeId elem, uint64_t length);
    TypeId internOption(TypeId inner);
    TypeId internViewSlice(TypeId elem, bool isMut);
    TypeId internErrorUnion(std::vector<TypeId> variants);
    TypeId addCapHandler(CapHandlerInfo info);
    TypeId internFnType(FnTypeInfo info);
    TypeId internBitUInt(uint8_t bits);
    TypeId internSimdVec(TypeId elem, uint32_t lanes);
    TypeId internAtomic(TypeId elem);
    TypeId internWeakLock(TypeId inner);
    TypeId internTask(TypeId ret, TypeId err = kErrorType);
    TypeId internJoinHandle(TypeId ret, TypeId err = kErrorType);
    TypeId internArcBox(TypeId inner);
    TypeId internWeakBox(TypeId inner);
    TypeId internCPtr(TypeId pointee, bool isMut);
    TypeId internCFn(TypeId fnType);
    TypeId internVec(TypeId elem);
    TypeId internTempVec(TypeId elem);
    TypeId internId(TypeId tableType);
    TypeId internUniform(TypeId inner);

    StructInfo& structInfo(TypeId id);
    const StructInfo& structInfo(TypeId id) const;
    TableInfo& tableInfo(TypeId id);
    const TableInfo& tableInfo(TypeId id) const;
    TypeId tableRowTarget(TypeId id) const;
    EnumInfo& enumInfo(TypeId id);
    const EnumInfo& enumInfo(TypeId id) const;
    DistinctInfo& distinctInfo(TypeId id);
    const DistinctInfo& distinctInfo(TypeId id) const;
    const TupleInfo& tupleInfo(TypeId id) const;
    const ArrayInfo& arrayInfo(TypeId id) const;
    const OptionInfo& optionInfo(TypeId id) const;
    const ViewSliceInfo& viewSliceInfo(TypeId id) const;
    const ErrorUnionInfo& errorUnionInfo(TypeId id) const;
    const CapHandlerInfo& capHandlerInfo(TypeId id) const;
    const FnTypeInfo& fnTypeInfo(TypeId id) const;
    const BitUIntInfo& bitUIntInfo(TypeId id) const;
    const SimdVecInfo& simdVecInfo(TypeId id) const;
    const AtomicInfo& atomicInfo(TypeId id) const;
    const WeakLockInfo& weakLockInfo(TypeId id) const;
    const TaskInfo& taskInfo(TypeId id) const;
    const JoinHandleInfo& joinHandleInfo(TypeId id) const;
    const ArcBoxInfo& arcBoxInfo(TypeId id) const;
    const WeakBoxInfo& weakBoxInfo(TypeId id) const;
    const CPtrInfo& cPtrInfo(TypeId id) const;
    const CFnInfo& cFnInfo(TypeId id) const;
    const VecInfo& vecInfo(TypeId id) const;
    const TempVecInfo& tempVecInfo(TypeId id) const;
    const IdInfo& idInfo(TypeId id) const;
    const UniformInfo& uniformInfo(TypeId id) const;

    const std::vector<TypeId>& allStructTypes() const
    {
        return m_structTypes;
    }
    const std::vector<TypeId>& allTableTypes() const
    {
        return m_tableTypes;
    }
    const std::vector<TypeId>& allEnumTypes() const
    {
        return m_enumTypes;
    }
    const std::vector<TypeId>& allDistinctTypes() const
    {
        return m_distinctTypes;
    }
    const std::vector<TypeId>& allTupleTypes() const
    {
        return m_tupleTypes;
    }
    const std::vector<TypeId>& allOptionTypes() const
    {
        return m_optionTypes;
    }
    const std::vector<TypeId>& allErrorUnionTypes() const
    {
        return m_errorUnionTypes;
    }
    const std::vector<TypeId>& allFnTypes() const
    {
        return m_fnTypeIds;
    }
    const std::vector<TypeId>& allSimdVecTypes() const
    {
        return m_simdVecTypes;
    }
    const std::vector<TypeId>& allAtomicTypes() const
    {
        return m_atomicTypes;
    }
    const std::vector<TypeId>& allWeakLockTypes() const
    {
        return m_weakLockTypes;
    }
    const std::vector<TypeId>& allTaskTypes() const
    {
        return m_taskTypes;
    }
    const std::vector<TypeId>& allJoinHandleTypes() const
    {
        return m_joinHandleTypes;
    }
    const std::vector<TypeId>& allArcBoxTypes() const
    {
        return m_arcBoxTypes;
    }
    const std::vector<TypeId>& allWeakBoxTypes() const
    {
        return m_weakBoxTypes;
    }
    const std::vector<TypeId>& allCPtrTypes() const
    {
        return m_cPtrTypes;
    }
    const std::vector<TypeId>& allCFnTypes() const
    {
        return m_cFnTypes;
    }
    const std::vector<TypeId>& allVecTypes() const
    {
        return m_vecTypes;
    }
    const std::vector<TypeId>& allTempVecTypes() const
    {
        return m_tempVecTypes;
    }
    const std::vector<TypeId>& allIdTypes() const
    {
        return m_idTypes;
    }

    std::string format(TypeId id, const StringPool& strings) const;
    void invalidatePropertyCache();

private:
    friend struct TypePropEvaluator;
    TypeId pushType(TypeKind kind, uint32_t payloadIdx = 0);
    bool cachedProp(TypeId id, uint32_t validBit, uint32_t valBit, bool (*compute)(const TypePool&, TypeId)) const;

    std::vector<TypeKind> m_kinds;
    std::vector<uint32_t> m_payload;
    uint64_t m_mutationEpoch = 1;
    mutable uint64_t m_propCacheEpoch = 0;
    mutable std::vector<uint32_t> m_propCache;

    std::vector<StructInfo> m_structs;
    std::vector<TableInfo> m_tables;
    std::vector<EnumInfo> m_enums;
    std::vector<DistinctInfo> m_distincts;
    std::vector<TupleInfo> m_tuples;
    std::vector<ArrayInfo> m_arrays;
    std::vector<OptionInfo> m_options;
    std::vector<ViewSliceInfo> m_viewSlices;
    std::vector<ErrorUnionInfo> m_errorUnions;
    std::vector<CapHandlerInfo> m_capHandlers;
    std::vector<FnTypeInfo> m_fnTypes;
    std::vector<BitUIntInfo> m_bitUInts;
    std::vector<SimdVecInfo> m_simdVecs;
    std::vector<AtomicInfo> m_atomics;
    std::vector<WeakLockInfo> m_weakLocks;
    std::vector<TaskInfo> m_tasks;
    std::vector<JoinHandleInfo> m_joinHandles;
    std::vector<ArcBoxInfo> m_arcBoxes;
    std::vector<WeakBoxInfo> m_weakBoxes;
    std::vector<CPtrInfo> m_cPtrs;
    std::vector<CFnInfo> m_cFns;
    std::vector<VecInfo> m_vecs;
    std::vector<TempVecInfo> m_tempVecs;
    std::vector<IdInfo> m_ids;
    std::vector<UniformInfo> m_uniforms;

    std::vector<TypeId> m_structTypes;
    std::vector<TypeId> m_tableTypes;
    std::vector<TypeId> m_tableRowTypes;
    std::vector<TypeId> m_enumTypes;
    std::vector<TypeId> m_distinctTypes;
    std::vector<TypeId> m_tupleTypes;
    std::vector<TypeId> m_optionTypes;
    std::vector<TypeId> m_arrayTypes;
    std::vector<TypeId> m_viewSliceTypes;
    std::vector<TypeId> m_errorUnionTypes;
    std::vector<TypeId> m_capHandlerTypes;
    std::vector<TypeId> m_fnTypeIds;
    std::vector<TypeId> m_bitUIntTypes;
    std::vector<TypeId> m_simdVecTypes;
    std::vector<TypeId> m_atomicTypes;
    std::vector<TypeId> m_weakLockTypes;
    std::vector<TypeId> m_taskTypes;
    std::vector<TypeId> m_joinHandleTypes;
    std::vector<TypeId> m_arcBoxTypes;
    std::vector<TypeId> m_weakBoxTypes;
    std::vector<TypeId> m_cPtrTypes;
    std::vector<TypeId> m_cFnTypes;
    std::vector<TypeId> m_vecTypes;
    std::vector<TypeId> m_tempVecTypes;
    std::vector<TypeId> m_idTypes;
    std::vector<TypeId> m_uniformTypes;
};

} // namespace Stria
