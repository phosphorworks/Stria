// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Lexer.h"

#include <cstdint>
#include <string>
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
    Struct,
    Table,
    TableRow,
    Enum,
    Tuple,
    Array,
    Option,
    ViewSlice,
};

enum class ParamMode : uint8_t {
    In = 0,
    Inout,
    Move,
};

struct FieldInfo
{
    SymId name = kInvalidSym;
    TypeId type = kErrorType;
    bool isCold = false;
};

struct StructInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    bool isFlat = false;
    bool isLinear = false;
    bool isView = false;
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
};

struct EnumInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    bool isFlat = false;
    bool isLinear = false;
    std::vector<VariantInfo> variants;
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
    bool isPlain(TypeId id) const;
    bool isView(TypeId id) const;
    bool needsDrop(TypeId id) const;

    TypeId addStruct(StructInfo info);
    TypeId addTable(TableInfo info);
    TypeId internTableRow(TypeId tableType);
    TypeId addEnum(EnumInfo info);
    TypeId internTuple(const std::vector<TypeId>& elems);
    TypeId internArray(TypeId elem, uint64_t length);
    TypeId internOption(TypeId inner);
    TypeId internViewSlice(TypeId elem, bool isMut);

    StructInfo& structInfo(TypeId id);
    const StructInfo& structInfo(TypeId id) const;
    TableInfo& tableInfo(TypeId id);
    const TableInfo& tableInfo(TypeId id) const;
    TypeId tableRowTarget(TypeId id) const;
    EnumInfo& enumInfo(TypeId id);
    const EnumInfo& enumInfo(TypeId id) const;
    const TupleInfo& tupleInfo(TypeId id) const;
    const ArrayInfo& arrayInfo(TypeId id) const;
    const OptionInfo& optionInfo(TypeId id) const;
    const ViewSliceInfo& viewSliceInfo(TypeId id) const;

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
    const std::vector<TypeId>& allTupleTypes() const
    {
        return m_tupleTypes;
    }
    const std::vector<TypeId>& allOptionTypes() const
    {
        return m_optionTypes;
    }

    std::string format(TypeId id, const StringPool& strings) const;

private:
    TypeId pushType(TypeKind kind, uint32_t payloadIdx = 0);

    std::vector<TypeKind> m_kinds;
    std::vector<uint32_t> m_payload;

    std::vector<StructInfo> m_structs;
    std::vector<TableInfo> m_tables;
    std::vector<EnumInfo> m_enums;
    std::vector<TupleInfo> m_tuples;
    std::vector<ArrayInfo> m_arrays;
    std::vector<OptionInfo> m_options;
    std::vector<ViewSliceInfo> m_viewSlices;

    std::vector<TypeId> m_structTypes;
    std::vector<TypeId> m_tableTypes;
    std::vector<TypeId> m_tableRowTypes;
    std::vector<TypeId> m_enumTypes;
    std::vector<TypeId> m_tupleTypes;
    std::vector<TypeId> m_optionTypes;
    std::vector<TypeId> m_arrayTypes;
    std::vector<TypeId> m_viewSliceTypes;
};

} // namespace Stria
