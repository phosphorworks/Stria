// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Types.h"

#include <cassert>
#include <unordered_set>

namespace Stria {

namespace {

struct ScopedVisit
{
    std::unordered_set<TypeId>& set;
    TypeId id;
    ~ScopedVisit()
    {
        set.erase(id);
    }
};

bool isPlainImpl(const TypePool& pool, TypeId id, std::unordered_set<TypeId>& active)
{
    if (!active.insert(id).second) {
        return false; // Break cycles defensively.
    }
    const ScopedVisit guard{active, id};
    switch (pool.kindOf(id)) {
    case TypeKind::Error:
    case TypeKind::Unit:
    case TypeKind::Bool:
    case TypeKind::Never:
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
    case TypeKind::F32:
    case TypeKind::F64:
    case TypeKind::Str:
        return true;
    case TypeKind::Struct: {
        const auto& s = pool.structInfo(id);
        if (!s.isFlat || s.isLinear) {
            return false;
        }
        for (const auto& f : s.fields) {
            if (!isPlainImpl(pool, f.type, active)) {
                return false;
            }
        }
        return true;
    }
    case TypeKind::Enum: {
        const auto& e = pool.enumInfo(id);
        if (e.isLinear) {
            return false;
        }
        bool hasPayload = false;
        for (const auto& v : e.variants) {
            if (!v.payloads.empty()) {
                hasPayload = true;
            }
            for (TypeId pt : v.payloads) {
                if (!isPlainImpl(pool, pt, active)) {
                    return false;
                }
            }
        }
        return !hasPayload || e.isFlat;
    }
    case TypeKind::Table:
        return false;
    case TypeKind::TableRow: {
        const auto& ti = pool.tableInfo(pool.tableRowTarget(id));
        for (const auto& c : ti.cols) {
            if (!isPlainImpl(pool, c.type, active)) {
                return false;
            }
        }
        return true;
    }
    case TypeKind::Tuple:
        for (TypeId elem : pool.tupleInfo(id).elems) {
            if (!isPlainImpl(pool, elem, active)) {
                return false;
            }
        }
        return true;
    case TypeKind::Array:
        return isPlainImpl(pool, pool.arrayInfo(id).elem, active);
    case TypeKind::Option:
        return isPlainImpl(pool, pool.optionInfo(id).inner, active);
    case TypeKind::ViewSlice:
        return !pool.viewSliceInfo(id).isMut;
    }
    return false;
}

bool isViewImpl(const TypePool& pool, TypeId id, std::unordered_set<TypeId>& active)
{
    if (!active.insert(id).second) {
        return false;
    }
    const ScopedVisit guard{active, id};
    switch (pool.kindOf(id)) {
    case TypeKind::Str:
    case TypeKind::ViewSlice:
        return true;
    case TypeKind::Struct:
        return pool.structInfo(id).isView;
    case TypeKind::Tuple:
        for (TypeId elem : pool.tupleInfo(id).elems) {
            if (isViewImpl(pool, elem, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Option:
        return isViewImpl(pool, pool.optionInfo(id).inner, active);
    case TypeKind::Array:
        return isViewImpl(pool, pool.arrayInfo(id).elem, active);
    default:
        return false;
    }
}

bool needsDropImpl(const TypePool& pool, TypeId id, std::unordered_set<TypeId>& active)
{
    if (!active.insert(id).second) {
        return false;
    }
    const ScopedVisit guard{active, id};
    switch (pool.kindOf(id)) {
    case TypeKind::Table:
        return true;
    case TypeKind::TableRow: {
        const auto& ti = pool.tableInfo(pool.tableRowTarget(id));
        for (const auto& c : ti.cols) {
            if (needsDropImpl(pool, c.type, active)) {
                return true;
            }
        }
        return false;
    }
    case TypeKind::Struct:
        for (const auto& f : pool.structInfo(id).fields) {
            if (needsDropImpl(pool, f.type, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Enum:
        for (const auto& v : pool.enumInfo(id).variants) {
            for (TypeId pt : v.payloads) {
                if (needsDropImpl(pool, pt, active)) {
                    return true;
                }
            }
        }
        return false;
    case TypeKind::Tuple:
        for (TypeId elem : pool.tupleInfo(id).elems) {
            if (needsDropImpl(pool, elem, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Array:
        return needsDropImpl(pool, pool.arrayInfo(id).elem, active);
    case TypeKind::Option:
        return needsDropImpl(pool, pool.optionInfo(id).inner, active);
    default:
        return false;
    }
}

} // namespace

TypePool::TypePool()
{
    // Must match the fixed TypeId constants in Types.h in exact order.
    pushType(TypeKind::Error); // 0
    pushType(TypeKind::Unit); // 1
    pushType(TypeKind::Bool); // 2
    pushType(TypeKind::Never); // 3
    pushType(TypeKind::I8); // 4
    pushType(TypeKind::I16); // 5
    pushType(TypeKind::I32); // 6
    pushType(TypeKind::I64); // 7
    pushType(TypeKind::ISize); // 8
    pushType(TypeKind::U8); // 9
    pushType(TypeKind::U16); // 10
    pushType(TypeKind::U32); // 11
    pushType(TypeKind::U64); // 12
    pushType(TypeKind::USize); // 13
    pushType(TypeKind::F32); // 14
    pushType(TypeKind::F64); // 15
    pushType(TypeKind::Str); // 16
}

TypeId TypePool::pushType(TypeKind kind, uint32_t payloadIdx)
{
    const auto id = static_cast<TypeId>(m_kinds.size());
    m_kinds.push_back(kind);
    m_payload.push_back(payloadIdx);
    return id;
}

TypeKind TypePool::kindOf(TypeId id) const
{
    if (id >= m_kinds.size()) {
        return TypeKind::Error;
    }
    return m_kinds[id];
}

uint32_t TypePool::payloadIndex(TypeId id) const
{
    if (id >= m_payload.size()) {
        return 0;
    }
    return m_payload[id];
}

uint32_t TypePool::count() const
{
    return static_cast<uint32_t>(m_kinds.size());
}

bool TypePool::isSignedInt(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::I8:
    case TypeKind::I16:
    case TypeKind::I32:
    case TypeKind::I64:
    case TypeKind::ISize:
        return true;
    default:
        return false;
    }
}

bool TypePool::isUnsignedInt(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::U8:
    case TypeKind::U16:
    case TypeKind::U32:
    case TypeKind::U64:
    case TypeKind::USize:
        return true;
    default:
        return false;
    }
}

bool TypePool::isInt(TypeId id) const
{
    return isSignedInt(id) || isUnsignedInt(id);
}

bool TypePool::isFloat(TypeId id) const
{
    const TypeKind k = kindOf(id);
    return k == TypeKind::F32 || k == TypeKind::F64;
}

bool TypePool::isNumeric(TypeId id) const
{
    return isInt(id) || isFloat(id);
}

bool TypePool::isPlain(TypeId id) const
{
    std::unordered_set<TypeId> visited;
    return isPlainImpl(*this, id, visited);
}

bool TypePool::isView(TypeId id) const
{
    std::unordered_set<TypeId> visited;
    return isViewImpl(*this, id, visited);
}

bool TypePool::needsDrop(TypeId id) const
{
    std::unordered_set<TypeId> visited;
    return needsDropImpl(*this, id, visited);
}

TypeId TypePool::addStruct(StructInfo info)
{
    const auto idx = static_cast<uint32_t>(m_structs.size());
    m_structs.push_back(std::move(info));
    const TypeId id = pushType(TypeKind::Struct, idx);
    m_structTypes.push_back(id);
    return id;
}

TypeId TypePool::addTable(TableInfo info)
{
    const auto idx = static_cast<uint32_t>(m_tables.size());
    m_tables.push_back(std::move(info));
    const TypeId id = pushType(TypeKind::Table, idx);
    m_tableTypes.push_back(id);
    return id;
}

TypeId TypePool::internTableRow(TypeId tableType)
{
    assert(kindOf(tableType) == TypeKind::Table);
    for (TypeId tid : m_tableRowTypes) {
        if (m_payload[tid] == tableType) {
            return tid;
        }
    }
    const TypeId id = pushType(TypeKind::TableRow, tableType);
    m_tableRowTypes.push_back(id);
    return id;
}

TypeId TypePool::addEnum(EnumInfo info)
{
    const auto idx = static_cast<uint32_t>(m_enums.size());
    m_enums.push_back(std::move(info));
    const TypeId id = pushType(TypeKind::Enum, idx);
    m_enumTypes.push_back(id);
    return id;
}

TypeId TypePool::internTuple(const std::vector<TypeId>& elems)
{
    if (elems.empty()) {
        return kUnitType;
    }
    for (TypeId tid : m_tupleTypes) {
        if (m_tuples[m_payload[tid]].elems == elems) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_tuples.size());
    m_tuples.push_back(TupleInfo{elems});
    const TypeId id = pushType(TypeKind::Tuple, idx);
    m_tupleTypes.push_back(id);
    return id;
}

TypeId TypePool::internArray(TypeId elem, uint64_t length)
{
    for (TypeId tid : m_arrayTypes) {
        const auto& a = m_arrays[m_payload[tid]];
        if (a.elem == elem && a.length == length) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_arrays.size());
    m_arrays.push_back(ArrayInfo{elem, length});
    const TypeId id = pushType(TypeKind::Array, idx);
    m_arrayTypes.push_back(id);
    return id;
}

TypeId TypePool::internOption(TypeId inner)
{
    for (TypeId tid : m_optionTypes) {
        if (m_options[m_payload[tid]].inner == inner) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_options.size());
    m_options.push_back(OptionInfo{inner});
    const TypeId id = pushType(TypeKind::Option, idx);
    m_optionTypes.push_back(id);
    return id;
}

TypeId TypePool::internViewSlice(TypeId elem, bool isMut)
{
    for (TypeId tid : m_viewSliceTypes) {
        const auto& v = m_viewSlices[m_payload[tid]];
        if (v.elem == elem && v.isMut == isMut) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_viewSlices.size());
    m_viewSlices.push_back(ViewSliceInfo{elem, isMut});
    const TypeId id = pushType(TypeKind::ViewSlice, idx);
    m_viewSliceTypes.push_back(id);
    return id;
}

StructInfo& TypePool::structInfo(TypeId id)
{
    assert(kindOf(id) == TypeKind::Struct);
    return m_structs[m_payload[id]];
}

const StructInfo& TypePool::structInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Struct);
    return m_structs[m_payload[id]];
}

TableInfo& TypePool::tableInfo(TypeId id)
{
    assert(kindOf(id) == TypeKind::Table);
    return m_tables[m_payload[id]];
}

const TableInfo& TypePool::tableInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Table);
    return m_tables[m_payload[id]];
}

TypeId TypePool::tableRowTarget(TypeId id) const
{
    assert(kindOf(id) == TypeKind::TableRow);
    return m_payload[id];
}

EnumInfo& TypePool::enumInfo(TypeId id)
{
    assert(kindOf(id) == TypeKind::Enum);
    return m_enums[m_payload[id]];
}

const EnumInfo& TypePool::enumInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Enum);
    return m_enums[m_payload[id]];
}

const TupleInfo& TypePool::tupleInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Tuple);
    return m_tuples[m_payload[id]];
}

const ArrayInfo& TypePool::arrayInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Array);
    return m_arrays[m_payload[id]];
}

const OptionInfo& TypePool::optionInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Option);
    return m_options[m_payload[id]];
}

const ViewSliceInfo& TypePool::viewSliceInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::ViewSlice);
    return m_viewSlices[m_payload[id]];
}

std::string TypePool::format(TypeId id, const StringPool& strings) const
{
    switch (kindOf(id)) {
    case TypeKind::Error:
        return "<error>";
    case TypeKind::Unit:
        return "()";
    case TypeKind::Bool:
        return "bool";
    case TypeKind::Never:
        return "!";
    case TypeKind::I8:
        return "i8";
    case TypeKind::I16:
        return "i16";
    case TypeKind::I32:
        return "i32";
    case TypeKind::I64:
        return "i64";
    case TypeKind::ISize:
        return "isize";
    case TypeKind::U8:
        return "u8";
    case TypeKind::U16:
        return "u16";
    case TypeKind::U32:
        return "u32";
    case TypeKind::U64:
        return "u64";
    case TypeKind::USize:
        return "usize";
    case TypeKind::F32:
        return "f32";
    case TypeKind::F64:
        return "f64";
    case TypeKind::Str:
        return "str";
    case TypeKind::Struct:
        return std::string(strings.view(structInfo(id).name));
    case TypeKind::Table:
        return std::string(strings.view(tableInfo(id).name));
    case TypeKind::TableRow:
        return std::string(strings.view(tableInfo(tableRowTarget(id)).name)) + ".Row";
    case TypeKind::Enum:
        return std::string(strings.view(enumInfo(id).name));
    case TypeKind::Tuple: {
        std::string out = "(";
        const auto& elems = tupleInfo(id).elems;
        for (size_t i = 0; i < elems.size(); ++i) {
            if (i > 0) {
                out += ", ";
            }
            out += format(elems[i], strings);
        }
        if (elems.size() == 1) {
            out += ",";
        }
        out += ")";
        return out;
    }
    case TypeKind::Array: {
        const auto& a = arrayInfo(id);
        return "[" + format(a.elem, strings) + "; " + std::to_string(a.length) + "]";
    }
    case TypeKind::Option:
        return "Option[" + format(optionInfo(id).inner, strings) + "]";
    case TypeKind::ViewSlice: {
        const auto& v = viewSliceInfo(id);
        return std::string(v.isMut ? "view mut [" : "view [") + format(v.elem, strings) + "]";
    }
    }
    return "<unknown>";
}

} // namespace Stria
