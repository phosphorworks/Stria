// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Types.h"

#include <algorithm>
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

bool alignUpChecked(uint64_t offset, uint64_t align, uint64_t& out)
{
    if (align <= 1) {
        out = offset;
        return true;
    }
    const uint64_t rem = offset % align;
    if (rem == 0) {
        out = offset;
        return true;
    }
    const uint64_t add = align - rem;
    if (offset > UINT64_MAX - add) {
        return false;
    }
    out = offset + add;
    return true;
}

bool addCheckedU64(uint64_t a, uint64_t b, uint64_t& out)
{
    if (a > UINT64_MAX - b) {
        return false;
    }
    out = a + b;
    return true;
}

bool mulCheckedU64(uint64_t a, uint64_t b, uint64_t& out)
{
    if (a != 0 && b > UINT64_MAX / a) {
        return false;
    }
    out = a * b;
    return true;
}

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
    case TypeKind::U16Le:
    case TypeKind::U32Le:
    case TypeKind::U64Le:
    case TypeKind::U16Be:
    case TypeKind::U32Be:
    case TypeKind::U64Be:
    case TypeKind::I16Le:
    case TypeKind::I32Le:
    case TypeKind::I64Le:
    case TypeKind::I16Be:
    case TypeKind::I32Be:
    case TypeKind::I64Be:
        return true;
    case TypeKind::Distinct:
        return isPlainImpl(pool, pool.distinctInfo(id).underlying, active);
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
    case TypeKind::ErrorTrace:
    case TypeKind::CStr:
    case TypeKind::CapHandler:
    case TypeKind::FnType:
        return false;
    case TypeKind::ErrorUnion:
        for (TypeId v : pool.errorUnionInfo(id).variants) {
            if (!isPlainImpl(pool, v, active)) {
                return false;
            }
        }
        return true;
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
    case TypeKind::ErrorTrace:
    case TypeKind::CStr:
    case TypeKind::CapHandler:
        return true;
    case TypeKind::FnType: {
        const ClosureKind ck = pool.fnTypeInfo(id).kind;
        return ck == ClosureKind::Fn || ck == ClosureKind::FnMut || ck == ClosureKind::ParFn
            || ck == ClosureKind::ParFnOnce;
    }
    case TypeKind::ErrorUnion:
        for (TypeId v : pool.errorUnionInfo(id).variants) {
            if (isViewImpl(pool, v, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Distinct:
        return isViewImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Struct:
        if (pool.structInfo(id).isView) {
            return true;
        }
        for (const auto& f : pool.structInfo(id).fields) {
            if (isViewImpl(pool, f.type, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Enum:
        for (const auto& v : pool.enumInfo(id).variants) {
            for (TypeId pt : v.payloads) {
                if (isViewImpl(pool, pt, active)) {
                    return true;
                }
            }
        }
        return false;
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

bool isLinearImpl(const TypePool& pool, TypeId id, std::unordered_set<TypeId>& active)
{
    if (!active.insert(id).second) {
        return false;
    }
    const ScopedVisit guard{active, id};
    switch (pool.kindOf(id)) {
    case TypeKind::Distinct:
        return isLinearImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Struct:
        if (pool.structInfo(id).isLinear) {
            return true;
        }
        for (const auto& f : pool.structInfo(id).fields) {
            if (isLinearImpl(pool, f.type, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Enum:
        if (pool.enumInfo(id).isLinear) {
            return true;
        }
        for (const auto& v : pool.enumInfo(id).variants) {
            for (TypeId pt : v.payloads) {
                if (isLinearImpl(pool, pt, active)) {
                    return true;
                }
            }
        }
        return false;
    case TypeKind::Tuple:
        for (TypeId elem : pool.tupleInfo(id).elems) {
            if (isLinearImpl(pool, elem, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Option:
        return isLinearImpl(pool, pool.optionInfo(id).inner, active);
    case TypeKind::Array:
        return isLinearImpl(pool, pool.arrayInfo(id).elem, active);
    case TypeKind::ErrorUnion:
        for (TypeId v : pool.errorUnionInfo(id).variants) {
            if (isLinearImpl(pool, v, active)) {
                return true;
            }
        }
        return false;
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
    case TypeKind::Distinct:
        return needsDropImpl(pool, pool.distinctInfo(id).underlying, active);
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
    case TypeKind::ErrorUnion:
        for (TypeId v : pool.errorUnionInfo(id).variants) {
            if (needsDropImpl(pool, v, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::FnType: {
        const ClosureKind ck = pool.fnTypeInfo(id).kind;
        return ck == ClosureKind::OwnFn || ck == ClosureKind::OwnFnMut || ck == ClosureKind::OwnFnOnce;
    }
    default:
        return false;
    }
}

TypeLayout layoutOfImpl(const TypePool& pool, TypeId id, std::unordered_set<TypeId>& active)
{
    if (!active.insert(id).second) {
        return TypeLayout{};
    }
    const ScopedVisit guard{active, id};
    switch (pool.kindOf(id)) {
    case TypeKind::Error:
    case TypeKind::Never:
        return TypeLayout{};
    case TypeKind::Unit:
        return TypeLayout{1, 1, false, true}; // stria_unit has uint8_t _empty in C11.
    case TypeKind::Bool:
    case TypeKind::I8:
    case TypeKind::U8:
        return TypeLayout{1, 1, false, true};
    case TypeKind::I16:
    case TypeKind::U16:
        return TypeLayout{2, 2, false, true};
    case TypeKind::U16Le:
    case TypeKind::U16Be:
    case TypeKind::I16Le:
    case TypeKind::I16Be:
        return TypeLayout{2, 1, false, true};
    case TypeKind::I32:
    case TypeKind::U32:
    case TypeKind::F32:
        return TypeLayout{4, 4, false, true};
    case TypeKind::U32Le:
    case TypeKind::U32Be:
    case TypeKind::I32Le:
    case TypeKind::I32Be:
        return TypeLayout{4, 1, false, true};
    case TypeKind::I64:
    case TypeKind::U64:
    case TypeKind::F64:
        return TypeLayout{8, 8, false, true};
    case TypeKind::ISize:
    case TypeKind::USize:
        return TypeLayout{sizeof(size_t), alignof(size_t), false, true};
    case TypeKind::U64Le:
    case TypeKind::U64Be:
    case TypeKind::I64Le:
    case TypeKind::I64Be:
        return TypeLayout{8, 1, false, true};
    case TypeKind::Str:
    case TypeKind::ViewSlice:
        return TypeLayout{sizeof(void*) + sizeof(size_t), std::max(alignof(void*), alignof(size_t)), false, true};
    case TypeKind::CStr:
        return TypeLayout{sizeof(const char*), alignof(const char*), false, true};
    case TypeKind::FnType:
        return TypeLayout{sizeof(void*) * 2U, alignof(void*), false, true};
    case TypeKind::Distinct:
        return layoutOfImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Array: {
        const auto& a = pool.arrayInfo(id);
        const TypeLayout el = layoutOfImpl(pool, a.elem, active);
        if (!el.valid) {
            return TypeLayout{};
        }
        const uint64_t count = (a.length == 0) ? 1ULL : a.length;
        uint64_t totalSize = 0;
        if (!mulCheckedU64(el.size, count, totalSize)) {
            return TypeLayout{};
        }
        return TypeLayout{totalSize, el.align, el.hasPadding, true};
    }
    case TypeKind::Struct: {
        const auto& si = pool.structInfo(id);
        if (si.fields.empty()) {
            return TypeLayout{1, 1, false, true};
        }
        uint64_t offset = 0;
        uint64_t maxAlign = 1;
        bool hasPad = false;
        for (const auto& f : si.fields) {
            const TypeLayout fl = layoutOfImpl(pool, f.type, active);
            if (!fl.valid) {
                return TypeLayout{};
            }
            uint64_t aligned = 0;
            if (!alignUpChecked(offset, fl.align, aligned)) {
                return TypeLayout{};
            }
            if (aligned != offset || fl.hasPadding) {
                hasPad = true;
            }
            if (!addCheckedU64(aligned, fl.size, offset)) {
                return TypeLayout{};
            }
            maxAlign = std::max(maxAlign, fl.align);
        }
        uint64_t finalSize = 0;
        if (!alignUpChecked(offset, maxAlign, finalSize)) {
            return TypeLayout{};
        }
        if (finalSize != offset) {
            hasPad = true;
        }
        return TypeLayout{finalSize, maxAlign, hasPad, true};
    }
    case TypeKind::Tuple: {
        const auto& ti = pool.tupleInfo(id);
        uint64_t offset = 0;
        uint64_t maxAlign = 1;
        bool hasPad = false;
        for (TypeId elem : ti.elems) {
            const TypeLayout el = layoutOfImpl(pool, elem, active);
            if (!el.valid) {
                return TypeLayout{};
            }
            uint64_t aligned = 0;
            if (!alignUpChecked(offset, el.align, aligned)) {
                return TypeLayout{};
            }
            if (aligned != offset || el.hasPadding) {
                hasPad = true;
            }
            if (!addCheckedU64(aligned, el.size, offset)) {
                return TypeLayout{};
            }
            maxAlign = std::max(maxAlign, el.align);
        }
        uint64_t finalSize = 0;
        if (!alignUpChecked(offset, maxAlign, finalSize)) {
            return TypeLayout{};
        }
        if (finalSize != offset) {
            hasPad = true;
        }
        return TypeLayout{finalSize, maxAlign, hasPad, true};
    }
    default:
        return TypeLayout{};
    }
}

bool isBitValidImpl(const TypePool& pool, TypeId id, std::unordered_set<TypeId>& active)
{
    if (!active.insert(id).second) {
        return false;
    }
    const ScopedVisit guard{active, id};
    switch (pool.kindOf(id)) {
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
    case TypeKind::U16Le:
    case TypeKind::U32Le:
    case TypeKind::U64Le:
    case TypeKind::U16Be:
    case TypeKind::U32Be:
    case TypeKind::U64Be:
    case TypeKind::I16Le:
    case TypeKind::I32Le:
    case TypeKind::I64Le:
    case TypeKind::I16Be:
    case TypeKind::I32Be:
    case TypeKind::I64Be:
        return true;
    case TypeKind::Distinct:
        return isBitValidImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Array:
        return isBitValidImpl(pool, pool.arrayInfo(id).elem, active);
    case TypeKind::Struct: {
        const auto& si = pool.structInfo(id);
        if (!si.isFlat || si.isLinear || si.isView || si.fields.empty()) {
            return false;
        }
        for (const auto& f : si.fields) {
            if (!isBitValidImpl(pool, f.type, active)) {
                return false;
            }
        }
        const TypeLayout lay = pool.layoutOf(id);
        return lay.valid && !lay.hasPadding;
    }
    default:
        // Excludes bool, closed enums, Option, Unit, Str, ViewSlice, Table, non-@flat structs.
        return false;
    }
}

bool isZeroValidImpl(const TypePool& pool, TypeId id, std::unordered_set<TypeId>& active)
{
    if (!active.insert(id).second) {
        return false;
    }
    const ScopedVisit guard{active, id};
    switch (pool.kindOf(id)) {
    case TypeKind::Unit:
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
    case TypeKind::F32:
    case TypeKind::F64:
    case TypeKind::U16Le:
    case TypeKind::U32Le:
    case TypeKind::U64Le:
    case TypeKind::U16Be:
    case TypeKind::U32Be:
    case TypeKind::U64Be:
    case TypeKind::I16Le:
    case TypeKind::I32Le:
    case TypeKind::I64Le:
    case TypeKind::I16Be:
    case TypeKind::I32Be:
    case TypeKind::I64Be:
        return true;
    case TypeKind::Distinct:
        return isZeroValidImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Option: {
        // Option[T] None is always all-zero bytes; bans linear and view inner types.
        const TypeId inner = pool.optionInfo(id).inner;
        return !pool.isLinear(inner) && !pool.isView(inner);
    }
    case TypeKind::Array:
        return isZeroValidImpl(pool, pool.arrayInfo(id).elem, active);
    case TypeKind::Tuple:
        for (TypeId elem : pool.tupleInfo(id).elems) {
            if (!isZeroValidImpl(pool, elem, active)) {
                return false;
            }
        }
        return true;
    case TypeKind::Struct: {
        const auto& si = pool.structInfo(id);
        if (si.isLinear || si.isView) {
            return false;
        }
        for (const auto& f : si.fields) {
            if (!isZeroValidImpl(pool, f.type, active)) {
                return false;
            }
        }
        return true;
    }
    default:
        // Bans closed Stria enums, Table, Str, ViewSlice, Error, Never.
        return false;
    }
}

std::string formatGenericArgs(const TypePool& pool, const std::vector<GenericArgDisplay>& args,
                              const StringPool& strings)
{
    if (args.empty()) {
        return {};
    }
    std::string out = "[";
    for (size_t i = 0; i < args.size(); ++i) {
        if (i > 0) {
            out += ", ";
        }
        if (args[i].isConst) {
            out += std::to_string(args[i].constVal);
        } else {
            out += pool.format(args[i].typeVal, strings);
        }
    }
    out += "]";
    return out;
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
    pushType(TypeKind::U16Le); // 17
    pushType(TypeKind::U32Le); // 18
    pushType(TypeKind::U64Le); // 19
    pushType(TypeKind::U16Be); // 20
    pushType(TypeKind::U32Be); // 21
    pushType(TypeKind::U64Be); // 22
    pushType(TypeKind::I16Le); // 23
    pushType(TypeKind::I32Le); // 24
    pushType(TypeKind::I64Le); // 25
    pushType(TypeKind::I16Be); // 26
    pushType(TypeKind::I32Be); // 27
    pushType(TypeKind::I64Be); // 28
    pushType(TypeKind::ErrorTrace); // 29
    pushType(TypeKind::CStr); // 30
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

bool TypePool::isEndianInt(TypeId id) const
{
    return endianNativeType(id) != kErrorType;
}

TypeId TypePool::endianNativeType(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::U16Le:
    case TypeKind::U16Be:
        return kU16Type;
    case TypeKind::U32Le:
    case TypeKind::U32Be:
        return kU32Type;
    case TypeKind::U64Le:
    case TypeKind::U64Be:
        return kU64Type;
    case TypeKind::I16Le:
    case TypeKind::I16Be:
        return kI16Type;
    case TypeKind::I32Le:
    case TypeKind::I32Be:
        return kI32Type;
    case TypeKind::I64Le:
    case TypeKind::I64Be:
        return kI64Type;
    default:
        return kErrorType;
    }
}

bool TypePool::isEndianBig(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::U16Be:
    case TypeKind::U32Be:
    case TypeKind::U64Be:
    case TypeKind::I16Be:
    case TypeKind::I32Be:
    case TypeKind::I64Be:
        return true;
    default:
        return false;
    }
}

uint32_t TypePool::endianByteWidth(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::U16Le:
    case TypeKind::U16Be:
    case TypeKind::I16Le:
    case TypeKind::I16Be:
        return 2;
    case TypeKind::U32Le:
    case TypeKind::U32Be:
    case TypeKind::I32Le:
    case TypeKind::I32Be:
        return 4;
    case TypeKind::U64Le:
    case TypeKind::U64Be:
    case TypeKind::I64Le:
    case TypeKind::I64Be:
        return 8;
    default:
        return 0;
    }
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

bool TypePool::isLinear(TypeId id) const
{
    std::unordered_set<TypeId> visited;
    return isLinearImpl(*this, id, visited);
}

bool TypePool::isAffine(TypeId id) const
{
    if (id == kErrorType) {
        return true;
    }
    return !isView(id) && !isLinear(id);
}

bool TypePool::isBitValid(TypeId id) const
{
    std::unordered_set<TypeId> visited;
    return isBitValidImpl(*this, id, visited);
}

bool TypePool::isZeroValid(TypeId id) const
{
    std::unordered_set<TypeId> visited;
    return isZeroValidImpl(*this, id, visited);
}

bool TypePool::isArenaSafe(TypeId id) const
{
    if (id == kErrorType) {
        return true;
    }
    return !needsDrop(id) && !isLinear(id) && !isView(id);
}

bool TypePool::isFlat(TypeId id) const
{
    if (id == kErrorType) {
        return true;
    }
    return isPlain(id) && !isView(id) && !needsDrop(id) && !isLinear(id);
}

bool TypePool::needsDrop(TypeId id) const
{
    std::unordered_set<TypeId> visited;
    return needsDropImpl(*this, id, visited);
}

TypeLayout TypePool::layoutOf(TypeId id) const
{
    std::unordered_set<TypeId> visited;
    return layoutOfImpl(*this, id, visited);
}

bool TypePool::satisfiesBound(TypeId id, std::string_view boundName) const
{
    if (id == kErrorType) {
        return true;
    }
    if (boundName == "Plain") {
        return isPlain(id) && !isView(id);
    }
    if (boundName == "BitValid") {
        return isBitValid(id);
    }
    if (boundName == "ZeroValid") {
        return isZeroValid(id);
    }
    if (boundName == "Affine") {
        return isAffine(id);
    }
    if (boundName == "ArenaSafe") {
        return isArenaSafe(id);
    }
    if (boundName == "Flat") {
        return isFlat(id);
    }
    return false;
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

TypeId TypePool::addDistinct(DistinctInfo info)
{
    const auto idx = static_cast<uint32_t>(m_distincts.size());
    m_distincts.push_back(std::move(info));
    const TypeId id = pushType(TypeKind::Distinct, idx);
    m_distinctTypes.push_back(id);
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

TypeId TypePool::internErrorUnion(std::vector<TypeId> variants)
{
    std::sort(variants.begin(), variants.end());
    variants.erase(std::unique(variants.begin(), variants.end()), variants.end());
    for (TypeId tid : m_errorUnionTypes) {
        if (m_errorUnions[m_payload[tid]].variants == variants) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_errorUnions.size());
    m_errorUnions.push_back(ErrorUnionInfo{std::move(variants)});
    const TypeId id = pushType(TypeKind::ErrorUnion, idx);
    m_errorUnionTypes.push_back(id);
    return id;
}

TypeId TypePool::addCapHandler(CapHandlerInfo info)
{
    const auto idx = static_cast<uint32_t>(m_capHandlers.size());
    m_capHandlers.push_back(std::move(info));
    const TypeId id = pushType(TypeKind::CapHandler, idx);
    m_capHandlerTypes.push_back(id);
    return id;
}

TypeId TypePool::internFnType(FnTypeInfo info)
{
    std::sort(info.needsCaps.begin(), info.needsCaps.end());
    info.needsCaps.erase(std::unique(info.needsCaps.begin(), info.needsCaps.end()), info.needsCaps.end());
    for (TypeId tid : m_fnTypeIds) {
        const auto& f = m_fnTypes[m_payload[tid]];
        if (f.kind == info.kind && f.paramTypes == info.paramTypes && f.paramModes == info.paramModes
            && f.retType == info.retType && f.needsCaps == info.needsCaps && f.errorType == info.errorType) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_fnTypes.size());
    m_fnTypes.push_back(std::move(info));
    const TypeId id = pushType(TypeKind::FnType, idx);
    m_fnTypeIds.push_back(id);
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

DistinctInfo& TypePool::distinctInfo(TypeId id)
{
    assert(kindOf(id) == TypeKind::Distinct);
    return m_distincts[m_payload[id]];
}

const DistinctInfo& TypePool::distinctInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Distinct);
    return m_distincts[m_payload[id]];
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

const ErrorUnionInfo& TypePool::errorUnionInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::ErrorUnion);
    return m_errorUnions[m_payload[id]];
}

const CapHandlerInfo& TypePool::capHandlerInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::CapHandler);
    return m_capHandlers[m_payload[id]];
}

const FnTypeInfo& TypePool::fnTypeInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::FnType);
    return m_fnTypes[m_payload[id]];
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
    case TypeKind::U16Le:
        return "u16_le";
    case TypeKind::U32Le:
        return "u32_le";
    case TypeKind::U64Le:
        return "u64_le";
    case TypeKind::U16Be:
        return "u16_be";
    case TypeKind::U32Be:
        return "u32_be";
    case TypeKind::U64Be:
        return "u64_be";
    case TypeKind::I16Le:
        return "i16_le";
    case TypeKind::I32Le:
        return "i32_le";
    case TypeKind::I64Le:
        return "i64_le";
    case TypeKind::I16Be:
        return "i16_be";
    case TypeKind::I32Be:
        return "i32_be";
    case TypeKind::I64Be:
        return "i64_be";
    case TypeKind::Struct: {
        const auto& si = structInfo(id);
        return std::string(strings.view(si.name)) + formatGenericArgs(*this, si.genericArgs, strings);
    }
    case TypeKind::Table:
        return std::string(strings.view(tableInfo(id).name));
    case TypeKind::TableRow:
        return std::string(strings.view(tableInfo(tableRowTarget(id)).name)) + ".Row";
    case TypeKind::Enum: {
        const auto& ei = enumInfo(id);
        return std::string(strings.view(ei.name)) + formatGenericArgs(*this, ei.genericArgs, strings);
    }
    case TypeKind::Distinct: {
        const auto& di = distinctInfo(id);
        return std::string(strings.view(di.name)) + formatGenericArgs(*this, di.genericArgs, strings);
    }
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
    case TypeKind::ErrorTrace:
        return "ErrorTrace";
    case TypeKind::CStr:
        return "CStr";
    case TypeKind::ErrorUnion: {
        std::string out;
        const auto& vars = errorUnionInfo(id).variants;
        for (size_t i = 0; i < vars.size(); ++i) {
            if (i > 0) {
                out += " | ";
            }
            out += format(vars[i], strings);
        }
        return out;
    }
    case TypeKind::CapHandler:
        return capHandlerInfo(id).nameStr;
    case TypeKind::FnType: {
        const auto& f = fnTypeInfo(id);
        std::string out;
        switch (f.kind) {
        case ClosureKind::Fn:
            out = "fn(";
            break;
        case ClosureKind::FnMut:
            out = "fn mut(";
            break;
        case ClosureKind::ParFn:
            out = "par fn(";
            break;
        case ClosureKind::ParFnOnce:
            out = "par fn once(";
            break;
        case ClosureKind::OwnFn:
            out = "own fn(";
            break;
        case ClosureKind::OwnFnMut:
            out = "own fn mut(";
            break;
        case ClosureKind::OwnFnOnce:
            out = "own fn once(";
            break;
        }
        for (size_t i = 0; i < f.paramTypes.size(); ++i) {
            if (i > 0) {
                out += ", ";
            }
            if (i < f.paramModes.size()) {
                if (f.paramModes[i] == ParamMode::Inout) {
                    out += "inout ";
                } else if (f.paramModes[i] == ParamMode::Move) {
                    out += "move ";
                }
            }
            out += format(f.paramTypes[i], strings);
        }
        out += ")";
        if (f.retType != kUnitType) {
            out += " -> " + format(f.retType, strings);
        }
        if (f.errorType != kErrorType) {
            out += " fails " + format(f.errorType, strings);
        }
        return out;
    }
    }
    return "<unknown>";
}

} // namespace Stria
