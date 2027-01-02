// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Types.h"

#include <algorithm>
#include <cassert>

namespace Stria {

namespace {

enum PropCacheBit : uint32_t {
    kPlainValid = 1U << 0,
    kPlainVal = 1U << 1,
    kViewValid = 1U << 2,
    kViewVal = 1U << 3,
    kLinearValid = 1U << 4,
    kLinearVal = 1U << 5,
    kNeedsDropValid = 1U << 6,
    kNeedsDropVal = 1U << 7,
    kInteriorMutValid = 1U << 8,
    kInteriorMutVal = 1U << 9,
    kSendValid = 1U << 10,
    kSendVal = 1U << 11,
    kShareValid = 1U << 12,
    kShareVal = 1U << 13,
    kFlatValid = 1U << 14,
    kFlatVal = 1U << 15,
    kShaderOnlyHandleValid = 1U << 16,
    kShaderOnlyHandleVal = 1U << 17,
};

struct TypesSmallTypeSet
{
    static constexpr size_t kInlineCap = 32;
    TypeId inlineBuf[kInlineCap];
    size_t inlineCount = 0;
    std::vector<TypeId> overflow;

    bool insert(TypeId id)
    {
        for (size_t i = 0; i < inlineCount; ++i) {
            if (inlineBuf[i] == id) {
                return false;
            }
        }
        for (TypeId v : overflow) {
            if (v == id) {
                return false;
            }
        }
        if (inlineCount < kInlineCap) {
            inlineBuf[inlineCount++] = id;
        } else {
            overflow.push_back(id);
        }
        return true;
    }

    void pop()
    {
        if (!overflow.empty()) {
            overflow.pop_back();
        } else if (inlineCount > 0) {
            --inlineCount;
        }
    }
};

struct ScopedVisit
{
    TypesSmallTypeSet& set;
    ~ScopedVisit()
    {
        set.pop();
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

bool isPlainImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (!active.insert(id)) {
        return false; // Break cycles defensively.
    }
    const ScopedVisit guard{active};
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
    case TypeKind::I128:
    case TypeKind::U8:
    case TypeKind::U16:
    case TypeKind::U32:
    case TypeKind::U64:
    case TypeKind::USize:
    case TypeKind::U128:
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
    case TypeKind::BitUInt:
    case TypeKind::SimdVec:
    case TypeKind::Mat2:
    case TypeKind::Mat3:
    case TypeKind::Mat4:
    case TypeKind::CPtr:
    case TypeKind::CFn:
    case TypeKind::Id:
        return true;
    case TypeKind::Distinct:
        return isPlainImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Struct: {
        const auto& s = pool.structInfo(id);
        if (!s.isFlat || s.isLinear || s.isThreadConfined || s.isOpaque || s.isCppOpaque) {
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
    case TypeKind::Atomic:
    case TypeKind::WeakLock:
    case TypeKind::ScopeHandle:
    case TypeKind::Task:
    case TypeKind::JoinHandle:
    case TypeKind::ArcBox:
    case TypeKind::WeakBox:
    case TypeKind::String:
    case TypeKind::BumpArena:
    case TypeKind::TempStr:
    case TypeKind::Vec:
    case TypeKind::TempVec:
    case TypeKind::Sampler2D:
    case TypeKind::Sampler2DArray:
    case TypeKind::StorageImage2D:
    case TypeKind::Texture2D:
    case TypeKind::Sampler:
    case TypeKind::Sampler3D:
    case TypeKind::SamplerCube:
    case TypeKind::Sampler2DShadow:
    case TypeKind::Uniform:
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

bool isViewImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (!active.insert(id)) {
        return false;
    }
    const ScopedVisit guard{active};
    switch (pool.kindOf(id)) {
    case TypeKind::Str:
    case TypeKind::ViewSlice:
    case TypeKind::ErrorTrace:
    case TypeKind::CStr:
    case TypeKind::CapHandler:
    case TypeKind::ScopeHandle:
    case TypeKind::Task:
    case TypeKind::TempStr:
    case TypeKind::TempVec:
    case TypeKind::Sampler2D:
    case TypeKind::Sampler2DArray:
    case TypeKind::StorageImage2D:
    case TypeKind::Texture2D:
    case TypeKind::Sampler:
    case TypeKind::Sampler3D:
    case TypeKind::SamplerCube:
    case TypeKind::Sampler2DShadow:
    case TypeKind::Uniform:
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

bool isLinearImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (!active.insert(id)) {
        return false;
    }
    const ScopedVisit guard{active};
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

bool needsDropImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (!active.insert(id)) {
        return false;
    }
    const ScopedVisit guard{active};
    switch (pool.kindOf(id)) {
    case TypeKind::Distinct:
        return needsDropImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Table:
    case TypeKind::WeakLock:
    case TypeKind::JoinHandle:
    case TypeKind::ArcBox:
    case TypeKind::WeakBox:
    case TypeKind::String:
    case TypeKind::BumpArena:
    case TypeKind::Vec:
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
        if (pool.structInfo(id).isCppOpaque) {
            return true;
        }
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

bool isInteriorMutImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (!active.insert(id)) {
        return false;
    }
    const ScopedVisit guard{active};
    switch (pool.kindOf(id)) {
    case TypeKind::Atomic:
    case TypeKind::WeakLock:
        return true;
    case TypeKind::Distinct:
        return isInteriorMutImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Struct:
        for (const auto& f : pool.structInfo(id).fields) {
            if (isInteriorMutImpl(pool, f.type, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Enum:
        for (const auto& v : pool.enumInfo(id).variants) {
            for (TypeId pt : v.payloads) {
                if (isInteriorMutImpl(pool, pt, active)) {
                    return true;
                }
            }
        }
        return false;
    case TypeKind::Tuple:
        for (TypeId elem : pool.tupleInfo(id).elems) {
            if (isInteriorMutImpl(pool, elem, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Array:
        return isInteriorMutImpl(pool, pool.arrayInfo(id).elem, active);
    case TypeKind::Vec:
        return isInteriorMutImpl(pool, pool.vecInfo(id).elem, active);
    case TypeKind::TempVec:
        return isInteriorMutImpl(pool, pool.tempVecInfo(id).elem, active);
    case TypeKind::ViewSlice:
        return isInteriorMutImpl(pool, pool.viewSliceInfo(id).elem, active);
    case TypeKind::Option:
        return isInteriorMutImpl(pool, pool.optionInfo(id).inner, active);
    case TypeKind::ErrorUnion:
        for (TypeId v : pool.errorUnionInfo(id).variants) {
            if (isInteriorMutImpl(pool, v, active)) {
                return true;
            }
        }
        return false;
    case TypeKind::Table: {
        const auto& ti = pool.tableInfo(id);
        for (const auto& c : ti.cols) {
            if (isInteriorMutImpl(pool, c.type, active)) {
                return true;
            }
        }
        return false;
    }
    case TypeKind::TableRow: {
        const auto& ti = pool.tableInfo(pool.tableRowTarget(id));
        for (const auto& c : ti.cols) {
            if (isInteriorMutImpl(pool, c.type, active)) {
                return true;
            }
        }
        return false;
    }
    default:
        return false;
    }
}

bool isShareImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& activeSend, TypesSmallTypeSet& activeShare);

bool isSendImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& activeSend, TypesSmallTypeSet& activeShare)
{
    if (!activeSend.insert(id)) {
        return true;
    }
    const ScopedVisit guard{activeSend};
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
    case TypeKind::I128:
    case TypeKind::U8:
    case TypeKind::U16:
    case TypeKind::U32:
    case TypeKind::U64:
    case TypeKind::USize:
    case TypeKind::U128:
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
    case TypeKind::BitUInt:
    case TypeKind::SimdVec:
    case TypeKind::Mat2:
    case TypeKind::Mat3:
    case TypeKind::Mat4:
    case TypeKind::Atomic:
    case TypeKind::String:
    case TypeKind::BumpArena:
    case TypeKind::CFn:
    case TypeKind::Id:
        return true;
    case TypeKind::Vec:
        return isSendImpl(pool, pool.vecInfo(id).elem, activeSend, activeShare);
    case TypeKind::Str:
    case TypeKind::ViewSlice:
    case TypeKind::ErrorTrace:
    case TypeKind::CStr:
    case TypeKind::CapHandler:
    case TypeKind::FnType:
    case TypeKind::ScopeHandle:
    case TypeKind::Task:
    case TypeKind::CPtr:
    case TypeKind::TempStr:
    case TypeKind::TempVec:
    case TypeKind::Sampler2D:
    case TypeKind::Sampler2DArray:
    case TypeKind::StorageImage2D:
    case TypeKind::Texture2D:
    case TypeKind::Sampler:
    case TypeKind::Sampler3D:
    case TypeKind::SamplerCube:
    case TypeKind::Sampler2DShadow:
    case TypeKind::Uniform:
        return false;
    case TypeKind::WeakLock: {
        const TypeId inner = pool.weakLockInfo(id).inner;
        return !pool.isView(inner) && isSendImpl(pool, inner, activeSend, activeShare);
    }
    case TypeKind::JoinHandle: {
        const auto& jh = pool.joinHandleInfo(id);
        return !pool.isView(jh.ret) && isSendImpl(pool, jh.ret, activeSend, activeShare)
            && (jh.err == kErrorType || isSendImpl(pool, jh.err, activeSend, activeShare));
    }
    case TypeKind::ArcBox: {
        const TypeId inner = pool.arcBoxInfo(id).inner;
        return !pool.isView(inner) && isSendImpl(pool, inner, activeSend, activeShare)
            && isShareImpl(pool, inner, activeSend, activeShare);
    }
    case TypeKind::WeakBox: {
        const TypeId inner = pool.weakBoxInfo(id).inner;
        return !pool.isView(inner) && isSendImpl(pool, inner, activeSend, activeShare)
            && isShareImpl(pool, inner, activeSend, activeShare);
    }
    case TypeKind::Distinct:
        return isSendImpl(pool, pool.distinctInfo(id).underlying, activeSend, activeShare);
    case TypeKind::Struct: {
        const auto& s = pool.structInfo(id);
        if (s.isView || s.isThreadConfined || s.isOpaque || s.isCppOpaque) {
            return false;
        }
        for (const auto& f : s.fields) {
            if (!isSendImpl(pool, f.type, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    }
    case TypeKind::Enum:
        for (const auto& v : pool.enumInfo(id).variants) {
            for (TypeId pt : v.payloads) {
                if (!isSendImpl(pool, pt, activeSend, activeShare)) {
                    return false;
                }
            }
        }
        return true;
    case TypeKind::Table: {
        const auto& ti = pool.tableInfo(id);
        for (const auto& c : ti.cols) {
            if (!isSendImpl(pool, c.type, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    }
    case TypeKind::TableRow: {
        const auto& ti = pool.tableInfo(pool.tableRowTarget(id));
        for (const auto& c : ti.cols) {
            if (!isSendImpl(pool, c.type, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    }
    case TypeKind::Tuple:
        for (TypeId elem : pool.tupleInfo(id).elems) {
            if (!isSendImpl(pool, elem, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    case TypeKind::Array:
        return isSendImpl(pool, pool.arrayInfo(id).elem, activeSend, activeShare);
    case TypeKind::Option:
        return isSendImpl(pool, pool.optionInfo(id).inner, activeSend, activeShare);
    case TypeKind::ErrorUnion:
        for (TypeId v : pool.errorUnionInfo(id).variants) {
            if (!isSendImpl(pool, v, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool isShareImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& activeSend, TypesSmallTypeSet& activeShare)
{
    if (!activeShare.insert(id)) {
        return true;
    }
    const ScopedVisit guard{activeShare};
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
    case TypeKind::I128:
    case TypeKind::U8:
    case TypeKind::U16:
    case TypeKind::U32:
    case TypeKind::U64:
    case TypeKind::USize:
    case TypeKind::U128:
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
    case TypeKind::BitUInt:
    case TypeKind::SimdVec:
    case TypeKind::Mat2:
    case TypeKind::Mat3:
    case TypeKind::Mat4:
    case TypeKind::Atomic:
    case TypeKind::String:
    case TypeKind::Id:
        return true;
    case TypeKind::Vec:
        return isShareImpl(pool, pool.vecInfo(id).elem, activeSend, activeShare);
    case TypeKind::WeakLock: {
        const TypeId inner = pool.weakLockInfo(id).inner;
        return !pool.isView(inner) && isSendImpl(pool, inner, activeSend, activeShare);
    }
    case TypeKind::JoinHandle:
        return true;
    case TypeKind::ArcBox: {
        const TypeId inner = pool.arcBoxInfo(id).inner;
        return !pool.isView(inner) && isSendImpl(pool, inner, activeSend, activeShare)
            && isShareImpl(pool, inner, activeSend, activeShare);
    }
    case TypeKind::WeakBox: {
        const TypeId inner = pool.weakBoxInfo(id).inner;
        return !pool.isView(inner) && isSendImpl(pool, inner, activeSend, activeShare)
            && isShareImpl(pool, inner, activeSend, activeShare);
    }
    case TypeKind::ViewSlice: {
        const auto& vs = pool.viewSliceInfo(id);
        return !vs.isMut && isShareImpl(pool, vs.elem, activeSend, activeShare);
    }
    case TypeKind::CFn:
        return true;
    case TypeKind::FnType:
        return pool.fnTypeInfo(id).kind == ClosureKind::ParFn;
    case TypeKind::ErrorTrace:
    case TypeKind::CStr:
    case TypeKind::CapHandler:
    case TypeKind::ScopeHandle:
    case TypeKind::Task:
    case TypeKind::CPtr:
    case TypeKind::BumpArena:
    case TypeKind::TempStr:
    case TypeKind::TempVec:
    case TypeKind::Sampler2D:
    case TypeKind::Sampler2DArray:
    case TypeKind::StorageImage2D:
    case TypeKind::Texture2D:
    case TypeKind::Sampler:
    case TypeKind::Sampler3D:
    case TypeKind::SamplerCube:
    case TypeKind::Sampler2DShadow:
    case TypeKind::Uniform:
        return false;
    case TypeKind::Distinct:
        return isShareImpl(pool, pool.distinctInfo(id).underlying, activeSend, activeShare);
    case TypeKind::Struct: {
        const auto& s = pool.structInfo(id);
        if (s.isThreadConfined || s.isOpaque || s.isCppOpaque) {
            return false;
        }
        for (const auto& f : s.fields) {
            if (!isShareImpl(pool, f.type, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    }
    case TypeKind::Enum:
        for (const auto& v : pool.enumInfo(id).variants) {
            for (TypeId pt : v.payloads) {
                if (!isShareImpl(pool, pt, activeSend, activeShare)) {
                    return false;
                }
            }
        }
        return true;
    case TypeKind::Table: {
        const auto& ti = pool.tableInfo(id);
        for (const auto& c : ti.cols) {
            if (!isShareImpl(pool, c.type, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    }
    case TypeKind::TableRow: {
        const auto& ti = pool.tableInfo(pool.tableRowTarget(id));
        for (const auto& c : ti.cols) {
            if (!isShareImpl(pool, c.type, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    }
    case TypeKind::Tuple:
        for (TypeId elem : pool.tupleInfo(id).elems) {
            if (!isShareImpl(pool, elem, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    case TypeKind::Array:
        return isShareImpl(pool, pool.arrayInfo(id).elem, activeSend, activeShare);
    case TypeKind::Option:
        return isShareImpl(pool, pool.optionInfo(id).inner, activeSend, activeShare);
    case TypeKind::ErrorUnion:
        for (TypeId v : pool.errorUnionInfo(id).variants) {
            if (!isShareImpl(pool, v, activeSend, activeShare)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

uint64_t simdElemSize(TypeKind k)
{
    switch (k) {
    case TypeKind::I8:
    case TypeKind::U8:
        return 1;
    case TypeKind::I16:
    case TypeKind::U16:
        return 2;
    case TypeKind::I32:
    case TypeKind::U32:
    case TypeKind::F32:
        return 4;
    case TypeKind::I64:
    case TypeKind::U64:
    case TypeKind::F64:
        return 8;
    default:
        return 0;
    }
}

uint64_t bitUIntStorageBytes(uint8_t bits)
{
    if (bits <= 8) {
        return 1;
    }
    if (bits <= 16) {
        return 2;
    }
    if (bits <= 32) {
        return 4;
    }
    return 8;
}

uint64_t packedBitWidthOfImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (!active.insert(id)) {
        return 0;
    }
    const ScopedVisit guard{active};
    switch (pool.kindOf(id)) {
    case TypeKind::Bool:
        return 1;
    case TypeKind::BitUInt:
        return pool.bitUIntInfo(id).bits;
    case TypeKind::I8:
    case TypeKind::U8:
        return 8;
    case TypeKind::I16:
    case TypeKind::U16:
    case TypeKind::U16Le:
    case TypeKind::U16Be:
    case TypeKind::I16Le:
    case TypeKind::I16Be:
        return 16;
    case TypeKind::I32:
    case TypeKind::U32:
    case TypeKind::F32:
    case TypeKind::U32Le:
    case TypeKind::U32Be:
    case TypeKind::I32Le:
    case TypeKind::I32Be:
        return 32;
    case TypeKind::I64:
    case TypeKind::U64:
    case TypeKind::F64:
    case TypeKind::U64Le:
    case TypeKind::U64Be:
    case TypeKind::I64Le:
    case TypeKind::I64Be:
        return 64;
    case TypeKind::Struct: {
        const auto& si = pool.structInfo(id);
        if (si.layoutKind != StructLayoutKind::Packed || si.isLinear || si.isView) {
            return 0;
        }
        uint64_t total = 0;
        for (const auto& f : si.fields) {
            const uint64_t fw = packedBitWidthOfImpl(pool, f.type, active);
            if (fw == 0 || !addCheckedU64(total, fw, total)) {
                return 0;
            }
        }
        return total;
    }
    default:
        return 0;
    }
}

TypeLayout layoutOfImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active);

StructLayout structLayoutOfImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (pool.kindOf(id) != TypeKind::Struct) {
        return StructLayout{};
    }
    if (!active.insert(id)) {
        return StructLayout{};
    }
    const ScopedVisit guard{active};
    const auto& si = pool.structInfo(id);

    if (si.isOpaque || si.isCppOpaque) {
        StructLayout res;
        res.size = sizeof(void*);
        res.align = alignof(void*);
        res.naturalAlign = alignof(void*);
        res.hasPadding = false;
        res.valid = true;
        return res;
    }

    if (si.isUnion) {
        StructLayout res;
        if (si.fields.empty()) {
            res.naturalAlign = 1;
            res.align = (si.explicitAlign > 1ULL) ? si.explicitAlign : 1ULL;
            res.size = res.align;
            res.hasPadding = (res.size > 1ULL);
            res.valid = true;
            return res;
        }
        uint64_t maxSize = 0;
        uint64_t minSize = UINT64_MAX;
        uint64_t maxAlign = 1;
        bool hasPad = false;
        res.fields.reserve(si.fields.size());
        res.physicalOrder.reserve(si.fields.size());
        for (size_t i = 0; i < si.fields.size(); ++i) {
            const auto& f = si.fields[i];
            const TypeLayout fl = layoutOfImpl(pool, f.type, active);
            if (!fl.valid) {
                return StructLayout{};
            }
            FieldLayout flOut;
            flOut.byteOffset = 0;
            flOut.byteSize = fl.size;
            flOut.align = fl.align;
            res.fields.push_back(flOut);
            res.physicalOrder.push_back(static_cast<uint32_t>(i));
            maxSize = std::max(maxSize, fl.size);
            minSize = std::min(minSize, fl.size);
            maxAlign = std::max(maxAlign, fl.align);
            if (fl.hasPadding) {
                hasPad = true;
            }
        }
        res.naturalAlign = maxAlign;
        res.align = (si.explicitAlign > maxAlign) ? si.explicitAlign : maxAlign;
        if (!alignUpChecked(maxSize, res.align, res.size)) {
            return StructLayout{};
        }
        if (res.size != maxSize || minSize != res.size) {
            hasPad = true;
        }
        res.hasPadding = hasPad;
        res.valid = true;
        return res;
    }

    if (si.layoutKind == StructLayoutKind::Packed) {
        StructLayout res;
        res.align = 1;
        res.naturalAlign = 1;
        uint64_t bitPos = 0;
        res.fields.reserve(si.fields.size());
        res.physicalOrder.reserve(si.fields.size());
        for (size_t i = 0; i < si.fields.size(); ++i) {
            const auto& f = si.fields[i];
            const uint64_t bw = packedBitWidthOfImpl(pool, f.type, active);
            if (bw == 0) {
                return StructLayout{};
            }
            FieldLayout fl;
            fl.bitOffset = bitPos;
            fl.bitWidth = bw;
            fl.byteOffset = bitPos / 8ULL;
            fl.byteSize = (bw + 7ULL) / 8ULL;
            fl.align = 1;
            if (!addCheckedU64(bitPos, bw, bitPos)) {
                return StructLayout{};
            }
            res.fields.push_back(fl);
            res.physicalOrder.push_back(static_cast<uint32_t>(i));
        }
        res.totalBits = bitPos;
        res.size = (bitPos == 0) ? 1ULL : ((bitPos + 7ULL) / 8ULL);
        res.hasPadding = (bitPos == 0) ? false : ((bitPos % 8ULL) != 0);
        res.valid = true;
        return res;
    }

    if (si.layoutKind == StructLayoutKind::Std140 || si.layoutKind == StructLayoutKind::Std430) {
        const bool is140 = (si.layoutKind == StructLayoutKind::Std140);
        StructLayout res;
        if (si.fields.empty()) {
            res.naturalAlign = is140 ? 16ULL : 1ULL;
            res.align = (si.explicitAlign > res.naturalAlign) ? si.explicitAlign : res.naturalAlign;
            res.size = res.align;
            res.hasPadding = (res.size > 1ULL);
            res.valid = true;
            return res;
        }
        uint64_t offset = 0;
        uint64_t maxAlign = 1;
        bool hasPad = false;
        res.fields.reserve(si.fields.size());
        res.physicalOrder.reserve(si.fields.size());
        for (size_t i = 0; i < si.fields.size(); ++i) {
            const auto& f = si.fields[i];
            TypeId ft = f.type;
            while (pool.kindOf(ft) == TypeKind::Distinct) {
                ft = pool.distinctInfo(ft).underlying;
            }
            uint64_t fSize = 0;
            uint64_t fAlign = 1;
            uint64_t arrStride = 0;
            bool isStridedArr = false;
            bool isStridedMat = false;
            bool fieldHasPad = false;

            const TypeKind fk = pool.kindOf(ft);
            if (fk == TypeKind::Array) {
                const auto& ai = pool.arrayInfo(ft);
                if (ai.length == 0) {
                    return StructLayout{};
                }
                TypeId et = ai.elem;
                while (pool.kindOf(et) == TypeKind::Distinct) {
                    et = pool.distinctInfo(et).underlying;
                }
                if (is140 && pool.kindOf(et) == TypeKind::Mat2) {
                    fAlign = 16ULL;
                    arrStride = 32ULL;
                    isStridedArr = true;
                    fieldHasPad = true;
                } else {
                    const TypeLayout el = layoutOfImpl(pool, et, active);
                    if (!el.valid) {
                        return StructLayout{};
                    }
                    uint64_t elemAlign = el.align;
                    if (pool.kindOf(et) == TypeKind::SimdVec && pool.simdVecInfo(et).lanes == 3U) {
                        const uint64_t es = simdElemSize(pool.kindOf(pool.simdVecInfo(et).elem));
                        if (es > 0U && (es * 4ULL) > elemAlign) {
                            elemAlign = es * 4ULL;
                        }
                    }
                    if (is140) {
                        if (!alignUpChecked(elemAlign, 16ULL, fAlign)) {
                            return StructLayout{};
                        }
                        if (!alignUpChecked(el.size, 16ULL, arrStride)) {
                            return StructLayout{};
                        }
                        isStridedArr = (arrStride > el.size);
                        fieldHasPad = isStridedArr || el.hasPadding;
                    } else {
                        fAlign = elemAlign;
                        if (!alignUpChecked(el.size, elemAlign, arrStride)) {
                            return StructLayout{};
                        }
                        isStridedArr = (arrStride > el.size);
                        fieldHasPad = isStridedArr || el.hasPadding;
                    }
                }
                if (!mulCheckedU64(arrStride, ai.length, fSize)) {
                    return StructLayout{};
                }
            } else if (fk == TypeKind::Mat2) {
                if (is140) {
                    fAlign = 16ULL;
                    fSize = 32ULL;
                    arrStride = 16ULL;
                    isStridedMat = true;
                    fieldHasPad = true;
                } else {
                    fAlign = 8ULL;
                    fSize = 16ULL;
                    fieldHasPad = false;
                }
            } else if (fk == TypeKind::Mat3) {
                fAlign = 16ULL;
                fSize = 48ULL;
                fieldHasPad = true;
            } else if (fk == TypeKind::Mat4) {
                fAlign = 16ULL;
                fSize = 64ULL;
                fieldHasPad = false;
            } else if (fk == TypeKind::Struct) {
                const StructLayout nsl = structLayoutOfImpl(pool, ft, active);
                if (!nsl.valid) {
                    return StructLayout{};
                }
                if (is140) {
                    if (!alignUpChecked(nsl.align, 16ULL, fAlign)) {
                        return StructLayout{};
                    }
                    if (!alignUpChecked(nsl.size, 16ULL, fSize)) {
                        return StructLayout{};
                    }
                    fieldHasPad = (fSize > nsl.size) || (!pool.structInfo(ft).isZeroPad && nsl.hasPadding);
                } else {
                    fAlign = nsl.align;
                    fSize = nsl.size;
                    fieldHasPad = (!pool.structInfo(ft).isZeroPad && nsl.hasPadding);
                }
            } else {
                const TypeLayout fl = layoutOfImpl(pool, ft, active);
                if (!fl.valid) {
                    return StructLayout{};
                }
                fSize = fl.size;
                fAlign = fl.align;
                if (fk == TypeKind::SimdVec && pool.simdVecInfo(ft).lanes == 3U) {
                    const uint64_t es = simdElemSize(pool.kindOf(pool.simdVecInfo(ft).elem));
                    if (es > 0U) {
                        fAlign = es * 4ULL;
                    }
                }
                fieldHasPad = fl.hasPadding;
            }

            uint64_t aligned = 0;
            if (!alignUpChecked(offset, fAlign, aligned)) {
                return StructLayout{};
            }
            if (aligned != offset || fieldHasPad) {
                hasPad = true;
            }
            FieldLayout flOut;
            flOut.byteOffset = aligned;
            flOut.byteSize = fSize;
            flOut.align = fAlign;
            flOut.arrayStride = arrStride;
            flOut.isStridedStd140Array = isStridedArr;
            flOut.isStridedStd140Matrix = isStridedMat;
            res.fields.push_back(flOut);
            res.physicalOrder.push_back(static_cast<uint32_t>(i));
            if (!addCheckedU64(aligned, fSize, offset)) {
                return StructLayout{};
            }
            maxAlign = std::max(maxAlign, fAlign);
        }
        uint64_t natAlign = maxAlign;
        if (is140) {
            if (!alignUpChecked(maxAlign, 16ULL, natAlign)) {
                return StructLayout{};
            }
        }
        res.naturalAlign = natAlign;
        res.align = (si.explicitAlign > natAlign) ? si.explicitAlign : natAlign;
        if (!alignUpChecked(offset, res.align, res.size)) {
            return StructLayout{};
        }
        if (res.size != offset) {
            hasPad = true;
        }
        res.hasPadding = hasPad;
        res.valid = true;
        return res;
    }

    // Default or @repr(C) layout.
    StructLayout res;
    if (si.fields.empty()) {
        res.naturalAlign = 1;
        res.align = (si.explicitAlign > 1ULL) ? si.explicitAlign : 1ULL;
        res.size = res.align;
        res.hasPadding = (res.size > 1ULL);
        res.valid = true;
        return res;
    }
    const size_t fieldCount = si.fields.size();
    std::vector<TypeLayout> fieldLayouts;
    fieldLayouts.reserve(fieldCount);
    for (const auto& f : si.fields) {
        const TypeLayout fl = layoutOfImpl(pool, f.type, active);
        if (!fl.valid) {
            return StructLayout{};
        }
        fieldLayouts.push_back(fl);
    }

    res.physicalOrder.resize(fieldCount);
    for (size_t i = 0; i < fieldCount; ++i) {
        res.physicalOrder[i] = static_cast<uint32_t>(i);
    }
    // Reorder default structs by descending alignment, descending size, and declaration index.
    const bool reorderFields = (si.layoutKind == StructLayoutKind::Default) && !si.isExternC && !si.isCppByValue;
    if (reorderFields && fieldCount > 1U) {
        std::sort(res.physicalOrder.begin(), res.physicalOrder.end(), [&](uint32_t a, uint32_t b) {
            const TypeLayout& la = fieldLayouts[a];
            const TypeLayout& lb = fieldLayouts[b];
            if (la.align != lb.align) {
                return la.align > lb.align;
            }
            if (la.size != lb.size) {
                return la.size > lb.size;
            }
            return a < b;
        });
    }

    uint64_t offset = 0;
    uint64_t maxAlign = 1;
    bool hasPad = false;
    res.fields.resize(fieldCount);
    for (uint32_t idx : res.physicalOrder) {
        const TypeLayout& fl = fieldLayouts[idx];
        uint64_t aligned = 0;
        if (!alignUpChecked(offset, fl.align, aligned)) {
            return StructLayout{};
        }
        if (aligned != offset || fl.hasPadding) {
            hasPad = true;
        }
        FieldLayout flOut;
        flOut.byteOffset = aligned;
        flOut.byteSize = fl.size;
        flOut.align = fl.align;
        res.fields[idx] = flOut;
        if (!addCheckedU64(aligned, fl.size, offset)) {
            return StructLayout{};
        }
        maxAlign = std::max(maxAlign, fl.align);
    }
    res.naturalAlign = maxAlign;
    res.align = (si.explicitAlign > maxAlign) ? si.explicitAlign : maxAlign;
    if (!alignUpChecked(offset, res.align, res.size)) {
        return StructLayout{};
    }
    if (res.size != offset) {
        hasPad = true;
    }
    res.hasPadding = hasPad;
    res.valid = true;
    return res;
}

TypeLayout layoutOfImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (pool.kindOf(id) == TypeKind::Struct) {
        const StructLayout sl = structLayoutOfImpl(pool, id, active);
        if (!sl.valid) {
            return TypeLayout{};
        }
        const auto& si = pool.structInfo(id);
        return TypeLayout{sl.size, sl.align, si.isZeroPad ? false : sl.hasPadding, true};
    }
    if (!active.insert(id)) {
        return TypeLayout{};
    }
    const ScopedVisit guard{active};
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
    case TypeKind::BitUInt: {
        const uint64_t bytes = bitUIntStorageBytes(pool.bitUIntInfo(id).bits);
        return TypeLayout{bytes, bytes, false, true};
    }
    case TypeKind::SimdVec: {
        const auto& sv = pool.simdVecInfo(id);
        const TypeKind ek = pool.kindOf(sv.elem);
        const uint64_t es = (ek == TypeKind::Bool) ? 1ULL : simdElemSize(ek);
        if (es == 0 || sv.lanes == 0) {
            return TypeLayout{};
        }
        const uint64_t sz = es * static_cast<uint64_t>(sv.lanes);
        const uint64_t al = (sv.lanes == 3U) ? es : std::min<uint64_t>(sz, 64ULL);
        return TypeLayout{sz, al, false, true};
    }
    case TypeKind::Mat2:
        return TypeLayout{16, 8, false, true};
    case TypeKind::Mat3:
        return TypeLayout{48, 16, true, true};
    case TypeKind::Mat4:
        return TypeLayout{64, 16, false, true};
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
    case TypeKind::I128:
    case TypeKind::U128:
        return TypeLayout{16, 16, false, true};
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
    case TypeKind::CPtr:
    case TypeKind::CFn:
    case TypeKind::Task:
    case TypeKind::ScopeHandle:
    case TypeKind::JoinHandle:
    case TypeKind::ArcBox:
    case TypeKind::WeakBox:
    case TypeKind::WeakLock:
        return TypeLayout{sizeof(void*), alignof(void*), false, true};
    case TypeKind::Atomic:
        return layoutOfImpl(pool, pool.atomicInfo(id).elem, active);
    case TypeKind::Id:
        return TypeLayout{8, 4, false, true};
    case TypeKind::String:
    case TypeKind::BumpArena:
    case TypeKind::TempStr:
    case TypeKind::Vec:
    case TypeKind::TempVec:
        return TypeLayout{sizeof(void*) + 2U * sizeof(size_t), std::max(alignof(void*), alignof(size_t)), false, true};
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
    case TypeKind::Option: {
        const TypeId inner = pool.optionInfo(id).inner;
        TypeId iu = inner;
        while (pool.kindOf(iu) == TypeKind::Distinct) {
            iu = pool.distinctInfo(iu).underlying;
        }
        if (pool.kindOf(iu) == TypeKind::Unit || pool.kindOf(iu) == TypeKind::Never) {
            return TypeLayout{1, 1, false, true};
        }
        const TypeLayout il = layoutOfImpl(pool, inner, active);
        if (!il.valid) {
            return TypeLayout{};
        }
        const uint64_t al = std::max<uint64_t>(1ULL, il.align);
        uint64_t off = 0;
        uint64_t endOff = 0;
        uint64_t finalSize = 0;
        if (!alignUpChecked(1ULL, il.align, off) || !addCheckedU64(off, il.size, endOff)
            || !alignUpChecked(endOff, al, finalSize)) {
            return TypeLayout{};
        }
        return TypeLayout{finalSize, al, true, true};
    }
    case TypeKind::Table: {
        const uint64_t ptrSize = sizeof(void*);
        const uint64_t slots = 9ULL + static_cast<uint64_t>(pool.tableInfo(id).cols.size());
        uint64_t finalSize = 0;
        if (!mulCheckedU64(slots, ptrSize, finalSize)) {
            return TypeLayout{};
        }
        return TypeLayout{finalSize, ptrSize, false, true};
    }
    case TypeKind::TableRow: {
        const TypeId tblTy = pool.tableRowTarget(id);
        if (pool.kindOf(tblTy) != TypeKind::Table) {
            return TypeLayout{};
        }
        const auto& cols = pool.tableInfo(tblTy).cols;
        if (cols.empty()) {
            return TypeLayout{1, 1, false, true};
        }
        uint64_t offset = 0;
        uint64_t maxAlign = 1;
        bool hasPad = false;
        for (const auto& col : cols) {
            const TypeLayout cl = layoutOfImpl(pool, col.type, active);
            if (!cl.valid) {
                return TypeLayout{};
            }
            uint64_t aligned = 0;
            if (!alignUpChecked(offset, cl.align, aligned)) {
                return TypeLayout{};
            }
            if (aligned != offset || cl.hasPadding) {
                hasPad = true;
            }
            if (!addCheckedU64(aligned, cl.size, offset)) {
                return TypeLayout{};
            }
            maxAlign = std::max(maxAlign, cl.align);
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
    case TypeKind::Enum: {
        const auto& ei = pool.enumInfo(id);
        bool hasAnyPayload = false;
        uint64_t unionSize = 0;
        uint64_t unionAlign = 1;
        for (const auto& v : ei.variants) {
            if (v.payloads.empty()) {
                continue;
            }
            hasAnyPayload = true;
            uint64_t vOff = 0;
            uint64_t vMaxAlign = 1;
            for (TypeId pt : v.payloads) {
                const TypeLayout pl = layoutOfImpl(pool, pt, active);
                if (!pl.valid) {
                    return TypeLayout{};
                }
                uint64_t aligned = 0;
                if (!alignUpChecked(vOff, pl.align, aligned) || !addCheckedU64(aligned, pl.size, vOff)) {
                    return TypeLayout{};
                }
                vMaxAlign = std::max(vMaxAlign, pl.align);
            }
            uint64_t vSize = 0;
            if (!alignUpChecked(vOff, vMaxAlign, vSize)) {
                return TypeLayout{};
            }
            unionAlign = std::max(unionAlign, vMaxAlign);
            unionSize = std::max(unionSize, vSize);
        }
        if (!hasAnyPayload) {
            return TypeLayout{4, 4, false, true};
        }
        uint64_t paddedUnionSize = 0;
        uint64_t unionOffset = 0;
        uint64_t endOffset = 0;
        const uint64_t structAlign = std::max<uint64_t>(4ULL, unionAlign);
        uint64_t finalSize = 0;
        if (!alignUpChecked(unionSize, unionAlign, paddedUnionSize) || !alignUpChecked(4ULL, unionAlign, unionOffset)
            || !addCheckedU64(unionOffset, paddedUnionSize, endOffset)
            || !alignUpChecked(endOffset, structAlign, finalSize)) {
            return TypeLayout{};
        }
        return TypeLayout{finalSize, structAlign, true, true};
    }
    case TypeKind::ErrorUnion: {
        const auto& eu = pool.errorUnionInfo(id);
        if (eu.variants.empty()) {
            return TypeLayout{4, 4, false, true};
        }
        uint64_t unionSize = 0;
        uint64_t unionAlign = 1;
        for (TypeId vt : eu.variants) {
            const TypeLayout vl = layoutOfImpl(pool, vt, active);
            if (!vl.valid) {
                return TypeLayout{};
            }
            unionAlign = std::max(unionAlign, vl.align);
            unionSize = std::max(unionSize, vl.size);
        }
        uint64_t paddedUnionSize = 0;
        uint64_t unionOffset = 0;
        uint64_t endOffset = 0;
        const uint64_t structAlign = std::max<uint64_t>(4ULL, unionAlign);
        uint64_t finalSize = 0;
        if (!alignUpChecked(unionSize, unionAlign, paddedUnionSize) || !alignUpChecked(4ULL, unionAlign, unionOffset)
            || !addCheckedU64(unionOffset, paddedUnionSize, endOffset)
            || !alignUpChecked(endOffset, structAlign, finalSize)) {
            return TypeLayout{};
        }
        return TypeLayout{finalSize, structAlign, true, true};
    }
    default:
        return TypeLayout{};
    }
}

bool isBitValidImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (!active.insert(id)) {
        return false;
    }
    const ScopedVisit guard{active};
    switch (pool.kindOf(id)) {
    case TypeKind::I8:
    case TypeKind::I16:
    case TypeKind::I32:
    case TypeKind::I64:
    case TypeKind::ISize:
    case TypeKind::I128:
    case TypeKind::U8:
    case TypeKind::U16:
    case TypeKind::U32:
    case TypeKind::U64:
    case TypeKind::USize:
    case TypeKind::U128:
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
    case TypeKind::Mat2:
    case TypeKind::Mat4:
        return true;
    case TypeKind::SimdVec:
        return pool.kindOf(pool.simdVecInfo(id).elem) != TypeKind::Bool;
    case TypeKind::Distinct:
        return isBitValidImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Array:
        return isBitValidImpl(pool, pool.arrayInfo(id).elem, active);
    case TypeKind::Struct: {
        const auto& si = pool.structInfo(id);
        if (!si.isFlat || si.isLinear || si.isView || si.isOpaque || si.isCppOpaque || si.fields.empty()) {
            return false;
        }
        for (const auto& f : si.fields) {
            if (!isBitValidImpl(pool, f.type, active)) {
                return false;
            }
        }
        const TypeLayout lay = pool.layoutOf(id);
        return lay.valid && (si.isZeroPad || !lay.hasPadding);
    }
    case TypeKind::Enum: {
        const auto& ei = pool.enumInfo(id);
        if (!ei.isOpenExternC || ei.isLinear) {
            return false;
        }
        for (const auto& v : ei.variants) {
            if (!v.payloads.empty()) {
                return false;
            }
        }
        return true;
    }
    default:
        // Excludes bool, closed enums, Option, Unit, Str, ViewSlice, Table, non-@flat structs, CPtr.
        return false;
    }
}

bool isZeroValidImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (!active.insert(id)) {
        return false;
    }
    const ScopedVisit guard{active};
    switch (pool.kindOf(id)) {
    case TypeKind::Unit:
    case TypeKind::Bool:
    case TypeKind::I8:
    case TypeKind::I16:
    case TypeKind::I32:
    case TypeKind::I64:
    case TypeKind::ISize:
    case TypeKind::I128:
    case TypeKind::U8:
    case TypeKind::U16:
    case TypeKind::U32:
    case TypeKind::U64:
    case TypeKind::USize:
    case TypeKind::U128:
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
    case TypeKind::BitUInt:
    case TypeKind::SimdVec:
    case TypeKind::Mat2:
    case TypeKind::Mat3:
    case TypeKind::Mat4:
    case TypeKind::CPtr:
    case TypeKind::CFn:
    case TypeKind::Id:
        return true;
    case TypeKind::Enum: {
        const auto& ei = pool.enumInfo(id);
        if (!ei.isOpenExternC || ei.isLinear) {
            return false;
        }
        for (const auto& v : ei.variants) {
            if (!v.payloads.empty()) {
                return false;
            }
        }
        return true;
    }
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
        if (si.isLinear || si.isView || si.isOpaque || si.isCppOpaque) {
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

bool isFlatImpl(const TypePool& pool, TypeId id, TypesSmallTypeSet& active)
{
    if (id == kErrorType) {
        return true;
    }
    if (!active.insert(id)) {
        return false;
    }
    const ScopedVisit guard{active};
    switch (pool.kindOf(id)) {
    case TypeKind::CPtr:
        return false;
    case TypeKind::CFn:
        return true;
    case TypeKind::Struct: {
        const auto& si = pool.structInfo(id);
        if (!si.isFlat || si.isLinear || si.isView || si.isOpaque || si.isCppOpaque || si.isThreadConfined) {
            return false;
        }
        for (const auto& f : si.fields) {
            if (!isFlatImpl(pool, f.type, active)) {
                return false;
            }
        }
        return true;
    }
    case TypeKind::Distinct:
        return isFlatImpl(pool, pool.distinctInfo(id).underlying, active);
    case TypeKind::Array:
        return isFlatImpl(pool, pool.arrayInfo(id).elem, active);
    case TypeKind::Tuple:
        for (TypeId elem : pool.tupleInfo(id).elems) {
            if (!isFlatImpl(pool, elem, active)) {
                return false;
            }
        }
        return true;
    case TypeKind::Option:
        return isFlatImpl(pool, pool.optionInfo(id).inner, active);
    case TypeKind::Enum: {
        const auto& ei = pool.enumInfo(id);
        if (ei.isLinear) {
            return false;
        }
        bool hasPayload = false;
        for (const auto& v : ei.variants) {
            if (!v.payloads.empty()) {
                hasPayload = true;
            }
            for (TypeId pt : v.payloads) {
                if (!isFlatImpl(pool, pt, active)) {
                    return false;
                }
            }
        }
        return !hasPayload || ei.isFlat;
    }
    case TypeKind::ErrorUnion:
        for (TypeId v : pool.errorUnionInfo(id).variants) {
            if (!isFlatImpl(pool, v, active)) {
                return false;
            }
        }
        return true;
    default:
        return pool.isPlain(id) && !pool.isView(id) && !pool.needsDrop(id) && !pool.isLinear(id);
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
    pushType(TypeKind::ScopeHandle); // 31
    pushType(TypeKind::String); // 32
    pushType(TypeKind::BumpArena); // 33
    pushType(TypeKind::TempStr); // 34
    pushType(TypeKind::I128); // 35
    pushType(TypeKind::U128); // 36
    pushType(TypeKind::Sampler2D); // 37
    pushType(TypeKind::Sampler2DArray); // 38
    pushType(TypeKind::StorageImage2D); // 39
    pushType(TypeKind::Texture2D); // 40
    pushType(TypeKind::Sampler); // 41
    pushType(TypeKind::Sampler3D); // 42
    pushType(TypeKind::SamplerCube); // 43
    pushType(TypeKind::Sampler2DShadow); // 44
    pushType(TypeKind::Mat2); // 45
    pushType(TypeKind::Mat3); // 46
    pushType(TypeKind::Mat4); // 47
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
    case TypeKind::I128:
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
    case TypeKind::U128:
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

bool TypePool::isBitUInt(TypeId id) const
{
    return kindOf(id) == TypeKind::BitUInt;
}

uint8_t TypePool::bitUIntBits(TypeId id) const
{
    if (kindOf(id) != TypeKind::BitUInt) {
        return 0;
    }
    return m_bitUInts[m_payload[id]].bits;
}

bool TypePool::isSimdVec(TypeId id) const
{
    return kindOf(id) == TypeKind::SimdVec;
}

bool TypePool::isBoolVec(TypeId id) const
{
    return kindOf(id) == TypeKind::SimdVec && kindOf(simdVecInfo(id).elem) == TypeKind::Bool;
}

bool TypePool::isMatrix(TypeId id) const
{
    const TypeKind k = kindOf(id);
    return k == TypeKind::Mat2 || k == TypeKind::Mat3 || k == TypeKind::Mat4;
}

uint32_t TypePool::matrixDim(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::Mat2:
        return 2U;
    case TypeKind::Mat3:
        return 3U;
    case TypeKind::Mat4:
        return 4U;
    default:
        return 0U;
    }
}

bool TypePool::isValidSimdElem(TypeKind k)
{
    return simdElemSize(k) != 0;
}

bool TypePool::isValidSimdLanes(uint32_t lanes)
{
    return lanes == 2U || lanes == 4U || lanes == 8U || lanes == 16U || lanes == 32U;
}

bool TypePool::isValidSimd(TypeId elem, uint32_t lanes) const
{
    const uint64_t es = simdElemSize(kindOf(elem));
    if (es == 0 || !isValidSimdLanes(lanes)) {
        return false;
    }
    return (es * static_cast<uint64_t>(lanes)) <= 64ULL;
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

void TypePool::invalidatePropertyCache()
{
    ++m_mutationEpoch;
}

bool TypePool::cachedProp(TypeId id, uint32_t validBit, uint32_t valBit, bool (*compute)(const TypePool&, TypeId)) const
{
    if (id >= m_kinds.size()) {
        return compute(*this, id);
    }
    if (m_propCacheEpoch != m_mutationEpoch) {
        m_propCache.clear();
        m_propCacheEpoch = m_mutationEpoch;
    }
    if (m_propCache.size() < m_kinds.size()) {
        m_propCache.resize(m_kinds.size(), 0);
    }
    if ((m_propCache[id] & validBit) != 0) {
        return (m_propCache[id] & valBit) != 0;
    }
    const bool res = compute(*this, id);
    if (m_propCacheEpoch == m_mutationEpoch && id < m_propCache.size()) {
        m_propCache[id] |= validBit | (res ? valBit : 0U);
    }
    return res;
}

bool TypePool::isPlain(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::Error:
    case TypeKind::Unit:
    case TypeKind::Bool:
    case TypeKind::Never:
    case TypeKind::I8:
    case TypeKind::I16:
    case TypeKind::I32:
    case TypeKind::I64:
    case TypeKind::ISize:
    case TypeKind::I128:
    case TypeKind::U8:
    case TypeKind::U16:
    case TypeKind::U32:
    case TypeKind::U64:
    case TypeKind::USize:
    case TypeKind::U128:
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
    case TypeKind::BitUInt:
    case TypeKind::SimdVec:
    case TypeKind::Mat2:
    case TypeKind::Mat3:
    case TypeKind::Mat4:
    case TypeKind::CPtr:
    case TypeKind::CFn:
    case TypeKind::Id:
        return true;
    case TypeKind::ViewSlice:
        return !viewSliceInfo(id).isMut;
    case TypeKind::Table:
    case TypeKind::ErrorTrace:
    case TypeKind::CStr:
    case TypeKind::CapHandler:
    case TypeKind::FnType:
    case TypeKind::Atomic:
    case TypeKind::WeakLock:
    case TypeKind::ScopeHandle:
    case TypeKind::Task:
    case TypeKind::JoinHandle:
    case TypeKind::ArcBox:
    case TypeKind::WeakBox:
    case TypeKind::String:
    case TypeKind::BumpArena:
    case TypeKind::TempStr:
    case TypeKind::Vec:
    case TypeKind::TempVec:
    case TypeKind::Sampler2D:
    case TypeKind::Sampler2DArray:
    case TypeKind::StorageImage2D:
    case TypeKind::Texture2D:
    case TypeKind::Sampler:
    case TypeKind::Sampler3D:
    case TypeKind::SamplerCube:
    case TypeKind::Sampler2DShadow:
    case TypeKind::Uniform:
        return false;
    default:
        return cachedProp(id, kPlainValid, kPlainVal, [](const TypePool& pool, TypeId tid) {
            TypesSmallTypeSet visited;
            return isPlainImpl(pool, tid, visited);
        });
    }
}

bool TypePool::isView(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::Str:
    case TypeKind::ViewSlice:
    case TypeKind::ErrorTrace:
    case TypeKind::CStr:
    case TypeKind::CapHandler:
    case TypeKind::ScopeHandle:
    case TypeKind::Task:
    case TypeKind::TempStr:
    case TypeKind::TempVec:
    case TypeKind::Sampler2D:
    case TypeKind::Sampler2DArray:
    case TypeKind::StorageImage2D:
    case TypeKind::Texture2D:
    case TypeKind::Sampler:
    case TypeKind::Sampler3D:
    case TypeKind::SamplerCube:
    case TypeKind::Sampler2DShadow:
    case TypeKind::Uniform:
        return true;
    case TypeKind::FnType: {
        const ClosureKind ck = fnTypeInfo(id).kind;
        return ck == ClosureKind::Fn || ck == ClosureKind::FnMut || ck == ClosureKind::ParFn
            || ck == ClosureKind::ParFnOnce;
    }
    case TypeKind::ErrorUnion:
    case TypeKind::Distinct:
    case TypeKind::Struct:
    case TypeKind::Enum:
    case TypeKind::Tuple:
    case TypeKind::Option:
    case TypeKind::Array:
        return cachedProp(id, kViewValid, kViewVal, [](const TypePool& pool, TypeId tid) {
            TypesSmallTypeSet visited;
            return isViewImpl(pool, tid, visited);
        });
    default:
        return false;
    }
}

bool TypePool::isLinear(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::Distinct:
    case TypeKind::Struct:
    case TypeKind::Enum:
    case TypeKind::Tuple:
    case TypeKind::Option:
    case TypeKind::Array:
    case TypeKind::ErrorUnion:
        return cachedProp(id, kLinearValid, kLinearVal, [](const TypePool& pool, TypeId tid) {
            TypesSmallTypeSet visited;
            return isLinearImpl(pool, tid, visited);
        });
    default:
        return false;
    }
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
    TypesSmallTypeSet visited;
    return isBitValidImpl(*this, id, visited);
}

bool TypePool::isZeroValid(TypeId id) const
{
    TypesSmallTypeSet visited;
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
    return cachedProp(id, kFlatValid, kFlatVal, [](const TypePool& pool, TypeId tid) {
        TypesSmallTypeSet visited;
        return isFlatImpl(pool, tid, visited);
    });
}

bool TypePool::needsDrop(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::Table:
    case TypeKind::WeakLock:
    case TypeKind::JoinHandle:
    case TypeKind::ArcBox:
    case TypeKind::WeakBox:
    case TypeKind::String:
    case TypeKind::BumpArena:
    case TypeKind::Vec:
        return true;
    case TypeKind::FnType: {
        const ClosureKind ck = fnTypeInfo(id).kind;
        return ck == ClosureKind::OwnFn || ck == ClosureKind::OwnFnMut || ck == ClosureKind::OwnFnOnce;
    }
    case TypeKind::Distinct:
    case TypeKind::TableRow:
    case TypeKind::Struct:
    case TypeKind::Enum:
    case TypeKind::Tuple:
    case TypeKind::Array:
    case TypeKind::Option:
    case TypeKind::ErrorUnion:
        return cachedProp(id, kNeedsDropValid, kNeedsDropVal, [](const TypePool& pool, TypeId tid) {
            TypesSmallTypeSet visited;
            return needsDropImpl(pool, tid, visited);
        });
    default:
        return false;
    }
}

bool TypePool::isValidAtomicElem(TypeId id) const
{
    switch (kindOf(id)) {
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
        return true;
    default:
        return false;
    }
}

bool TypePool::isInteriorMut(TypeId id) const
{
    switch (kindOf(id)) {
    case TypeKind::Atomic:
    case TypeKind::WeakLock:
        return true;
    case TypeKind::Distinct:
    case TypeKind::Struct:
    case TypeKind::Enum:
    case TypeKind::Tuple:
    case TypeKind::Array:
    case TypeKind::Vec:
    case TypeKind::TempVec:
    case TypeKind::ViewSlice:
    case TypeKind::Option:
    case TypeKind::ErrorUnion:
    case TypeKind::Table:
    case TypeKind::TableRow:
        return cachedProp(id, kInteriorMutValid, kInteriorMutVal, [](const TypePool& pool, TypeId tid) {
            TypesSmallTypeSet visited;
            return isInteriorMutImpl(pool, tid, visited);
        });
    default:
        return false;
    }
}

bool TypePool::isSend(TypeId id) const
{
    return cachedProp(id, kSendValid, kSendVal, [](const TypePool& pool, TypeId tid) {
        TypesSmallTypeSet activeSend;
        TypesSmallTypeSet activeShare;
        return isSendImpl(pool, tid, activeSend, activeShare);
    });
}

bool TypePool::isShare(TypeId id) const
{
    return cachedProp(id, kShareValid, kShareVal, [](const TypePool& pool, TypeId tid) {
        TypesSmallTypeSet activeSend;
        TypesSmallTypeSet activeShare;
        return isShareImpl(pool, tid, activeSend, activeShare);
    });
}

struct TypePropEvaluator
{
    static bool containsShaderOnlyHandleImpl(const TypePool& pool, TypeId ty, TypesSmallTypeSet& visited)
    {
        if (ty == kErrorType || !visited.insert(ty)) {
            return false;
        }
        if (pool.m_propCacheEpoch == pool.m_mutationEpoch && ty < pool.m_propCache.size()) {
            const uint32_t bits = pool.m_propCache[ty];
            if ((bits & kShaderOnlyHandleValid) != 0U) {
                visited.pop();
                return (bits & kShaderOnlyHandleVal) != 0U;
            }
        }
        const ScopedVisit guard{visited};
        switch (pool.kindOf(ty)) {
        case TypeKind::Sampler2D:
        case TypeKind::Sampler2DArray:
        case TypeKind::StorageImage2D:
        case TypeKind::Texture2D:
        case TypeKind::Sampler:
        case TypeKind::Sampler3D:
        case TypeKind::SamplerCube:
        case TypeKind::Sampler2DShadow:
        case TypeKind::Uniform:
            return true;
        case TypeKind::Distinct:
            return containsShaderOnlyHandleImpl(pool, pool.distinctInfo(ty).underlying, visited);
        case TypeKind::Option:
            return containsShaderOnlyHandleImpl(pool, pool.optionInfo(ty).inner, visited);
        case TypeKind::Array:
            return containsShaderOnlyHandleImpl(pool, pool.arrayInfo(ty).elem, visited);
        case TypeKind::ViewSlice:
            return containsShaderOnlyHandleImpl(pool, pool.viewSliceInfo(ty).elem, visited);
        case TypeKind::Vec:
            return containsShaderOnlyHandleImpl(pool, pool.vecInfo(ty).elem, visited);
        case TypeKind::TempVec:
            return containsShaderOnlyHandleImpl(pool, pool.tempVecInfo(ty).elem, visited);
        case TypeKind::CPtr:
            return containsShaderOnlyHandleImpl(pool, pool.cPtrInfo(ty).pointee, visited);
        case TypeKind::CFn:
            return containsShaderOnlyHandleImpl(pool, pool.cFnInfo(ty).fnType, visited);
        case TypeKind::ArcBox:
            return containsShaderOnlyHandleImpl(pool, pool.arcBoxInfo(ty).inner, visited);
        case TypeKind::WeakBox:
            return containsShaderOnlyHandleImpl(pool, pool.weakBoxInfo(ty).inner, visited);
        case TypeKind::WeakLock:
            return containsShaderOnlyHandleImpl(pool, pool.weakLockInfo(ty).inner, visited);
        case TypeKind::Atomic:
            return containsShaderOnlyHandleImpl(pool, pool.atomicInfo(ty).elem, visited);
        case TypeKind::Task: {
            const auto& ti = pool.taskInfo(ty);
            return containsShaderOnlyHandleImpl(pool, ti.ret, visited)
                || containsShaderOnlyHandleImpl(pool, ti.err, visited);
        }
        case TypeKind::JoinHandle: {
            const auto& ji = pool.joinHandleInfo(ty);
            return containsShaderOnlyHandleImpl(pool, ji.ret, visited)
                || containsShaderOnlyHandleImpl(pool, ji.err, visited);
        }
        case TypeKind::FnType: {
            const auto& fi = pool.fnTypeInfo(ty);
            if (containsShaderOnlyHandleImpl(pool, fi.retType, visited)
                || containsShaderOnlyHandleImpl(pool, fi.errorType, visited)) {
                return true;
            }
            for (TypeId pt : fi.paramTypes) {
                if (containsShaderOnlyHandleImpl(pool, pt, visited)) {
                    return true;
                }
            }
            return false;
        }
        case TypeKind::Tuple:
            for (TypeId e : pool.tupleInfo(ty).elems) {
                if (containsShaderOnlyHandleImpl(pool, e, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::ErrorUnion:
            for (TypeId e : pool.errorUnionInfo(ty).variants) {
                if (containsShaderOnlyHandleImpl(pool, e, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Struct:
            for (const auto& f : pool.structInfo(ty).fields) {
                if (containsShaderOnlyHandleImpl(pool, f.type, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Enum:
            for (const auto& v : pool.enumInfo(ty).variants) {
                for (TypeId pt : v.payloads) {
                    if (containsShaderOnlyHandleImpl(pool, pt, visited)) {
                        return true;
                    }
                }
            }
            return false;
        default:
            return false;
        }
    }
};

bool TypePool::containsShaderOnlyHandle(TypeId id) const
{
    if (id == kErrorType) {
        return false;
    }
    switch (kindOf(id)) {
    case TypeKind::Sampler2D:
    case TypeKind::Sampler2DArray:
    case TypeKind::StorageImage2D:
    case TypeKind::Texture2D:
    case TypeKind::Sampler:
    case TypeKind::Sampler3D:
    case TypeKind::SamplerCube:
    case TypeKind::Sampler2DShadow:
    case TypeKind::Uniform:
        return true;
    case TypeKind::Distinct:
    case TypeKind::Option:
    case TypeKind::Array:
    case TypeKind::ViewSlice:
    case TypeKind::Vec:
    case TypeKind::TempVec:
    case TypeKind::CPtr:
    case TypeKind::CFn:
    case TypeKind::ArcBox:
    case TypeKind::WeakBox:
    case TypeKind::WeakLock:
    case TypeKind::Atomic:
    case TypeKind::Task:
    case TypeKind::JoinHandle:
    case TypeKind::FnType:
    case TypeKind::Tuple:
    case TypeKind::ErrorUnion:
    case TypeKind::Struct:
    case TypeKind::Enum:
        return cachedProp(id, kShaderOnlyHandleValid, kShaderOnlyHandleVal, [](const TypePool& pool, TypeId tid) {
            TypesSmallTypeSet visited;
            return TypePropEvaluator::containsShaderOnlyHandleImpl(pool, tid, visited);
        });
    default:
        return false;
    }
}

TypeLayout TypePool::layoutOf(TypeId id) const
{
    TypesSmallTypeSet visited;
    return layoutOfImpl(*this, id, visited);
}

StructLayout TypePool::structLayoutOf(TypeId id) const
{
    TypesSmallTypeSet visited;
    return structLayoutOfImpl(*this, id, visited);
}

bool TypePool::hasFixedAbiLayout(TypeId id) const
{
    TypesSmallTypeSet visited;
    auto check = [&](auto&& self, TypeId tid) -> bool {
        if (!visited.insert(tid)) {
            return false;
        }
        const ScopedVisit guard{visited};
        if (isEndianInt(tid)) {
            return true;
        }
        switch (kindOf(tid)) {
        case TypeKind::Option:
        case TypeKind::Table:
        case TypeKind::TableRow:
        case TypeKind::Task:
        case TypeKind::ScopeHandle:
        case TypeKind::CapHandler:
        case TypeKind::Error:
        case TypeKind::Never:
            return false;
        case TypeKind::Distinct:
            return self(self, distinctInfo(tid).underlying);
        case TypeKind::Atomic:
            return self(self, atomicInfo(tid).elem);
        case TypeKind::Array:
            return self(self, arrayInfo(tid).elem);
        case TypeKind::Tuple:
            for (TypeId e : tupleInfo(tid).elems) {
                if (!self(self, e)) {
                    return false;
                }
            }
            return true;
        case TypeKind::Struct:
            for (const auto& f : structInfo(tid).fields) {
                if (!self(self, f.type)) {
                    return false;
                }
            }
            return true;
        case TypeKind::Enum:
            for (const auto& v : enumInfo(tid).variants) {
                for (TypeId pt : v.payloads) {
                    if (!self(self, pt)) {
                        return false;
                    }
                }
            }
            return true;
        case TypeKind::ErrorUnion:
            for (TypeId vt : errorUnionInfo(tid).variants) {
                if (!self(self, vt)) {
                    return false;
                }
            }
            return true;
        default:
            return true;
        }
    };
    return check(check, id);
}

bool TypePool::supportsValueEq(TypeId id) const
{
    TypesSmallTypeSet visited;
    auto check = [&](auto&& self, TypeId tid) -> bool {
        if (tid == kErrorType) {
            return false;
        }
        if (!visited.insert(tid)) {
            return false;
        }
        const ScopedVisit guard{visited};
        if (isEndianInt(tid)) {
            return true;
        }
        switch (kindOf(tid)) {
        case TypeKind::Unit:
        case TypeKind::Never:
        case TypeKind::Bool:
        case TypeKind::I8:
        case TypeKind::I16:
        case TypeKind::I32:
        case TypeKind::I64:
        case TypeKind::I128:
        case TypeKind::U8:
        case TypeKind::U16:
        case TypeKind::U32:
        case TypeKind::U64:
        case TypeKind::U128:
        case TypeKind::ISize:
        case TypeKind::USize:
        case TypeKind::F32:
        case TypeKind::F64:
        case TypeKind::BitUInt:
        case TypeKind::SimdVec:
        case TypeKind::Mat2:
        case TypeKind::Mat3:
        case TypeKind::Mat4:
        case TypeKind::Id:
        case TypeKind::CPtr:
        case TypeKind::CFn:
            return true;
        case TypeKind::Distinct:
            return self(self, distinctInfo(tid).underlying);
        case TypeKind::Array:
            return self(self, arrayInfo(tid).elem);
        case TypeKind::Tuple:
            for (TypeId e : tupleInfo(tid).elems) {
                if (!self(self, e)) {
                    return false;
                }
            }
            return true;
        case TypeKind::Option:
            return self(self, optionInfo(tid).inner);
        case TypeKind::Enum:
            for (const auto& v : enumInfo(tid).variants) {
                for (TypeId pt : v.payloads) {
                    if (!self(self, pt)) {
                        return false;
                    }
                }
            }
            return true;
        case TypeKind::ErrorUnion:
            for (TypeId vt : errorUnionInfo(tid).variants) {
                if (!self(self, vt)) {
                    return false;
                }
            }
            return true;
        case TypeKind::TableRow: {
            const TypeId tbl = tableRowTarget(tid);
            if (kindOf(tbl) != TypeKind::Table) {
                return false;
            }
            for (const auto& col : tableInfo(tbl).cols) {
                if (!self(self, col.type)) {
                    return false;
                }
            }
            return true;
        }
        case TypeKind::Struct: {
            const auto& si = structInfo(tid);
            if (si.isUnion || si.isOpaque || si.isCppOpaque) {
                return false;
            }
            for (const auto& f : si.fields) {
                if (!self(self, f.type)) {
                    return false;
                }
            }
            return true;
        }
        default:
            return false;
        }
    };
    return check(check, id);
}

bool TypePool::supportsStructEq(TypeId id) const
{
    TypeId u = id;
    while (kindOf(u) == TypeKind::Distinct) {
        u = distinctInfo(u).underlying;
    }
    if (kindOf(u) != TypeKind::Struct) {
        return false;
    }
    const auto& si = structInfo(u);
    if (!si.isFlat || si.isUnion || si.isOpaque || si.isCppOpaque || si.isExternC) {
        return false;
    }
    return supportsValueEq(u);
}

uint64_t TypePool::packedBitWidthOf(TypeId id) const
{
    TypesSmallTypeSet visited;
    return packedBitWidthOfImpl(*this, id, visited);
}

bool TypePool::isGpuLegalType(TypeId id, StructLayoutKind layoutKind, std::string* reasonOut) const
{
    TypesSmallTypeSet active;
    auto check = [&](auto&& self, TypeId cur, bool insideArray) -> bool {
        if (cur == kErrorType) {
            return true;
        }
        if (!active.insert(cur)) {
            return false;
        }
        const ScopedVisit guard{active};
        switch (kindOf(cur)) {
        case TypeKind::I32:
        case TypeKind::U32:
        case TypeKind::F32:
        case TypeKind::F64:
        case TypeKind::Mat2:
        case TypeKind::Mat3:
        case TypeKind::Mat4:
            return true;
        case TypeKind::SimdVec: {
            const auto& sv = simdVecInfo(cur);
            const TypeKind ek = kindOf(sv.elem);
            const bool elemOk =
                (ek == TypeKind::I32 || ek == TypeKind::U32 || ek == TypeKind::F32 || ek == TypeKind::F64);
            const bool lanesOk = (sv.lanes == 2U || sv.lanes == 3U || sv.lanes == 4U);
            if (!elemOk || !lanesOk) {
                if (reasonOut) {
                    *reasonOut = "GPU layout requires 2-, 3- or 4-lane vectors of i32, u32, f32 or f64";
                }
                return false;
            }
            return true;
        }
        case TypeKind::Distinct:
            return self(self, distinctInfo(cur).underlying, insideArray);
        case TypeKind::Array: {
            const auto& ai = arrayInfo(cur);
            if (ai.length == 0) {
                if (reasonOut) {
                    *reasonOut = "GPU layout forbids zero-length arrays";
                }
                return false;
            }
            if (insideArray && layoutKind == StructLayoutKind::Std140) {
                auto isMat2Elem = [&](auto&& selfM, TypeId et) -> bool {
                    while (kindOf(et) == TypeKind::Distinct) {
                        et = distinctInfo(et).underlying;
                    }
                    if (kindOf(et) == TypeKind::Mat2) {
                        return true;
                    }
                    if (kindOf(et) == TypeKind::Array) {
                        return selfM(selfM, arrayInfo(et).elem);
                    }
                    return false;
                };
                const TypeLayout el = layoutOf(ai.elem);
                if (!el.valid || (el.size % 16ULL) != 0 || isMat2Elem(isMat2Elem, ai.elem)) {
                    if (reasonOut) {
                        *reasonOut = "nested arrays with sub-16-byte or mat2 stride are unsupported in @layout(std140)";
                    }
                    return false;
                }
            }
            if (insideArray && layoutKind == StructLayoutKind::Std430) {
                auto hasStridedElem = [&](auto&& selfS, TypeId et) -> bool {
                    while (kindOf(et) == TypeKind::Distinct) {
                        et = distinctInfo(et).underlying;
                    }
                    if (kindOf(et) == TypeKind::SimdVec && simdVecInfo(et).lanes == 3U) {
                        return true;
                    }
                    if (kindOf(et) == TypeKind::Array) {
                        return selfS(selfS, arrayInfo(et).elem);
                    }
                    return false;
                };
                if (hasStridedElem(hasStridedElem, ai.elem)) {
                    if (reasonOut) {
                        *reasonOut = "nested arrays of 3-lane vectors are unsupported in @layout(std430)";
                    }
                    return false;
                }
            }
            return self(self, ai.elem, true);
        }
        case TypeKind::Struct: {
            const auto& si = structInfo(cur);
            if (si.isLinear || si.isView || si.layoutKind == StructLayoutKind::Packed) {
                if (reasonOut) {
                    *reasonOut = "GPU layout forbids view, linear or @packed structs";
                }
                return false;
            }
            if (layoutKind == StructLayoutKind::Std140 && si.layoutKind != StructLayoutKind::Std140) {
                // Allow default/@flat nested structs only if they contain no arrays or nested structs whose std140
                // alignment/stride differs from C layout.
                for (const auto& f : si.fields) {
                    TypeId ft = f.type;
                    while (kindOf(ft) == TypeKind::Distinct) {
                        ft = distinctInfo(ft).underlying;
                    }
                    if (kindOf(ft) == TypeKind::Array || kindOf(ft) == TypeKind::Struct
                        || kindOf(ft) == TypeKind::Mat2) {
                        if (reasonOut) {
                            *reasonOut = "nested struct containing an array, mat2 or struct requires @layout(std140)";
                        }
                        return false;
                    }
                }
            }
            if (layoutKind == StructLayoutKind::Std430 && si.layoutKind == StructLayoutKind::Std140) {
                if (reasonOut) {
                    *reasonOut = "cannot nest @layout(std140) struct inside @layout(std430)";
                }
                return false;
            }
            for (const auto& f : si.fields) {
                if (!self(self, f.type, false)) {
                    return false;
                }
            }
            return true;
        }
        default:
            if (reasonOut) {
                *reasonOut = "type is not legal in GPU @layout(std140/std430) structs";
            }
            return false;
        }
    };
    return check(check, id, false);
}

bool TypePool::isKernelGpuLegalType(TypeId id, std::string* reasonOut, bool insideArray) const
{
    TypesSmallTypeSet active;
    auto hasStridedStd430Elem = [&](auto&& selfS, TypeId et) -> bool {
        while (kindOf(et) == TypeKind::Distinct) {
            et = distinctInfo(et).underlying;
        }
        if (kindOf(et) == TypeKind::SimdVec && simdVecInfo(et).lanes == 3U) {
            return true;
        }
        if (kindOf(et) == TypeKind::Array) {
            return selfS(selfS, arrayInfo(et).elem);
        }
        return false;
    };
    auto check = [&](auto&& self, TypeId cur, bool inArr) -> bool {
        if (cur == kErrorType) {
            return true;
        }
        if (!active.insert(cur)) {
            return false;
        }
        const ScopedVisit guard{active};
        switch (kindOf(cur)) {
        case TypeKind::I32:
        case TypeKind::U32:
        case TypeKind::F32:
        case TypeKind::Mat2:
        case TypeKind::Mat3:
        case TypeKind::Mat4:
            return true;
        case TypeKind::SimdVec: {
            const auto& sv = simdVecInfo(cur);
            const TypeKind ek = kindOf(sv.elem);
            const bool elemOk = (ek == TypeKind::I32 || ek == TypeKind::U32 || ek == TypeKind::F32);
            const bool lanesOk = (sv.lanes == 2U || sv.lanes == 3U || sv.lanes == 4U);
            if (!elemOk || !lanesOk) {
                if (reasonOut) {
                    *reasonOut = "GPU kernel types require 2-, 3- or 4-lane vectors of i32, u32 or f32";
                }
                return false;
            }
            return true;
        }
        case TypeKind::Distinct:
            return self(self, distinctInfo(cur).underlying, inArr);
        case TypeKind::Array: {
            const auto& ai = arrayInfo(cur);
            if (ai.length == 0) {
                if (reasonOut) {
                    *reasonOut = "GPU kernel types forbid zero-length arrays";
                }
                return false;
            }
            if (inArr && hasStridedStd430Elem(hasStridedStd430Elem, ai.elem)) {
                if (reasonOut) {
                    *reasonOut = "nested arrays of 3-lane vectors are unsupported in @layout(std430)";
                }
                return false;
            }
            return self(self, ai.elem, true);
        }
        case TypeKind::Struct: {
            const auto& si = structInfo(cur);
            if (!si.isFlat || si.layoutKind != StructLayoutKind::Std430 || si.isLinear || si.isView || si.isOpaque
                || si.isCppOpaque || si.isUnion || si.fields.empty()) {
                if (reasonOut) {
                    *reasonOut = "GPU kernel struct types require @flat and @layout(std430)";
                }
                return false;
            }
            if (!isZeroValid(cur)) {
                if (reasonOut) {
                    *reasonOut = "GPU kernel types require ZeroValid fields";
                }
                return false;
            }
            for (const auto& f : si.fields) {
                if (!self(self, f.type, false)) {
                    return false;
                }
            }
            return true;
        }
        case TypeKind::Bool:
            if (reasonOut) {
                *reasonOut = "GPU kernel types forbid bool";
            }
            return false;
        case TypeKind::USize:
        case TypeKind::ISize:
            if (reasonOut) {
                *reasonOut = "GPU kernel types forbid pointer-sized usize and isize";
            }
            return false;
        case TypeKind::Enum:
            if (reasonOut) {
                *reasonOut = "GPU kernel types forbid enum types";
            }
            return false;
        default:
            if (reasonOut) {
                *reasonOut = "type is not legal in GPU shader buffers or push constants";
            }
            return false;
        }
    };
    return check(check, id, insideArray);
}

bool TypePool::isShaderUboLegalType(TypeId id, std::string* reasonOut) const
{
    TypesSmallTypeSet active;
    auto check = [&](auto&& self, TypeId cur, bool insideArray) -> bool {
        if (cur == kErrorType) {
            return true;
        }
        if (!active.insert(cur)) {
            return false;
        }
        const ScopedVisit guard{active};
        switch (kindOf(cur)) {
        case TypeKind::I32:
        case TypeKind::U32:
        case TypeKind::F32:
        case TypeKind::Mat2:
        case TypeKind::Mat3:
        case TypeKind::Mat4:
            return true;
        case TypeKind::SimdVec: {
            const auto& sv = simdVecInfo(cur);
            const TypeKind ek = kindOf(sv.elem);
            const bool elemOk = (ek == TypeKind::I32 || ek == TypeKind::U32 || ek == TypeKind::F32);
            const bool lanesOk = (sv.lanes == 2U || sv.lanes == 3U || sv.lanes == 4U);
            if (!elemOk || !lanesOk) {
                if (reasonOut) {
                    *reasonOut = "UBO types require 2-, 3- or 4-lane vectors of i32, u32 or f32";
                }
                return false;
            }
            return true;
        }
        case TypeKind::Distinct:
            return self(self, distinctInfo(cur).underlying, insideArray);
        case TypeKind::Array: {
            const auto& ai = arrayInfo(cur);
            if (ai.length == 0) {
                if (reasonOut) {
                    *reasonOut = "UBO types forbid zero-length arrays";
                }
                return false;
            }
            if (insideArray) {
                auto isMat2Elem = [&](auto&& selfM, TypeId et) -> bool {
                    while (kindOf(et) == TypeKind::Distinct) {
                        et = distinctInfo(et).underlying;
                    }
                    if (kindOf(et) == TypeKind::Mat2) {
                        return true;
                    }
                    if (kindOf(et) == TypeKind::Array) {
                        return selfM(selfM, arrayInfo(et).elem);
                    }
                    return false;
                };
                const TypeLayout el = layoutOf(ai.elem);
                if (!el.valid || (el.size % 16ULL) != 0 || isMat2Elem(isMat2Elem, ai.elem)) {
                    if (reasonOut) {
                        *reasonOut = "nested arrays with sub-16-byte or mat2 stride are unsupported in @layout(std140)";
                    }
                    return false;
                }
            }
            return self(self, ai.elem, true);
        }
        case TypeKind::Struct: {
            const auto& si = structInfo(cur);
            if (!si.isFlat || si.layoutKind != StructLayoutKind::Std140 || si.isLinear || si.isView || si.isOpaque
                || si.isCppOpaque || si.isUnion || si.fields.empty()) {
                if (reasonOut) {
                    *reasonOut = "UBO struct types require @flat and @layout(std140)";
                }
                return false;
            }
            if (!isZeroValid(cur)) {
                if (reasonOut) {
                    *reasonOut = "UBO types require ZeroValid fields";
                }
                return false;
            }
            for (const auto& f : si.fields) {
                if (!self(self, f.type, false)) {
                    return false;
                }
            }
            return true;
        }
        default:
            if (reasonOut) {
                *reasonOut = "type is not legal in a GPU Uniform buffer";
            }
            return false;
        }
    };
    return check(check, id, false);
}

bool TypePool::isShaderStageIoType(TypeId id) const
{
    while (kindOf(id) == TypeKind::Distinct) {
        id = distinctInfo(id).underlying;
    }
    switch (kindOf(id)) {
    case TypeKind::I32:
    case TypeKind::U32:
    case TypeKind::F32:
        return true;
    case TypeKind::SimdVec: {
        const auto& sv = simdVecInfo(id);
        const TypeKind ek = kindOf(sv.elem);
        return (ek == TypeKind::I32 || ek == TypeKind::U32 || ek == TypeKind::F32)
            && (sv.lanes == 2U || sv.lanes == 3U || sv.lanes == 4U);
    }
    default:
        return false;
    }
}

bool TypePool::isShaderIntegerIoType(TypeId id) const
{
    while (kindOf(id) == TypeKind::Distinct) {
        id = distinctInfo(id).underlying;
    }
    switch (kindOf(id)) {
    case TypeKind::I32:
    case TypeKind::U32:
        return true;
    case TypeKind::SimdVec: {
        const TypeKind ek = kindOf(simdVecInfo(id).elem);
        return ek == TypeKind::I32 || ek == TypeKind::U32;
    }
    default:
        return false;
    }
}

uint64_t TypePool::abiHashOf(TypeId id, const StringPool& strings) const
{
    uint64_t h = 14695981039346656037ULL;
    auto mixByte = [&](uint8_t b) {
        h ^= static_cast<uint64_t>(b);
        h *= 1099511628211ULL;
    };
    auto mixU64 = [&](uint64_t v) {
        for (unsigned i = 0; i < 8; ++i) {
            mixByte(static_cast<uint8_t>((v >> (i * 8U)) & 0xFFU));
        }
    };
    auto mixStr = [&](std::string_view sv) {
        mixU64(static_cast<uint64_t>(sv.size()));
        for (char ch : sv) {
            mixByte(static_cast<uint8_t>(ch));
        }
    };
    TypesSmallTypeSet active;
    auto hashTypeTag = [&](auto&& self, TypeId tid) -> void {
        if (!active.insert(tid)) {
            mixStr("<cycle>");
            return;
        }
        const ScopedVisit guard{active};
        const TypeKind k = kindOf(tid);
        mixByte(static_cast<uint8_t>(k));
        switch (k) {
        case TypeKind::BitUInt:
            mixByte(bitUIntInfo(tid).bits);
            break;
        case TypeKind::SimdVec: {
            const auto& sv = simdVecInfo(tid);
            mixU64(sv.lanes);
            self(self, sv.elem);
            break;
        }
        case TypeKind::Array: {
            const auto& ai = arrayInfo(tid);
            mixU64(ai.length);
            self(self, ai.elem);
            break;
        }
        case TypeKind::Tuple: {
            const auto& ti = tupleInfo(tid);
            mixU64(ti.elems.size());
            for (TypeId e : ti.elems) {
                self(self, e);
            }
            break;
        }
        case TypeKind::Option:
            self(self, optionInfo(tid).inner);
            break;
        case TypeKind::Distinct:
            mixStr(strings.view(distinctInfo(tid).name));
            self(self, distinctInfo(tid).underlying);
            break;
        case TypeKind::Struct: {
            const auto& si = structInfo(tid);
            const StructLayout sl = structLayoutOf(tid);
            mixByte(static_cast<uint8_t>(si.layoutKind));
            mixByte(si.isFlat ? 1U : 0U);
            mixByte(si.isZeroPad ? 1U : 0U);
            mixU64(sl.size);
            mixU64(sl.align);
            mixU64(si.fields.size());
            for (size_t i = 0; i < si.fields.size(); ++i) {
                mixStr(strings.view(si.fields[i].name));
                if (i < sl.fields.size()) {
                    mixU64(sl.fields[i].byteOffset);
                    mixU64(sl.fields[i].byteSize);
                    if (si.layoutKind == StructLayoutKind::Packed) {
                        mixU64(sl.fields[i].bitOffset);
                        mixU64(sl.fields[i].bitWidth);
                    }
                }
                self(self, si.fields[i].type);
            }
            break;
        }
        case TypeKind::Enum: {
            const auto& ei = enumInfo(tid);
            mixStr(strings.view(ei.name));
            mixU64(ei.variants.size());
            for (const auto& v : ei.variants) {
                mixStr(strings.view(v.name));
                mixU64(v.payloads.size());
                for (TypeId pt : v.payloads) {
                    self(self, pt);
                }
            }
            break;
        }
        case TypeKind::ViewSlice: {
            const auto& vs = viewSliceInfo(tid);
            mixByte(vs.isMut ? 1U : 0U);
            self(self, vs.elem);
            break;
        }
        case TypeKind::FnType: {
            const auto& f = fnTypeInfo(tid);
            mixByte(static_cast<uint8_t>(f.kind));
            mixU64(f.paramTypes.size());
            for (size_t i = 0; i < f.paramTypes.size(); ++i) {
                const uint8_t mode = (i < f.paramModes.size()) ? static_cast<uint8_t>(f.paramModes[i]) : 0U;
                mixByte(mode);
                self(self, f.paramTypes[i]);
            }
            self(self, f.retType);
            self(self, f.errorType);
            break;
        }
        case TypeKind::Atomic:
            self(self, atomicInfo(tid).elem);
            break;
        case TypeKind::WeakLock:
            self(self, weakLockInfo(tid).inner);
            break;
        case TypeKind::Task:
            self(self, taskInfo(tid).ret);
            self(self, taskInfo(tid).err);
            break;
        case TypeKind::JoinHandle:
            self(self, joinHandleInfo(tid).ret);
            self(self, joinHandleInfo(tid).err);
            break;
        case TypeKind::ArcBox:
            self(self, arcBoxInfo(tid).inner);
            break;
        case TypeKind::WeakBox:
            self(self, weakBoxInfo(tid).inner);
            break;
        case TypeKind::CPtr: {
            const auto& cp = cPtrInfo(tid);
            mixByte(cp.isMut ? 1U : 0U);
            self(self, cp.pointee);
            break;
        }
        case TypeKind::CFn:
            self(self, cFnInfo(tid).fnType);
            break;
        case TypeKind::Vec:
            self(self, vecInfo(tid).elem);
            break;
        case TypeKind::TempVec:
            self(self, tempVecInfo(tid).elem);
            break;
        case TypeKind::Id:
            mixStr(strings.view(tableInfo(idInfo(tid).tableType).name));
            break;
        case TypeKind::Uniform:
            self(self, uniformInfo(tid).inner);
            break;
        default:
            break;
        }
    };
    hashTypeTag(hashTypeTag, id);
    return h;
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
    if (boundName == "Send") {
        return isSend(id);
    }
    if (boundName == "Share") {
        return isShare(id);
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

TypeId TypePool::internBitUInt(uint8_t bits)
{
    if (bits == 8) {
        return kU8Type;
    }
    if (bits == 16) {
        return kU16Type;
    }
    if (bits == 32) {
        return kU32Type;
    }
    if (bits == 64) {
        return kU64Type;
    }
    if (bits == 0 || bits > 63) {
        return kErrorType;
    }
    for (TypeId tid : m_bitUIntTypes) {
        if (m_bitUInts[m_payload[tid]].bits == bits) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_bitUInts.size());
    m_bitUInts.push_back(BitUIntInfo{bits});
    const TypeId id = pushType(TypeKind::BitUInt, idx);
    m_bitUIntTypes.push_back(id);
    return id;
}

TypeId TypePool::internSimdVec(TypeId elem, uint32_t lanes)
{
    for (TypeId tid : m_simdVecTypes) {
        const auto& sv = m_simdVecs[m_payload[tid]];
        if (sv.elem == elem && sv.lanes == lanes) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_simdVecs.size());
    m_simdVecs.push_back(SimdVecInfo{elem, lanes});
    const TypeId id = pushType(TypeKind::SimdVec, idx);
    m_simdVecTypes.push_back(id);
    return id;
}

TypeId TypePool::internAtomic(TypeId elem)
{
    for (TypeId tid : m_atomicTypes) {
        if (m_atomics[m_payload[tid]].elem == elem) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_atomics.size());
    m_atomics.push_back(AtomicInfo{elem});
    const TypeId id = pushType(TypeKind::Atomic, idx);
    m_atomicTypes.push_back(id);
    return id;
}

TypeId TypePool::internWeakLock(TypeId inner)
{
    for (TypeId tid : m_weakLockTypes) {
        if (m_weakLocks[m_payload[tid]].inner == inner) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_weakLocks.size());
    m_weakLocks.push_back(WeakLockInfo{inner});
    const TypeId id = pushType(TypeKind::WeakLock, idx);
    m_weakLockTypes.push_back(id);
    return id;
}

TypeId TypePool::internTask(TypeId ret, TypeId err)
{
    for (TypeId tid : m_taskTypes) {
        const auto& ti = m_tasks[m_payload[tid]];
        if (ti.ret == ret && ti.err == err) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_tasks.size());
    m_tasks.push_back(TaskInfo{ret, err});
    const TypeId id = pushType(TypeKind::Task, idx);
    m_taskTypes.push_back(id);
    return id;
}

TypeId TypePool::internJoinHandle(TypeId ret, TypeId err)
{
    for (TypeId tid : m_joinHandleTypes) {
        const auto& jh = m_joinHandles[m_payload[tid]];
        if (jh.ret == ret && jh.err == err) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_joinHandles.size());
    m_joinHandles.push_back(JoinHandleInfo{ret, err});
    const TypeId id = pushType(TypeKind::JoinHandle, idx);
    m_joinHandleTypes.push_back(id);
    return id;
}

TypeId TypePool::internArcBox(TypeId inner)
{
    for (TypeId tid : m_arcBoxTypes) {
        if (m_arcBoxes[m_payload[tid]].inner == inner) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_arcBoxes.size());
    m_arcBoxes.push_back(ArcBoxInfo{inner});
    const TypeId id = pushType(TypeKind::ArcBox, idx);
    m_arcBoxTypes.push_back(id);
    return id;
}

TypeId TypePool::internWeakBox(TypeId inner)
{
    for (TypeId tid : m_weakBoxTypes) {
        if (m_weakBoxes[m_payload[tid]].inner == inner) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_weakBoxes.size());
    m_weakBoxes.push_back(WeakBoxInfo{inner});
    const TypeId id = pushType(TypeKind::WeakBox, idx);
    m_weakBoxTypes.push_back(id);
    return id;
}

TypeId TypePool::internCPtr(TypeId pointee, bool isMut)
{
    for (TypeId tid : m_cPtrTypes) {
        const auto& cp = m_cPtrs[m_payload[tid]];
        if (cp.pointee == pointee && cp.isMut == isMut) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_cPtrs.size());
    m_cPtrs.push_back(CPtrInfo{pointee, isMut});
    const TypeId id = pushType(TypeKind::CPtr, idx);
    m_cPtrTypes.push_back(id);
    return id;
}

TypeId TypePool::internCFn(TypeId fnType)
{
    for (TypeId tid : m_cFnTypes) {
        if (m_cFns[m_payload[tid]].fnType == fnType) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_cFns.size());
    m_cFns.push_back(CFnInfo{fnType});
    const TypeId id = pushType(TypeKind::CFn, idx);
    m_cFnTypes.push_back(id);
    return id;
}

TypeId TypePool::internVec(TypeId elem)
{
    for (TypeId tid : m_vecTypes) {
        if (m_vecs[m_payload[tid]].elem == elem) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_vecs.size());
    m_vecs.push_back(VecInfo{elem});
    const TypeId id = pushType(TypeKind::Vec, idx);
    m_vecTypes.push_back(id);
    return id;
}

TypeId TypePool::internTempVec(TypeId elem)
{
    for (TypeId tid : m_tempVecTypes) {
        if (m_tempVecs[m_payload[tid]].elem == elem) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_tempVecs.size());
    m_tempVecs.push_back(TempVecInfo{elem});
    const TypeId id = pushType(TypeKind::TempVec, idx);
    m_tempVecTypes.push_back(id);
    return id;
}

TypeId TypePool::internId(TypeId tableType)
{
    for (TypeId tid : m_idTypes) {
        if (m_ids[m_payload[tid]].tableType == tableType) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_ids.size());
    m_ids.push_back(IdInfo{tableType});
    const TypeId id = pushType(TypeKind::Id, idx);
    m_idTypes.push_back(id);
    return id;
}

TypeId TypePool::internUniform(TypeId inner)
{
    for (TypeId tid : m_uniformTypes) {
        if (m_uniforms[m_payload[tid]].inner == inner) {
            return tid;
        }
    }
    const auto idx = static_cast<uint32_t>(m_uniforms.size());
    m_uniforms.push_back(UniformInfo{inner});
    const TypeId id = pushType(TypeKind::Uniform, idx);
    m_uniformTypes.push_back(id);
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

const BitUIntInfo& TypePool::bitUIntInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::BitUInt);
    return m_bitUInts[m_payload[id]];
}

const SimdVecInfo& TypePool::simdVecInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::SimdVec);
    return m_simdVecs[m_payload[id]];
}

const AtomicInfo& TypePool::atomicInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Atomic);
    return m_atomics[m_payload[id]];
}

const WeakLockInfo& TypePool::weakLockInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::WeakLock);
    return m_weakLocks[m_payload[id]];
}

const TaskInfo& TypePool::taskInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Task);
    return m_tasks[m_payload[id]];
}

const JoinHandleInfo& TypePool::joinHandleInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::JoinHandle);
    return m_joinHandles[m_payload[id]];
}

const ArcBoxInfo& TypePool::arcBoxInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::ArcBox);
    return m_arcBoxes[m_payload[id]];
}

const WeakBoxInfo& TypePool::weakBoxInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::WeakBox);
    return m_weakBoxes[m_payload[id]];
}

const CPtrInfo& TypePool::cPtrInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::CPtr);
    return m_cPtrs[m_payload[id]];
}

const CFnInfo& TypePool::cFnInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::CFn);
    return m_cFns[m_payload[id]];
}

const VecInfo& TypePool::vecInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Vec);
    return m_vecs[m_payload[id]];
}

const TempVecInfo& TypePool::tempVecInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::TempVec);
    return m_tempVecs[m_payload[id]];
}

const IdInfo& TypePool::idInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Id);
    return m_ids[m_payload[id]];
}

const UniformInfo& TypePool::uniformInfo(TypeId id) const
{
    assert(kindOf(id) == TypeKind::Uniform);
    return m_uniforms[m_payload[id]];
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
    case TypeKind::I128:
        return "i128";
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
    case TypeKind::U128:
        return "u128";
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
                } else if (f.paramModes[i] == ParamMode::InBorrow) {
                    out += "in ";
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
    case TypeKind::BitUInt:
        return "u" + std::to_string(bitUIntInfo(id).bits);
    case TypeKind::SimdVec: {
        const auto& sv = simdVecInfo(id);
        return "vec[" + format(sv.elem, strings) + ", " + std::to_string(sv.lanes) + "]";
    }
    case TypeKind::Atomic:
        return "Atomic[" + format(atomicInfo(id).elem, strings) + "]";
    case TypeKind::WeakLock:
        return "WeakLock[" + format(weakLockInfo(id).inner, strings) + "]";
    case TypeKind::ScopeHandle:
        return "ScopeHandle";
    case TypeKind::Task: {
        const auto& ti = taskInfo(id);
        std::string out = "Task[" + format(ti.ret, strings) + "]";
        if (ti.err != kErrorType) {
            out += " fails " + format(ti.err, strings);
        }
        return out;
    }
    case TypeKind::JoinHandle: {
        const auto& jh = joinHandleInfo(id);
        std::string out = "JoinHandle[" + format(jh.ret, strings) + "]";
        if (jh.err != kErrorType) {
            out += " fails " + format(jh.err, strings);
        }
        return out;
    }
    case TypeKind::ArcBox:
        return "ArcBox[" + format(arcBoxInfo(id).inner, strings) + "]";
    case TypeKind::WeakBox:
        return "WeakBox[" + format(weakBoxInfo(id).inner, strings) + "]";
    case TypeKind::CPtr: {
        const auto& cp = cPtrInfo(id);
        const std::string inner = (cp.pointee == kUnitType) ? "()" : format(cp.pointee, strings);
        return std::string(cp.isMut ? "CPtr[mut " : "CPtr[") + inner + "]";
    }
    case TypeKind::CFn:
        return "CFn[" + format(cFnInfo(id).fnType, strings) + "]";
    case TypeKind::String:
        return "String";
    case TypeKind::BumpArena:
        return "BumpArena";
    case TypeKind::TempStr:
        return "TempStr";
    case TypeKind::Vec:
        return "Vec[" + format(vecInfo(id).elem, strings) + "]";
    case TypeKind::TempVec:
        return "TempVec[" + format(tempVecInfo(id).elem, strings) + "]";
    case TypeKind::Id:
        return "Id[" + format(idInfo(id).tableType, strings) + "]";
    case TypeKind::Sampler2D:
        return "Sampler2D";
    case TypeKind::Sampler2DArray:
        return "Sampler2DArray";
    case TypeKind::StorageImage2D:
        return "StorageImage2D";
    case TypeKind::Texture2D:
        return "Texture2D";
    case TypeKind::Sampler:
        return "Sampler";
    case TypeKind::Sampler3D:
        return "Sampler3D";
    case TypeKind::SamplerCube:
        return "SamplerCube";
    case TypeKind::Sampler2DShadow:
        return "Sampler2DShadow";
    case TypeKind::Mat2:
        return "mat2";
    case TypeKind::Mat3:
        return "mat3";
    case TypeKind::Mat4:
        return "mat4";
    case TypeKind::Uniform:
        return "Uniform[" + format(uniformInfo(id).inner, strings) + "]";
    }
    return "<unknown>";
}

} // namespace Stria
