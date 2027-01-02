// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Lexer.h"
#include "Sema.h"
#include "Types.h"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string_view>
#include <utility>
#include <vector>

namespace Stria {

struct IntRange
{
    bool valid = false;
    bool isSigned = false;
    uint32_t bits = 0;
    bool nonZero = false;
    bool notNegOne = false;
    int64_t loS = 0;
    int64_t hiS = 0;
    uint64_t loU = 0;
    uint64_t hiU = 0;
};

struct RangeRelFact
{
    static constexpr uint8_t kWindow = 0;
    static constexpr uint8_t kGeLocal = 2;
    static constexpr uint8_t kLtLocal = 3;
    static constexpr uint8_t kLeLocal = 4;
    static constexpr uint8_t kEqLocal = 5;
    static constexpr uint8_t kNeLocal = 6;

    uint32_t lhsLid = 0;
    uint32_t rhsLid = 0;
    uint64_t aux = 0;
    uint8_t kind = 0;
};

struct RangeBoundFact
{
    uint32_t lid = 0;
    bool isSigned = false;
    bool nonZero = false;
    bool notNegOne = false;
    int64_t loS = 0;
    int64_t hiS = 0;
    uint64_t loU = 0;
    uint64_t hiU = 0;
};

struct RangeState
{
    std::vector<RangeRelFact> rels;
    std::vector<uint32_t> lenAliasVar;
    std::vector<uint32_t> lenAliasSlice;
    std::vector<uint32_t> minLenSlice;
    std::vector<uint64_t> minLenVal;
    std::vector<RangeBoundFact> bounds;
    bool portablePtrWidth = true;

    void clear()
    {
        rels.clear();
        lenAliasVar.clear();
        lenAliasSlice.clear();
        minLenSlice.clear();
        minLenVal.clear();
        bounds.clear();
    }

    RangeState cloneCompact() const
    {
        RangeState out;
        out.portablePtrWidth = portablePtrWidth;
        out.rels.reserve(rels.size());
        for (const auto& f : rels) {
            if (f.lhsLid != 0 || f.rhsLid != 0) {
                out.rels.push_back(f);
            }
        }
        for (size_t i = 0; i < lenAliasVar.size(); ++i) {
            if (lenAliasVar[i] != 0) {
                out.lenAliasVar.push_back(lenAliasVar[i]);
                out.lenAliasSlice.push_back(lenAliasSlice[i]);
            }
        }
        for (size_t i = 0; i < minLenSlice.size(); ++i) {
            if (minLenSlice[i] != 0) {
                out.minLenSlice.push_back(minLenSlice[i]);
                out.minLenVal.push_back(minLenVal[i]);
            }
        }
        out.bounds.reserve(bounds.size());
        for (const auto& b : bounds) {
            if (b.lid != 0) {
                out.bounds.push_back(b);
            }
        }
        return out;
    }

    void invalidateLocal(uint32_t lid)
    {
        if (lid == 0) {
            return;
        }
        for (auto& f : rels) {
            if (f.lhsLid == lid || f.rhsLid == lid) {
                f.lhsLid = 0;
                f.rhsLid = 0;
            }
        }
        for (size_t i = 0; i < lenAliasVar.size(); ++i) {
            if (lenAliasVar[i] == lid || lenAliasSlice[i] == lid) {
                lenAliasVar[i] = 0;
                lenAliasSlice[i] = 0;
            }
        }
        for (size_t i = 0; i < minLenSlice.size(); ++i) {
            if (minLenSlice[i] == lid) {
                minLenSlice[i] = 0;
                minLenVal[i] = 0;
            }
        }
        for (auto& b : bounds) {
            if (b.lid == lid) {
                b.lid = 0;
            }
        }
    }

    void recordLenAlias(uint32_t varLid, uint32_t sliceLid)
    {
        if (varLid == 0 || sliceLid == 0) {
            return;
        }
        lenAliasVar.push_back(varLid);
        lenAliasSlice.push_back(sliceLid);
    }

    uint32_t resolveLenAlias(uint32_t varLid) const
    {
        if (varLid == 0) {
            return 0;
        }
        for (size_t i = lenAliasVar.size(); i > 0; --i) {
            if (lenAliasVar[i - 1] == varLid) {
                return lenAliasSlice[i - 1];
            }
        }
        return 0;
    }

    void recordMinLen(uint32_t sliceLid, uint64_t k)
    {
        if (sliceLid == 0 || k == 0) {
            return;
        }
        minLenSlice.push_back(sliceLid);
        minLenVal.push_back(k);
    }

    bool hasMinLen(uint32_t sliceLid, uint64_t needK) const
    {
        if (sliceLid == 0) {
            return false;
        }
        for (size_t i = 0; i < minLenSlice.size(); ++i) {
            if (minLenSlice[i] == sliceLid && minLenVal[i] >= needK) {
                return true;
            }
        }
        return false;
    }

    uint64_t maxMinLen(uint32_t sliceLid) const
    {
        if (sliceLid == 0) {
            return 0;
        }
        uint64_t best = 0;
        for (size_t i = 0; i < minLenSlice.size(); ++i) {
            if (minLenSlice[i] == sliceLid && minLenVal[i] > best) {
                best = minLenVal[i];
            }
        }
        return best;
    }

    void recordWindow(uint32_t idxLid, uint32_t sliceLid, uint64_t k)
    {
        if (idxLid == 0 || sliceLid == 0 || k == 0) {
            return;
        }
        rels.push_back(RangeRelFact{idxLid, sliceLid, k, RangeRelFact::kWindow});
    }

    void recordGeLocal(uint32_t lhsLid, uint32_t rhsLid)
    {
        if (lhsLid == 0 || rhsLid == 0) {
            return;
        }
        rels.push_back(RangeRelFact{lhsLid, rhsLid, 0, RangeRelFact::kGeLocal});
    }

    void recordLtLocal(uint32_t lhsLid, uint32_t rhsLid, bool isSigned)
    {
        if (lhsLid == 0 || rhsLid == 0 || lhsLid == rhsLid) {
            return;
        }
        rels.push_back(RangeRelFact{lhsLid, rhsLid, isSigned ? 1ULL : 0ULL, RangeRelFact::kLtLocal});
    }

    void recordLeLocal(uint32_t lhsLid, uint32_t rhsLid, bool isSigned)
    {
        if (lhsLid == 0 || rhsLid == 0 || lhsLid == rhsLid) {
            return;
        }
        rels.push_back(RangeRelFact{lhsLid, rhsLid, isSigned ? 1ULL : 0ULL, RangeRelFact::kLeLocal});
    }

    void recordEqLocal(uint32_t lhsLid, uint32_t rhsLid)
    {
        if (lhsLid == 0 || rhsLid == 0 || lhsLid == rhsLid) {
            return;
        }
        rels.push_back(RangeRelFact{lhsLid, rhsLid, 0, RangeRelFact::kEqLocal});
    }

    void recordNeLocal(uint32_t lhsLid, uint32_t rhsLid)
    {
        if (lhsLid == 0 || rhsLid == 0 || lhsLid == rhsLid) {
            return;
        }
        rels.push_back(RangeRelFact{lhsLid, rhsLid, 0, RangeRelFact::kNeLocal});
    }

    bool hasAnyUpperLtRel(uint32_t lid, bool isSigned) const
    {
        if (lid == 0) {
            return false;
        }
        const uint64_t wantAux = isSigned ? 1ULL : 0ULL;
        for (const auto& f : rels) {
            if (f.kind == RangeRelFact::kLtLocal && f.lhsLid == lid && f.rhsLid != 0 && f.aux == wantAux) {
                return true;
            }
            if (!isSigned && f.kind == RangeRelFact::kWindow && f.lhsLid == lid && f.rhsLid != 0 && f.aux >= 1ULL) {
                return true;
            }
        }
        return false;
    }

    bool hasAnyLowerGtRel(uint32_t lid, bool isSigned) const
    {
        if (lid == 0) {
            return false;
        }
        const uint64_t wantAux = isSigned ? 1ULL : 0ULL;
        for (const auto& f : rels) {
            if (f.kind == RangeRelFact::kLtLocal && f.rhsLid == lid && f.lhsLid != 0 && f.aux == wantAux) {
                return true;
            }
        }
        return false;
    }

    void recordRangeS(uint32_t lid, int64_t lo, int64_t hi, bool nonZero, bool notNegOne)
    {
        if (lid == 0 || lo > hi) {
            return;
        }
        bounds.push_back(
            RangeBoundFact{lid, true, nonZero || lo > 0 || hi < 0, notNegOne || lo > -1 || hi < -1, lo, hi, 0, 0});
    }

    void recordRangeU(uint32_t lid, uint64_t lo, uint64_t hi, bool nonZero)
    {
        if (lid == 0 || lo > hi) {
            return;
        }
        bounds.push_back(RangeBoundFact{lid, false, nonZero || lo > 0, true, 0, 0, lo, hi});
    }

    void recordIntRange(uint32_t lid, const IntRange& r)
    {
        if (!r.valid || lid == 0) {
            return;
        }
        if (r.isSigned) {
            recordRangeS(lid, r.loS, r.hiS, r.nonZero, r.notNegOne);
        } else {
            recordRangeU(lid, r.loU, r.hiU, r.nonZero);
        }
    }

    bool isWindowProven(uint32_t sliceLid, uint32_t idxLid, uint64_t offset, uint64_t width) const
    {
        if (sliceLid == 0 || idxLid == 0 || width == 0) {
            return false;
        }
        if (offset > std::numeric_limits<uint64_t>::max() - width) {
            return false;
        }
        const uint64_t need = offset + width;
        for (const auto& f : rels) {
            if (f.kind == RangeRelFact::kWindow && f.rhsLid == sliceLid && f.lhsLid == idxLid && f.aux >= need) {
                return true;
            }
        }
        return false;
    }

    bool isGeLocal(uint32_t lhsLid, uint32_t rhsLid) const
    {
        if (lhsLid == 0 || rhsLid == 0) {
            return false;
        }
        if (lhsLid == rhsLid) {
            return true;
        }
        for (const auto& f : rels) {
            if (f.kind == RangeRelFact::kGeLocal && f.lhsLid == lhsLid && f.rhsLid == rhsLid) {
                return true;
            }
            if ((f.kind == RangeRelFact::kLeLocal || f.kind == RangeRelFact::kLtLocal) && f.aux == 0
                && f.lhsLid == rhsLid && f.rhsLid == lhsLid) {
                return true;
            }
            if (f.kind == RangeRelFact::kEqLocal
                && ((f.lhsLid == lhsLid && f.rhsLid == rhsLid) || (f.lhsLid == rhsLid && f.rhsLid == lhsLid))) {
                return true;
            }
        }
        return false;
    }

    bool isLtLocal(uint32_t lhsLid, uint32_t rhsLid, bool isSigned) const
    {
        if (lhsLid == 0 || rhsLid == 0 || lhsLid == rhsLid) {
            return false;
        }
        const uint64_t wantS = isSigned ? 1ULL : 0ULL;
        for (const auto& f : rels) {
            if (f.kind == RangeRelFact::kLtLocal && f.aux == wantS && f.lhsLid == lhsLid && f.rhsLid == rhsLid) {
                return true;
            }
        }
        return false;
    }

    bool isLeLocal(uint32_t lhsLid, uint32_t rhsLid, bool isSigned) const
    {
        if (lhsLid == 0 || rhsLid == 0) {
            return false;
        }
        if (lhsLid == rhsLid) {
            return true;
        }
        const uint64_t wantS = isSigned ? 1ULL : 0ULL;
        for (const auto& f : rels) {
            if ((f.kind == RangeRelFact::kLeLocal || f.kind == RangeRelFact::kLtLocal) && f.aux == wantS
                && f.lhsLid == lhsLid && f.rhsLid == rhsLid) {
                return true;
            }
            if (f.kind == RangeRelFact::kEqLocal
                && ((f.lhsLid == lhsLid && f.rhsLid == rhsLid) || (f.lhsLid == rhsLid && f.rhsLid == lhsLid))) {
                return true;
            }
            if (!isSigned && f.kind == RangeRelFact::kGeLocal && f.lhsLid == rhsLid && f.rhsLid == lhsLid) {
                return true;
            }
        }
        return false;
    }

    bool isEqLocal(uint32_t lhsLid, uint32_t rhsLid) const
    {
        if (lhsLid == 0 || rhsLid == 0) {
            return false;
        }
        if (lhsLid == rhsLid) {
            return true;
        }
        for (const auto& f : rels) {
            if (f.kind == RangeRelFact::kEqLocal
                && ((f.lhsLid == lhsLid && f.rhsLid == rhsLid) || (f.lhsLid == rhsLid && f.rhsLid == lhsLid))) {
                return true;
            }
        }
        return false;
    }

    bool isNeLocal(uint32_t lhsLid, uint32_t rhsLid) const
    {
        if (lhsLid == 0 || rhsLid == 0 || lhsLid == rhsLid) {
            return false;
        }
        for (const auto& f : rels) {
            if ((f.kind == RangeRelFact::kNeLocal || f.kind == RangeRelFact::kLtLocal)
                && ((f.lhsLid == lhsLid && f.rhsLid == rhsLid) || (f.lhsLid == rhsLid && f.rhsLid == lhsLid))) {
                return true;
            }
        }
        return false;
    }
};

namespace RangeDetail {

inline constexpr int64_t kI64Min = std::numeric_limits<int64_t>::min();
inline constexpr int64_t kI64Max = std::numeric_limits<int64_t>::max();
inline constexpr uint64_t kU64Max = std::numeric_limits<uint64_t>::max();

inline int64_t typeMinI64(uint32_t bits)
{
    if (bits == 8U) {
        return -128LL;
    }
    if (bits == 16U) {
        return -32768LL;
    }
    if (bits == 32U) {
        return -2147483648LL;
    }
    return kI64Min;
}

inline int64_t typeMaxI64(uint32_t bits)
{
    if (bits == 8U) {
        return 127LL;
    }
    if (bits == 16U) {
        return 32767LL;
    }
    if (bits == 32U) {
        return 2147483647LL;
    }
    return kI64Max;
}

inline uint64_t typeMaxU64(uint32_t bits)
{
    if (bits == 8U) {
        return 255ULL;
    }
    if (bits == 16U) {
        return 65535ULL;
    }
    if (bits == 32U) {
        return 4294967295ULL;
    }
    return kU64Max;
}

inline bool checkedAddI64(int64_t a, int64_t b, int64_t& out)
{
    return !__builtin_add_overflow(a, b, &out);
}

inline bool checkedSubI64(int64_t a, int64_t b, int64_t& out)
{
    return !__builtin_sub_overflow(a, b, &out);
}

inline bool checkedMulI64(int64_t a, int64_t b, int64_t& out)
{
    return !__builtin_mul_overflow(a, b, &out);
}

inline bool checkedAddU64(uint64_t a, uint64_t b, uint64_t& out)
{
    return !__builtin_add_overflow(a, b, &out);
}

inline bool checkedSubU64(uint64_t a, uint64_t b, uint64_t& out)
{
    if (a < b) {
        return false;
    }
    out = a - b;
    return true;
}

inline bool checkedMulU64(uint64_t a, uint64_t b, uint64_t& out)
{
    return !__builtin_mul_overflow(a, b, &out);
}

inline IntRange fullRange(bool isSigned, uint32_t bits)
{
    IntRange r;
    r.valid = true;
    r.isSigned = isSigned;
    r.bits = bits;
    if (isSigned) {
        r.loS = typeMinI64(bits);
        r.hiS = typeMaxI64(bits);
    } else {
        r.notNegOne = true;
        r.loU = 0;
        r.hiU = typeMaxU64(bits);
    }
    return r;
}

inline IntRange normalizeRange(IntRange r)
{
    if (!r.valid) {
        return r;
    }
    if (r.isSigned) {
        const int64_t tmin = typeMinI64(r.bits);
        const int64_t tmax = typeMaxI64(r.bits);
        r.loS = std::max(r.loS, tmin);
        r.hiS = std::min(r.hiS, tmax);
        if (r.loS > r.hiS) {
            return fullRange(true, r.bits);
        }
        r.nonZero = r.nonZero || r.loS > 0 || r.hiS < 0;
        r.notNegOne = r.notNegOne || r.loS > -1 || r.hiS < -1;
        if (r.nonZero && r.loS == 0 && r.loS < tmax) {
            r.loS = 1;
        }
        if (r.nonZero && r.hiS == 0 && r.hiS > tmin) {
            r.hiS = -1;
        }
        if (r.notNegOne && r.loS == -1 && r.loS < tmax) {
            r.loS = 0;
        }
        if (r.notNegOne && r.hiS == -1 && r.hiS > tmin) {
            r.hiS = -2;
        }
        if (r.nonZero && r.loS == 0 && r.loS < tmax) {
            r.loS = 1;
        }
        if (r.loS > r.hiS) {
            return fullRange(true, r.bits);
        }
        r.nonZero = r.nonZero || r.loS > 0 || r.hiS < 0;
        r.notNegOne = r.notNegOne || r.loS > -1 || r.hiS < -1;
        return r;
    }
    const uint64_t tmax = typeMaxU64(r.bits);
    r.hiU = std::min(r.hiU, tmax);
    if (r.loU > r.hiU) {
        return fullRange(false, r.bits);
    }
    r.nonZero = r.nonZero || r.loU > 0;
    if (r.nonZero && r.loU == 0 && r.loU < tmax) {
        r.loU = 1;
    }
    if (r.loU > r.hiU) {
        return fullRange(false, r.bits);
    }
    r.nonZero = r.nonZero || r.loU > 0;
    r.notNegOne = true;
    return r;
}

inline IntRange unionRanges(const IntRange& a, const IntRange& b)
{
    if (!a.valid || !b.valid || a.isSigned != b.isSigned || a.bits != b.bits) {
        return IntRange{};
    }
    IntRange out;
    out.valid = true;
    out.isSigned = a.isSigned;
    out.bits = a.bits;
    out.nonZero = a.nonZero && b.nonZero;
    out.notNegOne = a.notNegOne && b.notNegOne;
    if (a.isSigned) {
        out.loS = std::min(a.loS, b.loS);
        out.hiS = std::max(a.hiS, b.hiS);
    } else {
        out.loU = std::min(a.loU, b.loU);
        out.hiU = std::max(a.hiU, b.hiU);
    }
    return normalizeRange(out);
}

inline NodeId listItem(const AstPool& ast, uint32_t start, uint32_t idx)
{
    const size_t pos = static_cast<size_t>(start) + static_cast<size_t>(idx);
    return (pos < ast.listPool.size()) ? ast.listPool[pos] : kInvalidNode;
}

inline TypeId unwrapDistinct(const TypePool& tp, TypeId ty)
{
    for (int i = 0; i < 16; ++i) {
        if (tp.kindOf(ty) != TypeKind::Distinct) {
            return ty;
        }
        ty = tp.distinctInfo(ty).underlying;
    }
    return ty;
}

inline bool intTypeInfo(const TypePool& tp, TypeId ty, bool& isSigned, uint32_t& bits)
{
    const TypeKind k = tp.kindOf(unwrapDistinct(tp, ty));
    switch (k) {
    case TypeKind::I8:
        isSigned = true;
        bits = 8;
        return true;
    case TypeKind::I16:
        isSigned = true;
        bits = 16;
        return true;
    case TypeKind::I32:
        isSigned = true;
        bits = 32;
        return true;
    case TypeKind::I64:
    case TypeKind::ISize:
        isSigned = true;
        bits = 64;
        return true;
    case TypeKind::U8:
        isSigned = false;
        bits = 8;
        return true;
    case TypeKind::U16:
        isSigned = false;
        bits = 16;
        return true;
    case TypeKind::U32:
        isSigned = false;
        bits = 32;
        return true;
    case TypeKind::U64:
    case TypeKind::USize:
        isSigned = false;
        bits = 64;
        return true;
    default:
        return false;
    }
}

inline uint32_t proofBits(const RangeState& st, const TypePool& tp, TypeId ty, uint32_t bits)
{
    if (st.portablePtrWidth) {
        const TypeKind k = tp.kindOf(unwrapDistinct(tp, ty));
        if (k == TypeKind::USize || k == TypeKind::ISize) {
            return 32U;
        }
    }
    return bits;
}

inline uint64_t normConst(bool isSigned, uint32_t bits, uint64_t raw)
{
    if (isSigned) {
        if (bits == 8U) {
            return std::bit_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(raw & 0xFFULL)));
        }
        if (bits == 16U) {
            return std::bit_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(raw & 0xFFFFULL)));
        }
        if (bits == 32U) {
            return std::bit_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(raw & 0xFFFFFFFFULL)));
        }
        return raw;
    }
    return raw & typeMaxU64(bits);
}

inline bool parseU64Lit(std::string_view sv, uint64_t& out)
{
    if (sv.empty()) {
        return false;
    }
    // Strip integer type suffix (i8/i16/i32/i64/isize/u8/u16/u32/u64/usize).
    auto stripSuffix = [](std::string_view s) -> std::string_view {
        static constexpr std::string_view kSuffixes[] = {
            "isize", "usize", "i128", "u128", "i64", "u64", "i32", "u32", "i16", "u16", "i8", "u8",
        };
        for (const std::string_view sfx : kSuffixes) {
            if (s.size() > sfx.size() && s.substr(s.size() - sfx.size()) == sfx) {
                return s.substr(0, s.size() - sfx.size());
            }
        }
        return s;
    };
    sv = stripSuffix(sv);
    uint64_t base = 10;
    size_t i = 0;
    if (sv.size() >= 2 && sv[0] == '0') {
        if (sv[1] == 'x' || sv[1] == 'X') {
            base = 16;
            i = 2;
        } else if (sv[1] == 'b' || sv[1] == 'B') {
            base = 2;
            i = 2;
        } else if (sv[1] == 'o' || sv[1] == 'O') {
            base = 8;
            i = 2;
        }
    }
    uint64_t acc = 0;
    bool any = false;
    for (; i < sv.size(); ++i) {
        const char c = sv[i];
        if (c == '_') {
            continue;
        }
        uint64_t d = 0;
        if (c >= '0' && c <= '9') {
            d = static_cast<uint64_t>(c - '0');
        } else if (base == 16 && c >= 'a' && c <= 'f') {
            d = static_cast<uint64_t>(c - 'a' + 10);
        } else if (base == 16 && c >= 'A' && c <= 'F') {
            d = static_cast<uint64_t>(c - 'A' + 10);
        } else {
            return false;
        }
        if (d >= base) {
            return false;
        }
        uint64_t mul = 0;
        if (__builtin_mul_overflow(acc, base, &mul) || __builtin_add_overflow(mul, d, &acc)) {
            return false;
        }
        any = true;
    }
    if (!any) {
        return false;
    }
    out = acc;
    return true;
}

inline bool decodeByteLitValue(std::string_view raw, uint8_t& out)
{
    if (raw.size() < 4 || raw[0] != 'b' || raw[1] != '\'' || raw.back() != '\'') {
        return false;
    }
    const std::string_view body = raw.substr(2, raw.size() - 3);
    if (body.empty()) {
        return false;
    }
    if (body[0] != '\\') {
        if (body.size() != 1) {
            return false;
        }
        out = static_cast<uint8_t>(body[0]);
        return true;
    }
    if (body.size() == 2) {
        switch (body[1]) {
        case 'n':
            out = '\n';
            return true;
        case 'r':
            out = '\r';
            return true;
        case 't':
            out = '\t';
            return true;
        case '0':
            out = '\0';
            return true;
        case '\\':
            out = '\\';
            return true;
        case '\'':
            out = '\'';
            return true;
        case '"':
            out = '"';
            return true;
        default:
            return false;
        }
    }
    if (body.size() == 4 && body[1] == 'x') {
        auto hexVal = [](char ch) -> int {
            if (ch >= '0' && ch <= '9') {
                return ch - '0';
            }
            if (ch >= 'a' && ch <= 'f') {
                return 10 + (ch - 'a');
            }
            if (ch >= 'A' && ch <= 'F') {
                return 10 + (ch - 'A');
            }
            return -1;
        };
        const int hi = hexVal(body[2]);
        const int lo = hexVal(body[3]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out = static_cast<uint8_t>((hi << 4) | lo);
        return true;
    }
    return false;
}

inline bool tryEvalConstInt(const AstPool& ast, const SemaResult& sema, const StringPool& strings, NodeId id,
                            uint64_t& out)
{
    if (id == kInvalidNode || id >= ast.kinds.size()) {
        return false;
    }
    bool isSigned = false;
    uint32_t bits = 0;
    if (!intTypeInfo(sema.types, sema.nodeTypes[id], isSigned, bits)) {
        return false;
    }
    const NodeKind nk = ast.kinds[id];
    if (nk == NodeKind::LiteralExpr) {
        const auto ltk = static_cast<TokenKind>(ast.c[id]);
        if (ltk == TokenKind::IntLit) {
            uint64_t raw = 0;
            if (!parseU64Lit(strings.view(ast.names[id]), raw)) {
                return false;
            }
            out = normConst(isSigned, bits, raw);
            return true;
        }
        if (ltk == TokenKind::ByteLit) {
            uint8_t b = 0;
            if (!decodeByteLitValue(strings.view(ast.names[id]), b)) {
                return false;
            }
            out = normConst(isSigned, bits, static_cast<uint64_t>(b));
            return true;
        }
        return false;
    }
    if (nk == NodeKind::UnaryExpr) {
        const auto op = static_cast<TokenKind>(ast.c[id]);
        const NodeId inner = ast.a[id];
        if (op == TokenKind::Minus && isSigned && inner != kInvalidNode && ast.kinds[inner] == NodeKind::LiteralExpr
            && static_cast<TokenKind>(ast.c[inner]) == TokenKind::IntLit) {
            uint64_t mag = 0;
            if (!parseU64Lit(strings.view(ast.names[inner]), mag)) {
                return false;
            }
            out = normConst(true, bits, 0ULL - mag);
            return true;
        }
        return false;
    }
    if (nk == NodeKind::IdentExpr) {
        const TargetKind tk = sema.nodeTargetKinds[id];
        if (tk == TargetKind::ConstParam) {
            const uint32_t idx = sema.nodeTargets[id];
            if (idx < sema.constParamValues.size()) {
                out = normConst(isSigned, bits, sema.constParamValues[idx]);
                return true;
            }
        } else if (tk == TargetKind::Const) {
            const uint32_t ci = sema.nodeTargets[id];
            if (ci < sema.consts.size()) {
                const ConstValue& cv = sema.consts[ci].foldedValue;
                if (cv.kind == ConstValue::Kind::Signed) {
                    out = normConst(isSigned, bits, std::bit_cast<uint64_t>(cv.signedVal));
                    return true;
                }
                if (cv.kind == ConstValue::Kind::Unsigned) {
                    out = normConst(isSigned, bits, cv.unsignedVal);
                    return true;
                }
            }
        }
    }
    return false;
}

inline uint32_t extractLenBaseLocal(const AstPool& ast, const SemaResult& sema, NodeId expr)
{
    if (expr == kInvalidNode || ast.kinds[expr] != NodeKind::CallExpr) {
        return 0;
    }
    const TargetKind tk = sema.nodeTargetKinds[expr];
    if (tk != TargetKind::SliceLen && tk != TargetKind::VecLen && tk != TargetKind::StringLen
        && tk != TargetKind::TempVecLen && tk != TargetKind::TempStrLen) {
        return 0;
    }
    if (ast.b[expr] != 1U) {
        return 0;
    }
    const NodeId arg = listItem(ast, ast.a[expr], 0U);
    const NodeId ae = (arg != kInvalidNode) ? ast.a[arg] : kInvalidNode;
    if (ae != kInvalidNode && ast.kinds[ae] == NodeKind::IdentExpr && sema.nodeTargetKinds[ae] == TargetKind::Local) {
        return sema.nodeTargets[ae];
    }
    return 0;
}

inline uint32_t resolveLenExprSliceLid(const RangeState& st, const AstPool& ast, const SemaResult& sema, NodeId expr)
{
    if (expr == kInvalidNode) {
        return 0;
    }
    const uint32_t direct = extractLenBaseLocal(ast, sema, expr);
    if (direct != 0) {
        return direct;
    }
    if (ast.kinds[expr] == NodeKind::IdentExpr && sema.nodeTargetKinds[expr] == TargetKind::Local) {
        return st.resolveLenAlias(sema.nodeTargets[expr]);
    }
    return 0;
}

inline uint32_t placeRootLocal(const AstPool& ast, const SemaResult& sema, NodeId id)
{
    if (id == kInvalidNode) {
        return 0;
    }
    const NodeKind nk = ast.kinds[id];
    if (nk == NodeKind::IdentExpr && sema.nodeTargetKinds[id] == TargetKind::Local) {
        return sema.nodeTargets[id];
    }
    if (nk == NodeKind::FieldExpr || nk == NodeKind::TupleIndexExpr || nk == NodeKind::MoveExpr) {
        return placeRootLocal(ast, sema, ast.a[id]);
    }
    return 0;
}

inline bool isIndexedPlace(const AstPool& ast, NodeId id)
{
    NodeId cur = id;
    for (int i = 0; i < 32 && cur != kInvalidNode; ++i) {
        const NodeKind nk = ast.kinds[cur];
        if (nk == NodeKind::IndexExpr) {
            return true;
        }
        if (nk == NodeKind::FieldExpr || nk == NodeKind::TupleIndexExpr || nk == NodeKind::MoveExpr) {
            cur = ast.a[cur];
        } else {
            return false;
        }
    }
    return false;
}

inline bool isSideEffectFreeExpr(const AstPool& ast, const SemaResult& sema, NodeId id, uint32_t depth = 0)
{
    if (id == kInvalidNode || depth > 24U) {
        return false;
    }
    const NodeKind nk = ast.kinds[id];
    if (nk == NodeKind::LiteralExpr || nk == NodeKind::DotVariantExpr || nk == NodeKind::EmbedExpr) {
        return true;
    }
    if (nk == NodeKind::IdentExpr) {
        const TargetKind tk = sema.nodeTargetKinds[id];
        return tk == TargetKind::Local || tk == TargetKind::Const || tk == TargetKind::ConstParam;
    }
    if (nk == NodeKind::UnaryExpr || nk == NodeKind::FieldExpr || nk == NodeKind::TupleIndexExpr) {
        return isSideEffectFreeExpr(ast, sema, ast.a[id], depth + 1U);
    }
    if (nk == NodeKind::BinaryExpr) {
        return isSideEffectFreeExpr(ast, sema, ast.a[id], depth + 1U)
            && isSideEffectFreeExpr(ast, sema, ast.b[id], depth + 1U);
    }
    if (nk == NodeKind::CallExpr) {
        const TargetKind tk = sema.nodeTargetKinds[id];
        const bool okCall = tk == TargetKind::SliceLen || tk == TargetKind::VecLen || tk == TargetKind::StringLen
            || tk == TargetKind::TempVecLen || tk == TargetKind::TempStrLen || tk == TargetKind::BuiltinCastFrom
            || tk == TargetKind::BuiltinCastTrunc || tk == TargetKind::BuiltinSizeOf || tk == TargetKind::BuiltinAlignOf
            || tk == TargetKind::DistinctRaw || tk == TargetKind::DistinctNew;
        if (!okCall) {
            return false;
        }
        const uint32_t s = ast.a[id];
        const uint32_t c = ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId arg = listItem(ast, s, i);
            if ((ast.flags[arg] & kFlagInout) != 0) {
                return false;
            }
            if (!isSideEffectFreeExpr(ast, sema, ast.a[arg], depth + 1U)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

inline IntRange queryLocalRange(const RangeState& st, uint32_t lid, bool isSigned, uint32_t bits, uint32_t depth = 0)
{
    IntRange r = fullRange(isSigned, bits);
    if (lid == 0) {
        return r;
    }
    for (const auto& b : st.bounds) {
        if (b.lid != lid || b.isSigned != isSigned) {
            continue;
        }
        if (isSigned) {
            r.loS = std::max(r.loS, b.loS);
            r.hiS = std::min(r.hiS, b.hiS);
            r.nonZero = r.nonZero || b.nonZero;
            r.notNegOne = r.notNegOne || b.notNegOne;
        } else {
            r.loU = std::max(r.loU, b.loU);
            r.hiU = std::min(r.hiU, b.hiU);
            r.nonZero = r.nonZero || b.nonZero;
        }
    }
    if (!isSigned) {
        const uint32_t slid = st.resolveLenAlias(lid);
        if (slid != 0) {
            r.loU = std::max(r.loU, st.maxMinLen(slid));
        }
    }
    r = normalizeRange(r);
    if (depth == 0) {
        const uint64_t wantS = isSigned ? 1ULL : 0ULL;
        const int64_t tminS = typeMinI64(bits);
        const int64_t tmaxS = typeMaxI64(bits);
        const uint64_t tmaxU = typeMaxU64(bits);
        for (const auto& f : st.rels) {
            if (f.lhsLid == 0 || f.rhsLid == 0) {
                continue;
            }
            if (f.kind == RangeRelFact::kLtLocal && f.aux == wantS) {
                if (f.lhsLid == lid) {
                    const IntRange o = queryLocalRange(st, f.rhsLid, isSigned, bits, 1U);
                    if (isSigned) {
                        if (o.hiS > tminS) {
                            r.hiS = std::min(r.hiS, o.hiS - 1);
                        }
                    } else if (o.hiU > 0) {
                        r.hiU = std::min(r.hiU, o.hiU - 1);
                    }
                } else if (f.rhsLid == lid) {
                    const IntRange o = queryLocalRange(st, f.lhsLid, isSigned, bits, 1U);
                    if (isSigned) {
                        if (o.loS < tmaxS) {
                            r.loS = std::max(r.loS, o.loS + 1);
                        }
                    } else if (o.loU < tmaxU) {
                        r.loU = std::max(r.loU, o.loU + 1);
                    }
                }
            } else if (f.kind == RangeRelFact::kLeLocal && f.aux == wantS) {
                if (f.lhsLid == lid) {
                    const IntRange o = queryLocalRange(st, f.rhsLid, isSigned, bits, 1U);
                    if (isSigned) {
                        r.hiS = std::min(r.hiS, o.hiS);
                    } else {
                        r.hiU = std::min(r.hiU, o.hiU);
                    }
                } else if (f.rhsLid == lid) {
                    const IntRange o = queryLocalRange(st, f.lhsLid, isSigned, bits, 1U);
                    if (isSigned) {
                        r.loS = std::max(r.loS, o.loS);
                    } else {
                        r.loU = std::max(r.loU, o.loU);
                    }
                }
            } else if (!isSigned && f.kind == RangeRelFact::kGeLocal) {
                if (f.lhsLid == lid) {
                    const IntRange o = queryLocalRange(st, f.rhsLid, false, bits, 1U);
                    r.loU = std::max(r.loU, o.loU);
                } else if (f.rhsLid == lid) {
                    const IntRange o = queryLocalRange(st, f.lhsLid, false, bits, 1U);
                    r.hiU = std::min(r.hiU, o.hiU);
                }
            } else if (f.kind == RangeRelFact::kEqLocal) {
                const uint32_t olid = (f.lhsLid == lid) ? f.rhsLid : ((f.rhsLid == lid) ? f.lhsLid : 0U);
                if (olid != 0) {
                    const IntRange o = queryLocalRange(st, olid, isSigned, bits, 1U);
                    if (isSigned) {
                        r.loS = std::max(r.loS, o.loS);
                        r.hiS = std::min(r.hiS, o.hiS);
                        r.nonZero = r.nonZero || o.nonZero;
                        r.notNegOne = r.notNegOne || o.notNegOne;
                    } else {
                        r.loU = std::max(r.loU, o.loU);
                        r.hiU = std::min(r.hiU, o.hiU);
                        r.nonZero = r.nonZero || o.nonZero;
                    }
                }
            } else if (f.kind == RangeRelFact::kNeLocal) {
                const uint32_t olid = (f.lhsLid == lid) ? f.rhsLid : ((f.rhsLid == lid) ? f.lhsLid : 0U);
                if (olid != 0) {
                    const IntRange o = queryLocalRange(st, olid, isSigned, bits, 1U);
                    if (isSigned) {
                        if (o.loS == 0 && o.hiS == 0) {
                            r.nonZero = true;
                        }
                        if (o.loS == -1 && o.hiS == -1) {
                            r.notNegOne = true;
                        }
                    } else if (o.loU == 0 && o.hiU == 0) {
                        r.nonZero = true;
                    }
                }
            } else if (!isSigned && f.kind == RangeRelFact::kWindow && f.lhsLid == lid && f.aux >= 1U) {
                if (f.aux <= tmaxU) {
                    r.hiU = std::min(r.hiU, tmaxU - f.aux);
                }
            }
        }
        r = normalizeRange(r);
    }
    return r;
}

inline void invalidateMutatedInExpr(RangeState& st, const AstPool& ast, const SemaResult& sema, NodeId id,
                                    bool hasClosures);
inline void invalidateMutatedInBlock(RangeState& st, const AstPool& ast, const SemaResult& sema, NodeId blk,
                                     bool hasClosures);
inline void recordCondFacts(RangeState& st, const AstPool& ast, const SemaResult& sema, const StringPool& strings,
                            NodeId condNode, bool negated);

inline bool isCondProvenDepth(const RangeState& st, const AstPool& ast, const SemaResult& sema,
                              const StringPool& strings, NodeId condNode, bool negated, uint32_t resultLid,
                              const IntRange& resultRange, uint32_t resultValLid, uint32_t depth);

inline IntRange evalExprRange(const RangeState& st, const AstPool& ast, const SemaResult& sema,
                              const StringPool& strings, NodeId id, uint32_t resultLid = 0,
                              const IntRange& resultRange = IntRange{}, uint32_t depth = 0)
{
    if (id == kInvalidNode || id >= ast.kinds.size()) {
        return IntRange{};
    }
    bool isSigned = false;
    uint32_t bits = 0;
    if (!intTypeInfo(sema.types, sema.nodeTypes[id], isSigned, bits)) {
        return IntRange{};
    }
    if (depth > 12U) {
        return fullRange(isSigned, bits);
    }
    uint64_t cval = 0;
    if (tryEvalConstInt(ast, sema, strings, id, cval)) {
        IntRange r;
        r.valid = true;
        r.isSigned = isSigned;
        r.bits = bits;
        if (isSigned) {
            const int64_t sv = std::bit_cast<int64_t>(cval);
            r.loS = sv;
            r.hiS = sv;
            r.nonZero = (sv != 0);
            r.notNegOne = (sv != -1);
        } else {
            r.loU = cval;
            r.hiU = cval;
            r.nonZero = (cval != 0);
            r.notNegOne = true;
        }
        return normalizeRange(r);
    }

    const NodeKind nk = ast.kinds[id];
    if (nk == NodeKind::IdentExpr && sema.nodeTargetKinds[id] == TargetKind::Local) {
        const uint32_t lid = sema.nodeTargets[id];
        if (resultLid != 0 && lid == resultLid && resultRange.valid && resultRange.isSigned == isSigned
            && resultRange.bits == bits) {
            return normalizeRange(resultRange);
        }
        return queryLocalRange(st, lid, isSigned, bits);
    }
    if (nk == NodeKind::CallExpr) {
        const TargetKind tk = sema.nodeTargetKinds[id];
        if (tk == TargetKind::SliceLen || tk == TargetKind::VecLen || tk == TargetKind::StringLen
            || tk == TargetKind::TempVecLen || tk == TargetKind::TempStrLen) {
            IntRange r = fullRange(false, bits);
            const uint32_t slid = extractLenBaseLocal(ast, sema, id);
            if (slid != 0) {
                r.loU = std::max(r.loU, st.maxMinLen(slid));
            }
            return normalizeRange(r);
        }
        if (tk == TargetKind::BuiltinCastFrom && ast.b[id] == 1U) {
            const NodeId arg = listItem(ast, ast.a[id], 0U);
            const IntRange srcR = evalExprRange(st, ast, sema, strings, ast.a[arg], resultLid, resultRange, depth + 1U);
            if (srcR.valid) {
                IntRange out;
                out.valid = true;
                out.isSigned = isSigned;
                out.bits = bits;
                if (!srcR.isSigned && !isSigned && srcR.bits <= bits) {
                    out.loU = srcR.loU;
                    out.hiU = srcR.hiU;
                    out.nonZero = srcR.nonZero;
                    out.notNegOne = true;
                    return normalizeRange(out);
                }
                if (srcR.isSigned && isSigned && srcR.bits <= bits) {
                    out.loS = srcR.loS;
                    out.hiS = srcR.hiS;
                    out.nonZero = srcR.nonZero;
                    out.notNegOne = srcR.notNegOne;
                    return normalizeRange(out);
                }
                if (!srcR.isSigned && isSigned && srcR.bits < bits) {
                    out.loS = static_cast<int64_t>(srcR.loU);
                    out.hiS = static_cast<int64_t>(srcR.hiU);
                    out.nonZero = srcR.nonZero;
                    out.notNegOne = true;
                    return normalizeRange(out);
                }
            }
            return fullRange(isSigned, bits);
        }
        if ((tk == TargetKind::DistinctRaw || tk == TargetKind::DistinctNew) && ast.b[id] == 1U) {
            const NodeId arg = listItem(ast, ast.a[id], 0U);
            return evalExprRange(st, ast, sema, strings, ast.a[arg], resultLid, resultRange, depth + 1U);
        }
        return fullRange(isSigned, bits);
    }
    if (nk == NodeKind::UnaryExpr) {
        const auto op = static_cast<TokenKind>(ast.c[id]);
        if (op == TokenKind::Minus && isSigned) {
            const IntRange ir = evalExprRange(st, ast, sema, strings, ast.a[id], resultLid, resultRange, depth + 1U);
            if (ir.valid) {
                int64_t nlo = 0;
                int64_t nhi = 0;
                const bool okLo = checkedSubI64(0, ir.hiS, nlo);
                const bool okHi = checkedSubI64(0, ir.loS, nhi);
                const int64_t tmin = typeMinI64(bits);
                const int64_t tmax = typeMaxI64(bits);
                const int64_t lo = (okLo && nlo >= tmin) ? nlo : tmin;
                const int64_t hi = (okHi && nhi <= tmax) ? nhi : tmax;
                if (lo <= hi) {
                    IntRange out = fullRange(true, bits);
                    out.loS = lo;
                    out.hiS = hi;
                    out.nonZero = ir.nonZero;
                    return normalizeRange(out);
                }
            }
        }
        return fullRange(isSigned, bits);
    }
    if (nk == NodeKind::BinaryExpr) {
        const auto op = static_cast<TokenKind>(ast.c[id]);
        const NodeId lhsN = ast.a[id];
        const NodeId rhsN = ast.b[id];
        if (!isSideEffectFreeExpr(ast, sema, lhsN) || !isSideEffectFreeExpr(ast, sema, rhsN)) {
            return fullRange(isSigned, bits);
        }
        const IntRange rl = evalExprRange(st, ast, sema, strings, lhsN, resultLid, resultRange, depth + 1U);
        const IntRange rr = evalExprRange(st, ast, sema, strings, rhsN, resultLid, resultRange, depth + 1U);
        if (!rl.valid || !rr.valid || rl.isSigned != isSigned || rr.isSigned != isSigned || rl.bits != bits
            || rr.bits != bits) {
            return fullRange(isSigned, bits);
        }
        if (op == TokenKind::Plus) {
            if (isSigned) {
                const int64_t tmin = typeMinI64(bits);
                const int64_t tmax = typeMaxI64(bits);
                int64_t slo = 0;
                int64_t shi = 0;
                const bool okLo = checkedAddI64(rl.loS, rr.loS, slo);
                const bool okHi = checkedAddI64(rl.hiS, rr.hiS, shi);
                int64_t lo = tmin;
                if (okLo) {
                    if (slo > tmax) {
                        return fullRange(true, bits);
                    }
                    lo = std::max(lo, slo);
                } else if (rl.loS > 0 && rr.loS > 0) {
                    return fullRange(true, bits);
                }
                int64_t hi = tmax;
                if (okHi) {
                    if (shi < tmin) {
                        return fullRange(true, bits);
                    }
                    hi = std::min(hi, shi);
                } else if (rl.hiS < 0 && rr.hiS < 0) {
                    return fullRange(true, bits);
                }
                if (lo <= hi) {
                    IntRange out = fullRange(true, bits);
                    out.loS = lo;
                    out.hiS = hi;
                    return normalizeRange(out);
                }
            } else {
                const uint64_t tmax = typeMaxU64(bits);
                uint64_t ulo = 0;
                uint64_t uhi = 0;
                if (!checkedAddU64(rl.loU, rr.loU, ulo) || ulo > tmax) {
                    return fullRange(false, bits);
                }
                const uint64_t hi = (checkedAddU64(rl.hiU, rr.hiU, uhi) && uhi <= tmax) ? uhi : tmax;
                if (ulo <= hi) {
                    IntRange out = fullRange(false, bits);
                    out.loU = ulo;
                    out.hiU = hi;
                    return normalizeRange(out);
                }
            }
            return fullRange(isSigned, bits);
        }
        if (op == TokenKind::Minus) {
            if (isSigned) {
                const int64_t tmin = typeMinI64(bits);
                const int64_t tmax = typeMaxI64(bits);
                int64_t slo = 0;
                int64_t shi = 0;
                const bool okLo = checkedSubI64(rl.loS, rr.hiS, slo);
                const bool okHi = checkedSubI64(rl.hiS, rr.loS, shi);
                int64_t lo = tmin;
                if (okLo) {
                    if (slo > tmax) {
                        return fullRange(true, bits);
                    }
                    lo = std::max(lo, slo);
                } else if (rl.loS > 0 && rr.hiS < 0) {
                    return fullRange(true, bits);
                }
                int64_t hi = tmax;
                if (okHi) {
                    if (shi < tmin) {
                        return fullRange(true, bits);
                    }
                    hi = std::min(hi, shi);
                } else if (rl.hiS < 0 && rr.loS > 0) {
                    return fullRange(true, bits);
                }
                if (lo <= hi) {
                    IntRange out = fullRange(true, bits);
                    out.loS = lo;
                    out.hiS = hi;
                    return normalizeRange(out);
                }
            } else {
                uint64_t ulo = 0;
                uint64_t uhi = 0;
                const uint64_t lo = checkedSubU64(rl.loU, rr.hiU, ulo) ? ulo : 0ULL;
                if (!checkedSubU64(rl.hiU, rr.loU, uhi)) {
                    return fullRange(false, bits);
                }
                if (lo <= uhi) {
                    IntRange out = fullRange(false, bits);
                    out.loU = lo;
                    out.hiU = uhi;
                    return normalizeRange(out);
                }
            }
            return fullRange(isSigned, bits);
        }
        if (op == TokenKind::Star) {
            if (isSigned) {
                const int64_t tmin = typeMinI64(bits);
                const int64_t tmax = typeMaxI64(bits);
                if (rl.loS >= 0 && rr.loS >= 0) {
                    int64_t plo = 0;
                    int64_t phi = 0;
                    if (!checkedMulI64(rl.loS, rr.loS, plo) || plo > tmax) {
                        return fullRange(true, bits);
                    }
                    const int64_t hi = (checkedMulI64(rl.hiS, rr.hiS, phi) && phi <= tmax) ? phi : tmax;
                    if (plo <= hi) {
                        IntRange out = fullRange(true, bits);
                        out.loS = plo;
                        out.hiS = hi;
                        return normalizeRange(out);
                    }
                } else {
                    int64_t p1 = 0, p2 = 0, p3 = 0, p4 = 0;
                    if (checkedMulI64(rl.loS, rr.loS, p1) && checkedMulI64(rl.loS, rr.hiS, p2)
                        && checkedMulI64(rl.hiS, rr.loS, p3) && checkedMulI64(rl.hiS, rr.hiS, p4)) {
                        const int64_t lo = std::min({p1, p2, p3, p4});
                        const int64_t hi = std::max({p1, p2, p3, p4});
                        if (lo >= tmin && hi <= tmax) {
                            IntRange out = fullRange(true, bits);
                            out.loS = lo;
                            out.hiS = hi;
                            return normalizeRange(out);
                        }
                    }
                }
            } else {
                const uint64_t tmax = typeMaxU64(bits);
                uint64_t plo = 0;
                uint64_t phi = 0;
                if (!checkedMulU64(rl.loU, rr.loU, plo) || plo > tmax) {
                    return fullRange(false, bits);
                }
                const uint64_t hi = (checkedMulU64(rl.hiU, rr.hiU, phi) && phi <= tmax) ? phi : tmax;
                if (plo <= hi) {
                    IntRange out = fullRange(false, bits);
                    out.loU = plo;
                    out.hiU = hi;
                    return normalizeRange(out);
                }
            }
            return fullRange(isSigned, bits);
        }
        if (op == TokenKind::Slash) {
            if (!isSigned && rr.loU >= 1ULL) {
                IntRange out = fullRange(false, bits);
                out.loU = rl.loU / rr.hiU;
                out.hiU = rl.hiU / rr.loU;
                return normalizeRange(out);
            }
            if (isSigned && rl.loS >= 0 && rr.loS >= 1) {
                IntRange out = fullRange(true, bits);
                out.loS = rl.loS / rr.hiS;
                out.hiS = rl.hiS / rr.loS;
                return normalizeRange(out);
            }
        }
        if (op == TokenKind::Percent) {
            if (!isSigned && rr.loU >= 1ULL) {
                IntRange out = fullRange(false, bits);
                out.loU = 0;
                out.hiU = std::min<uint64_t>(rl.hiU, rr.hiU - uint64_t{1});
                return normalizeRange(out);
            }
            if (isSigned && rl.loS >= 0 && rr.loS >= 1) {
                IntRange out = fullRange(true, bits);
                out.loS = 0;
                out.hiS = std::min<int64_t>(rl.hiS, rr.hiS - int64_t{1});
                return normalizeRange(out);
            }
        }
        if (op == TokenKind::Amp) {
            if (!isSigned) {
                IntRange out = fullRange(false, bits);
                out.loU = 0;
                out.hiU = std::min(rl.hiU, rr.hiU);
                return normalizeRange(out);
            }
            if (rl.loS >= 0 || rr.loS >= 0) {
                int64_t hi = typeMaxI64(bits);
                if (rl.loS >= 0) {
                    hi = std::min(hi, rl.hiS);
                }
                if (rr.loS >= 0) {
                    hi = std::min(hi, rr.hiS);
                }
                IntRange out = fullRange(true, bits);
                out.loS = 0;
                out.hiS = hi;
                return normalizeRange(out);
            }
        }
        if (op == TokenKind::Shr) {
            if (!isSigned) {
                uint64_t rcv = 0;
                IntRange out = fullRange(false, bits);
                if (tryEvalConstInt(ast, sema, strings, rhsN, rcv)) {
                    const uint64_t sh = rcv & static_cast<uint64_t>(bits - 1U);
                    out.loU = rl.loU >> sh;
                    out.hiU = rl.hiU >> sh;
                } else {
                    out.loU = 0;
                    out.hiU = rl.hiU;
                }
                return normalizeRange(out);
            }
            if (rl.loS >= 0) {
                IntRange out = fullRange(true, bits);
                out.loS = 0;
                out.hiS = rl.hiS;
                return normalizeRange(out);
            }
        }
        return fullRange(isSigned, bits);
    }
    if (nk == NodeKind::IfExpr && depth < 4U) {
        const NodeId condN = ast.a[id];
        const NodeId thenN = ast.b[id];
        const NodeId elseN = ast.c[id];
        if (elseN != kInvalidNode && isSideEffectFreeExpr(ast, sema, condN)) {
            if (isCondProvenDepth(st, ast, sema, strings, condN, false, resultLid, resultRange, 0U, depth + 1U)) {
                return evalExprRange(st, ast, sema, strings, thenN, resultLid, resultRange, depth + 1U);
            }
            if (isCondProvenDepth(st, ast, sema, strings, condN, true, resultLid, resultRange, 0U, depth + 1U)) {
                return evalExprRange(st, ast, sema, strings, elseN, resultLid, resultRange, depth + 1U);
            }
            RangeState thenSt = st.cloneCompact();
            recordCondFacts(thenSt, ast, sema, strings, condN, false);
            const IntRange tr = evalExprRange(thenSt, ast, sema, strings, thenN, resultLid, resultRange, depth + 1U);
            RangeState elseSt = st.cloneCompact();
            recordCondFacts(elseSt, ast, sema, strings, condN, true);
            const IntRange er = evalExprRange(elseSt, ast, sema, strings, elseN, resultLid, resultRange, depth + 1U);
            const IntRange joined = unionRanges(tr, er);
            if (joined.valid) {
                return joined;
            }
        }
        return fullRange(isSigned, bits);
    }
    if (nk == NodeKind::Block && ast.b[id] == 1U) {
        const NodeId st0 = listItem(ast, ast.a[id], 0U);
        if (st0 != kInvalidNode && ast.kinds[st0] == NodeKind::ExprStmt) {
            return evalExprRange(st, ast, sema, strings, ast.a[st0], resultLid, resultRange, depth + 1U);
        }
    }
    return fullRange(isSigned, bits);
}

inline void recordCondFacts(RangeState& st, const AstPool& ast, const SemaResult& sema, const StringPool& strings,
                            NodeId condNode, bool negated)
{
    if (condNode == kInvalidNode) {
        return;
    }
    const NodeKind nk = ast.kinds[condNode];
    if (nk == NodeKind::UnaryExpr) {
        if (static_cast<TokenKind>(ast.c[condNode]) == TokenKind::Bang) {
            recordCondFacts(st, ast, sema, strings, ast.a[condNode], !negated);
        }
        return;
    }
    if (nk != NodeKind::BinaryExpr) {
        return;
    }
    const auto op = static_cast<TokenKind>(ast.c[condNode]);
    const NodeId lhs = ast.a[condNode];
    const NodeId rhs = ast.b[condNode];

    if (!negated && op == TokenKind::KwAnd) {
        recordCondFacts(st, ast, sema, strings, lhs, false);
        invalidateMutatedInExpr(st, ast, sema, rhs, true);
        recordCondFacts(st, ast, sema, strings, rhs, false);
        return;
    }
    if (negated && op == TokenKind::KwOr) {
        recordCondFacts(st, ast, sema, strings, lhs, true);
        invalidateMutatedInExpr(st, ast, sema, rhs, true);
        recordCondFacts(st, ast, sema, strings, rhs, true);
        return;
    }

    TokenKind effOp = op;
    if (negated) {
        switch (op) {
        case TokenKind::Lt:
            effOp = TokenKind::GtEq;
            break;
        case TokenKind::LtEq:
            effOp = TokenKind::Gt;
            break;
        case TokenKind::Gt:
            effOp = TokenKind::LtEq;
            break;
        case TokenKind::GtEq:
            effOp = TokenKind::Lt;
            break;
        case TokenKind::EqEq:
            effOp = TokenKind::BangEq;
            break;
        case TokenKind::BangEq:
            effOp = TokenKind::EqEq;
            break;
        default:
            return;
        }
    } else if (op != TokenKind::Lt && op != TokenKind::LtEq && op != TokenKind::Gt && op != TokenKind::GtEq
               && op != TokenKind::EqEq && op != TokenKind::BangEq) {
        return;
    }

    if (!isSideEffectFreeExpr(ast, sema, lhs) || !isSideEffectFreeExpr(ast, sema, rhs)) {
        return;
    }
    const TypeId lty = unwrapDistinct(sema.types, sema.nodeTypes[lhs]);
    const TypeId rty = unwrapDistinct(sema.types, sema.nodeTypes[rhs]);
    if (lty != rty) {
        return;
    }
    bool isSigned = false;
    uint32_t bits = 0;
    if (!intTypeInfo(sema.types, lty, isSigned, bits)) {
        return;
    }

    if (!isSigned) {
        if (effOp == TokenKind::GtEq) {
            const uint32_t slid = resolveLenExprSliceLid(st, ast, sema, lhs);
            uint64_t k = 0;
            if (slid != 0 && tryEvalConstInt(ast, sema, strings, rhs, k) && k > 0) {
                st.recordMinLen(slid, k);
            }
        }
        if (effOp == TokenKind::LtEq) {
            const uint32_t slid = resolveLenExprSliceLid(st, ast, sema, rhs);
            uint64_t k = 0;
            if (slid != 0 && tryEvalConstInt(ast, sema, strings, lhs, k) && k > 0) {
                st.recordMinLen(slid, k);
            }
        }
        if (effOp == TokenKind::Lt) {
            const uint32_t slid = resolveLenExprSliceLid(st, ast, sema, rhs);
            if (slid != 0 && ast.kinds[lhs] == NodeKind::IdentExpr && sema.nodeTargetKinds[lhs] == TargetKind::Local) {
                st.recordWindow(sema.nodeTargets[lhs], slid, 1ULL);
            }
        }
    }

    const bool lhsIsLoc = (ast.kinds[lhs] == NodeKind::IdentExpr && sema.nodeTargetKinds[lhs] == TargetKind::Local);
    const bool rhsIsLoc = (ast.kinds[rhs] == NodeKind::IdentExpr && sema.nodeTargetKinds[rhs] == TargetKind::Local);
    uint64_t lhsC = 0;
    uint64_t rhsC = 0;
    const bool lhsIsC = tryEvalConstInt(ast, sema, strings, lhs, lhsC);
    const bool rhsIsC = tryEvalConstInt(ast, sema, strings, rhs, rhsC);

    if (lhsIsLoc && rhsIsLoc) {
        const uint32_t llid = sema.nodeTargets[lhs];
        const uint32_t rlid = sema.nodeTargets[rhs];
        if (effOp == TokenKind::Lt) {
            st.recordLtLocal(llid, rlid, isSigned);
        } else if (effOp == TokenKind::LtEq) {
            st.recordLeLocal(llid, rlid, isSigned);
            if (!isSigned) {
                st.recordGeLocal(rlid, llid);
            }
        } else if (effOp == TokenKind::Gt) {
            st.recordLtLocal(rlid, llid, isSigned);
        } else if (effOp == TokenKind::GtEq) {
            st.recordLeLocal(rlid, llid, isSigned);
            if (!isSigned) {
                st.recordGeLocal(llid, rlid);
            }
        } else if (effOp == TokenKind::EqEq) {
            st.recordEqLocal(llid, rlid);
        } else if (effOp == TokenKind::BangEq) {
            st.recordNeLocal(llid, rlid);
        }
        return;
    }

    uint32_t varLid = 0;
    TokenKind cmpOp = effOp;
    uint64_t cval = 0;
    bool hasVarConst = false;
    if (lhsIsLoc && rhsIsC) {
        varLid = sema.nodeTargets[lhs];
        cval = rhsC;
        hasVarConst = true;
    } else if (rhsIsLoc && lhsIsC) {
        varLid = sema.nodeTargets[rhs];
        cval = lhsC;
        hasVarConst = true;
        if (effOp == TokenKind::Lt) {
            cmpOp = TokenKind::Gt;
        } else if (effOp == TokenKind::LtEq) {
            cmpOp = TokenKind::GtEq;
        } else if (effOp == TokenKind::Gt) {
            cmpOp = TokenKind::Lt;
        } else if (effOp == TokenKind::GtEq) {
            cmpOp = TokenKind::LtEq;
        }
    }
    if (hasVarConst) {
        if (isSigned) {
            const int64_t cs = std::bit_cast<int64_t>(cval);
            const int64_t tmin = typeMinI64(bits);
            const int64_t tmax = typeMaxI64(bits);
            if (cmpOp == TokenKind::EqEq) {
                st.recordRangeS(varLid, cs, cs, cs != 0, cs != -1);
            } else if (cmpOp == TokenKind::BangEq) {
                if (cs == 0) {
                    st.recordRangeS(varLid, tmin, tmax, true, false);
                } else if (cs == -1) {
                    st.recordRangeS(varLid, tmin, tmax, false, true);
                }
            } else if (cmpOp == TokenKind::Lt) {
                if (cs > tmin) {
                    st.recordRangeS(varLid, tmin, cs - 1, false, false);
                }
            } else if (cmpOp == TokenKind::LtEq) {
                st.recordRangeS(varLid, tmin, cs, false, false);
            } else if (cmpOp == TokenKind::Gt) {
                if (cs < tmax) {
                    st.recordRangeS(varLid, cs + 1, tmax, false, false);
                }
            } else if (cmpOp == TokenKind::GtEq) {
                st.recordRangeS(varLid, cs, tmax, false, false);
            }
        } else {
            const uint64_t tmax = typeMaxU64(bits);
            if (cmpOp == TokenKind::EqEq) {
                st.recordRangeU(varLid, cval, cval, cval != 0);
            } else if (cmpOp == TokenKind::BangEq) {
                if (cval == 0) {
                    st.recordRangeU(varLid, 1ULL, tmax, true);
                }
            } else if (cmpOp == TokenKind::Lt) {
                if (cval > 0) {
                    st.recordRangeU(varLid, 0ULL, cval - 1ULL, false);
                }
            } else if (cmpOp == TokenKind::LtEq) {
                st.recordRangeU(varLid, 0ULL, cval, false);
            } else if (cmpOp == TokenKind::Gt) {
                if (cval < tmax) {
                    st.recordRangeU(varLid, cval + 1ULL, tmax, true);
                }
            } else if (cmpOp == TokenKind::GtEq) {
                st.recordRangeU(varLid, cval, tmax, cval > 0);
            }
        }
        return;
    }

    if (lhsIsLoc) {
        const uint32_t llid = sema.nodeTargets[lhs];
        const IntRange rr = evalExprRange(st, ast, sema, strings, rhs);
        if (rr.valid) {
            if (isSigned) {
                const int64_t tmin = typeMinI64(bits);
                const int64_t tmax = typeMaxI64(bits);
                if (effOp == TokenKind::Lt && rr.hiS > tmin) {
                    st.recordRangeS(llid, tmin, rr.hiS - 1, false, false);
                } else if (effOp == TokenKind::LtEq) {
                    st.recordRangeS(llid, tmin, rr.hiS, false, false);
                } else if (effOp == TokenKind::Gt && rr.loS < tmax) {
                    st.recordRangeS(llid, rr.loS + 1, tmax, false, false);
                } else if (effOp == TokenKind::GtEq) {
                    st.recordRangeS(llid, rr.loS, tmax, false, false);
                }
            } else {
                const uint64_t tmax = typeMaxU64(bits);
                if (effOp == TokenKind::Lt && rr.hiU > 0) {
                    st.recordRangeU(llid, 0ULL, rr.hiU - 1ULL, false);
                } else if (effOp == TokenKind::LtEq) {
                    st.recordRangeU(llid, 0ULL, rr.hiU, false);
                } else if (effOp == TokenKind::Gt && rr.loU < tmax) {
                    st.recordRangeU(llid, rr.loU + 1ULL, tmax, true);
                } else if (effOp == TokenKind::GtEq) {
                    st.recordRangeU(llid, rr.loU, tmax, rr.loU > 0);
                }
            }
        }
    } else if (rhsIsLoc) {
        const uint32_t rlid = sema.nodeTargets[rhs];
        const IntRange rl = evalExprRange(st, ast, sema, strings, lhs);
        if (rl.valid) {
            if (isSigned) {
                const int64_t tmin = typeMinI64(bits);
                const int64_t tmax = typeMaxI64(bits);
                if (effOp == TokenKind::Gt && rl.hiS > tmin) {
                    st.recordRangeS(rlid, tmin, rl.hiS - 1, false, false);
                } else if (effOp == TokenKind::GtEq) {
                    st.recordRangeS(rlid, tmin, rl.hiS, false, false);
                } else if (effOp == TokenKind::Lt && rl.loS < tmax) {
                    st.recordRangeS(rlid, rl.loS + 1, tmax, false, false);
                } else if (effOp == TokenKind::LtEq) {
                    st.recordRangeS(rlid, rl.loS, tmax, false, false);
                }
            } else {
                const uint64_t tmax = typeMaxU64(bits);
                if (effOp == TokenKind::Gt && rl.hiU > 0) {
                    st.recordRangeU(rlid, 0ULL, rl.hiU - 1ULL, false);
                } else if (effOp == TokenKind::GtEq) {
                    st.recordRangeU(rlid, 0ULL, rl.hiU, false);
                } else if (effOp == TokenKind::Lt && rl.loU < tmax) {
                    st.recordRangeU(rlid, rl.loU + 1ULL, tmax, true);
                } else if (effOp == TokenKind::LtEq) {
                    st.recordRangeU(rlid, rl.loU, tmax, rl.loU > 0);
                }
            }
        }
    }
}

inline void recordLetFacts(RangeState& st, const AstPool& ast, const SemaResult& sema, const StringPool& strings,
                           uint32_t lid, NodeId init)
{
    if (lid == 0 || init == kInvalidNode || lid >= sema.locals.size()) {
        return;
    }
    if (!sema.locals[lid].isMut) {
        const uint32_t lenBase = extractLenBaseLocal(ast, sema, init);
        if (lenBase != 0) {
            st.recordLenAlias(lid, lenBase);
        }
    }
    bool isSigned = false;
    uint32_t bits = 0;
    if (!intTypeInfo(sema.types, sema.locals[lid].type, isSigned, bits)) {
        return;
    }
    if (ast.kinds[init] == NodeKind::IdentExpr && sema.nodeTargetKinds[init] == TargetKind::Local) {
        const uint32_t srcLid = sema.nodeTargets[init];
        st.recordIntRange(lid, queryLocalRange(st, srcLid, isSigned, bits));
        st.recordEqLocal(lid, srcLid);
        return;
    }
    if (isSideEffectFreeExpr(ast, sema, init)) {
        const IntRange r = evalExprRange(st, ast, sema, strings, init);
        if (r.valid && r.isSigned == isSigned && r.bits == bits) {
            st.recordIntRange(lid, r);
        }
    }
}

inline void recordForRangeFacts(RangeState& st, const AstPool& ast, const SemaResult& sema, uint32_t indLid,
                                NodeId startExpr, NodeId endExpr, bool isInclusive, const IntRange& startR,
                                const IntRange& endR, bool startMutated, bool endMutated)
{
    if (indLid == 0 || indLid >= sema.locals.size()) {
        return;
    }
    bool isSigned = false;
    uint32_t bits = 0;
    if (!intTypeInfo(sema.types, sema.locals[indLid].type, isSigned, bits)) {
        return;
    }
    const IntRange srEff =
        (startR.valid && startR.isSigned == isSigned && startR.bits == bits) ? startR : fullRange(isSigned, bits);
    const IntRange erEff =
        (endR.valid && endR.isSigned == isSigned && endR.bits == bits) ? endR : fullRange(isSigned, bits);

    if (isSigned) {
        const int64_t tmin = typeMinI64(bits);
        if (isInclusive) {
            if (srEff.loS <= erEff.hiS) {
                st.recordRangeS(indLid, srEff.loS, erEff.hiS, false, false);
            }
        } else if (erEff.hiS > tmin) {
            const int64_t hi = erEff.hiS - 1;
            if (srEff.loS <= hi) {
                st.recordRangeS(indLid, srEff.loS, hi, false, false);
            }
        }
    } else {
        if (isInclusive) {
            if (srEff.loU <= erEff.hiU) {
                st.recordRangeU(indLid, srEff.loU, erEff.hiU, srEff.loU > 0);
            }
        } else if (erEff.hiU > 0) {
            const uint64_t hi = erEff.hiU - 1ULL;
            if (srEff.loU <= hi) {
                st.recordRangeU(indLid, srEff.loU, hi, srEff.loU > 0);
            }
        }
    }

    if (!startMutated && startExpr != kInvalidNode && ast.kinds[startExpr] == NodeKind::IdentExpr
        && sema.nodeTargetKinds[startExpr] == TargetKind::Local) {
        st.recordLeLocal(sema.nodeTargets[startExpr], indLid, isSigned);
    }
    if (!endMutated && endExpr != kInvalidNode && ast.kinds[endExpr] == NodeKind::IdentExpr
        && sema.nodeTargetKinds[endExpr] == TargetKind::Local) {
        const uint32_t endLid = sema.nodeTargets[endExpr];
        if (isInclusive) {
            st.recordLeLocal(indLid, endLid, isSigned);
        } else {
            st.recordLtLocal(indLid, endLid, isSigned);
        }
    }
}

inline bool isBinopOverflowFree(const RangeState& st, const AstPool& ast, const SemaResult& sema,
                                const StringPool& strings, NodeId lhsN, NodeId rhsN, TokenKind op, TypeId ty)
{
    bool isSigned = false;
    uint32_t bits = 0;
    if (!intTypeInfo(sema.types, ty, isSigned, bits)) {
        return false;
    }
    if (!isSideEffectFreeExpr(ast, sema, lhsN) || !isSideEffectFreeExpr(ast, sema, rhsN)) {
        return false;
    }
    if (op == TokenKind::Minus && !isSigned && ast.kinds[lhsN] == NodeKind::IdentExpr
        && sema.nodeTargetKinds[lhsN] == TargetKind::Local && ast.kinds[rhsN] == NodeKind::IdentExpr
        && sema.nodeTargetKinds[rhsN] == TargetKind::Local) {
        if (st.isGeLocal(sema.nodeTargets[lhsN], sema.nodeTargets[rhsN])) {
            return true;
        }
    }
    // Width-independent relational proofs: i < y implies i + 1 <= y <= T::MAX. y < i implies i - 1 >= y >= T::MIN.
    if (op == TokenKind::Plus) {
        uint64_t cval = 0;
        if (ast.kinds[lhsN] == NodeKind::IdentExpr && sema.nodeTargetKinds[lhsN] == TargetKind::Local
            && tryEvalConstInt(ast, sema, strings, rhsN, cval) && cval == 1ULL
            && st.hasAnyUpperLtRel(sema.nodeTargets[lhsN], isSigned)) {
            return true;
        }
        if (ast.kinds[rhsN] == NodeKind::IdentExpr && sema.nodeTargetKinds[rhsN] == TargetKind::Local
            && tryEvalConstInt(ast, sema, strings, lhsN, cval) && cval == 1ULL
            && st.hasAnyUpperLtRel(sema.nodeTargets[rhsN], isSigned)) {
            return true;
        }
    }
    if (op == TokenKind::Minus) {
        uint64_t cval = 0;
        if (ast.kinds[lhsN] == NodeKind::IdentExpr && sema.nodeTargetKinds[lhsN] == TargetKind::Local
            && tryEvalConstInt(ast, sema, strings, rhsN, cval) && cval == 1ULL
            && st.hasAnyLowerGtRel(sema.nodeTargets[lhsN], isSigned)) {
            return true;
        }
    }
    const uint32_t pbits = proofBits(st, sema.types, ty, bits);
    const IntRange rl = evalExprRange(st, ast, sema, strings, lhsN);
    const IntRange rr = evalExprRange(st, ast, sema, strings, rhsN);
    if (!rl.valid || !rr.valid || rl.isSigned != isSigned || rr.isSigned != isSigned || rl.bits != bits
        || rr.bits != bits) {
        return false;
    }
    if (op == TokenKind::Plus) {
        if (isSigned) {
            int64_t lo = 0, hi = 0;
            return checkedAddI64(rl.loS, rr.loS, lo) && checkedAddI64(rl.hiS, rr.hiS, hi) && lo >= typeMinI64(pbits)
                && hi <= typeMaxI64(pbits);
        }
        uint64_t hi = 0;
        return checkedAddU64(rl.hiU, rr.hiU, hi) && hi <= typeMaxU64(pbits);
    }
    if (op == TokenKind::Minus) {
        if (isSigned) {
            int64_t lo = 0, hi = 0;
            return checkedSubI64(rl.loS, rr.hiS, lo) && checkedSubI64(rl.hiS, rr.loS, hi) && lo >= typeMinI64(pbits)
                && hi <= typeMaxI64(pbits);
        }
        uint64_t lo = 0;
        return checkedSubU64(rl.loU, rr.hiU, lo);
    }
    if (op == TokenKind::Star) {
        if (isSigned) {
            int64_t p1 = 0, p2 = 0, p3 = 0, p4 = 0;
            if (!checkedMulI64(rl.loS, rr.loS, p1) || !checkedMulI64(rl.loS, rr.hiS, p2)
                || !checkedMulI64(rl.hiS, rr.loS, p3) || !checkedMulI64(rl.hiS, rr.hiS, p4)) {
                return false;
            }
            const int64_t tmin = typeMinI64(pbits);
            const int64_t tmax = typeMaxI64(pbits);
            return p1 >= tmin && p1 <= tmax && p2 >= tmin && p2 <= tmax && p3 >= tmin && p3 <= tmax && p4 >= tmin
                && p4 <= tmax;
        }
        uint64_t hi = 0;
        return checkedMulU64(rl.hiU, rr.hiU, hi) && hi <= typeMaxU64(pbits);
    }
    return false;
}

inline bool isDivRemSafe(const RangeState& st, const AstPool& ast, const SemaResult& sema, const StringPool& strings,
                         NodeId lhsN, NodeId rhsN, TypeId ty)
{
    bool isSigned = false;
    uint32_t bits = 0;
    if (!intTypeInfo(sema.types, ty, isSigned, bits)) {
        return false;
    }
    if (!isSideEffectFreeExpr(ast, sema, lhsN) || !isSideEffectFreeExpr(ast, sema, rhsN)) {
        return false;
    }
    const IntRange rr = evalExprRange(st, ast, sema, strings, rhsN);
    if (!rr.valid || rr.isSigned != isSigned || rr.bits != bits || !rr.nonZero) {
        return false;
    }
    if (!isSigned) {
        return true;
    }
    if (rr.notNegOne) {
        return true;
    }
    const uint32_t pbits = proofBits(st, sema.types, ty, bits);
    const IntRange rl = evalExprRange(st, ast, sema, strings, lhsN);
    return rl.valid && rl.isSigned && rl.bits == bits && rl.loS > typeMinI64(pbits);
}

inline bool isNegOverflowFree(const RangeState& st, const AstPool& ast, const SemaResult& sema,
                              const StringPool& strings, NodeId innerN, TypeId ty)
{
    bool isSigned = false;
    uint32_t bits = 0;
    if (!intTypeInfo(sema.types, ty, isSigned, bits) || !isSigned) {
        return false;
    }
    if (!isSideEffectFreeExpr(ast, sema, innerN)) {
        return false;
    }
    const uint32_t pbits = proofBits(st, sema.types, ty, bits);
    const IntRange ir = evalExprRange(st, ast, sema, strings, innerN);
    return ir.valid && ir.isSigned && ir.bits == bits && ir.loS > typeMinI64(pbits);
}

inline bool isExprTrapFree(const RangeState& st, const AstPool& ast, const SemaResult& sema, const StringPool& strings,
                           NodeId id, uint32_t depth = 0)
{
    if (id == kInvalidNode || depth > 20U) {
        return false;
    }
    const NodeKind nk = ast.kinds[id];
    if (nk == NodeKind::LiteralExpr || nk == NodeKind::DotVariantExpr || nk == NodeKind::EmbedExpr) {
        return true;
    }
    if (nk == NodeKind::IdentExpr) {
        const TargetKind tk = sema.nodeTargetKinds[id];
        return tk == TargetKind::Local || tk == TargetKind::Const || tk == TargetKind::ConstParam;
    }
    if (nk == NodeKind::UnaryExpr) {
        const auto op = static_cast<TokenKind>(ast.c[id]);
        if (op == TokenKind::Bang || op == TokenKind::Tilde) {
            return isExprTrapFree(st, ast, sema, strings, ast.a[id], depth + 1U);
        }
        if (op == TokenKind::Minus) {
            uint64_t dummy = 0;
            if (tryEvalConstInt(ast, sema, strings, id, dummy)) {
                return true;
            }
            return isExprTrapFree(st, ast, sema, strings, ast.a[id], depth + 1U)
                && isNegOverflowFree(st, ast, sema, strings, ast.a[id], sema.nodeTypes[id]);
        }
        return false;
    }
    if (nk == NodeKind::BinaryExpr) {
        const auto op = static_cast<TokenKind>(ast.c[id]);
        const NodeId lhs = ast.a[id];
        const NodeId rhs = ast.b[id];
        if (!isExprTrapFree(st, ast, sema, strings, lhs, depth + 1U)
            || !isExprTrapFree(st, ast, sema, strings, rhs, depth + 1U)) {
            return false;
        }
        switch (op) {
        case TokenKind::EqEq:
        case TokenKind::BangEq:
        case TokenKind::Lt:
        case TokenKind::LtEq:
        case TokenKind::Gt:
        case TokenKind::GtEq:
        case TokenKind::KwAnd:
        case TokenKind::KwOr:
        case TokenKind::Amp:
        case TokenKind::Pipe:
        case TokenKind::Caret:
        case TokenKind::Shl:
        case TokenKind::Shr:
        case TokenKind::PlusPercent:
        case TokenKind::MinusPercent:
        case TokenKind::StarPercent:
        case TokenKind::PlusPipe:
        case TokenKind::MinusPipe:
            return true;
        case TokenKind::Plus:
        case TokenKind::Minus:
        case TokenKind::Star:
            return isBinopOverflowFree(st, ast, sema, strings, lhs, rhs, op, sema.nodeTypes[lhs]);
        case TokenKind::Slash:
        case TokenKind::Percent:
            return isDivRemSafe(st, ast, sema, strings, lhs, rhs, sema.nodeTypes[lhs]);
        default:
            return false;
        }
    }
    if (nk == NodeKind::CallExpr) {
        const TargetKind tk = sema.nodeTargetKinds[id];
        const bool okCall = tk == TargetKind::SliceLen || tk == TargetKind::VecLen || tk == TargetKind::StringLen
            || tk == TargetKind::TempVecLen || tk == TargetKind::TempStrLen || tk == TargetKind::BuiltinCastFrom
            || tk == TargetKind::BuiltinCastTrunc || tk == TargetKind::BuiltinSizeOf || tk == TargetKind::BuiltinAlignOf
            || tk == TargetKind::DistinctRaw || tk == TargetKind::DistinctNew;
        if (!okCall) {
            return false;
        }
        const uint32_t s = ast.a[id];
        const uint32_t c = ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId arg = listItem(ast, s, i);
            if ((ast.flags[arg] & kFlagInout) != 0) {
                return false;
            }
            if (!isExprTrapFree(st, ast, sema, strings, ast.a[arg], depth + 1U)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

inline uint32_t resolveIdentLid(const AstPool& ast, const SemaResult& sema, NodeId expr, uint32_t resultLid,
                                uint32_t resultValLid)
{
    if (expr != kInvalidNode && ast.kinds[expr] == NodeKind::IdentExpr
        && sema.nodeTargetKinds[expr] == TargetKind::Local) {
        const uint32_t lid = sema.nodeTargets[expr];
        if (resultLid != 0 && lid == resultLid && resultValLid != 0) {
            return resultValLid;
        }
        return lid;
    }
    return 0;
}

inline bool proveCmp(const RangeState& st, const AstPool& ast, const SemaResult& sema, const StringPool& strings,
                     NodeId lhs, NodeId rhs, TokenKind op, uint32_t resultLid, const IntRange& resultRange,
                     uint32_t resultValLid)
{
    const TypeId lty = unwrapDistinct(sema.types, sema.nodeTypes[lhs]);
    const TypeId rty = unwrapDistinct(sema.types, sema.nodeTypes[rhs]);
    if (lty != rty) {
        return false;
    }
    bool isSigned = false;
    uint32_t bits = 0;
    if (!intTypeInfo(sema.types, lty, isSigned, bits)) {
        return false;
    }
    const uint32_t llid = resolveIdentLid(ast, sema, lhs, resultLid, resultValLid);
    const uint32_t rlid = resolveIdentLid(ast, sema, rhs, resultLid, resultValLid);
    if (llid != 0 && rlid != 0) {
        if (op == TokenKind::Lt && st.isLtLocal(llid, rlid, isSigned)) {
            return true;
        }
        if (op == TokenKind::LtEq && st.isLeLocal(llid, rlid, isSigned)) {
            return true;
        }
        if (op == TokenKind::Gt && st.isLtLocal(rlid, llid, isSigned)) {
            return true;
        }
        if (op == TokenKind::GtEq && st.isLeLocal(rlid, llid, isSigned)) {
            return true;
        }
        if (op == TokenKind::EqEq && st.isEqLocal(llid, rlid)) {
            return true;
        }
        if (op == TokenKind::BangEq && st.isNeLocal(llid, rlid)) {
            return true;
        }
    }
    if (!isSigned) {
        if (op == TokenKind::Lt && llid != 0) {
            const uint32_t slid = resolveLenExprSliceLid(st, ast, sema, rhs);
            if (slid != 0 && st.isWindowProven(slid, llid, 0ULL, 1ULL)) {
                return true;
            }
        }
        if (op == TokenKind::GtEq) {
            const uint32_t slid = resolveLenExprSliceLid(st, ast, sema, lhs);
            uint64_t rk = 0;
            if (slid != 0 && tryEvalConstInt(ast, sema, strings, rhs, rk) && (rk == 0 || st.hasMinLen(slid, rk))) {
                return true;
            }
        }
        if (op == TokenKind::LtEq) {
            const uint32_t slid = resolveLenExprSliceLid(st, ast, sema, rhs);
            uint64_t lk = 0;
            if (slid != 0 && tryEvalConstInt(ast, sema, strings, lhs, lk) && (lk == 0 || st.hasMinLen(slid, lk))) {
                return true;
            }
        }
    }
    const IntRange rl = evalExprRange(st, ast, sema, strings, lhs, resultLid, resultRange);
    const IntRange rr = evalExprRange(st, ast, sema, strings, rhs, resultLid, resultRange);
    if (!rl.valid || !rr.valid || rl.isSigned != isSigned || rr.isSigned != isSigned || rl.bits != bits
        || rr.bits != bits) {
        return false;
    }
    if (isSigned) {
        switch (op) {
        case TokenKind::Lt:
            return rl.hiS < rr.loS;
        case TokenKind::LtEq:
            return rl.hiS <= rr.loS;
        case TokenKind::Gt:
            return rl.loS > rr.hiS;
        case TokenKind::GtEq:
            return rl.loS >= rr.hiS;
        case TokenKind::EqEq:
            return rl.loS == rl.hiS && rr.loS == rr.hiS && rl.loS == rr.loS;
        case TokenKind::BangEq:
            return rl.hiS < rr.loS || rl.loS > rr.hiS || (rl.nonZero && rr.loS == 0 && rr.hiS == 0)
                || (rr.nonZero && rl.loS == 0 && rl.hiS == 0) || (rl.notNegOne && rr.loS == -1 && rr.hiS == -1)
                || (rr.notNegOne && rl.loS == -1 && rl.hiS == -1);
        default:
            return false;
        }
    }
    switch (op) {
    case TokenKind::Lt:
        return rl.hiU < rr.loU;
    case TokenKind::LtEq:
        return rl.hiU <= rr.loU;
    case TokenKind::Gt:
        return rl.loU > rr.hiU;
    case TokenKind::GtEq:
        return rl.loU >= rr.hiU;
    case TokenKind::EqEq:
        return rl.loU == rl.hiU && rr.loU == rr.hiU && rl.loU == rr.loU;
    case TokenKind::BangEq:
        return rl.hiU < rr.loU || rl.loU > rr.hiU || (rl.nonZero && rr.hiU == 0) || (rr.nonZero && rl.hiU == 0);
    default:
        return false;
    }
}

inline bool isCondProvenDepth(const RangeState& st, const AstPool& ast, const SemaResult& sema,
                              const StringPool& strings, NodeId condNode, bool negated, uint32_t resultLid,
                              const IntRange& resultRange, uint32_t resultValLid, uint32_t depth)
{
    if (condNode == kInvalidNode || depth > 16U) {
        return false;
    }
    const NodeKind nk = ast.kinds[condNode];
    if (nk == NodeKind::LiteralExpr) {
        const auto ltk = static_cast<TokenKind>(ast.c[condNode]);
        if (ltk == TokenKind::KwTrue) {
            return !negated;
        }
        if (ltk == TokenKind::KwFalse) {
            return negated;
        }
        return false;
    }
    if (nk == NodeKind::UnaryExpr) {
        if (static_cast<TokenKind>(ast.c[condNode]) == TokenKind::Bang) {
            return isCondProvenDepth(st, ast, sema, strings, ast.a[condNode], !negated, resultLid, resultRange,
                                     resultValLid, depth + 1U);
        }
        return false;
    }
    if (nk != NodeKind::BinaryExpr) {
        return false;
    }
    const auto op = static_cast<TokenKind>(ast.c[condNode]);
    const NodeId lhs = ast.a[condNode];
    const NodeId rhs = ast.b[condNode];
    if (!negated && op == TokenKind::KwAnd) {
        return isCondProvenDepth(st, ast, sema, strings, lhs, false, resultLid, resultRange, resultValLid, depth + 1U)
            && isCondProvenDepth(st, ast, sema, strings, rhs, false, resultLid, resultRange, resultValLid, depth + 1U);
    }
    if (!negated && op == TokenKind::KwOr) {
        return isCondProvenDepth(st, ast, sema, strings, lhs, false, resultLid, resultRange, resultValLid, depth + 1U)
            || isCondProvenDepth(st, ast, sema, strings, rhs, false, resultLid, resultRange, resultValLid, depth + 1U);
    }
    if (negated && op == TokenKind::KwOr) {
        return isCondProvenDepth(st, ast, sema, strings, lhs, true, resultLid, resultRange, resultValLid, depth + 1U)
            && isCondProvenDepth(st, ast, sema, strings, rhs, true, resultLid, resultRange, resultValLid, depth + 1U);
    }
    if (negated && op == TokenKind::KwAnd) {
        return isCondProvenDepth(st, ast, sema, strings, lhs, true, resultLid, resultRange, resultValLid, depth + 1U)
            || isCondProvenDepth(st, ast, sema, strings, rhs, true, resultLid, resultRange, resultValLid, depth + 1U);
    }
    TokenKind effOp = op;
    if (negated) {
        switch (op) {
        case TokenKind::Lt:
            effOp = TokenKind::GtEq;
            break;
        case TokenKind::LtEq:
            effOp = TokenKind::Gt;
            break;
        case TokenKind::Gt:
            effOp = TokenKind::LtEq;
            break;
        case TokenKind::GtEq:
            effOp = TokenKind::Lt;
            break;
        case TokenKind::EqEq:
            effOp = TokenKind::BangEq;
            break;
        case TokenKind::BangEq:
            effOp = TokenKind::EqEq;
            break;
        default:
            return false;
        }
    } else if (op != TokenKind::Lt && op != TokenKind::LtEq && op != TokenKind::Gt && op != TokenKind::GtEq
               && op != TokenKind::EqEq && op != TokenKind::BangEq) {
        return false;
    }
    return proveCmp(st, ast, sema, strings, lhs, rhs, effOp, resultLid, resultRange, resultValLid);
}

inline bool isCondProvenTrue(const RangeState& st, const AstPool& ast, const SemaResult& sema,
                             const StringPool& strings, NodeId condNode, uint32_t resultLid = 0,
                             const IntRange& resultRange = IntRange{}, uint32_t resultValLid = 0)
{
    if (!isExprTrapFree(st, ast, sema, strings, condNode)) {
        return false;
    }
    return isCondProvenDepth(st, ast, sema, strings, condNode, false, resultLid, resultRange, resultValLid, 0U);
}

inline bool isBlockDiverging(const AstPool& ast, const SemaResult& sema, NodeId blk)
{
    if (blk == kInvalidNode) {
        return false;
    }
    if (sema.nodeTypes[blk] == kNeverType) {
        return true;
    }
    if (ast.kinds[blk] != NodeKind::Block) {
        return false;
    }
    const uint32_t stS = ast.a[blk];
    const uint32_t stC = ast.b[blk];
    if (stC == 0U) {
        return false;
    }
    const NodeId last = listItem(ast, stS, stC - 1U);
    const NodeKind lk = ast.kinds[last];
    if (lk == NodeKind::ReturnStmt || lk == NodeKind::BreakStmt || lk == NodeKind::ContinueStmt) {
        return true;
    }
    if (lk == NodeKind::ExprStmt) {
        const NodeId e = ast.a[last];
        if (e != kInvalidNode) {
            if (sema.nodeTypes[e] == kNeverType) {
                return true;
            }
            if (ast.kinds[e] == NodeKind::CallExpr && sema.nodeTargetKinds[e] == TargetKind::BuiltinAssert
                && ast.b[e] == 1U) {
                const NodeId arg = listItem(ast, ast.a[e], 0U);
                const NodeId ae = (arg != kInvalidNode) ? ast.a[arg] : kInvalidNode;
                if (ae != kInvalidNode && ast.kinds[ae] == NodeKind::LiteralExpr
                    && static_cast<TokenKind>(ast.c[ae]) == TokenKind::KwFalse) {
                    return true;
                }
            }
        }
    }
    return false;
}

inline void invalidatePatternLocals(RangeState& st, const AstPool& ast, const SemaResult& sema, NodeId pat)
{
    if (pat == kInvalidNode) {
        return;
    }
    if (sema.nodeTargetKinds[pat] == TargetKind::Local) {
        st.invalidateLocal(sema.nodeTargets[pat]);
        return;
    }
    const NodeKind pk = ast.kinds[pat];
    if (pk == NodeKind::PatternPath || pk == NodeKind::PatternDotVariant || pk == NodeKind::PatternTuple
        || pk == NodeKind::PatternOr) {
        for (uint32_t i = 0; i < ast.b[pat]; ++i) {
            invalidatePatternLocals(st, ast, sema, listItem(ast, ast.a[pat], i));
        }
    } else if (pk == NodeKind::PatternStruct) {
        for (uint32_t i = 0; i < ast.b[pat]; ++i) {
            const NodeId pf = listItem(ast, ast.a[pat], i);
            if (pf != kInvalidNode) {
                invalidatePatternLocals(st, ast, sema, ast.a[pf]);
            }
        }
    }
}

inline void invalidateMutatedInExpr(RangeState& st, const AstPool& ast, const SemaResult& sema, NodeId id,
                                    bool hasClosures)
{
    if (id == kInvalidNode) {
        return;
    }
    const NodeKind nk = ast.kinds[id];
    switch (nk) {
    case NodeKind::LiteralExpr:
    case NodeKind::IdentExpr:
    case NodeKind::DotVariantExpr:
    case NodeKind::EmbedExpr:
        return;
    case NodeKind::UnaryExpr:
    case NodeKind::MoveExpr:
    case NodeKind::FieldExpr:
    case NodeKind::TupleIndexExpr:
    case NodeKind::TryExpr:
    case NodeKind::FailExpr:
        invalidateMutatedInExpr(st, ast, sema, ast.a[id], hasClosures);
        return;
    case NodeKind::BinaryExpr:
    case NodeKind::CoalesceExpr:
    case NodeKind::RangeExpr:
    case NodeKind::IndexExpr:
    case NodeKind::CatchExpr:
        invalidateMutatedInExpr(st, ast, sema, ast.a[id], hasClosures);
        invalidateMutatedInExpr(st, ast, sema, ast.b[id], hasClosures);
        return;
    case NodeKind::GenericApplyExpr:
        invalidateMutatedInExpr(st, ast, sema, ast.c[id], hasClosures);
        return;
    case NodeKind::TrustExpr:
    case NodeKind::LoopExpr:
        invalidateMutatedInBlock(st, ast, sema, ast.a[id], hasClosures);
        return;
    case NodeKind::Block:
        invalidateMutatedInBlock(st, ast, sema, id, hasClosures);
        return;
    case NodeKind::IfExpr:
        invalidateMutatedInExpr(st, ast, sema, ast.a[id], hasClosures);
        invalidateMutatedInBlock(st, ast, sema, ast.b[id], hasClosures);
        if (ast.c[id] != kInvalidNode) {
            if (ast.kinds[ast.c[id]] == NodeKind::Block) {
                invalidateMutatedInBlock(st, ast, sema, ast.c[id], hasClosures);
            } else {
                invalidateMutatedInExpr(st, ast, sema, ast.c[id], hasClosures);
            }
        }
        return;
    case NodeKind::MatchExpr:
        invalidateMutatedInExpr(st, ast, sema, ast.c[id], hasClosures);
        for (uint32_t i = 0; i < ast.b[id]; ++i) {
            const NodeId arm = listItem(ast, ast.a[id], i);
            invalidateMutatedInExpr(st, ast, sema, ast.b[arm], hasClosures);
            const NodeId body = ast.c[arm];
            if (body != kInvalidNode) {
                if (ast.kinds[body] == NodeKind::Block) {
                    invalidateMutatedInBlock(st, ast, sema, body, hasClosures);
                } else {
                    invalidateMutatedInExpr(st, ast, sema, body, hasClosures);
                }
            }
        }
        return;
    case NodeKind::StructLitExpr:
        for (uint32_t i = 0; i < ast.b[id]; ++i) {
            const NodeId fi = listItem(ast, ast.a[id], i);
            invalidateMutatedInExpr(st, ast, sema, ast.a[fi], hasClosures);
        }
        if (ast.d[id] != kInvalidNode) {
            invalidateMutatedInExpr(st, ast, sema, ast.d[id], hasClosures);
        }
        return;
    case NodeKind::TupleExpr:
    case NodeKind::ArrayExpr:
        for (uint32_t i = 0; i < ast.b[id]; ++i) {
            invalidateMutatedInExpr(st, ast, sema, listItem(ast, ast.a[id], i), hasClosures);
        }
        return;
    case NodeKind::LambdaExpr: {
        const NodeId lbody = ast.d[id];
        if (lbody != kInvalidNode) {
            if (ast.kinds[lbody] == NodeKind::Block) {
                invalidateMutatedInBlock(st, ast, sema, lbody, hasClosures);
            } else {
                invalidateMutatedInExpr(st, ast, sema, lbody, hasClosures);
            }
        }
        return;
    }
    case NodeKind::CallExpr: {
        invalidateMutatedInExpr(st, ast, sema, ast.c[id], hasClosures);
        const TargetKind tk = sema.nodeTargetKinds[id];
        if (tk == TargetKind::ClosureCall || tk == TargetKind::CapCall || (tk == TargetKind::Fn && hasClosures)) {
            st.clear();
            return;
        }
        for (uint32_t i = 0; i < ast.b[id]; ++i) {
            const NodeId arg = listItem(ast, ast.a[id], i);
            const NodeId ae = ast.a[arg];
            if ((ast.flags[arg] & kFlagInout) != 0) {
                const uint32_t root = placeRootLocal(ast, sema, ae);
                if (root != 0) {
                    st.invalidateLocal(root);
                } else if (!isIndexedPlace(ast, ae)) {
                    st.clear();
                }
            }
            invalidateMutatedInExpr(st, ast, sema, ae, hasClosures);
        }
        if (tk == TargetKind::TableEach) {
            const uint32_t ti = sema.nodeTargets[id];
            if (ti < sema.tableEaches.size()) {
                invalidateMutatedInExpr(st, ast, sema, sema.tableEaches[ti].tableExpr, hasClosures);
                const NodeId lam = sema.tableEaches[ti].lambdaExpr;
                if (lam != kInvalidNode && sema.nodeTargetKinds[lam] == TargetKind::Lambda) {
                    const NodeId lbody = ast.d[sema.lambdas[sema.nodeTargets[lam]].exprNode];
                    if (lbody != kInvalidNode) {
                        if (ast.kinds[lbody] == NodeKind::Block) {
                            invalidateMutatedInBlock(st, ast, sema, lbody, hasClosures);
                        } else {
                            invalidateMutatedInExpr(st, ast, sema, lbody, hasClosures);
                        }
                    }
                }
            }
        }
        return;
    }
    default:
        st.clear();
        return;
    }
}

inline void invalidateMutatedInBlock(RangeState& st, const AstPool& ast, const SemaResult& sema, NodeId blk,
                                     bool hasClosures)
{
    if (blk == kInvalidNode) {
        return;
    }
    const uint32_t stS = ast.a[blk];
    const uint32_t stC = ast.b[blk];
    for (uint32_t i = 0; i < stC; ++i) {
        const NodeId snode = listItem(ast, stS, i);
        const NodeKind k = ast.kinds[snode];
        switch (k) {
        case NodeKind::LetStmt:
            invalidatePatternLocals(st, ast, sema, ast.a[snode]);
            invalidateMutatedInExpr(st, ast, sema, ast.c[snode], hasClosures);
            break;
        case NodeKind::VarStmt:
            st.invalidateLocal(sema.nodeTargets[snode]);
            invalidateMutatedInExpr(st, ast, sema, ast.b[snode], hasClosures);
            break;
        case NodeKind::AssignStmt: {
            const uint32_t root = placeRootLocal(ast, sema, ast.a[snode]);
            if (root != 0) {
                st.invalidateLocal(root);
            } else if (!isIndexedPlace(ast, ast.a[snode])) {
                st.clear();
            }
            invalidateMutatedInExpr(st, ast, sema, ast.a[snode], hasClosures);
            invalidateMutatedInExpr(st, ast, sema, ast.b[snode], hasClosures);
            break;
        }
        case NodeKind::ForStmt:
            invalidatePatternLocals(st, ast, sema, ast.a[snode]);
            invalidateMutatedInExpr(st, ast, sema, ast.b[snode], hasClosures);
            invalidateMutatedInBlock(st, ast, sema, ast.c[snode], hasClosures);
            break;
        case NodeKind::WithStmt:
            for (uint32_t bi = 0; bi < ast.b[snode]; ++bi) {
                const NodeId bind = listItem(ast, ast.a[snode], bi);
                if (bind != kInvalidNode && bind < ast.a.size() && bind < sema.nodeTargetKinds.size()) {
                    const TargetKind btk = sema.nodeTargetKinds[bind];
                    if (btk == TargetKind::WithAllocBind || sema.nodeTargets[bind] == kCapScratch) {
                        const uint32_t root = placeRootLocal(ast, sema, ast.a[bind]);
                        if (root != 0U) {
                            st.invalidateLocal(root);
                        } else {
                            st.clear();
                        }
                    }
                    if (ast.d[bind] != kInvalidNode) {
                        invalidateMutatedInBlock(st, ast, sema, ast.d[bind], hasClosures);
                    }
                    invalidateMutatedInExpr(st, ast, sema, ast.a[bind], hasClosures);
                }
            }
            invalidateMutatedInBlock(st, ast, sema, ast.c[snode], hasClosures);
            break;
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ExprStmt:
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt:
            invalidateMutatedInExpr(st, ast, sema, ast.a[snode], hasClosures);
            break;
        case NodeKind::ScopeStmt:
            invalidateMutatedInBlock(st, ast, sema, ast.a[snode], hasClosures);
            break;
        case NodeKind::WeakStmt:
            invalidateMutatedInExpr(st, ast, sema, ast.a[snode], hasClosures);
            invalidateMutatedInBlock(st, ast, sema, ast.b[snode], hasClosures);
            invalidateMutatedInBlock(st, ast, sema, ast.c[snode], hasClosures);
            break;
        case NodeKind::ContinueStmt:
            break;
        case NodeKind::Block:
            invalidateMutatedInBlock(st, ast, sema, snode, hasClosures);
            break;
        default:
            st.clear();
            break;
        }
    }
}

inline bool isLocalMutatedInBlock(const AstPool& ast, const SemaResult& sema, NodeId blk, uint32_t targetLid,
                                  bool hasClosures = true);

inline bool isLocalMutatedInExpr(const AstPool& ast, const SemaResult& sema, NodeId id, uint32_t targetLid,
                                 bool hasClosures = true)
{
    if (id == kInvalidNode || targetLid == 0) {
        return false;
    }
    switch (ast.kinds[id]) {
    case NodeKind::LiteralExpr:
    case NodeKind::IdentExpr:
    case NodeKind::DotVariantExpr:
    case NodeKind::EmbedExpr:
        return false;
    case NodeKind::UnaryExpr:
    case NodeKind::MoveExpr:
    case NodeKind::FieldExpr:
    case NodeKind::TupleIndexExpr:
    case NodeKind::TryExpr:
    case NodeKind::FailExpr:
        return isLocalMutatedInExpr(ast, sema, ast.a[id], targetLid, hasClosures);
    case NodeKind::BinaryExpr:
    case NodeKind::CoalesceExpr:
    case NodeKind::RangeExpr:
    case NodeKind::IndexExpr:
    case NodeKind::CatchExpr:
        return isLocalMutatedInExpr(ast, sema, ast.a[id], targetLid, hasClosures)
            || isLocalMutatedInExpr(ast, sema, ast.b[id], targetLid, hasClosures);
    case NodeKind::Block:
        return isLocalMutatedInBlock(ast, sema, id, targetLid, hasClosures);
    case NodeKind::LoopExpr:
    case NodeKind::TrustExpr:
        return isLocalMutatedInBlock(ast, sema, ast.a[id], targetLid, hasClosures);
    case NodeKind::IfExpr:
        if (isLocalMutatedInExpr(ast, sema, ast.a[id], targetLid, hasClosures)
            || isLocalMutatedInBlock(ast, sema, ast.b[id], targetLid, hasClosures)) {
            return true;
        }
        if (ast.c[id] != kInvalidNode) {
            return (ast.kinds[ast.c[id]] == NodeKind::Block)
                ? isLocalMutatedInBlock(ast, sema, ast.c[id], targetLid, hasClosures)
                : isLocalMutatedInExpr(ast, sema, ast.c[id], targetLid, hasClosures);
        }
        return false;
    case NodeKind::CallExpr: {
        if (isLocalMutatedInExpr(ast, sema, ast.c[id], targetLid, hasClosures)) {
            return true;
        }
        const TargetKind tk = sema.nodeTargetKinds[id];
        if (tk == TargetKind::ClosureCall || tk == TargetKind::CapCall || (tk == TargetKind::Fn && hasClosures)) {
            return true;
        }
        for (uint32_t i = 0; i < ast.b[id]; ++i) {
            const NodeId arg = listItem(ast, ast.a[id], i);
            const NodeId ae = ast.a[arg];
            if ((ast.flags[arg] & kFlagInout) != 0 && placeRootLocal(ast, sema, ae) == targetLid) {
                return true;
            }
            if (isLocalMutatedInExpr(ast, sema, ae, targetLid, hasClosures)) {
                return true;
            }
        }
        if (tk == TargetKind::TableEach) {
            const uint32_t ti = sema.nodeTargets[id];
            if (ti < sema.tableEaches.size()) {
                if (isLocalMutatedInExpr(ast, sema, sema.tableEaches[ti].tableExpr, targetLid, hasClosures)) {
                    return true;
                }
                const NodeId lam = sema.tableEaches[ti].lambdaExpr;
                if (lam != kInvalidNode && sema.nodeTargetKinds[lam] == TargetKind::Lambda) {
                    const NodeId lbody = ast.d[sema.lambdas[sema.nodeTargets[lam]].exprNode];
                    if (lbody != kInvalidNode) {
                        return (ast.kinds[lbody] == NodeKind::Block)
                            ? isLocalMutatedInBlock(ast, sema, lbody, targetLid, hasClosures)
                            : isLocalMutatedInExpr(ast, sema, lbody, targetLid, hasClosures);
                    }
                }
            }
            return true;
        }
        return false;
    }
    default:
        return true;
    }
}

inline bool isLocalMutatedInBlock(const AstPool& ast, const SemaResult& sema, NodeId blk, uint32_t targetLid,
                                  bool hasClosures)
{
    if (blk == kInvalidNode || targetLid == 0) {
        return false;
    }
    for (uint32_t i = 0; i < ast.b[blk]; ++i) {
        const NodeId snode = listItem(ast, ast.a[blk], i);
        switch (ast.kinds[snode]) {
        case NodeKind::LetStmt:
            if (isLocalMutatedInExpr(ast, sema, ast.c[snode], targetLid, hasClosures)) {
                return true;
            }
            break;
        case NodeKind::VarStmt:
            if (sema.nodeTargets[snode] == targetLid
                || isLocalMutatedInExpr(ast, sema, ast.b[snode], targetLid, hasClosures)) {
                return true;
            }
            break;
        case NodeKind::AssignStmt:
            if (placeRootLocal(ast, sema, ast.a[snode]) == targetLid
                || isLocalMutatedInExpr(ast, sema, ast.a[snode], targetLid, hasClosures)
                || isLocalMutatedInExpr(ast, sema, ast.b[snode], targetLid, hasClosures)) {
                return true;
            }
            break;
        case NodeKind::ForStmt:
            if (isLocalMutatedInExpr(ast, sema, ast.b[snode], targetLid, hasClosures)
                || isLocalMutatedInBlock(ast, sema, ast.c[snode], targetLid, hasClosures)) {
                return true;
            }
            break;
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ExprStmt:
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt:
            if (isLocalMutatedInExpr(ast, sema, ast.a[snode], targetLid, hasClosures)) {
                return true;
            }
            break;
        case NodeKind::Block:
            if (isLocalMutatedInBlock(ast, sema, snode, targetLid, hasClosures)) {
                return true;
            }
            break;
        case NodeKind::ContinueStmt:
            break;
        default:
            return true;
        }
    }
    return false;
}

} // namespace RangeDetail

} // namespace Stria
