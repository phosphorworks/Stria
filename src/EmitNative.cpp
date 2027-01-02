// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "EmitNative.h"

#include "Dwarf5.h"
#include "EmitAarch64.h"
#include "EmitWasm32.h"
#include "NativeUtil.h"
#include "ObjectFormats.h"
#include "Rvsdg.h"
#include "SpirvEmit.h"

#include <algorithm>
#include <array>
#include <bit>
#include <limits>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace Stria {

namespace EmitNativeDetail {

using NativeUtil::alignUpU32;
using NativeUtil::parseF64Literal;
using NativeUtil::parseU64Literal;
using NativeUtil::unquoteStringLit;

constexpr uint8_t kRax = 0;
constexpr uint8_t kRcx = 1;
constexpr uint8_t kRdx = 2;
constexpr uint8_t kRbx = 3;
constexpr uint8_t kRsp = 4;
constexpr uint8_t kRbp = 5;
constexpr uint8_t kRsi = 6;
constexpr uint8_t kRdi = 7;
constexpr uint8_t kR8 = 8;
constexpr uint8_t kR9 = 9;
constexpr uint8_t kR10 = 10;
constexpr uint8_t kR11 = 11;
constexpr uint8_t kR12 = 12;

constexpr uint8_t kCcNo = 0x1;
constexpr uint8_t kCcB = 0x2;
constexpr uint8_t kCcAe = 0x3;
constexpr uint8_t kCcE = 0x4;
constexpr uint8_t kCcNe = 0x5;
constexpr uint8_t kCcBe = 0x6;
constexpr uint8_t kCcA = 0x7;
constexpr uint8_t kCcS = 0x8;
constexpr uint8_t kCcNs = 0x9;
constexpr uint8_t kCcP = 0xA;
constexpr uint8_t kCcNp = 0xB;
constexpr uint8_t kCcL = 0xC;
constexpr uint8_t kCcGe = 0xD;
constexpr uint8_t kCcLe = 0xE;
constexpr uint8_t kCcG = 0xF;

constexpr uint32_t kInvalidLabelPos = 0xFFFFFFFFU;

constexpr uint32_t kLinuxX64SysWrite = 1U;
constexpr uint32_t kLinuxX64SysMmap = 9U;
constexpr uint32_t kLinuxX64SysExitGroup = 231U;
constexpr uint32_t kFreeBsdX64SysExit = 1U;
constexpr uint32_t kFreeBsdX64SysWrite = 4U;
constexpr uint32_t kFreeBsdX64SysMmap = 477U;

constexpr uint32_t kBssAllocHookOff = 0U; // 32 bytes: {ctx, alloc, realloc, free}
constexpr uint32_t kBssBumpCurOff = 32U; // 16 bytes: {cur, end}
constexpr uint32_t kBssStaticPoolOff = 48U;
constexpr uint32_t kBssStaticPoolBytes = 65536U;
constexpr uint32_t kBssTotalBytes = kBssStaticPoolOff + kBssStaticPoolBytes;

enum class X64Abi : uint8_t {
    SysVLinux = 0,
    SysVFreeBsd,
    SysVMacos,
    Win64,
};

struct X64LabelFixup
{
    uint32_t patchOffset = 0;
    uint32_t nextIpOffset = 0;
    uint32_t labelId = 0;
};

class X64Buf
{
public:
    std::vector<uint8_t> bytes;
    std::vector<uint32_t> labels;
    std::vector<X64LabelFixup> fixups;
    std::vector<X86RodataFixup> rodataFixups;
    std::vector<X86RodataFixup> rwFixups;

    uint32_t pos() const
    {
        return static_cast<uint32_t>(bytes.size());
    }

    uint32_t newLabel()
    {
        const uint32_t id = static_cast<uint32_t>(labels.size());
        labels.push_back(kInvalidLabelPos);
        return id;
    }

    void bindLabel(uint32_t lbl)
    {
        if (lbl < labels.size()) {
            labels[lbl] = pos();
        }
    }

    void u8(uint8_t b)
    {
        bytes.push_back(b);
    }

    void u32(uint32_t v)
    {
        u8(static_cast<uint8_t>(v & 0xFFU));
        u8(static_cast<uint8_t>((v >> 8U) & 0xFFU));
        u8(static_cast<uint8_t>((v >> 16U) & 0xFFU));
        u8(static_cast<uint8_t>((v >> 24U) & 0xFFU));
    }

    void i32(int32_t v)
    {
        u32(static_cast<uint32_t>(v));
    }

    void u64(uint64_t v)
    {
        u32(static_cast<uint32_t>(v & 0xFFFFFFFFULL));
        u32(static_cast<uint32_t>((v >> 32U) & 0xFFFFFFFFULL));
    }

    void rex(bool w, uint8_t reg, uint8_t rm)
    {
        const uint8_t r = (reg >= 8U) ? 4U : 0U;
        const uint8_t b = (rm >= 8U) ? 1U : 0U;
        if (w || r != 0U || b != 0U) {
            u8(static_cast<uint8_t>(0x40U | (w ? 8U : 0U) | r | b));
        }
    }

    void rexForce(bool w, uint8_t reg, uint8_t rm)
    {
        const uint8_t r = (reg >= 8U) ? 4U : 0U;
        const uint8_t b = (rm >= 8U) ? 1U : 0U;
        u8(static_cast<uint8_t>(0x40U | (w ? 8U : 0U) | r | b));
    }

    void modrm(uint8_t mod, uint8_t reg, uint8_t rm)
    {
        u8(static_cast<uint8_t>(((mod & 3U) << 6U) | ((reg & 7U) << 3U) | (rm & 7U)));
    }

    void memDisp(uint8_t reg, uint8_t base, int32_t disp)
    {
        const uint8_t baseLow = base & 7U;
        if (disp == 0 && baseLow != 5U) {
            modrm(0U, reg, base);
            if (baseLow == 4U) {
                u8(0x24U); // SIB for RSP/R12
            }
        } else if (disp >= -128 && disp <= 127) {
            modrm(1U, reg, base);
            if (baseLow == 4U) {
                u8(0x24U);
            }
            u8(static_cast<uint8_t>(disp));
        } else {
            modrm(2U, reg, base);
            if (baseLow == 4U) {
                u8(0x24U);
            }
            i32(disp);
        }
    }

    void pushReg(uint8_t r)
    {
        if (r >= 8U) {
            u8(0x41U);
        }
        u8(static_cast<uint8_t>(0x50U + (r & 7U)));
    }

    void popReg(uint8_t r)
    {
        if (r >= 8U) {
            u8(0x41U);
        }
        u8(static_cast<uint8_t>(0x58U + (r & 7U)));
    }

    void movRR(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x89U);
        modrm(3U, src, dst);
    }

    void movRI64(uint8_t dst, uint64_t imm)
    {
        rexForce(true, 0U, dst);
        u8(static_cast<uint8_t>(0xB8U + (dst & 7U)));
        u64(imm);
    }

    void movRI32(uint8_t dst, uint32_t imm)
    {
        if (dst >= 8U) {
            u8(0x41U);
        }
        u8(static_cast<uint8_t>(0xB8U + (dst & 7U)));
        u32(imm);
    }

    void movRM64(uint8_t dst, uint8_t base, int32_t disp)
    {
        rex(true, dst, base);
        u8(0x8BU);
        memDisp(dst, base, disp);
    }

    void movMR64(uint8_t base, int32_t disp, uint8_t src)
    {
        rex(true, src, base);
        u8(0x89U);
        memDisp(src, base, disp);
    }

    void movRM32(uint8_t dst, uint8_t base, int32_t disp)
    {
        rex(false, dst, base);
        u8(0x8BU);
        memDisp(dst, base, disp);
    }

    void movMR32(uint8_t base, int32_t disp, uint8_t src)
    {
        rex(false, src, base);
        u8(0x89U);
        memDisp(src, base, disp);
    }

    void movsxdRM(uint8_t dst, uint8_t base, int32_t disp)
    {
        rex(true, dst, base);
        u8(0x63U);
        memDisp(dst, base, disp);
    }

    void movzxRM8(uint8_t dst, uint8_t base, int32_t disp)
    {
        rex(false, dst, base);
        u8(0x0FU);
        u8(0xB6U);
        memDisp(dst, base, disp);
    }

    void movsxRM8(uint8_t dst, uint8_t base, int32_t disp)
    {
        rex(true, dst, base);
        u8(0x0FU);
        u8(0xBEU);
        memDisp(dst, base, disp);
    }

    void movzxRM16(uint8_t dst, uint8_t base, int32_t disp)
    {
        rex(false, dst, base);
        u8(0x0FU);
        u8(0xB7U);
        memDisp(dst, base, disp);
    }

    void movsxRM16(uint8_t dst, uint8_t base, int32_t disp)
    {
        rex(true, dst, base);
        u8(0x0FU);
        u8(0xBFU);
        memDisp(dst, base, disp);
    }

    void movMR8(uint8_t base, int32_t disp, uint8_t src)
    {
        if (src >= 4U || base >= 8U) {
            rexForce(false, src, base);
        }
        u8(0x88U);
        memDisp(src, base, disp);
    }

    void movMR16(uint8_t base, int32_t disp, uint8_t src)
    {
        u8(0x66U);
        rex(false, src, base);
        u8(0x89U);
        memDisp(src, base, disp);
    }

    void leaRM(uint8_t dst, uint8_t base, int32_t disp)
    {
        rex(true, dst, base);
        u8(0x8DU);
        memDisp(dst, base, disp);
    }

    void leaRipRodata(uint8_t dst, uint32_t rodataOff)
    {
        rex(true, dst, 0U);
        u8(0x8DU);
        modrm(0U, dst, 5U);
        const uint32_t patchOff = pos();
        i32(0);
        rodataFixups.push_back(X86RodataFixup{patchOff, pos(), rodataOff});
    }

    void addRI32(uint8_t dst, int32_t imm)
    {
        rex(true, 0U, dst);
        u8(0x81U);
        modrm(3U, 0U, dst);
        i32(imm);
    }

    void subRI32(uint8_t dst, int32_t imm)
    {
        rex(true, 0U, dst);
        u8(0x81U);
        modrm(3U, 5U, dst);
        i32(imm);
    }

    void addRR(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x01U);
        modrm(3U, src, dst);
    }

    void subRR(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x29U);
        modrm(3U, src, dst);
    }

    void imulRR(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, dst, src);
        u8(0x0FU);
        u8(0xAFU);
        modrm(3U, dst, src);
    }

    void cqo(bool is64)
    {
        if (is64) {
            u8(0x48U);
        }
        u8(0x99U);
    }

    void idivR(uint8_t src, bool is64)
    {
        rex(is64, 0U, src);
        u8(0xF7U);
        modrm(3U, 7U, src);
    }

    void divR(uint8_t src, bool is64)
    {
        rex(is64, 0U, src);
        u8(0xF7U);
        modrm(3U, 6U, src);
    }

    void andRR(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x21U);
        modrm(3U, src, dst);
    }

    void orRR(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x09U);
        modrm(3U, src, dst);
    }

    void xorRR(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x31U);
        modrm(3U, src, dst);
    }

    void negR(uint8_t dst, bool is64 = true)
    {
        rex(is64, 0U, dst);
        u8(0xF7U);
        modrm(3U, 3U, dst);
    }

    void notR(uint8_t dst, bool is64 = true)
    {
        rex(is64, 0U, dst);
        u8(0xF7U);
        modrm(3U, 2U, dst);
    }

    void shlCl(uint8_t dst, bool is64)
    {
        rex(is64, 0U, dst);
        u8(0xD3U);
        modrm(3U, 4U, dst);
    }

    void shrCl(uint8_t dst, bool is64)
    {
        rex(is64, 0U, dst);
        u8(0xD3U);
        modrm(3U, 5U, dst);
    }

    void sarCl(uint8_t dst, bool is64)
    {
        rex(is64, 0U, dst);
        u8(0xD3U);
        modrm(3U, 7U, dst);
    }

    void shldCl(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x0FU);
        u8(0xA5U);
        modrm(3U, src, dst);
    }

    void shrdCl(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x0FU);
        u8(0xADU);
        modrm(3U, src, dst);
    }

    void adcRR(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x11U);
        modrm(3U, src, dst);
    }

    void sbbRR(uint8_t dst, uint8_t src, bool is64 = true)
    {
        rex(is64, src, dst);
        u8(0x19U);
        modrm(3U, src, dst);
    }

    void adcRI8(uint8_t dst, int8_t imm, bool is64 = true)
    {
        rex(is64, 0U, dst);
        u8(0x83U);
        modrm(3U, 2U, dst);
        u8(static_cast<uint8_t>(imm));
    }

    void cmpRI8(uint8_t r, int8_t imm, bool is64 = false)
    {
        rex(is64, 0U, r);
        u8(0x83U);
        modrm(3U, 7U, r);
        u8(static_cast<uint8_t>(imm));
    }

    void cmpRR(uint8_t a, uint8_t b, bool is64 = true)
    {
        rex(is64, b, a);
        u8(0x39U);
        modrm(3U, b, a);
    }

    void testRR(uint8_t a, uint8_t b, bool is64 = false)
    {
        rex(is64, b, a);
        u8(0x85U);
        modrm(3U, b, a);
    }

    void setcc(uint8_t cc, uint8_t dst)
    {
        if (dst >= 4U) {
            rexForce(false, 0U, dst);
        }
        u8(0x0FU);
        u8(static_cast<uint8_t>(0x90U + (cc & 0xFU)));
        modrm(3U, 0U, dst);
    }

    void movzxR64R8(uint8_t dst, uint8_t src)
    {
        rexForce(true, dst, src);
        u8(0x0FU);
        u8(0xB6U);
        modrm(3U, dst, src);
    }

    void movsxdRR(uint8_t dst, uint8_t src)
    {
        rex(true, dst, src);
        u8(0x63U);
        modrm(3U, dst, src);
    }

    // SSE2 scalar float ops.
    void movqXmmGp(uint8_t xmm, uint8_t gp)
    {
        u8(0x66U);
        rex(true, xmm, gp);
        u8(0x0FU);
        u8(0x6EU);
        modrm(3U, xmm, gp);
    }

    void movqGpXmm(uint8_t gp, uint8_t xmm)
    {
        u8(0x66U);
        rex(true, xmm, gp);
        u8(0x0FU);
        u8(0x7EU);
        modrm(3U, xmm, gp);
    }

    void movdXmmGp(uint8_t xmm, uint8_t gp)
    {
        u8(0x66U);
        rex(false, xmm, gp);
        u8(0x0FU);
        u8(0x6EU);
        modrm(3U, xmm, gp);
    }

    void movdGpXmm(uint8_t gp, uint8_t xmm)
    {
        u8(0x66U);
        rex(false, xmm, gp);
        u8(0x0FU);
        u8(0x7EU);
        modrm(3U, xmm, gp);
    }

    void sseBin(uint8_t op, uint8_t dst, uint8_t src, bool is64)
    {
        u8(is64 ? 0xF2U : 0xF3U);
        rex(false, dst, src);
        u8(0x0FU);
        u8(op);
        modrm(3U, dst, src);
    }

    void ucomis(uint8_t a, uint8_t b, bool is64)
    {
        if (is64) {
            u8(0x66U);
        }
        rex(false, a, b);
        u8(0x0FU);
        u8(0x2EU);
        modrm(3U, a, b);
    }

    void cvtsi2s(uint8_t xmm, uint8_t gp, bool gp64, bool fp64)
    {
        u8(fp64 ? 0xF2U : 0xF3U);
        rex(gp64, xmm, gp);
        u8(0x0FU);
        u8(0x2AU);
        modrm(3U, xmm, gp);
    }

    void cvtts2si(uint8_t gp, uint8_t xmm, bool gp64, bool fp64)
    {
        u8(fp64 ? 0xF2U : 0xF3U);
        rex(gp64, gp, xmm);
        u8(0x0FU);
        u8(0x2CU);
        modrm(3U, gp, xmm);
    }

    void cvtss2sd(uint8_t dst, uint8_t src)
    {
        u8(0xF3U);
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(0x5AU);
        modrm(3U, dst, src);
    }

    void cvtsd2ss(uint8_t dst, uint8_t src)
    {
        u8(0xF2U);
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(0x5AU);
        modrm(3U, dst, src);
    }

    void movsxR64R8(uint8_t dst, uint8_t src)
    {
        rex(true, dst, src);
        u8(0x0FU);
        u8(0xBEU);
        modrm(3U, dst, src);
    }

    void movsxR64R16(uint8_t dst, uint8_t src)
    {
        rex(true, dst, src);
        u8(0x0FU);
        u8(0xBFU);
        modrm(3U, dst, src);
    }

    void movzxR64R16(uint8_t dst, uint8_t src)
    {
        rex(true, dst, src);
        u8(0x0FU);
        u8(0xB7U);
        modrm(3U, dst, src);
    }

    void shlRI8(uint8_t r, uint8_t imm, bool is64)
    {
        rex(is64, 0U, r);
        u8(0xC1U);
        modrm(3U, 4U, r);
        u8(imm);
    }

    void shrRI8(uint8_t r, uint8_t imm, bool is64)
    {
        rex(is64, 0U, r);
        u8(0xC1U);
        modrm(3U, 5U, r);
        u8(imm);
    }

    void sarRI8(uint8_t r, uint8_t imm, bool is64)
    {
        rex(is64, 0U, r);
        u8(0xC1U);
        modrm(3U, 7U, r);
        u8(imm);
    }

    void stmxcsr(uint8_t base, int32_t disp)
    {
        rex(false, 0U, base);
        u8(0x0FU);
        u8(0xAEU);
        memDisp(3U, base, disp);
    }

    void ldmxcsr(uint8_t base, int32_t disp)
    {
        rex(false, 0U, base);
        u8(0x0FU);
        u8(0xAEU);
        memDisp(2U, base, disp);
    }

    void bsrRR(uint8_t dst, uint8_t src, bool is64)
    {
        rex(is64, dst, src);
        u8(0x0FU);
        u8(0xBDU);
        modrm(3U, dst, src);
    }

    void bsfRR(uint8_t dst, uint8_t src, bool is64)
    {
        rex(is64, dst, src);
        u8(0x0FU);
        u8(0xBCU);
        modrm(3U, dst, src);
    }

    void roundScalar(uint8_t dst, uint8_t src, uint8_t imm, bool is64)
    {
        u8(0x66U);
        rex(false, dst, src);
        u8(0x0FU);
        u8(0x3AU);
        u8(is64 ? 0x0BU : 0x0AU);
        modrm(3U, dst, src);
        u8(imm);
    }

    void leaRipRw(uint8_t dst, uint32_t rwOff)
    {
        rex(true, dst, 0U);
        u8(0x8DU);
        modrm(0U, dst, 5U);
        const uint32_t p = pos();
        i32(0);
        rwFixups.push_back(X86RodataFixup{p, pos(), rwOff});
    }

    void leaRipLabel(uint8_t dst, uint32_t lbl)
    {
        rex(true, dst, 0U);
        u8(0x8DU);
        modrm(0U, dst, 5U);
        const uint32_t p = pos();
        i32(0);
        fixups.push_back(X64LabelFixup{p, pos(), lbl});
    }

    uint32_t subRspPatchable()
    {
        u8(0x48U);
        u8(0x81U);
        u8(0xECU);
        const uint32_t p = pos();
        i32(0);
        return p;
    }

    void patchSubRsp(uint32_t patchOff, uint32_t frameBytes)
    {
        bytes[patchOff] = static_cast<uint8_t>(frameBytes & 0xFFU);
        bytes[patchOff + 1U] = static_cast<uint8_t>((frameBytes >> 8U) & 0xFFU);
        bytes[patchOff + 2U] = static_cast<uint8_t>((frameBytes >> 16U) & 0xFFU);
        bytes[patchOff + 3U] = static_cast<uint8_t>((frameBytes >> 24U) & 0xFFU);
    }

    void movupsLoad(uint8_t xmm, uint8_t base, int32_t disp)
    {
        if (xmm >= 8U || base >= 8U) {
            rex(false, xmm, base);
        }
        u8(0x0FU);
        u8(0x10U);
        memDisp(xmm, base, disp);
    }

    void movupsStore(uint8_t base, int32_t disp, uint8_t xmm)
    {
        if (xmm >= 8U || base >= 8U) {
            rex(false, xmm, base);
        }
        u8(0x0FU);
        u8(0x11U);
        memDisp(xmm, base, disp);
    }

    void movapsRR(uint8_t dst, uint8_t src)
    {
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(0x28U);
        modrm(3U, dst, src);
    }

    void pushXmm(uint8_t xmm)
    {
        subRI32(kRsp, 16);
        movupsStore(kRsp, 0, xmm);
        pushedBytes += 16U;
    }

    void popXmm(uint8_t xmm)
    {
        movupsLoad(xmm, kRsp, 0);
        addRI32(kRsp, 16);
        if (pushedBytes >= 16U) {
            pushedBytes -= 16U;
        }
    }

    void ssePsBin(uint8_t op, uint8_t dst, uint8_t src)
    {
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(op);
        modrm(3U, dst, src);
    }

    void ssePdBin(uint8_t op, uint8_t dst, uint8_t src)
    {
        u8(0x66U);
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(op);
        modrm(3U, dst, src);
    }

    void sseIntBin(uint8_t op, uint8_t dst, uint8_t src)
    {
        u8(0x66U);
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(op);
        modrm(3U, dst, src);
    }

    void sse38Bin(uint8_t op, uint8_t dst, uint8_t src)
    {
        u8(0x66U);
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(0x38U);
        u8(op);
        modrm(3U, dst, src);
    }

    void sse3ABinImm(uint8_t op, uint8_t dst, uint8_t src, uint8_t imm)
    {
        u8(0x66U);
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(0x3AU);
        u8(op);
        modrm(3U, dst, src);
        u8(imm);
    }

    void cmpps(uint8_t dst, uint8_t src, uint8_t imm)
    {
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(0xC2U);
        modrm(3U, dst, src);
        u8(imm);
    }

    void cmppd(uint8_t dst, uint8_t src, uint8_t imm)
    {
        u8(0x66U);
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(0xC2U);
        modrm(3U, dst, src);
        u8(imm);
    }

    void pshufd(uint8_t dst, uint8_t src, uint8_t imm)
    {
        u8(0x66U);
        if (dst >= 8U || src >= 8U) {
            rex(false, dst, src);
        }
        u8(0x0FU);
        u8(0x70U);
        modrm(3U, dst, src);
        u8(imm);
    }

    uint32_t callRipIndirect()
    {
        u8(0xFFU);
        u8(0x15U);
        const uint32_t p = pos();
        i32(0);
        return p;
    }

    void andRI8(uint8_t r, uint8_t imm, bool is64)
    {
        rex(is64, 0U, r);
        u8(0x83U);
        modrm(3U, 4U, r);
        u8(imm);
    }

    void mulR(uint8_t r, bool is64)
    {
        rex(is64, 0U, r);
        u8(0xF7U);
        modrm(3U, 4U, r);
    }

    void imulR(uint8_t r, bool is64)
    {
        rex(is64, 0U, r);
        u8(0xF7U);
        modrm(3U, 5U, r);
    }

    void cmovcc(uint8_t cc, uint8_t dst, uint8_t src, bool is64)
    {
        rex(is64, dst, src);
        u8(0x0FU);
        u8(static_cast<uint8_t>(0x40U + (cc & 0xFU)));
        modrm(3U, dst, src);
    }

    // 16-byte stack-aligned push/pop preserving ABI RSP alignment across nested calls.
    uint32_t pushedBytes = 0U;

    void pushAligned(uint8_t r)
    {
        subRI32(kRsp, 16);
        movMR64(kRsp, 0, r);
        pushedBytes += 16U;
    }

    void popAligned(uint8_t r)
    {
        movRM64(r, kRsp, 0);
        addRI32(kRsp, 16);
        if (pushedBytes >= 16U) {
            pushedBytes -= 16U;
        }
    }

    void jmpLabel(uint32_t lbl)
    {
        u8(0xE9U);
        const uint32_t p = pos();
        i32(0);
        fixups.push_back(X64LabelFixup{p, pos(), lbl});
    }

    void jccLabel(uint8_t cc, uint32_t lbl)
    {
        u8(0x0FU);
        u8(static_cast<uint8_t>(0x80U + (cc & 0xFU)));
        const uint32_t p = pos();
        i32(0);
        fixups.push_back(X64LabelFixup{p, pos(), lbl});
    }

    void callLabel(uint32_t lbl)
    {
        u8(0xE8U);
        const uint32_t p = pos();
        i32(0);
        fixups.push_back(X64LabelFixup{p, pos(), lbl});
    }

    void callReg(uint8_t r)
    {
        if (r >= 8U) {
            u8(0x41U);
        }
        u8(0xFFU);
        modrm(3U, 2U, r);
    }

    void ret()
    {
        u8(0xC3U);
    }

    void syscall()
    {
        u8(0x0FU);
        u8(0x05U);
    }

    void ud2()
    {
        u8(0x0FU);
        u8(0x0BU);
    }

    std::expected<void, std::string> patchLabels()
    {
        for (const auto& fx : fixups) {
            if (fx.labelId >= labels.size() || labels[fx.labelId] == kInvalidLabelPos) {
                return std::unexpected("unbound x86-64 branch label");
            }
            const int64_t rel = static_cast<int64_t>(labels[fx.labelId]) - static_cast<int64_t>(fx.nextIpOffset);
            if (rel < std::numeric_limits<int32_t>::min() || rel > std::numeric_limits<int32_t>::max()) {
                return std::unexpected("x86-64 branch displacement exceeds 32-bit range");
            }
            const uint32_t v = static_cast<uint32_t>(static_cast<int32_t>(rel));
            bytes[fx.patchOffset] = static_cast<uint8_t>(v & 0xFFU);
            bytes[fx.patchOffset + 1U] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
            bytes[fx.patchOffset + 2U] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
            bytes[fx.patchOffset + 3U] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
        }
        return {};
    }
};

class X64Emitter
{
public:
    X64Emitter(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags, X64Abi abi,
               bool emitObj, bool emitDebugInfo = false, bool allowExternCalls = false,
               std::vector<std::string> extraLinkLibs = {}, std::vector<std::string> rpaths = {},
               std::string dynamicLinker = {}, bool emitSymbols = false)
        : m_ast(ast)
        , m_strings(strings)
        , m_sema(sema)
        , m_diags(diags)
        , m_abi(abi)
        , m_emitObj(emitObj)
        , m_emitDebugInfo(emitDebugInfo)
        , m_emitSymbols(emitSymbols)
        , m_allowExternCalls(allowExternCalls)
        , m_extraLinkLibs(std::move(extraLinkLibs))
        , m_rpaths(std::move(rpaths))
        , m_dynamicLinker(std::move(dynamicLinker))
    {
    }

    const DwarfProgramInfo& dwarfInfo() const
    {
        return m_dwarfInfo;
    }

    std::expected<MachineCodePayload, std::string> run()
    {
        uint32_t entryOffset = 0U;
        std::vector<ObjSymbol> symbols;
        if (!runCore(entryOffset, &symbols, nullptr)) {
            return std::unexpected(m_errorMsg);
        }

        MachineCodePayload payload;
        payload.arch = ObjArch::X86_64;
        payload.text = std::move(m_cb.bytes);
        payload.rodata = std::move(m_rodata);
        payload.bssSize = m_needRtAlloc ? kBssTotalBytes : 0U;
        payload.entryOffset = entryOffset;
        payload.symbols = std::move(symbols);
        payload.x86RodataFixups = std::move(m_cb.rodataFixups);
        payload.x86RwFixups = std::move(m_cb.rwFixups);
        payload.linkLibs = m_extraLinkLibs;
        payload.rpaths = m_rpaths;
        payload.dynamicLinker = m_dynamicLinker;

        if (!m_externRelocs.empty()) {
            std::unordered_map<std::string, uint32_t> symIdxByName;
            std::unordered_set<std::string> seenLinkLibs(payload.linkLibs.begin(), payload.linkLibs.end());
            for (const auto& er : m_externRelocs) {
                const auto& fn = m_sema.fns[er.fnIdx];
                const std::string extName =
                    !fn.externSymbol.empty() ? fn.externSymbol : std::string(m_strings.view(fn.name));
                if (!fn.externLinkLib.empty() && !seenLinkLibs.contains(fn.externLinkLib)) {
                    seenLinkLibs.insert(fn.externLinkLib);
                    payload.linkLibs.push_back(fn.externLinkLib);
                }
                uint32_t sidx = 0U;
                if (const auto it = symIdxByName.find(extName); it != symIdxByName.end()) {
                    sidx = it->second;
                } else {
                    sidx = static_cast<uint32_t>(payload.externImportSyms.size());
                    symIdxByName.emplace(extName, sidx);
                    payload.externImportSyms.push_back(extName);
                    payload.externImportLibs.push_back(fn.externLinkLib);
                }
                payload.externCallFixups.push_back(ExternCallFixup{er.patchOffset, er.patchOffset + 4U, sidx});
            }
        }
        return payload;
    }

    std::expected<ObjectPayload, std::string> runObject()
    {
        uint32_t entryOffset = 0U;
        std::vector<ObjectSymbol> symbols;
        if (!runCore(entryOffset, nullptr, &symbols)) {
            return std::unexpected(m_errorMsg);
        }

        std::vector<ObjectReloc> relocs;
        relocs.reserve(m_cb.rodataFixups.size() + m_cb.rwFixups.size() + m_externRelocs.size());
        for (const auto& fx : m_cb.rodataFixups) {
            const int64_t dispToNext = static_cast<int64_t>(fx.nextIpOffset) - static_cast<int64_t>(fx.patchOffset);
            const int64_t addend = static_cast<int64_t>(fx.rodataOffset) - dispToNext;
            relocs.push_back(ObjectReloc{fx.patchOffset, ObjRelocKind::X86_64_PC32, ObjSection::Rodata,
                                         kObjRelocSectionSym, addend});
        }
        for (const auto& fx : m_cb.rwFixups) {
            const int64_t dispToNext = static_cast<int64_t>(fx.nextIpOffset) - static_cast<int64_t>(fx.patchOffset);
            const int64_t addend = static_cast<int64_t>(fx.rodataOffset) - dispToNext;
            relocs.push_back(
                ObjectReloc{fx.patchOffset, ObjRelocKind::X86_64_PC32, ObjSection::Bss, kObjRelocSectionSym, addend});
        }

        std::unordered_set<std::string> definedGlobals;
        for (const auto& sym : symbols) {
            if (sym.isGlobal) {
                definedGlobals.insert(sym.name);
            }
        }
        std::unordered_map<std::string, uint32_t> extSymByName;
        for (const auto& er : m_externRelocs) {
            const auto& fn = m_sema.fns[er.fnIdx];
            const std::string extName =
                !fn.externSymbol.empty() ? fn.externSymbol : std::string(m_strings.view(fn.name));
            if (definedGlobals.contains(extName)) {
                fail(m_ast.spans[fn.declNode], "extern C symbol collides with a defined global symbol");
                return std::unexpected(m_errorMsg);
            }
            uint32_t sidx = 0U;
            if (const auto it = extSymByName.find(extName); it != extSymByName.end()) {
                sidx = it->second;
            } else {
                sidx = static_cast<uint32_t>(symbols.size());
                extSymByName.emplace(extName, sidx);
                symbols.push_back(ObjectSymbol{extName, ObjSection::Undef, 0ULL, 0ULL, true, false});
            }
            relocs.push_back(ObjectReloc{er.patchOffset, ObjRelocKind::X86_64_PLT32, ObjSection::Undef, sidx, -4});
        }

        ObjectPayload payload;
        payload.text = std::move(m_cb.bytes);
        payload.rodata = std::move(m_rodata);
        payload.bssSize = m_needRtAlloc ? kBssTotalBytes : 0U;
        payload.symbols = std::move(symbols);
        payload.relocs = std::move(relocs);
        return payload;
    }

private:
    struct X64ExternReloc
    {
        uint32_t patchOffset = 0;
        uint32_t fnIdx = 0;
    };

    struct WithAllocTrampLabels
    {
        uint32_t allocLbl = 0;
        uint32_t reallocLbl = 0;
        uint32_t freeLbl = 0;
    };

    enum class CleanupKind : uint8_t {
        Defer = 0,
        ErrDefer,
        WithAllocRestore,
    };

    struct CleanupEntry
    {
        CleanupKind kind = CleanupKind::Defer;
        NodeId body = kInvalidNode;
        int32_t savedHookSlot = 0;
    };

    bool runCore(uint32_t& entryOffset, std::vector<ObjSymbol>* outMachSyms, std::vector<ObjectSymbol>* outObjSyms)
    {
        m_fnLabels.resize(m_sema.fns.size(), 0U);
        for (size_t i = 0; i < m_sema.fns.size(); ++i) {
            m_fnLabels[i] = m_cb.newLabel();
        }
        m_lamLabels.resize(m_sema.lambdas.size(), 0U);
        for (size_t i = 0; i < m_sema.lambdas.size(); ++i) {
            m_lamLabels[i] = m_cb.newLabel();
        }
        m_withAllocLabels.resize(m_sema.withAllocBinds.size());
        for (size_t i = 0; i < m_sema.withAllocBinds.size(); ++i) {
            m_withAllocLabels[i].allocLbl = m_cb.newLabel();
            m_withAllocLabels[i].reallocLbl = m_cb.newLabel();
            m_withAllocLabels[i].freeLbl = m_cb.newLabel();
        }
        m_rtAllocLabel = m_cb.newLabel();
        m_rtReallocLabel = m_cb.newLabel();
        m_rtFreeLabel = m_cb.newLabel();

        entryOffset = 0U;
        const bool hasEntryMain = (m_sema.entryMainFnIdx < m_sema.fns.size());
        const bool mainIsFallible = hasEntryMain && (m_sema.fns[m_sema.entryMainFnIdx].errorType != kErrorType);
        if (!m_emitObj && (m_abi == X64Abi::SysVLinux || m_abi == X64Abi::SysVFreeBsd)) {
            if (hasEntryMain) {
                const auto& mainFn = m_sema.fns[m_sema.entryMainFnIdx];
                const TypeId rt = unwrapDistinct(mainFn.returnType);
                if (mainIsFallible) {
                    const uint32_t resSize = alignUpU32(resultLayoutSize(rt, mainFn.errorType), 16U);
                    m_cb.subRI32(kRsp, static_cast<int32_t>(resSize));
                    m_cb.movRR(kRdi, kRsp, true);
                    m_cb.callLabel(m_fnLabels[m_sema.entryMainFnIdx]);
                    m_cb.movzxRM8(kR10, kRsp, 0);
                    m_cb.testRR(kR10, kR10, false);
                    const uint32_t okLbl = m_cb.newLabel();
                    const uint32_t exitLbl = m_cb.newLabel();
                    m_cb.jccLabel(kCcE, okLbl);
                    m_cb.movRI32(kRdi, 1U);
                    m_cb.jmpLabel(exitLbl);
                    m_cb.bindLabel(okLbl);
                    if (isUnitOrNever(rt)) {
                        m_cb.xorRR(kRdi, kRdi, false);
                    } else {
                        const uint32_t poff = resultPayloadOffset(rt, mainFn.errorType);
                        loadTyped(kRsp, static_cast<int32_t>(poff), rt);
                        m_cb.movRR(kRdi, kRax, true);
                    }
                    m_cb.bindLabel(exitLbl);
                    m_cb.addRI32(kRsp, static_cast<int32_t>(resSize));
                } else {
                    m_cb.callLabel(m_fnLabels[m_sema.entryMainFnIdx]);
                    if (isUnitOrNever(rt)) {
                        m_cb.xorRR(kRdi, kRdi, false);
                    } else {
                        m_cb.movRR(kRdi, kRax, true);
                    }
                }
            } else {
                m_cb.xorRR(kRdi, kRdi, false);
            }
            const uint32_t sysExit = (m_abi == X64Abi::SysVFreeBsd) ? kFreeBsdX64SysExit : kLinuxX64SysExitGroup;
            m_cb.movRI32(kRax, sysExit);
            m_cb.syscall();
        } else if (!m_emitObj && m_abi == X64Abi::Win64) {
            // Win64 entry stub: keep 16-byte stack alignment plus 32-byte shadow space, call main, return code in EAX.
            if (hasEntryMain && mainIsFallible) {
                const auto& mainFn = m_sema.fns[m_sema.entryMainFnIdx];
                const TypeId rt = unwrapDistinct(mainFn.returnType);
                const uint32_t resSize = alignUpU32(resultLayoutSize(rt, mainFn.errorType), 16U);
                const uint32_t frameBytes = 40U + resSize;
                m_cb.subRI32(kRsp, static_cast<int32_t>(frameBytes));
                m_cb.leaRM(kRcx, kRsp, 32);
                m_cb.callLabel(m_fnLabels[m_sema.entryMainFnIdx]);
                m_cb.movzxRM8(kR10, kRsp, 32);
                m_cb.testRR(kR10, kR10, false);
                const uint32_t okLbl = m_cb.newLabel();
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.jccLabel(kCcE, okLbl);
                m_cb.movRI32(kRax, 1U);
                m_cb.jmpLabel(doneLbl);
                m_cb.bindLabel(okLbl);
                if (isUnitOrNever(rt)) {
                    m_cb.xorRR(kRax, kRax, false);
                } else {
                    const uint32_t poff = resultPayloadOffset(rt, mainFn.errorType);
                    loadTyped(kRsp, static_cast<int32_t>(32U + poff), rt);
                }
                m_cb.bindLabel(doneLbl);
                m_cb.addRI32(kRsp, static_cast<int32_t>(frameBytes));
                m_cb.ret();
            } else {
                m_cb.subRI32(kRsp, 40);
                if (hasEntryMain) {
                    m_cb.callLabel(m_fnLabels[m_sema.entryMainFnIdx]);
                    if (isUnitOrNever(m_sema.fns[m_sema.entryMainFnIdx].returnType)) {
                        m_cb.xorRR(kRax, kRax, false);
                    }
                } else {
                    m_cb.xorRR(kRax, kRax, false);
                }
                m_cb.addRI32(kRsp, 40);
                m_cb.ret();
            }
        } else if (!m_emitObj && m_abi == X64Abi::SysVMacos && mainIsFallible) {
            // macOS LC_MAIN fallible wrapper: allocate 16-byte aligned Result buffer, pass sret in RDI, unwrap code.
            const auto& mainFn = m_sema.fns[m_sema.entryMainFnIdx];
            const TypeId rt = unwrapDistinct(mainFn.returnType);
            const uint32_t resSize = alignUpU32(resultLayoutSize(rt, mainFn.errorType), 16U);
            m_cb.pushReg(kRbp);
            m_cb.movRR(kRbp, kRsp, true);
            m_cb.subRI32(kRsp, static_cast<int32_t>(resSize));
            m_cb.movRR(kRdi, kRsp, true);
            m_cb.callLabel(m_fnLabels[m_sema.entryMainFnIdx]);
            m_cb.movzxRM8(kR10, kRsp, 0);
            m_cb.testRR(kR10, kR10, false);
            const uint32_t okLbl = m_cb.newLabel();
            const uint32_t doneLbl = m_cb.newLabel();
            m_cb.jccLabel(kCcE, okLbl);
            m_cb.movRI32(kRax, 1U);
            m_cb.jmpLabel(doneLbl);
            m_cb.bindLabel(okLbl);
            if (isUnitOrNever(rt)) {
                m_cb.xorRR(kRax, kRax, false);
            } else {
                const uint32_t poff = resultPayloadOffset(rt, mainFn.errorType);
                loadTyped(kRsp, static_cast<int32_t>(poff), rt);
            }
            m_cb.bindLabel(doneLbl);
            m_cb.movRR(kRsp, kRbp, true);
            m_cb.popReg(kRbp);
            m_cb.ret();
        }
        if (m_emitDebugInfo || m_emitSymbols) {
            m_dwarfInfo.entryStubStart = 0U;
            m_dwarfInfo.entryStubEnd = m_cb.pos();
            if (m_emitDebugInfo && m_sema.entryMainFnIdx < m_sema.fns.size()) {
                const NodeId mainDecl = m_sema.fns[m_sema.entryMainFnIdx].declNode;
                if (mainDecl != kInvalidNode && mainDecl < m_ast.spans.size()) {
                    m_dwarfInfo.primaryFile = m_ast.spans[mainDecl].file;
                }
            }
        }

        std::vector<uint8_t> skipFn(m_sema.fns.size(), 0U);
        std::vector<uint8_t> lamReach(m_sema.lambdas.size(), 0U);
        {
            std::vector<std::vector<uint32_t>> callEdges(m_sema.fns.size());
            std::vector<std::vector<uint32_t>> lamEdges(m_sema.fns.size());
            std::vector<std::vector<uint32_t>> lamToFnEdges(m_sema.lambdas.size());
            std::vector<std::vector<uint32_t>> lamToLamEdges(m_sema.lambdas.size());
            auto collectCalleeEdges = [&](auto& self, NodeId nid, std::vector<uint32_t>& outEdges,
                                          std::vector<uint32_t>& outLams) -> void {
                if (nid == kInvalidNode || nid >= m_ast.kinds.size()) {
                    return;
                }
                const NodeKind nk = m_ast.kinds[nid];
                const TargetKind ntk = m_sema.nodeTargetKinds[nid];
                if ((nk == NodeKind::CallExpr || nk == NodeKind::IdentExpr || nk == NodeKind::FieldExpr)
                    && (ntk == TargetKind::Fn || ntk == TargetKind::FnValue)) {
                    const uint32_t callee = m_sema.nodeTargets[nid];
                    if (callee < m_sema.fns.size() && !m_sema.fns[callee].isKernel) {
                        outEdges.push_back(callee);
                    }
                }
                if (nk == NodeKind::CallExpr && ntk == TargetKind::KernelDispatchCpu) {
                    const uint32_t kIdx = m_sema.nodeTargets[nid];
                    if (kIdx < m_sema.kernels.size()) {
                        const uint32_t kFnIdx = m_sema.kernels[kIdx].fnIdx;
                        if (kFnIdx < m_sema.fns.size()) {
                            outEdges.push_back(kFnIdx);
                        }
                    }
                }
                if (nk == NodeKind::LambdaExpr && ntk == TargetKind::Lambda) {
                    const uint32_t lid = m_sema.nodeTargets[nid];
                    if (lid < m_sema.lambdas.size()) {
                        outLams.push_back(lid);
                    }
                    return;
                }
                if (nk == NodeKind::CallExpr && (ntk == TargetKind::TableEach || ntk == TargetKind::TableParEach)) {
                    const uint32_t tei = m_sema.nodeTargets[nid];
                    if (tei < m_sema.tableEaches.size()) {
                        self(self, m_sema.tableEaches[tei].tableExpr, outEdges, outLams);
                        self(self, m_sema.tableEaches[tei].lambdaExpr, outEdges, outLams);
                    }
                    return;
                }
                if (nk == NodeKind::CapBind && ntk == TargetKind::WithAllocBind) {
                    const uint32_t bi = m_sema.nodeTargets[nid];
                    if (bi < m_sema.withAllocBinds.size()) {
                        const auto& wb = m_sema.withAllocBinds[bi];
                        if (wb.allocFnIdx < m_sema.fns.size()) {
                            outEdges.push_back(wb.allocFnIdx);
                        }
                        if (wb.reallocFnIdx < m_sema.fns.size()) {
                            outEdges.push_back(wb.reallocFnIdx);
                        }
                        if (wb.freeFnIdx < m_sema.fns.size()) {
                            outEdges.push_back(wb.freeFnIdx);
                        }
                    }
                }
                switch (nk) {
                case NodeKind::Block:
                case NodeKind::TupleExpr:
                case NodeKind::ArrayExpr:
                case NodeKind::RaceExpr:
                    for (uint32_t i = 0; i < m_ast.b[nid]; ++i) {
                        self(self, m_ast.listPool[m_ast.a[nid] + i], outEdges, outLams);
                    }
                    break;
                case NodeKind::WithStmt:
                case NodeKind::CallExpr:
                case NodeKind::GenericApplyExpr:
                case NodeKind::MatchExpr:
                    self(self, m_ast.c[nid], outEdges, outLams);
                    for (uint32_t i = 0; i < m_ast.b[nid]; ++i) {
                        self(self, m_ast.listPool[m_ast.a[nid] + i], outEdges, outLams);
                    }
                    break;
                case NodeKind::StructLitExpr: {
                    self(self, m_ast.c[nid], outEdges, outLams);
                    const uint32_t s = m_ast.a[nid];
                    const uint32_t c = m_ast.b[nid];
                    for (uint32_t i = 0; i < c; ++i) {
                        self(self, m_ast.listPool[s + i], outEdges, outLams);
                    }
                    const NodeId baseExpr = m_ast.d[nid];
                    if (baseExpr != kInvalidNode) {
                        self(self, baseExpr, outEdges, outLams);
                    } else if ((m_ast.flags[nid] & kFlagZeroed) == 0U && nid < m_sema.nodeTypes.size()) {
                        const TypeId sty = unwrapDistinct(m_sema.nodeTypes[nid]);
                        if (m_sema.types.kindOf(sty) == TypeKind::Struct) {
                            const auto& si = m_sema.types.structInfo(sty);
                            for (size_t fk = 0; fk < si.fields.size(); ++fk) {
                                bool seen = false;
                                for (uint32_t i = 0; i < c; ++i) {
                                    const NodeId fi = m_ast.listPool[s + i];
                                    if (fi != kInvalidNode && m_ast.names[fi] == si.fields[fk].name) {
                                        seen = true;
                                        break;
                                    }
                                }
                                if (!seen && si.fields[fk].defaultExpr != kInvalidNode) {
                                    self(self, si.fields[fk].defaultExpr, outEdges, outLams);
                                }
                            }
                        }
                    }
                    break;
                }
                case NodeKind::LambdaExpr:
                    self(self, m_ast.c[nid], outEdges, outLams);
                    self(self, m_ast.d[nid], outEdges, outLams);
                    for (uint32_t i = 0; i < m_ast.b[nid]; ++i) {
                        self(self, m_ast.listPool[m_ast.a[nid] + i], outEdges, outLams);
                    }
                    break;
                case NodeKind::MatchArm:
                case NodeKind::IfExpr:
                case NodeKind::ForStmt:
                case NodeKind::WeakStmt:
                case NodeKind::LetStmt:
                    self(self, m_ast.a[nid], outEdges, outLams);
                    self(self, m_ast.b[nid], outEdges, outLams);
                    self(self, m_ast.c[nid], outEdges, outLams);
                    break;
                case NodeKind::VarStmt:
                case NodeKind::CatchExpr:
                case NodeKind::BinaryExpr:
                case NodeKind::RangeExpr:
                case NodeKind::AssignStmt:
                case NodeKind::CoalesceExpr:
                case NodeKind::IndexExpr:
                    self(self, m_ast.a[nid], outEdges, outLams);
                    self(self, m_ast.b[nid], outEdges, outLams);
                    break;
                case NodeKind::UnaryExpr:
                case NodeKind::MoveExpr:
                case NodeKind::FailExpr:
                case NodeKind::TryExpr:
                case NodeKind::DeferStmt:
                case NodeKind::ErrDeferStmt:
                case NodeKind::ReturnStmt:
                case NodeKind::BreakStmt:
                case NodeKind::ExprStmt:
                case NodeKind::LoopExpr:
                case NodeKind::TrustExpr:
                case NodeKind::ScopeStmt:
                case NodeKind::CallArg:
                case NodeKind::FieldExpr:
                case NodeKind::TupleIndexExpr:
                case NodeKind::FieldInit:
                    self(self, m_ast.a[nid], outEdges, outLams);
                    break;
                case NodeKind::CapBind:
                    self(self, m_ast.d[nid], outEdges, outLams);
                    self(self, m_ast.a[nid], outEdges, outLams);
                    break;
                default:
                    break;
                }
            };
            for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
                if (m_sema.fns[fi].hasBody && m_sema.fns[fi].declNode != kInvalidNode) {
                    collectCalleeEdges(collectCalleeEdges, m_ast.d[m_sema.fns[fi].declNode], callEdges[fi],
                                       lamEdges[fi]);
                }
            }
            for (size_t li = 0; li < m_sema.lambdas.size(); ++li) {
                const NodeId exprNode = m_sema.lambdas[li].exprNode;
                if (exprNode != kInvalidNode && exprNode < m_ast.d.size()) {
                    collectCalleeEdges(collectCalleeEdges, m_ast.d[exprNode], lamToFnEdges[li], lamToLamEdges[li]);
                }
            }
            std::vector<uint8_t> cpuReach(m_sema.fns.size(), 0U);
            std::vector<uint32_t> fnWl;
            std::vector<uint32_t> lamWl;
            if (m_sema.entryMainFnIdx < m_sema.fns.size()) {
                cpuReach[m_sema.entryMainFnIdx] = 1U;
                fnWl.push_back(m_sema.entryMainFnIdx);
            }
            for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
                const auto& fn = m_sema.fns[fi];
                const bool isExportRoot = !fn.isKernel && !fn.hasShaderHandleParam && fn.hasBody && !fn.isExternC
                    && fn.moduleId == m_sema.entryModuleId && fn.isPub && !fn.isGenericInst && !fn.isImplMethod;
                if (isExportRoot && cpuReach[fi] == 0U) {
                    cpuReach[fi] = 1U;
                    fnWl.push_back(static_cast<uint32_t>(fi));
                }
            }
            while (!fnWl.empty() || !lamWl.empty()) {
                if (!fnWl.empty()) {
                    const uint32_t cur = fnWl.back();
                    fnWl.pop_back();
                    for (uint32_t c : callEdges[cur]) {
                        if (cpuReach[c] == 0U) {
                            cpuReach[c] = 1U;
                            fnWl.push_back(c);
                        }
                    }
                    for (uint32_t l : lamEdges[cur]) {
                        if (lamReach[l] == 0U) {
                            lamReach[l] = 1U;
                            lamWl.push_back(l);
                        }
                    }
                } else {
                    const uint32_t cur = lamWl.back();
                    lamWl.pop_back();
                    for (uint32_t c : lamToFnEdges[cur]) {
                        if (cpuReach[c] == 0U) {
                            cpuReach[c] = 1U;
                            fnWl.push_back(c);
                        }
                    }
                    for (uint32_t l : lamToLamEdges[cur]) {
                        if (lamReach[l] == 0U) {
                            lamReach[l] = 1U;
                            lamWl.push_back(l);
                        }
                    }
                }
            }
            for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
                if (cpuReach[fi] == 0U) {
                    skipFn[fi] = 1U;
                }
            }
        }

        for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
            const auto& fn = m_sema.fns[fi];
            if (fn.isExternC && m_allowExternCalls) {
                continue;
            }
            if (!fn.hasBody || fn.hasShaderHandleParam || skipFn[fi] != 0U) {
                continue;
            }
            if (fn.isExternC || fn.isOverlayWrapper || fn.isCppBridge) {
                fail(m_ast.spans[fn.declNode], "x86-64 native backend does not support extern/C++ bridge functions");
                return false;
            }
            if (!emitFunction(fi, outMachSyms, outObjSyms)) {
                return false;
            }
            if (m_abi == X64Abi::SysVMacos && fi == m_sema.entryMainFnIdx && !mainIsFallible) {
                entryOffset = m_cb.labels[m_fnLabels[fi]];
            }
        }

        for (uint32_t li = 0U; li < m_sema.lambdas.size(); ++li) {
            if (lamReach[li] != 0U && m_sema.lambdas[li].exprNode != kInvalidNode) {
                if (!emitLambdaFunction(li)) {
                    return false;
                }
            }
        }

        if (m_needRtAlloc) {
            emitRtAllocStubs();
            emitWithAllocTrampolines(skipFn);
        }

        if (m_failed) {
            return false;
        }
        if (auto ok = m_cb.patchLabels(); !ok) {
            fail(Span{}, ok.error());
            return false;
        }
        return true;
    }

    struct LoopTarget
    {
        SymId label = kInvalidSym;
        uint32_t breakLabel = 0;
        uint32_t continueLabel = 0;
        uint32_t pushedBytes = 0;
        size_t cleanupFloor = 0;
    };

    const AstPool& m_ast;
    const StringPool& m_strings;
    const SemaResult& m_sema;
    DiagSink& m_diags;
    X64Abi m_abi;
    bool m_emitObj = false;
    bool m_emitDebugInfo = false;
    bool m_emitSymbols = false;
    bool m_allowExternCalls = false;
    std::vector<std::string> m_extraLinkLibs;
    std::vector<std::string> m_rpaths;
    std::string m_dynamicLinker;
    DwarfProgramInfo m_dwarfInfo;
    DwarfFuncInfo* m_curDbgFunc = nullptr;
    bool m_pendingPrologueEnd = false;

    X64Buf m_cb;
    std::vector<uint8_t> m_rodata;
    std::unordered_map<uint32_t, uint32_t> m_embedRodataOffs;
    std::unordered_map<uint32_t, uint32_t> m_constRodataOffs;
    std::optional<RvsdgModule> m_rvsdg;
    std::unordered_map<uint32_t, std::pair<uint32_t, uint32_t>> m_spirvRodata;
    std::vector<uint32_t> m_fnLabels;
    std::vector<uint32_t> m_lamLabels;
    std::vector<WithAllocTrampLabels> m_withAllocLabels;
    uint32_t m_rtAllocLabel = 0;
    uint32_t m_rtReallocLabel = 0;
    uint32_t m_rtFreeLabel = 0;
    bool m_needRtAlloc = false;

    std::unordered_map<uint32_t, int32_t> m_localSlots; // negative RBP offsets
    std::unordered_map<uint32_t, bool> m_localIsPtr;
    uint32_t m_frameBytes = 0;
    uint32_t m_epilogueLabel = 0;
    int32_t m_sretSlot = 0;
    bool m_hasSret = false;
    uint8_t m_destMode = 0; // 0=none, 1=RBP+slot+off, 2=[RBP+slot]+off
    int32_t m_destSlot = 0;
    int32_t m_destOff = 0;
    TypeId m_destTy = kErrorType;
    bool m_destUsed = false;
    bool m_isEntryMain = false;
    bool m_inKernel = false;
    TypeId m_curRetTy = kUnitType;
    TypeId m_curErrTy = kErrorType;
    std::vector<LoopTarget> m_loops;
    std::vector<CleanupEntry> m_cleanups;
    std::vector<X64ExternReloc> m_externRelocs;
    bool m_failed = false;
    std::string m_errorMsg;

    void fail(Span sp, std::string msg)
    {
        if (!m_failed) {
            m_failed = true;
            m_errorMsg = msg;
            m_diags.error("E_EMIT_X86_64", sp, std::move(msg));
        }
    }

    void recordDebugLine(Span sp, bool isStmt = true)
    {
        if (!m_emitDebugInfo || m_curDbgFunc == nullptr || sp.file == kInvalidFile) {
            return;
        }
        const bool isProEnd = m_pendingPrologueEnd;
        m_pendingPrologueEnd = false;
        m_curDbgFunc->lines.push_back(DwarfLineEntry{m_cb.pos(), sp, isStmt, isProEnd});
    }

    TypeId unwrapDistinct(TypeId ty) const
    {
        TypeId cur = ty;
        for (int i = 0; i < 16; ++i) {
            if (m_sema.types.kindOf(cur) == TypeKind::Distinct) {
                cur = m_sema.types.distinctInfo(cur).underlying;
            } else {
                break;
            }
        }
        return cur;
    }

    bool isUnitOrNever(TypeId ty) const
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
        return k == TypeKind::Unit || k == TypeKind::Never || k == TypeKind::Error;
    }

    bool isFloat(TypeId ty) const
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
        return k == TypeKind::F32 || k == TypeKind::F64;
    }

    bool isSimdVec(TypeId ty) const
    {
        return m_sema.types.kindOf(unwrapDistinct(ty)) == TypeKind::SimdVec;
    }

    bool isSimd128(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (m_sema.types.kindOf(u) != TypeKind::SimdVec) {
            return false;
        }
        const auto& sv = m_sema.types.simdVecInfo(u);
        return (sv.lanes * typeSize(sv.elem)) == 16U;
    }

    bool isSimd96(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (m_sema.types.kindOf(u) != TypeKind::SimdVec) {
            return false;
        }
        const auto& sv = m_sema.types.simdVecInfo(u);
        return (sv.lanes * typeSize(sv.elem)) == 12U;
    }

    bool isSimd64(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (m_sema.types.kindOf(u) != TypeKind::SimdVec) {
            return false;
        }
        const auto& sv = m_sema.types.simdVecInfo(u);
        return (sv.lanes * typeSize(sv.elem)) == 8U;
    }

    bool isScalarGp(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        const TypeKind k = m_sema.types.kindOf(u);
        switch (k) {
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
        case TypeKind::CPtr:
        case TypeKind::CFn:
        case TypeKind::CStr:
        case TypeKind::Id:
            return true;
        case TypeKind::Enum: {
            for (const auto& v : m_sema.types.enumInfo(u).variants) {
                if (!v.payloads.empty()) {
                    return false;
                }
            }
            return true;
        }
        default:
            return false;
        }
    }

    bool isAggregate(TypeId ty) const
    {
        return !isUnitOrNever(ty) && !isScalarGp(ty) && !isFloat(ty) && !isSimdVec(ty);
    }

    bool isInt128(TypeId ty) const
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
        return k == TypeKind::I128 || k == TypeKind::U128;
    }

    bool isInt64(TypeId ty) const
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
        return k == TypeKind::I64 || k == TypeKind::U64 || k == TypeKind::ISize || k == TypeKind::USize
            || k == TypeKind::CPtr || k == TypeKind::CFn || k == TypeKind::CStr || k == TypeKind::Id;
    }

    bool isSigned(TypeId ty) const
    {
        return m_sema.types.isSignedInt(unwrapDistinct(ty));
    }

    uint32_t typeAlign(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isUnitOrNever(u)) {
            return 1U;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        if (k == TypeKind::Table || k == TypeKind::FnType) {
            return 8U;
        }
        if (k == TypeKind::Id) {
            return 4U;
        }
        if (k == TypeKind::TableRow) {
            const auto& ti = m_sema.types.tableInfo(m_sema.types.tableRowTarget(u));
            uint32_t ma = 1U;
            for (const auto& col : ti.cols) {
                ma = std::max(ma, typeAlign(col.type));
            }
            return ma;
        }
        if (k == TypeKind::Option) {
            const TypeId inner = m_sema.types.optionInfo(u).inner;
            return isUnitOrNever(inner) ? 1U : typeAlign(inner);
        }
        if (k == TypeKind::Tuple) {
            uint32_t ma = 1U;
            for (TypeId e : m_sema.types.tupleInfo(u).elems) {
                ma = std::max(ma, typeAlign(e));
            }
            return ma;
        }
        if (k == TypeKind::ErrorUnion) {
            uint32_t ma = 4U;
            for (TypeId v : m_sema.types.errorUnionInfo(u).variants) {
                ma = std::max(ma, typeAlign(v));
            }
            return ma;
        }
        const auto lay = m_sema.types.layoutOf(u);
        return (lay.valid && lay.align > 0U) ? static_cast<uint32_t>(lay.align) : 8U;
    }

    uint32_t typeSize(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isUnitOrNever(u)) {
            return 0U;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        if (k == TypeKind::FnType) {
            return 16U;
        }
        if (k == TypeKind::Id) {
            return 8U;
        }
        if (k == TypeKind::Table) {
            return static_cast<uint32_t>(72U + m_sema.types.tableInfo(u).cols.size() * 8U);
        }
        if (k == TypeKind::TableRow) {
            const auto& ti = m_sema.types.tableInfo(m_sema.types.tableRowTarget(u));
            uint32_t off = 0U;
            uint32_t ma = 1U;
            for (const auto& col : ti.cols) {
                const uint32_t ca = typeAlign(col.type);
                ma = std::max(ma, ca);
                off = alignUpU32(off, ca) + typeSize(col.type);
            }
            return std::max<uint32_t>(alignUpU32(off, ma), 1U);
        }
        if (k == TypeKind::Option) {
            const TypeId inner = m_sema.types.optionInfo(u).inner;
            if (isUnitOrNever(inner)) {
                return 1U;
            }
            const uint32_t ia = typeAlign(inner);
            return alignUpU32(alignUpU32(1U, ia) + typeSize(inner), ia);
        }
        if (k == TypeKind::Tuple) {
            uint32_t off = 0U;
            uint32_t ma = 1U;
            for (TypeId e : m_sema.types.tupleInfo(u).elems) {
                const uint32_t ea = typeAlign(e);
                ma = std::max(ma, ea);
                off = alignUpU32(off, ea) + typeSize(e);
            }
            return std::max<uint32_t>(alignUpU32(off, ma), 1U);
        }
        if (k == TypeKind::ErrorUnion) {
            uint32_t maxPay = 0U;
            uint32_t maxAl = 4U;
            for (TypeId v : m_sema.types.errorUnionInfo(u).variants) {
                maxPay = std::max(maxPay, typeSize(v));
                maxAl = std::max(maxAl, typeAlign(v));
            }
            return alignUpU32(alignUpU32(4U, maxAl) + maxPay, maxAl);
        }
        const auto lay = m_sema.types.layoutOf(u);
        return (lay.valid && lay.size > 0U) ? static_cast<uint32_t>(lay.size) : 8U;
    }

    uint32_t tableRowColOffset(TypeId rowTy, size_t colIdx) const
    {
        const auto& ti = m_sema.types.tableInfo(m_sema.types.tableRowTarget(unwrapDistinct(rowTy)));
        uint32_t off = 0U;
        for (size_t i = 0; i < colIdx && i < ti.cols.size(); ++i) {
            off = alignUpU32(off, typeAlign(ti.cols[i].type)) + typeSize(ti.cols[i].type);
        }
        return (colIdx < ti.cols.size()) ? alignUpU32(off, typeAlign(ti.cols[colIdx].type)) : off;
    }

    uint32_t tupleElemOffset(TypeId tupTy, size_t idx) const
    {
        const auto& elems = m_sema.types.tupleInfo(unwrapDistinct(tupTy)).elems;
        uint32_t off = 0U;
        for (size_t i = 0; i < idx && i < elems.size(); ++i) {
            off = alignUpU32(off, typeAlign(elems[i])) + typeSize(elems[i]);
        }
        return (idx < elems.size()) ? alignUpU32(off, typeAlign(elems[idx])) : off;
    }

    uint32_t optionPayloadOffset(TypeId optTy) const
    {
        const TypeId inner = m_sema.types.optionInfo(unwrapDistinct(optTy)).inner;
        return isUnitOrNever(inner) ? 1U : alignUpU32(1U, typeAlign(inner));
    }

    uint32_t errorUnionPayloadOffset(TypeId euTy) const
    {
        uint32_t maxAl = 4U;
        for (TypeId v : m_sema.types.errorUnionInfo(unwrapDistinct(euTy)).variants) {
            maxAl = std::max(maxAl, typeAlign(v));
        }
        return alignUpU32(4U, maxAl);
    }

    uint32_t enumVariantPayloadOffset(TypeId enumTy, uint32_t vIdx, uint32_t pIdx) const
    {
        const auto& ei = m_sema.types.enumInfo(unwrapDistinct(enumTy));
        uint32_t unionAl = 4U;
        for (const auto& v : ei.variants) {
            for (TypeId p : v.payloads) {
                unionAl = std::max(unionAl, typeAlign(p));
            }
        }
        uint32_t off = alignUpU32(4U, unionAl);
        const auto& payloads = ei.variants[vIdx].payloads;
        for (uint32_t i = 0; i < pIdx && i < payloads.size(); ++i) {
            off = alignUpU32(off, typeAlign(payloads[i])) + typeSize(payloads[i]);
        }
        return (pIdx < payloads.size()) ? alignUpU32(off, typeAlign(payloads[pIdx])) : off;
    }

    uint32_t resultPayloadOffset(TypeId okTy, TypeId errTy) const
    {
        const uint32_t okAl = isUnitOrNever(okTy) ? 1U : typeAlign(okTy);
        const uint32_t errAl = isUnitOrNever(errTy) ? 1U : typeAlign(errTy);
        return alignUpU32(1U, std::max(okAl, errAl));
    }

    uint32_t resultLayoutSize(TypeId okTy, TypeId errTy) const
    {
        const uint32_t okSz = isUnitOrNever(okTy) ? 0U : typeSize(okTy);
        const uint32_t errSz = isUnitOrNever(errTy) ? 0U : typeSize(errTy);
        const uint32_t okAl = isUnitOrNever(okTy) ? 1U : typeAlign(okTy);
        const uint32_t errAl = isUnitOrNever(errTy) ? 1U : typeAlign(errTy);
        const uint32_t ma = std::max(okAl, errAl);
        return alignUpU32(alignUpU32(1U, ma) + std::max(okSz, errSz), ma);
    }

    static bool isOwningClosureKind(ClosureKind k)
    {
        return k == ClosureKind::OwnFn || k == ClosureKind::OwnFnMut || k == ClosureKind::OwnFnOnce;
    }

    uint32_t ownLambdaCaptureOffset(const LambdaInfo& lam, size_t ci) const
    {
        uint32_t off = 0U;
        for (size_t i = 0; i < ci && i < lam.captures.size(); ++i) {
            const TypeId cty = m_sema.locals[lam.captures[i].localId].type;
            off = alignUpU32(off, typeAlign(cty)) + typeSize(cty);
        }
        const TypeId cty = m_sema.locals[lam.captures[ci].localId].type;
        return alignUpU32(off, typeAlign(cty));
    }

    uint32_t ownLambdaEnvSize(const LambdaInfo& lam) const
    {
        uint32_t off = 0U;
        for (const auto& cap : lam.captures) {
            const TypeId cty = m_sema.locals[cap.localId].type;
            off = alignUpU32(off, typeAlign(cty)) + typeSize(cty);
        }
        return std::max<uint32_t>(alignUpU32(off, 8U), 8U);
    }

    int32_t allocSlot(uint32_t size, uint32_t align = 8U)
    {
        const uint32_t effAlign = std::max<uint32_t>(align, 8U);
        m_frameBytes = alignUpU32(m_frameBytes + std::max<uint32_t>(size, 8U), effAlign);
        return -static_cast<int32_t>(m_frameBytes);
    }

    void ensureLocalSlot(uint32_t lid)
    {
        if (lid > 0U && lid < m_sema.locals.size() && !m_localSlots.contains(lid)) {
            const TypeId ty = m_sema.locals[lid].type;
            m_localSlots[lid] = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
            m_localIsPtr[lid] = false;
        }
    }

    uint32_t addRodataString(std::string_view s)
    {
        const uint32_t off = static_cast<uint32_t>(m_rodata.size());
        m_rodata.insert(m_rodata.end(), s.begin(), s.end());
        m_rodata.push_back(0U);
        return off;
    }

    uint32_t addRodataEmbed(uint32_t embedId)
    {
        if (const auto it = m_embedRodataOffs.find(embedId); it != m_embedRodataOffs.end()) {
            return it->second;
        }
        if (embedId >= m_sema.embeddedAssets.size()) {
            return addRodataString({});
        }
        const auto& bytes = m_sema.embeddedAssets[embedId].bytes;
        if (bytes.size() >= 8U) {
            while ((m_rodata.size() % 8U) != 0U) {
                m_rodata.push_back(0U);
            }
        }
        const uint32_t off = static_cast<uint32_t>(m_rodata.size());
        m_rodata.insert(m_rodata.end(), bytes.begin(), bytes.end());
        m_rodata.push_back(0U);
        m_embedRodataOffs[embedId] = off;
        return off;
    }

    static void appendLeBytes(std::vector<uint8_t>& out, uint64_t val, uint32_t nbytes)
    {
        for (uint32_t i = 0U; i < nbytes; ++i) {
            out.push_back(static_cast<uint8_t>((val >> (i * 8U)) & 0xFFU));
        }
    }

    bool serializeConstBytes(const ConstValue& cv, TypeId ty, std::vector<uint8_t>& out) const
    {
        const TypeId u = unwrapDistinct(ty);
        const uint32_t sz = typeSize(u);
        const TypeKind k = m_sema.types.kindOf(u);
        if (cv.kind == ConstValue::Kind::Distinct) {
            if (cv.elements.size() != 1U) {
                return false;
            }
            return serializeConstBytes(cv.elements[0], u, out);
        }
        if (cv.kind == ConstValue::Kind::Zeroed || cv.kind == ConstValue::Kind::IdNull) {
            out.insert(out.end(), sz, 0U);
            return true;
        }
        if (cv.kind == ConstValue::Kind::Bool) {
            out.push_back(cv.boolVal ? 1U : 0U);
            return true;
        }
        if (cv.kind == ConstValue::Kind::Signed) {
            const uint64_t lo = static_cast<uint64_t>(cv.signedVal);
            if (sz == 16U) {
                appendLeBytes(out, lo, 8U);
                appendLeBytes(out, (cv.signedVal < 0) ? ~0ULL : 0ULL, 8U);
                return true;
            }
            if (sz <= 8U) {
                appendLeBytes(out, lo, sz);
                return true;
            }
            return false;
        }
        if (cv.kind == ConstValue::Kind::Unsigned) {
            if (sz == 16U) {
                appendLeBytes(out, cv.unsignedVal, 8U);
                appendLeBytes(out, 0ULL, 8U);
                return true;
            }
            if (sz <= 8U) {
                appendLeBytes(out, cv.unsignedVal, sz);
                return true;
            }
            return false;
        }
        if (cv.kind == ConstValue::Kind::Float) {
            if (k == TypeKind::F32) {
                appendLeBytes(out, std::bit_cast<uint32_t>(static_cast<float>(cv.floatVal)), 4U);
                return true;
            }
            if (k == TypeKind::F64) {
                appendLeBytes(out, std::bit_cast<uint64_t>(cv.floatVal), 8U);
                return true;
            }
            return false;
        }
        if (cv.kind == ConstValue::Kind::Enum && k == TypeKind::Enum) {
            if (!isScalarGp(u)) {
                if (!cv.elements.empty() || sz < 4U) {
                    return false;
                }
                appendLeBytes(out, cv.unsignedVal, 4U);
                out.insert(out.end(), sz - 4U, 0U);
                return true;
            }
            if (sz <= 8U) {
                const auto& ei = m_sema.types.enumInfo(u);
                uint64_t ev = cv.unsignedVal;
                if (ei.isOpenExternC && cv.unsignedVal < ei.variants.size()) {
                    ev = static_cast<uint64_t>(ei.variants[cv.unsignedVal].value);
                }
                appendLeBytes(out, ev, sz);
                return true;
            }
            return false;
        }
        if (cv.kind == ConstValue::Kind::Array && k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(u);
            if (cv.elements.size() != ai.length) {
                return false;
            }
            for (const auto& elem : cv.elements) {
                if (!serializeConstBytes(elem, ai.elem, out)) {
                    return false;
                }
            }
            return true;
        }
        if (cv.kind == ConstValue::Kind::Tuple && k == TypeKind::Tuple) {
            const auto& elems = m_sema.types.tupleInfo(u).elems;
            if (cv.elements.size() != elems.size()) {
                return false;
            }
            const size_t base = out.size();
            for (size_t i = 0; i < elems.size(); ++i) {
                const uint32_t off = tupleElemOffset(u, i);
                while (out.size() < base + off) {
                    out.push_back(0U);
                }
                if (!serializeConstBytes(cv.elements[i], elems[i], out)) {
                    return false;
                }
            }
            while (out.size() < base + sz) {
                out.push_back(0U);
            }
            return true;
        }
        if (cv.kind == ConstValue::Kind::Struct && k == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(u);
            const auto sl = m_sema.types.structLayoutOf(u);
            if (!sl.valid || si.isUnion || si.layoutKind == StructLayoutKind::Packed
                || si.layoutKind == StructLayoutKind::Std140 || cv.elements.size() != si.fields.size()
                || sl.fields.size() != si.fields.size()) {
                return false;
            }
            const bool hasOrder = sl.physicalOrder.size() == si.fields.size();
            const size_t base = out.size();
            for (size_t pi = 0; pi < si.fields.size(); ++pi) {
                const size_t idx = hasOrder ? static_cast<size_t>(sl.physicalOrder[pi]) : pi;
                const uint64_t off = sl.fields[idx].byteOffset;
                while (out.size() < base + off) {
                    out.push_back(0U);
                }
                if (!serializeConstBytes(cv.elements[idx], si.fields[idx].type, out)) {
                    return false;
                }
            }
            while (out.size() < base + sz) {
                out.push_back(0U);
            }
            return true;
        }
        return false;
    }

    bool addRodataConst(uint32_t constIdx, TypeId ty, uint32_t& outOff)
    {
        if (const auto it = m_constRodataOffs.find(constIdx); it != m_constRodataOffs.end()) {
            outOff = it->second;
            return true;
        }
        std::vector<uint8_t> raw;
        if (!serializeConstBytes(m_sema.consts[constIdx].foldedValue, ty, raw)) {
            return false;
        }
        const uint32_t al = typeAlign(ty);
        if (al > 1U) {
            while ((m_rodata.size() % al) != 0U) {
                m_rodata.push_back(0U);
            }
        }
        outOff = static_cast<uint32_t>(m_rodata.size());
        m_rodata.insert(m_rodata.end(), raw.begin(), raw.end());
        m_constRodataOffs[constIdx] = outOff;
        return true;
    }

    bool addRodataSpirv(Span sp, uint32_t kernelIdx, uint32_t& outOff, uint32_t& outWords)
    {
        if (const auto it = m_spirvRodata.find(kernelIdx); it != m_spirvRodata.end()) {
            outOff = it->second.first;
            outWords = it->second.second;
            return true;
        }
        if (kernelIdx >= m_sema.kernels.size()) {
            fail(sp, "invalid shader index for SPIR-V emission");
            return false;
        }
        if (!m_rvsdg.has_value()) {
            m_rvsdg = buildAndOptimizeRvsdg(m_ast, m_strings, m_sema);
        }
        const uint32_t kFnIdx = m_sema.kernels[kernelIdx].fnIdx;
        uint32_t rvsdgIdx = std::numeric_limits<uint32_t>::max();
        for (uint32_t ri = 0; ri < m_rvsdg->functions.size(); ++ri) {
            if (m_rvsdg->functions[ri].fnIdx == kFnIdx) {
                rvsdgIdx = ri;
                break;
            }
        }
        if (rvsdgIdx == std::numeric_limits<uint32_t>::max()) {
            fail(sp, "failed to locate lowered RVSDG for shader");
            return false;
        }
        const SpirvEmitResult spv = emitKernelSpirv(*m_rvsdg, rvsdgIdx, m_sema, m_strings);
        if (!spv.ok) {
            fail(sp, spv.error.empty() ? "failed to emit SPIR-V binary for shader" : spv.error);
            return false;
        }
        while ((m_rodata.size() % 4U) != 0U) {
            m_rodata.push_back(0U);
        }
        outOff = static_cast<uint32_t>(m_rodata.size());
        outWords = static_cast<uint32_t>(spv.words.size());
        for (uint32_t w : spv.words) {
            m_rodata.push_back(static_cast<uint8_t>(w & 0xFFU));
            m_rodata.push_back(static_cast<uint8_t>((w >> 8U) & 0xFFU));
            m_rodata.push_back(static_cast<uint8_t>((w >> 16U) & 0xFFU));
            m_rodata.push_back(static_cast<uint8_t>((w >> 24U) & 0xFFU));
        }
        m_spirvRodata[kernelIdx] = {outOff, outWords};
        return true;
    }

    uint8_t rtArg0() const
    {
        return (m_abi == X64Abi::Win64) ? kRcx : kRdi;
    }

    uint8_t rtArg1() const
    {
        return (m_abi == X64Abi::Win64) ? kRdx : kRsi;
    }

    uint8_t rtArg2() const
    {
        return (m_abi == X64Abi::Win64) ? kR8 : kRdx;
    }

    uint8_t rtArg3() const
    {
        return (m_abi == X64Abi::Win64) ? kR9 : kRcx;
    }

    void emitRtAllocStubs()
    {
        // Target-native volatile ABI: (RDI, RSI, RDX, RCX) on SysV, (RCX, RDX, R8, R9) on Win64.
        // rt_alloc(size: arg0, align: arg1) -> RAX
        m_cb.bindLabel(m_rtAllocLabel);
        m_cb.pushReg(kRbp);
        m_cb.movRR(kRbp, kRsp, true);
        m_cb.subRI32(kRsp, 32);
        m_cb.movMR64(kRbp, -8, rtArg0()); // size
        m_cb.movMR64(kRbp, -16, rtArg1()); // align
        // Check custom allocator hook at .bss + 8.
        m_cb.leaRipRw(kR10, kBssAllocHookOff);
        m_cb.movRM64(kR11, kR10, 8);
        const uint32_t defaultAllocLbl = m_cb.newLabel();
        m_cb.testRR(kR11, kR11, true);
        m_cb.jccLabel(kCcE, defaultAllocLbl);
        // Dispatch to trampoline(ctx, size, align) using target ABI.
        if (m_abi == X64Abi::Win64) {
            m_cb.movRM64(kRcx, kR10, 0);
            m_cb.movRM64(kRdx, kRbp, -8);
            m_cb.movRM64(kR8, kRbp, -16);
            m_cb.subRI32(kRsp, 32);
            m_cb.callReg(kR11);
            m_cb.addRI32(kRsp, 32);
        } else {
            m_cb.movRM64(kRdi, kR10, 0);
            m_cb.movRM64(kRsi, kRbp, -8);
            m_cb.movRM64(kRdx, kRbp, -16);
            m_cb.callReg(kR11);
        }
        m_cb.movRR(kRsp, kRbp, true);
        m_cb.popReg(kRbp);
        m_cb.ret();

        m_cb.bindLabel(defaultAllocLbl);
        // Guard against unsigned wraparound before aligning size up to 16 bytes.
        m_cb.movRM64(kRcx, kRbp, -8);
        m_cb.movRI64(kR11, std::numeric_limits<uint64_t>::max() - 65536ULL);
        const uint32_t szSafeLbl = m_cb.newLabel();
        m_cb.cmpRR(kRcx, kR11, true);
        m_cb.jccLabel(kCcBe, szSafeLbl);
        m_cb.ud2();
        m_cb.bindLabel(szSafeLbl);
        m_cb.addRI32(kRcx, 15);
        m_cb.andRI8(kRcx, static_cast<uint8_t>(~15U), true);
        const uint32_t szNzLbl = m_cb.newLabel();
        m_cb.testRR(kRcx, kRcx, true);
        m_cb.jccLabel(kCcNe, szNzLbl);
        m_cb.movRI32(kRcx, 16U);
        m_cb.bindLabel(szNzLbl);

        // Initialize static bump pool on first call.
        m_cb.leaRipRw(kR10, kBssBumpCurOff);
        m_cb.movRM64(kRax, kR10, 0);
        const uint32_t poolInitedLbl = m_cb.newLabel();
        m_cb.testRR(kRax, kRax, true);
        m_cb.jccLabel(kCcNe, poolInitedLbl);
        m_cb.leaRipRw(kRax, kBssStaticPoolOff);
        m_cb.movMR64(kR10, 0, kRax);
        m_cb.movRR(kR11, kRax, true);
        m_cb.addRI32(kR11, static_cast<int32_t>(kBssStaticPoolBytes));
        m_cb.movMR64(kR10, 8, kR11);
        m_cb.bindLabel(poolInitedLbl);

        // Check cur + size does not wrap and cur + size <= end.
        m_cb.movRR(kR11, kRax, true);
        m_cb.addRR(kR11, kRcx, true);
        m_cb.cmpRR(kR11, kRax, true);
        const uint32_t oomLbl = m_cb.newLabel();
        m_cb.jccLabel(kCcB, oomLbl);
        m_cb.movRM64(kRdx, kR10, 8);
        m_cb.cmpRR(kR11, kRdx, true);
        m_cb.jccLabel(kCcA, oomLbl);
        m_cb.movMR64(kR10, 0, kR11);
        m_cb.movRR(kRsp, kRbp, true);
        m_cb.popReg(kRbp);
        m_cb.ret();

        m_cb.bindLabel(oomLbl);
        if (!m_emitObj && (m_abi == X64Abi::SysVLinux || m_abi == X64Abi::SysVFreeBsd)) {
            // Refill via mmap(0, max(size, 65536), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0).
            m_cb.movRR(kRsi, kRcx, true);
            m_cb.movRI32(kR11, 65536U);
            m_cb.cmpRR(kRsi, kR11, true);
            m_cb.cmovcc(kCcB, kRsi, kR11, true);
            m_cb.movMR64(kRbp, -8, kRcx);
            m_cb.movMR64(kRbp, -16, kRsi);
            m_cb.xorRR(kRdi, kRdi, false); // addr = 0
            m_cb.movRI32(kRdx, 3U); // PROT_READ | PROT_WRITE
            m_cb.movRI32(kR10, (m_abi == X64Abi::SysVFreeBsd) ? 0x1002U : 0x22U);
            m_cb.movRI64(kR8, ~0ULL); // fd = -1
            m_cb.xorRR(kR9, kR9, false); // offset = 0
            m_cb.movRI32(kRax, (m_abi == X64Abi::SysVFreeBsd) ? kFreeBsdX64SysMmap : kLinuxX64SysMmap);
            m_cb.syscall();
            const uint32_t mmapTrapLbl = m_cb.newLabel();
            if (m_abi == X64Abi::SysVFreeBsd) {
                m_cb.jccLabel(kCcB, mmapTrapLbl); // FreeBSD sets CF=1 on syscall error
            } else {
                m_cb.movRI64(kR11, static_cast<uint64_t>(static_cast<int64_t>(-4095)));
                m_cb.cmpRR(kRax, kR11, true);
                m_cb.jccLabel(kCcAe, mmapTrapLbl);
            }
            m_cb.testRR(kRax, kRax, true);
            m_cb.jccLabel(kCcE, mmapTrapLbl);
            m_cb.movRM64(kRcx, kRbp, -8);
            m_cb.movRM64(kRsi, kRbp, -16);
            m_cb.leaRipRw(kR10, kBssBumpCurOff);
            m_cb.movRR(kR11, kRax, true);
            m_cb.addRR(kR11, kRcx, true);
            m_cb.cmpRR(kR11, kRax, true);
            m_cb.jccLabel(kCcB, mmapTrapLbl);
            m_cb.movMR64(kR10, 0, kR11);
            m_cb.movRR(kR11, kRax, true);
            m_cb.addRR(kR11, kRsi, true);
            m_cb.cmpRR(kR11, kRax, true);
            m_cb.jccLabel(kCcB, mmapTrapLbl);
            m_cb.movMR64(kR10, 8, kR11);
            m_cb.movRR(kRsp, kRbp, true);
            m_cb.popReg(kRbp);
            m_cb.ret();
            m_cb.bindLabel(mmapTrapLbl);
            m_cb.ud2();
        } else {
            m_cb.ud2();
        }

        // rt_realloc(ptr: arg0, old_sz: arg1, new_sz: arg2, align: arg3) -> RAX
        m_cb.bindLabel(m_rtReallocLabel);
        m_cb.pushReg(kRbp);
        m_cb.movRR(kRbp, kRsp, true);
        m_cb.subRI32(kRsp, 32);
        m_cb.movMR64(kRbp, -8, rtArg0()); // ptr
        m_cb.movMR64(kRbp, -16, rtArg1()); // old_sz
        m_cb.movMR64(kRbp, -24, rtArg2()); // new_sz
        m_cb.movMR64(kRbp, -32, rtArg3()); // align
        // Check custom realloc hook at .bss + 16.
        m_cb.leaRipRw(kR10, kBssAllocHookOff);
        m_cb.movRM64(kR11, kR10, 16);
        const uint32_t defaultReallocLbl = m_cb.newLabel();
        m_cb.testRR(kR11, kR11, true);
        m_cb.jccLabel(kCcE, defaultReallocLbl);
        if (m_abi == X64Abi::Win64) {
            m_cb.movRM64(kRcx, kR10, 0);
            m_cb.movRM64(kRdx, kRbp, -8);
            m_cb.movRM64(kR8, kRbp, -16);
            m_cb.movRM64(kR9, kRbp, -24);
            m_cb.subRI32(kRsp, 48); // 32 shadow + 8 5th arg (align) + 8 pad
            m_cb.movRM64(kRax, kRbp, -32);
            m_cb.movMR64(kRsp, 32, kRax);
            m_cb.callReg(kR11);
            m_cb.addRI32(kRsp, 48);
        } else {
            m_cb.movRM64(kRdi, kR10, 0);
            m_cb.movRM64(kRsi, kRbp, -8);
            m_cb.movRM64(kRdx, kRbp, -16);
            m_cb.movRM64(kRcx, kRbp, -24);
            m_cb.movRM64(kR8, kRbp, -32);
            m_cb.callReg(kR11);
        }
        m_cb.movRR(kRsp, kRbp, true);
        m_cb.popReg(kRbp);
        m_cb.ret();

        m_cb.bindLabel(defaultReallocLbl);
        m_cb.movRM64(rtArg0(), kRbp, -24); // new_sz
        m_cb.movRM64(rtArg1(), kRbp, -32); // align
        m_cb.callLabel(m_rtAllocLabel);
        m_cb.movRM64(kR10, kRbp, -8); // old ptr
        const uint32_t reallocDoneLbl = m_cb.newLabel();
        m_cb.testRR(kR10, kR10, true);
        m_cb.jccLabel(kCcE, reallocDoneLbl);
        m_cb.movRM64(kRcx, kRbp, -16); // old_sz
        m_cb.movRM64(kRdx, kRbp, -24); // new_sz
        m_cb.cmpRR(kRcx, kRdx, true);
        m_cb.cmovcc(kCcA, kRcx, kRdx, true); // min(old_sz, new_sz)
        m_cb.movRR(kR11, kRax, true); // dst cursor
        const uint32_t cpTop = m_cb.newLabel();
        m_cb.bindLabel(cpTop);
        m_cb.testRR(kRcx, kRcx, true);
        m_cb.jccLabel(kCcE, reallocDoneLbl);
        m_cb.movzxRM8(kRdx, kR10, 0);
        m_cb.movMR8(kR11, 0, kRdx);
        m_cb.addRI32(kR10, 1);
        m_cb.addRI32(kR11, 1);
        m_cb.subRI32(kRcx, 1);
        m_cb.jmpLabel(cpTop);
        m_cb.bindLabel(reallocDoneLbl);
        m_cb.movRR(kRsp, kRbp, true);
        m_cb.popReg(kRbp);
        m_cb.ret();

        // rt_free(ptr: arg0, size: arg1, align: arg2)
        m_cb.bindLabel(m_rtFreeLabel);
        m_cb.pushReg(kRbp);
        m_cb.movRR(kRbp, kRsp, true);
        m_cb.subRI32(kRsp, 32);
        m_cb.movMR64(kRbp, -8, rtArg0()); // ptr
        m_cb.movMR64(kRbp, -16, rtArg1()); // size
        m_cb.movMR64(kRbp, -24, rtArg2()); // align
        m_cb.leaRipRw(kR10, kBssAllocHookOff);
        m_cb.movRM64(kR11, kR10, 24);
        const uint32_t freeDoneLbl = m_cb.newLabel();
        m_cb.testRR(kR11, kR11, true);
        m_cb.jccLabel(kCcE, freeDoneLbl);
        if (m_abi == X64Abi::Win64) {
            m_cb.movRM64(kRcx, kR10, 0);
            m_cb.movRM64(kRdx, kRbp, -8);
            m_cb.movRM64(kR8, kRbp, -16);
            m_cb.movRM64(kR9, kRbp, -24);
            m_cb.subRI32(kRsp, 32);
            m_cb.callReg(kR11);
            m_cb.addRI32(kRsp, 32);
        } else {
            m_cb.movRM64(kRdi, kR10, 0);
            m_cb.movRM64(kRsi, kRbp, -8);
            m_cb.movRM64(kRdx, kRbp, -16);
            m_cb.movRM64(kRcx, kRbp, -24);
            m_cb.callReg(kR11);
        }
        m_cb.bindLabel(freeDoneLbl);
        m_cb.movRR(kRsp, kRbp, true);
        m_cb.popReg(kRbp);
        m_cb.ret();
    }

    void emitWithAllocTrampolines(const std::vector<uint8_t>& skipFn)
    {
        for (size_t i = 0; i < m_sema.withAllocBinds.size(); ++i) {
            const auto& wb = m_sema.withAllocBinds[i];
            if (wb.allocFnIdx < skipFn.size() && skipFn[wb.allocFnIdx] != 0U) {
                continue;
            }
            const auto& lbls = m_withAllocLabels[i];

            const auto& allocFn = m_sema.fns[wb.allocFnIdx];
            const bool allocFallible = (allocFn.errorType != kErrorType);
            const bool allocSret = allocFallible || isAggregate(allocFn.returnType);
            const uint32_t allocResSize = allocFallible
                ? alignUpU32(resultLayoutSize(allocFn.returnType, allocFn.errorType), 16U)
                : alignUpU32(typeSize(allocFn.returnType), 16U);
            const uint32_t allocPayloadOff =
                allocFallible ? resultPayloadOffset(allocFn.returnType, allocFn.errorType) : 0U;

            // alloc(ctx, size, align) -> *u8
            m_cb.bindLabel(lbls.allocLbl);
            m_cb.pushReg(kRbp);
            m_cb.movRR(kRbp, kRsp, true);
            const int32_t allocResOff = -64 - static_cast<int32_t>(allocResSize);
            const uint32_t allocFrame = alignUpU32(64U + allocResSize, 16U);
            m_cb.subRI32(kRsp, static_cast<int32_t>(allocFrame));
            if (m_abi == X64Abi::Win64) {
                m_cb.movMR64(kRbp, -8, kRcx);
                m_cb.movMR64(kRbp, -16, kRdx);
                m_cb.movMR64(kRbp, -24, kR8);
            } else {
                m_cb.movMR64(kRbp, -8, kRdi);
                m_cb.movMR64(kRbp, -16, kRsi);
                m_cb.movMR64(kRbp, -24, kRdx);
            }
            // Save and clear .bss hook to prevent re-entrant recursion.
            m_cb.leaRipRw(kR10, kBssAllocHookOff);
            m_cb.leaRM(kR11, kRbp, -56);
            memcpyConst(kR11, kR10, 32U);
            m_cb.xorRR(kRax, kRax, false);
            for (int32_t off = 0; off < 32; off += 8) {
                m_cb.movMR64(kR10, off, kRax);
            }
            if (allocSret) {
                if (m_abi == X64Abi::Win64) {
                    m_cb.leaRM(kRcx, kRbp, allocResOff);
                    m_cb.movRM64(kRdx, kRbp, -8);
                    m_cb.movRM64(kR8, kRbp, -16);
                    m_cb.movRM64(kR9, kRbp, -24);
                    m_cb.subRI32(kRsp, 32);
                    m_cb.callLabel(m_fnLabels[wb.allocFnIdx]);
                    m_cb.addRI32(kRsp, 32);
                } else {
                    m_cb.leaRM(kRdi, kRbp, allocResOff);
                    m_cb.movRM64(kRsi, kRbp, -8);
                    m_cb.movRM64(kRdx, kRbp, -16);
                    m_cb.movRM64(kRcx, kRbp, -24);
                    m_cb.callLabel(m_fnLabels[wb.allocFnIdx]);
                }
            } else {
                if (m_abi == X64Abi::Win64) {
                    m_cb.movRM64(kRcx, kRbp, -8);
                    m_cb.movRM64(kRdx, kRbp, -16);
                    m_cb.movRM64(kR8, kRbp, -24);
                    m_cb.subRI32(kRsp, 32);
                    m_cb.callLabel(m_fnLabels[wb.allocFnIdx]);
                    m_cb.addRI32(kRsp, 32);
                } else {
                    m_cb.movRM64(kRdi, kRbp, -8);
                    m_cb.movRM64(kRsi, kRbp, -16);
                    m_cb.movRM64(kRdx, kRbp, -24);
                    m_cb.callLabel(m_fnLabels[wb.allocFnIdx]);
                }
                m_cb.movMR64(kRbp, -64, kRax);
            }
            m_cb.leaRipRw(kR10, kBssAllocHookOff);
            m_cb.leaRM(kR11, kRbp, -56);
            memcpyConst(kR10, kR11, 32U);
            if (allocFallible) {
                m_cb.movzxRM8(kR10, kRbp, allocResOff);
                m_cb.testRR(kR10, kR10, false);
                const uint32_t okLbl = m_cb.newLabel();
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.jccLabel(kCcE, okLbl);
                m_cb.xorRR(kRax, kRax, false);
                m_cb.jmpLabel(doneLbl);
                m_cb.bindLabel(okLbl);
                m_cb.movRM64(kRax, kRbp, allocResOff + static_cast<int32_t>(allocPayloadOff));
                m_cb.bindLabel(doneLbl);
            } else if (allocSret) {
                m_cb.movRM64(kRax, kRbp, allocResOff);
            } else {
                m_cb.movRM64(kRax, kRbp, -64);
            }
            m_cb.movRR(kRsp, kRbp, true);
            m_cb.popReg(kRbp);
            m_cb.ret();

            const auto& reallocFn = m_sema.fns[wb.reallocFnIdx];
            const bool reallocFallible = (reallocFn.errorType != kErrorType);
            const bool reallocSret = reallocFallible || isAggregate(reallocFn.returnType);
            const uint32_t reallocResSize = reallocFallible
                ? alignUpU32(resultLayoutSize(reallocFn.returnType, reallocFn.errorType), 16U)
                : alignUpU32(typeSize(reallocFn.returnType), 16U);
            const uint32_t reallocPayloadOff =
                reallocFallible ? resultPayloadOffset(reallocFn.returnType, reallocFn.errorType) : 0U;

            // realloc(ctx, ptr, old_sz, new_sz, align) -> *u8
            m_cb.bindLabel(lbls.reallocLbl);
            m_cb.pushReg(kRbp);
            m_cb.movRR(kRbp, kRsp, true);
            const int32_t reallocBlkOff = -104; // 24-byte AllocBlock{ptr, old_sz, align}
            const int32_t reallocResOff = -112 - static_cast<int32_t>(reallocResSize);
            const uint32_t reallocFrame = alignUpU32(112U + reallocResSize, 16U);
            m_cb.subRI32(kRsp, static_cast<int32_t>(reallocFrame));
            if (m_abi == X64Abi::Win64) {
                m_cb.movMR64(kRbp, -8, kRcx);
                m_cb.movMR64(kRbp, -16, kRdx);
                m_cb.movMR64(kRbp, -24, kR8);
                m_cb.movMR64(kRbp, -32, kR9);
                m_cb.movRM64(kRax, kRbp, 48); // 5th arg on Win64 stack
                m_cb.movMR64(kRbp, -40, kRax);
            } else {
                m_cb.movMR64(kRbp, -8, kRdi);
                m_cb.movMR64(kRbp, -16, kRsi);
                m_cb.movMR64(kRbp, -24, kRdx);
                m_cb.movMR64(kRbp, -32, kRcx);
                m_cb.movMR64(kRbp, -40, kR8);
            }
            // Populate AllocBlock{ptr, old_sz, align} at reallocBlkOff.
            m_cb.movRM64(kRax, kRbp, -16);
            m_cb.movMR64(kRbp, reallocBlkOff, kRax);
            m_cb.movRM64(kRax, kRbp, -24);
            m_cb.movMR64(kRbp, reallocBlkOff + 8, kRax);
            m_cb.movRM64(kRax, kRbp, -40);
            m_cb.movMR64(kRbp, reallocBlkOff + 16, kRax);
            // Save and clear .bss hook.
            m_cb.leaRipRw(kR10, kBssAllocHookOff);
            m_cb.leaRM(kR11, kRbp, -72);
            memcpyConst(kR11, kR10, 32U);
            m_cb.xorRR(kRax, kRax, false);
            for (int32_t off = 0; off < 32; off += 8) {
                m_cb.movMR64(kR10, off, kRax);
            }
            if (reallocSret) {
                if (m_abi == X64Abi::Win64) {
                    m_cb.leaRM(kRcx, kRbp, reallocResOff);
                    m_cb.movRM64(kRdx, kRbp, -8);
                    m_cb.leaRM(kR8, kRbp, reallocBlkOff);
                    m_cb.movRM64(kR9, kRbp, -32);
                    m_cb.subRI32(kRsp, 48); // 32 shadow + 8 5th arg (new_align) + 8 pad
                    m_cb.movRM64(kRax, kRbp, -40);
                    m_cb.movMR64(kRsp, 32, kRax);
                    m_cb.callLabel(m_fnLabels[wb.reallocFnIdx]);
                    m_cb.addRI32(kRsp, 48);
                } else {
                    m_cb.leaRM(kRdi, kRbp, reallocResOff);
                    m_cb.movRM64(kRsi, kRbp, -8);
                    m_cb.leaRM(kRdx, kRbp, reallocBlkOff);
                    m_cb.movRM64(kRcx, kRbp, -32);
                    m_cb.movRM64(kR8, kRbp, -40);
                    m_cb.callLabel(m_fnLabels[wb.reallocFnIdx]);
                }
            } else {
                if (m_abi == X64Abi::Win64) {
                    m_cb.movRM64(kRcx, kRbp, -8);
                    m_cb.leaRM(kRdx, kRbp, reallocBlkOff);
                    m_cb.movRM64(kR8, kRbp, -32);
                    m_cb.movRM64(kR9, kRbp, -40);
                    m_cb.subRI32(kRsp, 32);
                    m_cb.callLabel(m_fnLabels[wb.reallocFnIdx]);
                    m_cb.addRI32(kRsp, 32);
                } else {
                    m_cb.movRM64(kRdi, kRbp, -8);
                    m_cb.leaRM(kRsi, kRbp, reallocBlkOff);
                    m_cb.movRM64(kRdx, kRbp, -32);
                    m_cb.movRM64(kRcx, kRbp, -40);
                    m_cb.callLabel(m_fnLabels[wb.reallocFnIdx]);
                }
                m_cb.movMR64(kRbp, -112, kRax);
            }
            m_cb.leaRipRw(kR10, kBssAllocHookOff);
            m_cb.leaRM(kR11, kRbp, -72);
            memcpyConst(kR10, kR11, 32U);
            if (reallocFallible) {
                m_cb.movzxRM8(kR10, kRbp, reallocResOff);
                m_cb.testRR(kR10, kR10, false);
                const uint32_t okLbl = m_cb.newLabel();
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.jccLabel(kCcE, okLbl);
                m_cb.xorRR(kRax, kRax, false);
                m_cb.jmpLabel(doneLbl);
                m_cb.bindLabel(okLbl);
                m_cb.movRM64(kRax, kRbp, reallocResOff + static_cast<int32_t>(reallocPayloadOff));
                m_cb.bindLabel(doneLbl);
            } else if (reallocSret) {
                m_cb.movRM64(kRax, kRbp, reallocResOff);
            } else {
                m_cb.movRM64(kRax, kRbp, -112);
            }
            m_cb.movRR(kRsp, kRbp, true);
            m_cb.popReg(kRbp);
            m_cb.ret();

            const auto& freeFn = m_sema.fns[wb.freeFnIdx];
            const bool freeFallible = (freeFn.errorType != kErrorType);
            const bool freeSret = freeFallible || isAggregate(freeFn.returnType);
            const uint32_t freeResSize = freeFallible
                ? alignUpU32(resultLayoutSize(freeFn.returnType, freeFn.errorType), 16U)
                : (freeSret ? alignUpU32(typeSize(freeFn.returnType), 16U) : 0U);

            // free(ctx, ptr, size, align)
            m_cb.bindLabel(lbls.freeLbl);
            m_cb.pushReg(kRbp);
            m_cb.movRR(kRbp, kRsp, true);
            const int32_t freeBlkOff = -96; // 24-byte AllocBlock{ptr, size, align}
            const int32_t freeResOff = -96 - static_cast<int32_t>(freeResSize);
            const uint32_t freeFrame = alignUpU32(96U + freeResSize, 16U);
            m_cb.subRI32(kRsp, static_cast<int32_t>(freeFrame));
            if (m_abi == X64Abi::Win64) {
                m_cb.movMR64(kRbp, -8, kRcx);
                m_cb.movMR64(kRbp, -16, kRdx);
                m_cb.movMR64(kRbp, -24, kR8);
                m_cb.movMR64(kRbp, -32, kR9);
            } else {
                m_cb.movMR64(kRbp, -8, kRdi);
                m_cb.movMR64(kRbp, -16, kRsi);
                m_cb.movMR64(kRbp, -24, kRdx);
                m_cb.movMR64(kRbp, -32, kRcx);
            }
            m_cb.movRM64(kRax, kRbp, -16);
            m_cb.movMR64(kRbp, freeBlkOff, kRax);
            m_cb.movRM64(kRax, kRbp, -24);
            m_cb.movMR64(kRbp, freeBlkOff + 8, kRax);
            m_cb.movRM64(kRax, kRbp, -32);
            m_cb.movMR64(kRbp, freeBlkOff + 16, kRax);
            m_cb.leaRipRw(kR10, kBssAllocHookOff);
            m_cb.leaRM(kR11, kRbp, -64);
            memcpyConst(kR11, kR10, 32U);
            m_cb.xorRR(kRax, kRax, false);
            for (int32_t off = 0; off < 32; off += 8) {
                m_cb.movMR64(kR10, off, kRax);
            }
            if (freeSret) {
                if (m_abi == X64Abi::Win64) {
                    m_cb.leaRM(kRcx, kRbp, freeResOff);
                    m_cb.movRM64(kRdx, kRbp, -8);
                    m_cb.leaRM(kR8, kRbp, freeBlkOff);
                    m_cb.subRI32(kRsp, 32);
                    m_cb.callLabel(m_fnLabels[wb.freeFnIdx]);
                    m_cb.addRI32(kRsp, 32);
                } else {
                    m_cb.leaRM(kRdi, kRbp, freeResOff);
                    m_cb.movRM64(kRsi, kRbp, -8);
                    m_cb.leaRM(kRdx, kRbp, freeBlkOff);
                    m_cb.callLabel(m_fnLabels[wb.freeFnIdx]);
                }
            } else {
                if (m_abi == X64Abi::Win64) {
                    m_cb.movRM64(kRcx, kRbp, -8);
                    m_cb.leaRM(kRdx, kRbp, freeBlkOff);
                    m_cb.subRI32(kRsp, 32);
                    m_cb.callLabel(m_fnLabels[wb.freeFnIdx]);
                    m_cb.addRI32(kRsp, 32);
                } else {
                    m_cb.movRM64(kRdi, kRbp, -8);
                    m_cb.leaRM(kRsi, kRbp, freeBlkOff);
                    m_cb.callLabel(m_fnLabels[wb.freeFnIdx]);
                }
            }
            m_cb.leaRipRw(kR10, kBssAllocHookOff);
            m_cb.leaRM(kR11, kRbp, -64);
            memcpyConst(kR10, kR11, 32U);
            m_cb.movRR(kRsp, kRbp, true);
            m_cb.popReg(kRbp);
            m_cb.ret();
        }
    }

    bool emitCleanupsDownTo(size_t floor, bool isErrorExit)
    {
        for (size_t i = m_cleanups.size(); i > floor; --i) {
            const auto entry = m_cleanups[i - 1U];
            if (entry.kind == CleanupKind::WithAllocRestore) {
                m_cb.leaRipRw(kR10, kBssAllocHookOff);
                m_cb.leaRM(kR11, kRbp, entry.savedHookSlot);
                memcpyConst(kR10, kR11, 32U);
            } else if (entry.kind == CleanupKind::Defer || (entry.kind == CleanupKind::ErrDefer && isErrorExit)) {
                auto savedCleanups = std::move(m_cleanups);
                m_cleanups.clear();
                const bool ok = emitExpr(entry.body, false);
                m_cleanups = std::move(savedCleanups);
                if (!ok) {
                    return false;
                }
            }
        }
        return true;
    }

    void emitWidenError(int32_t srcSlot, TypeId srcTy, int32_t dstSlot, TypeId dstTy)
    {
        const TypeId sU = unwrapDistinct(srcTy);
        const TypeId dU = unwrapDistinct(dstTy);
        if (sU == dU) {
            m_cb.leaRM(kR10, kRbp, dstSlot);
            m_cb.leaRM(kR11, kRbp, srcSlot);
            memcpyConst(kR10, kR11, typeSize(dU));
            return;
        }
        const uint32_t dstSz = typeSize(dU);
        m_cb.leaRM(kR10, kRbp, dstSlot);
        memzeroConst(kR10, dstSz);
        if (m_sema.types.kindOf(dU) == TypeKind::ErrorUnion) {
            const auto& dstEu = m_sema.types.errorUnionInfo(dU);
            const uint32_t dstPayOff = errorUnionPayloadOffset(dU);
            if (m_sema.types.kindOf(sU) == TypeKind::ErrorUnion) {
                const auto& srcEu = m_sema.types.errorUnionInfo(sU);
                const uint32_t srcPayOff = errorUnionPayloadOffset(sU);
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.movRM32(kRax, kRbp, srcSlot);
                for (uint32_t si = 0; si < srcEu.variants.size(); ++si) {
                    const uint32_t nextLbl = m_cb.newLabel();
                    m_cb.movRI32(kR10, si);
                    m_cb.cmpRR(kRax, kR10, false);
                    m_cb.jccLabel(kCcNe, nextLbl);
                    uint32_t dstTag = 0U;
                    for (uint32_t di = 0; di < dstEu.variants.size(); ++di) {
                        if (unwrapDistinct(dstEu.variants[di]) == unwrapDistinct(srcEu.variants[si])) {
                            dstTag = di;
                            break;
                        }
                    }
                    m_cb.movRI32(kR10, dstTag);
                    m_cb.movMR32(kRbp, dstSlot, kR10);
                    m_cb.leaRM(kR10, kRbp, dstSlot + static_cast<int32_t>(dstPayOff));
                    m_cb.leaRM(kR11, kRbp, srcSlot + static_cast<int32_t>(srcPayOff));
                    memcpyConst(kR10, kR11, typeSize(srcEu.variants[si]));
                    m_cb.jmpLabel(doneLbl);
                    m_cb.bindLabel(nextLbl);
                }
                m_cb.bindLabel(doneLbl);
                return;
            }
            uint32_t dstTag = 0U;
            for (uint32_t di = 0; di < dstEu.variants.size(); ++di) {
                if (unwrapDistinct(dstEu.variants[di]) == sU) {
                    dstTag = di;
                    break;
                }
            }
            m_cb.movRI32(kR10, dstTag);
            m_cb.movMR32(kRbp, dstSlot, kR10);
            m_cb.leaRM(kR10, kRbp, dstSlot + static_cast<int32_t>(dstPayOff));
            m_cb.leaRM(kR11, kRbp, srcSlot);
            memcpyConst(kR10, kR11, typeSize(sU));
            return;
        }
        m_cb.leaRM(kR10, kRbp, dstSlot);
        m_cb.leaRM(kR11, kRbp, srcSlot);
        memcpyConst(kR10, kR11, std::min(typeSize(sU), dstSz));
    }

    void memzeroConst(uint8_t dstReg, uint32_t bytes)
    {
        if (bytes == 0U) {
            return;
        }
        const uint8_t zeroReg = (dstReg == kR11) ? kR10 : kR11;
        m_cb.xorRR(zeroReg, zeroReg, false);
        uint32_t off = 0U;
        while (off + 8U <= bytes) {
            m_cb.movMR64(dstReg, static_cast<int32_t>(off), zeroReg);
            off += 8U;
        }
        while (off + 4U <= bytes) {
            m_cb.movMR32(dstReg, static_cast<int32_t>(off), zeroReg);
            off += 4U;
        }
        while (off < bytes) {
            m_cb.movMR8(dstReg, static_cast<int32_t>(off), zeroReg);
            off += 1U;
        }
    }

    void loadTyped(uint8_t base, int32_t disp, TypeId ty)
    {
        const TypeId u = unwrapDistinct(ty);
        if (isSimd128(u)) {
            m_cb.movupsLoad(0U, base, disp);
            return;
        }
        if (isSimd96(u)) {
            const int32_t tmp = allocSlot(16U, 16U);
            m_cb.xorRR(kR11, kR11, false);
            m_cb.movMR64(kRbp, tmp + 8, kR11);
            m_cb.movRM64(kR11, base, disp);
            m_cb.movMR64(kRbp, tmp, kR11);
            m_cb.movRM32(kR11, base, disp + 8);
            m_cb.movMR32(kRbp, tmp + 8, kR11);
            m_cb.movupsLoad(0U, kRbp, tmp);
            return;
        }
        if (isSimd64(u)) {
            m_cb.movRM64(kRax, base, disp);
            m_cb.movqXmmGp(0U, kRax);
            return;
        }
        if (m_sema.types.isBoolVec(u)) {
            const uint32_t lanes = m_sema.types.simdVecInfo(u).lanes;
            if (lanes == 4U) {
                m_cb.movRM32(kRax, base, disp);
            } else if (lanes == 2U) {
                m_cb.movzxRM16(kRax, base, disp);
            } else {
                m_cb.movzxRM16(kRax, base, disp);
                m_cb.movzxRM8(kR11, base, disp + 2);
                m_cb.shlRI8(kR11, 16U, false);
                m_cb.orRR(kRax, kR11, false);
            }
            m_cb.movdXmmGp(0U, kRax);
            return;
        }
        if (isFloat(u)) {
            if (m_sema.types.kindOf(u) == TypeKind::F32) {
                m_cb.movRM32(kRax, base, disp);
                m_cb.movdXmmGp(0U, kRax);
            } else {
                m_cb.movRM64(kRax, base, disp);
                m_cb.movqXmmGp(0U, kRax);
            }
            return;
        }
        const uint32_t sz = typeSize(u);
        if (sz == 1U) {
            if (isSigned(u)) {
                m_cb.movsxRM8(kRax, base, disp);
            } else {
                m_cb.movzxRM8(kRax, base, disp);
            }
        } else if (sz == 2U) {
            if (isSigned(u)) {
                m_cb.movsxRM16(kRax, base, disp);
            } else {
                m_cb.movzxRM16(kRax, base, disp);
            }
        } else if (sz == 4U) {
            if (isSigned(u)) {
                m_cb.movsxdRM(kRax, base, disp);
            } else {
                m_cb.movRM32(kRax, base, disp);
            }
        } else {
            m_cb.movRM64(kRax, base, disp);
        }
    }

    void storeTyped(uint8_t base, int32_t disp, TypeId ty)
    {
        const TypeId u = unwrapDistinct(ty);
        if (isSimd128(u)) {
            m_cb.movupsStore(base, disp, 0U);
            return;
        }
        if (isSimd96(u)) {
            const int32_t tmp = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, tmp, 0U);
            m_cb.movRM64(kR11, kRbp, tmp);
            m_cb.movMR64(base, disp, kR11);
            m_cb.movRM32(kR11, kRbp, tmp + 8);
            m_cb.movMR32(base, disp + 8, kR11);
            return;
        }
        if (isSimd64(u)) {
            m_cb.movqGpXmm(kRax, 0U);
            m_cb.movMR64(base, disp, kRax);
            return;
        }
        if (m_sema.types.isBoolVec(u)) {
            const uint32_t lanes = m_sema.types.simdVecInfo(u).lanes;
            m_cb.movdGpXmm(kRax, 0U);
            if (lanes == 4U) {
                m_cb.movMR32(base, disp, kRax);
            } else if (lanes == 2U) {
                m_cb.movMR16(base, disp, kRax);
            } else {
                m_cb.movMR16(base, disp, kRax);
                m_cb.movRR(kR11, kRax, false);
                m_cb.shrRI8(kR11, 16U, false);
                m_cb.movMR8(base, disp + 2, kR11);
            }
            return;
        }
        if (isFloat(u)) {
            if (m_sema.types.kindOf(u) == TypeKind::F32) {
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(base, disp, kRax);
            } else {
                m_cb.movqGpXmm(kRax, 0U);
                m_cb.movMR64(base, disp, kRax);
            }
            return;
        }
        const uint32_t sz = typeSize(u);
        if (sz == 1U) {
            m_cb.movMR8(base, disp, kRax);
        } else if (sz == 2U) {
            m_cb.movMR16(base, disp, kRax);
        } else if (sz == 4U) {
            m_cb.movMR32(base, disp, kRax);
        } else {
            m_cb.movMR64(base, disp, kRax);
        }
    }

    void memcpyConst(uint8_t dstReg, uint8_t srcReg, uint32_t bytes)
    {
        if (bytes == 0U) {
            return;
        }
        uint8_t tmpReg = kR11;
        bool preserveTmp = false;
        if (dstReg == kR11 || srcReg == kR11) {
            const uint8_t candidates[] = {kR10, kR9, kR8, kRax};
            for (const uint8_t cand : candidates) {
                if (cand != dstReg && cand != srcReg) {
                    tmpReg = cand;
                    break;
                }
            }
            preserveTmp = true;
            m_cb.pushAligned(tmpReg);
        }
        const int32_t srcBias = (preserveTmp && srcReg == kRsp) ? 16 : 0;
        const int32_t dstBias = (preserveTmp && dstReg == kRsp) ? 16 : 0;
        uint32_t off = 0U;
        while (off + 8U <= bytes) {
            m_cb.movRM64(tmpReg, srcReg, static_cast<int32_t>(off) + srcBias);
            m_cb.movMR64(dstReg, static_cast<int32_t>(off) + dstBias, tmpReg);
            off += 8U;
        }
        while (off + 4U <= bytes) {
            m_cb.movRM32(tmpReg, srcReg, static_cast<int32_t>(off) + srcBias);
            m_cb.movMR32(dstReg, static_cast<int32_t>(off) + dstBias, tmpReg);
            off += 4U;
        }
        while (off < bytes) {
            m_cb.movzxRM8(tmpReg, srcReg, static_cast<int32_t>(off) + srcBias);
            m_cb.movMR8(dstReg, static_cast<int32_t>(off) + dstBias, tmpReg);
            off += 1U;
        }
        if (preserveTmp) {
            m_cb.popAligned(tmpReg);
        }
    }

    void emitNarrowScalar(TypeId ty)
    {
        const TypeKind dk = m_sema.types.kindOf(unwrapDistinct(ty));
        if (dk == TypeKind::I8) {
            m_cb.movsxR64R8(kRax, kRax);
        } else if (dk == TypeKind::I16) {
            m_cb.movsxR64R16(kRax, kRax);
        } else if (dk == TypeKind::U8) {
            m_cb.movzxR64R8(kRax, kRax);
        } else if (dk == TypeKind::U16) {
            m_cb.movzxR64R16(kRax, kRax);
        } else if (dk == TypeKind::U32 || dk == TypeKind::Enum) {
            m_cb.movRR(kRax, kRax, false);
        } else if (dk == TypeKind::I32) {
            m_cb.movsxdRR(kRax, kRax);
        } else if (dk == TypeKind::Bool) {
            m_cb.movzxR64R8(kRax, kRax);
            m_cb.testRR(kRax, kRax, false);
            m_cb.setcc(kCcNe, kRax);
            m_cb.movzxR64R8(kRax, kRax);
        }
    }

    void emitSpillIncomingParams(const std::vector<FnParamInfo>& params)
    {
        constexpr std::array<uint8_t, 6> kSysVGpRegs = {kRdi, kRsi, kRdx, kRcx, kR8, kR9};
        constexpr std::array<uint8_t, 4> kWin64GpRegs = {kRcx, kRdx, kR8, kR9};
        size_t gpIdx = 0U;
        size_t fpIdx = 0U;
        size_t winSlot = 0U;
        if (m_hasSret) {
            if (m_abi == X64Abi::Win64) {
                m_cb.movMR64(kRbp, m_sretSlot, kWin64GpRegs[winSlot++]);
            } else {
                m_cb.movMR64(kRbp, m_sretSlot, kSysVGpRegs[gpIdx++]);
            }
        }
        for (size_t i = 0; i < params.size(); ++i) {
            const auto& p = params[i];
            const int32_t slot = m_localSlots[p.localId];
            const bool byPtr = m_localIsPtr[p.localId];
            if (m_abi == X64Abi::Win64) {
                const size_t wIdx = winSlot++;
                if (wIdx >= 4U) {
                    // Win64 stack argument at [rbp + 16 + 32 + (wIdx - 4) * 8]
                    const int32_t stkOff = static_cast<int32_t>(48U + (wIdx - 4U) * 8U);
                    m_cb.movRM64(kRax, kRbp, stkOff);
                    if (!byPtr && (isSimd128(p.type) || isSimd96(p.type))) {
                        m_cb.movupsLoad(0U, kRax, 0);
                        if (isSimd128(p.type)) {
                            m_cb.movupsStore(kRbp, slot, 0U);
                        } else {
                            storeTyped(kRbp, slot, p.type);
                        }
                    } else {
                        m_cb.movMR64(kRbp, slot, kRax);
                    }
                } else if (!byPtr && isSimdVec(p.type)) {
                    const uint8_t xmm = static_cast<uint8_t>(wIdx);
                    if (isSimd128(p.type)) {
                        m_cb.movupsStore(kRbp, slot, xmm);
                    } else if (isSimd96(p.type)) {
                        m_cb.movapsRR(0U, xmm);
                        storeTyped(kRbp, slot, p.type);
                    } else {
                        m_cb.movqGpXmm(kRax, xmm);
                        m_cb.movMR64(kRbp, slot, kRax);
                    }
                } else if (!byPtr && isFloat(p.type)) {
                    const uint8_t xmm = static_cast<uint8_t>(wIdx);
                    if (m_sema.types.kindOf(unwrapDistinct(p.type)) == TypeKind::F32) {
                        m_cb.movdGpXmm(kRax, xmm);
                        m_cb.movMR32(kRbp, slot, kRax);
                    } else {
                        m_cb.movqGpXmm(kRax, xmm);
                        m_cb.movMR64(kRbp, slot, kRax);
                    }
                } else {
                    m_cb.movMR64(kRbp, slot, kWin64GpRegs[wIdx]);
                }
            } else {
                if (!byPtr && isSimdVec(p.type)) {
                    const uint8_t xmm = static_cast<uint8_t>(fpIdx++);
                    if (isSimd128(p.type)) {
                        m_cb.movupsStore(kRbp, slot, xmm);
                    } else if (isSimd96(p.type)) {
                        m_cb.movapsRR(0U, xmm);
                        storeTyped(kRbp, slot, p.type);
                    } else {
                        m_cb.movqGpXmm(kRax, xmm);
                        m_cb.movMR64(kRbp, slot, kRax);
                    }
                } else if (!byPtr && isFloat(p.type)) {
                    const uint8_t xmm = static_cast<uint8_t>(fpIdx++);
                    if (m_sema.types.kindOf(unwrapDistinct(p.type)) == TypeKind::F32) {
                        m_cb.movdGpXmm(kRax, xmm);
                        m_cb.movMR32(kRbp, slot, kRax);
                    } else {
                        m_cb.movqGpXmm(kRax, xmm);
                        m_cb.movMR64(kRbp, slot, kRax);
                    }
                } else {
                    m_cb.movMR64(kRbp, slot, kSysVGpRegs[gpIdx++]);
                }
            }
        }
    }

    void emitReturnValueStore()
    {
        if (m_curErrTy != kErrorType) {
            const int32_t okSlot = isUnitOrNever(m_curRetTy)
                ? 0
                : allocSlot(typeSize(m_curRetTy), std::max<uint32_t>(typeAlign(m_curRetTy), 16U));
            if (!isUnitOrNever(m_curRetTy)) {
                if (isAggregate(m_curRetTy)) {
                    m_cb.leaRM(kR10, kRbp, okSlot);
                    memcpyConst(kR10, kRax, typeSize(m_curRetTy));
                } else {
                    storeTyped(kRbp, okSlot, m_curRetTy);
                }
            }
            m_cb.movRM64(kR10, kRbp, m_sretSlot);
            m_cb.xorRR(kR11, kR11, false);
            m_cb.movMR8(kR10, 0, kR11); // is_err = 0
            if (!isUnitOrNever(m_curRetTy)) {
                const uint32_t poff = resultPayloadOffset(m_curRetTy, m_curErrTy);
                m_cb.leaRM(kR10, kR10, static_cast<int32_t>(poff));
                m_cb.leaRM(kR11, kRbp, okSlot);
                memcpyConst(kR10, kR11, typeSize(m_curRetTy));
            }
            m_cb.movRM64(kRax, kRbp, m_sretSlot);
        } else if (m_hasSret) {
            m_cb.movRM64(kR10, kRbp, m_sretSlot);
            memcpyConst(kR10, kRax, typeSize(m_curRetTy));
            m_cb.movRR(kRax, kR10, true);
        } else if (m_isEntryMain && isUnitOrNever(m_curRetTy)) {
            m_cb.xorRR(kRax, kRax, false);
        }
    }

    bool emitFunction(size_t fi, std::vector<ObjSymbol>* outMachSyms, std::vector<ObjectSymbol>* outObjSyms)
    {
        const auto& fn = m_sema.fns[fi];
        m_localSlots.clear();
        m_localIsPtr.clear();
        m_loops.clear();
        m_cleanups.clear();
        m_frameBytes = 0U;
        m_curRetTy = unwrapDistinct(fn.returnType);
        m_curErrTy = fn.errorType;
        m_hasSret = isAggregate(m_curRetTy) || (m_curErrTy != kErrorType);
        m_sretSlot = 0;
        m_destMode = 0;
        m_destSlot = 0;
        m_destOff = 0;
        m_destTy = kErrorType;
        m_destUsed = false;
        m_isEntryMain = (fi == m_sema.entryMainFnIdx);
        m_inKernel = fn.isKernel;
        m_epilogueLabel = m_cb.newLabel();

        if (m_abi != X64Abi::Win64) {
            size_t gpNeeded = m_hasSret ? 1U : 0U;
            size_t fpNeeded = 0U;
            for (const auto& p : fn.params) {
                const bool byPtr = (p.mode == ParamMode::Inout) || isAggregate(p.type);
                if (!byPtr && (isFloat(p.type) || isSimdVec(p.type))) {
                    ++fpNeeded;
                } else {
                    ++gpNeeded;
                }
            }
            if (gpNeeded > 6U || fpNeeded > 8U) {
                fail(m_ast.spans[fn.declNode], "x86-64 backend exceeded register parameter limit for SysV ABI");
                m_inKernel = false;
                return false;
            }
        }

        if (m_hasSret) {
            m_sretSlot = allocSlot(8U, 16U);
        }
        for (const auto& p : fn.params) {
            const bool byPtr = (p.mode == ParamMode::Inout) || isAggregate(p.type);
            m_localIsPtr[p.localId] = byPtr;
            m_localSlots[p.localId] =
                allocSlot(byPtr ? 8U : typeSize(p.type), std::max<uint32_t>(typeAlign(p.type), 16U));
        }

        m_cb.bindLabel(m_fnLabels[fi]);
        const uint32_t fnStart = m_cb.labels[m_fnLabels[fi]];
        const std::string fnName(m_strings.view(fn.name));
        if (outMachSyms != nullptr && (fn.isPub || fi == m_sema.entryMainFnIdx)) {
            outMachSyms->push_back(ObjSymbol{fnName, fnStart, true});
        }

        if (m_emitDebugInfo) {
            DwarfFuncInfo dfi;
            dfi.name = fnName;
            dfi.declSpan =
                (fn.declNode != kInvalidNode && fn.declNode < m_ast.spans.size()) ? m_ast.spans[fn.declNode] : Span{};
            dfi.codeStart = m_cb.pos();
            dfi.returnType = m_curRetTy;
            dfi.hasReturnType = !isUnitOrNever(m_curRetTy) && (fn.errorType == kErrorType);
            dfi.isGlobal = fn.isPub || (fi == m_sema.entryMainFnIdx);
            if (m_dwarfInfo.primaryFile == kInvalidFile && dfi.declSpan.file != kInvalidFile) {
                m_dwarfInfo.primaryFile = dfi.declSpan.file;
            }
            if (dfi.declSpan.file != kInvalidFile) {
                dfi.lines.push_back(DwarfLineEntry{dfi.codeStart, dfi.declSpan, true, false});
            }
            m_dwarfInfo.funcs.push_back(std::move(dfi));
            m_curDbgFunc = &m_dwarfInfo.funcs.back();
            m_pendingPrologueEnd = false;
        } else if (m_emitSymbols) {
            DwarfFuncInfo dfi;
            dfi.name = fnName;
            dfi.codeStart = fnStart;
            dfi.isGlobal = fn.isPub || (fi == m_sema.entryMainFnIdx);
            m_dwarfInfo.funcs.push_back(std::move(dfi));
            m_curDbgFunc = &m_dwarfInfo.funcs.back();
        }

        m_cb.pushedBytes = 0U;
        m_cb.pushReg(kRbp);
        m_cb.movRR(kRbp, kRsp, true);
        const uint32_t framePatchOff = m_cb.subRspPatchable();

        emitSpillIncomingParams(fn.params);

        if (m_emitDebugInfo) {
            m_pendingPrologueEnd = true;
        }
        const NodeId body = m_ast.d[fn.declNode];
        const bool useBodySretDest = m_hasSret && (m_curErrTy == kErrorType) && !isUnitOrNever(m_curRetTy);
        if (useBodySretDest) {
            m_destMode = 2U;
            m_destSlot = m_sretSlot;
            m_destOff = 0;
            m_destTy = m_curRetTy;
            m_destUsed = false;
        }
        if (!emitExpr(body, !isUnitOrNever(m_curRetTy))) {
            m_destMode = 0U;
            m_destUsed = false;
            m_inKernel = false;
            m_curDbgFunc = nullptr;
            m_pendingPrologueEnd = false;
            return false;
        }
        const bool bodyDestUsed = useBodySretDest && m_destUsed;
        m_destMode = 0U;
        m_destUsed = false;
        if (m_emitDebugInfo && m_pendingPrologueEnd && m_curDbgFunc != nullptr
            && m_curDbgFunc->declSpan.file != kInvalidFile) {
            m_curDbgFunc->lines.push_back(DwarfLineEntry{m_cb.pos(), m_curDbgFunc->declSpan, true, true});
            m_pendingPrologueEnd = false;
        }
        if (m_sema.nodeTypes[body] != kNeverType) {
            if (bodyDestUsed) {
                m_cb.movRM64(kRax, kRbp, m_sretSlot);
            } else {
                emitReturnValueStore();
            }
            if (!m_cleanups.empty()) {
                const bool retInFp =
                    (m_curErrTy == kErrorType) && !m_hasSret && (isFloat(m_curRetTy) || isSimdVec(m_curRetTy));
                const int32_t retSlot = allocSlot(16U, 16U);
                if (retInFp) {
                    m_cb.movupsStore(kRbp, retSlot, 0U);
                } else {
                    m_cb.movMR64(kRbp, retSlot, kRax);
                }
                if (!emitCleanupsDownTo(0U, false)) {
                    return false;
                }
                if (retInFp) {
                    m_cb.movupsLoad(0U, kRbp, retSlot);
                } else {
                    m_cb.movRM64(kRax, kRbp, retSlot);
                }
            }
        }

        m_cb.bindLabel(m_epilogueLabel);
        m_cb.movRR(kRsp, kRbp, true);
        m_cb.popReg(kRbp);
        m_cb.ret();
        m_inKernel = false;

        m_frameBytes = alignUpU32(m_frameBytes, 16U);
        m_cb.patchSubRsp(framePatchOff, m_frameBytes);

        if (outObjSyms != nullptr) {
            const uint32_t fnEnd = m_cb.pos();
            const bool isMain = (m_sema.entryMainFnIdx < m_sema.fns.size()) && (fi == m_sema.entryMainFnIdx);
            const bool isExported =
                isMain || ((fn.moduleId == m_sema.entryModuleId) && fn.isPub && !fn.isGenericInst && !fn.isImplMethod);
            const std::string symName = isExported
                ? fnName
                : ("stria_m" + std::to_string(fn.moduleId) + "_fn_" + std::to_string(fi) + "_" + fnName);
            outObjSyms->push_back(ObjectSymbol{symName, ObjSection::Text, fnStart, fnEnd - fnStart, isExported, true});
        }

        if (m_emitDebugInfo && m_curDbgFunc != nullptr) {
            m_curDbgFunc->codeEnd = m_cb.pos();
            std::unordered_map<uint32_t, bool> paramSet;
            for (const auto& p : fn.params) {
                const uint32_t lid = p.localId;
                paramSet[lid] = true;
                if (lid == 0U || lid >= m_sema.locals.size()) {
                    continue;
                }
                const auto slotIt = m_localSlots.find(lid);
                if (slotIt == m_localSlots.end() || slotIt->second == 0) {
                    continue;
                }
                const auto& li = m_sema.locals[lid];
                DwarfVarInfo vi;
                vi.name = (li.name != kInvalidSym) ? std::string(m_strings.view(li.name)) : std::string{};
                vi.span = li.span;
                vi.type = li.type;
                vi.rbpOffset = slotIt->second;
                const auto ptrIt = m_localIsPtr.find(lid);
                vi.isPtr = (ptrIt != m_localIsPtr.end() && ptrIt->second);
                vi.isParam = true;
                m_curDbgFunc->vars.push_back(std::move(vi));
            }
            std::vector<uint32_t> bodyLids;
            bodyLids.reserve(m_localSlots.size());
            for (const auto& [lid, slot] : m_localSlots) {
                if (slot != 0 && !paramSet.contains(lid)) {
                    bodyLids.push_back(lid);
                }
            }
            std::sort(bodyLids.begin(), bodyLids.end());
            for (uint32_t lid : bodyLids) {
                if (lid == 0U || lid >= m_sema.locals.size()) {
                    continue;
                }
                const auto& li = m_sema.locals[lid];
                DwarfVarInfo vi;
                vi.name = (li.name != kInvalidSym) ? std::string(m_strings.view(li.name)) : std::string{};
                vi.span = li.span;
                vi.type = li.type;
                vi.rbpOffset = m_localSlots[lid];
                const auto ptrIt = m_localIsPtr.find(lid);
                vi.isPtr = (ptrIt != m_localIsPtr.end() && ptrIt->second);
                vi.isParam = false;
                m_curDbgFunc->vars.push_back(std::move(vi));
            }
            m_curDbgFunc = nullptr;
            m_pendingPrologueEnd = false;
        } else if (m_emitSymbols && m_curDbgFunc != nullptr) {
            m_curDbgFunc->codeEnd = m_cb.pos();
            m_curDbgFunc = nullptr;
        }
        return !m_failed;
    }

    bool emitLambdaFunction(uint32_t lamId)
    {
        const auto& lam = m_sema.lambdas[lamId];
        m_localSlots.clear();
        m_localIsPtr.clear();
        m_loops.clear();
        m_cleanups.clear();
        m_frameBytes = 0U;
        m_curRetTy = unwrapDistinct(lam.returnType);
        m_curErrTy = lam.errorType;
        m_hasSret = isAggregate(m_curRetTy) || (m_curErrTy != kErrorType);
        m_sretSlot = 0;
        m_destMode = 0;
        m_destSlot = 0;
        m_destOff = 0;
        m_destTy = kErrorType;
        m_destUsed = false;
        m_isEntryMain = false;
        m_epilogueLabel = m_cb.newLabel();

        if (m_hasSret) {
            m_sretSlot = allocSlot(8U, 16U);
        }
        const int32_t envPtrSlot = allocSlot(8U, 16U);
        for (const auto& p : lam.params) {
            const bool byPtr = (p.mode == ParamMode::Inout) || isAggregate(p.type);
            m_localIsPtr[p.localId] = byPtr;
            m_localSlots[p.localId] =
                allocSlot(byPtr ? 8U : typeSize(p.type), std::max<uint32_t>(typeAlign(p.type), 16U));
        }
        for (const auto& cap : lam.captures) {
            m_localIsPtr[cap.localId] = true;
            m_localSlots[cap.localId] = allocSlot(8U, 16U);
        }

        m_cb.bindLabel(m_lamLabels[lamId]);
        m_cb.pushedBytes = 0U;
        m_cb.pushReg(kRbp);
        m_cb.movRR(kRbp, kRsp, true);
        const uint32_t framePatchOff = m_cb.subRspPatchable();

        // Save env_ptr passed in R10.
        m_cb.movMR64(kRbp, envPtrSlot, kR10);
        emitSpillIncomingParams(lam.params);

        const TypeId fnTyU = unwrapDistinct(lam.fnType);
        const bool isOwn = (m_sema.types.kindOf(fnTyU) == TypeKind::FnType)
            && isOwningClosureKind(m_sema.types.fnTypeInfo(fnTyU).kind);
        if (!lam.captures.empty()) {
            m_cb.movRM64(kR10, kRbp, envPtrSlot);
            for (size_t ci = 0; ci < lam.captures.size(); ++ci) {
                const uint32_t clid = lam.captures[ci].localId;
                if (isOwn) {
                    const uint32_t off = ownLambdaCaptureOffset(lam, ci);
                    m_cb.leaRM(kR11, kR10, static_cast<int32_t>(off));
                    m_cb.movMR64(kRbp, m_localSlots[clid], kR11);
                } else {
                    m_cb.movRM64(kR11, kR10, static_cast<int32_t>(ci * 8U));
                    m_cb.movMR64(kRbp, m_localSlots[clid], kR11);
                }
            }
        }

        const NodeId body = m_ast.d[lam.exprNode];
        if (!emitExpr(body, !isUnitOrNever(m_curRetTy))) {
            return false;
        }
        if (m_sema.nodeTypes[body] != kNeverType) {
            emitReturnValueStore();
            if (!m_cleanups.empty()) {
                const bool retInFp =
                    (m_curErrTy == kErrorType) && !m_hasSret && (isFloat(m_curRetTy) || isSimdVec(m_curRetTy));
                const int32_t retSlot = allocSlot(16U, 16U);
                if (retInFp) {
                    m_cb.movupsStore(kRbp, retSlot, 0U);
                } else {
                    m_cb.movMR64(kRbp, retSlot, kRax);
                }
                if (!emitCleanupsDownTo(0U, false)) {
                    return false;
                }
                if (retInFp) {
                    m_cb.movupsLoad(0U, kRbp, retSlot);
                } else {
                    m_cb.movRM64(kRax, kRbp, retSlot);
                }
            }
        }

        m_cb.bindLabel(m_epilogueLabel);
        m_cb.movRR(kRsp, kRbp, true);
        m_cb.popReg(kRbp);
        m_cb.ret();
        m_inKernel = false;

        m_frameBytes = alignUpU32(m_frameBytes, 16U);
        m_cb.patchSubRsp(framePatchOff, m_frameBytes);
        return !m_failed;
    }

    bool emitPlaceAddr(NodeId id, uint8_t dstReg)
    {
        if (id == kInvalidNode) {
            return false;
        }
        const NodeKind k = m_ast.kinds[id];
        if (k == NodeKind::IdentExpr && m_sema.nodeTargetKinds[id] == TargetKind::Local) {
            const uint32_t lid = m_sema.nodeTargets[id];
            ensureLocalSlot(lid);
            if (m_localIsPtr[lid]) {
                m_cb.movRM64(dstReg, kRbp, m_localSlots[lid]);
            } else {
                m_cb.leaRM(dstReg, kRbp, m_localSlots[lid]);
            }
            return true;
        }
        if (k == NodeKind::TupleIndexExpr) {
            const NodeId base = m_ast.a[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (m_sema.types.kindOf(baseTy) != TypeKind::Tuple) {
                fail(m_ast.spans[id], "unsupported tuple index address in x86-64 lowering");
                return false;
            }
            if (!emitPlaceAddr(base, dstReg)) {
                return false;
            }
            const uint32_t idx = static_cast<uint32_t>(parseU64Literal(m_strings.view(m_ast.names[id])));
            const uint32_t off = tupleElemOffset(baseTy, idx);
            if (off > 0U) {
                m_cb.addRI32(dstReg, static_cast<int32_t>(off));
            }
            return true;
        }
        if (k == NodeKind::FieldExpr) {
            const NodeId base = m_ast.a[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            const TypeKind bk = m_sema.types.kindOf(baseTy);
            if (bk == TypeKind::TableRow) {
                if (!emitPlaceAddr(base, dstReg)) {
                    return false;
                }
                const auto& ti = m_sema.types.tableInfo(m_sema.types.tableRowTarget(baseTy));
                for (size_t i = 0; i < ti.cols.size(); ++i) {
                    if (ti.cols[i].name == m_ast.names[id]) {
                        const uint32_t off = tableRowColOffset(baseTy, i);
                        if (off > 0U) {
                            m_cb.addRI32(dstReg, static_cast<int32_t>(off));
                        }
                        return true;
                    }
                }
                fail(m_ast.spans[id], "table row field not found in x86-64 lowering");
                return false;
            }
            if (bk != TypeKind::Struct) {
                fail(m_ast.spans[id], "unsupported field base in x86-64 lowering");
                return false;
            }
            if (!emitPlaceAddr(base, dstReg)) {
                return false;
            }
            const auto& si = m_sema.types.structInfo(baseTy);
            const auto sl = m_sema.types.structLayoutOf(baseTy);
            for (size_t i = 0; i < si.fields.size() && i < sl.fields.size(); ++i) {
                if (si.fields[i].name == m_ast.names[id]) {
                    if (sl.fields[i].isStridedStd140Array || sl.fields[i].isStridedStd140Matrix) {
                        fail(m_ast.spans[id], "strided std140 field is not supported in x86-64 lowering");
                        return false;
                    }
                    if (sl.fields[i].byteOffset > 0U) {
                        m_cb.addRI32(dstReg, static_cast<int32_t>(sl.fields[i].byteOffset));
                    }
                    return true;
                }
            }
            fail(m_ast.spans[id], "field not found in x86-64 lowering");
            return false;
        }
        if (k == NodeKind::IndexExpr) {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            if (m_sema.nodeTargetKinds[base] == TargetKind::TableColField) {
                const NodeId colAccess = m_ast.a[base];
                const NodeId tblNode = m_ast.a[colAccess];
                const TypeId tblTy = unwrapDistinct(m_sema.nodeTypes[tblNode]);
                const auto& ti = m_sema.types.tableInfo(tblTy);
                size_t colIdx = ti.cols.size();
                for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
                    if (ti.cols[ci].name == m_ast.names[base]) {
                        colIdx = ci;
                        break;
                    }
                }
                if (colIdx >= ti.cols.size()) {
                    fail(m_ast.spans[id], "table column not found in x86-64 lowering");
                    return false;
                }
                if (!emitPlaceAddr(tblNode, kR10)) {
                    return false;
                }
                m_cb.pushAligned(kR10);
                if (!emitExpr(idxNode, true)) {
                    return false;
                }
                m_cb.popAligned(kR10);
                m_cb.movRM64(kR11, kR10, 0); // len
                m_cb.cmpRR(kRax, kR11, true);
                const uint32_t bOk = m_cb.newLabel();
                m_cb.jccLabel(kCcB, bOk);
                m_cb.ud2();
                m_cb.bindLabel(bOk);
                m_cb.movRM64(kR11, kR10, 40); // _alive
                m_cb.addRR(kR11, kRax, true);
                m_cb.movzxRM8(kR11, kR11, 0);
                m_cb.testRR(kR11, kR11, false);
                const uint32_t aOk = m_cb.newLabel();
                m_cb.jccLabel(kCcNe, aOk);
                m_cb.ud2();
                m_cb.bindLabel(aOk);
                m_cb.movRM64(kR10, kR10, static_cast<int32_t>(72U + colIdx * 8U));
                const uint32_t elemSz = typeSize(ti.cols[colIdx].type);
                if (elemSz != 1U) {
                    m_cb.movRI64(kR11, elemSz);
                    m_cb.imulRR(kRax, kR11, true);
                }
                m_cb.addRR(kR10, kRax, true);
                m_cb.movRR(dstReg, kR10, true);
                return true;
            }
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            const TypeKind bk = m_sema.types.kindOf(baseTy);
            if (m_sema.types.isMatrix(baseTy)) {
                const uint32_t dim = m_sema.types.matrixDim(baseTy);
                const uint32_t colStride = (dim == 2U) ? 8U : 16U;
                const NodeKind baseK = m_ast.kinds[base];
                const bool baseIsPlace =
                    (baseK == NodeKind::IdentExpr && m_sema.nodeTargetKinds[base] == TargetKind::Local)
                    || baseK == NodeKind::FieldExpr || baseK == NodeKind::IndexExpr
                    || baseK == NodeKind::TupleIndexExpr;
                if (baseIsPlace) {
                    if (!emitPlaceAddr(base, kR10)) {
                        return false;
                    }
                } else {
                    if (!emitExpr(base, true)) {
                        return false;
                    }
                    m_cb.movRR(kR10, kRax, true);
                }
                m_cb.pushAligned(kR10);
                if (!emitExpr(idxNode, true)) {
                    return false;
                }
                m_cb.popAligned(kR10);
                m_cb.movRI64(kR11, dim);
                m_cb.cmpRR(kRax, kR11, true);
                const uint32_t okLbl = m_cb.newLabel();
                if (m_inKernel) {
                    const uint32_t doneLbl = m_cb.newLabel();
                    m_cb.jccLabel(kCcB, okLbl);
                    const int32_t oobSlot = allocSlot(16U, 16U);
                    m_cb.leaRM(kR10, kRbp, oobSlot);
                    memzeroConst(kR10, 16U);
                    m_cb.movRR(dstReg, kR10, true);
                    m_cb.jmpLabel(doneLbl);
                    m_cb.bindLabel(okLbl);
                    m_cb.movRI64(kR11, colStride);
                    m_cb.imulRR(kRax, kR11, true);
                    m_cb.addRR(kR10, kRax, true);
                    m_cb.movRR(dstReg, kR10, true);
                    m_cb.bindLabel(doneLbl);
                    return true;
                }
                m_cb.jccLabel(kCcB, okLbl);
                m_cb.ud2();
                m_cb.bindLabel(okLbl);
                m_cb.movRI64(kR11, colStride);
                m_cb.imulRR(kRax, kR11, true);
                m_cb.addRR(kR10, kRax, true);
                m_cb.movRR(dstReg, kR10, true);
                return true;
            }
            if (bk == TypeKind::ViewSlice || bk == TypeKind::Str) {
                if (!emitExpr(base, true)) {
                    return false;
                }
                m_cb.pushAligned(kRax);
                if (!emitExpr(idxNode, true)) {
                    return false;
                }
                m_cb.popAligned(kR10);
                m_cb.movRM64(kR11, kR10, 8);
                m_cb.cmpRR(kRax, kR11, true);
                const uint32_t okLbl = m_cb.newLabel();
                const uint32_t elemSz = (bk == TypeKind::Str) ? 1U : typeSize(m_sema.types.viewSliceInfo(baseTy).elem);
                if (m_inKernel && bk == TypeKind::ViewSlice) {
                    const uint32_t doneLbl = m_cb.newLabel();
                    m_cb.jccLabel(kCcB, okLbl);
                    const uint32_t oobSz = std::max<uint32_t>(elemSz, 8U);
                    const int32_t oobSlot = allocSlot(oobSz, 16U);
                    m_cb.leaRM(kR10, kRbp, oobSlot);
                    memzeroConst(kR10, oobSz);
                    m_cb.movRR(dstReg, kR10, true);
                    m_cb.jmpLabel(doneLbl);
                    m_cb.bindLabel(okLbl);
                    m_cb.movRM64(kR10, kR10, 0);
                    if (elemSz != 1U) {
                        m_cb.movRI64(kR11, elemSz);
                        m_cb.imulRR(kRax, kR11, true);
                    }
                    m_cb.addRR(kR10, kRax, true);
                    m_cb.movRR(dstReg, kR10, true);
                    m_cb.bindLabel(doneLbl);
                    return true;
                }
                m_cb.jccLabel(kCcB, okLbl);
                m_cb.ud2();
                m_cb.bindLabel(okLbl);
                m_cb.movRM64(kR10, kR10, 0);
                if (elemSz != 1U) {
                    m_cb.movRI64(kR11, elemSz);
                    m_cb.imulRR(kRax, kR11, true);
                }
                m_cb.addRR(kR10, kRax, true);
                m_cb.movRR(dstReg, kR10, true);
                return true;
            }
            if (bk != TypeKind::Array) {
                fail(m_ast.spans[id], "unsupported index base in x86-64 lowering");
                return false;
            }
            if (!emitPlaceAddr(base, kR10)) {
                return false;
            }
            m_cb.pushAligned(kR10);
            if (!emitExpr(idxNode, true)) {
                return false;
            }
            m_cb.popAligned(kR10);
            const auto& ai = m_sema.types.arrayInfo(baseTy);
            const uint32_t elemSz = typeSize(ai.elem);
            m_cb.movRI64(kR11, ai.length);
            m_cb.cmpRR(kRax, kR11, true);
            const uint32_t okLbl = m_cb.newLabel();
            if (m_inKernel) {
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.jccLabel(kCcB, okLbl);
                const uint32_t oobSz = std::max<uint32_t>(elemSz, 8U);
                const int32_t oobSlot = allocSlot(oobSz, 16U);
                m_cb.leaRM(kR10, kRbp, oobSlot);
                memzeroConst(kR10, oobSz);
                m_cb.movRR(dstReg, kR10, true);
                m_cb.jmpLabel(doneLbl);
                m_cb.bindLabel(okLbl);
                m_cb.movRI64(kR11, elemSz);
                m_cb.imulRR(kRax, kR11, true);
                m_cb.addRR(kR10, kRax, true);
                m_cb.movRR(dstReg, kR10, true);
                m_cb.bindLabel(doneLbl);
                return true;
            }
            m_cb.jccLabel(kCcB, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            m_cb.movRI64(kR11, elemSz);
            m_cb.imulRR(kRax, kR11, true);
            m_cb.addRR(kR10, kRax, true);
            m_cb.movRR(dstReg, kR10, true);
            return true;
        }
        const TypeId exprTy = unwrapDistinct(m_sema.nodeTypes[id]);
        if (isAggregate(exprTy)) {
            if (!emitExpr(id, true)) {
                return false;
            }
            if (dstReg != kRax) {
                m_cb.movRR(dstReg, kRax, true);
            }
            return true;
        }
        fail(m_ast.spans[id], "unsupported lvalue in x86-64 lowering");
        return false;
    }

    bool emitPatternMatchAtSlot(NodeId pat, int32_t scrutSlot, uint32_t baseOff, TypeId st, uint32_t failLbl,
                                bool isPtrSlot = false)
    {
        if (pat == kInvalidNode) {
            return true;
        }
        const TypeId sty = unwrapDistinct(st);
        const NodeKind pk = m_ast.kinds[pat];
        if (pk == NodeKind::PatternWild) {
            return true;
        }
        if (pk == NodeKind::PatternLit) {
            const auto tk = static_cast<TokenKind>(m_ast.c[pat]);
            const bool neg = (m_ast.flags[pat] & kFlagNeg) != 0U;
            if (isPtrSlot) {
                m_cb.movRM64(kR11, kRbp, scrutSlot);
                loadTyped(kR11, static_cast<int32_t>(baseOff), sty);
            } else {
                loadTyped(kRbp, scrutSlot + static_cast<int32_t>(baseOff), sty);
            }
            if (tk == TokenKind::KwTrue || tk == TokenKind::KwFalse) {
                m_cb.movRI32(kR10, tk == TokenKind::KwTrue ? 1U : 0U);
                m_cb.cmpRR(kRax, kR10, false);
                m_cb.jccLabel(kCcNe, failLbl);
                return true;
            }
            if (tk == TokenKind::IntLit) {
                uint64_t val = parseU64Literal(m_strings.view(m_ast.names[pat]));
                if (neg) {
                    val = 0ULL - val;
                }
                m_cb.movRI64(kR10, val);
                m_cb.cmpRR(kRax, kR10, isInt64(sty));
                m_cb.jccLabel(kCcNe, failLbl);
                return true;
            }
            fail(m_ast.spans[pat], "unsupported literal pattern in x86-64 lowering");
            return false;
        }
        if (pk == NodeKind::PatternOr) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const uint32_t matchedLbl = m_cb.newLabel();
            for (uint32_t i = 0; i < c; ++i) {
                const uint32_t nextAlt = (i + 1U < c) ? m_cb.newLabel() : failLbl;
                if (!emitPatternMatchAtSlot(m_ast.listPool[s + i], scrutSlot, baseOff, sty, nextAlt, isPtrSlot)) {
                    return false;
                }
                m_cb.jmpLabel(matchedLbl);
                if (i + 1U < c) {
                    m_cb.bindLabel(nextAlt);
                }
            }
            m_cb.bindLabel(matchedLbl);
            return true;
        }
        if (pk == NodeKind::PatternTuple) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& elems = m_sema.types.tupleInfo(sty).elems;
            for (uint32_t i = 0; i < c && i < elems.size(); ++i) {
                if (!emitPatternMatchAtSlot(m_ast.listPool[s + i], scrutSlot, baseOff + tupleElemOffset(sty, i),
                                            elems[i], failLbl, isPtrSlot)) {
                    return false;
                }
            }
            return true;
        }
        if (pk == NodeKind::PatternStruct) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& fields = m_sema.types.structInfo(sty).fields;
            const auto sl = m_sema.types.structLayoutOf(sty);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fp = m_ast.listPool[s + i];
                const uint32_t fidx = m_sema.nodeTargets[fp];
                if (fidx < fields.size() && fidx < sl.fields.size()) {
                    if (!emitPatternMatchAtSlot(m_ast.a[fp], scrutSlot,
                                                baseOff + static_cast<uint32_t>(sl.fields[fidx].byteOffset),
                                                fields[fidx].type, failLbl, isPtrSlot)) {
                        return false;
                    }
                }
            }
            return true;
        }
        if (pk == NodeKind::PatternPath || pk == NodeKind::PatternDotVariant) {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (tk == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                ensureLocalSlot(lid);
                m_cb.leaRM(kR10, kRbp, m_localSlots[lid]);
                if (isPtrSlot) {
                    m_cb.movRM64(kR11, kRbp, scrutSlot);
                    if (baseOff > 0U) {
                        m_cb.addRI32(kR11, static_cast<int32_t>(baseOff));
                    }
                } else {
                    m_cb.leaRM(kR11, kRbp, scrutSlot + static_cast<int32_t>(baseOff));
                }
                memcpyConst(kR10, kR11, typeSize(sty));
                return true;
            }
            if (tk == TargetKind::OptionNone) {
                if (isPtrSlot) {
                    m_cb.movRM64(kR11, kRbp, scrutSlot);
                    m_cb.movzxRM8(kRax, kR11, static_cast<int32_t>(baseOff));
                } else {
                    m_cb.movzxRM8(kRax, kRbp, scrutSlot + static_cast<int32_t>(baseOff));
                }
                m_cb.testRR(kRax, kRax, false);
                m_cb.jccLabel(kCcNe, failLbl);
                return true;
            }
            if (tk == TargetKind::OptionSome) {
                if (isPtrSlot) {
                    m_cb.movRM64(kR11, kRbp, scrutSlot);
                    m_cb.movzxRM8(kRax, kR11, static_cast<int32_t>(baseOff));
                } else {
                    m_cb.movzxRM8(kRax, kRbp, scrutSlot + static_cast<int32_t>(baseOff));
                }
                m_cb.testRR(kRax, kRax, false);
                m_cb.jccLabel(kCcE, failLbl);
                if (m_ast.b[pat] == 1U) {
                    const TypeId inner = m_sema.types.optionInfo(sty).inner;
                    return emitPatternMatchAtSlot(m_ast.listPool[m_ast.a[pat]], scrutSlot,
                                                  baseOff + optionPayloadOffset(sty), inner, failLbl, isPtrSlot);
                }
                return true;
            }
            if (tk == TargetKind::EnumVariant) {
                const uint32_t vIdx = m_sema.nodeTargets[pat];
                if (isPtrSlot) {
                    m_cb.movRM64(kR11, kRbp, scrutSlot);
                    m_cb.movRM32(kRax, kR11, static_cast<int32_t>(baseOff));
                } else {
                    m_cb.movRM32(kRax, kRbp, scrutSlot + static_cast<int32_t>(baseOff));
                }
                m_cb.movRI32(kR10, vIdx);
                m_cb.cmpRR(kRax, kR10, false);
                m_cb.jccLabel(kCcNe, failLbl);
                if (m_sema.types.kindOf(sty) == TypeKind::Enum) {
                    const auto& payloads = m_sema.types.enumInfo(sty).variants[vIdx].payloads;
                    const uint32_t n = std::min(m_ast.b[pat], static_cast<uint32_t>(payloads.size()));
                    for (uint32_t j = 0; j < n; ++j) {
                        if (!emitPatternMatchAtSlot(m_ast.listPool[m_ast.a[pat] + j], scrutSlot,
                                                    baseOff + enumVariantPayloadOffset(sty, vIdx, j), payloads[j],
                                                    failLbl, isPtrSlot)) {
                            return false;
                        }
                    }
                }
                return true;
            }
            if (tk == TargetKind::ErrorUnionVariant) {
                const uint32_t vIdx = m_sema.nodeTargets[pat];
                if (isPtrSlot) {
                    m_cb.movRM64(kR11, kRbp, scrutSlot);
                    m_cb.movRM32(kRax, kR11, static_cast<int32_t>(baseOff));
                } else {
                    m_cb.movRM32(kRax, kRbp, scrutSlot + static_cast<int32_t>(baseOff));
                }
                m_cb.movRI32(kR10, vIdx);
                m_cb.cmpRR(kRax, kR10, false);
                m_cb.jccLabel(kCcNe, failLbl);
                if (m_ast.b[pat] == 1U) {
                    const TypeId varTy = m_sema.types.errorUnionInfo(sty).variants[vIdx];
                    return emitPatternMatchAtSlot(m_ast.listPool[m_ast.a[pat]], scrutSlot,
                                                  baseOff + errorUnionPayloadOffset(sty), varTy, failLbl, isPtrSlot);
                }
                return true;
            }
        }
        fail(m_ast.spans[pat], "unsupported pattern in x86-64 lowering");
        return false;
    }

    int32_t saveValueAcrossCleanups(TypeId ty)
    {
        if (isUnitOrNever(ty)) {
            return 0;
        }
        const int32_t slot = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
        if (isAggregate(ty)) {
            m_cb.leaRM(kR10, kRbp, slot);
            memcpyConst(kR10, kRax, typeSize(ty));
        } else {
            storeTyped(kRbp, slot, ty);
        }
        return slot;
    }

    void restoreValueAfterCleanups(TypeId ty, int32_t slot)
    {
        if (isUnitOrNever(ty)) {
            return;
        }
        if (isAggregate(ty)) {
            m_cb.leaRM(kRax, kRbp, slot);
        } else {
            loadTyped(kRbp, slot, ty);
        }
    }

    bool emitWithStmt(NodeId st, bool wantValue)
    {
        const uint32_t bs = m_ast.a[st];
        const uint32_t bc = m_ast.b[st];
        const NodeId body = m_ast.c[st];
        const size_t floor = m_cleanups.size();

        for (uint32_t i = 0; i < bc; ++i) {
            const NodeId bind = m_ast.listPool[bs + i];
            if (bind == kInvalidNode || m_ast.kinds[bind] != NodeKind::CapBind) {
                continue;
            }
            const NodeId preBlock = m_ast.d[bind];
            if (preBlock != kInvalidNode && m_ast.kinds[preBlock] == NodeKind::Block) {
                const uint32_t ps = m_ast.a[preBlock];
                const uint32_t pc = m_ast.b[preBlock];
                for (uint32_t pi = 0; pi < pc; ++pi) {
                    const NodeId pst = m_ast.listPool[ps + pi];
                    if (pst != kInvalidNode && !emitStmt(pst, false)) {
                        m_cleanups.resize(floor);
                        return false;
                    }
                }
            }
            const TargetKind btk = m_sema.nodeTargetKinds[bind];
            const NodeId valNode = m_ast.a[bind];
            if (btk == TargetKind::WithAllocBind) {
                const uint32_t bindIdx = m_sema.nodeTargets[bind];
                if (bindIdx >= m_withAllocLabels.size()) {
                    fail(m_ast.spans[bind], "invalid with Alloc bind index in x86-64 lowering");
                    return false;
                }
                m_needRtAlloc = true;
                const TypeId allocTy = unwrapDistinct(m_sema.nodeTypes[valNode]);
                if (m_ast.kinds[valNode] == NodeKind::IdentExpr || m_ast.kinds[valNode] == NodeKind::FieldExpr
                    || m_ast.kinds[valNode] == NodeKind::IndexExpr) {
                    if (!emitPlaceAddr(valNode, kRax)) {
                        return false;
                    }
                } else {
                    const int32_t tmpSlot = allocSlot(typeSize(allocTy), std::max<uint32_t>(typeAlign(allocTy), 16U));
                    if (!emitExprIntoSlot(valNode, tmpSlot, allocTy)) {
                        return false;
                    }
                    m_cb.leaRM(kRax, kRbp, tmpSlot);
                }
                const int32_t savedSlot = allocSlot(32U, 16U);
                m_cb.pushAligned(kRax);
                m_cb.leaRM(kR10, kRbp, savedSlot);
                m_cb.leaRipRw(kR11, kBssAllocHookOff);
                memcpyConst(kR10, kR11, 32U);
                m_cb.popAligned(kRax);

                m_cb.leaRipRw(kR10, kBssAllocHookOff);
                m_cb.movMR64(kR10, 0, kRax);
                m_cb.leaRipLabel(kR11, m_withAllocLabels[bindIdx].allocLbl);
                m_cb.movMR64(kR10, 8, kR11);
                m_cb.leaRipLabel(kR11, m_withAllocLabels[bindIdx].reallocLbl);
                m_cb.movMR64(kR10, 16, kR11);
                m_cb.leaRipLabel(kR11, m_withAllocLabels[bindIdx].freeLbl);
                m_cb.movMR64(kR10, 24, kR11);

                m_cleanups.push_back(CleanupEntry{CleanupKind::WithAllocRestore, kInvalidNode, savedSlot});
                continue;
            }
            if (!emitExpr(valNode, false)) {
                m_cleanups.resize(floor);
                return false;
            }
        }

        const TypeId stmtTy = unwrapDistinct(m_sema.nodeTypes[st]);
        const bool hasVal = wantValue && !isUnitOrNever(stmtTy);
        if (!emitExpr(body, hasVal)) {
            m_cleanups.resize(floor);
            return false;
        }
        if (m_sema.nodeTypes[body] != kNeverType && m_cleanups.size() > floor) {
            const int32_t savedSlot = hasVal ? saveValueAcrossCleanups(stmtTy) : 0;
            if (!emitCleanupsDownTo(floor, false)) {
                m_cleanups.resize(floor);
                return false;
            }
            if (hasVal) {
                restoreValueAfterCleanups(stmtTy, savedSlot);
            }
        }
        m_cleanups.resize(floor);
        return true;
    }

    bool emitStmt(NodeId st, bool wantValue)
    {
        const uint8_t stmtDestMode = m_destMode;
        const int32_t stmtDestSlot = m_destSlot;
        const int32_t stmtDestOff = m_destOff;
        const TypeId stmtDestTy = m_destTy;
        m_destMode = 0U;
        m_destUsed = false;
        if (st == kInvalidNode) {
            return true;
        }
        if (m_emitDebugInfo) {
            recordDebugLine(m_ast.spans[st], true);
        }
        switch (m_ast.kinds[st]) {
        case NodeKind::LetStmt: {
            const NodeId pat = m_ast.a[st];
            const NodeId init = m_ast.c[st];
            if (m_ast.kinds[pat] == NodeKind::PatternWild) {
                return emitExpr(init, false);
            }
            if (m_ast.kinds[pat] == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                ensureLocalSlot(lid);
                return emitInitLocal(lid, init);
            }
            const TypeId initTy = unwrapDistinct(m_sema.nodeTypes[init]);
            const int32_t tmpSlot = allocSlot(typeSize(initTy), std::max<uint32_t>(typeAlign(initTy), 16U));
            if (!emitExprIntoSlot(init, tmpSlot, initTy)) {
                return false;
            }
            const uint32_t failLbl = m_cb.newLabel();
            const uint32_t okLbl = m_cb.newLabel();
            if (!emitPatternMatchAtSlot(pat, tmpSlot, 0U, initTy, failLbl)) {
                return false;
            }
            m_cb.jmpLabel(okLbl);
            m_cb.bindLabel(failLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            return true;
        }
        case NodeKind::VarStmt: {
            const uint32_t lid = m_sema.nodeTargets[st];
            ensureLocalSlot(lid);
            return emitInitLocal(lid, m_ast.b[st]);
        }
        case NodeKind::AssignStmt: {
            const NodeId lhs = m_ast.a[st];
            const NodeId rhs = m_ast.b[st];
            const TypeId lhsTy = unwrapDistinct(m_sema.nodeTypes[lhs]);
            if (!emitPlaceAddr(lhs, kR10)) {
                return false;
            }
            m_cb.pushAligned(kR10);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.popAligned(kR10);
            if (isAggregate(lhsTy)) {
                memcpyConst(kR10, kRax, typeSize(lhsTy));
            } else {
                storeTyped(kR10, 0, lhsTy);
            }
            return true;
        }
        case NodeKind::DeferStmt:
            m_cleanups.push_back(CleanupEntry{CleanupKind::Defer, m_ast.a[st], 0});
            return true;
        case NodeKind::ErrDeferStmt:
            m_cleanups.push_back(CleanupEntry{CleanupKind::ErrDefer, m_ast.a[st], 0});
            return true;
        case NodeKind::WithStmt:
            return emitWithStmt(st, wantValue);
        case NodeKind::ReturnStmt: {
            const NodeId val = m_ast.a[st];
            bool retDestUsed = false;
            if (val != kInvalidNode) {
                const bool useRetDest = m_hasSret && (m_curErrTy == kErrorType) && !isUnitOrNever(m_curRetTy);
                if (useRetDest) {
                    m_destMode = 2U;
                    m_destSlot = m_sretSlot;
                    m_destOff = 0;
                    m_destTy = m_curRetTy;
                    m_destUsed = false;
                }
                if (!emitExpr(val, !isUnitOrNever(m_curRetTy))) {
                    m_destMode = 0U;
                    m_destUsed = false;
                    return false;
                }
                retDestUsed = useRetDest && m_destUsed;
                m_destMode = 0U;
                m_destUsed = false;
            }
            if (retDestUsed) {
                m_cb.movRM64(kRax, kRbp, m_sretSlot);
            } else {
                emitReturnValueStore();
            }
            if (!m_cleanups.empty()) {
                const bool retInFp =
                    (m_curErrTy == kErrorType) && !m_hasSret && (isFloat(m_curRetTy) || isSimdVec(m_curRetTy));
                const int32_t retSlot = allocSlot(16U, 16U);
                if (retInFp) {
                    m_cb.movupsStore(kRbp, retSlot, 0U);
                } else {
                    m_cb.movMR64(kRbp, retSlot, kRax);
                }
                if (!emitCleanupsDownTo(0U, false)) {
                    return false;
                }
                if (retInFp) {
                    m_cb.movupsLoad(0U, kRbp, retSlot);
                } else {
                    m_cb.movRM64(kRax, kRbp, retSlot);
                }
            }
            m_cb.jmpLabel(m_epilogueLabel);
            return true;
        }
        case NodeKind::BreakStmt: {
            if (m_loops.empty()) {
                fail(m_ast.spans[st], "break outside loop");
                return false;
            }
            const SymId lbl = m_ast.names[st];
            const LoopTarget* tgt = &m_loops.back();
            if (lbl != kInvalidSym) {
                for (auto it = m_loops.rbegin(); it != m_loops.rend(); ++it) {
                    if (it->label == lbl) {
                        tgt = &(*it);
                        break;
                    }
                }
            }
            if (!emitCleanupsDownTo(tgt->cleanupFloor, false)) {
                return false;
            }
            if (m_cb.pushedBytes > tgt->pushedBytes) {
                m_cb.addRI32(kRsp, static_cast<int32_t>(m_cb.pushedBytes - tgt->pushedBytes));
            }
            m_cb.jmpLabel(tgt->breakLabel);
            return true;
        }
        case NodeKind::ContinueStmt: {
            if (m_loops.empty()) {
                fail(m_ast.spans[st], "continue outside loop");
                return false;
            }
            const SymId lbl = m_ast.names[st];
            const LoopTarget* tgt = &m_loops.back();
            if (lbl != kInvalidSym) {
                for (auto it = m_loops.rbegin(); it != m_loops.rend(); ++it) {
                    if (it->label == lbl) {
                        tgt = &(*it);
                        break;
                    }
                }
            }
            if (!emitCleanupsDownTo(tgt->cleanupFloor, false)) {
                return false;
            }
            if (m_cb.pushedBytes > tgt->pushedBytes) {
                m_cb.addRI32(kRsp, static_cast<int32_t>(m_cb.pushedBytes - tgt->pushedBytes));
            }
            m_cb.jmpLabel(tgt->continueLabel);
            return true;
        }
        case NodeKind::ForStmt:
            return emitForStmt(st);
        case NodeKind::ExprStmt:
            if (wantValue && stmtDestMode != 0U) {
                m_destMode = stmtDestMode;
                m_destSlot = stmtDestSlot;
                m_destOff = stmtDestOff;
                m_destTy = stmtDestTy;
                m_destUsed = false;
            }
            return emitExpr(m_ast.a[st], wantValue);
        default:
            fail(m_ast.spans[st], "unsupported statement in x86-64 lowering");
            return false;
        }
    }

    void emitDestAddrToReg(uint8_t dstReg, uint8_t destMode, int32_t destSlot, int32_t destOff)
    {
        if (destMode == 1U) {
            m_cb.leaRM(dstReg, kRbp, destSlot + destOff);
        } else {
            m_cb.movRM64(dstReg, kRbp, destSlot);
            if (destOff != 0) {
                m_cb.addRI32(dstReg, destOff);
            }
        }
    }

    bool exprCanNonlocalExit(NodeId id, uint32_t depth = 0U) const
    {
        if (id == kInvalidNode || depth > 24U) {
            return id != kInvalidNode;
        }
        switch (m_ast.kinds[id]) {
        case NodeKind::LiteralExpr:
        case NodeKind::EmbedExpr:
        case NodeKind::IdentExpr:
        case NodeKind::DotVariantExpr:
            return false;
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ContinueStmt:
        case NodeKind::LoopExpr:
        case NodeKind::ForStmt:
            return true;
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
        case NodeKind::ExprStmt:
            return exprCanNonlocalExit(m_ast.a[id], depth + 1U);
        case NodeKind::BinaryExpr:
        case NodeKind::IndexExpr:
            return exprCanNonlocalExit(m_ast.a[id], depth + 1U) || exprCanNonlocalExit(m_ast.b[id], depth + 1U);
        case NodeKind::IfExpr:
            return exprCanNonlocalExit(m_ast.a[id], depth + 1U) || exprCanNonlocalExit(m_ast.b[id], depth + 1U)
                || exprCanNonlocalExit(m_ast.c[id], depth + 1U);
        case NodeKind::Block: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            for (uint32_t i = 0; i < c; ++i) {
                if (exprCanNonlocalExit(m_ast.listPool[s + i], depth + 1U)) {
                    return true;
                }
            }
            return false;
        }
        case NodeKind::StructLitExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            for (uint32_t i = 0; i < c; ++i) {
                if (exprCanNonlocalExit(m_ast.a[m_ast.listPool[s + i]], depth + 1U)) {
                    return true;
                }
            }
            const NodeId baseExpr = m_ast.d[id];
            if (baseExpr != kInvalidNode) {
                if (exprCanNonlocalExit(baseExpr, depth + 1U)) {
                    return true;
                }
            } else if ((m_ast.flags[id] & kFlagZeroed) == 0U && id < m_sema.nodeTypes.size()) {
                const TypeId sty = unwrapDistinct(m_sema.nodeTypes[id]);
                if (m_sema.types.kindOf(sty) == TypeKind::Struct) {
                    const auto& si = m_sema.types.structInfo(sty);
                    for (size_t fk = 0; fk < si.fields.size(); ++fk) {
                        bool seen = false;
                        for (uint32_t i = 0; i < c; ++i) {
                            const NodeId fi = m_ast.listPool[s + i];
                            if (fi != kInvalidNode && m_ast.names[fi] == si.fields[fk].name) {
                                seen = true;
                                break;
                            }
                        }
                        if (!seen && si.fields[fk].defaultExpr != kInvalidNode
                            && exprCanNonlocalExit(si.fields[fk].defaultExpr, depth + 1U)) {
                            return true;
                        }
                    }
                }
            }
            return false;
        }
        case NodeKind::CallExpr: {
            if (exprCanNonlocalExit(m_ast.c[id], depth + 1U)) {
                return true;
            }
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            for (uint32_t i = 0; i < c; ++i) {
                if (exprCanNonlocalExit(m_ast.a[m_ast.listPool[s + i]], depth + 1U)) {
                    return true;
                }
            }
            return false;
        }
        default:
            return true;
        }
    }

    bool emitExprIntoSlot(NodeId expr, int32_t slot, TypeId ty)
    {
        const bool useSlotDest = isAggregate(ty);
        if (useSlotDest) {
            m_destMode = 1U;
            m_destSlot = slot;
            m_destOff = 0;
            m_destTy = ty;
            m_destUsed = false;
        }
        if (!emitExpr(expr, true)) {
            m_destMode = 0U;
            m_destUsed = false;
            return false;
        }
        const bool usedDest = useSlotDest && m_destUsed;
        m_destMode = 0U;
        m_destUsed = false;
        if (isAggregate(ty)) {
            if (!usedDest) {
                m_cb.leaRM(kR10, kRbp, slot);
                memcpyConst(kR10, kRax, typeSize(ty));
            }
        } else {
            storeTyped(kRbp, slot, ty);
        }
        return true;
    }

    bool emitInitLocal(uint32_t lid, NodeId init)
    {
        ensureLocalSlot(lid);
        return emitExprIntoSlot(init, m_localSlots[lid], unwrapDistinct(m_sema.locals[lid].type));
    }

    bool emitForStmt(NodeId st)
    {
        const NodeId pat = m_ast.a[st];
        const NodeId iter = m_ast.b[st];
        const NodeId body = m_ast.c[st];
        if (iter == kInvalidNode || m_ast.kinds[iter] != NodeKind::RangeExpr) {
            fail(m_ast.spans[st], "x86-64 for loop requires range expression");
            return false;
        }
        const bool inclusive = (m_ast.flags[iter] & kFlagInclusive) != 0U;
        const TypeId elemTy = unwrapDistinct(m_sema.nodeTypes[iter]);
        const bool is64 = isInt64(elemTy);
        const bool sgn = isSigned(elemTy);

        const int32_t forSlot = allocSlot(16U, 16U);
        if (!emitExpr(m_ast.a[iter], true)) {
            return false;
        }
        m_cb.movMR64(kRbp, forSlot, kRax);
        if (!emitExpr(m_ast.b[iter], true)) {
            return false;
        }
        m_cb.movMR64(kRbp, forSlot + 8, kRax);

        uint32_t lid = 0U;
        if (m_ast.kinds[pat] == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
            lid = m_sema.nodeTargets[pat];
            ensureLocalSlot(lid);
        }

        const uint32_t topLbl = m_cb.newLabel();
        const uint32_t contLbl = m_cb.newLabel();
        const uint32_t brkLbl = m_cb.newLabel();

        m_cb.bindLabel(topLbl);
        m_cb.movRM64(kRax, kRbp, forSlot);
        m_cb.movRM64(kR10, kRbp, forSlot + 8);
        m_cb.cmpRR(kRax, kR10, is64);
        const uint8_t exitCc = inclusive ? (sgn ? kCcG : kCcA) : (sgn ? kCcGe : kCcAe);
        m_cb.jccLabel(exitCc, brkLbl);

        if (lid != 0U) {
            storeTyped(kRbp, m_localSlots[lid], elemTy);
        }

        m_loops.push_back(LoopTarget{m_ast.names[st], brkLbl, contLbl, m_cb.pushedBytes, m_cleanups.size()});
        if (!emitExpr(body, false)) {
            m_loops.pop_back();
            return false;
        }
        m_loops.pop_back();

        m_cb.bindLabel(contLbl);
        m_cb.movRM64(kRax, kRbp, forSlot);
        if (inclusive) {
            m_cb.movRM64(kR10, kRbp, forSlot + 8);
            m_cb.cmpRR(kRax, kR10, is64);
            m_cb.jccLabel(kCcE, brkLbl);
        }
        m_cb.addRI32(kRax, 1);
        m_cb.movMR64(kRbp, forSlot, kRax);
        m_cb.jmpLabel(topLbl);

        m_cb.bindLabel(brkLbl);
        return true;
    }

    bool emitBlock(NodeId id, bool wantValue)
    {
        const uint8_t blkDestMode = m_destMode;
        const int32_t blkDestSlot = m_destSlot;
        const int32_t blkDestOff = m_destOff;
        const TypeId blkDestTy = m_destTy;
        m_destMode = 0U;
        m_destUsed = false;
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        bool lastDestUsed = false;
        const size_t floor = m_cleanups.size();
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = m_ast.listPool[s + i];
            const bool isLast = (i + 1U == c);
            if (wantValue && isLast && blkDestMode != 0U) {
                m_destMode = blkDestMode;
                m_destSlot = blkDestSlot;
                m_destOff = blkDestOff;
                m_destTy = blkDestTy;
                m_destUsed = false;
            }
            if (!emitStmt(st, wantValue && isLast)) {
                m_destMode = 0U;
                m_destUsed = false;
                m_cleanups.resize(floor);
                return false;
            }
            if (wantValue && isLast) {
                lastDestUsed = m_destUsed;
            }
            m_destMode = 0U;
            m_destUsed = false;
        }
        if (m_sema.nodeTypes[id] != kNeverType && m_cleanups.size() > floor) {
            const TypeId blkTy = unwrapDistinct(m_sema.nodeTypes[id]);
            const bool hasVal = wantValue && !isUnitOrNever(blkTy) && !lastDestUsed;
            const int32_t savedSlot = hasVal ? saveValueAcrossCleanups(blkTy) : 0;
            if (!emitCleanupsDownTo(floor, false)) {
                m_cleanups.resize(floor);
                return false;
            }
            if (hasVal) {
                restoreValueAfterCleanups(blkTy, savedSlot);
            }
        }
        m_cleanups.resize(floor);
        m_destUsed = lastDestUsed;
        return true;
    }

    bool emitLambdaExpr(NodeId id)
    {
        const uint32_t lamId = m_sema.nodeTargets[id];
        if (lamId >= m_sema.lambdas.size() || lamId >= m_lamLabels.size()) {
            fail(m_ast.spans[id], "invalid lambda target in x86-64 lowering");
            return false;
        }
        const auto& lam = m_sema.lambdas[lamId];
        const TypeId fnTyU = unwrapDistinct(lam.fnType);
        const bool isOwn = (m_sema.types.kindOf(fnTyU) == TypeKind::FnType)
            && isOwningClosureKind(m_sema.types.fnTypeInfo(fnTyU).kind);

        const int32_t closSlot = allocSlot(16U, 16U);
        if (lam.captures.empty()) {
            m_cb.leaRipLabel(kR10, m_lamLabels[lamId]);
            m_cb.xorRR(kR11, kR11, false);
            m_cb.movMR64(kRbp, closSlot, kR10);
            m_cb.movMR64(kRbp, closSlot + 8, kR11);
            m_cb.leaRM(kRax, kRbp, closSlot);
            return true;
        }
        if (isOwn) {
            m_needRtAlloc = true;
            m_cb.movRI64(rtArg0(), ownLambdaEnvSize(lam));
            m_cb.movRI32(rtArg1(), 16U);
            m_cb.callLabel(m_rtAllocLabel);
            const int32_t envPtrSlot = allocSlot(8U, 16U);
            m_cb.movMR64(kRbp, envPtrSlot, kRax);
            for (size_t ci = 0; ci < lam.captures.size(); ++ci) {
                const uint32_t clid = lam.captures[ci].localId;
                ensureLocalSlot(clid);
                if (m_localIsPtr[clid]) {
                    m_cb.movRM64(kR11, kRbp, m_localSlots[clid]);
                } else {
                    m_cb.leaRM(kR11, kRbp, m_localSlots[clid]);
                }
                m_cb.movRM64(kR10, kRbp, envPtrSlot);
                const uint32_t off = ownLambdaCaptureOffset(lam, ci);
                if (off > 0U) {
                    m_cb.addRI32(kR10, static_cast<int32_t>(off));
                }
                memcpyConst(kR10, kR11, typeSize(m_sema.locals[clid].type));
            }
            m_cb.leaRipLabel(kR10, m_lamLabels[lamId]);
            m_cb.movRM64(kR11, kRbp, envPtrSlot);
            m_cb.movMR64(kRbp, closSlot, kR10);
            m_cb.movMR64(kRbp, closSlot + 8, kR11);
            m_cb.leaRM(kRax, kRbp, closSlot);
            return true;
        }

        const int32_t envSlot = allocSlot(static_cast<uint32_t>(lam.captures.size() * 8U), 16U);
        for (size_t ci = 0; ci < lam.captures.size(); ++ci) {
            const uint32_t clid = lam.captures[ci].localId;
            ensureLocalSlot(clid);
            if (m_localIsPtr[clid]) {
                m_cb.movRM64(kR10, kRbp, m_localSlots[clid]);
            } else {
                m_cb.leaRM(kR10, kRbp, m_localSlots[clid]);
            }
            m_cb.movMR64(kRbp, envSlot + static_cast<int32_t>(ci * 8U), kR10);
        }
        m_cb.leaRipLabel(kR10, m_lamLabels[lamId]);
        m_cb.leaRM(kR11, kRbp, envSlot);
        m_cb.movMR64(kRbp, closSlot, kR10);
        m_cb.movMR64(kRbp, closSlot + 8, kR11);
        m_cb.leaRM(kRax, kRbp, closSlot);
        return true;
    }

    bool emitFailExpr(NodeId id)
    {
        const NodeId valNode = m_ast.a[id];
        const TypeId srcErrTy = unwrapDistinct(m_sema.nodeTypes[valNode]);
        const int32_t srcSlot = allocSlot(typeSize(srcErrTy), std::max<uint32_t>(typeAlign(srcErrTy), 16U));
        if (!emitExprIntoSlot(valNode, srcSlot, srcErrTy)) {
            return false;
        }
        const int32_t dstSlot = allocSlot(typeSize(m_curErrTy), std::max<uint32_t>(typeAlign(m_curErrTy), 16U));
        emitWidenError(srcSlot, srcErrTy, dstSlot, m_curErrTy);

        m_cb.movRM64(kR10, kRbp, m_sretSlot);
        m_cb.movRI32(kR11, 1U);
        m_cb.movMR8(kR10, 0, kR11); // is_err = 1
        m_cb.leaRM(kR10, kR10, static_cast<int32_t>(resultPayloadOffset(m_curRetTy, m_curErrTy)));
        m_cb.leaRM(kR11, kRbp, dstSlot);
        memcpyConst(kR10, kR11, typeSize(m_curErrTy));

        if (!emitCleanupsDownTo(0U, true)) {
            return false;
        }
        m_cb.movRM64(kRax, kRbp, m_sretSlot);
        m_cb.jmpLabel(m_epilogueLabel);
        return true;
    }

    bool emitTryExpr(NodeId id, TypeId ty)
    {
        const NodeId inner = m_ast.a[id];
        const TypeId calleeErrTy = static_cast<TypeId>(m_sema.nodeTargets[id]);
        if (calleeErrTy == kErrorType) {
            return emitExpr(inner, !isUnitOrNever(ty));
        }
        if (!emitExpr(inner, true)) {
            return false;
        }
        const int32_t resPtrSlot = allocSlot(8U, 16U);
        m_cb.movMR64(kRbp, resPtrSlot, kRax);

        const uint32_t okLbl = m_cb.newLabel();
        m_cb.movzxRM8(kR10, kRax, 0);
        m_cb.testRR(kR10, kR10, false);
        m_cb.jccLabel(kCcE, okLbl);

        const uint32_t calleeOff = resultPayloadOffset(ty, calleeErrTy);
        const int32_t srcErrSlot = allocSlot(typeSize(calleeErrTy), std::max<uint32_t>(typeAlign(calleeErrTy), 16U));
        m_cb.movRM64(kR11, kRbp, resPtrSlot);
        m_cb.leaRM(kR11, kR11, static_cast<int32_t>(calleeOff));
        m_cb.leaRM(kR10, kRbp, srcErrSlot);
        memcpyConst(kR10, kR11, typeSize(calleeErrTy));

        const int32_t dstErrSlot = allocSlot(typeSize(m_curErrTy), std::max<uint32_t>(typeAlign(m_curErrTy), 16U));
        emitWidenError(srcErrSlot, calleeErrTy, dstErrSlot, m_curErrTy);

        m_cb.movRM64(kR10, kRbp, m_sretSlot);
        m_cb.movRI32(kR11, 1U);
        m_cb.movMR8(kR10, 0, kR11);
        m_cb.leaRM(kR10, kR10, static_cast<int32_t>(resultPayloadOffset(m_curRetTy, m_curErrTy)));
        m_cb.leaRM(kR11, kRbp, dstErrSlot);
        memcpyConst(kR10, kR11, typeSize(m_curErrTy));

        if (!emitCleanupsDownTo(0U, true)) {
            return false;
        }
        m_cb.movRM64(kRax, kRbp, m_sretSlot);
        m_cb.jmpLabel(m_epilogueLabel);

        m_cb.bindLabel(okLbl);
        if (unwrapDistinct(ty) == kNeverType) {
            m_cb.ud2();
        } else if (!isUnitOrNever(ty)) {
            m_cb.movRM64(kR10, kRbp, resPtrSlot);
            m_cb.leaRM(kR10, kR10, static_cast<int32_t>(calleeOff));
            if (isAggregate(ty)) {
                m_cb.movRR(kRax, kR10, true);
            } else {
                loadTyped(kR10, 0, ty);
            }
        }
        return true;
    }

    bool emitCatchExpr(NodeId id, TypeId ty)
    {
        const NodeId lhs = m_ast.a[id];
        const NodeId handler = m_ast.b[id];
        const auto& ci = m_sema.catches[m_sema.nodeTargets[id]];
        const TypeId okTy = unwrapDistinct(m_sema.nodeTypes[lhs]);
        const bool hasVal = !isUnitOrNever(ty);

        if (!emitExpr(lhs, true)) {
            return false;
        }
        const int32_t resPtrSlot = allocSlot(8U, 16U);
        m_cb.movMR64(kRbp, resPtrSlot, kRax);

        const int32_t outSlot = hasVal ? allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U)) : 0;
        const uint32_t errLbl = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        m_cb.movzxRM8(kR10, kRax, 0);
        m_cb.testRR(kR10, kR10, false);
        m_cb.jccLabel(kCcNe, errLbl);

        const uint32_t poff = resultPayloadOffset(okTy, ci.errType);
        if (okTy == kNeverType) {
            m_cb.ud2();
        } else if (hasVal) {
            m_cb.movRM64(kR11, kRbp, resPtrSlot);
            m_cb.leaRM(kR11, kR11, static_cast<int32_t>(poff));
            m_cb.leaRM(kR10, kRbp, outSlot);
            memcpyConst(kR10, kR11, typeSize(okTy));
        }
        m_cb.jmpLabel(doneLbl);

        m_cb.bindLabel(errLbl);
        if (ci.errLocalId != 0U) {
            ensureLocalSlot(ci.errLocalId);
            m_cb.movRM64(kR11, kRbp, resPtrSlot);
            m_cb.leaRM(kR11, kR11, static_cast<int32_t>(poff));
            m_cb.leaRM(kR10, kRbp, m_localSlots[ci.errLocalId]);
            memcpyConst(kR10, kR11, typeSize(ci.errType));
        }
        if (ci.traceLocalId != 0U) {
            ensureLocalSlot(ci.traceLocalId);
            m_cb.leaRM(kR10, kRbp, m_localSlots[ci.traceLocalId]);
            memzeroConst(kR10, typeSize(m_sema.locals[ci.traceLocalId].type));
        }
        if (!emitExpr(handler, hasVal)) {
            return false;
        }
        if (m_sema.nodeTypes[handler] != kNeverType && hasVal) {
            if (isAggregate(ty)) {
                m_cb.leaRM(kR10, kRbp, outSlot);
                memcpyConst(kR10, kRax, typeSize(ty));
            } else {
                storeTyped(kRbp, outSlot, ty);
            }
        }

        m_cb.bindLabel(doneLbl);
        if (hasVal) {
            if (isAggregate(ty)) {
                m_cb.leaRM(kRax, kRbp, outSlot);
            } else {
                loadTyped(kRbp, outSlot, ty);
            }
        }
        return true;
    }

    bool emitCoalesceExpr(NodeId id, TypeId ty)
    {
        const NodeId optNode = m_ast.a[id];
        const NodeId fbNode = m_ast.b[id];
        const TypeId optTy = unwrapDistinct(m_sema.nodeTypes[optNode]);
        const bool hasVal = !isUnitOrNever(ty);

        if (!emitExpr(optNode, true)) {
            return false;
        }
        const int32_t optPtrSlot = allocSlot(8U, 16U);
        m_cb.movMR64(kRbp, optPtrSlot, kRax);

        const int32_t outSlot = hasVal ? allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U)) : 0;
        const uint32_t noneLbl = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        m_cb.movzxRM8(kR10, kRax, 0);
        m_cb.testRR(kR10, kR10, false);
        m_cb.jccLabel(kCcE, noneLbl);

        if (hasVal) {
            m_cb.movRM64(kR11, kRbp, optPtrSlot);
            m_cb.leaRM(kR11, kR11, static_cast<int32_t>(optionPayloadOffset(optTy)));
            m_cb.leaRM(kR10, kRbp, outSlot);
            memcpyConst(kR10, kR11, typeSize(ty));
        }
        m_cb.jmpLabel(doneLbl);

        m_cb.bindLabel(noneLbl);
        if (!emitExpr(fbNode, hasVal)) {
            return false;
        }
        if (m_sema.nodeTypes[fbNode] != kNeverType && hasVal) {
            if (isAggregate(ty)) {
                m_cb.leaRM(kR10, kRbp, outSlot);
                memcpyConst(kR10, kRax, typeSize(ty));
            } else {
                storeTyped(kRbp, outSlot, ty);
            }
        }

        m_cb.bindLabel(doneLbl);
        if (hasVal) {
            if (isAggregate(ty)) {
                m_cb.leaRM(kRax, kRbp, outSlot);
            } else {
                loadTyped(kRbp, outSlot, ty);
            }
        }
        return true;
    }

    bool emitMatchExpr(NodeId id, TypeId ty, bool wantValue)
    {
        const NodeId scrut = m_ast.c[id];
        const TypeId scrutTy = unwrapDistinct(m_sema.nodeTypes[scrut]);
        const bool hasVal = wantValue && !isUnitOrNever(ty);
        const bool isBorrowMatch = (m_sema.nodeTargetKinds[id] == TargetKind::MatchBorrow);

        int32_t scrutSlot = 0;
        if (isBorrowMatch) {
            if (!emitPlaceAddr(scrut, kRax)) {
                return false;
            }
            scrutSlot = allocSlot(8U, 8U);
            m_cb.movMR64(kRbp, scrutSlot, kRax);
        } else {
            scrutSlot = allocSlot(typeSize(scrutTy), std::max<uint32_t>(typeAlign(scrutTy), 16U));
            if (!emitExprIntoSlot(scrut, scrutSlot, scrutTy)) {
                return false;
            }
        }
        const int32_t outSlot = hasVal ? allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U)) : 0;
        const uint32_t endLbl = m_cb.newLabel();

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId arm = m_ast.listPool[s + i];
            const NodeId pat = m_ast.a[arm];
            const NodeId guard = m_ast.b[arm];
            const NodeId body = m_ast.c[arm];
            const uint32_t nextLbl = m_cb.newLabel();
            if (!emitPatternMatchAtSlot(pat, scrutSlot, 0U, scrutTy, nextLbl, isBorrowMatch)) {
                return false;
            }
            if (guard != kInvalidNode) {
                if (!emitExpr(guard, true)) {
                    return false;
                }
                m_cb.testRR(kRax, kRax, false);
                m_cb.jccLabel(kCcE, nextLbl);
            }
            if (!emitExpr(body, hasVal)) {
                return false;
            }
            if (m_sema.nodeTypes[body] != kNeverType) {
                if (hasVal) {
                    if (isAggregate(ty)) {
                        m_cb.leaRM(kR10, kRbp, outSlot);
                        memcpyConst(kR10, kRax, typeSize(ty));
                    } else {
                        storeTyped(kRbp, outSlot, ty);
                    }
                }
                m_cb.jmpLabel(endLbl);
            }
            m_cb.bindLabel(nextLbl);
        }
        m_cb.ud2();
        m_cb.bindLabel(endLbl);
        if (hasVal) {
            if (isAggregate(ty)) {
                m_cb.leaRM(kRax, kRbp, outSlot);
            } else {
                loadTyped(kRbp, outSlot, ty);
            }
        }
        return true;
    }

    bool emitTupleExpr(NodeId id, TypeId ty)
    {
        const uint32_t sz = alignUpU32(std::max<uint32_t>(typeSize(ty), 8U), 8U);
        const int32_t slot = allocSlot(sz, 16U);
        m_cb.leaRM(kR10, kRbp, slot);
        memzeroConst(kR10, sz);

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        const auto& elems = m_sema.types.tupleInfo(ty).elems;
        for (uint32_t i = 0; i < c && i < elems.size(); ++i) {
            if (!emitExpr(m_ast.listPool[s + i], true)) {
                return false;
            }
            const int32_t eoff = slot + static_cast<int32_t>(tupleElemOffset(ty, i));
            if (isAggregate(elems[i])) {
                m_cb.leaRM(kR10, kRbp, eoff);
                memcpyConst(kR10, kRax, typeSize(elems[i]));
            } else {
                storeTyped(kRbp, eoff, elems[i]);
            }
        }
        m_cb.leaRM(kRax, kRbp, slot);
        return true;
    }

    bool emitTupleIndex(NodeId id, TypeId ty)
    {
        const NodeId base = m_ast.a[id];
        const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
        if (!emitExpr(base, true)) {
            return false;
        }
        const uint32_t idx = static_cast<uint32_t>(parseU64Literal(m_strings.view(m_ast.names[id])));
        const uint32_t off = tupleElemOffset(baseTy, idx);
        m_cb.leaRM(kR10, kRax, static_cast<int32_t>(off));
        if (isAggregate(ty)) {
            m_cb.movRR(kRax, kR10, true);
        } else {
            loadTyped(kR10, 0, ty);
        }
        return true;
    }

    bool emitExpr(NodeId id, bool wantValue)
    {
        const uint8_t hintMode = m_destMode;
        const int32_t hintSlot = m_destSlot;
        const int32_t hintOff = m_destOff;
        const TypeId hintTy = m_destTy;
        m_destMode = 0U;
        m_destUsed = false;
        if (id == kInvalidNode) {
            return true;
        }
        const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
        switch (m_ast.kinds[id]) {
        case NodeKind::Block:
            m_destMode = hintMode;
            m_destSlot = hintSlot;
            m_destOff = hintOff;
            m_destTy = hintTy;
            return emitBlock(id, wantValue);
        case NodeKind::LiteralExpr:
            return emitLiteral(id, ty);
        case NodeKind::EmbedExpr:
            return emitEmbed(id);
        case NodeKind::IdentExpr:
            return emitIdent(id, ty);
        case NodeKind::MoveExpr:
            m_destMode = hintMode;
            m_destSlot = hintSlot;
            m_destOff = hintOff;
            m_destTy = hintTy;
            return emitExpr(m_ast.a[id], wantValue);
        case NodeKind::UnaryExpr:
            return emitUnary(id, ty);
        case NodeKind::BinaryExpr:
            return emitBinary(id, ty);
        case NodeKind::IfExpr:
            return emitIf(id, wantValue);
        case NodeKind::LoopExpr:
            return emitLoop(id);
        case NodeKind::CallExpr:
            m_destMode = hintMode;
            m_destSlot = hintSlot;
            m_destOff = hintOff;
            m_destTy = hintTy;
            return emitCall(id, ty);
        case NodeKind::FieldExpr:
            return emitField(id, ty);
        case NodeKind::DotVariantExpr: {
            const TargetKind dtk = m_sema.nodeTargetKinds[id];
            if (dtk == TargetKind::OptionNone) {
                const int32_t slot = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
                m_cb.leaRM(kR10, kRbp, slot);
                memzeroConst(kR10, typeSize(ty));
                m_cb.leaRM(kRax, kRbp, slot);
                return true;
            }
            if (dtk == TargetKind::EnumVariant) {
                const uint32_t tag = m_sema.nodeTargets[id];
                if (isAggregate(ty)) {
                    const int32_t slot = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
                    m_cb.leaRM(kR10, kRbp, slot);
                    memzeroConst(kR10, typeSize(ty));
                    m_cb.movRI32(kR11, tag);
                    m_cb.movMR32(kRbp, slot, kR11);
                    m_cb.leaRM(kRax, kRbp, slot);
                } else {
                    m_cb.movRI32(kRax, tag);
                }
                return true;
            }
            fail(m_ast.spans[id], "unsupported dot-variant expression in x86-64 lowering");
            return false;
        }
        case NodeKind::IndexExpr:
            return emitIndex(id, ty);
        case NodeKind::StructLitExpr:
            return emitStructLit(id, ty, hintMode, hintSlot, hintOff, hintTy);
        case NodeKind::ArrayExpr:
            return emitArrayLit(id, ty, hintMode, hintSlot, hintOff, hintTy);
        case NodeKind::TupleExpr:
            return emitTupleExpr(id, ty);
        case NodeKind::TupleIndexExpr:
            return emitTupleIndex(id, ty);
        case NodeKind::LambdaExpr:
            return emitLambdaExpr(id);
        case NodeKind::FailExpr:
            return emitFailExpr(id);
        case NodeKind::TryExpr:
            return emitTryExpr(id, ty);
        case NodeKind::CatchExpr:
            return emitCatchExpr(id, ty);
        case NodeKind::CoalesceExpr:
            return emitCoalesceExpr(id, ty);
        case NodeKind::MatchExpr:
            return emitMatchExpr(id, ty, wantValue);
        case NodeKind::WithStmt:
            return emitWithStmt(id, wantValue);
        default:
            fail(m_ast.spans[id],
                 std::string("unsupported expression in x86-64 lowering: ") + nodeKindName(m_ast.kinds[id]));
            return false;
        }
    }

    bool emitLiteral(NodeId id, TypeId ty)
    {
        const auto tk = static_cast<TokenKind>(m_ast.c[id]);
        const std::string_view raw = m_strings.view(m_ast.names[id]);
        if (tk == TokenKind::KwTrue) {
            m_cb.movRI32(kRax, 1U);
            return true;
        }
        if (tk == TokenKind::KwFalse) {
            m_cb.xorRR(kRax, kRax, false);
            return true;
        }
        if (tk == TokenKind::IntLit) {
            if (isInt128(ty)) {
                const auto p128 = NativeUtil::parseU128Literal(raw);
                const int32_t slot = allocSlot(16U, 16U);
                m_cb.movRI64(kRax, p128.lo);
                m_cb.movRI64(kRdx, p128.hi);
                m_cb.movMR64(kRbp, slot, kRax);
                m_cb.movMR64(kRbp, slot + 8, kRdx);
                m_cb.leaRM(kRax, kRbp, slot);
                return true;
            }
            m_cb.movRI64(kRax, parseU64Literal(raw));
            return true;
        }
        if (tk == TokenKind::FloatLit) {
            const double dv = parseF64Literal(raw);
            if (m_sema.types.kindOf(ty) == TypeKind::F32) {
                m_cb.movRI32(kRax, std::bit_cast<uint32_t>(static_cast<float>(dv)));
                m_cb.movdXmmGp(0U, kRax);
            } else {
                m_cb.movRI64(kRax, std::bit_cast<uint64_t>(dv));
                m_cb.movqXmmGp(0U, kRax);
            }
            return true;
        }
        if (tk == TokenKind::StringLit) {
            const std::string decoded = unquoteStringLit(raw);
            const uint32_t off = addRodataString(decoded);
            if (m_sema.types.kindOf(ty) == TypeKind::CStr) {
                m_cb.leaRipRodata(kRax, off);
                return true;
            }
            const int32_t slot = allocSlot(16U, 16U);
            m_cb.leaRipRodata(kR10, off);
            m_cb.movRI64(kR11, decoded.size());
            m_cb.movMR64(kRbp, slot, kR10);
            m_cb.movMR64(kRbp, slot + 8, kR11);
            m_cb.leaRM(kRax, kRbp, slot);
            return true;
        }
        fail(m_ast.spans[id], "unsupported literal in x86-64 lowering");
        return false;
    }

    bool emitEmbedValue(NodeId id, uint32_t embedId)
    {
        if (embedId >= m_sema.embeddedAssets.size()) {
            fail(m_ast.spans[id], "invalid embedded asset id in x86-64 lowering");
            return false;
        }
        const uint32_t off = addRodataEmbed(embedId);
        const int32_t slot = allocSlot(16U, 16U);
        m_cb.leaRipRodata(kR10, off);
        m_cb.movRI64(kR11, m_sema.embeddedAssets[embedId].bytes.size());
        m_cb.movMR64(kRbp, slot, kR10);
        m_cb.movMR64(kRbp, slot + 8, kR11);
        m_cb.leaRM(kRax, kRbp, slot);
        return true;
    }

    bool emitEmbed(NodeId id)
    {
        if (m_sema.nodeTargetKinds[id] != TargetKind::EmbedAsset) {
            fail(m_ast.spans[id], "unresolved embedded asset in x86-64 lowering");
            return false;
        }
        return emitEmbedValue(id, m_sema.nodeTargets[id]);
    }

    bool emitIdent(NodeId id, TypeId ty)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const uint32_t target = m_sema.nodeTargets[id];
        if (tk == TargetKind::Local) {
            ensureLocalSlot(target);
            const int32_t slot = m_localSlots[target];
            if (isAggregate(ty)) {
                if (m_localIsPtr[target]) {
                    m_cb.movRM64(kRax, kRbp, slot);
                } else {
                    m_cb.leaRM(kRax, kRbp, slot);
                }
            } else if (m_localIsPtr[target]) {
                m_cb.movRM64(kR10, kRbp, slot);
                loadTyped(kR10, 0, ty);
            } else {
                loadTyped(kRbp, slot, ty);
            }
            return true;
        }
        if (tk == TargetKind::FnValue) {
            if (target >= m_fnLabels.size()) {
                fail(m_ast.spans[id], "invalid function value target in x86-64 lowering");
                return false;
            }
            const int32_t slot = allocSlot(16U, 16U);
            m_cb.leaRipLabel(kR10, m_fnLabels[target]);
            m_cb.xorRR(kR11, kR11, false);
            m_cb.movMR64(kRbp, slot, kR10);
            m_cb.movMR64(kRbp, slot + 8, kR11);
            m_cb.leaRM(kRax, kRbp, slot);
            return true;
        }
        if (tk == TargetKind::OptionNone) {
            const int32_t slot = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
            m_cb.leaRM(kR10, kRbp, slot);
            memzeroConst(kR10, typeSize(ty));
            m_cb.leaRM(kRax, kRbp, slot);
            return true;
        }
        if (tk == TargetKind::IdNull) {
            m_cb.xorRR(kRax, kRax, false);
            return true;
        }
        if (tk == TargetKind::Const) {
            const auto& ci = m_sema.consts[target];
            if (ci.foldedValue.kind == ConstValue::Kind::Signed) {
                const uint64_t lo = static_cast<uint64_t>(ci.foldedValue.signedVal);
                if (isInt128(ty)) {
                    const int32_t slot = allocSlot(16U, 16U);
                    const uint64_t hi = (ci.foldedValue.signedVal < 0) ? ~0ULL : 0ULL;
                    m_cb.movRI64(kRax, lo);
                    m_cb.movRI64(kRdx, hi);
                    m_cb.movMR64(kRbp, slot, kRax);
                    m_cb.movMR64(kRbp, slot + 8, kRdx);
                    m_cb.leaRM(kRax, kRbp, slot);
                    return true;
                }
                m_cb.movRI64(kRax, lo);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Unsigned) {
                if (isInt128(ty)) {
                    const int32_t slot = allocSlot(16U, 16U);
                    m_cb.movRI64(kRax, ci.foldedValue.unsignedVal);
                    m_cb.xorRR(kRdx, kRdx, false);
                    m_cb.movMR64(kRbp, slot, kRax);
                    m_cb.movMR64(kRbp, slot + 8, kRdx);
                    m_cb.leaRM(kRax, kRbp, slot);
                    return true;
                }
                m_cb.movRI64(kRax, ci.foldedValue.unsignedVal);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Bool) {
                m_cb.movRI32(kRax, ci.foldedValue.boolVal ? 1U : 0U);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Float) {
                if (m_sema.types.kindOf(ty) == TypeKind::F32) {
                    m_cb.movRI32(kRax, std::bit_cast<uint32_t>(static_cast<float>(ci.foldedValue.floatVal)));
                    m_cb.movdXmmGp(0U, kRax);
                } else {
                    m_cb.movRI64(kRax, std::bit_cast<uint64_t>(ci.foldedValue.floatVal));
                    m_cb.movqXmmGp(0U, kRax);
                }
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Embed) {
                return emitEmbedValue(id, static_cast<uint32_t>(ci.foldedValue.unsignedVal));
            }
            if (ci.foldedValue.kind == ConstValue::Kind::IdNull) {
                m_cb.xorRR(kRax, kRax, false);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Enum) {
                const TypeId u = unwrapDistinct(ty);
                if (m_sema.types.kindOf(u) == TypeKind::Enum && !isScalarGp(u)) {
                    if (!ci.foldedValue.elements.empty()) {
                        fail(m_ast.spans[id], "unsupported payload enum constant in x86-64 lowering");
                        return false;
                    }
                    const uint32_t sz = typeSize(u);
                    const int32_t slot = allocSlot(sz, typeAlign(u));
                    m_cb.leaRM(kR8, kRbp, slot);
                    memzeroConst(kR8, sz);
                    m_cb.movRI32(kR9, static_cast<uint32_t>(ci.foldedValue.unsignedVal));
                    m_cb.movMR32(kR8, 0, kR9);
                    m_cb.movRR(kRax, kR8, true);
                    return true;
                }
                uint64_t ev = ci.foldedValue.unsignedVal;
                if (m_sema.types.kindOf(u) == TypeKind::Enum) {
                    const auto& ei = m_sema.types.enumInfo(u);
                    if (ei.isOpenExternC && ev < ei.variants.size()) {
                        ev = static_cast<uint64_t>(ei.variants[ev].value);
                    }
                }
                m_cb.movRI64(kRax, ev);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Array || ci.foldedValue.kind == ConstValue::Kind::Tuple
                || ci.foldedValue.kind == ConstValue::Kind::Struct
                || (ci.foldedValue.kind == ConstValue::Kind::Zeroed && isAggregate(ty))) {
                uint32_t roOff = 0U;
                if (addRodataConst(target, ty, roOff)) {
                    m_cb.leaRipRodata(kRax, roOff);
                    return true;
                }
            }
        }
        if (tk == TargetKind::ConstParam) {
            m_cb.movRI64(kRax, m_sema.constParamValues[target]);
            return true;
        }
        fail(m_ast.spans[id], "unsupported identifier in x86-64 lowering");
        return false;
    }

    bool emitUnary(NodeId id, TypeId ty)
    {
        const TypeId rawTy = unwrapDistinct(ty);
        const auto op = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId inner = m_ast.a[id];
        if (m_sema.types.isMatrix(rawTy) && op == TokenKind::Minus) {
            if (!emitExpr(inner, true)) {
                return false;
            }
            const uint32_t dim = m_sema.types.matrixDim(rawTy);
            const uint32_t colStride = (dim == 2U) ? 8U : 16U;
            const uint32_t sz = typeSize(rawTy);
            const int32_t srcPtrSlot = allocSlot(8U, 16U);
            const int32_t outSlot = allocSlot(sz, 16U);
            m_cb.movMR64(kRbp, srcPtrSlot, kRax);
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, sz);
            m_cb.movRM64(kR10, kRbp, srcPtrSlot);
            m_cb.movRI32(kR11, 0x80000000U);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    const int32_t off = static_cast<int32_t>(c * colStride + r * 4U);
                    m_cb.movRM32(kRax, kR10, off);
                    m_cb.xorRR(kRax, kR11, false);
                    m_cb.movMR32(kRbp, outSlot + off, kRax);
                }
            }
            m_cb.leaRM(kRax, kRbp, outSlot);
            return true;
        }
        if (m_sema.types.isBoolVec(rawTy) && op == TokenKind::Bang) {
            if (!emitExpr(inner, true)) {
                return false;
            }
            const uint32_t lanes = m_sema.types.simdVecInfo(rawTy).lanes;
            const uint32_t mask = (lanes == 2U) ? 0x00000101U : ((lanes == 3U) ? 0x00010101U : 0x01010101U);
            m_cb.movdGpXmm(kRax, 0U);
            m_cb.movRI32(kR10, mask);
            m_cb.xorRR(kRax, kR10, false);
            m_cb.andRR(kRax, kR10, false);
            m_cb.movdXmmGp(0U, kRax);
            return true;
        }
        if (m_sema.types.isMatrix(rawTy) || m_sema.types.isBoolVec(rawTy)) {
            fail(m_ast.spans[id], "matrix and boolean vector unary operators are not supported in x86-64 lowering");
            return false;
        }
        if (op == TokenKind::Minus && inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
            && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit && isSigned(ty)) {
            if (isInt128(ty)) {
                const auto p128 = NativeUtil::parseU128Literal(m_strings.view(m_ast.names[inner]));
                const uint64_t nlo = 0ULL - p128.lo;
                const uint64_t borrow = (p128.lo != 0ULL) ? 1ULL : 0ULL;
                const uint64_t nhi = (0ULL - p128.hi) - borrow;
                const int32_t slot = allocSlot(16U, 16U);
                m_cb.movRI64(kRax, nlo);
                m_cb.movRI64(kRdx, nhi);
                m_cb.movMR64(kRbp, slot, kRax);
                m_cb.movMR64(kRbp, slot + 8, kRdx);
                m_cb.leaRM(kRax, kRbp, slot);
                return true;
            }
            const uint64_t mag = parseU64Literal(m_strings.view(m_ast.names[inner]));
            m_cb.movRI64(kRax, 0ULL - mag);
            return true;
        }
        if (!emitExpr(inner, true)) {
            return false;
        }
        if (isInt128(ty)) {
            const int32_t outSlot = allocSlot(16U, 16U);
            m_cb.movRM64(kRdx, kRax, 8);
            m_cb.movRM64(kRax, kRax, 0);
            if (op == TokenKind::Tilde) {
                m_cb.notR(kRax, true);
                m_cb.notR(kRdx, true);
            } else if (op == TokenKind::Minus) {
                if (isSigned(ty)) {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.testRR(kRax, kRax, true);
                    m_cb.jccLabel(kCcNe, okLbl);
                    m_cb.movRI64(kRcx, 0x8000000000000000ULL);
                    m_cb.cmpRR(kRdx, kRcx, true);
                    m_cb.jccLabel(kCcNe, okLbl);
                    m_cb.ud2();
                    m_cb.bindLabel(okLbl);
                }
                m_cb.notR(kRax, true);
                m_cb.notR(kRdx, true);
                m_cb.addRI32(kRax, 1);
                m_cb.adcRI8(kRdx, 0, true);
            }
            m_cb.movMR64(kRbp, outSlot, kRax);
            m_cb.movMR64(kRbp, outSlot + 8, kRdx);
            m_cb.leaRM(kRax, kRbp, outSlot);
            return true;
        }
        if (isSimdVec(ty)) {
            const auto& sv = m_sema.types.simdVecInfo(ty);
            const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
            if (op == TokenKind::Tilde) {
                m_cb.sseIntBin(0x76U, 1U, 1U); // pcmpeqd xmm1, xmm1 (all 1s)
                m_cb.sseIntBin(0xEFU, 0U, 1U); // pxor xmm0, xmm1
                return true;
            }
            if (op == TokenKind::Minus) {
                m_cb.sseIntBin(0xEFU, 1U, 1U); // pxor xmm1, xmm1 (zero)
                if (ek == TypeKind::F32) {
                    m_cb.ssePsBin(0x5CU, 1U, 0U); // subps xmm1, xmm0
                    m_cb.movapsRR(0U, 1U);
                    return true;
                }
                if (ek == TypeKind::F64) {
                    m_cb.ssePdBin(0x5CU, 1U, 0U); // subpd xmm1, xmm0
                    m_cb.movapsRR(0U, 1U);
                    return true;
                }
                if (ek == TypeKind::I32 || ek == TypeKind::U32) {
                    m_cb.sseIntBin(0xFAU, 1U, 0U); // psubd
                    m_cb.movapsRR(0U, 1U);
                    return true;
                }
                if (ek == TypeKind::I64 || ek == TypeKind::U64) {
                    m_cb.sseIntBin(0xFBU, 1U, 0U); // psubq
                    m_cb.movapsRR(0U, 1U);
                    return true;
                }
                if (ek == TypeKind::I16 || ek == TypeKind::U16) {
                    m_cb.sseIntBin(0xF9U, 1U, 0U); // psubw
                    m_cb.movapsRR(0U, 1U);
                    return true;
                }
                if (ek == TypeKind::I8 || ek == TypeKind::U8) {
                    m_cb.sseIntBin(0xF8U, 1U, 0U); // psubb
                    m_cb.movapsRR(0U, 1U);
                    return true;
                }
            }
            fail(m_ast.spans[id], "unsupported SSE SIMD unary operator in x86-64 lowering");
            return false;
        }
        if (op == TokenKind::Minus) {
            if (isFloat(ty)) {
                const bool is64 = (m_sema.types.kindOf(ty) == TypeKind::F64);
                if (is64) {
                    m_cb.movqGpXmm(kRax, 0U);
                    m_cb.movRI64(kR10, 0x8000000000000000ULL);
                    m_cb.xorRR(kRax, kR10, true);
                    m_cb.movqXmmGp(0U, kRax);
                } else {
                    m_cb.movdGpXmm(kRax, 0U);
                    m_cb.movRI32(kR10, 0x80000000U);
                    m_cb.xorRR(kRax, kR10, false);
                    m_cb.movdXmmGp(0U, kRax);
                }
                return true;
            }
            if (isSigned(ty)) {
                const uint32_t okLbl = m_cb.newLabel();
                m_cb.negR(kRax, isInt64(ty));
                m_cb.jccLabel(kCcNo, okLbl);
                m_cb.ud2();
                m_cb.bindLabel(okLbl);
                emitNarrowRangeCheck(m_sema.types.kindOf(unwrapDistinct(ty)));
                emitNarrowScalar(ty);
            } else {
                m_cb.negR(kRax, isInt64(ty));
                emitNarrowScalar(ty);
            }
            return true;
        }
        if (op == TokenKind::Bang) {
            m_cb.testRR(kRax, kRax, false);
            m_cb.setcc(kCcE, kRax);
            m_cb.movzxR64R8(kRax, kRax);
            return true;
        }
        if (op == TokenKind::Tilde) {
            m_cb.notR(kRax, isInt64(ty));
            emitNarrowScalar(ty);
            return true;
        }
        fail(m_ast.spans[id], "unsupported unary operator in x86-64 lowering");
        return false;
    }

    void emitNarrowRangeCheck(TypeKind kind)
    {
        if (kind == TypeKind::I8 || kind == TypeKind::I16) {
            const uint64_t lo =
                (kind == TypeKind::I8) ? static_cast<uint64_t>(-128LL) : static_cast<uint64_t>(-32768LL);
            const uint64_t hi = (kind == TypeKind::I8) ? 127ULL : 32767ULL;
            const uint32_t trapLbl = m_cb.newLabel();
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.movsxdRR(kR10, kRax);
            m_cb.movRI64(kR11, lo);
            m_cb.cmpRR(kR10, kR11, true);
            m_cb.jccLabel(kCcL, trapLbl);
            m_cb.movRI64(kR11, hi);
            m_cb.cmpRR(kR10, kR11, true);
            m_cb.jccLabel(kCcLe, okLbl);
            m_cb.bindLabel(trapLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
        } else if (kind == TypeKind::U8 || kind == TypeKind::U16) {
            const uint64_t hi = (kind == TypeKind::U8) ? 255ULL : 65535ULL;
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.movRI64(kR11, hi);
            m_cb.cmpRR(kRax, kR11, false);
            m_cb.jccLabel(kCcBe, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
        }
    }

    bool emitBinary(NodeId id, TypeId ty)
    {
        const auto op = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId lhs = m_ast.a[id];
        const NodeId rhs = m_ast.b[id];
        const TypeId lt = unwrapDistinct(m_sema.nodeTypes[lhs]);
        const TypeId rt = unwrapDistinct(m_sema.nodeTypes[rhs]);
        const TypeId resTy = unwrapDistinct(ty);
        if (isInt128(lt)) {
            const bool sgn = isSigned(lt);
            const int32_t aSlot = allocSlot(16U, 16U);
            const int32_t bSlot = allocSlot(16U, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.movRM64(kR10, kRax, 0);
            m_cb.movRM64(kR11, kRax, 8);
            m_cb.movMR64(kRbp, aSlot, kR10);
            m_cb.movMR64(kRbp, aSlot + 8, kR11);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            if (isInt128(rt)) {
                m_cb.movRM64(kR10, kRax, 0);
                m_cb.movRM64(kR11, kRax, 8);
                m_cb.movMR64(kRbp, bSlot, kR10);
                m_cb.movMR64(kRbp, bSlot + 8, kR11);
            } else {
                m_cb.movMR64(kRbp, bSlot, kRax);
                m_cb.xorRR(kR11, kR11, false);
                m_cb.movMR64(kRbp, bSlot + 8, kR11);
            }
            if (op == TokenKind::EqEq || op == TokenKind::BangEq) {
                m_cb.movRM64(kRcx, kRbp, aSlot);
                m_cb.movRM64(kRdx, kRbp, aSlot + 8);
                m_cb.movRM64(kR8, kRbp, bSlot);
                m_cb.movRM64(kR9, kRbp, bSlot + 8);
                m_cb.xorRR(kRcx, kR8, true);
                m_cb.xorRR(kRdx, kR9, true);
                m_cb.orRR(kRcx, kRdx, true);
                m_cb.setcc(op == TokenKind::EqEq ? kCcE : kCcNe, kRax);
                m_cb.movzxR64R8(kRax, kRax);
                return true;
            }
            if (op == TokenKind::Lt || op == TokenKind::LtEq || op == TokenKind::Gt || op == TokenKind::GtEq) {
                m_cb.movRM64(kRax, kRbp, aSlot);
                m_cb.movRM64(kRdx, kRbp, aSlot + 8);
                m_cb.movRM64(kRcx, kRbp, bSlot);
                m_cb.movRM64(kR8, kRbp, bSlot + 8);
                const uint32_t hiEq = m_cb.newLabel();
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.cmpRR(kRdx, kR8, true);
                m_cb.jccLabel(kCcE, hiEq);
                const uint8_t ccHi = sgn ? ((op == TokenKind::Lt || op == TokenKind::LtEq) ? kCcL : kCcG)
                                         : ((op == TokenKind::Lt || op == TokenKind::LtEq) ? kCcB : kCcA);
                m_cb.setcc(ccHi, kRax);
                m_cb.movzxR64R8(kRax, kRax);
                m_cb.jmpLabel(doneLbl);
                m_cb.bindLabel(hiEq);
                m_cb.cmpRR(kRax, kRcx, true);
                const uint8_t ccLo = (op == TokenKind::Lt)
                    ? kCcB
                    : ((op == TokenKind::LtEq) ? kCcBe : ((op == TokenKind::Gt) ? kCcA : kCcAe));
                m_cb.setcc(ccLo, kRax);
                m_cb.movzxR64R8(kRax, kRax);
                m_cb.bindLabel(doneLbl);
                return true;
            }
            const int32_t outSlot = allocSlot(16U, 16U);
            if (op == TokenKind::Plus || op == TokenKind::PlusPercent) {
                m_cb.movRM64(kRax, kRbp, aSlot);
                m_cb.movRM64(kRdx, kRbp, aSlot + 8);
                m_cb.movRM64(kRcx, kRbp, bSlot);
                m_cb.movRM64(kR8, kRbp, bSlot + 8);
                m_cb.addRR(kRax, kRcx, true);
                m_cb.adcRR(kRdx, kR8, true);
                if (op == TokenKind::Plus) {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.jccLabel(sgn ? kCcNo : kCcAe, okLbl);
                    m_cb.ud2();
                    m_cb.bindLabel(okLbl);
                }
                m_cb.movMR64(kRbp, outSlot, kRax);
                m_cb.movMR64(kRbp, outSlot + 8, kRdx);
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            if (op == TokenKind::Minus || op == TokenKind::MinusPercent) {
                m_cb.movRM64(kRax, kRbp, aSlot);
                m_cb.movRM64(kRdx, kRbp, aSlot + 8);
                m_cb.movRM64(kRcx, kRbp, bSlot);
                m_cb.movRM64(kR8, kRbp, bSlot + 8);
                m_cb.subRR(kRax, kRcx, true);
                m_cb.sbbRR(kRdx, kR8, true);
                if (op == TokenKind::Minus) {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.jccLabel(sgn ? kCcNo : kCcAe, okLbl);
                    m_cb.ud2();
                    m_cb.bindLabel(okLbl);
                }
                m_cb.movMR64(kRbp, outSlot, kRax);
                m_cb.movMR64(kRbp, outSlot + 8, kRdx);
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            if (op == TokenKind::StarPercent) {
                m_cb.movRM64(kRax, kRbp, aSlot);
                m_cb.movRM64(kRcx, kRbp, bSlot);
                m_cb.mulR(kRcx, true);
                m_cb.movRM64(kR8, kRbp, aSlot);
                m_cb.movRM64(kR9, kRbp, bSlot + 8);
                m_cb.imulRR(kR8, kR9, true);
                m_cb.addRR(kRdx, kR8, true);
                m_cb.movRM64(kR8, kRbp, aSlot + 8);
                m_cb.imulRR(kR8, kRcx, true);
                m_cb.addRR(kRdx, kR8, true);
                m_cb.movMR64(kRbp, outSlot, kRax);
                m_cb.movMR64(kRbp, outSlot + 8, kRdx);
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            if (op == TokenKind::Star) {
                const uint32_t ovfLbl = m_cb.newLabel();
                const uint32_t okLbl = m_cb.newLabel();
                const int32_t negSlot = allocSlot(8U, 8U);
                if (sgn) {
                    // Record the result sign and convert both operands to unsigned magnitudes.
                    m_cb.movRM64(kR8, kRbp, aSlot + 8);
                    m_cb.movRM64(kR9, kRbp, bSlot + 8);
                    m_cb.movRR(kR10, kR8, true);
                    m_cb.xorRR(kR10, kR9, true);
                    m_cb.movMR64(kRbp, negSlot, kR10);
                    const uint32_t aPos = m_cb.newLabel();
                    m_cb.testRR(kR8, kR8, true);
                    m_cb.jccLabel(kCcNs, aPos);
                    m_cb.movRM64(kRax, kRbp, aSlot);
                    m_cb.notR(kRax, true);
                    m_cb.notR(kR8, true);
                    m_cb.addRI32(kRax, 1);
                    m_cb.adcRI8(kR8, 0, true);
                    m_cb.movMR64(kRbp, aSlot, kRax);
                    m_cb.movMR64(kRbp, aSlot + 8, kR8);
                    m_cb.bindLabel(aPos);
                    const uint32_t bPos = m_cb.newLabel();
                    m_cb.testRR(kR9, kR9, true);
                    m_cb.jccLabel(kCcNs, bPos);
                    m_cb.movRM64(kRax, kRbp, bSlot);
                    m_cb.notR(kRax, true);
                    m_cb.notR(kR9, true);
                    m_cb.addRI32(kRax, 1);
                    m_cb.adcRI8(kR9, 0, true);
                    m_cb.movMR64(kRbp, bSlot, kRax);
                    m_cb.movMR64(kRbp, bSlot + 8, kR9);
                    m_cb.bindLabel(bPos);
                }
                // Trap if both high halves are nonzero, a cross product exceeds 64 bits, or the high sum carries.
                m_cb.movRM64(kR8, kRbp, aSlot + 8);
                m_cb.movRM64(kR9, kRbp, bSlot + 8);
                const uint32_t noBothHi = m_cb.newLabel();
                m_cb.testRR(kR8, kR8, true);
                m_cb.jccLabel(kCcE, noBothHi);
                m_cb.testRR(kR9, kR9, true);
                m_cb.jccLabel(kCcNe, ovfLbl);
                m_cb.bindLabel(noBothHi);
                m_cb.movRM64(kRax, kRbp, aSlot);
                m_cb.movRM64(kRcx, kRbp, bSlot);
                m_cb.mulR(kRcx, true);
                m_cb.movRR(kR10, kRax, true);
                m_cb.movRR(kR11, kRdx, true);
                m_cb.movRM64(kRax, kRbp, aSlot);
                m_cb.mulR(kR9, true);
                m_cb.testRR(kRdx, kRdx, true);
                m_cb.jccLabel(kCcNe, ovfLbl);
                m_cb.addRR(kR11, kRax, true);
                m_cb.jccLabel(kCcB, ovfLbl);
                m_cb.movRM64(kRax, kRbp, bSlot);
                m_cb.mulR(kR8, true);
                m_cb.testRR(kRdx, kRdx, true);
                m_cb.jccLabel(kCcNe, ovfLbl);
                m_cb.addRR(kR11, kRax, true);
                m_cb.jccLabel(kCcB, ovfLbl);
                if (sgn) {
                    // Verify the magnitude fits signed 128-bit range and apply the sign.
                    const uint32_t negRes = m_cb.newLabel();
                    m_cb.movRM64(kRcx, kRbp, negSlot);
                    m_cb.testRR(kRcx, kRcx, true);
                    m_cb.jccLabel(kCcS, negRes);
                    m_cb.testRR(kR11, kR11, true);
                    m_cb.jccLabel(kCcS, ovfLbl);
                    m_cb.jmpLabel(okLbl);
                    m_cb.bindLabel(negRes);
                    const uint32_t negApply = m_cb.newLabel();
                    m_cb.testRR(kR11, kR11, true);
                    m_cb.jccLabel(kCcNs, negApply);
                    m_cb.testRR(kR10, kR10, true);
                    m_cb.jccLabel(kCcNe, ovfLbl);
                    m_cb.movRI64(kRcx, 0x8000000000000000ULL);
                    m_cb.cmpRR(kR11, kRcx, true);
                    m_cb.jccLabel(kCcNe, ovfLbl);
                    m_cb.bindLabel(negApply);
                    m_cb.notR(kR10, true);
                    m_cb.notR(kR11, true);
                    m_cb.addRI32(kR10, 1);
                    m_cb.adcRI8(kR11, 0, true);
                }
                m_cb.jmpLabel(okLbl);
                m_cb.bindLabel(ovfLbl);
                m_cb.ud2();
                m_cb.bindLabel(okLbl);
                m_cb.movMR64(kRbp, outSlot, kR10);
                m_cb.movMR64(kRbp, outSlot + 8, kR11);
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            if (op == TokenKind::Amp || op == TokenKind::Pipe || op == TokenKind::Caret) {
                m_cb.movRM64(kRax, kRbp, aSlot);
                m_cb.movRM64(kRdx, kRbp, aSlot + 8);
                m_cb.movRM64(kRcx, kRbp, bSlot);
                m_cb.movRM64(kR8, kRbp, bSlot + 8);
                if (op == TokenKind::Amp) {
                    m_cb.andRR(kRax, kRcx, true);
                    m_cb.andRR(kRdx, kR8, true);
                } else if (op == TokenKind::Pipe) {
                    m_cb.orRR(kRax, kRcx, true);
                    m_cb.orRR(kRdx, kR8, true);
                } else {
                    m_cb.xorRR(kRax, kRcx, true);
                    m_cb.xorRR(kRdx, kR8, true);
                }
                m_cb.movMR64(kRbp, outSlot, kRax);
                m_cb.movMR64(kRbp, outSlot + 8, kRdx);
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            if (op == TokenKind::Shl || op == TokenKind::Shr) {
                m_cb.movRM64(kRax, kRbp, aSlot);
                m_cb.movRM64(kRdx, kRbp, aSlot + 8);
                m_cb.movRM64(kRcx, kRbp, bSlot);
                m_cb.andRI8(kRcx, 127U, false);
                const uint32_t ge64 = m_cb.newLabel();
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.cmpRI8(kRcx, 64, false);
                m_cb.jccLabel(kCcAe, ge64);
                if (op == TokenKind::Shl) {
                    m_cb.shldCl(kRdx, kRax, true);
                    m_cb.shlCl(kRax, true);
                } else {
                    m_cb.shrdCl(kRax, kRdx, true);
                    if (sgn) {
                        m_cb.sarCl(kRdx, true);
                    } else {
                        m_cb.shrCl(kRdx, true);
                    }
                }
                m_cb.jmpLabel(doneLbl);
                m_cb.bindLabel(ge64);
                m_cb.subRI32(kRcx, 64);
                if (op == TokenKind::Shl) {
                    m_cb.movRR(kRdx, kRax, true);
                    m_cb.shlCl(kRdx, true);
                    m_cb.xorRR(kRax, kRax, false);
                } else {
                    m_cb.movRR(kRax, kRdx, true);
                    if (sgn) {
                        m_cb.sarCl(kRax, true);
                        m_cb.sarRI8(kRdx, 63U, true);
                    } else {
                        m_cb.shrCl(kRax, true);
                        m_cb.xorRR(kRdx, kRdx, false);
                    }
                }
                m_cb.bindLabel(doneLbl);
                m_cb.movMR64(kRbp, outSlot, kRax);
                m_cb.movMR64(kRbp, outSlot + 8, kRdx);
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            fail(m_ast.spans[id], "unsupported 128-bit binary operator in x86-64 lowering");
            return false;
        }
        if (m_sema.types.isMatrix(lt) || m_sema.types.isMatrix(rt)) {
            return emitMatrixBinary(id, op, lt, rt, resTy, lhs, rhs);
        }
        if (op == TokenKind::Star && isSimdVec(lt) && !isSimdVec(rt) && isFloat(rt)) {
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.pushXmm(0U);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.movapsRR(1U, 0U);
            m_cb.popXmm(0U);
            if (m_sema.types.kindOf(rt) == TypeKind::F32) {
                m_cb.pshufd(1U, 1U, 0U);
                m_cb.ssePsBin(0x59U, 0U, 1U);
            } else {
                m_cb.pshufd(1U, 1U, 0x44U);
                m_cb.ssePdBin(0x59U, 0U, 1U);
            }
            return true;
        }
        if (op == TokenKind::Star && !isSimdVec(lt) && isSimdVec(rt) && isFloat(lt)) {
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.pushXmm(0U);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.movapsRR(1U, 0U);
            m_cb.popXmm(0U);
            if (m_sema.types.kindOf(lt) == TypeKind::F32) {
                m_cb.pshufd(0U, 0U, 0U);
                m_cb.ssePsBin(0x59U, 0U, 1U);
            } else {
                m_cb.pshufd(0U, 0U, 0x44U);
                m_cb.ssePdBin(0x59U, 0U, 1U);
            }
            return true;
        }
        if (m_sema.types.isBoolVec(lt) && m_sema.types.isBoolVec(rt)) {
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.movdGpXmm(kRax, 0U);
            m_cb.pushAligned(kRax);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.movdGpXmm(kR11, 0U);
            m_cb.popAligned(kR10);
            const uint32_t lanes = m_sema.types.simdVecInfo(lt).lanes;
            const uint32_t mask = (lanes == 2U) ? 0x00000101U : ((lanes == 3U) ? 0x00010101U : 0x01010101U);
            m_cb.movRI32(kRax, mask);
            m_cb.andRR(kR10, kRax, false);
            m_cb.andRR(kR11, kRax, false);
            if (op == TokenKind::Amp || op == TokenKind::KwAnd) {
                m_cb.andRR(kR10, kR11, false);
                m_cb.movdXmmGp(0U, kR10);
                return true;
            }
            if (op == TokenKind::Pipe || op == TokenKind::KwOr) {
                m_cb.orRR(kR10, kR11, false);
                m_cb.movdXmmGp(0U, kR10);
                return true;
            }
            if (op == TokenKind::Caret || (op == TokenKind::BangEq && m_sema.types.isBoolVec(resTy))) {
                m_cb.xorRR(kR10, kR11, false);
                m_cb.movdXmmGp(0U, kR10);
                return true;
            }
            if (op == TokenKind::EqEq && m_sema.types.isBoolVec(resTy)) {
                m_cb.xorRR(kR10, kR11, false);
                m_cb.xorRR(kR10, kRax, false);
                m_cb.movdXmmGp(0U, kR10);
                return true;
            }
            if (op == TokenKind::EqEq || op == TokenKind::BangEq) {
                m_cb.cmpRR(kR10, kR11, false);
                m_cb.setcc(op == TokenKind::EqEq ? kCcE : kCcNe, kRax);
                m_cb.movzxR64R8(kRax, kRax);
                return true;
            }
            fail(m_ast.spans[id], "unsupported boolean vector binary operator in x86-64 lowering");
            return false;
        }

        if (op == TokenKind::KwAnd || op == TokenKind::KwOr) {
            if (!emitExpr(lhs, true)) {
                return false;
            }
            const uint32_t skipLbl = m_cb.newLabel();
            m_cb.testRR(kRax, kRax, false);
            m_cb.jccLabel(op == TokenKind::KwAnd ? kCcE : kCcNe, skipLbl);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.bindLabel(skipLbl);
            return true;
        }

        if (isSimdVec(lt) && isSimdVec(rt)) {
            if (!emitSimdBinary(id, op, lt, lhs, rhs)) {
                return false;
            }
            if (m_sema.types.isBoolVec(resTy)) {
                const auto& sv = m_sema.types.simdVecInfo(lt);
                const uint32_t elemSz = typeSize(sv.elem);
                const int32_t tmpSlot = allocSlot(16U, 16U);
                m_cb.movupsStore(kRbp, tmpSlot, 0U);
                m_cb.xorRR(kR10, kR10, false);
                for (uint32_t l = 0U; l < sv.lanes; ++l) {
                    m_cb.movzxRM8(kR11, kRbp, tmpSlot + static_cast<int32_t>(l * elemSz));
                    m_cb.andRI8(kR11, 1U, false);
                    if (l > 0U) {
                        m_cb.shlRI8(kR11, static_cast<uint8_t>(l * 8U), false);
                    }
                    m_cb.orRR(kR10, kR11, false);
                }
                m_cb.movdXmmGp(0U, kR10);
            }
            return true;
        }

        if (isFloat(lt)) {
            const bool is64 = (m_sema.types.kindOf(lt) == TypeKind::F64);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            if (is64) {
                m_cb.movqGpXmm(kRax, 0U);
            } else {
                m_cb.movdGpXmm(kRax, 0U);
            }
            m_cb.pushAligned(kRax);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.popAligned(kR10);
            // xmm0 = rhs, move rhs -> xmm1, lhs -> xmm0
            if (is64) {
                m_cb.movqGpXmm(kR11, 0U);
                m_cb.movqXmmGp(1U, kR11);
                m_cb.movqXmmGp(0U, kR10);
            } else {
                m_cb.movdGpXmm(kR11, 0U);
                m_cb.movdXmmGp(1U, kR11);
                m_cb.movdXmmGp(0U, kR10);
            }
            switch (op) {
            case TokenKind::Plus:
                m_cb.sseBin(0x58U, 0U, 1U, is64);
                return true;
            case TokenKind::Minus:
                m_cb.sseBin(0x5CU, 0U, 1U, is64);
                return true;
            case TokenKind::Star:
                m_cb.sseBin(0x59U, 0U, 1U, is64);
                return true;
            case TokenKind::Slash:
                m_cb.sseBin(0x5EU, 0U, 1U, is64);
                return true;
            case TokenKind::EqEq:
                m_cb.ucomis(0U, 1U, is64);
                m_cb.setcc(kCcE, kRax);
                m_cb.setcc(kCcNp, kRdx);
                m_cb.andRR(kRax, kRdx, false);
                m_cb.movzxR64R8(kRax, kRax);
                return true;
            case TokenKind::BangEq:
                m_cb.ucomis(0U, 1U, is64);
                m_cb.setcc(kCcNe, kRax);
                m_cb.setcc(kCcP, kRdx);
                m_cb.orRR(kRax, kRdx, false);
                m_cb.movzxR64R8(kRax, kRax);
                return true;
            case TokenKind::Lt:
                m_cb.ucomis(1U, 0U, is64); // swapped so NaN yields false
                m_cb.setcc(kCcA, kRax);
                m_cb.movzxR64R8(kRax, kRax);
                return true;
            case TokenKind::LtEq:
                m_cb.ucomis(1U, 0U, is64); // swapped so NaN yields false
                m_cb.setcc(kCcAe, kRax);
                m_cb.movzxR64R8(kRax, kRax);
                return true;
            case TokenKind::Gt:
                m_cb.ucomis(0U, 1U, is64);
                m_cb.setcc(kCcA, kRax);
                m_cb.movzxR64R8(kRax, kRax);
                return true;
            case TokenKind::GtEq:
                m_cb.ucomis(0U, 1U, is64);
                m_cb.setcc(kCcAe, kRax);
                m_cb.movzxR64R8(kRax, kRax);
                return true;
            default:
                fail(m_ast.spans[id], "unsupported float operator in x86-64 lowering");
                return false;
            }
        }

        const bool is64 = isInt64(lt);
        const bool sgn = isSigned(lt);
        const TypeKind ltk = m_sema.types.kindOf(lt);
        if (op == TokenKind::Star && !sgn
            && (ltk == TypeKind::U8 || ltk == TypeKind::U16 || ltk == TypeKind::U32 || ltk == TypeKind::U64
                || ltk == TypeKind::USize)) {
            const auto isLitTwo = [&](NodeId n) {
                return n != kInvalidNode && m_ast.kinds[n] == NodeKind::LiteralExpr
                    && static_cast<TokenKind>(m_ast.c[n]) == TokenKind::IntLit
                    && parseU64Literal(m_strings.view(m_ast.names[n])) == 2ULL;
            };
            const bool rhsTwo = isLitTwo(rhs);
            const bool lhsTwo = !rhsTwo && isLitTwo(lhs);
            if (rhsTwo || lhsTwo) {
                if (!emitExpr(rhsTwo ? lhs : rhs, true)) {
                    return false;
                }
                m_cb.addRR(kRax, kRax, is64);
                const uint32_t okLbl = m_cb.newLabel();
                m_cb.jccLabel(kCcAe, okLbl);
                m_cb.ud2();
                m_cb.bindLabel(okLbl);
                emitNarrowRangeCheck(ltk);
                return true;
            }
        }
        if (!emitExpr(lhs, true)) {
            return false;
        }
        m_cb.pushAligned(kRax);
        if (!emitExpr(rhs, true)) {
            return false;
        }
        m_cb.movRR(kRcx, kRax, true); // rcx = rhs
        m_cb.popAligned(kRax); // rax = lhs

        bool isCmp = false;
        switch (op) {
        case TokenKind::Plus: {
            m_cb.addRR(kRax, kRcx, is64);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.jccLabel(sgn ? kCcNo : kCcAe, okLbl); // JNO for signed, JNC (JAE) for unsigned
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            emitNarrowRangeCheck(ltk);
            break;
        }
        case TokenKind::PlusPercent:
            m_cb.addRR(kRax, kRcx, is64);
            break;
        case TokenKind::Minus: {
            m_cb.subRR(kRax, kRcx, is64);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.jccLabel(sgn ? kCcNo : kCcAe, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            emitNarrowRangeCheck(ltk);
            break;
        }
        case TokenKind::MinusPercent:
            m_cb.subRR(kRax, kRcx, is64);
            break;
        case TokenKind::Star: {
            const uint32_t okLbl = m_cb.newLabel();
            if (sgn) {
                m_cb.imulRR(kRax, kRcx, is64);
                m_cb.jccLabel(kCcNo, okLbl);
            } else {
                m_cb.mulR(kRcx, is64);
                m_cb.jccLabel(kCcNo, okLbl);
            }
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            emitNarrowRangeCheck(ltk);
            break;
        }
        case TokenKind::StarPercent:
            m_cb.imulRR(kRax, kRcx, is64);
            break;
        case TokenKind::Slash:
        case TokenKind::Percent: {
            const uint32_t nzLbl = m_cb.newLabel();
            m_cb.testRR(kRcx, kRcx, is64);
            m_cb.jccLabel(kCcNe, nzLbl);
            m_cb.ud2();
            m_cb.bindLabel(nzLbl);
            if (sgn) {
                const uint32_t divOkLbl = m_cb.newLabel();
                m_cb.movRI64(kR11, static_cast<uint64_t>(-1LL));
                m_cb.cmpRR(kRcx, kR11, is64);
                m_cb.jccLabel(kCcNe, divOkLbl);
                m_cb.movRI64(kR11, is64 ? 0x8000000000000000ULL : 0x80000000ULL);
                m_cb.cmpRR(kRax, kR11, is64);
                m_cb.jccLabel(kCcNe, divOkLbl);
                m_cb.ud2();
                m_cb.bindLabel(divOkLbl);
                m_cb.cqo(is64);
                m_cb.idivR(kRcx, is64);
            } else {
                m_cb.xorRR(kRdx, kRdx, false);
                m_cb.divR(kRcx, is64);
            }
            if (op == TokenKind::Percent) {
                m_cb.movRR(kRax, kRdx, is64);
            } else if (sgn) {
                emitNarrowRangeCheck(ltk);
            }
            break;
        }
        case TokenKind::Amp:
            m_cb.andRR(kRax, kRcx, is64);
            break;
        case TokenKind::Pipe:
            m_cb.orRR(kRax, kRcx, is64);
            break;
        case TokenKind::Caret:
            m_cb.xorRR(kRax, kRcx, is64);
            break;
        case TokenKind::Shl:
            m_cb.shlCl(kRax, is64);
            break;
        case TokenKind::Shr:
            if (sgn) {
                m_cb.sarCl(kRax, is64);
            } else {
                m_cb.shrCl(kRax, is64);
            }
            break;
        case TokenKind::EqEq:
            m_cb.cmpRR(kRax, kRcx, is64);
            m_cb.setcc(kCcE, kRax);
            m_cb.movzxR64R8(kRax, kRax);
            isCmp = true;
            break;
        case TokenKind::BangEq:
            m_cb.cmpRR(kRax, kRcx, is64);
            m_cb.setcc(kCcNe, kRax);
            m_cb.movzxR64R8(kRax, kRax);
            isCmp = true;
            break;
        case TokenKind::Lt:
            m_cb.cmpRR(kRax, kRcx, is64);
            m_cb.setcc(sgn ? kCcL : kCcB, kRax);
            m_cb.movzxR64R8(kRax, kRax);
            isCmp = true;
            break;
        case TokenKind::LtEq:
            m_cb.cmpRR(kRax, kRcx, is64);
            m_cb.setcc(sgn ? kCcLe : kCcBe, kRax);
            m_cb.movzxR64R8(kRax, kRax);
            isCmp = true;
            break;
        case TokenKind::Gt:
            m_cb.cmpRR(kRax, kRcx, is64);
            m_cb.setcc(sgn ? kCcG : kCcA, kRax);
            m_cb.movzxR64R8(kRax, kRax);
            isCmp = true;
            break;
        case TokenKind::GtEq:
            m_cb.cmpRR(kRax, kRcx, is64);
            m_cb.setcc(sgn ? kCcGe : kCcAe, kRax);
            m_cb.movzxR64R8(kRax, kRax);
            isCmp = true;
            break;
        default:
            fail(m_ast.spans[id], "unsupported binary operator in x86-64 lowering");
            return false;
        }
        if (!isCmp) {
            emitNarrowScalar(ty);
        }
        return true;
    }

    bool emitIf(NodeId id, bool wantValue)
    {
        if (!emitExpr(m_ast.a[id], true)) {
            return false;
        }
        const uint32_t elseLbl = m_cb.newLabel();
        const uint32_t endLbl = m_cb.newLabel();
        m_cb.testRR(kRax, kRax, false);
        m_cb.jccLabel(kCcE, elseLbl);
        if (!emitExpr(m_ast.b[id], wantValue)) {
            return false;
        }
        if (m_ast.c[id] != kInvalidNode) {
            m_cb.jmpLabel(endLbl);
            m_cb.bindLabel(elseLbl);
            if (!emitExpr(m_ast.c[id], wantValue)) {
                return false;
            }
            m_cb.bindLabel(endLbl);
        } else {
            m_cb.bindLabel(elseLbl);
        }
        return true;
    }

    bool emitSimdBinary(NodeId id, TokenKind op, TypeId vecTy, NodeId lhs, NodeId rhs)
    {
        const auto& sv = m_sema.types.simdVecInfo(vecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));

        if (!emitExpr(lhs, true)) {
            return false;
        }
        m_cb.pushXmm(0U);
        if (!emitExpr(rhs, true)) {
            return false;
        }
        m_cb.movapsRR(1U, 0U); // xmm1 = rhs
        m_cb.popXmm(0U); // xmm0 = lhs

        if (op == TokenKind::Amp) {
            m_cb.sseIntBin(0xDBU, 0U, 1U); // pand
            return true;
        }
        if (op == TokenKind::Pipe) {
            m_cb.sseIntBin(0xEBU, 0U, 1U); // por
            return true;
        }
        if (op == TokenKind::Caret) {
            m_cb.sseIntBin(0xEFU, 0U, 1U); // pxor
            return true;
        }

        if (ek == TypeKind::F32) {
            switch (op) {
            case TokenKind::Plus:
                m_cb.ssePsBin(0x58U, 0U, 1U);
                return true;
            case TokenKind::Minus:
                m_cb.ssePsBin(0x5CU, 0U, 1U);
                return true;
            case TokenKind::Star:
                m_cb.ssePsBin(0x59U, 0U, 1U);
                return true;
            case TokenKind::Slash:
                m_cb.ssePsBin(0x5EU, 0U, 1U);
                return true;
            case TokenKind::EqEq:
                m_cb.cmpps(0U, 1U, 0U);
                return true;
            case TokenKind::Lt:
                m_cb.cmpps(0U, 1U, 1U);
                return true;
            case TokenKind::LtEq:
                m_cb.cmpps(0U, 1U, 2U);
                return true;
            case TokenKind::BangEq:
                m_cb.cmpps(0U, 1U, 4U);
                return true;
            case TokenKind::Gt:
                m_cb.cmpps(1U, 0U, 1U);
                m_cb.movapsRR(0U, 1U);
                return true;
            case TokenKind::GtEq:
                m_cb.cmpps(1U, 0U, 2U);
                m_cb.movapsRR(0U, 1U);
                return true;
            default:
                break;
            }
        } else if (ek == TypeKind::F64) {
            switch (op) {
            case TokenKind::Plus:
                m_cb.ssePdBin(0x58U, 0U, 1U);
                return true;
            case TokenKind::Minus:
                m_cb.ssePdBin(0x5CU, 0U, 1U);
                return true;
            case TokenKind::Star:
                m_cb.ssePdBin(0x59U, 0U, 1U);
                return true;
            case TokenKind::Slash:
                m_cb.ssePdBin(0x5EU, 0U, 1U);
                return true;
            case TokenKind::EqEq:
                m_cb.cmppd(0U, 1U, 0U);
                return true;
            case TokenKind::Lt:
                m_cb.cmppd(0U, 1U, 1U);
                return true;
            case TokenKind::LtEq:
                m_cb.cmppd(0U, 1U, 2U);
                return true;
            case TokenKind::BangEq:
                m_cb.cmppd(0U, 1U, 4U);
                return true;
            case TokenKind::Gt:
                m_cb.cmppd(1U, 0U, 1U);
                m_cb.movapsRR(0U, 1U);
                return true;
            case TokenKind::GtEq:
                m_cb.cmppd(1U, 0U, 2U);
                m_cb.movapsRR(0U, 1U);
                return true;
            default:
                break;
            }
        } else if (ek == TypeKind::I32 || ek == TypeKind::U32) {
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                m_cb.sseIntBin(0xFEU, 0U, 1U); // paddd
                return true;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                m_cb.sseIntBin(0xFAU, 0U, 1U); // psubd
                return true;
            case TokenKind::Star:
            case TokenKind::StarPercent:
                m_cb.sse38Bin(0x40U, 0U, 1U); // pmulld
                return true;
            case TokenKind::EqEq:
                m_cb.sseIntBin(0x76U, 0U, 1U); // pcmpeqd
                return true;
            case TokenKind::BangEq:
                m_cb.sseIntBin(0x76U, 0U, 1U);
                m_cb.sseIntBin(0x76U, 2U, 2U);
                m_cb.sseIntBin(0xEFU, 0U, 2U);
                return true;
            case TokenKind::Gt:
            case TokenKind::Lt:
            case TokenKind::GtEq:
            case TokenKind::LtEq: {
                if (ek == TypeKind::U32) {
                    // Bias by 0x80000000 for unsigned compare using signed pcmpgtd.
                    m_cb.movRI32(kR10, 0x80000000U);
                    m_cb.movdXmmGp(2U, kR10);
                    m_cb.pshufd(2U, 2U, 0U);
                    m_cb.sseIntBin(0xEFU, 0U, 2U);
                    m_cb.sseIntBin(0xEFU, 1U, 2U);
                }
                if (op == TokenKind::Gt) {
                    m_cb.sseIntBin(0x66U, 0U, 1U);
                } else if (op == TokenKind::Lt) {
                    m_cb.sseIntBin(0x66U, 1U, 0U);
                    m_cb.movapsRR(0U, 1U);
                } else if (op == TokenKind::GtEq) {
                    m_cb.sseIntBin(0x66U, 1U, 0U);
                    m_cb.sseIntBin(0x76U, 2U, 2U);
                    m_cb.sseIntBin(0xEFU, 1U, 2U);
                    m_cb.movapsRR(0U, 1U);
                } else {
                    m_cb.sseIntBin(0x66U, 0U, 1U);
                    m_cb.sseIntBin(0x76U, 2U, 2U);
                    m_cb.sseIntBin(0xEFU, 0U, 2U);
                }
                return true;
            }
            default:
                break;
            }
        } else if (ek == TypeKind::I64 || ek == TypeKind::U64) {
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                m_cb.sseIntBin(0xD4U, 0U, 1U); // paddq
                return true;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                m_cb.sseIntBin(0xFBU, 0U, 1U); // psubq
                return true;
            case TokenKind::EqEq:
                m_cb.sse38Bin(0x29U, 0U, 1U); // pcmpeqq
                return true;
            case TokenKind::BangEq:
                m_cb.sse38Bin(0x29U, 0U, 1U);
                m_cb.sseIntBin(0x76U, 2U, 2U);
                m_cb.sseIntBin(0xEFU, 0U, 2U);
                return true;
            default:
                break;
            }
        } else if (ek == TypeKind::I16 || ek == TypeKind::U16) {
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                m_cb.sseIntBin(0xFDU, 0U, 1U); // paddw
                return true;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                m_cb.sseIntBin(0xF9U, 0U, 1U); // psubw
                return true;
            case TokenKind::Star:
            case TokenKind::StarPercent:
                m_cb.sseIntBin(0xD5U, 0U, 1U); // pmullw
                return true;
            case TokenKind::EqEq:
                m_cb.sseIntBin(0x75U, 0U, 1U); // pcmpeqw
                return true;
            case TokenKind::BangEq:
                m_cb.sseIntBin(0x75U, 0U, 1U);
                m_cb.sseIntBin(0x76U, 2U, 2U);
                m_cb.sseIntBin(0xEFU, 0U, 2U);
                return true;
            default:
                break;
            }
        } else if (ek == TypeKind::U8 || ek == TypeKind::I8) {
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                m_cb.sseIntBin(0xFCU, 0U, 1U); // paddb
                return true;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                m_cb.sseIntBin(0xF8U, 0U, 1U); // psubb
                return true;
            case TokenKind::EqEq:
                m_cb.sseIntBin(0x74U, 0U, 1U); // pcmpeqb
                return true;
            case TokenKind::BangEq:
                m_cb.sseIntBin(0x74U, 0U, 1U);
                m_cb.sseIntBin(0x76U, 2U, 2U);
                m_cb.sseIntBin(0xEFU, 0U, 2U);
                return true;
            default:
                break;
            }
        }

        fail(m_ast.spans[id], "unsupported SSE SIMD binary operator in x86-64 lowering");
        return false;
    }

    bool emitLoop(NodeId id)
    {
        const uint32_t topLbl = m_cb.newLabel();
        const uint32_t brkLbl = m_cb.newLabel();
        m_cb.bindLabel(topLbl);
        m_loops.push_back(LoopTarget{m_ast.names[id], brkLbl, topLbl, m_cb.pushedBytes, m_cleanups.size()});
        if (!emitExpr(m_ast.a[id], false)) {
            m_loops.pop_back();
            return false;
        }
        m_loops.pop_back();
        m_cb.jmpLabel(topLbl);
        m_cb.bindLabel(brkLbl);
        return true;
    }

    void emitTableGrow(int32_t tblPtrSlot, TypeId tblTy, uint8_t newCapReg)
    {
        const auto& ti = m_sema.types.tableInfo(tblTy);
        m_needRtAlloc = true;
        const int32_t oldCapSlot = allocSlot(8U, 16U);
        const int32_t newCapSlot = allocSlot(8U, 16U);
        m_cb.movMR64(kRbp, newCapSlot, newCapReg);
        m_cb.movRM64(kR10, kRbp, tblPtrSlot);
        m_cb.movRM64(kR11, kR10, 8);
        m_cb.movMR64(kRbp, oldCapSlot, kR11);

        auto reallocField = [&](int32_t fieldOff, uint32_t elemSz, bool zeroTail) {
            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movRM64(kRax, kR10, fieldOff);
            m_cb.movRM64(kR10, kRbp, oldCapSlot);
            m_cb.movRI64(kR11, elemSz);
            m_cb.imulRR(kR10, kR11, true);
            m_cb.movRM64(kR11, kRbp, newCapSlot);
            m_cb.movRI64(rtArg3(), elemSz);
            m_cb.imulRR(kR11, rtArg3(), true);
            m_cb.movRR(rtArg0(), kRax, true);
            m_cb.movRR(rtArg1(), kR10, true);
            m_cb.movRR(rtArg2(), kR11, true);
            m_cb.movRI32(rtArg3(), 16U);
            m_cb.callLabel(m_rtReallocLabel);
            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movMR64(kR10, fieldOff, kRax);
            if (zeroTail) {
                m_cb.movRM64(kRcx, kRbp, newCapSlot);
                m_cb.movRM64(kR10, kRbp, oldCapSlot);
                m_cb.subRR(kRcx, kR10, true);
                m_cb.movRI64(kR11, elemSz);
                m_cb.imulRR(kR10, kR11, true);
                m_cb.imulRR(kRcx, kR11, true);
                m_cb.addRR(kRax, kR10, true);
                m_cb.xorRR(kRdx, kRdx, false);
                const uint32_t zt = m_cb.newLabel();
                const uint32_t zd = m_cb.newLabel();
                m_cb.bindLabel(zt);
                m_cb.testRR(kRcx, kRcx, true);
                m_cb.jccLabel(kCcE, zd);
                m_cb.movMR8(kRax, 0, kRdx);
                m_cb.addRI32(kRax, 1);
                m_cb.subRI32(kRcx, 1);
                m_cb.jmpLabel(zt);
                m_cb.bindLabel(zd);
            }
        };

        reallocField(32, 4U, true); // _gen
        reallocField(40, 1U, true); // _alive
        for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
            reallocField(static_cast<int32_t>(72U + ci * 8U), typeSize(ti.cols[ci].type), false);
        }

        m_cb.movRM64(kR10, kRbp, tblPtrSlot);
        m_cb.movRM64(kR11, kRbp, newCapSlot);
        m_cb.movMR64(kR10, 8, kR11);
    }

    bool emitSimdCall(NodeId id, TargetKind tk, uint32_t target, TypeId ty, uint32_t argStart, uint32_t argCount)
    {
        const TypeId vecTy = unwrapDistinct(static_cast<TypeId>(target));
        const TypeId resVecTy = isSimdVec(vecTy) ? vecTy : ty;
        const auto& sv = m_sema.types.simdVecInfo(resVecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
        const uint32_t elemSz = typeSize(sv.elem);

        if (tk == TargetKind::SimdSplat) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const int32_t tmpSlot = allocSlot(16U, 16U);
            m_cb.leaRM(kR10, kRbp, tmpSlot);
            memzeroConst(kR10, 16U);
            for (uint32_t lane = 0U; lane < sv.lanes; ++lane) {
                storeTyped(kRbp, tmpSlot + static_cast<int32_t>(lane * elemSz), sv.elem);
            }
            m_cb.movupsLoad(0U, kRbp, tmpSlot);
            return true;
        }

        if (tk == TargetKind::SimdNew) {
            const int32_t tmpSlot = allocSlot(16U, 16U);
            m_cb.leaRM(kR10, kRbp, tmpSlot);
            memzeroConst(kR10, 16U);
            for (uint32_t i = 0; i < argCount; ++i) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart + i]], true)) {
                    return false;
                }
                storeTyped(kRbp, tmpSlot + static_cast<int32_t>(i * elemSz), sv.elem);
            }
            m_cb.movupsLoad(0U, kRbp, tmpSlot);
            return true;
        }

        if (tk == TargetKind::SimdLoad) {
            const NodeId srcExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId offExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const TypeId srcTy = unwrapDistinct(m_sema.nodeTypes[srcExpr]);
            const bool isSlice =
                (m_sema.types.kindOf(srcTy) == TypeKind::ViewSlice || m_sema.types.kindOf(srcTy) == TypeKind::Str);
            if (isSlice) {
                if (!emitExpr(srcExpr, true)) {
                    return false;
                }
                m_cb.pushAligned(kRax);
            } else {
                if (!emitPlaceAddr(srcExpr, kR10)) {
                    return false;
                }
                m_cb.pushAligned(kR10);
            }
            if (!emitExpr(offExpr, true)) {
                return false;
            }
            m_cb.popAligned(kR10);
            if (isSlice) {
                m_cb.movRM64(kR11, kR10, 8);
                m_cb.movRI64(kRcx, sv.lanes);
                const uint32_t lenOkLbl = m_cb.newLabel();
                m_cb.cmpRR(kR11, kRcx, true);
                m_cb.jccLabel(kCcAe, lenOkLbl);
                m_cb.ud2();
                m_cb.bindLabel(lenOkLbl);
                m_cb.subRR(kR11, kRcx, true);
                m_cb.cmpRR(kRax, kR11, true);
                const uint32_t okLbl = m_cb.newLabel();
                m_cb.jccLabel(kCcBe, okLbl);
                m_cb.ud2();
                m_cb.bindLabel(okLbl);
                m_cb.movRM64(kR10, kR10, 0);
            } else if (m_sema.types.kindOf(srcTy) == TypeKind::Array) {
                const auto& ai = m_sema.types.arrayInfo(srcTy);
                if (sv.lanes > ai.length) {
                    m_cb.ud2();
                } else {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.movRI64(kR11, ai.length - sv.lanes);
                    m_cb.cmpRR(kRax, kR11, true);
                    m_cb.jccLabel(kCcBe, okLbl);
                    m_cb.ud2();
                    m_cb.bindLabel(okLbl);
                }
            }
            m_cb.movRI64(kR11, elemSz);
            m_cb.imulRR(kRax, kR11, true);
            m_cb.addRR(kR10, kRax, true);
            loadTyped(kR10, 0, resVecTy);
            return true;
        }

        if (tk == TargetKind::SimdStore) {
            const NodeId dstExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId offExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const NodeId valExpr = m_ast.a[m_ast.listPool[argStart + 2U]];
            const TypeId dstTy = unwrapDistinct(m_sema.nodeTypes[dstExpr]);
            const bool isSlice = (m_sema.types.kindOf(dstTy) == TypeKind::ViewSlice);
            if (isSlice) {
                if (!emitExpr(dstExpr, true)) {
                    return false;
                }
                m_cb.pushAligned(kRax);
            } else {
                if (!emitPlaceAddr(dstExpr, kR10)) {
                    return false;
                }
                m_cb.pushAligned(kR10);
            }
            if (!emitExpr(offExpr, true)) {
                return false;
            }
            m_cb.pushAligned(kRax);
            if (!emitExpr(valExpr, true)) {
                return false;
            }
            m_cb.popAligned(kRax); // off
            m_cb.popAligned(kR10); // base
            if (isSlice) {
                m_cb.movRM64(kR11, kR10, 8);
                m_cb.movRI64(kRcx, sv.lanes);
                const uint32_t lenOkLbl = m_cb.newLabel();
                m_cb.cmpRR(kR11, kRcx, true);
                m_cb.jccLabel(kCcAe, lenOkLbl);
                m_cb.ud2();
                m_cb.bindLabel(lenOkLbl);
                m_cb.subRR(kR11, kRcx, true);
                m_cb.cmpRR(kRax, kR11, true);
                const uint32_t okLbl = m_cb.newLabel();
                m_cb.jccLabel(kCcBe, okLbl);
                m_cb.ud2();
                m_cb.bindLabel(okLbl);
                m_cb.movRM64(kR10, kR10, 0);
            } else if (m_sema.types.kindOf(dstTy) == TypeKind::Array) {
                const auto& ai = m_sema.types.arrayInfo(dstTy);
                if (sv.lanes > ai.length) {
                    m_cb.ud2();
                } else {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.movRI64(kR11, ai.length - sv.lanes);
                    m_cb.cmpRR(kRax, kR11, true);
                    m_cb.jccLabel(kCcBe, okLbl);
                    m_cb.ud2();
                    m_cb.bindLabel(okLbl);
                }
            }
            m_cb.movRI64(kR11, elemSz);
            m_cb.imulRR(kRax, kR11, true);
            m_cb.addRR(kR10, kRax, true);
            storeTyped(kR10, 0, resVecTy);
            return true;
        }

        if (tk == TargetKind::SimdFma) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.pushXmm(0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.pushXmm(0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            m_cb.movapsRR(2U, 0U); // c
            m_cb.popXmm(1U); // b
            m_cb.popXmm(0U); // a
            if (ek == TypeKind::F32) {
                m_cb.ssePsBin(0x59U, 0U, 1U); // mulps
                m_cb.ssePsBin(0x58U, 0U, 2U); // addps
                return true;
            }
            if (ek == TypeKind::F64) {
                m_cb.ssePdBin(0x59U, 0U, 1U); // mulpd
                m_cb.ssePdBin(0x58U, 0U, 2U); // addpd
                return true;
            }
            fail(m_ast.spans[id], "unsupported SSE fma element type");
            return false;
        }

        if (tk == TargetKind::SimdMin || tk == TargetKind::SimdMax) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.pushXmm(0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.movapsRR(1U, 0U); // b
            m_cb.popXmm(0U); // a
            const bool isMin = (tk == TargetKind::SimdMin);
            if (ek == TypeKind::F32) {
                m_cb.ssePsBin(isMin ? 0x5DU : 0x5FU, 0U, 1U);
                return true;
            }
            if (ek == TypeKind::F64) {
                m_cb.ssePdBin(isMin ? 0x5DU : 0x5FU, 0U, 1U);
                return true;
            }
            if (ek == TypeKind::I32) {
                m_cb.sse38Bin(isMin ? 0x39U : 0x3DU, 0U, 1U);
                return true;
            }
            if (ek == TypeKind::U32) {
                m_cb.sse38Bin(isMin ? 0x3BU : 0x3FU, 0U, 1U);
                return true;
            }
            if (ek == TypeKind::I16) {
                m_cb.sseIntBin(isMin ? 0xEAU : 0xEEU, 0U, 1U);
                return true;
            }
            if (ek == TypeKind::U16) {
                m_cb.sse38Bin(isMin ? 0x3AU : 0x3EU, 0U, 1U);
                return true;
            }
            if (ek == TypeKind::I8) {
                m_cb.sse38Bin(isMin ? 0x38U : 0x3CU, 0U, 1U);
                return true;
            }
            if (ek == TypeKind::U8) {
                m_cb.sseIntBin(isMin ? 0xDAU : 0xDEU, 0U, 1U);
                return true;
            }
            // I64/U64 lane-wise fallback.
            const int32_t aSlot = allocSlot(16U, 16U);
            const int32_t bSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, aSlot, 0U);
            m_cb.movupsStore(kRbp, bSlot, 1U);
            const bool sgn = (ek == TypeKind::I64);
            for (uint32_t lane = 0U; lane < sv.lanes; ++lane) {
                const int32_t off = static_cast<int32_t>(lane * 8U);
                m_cb.movRM64(kRax, kRbp, aSlot + off);
                m_cb.movRM64(kR10, kRbp, bSlot + off);
                m_cb.cmpRR(kR10, kRax, true);
                m_cb.cmovcc(isMin ? (sgn ? kCcL : kCcB) : (sgn ? kCcG : kCcA), kRax, kR10, true);
                m_cb.movMR64(kRbp, aSlot + off, kRax);
            }
            m_cb.movupsLoad(0U, kRbp, aSlot);
            return true;
        }

        if (tk == TargetKind::SimdAbs || tk == TargetKind::SimdSqrt || tk == TargetKind::SimdFloor
            || tk == TargetKind::SimdCeil || tk == TargetKind::SimdRound || tk == TargetKind::SimdTrunc) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            if (tk == TargetKind::SimdAbs) {
                if (ek == TypeKind::F32) {
                    m_cb.movRI32(kR10, 0x7FFFFFFFU);
                    m_cb.movdXmmGp(1U, kR10);
                    m_cb.pshufd(1U, 1U, 0U);
                    m_cb.ssePsBin(0x54U, 0U, 1U); // andps
                } else if (ek == TypeKind::F64) {
                    const int32_t mSlot = allocSlot(16U, 16U);
                    m_cb.movRI64(kR10, 0x7FFFFFFFFFFFFFFFULL);
                    m_cb.movMR64(kRbp, mSlot, kR10);
                    m_cb.movMR64(kRbp, mSlot + 8, kR10);
                    m_cb.movupsLoad(1U, kRbp, mSlot);
                    m_cb.ssePsBin(0x54U, 0U, 1U);
                } else if (ek == TypeKind::I32) {
                    m_cb.sse38Bin(0x1EU, 0U, 0U); // pabsd
                } else if (ek == TypeKind::I16) {
                    m_cb.sse38Bin(0x1DU, 0U, 0U); // pabsw
                } else if (ek == TypeKind::I8) {
                    m_cb.sse38Bin(0x1CU, 0U, 0U); // pabsb
                } else if (ek == TypeKind::I64) {
                    const int32_t s = allocSlot(16U, 16U);
                    m_cb.movupsStore(kRbp, s, 0U);
                    for (uint32_t lane = 0U; lane < sv.lanes; ++lane) {
                        m_cb.movRM64(kRax, kRbp, s + static_cast<int32_t>(lane * 8U));
                        m_cb.movRR(kR10, kRax, true);
                        m_cb.negR(kR10, true);
                        m_cb.testRR(kRax, kRax, true);
                        m_cb.cmovcc(kCcS, kRax, kR10, true);
                        m_cb.movMR64(kRbp, s + static_cast<int32_t>(lane * 8U), kRax);
                    }
                    m_cb.movupsLoad(0U, kRbp, s);
                }
                return true;
            }
            if (tk == TargetKind::SimdSqrt) {
                if (ek == TypeKind::F32) {
                    m_cb.ssePsBin(0x51U, 0U, 0U);
                    return true;
                }
                if (ek == TypeKind::F64) {
                    m_cb.ssePdBin(0x51U, 0U, 0U);
                    return true;
                }
            }
            if (tk == TargetKind::SimdRound) {
                // Round half away from zero: trunc(x + copysign(prev_half, x)), matching C99 round() and ARM64 frinta.
                if (ek == TypeKind::F32) {
                    m_cb.movRI32(kR10, 0x80000000U);
                    m_cb.movdXmmGp(1U, kR10);
                    m_cb.pshufd(1U, 1U, 0U);
                    m_cb.ssePsBin(0x54U, 1U, 0U); // signbit(x)
                    m_cb.movRI32(kR10, 0x3EFFFFFFU); // 0.5 - 2^-25
                    m_cb.movdXmmGp(2U, kR10);
                    m_cb.pshufd(2U, 2U, 0U);
                    m_cb.ssePsBin(0x56U, 1U, 2U); // copysign(prev_half, x)
                    m_cb.ssePsBin(0x58U, 0U, 1U); // x + copysign(prev_half, x)
                    m_cb.sse3ABinImm(0x08U, 0U, 0U, 0x0BU); // roundps trunc
                    return true;
                }
                if (ek == TypeKind::F64) {
                    const int32_t sSlot = allocSlot(16U, 16U);
                    const int32_t hSlot = allocSlot(16U, 16U);
                    m_cb.movRI64(kR10, 0x8000000000000000ULL);
                    m_cb.movMR64(kRbp, sSlot, kR10);
                    m_cb.movMR64(kRbp, sSlot + 8, kR10);
                    m_cb.movupsLoad(1U, kRbp, sSlot);
                    m_cb.ssePsBin(0x54U, 1U, 0U); // signbit(x)
                    m_cb.movRI64(kR10, 0x3FDFFFFFFFFFFFFFULL); // 0.5 - 2^-54
                    m_cb.movMR64(kRbp, hSlot, kR10);
                    m_cb.movMR64(kRbp, hSlot + 8, kR10);
                    m_cb.movupsLoad(2U, kRbp, hSlot);
                    m_cb.ssePsBin(0x56U, 1U, 2U); // copysign(prev_half, x)
                    m_cb.ssePdBin(0x58U, 0U, 1U); // x + copysign(prev_half, x)
                    m_cb.sse3ABinImm(0x09U, 0U, 0U, 0x0BU); // roundpd trunc
                    return true;
                }
                fail(m_ast.spans[id], "unsupported SSE unary math op");
                return false;
            }
            const uint8_t roundMode = (tk == TargetKind::SimdFloor) ? 0x09U
                : (tk == TargetKind::SimdCeil)                      ? 0x0AU
                                                                    : 0x0BU;
            if (ek == TypeKind::F32) {
                m_cb.sse3ABinImm(0x08U, 0U, 0U, roundMode); // roundps
                return true;
            }
            if (ek == TypeKind::F64) {
                m_cb.sse3ABinImm(0x09U, 0U, 0U, roundMode); // roundpd
                return true;
            }
            fail(m_ast.spans[id], "unsupported SSE unary math op");
            return false;
        }

        if (tk == TargetKind::SimdSelect) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.pushXmm(0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.pushXmm(0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            m_cb.movapsRR(2U, 0U); // b
            m_cb.popXmm(1U); // a
            m_cb.popXmm(0U); // mask
            // (mask & a) | (~mask & b)
            m_cb.sseIntBin(0xDBU, 1U, 0U); // a & mask
            m_cb.sseIntBin(0x76U, 3U, 3U); // all 1s
            m_cb.sseIntBin(0xEFU, 0U, 3U); // ~mask
            m_cb.sseIntBin(0xDBU, 2U, 0U); // b & ~mask
            m_cb.sseIntBin(0xEBU, 1U, 2U); // combine
            m_cb.movapsRR(0U, 1U);
            return true;
        }

        if (tk == TargetKind::SimdDot || tk == TargetKind::SimdSum || tk == TargetKind::SimdReduceMin
            || tk == TargetKind::SimdReduceMax) {
            if (tk == TargetKind::SimdDot) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                    return false;
                }
                m_cb.pushXmm(0U);
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                    return false;
                }
                m_cb.movapsRR(1U, 0U);
                m_cb.popXmm(0U);
                if (ek == TypeKind::F32) {
                    m_cb.ssePsBin(0x59U, 0U, 1U);
                } else if (ek == TypeKind::F64) {
                    m_cb.ssePdBin(0x59U, 0U, 1U);
                } else if (ek == TypeKind::I32 || ek == TypeKind::U32) {
                    m_cb.sse38Bin(0x40U, 0U, 1U);
                } else if (ek == TypeKind::I16 || ek == TypeKind::U16) {
                    m_cb.sseIntBin(0xD5U, 0U, 1U);
                } else {
                    fail(m_ast.spans[id], "unsupported SSE dot element type");
                    return false;
                }
            } else {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                    return false;
                }
            }
            const int32_t tmpSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, tmpSlot, 0U);
            const bool isFp = isFloat(sv.elem);
            const bool isFp64 = (ek == TypeKind::F64);
            const bool sgn = isSigned(sv.elem);
            const bool is64 = isInt64(sv.elem);
            loadTyped(kRbp, tmpSlot, sv.elem);
            for (uint32_t lane = 1U; lane < sv.lanes; ++lane) {
                const int32_t off = tmpSlot + static_cast<int32_t>(lane * elemSz);
                if (isFp) {
                    if (isFp64) {
                        m_cb.movRM64(kR10, kRbp, off);
                        m_cb.movqXmmGp(1U, kR10);
                    } else {
                        m_cb.movRM32(kR10, kRbp, off);
                        m_cb.movdXmmGp(1U, kR10);
                    }
                    if (tk == TargetKind::SimdDot || tk == TargetKind::SimdSum) {
                        m_cb.sseBin(0x58U, 0U, 1U, isFp64);
                    } else if (tk == TargetKind::SimdReduceMin) {
                        m_cb.sseBin(0x5DU, 0U, 1U, isFp64);
                    } else {
                        m_cb.sseBin(0x5FU, 0U, 1U, isFp64);
                    }
                } else {
                    if (elemSz == 1U) {
                        if (sgn) {
                            m_cb.movsxRM8(kR10, kRbp, off);
                        } else {
                            m_cb.movzxRM8(kR10, kRbp, off);
                        }
                    } else if (elemSz == 2U) {
                        if (sgn) {
                            m_cb.movsxRM16(kR10, kRbp, off);
                        } else {
                            m_cb.movzxRM16(kR10, kRbp, off);
                        }
                    } else if (elemSz == 4U) {
                        if (sgn) {
                            m_cb.movsxdRM(kR10, kRbp, off);
                        } else {
                            m_cb.movRM32(kR10, kRbp, off);
                        }
                    } else {
                        m_cb.movRM64(kR10, kRbp, off);
                    }
                    if (tk == TargetKind::SimdDot || tk == TargetKind::SimdSum) {
                        m_cb.addRR(kRax, kR10, is64);
                    } else if (tk == TargetKind::SimdReduceMin) {
                        m_cb.cmpRR(kR10, kRax, is64);
                        m_cb.cmovcc(sgn ? kCcL : kCcB, kRax, kR10, is64);
                    } else {
                        m_cb.cmpRR(kR10, kRax, is64);
                        m_cb.cmovcc(sgn ? kCcG : kCcA, kRax, kR10, is64);
                    }
                }
            }
            if (!isFp) {
                emitNarrowScalar(sv.elem);
            }
            return true;
        }

        if (tk == TargetKind::SimdBitmask || tk == TargetKind::SimdAny || tk == TargetKind::SimdAll) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const int32_t tmpSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, tmpSlot, 0U);
            m_cb.xorRR(kRax, kRax, false);
            for (uint32_t lane = 0U; lane < sv.lanes; ++lane) {
                const int32_t off = tmpSlot + static_cast<int32_t>(lane * elemSz);
                if (elemSz == 1U) {
                    m_cb.movzxRM8(kR10, kRbp, off);
                } else if (elemSz == 2U) {
                    m_cb.movzxRM16(kR10, kRbp, off);
                } else if (elemSz == 4U) {
                    m_cb.movRM32(kR10, kRbp, off);
                } else {
                    m_cb.movRM64(kR10, kRbp, off);
                }
                if (tk == TargetKind::SimdBitmask) {
                    m_cb.shrRI8(kR10, static_cast<uint8_t>(elemSz * 8U - 1U), true);
                } else {
                    m_cb.testRR(kR10, kR10, true);
                    m_cb.setcc(kCcNe, kR10);
                    m_cb.movzxR64R8(kR10, kR10);
                }
                if (lane > 0U) {
                    m_cb.shlRI8(kR10, static_cast<uint8_t>(lane), true);
                }
                m_cb.orRR(kRax, kR10, true);
            }
            if (tk == TargetKind::SimdAny) {
                m_cb.testRR(kRax, kRax, true);
                m_cb.setcc(kCcNe, kRax);
                m_cb.movzxR64R8(kRax, kRax);
            } else if (tk == TargetKind::SimdAll) {
                const uint64_t allMask = (sv.lanes >= 64U) ? ~0ULL : ((1ULL << sv.lanes) - 1ULL);
                m_cb.movRI64(kR10, allMask);
                m_cb.cmpRR(kRax, kR10, true);
                m_cb.setcc(kCcE, kRax);
                m_cb.movzxR64R8(kRax, kRax);
            }
            return true;
        }

        if (tk == TargetKind::SimdExtract) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const int32_t tmpSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, tmpSlot, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.movRI64(kR10, sv.lanes);
            m_cb.cmpRR(kRax, kR10, true);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.jccLabel(kCcB, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            m_cb.movRI64(kR10, elemSz);
            m_cb.imulRR(kRax, kR10, true);
            m_cb.leaRM(kR10, kRbp, tmpSlot);
            m_cb.addRR(kR10, kRax, true);
            loadTyped(kR10, 0, sv.elem);
            return true;
        }

        if (tk == TargetKind::SimdInsert) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const int32_t tmpSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, tmpSlot, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.movRI64(kR10, sv.lanes);
            m_cb.cmpRR(kRax, kR10, true);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.jccLabel(kCcB, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            m_cb.pushAligned(kRax);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            m_cb.popAligned(kR10);
            m_cb.movRI64(kR11, elemSz);
            m_cb.imulRR(kR10, kR11, true);
            m_cb.leaRM(kR11, kRbp, tmpSlot);
            m_cb.addRR(kR11, kR10, true);
            storeTyped(kR11, 0, sv.elem);
            m_cb.movupsLoad(0U, kRbp, tmpSlot);
            return true;
        }

        if ((tk == TargetKind::SimdShl || tk == TargetKind::SimdShr || tk == TargetKind::SimdRotl
             || tk == TargetKind::SimdRotr)
            && (sv.lanes * elemSz <= 16U)) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const int32_t tmpSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, tmpSlot, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            const uint32_t bits = elemSz * 8U;
            const bool isSigned = m_sema.types.isSignedInt(sv.elem);
            const int32_t cntSlot = allocSlot(8U, 8U);
            m_cb.movRI64(kR10, bits - 1U);
            m_cb.andRR(kRax, kR10, true);
            m_cb.movMR64(kRbp, cntSlot, kRax);
            for (uint32_t lane = 0U; lane < sv.lanes; ++lane) {
                const int32_t off = tmpSlot + static_cast<int32_t>(lane * elemSz);
                if (elemSz == 1U) {
                    if (isSigned && tk == TargetKind::SimdShr) {
                        m_cb.movsxRM8(kRax, kRbp, off);
                    } else {
                        m_cb.movzxRM8(kRax, kRbp, off);
                    }
                } else if (elemSz == 2U) {
                    if (isSigned && tk == TargetKind::SimdShr) {
                        m_cb.movsxRM16(kRax, kRbp, off);
                    } else {
                        m_cb.movzxRM16(kRax, kRbp, off);
                    }
                } else if (elemSz == 4U) {
                    if (isSigned && tk == TargetKind::SimdShr) {
                        m_cb.movsxdRM(kRax, kRbp, off);
                    } else {
                        m_cb.movRM32(kRax, kRbp, off);
                    }
                } else {
                    m_cb.movRM64(kRax, kRbp, off);
                }
                m_cb.movRM64(kRcx, kRbp, cntSlot);
                if (tk == TargetKind::SimdShl) {
                    m_cb.shlCl(kRax, true);
                } else if (tk == TargetKind::SimdShr) {
                    if (isSigned) {
                        m_cb.sarCl(kRax, true);
                    } else {
                        m_cb.shrCl(kRax, true);
                    }
                } else {
                    const uint32_t doneLbl = m_cb.newLabel();
                    m_cb.testRR(kRcx, kRcx, true);
                    m_cb.jccLabel(kCcE, doneLbl);
                    m_cb.movRR(kR10, kRax, true);
                    if (tk == TargetKind::SimdRotl) {
                        m_cb.shlCl(kRax, true);
                        m_cb.movRI64(kR11, bits);
                        m_cb.subRR(kR11, kRcx, true);
                        m_cb.movRR(kRcx, kR11, true);
                        m_cb.shrCl(kR10, true);
                    } else {
                        m_cb.shrCl(kRax, true);
                        m_cb.movRI64(kR11, bits);
                        m_cb.subRR(kR11, kRcx, true);
                        m_cb.movRR(kRcx, kR11, true);
                        m_cb.shlCl(kR10, true);
                    }
                    m_cb.orRR(kRax, kR10, true);
                    m_cb.bindLabel(doneLbl);
                }
                if (elemSz == 1U) {
                    m_cb.movMR8(kRbp, off, kRax);
                } else if (elemSz == 2U) {
                    m_cb.movMR16(kRbp, off, kRax);
                } else if (elemSz == 4U) {
                    m_cb.movMR32(kRbp, off, kRax);
                } else {
                    m_cb.movMR64(kRbp, off, kRax);
                }
            }
            m_cb.movupsLoad(0U, kRbp, tmpSlot);
            return true;
        }

        if (tk == TargetKind::SimdShuffle && sv.lanes == 16U) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const int32_t tblSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, tblSlot, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            const int32_t idxSlot = allocSlot(16U, 16U);
            const int32_t outSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, idxSlot, 0U);
            for (uint32_t lane = 0U; lane < 16U; ++lane) {
                m_cb.movzxRM8(kR10, kRbp, idxSlot + static_cast<int32_t>(lane));
                m_cb.xorRR(kRax, kRax, false);
                m_cb.movRI64(kR11, 16U);
                m_cb.cmpRR(kR10, kR11, true);
                const uint32_t skipLbl = m_cb.newLabel();
                m_cb.jccLabel(kCcAe, skipLbl);
                m_cb.leaRM(kR11, kRbp, tblSlot);
                m_cb.addRR(kR11, kR10, true);
                m_cb.movzxRM8(kRax, kR11, 0);
                m_cb.bindLabel(skipLbl);
                m_cb.movMR8(kRbp, outSlot + static_cast<int32_t>(lane), kRax);
            }
            m_cb.movupsLoad(0U, kRbp, outSlot);
            return true;
        }

        fail(m_ast.spans[id], "unsupported SSE SIMD call in x86-64 lowering");
        return false;
    }

    bool emitTableCall(NodeId id, TargetKind tk, uint32_t target, TypeId ty, uint32_t argStart)
    {
        if (tk == TargetKind::TableNew) {
            m_needRtAlloc = true;
            const TypeId tblTy = unwrapDistinct(ty);
            const auto& ti = m_sema.types.tableInfo(tblTy);
            const int32_t tblSlot = allocSlot(typeSize(tblTy), 16U);
            m_cb.leaRM(kR10, kRbp, tblSlot);
            memzeroConst(kR10, typeSize(tblTy));
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const int32_t capSlot = allocSlot(8U, 16U);
            m_cb.movMR64(kRbp, capSlot, kRax);
            const uint32_t zeroCapLbl = m_cb.newLabel();
            m_cb.testRR(kRax, kRax, true);
            m_cb.jccLabel(kCcE, zeroCapLbl);

            m_cb.movMR64(kRbp, tblSlot + 8, kRax); // cap
            m_cb.movMR64(kRbp, tblSlot + 64, kRax); // _free_cap

            auto allocCol = [&](int32_t fieldOff, uint32_t elemSz, bool zeroAll) {
                m_cb.movRM64(rtArg0(), kRbp, capSlot);
                m_cb.movRI64(kR11, elemSz);
                m_cb.imulRR(rtArg0(), kR11, true);
                m_cb.movRI32(rtArg1(), 16U);
                m_cb.callLabel(m_rtAllocLabel);
                m_cb.movMR64(kRbp, tblSlot + fieldOff, kRax);
                if (zeroAll) {
                    m_cb.movRM64(kRcx, kRbp, capSlot);
                    m_cb.movRI64(kR11, elemSz);
                    m_cb.imulRR(kRcx, kR11, true);
                    m_cb.xorRR(kRdx, kRdx, false);
                    const uint32_t zt = m_cb.newLabel();
                    const uint32_t zd = m_cb.newLabel();
                    m_cb.bindLabel(zt);
                    m_cb.testRR(kRcx, kRcx, true);
                    m_cb.jccLabel(kCcE, zd);
                    m_cb.movMR8(kRax, 0, kRdx);
                    m_cb.addRI32(kRax, 1);
                    m_cb.subRI32(kRcx, 1);
                    m_cb.jmpLabel(zt);
                    m_cb.bindLabel(zd);
                }
            };
            allocCol(32, 4U, true);
            allocCol(40, 1U, true);
            allocCol(48, 4U, false);
            for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
                allocCol(static_cast<int32_t>(72U + ci * 8U), typeSize(ti.cols[ci].type), false);
            }
            m_cb.bindLabel(zeroCapLbl);
            m_cb.leaRM(kRax, kRbp, tblSlot);
            return true;
        }

        if (tk == TargetKind::TableLen || tk == TargetKind::TableCapacity || tk == TargetKind::TableIsEmpty) {
            if (!emitPlaceAddr(m_ast.a[m_ast.listPool[argStart]], kR10)) {
                return false;
            }
            if (tk == TargetKind::TableCapacity) {
                m_cb.movRM64(kRax, kR10, 8);
            } else if (tk == TargetKind::TableLen) {
                m_cb.movRM64(kRax, kR10, 24);
            } else {
                m_cb.movRM64(kRax, kR10, 24);
                m_cb.testRR(kRax, kRax, true);
                m_cb.setcc(kCcE, kRax);
                m_cb.movzxR64R8(kRax, kRax);
            }
            return true;
        }

        if (tk == TargetKind::TableClear) {
            if (!emitPlaceAddr(m_ast.a[m_ast.listPool[argStart]], kR10)) {
                return false;
            }
            m_cb.xorRR(kR11, kR11, false);
            m_cb.movMR64(kR10, 0, kR11);
            m_cb.movMR64(kR10, 24, kR11);
            m_cb.movMR64(kR10, 56, kR11);
            m_cb.movRM64(kR11, kR10, 16);
            m_cb.addRI32(kR11, 1);
            m_cb.movMR64(kR10, 16, kR11);
            return true;
        }

        if (tk == TargetKind::TableReserve) {
            const TypeId tblTy = unwrapDistinct(static_cast<TypeId>(target));
            const int32_t tblPtrSlot = allocSlot(8U, 16U);
            if (!emitPlaceAddr(m_ast.a[m_ast.listPool[argStart]], kR10)) {
                return false;
            }
            m_cb.movMR64(kRbp, tblPtrSlot, kR10);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movRM64(kR11, kR10, 0);
            m_cb.addRR(kR11, kRax, true); // need = len + extra
            m_cb.movRM64(kRcx, kR10, 8); // cap
            const uint32_t doneLbl = m_cb.newLabel();
            m_cb.cmpRR(kR11, kRcx, true);
            m_cb.jccLabel(kCcBe, doneLbl);
            m_cb.addRR(kRcx, kRcx, true);
            m_cb.cmpRR(kRcx, kR11, true);
            m_cb.cmovcc(kCcB, kRcx, kR11, true);
            m_cb.movRI64(kRdx, 4U);
            m_cb.cmpRR(kRcx, kRdx, true);
            m_cb.cmovcc(kCcB, kRcx, kRdx, true);
            emitTableGrow(tblPtrSlot, tblTy, kRcx);
            m_cb.bindLabel(doneLbl);
            return true;
        }

        if (tk == TargetKind::TableInsert || tk == TargetKind::TablePush) {
            const NodeId tblNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId rowNode = m_ast.a[m_ast.listPool[argStart + 1U]];
            const TypeId tblTy = unwrapDistinct(static_cast<TypeId>(target));
            const TypeId rowTy = unwrapDistinct(m_sema.nodeTypes[rowNode]);
            const auto& ti = m_sema.types.tableInfo(tblTy);

            const int32_t tblPtrSlot = allocSlot(8U, 16U);
            if (!emitPlaceAddr(tblNode, kR10)) {
                return false;
            }
            m_cb.movMR64(kRbp, tblPtrSlot, kR10);

            const int32_t rowSlot = allocSlot(typeSize(rowTy), std::max<uint32_t>(typeAlign(rowTy), 16U));
            if (!emitExprIntoSlot(rowNode, rowSlot, rowTy)) {
                return false;
            }

            const int32_t slotIdxSlot = allocSlot(8U, 16U);
            const uint32_t haveSlotLbl = m_cb.newLabel();
            const uint32_t appendLbl = m_cb.newLabel();
            if (tk == TargetKind::TableInsert) {
                m_cb.movRM64(kR10, kRbp, tblPtrSlot);
                m_cb.movRM64(kR11, kR10, 56); // _free_len
                m_cb.testRR(kR11, kR11, true);
                m_cb.jccLabel(kCcE, appendLbl);
                m_cb.subRI32(kR11, 1);
                m_cb.movMR64(kR10, 56, kR11);
                m_cb.movRM64(kRcx, kR10, 48); // _free
                m_cb.movRI64(kRdx, 4U);
                m_cb.imulRR(kR11, kRdx, true);
                m_cb.addRR(kRcx, kR11, true);
                m_cb.movRM32(kR11, kRcx, 0);
                m_cb.movMR64(kRbp, slotIdxSlot, kR11);
                m_cb.jmpLabel(haveSlotLbl);
            }

            m_cb.bindLabel(appendLbl);
            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movRM64(kR11, kR10, 0); // len
            m_cb.movRM64(kRcx, kR10, 8); // cap
            const uint32_t capOkLbl = m_cb.newLabel();
            m_cb.cmpRR(kR11, kRcx, true);
            m_cb.jccLabel(kCcB, capOkLbl);
            m_cb.addRR(kRcx, kRcx, true);
            m_cb.movRI64(kRdx, 4U);
            m_cb.cmpRR(kRcx, kRdx, true);
            m_cb.cmovcc(kCcB, kRcx, kRdx, true);
            emitTableGrow(tblPtrSlot, tblTy, kRcx);
            m_cb.bindLabel(capOkLbl);

            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movRM64(kR11, kR10, 0);
            m_cb.movMR64(kRbp, slotIdxSlot, kR11);
            m_cb.addRI32(kR11, 1);
            m_cb.movMR64(kR10, 0, kR11);

            m_cb.bindLabel(haveSlotLbl);
            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movRM64(kRcx, kRbp, slotIdxSlot);

            m_cb.movRM64(kR11, kR10, 32); // _gen
            m_cb.movRR(kRdx, kRcx, true);
            m_cb.shlRI8(kRdx, 2U, true);
            m_cb.addRR(kR11, kRdx, true);
            m_cb.movRM32(kRax, kR11, 0);
            m_cb.addRI32(kRax, 1);
            m_cb.movRR(kRax, kRax, false);
            const uint32_t genNzLbl = m_cb.newLabel();
            m_cb.testRR(kRax, kRax, false);
            m_cb.jccLabel(kCcNe, genNzLbl);
            m_cb.movRI32(kRax, 1U);
            m_cb.bindLabel(genNzLbl);
            m_cb.movMR32(kR11, 0, kRax);
            const int32_t genSlot = allocSlot(8U, 16U);
            m_cb.movMR64(kRbp, genSlot, kRax);

            m_cb.movRM64(kR11, kR10, 40); // _alive
            m_cb.addRR(kR11, kRcx, true);
            m_cb.movRI32(kRdx, 1U);
            m_cb.movMR8(kR11, 0, kRdx);

            m_cb.movRM64(kR11, kR10, 24);
            m_cb.addRI32(kR11, 1);
            m_cb.movMR64(kR10, 24, kR11);
            m_cb.movRM64(kR11, kR10, 16);
            m_cb.addRI32(kR11, 1);
            m_cb.movMR64(kR10, 16, kR11);

            for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
                const uint32_t colSz = typeSize(ti.cols[ci].type);
                m_cb.movRM64(kR10, kRbp, tblPtrSlot);
                m_cb.movRM64(kR10, kR10, static_cast<int32_t>(72U + ci * 8U));
                m_cb.movRM64(kRcx, kRbp, slotIdxSlot);
                m_cb.movRI64(kRdx, colSz);
                m_cb.imulRR(kRcx, kRdx, true);
                m_cb.addRR(kR10, kRcx, true);
                m_cb.leaRM(kRcx, kRbp, rowSlot + static_cast<int32_t>(tableRowColOffset(rowTy, ci)));
                memcpyConst(kR10, kRcx, colSz);
            }

            if (tk == TargetKind::TablePush) {
                m_cb.movRM64(kRax, kRbp, slotIdxSlot);
            } else {
                m_cb.movRM32(kRax, kRbp, slotIdxSlot);
                m_cb.movRM32(kR10, kRbp, genSlot);
                m_cb.shlRI8(kR10, 32U, true);
                m_cb.orRR(kRax, kR10, true);
            }
            return true;
        }

        if (tk == TargetKind::TableIsAlive || tk == TargetKind::TableGet || tk == TargetKind::TableRemove) {
            const TypeId tblTy = unwrapDistinct(static_cast<TypeId>(target));
            const auto& ti = m_sema.types.tableInfo(tblTy);
            const int32_t tblPtrSlot = allocSlot(8U, 16U);
            if (!emitPlaceAddr(m_ast.a[m_ast.listPool[argStart]], kR10)) {
                return false;
            }
            m_cb.movMR64(kRbp, tblPtrSlot, kR10);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            const int32_t idSlot = allocSlot(8U, 16U);
            m_cb.movMR64(kRbp, idSlot, kRax);

            const int32_t optSlot =
                (tk == TargetKind::TableGet) ? allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U)) : 0;
            if (tk == TargetKind::TableGet) {
                m_cb.leaRM(kR10, kRbp, optSlot);
                memzeroConst(kR10, typeSize(ty));
            }

            const uint32_t deadLbl = m_cb.newLabel();
            const uint32_t doneLbl = m_cb.newLabel();

            m_cb.movRM32(kRcx, kRbp, idSlot); // slot
            m_cb.movRM32(kRdx, kRbp, idSlot + 4); // gen
            m_cb.testRR(kRdx, kRdx, false);
            m_cb.jccLabel(kCcE, deadLbl);
            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movRM64(kR11, kR10, 0); // len
            m_cb.cmpRR(kRcx, kR11, true);
            m_cb.jccLabel(kCcAe, deadLbl);
            m_cb.movRM64(kR11, kR10, 40); // _alive
            m_cb.testRR(kR11, kR11, true);
            m_cb.jccLabel(kCcE, deadLbl);
            m_cb.addRR(kR11, kRcx, true);
            m_cb.movzxRM8(kR11, kR11, 0);
            m_cb.testRR(kR11, kR11, false);
            m_cb.jccLabel(kCcE, deadLbl);
            m_cb.movRM64(kR11, kR10, 32); // _gen
            m_cb.movRR(kRax, kRcx, true);
            m_cb.shlRI8(kRax, 2U, true);
            m_cb.addRR(kR11, kRax, true);
            m_cb.movRM32(kR11, kR11, 0);
            m_cb.cmpRR(kR11, kRdx, false);
            m_cb.jccLabel(kCcNe, deadLbl);

            if (tk == TargetKind::TableIsAlive) {
                m_cb.movRI32(kRax, 1U);
                m_cb.jmpLabel(doneLbl);
                m_cb.bindLabel(deadLbl);
                m_cb.xorRR(kRax, kRax, false);
                m_cb.bindLabel(doneLbl);
                return true;
            }
            if (tk == TargetKind::TableGet) {
                const TypeId rowTy = unwrapDistinct(m_sema.types.optionInfo(ty).inner);
                const uint32_t pOff = optionPayloadOffset(ty);
                m_cb.movRI32(kR11, 1U);
                m_cb.movMR8(kRbp, optSlot, kR11);
                for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
                    const uint32_t colSz = typeSize(ti.cols[ci].type);
                    m_cb.movRM64(kR10, kRbp, tblPtrSlot);
                    m_cb.movRM64(kR10, kR10, static_cast<int32_t>(72U + ci * 8U));
                    m_cb.movRM32(kRcx, kRbp, idSlot);
                    m_cb.movRI64(kRdx, colSz);
                    m_cb.imulRR(kRcx, kRdx, true);
                    m_cb.addRR(kR10, kRcx, true);
                    m_cb.leaRM(kRcx, kRbp, optSlot + static_cast<int32_t>(pOff + tableRowColOffset(rowTy, ci)));
                    memcpyConst(kRcx, kR10, colSz);
                }
                m_cb.bindLabel(deadLbl);
                m_cb.leaRM(kRax, kRbp, optSlot);
                return true;
            }

            // TableRemove
            m_cb.movRM64(kR11, kR10, 40);
            m_cb.addRR(kR11, kRcx, true);
            m_cb.xorRR(kRdx, kRdx, false);
            m_cb.movMR8(kR11, 0, kRdx);
            m_cb.movRM64(kR11, kR10, 24);
            m_cb.subRI32(kR11, 1);
            m_cb.movMR64(kR10, 24, kR11);
            m_cb.movRM64(kR11, kR10, 16);
            m_cb.addRI32(kR11, 1);
            m_cb.movMR64(kR10, 16, kR11);
            m_cb.movRM64(kR11, kR10, 32);
            m_cb.movRR(kRdx, kRcx, true);
            m_cb.shlRI8(kRdx, 2U, true);
            m_cb.addRR(kR11, kRdx, true);
            m_cb.movRM32(kRax, kR11, 0);
            m_cb.addRI32(kRax, 1);
            m_cb.movRR(kRax, kRax, false);
            const uint32_t gnz = m_cb.newLabel();
            m_cb.testRR(kRax, kRax, false);
            m_cb.jccLabel(kCcNe, gnz);
            m_cb.movRI32(kRax, 1U);
            m_cb.bindLabel(gnz);
            m_cb.movMR32(kR11, 0, kRax);

            m_cb.movRM64(kRcx, kR10, 56); // _free_len
            m_cb.movRM64(kRdx, kR10, 64); // _free_cap
            const uint32_t freeOk = m_cb.newLabel();
            m_cb.cmpRR(kRcx, kRdx, true);
            m_cb.jccLabel(kCcB, freeOk);
            m_needRtAlloc = true;
            m_cb.movRR(kR11, kRdx, true); // oldCap
            m_cb.movRR(kRax, kRdx, true);
            m_cb.addRR(kRax, kRax, true);
            m_cb.movRI64(kRcx, 4U);
            m_cb.cmpRR(kRax, kRcx, true);
            m_cb.cmovcc(kCcB, kRax, kRcx, true); // newCap = max(oldCap * 2, 4)
            m_cb.pushAligned(kRax);
            m_cb.shlRI8(kR11, 2U, true); // old_bytes
            m_cb.shlRI8(kRax, 2U, true); // new_bytes
            m_cb.movRM64(kR10, kR10, 48); // old_ptr
            m_cb.movRR(rtArg0(), kR10, true);
            m_cb.movRR(rtArg1(), kR11, true);
            m_cb.movRR(rtArg2(), kRax, true);
            m_cb.movRI32(rtArg3(), 16U);
            m_cb.callLabel(m_rtReallocLabel);
            m_cb.popAligned(kRdx);
            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movMR64(kR10, 48, kRax);
            m_cb.movMR64(kR10, 64, kRdx);
            m_cb.bindLabel(freeOk);

            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movRM32(kRax, kRbp, idSlot);
            m_cb.movRM64(kRcx, kR10, 56);
            m_cb.movRM64(kR11, kR10, 48);
            m_cb.movRR(kRdx, kRcx, true);
            m_cb.shlRI8(kRdx, 2U, true);
            m_cb.addRR(kR11, kRdx, true);
            m_cb.movMR32(kR11, 0, kRax);
            m_cb.addRI32(kRcx, 1);
            m_cb.movMR64(kR10, 56, kRcx);
            m_cb.movRI32(kRax, 1U);
            m_cb.jmpLabel(doneLbl);
            m_cb.bindLabel(deadLbl);
            m_cb.xorRR(kRax, kRax, false);
            m_cb.bindLabel(doneLbl);
            return true;
        }

        if (tk == TargetKind::TableEach || tk == TargetKind::TableParEach) {
            const auto& te = m_sema.tableEaches[target];
            const auto& ti = m_sema.types.tableInfo(te.tableType);
            const int32_t tblPtrSlot = allocSlot(8U, 16U);
            if (!emitPlaceAddr(te.tableExpr, kR10)) {
                return false;
            }
            m_cb.movMR64(kRbp, tblPtrSlot, kR10);

            const int32_t fnSlot = allocSlot(16U, 16U);
            if (!emitExprIntoSlot(te.lambdaExpr, fnSlot, te.fnType)) {
                return false;
            }

            const int32_t idxSlot = allocSlot(8U, 16U);
            m_cb.xorRR(kRax, kRax, false);
            m_cb.movMR64(kRbp, idxSlot, kRax);

            const uint32_t loopTop = m_cb.newLabel();
            const uint32_t loopNext = m_cb.newLabel();
            const uint32_t loopEnd = m_cb.newLabel();

            m_cb.bindLabel(loopTop);
            m_cb.movRM64(kRcx, kRbp, idxSlot);
            m_cb.movRM64(kR10, kRbp, tblPtrSlot);
            m_cb.movRM64(kR11, kR10, 0); // len
            m_cb.cmpRR(kRcx, kR11, true);
            m_cb.jccLabel(kCcAe, loopEnd);

            m_cb.movRM64(kR11, kR10, 40); // _alive
            m_cb.testRR(kR11, kR11, true);
            m_cb.jccLabel(kCcE, loopNext);
            m_cb.addRR(kR11, kRcx, true);
            m_cb.movzxRM8(kR11, kR11, 0);
            m_cb.testRR(kR11, kR11, false);
            m_cb.jccLabel(kCcE, loopNext);

            constexpr std::array<uint8_t, 6> kSysVGpRegs = {kRdi, kRsi, kRdx, kRcx, kR8, kR9};
            constexpr std::array<uint8_t, 4> kWin64GpRegs = {kRcx, kRdx, kR8, kR9};
            const size_t totalArgs = 1U + te.cols.size();
            const int32_t argSlotsBase = allocSlot(static_cast<uint32_t>(totalArgs * 16U), 16U);
            m_cb.movRM64(kRax, kRbp, idxSlot);
            m_cb.movMR64(kRbp, argSlotsBase, kRax);
            for (size_t ci = 0; ci < te.cols.size(); ++ci) {
                const auto& col = te.cols[ci];
                const auto& cinfo = ti.cols[col.colIndex];
                const TypeId cty = unwrapDistinct(cinfo.type);
                const uint32_t csz = typeSize(cty);
                m_cb.movRM64(kR10, kRbp, tblPtrSlot);
                m_cb.movRM64(kR10, kR10, static_cast<int32_t>(72U + col.colIndex * 8U));
                m_cb.movRM64(kRcx, kRbp, idxSlot);
                m_cb.movRI64(kRdx, csz);
                m_cb.imulRR(kRcx, kRdx, true);
                m_cb.addRR(kR10, kRcx, true);
                const int32_t aSlot = argSlotsBase + static_cast<int32_t>((ci + 1U) * 16U);
                if (col.isInout || isAggregate(cty)) {
                    m_cb.movMR64(kRbp, aSlot, kR10);
                } else {
                    loadTyped(kR10, 0, cty);
                    if (isFloat(cty) || isSimdVec(cty)) {
                        m_cb.movupsStore(kRbp, aSlot, 0U);
                    } else {
                        m_cb.movMR64(kRbp, aSlot, kRax);
                    }
                }
            }
            // Load into ABI registers.
            uint32_t winExtraStack = 0U;
            if (m_abi == X64Abi::Win64) {
                const size_t stackCount = (totalArgs > 4U) ? (totalArgs - 4U) : 0U;
                winExtraStack = alignUpU32(static_cast<uint32_t>(32U + stackCount * 8U), 16U);
                m_cb.subRI32(kRsp, static_cast<int32_t>(winExtraStack));
                for (size_t ai = 4U; ai < totalArgs; ++ai) {
                    const int32_t aSlot = argSlotsBase + static_cast<int32_t>(ai * 16U);
                    const bool isWideSimd = !te.cols[ai - 1U].isInout
                        && (isSimd128(ti.cols[te.cols[ai - 1U].colIndex].type)
                            || isSimd96(ti.cols[te.cols[ai - 1U].colIndex].type));
                    if (isWideSimd) {
                        m_cb.leaRM(kRax, kRbp, aSlot);
                    } else {
                        m_cb.movRM64(kRax, kRbp, aSlot);
                    }
                    m_cb.movMR64(kRsp, static_cast<int32_t>(32U + (ai - 4U) * 8U), kRax);
                }
                for (size_t ai = 0U; ai < std::min<size_t>(totalArgs, 4U); ++ai) {
                    const int32_t aSlot = argSlotsBase + static_cast<int32_t>(ai * 16U);
                    const bool isFp = (ai > 0U) && !te.cols[ai - 1U].isInout
                        && (isFloat(ti.cols[te.cols[ai - 1U].colIndex].type)
                            || isSimdVec(ti.cols[te.cols[ai - 1U].colIndex].type));
                    if (isFp) {
                        m_cb.movupsLoad(static_cast<uint8_t>(ai), kRbp, aSlot);
                    } else {
                        m_cb.movRM64(kWin64GpRegs[ai], kRbp, aSlot);
                    }
                }
            } else {
                size_t gp = 0U;
                size_t fp = 0U;
                for (size_t ai = 0U; ai < totalArgs; ++ai) {
                    const int32_t aSlot = argSlotsBase + static_cast<int32_t>(ai * 16U);
                    const bool isFp = (ai > 0U) && !te.cols[ai - 1U].isInout
                        && (isFloat(ti.cols[te.cols[ai - 1U].colIndex].type)
                            || isSimdVec(ti.cols[te.cols[ai - 1U].colIndex].type));
                    if (isFp) {
                        m_cb.movupsLoad(static_cast<uint8_t>(fp++), kRbp, aSlot);
                    } else {
                        m_cb.movRM64(kSysVGpRegs[gp++], kRbp, aSlot);
                    }
                }
            }
            m_cb.movRM64(kR10, kRbp, fnSlot + 8); // env_ptr
            m_cb.movRM64(kR11, kRbp, fnSlot); // fn_ptr
            m_cb.callReg(kR11);
            if (winExtraStack > 0U) {
                m_cb.addRI32(kRsp, static_cast<int32_t>(winExtraStack));
            }

            m_cb.bindLabel(loopNext);
            m_cb.movRM64(kRcx, kRbp, idxSlot);
            m_cb.addRI32(kRcx, 1);
            m_cb.movMR64(kRbp, idxSlot, kRcx);
            m_cb.jmpLabel(loopTop);
            m_cb.bindLabel(loopEnd);
            return true;
        }

        fail(m_ast.spans[id], "unsupported Table operation in x86-64 lowering");
        return false;
    }

    // Emit NMin/NMax on scalar f32/f64 in xmm0 and xmm1, result in xmm0.
    void emitScalarFMinMax(bool isMax, bool is64)
    {
        const uint32_t aNanLbl = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();
        m_cb.ucomis(0U, 0U, is64);
        m_cb.jccLabel(kCcP, aNanLbl);
        m_cb.ucomis(1U, 1U, is64);
        m_cb.jccLabel(kCcP, doneLbl);
        m_cb.sseBin(isMax ? 0x5FU : 0x5DU, 0U, 1U, is64);
        m_cb.jmpLabel(doneLbl);
        m_cb.bindLabel(aNanLbl);
        m_cb.movapsRR(0U, 1U);
        m_cb.bindLabel(doneLbl);
    }

    // Emit single-rounded f32 FMA (a * b + c) from stack slots into xmm0 via f64 TwoSum and round-to-odd.
    void emitSoftFmaF32(int32_t aSlot, int32_t bSlot, int32_t cSlot)
    {
        const int32_t sSlot = allocSlot(8U, 8U);
        const int32_t cdSlot = allocSlot(8U, 8U);
        const uint32_t skipAdj = m_cb.newLabel();
        const uint32_t decLbl = m_cb.newLabel();
        const uint32_t storeS = m_cb.newLabel();
        m_cb.movRM32(kRax, kRbp, aSlot);
        m_cb.movdXmmGp(0U, kRax);
        m_cb.movRM32(kRax, kRbp, bSlot);
        m_cb.movdXmmGp(1U, kRax);
        m_cb.movRM32(kRax, kRbp, cSlot);
        m_cb.movdXmmGp(2U, kRax);
        m_cb.cvtss2sd(0U, 0U);
        m_cb.cvtss2sd(1U, 1U);
        m_cb.cvtss2sd(2U, 2U);
        m_cb.sseBin(0x59U, 0U, 1U, true);
        m_cb.movqGpXmm(kRax, 2U);
        m_cb.movMR64(kRbp, cdSlot, kRax);
        m_cb.movapsRR(1U, 0U);
        m_cb.sseBin(0x58U, 1U, 2U, true);
        m_cb.movqGpXmm(kRax, 1U);
        m_cb.movMR64(kRbp, sSlot, kRax);
        m_cb.movapsRR(2U, 1U);
        m_cb.sseBin(0x5CU, 2U, 0U, true);
        m_cb.sseBin(0x5CU, 1U, 2U, true);
        m_cb.sseBin(0x5CU, 0U, 1U, true);
        m_cb.movRM64(kRax, kRbp, cdSlot);
        m_cb.movqXmmGp(1U, kRax);
        m_cb.sseBin(0x5CU, 1U, 2U, true);
        m_cb.sseBin(0x58U, 0U, 1U, true);
        m_cb.sseIntBin(0xEFU, 2U, 2U);
        m_cb.ucomis(0U, 2U, true);
        m_cb.jccLabel(kCcP, skipAdj);
        m_cb.jccLabel(kCcE, skipAdj);
        m_cb.movRM64(kRax, kRbp, sSlot);
        m_cb.movRR(kRcx, kRax, true);
        m_cb.andRI8(kRcx, 1U, false);
        m_cb.testRR(kRcx, kRcx, false);
        m_cb.jccLabel(kCcNe, skipAdj);
        m_cb.movqGpXmm(kRdx, 0U);
        m_cb.xorRR(kRdx, kRax, true);
        m_cb.testRR(kRdx, kRdx, true);
        m_cb.jccLabel(kCcS, decLbl);
        m_cb.addRI32(kRax, 1);
        m_cb.jmpLabel(storeS);
        m_cb.bindLabel(decLbl);
        m_cb.subRI32(kRax, 1);
        m_cb.bindLabel(storeS);
        m_cb.movMR64(kRbp, sSlot, kRax);
        m_cb.bindLabel(skipAdj);
        m_cb.movRM64(kRax, kRbp, sSlot);
        m_cb.movqXmmGp(0U, kRax);
        m_cb.cvtsd2ss(0U, 0U);
    }

    // Emit Dekker TwoProd and TwoSum f64 FMA (a * b + c) from stack slots into xmm0.
    void emitSoftFmaF64(int32_t aSlot, int32_t bSlot, int32_t cSlot)
    {
        const int32_t tmpBase = allocSlot(56U, 8U);
        const int32_t sPHi = tmpBase;
        const int32_t sAHi = tmpBase + 8;
        const int32_t sALo = tmpBase + 16;
        const int32_t sBHi = tmpBase + 24;
        const int32_t sBLo = tmpBase + 32;
        const int32_t sPLo = tmpBase + 40;
        const int32_t sSHi = tmpBase + 48;
        const uint32_t simpleLbl = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        auto loadF64 = [&](uint8_t xmm, int32_t slot) {
            m_cb.movRM64(kRax, kRbp, slot);
            m_cb.movqXmmGp(xmm, kRax);
        };
        auto storeF64 = [&](int32_t slot, uint8_t xmm) {
            m_cb.movqGpXmm(kRax, xmm);
            m_cb.movMR64(kRbp, slot, kRax);
        };

        loadF64(0U, aSlot);
        loadF64(1U, bSlot);
        m_cb.sseBin(0x59U, 0U, 1U, true);
        storeF64(sPHi, 0U);

        // Split a using Veltkamp factor 2^27 + 1 (0x41A0000002000000).
        m_cb.movRI64(kRax, 0x41A0000002000000ULL);
        m_cb.movqXmmGp(2U, kRax);
        loadF64(0U, aSlot);
        m_cb.movapsRR(1U, 0U);
        m_cb.sseBin(0x59U, 1U, 2U, true);
        m_cb.movapsRR(2U, 1U);
        m_cb.sseBin(0x5CU, 2U, 0U, true);
        m_cb.sseBin(0x5CU, 1U, 2U, true);
        storeF64(sAHi, 1U);
        m_cb.sseBin(0x5CU, 0U, 1U, true);
        storeF64(sALo, 0U);

        // Split b using the same factor.
        m_cb.movRI64(kRax, 0x41A0000002000000ULL);
        m_cb.movqXmmGp(2U, kRax);
        loadF64(0U, bSlot);
        m_cb.movapsRR(1U, 0U);
        m_cb.sseBin(0x59U, 1U, 2U, true);
        m_cb.movapsRR(2U, 1U);
        m_cb.sseBin(0x5CU, 2U, 0U, true);
        m_cb.sseBin(0x5CU, 1U, 2U, true);
        storeF64(sBHi, 1U);
        m_cb.sseBin(0x5CU, 0U, 1U, true);
        storeF64(sBLo, 0U);

        // Compute p_lo = (((a_hi * b_hi - p_hi) + a_hi * b_lo) + a_lo * b_hi) + a_lo * b_lo.
        loadF64(0U, sAHi);
        loadF64(1U, sBHi);
        m_cb.sseBin(0x59U, 0U, 1U, true);
        loadF64(1U, sPHi);
        m_cb.sseBin(0x5CU, 0U, 1U, true);
        loadF64(1U, sAHi);
        loadF64(2U, sBLo);
        m_cb.sseBin(0x59U, 1U, 2U, true);
        m_cb.sseBin(0x58U, 0U, 1U, true);
        loadF64(1U, sALo);
        loadF64(2U, sBHi);
        m_cb.sseBin(0x59U, 1U, 2U, true);
        m_cb.sseBin(0x58U, 0U, 1U, true);
        loadF64(1U, sALo);
        loadF64(2U, sBLo);
        m_cb.sseBin(0x59U, 1U, 2U, true);
        m_cb.sseBin(0x58U, 0U, 1U, true);
        m_cb.ucomis(0U, 0U, true);
        m_cb.jccLabel(kCcP, simpleLbl);
        storeF64(sPLo, 0U);

        // TwoSum(p_hi, c) into (s_hi, s_lo).
        loadF64(0U, sPHi);
        loadF64(2U, cSlot);
        m_cb.movapsRR(1U, 0U);
        m_cb.sseBin(0x58U, 1U, 2U, true);
        storeF64(sSHi, 1U);
        m_cb.movapsRR(2U, 1U);
        m_cb.sseBin(0x5CU, 2U, 0U, true);
        m_cb.sseBin(0x5CU, 1U, 2U, true);
        m_cb.sseBin(0x5CU, 0U, 1U, true);
        loadF64(1U, cSlot);
        m_cb.sseBin(0x5CU, 1U, 2U, true);
        m_cb.sseBin(0x58U, 0U, 1U, true);
        loadF64(1U, sPLo);
        m_cb.sseBin(0x58U, 0U, 1U, true);
        m_cb.ucomis(0U, 0U, true);
        m_cb.jccLabel(kCcP, simpleLbl);
        m_cb.sseIntBin(0xEFU, 2U, 2U);
        m_cb.ucomis(0U, 2U, true);
        m_cb.jccLabel(kCcE, simpleLbl);
        loadF64(1U, sSHi);
        m_cb.sseBin(0x58U, 0U, 1U, true);
        m_cb.jmpLabel(doneLbl);

        m_cb.bindLabel(simpleLbl);
        loadF64(0U, sPHi);
        loadF64(1U, cSlot);
        m_cb.sseBin(0x58U, 0U, 1U, true);
        m_cb.bindLabel(doneLbl);
    }

    // Emit roundf (half away from zero) on scalar f32 in xmm0, result in xmm0. Clobbers xmm1, xmm2, kR10.
    void emitScalarRoundF32()
    {
        m_cb.movRI32(kR10, 0x80000000U);
        m_cb.movdXmmGp(1U, kR10);
        m_cb.ssePsBin(0x54U, 1U, 0U);
        m_cb.movRI32(kR10, 0x3EFFFFFFU);
        m_cb.movdXmmGp(2U, kR10);
        m_cb.ssePsBin(0x56U, 1U, 2U);
        m_cb.sseBin(0x58U, 0U, 1U, false);
        m_cb.roundScalar(0U, 0U, 0x0BU, false);
    }

    // Emit f32-to-f16 conversion matching EmitC: input f32 bits in r10, output u16 in rax.
    void emitF32ToF16()
    {
        const int32_t signSlot = allocSlot(8U, 16U);
        const int32_t expSlot = allocSlot(8U, 16U);
        const int32_t mantSlot = allocSlot(8U, 16U);
        const uint32_t notNanInf = m_cb.newLabel();
        const uint32_t nanLbl = m_cb.newLabel();
        const uint32_t notSub = m_cb.newLabel();
        const uint32_t subRetZero = m_cb.newLabel();
        const uint32_t subNoInc = m_cb.newLabel();
        const uint32_t notOvf = m_cb.newLabel();
        const uint32_t normNoInc = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        m_cb.movRR(kRax, kR10, false);
        m_cb.shrRI8(kRax, 16U, false);
        m_cb.movRI32(kR11, 0x8000U);
        m_cb.andRR(kRax, kR11, false);
        m_cb.movMR32(kRbp, signSlot, kRax);

        m_cb.movRR(kRax, kR10, false);
        m_cb.shrRI8(kRax, 23U, false);
        m_cb.movRI32(kR11, 0xFFU);
        m_cb.andRR(kRax, kR11, false);
        m_cb.movMR32(kRbp, expSlot, kRax);

        m_cb.movRI32(kR11, 0x7FFFFFU);
        m_cb.andRR(kR10, kR11, false);
        m_cb.movMR32(kRbp, mantSlot, kR10);

        m_cb.movRI32(kR11, 255U);
        m_cb.cmpRR(kRax, kR11, false);
        m_cb.jccLabel(kCcNe, notNanInf);
        m_cb.testRR(kR10, kR10, false);
        m_cb.jccLabel(kCcNe, nanLbl);
        m_cb.movRM32(kRax, kRbp, signSlot);
        m_cb.movRI32(kR11, 0x7C00U);
        m_cb.orRR(kRax, kR11, false);
        m_cb.jmpLabel(doneLbl);
        m_cb.bindLabel(nanLbl);
        m_cb.shrRI8(kR10, 13U, false);
        m_cb.movRI32(kR11, 0x0200U);
        m_cb.orRR(kR10, kR11, false);
        m_cb.movRM32(kRax, kRbp, signSlot);
        m_cb.movRI32(kR11, 0x7C00U);
        m_cb.orRR(kRax, kR11, false);
        m_cb.orRR(kRax, kR10, false);
        m_cb.jmpLabel(doneLbl);

        m_cb.bindLabel(notNanInf);
        m_cb.movRM32(kRax, kRbp, expSlot);
        m_cb.subRI32(kRax, 112);
        m_cb.movMR32(kRbp, expSlot, kRax);
        m_cb.xorRR(kR11, kR11, false);
        m_cb.cmpRR(kRax, kR11, false);
        m_cb.jccLabel(kCcG, notSub);
        m_cb.movRI32(kR11, static_cast<uint32_t>(-10));
        m_cb.cmpRR(kRax, kR11, false);
        m_cb.jccLabel(kCcL, subRetZero);
        m_cb.movRI32(kRcx, 14U);
        m_cb.subRR(kRcx, kRax, false);
        m_cb.movRM32(kR10, kRbp, mantSlot);
        m_cb.movRI32(kR11, 0x800000U);
        m_cb.orRR(kR10, kR11, false);
        m_cb.movRR(kRax, kR10, false);
        m_cb.shrCl(kRax, false);
        m_cb.subRI32(kRcx, 1);
        m_cb.movRI32(kRdx, 1U);
        m_cb.shlCl(kRdx, false);
        m_cb.movRR(kR11, kRdx, false);
        m_cb.shlRI8(kR11, 1U, false);
        m_cb.subRI32(kR11, 1);
        m_cb.andRR(kR10, kR11, false);
        m_cb.cmpRR(kR10, kRdx, false);
        m_cb.jccLabel(kCcB, subNoInc);
        const uint32_t subInc = m_cb.newLabel();
        m_cb.jccLabel(kCcA, subInc);
        m_cb.movRR(kR11, kRax, false);
        m_cb.andRI8(kR11, 1U, false);
        m_cb.testRR(kR11, kR11, false);
        m_cb.jccLabel(kCcE, subNoInc);
        m_cb.bindLabel(subInc);
        m_cb.addRI32(kRax, 1);
        m_cb.bindLabel(subNoInc);
        m_cb.movRM32(kR11, kRbp, signSlot);
        m_cb.orRR(kRax, kR11, false);
        m_cb.jmpLabel(doneLbl);
        m_cb.bindLabel(subRetZero);
        m_cb.movRM32(kRax, kRbp, signSlot);
        m_cb.jmpLabel(doneLbl);

        m_cb.bindLabel(notSub);
        m_cb.movRI32(kR11, 31U);
        m_cb.cmpRR(kRax, kR11, false);
        m_cb.jccLabel(kCcL, notOvf);
        m_cb.movRM32(kRax, kRbp, signSlot);
        m_cb.movRI32(kR11, 0x7C00U);
        m_cb.orRR(kRax, kR11, false);
        m_cb.jmpLabel(doneLbl);

        m_cb.bindLabel(notOvf);
        m_cb.shlRI8(kRax, 10U, false);
        m_cb.movRM32(kR10, kRbp, mantSlot);
        m_cb.movRR(kR11, kR10, false);
        m_cb.shrRI8(kR11, 13U, false);
        m_cb.addRR(kRax, kR11, false);
        m_cb.movRI32(kR11, 0x1FFFU);
        m_cb.andRR(kR10, kR11, false);
        m_cb.movRI32(kRdx, 0x1000U);
        m_cb.cmpRR(kR10, kRdx, false);
        m_cb.jccLabel(kCcB, normNoInc);
        const uint32_t normInc = m_cb.newLabel();
        m_cb.jccLabel(kCcA, normInc);
        m_cb.movRR(kR11, kRax, false);
        m_cb.andRI8(kR11, 1U, false);
        m_cb.testRR(kR11, kR11, false);
        m_cb.jccLabel(kCcE, normNoInc);
        m_cb.bindLabel(normInc);
        m_cb.addRI32(kRax, 1);
        m_cb.bindLabel(normNoInc);
        m_cb.movRI32(kR11, 0x7C00U);
        m_cb.cmpRR(kRax, kR11, false);
        const uint32_t noClampInf = m_cb.newLabel();
        m_cb.jccLabel(kCcB, noClampInf);
        m_cb.movRI32(kRax, 0x7C00U);
        m_cb.bindLabel(noClampInf);
        m_cb.movRM32(kR11, kRbp, signSlot);
        m_cb.orRR(kRax, kR11, false);
        m_cb.bindLabel(doneLbl);
    }

    // Emit f16-to-f32 conversion matching EmitC: input u16 in r10, output f32 bits in rax.
    void emitF16ToF32()
    {
        const uint32_t expNotZero = m_cb.newLabel();
        const uint32_t expNot31 = m_cb.newLabel();
        const uint32_t subLoop = m_cb.newLabel();
        const uint32_t subDone = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        m_cb.movRR(kRdx, kR10, false);
        m_cb.movRI32(kR11, 0x8000U);
        m_cb.andRR(kRdx, kR11, false);
        m_cb.shlRI8(kRdx, 16U, false);

        m_cb.movRR(kRcx, kR10, false);
        m_cb.shrRI8(kRcx, 10U, false);
        m_cb.andRI8(kRcx, 0x1FU, false);

        m_cb.movRI32(kR11, 0x3FFU);
        m_cb.andRR(kR10, kR11, false);

        m_cb.testRR(kRcx, kRcx, false);
        m_cb.jccLabel(kCcNe, expNotZero);
        m_cb.testRR(kR10, kR10, false);
        const uint32_t subNonZero = m_cb.newLabel();
        m_cb.jccLabel(kCcNe, subNonZero);
        m_cb.movRR(kRax, kRdx, false);
        m_cb.jmpLabel(doneLbl);
        m_cb.bindLabel(subNonZero);
        m_cb.movRI32(kRcx, 113U);
        m_cb.bindLabel(subLoop);
        m_cb.movRR(kR11, kR10, false);
        m_cb.movRI32(kRax, 0x400U);
        m_cb.andRR(kR11, kRax, false);
        m_cb.testRR(kR11, kR11, false);
        m_cb.jccLabel(kCcNe, subDone);
        m_cb.shlRI8(kR10, 1U, false);
        m_cb.subRI32(kRcx, 1);
        m_cb.jmpLabel(subLoop);
        m_cb.bindLabel(subDone);
        m_cb.movRI32(kR11, 0x3FFU);
        m_cb.andRR(kR10, kR11, false);
        m_cb.shlRI8(kRcx, 23U, false);
        m_cb.shlRI8(kR10, 13U, false);
        m_cb.movRR(kRax, kRdx, false);
        m_cb.orRR(kRax, kRcx, false);
        m_cb.orRR(kRax, kR10, false);
        m_cb.jmpLabel(doneLbl);

        m_cb.bindLabel(expNotZero);
        m_cb.movRI32(kR11, 31U);
        m_cb.cmpRR(kRcx, kR11, false);
        m_cb.jccLabel(kCcNe, expNot31);
        m_cb.shlRI8(kR10, 13U, false);
        m_cb.movRI32(kRax, 0x7F800000U);
        m_cb.orRR(kRax, kRdx, false);
        m_cb.orRR(kRax, kR10, false);
        m_cb.jmpLabel(doneLbl);

        m_cb.bindLabel(expNot31);
        m_cb.addRI32(kRcx, 112);
        m_cb.shlRI8(kRcx, 23U, false);
        m_cb.shlRI8(kR10, 13U, false);
        m_cb.movRR(kRax, kRdx, false);
        m_cb.orRR(kRax, kRcx, false);
        m_cb.orRR(kRax, kR10, false);
        m_cb.bindLabel(doneLbl);
    }

    bool emitDivRemOr(NodeId id, bool isRem, TypeId ty, uint32_t argStart, uint32_t argCount)
    {
        if (argCount != 3U) {
            fail(m_ast.spans[id], "div_or/rem_or requires 3 arguments");
            return false;
        }
        const TypeId u = unwrapDistinct(ty);
        const bool is64 = isInt64(u);
        const bool sgn = isSigned(u);
        const int32_t aSlot = allocSlot(8U, 16U);
        const int32_t bSlot = allocSlot(8U, 16U);
        const int32_t fbSlot = allocSlot(8U, 16U);
        if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
            return false;
        }
        m_cb.movMR64(kRbp, aSlot, kRax);
        if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
            return false;
        }
        m_cb.movMR64(kRbp, bSlot, kRax);
        if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
            return false;
        }
        m_cb.movMR64(kRbp, fbSlot, kRax);

        const uint32_t useFb = m_cb.newLabel();
        const uint32_t doDiv = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        m_cb.movRM64(kR10, kRbp, bSlot);
        m_cb.testRR(kR10, kR10, is64);
        m_cb.jccLabel(kCcE, useFb);
        m_cb.movRM64(kRax, kRbp, aSlot);
        if (sgn) {
            const uint32_t sz = typeSize(u);
            if (sz == 1U) {
                m_cb.movsxR64R8(kRax, kRax);
                m_cb.movsxR64R8(kR10, kR10);
            } else if (sz == 2U) {
                m_cb.movsxR64R16(kRax, kRax);
                m_cb.movsxR64R16(kR10, kR10);
            }
            const uint64_t minVal = (sz == 1U) ? 0xFFFFFFFFFFFFFF80ULL
                : (sz == 2U)                   ? 0xFFFFFFFFFFFF8000ULL
                : (sz == 4U)                   ? 0x0000000080000000ULL
                                               : 0x8000000000000000ULL;
            const bool chk64 = (sz != 4U);
            m_cb.movRI64(kR11, minVal);
            m_cb.cmpRR(kRax, kR11, chk64);
            m_cb.jccLabel(kCcNe, doDiv);
            m_cb.movRI64(kR11, UINT64_MAX);
            m_cb.cmpRR(kR10, kR11, chk64);
            m_cb.jccLabel(kCcE, useFb);
            m_cb.bindLabel(doDiv);
            m_cb.cqo(chk64);
            m_cb.idivR(kR10, chk64);
        } else {
            const uint32_t sz = typeSize(u);
            if (sz == 1U) {
                m_cb.movzxR64R8(kRax, kRax);
                m_cb.movzxR64R8(kR10, kR10);
            } else if (sz == 2U) {
                m_cb.movzxR64R16(kRax, kRax);
                m_cb.movzxR64R16(kR10, kR10);
            }
            m_cb.xorRR(kRdx, kRdx, false);
            m_cb.divR(kR10, is64);
        }
        if (isRem) {
            m_cb.movRR(kRax, kRdx, true);
        }
        emitNarrowScalar(u);
        m_cb.jmpLabel(doneLbl);
        m_cb.bindLabel(useFb);
        m_cb.movRM64(kRax, kRbp, fbSlot);
        m_cb.bindLabel(doneLbl);
        return true;
    }

    bool emitScalarFloatOp(NodeId id, TargetKind tk, TypeId fty, uint32_t argStart, uint32_t argCount)
    {
        const bool is64 = (m_sema.types.kindOf(unwrapDistinct(fty)) == TypeKind::F64);
        if (tk == TargetKind::FloatSqrt && argCount == 1U) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.sseBin(0x51U, 0U, 0U, is64);
            return true;
        }
        if ((tk == TargetKind::FloatMin || tk == TargetKind::FloatMax) && argCount == 2U) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.pushXmm(0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.movapsRR(1U, 0U);
            m_cb.popXmm(0U);
            emitScalarFMinMax(tk == TargetKind::FloatMax, is64);
            return true;
        }
        if (tk == TargetKind::FloatFma && argCount == 3U) {
            const int32_t aSlot = allocSlot(16U, 16U);
            const int32_t bSlot = allocSlot(16U, 16U);
            const int32_t cSlot = allocSlot(16U, 16U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.movupsStore(kRbp, aSlot, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.movupsStore(kRbp, bSlot, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            m_cb.movupsStore(kRbp, cSlot, 0U);
            if (is64) {
                emitSoftFmaF64(aSlot, bSlot, cSlot);
            } else {
                emitSoftFmaF32(aSlot, bSlot, cSlot);
            }
            return true;
        }
        fail(m_ast.spans[id], "unsupported scalar float op in x86-64 lowering");
        return false;
    }

    bool emitMatrixCall(NodeId id, TargetKind tk, TypeId matTy, uint32_t argStart, uint32_t argCount)
    {
        const uint32_t dim = m_sema.types.matrixDim(matTy);
        const uint32_t colStride = (dim == 2U) ? 8U : 16U;
        const uint32_t sz = typeSize(matTy);
        const int32_t outSlot = allocSlot(sz, 16U);
        m_cb.leaRM(kR10, kRbp, outSlot);
        memzeroConst(kR10, sz);
        if (tk == TargetKind::MatrixDiag) {
            if (argCount != 1U || !emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.movdGpXmm(kR10, 0U);
            for (uint32_t i = 0U; i < dim; ++i) {
                m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(i * colStride + i * 4U), kR10);
            }
            m_cb.leaRM(kRax, kRbp, outSlot);
            return true;
        }
        if (tk == TargetKind::MatrixNew) {
            const int32_t colTmp = allocSlot(16U, 16U);
            for (uint32_t c = 0U; c < dim && c < argCount; ++c) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart + c]], true)) {
                    return false;
                }
                m_cb.movupsStore(kRbp, colTmp, 0U);
                for (uint32_t r = 0U; r < dim; ++r) {
                    m_cb.movRM32(kR10, kRbp, colTmp + static_cast<int32_t>(r * 4U));
                    m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(c * colStride + r * 4U), kR10);
                }
            }
            m_cb.leaRM(kRax, kRbp, outSlot);
            return true;
        }
        fail(m_ast.spans[id], "unsupported matrix call in x86-64 lowering");
        return false;
    }

    bool emitMatrixBinary(NodeId id, TokenKind op, TypeId lt, TypeId rt, TypeId resTy, NodeId lhs, NodeId rhs)
    {
        const bool lMat = m_sema.types.isMatrix(lt);
        const bool rMat = m_sema.types.isMatrix(rt);
        const TypeId matTy = lMat ? lt : rt;
        const uint32_t dim = m_sema.types.matrixDim(matTy);
        const uint32_t colStride = (dim == 2U) ? 8U : 16U;
        const uint32_t matSz = typeSize(matTy);

        if (lMat && rMat && (op == TokenKind::Plus || op == TokenKind::Minus)) {
            const int32_t aPtrSlot = allocSlot(8U, 16U);
            const int32_t bPtrSlot = allocSlot(8U, 16U);
            const int32_t outSlot = allocSlot(matSz, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.movMR64(kRbp, aPtrSlot, kRax);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.movMR64(kRbp, bPtrSlot, kRax);
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, matSz);
            m_cb.movRM64(kR10, kRbp, aPtrSlot);
            m_cb.movRM64(kR11, kRbp, bPtrSlot);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    const int32_t off = static_cast<int32_t>(c * colStride + r * 4U);
                    m_cb.movRM32(kRax, kR10, off);
                    m_cb.movdXmmGp(0U, kRax);
                    m_cb.movRM32(kRax, kR11, off);
                    m_cb.movdXmmGp(1U, kRax);
                    m_cb.sseBin(op == TokenKind::Plus ? 0x58U : 0x5CU, 0U, 1U, false);
                    m_cb.movdGpXmm(kRax, 0U);
                    m_cb.movMR32(kRbp, outSlot + off, kRax);
                }
            }
            m_cb.leaRM(kRax, kRbp, outSlot);
            return true;
        }
        if (lMat && rMat && (op == TokenKind::EqEq || op == TokenKind::BangEq)) {
            const int32_t aPtrSlot = allocSlot(8U, 16U);
            const int32_t bPtrSlot = allocSlot(8U, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.movMR64(kRbp, aPtrSlot, kRax);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.movMR64(kRbp, bPtrSlot, kRax);
            m_cb.movRM64(kR10, kRbp, aPtrSlot);
            m_cb.movRM64(kR11, kRbp, bPtrSlot);
            const uint32_t neqLbl = m_cb.newLabel();
            const uint32_t doneLbl = m_cb.newLabel();
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    const int32_t off = static_cast<int32_t>(c * colStride + r * 4U);
                    m_cb.movRM32(kRax, kR10, off);
                    m_cb.movdXmmGp(0U, kRax);
                    m_cb.movRM32(kRax, kR11, off);
                    m_cb.movdXmmGp(1U, kRax);
                    m_cb.ucomis(0U, 1U, false);
                    m_cb.jccLabel(kCcP, neqLbl);
                    m_cb.jccLabel(kCcNe, neqLbl);
                }
            }
            m_cb.movRI32(kRax, op == TokenKind::EqEq ? 1U : 0U);
            m_cb.jmpLabel(doneLbl);
            m_cb.bindLabel(neqLbl);
            m_cb.movRI32(kRax, op == TokenKind::EqEq ? 0U : 1U);
            m_cb.bindLabel(doneLbl);
            return true;
        }
        if (op == TokenKind::Star && lMat && rMat) {
            const int32_t aPtrSlot = allocSlot(8U, 16U);
            const int32_t bPtrSlot = allocSlot(8U, 16U);
            const int32_t outSlot = allocSlot(matSz, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.movMR64(kRbp, aPtrSlot, kRax);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.movMR64(kRbp, bPtrSlot, kRax);
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, matSz);
            m_cb.movRM64(kR10, kRbp, aPtrSlot);
            m_cb.movRM64(kR11, kRbp, bPtrSlot);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    m_cb.sseIntBin(0xEFU, 0U, 0U);
                    for (uint32_t k = 0U; k < dim; ++k) {
                        m_cb.movRM32(kRax, kR10, static_cast<int32_t>(k * colStride + r * 4U));
                        m_cb.movdXmmGp(1U, kRax);
                        m_cb.movRM32(kRax, kR11, static_cast<int32_t>(c * colStride + k * 4U));
                        m_cb.movdXmmGp(2U, kRax);
                        m_cb.sseBin(0x59U, 1U, 2U, false);
                        m_cb.sseBin(0x58U, 0U, 1U, false);
                    }
                    m_cb.movdGpXmm(kRax, 0U);
                    m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(c * colStride + r * 4U), kRax);
                }
            }
            m_cb.leaRM(kRax, kRbp, outSlot);
            return true;
        }
        if (op == TokenKind::Star && ((lMat && rt == kF32Type) || (lt == kF32Type && rMat))) {
            const int32_t matPtrSlot = allocSlot(8U, 16U);
            const int32_t scalarSlot = allocSlot(8U, 16U);
            const int32_t outSlot = allocSlot(matSz, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            if (lMat) {
                m_cb.movMR64(kRbp, matPtrSlot, kRax);
            } else {
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, scalarSlot, kRax);
            }
            if (!emitExpr(rhs, true)) {
                return false;
            }
            if (rMat) {
                m_cb.movMR64(kRbp, matPtrSlot, kRax);
            } else {
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, scalarSlot, kRax);
            }
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, matSz);
            m_cb.movRM64(kR10, kRbp, matPtrSlot);
            m_cb.movRM32(kRax, kRbp, scalarSlot);
            m_cb.movdXmmGp(1U, kRax);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    const int32_t off = static_cast<int32_t>(c * colStride + r * 4U);
                    m_cb.movRM32(kRax, kR10, off);
                    m_cb.movdXmmGp(0U, kRax);
                    m_cb.sseBin(0x59U, 0U, 1U, false);
                    m_cb.movdGpXmm(kRax, 0U);
                    m_cb.movMR32(kRbp, outSlot + off, kRax);
                }
            }
            m_cb.leaRM(kRax, kRbp, outSlot);
            return true;
        }
        if (op == TokenKind::Star && ((lMat && isSimdVec(rt)) || (isSimdVec(lt) && rMat))) {
            const int32_t matPtrSlot = allocSlot(8U, 16U);
            const int32_t vecSlot = allocSlot(16U, 16U);
            const int32_t outSlot = allocSlot(16U, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            if (lMat) {
                m_cb.movMR64(kRbp, matPtrSlot, kRax);
            } else {
                m_cb.movupsStore(kRbp, vecSlot, 0U);
            }
            if (!emitExpr(rhs, true)) {
                return false;
            }
            if (rMat) {
                m_cb.movMR64(kRbp, matPtrSlot, kRax);
            } else {
                m_cb.movupsStore(kRbp, vecSlot, 0U);
            }
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, 16U);
            m_cb.movRM64(kR10, kRbp, matPtrSlot);
            for (uint32_t i = 0U; i < dim; ++i) {
                m_cb.sseIntBin(0xEFU, 0U, 0U);
                for (uint32_t j = 0U; j < dim; ++j) {
                    const uint32_t c = lMat ? j : i;
                    const uint32_t r = lMat ? i : j;
                    m_cb.movRM32(kRax, kR10, static_cast<int32_t>(c * colStride + r * 4U));
                    m_cb.movdXmmGp(1U, kRax);
                    m_cb.movRM32(kRax, kRbp, vecSlot + static_cast<int32_t>(j * 4U));
                    m_cb.movdXmmGp(2U, kRax);
                    m_cb.sseBin(0x59U, 1U, 2U, false);
                    m_cb.sseBin(0x58U, 0U, 1U, false);
                }
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(i * 4U), kRax);
            }
            m_cb.movupsLoad(0U, kRbp, outSlot);
            (void)resTy;
            return true;
        }
        fail(m_ast.spans[id], "unsupported matrix binary operator in x86-64 lowering");
        return false;
    }

    bool emitGpuMathCall(NodeId id, GpuMathOp mop, TypeId ty, uint32_t argStart, uint32_t argCount)
    {
        std::vector<int32_t> argSlots;
        std::vector<TypeId> argTys;
        argSlots.reserve(argCount);
        argTys.reserve(argCount);
        for (uint32_t i = 0U; i < argCount; ++i) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
            const TypeId at = unwrapDistinct(m_sema.nodeTypes[argExpr]);
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            if (isAggregate(at)) {
                const int32_t pSlot = allocSlot(8U, 16U);
                m_cb.movMR64(kRbp, pSlot, kRax);
                argSlots.push_back(pSlot);
            } else {
                const int32_t vSlot = allocSlot(16U, 16U);
                if (isSimdVec(at) || isFloat(at)) {
                    m_cb.movupsStore(kRbp, vSlot, 0U);
                } else {
                    m_cb.movMR64(kRbp, vSlot, kRax);
                }
                argSlots.push_back(vSlot);
            }
            argTys.push_back(at);
        }

        const TypeId resBaseTy = unwrapDistinct(ty);
        const bool resIsVec = isSimdVec(resBaseTy);
        const uint32_t resLanes = resIsVec ? m_sema.types.simdVecInfo(resBaseTy).lanes : 1U;
        const TypeId resElemTy = resIsVec ? unwrapDistinct(m_sema.types.simdVecInfo(resBaseTy).elem) : resBaseTy;
        const bool resIsFloat = isFloat(resElemTy);
        const bool resIsSigned = isSigned(resElemTy);

        auto loadF32Lane = [&](uint8_t xmmReg, size_t argIdx, uint32_t lane) {
            const uint32_t l = isSimdVec(argTys[argIdx]) ? lane : 0U;
            m_cb.movRM32(kR10, kRbp, argSlots[argIdx] + static_cast<int32_t>(l * 4U));
            m_cb.movdXmmGp(xmmReg, kR10);
        };
        auto loadU32Lane = [&](uint8_t gpReg, size_t argIdx, uint32_t lane) {
            const uint32_t l = isSimdVec(argTys[argIdx]) ? lane : 0U;
            m_cb.movRM32(gpReg, kRbp, argSlots[argIdx] + static_cast<int32_t>(l * 4U));
        };

        if (mop == GpuMathOp::Transpose) {
            const uint32_t dim = m_sema.types.matrixDim(argTys[0]);
            const uint32_t colStride = (dim == 2U) ? 8U : 16U;
            const uint32_t sz = typeSize(resBaseTy);
            const int32_t outSlot = allocSlot(sz, 16U);
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, sz);
            m_cb.movRM64(kR10, kRbp, argSlots[0]);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    m_cb.movRM32(kRax, kR10, static_cast<int32_t>(r * colStride + c * 4U));
                    m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(c * colStride + r * 4U), kRax);
                }
            }
            m_cb.leaRM(kRax, kRbp, outSlot);
            return true;
        }
        if (mop == GpuMathOp::Determinant) {
            const uint32_t dim = m_sema.types.matrixDim(argTys[0]);
            const uint32_t colStride = (dim == 2U) ? 8U : 16U;
            m_cb.movRM64(kR10, kRbp, argSlots[0]);
            auto loadM = [&](uint8_t xmm, uint32_t c, uint32_t r) {
                m_cb.movRM32(kRax, kR10, static_cast<int32_t>(c * colStride + r * 4U));
                m_cb.movdXmmGp(xmm, kRax);
            };
            if (dim == 2U) {
                loadM(0U, 0U, 0U);
                loadM(1U, 1U, 1U);
                m_cb.sseBin(0x59U, 0U, 1U, false);
                loadM(1U, 1U, 0U);
                loadM(2U, 0U, 1U);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.sseBin(0x5CU, 0U, 1U, false);
                return true;
            }
            if (dim == 3U) {
                const int32_t accSlot = allocSlot(16U, 16U);
                m_cb.sseIntBin(0xEFU, 0U, 0U);
                m_cb.movupsStore(kRbp, accSlot, 0U);
                const uint32_t c1[3] = {1U, 0U, 0U};
                const uint32_t c2[3] = {2U, 2U, 1U};
                for (uint32_t i = 0U; i < 3U; ++i) {
                    loadM(0U, c1[i], 1U);
                    loadM(1U, c2[i], 2U);
                    m_cb.sseBin(0x59U, 0U, 1U, false);
                    loadM(1U, c2[i], 1U);
                    loadM(2U, c1[i], 2U);
                    m_cb.sseBin(0x59U, 1U, 2U, false);
                    m_cb.sseBin(0x5CU, 0U, 1U, false);
                    loadM(1U, i, 0U);
                    m_cb.sseBin(0x59U, 0U, 1U, false);
                    m_cb.movupsLoad(1U, kRbp, accSlot);
                    m_cb.sseBin((i == 1U) ? 0x5CU : 0x58U, 1U, 0U, false);
                    m_cb.movupsStore(kRbp, accSlot, 1U);
                }
                m_cb.movupsLoad(0U, kRbp, accSlot);
                return true;
            }
            const int32_t subSlot = allocSlot(64U, 16U);
            const uint32_t pairs[6][2] = {{0U, 1U}, {0U, 2U}, {0U, 3U}, {1U, 2U}, {1U, 3U}, {2U, 3U}};
            for (uint32_t p = 0U; p < 6U; ++p) {
                loadM(0U, pairs[p][0], 0U);
                loadM(1U, pairs[p][1], 1U);
                m_cb.sseBin(0x59U, 0U, 1U, false);
                loadM(1U, pairs[p][1], 0U);
                loadM(2U, pairs[p][0], 1U);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.sseBin(0x5CU, 0U, 1U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, subSlot + static_cast<int32_t>(p * 4U), kRax);
                loadM(0U, pairs[p][0], 2U);
                loadM(1U, pairs[p][1], 3U);
                m_cb.sseBin(0x59U, 0U, 1U, false);
                loadM(1U, pairs[p][1], 2U);
                loadM(2U, pairs[p][0], 3U);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.sseBin(0x5CU, 0U, 1U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, subSlot + 24 + static_cast<int32_t>(p * 4U), kRax);
            }
            const bool negTerm[6] = {false, true, false, false, true, false};
            m_cb.sseIntBin(0xEFU, 0U, 0U);
            for (uint32_t p = 0U; p < 6U; ++p) {
                m_cb.movRM32(kRax, kRbp, subSlot + static_cast<int32_t>(p * 4U));
                m_cb.movdXmmGp(1U, kRax);
                m_cb.movRM32(kRax, kRbp, subSlot + 24 + static_cast<int32_t>((5U - p) * 4U));
                m_cb.movdXmmGp(2U, kRax);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.sseBin(negTerm[p] ? 0x5CU : 0x58U, 0U, 1U, false);
            }
            return true;
        }
        if (mop == GpuMathOp::Inverse) {
            const uint32_t dim = m_sema.types.matrixDim(argTys[0]);
            const uint32_t colStride = (dim == 2U) ? 8U : 16U;
            const uint32_t sz = typeSize(resBaseTy);
            const int32_t outSlot = allocSlot(sz, 16U);
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, sz);
            m_cb.movRM64(kR10, kRbp, argSlots[0]);
            auto loadM = [&](uint8_t xmm, uint32_t c, uint32_t r) {
                m_cb.movRM32(kRax, kR10, static_cast<int32_t>(c * colStride + r * 4U));
                m_cb.movdXmmGp(xmm, kRax);
            };
            if (dim == 2U) {
                const int32_t invDetSlot = allocSlot(8U, 16U);
                loadM(0U, 0U, 0U);
                loadM(1U, 1U, 1U);
                m_cb.sseBin(0x59U, 0U, 1U, false);
                loadM(1U, 1U, 0U);
                loadM(2U, 0U, 1U);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.sseBin(0x5CU, 0U, 1U, false);
                m_cb.movRI32(kRax, 0x3F800000U);
                m_cb.movdXmmGp(1U, kRax);
                m_cb.sseBin(0x5EU, 1U, 0U, false);
                m_cb.movdGpXmm(kRax, 1U);
                m_cb.movMR32(kRbp, invDetSlot, kRax);
                auto emitEntry = [&](uint32_t dc, uint32_t dr, uint32_t sc, uint32_t sr, bool neg) {
                    loadM(0U, sc, sr);
                    m_cb.movRM32(kRax, kRbp, invDetSlot);
                    m_cb.movdXmmGp(1U, kRax);
                    m_cb.sseBin(0x59U, 0U, 1U, false);
                    m_cb.movdGpXmm(kRax, 0U);
                    if (neg) {
                        m_cb.movRI32(kR11, 0x80000000U);
                        m_cb.xorRR(kRax, kR11, false);
                    }
                    m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(dc * colStride + dr * 4U), kRax);
                };
                emitEntry(0U, 0U, 1U, 1U, false);
                emitEntry(0U, 1U, 0U, 1U, true);
                emitEntry(1U, 0U, 1U, 0U, true);
                emitEntry(1U, 1U, 0U, 0U, false);
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            if (dim == 3U) {
                const int32_t cofSlot = allocSlot(48U, 16U);
                const int32_t invDetSlot = allocSlot(8U, 16U);
                for (uint32_t c = 0U; c < 3U; ++c) {
                    const uint32_t c1 = (c + 1U) % 3U;
                    const uint32_t c2 = (c + 2U) % 3U;
                    for (uint32_t r = 0U; r < 3U; ++r) {
                        const uint32_t r1 = (r + 1U) % 3U;
                        const uint32_t r2 = (r + 2U) % 3U;
                        loadM(0U, c1, r1);
                        loadM(1U, c2, r2);
                        m_cb.sseBin(0x59U, 0U, 1U, false);
                        loadM(1U, c2, r1);
                        loadM(2U, c1, r2);
                        m_cb.sseBin(0x59U, 1U, 2U, false);
                        m_cb.sseBin(0x5CU, 0U, 1U, false);
                        m_cb.movdGpXmm(kRax, 0U);
                        m_cb.movMR32(kRbp, cofSlot + static_cast<int32_t>(r * 16U + c * 4U), kRax);
                    }
                }
                m_cb.sseIntBin(0xEFU, 0U, 0U);
                for (uint32_t c = 0U; c < 3U; ++c) {
                    loadM(1U, c, 0U);
                    m_cb.movRM32(kRax, kRbp, cofSlot + static_cast<int32_t>(c * 4U));
                    m_cb.movdXmmGp(2U, kRax);
                    m_cb.sseBin(0x59U, 1U, 2U, false);
                    m_cb.sseBin(0x58U, 0U, 1U, false);
                }
                m_cb.movRI32(kRax, 0x3F800000U);
                m_cb.movdXmmGp(1U, kRax);
                m_cb.sseBin(0x5EU, 1U, 0U, false);
                m_cb.movdGpXmm(kRax, 1U);
                m_cb.movMR32(kRbp, invDetSlot, kRax);
                for (uint32_t c = 0U; c < 3U; ++c) {
                    for (uint32_t r = 0U; r < 3U; ++r) {
                        const int32_t off = static_cast<int32_t>(c * 16U + r * 4U);
                        m_cb.movRM32(kRax, kRbp, cofSlot + off);
                        m_cb.movdXmmGp(0U, kRax);
                        m_cb.movRM32(kRax, kRbp, invDetSlot);
                        m_cb.movdXmmGp(1U, kRax);
                        m_cb.sseBin(0x59U, 0U, 1U, false);
                        m_cb.movdGpXmm(kRax, 0U);
                        m_cb.movMR32(kRbp, outSlot + off, kRax);
                    }
                }
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            const int32_t cofSlot = allocSlot(64U, 16U);
            const int32_t invDetSlot = allocSlot(8U, 16U);
            for (uint32_t c = 0U; c < 4U; ++c) {
                uint32_t cs[3];
                uint32_t ci = 0U;
                for (uint32_t k = 0U; k < 4U; ++k) {
                    if (k != c) {
                        cs[ci++] = k;
                    }
                }
                for (uint32_t r = 0U; r < 4U; ++r) {
                    uint32_t rs[3];
                    uint32_t ri = 0U;
                    for (uint32_t k = 0U; k < 4U; ++k) {
                        if (k != r) {
                            rs[ri++] = k;
                        }
                    }
                    const int32_t accSlot = allocSlot(16U, 16U);
                    m_cb.sseIntBin(0xEFU, 0U, 0U);
                    m_cb.movupsStore(kRbp, accSlot, 0U);
                    const uint32_t p1[3] = {1U, 0U, 0U};
                    const uint32_t p2[3] = {2U, 2U, 1U};
                    for (uint32_t i = 0U; i < 3U; ++i) {
                        loadM(0U, cs[p1[i]], rs[1]);
                        loadM(1U, cs[p2[i]], rs[2]);
                        m_cb.sseBin(0x59U, 0U, 1U, false);
                        loadM(1U, cs[p2[i]], rs[1]);
                        loadM(2U, cs[p1[i]], rs[2]);
                        m_cb.sseBin(0x59U, 1U, 2U, false);
                        m_cb.sseBin(0x5CU, 0U, 1U, false);
                        loadM(1U, cs[i], rs[0]);
                        m_cb.sseBin(0x59U, 0U, 1U, false);
                        m_cb.movupsLoad(1U, kRbp, accSlot);
                        m_cb.sseBin((i == 1U) ? 0x5CU : 0x58U, 1U, 0U, false);
                        m_cb.movupsStore(kRbp, accSlot, 1U);
                    }
                    m_cb.movRM32(kRax, kRbp, accSlot);
                    if (((c + r) & 1U) != 0U) {
                        m_cb.movRI32(kR11, 0x80000000U);
                        m_cb.xorRR(kRax, kR11, false);
                    }
                    m_cb.movMR32(kRbp, cofSlot + static_cast<int32_t>(r * 16U + c * 4U), kRax);
                }
            }
            m_cb.sseIntBin(0xEFU, 0U, 0U);
            for (uint32_t c = 0U; c < 4U; ++c) {
                loadM(1U, c, 0U);
                m_cb.movRM32(kRax, kRbp, cofSlot + static_cast<int32_t>(c * 4U));
                m_cb.movdXmmGp(2U, kRax);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.sseBin(0x58U, 0U, 1U, false);
            }
            m_cb.movRI32(kRax, 0x3F800000U);
            m_cb.movdXmmGp(1U, kRax);
            m_cb.sseBin(0x5EU, 1U, 0U, false);
            m_cb.movdGpXmm(kRax, 1U);
            m_cb.movMR32(kRbp, invDetSlot, kRax);
            for (uint32_t c = 0U; c < 4U; ++c) {
                for (uint32_t r = 0U; r < 4U; ++r) {
                    const int32_t off = static_cast<int32_t>(c * 16U + r * 4U);
                    m_cb.movRM32(kRax, kRbp, cofSlot + off);
                    m_cb.movdXmmGp(0U, kRax);
                    m_cb.movRM32(kRax, kRbp, invDetSlot);
                    m_cb.movdXmmGp(1U, kRax);
                    m_cb.sseBin(0x59U, 0U, 1U, false);
                    m_cb.movdGpXmm(kRax, 0U);
                    m_cb.movMR32(kRbp, outSlot + off, kRax);
                }
            }
            m_cb.leaRM(kRax, kRbp, outSlot);
            return true;
        }

        if (mop == GpuMathOp::Any || mop == GpuMathOp::All) {
            const uint32_t lanes = m_sema.types.simdVecInfo(argTys[0]).lanes;
            const uint32_t mask = (lanes == 2U) ? 0x00000101U : ((lanes == 3U) ? 0x00010101U : 0x01010101U);
            m_cb.movRM32(kRax, kRbp, argSlots[0]);
            m_cb.movRI32(kR10, mask);
            m_cb.andRR(kRax, kR10, false);
            if (mop == GpuMathOp::Any) {
                m_cb.testRR(kRax, kRax, false);
                m_cb.setcc(kCcNe, kRax);
            } else {
                m_cb.cmpRR(kRax, kR10, false);
                m_cb.setcc(kCcE, kRax);
            }
            m_cb.movzxR64R8(kRax, kRax);
            return true;
        }

        if (mop == GpuMathOp::Select) {
            const bool condIsVec = m_sema.types.isBoolVec(argTys[0]);
            if (resIsVec) {
                const uint32_t elemSz = typeSize(resElemTy);
                const int32_t outSlot = allocSlot(16U, 16U);
                m_cb.leaRM(kR10, kRbp, outSlot);
                memzeroConst(kR10, 16U);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    const uint32_t falseLbl = m_cb.newLabel();
                    const uint32_t nextLbl = m_cb.newLabel();
                    m_cb.movzxRM8(kR10, kRbp, argSlots[0] + (condIsVec ? static_cast<int32_t>(l) : 0));
                    m_cb.testRR(kR10, kR10, false);
                    m_cb.jccLabel(kCcE, falseLbl);
                    const int32_t off = static_cast<int32_t>(l * elemSz);
                    if (elemSz == 1U) {
                        m_cb.movzxRM8(kRax, kRbp, argSlots[1] + off);
                        m_cb.movMR8(kRbp, outSlot + off, kRax);
                    } else {
                        m_cb.movRM32(kRax, kRbp, argSlots[1] + off);
                        m_cb.movMR32(kRbp, outSlot + off, kRax);
                    }
                    m_cb.jmpLabel(nextLbl);
                    m_cb.bindLabel(falseLbl);
                    if (elemSz == 1U) {
                        m_cb.movzxRM8(kRax, kRbp, argSlots[2] + off);
                        m_cb.movMR8(kRbp, outSlot + off, kRax);
                    } else {
                        m_cb.movRM32(kRax, kRbp, argSlots[2] + off);
                        m_cb.movMR32(kRbp, outSlot + off, kRax);
                    }
                    m_cb.bindLabel(nextLbl);
                }
                m_cb.movupsLoad(0U, kRbp, outSlot);
                return true;
            }
            const uint32_t falseLbl = m_cb.newLabel();
            const uint32_t doneLbl = m_cb.newLabel();
            m_cb.movzxRM8(kR10, kRbp, argSlots[0]);
            m_cb.testRR(kR10, kR10, false);
            m_cb.jccLabel(kCcE, falseLbl);
            loadTyped(kRbp, argSlots[1], resBaseTy);
            m_cb.jmpLabel(doneLbl);
            m_cb.bindLabel(falseLbl);
            loadTyped(kRbp, argSlots[2], resBaseTy);
            m_cb.bindLabel(doneLbl);
            return true;
        }

        if (mop == GpuMathOp::Dot || mop == GpuMathOp::Length || mop == GpuMathOp::Distance) {
            const uint32_t n0 = isSimdVec(argTys[0]) ? m_sema.types.simdVecInfo(argTys[0]).lanes : 1U;
            m_cb.sseIntBin(0xEFU, 0U, 0U);
            for (uint32_t l = 0U; l < n0; ++l) {
                loadF32Lane(1U, 0U, l);
                if (mop == GpuMathOp::Dot) {
                    loadF32Lane(2U, 1U, l);
                    m_cb.sseBin(0x59U, 1U, 2U, false);
                } else if (mop == GpuMathOp::Length) {
                    m_cb.sseBin(0x59U, 1U, 1U, false);
                } else {
                    loadF32Lane(2U, 1U, l);
                    m_cb.sseBin(0x5CU, 1U, 2U, false);
                    m_cb.sseBin(0x59U, 1U, 1U, false);
                }
                m_cb.sseBin(0x58U, 0U, 1U, false);
            }
            if (mop != GpuMathOp::Dot) {
                m_cb.sseBin(0x51U, 0U, 0U, false);
            }
            return true;
        }

        if (mop == GpuMathOp::Normalize) {
            const int32_t outSlot = allocSlot(16U, 16U);
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, 16U);
            m_cb.sseIntBin(0xEFU, 2U, 2U);
            for (uint32_t l = 0U; l < resLanes; ++l) {
                loadF32Lane(1U, 0U, l);
                m_cb.sseBin(0x59U, 1U, 1U, false);
                m_cb.sseBin(0x58U, 2U, 1U, false);
            }
            m_cb.sseBin(0x51U, 2U, 2U, false);
            for (uint32_t l = 0U; l < resLanes; ++l) {
                loadF32Lane(0U, 0U, l);
                m_cb.sseBin(0x5EU, 0U, 2U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(l * 4U), kRax);
            }
            m_cb.movupsLoad(0U, kRbp, outSlot);
            return true;
        }

        if (mop == GpuMathOp::Cross) {
            const int32_t outSlot = allocSlot(16U, 16U);
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, 16U);
            const uint32_t a1[3] = {1U, 2U, 0U};
            const uint32_t b1[3] = {2U, 0U, 1U};
            for (uint32_t l = 0U; l < 3U; ++l) {
                loadF32Lane(0U, 0U, a1[l]);
                loadF32Lane(1U, 1U, b1[l]);
                m_cb.sseBin(0x59U, 0U, 1U, false);
                loadF32Lane(1U, 0U, b1[l]);
                loadF32Lane(2U, 1U, a1[l]);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.sseBin(0x5CU, 0U, 1U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(l * 4U), kRax);
            }
            m_cb.movupsLoad(0U, kRbp, outSlot);
            return true;
        }

        if (mop == GpuMathOp::Reflect || mop == GpuMathOp::FaceForward || mop == GpuMathOp::Refract) {
            const int32_t outSlot = allocSlot(16U, 16U);
            const int32_t dotSlot = allocSlot(8U, 16U);
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, 16U);
            const size_t dotA = (mop == GpuMathOp::FaceForward) ? 2U : 1U;
            const size_t dotB = (mop == GpuMathOp::FaceForward) ? 1U : 0U;
            m_cb.sseIntBin(0xEFU, 0U, 0U);
            for (uint32_t l = 0U; l < resLanes; ++l) {
                loadF32Lane(1U, dotA, l);
                loadF32Lane(2U, dotB, l);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.sseBin(0x58U, 0U, 1U, false);
            }
            m_cb.movdGpXmm(kRax, 0U);
            m_cb.movMR32(kRbp, dotSlot, kRax);
            if (mop == GpuMathOp::Reflect) {
                m_cb.movRI32(kRax, 0x40000000U);
                m_cb.movdXmmGp(2U, kRax);
                m_cb.sseBin(0x59U, 2U, 0U, false);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    loadF32Lane(0U, 0U, l);
                    loadF32Lane(1U, 1U, l);
                    m_cb.sseBin(0x59U, 1U, 2U, false);
                    m_cb.sseBin(0x5CU, 0U, 1U, false);
                    m_cb.movdGpXmm(kRax, 0U);
                    m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(l * 4U), kRax);
                }
            } else if (mop == GpuMathOp::FaceForward) {
                const uint32_t negLbl = m_cb.newLabel();
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.sseIntBin(0xEFU, 1U, 1U);
                m_cb.ucomis(1U, 0U, false);
                m_cb.jccLabel(kCcA, negLbl);
                m_cb.movRI32(kR11, 0x80000000U);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    m_cb.movRM32(kRax, kRbp, argSlots[0] + static_cast<int32_t>(l * 4U));
                    m_cb.xorRR(kRax, kR11, false);
                    m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(l * 4U), kRax);
                }
                m_cb.jmpLabel(doneLbl);
                m_cb.bindLabel(negLbl);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    m_cb.movRM32(kRax, kRbp, argSlots[0] + static_cast<int32_t>(l * 4U));
                    m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(l * 4U), kRax);
                }
                m_cb.bindLabel(doneLbl);
            } else {
                const int32_t coeffSlot = allocSlot(8U, 16U);
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.movRM32(kRax, kRbp, dotSlot);
                m_cb.movdXmmGp(0U, kRax);
                m_cb.sseBin(0x59U, 0U, 0U, false);
                m_cb.movRI32(kRax, 0x3F800000U);
                m_cb.movdXmmGp(1U, kRax);
                m_cb.sseBin(0x5CU, 1U, 0U, false);
                loadF32Lane(2U, 2U, 0U);
                m_cb.sseBin(0x59U, 2U, 2U, false);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.movRI32(kRax, 0x3F800000U);
                m_cb.movdXmmGp(0U, kRax);
                m_cb.sseBin(0x5CU, 0U, 1U, false);
                m_cb.sseIntBin(0xEFU, 1U, 1U);
                m_cb.ucomis(1U, 0U, false);
                m_cb.jccLabel(kCcA, doneLbl);
                m_cb.sseBin(0x51U, 0U, 0U, false);
                loadF32Lane(1U, 2U, 0U);
                m_cb.movRM32(kRax, kRbp, dotSlot);
                m_cb.movdXmmGp(2U, kRax);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.sseBin(0x58U, 0U, 1U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, coeffSlot, kRax);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    loadF32Lane(0U, 0U, l);
                    loadF32Lane(1U, 2U, 0U);
                    m_cb.sseBin(0x59U, 0U, 1U, false);
                    loadF32Lane(1U, 1U, l);
                    m_cb.movRM32(kRax, kRbp, coeffSlot);
                    m_cb.movdXmmGp(2U, kRax);
                    m_cb.sseBin(0x59U, 1U, 2U, false);
                    m_cb.sseBin(0x5CU, 0U, 1U, false);
                    m_cb.movdGpXmm(kRax, 0U);
                    m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(l * 4U), kRax);
                }
                m_cb.bindLabel(doneLbl);
            }
            if (resIsVec) {
                m_cb.movupsLoad(0U, kRbp, outSlot);
            } else {
                loadTyped(kRbp, outSlot, resBaseTy);
            }
            return true;
        }

        if (mop == GpuMathOp::PackUnorm4x8 || mop == GpuMathOp::PackSnorm4x8 || mop == GpuMathOp::PackUnorm2x16
            || mop == GpuMathOp::PackSnorm2x16 || mop == GpuMathOp::PackHalf2x16) {
            const int32_t accSlot = allocSlot(8U, 16U);
            m_cb.xorRR(kRax, kRax, false);
            m_cb.movMR32(kRbp, accSlot, kRax);
            if (mop == GpuMathOp::PackHalf2x16) {
                m_cb.movRM32(kR10, kRbp, argSlots[0]);
                emitF32ToF16();
                m_cb.movMR32(kRbp, accSlot, kRax);
                m_cb.movRM32(kR10, kRbp, argSlots[0] + 4);
                emitF32ToF16();
                m_cb.shlRI8(kRax, 16U, false);
                m_cb.movRM32(kR10, kRbp, accSlot);
                m_cb.orRR(kRax, kR10, false);
                return true;
            }
            const bool is4x8 = (mop == GpuMathOp::PackUnorm4x8 || mop == GpuMathOp::PackSnorm4x8);
            const bool isSignedNorm = (mop == GpuMathOp::PackSnorm4x8 || mop == GpuMathOp::PackSnorm2x16);
            const uint32_t cnt = is4x8 ? 4U : 2U;
            const uint32_t shift = is4x8 ? 8U : 16U;
            const uint32_t scaleBits =
                is4x8 ? (isSignedNorm ? 0x42FE0000U : 0x437F0000U) : (isSignedNorm ? 0x46FFFE00U : 0x477FFF00U);
            const uint32_t loBits = isSignedNorm ? 0xBF800000U : 0x00000000U;
            const uint32_t mask = is4x8 ? 0xFFU : 0xFFFFU;
            for (uint32_t l = 0U; l < cnt; ++l) {
                loadF32Lane(0U, 0U, l);
                m_cb.movRI32(kR10, loBits);
                m_cb.movdXmmGp(1U, kR10);
                emitScalarFMinMax(true, false);
                m_cb.movRI32(kR10, 0x3F800000U);
                m_cb.movdXmmGp(1U, kR10);
                emitScalarFMinMax(false, false);
                m_cb.movRI32(kR10, scaleBits);
                m_cb.movdXmmGp(1U, kR10);
                m_cb.sseBin(0x59U, 0U, 1U, false);
                emitScalarRoundF32();
                m_cb.cvtts2si(kRax, 0U, false, false);
                m_cb.movRI32(kR10, mask);
                m_cb.andRR(kRax, kR10, false);
                if (l > 0U) {
                    m_cb.shlRI8(kRax, static_cast<uint8_t>(l * shift), false);
                }
                m_cb.movRM32(kR10, kRbp, accSlot);
                m_cb.orRR(kR10, kRax, false);
                m_cb.movMR32(kRbp, accSlot, kR10);
            }
            m_cb.movRM32(kRax, kRbp, accSlot);
            return true;
        }

        if (mop == GpuMathOp::UnpackUnorm4x8 || mop == GpuMathOp::UnpackSnorm4x8 || mop == GpuMathOp::UnpackUnorm2x16
            || mop == GpuMathOp::UnpackSnorm2x16 || mop == GpuMathOp::UnpackHalf2x16) {
            const int32_t outSlot = allocSlot(16U, 16U);
            m_cb.leaRM(kR10, kRbp, outSlot);
            memzeroConst(kR10, 16U);
            if (mop == GpuMathOp::UnpackHalf2x16) {
                m_cb.movRM32(kR10, kRbp, argSlots[0]);
                m_cb.movRI32(kR11, 0xFFFFU);
                m_cb.andRR(kR10, kR11, false);
                emitF16ToF32();
                m_cb.movMR32(kRbp, outSlot, kRax);
                m_cb.movRM32(kR10, kRbp, argSlots[0]);
                m_cb.shrRI8(kR10, 16U, false);
                emitF16ToF32();
                m_cb.movMR32(kRbp, outSlot + 4, kRax);
                m_cb.movupsLoad(0U, kRbp, outSlot);
                return true;
            }
            const bool is4x8 = (mop == GpuMathOp::UnpackUnorm4x8 || mop == GpuMathOp::UnpackSnorm4x8);
            const bool isSignedNorm = (mop == GpuMathOp::UnpackSnorm4x8 || mop == GpuMathOp::UnpackSnorm2x16);
            const uint32_t cnt = is4x8 ? 4U : 2U;
            const uint32_t shift = is4x8 ? 8U : 16U;
            const uint32_t divBits =
                is4x8 ? (isSignedNorm ? 0x42FE0000U : 0x437F0000U) : (isSignedNorm ? 0x46FFFE00U : 0x477FFF00U);
            for (uint32_t l = 0U; l < cnt; ++l) {
                m_cb.movRM32(kRax, kRbp, argSlots[0]);
                if (l > 0U) {
                    m_cb.shrRI8(kRax, static_cast<uint8_t>(l * shift), false);
                }
                if (isSignedNorm) {
                    if (is4x8) {
                        m_cb.movsxR64R8(kRax, kRax);
                    } else {
                        m_cb.movsxR64R16(kRax, kRax);
                    }
                    m_cb.cvtsi2s(0U, kRax, true, false);
                } else {
                    if (is4x8) {
                        m_cb.movzxR64R8(kRax, kRax);
                    } else {
                        m_cb.movzxR64R16(kRax, kRax);
                    }
                    m_cb.cvtsi2s(0U, kRax, true, false);
                }
                m_cb.movRI32(kR10, divBits);
                m_cb.movdXmmGp(1U, kR10);
                m_cb.sseBin(0x5EU, 0U, 1U, false);
                if (isSignedNorm) {
                    m_cb.movRI32(kR10, 0xBF800000U);
                    m_cb.movdXmmGp(1U, kR10);
                    emitScalarFMinMax(true, false);
                }
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + static_cast<int32_t>(l * 4U), kRax);
            }
            m_cb.movupsLoad(0U, kRbp, outSlot);
            return true;
        }

        const int32_t outSlot = allocSlot(16U, 16U);
        m_cb.leaRM(kR10, kRbp, outSlot);
        memzeroConst(kR10, 16U);
        const uint32_t outElemSz = typeSize(resElemTy);
        for (uint32_t l = 0U; l < resLanes; ++l) {
            const int32_t outOff = static_cast<int32_t>(l * outElemSz);
            switch (mop) {
            case GpuMathOp::Abs:
                if (resIsFloat) {
                    loadU32Lane(kRax, 0U, l);
                    m_cb.movRI32(kR10, 0x7FFFFFFFU);
                    m_cb.andRR(kRax, kR10, false);
                    m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                } else if (resIsSigned) {
                    loadU32Lane(kRax, 0U, l);
                    const uint32_t nonNeg = m_cb.newLabel();
                    const uint32_t doneL = m_cb.newLabel();
                    m_cb.testRR(kRax, kRax, false);
                    m_cb.jccLabel(kCcGe, nonNeg);
                    m_cb.movRI32(kR10, 0x80000000U);
                    m_cb.cmpRR(kRax, kR10, false);
                    const uint32_t notMin = m_cb.newLabel();
                    m_cb.jccLabel(kCcNe, notMin);
                    m_cb.movRI32(kRax, 0x7FFFFFFFU);
                    m_cb.jmpLabel(doneL);
                    m_cb.bindLabel(notMin);
                    m_cb.negR(kRax, false);
                    m_cb.bindLabel(nonNeg);
                    m_cb.bindLabel(doneL);
                    m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                } else {
                    loadU32Lane(kRax, 0U, l);
                    m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                }
                break;
            case GpuMathOp::Floor:
            case GpuMathOp::Ceil:
            case GpuMathOp::Trunc: {
                loadF32Lane(0U, 0U, l);
                const uint8_t rm = (mop == GpuMathOp::Floor) ? 0x09U : ((mop == GpuMathOp::Ceil) ? 0x0AU : 0x0BU);
                m_cb.roundScalar(0U, 0U, rm, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            }
            case GpuMathOp::Round:
                loadF32Lane(0U, 0U, l);
                emitScalarRoundF32();
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            case GpuMathOp::Fract:
                loadF32Lane(0U, 0U, l);
                m_cb.roundScalar(1U, 0U, 0x09U, false);
                m_cb.sseBin(0x5CU, 0U, 1U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            case GpuMathOp::Sqrt:
                loadF32Lane(0U, 0U, l);
                m_cb.sseBin(0x51U, 0U, 0U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            case GpuMathOp::InverseSqrt:
                loadF32Lane(1U, 0U, l);
                m_cb.sseBin(0x51U, 1U, 1U, false);
                m_cb.movRI32(kRax, 0x3F800000U);
                m_cb.movdXmmGp(0U, kRax);
                m_cb.sseBin(0x5EU, 0U, 1U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            case GpuMathOp::Radians:
            case GpuMathOp::Degrees:
                loadF32Lane(0U, 0U, l);
                m_cb.movRI32(kRax, (mop == GpuMathOp::Radians) ? 0x3C8EFA35U : 0x42652EE1U);
                m_cb.movdXmmGp(1U, kRax);
                m_cb.sseBin(0x59U, 0U, 1U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            case GpuMathOp::Sign:
                if (resIsFloat) {
                    const uint32_t posLbl = m_cb.newLabel();
                    const uint32_t negLbl = m_cb.newLabel();
                    const uint32_t doneL = m_cb.newLabel();
                    loadF32Lane(0U, 0U, l);
                    m_cb.sseIntBin(0xEFU, 1U, 1U);
                    m_cb.ucomis(0U, 1U, false);
                    m_cb.jccLabel(kCcA, posLbl);
                    m_cb.ucomis(1U, 0U, false);
                    m_cb.jccLabel(kCcA, negLbl);
                    m_cb.xorRR(kRax, kRax, false);
                    m_cb.jmpLabel(doneL);
                    m_cb.bindLabel(posLbl);
                    m_cb.movRI32(kRax, 0x3F800000U);
                    m_cb.jmpLabel(doneL);
                    m_cb.bindLabel(negLbl);
                    m_cb.movRI32(kRax, 0xBF800000U);
                    m_cb.bindLabel(doneL);
                    m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                } else {
                    const uint32_t posLbl = m_cb.newLabel();
                    const uint32_t negLbl = m_cb.newLabel();
                    const uint32_t doneL = m_cb.newLabel();
                    loadU32Lane(kR10, 0U, l);
                    m_cb.testRR(kR10, kR10, false);
                    m_cb.jccLabel(kCcG, posLbl);
                    m_cb.jccLabel(kCcL, negLbl);
                    m_cb.xorRR(kRax, kRax, false);
                    m_cb.jmpLabel(doneL);
                    m_cb.bindLabel(posLbl);
                    m_cb.movRI32(kRax, 1U);
                    m_cb.jmpLabel(doneL);
                    m_cb.bindLabel(negLbl);
                    m_cb.movRI32(kRax, 0xFFFFFFFFU);
                    m_cb.bindLabel(doneL);
                    m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                }
                break;
            case GpuMathOp::Min:
            case GpuMathOp::Max:
                if (resIsFloat) {
                    loadF32Lane(0U, 0U, l);
                    loadF32Lane(1U, 1U, l);
                    emitScalarFMinMax(mop == GpuMathOp::Max, false);
                    m_cb.movdGpXmm(kRax, 0U);
                    m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                } else {
                    loadU32Lane(kRax, 0U, l);
                    loadU32Lane(kR10, 1U, l);
                    m_cb.cmpRR(kRax, kR10, false);
                    const uint8_t takeR10 =
                        (mop == GpuMathOp::Min) ? (resIsSigned ? kCcG : kCcA) : (resIsSigned ? kCcL : kCcB);
                    m_cb.cmovcc(takeR10, kRax, kR10, false);
                    m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                }
                break;
            case GpuMathOp::Clamp:
                if (resIsFloat) {
                    loadF32Lane(0U, 0U, l);
                    loadF32Lane(1U, 1U, l);
                    emitScalarFMinMax(true, false);
                    loadF32Lane(1U, 2U, l);
                    emitScalarFMinMax(false, false);
                    m_cb.movdGpXmm(kRax, 0U);
                    m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                } else {
                    loadU32Lane(kRax, 0U, l);
                    loadU32Lane(kR10, 1U, l);
                    m_cb.cmpRR(kRax, kR10, false);
                    m_cb.cmovcc(resIsSigned ? kCcL : kCcB, kRax, kR10, false);
                    loadU32Lane(kR10, 2U, l);
                    m_cb.cmpRR(kRax, kR10, false);
                    m_cb.cmovcc(resIsSigned ? kCcG : kCcA, kRax, kR10, false);
                    m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                }
                break;
            case GpuMathOp::Step: {
                const uint32_t zeroL = m_cb.newLabel();
                const uint32_t doneL = m_cb.newLabel();
                loadF32Lane(0U, 0U, l);
                loadF32Lane(1U, 1U, l);
                m_cb.ucomis(0U, 1U, false);
                m_cb.jccLabel(kCcA, zeroL);
                m_cb.movRI32(kRax, 0x3F800000U);
                m_cb.jmpLabel(doneL);
                m_cb.bindLabel(zeroL);
                m_cb.xorRR(kRax, kRax, false);
                m_cb.bindLabel(doneL);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            }
            case GpuMathOp::Mix:
                loadF32Lane(0U, 0U, l);
                loadF32Lane(1U, 1U, l);
                loadF32Lane(2U, 2U, l);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.movRI32(kRax, 0x3F800000U);
                m_cb.movdXmmGp(3U, kRax);
                m_cb.sseBin(0x5CU, 3U, 2U, false);
                m_cb.sseBin(0x59U, 0U, 3U, false);
                m_cb.sseBin(0x58U, 0U, 1U, false);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            case GpuMathOp::SmoothStep:
                loadF32Lane(0U, 2U, l);
                loadF32Lane(1U, 0U, l);
                loadF32Lane(2U, 1U, l);
                m_cb.sseBin(0x5CU, 0U, 1U, false);
                m_cb.sseBin(0x5CU, 2U, 1U, false);
                m_cb.sseBin(0x5EU, 0U, 2U, false);
                m_cb.sseIntBin(0xEFU, 1U, 1U);
                emitScalarFMinMax(true, false);
                m_cb.movRI32(kRax, 0x3F800000U);
                m_cb.movdXmmGp(1U, kRax);
                emitScalarFMinMax(false, false);
                m_cb.movapsRR(1U, 0U);
                m_cb.sseBin(0x59U, 1U, 0U, false);
                m_cb.movRI32(kRax, 0x40000000U);
                m_cb.movdXmmGp(2U, kRax);
                m_cb.sseBin(0x59U, 0U, 2U, false);
                m_cb.movRI32(kRax, 0x40400000U);
                m_cb.movdXmmGp(2U, kRax);
                m_cb.sseBin(0x5CU, 2U, 0U, false);
                m_cb.sseBin(0x59U, 1U, 2U, false);
                m_cb.movdGpXmm(kRax, 1U);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            case GpuMathOp::Fma: {
                const int32_t aTmp = allocSlot(4U, 4U);
                const int32_t bTmp = allocSlot(4U, 4U);
                const int32_t cTmp = allocSlot(4U, 4U);
                loadU32Lane(kRax, 0U, l);
                m_cb.movMR32(kRbp, aTmp, kRax);
                loadU32Lane(kRax, 1U, l);
                m_cb.movMR32(kRbp, bTmp, kRax);
                loadU32Lane(kRax, 2U, l);
                m_cb.movMR32(kRbp, cTmp, kRax);
                emitSoftFmaF32(aTmp, bTmp, cTmp);
                m_cb.movdGpXmm(kRax, 0U);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            }
            case GpuMathOp::Clz: {
                const uint32_t zeroL = m_cb.newLabel();
                const uint32_t doneL = m_cb.newLabel();
                loadU32Lane(kR10, 0U, l);
                m_cb.testRR(kR10, kR10, false);
                m_cb.jccLabel(kCcE, zeroL);
                m_cb.bsrRR(kR11, kR10, false);
                m_cb.movRI32(kRax, 31U);
                m_cb.subRR(kRax, kR11, false);
                m_cb.jmpLabel(doneL);
                m_cb.bindLabel(zeroL);
                m_cb.movRI32(kRax, 32U);
                m_cb.bindLabel(doneL);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            }
            case GpuMathOp::Ctz: {
                const uint32_t zeroL = m_cb.newLabel();
                const uint32_t doneL = m_cb.newLabel();
                loadU32Lane(kR10, 0U, l);
                m_cb.testRR(kR10, kR10, false);
                m_cb.jccLabel(kCcE, zeroL);
                m_cb.bsfRR(kRax, kR10, false);
                m_cb.jmpLabel(doneL);
                m_cb.bindLabel(zeroL);
                m_cb.movRI32(kRax, 32U);
                m_cb.bindLabel(doneL);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            }
            case GpuMathOp::Popcnt: {
                loadU32Lane(kRax, 0U, l);
                m_cb.movRR(kR10, kRax, false);
                m_cb.shrRI8(kR10, 1U, false);
                m_cb.movRI32(kR11, 0x55555555U);
                m_cb.andRR(kR10, kR11, false);
                m_cb.subRR(kRax, kR10, false);
                m_cb.movRR(kR10, kRax, false);
                m_cb.shrRI8(kR10, 2U, false);
                m_cb.movRI32(kR11, 0x33333333U);
                m_cb.andRR(kRax, kR11, false);
                m_cb.andRR(kR10, kR11, false);
                m_cb.addRR(kRax, kR10, false);
                m_cb.movRR(kR10, kRax, false);
                m_cb.shrRI8(kR10, 4U, false);
                m_cb.addRR(kRax, kR10, false);
                m_cb.movRI32(kR11, 0x0F0F0F0FU);
                m_cb.andRR(kRax, kR11, false);
                m_cb.movRI32(kR11, 0x01010101U);
                m_cb.imulRR(kRax, kR11, false);
                m_cb.shrRI8(kRax, 24U, false);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            }
            case GpuMathOp::ReverseBits: {
                loadU32Lane(kR10, 0U, l);
                m_cb.xorRR(kRax, kRax, false);
                m_cb.movRI32(kRcx, 32U);
                const uint32_t revLoop = m_cb.newLabel();
                m_cb.bindLabel(revLoop);
                m_cb.shlRI8(kRax, 1U, false);
                m_cb.movRR(kR11, kR10, false);
                m_cb.andRI8(kR11, 1U, false);
                m_cb.orRR(kRax, kR11, false);
                m_cb.shrRI8(kR10, 1U, false);
                m_cb.subRI32(kRcx, 1);
                m_cb.jccLabel(kCcNe, revLoop);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            }
            case GpuMathOp::BitfieldExtract: {
                const uint32_t zeroL = m_cb.newLabel();
                const uint32_t fullL = m_cb.newLabel();
                const uint32_t doneL = m_cb.newLabel();
                loadU32Lane(kRax, 0U, l);
                m_cb.movRM32(kRcx, kRbp, argSlots[1]);
                m_cb.movRM32(kR10, kRbp, argSlots[2]);
                m_cb.testRR(kR10, kR10, false);
                m_cb.jccLabel(kCcE, zeroL);
                m_cb.movRI32(kR11, 32U);
                m_cb.cmpRR(kRcx, kR11, false);
                m_cb.jccLabel(kCcAe, zeroL);
                m_cb.cmpRR(kR10, kR11, false);
                m_cb.jccLabel(kCcAe, fullL);
                if (resIsSigned) {
                    m_cb.movRR(kRdx, kRcx, false);
                    m_cb.addRR(kRdx, kR10, false);
                    m_cb.cmpRR(kRdx, kR11, false);
                    const uint32_t noClamp = m_cb.newLabel();
                    m_cb.jccLabel(kCcBe, noClamp);
                    m_cb.movRI32(kR10, 32U);
                    m_cb.subRR(kR10, kRcx, false);
                    m_cb.bindLabel(noClamp);
                    m_cb.movRI32(kRdx, 32U);
                    m_cb.subRR(kRdx, kRcx, false);
                    m_cb.subRR(kRdx, kR10, false);
                    m_cb.movRR(kRcx, kRdx, false);
                    m_cb.shlCl(kRax, false);
                    m_cb.movRI32(kRcx, 32U);
                    m_cb.subRR(kRcx, kR10, false);
                    m_cb.sarCl(kRax, false);
                } else {
                    m_cb.shrCl(kRax, false);
                    m_cb.movRR(kRcx, kR10, false);
                    m_cb.movRI32(kR11, 1U);
                    m_cb.shlCl(kR11, false);
                    m_cb.subRI32(kR11, 1);
                    m_cb.andRR(kRax, kR11, false);
                }
                m_cb.jmpLabel(doneL);
                m_cb.bindLabel(fullL);
                if (resIsSigned) {
                    m_cb.sarCl(kRax, false);
                } else {
                    m_cb.shrCl(kRax, false);
                }
                m_cb.jmpLabel(doneL);
                m_cb.bindLabel(zeroL);
                m_cb.xorRR(kRax, kRax, false);
                m_cb.bindLabel(doneL);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            }
            case GpuMathOp::BitfieldInsert: {
                const uint32_t doneL = m_cb.newLabel();
                const uint32_t maskFull = m_cb.newLabel();
                const uint32_t haveMask = m_cb.newLabel();
                loadU32Lane(kRax, 0U, l);
                loadU32Lane(kRdx, 1U, l);
                m_cb.movRM32(kRcx, kRbp, argSlots[2]);
                m_cb.movRM32(kR10, kRbp, argSlots[3]);
                m_cb.testRR(kR10, kR10, false);
                m_cb.jccLabel(kCcE, doneL);
                m_cb.movRI32(kR11, 32U);
                m_cb.cmpRR(kRcx, kR11, false);
                m_cb.jccLabel(kCcAe, doneL);
                m_cb.cmpRR(kR10, kR11, false);
                m_cb.jccLabel(kCcAe, maskFull);
                m_cb.pushAligned(kRcx);
                m_cb.movRR(kRcx, kR10, false);
                m_cb.movRI32(kR11, 1U);
                m_cb.shlCl(kR11, false);
                m_cb.subRI32(kR11, 1);
                m_cb.popAligned(kRcx);
                m_cb.jmpLabel(haveMask);
                m_cb.bindLabel(maskFull);
                m_cb.movRI32(kR11, 0xFFFFFFFFU);
                m_cb.bindLabel(haveMask);
                m_cb.andRR(kRdx, kR11, false);
                m_cb.shlCl(kRdx, false);
                m_cb.shlCl(kR11, false);
                m_cb.notR(kR11, false);
                m_cb.andRR(kRax, kR11, false);
                m_cb.orRR(kRax, kRdx, false);
                m_cb.bindLabel(doneL);
                m_cb.movMR32(kRbp, outSlot + outOff, kRax);
                break;
            }
            case GpuMathOp::IsNan:
                loadF32Lane(0U, 0U, l);
                m_cb.ucomis(0U, 0U, false);
                m_cb.setcc(kCcP, kRax);
                m_cb.movMR8(kRbp, outSlot + outOff, kRax);
                break;
            case GpuMathOp::IsInf:
                loadU32Lane(kRax, 0U, l);
                m_cb.movRI32(kR10, 0x7FFFFFFFU);
                m_cb.andRR(kRax, kR10, false);
                m_cb.movRI32(kR10, 0x7F800000U);
                m_cb.cmpRR(kRax, kR10, false);
                m_cb.setcc(kCcE, kRax);
                m_cb.movMR8(kRbp, outSlot + outOff, kRax);
                break;
            default:
                fail(m_ast.spans[id], "unsupported gpu math operation in x86-64 lowering");
                return false;
            }
        }

        if (resIsVec) {
            m_cb.movupsLoad(0U, kRbp, outSlot);
        } else {
            loadTyped(kRbp, outSlot, resBaseTy);
        }
        return true;
    }

    bool emitKernelDispatchCpu(NodeId id, uint32_t kIdx, uint32_t argStart, uint32_t argCount)
    {
        if (kIdx >= m_sema.kernels.size() || argCount < 2U) {
            fail(m_ast.spans[id], "invalid Shader.dispatch_cpu call in x86-64 lowering");
            return false;
        }
        const auto& ki = m_sema.kernels[kIdx];
        const auto& kfn = m_sema.fns[ki.fnIdx];

        const NodeId gridExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
        if (!emitExpr(gridExpr, true)) {
            return false;
        }
        const int32_t txSlot = allocSlot(8U, 16U);
        const int32_t tySlot = allocSlot(8U, 16U);
        const int32_t tzSlot = allocSlot(8U, 16U);
        const int32_t kxSlot = allocSlot(8U, 16U);
        const int32_t kySlot = allocSlot(8U, 16U);
        const int32_t kzSlot = allocSlot(8U, 16U);

        m_cb.movRR(kR10, kRax, true);
        m_cb.movRM32(kRax, kR10, 0);
        m_cb.movRI64(kR11, ki.wgX);
        m_cb.imulRR(kRax, kR11, true);
        m_cb.movMR64(kRbp, txSlot, kRax);

        m_cb.movRM32(kRax, kR10, 4);
        m_cb.movRI64(kR11, ki.wgY);
        m_cb.imulRR(kRax, kR11, true);
        m_cb.movMR64(kRbp, tySlot, kRax);

        m_cb.movRM32(kRax, kR10, 8);
        m_cb.movRI64(kR11, ki.wgZ);
        m_cb.imulRR(kRax, kR11, true);
        m_cb.movMR64(kRbp, tzSlot, kRax);

        m_cb.movRM64(kRax, kRbp, txSlot);
        m_cb.movRM64(kR10, kRbp, tySlot);
        m_cb.orRR(kRax, kR10, true);
        m_cb.movRM64(kR10, kRbp, tzSlot);
        m_cb.orRR(kRax, kR10, true);
        m_cb.shrRI8(kRax, 32U, true);
        const uint32_t dimOkLbl = m_cb.newLabel();
        m_cb.testRR(kRax, kRax, true);
        m_cb.jccLabel(kCcE, dimOkLbl);
        m_cb.ud2();
        m_cb.bindLabel(dimOkLbl);

        struct DispatchArg
        {
            bool isFp = false;
            bool isWideSimd = false;
            int32_t spillSlot = 0;
        };
        std::vector<DispatchArg> paramArgs(kfn.params.size());
        uint32_t callArgIdx = 2U;
        for (const auto& b : ki.bindings) {
            if (b.kind != KernelParamBinding::Kind::PushConstant && b.kind != KernelParamBinding::Kind::StorageRead
                && b.kind != KernelParamBinding::Kind::StorageReadWrite) {
                continue;
            }
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + callArgIdx++]];
            const TypeId paramTy = kfn.params[b.paramIdx].type;
            const bool byPtr = (kfn.params[b.paramIdx].mode == ParamMode::Inout) || isAggregate(paramTy);
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            const int32_t sp = allocSlot(16U, 16U);
            if (byPtr) {
                const uint32_t psz = typeSize(paramTy);
                const int32_t copySlot =
                    allocSlot(std::max<uint32_t>(psz, 16U), std::max<uint32_t>(typeAlign(paramTy), 16U));
                m_cb.leaRM(kR10, kRbp, copySlot);
                memcpyConst(kR10, kRax, psz);
                m_cb.leaRM(kR10, kRbp, copySlot);
                m_cb.movMR64(kRbp, sp, kR10);
                paramArgs[b.paramIdx] = DispatchArg{false, false, sp};
            } else if (isSimdVec(paramTy)) {
                m_cb.movupsStore(kRbp, sp, 0U);
                paramArgs[b.paramIdx] = DispatchArg{true, isSimd128(paramTy) || isSimd96(paramTy), sp};
            } else if (isFloat(paramTy)) {
                m_cb.movupsStore(kRbp, sp, 0U);
                paramArgs[b.paramIdx] = DispatchArg{true, false, sp};
            } else {
                m_cb.movMR64(kRbp, sp, kRax);
                paramArgs[b.paramIdx] = DispatchArg{false, false, sp};
            }
        }

        int32_t gidSlot = 0;
        if (ki.hasGlobalId) {
            gidSlot = allocSlot(16U, 16U);
            paramArgs[ki.globalIdParamIdx] = DispatchArg{ki.globalIdIsVec3, ki.globalIdIsVec3, gidSlot};
        }

        int32_t mxcsrSavedSlot = 0;
        int32_t mxcsrExactSlot = 0;
        if (ki.fpMode == KernelFpMode::Exact) {
            mxcsrSavedSlot = allocSlot(8U, 16U);
            mxcsrExactSlot = allocSlot(8U, 16U);
            m_cb.stmxcsr(kRbp, mxcsrSavedSlot);
            m_cb.movRM32(kRax, kRbp, mxcsrSavedSlot);
            m_cb.movRI32(kR10, ~0x6000U);
            m_cb.andRR(kRax, kR10, false);
            m_cb.movRI32(kR10, 0x8040U);
            m_cb.orRR(kRax, kR10, false);
            m_cb.movMR32(kRbp, mxcsrExactSlot, kRax);
            m_cb.ldmxcsr(kRbp, mxcsrExactSlot);
        }

        const uint32_t zLoop = m_cb.newLabel();
        const uint32_t zDone = m_cb.newLabel();
        const uint32_t yLoop = m_cb.newLabel();
        const uint32_t yDone = m_cb.newLabel();
        const uint32_t xLoop = m_cb.newLabel();
        const uint32_t xDone = m_cb.newLabel();

        m_cb.xorRR(kRax, kRax, false);
        m_cb.movMR64(kRbp, kzSlot, kRax);
        m_cb.bindLabel(zLoop);
        m_cb.movRM64(kRax, kRbp, kzSlot);
        m_cb.movRM64(kR10, kRbp, tzSlot);
        m_cb.cmpRR(kRax, kR10, true);
        m_cb.jccLabel(kCcAe, zDone);

        m_cb.xorRR(kRax, kRax, false);
        m_cb.movMR64(kRbp, kySlot, kRax);
        m_cb.bindLabel(yLoop);
        m_cb.movRM64(kRax, kRbp, kySlot);
        m_cb.movRM64(kR10, kRbp, tySlot);
        m_cb.cmpRR(kRax, kR10, true);
        m_cb.jccLabel(kCcAe, yDone);

        m_cb.xorRR(kRax, kRax, false);
        m_cb.movMR64(kRbp, kxSlot, kRax);
        m_cb.bindLabel(xLoop);
        m_cb.movRM64(kRax, kRbp, kxSlot);
        m_cb.movRM64(kR10, kRbp, txSlot);
        m_cb.cmpRR(kRax, kR10, true);
        m_cb.jccLabel(kCcAe, xDone);

        if (ki.hasGlobalId) {
            if (ki.globalIdIsVec3) {
                m_cb.movRM32(kRax, kRbp, kxSlot);
                m_cb.movMR32(kRbp, gidSlot, kRax);
                m_cb.movRM32(kRax, kRbp, kySlot);
                m_cb.movMR32(kRbp, gidSlot + 4, kRax);
                m_cb.movRM32(kRax, kRbp, kzSlot);
                m_cb.movMR32(kRbp, gidSlot + 8, kRax);
                m_cb.xorRR(kRax, kRax, false);
                m_cb.movMR32(kRbp, gidSlot + 12, kRax);
            } else {
                m_cb.movRM32(kRax, kRbp, kxSlot);
                m_cb.movMR64(kRbp, gidSlot, kRax);
            }
        }

        constexpr std::array<uint8_t, 6> kSysVGpRegs = {kRdi, kRsi, kRdx, kRcx, kR8, kR9};
        constexpr std::array<uint8_t, 4> kWin64GpRegs = {kRcx, kRdx, kR8, kR9};
        if (m_abi == X64Abi::Win64) {
            const size_t stkCount = (paramArgs.size() > 4U) ? (paramArgs.size() - 4U) : 0U;
            const uint32_t callFrame = alignUpU32(static_cast<uint32_t>(32U + stkCount * 8U), 16U);
            m_cb.subRI32(kRsp, static_cast<int32_t>(callFrame));
            for (size_t pi = 4U; pi < paramArgs.size(); ++pi) {
                if (paramArgs[pi].isWideSimd) {
                    m_cb.leaRM(kRax, kRbp, paramArgs[pi].spillSlot);
                } else {
                    m_cb.movRM64(kRax, kRbp, paramArgs[pi].spillSlot);
                }
                m_cb.movMR64(kRsp, static_cast<int32_t>(32U + (pi - 4U) * 8U), kRax);
            }
            for (size_t pi = 0U; pi < std::min<size_t>(paramArgs.size(), 4U); ++pi) {
                if (paramArgs[pi].isFp) {
                    m_cb.movupsLoad(static_cast<uint8_t>(pi), kRbp, paramArgs[pi].spillSlot);
                } else {
                    m_cb.movRM64(kWin64GpRegs[pi], kRbp, paramArgs[pi].spillSlot);
                }
            }
            m_cb.callLabel(m_fnLabels[ki.fnIdx]);
            m_cb.addRI32(kRsp, static_cast<int32_t>(callFrame));
        } else {
            size_t gpIdx = 0U;
            size_t fpIdx = 0U;
            for (const auto& pa : paramArgs) {
                if (pa.isFp) {
                    if (fpIdx >= 8U) {
                        fail(m_ast.spans[id], "Shader.dispatch_cpu exceeded x86-64 SysV FP register limit");
                        return false;
                    }
                    m_cb.movupsLoad(static_cast<uint8_t>(fpIdx++), kRbp, pa.spillSlot);
                } else {
                    if (gpIdx >= 6U) {
                        fail(m_ast.spans[id], "Shader.dispatch_cpu exceeded x86-64 SysV GP register limit");
                        return false;
                    }
                    m_cb.movRM64(kSysVGpRegs[gpIdx++], kRbp, pa.spillSlot);
                }
            }
            m_cb.callLabel(m_fnLabels[ki.fnIdx]);
        }

        m_cb.movRM64(kRax, kRbp, kxSlot);
        m_cb.addRI32(kRax, 1);
        m_cb.movMR64(kRbp, kxSlot, kRax);
        m_cb.jmpLabel(xLoop);
        m_cb.bindLabel(xDone);

        m_cb.movRM64(kRax, kRbp, kySlot);
        m_cb.addRI32(kRax, 1);
        m_cb.movMR64(kRbp, kySlot, kRax);
        m_cb.jmpLabel(yLoop);
        m_cb.bindLabel(yDone);

        m_cb.movRM64(kRax, kRbp, kzSlot);
        m_cb.addRI32(kRax, 1);
        m_cb.movMR64(kRbp, kzSlot, kRax);
        m_cb.jmpLabel(zLoop);
        m_cb.bindLabel(zDone);

        if (ki.fpMode == KernelFpMode::Exact) {
            m_cb.ldmxcsr(kRbp, mxcsrSavedSlot);
        }
        m_cb.xorRR(kRax, kRax, false);
        return true;
    }

    bool emitCall(NodeId id, TypeId ty)
    {
        const uint8_t hintMode = m_destMode;
        const int32_t hintSlot = m_destSlot;
        const int32_t hintOff = m_destOff;
        const TypeId hintTy = m_destTy;
        m_destMode = 0U;
        m_destUsed = false;
        if (m_emitDebugInfo) {
            recordDebugLine(m_ast.spans[id], true);
        }
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const uint32_t target = m_sema.nodeTargets[id];
        const uint32_t argStart = m_ast.a[id];
        const uint32_t argCount = m_ast.b[id];

        if (tk == TargetKind::BuiltinAssert) {
            if (argCount < 1U) {
                return true;
            }
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.testRR(kRax, kRax, false);
            m_cb.jccLabel(kCcNe, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            return true;
        }

        if (tk == TargetKind::BuiltinPrint || tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinEprint
            || tk == TargetKind::BuiltinEprintln) {
            const uint32_t fd = (tk == TargetKind::BuiltinEprint || tk == TargetKind::BuiltinEprintln) ? 2U : 1U;
            const bool addNl = (tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinEprintln);
            if ((m_abi == X64Abi::SysVLinux || m_abi == X64Abi::SysVFreeBsd) && !m_emitObj && argCount == 1U) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
                if (m_ast.kinds[argExpr] == NodeKind::LiteralExpr
                    && static_cast<TokenKind>(m_ast.c[argExpr]) == TokenKind::StringLit) {
                    std::string decoded = unquoteStringLit(m_strings.view(m_ast.names[argExpr]));
                    if (addNl) {
                        decoded.push_back('\n');
                    }
                    if (!decoded.empty()) {
                        const uint32_t off = addRodataString(decoded);
                        const bool isFreeBsd = (m_abi == X64Abi::SysVFreeBsd);
                        const uint32_t loopLbl = m_cb.newLabel();
                        const uint32_t advanceLbl = m_cb.newLabel();
                        const uint32_t doneLbl = m_cb.newLabel();

                        // Hold (cur_ptr, rem_len) in saved callee-saved registers across syscall.
                        // FreeBSD/amd64 fast_syscall_common zeroes rdi, rsi, rdx, r8, r9, and r10 on sysretq.
                        m_cb.pushReg(kRbx);
                        m_cb.pushReg(kR12);
                        m_cb.leaRipRodata(kRbx, off);
                        m_cb.movRI64(kR12, decoded.size());
                        m_cb.bindLabel(loopLbl);
                        m_cb.testRR(kR12, kR12, true);
                        m_cb.jccLabel(kCcE, doneLbl);
                        m_cb.movRI32(kRax, isFreeBsd ? kFreeBsdX64SysWrite : kLinuxX64SysWrite);
                        m_cb.movRI32(kRdi, fd); // stdout or stderr
                        m_cb.movRR(kRsi, kRbx, true);
                        m_cb.movRR(kRdx, kR12, true);
                        m_cb.syscall();
                        if (isFreeBsd) {
                            // FreeBSD sets CF=1 with positive errno in RAX on failure. Normalize to -errno.
                            const uint32_t okLbl = m_cb.newLabel();
                            m_cb.jccLabel(kCcAe, okLbl);
                            m_cb.negR(kRax, true);
                            m_cb.bindLabel(okLbl);
                        }
                        m_cb.testRR(kRax, kRax, true);
                        m_cb.jccLabel(kCcG, advanceLbl);
                        // Retry on -EINTR (-4). Stop cleanly on 0 or any other error.
                        m_cb.movRI64(kRcx, static_cast<uint64_t>(static_cast<int64_t>(-4)));
                        m_cb.cmpRR(kRax, kRcx, true);
                        m_cb.jccLabel(kCcE, loopLbl);
                        m_cb.jmpLabel(doneLbl);
                        m_cb.bindLabel(advanceLbl);
                        m_cb.addRR(kRbx, kRax, true);
                        m_cb.subRR(kR12, kRax, true);
                        m_cb.jccLabel(kCcA, loopLbl);
                        m_cb.bindLabel(doneLbl);
                        m_cb.popReg(kR12);
                        m_cb.popReg(kRbx);
                    }
                    return true;
                }
            }
            fail(m_ast.spans[id], "unsupported print/println for this native target");
            return false;
        }

        if (tk == TargetKind::IntMulWide) {
            if (argCount != 2U) {
                fail(m_ast.spans[id], "mul_wide expects 2 arguments");
                return false;
            }
            const TypeId srcTy = unwrapDistinct(target);
            const bool src64 = isInt64(srcTy);
            const bool sgn = isSigned(srcTy);
            const int32_t aSlot = allocSlot(8U, 8U);
            const int32_t bSlot = allocSlot(8U, 8U);
            const NodeId aExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId bExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            if (!emitExpr(aExpr, true)) {
                return false;
            }
            if (!src64) {
                emitNarrowScalar(srcTy);
            }
            m_cb.movMR64(kRbp, aSlot, kRax);
            if (!emitExpr(bExpr, true)) {
                return false;
            }
            if (!src64) {
                emitNarrowScalar(srcTy);
            }
            m_cb.movMR64(kRbp, bSlot, kRax);
            m_cb.movRM64(kRax, kRbp, aSlot);
            m_cb.movRM64(kRcx, kRbp, bSlot);
            if (src64) {
                const int32_t outSlot = allocSlot(16U, 16U);
                if (sgn) {
                    m_cb.imulR(kRcx, true);
                } else {
                    m_cb.mulR(kRcx, true);
                }
                m_cb.movMR64(kRbp, outSlot, kRax);
                m_cb.movMR64(kRbp, outSlot + 8, kRdx);
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            m_cb.imulRR(kRax, kRcx, true);
            emitNarrowScalar(ty);
            return true;
        }

        if (tk == TargetKind::BuiltinCastFrom || tk == TargetKind::BuiltinCastTrunc || tk == TargetKind::BuiltinCastSat
            || tk == TargetKind::BuiltinBitcast) {
            if (argCount != 1U) {
                fail(m_ast.spans[id], "cast expects 1 argument");
                return false;
            }
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            const TypeId srcTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            const bool srcFp = isFloat(srcTy);
            const bool dstFp = isFloat(ty);
            const bool src128 = isInt128(srcTy);
            const bool dst128 = isInt128(ty);
            if (src128 || dst128) {
                if (tk == TargetKind::BuiltinBitcast) {
                    const bool srcSimd = isSimdVec(srcTy);
                    const bool dstSimd = isSimdVec(ty);
                    if (src128 && dstSimd && typeSize(ty) == 16U) {
                        m_cb.movupsLoad(0U, kRax, 0);
                        return true;
                    }
                    if (srcSimd && dst128 && typeSize(srcTy) == 16U) {
                        const int32_t outSlot = allocSlot(16U, 16U);
                        m_cb.movupsStore(kRbp, outSlot, 0U);
                        m_cb.leaRM(kRax, kRbp, outSlot);
                        return true;
                    }
                    if (isAggregate(srcTy) && isAggregate(ty) && typeSize(srcTy) == 16U && typeSize(ty) == 16U) {
                        const int32_t outSlot = allocSlot(16U, 16U);
                        m_cb.movRM64(kR10, kRax, 0);
                        m_cb.movRM64(kR11, kRax, 8);
                        m_cb.movMR64(kRbp, outSlot, kR10);
                        m_cb.movMR64(kRbp, outSlot + 8, kR11);
                        m_cb.leaRM(kRax, kRbp, outSlot);
                        return true;
                    }
                    fail(m_ast.spans[id], "unsupported 128-bit bitcast in x86-64 lowering");
                    return false;
                }
                if ((tk != TargetKind::BuiltinCastFrom && tk != TargetKind::BuiltinCastTrunc) || srcFp || dstFp) {
                    fail(m_ast.spans[id], "unsupported 128-bit cast in x86-64 lowering");
                    return false;
                }
                if (src128 && dst128) {
                    const int32_t outSlot = allocSlot(16U, 16U);
                    m_cb.movRM64(kR10, kRax, 0);
                    m_cb.movRM64(kR11, kRax, 8);
                    m_cb.movMR64(kRbp, outSlot, kR10);
                    m_cb.movMR64(kRbp, outSlot + 8, kR11);
                    m_cb.leaRM(kRax, kRbp, outSlot);
                    return true;
                }
                if (src128) {
                    m_cb.movRM64(kRax, kRax, 0);
                    emitNarrowScalar(ty);
                    return true;
                }
                const int32_t outSlot = allocSlot(16U, 16U);
                if (!isInt64(srcTy)) {
                    emitNarrowScalar(srcTy);
                }
                if (isSigned(srcTy)) {
                    m_cb.cqo(true);
                } else {
                    m_cb.xorRR(kRdx, kRdx, false);
                }
                m_cb.movMR64(kRbp, outSlot, kRax);
                m_cb.movMR64(kRbp, outSlot + 8, kRdx);
                m_cb.leaRM(kRax, kRbp, outSlot);
                return true;
            }
            const bool srcFp64 = (m_sema.types.kindOf(srcTy) == TypeKind::F64);
            const bool dstFp64 = (m_sema.types.kindOf(ty) == TypeKind::F64);
            const TypeKind dk = m_sema.types.kindOf(ty);
            if (tk == TargetKind::BuiltinBitcast) {
                if (srcFp && !dstFp) {
                    if (srcFp64) {
                        m_cb.movqGpXmm(kRax, 0U);
                    } else {
                        m_cb.movdGpXmm(kRax, 0U);
                    }
                    emitNarrowScalar(ty);
                } else if (!srcFp && dstFp) {
                    if (dstFp64) {
                        m_cb.movqXmmGp(0U, kRax);
                    } else {
                        m_cb.movdXmmGp(0U, kRax);
                    }
                } else if (!srcFp && !dstFp) {
                    emitNarrowScalar(ty);
                }
                return true;
            }
            if (srcFp && dstFp) {
                if (!srcFp64 && dstFp64) {
                    m_cb.cvtss2sd(0U, 0U);
                } else if (srcFp64 && !dstFp64) {
                    m_cb.cvtsd2ss(0U, 0U);
                }
                return true;
            }
            if (!srcFp && dstFp) {
                if (isSigned(srcTy)) {
                    m_cb.cvtsi2s(0U, kRax, isInt64(srcTy), dstFp64);
                } else if (!isInt64(srcTy)) {
                    // Zero-extend u8/u16/u32 to 64-bit, then signed-convert 64-bit to float.
                    m_cb.movRR(kRax, kRax, false);
                    m_cb.cvtsi2s(0U, kRax, true, dstFp64);
                } else {
                    // u64/usize -> float: split when high bit >= 2^63.
                    const uint32_t hiLbl = m_cb.newLabel();
                    const uint32_t doneLbl = m_cb.newLabel();
                    m_cb.testRR(kRax, kRax, true);
                    m_cb.jccLabel(kCcS, hiLbl);
                    m_cb.cvtsi2s(0U, kRax, true, dstFp64);
                    m_cb.jmpLabel(doneLbl);
                    m_cb.bindLabel(hiLbl);
                    m_cb.movRR(kR10, kRax, true);
                    m_cb.shrRI8(kRax, 1U, true);
                    m_cb.andRI8(kR10, 1U, true);
                    m_cb.orRR(kRax, kR10, true);
                    m_cb.cvtsi2s(0U, kRax, true, dstFp64);
                    m_cb.sseBin(0x58U, 0U, 0U, dstFp64); // addss/addsd xmm0, xmm0
                    m_cb.bindLabel(doneLbl);
                }
                return true;
            }
            if (srcFp && !dstFp) {
                if (tk == TargetKind::BuiltinCastSat) {
                    // Map NaN to 0. Clamp out-of-range floats to the target bounds.
                    const uint32_t nanLbl = m_cb.newLabel();
                    const uint32_t doneLbl = m_cb.newLabel();
                    m_cb.ucomis(0U, 0U, srcFp64);
                    m_cb.jccLabel(kCcP, nanLbl);
                    if (isSigned(ty)) {
                        double lo = static_cast<double>(std::numeric_limits<int32_t>::min());
                        double hi = static_cast<double>(std::numeric_limits<int32_t>::max());
                        uint64_t loInt =
                            static_cast<uint64_t>(static_cast<int64_t>(std::numeric_limits<int32_t>::min()));
                        uint64_t hiInt = static_cast<uint64_t>(std::numeric_limits<int32_t>::max());
                        if (dk == TypeKind::I8) {
                            lo = -128.0;
                            hi = 127.0;
                            loInt = static_cast<uint64_t>(-128LL);
                            hiInt = 127ULL;
                        } else if (dk == TypeKind::I16) {
                            lo = -32768.0;
                            hi = 32767.0;
                            loInt = static_cast<uint64_t>(-32768LL);
                            hiInt = 32767ULL;
                        } else if (isInt64(ty)) {
                            lo = -9223372036854775808.0;
                            hi = 9223372036854775808.0; // >= 2^63 saturates to INT64_MAX
                            loInt = 0x8000000000000000ULL;
                            hiInt = 0x7FFFFFFFFFFFFFFFULL;
                        }
                        const uint32_t loLbl = m_cb.newLabel();
                        const uint32_t hiLbl = m_cb.newLabel();
                        if (srcFp64) {
                            m_cb.movRI64(kR10, std::bit_cast<uint64_t>(lo));
                            m_cb.movqXmmGp(1U, kR10);
                        } else {
                            m_cb.movRI32(kR10, std::bit_cast<uint32_t>(static_cast<float>(lo)));
                            m_cb.movdXmmGp(1U, kR10);
                        }
                        m_cb.ucomis(1U, 0U, srcFp64); // lo > x -> clamp lo
                        m_cb.jccLabel(kCcA, loLbl);
                        if (srcFp64) {
                            m_cb.movRI64(kR10, std::bit_cast<uint64_t>(hi));
                            m_cb.movqXmmGp(1U, kR10);
                        } else {
                            m_cb.movRI32(kR10, std::bit_cast<uint32_t>(static_cast<float>(hi)));
                            m_cb.movdXmmGp(1U, kR10);
                        }
                        m_cb.ucomis(0U, 1U, srcFp64); // x >= hi -> clamp hi
                        m_cb.jccLabel(kCcAe, hiLbl);
                        m_cb.cvtts2si(kRax, 0U, true, srcFp64);
                        m_cb.jmpLabel(doneLbl);
                        m_cb.bindLabel(loLbl);
                        m_cb.movRI64(kRax, loInt);
                        m_cb.jmpLabel(doneLbl);
                        m_cb.bindLabel(hiLbl);
                        m_cb.movRI64(kRax, hiInt);
                        m_cb.jmpLabel(doneLbl);
                    } else {
                        double hi = 4294967295.0;
                        uint64_t hiInt = 0xFFFFFFFFULL;
                        if (dk == TypeKind::U8) {
                            hi = 255.0;
                            hiInt = 255ULL;
                        } else if (dk == TypeKind::U16) {
                            hi = 65535.0;
                            hiInt = 65535ULL;
                        } else if (isInt64(ty)) {
                            hi = 18446744073709551616.0;
                            hiInt = 0xFFFFFFFFFFFFFFFFULL;
                        }
                        const uint32_t hiLbl = m_cb.newLabel();
                        m_cb.xorRR(kR10, kR10, false);
                        if (srcFp64) {
                            m_cb.movqXmmGp(1U, kR10);
                        } else {
                            m_cb.movdXmmGp(1U, kR10);
                        }
                        m_cb.ucomis(1U, 0U, srcFp64); // 0 > x -> 0
                        m_cb.jccLabel(kCcA, nanLbl);
                        if (srcFp64) {
                            m_cb.movRI64(kR10, std::bit_cast<uint64_t>(hi));
                            m_cb.movqXmmGp(1U, kR10);
                        } else {
                            m_cb.movRI32(kR10, std::bit_cast<uint32_t>(static_cast<float>(hi)));
                            m_cb.movdXmmGp(1U, kR10);
                        }
                        m_cb.ucomis(0U, 1U, srcFp64);
                        m_cb.jccLabel(kCcAe, hiLbl);
                        if (isInt64(ty)) {
                            const uint32_t bigLbl = m_cb.newLabel();
                            if (srcFp64) {
                                m_cb.movRI64(kR10, 0x43E0000000000000ULL);
                                m_cb.movqXmmGp(1U, kR10);
                            } else {
                                m_cb.movRI32(kR10, 0x5F000000U);
                                m_cb.movdXmmGp(1U, kR10);
                            }
                            m_cb.ucomis(0U, 1U, srcFp64);
                            m_cb.jccLabel(kCcAe, bigLbl);
                            m_cb.cvtts2si(kRax, 0U, true, srcFp64);
                            m_cb.jmpLabel(doneLbl);
                            m_cb.bindLabel(bigLbl);
                            m_cb.sseBin(0x5CU, 0U, 1U, srcFp64);
                            m_cb.cvtts2si(kRax, 0U, true, srcFp64);
                            m_cb.movRI64(kR10, 0x8000000000000000ULL);
                            m_cb.orRR(kRax, kR10, true);
                            m_cb.jmpLabel(doneLbl);
                        } else {
                            m_cb.cvtts2si(kRax, 0U, true, srcFp64);
                            m_cb.jmpLabel(doneLbl);
                        }
                        m_cb.bindLabel(hiLbl);
                        m_cb.movRI64(kRax, hiInt);
                        m_cb.jmpLabel(doneLbl);
                    }
                    m_cb.bindLabel(nanLbl);
                    m_cb.xorRR(kRax, kRax, false);
                    m_cb.bindLabel(doneLbl);
                    emitNarrowScalar(ty);
                    return true;
                }
                if (isSigned(ty)) {
                    m_cb.cvtts2si(kRax, 0U, isInt64(ty), srcFp64);
                } else if (!isInt64(ty)) {
                    m_cb.cvtts2si(kRax, 0U, true, srcFp64);
                } else {
                    const uint32_t bigLbl = m_cb.newLabel();
                    const uint32_t doneLbl = m_cb.newLabel();
                    if (srcFp64) {
                        m_cb.movRI64(kR10, 0x43E0000000000000ULL);
                        m_cb.movqXmmGp(1U, kR10);
                    } else {
                        m_cb.movRI32(kR10, 0x5F000000U);
                        m_cb.movdXmmGp(1U, kR10);
                    }
                    m_cb.ucomis(0U, 1U, srcFp64);
                    m_cb.jccLabel(kCcAe, bigLbl);
                    m_cb.cvtts2si(kRax, 0U, true, srcFp64);
                    m_cb.jmpLabel(doneLbl);
                    m_cb.bindLabel(bigLbl);
                    m_cb.sseBin(0x5CU, 0U, 1U, srcFp64);
                    m_cb.cvtts2si(kRax, 0U, true, srcFp64);
                    m_cb.movRI64(kR10, 0x8000000000000000ULL);
                    m_cb.orRR(kRax, kR10, true);
                    m_cb.bindLabel(doneLbl);
                }
                emitNarrowScalar(ty);
                return true;
            }
            if (tk == TargetKind::BuiltinCastSat) {
                const bool ss = isSigned(srcTy);
                const bool ds = isSigned(ty);
                if (!isInt64(srcTy)) {
                    if (ss) {
                        m_cb.movsxdRR(kRax, kRax);
                    } else {
                        m_cb.movRR(kRax, kRax, false);
                    }
                }
                if (ds) {
                    int64_t lo = std::numeric_limits<int64_t>::min();
                    int64_t hi = std::numeric_limits<int64_t>::max();
                    if (dk == TypeKind::I8) {
                        lo = -128;
                        hi = 127;
                    } else if (dk == TypeKind::I16) {
                        lo = -32768;
                        hi = 32767;
                    } else if (dk == TypeKind::I32) {
                        lo = std::numeric_limits<int32_t>::min();
                        hi = std::numeric_limits<int32_t>::max();
                    }
                    if (!ss) {
                        m_cb.movRI64(kR10, static_cast<uint64_t>(hi));
                        m_cb.cmpRR(kRax, kR10, true);
                        m_cb.cmovcc(kCcA, kRax, kR10, true);
                    } else if (dk != TypeKind::I64 && dk != TypeKind::ISize) {
                        m_cb.movRI64(kR10, static_cast<uint64_t>(lo));
                        m_cb.cmpRR(kRax, kR10, true);
                        m_cb.cmovcc(kCcL, kRax, kR10, true);
                        m_cb.movRI64(kR10, static_cast<uint64_t>(hi));
                        m_cb.cmpRR(kRax, kR10, true);
                        m_cb.cmovcc(kCcG, kRax, kR10, true);
                    }
                } else {
                    uint64_t hi = std::numeric_limits<uint64_t>::max();
                    if (dk == TypeKind::U8) {
                        hi = 0xFFULL;
                    } else if (dk == TypeKind::U16) {
                        hi = 0xFFFFULL;
                    } else if (dk == TypeKind::U32) {
                        hi = 0xFFFFFFFFULL;
                    }
                    if (ss) {
                        m_cb.xorRR(kR10, kR10, false);
                        m_cb.cmpRR(kRax, kR10, true);
                        m_cb.cmovcc(kCcL, kRax, kR10, true);
                    }
                    if (hi != std::numeric_limits<uint64_t>::max()) {
                        m_cb.movRI64(kR10, hi);
                        m_cb.cmpRR(kRax, kR10, true);
                        m_cb.cmovcc(kCcA, kRax, kR10, true);
                    }
                }
                emitNarrowScalar(ty);
                return true;
            }
            if (dk == TypeKind::I8 || dk == TypeKind::I16 || dk == TypeKind::U8 || dk == TypeKind::U16
                || dk == TypeKind::I32 || dk == TypeKind::U32 || dk == TypeKind::Bool) {
                emitNarrowScalar(ty);
            } else if (isInt64(ty) && !isInt64(srcTy)) {
                if (isSigned(srcTy)) {
                    m_cb.movsxdRR(kRax, kRax);
                } else {
                    m_cb.movRR(kRax, kRax, false);
                }
            }
            return true;
        }

        if (tk == TargetKind::DistinctNew || tk == TargetKind::DistinctRaw) {
            return emitExpr(m_ast.a[m_ast.listPool[argStart]], true);
        }

        if (tk == TargetKind::OptionSome) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            const TypeId inner = unwrapDistinct(m_sema.types.optionInfo(ty).inner);
            const int32_t slot = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
            m_cb.leaRM(kR10, kRbp, slot);
            memzeroConst(kR10, typeSize(ty));
            if (!isUnitOrNever(inner)) {
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                const int32_t poff = slot + static_cast<int32_t>(optionPayloadOffset(ty));
                if (isAggregate(inner)) {
                    m_cb.leaRM(kR10, kRbp, poff);
                    memcpyConst(kR10, kRax, typeSize(inner));
                } else {
                    storeTyped(kRbp, poff, inner);
                }
            }
            m_cb.movRI32(kR11, 1U);
            m_cb.movMR8(kRbp, slot, kR11);
            m_cb.leaRM(kRax, kRbp, slot);
            return true;
        }

        if (tk == TargetKind::EnumVariant) {
            const uint32_t tag = target;
            if (!isAggregate(ty)) {
                m_cb.movRI32(kRax, tag);
                return true;
            }
            const int32_t slot = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
            m_cb.leaRM(kR10, kRbp, slot);
            memzeroConst(kR10, typeSize(ty));
            m_cb.movRI32(kR11, tag);
            m_cb.movMR32(kRbp, slot, kR11);
            const auto& payloads = m_sema.types.enumInfo(ty).variants[tag].payloads;
            for (uint32_t i = 0; i < argCount && i < payloads.size(); ++i) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart + i]], true)) {
                    return false;
                }
                const int32_t poff = slot + static_cast<int32_t>(enumVariantPayloadOffset(ty, tag, i));
                if (isAggregate(payloads[i])) {
                    m_cb.leaRM(kR10, kRbp, poff);
                    memcpyConst(kR10, kRax, typeSize(payloads[i]));
                } else {
                    storeTyped(kRbp, poff, payloads[i]);
                }
            }
            m_cb.leaRM(kRax, kRbp, slot);
            return true;
        }

        if (tk == TargetKind::SimdSplat || tk == TargetKind::SimdNew || tk == TargetKind::SimdLoad
            || tk == TargetKind::SimdStore || tk == TargetKind::SimdMin || tk == TargetKind::SimdMax
            || tk == TargetKind::SimdAbs || tk == TargetKind::SimdDot || tk == TargetKind::SimdFma
            || tk == TargetKind::SimdSum || tk == TargetKind::SimdBitmask || tk == TargetKind::SimdSelect
            || tk == TargetKind::SimdExtract || tk == TargetKind::SimdInsert || tk == TargetKind::SimdReduceMin
            || tk == TargetKind::SimdReduceMax || tk == TargetKind::SimdAny || tk == TargetKind::SimdAll
            || tk == TargetKind::SimdSqrt || tk == TargetKind::SimdFloor || tk == TargetKind::SimdCeil
            || tk == TargetKind::SimdRound || tk == TargetKind::SimdTrunc || tk == TargetKind::SimdShl
            || tk == TargetKind::SimdShr || tk == TargetKind::SimdRotl || tk == TargetKind::SimdRotr
            || tk == TargetKind::SimdShuffle) {
            return emitSimdCall(id, tk, target, ty, argStart, argCount);
        }

        if (tk == TargetKind::TableNew || tk == TargetKind::TableInsert || tk == TargetKind::TablePush
            || tk == TargetKind::TableGet || tk == TargetKind::TableIsAlive || tk == TargetKind::TableRemove
            || tk == TargetKind::TableLen || tk == TargetKind::TableCapacity || tk == TargetKind::TableIsEmpty
            || tk == TargetKind::TableClear || tk == TargetKind::TableReserve || tk == TargetKind::TableEach
            || tk == TargetKind::TableParEach) {
            return emitTableCall(id, tk, target, ty, argStart);
        }

        if (tk == TargetKind::KernelSpirv) {
            uint32_t roOff = 0U;
            uint32_t wordCount = 0U;
            if (!addRodataSpirv(m_ast.spans[id], target, roOff, wordCount)) {
                return false;
            }
            const int32_t slot = allocSlot(16U, 16U);
            m_cb.leaRipRodata(kR10, roOff);
            m_cb.movRI64(kR11, wordCount);
            m_cb.movMR64(kRbp, slot, kR10);
            m_cb.movMR64(kRbp, slot + 8, kR11);
            m_cb.leaRM(kRax, kRbp, slot);
            return true;
        }

        if (tk == TargetKind::KernelDispatchCpu) {
            return emitKernelDispatchCpu(id, target, argStart, argCount);
        }

        if (tk == TargetKind::BuiltinDivOr || tk == TargetKind::BuiltinRemOr) {
            return emitDivRemOr(id, tk == TargetKind::BuiltinRemOr, ty, argStart, argCount);
        }

        if (tk == TargetKind::FloatFma || tk == TargetKind::FloatMin || tk == TargetKind::FloatMax
            || tk == TargetKind::FloatSqrt) {
            return emitScalarFloatOp(id, tk, static_cast<TypeId>(target), argStart, argCount);
        }

        if (tk == TargetKind::MatrixNew || tk == TargetKind::MatrixDiag) {
            return emitMatrixCall(id, tk, static_cast<TypeId>(target), argStart, argCount);
        }

        if (tk == TargetKind::GpuMath) {
            return emitGpuMathCall(id, static_cast<GpuMathOp>(target), ty, argStart, argCount);
        }

        if (tk == TargetKind::SysCaptureBacktrace && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            // RAX holds pointer to {data: *u64, len: usize} slice header. Use only volatile registers (safe on Win64).
            m_cb.movRM64(kRdx, kRax, 0); // out_ptr
            m_cb.movRM64(kRcx, kRax, 8); // max_len
            m_cb.xorRR(kRax, kRax, false); // count = 0
            const uint32_t capOkLbl = m_cb.newLabel();
            const uint32_t loopLbl = m_cb.newLabel();
            const uint32_t doneLbl = m_cb.newLabel();
            m_cb.testRR(kRdx, kRdx, true);
            m_cb.jccLabel(kCcE, doneLbl);
            m_cb.testRR(kRcx, kRcx, true);
            m_cb.jccLabel(kCcE, doneLbl);
            m_cb.movRI64(kR10, 128ULL);
            m_cb.cmpRR(kRcx, kR10, true);
            m_cb.jccLabel(kCcBe, capOkLbl);
            m_cb.movRI32(kRcx, 128U);
            m_cb.bindLabel(capOkLbl);
            m_cb.movRR(kR8, kRbp, true); // cur = rbp
            m_cb.bindLabel(loopLbl);
            m_cb.cmpRR(kRax, kRcx, true);
            m_cb.jccLabel(kCcAe, doneLbl);
            m_cb.testRR(kR8, kR8, true);
            m_cb.jccLabel(kCcE, doneLbl);
            m_cb.movRR(kR10, kR8, true);
            m_cb.andRI8(kR10, 7U, true);
            m_cb.jccLabel(kCcNe, doneLbl);
            m_cb.movRM64(kR10, kR8, 0); // prev_rbp = [cur]
            m_cb.cmpRR(kR10, kR8, true); // stop if prev_rbp <= cur (also stops on prev_rbp == 0)
            m_cb.jccLabel(kCcBe, doneLbl);
            m_cb.movRR(kR11, kR10, true);
            m_cb.subRR(kR11, kR8, true); // delta = prev_rbp - cur
            m_cb.movRI64(kR9, 8ULL * 1024ULL * 1024ULL);
            m_cb.cmpRR(kR11, kR9, true);
            m_cb.jccLabel(kCcA, doneLbl);
            m_cb.movRM64(kR9, kR8, 8); // ret_addr = [cur + 8]
            m_cb.testRR(kR9, kR9, true);
            m_cb.jccLabel(kCcE, doneLbl);
            m_cb.movMR64(kRdx, 0, kR9);
            m_cb.addRI32(kRdx, 8);
            m_cb.addRI32(kRax, 1);
            m_cb.movRR(kR8, kR10, true);
            m_cb.jmpLabel(loopLbl);
            m_cb.bindLabel(doneLbl);
            return true;
        }

        if ((tk == TargetKind::SliceAsView || tk == TargetKind::SliceAsMut) && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
            const TypeKind ak = m_sema.types.kindOf(argTy);
            const int32_t slot = allocSlot(16U, 16U);
            if (ak == TypeKind::Array) {
                if (!emitPlaceAddr(argExpr, kR10)) {
                    return false;
                }
                m_cb.movRI64(kR11, m_sema.types.arrayInfo(argTy).length);
                m_cb.movMR64(kRbp, slot, kR10);
                m_cb.movMR64(kRbp, slot + 8, kR11);
                m_cb.leaRM(kRax, kRbp, slot);
                return true;
            }
            if (ak == TypeKind::ViewSlice || ak == TypeKind::Str) {
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                m_cb.movRM64(kR10, kRax, 0);
                m_cb.movRM64(kR11, kRax, 8);
                m_cb.movMR64(kRbp, slot, kR10);
                m_cb.movMR64(kRbp, slot + 8, kR11);
                m_cb.leaRM(kRax, kRbp, slot);
                return true;
            }
        }

        if ((tk == TargetKind::SysSlicePtr || tk == TargetKind::SysMutSlicePtr) && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            m_cb.movRM64(kRax, kRax, 0);
            return true;
        }

        if (tk == TargetKind::SliceLen && argCount >= 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
            const TypeKind ak = m_sema.types.kindOf(argTy);
            if (ak == TypeKind::ViewSlice || ak == TypeKind::Str) {
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                m_cb.movRM64(kRax, kRax, 8);
                return true;
            }
            if (ak == TypeKind::Array) {
                m_cb.movRI64(kRax, m_sema.types.arrayInfo(argTy).length);
                return true;
            }
        }

        if (tk == TargetKind::CFnCall) {
            if (isAggregate(ty)) {
                fail(m_ast.spans[id], "CFn call returning an aggregate by value is not supported in x86-64 lowering");
                return false;
            }
            const int32_t fnPtrSlot = allocSlot(8U, 16U);
            if (!emitExpr(m_ast.c[id], true)) {
                return false;
            }
            m_cb.movMR64(kRbp, fnPtrSlot, kRax);

            struct ArgSlot
            {
                bool isFp = false;
                bool isF32 = false;
                int32_t spillSlot = 0;
            };
            std::vector<ArgSlot> slots;
            slots.reserve(argCount);
            size_t gpCount = 0U;
            size_t fpCount = 0U;
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
                if (isAggregate(argTy)) {
                    fail(m_ast.spans[id],
                         "CFn call with by-value aggregate parameter is not supported in x86-64 lowering");
                    return false;
                }
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                const int32_t sp = allocSlot(8U, 16U);
                if (isFloat(argTy)) {
                    const bool f32 = (m_sema.types.kindOf(argTy) == TypeKind::F32);
                    if (f32) {
                        m_cb.movdGpXmm(kRax, 0U);
                    } else {
                        m_cb.movqGpXmm(kRax, 0U);
                    }
                    m_cb.movMR64(kRbp, sp, kRax);
                    slots.push_back(ArgSlot{true, f32, sp});
                    ++fpCount;
                } else {
                    m_cb.movMR64(kRbp, sp, kRax);
                    slots.push_back(ArgSlot{false, false, sp});
                    ++gpCount;
                }
            }
            if (m_abi != X64Abi::Win64 && (gpCount > 6U || fpCount > 8U)) {
                fail(m_ast.spans[id], "x86-64 CFn call exceeded register argument limit");
                return false;
            }
            constexpr std::array<uint8_t, 6> kSysVGpRegs = {kRdi, kRsi, kRdx, kRcx, kR8, kR9};
            constexpr std::array<uint8_t, 4> kWin64GpRegs = {kRcx, kRdx, kR8, kR9};
            uint32_t winCallFrame = 0U;
            if (m_abi == X64Abi::Win64) {
                const size_t stkCount = (slots.size() > 4U) ? (slots.size() - 4U) : 0U;
                winCallFrame = alignUpU32(static_cast<uint32_t>(32U + stkCount * 8U), 16U);
                m_cb.subRI32(kRsp, static_cast<int32_t>(winCallFrame));
                for (size_t i = 4U; i < slots.size(); ++i) {
                    m_cb.movRM64(kRax, kRbp, slots[i].spillSlot);
                    m_cb.movMR64(kRsp, static_cast<int32_t>(32U + (i - 4U) * 8U), kRax);
                }
                for (size_t i = 0U; i < std::min<size_t>(slots.size(), 4U); ++i) {
                    m_cb.movRM64(kRax, kRbp, slots[i].spillSlot);
                    if (slots[i].isFp) {
                        if (slots[i].isF32) {
                            m_cb.movdXmmGp(static_cast<uint8_t>(i), kRax);
                        } else {
                            m_cb.movqXmmGp(static_cast<uint8_t>(i), kRax);
                        }
                        // Mirror float bits in corresponding Win64 GP register for variadic C functions.
                        m_cb.movRR(kWin64GpRegs[i], kRax, true);
                    } else {
                        m_cb.movRR(kWin64GpRegs[i], kRax, true);
                    }
                }
            } else {
                size_t gpPos = 0U;
                size_t fpPos = 0U;
                for (const auto& s : slots) {
                    m_cb.movRM64(kRax, kRbp, s.spillSlot);
                    if (s.isFp) {
                        const uint8_t xmm = static_cast<uint8_t>(fpPos++);
                        if (s.isF32) {
                            m_cb.movdXmmGp(xmm, kRax);
                        } else {
                            m_cb.movqXmmGp(xmm, kRax);
                        }
                    } else {
                        m_cb.movRR(kSysVGpRegs[gpPos++], kRax, true);
                    }
                }
            }
            m_cb.movRM64(kR10, kRbp, fnPtrSlot);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.testRR(kR10, kR10, true);
            m_cb.jccLabel(kCcNe, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            if (m_abi == X64Abi::Win64) {
                m_cb.callReg(kR10);
                m_cb.addRI32(kRsp, static_cast<int32_t>(winCallFrame));
            } else {
                if (fpCount == 0U) {
                    m_cb.xorRR(kRax, kRax, false);
                } else {
                    m_cb.movRI32(kRax, static_cast<uint32_t>(fpCount));
                }
                m_cb.callReg(kR10);
            }
            if (!isUnitOrNever(ty) && !isFloat(ty)) {
                emitNarrowScalar(ty);
            }
            return true;
        }

        if (tk == TargetKind::ClosureCall) {
            const NodeId calleeExpr = m_ast.c[id];
            const TypeId fnTyU = unwrapDistinct(m_sema.nodeTypes[calleeExpr]);
            const auto& fti = m_sema.types.fnTypeInfo(fnTyU);
            const int32_t closSlot = allocSlot(16U, 16U);
            if (!emitExprIntoSlot(calleeExpr, closSlot, fnTyU)) {
                return false;
            }
            const bool calleeSret = (fti.errorType != kErrorType) || isAggregate(fti.retType);
            struct CArgSlot
            {
                bool isFp = false;
                bool isWideSimd = false;
                bool isF32 = false;
                int32_t spillSlot = 0;
            };
            std::vector<CArgSlot> slots;
            slots.reserve(argCount + (calleeSret ? 1U : 0U));
            const bool useDestSret = calleeSret && (fti.errorType == kErrorType) && (hintMode != 0U) && (hintTy == ty);
            if (calleeSret) {
                const int32_t ptrSlot = allocSlot(8U, 16U);
                if (useDestSret) {
                    emitDestAddrToReg(kRax, hintMode, hintSlot, hintOff);
                } else {
                    const uint32_t sz = (fti.errorType != kErrorType) ? resultLayoutSize(fti.retType, fti.errorType)
                                                                      : typeSize(fti.retType);
                    const int32_t sretSlot = allocSlot(sz, 16U);
                    m_cb.leaRM(kRax, kRbp, sretSlot);
                }
                m_cb.movMR64(kRbp, ptrSlot, kRax);
                slots.push_back(CArgSlot{false, false, false, ptrSlot});
            }
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                const bool isInout = (i < fti.paramModes.size()) && (fti.paramModes[i] == ParamMode::Inout);
                const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
                const bool byPtr = isInout || isAggregate(argTy);
                const int32_t sp = allocSlot(16U, 16U);
                if (byPtr) {
                    if (isInout) {
                        if (!emitPlaceAddr(argExpr, kRax)) {
                            return false;
                        }
                    } else if (!emitExpr(argExpr, true)) {
                        return false;
                    }
                    m_cb.movMR64(kRbp, sp, kRax);
                    slots.push_back(CArgSlot{false, false, false, sp});
                } else {
                    if (!emitExpr(argExpr, true)) {
                        return false;
                    }
                    if (isSimdVec(argTy)) {
                        m_cb.movupsStore(kRbp, sp, 0U);
                        slots.push_back(CArgSlot{true, isSimd128(argTy) || isSimd96(argTy), false, sp});
                    } else if (isFloat(argTy)) {
                        const bool f32 = (m_sema.types.kindOf(argTy) == TypeKind::F32);
                        m_cb.movupsStore(kRbp, sp, 0U);
                        slots.push_back(CArgSlot{true, false, f32, sp});
                    } else {
                        m_cb.movMR64(kRbp, sp, kRax);
                        slots.push_back(CArgSlot{false, false, false, sp});
                    }
                }
            }
            constexpr std::array<uint8_t, 6> kSysVGpRegs = {kRdi, kRsi, kRdx, kRcx, kR8, kR9};
            constexpr std::array<uint8_t, 4> kWin64GpRegs = {kRcx, kRdx, kR8, kR9};
            uint32_t winExtraStack = 0U;
            if (m_abi == X64Abi::Win64) {
                const size_t stkCount = (slots.size() > 4U) ? (slots.size() - 4U) : 0U;
                winExtraStack = alignUpU32(static_cast<uint32_t>(32U + stkCount * 8U), 16U);
                m_cb.subRI32(kRsp, static_cast<int32_t>(winExtraStack));
                for (size_t i = 4U; i < slots.size(); ++i) {
                    if (slots[i].isWideSimd) {
                        m_cb.leaRM(kRax, kRbp, slots[i].spillSlot);
                    } else {
                        m_cb.movRM64(kRax, kRbp, slots[i].spillSlot);
                    }
                    m_cb.movMR64(kRsp, static_cast<int32_t>(32U + (i - 4U) * 8U), kRax);
                }
                for (size_t i = 0U; i < std::min<size_t>(slots.size(), 4U); ++i) {
                    if (slots[i].isFp) {
                        m_cb.movupsLoad(static_cast<uint8_t>(i), kRbp, slots[i].spillSlot);
                    } else {
                        m_cb.movRM64(kWin64GpRegs[i], kRbp, slots[i].spillSlot);
                    }
                }
            } else {
                size_t gpCount = 0U;
                size_t fpCount = 0U;
                for (const auto& s : slots) {
                    if (s.isFp) {
                        ++fpCount;
                    } else {
                        ++gpCount;
                    }
                }
                if (gpCount > 6U || fpCount > 8U) {
                    fail(m_ast.spans[id], "x86-64 SysV closure call exceeded register argument limit");
                    return false;
                }
                size_t gp = 0U;
                size_t fp = 0U;
                for (const auto& s : slots) {
                    if (s.isFp) {
                        m_cb.movupsLoad(static_cast<uint8_t>(fp++), kRbp, s.spillSlot);
                    } else {
                        m_cb.movRM64(kSysVGpRegs[gp++], kRbp, s.spillSlot);
                    }
                }
            }
            m_cb.movRM64(kR10, kRbp, closSlot + 8); // env_ptr in R10
            m_cb.movRM64(kR11, kRbp, closSlot); // fn_ptr in R11
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.testRR(kR11, kR11, true);
            m_cb.jccLabel(kCcNe, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            m_cb.callReg(kR11);
            if (winExtraStack > 0U) {
                m_cb.addRI32(kRsp, static_cast<int32_t>(winExtraStack));
            }
            if (useDestSret) {
                m_destUsed = true;
            }
            return true;
        }

        if (tk == TargetKind::Fn && target < m_sema.fns.size()) {
            const auto& callee = m_sema.fns[target];
            const bool isExtern = callee.isExternC;
            if (isExtern && !m_allowExternCalls) {
                fail(m_ast.spans[id], "extern C call is not supported on this x86-64 target");
                return false;
            }
            const bool calleeSret = (callee.errorType != kErrorType) || isAggregate(callee.returnType);
            if (isExtern && calleeSret) {
                fail(m_ast.spans[id],
                     "extern C call returning an aggregate by value is not supported in x86-64 lowering");
                return false;
            }
            struct ArgSlot
            {
                bool isFp = false;
                bool isWideSimd = false;
                bool isF32 = false;
                bool isVariadicFloat = false;
                int32_t spillSlot = 0;
            };
            std::vector<ArgSlot> slots;
            slots.reserve(argCount + (calleeSret ? 1U : 0U));
            const bool useDestSret =
                calleeSret && (callee.errorType == kErrorType) && (hintMode != 0U) && (hintTy == ty);
            if (calleeSret) {
                const int32_t ptrSlot = allocSlot(8U, 16U);
                if (useDestSret) {
                    emitDestAddrToReg(kRax, hintMode, hintSlot, hintOff);
                } else {
                    const uint32_t sz = (callee.errorType != kErrorType)
                        ? resultLayoutSize(callee.returnType, callee.errorType)
                        : typeSize(callee.returnType);
                    const int32_t sretSlot = allocSlot(sz, 16U);
                    m_cb.leaRM(kRax, kRbp, sretSlot);
                }
                m_cb.movMR64(kRbp, ptrSlot, kRax);
                slots.push_back(ArgSlot{false, false, false, false, ptrSlot});
            }
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                const bool isInout = (i < callee.params.size()) && (callee.params[i].mode == ParamMode::Inout);
                const TypeId paramTy = (i < callee.params.size()) ? callee.params[i].type : m_sema.nodeTypes[argExpr];
                if (isExtern && !isInout && isAggregate(paramTy)) {
                    fail(m_ast.spans[id],
                         "extern C call with by-value aggregate parameter is not supported in x86-64 lowering");
                    return false;
                }
                const bool byPtr = isInout || ((i < callee.params.size()) && isAggregate(callee.params[i].type));
                const int32_t sp = allocSlot(16U, 16U);
                if (byPtr) {
                    if (isInout) {
                        if (!emitPlaceAddr(argExpr, kRax)) {
                            return false;
                        }
                    } else if (!emitExpr(argExpr, true)) {
                        return false;
                    }
                    m_cb.movMR64(kRbp, sp, kRax);
                    slots.push_back(ArgSlot{false, false, false, false, sp});
                } else {
                    const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
                    if (!emitExpr(argExpr, true)) {
                        return false;
                    }
                    if (isSimdVec(argTy)) {
                        m_cb.movupsStore(kRbp, sp, 0U);
                        slots.push_back(ArgSlot{true, isSimd128(argTy) || isSimd96(argTy), false, false, sp});
                    } else if (isFloat(argTy)) {
                        const bool isVarArg =
                            isExtern && (callee.externVariadicAfter > 0U) && (i >= callee.externVariadicAfter);
                        const bool isVarF32 = isVarArg && (m_sema.types.kindOf(argTy) == TypeKind::F32);
                        if (isVarF32) {
                            m_cb.cvtss2sd(0U, 0U);
                        }
                        const bool f32 = !isVarF32 && (m_sema.types.kindOf(argTy) == TypeKind::F32);
                        m_cb.movupsStore(kRbp, sp, 0U);
                        slots.push_back(ArgSlot{true, false, f32, isVarArg, sp});
                    } else {
                        m_cb.movMR64(kRbp, sp, kRax);
                        slots.push_back(ArgSlot{false, false, false, false, sp});
                    }
                }
            }

            constexpr std::array<uint8_t, 6> kSysVGpRegs = {kRdi, kRsi, kRdx, kRcx, kR8, kR9};
            constexpr std::array<uint8_t, 4> kWin64GpRegs = {kRcx, kRdx, kR8, kR9};
            if (m_abi == X64Abi::Win64) {
                const size_t stkCount = (slots.size() > 4U) ? (slots.size() - 4U) : 0U;
                const uint32_t callFrame = alignUpU32(static_cast<uint32_t>(32U + stkCount * 8U), 16U);
                m_cb.subRI32(kRsp, static_cast<int32_t>(callFrame));
                for (size_t i = 4U; i < slots.size(); ++i) {
                    if (slots[i].isWideSimd) {
                        m_cb.leaRM(kRax, kRbp, slots[i].spillSlot);
                    } else {
                        m_cb.movRM64(kRax, kRbp, slots[i].spillSlot);
                    }
                    m_cb.movMR64(kRsp, static_cast<int32_t>(32U + (i - 4U) * 8U), kRax);
                }
                for (size_t i = 0U; i < std::min<size_t>(slots.size(), 4U); ++i) {
                    if (slots[i].isFp) {
                        m_cb.movupsLoad(static_cast<uint8_t>(i), kRbp, slots[i].spillSlot);
                        if (slots[i].isVariadicFloat) {
                            // Win64 ABI: variadic float args in slots 0..3 must be mirrored in corresponding GP reg.
                            m_cb.movRM64(kWin64GpRegs[i], kRbp, slots[i].spillSlot);
                        }
                    } else {
                        m_cb.movRM64(kWin64GpRegs[i], kRbp, slots[i].spillSlot);
                    }
                }
                if (isExtern) {
                    if (!m_emitObj) {
                        // PE32+ executable: indirect call through IAT slot (`call qword ptr [rip + disp32]`).
                        const uint32_t patchOff = m_cb.callRipIndirect();
                        m_externRelocs.push_back(X64ExternReloc{patchOff, target});
                    } else {
                        // COFF object: direct rel32 call (`IMAGE_REL_AMD64_REL32`).
                        m_cb.u8(0xE8U);
                        const uint32_t patchOff = m_cb.pos();
                        m_cb.i32(0);
                        m_externRelocs.push_back(X64ExternReloc{patchOff, target});
                    }
                    if (!calleeSret && !isUnitOrNever(ty) && !isFloat(ty) && !isSimdVec(ty)) {
                        emitNarrowScalar(ty);
                    }
                } else {
                    m_cb.callLabel(m_fnLabels[target]);
                }
                m_cb.addRI32(kRsp, static_cast<int32_t>(callFrame));
            } else {
                size_t gpCount = 0U;
                size_t fpCount = 0U;
                for (const auto& s : slots) {
                    if (s.isFp) {
                        ++fpCount;
                    } else {
                        ++gpCount;
                    }
                }
                if (gpCount > 6U || fpCount > 8U) {
                    fail(m_ast.spans[id], "x86-64 SysV call exceeded register argument limit");
                    return false;
                }
                size_t gpPos = 0U;
                size_t fpPos = 0U;
                for (const auto& s : slots) {
                    if (s.isFp) {
                        m_cb.movupsLoad(static_cast<uint8_t>(fpPos++), kRbp, s.spillSlot);
                    } else {
                        m_cb.movRM64(kSysVGpRegs[gpPos++], kRbp, s.spillSlot);
                    }
                }
                if (isExtern) {
                    if (fpCount == 0U) {
                        m_cb.xorRR(kRax, kRax, false);
                    } else {
                        m_cb.movRI32(kRax, static_cast<uint32_t>(fpCount));
                    }
                    m_cb.u8(0xE8U);
                    const uint32_t patchOff = m_cb.pos();
                    m_cb.i32(0);
                    m_externRelocs.push_back(X64ExternReloc{patchOff, target});
                    if (!calleeSret && !isUnitOrNever(ty) && !isFloat(ty) && !isSimdVec(ty)) {
                        emitNarrowScalar(ty);
                    }
                } else {
                    m_cb.callLabel(m_fnLabels[target]);
                }
            }
            if (useDestSret) {
                m_destUsed = true;
            }
            return true;
        }

        fail(m_ast.spans[id], "unsupported call target in x86-64 lowering");
        return false;
    }

    bool emitField(NodeId id, TypeId ty)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        if (tk == TargetKind::OptionNone) {
            const int32_t slot = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
            m_cb.leaRM(kR10, kRbp, slot);
            memzeroConst(kR10, typeSize(ty));
            m_cb.leaRM(kRax, kRbp, slot);
            return true;
        }
        if (tk == TargetKind::IdNull) {
            m_cb.xorRR(kRax, kRax, false);
            return true;
        }
        if (tk == TargetKind::EnumVariant) {
            const uint32_t tag = m_sema.nodeTargets[id];
            if (isAggregate(ty)) {
                const int32_t slot = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
                m_cb.leaRM(kR10, kRbp, slot);
                memzeroConst(kR10, typeSize(ty));
                m_cb.movRI32(kR11, tag);
                m_cb.movMR32(kRbp, slot, kR11);
                m_cb.leaRM(kRax, kRbp, slot);
            } else {
                m_cb.movRI32(kRax, tag);
            }
            return true;
        }
        if (tk == TargetKind::Const) {
            return emitIdent(id, ty);
        }
        if (tk == TargetKind::TableColField) {
            const NodeId colAccess = m_ast.a[id];
            const NodeId tblNode = m_ast.a[colAccess];
            const TypeId tblTy = unwrapDistinct(m_sema.nodeTypes[tblNode]);
            const auto& ti = m_sema.types.tableInfo(tblTy);
            size_t colIdx = ti.cols.size();
            for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
                if (ti.cols[ci].name == m_ast.names[id]) {
                    colIdx = ci;
                    break;
                }
            }
            if (colIdx >= ti.cols.size()) {
                fail(m_ast.spans[id], "table column not found in x86-64 lowering");
                return false;
            }
            if (!emitPlaceAddr(tblNode, kR10)) {
                return false;
            }
            m_cb.movRM64(kRcx, kR10, 0);
            m_cb.movRM64(kRdx, kR10, 24);
            m_cb.cmpRR(kRcx, kRdx, true);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.jccLabel(kCcE, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            const int32_t sliceSlot = allocSlot(16U, 16U);
            m_cb.movRM64(kR11, kR10, static_cast<int32_t>(72U + colIdx * 8U));
            m_cb.movMR64(kRbp, sliceSlot, kR11);
            m_cb.movMR64(kRbp, sliceSlot + 8, kRcx);
            m_cb.leaRM(kRax, kRbp, sliceSlot);
            return true;
        }
        const NodeId base = m_ast.a[id];
        if (tk == TargetKind::SimdLane) {
            const uint32_t lane = m_sema.nodeTargets[id];
            const TypeId vecTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (!emitExpr(base, true)) {
                return false;
            }
            const auto& sv = m_sema.types.simdVecInfo(vecTy);
            const int32_t tmpSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, tmpSlot, 0U);
            loadTyped(kRbp, tmpSlot + static_cast<int32_t>(lane * typeSize(sv.elem)), sv.elem);
            return true;
        }
        if (tk == TargetKind::SimdSwizzle) {
            const uint32_t mask = m_sema.nodeTargets[id];
            const uint32_t count = mask >> 16U;
            const TypeId baseVecTy = unwrapDistinct(m_sema.nodeTypes[base]);
            const auto& sv = m_sema.types.simdVecInfo(baseVecTy);
            const uint32_t elemSz = typeSize(sv.elem);
            if (!emitExpr(base, true)) {
                return false;
            }
            const int32_t srcSlot = allocSlot(16U, 16U);
            const int32_t dstSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, srcSlot, 0U);
            m_cb.leaRM(kR10, kRbp, dstSlot);
            memzeroConst(kR10, 16U);
            for (uint32_t i = 0U; i < count; ++i) {
                const uint32_t lane = (mask >> (i * 2U)) & 3U;
                m_cb.leaRM(kR10, kRbp, dstSlot + static_cast<int32_t>(i * elemSz));
                m_cb.leaRM(kRcx, kRbp, srcSlot + static_cast<int32_t>(lane * elemSz));
                memcpyConst(kR10, kRcx, elemSz);
            }
            m_cb.movupsLoad(0U, kRbp, dstSlot);
            return true;
        }
        if (!emitPlaceAddr(id, kR10)) {
            return false;
        }
        if (isAggregate(ty)) {
            m_cb.movRR(kRax, kR10, true);
        } else {
            loadTyped(kR10, 0, ty);
        }
        return true;
    }

    bool emitIndex(NodeId id, TypeId ty)
    {
        const NodeId base = m_ast.a[id];
        const NodeId idxNode = m_ast.b[id];
        const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
        if (isSimdVec(baseTy)) {
            if (!emitExpr(base, true)) {
                return false;
            }
            const int32_t tmpSlot = allocSlot(16U, 16U);
            m_cb.movupsStore(kRbp, tmpSlot, 0U);
            if (!emitExpr(idxNode, true)) {
                return false;
            }
            const auto& sv = m_sema.types.simdVecInfo(baseTy);
            const uint32_t elemSz = typeSize(sv.elem);
            m_cb.movRI64(kR10, sv.lanes);
            m_cb.cmpRR(kRax, kR10, true);
            const uint32_t okLbl = m_cb.newLabel();
            if (m_inKernel) {
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.jccLabel(kCcB, okLbl);
                const int32_t oobSlot = allocSlot(16U, 16U);
                m_cb.leaRM(kR10, kRbp, oobSlot);
                memzeroConst(kR10, 16U);
                loadTyped(kR10, 0, sv.elem);
                m_cb.jmpLabel(doneLbl);
                m_cb.bindLabel(okLbl);
                m_cb.movRI64(kR10, elemSz);
                m_cb.imulRR(kRax, kR10, true);
                m_cb.leaRM(kR10, kRbp, tmpSlot);
                m_cb.addRR(kR10, kRax, true);
                loadTyped(kR10, 0, sv.elem);
                m_cb.bindLabel(doneLbl);
                return true;
            }
            m_cb.jccLabel(kCcB, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            m_cb.movRI64(kR10, elemSz);
            m_cb.imulRR(kRax, kR10, true);
            m_cb.leaRM(kR10, kRbp, tmpSlot);
            m_cb.addRR(kR10, kRax, true);
            loadTyped(kR10, 0, sv.elem);
            return true;
        }
        if (!emitPlaceAddr(id, kR10)) {
            return false;
        }
        if (isAggregate(ty)) {
            m_cb.movRR(kRax, kR10, true);
        } else {
            loadTyped(kR10, 0, ty);
        }
        return true;
    }

    bool emitStructLit(NodeId id, TypeId ty, uint8_t hintMode, int32_t hintSlot, int32_t hintOff, TypeId hintTy)
    {
        const TypeKind tk = m_sema.types.kindOf(ty);
        if (tk != TypeKind::Struct && tk != TypeKind::TableRow) {
            fail(m_ast.spans[id], "unsupported struct literal type in x86-64 lowering");
            return false;
        }
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        const NodeId baseExpr = m_ast.d[id];
        const bool hasZeroed = (m_ast.flags[id] & kFlagZeroed) != 0;
        if (tk == TypeKind::TableRow) {
            const uint32_t sz = alignUpU32(std::max<uint32_t>(typeSize(ty), 8U), 8U);
            const int32_t slot = allocSlot(sz, 16U);
            m_cb.leaRM(kR10, kRbp, slot);
            memzeroConst(kR10, sz);
            const auto& ti = m_sema.types.tableInfo(m_sema.types.tableRowTarget(ty));
            std::vector<uint8_t> providedCols(ti.cols.size(), 0U);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = m_ast.listPool[s + i];
                const SymId fname = m_ast.names[fi];
                for (size_t k = 0; k < ti.cols.size(); ++k) {
                    if (ti.cols[k].name == fname) {
                        providedCols[k] = 1U;
                        if (!emitExpr(m_ast.a[fi], true)) {
                            return false;
                        }
                        const int32_t foff = slot + static_cast<int32_t>(tableRowColOffset(ty, k));
                        if (isAggregate(ti.cols[k].type)) {
                            m_cb.leaRM(kR10, kRbp, foff);
                            memcpyConst(kR10, kRax, typeSize(ti.cols[k].type));
                        } else {
                            storeTyped(kRbp, foff, ti.cols[k].type);
                        }
                        break;
                    }
                }
            }
            if (baseExpr != kInvalidNode) {
                if (!emitExpr(baseExpr, true)) {
                    return false;
                }
                const int32_t basePtrSlot = allocSlot(8U, 8U);
                m_cb.movMR64(kRbp, basePtrSlot, kRax);
                for (size_t k = 0; k < ti.cols.size(); ++k) {
                    if (providedCols[k] != 0U) {
                        continue;
                    }
                    const uint32_t colOff = tableRowColOffset(ty, k);
                    const uint32_t colSz = typeSize(ti.cols[k].type);
                    if (colSz == 0U) {
                        continue;
                    }
                    m_cb.movRM64(kR11, kRbp, basePtrSlot);
                    if (colOff > 0U) {
                        m_cb.leaRM(kR11, kR11, static_cast<int32_t>(colOff));
                    }
                    m_cb.leaRM(kR10, kRbp, slot + static_cast<int32_t>(colOff));
                    memcpyConst(kR10, kR11, colSz);
                }
            }
            m_cb.leaRM(kRax, kRbp, slot);
            return true;
        }

        const auto& si = m_sema.types.structInfo(ty);
        const auto sl = m_sema.types.structLayoutOf(ty);
        const uint32_t rawSz = typeSize(ty);
        bool hasAnyDefault = false;
        if (baseExpr == kInvalidNode && !hasZeroed) {
            for (const auto& f : si.fields) {
                if (f.defaultExpr != kInvalidNode) {
                    hasAnyDefault = true;
                    break;
                }
            }
        }
        bool allDense = !si.isUnion && (c == si.fields.size()) && baseExpr == kInvalidNode;
        if (allDense) {
            uint64_t covered = 0U;
            for (const auto& f : si.fields) {
                const TypeId ft = unwrapDistinct(f.type);
                if (isUnitOrNever(ft)) {
                    allDense = false;
                    break;
                }
                covered += typeSize(ft);
            }
            if (covered != rawSz) {
                allDense = false;
            }
        }
        bool canDest = (hintMode != 0U) && (hintTy == ty) && !si.isUnion && baseExpr == kInvalidNode && !hasAnyDefault;
        if (canDest) {
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = m_ast.listPool[s + i];
                if (exprCanNonlocalExit(m_ast.a[fi])) {
                    canDest = false;
                    break;
                }
            }
        }
        if (canDest) {
            if (!allDense && rawSz > 0U) {
                emitDestAddrToReg(kR10, hintMode, hintSlot, hintOff);
                memzeroConst(kR10, rawSz);
            }
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = m_ast.listPool[s + i];
                const SymId fname = m_ast.names[fi];
                for (size_t k = 0; k < si.fields.size() && k < sl.fields.size(); ++k) {
                    if (si.fields[k].name == fname) {
                        if (sl.fields[k].isStridedStd140Array || sl.fields[k].isStridedStd140Matrix) {
                            fail(m_ast.spans[id], "strided std140 field is not supported in x86-64 lowering");
                            return false;
                        }
                        const TypeId ft = unwrapDistinct(si.fields[k].type);
                        const int32_t foff = static_cast<int32_t>(sl.fields[k].byteOffset);
                        if (isAggregate(ft)) {
                            m_destMode = hintMode;
                            m_destSlot = (hintMode == 1U) ? (hintSlot + hintOff + foff) : hintSlot;
                            m_destOff = (hintMode == 1U) ? 0 : (hintOff + foff);
                            m_destTy = ft;
                            m_destUsed = false;
                            if (!emitExpr(m_ast.a[fi], true)) {
                                m_destMode = 0U;
                                m_destUsed = false;
                                return false;
                            }
                            const bool fDestUsed = m_destUsed;
                            m_destMode = 0U;
                            m_destUsed = false;
                            if (!fDestUsed) {
                                emitDestAddrToReg(kR10, hintMode, hintSlot, hintOff + foff);
                                memcpyConst(kR10, kRax, typeSize(ft));
                            }
                        } else {
                            if (!emitExpr(m_ast.a[fi], true)) {
                                return false;
                            }
                            if (hintMode == 1U) {
                                storeTyped(kRbp, hintSlot + hintOff + foff, ft);
                            } else {
                                m_cb.movRM64(kR10, kRbp, hintSlot);
                                storeTyped(kR10, hintOff + foff, ft);
                            }
                        }
                        break;
                    }
                }
            }
            m_destUsed = true;
            return true;
        }
        const uint32_t sz = alignUpU32(std::max<uint32_t>(rawSz, 8U), 8U);
        const int32_t slot = allocSlot(sz, 16U);
        if (!allDense) {
            m_cb.leaRM(kR10, kRbp, slot);
            memzeroConst(kR10, sz);
        }
        std::vector<uint8_t> providedFields(si.fields.size(), 0U);
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId fi = m_ast.listPool[s + i];
            const SymId fname = m_ast.names[fi];
            for (size_t k = 0; k < si.fields.size() && k < sl.fields.size(); ++k) {
                if (si.fields[k].name == fname) {
                    providedFields[k] = 1U;
                    if (sl.fields[k].isStridedStd140Array || sl.fields[k].isStridedStd140Matrix) {
                        fail(m_ast.spans[id], "strided std140 field is not supported in x86-64 lowering");
                        return false;
                    }
                    const TypeId ft = unwrapDistinct(si.fields[k].type);
                    const int32_t foff = slot + static_cast<int32_t>(sl.fields[k].byteOffset);
                    if (isAggregate(ft)) {
                        m_destMode = 1U;
                        m_destSlot = foff;
                        m_destOff = 0;
                        m_destTy = ft;
                        m_destUsed = false;
                        if (!emitExpr(m_ast.a[fi], true)) {
                            m_destMode = 0U;
                            m_destUsed = false;
                            return false;
                        }
                        const bool fDestUsed = m_destUsed;
                        m_destMode = 0U;
                        m_destUsed = false;
                        if (!fDestUsed) {
                            m_cb.leaRM(kR10, kRbp, foff);
                            memcpyConst(kR10, kRax, typeSize(ft));
                        }
                    } else {
                        if (!emitExpr(m_ast.a[fi], true)) {
                            return false;
                        }
                        storeTyped(kRbp, foff, ft);
                    }
                    break;
                }
            }
        }
        if (baseExpr != kInvalidNode) {
            if (!emitExpr(baseExpr, true)) {
                return false;
            }
            const int32_t basePtrSlot = allocSlot(8U, 8U);
            m_cb.movMR64(kRbp, basePtrSlot, kRax);
            for (size_t k = 0; k < si.fields.size() && k < sl.fields.size(); ++k) {
                if (providedFields[k] != 0U) {
                    continue;
                }
                const uint32_t fieldOff = static_cast<uint32_t>(sl.fields[k].byteOffset);
                const uint32_t fieldSz = typeSize(unwrapDistinct(si.fields[k].type));
                if (fieldSz == 0U) {
                    continue;
                }
                m_cb.movRM64(kR11, kRbp, basePtrSlot);
                if (fieldOff > 0U) {
                    m_cb.leaRM(kR11, kR11, static_cast<int32_t>(fieldOff));
                }
                m_cb.leaRM(kR10, kRbp, slot + static_cast<int32_t>(fieldOff));
                memcpyConst(kR10, kR11, fieldSz);
            }
        } else if (!hasZeroed) {
            for (size_t k = 0; k < si.fields.size() && k < sl.fields.size(); ++k) {
                if (providedFields[k] != 0U || si.fields[k].defaultExpr == kInvalidNode) {
                    continue;
                }
                const TypeId ft = unwrapDistinct(si.fields[k].type);
                const int32_t foff = slot + static_cast<int32_t>(sl.fields[k].byteOffset);
                if (isAggregate(ft)) {
                    if (!emitExpr(si.fields[k].defaultExpr, true)) {
                        return false;
                    }
                    m_cb.leaRM(kR10, kRbp, foff);
                    memcpyConst(kR10, kRax, typeSize(ft));
                } else {
                    if (!emitExpr(si.fields[k].defaultExpr, true)) {
                        return false;
                    }
                    storeTyped(kRbp, foff, ft);
                }
            }
        }
        m_cb.leaRM(kRax, kRbp, slot);
        return true;
    }

    bool emitArrayLit(NodeId id, TypeId ty, uint8_t hintMode, int32_t hintSlot, int32_t hintOff, TypeId hintTy)
    {
        const auto& ai = m_sema.types.arrayInfo(ty);
        const TypeId elemTy = unwrapDistinct(ai.elem);
        const uint32_t elemSz = typeSize(elemTy);
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        bool canDest = (hintMode != 0U) && (hintTy == ty);
        if (canDest) {
            for (uint32_t i = 0; i < c; ++i) {
                if (exprCanNonlocalExit(m_ast.listPool[s + i])) {
                    canDest = false;
                    break;
                }
            }
        }
        if (canDest) {
            for (uint32_t i = 0; i < c; ++i) {
                const int32_t relOff = static_cast<int32_t>(i * elemSz);
                if (isAggregate(elemTy)) {
                    m_destMode = hintMode;
                    m_destSlot = (hintMode == 1U) ? (hintSlot + hintOff + relOff) : hintSlot;
                    m_destOff = (hintMode == 1U) ? 0 : (hintOff + relOff);
                    m_destTy = elemTy;
                    m_destUsed = false;
                    if (!emitExpr(m_ast.listPool[s + i], true)) {
                        m_destMode = 0U;
                        m_destUsed = false;
                        return false;
                    }
                    const bool eDestUsed = m_destUsed;
                    m_destMode = 0U;
                    m_destUsed = false;
                    if (!eDestUsed) {
                        emitDestAddrToReg(kR10, hintMode, hintSlot, hintOff + relOff);
                        memcpyConst(kR10, kRax, elemSz);
                    }
                } else {
                    if (!emitExpr(m_ast.listPool[s + i], true)) {
                        return false;
                    }
                    if (hintMode == 1U) {
                        storeTyped(kRbp, hintSlot + hintOff + relOff, elemTy);
                    } else {
                        m_cb.movRM64(kR10, kRbp, hintSlot);
                        storeTyped(kR10, hintOff + relOff, elemTy);
                    }
                }
            }
            m_destUsed = true;
            return true;
        }
        const int32_t slot = allocSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
        for (uint32_t i = 0; i < c; ++i) {
            const int32_t eoff = slot + static_cast<int32_t>(i * elemSz);
            if (isAggregate(elemTy)) {
                m_destMode = 1U;
                m_destSlot = eoff;
                m_destOff = 0;
                m_destTy = elemTy;
                m_destUsed = false;
                if (!emitExpr(m_ast.listPool[s + i], true)) {
                    m_destMode = 0U;
                    m_destUsed = false;
                    return false;
                }
                const bool eDestUsed = m_destUsed;
                m_destMode = 0U;
                m_destUsed = false;
                if (!eDestUsed) {
                    m_cb.leaRM(kR10, kRbp, eoff);
                    memcpyConst(kR10, kRax, elemSz);
                }
            } else {
                if (!emitExpr(m_ast.listPool[s + i], true)) {
                    return false;
                }
                storeTyped(kRbp, eoff, elemTy);
            }
        }
        m_cb.leaRM(kRax, kRbp, slot);
        return true;
    }
};

} // namespace EmitNativeDetail

std::expected<NativeTarget, std::string> parseNativeTarget(std::string_view name)
{
    if (name == "x86_64-linux-elf") {
        return NativeTarget::X86_64LinuxElf;
    }
    if (name == "aarch64-linux-elf") {
        return NativeTarget::Aarch64LinuxElf;
    }
    if (name == "x86_64-freebsd-elf") {
        return NativeTarget::X86_64FreeBsdElf;
    }
    if (name == "aarch64-freebsd-elf") {
        return NativeTarget::Aarch64FreeBsdElf;
    }
    if (name == "wasm32" || name == "wasm32-unknown-unknown" || name == "wasm32-wasi" || name == "wasm32-wasip1"
        || name == "wasm32-wasip2") {
        return NativeTarget::Wasm32;
    }
    if (name == "wasm64" || name == "wasm64-unknown-unknown" || name == "wasm64-wasi") {
        return NativeTarget::Wasm64;
    }
    if (name == "x86_64-windows-pe") {
        return NativeTarget::X86_64WindowsPe;
    }
    if (name == "x86_64-windows-coff") {
        return NativeTarget::X86_64WindowsCoff;
    }
    if (name == "aarch64-macos-macho") {
        return NativeTarget::Aarch64MacosMacho;
    }
    if (name == "x86_64-macos-macho") {
        return NativeTarget::X86_64MacosMacho;
    }
    return std::unexpected("unknown target '" + std::string(name)
                           + "' (supported: x86_64-linux-elf, aarch64-linux-elf, x86_64-freebsd-elf, "
                             "aarch64-freebsd-elf, wasm32, wasm64, x86_64-windows-pe, x86_64-windows-coff, "
                             "aarch64-macos-macho, x86_64-macos-macho)");
}

std::string_view nativeTargetName(NativeTarget target)
{
    switch (target) {
    case NativeTarget::X86_64LinuxElf:
        return "x86_64-linux-elf";
    case NativeTarget::Aarch64LinuxElf:
        return "aarch64-linux-elf";
    case NativeTarget::X86_64FreeBsdElf:
        return "x86_64-freebsd-elf";
    case NativeTarget::Aarch64FreeBsdElf:
        return "aarch64-freebsd-elf";
    case NativeTarget::Wasm32:
        return "wasm32";
    case NativeTarget::Wasm64:
        return "wasm64";
    case NativeTarget::X86_64WindowsPe:
        return "x86_64-windows-pe";
    case NativeTarget::X86_64WindowsCoff:
        return "x86_64-windows-coff";
    case NativeTarget::Aarch64MacosMacho:
        return "aarch64-macos-macho";
    case NativeTarget::X86_64MacosMacho:
        return "x86_64-macos-macho";
    }
    return "unknown";
}

TargetInfo nativeTargetInfo(NativeTarget target)
{
    switch (target) {
    case NativeTarget::X86_64LinuxElf:
        return TargetInfo{TargetOs::Linux, TargetArch::X86_64};
    case NativeTarget::Aarch64LinuxElf:
        return TargetInfo{TargetOs::Linux, TargetArch::Aarch64};
    case NativeTarget::X86_64FreeBsdElf:
        return TargetInfo{TargetOs::FreeBSD, TargetArch::X86_64};
    case NativeTarget::Aarch64FreeBsdElf:
        return TargetInfo{TargetOs::FreeBSD, TargetArch::Aarch64};
    case NativeTarget::Wasm32:
        return TargetInfo{TargetOs::Wasi, TargetArch::Wasm32};
    case NativeTarget::Wasm64:
        return TargetInfo{TargetOs::Wasi, TargetArch::Wasm64};
    case NativeTarget::X86_64WindowsPe:
    case NativeTarget::X86_64WindowsCoff:
        return TargetInfo{TargetOs::Windows, TargetArch::X86_64};
    case NativeTarget::Aarch64MacosMacho:
        return TargetInfo{TargetOs::MacOS, TargetArch::Aarch64};
    case NativeTarget::X86_64MacosMacho:
        return TargetInfo{TargetOs::MacOS, TargetArch::X86_64};
    }
    return hostTargetInfo();
}

bool targetSupportsEmitObj(NativeTarget target)
{
    switch (target) {
    case NativeTarget::X86_64LinuxElf:
    case NativeTarget::Aarch64LinuxElf:
    case NativeTarget::X86_64FreeBsdElf:
    case NativeTarget::Aarch64FreeBsdElf:
    case NativeTarget::X86_64WindowsPe:
    case NativeTarget::X86_64WindowsCoff:
    case NativeTarget::Aarch64MacosMacho:
    case NativeTarget::X86_64MacosMacho:
        return true;
    case NativeTarget::Wasm32:
    case NativeTarget::Wasm64:
        return false;
    }
    return false;
}

bool targetSupportsEmitStaticLib(NativeTarget target)
{
    switch (target) {
    case NativeTarget::X86_64LinuxElf:
    case NativeTarget::Aarch64LinuxElf:
    case NativeTarget::X86_64FreeBsdElf:
    case NativeTarget::Aarch64FreeBsdElf:
        return true;
    default:
        return false;
    }
}

bool targetSupportsEmitSharedLib(NativeTarget target)
{
    switch (target) {
    case NativeTarget::X86_64LinuxElf:
    case NativeTarget::Aarch64LinuxElf:
    case NativeTarget::X86_64FreeBsdElf:
    case NativeTarget::Aarch64FreeBsdElf:
        return true;
    default:
        return false;
    }
}

bool isExecutableOutput(NativeTarget target, bool emitObj, bool emitStaticLib, bool emitSharedLib)
{
    if (emitObj || emitStaticLib || emitSharedLib) {
        return false;
    }
    switch (target) {
    case NativeTarget::X86_64LinuxElf:
    case NativeTarget::Aarch64LinuxElf:
    case NativeTarget::X86_64FreeBsdElf:
    case NativeTarget::Aarch64FreeBsdElf:
    case NativeTarget::X86_64WindowsPe:
    case NativeTarget::Aarch64MacosMacho:
    case NativeTarget::X86_64MacosMacho:
        return true;
    case NativeTarget::Wasm32:
    case NativeTarget::Wasm64:
    case NativeTarget::X86_64WindowsCoff:
        return false;
    }
    return false;
}

std::expected<std::vector<uint8_t>, std::string> emitProgramNative(const AstPool& ast, const StringPool& strings,
                                                                   const SemaResult& sema, DiagSink& diags,
                                                                   const NativeEmitOptions& opts)
{
    const int modeCount = (opts.emitObj ? 1 : 0) + (opts.emitStaticLib ? 1 : 0) + (opts.emitSharedLib ? 1 : 0);
    if (modeCount > 1) {
        const std::string msg = "'--emit-obj', '--emit-staticlib', and '--emit-sharedlib' cannot be combined";
        diags.error("E_TARGET_UNSUPPORTED", Span{}, msg);
        return std::unexpected(msg);
    }
    const bool hasLinkFlags = !opts.extraLinkLibs.empty() || !opts.rpaths.empty() || !opts.dynamicLinker.empty();
    if (hasLinkFlags && !isExecutableOutput(opts.target, opts.emitObj, opts.emitStaticLib, opts.emitSharedLib)) {
        const std::string msg = "'--link', '--rpath', and '--dynamic-linker' require an executable output target";
        diags.error("E_TARGET_UNSUPPORTED", Span{}, msg);
        return std::unexpected(msg);
    }
    if (opts.emitObj && !targetSupportsEmitObj(opts.target)) {
        const std::string msg =
            "target '" + std::string(nativeTargetName(opts.target)) + "' does not support '--emit-obj'";
        diags.error("E_TARGET_UNSUPPORTED", Span{}, msg);
        return std::unexpected(msg);
    }
    if (opts.emitStaticLib && !targetSupportsEmitStaticLib(opts.target)) {
        const std::string msg =
            "target '" + std::string(nativeTargetName(opts.target)) + "' does not support '--emit-staticlib'";
        diags.error("E_TARGET_UNSUPPORTED", Span{}, msg);
        return std::unexpected(msg);
    }
    if (opts.emitSharedLib && !targetSupportsEmitSharedLib(opts.target)) {
        const std::string msg =
            "target '" + std::string(nativeTargetName(opts.target)) + "' does not support '--emit-sharedlib'";
        diags.error("E_TARGET_UNSUPPORTED", Span{}, msg);
        return std::unexpected(msg);
    }
    if (opts.emitDebugInfo
        && (opts.emitObj || opts.emitStaticLib || opts.emitSharedLib
            || (opts.target != NativeTarget::X86_64LinuxElf && opts.target != NativeTarget::X86_64FreeBsdElf))) {
        const std::string msg =
            "'-g' / '--debug-info' is only supported for 'x86_64-linux-elf' and 'x86_64-freebsd-elf' native "
            "executables";
        diags.error("E_TARGET_UNSUPPORTED", Span{}, msg);
        return std::unexpected(msg);
    }
    if (opts.emitSymbols && !opts.emitObj && !opts.emitStaticLib && !opts.emitSharedLib
        && opts.target != NativeTarget::X86_64LinuxElf && opts.target != NativeTarget::X86_64FreeBsdElf) {
        const std::string msg =
            "'--symbols' is only supported for 'x86_64-linux-elf' and 'x86_64-freebsd-elf' native executables or "
            "object/library outputs";
        diags.error("E_TARGET_UNSUPPORTED", Span{}, msg);
        return std::unexpected(msg);
    }

    using EmitNativeDetail::X64Abi;
    using EmitNativeDetail::X64Emitter;

    auto emitElfArtifact = [&](ObjArch arch, ElfOsAbi osAbi) -> std::expected<std::vector<uint8_t>, std::string> {
        std::expected<ObjectPayload, std::string> payload =
            std::unexpected(std::string("uninitialized ELF64 object payload"));
        if (arch == ObjArch::AArch64) {
            const Aarch64TargetOs armOs =
                (osAbi == ElfOsAbi::FreeBsd) ? Aarch64TargetOs::FreeBsd : Aarch64TargetOs::Linux;
            payload = emitProgramAarch64ObjectPayload(ast, strings, sema, armOs, diags);
        } else {
            const X64Abi abi = (osAbi == ElfOsAbi::FreeBsd) ? X64Abi::SysVFreeBsd : X64Abi::SysVLinux;
            X64Emitter emitter(ast, strings, sema, diags, abi, /*emitObj=*/true, /*emitDebugInfo=*/false,
                               /*allowExternCalls=*/true);
            payload = emitter.runObject();
        }
        if (!payload) {
            return std::unexpected(payload.error());
        }
        if (opts.emitSharedLib) {
            return buildElf64SharedLibrary(*payload, arch, osAbi);
        }
        auto objBytes = buildElf64Object(*payload, arch, osAbi);
        if (!objBytes) {
            return std::unexpected(objBytes.error());
        }
        if (opts.emitStaticLib) {
            const std::string member =
                opts.archiveMemberName.empty() ? std::string("stria_lib.o") : opts.archiveMemberName;
            const auto exported = collectExportedSymbols(*payload);
            return buildArArchive(member, *objBytes, exported);
        }
        return objBytes;
    };

    auto buildSymtabOnlySecs = [](const DwarfProgramInfo& info) -> ElfDebugSections {
        ElfDebugSections secs;
        if (info.entryStubEnd > info.entryStubStart) {
            secs.funcSymbols.push_back(
                ElfFuncSymbol{"_start", info.entryStubStart, info.entryStubEnd - info.entryStubStart, true});
        }
        for (const auto& fn : info.funcs) {
            if (fn.codeEnd > fn.codeStart && !fn.name.empty()) {
                secs.funcSymbols.push_back(
                    ElfFuncSymbol{fn.name, fn.codeStart, fn.codeEnd - fn.codeStart, fn.isGlobal});
            }
        }
        return secs;
    };

    switch (opts.target) {
    case NativeTarget::X86_64LinuxElf: {
        if (opts.emitObj || opts.emitStaticLib || opts.emitSharedLib) {
            return emitElfArtifact(ObjArch::X86_64, ElfOsAbi::SysV);
        }
        const bool wantDebug = opts.emitDebugInfo && (opts.sources != nullptr);
        const bool wantSymbols = opts.emitSymbols && !wantDebug;
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::SysVLinux, false, wantDebug, /*allowExternCalls=*/true,
                           opts.extraLinkLibs, opts.rpaths, opts.dynamicLinker, wantSymbols);
        auto payload = emitter.run();
        if (!payload) {
            return std::unexpected(payload.error());
        }
        if (!payload->externImportSyms.empty() || !payload->linkLibs.empty() || !payload->rpaths.empty()
            || !payload->dynamicLinker.empty()) {
            if (wantDebug || wantSymbols) {
                const ElfDebugSections symSecs = buildSymtabOnlySecs(emitter.dwarfInfo());
                return buildElf64DynamicExecutable(*payload, ElfOsAbi::SysV, &symSecs);
            }
            return buildElf64DynamicExecutable(*payload, ElfOsAbi::SysV);
        }
        if (wantDebug) {
            auto textVaddr = elf64StaticTextVaddr(*payload, ElfOsAbi::SysV);
            if (!textVaddr) {
                return std::unexpected(textVaddr.error());
            }
            auto dbgSecs = encodeDwarf5(emitter.dwarfInfo(), *opts.sources, sema.types, strings, *textVaddr);
            if (!dbgSecs) {
                diags.error("E_EMIT_NATIVE", Span{}, dbgSecs.error());
                return std::unexpected(dbgSecs.error());
            }
            return buildElf64ExecutableWithDebug(*payload, *dbgSecs, ElfOsAbi::SysV);
        }
        if (wantSymbols) {
            const ElfDebugSections symSecs = buildSymtabOnlySecs(emitter.dwarfInfo());
            return buildElf64ExecutableWithDebug(*payload, symSecs, ElfOsAbi::SysV);
        }
        return buildElf64Executable(*payload);
    }
    case NativeTarget::Aarch64LinuxElf: {
        if (opts.emitObj || opts.emitStaticLib || opts.emitSharedLib) {
            return emitElfArtifact(ObjArch::AArch64, ElfOsAbi::SysV);
        }
        Aarch64EmitOptions aopts;
        aopts.extraLinkLibs = opts.extraLinkLibs;
        aopts.rpaths = opts.rpaths;
        aopts.dynamicLinker = opts.dynamicLinker;
        return emitProgramAarch64Elf64(ast, strings, sema, diags, aopts);
    }
    case NativeTarget::X86_64FreeBsdElf: {
        if (opts.emitObj || opts.emitStaticLib || opts.emitSharedLib) {
            return emitElfArtifact(ObjArch::X86_64, ElfOsAbi::FreeBsd);
        }
        const bool wantDebug = opts.emitDebugInfo && (opts.sources != nullptr);
        const bool wantSymbols = opts.emitSymbols && !wantDebug;
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::SysVFreeBsd, false, wantDebug, /*allowExternCalls=*/true,
                           opts.extraLinkLibs, opts.rpaths, opts.dynamicLinker, wantSymbols);
        auto payload = emitter.run();
        if (!payload) {
            return std::unexpected(payload.error());
        }
        if (!payload->externImportSyms.empty() || !payload->linkLibs.empty() || !payload->rpaths.empty()
            || !payload->dynamicLinker.empty()) {
            if (wantDebug || wantSymbols) {
                const ElfDebugSections symSecs = buildSymtabOnlySecs(emitter.dwarfInfo());
                return buildElf64DynamicExecutable(*payload, ElfOsAbi::FreeBsd, &symSecs);
            }
            return buildElf64DynamicExecutable(*payload, ElfOsAbi::FreeBsd);
        }
        if (wantDebug) {
            auto textVaddr = elf64StaticTextVaddr(*payload, ElfOsAbi::FreeBsd);
            if (!textVaddr) {
                return std::unexpected(textVaddr.error());
            }
            auto dbgSecs = encodeDwarf5(emitter.dwarfInfo(), *opts.sources, sema.types, strings, *textVaddr);
            if (!dbgSecs) {
                diags.error("E_EMIT_NATIVE", Span{}, dbgSecs.error());
                return std::unexpected(dbgSecs.error());
            }
            return buildElf64ExecutableWithDebug(*payload, *dbgSecs, ElfOsAbi::FreeBsd);
        }
        if (wantSymbols) {
            const ElfDebugSections symSecs = buildSymtabOnlySecs(emitter.dwarfInfo());
            return buildElf64ExecutableWithDebug(*payload, symSecs, ElfOsAbi::FreeBsd);
        }
        return buildElf64FreeBsdExecutable(*payload);
    }
    case NativeTarget::Aarch64FreeBsdElf: {
        if (opts.emitObj || opts.emitStaticLib || opts.emitSharedLib) {
            return emitElfArtifact(ObjArch::AArch64, ElfOsAbi::FreeBsd);
        }
        Aarch64EmitOptions aopts;
        aopts.extraLinkLibs = opts.extraLinkLibs;
        aopts.rpaths = opts.rpaths;
        aopts.dynamicLinker = opts.dynamicLinker;
        return emitProgramAarch64FreeBsdElf64(ast, strings, sema, diags, aopts);
    }
    case NativeTarget::Wasm32: {
        return emitProgramWasm32(ast, strings, sema, diags, false);
    }
    case NativeTarget::Wasm64: {
        return emitProgramWasm32(ast, strings, sema, diags, true);
    }
    case NativeTarget::X86_64WindowsPe: {
        const bool obj = opts.emitObj;
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::Win64, obj, false, /*allowExternCalls=*/true,
                           opts.extraLinkLibs, opts.rpaths, opts.dynamicLinker);
        auto payload = emitter.run();
        if (!payload) {
            return std::unexpected(payload.error());
        }
        return obj ? buildCoffObject(*payload) : buildPe32PlusExecutable(*payload);
    }
    case NativeTarget::X86_64WindowsCoff: {
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::Win64, true, false, /*allowExternCalls=*/true);
        auto payload = emitter.run();
        if (!payload) {
            return std::unexpected(payload.error());
        }
        return buildCoffObject(*payload);
    }
    case NativeTarget::Aarch64MacosMacho: {
        Aarch64EmitOptions aopts;
        aopts.targetOs = Aarch64TargetOs::MacOs;
        aopts.emitObjectOnly = opts.emitObj;
        aopts.allowExternCalls = true;
        aopts.extraLinkLibs = opts.extraLinkLibs;
        aopts.rpaths = opts.rpaths;
        aopts.dynamicLinker = opts.dynamicLinker;
        auto payload = emitProgramAarch64Payload(ast, strings, sema, diags, aopts);
        if (!payload) {
            return std::unexpected(payload.error());
        }
        return opts.emitObj ? buildMachO64Object(*payload) : buildMachO64Executable(*payload);
    }
    case NativeTarget::X86_64MacosMacho: {
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::SysVMacos, opts.emitObj, false,
                           /*allowExternCalls=*/true, opts.extraLinkLibs, opts.rpaths, opts.dynamicLinker);
        auto payload = emitter.run();
        if (!payload) {
            return std::unexpected(payload.error());
        }
        return opts.emitObj ? buildMachO64Object(*payload) : buildMachO64Executable(*payload);
    }
    }
    return std::unexpected("unsupported native target");
}

} // namespace Stria
