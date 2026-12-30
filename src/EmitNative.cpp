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
constexpr uint8_t kRsp = 4;
constexpr uint8_t kRbp = 5;
constexpr uint8_t kRsi = 6;
constexpr uint8_t kRdi = 7;
constexpr uint8_t kR8 = 8;
constexpr uint8_t kR9 = 9;
constexpr uint8_t kR10 = 10;
constexpr uint8_t kR11 = 11;

constexpr uint8_t kCcNo = 0x1;
constexpr uint8_t kCcB = 0x2;
constexpr uint8_t kCcAe = 0x3;
constexpr uint8_t kCcE = 0x4;
constexpr uint8_t kCcNe = 0x5;
constexpr uint8_t kCcBe = 0x6;
constexpr uint8_t kCcA = 0x7;
constexpr uint8_t kCcS = 0x8;
constexpr uint8_t kCcP = 0xA;
constexpr uint8_t kCcNp = 0xB;
constexpr uint8_t kCcL = 0xC;
constexpr uint8_t kCcGe = 0xD;
constexpr uint8_t kCcLe = 0xE;
constexpr uint8_t kCcG = 0xF;

constexpr uint32_t kInvalidLabelPos = 0xFFFFFFFFU;

constexpr uint32_t kLinuxX64SysWrite = 1U;
constexpr uint32_t kLinuxX64SysExitGroup = 231U;
constexpr uint32_t kFreeBsdX64SysExit = 1U;
constexpr uint32_t kFreeBsdX64SysWrite = 4U;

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

    void shrRI8(uint8_t r, uint8_t imm, bool is64)
    {
        rex(is64, 0U, r);
        u8(0xC1U);
        modrm(3U, 5U, r);
        u8(imm);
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
               bool emitObj, bool emitDebugInfo = false, bool allowExternCalls = false)
        : m_ast(ast)
        , m_strings(strings)
        , m_sema(sema)
        , m_diags(diags)
        , m_abi(abi)
        , m_emitObj(emitObj)
        , m_emitDebugInfo(emitDebugInfo)
        , m_allowExternCalls(allowExternCalls)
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
        payload.entryOffset = entryOffset;
        payload.symbols = std::move(symbols);
        payload.x86RodataFixups = std::move(m_cb.rodataFixups);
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
        relocs.reserve(m_cb.rodataFixups.size() + m_externRelocs.size());
        for (const auto& fx : m_cb.rodataFixups) {
            const int64_t dispToNext = static_cast<int64_t>(fx.nextIpOffset) - static_cast<int64_t>(fx.patchOffset);
            const int64_t addend = static_cast<int64_t>(fx.rodataOffset) - dispToNext;
            relocs.push_back(ObjectReloc{fx.patchOffset, ObjRelocKind::X86_64_PC32, ObjSection::Rodata,
                                         kObjRelocSectionSym, addend});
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

    bool runCore(uint32_t& entryOffset, std::vector<ObjSymbol>* outMachSyms, std::vector<ObjectSymbol>* outObjSyms)
    {
        m_fnLabels.resize(m_sema.fns.size(), 0U);
        for (size_t i = 0; i < m_sema.fns.size(); ++i) {
            m_fnLabels[i] = m_cb.newLabel();
        }

        entryOffset = 0U;
        if (!m_emitObj && (m_abi == X64Abi::SysVLinux || m_abi == X64Abi::SysVFreeBsd)) {
            if (m_sema.entryMainFnIdx < m_sema.fns.size()) {
                m_cb.callLabel(m_fnLabels[m_sema.entryMainFnIdx]);
                const TypeId rt = unwrapDistinct(m_sema.fns[m_sema.entryMainFnIdx].returnType);
                if (isUnitOrNever(rt)) {
                    m_cb.xorRR(kRdi, kRdi, false);
                } else {
                    m_cb.movRR(kRdi, kRax, true);
                }
            } else {
                m_cb.xorRR(kRdi, kRdi, false);
            }
            const uint32_t sysExit = (m_abi == X64Abi::SysVFreeBsd) ? kFreeBsdX64SysExit : kLinuxX64SysExitGroup;
            m_cb.movRI32(kRax, sysExit);
            m_cb.syscall();
        } else if (!m_emitObj && m_abi == X64Abi::Win64) {
            // Win64 entry stub: allocate 40-byte stack alignment + shadow space, call main, return exit code in EAX.
            m_cb.subRI32(kRsp, 40);
            if (m_sema.entryMainFnIdx < m_sema.fns.size()) {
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
        if (m_emitDebugInfo) {
            m_dwarfInfo.entryStubStart = 0U;
            m_dwarfInfo.entryStubEnd = m_cb.pos();
            if (m_sema.entryMainFnIdx < m_sema.fns.size()) {
                const NodeId mainDecl = m_sema.fns[m_sema.entryMainFnIdx].declNode;
                if (mainDecl != kInvalidNode && mainDecl < m_ast.spans.size()) {
                    m_dwarfInfo.primaryFile = m_ast.spans[mainDecl].file;
                }
            }
        }

        std::vector<uint8_t> skipFn(m_sema.fns.size(), 0U);
        if (!m_sema.kernels.empty() || m_emitObj) {
            std::vector<std::vector<uint32_t>> callEdges(m_sema.fns.size());
            auto collectCalleeEdges = [&](auto& self, NodeId nid, std::vector<uint32_t>& outEdges) -> void {
                if (nid == kInvalidNode || nid >= m_ast.kinds.size()) {
                    return;
                }
                const NodeKind nk = m_ast.kinds[nid];
                if ((nk == NodeKind::CallExpr || nk == NodeKind::IdentExpr || nk == NodeKind::FieldExpr)
                    && m_sema.nodeTargetKinds[nid] == TargetKind::Fn) {
                    const uint32_t callee = m_sema.nodeTargets[nid];
                    if (callee < m_sema.fns.size() && !m_sema.fns[callee].isKernel) {
                        outEdges.push_back(callee);
                    }
                }
                switch (nk) {
                case NodeKind::Block:
                case NodeKind::TupleExpr:
                case NodeKind::ArrayExpr:
                case NodeKind::RaceExpr:
                    for (uint32_t i = 0; i < m_ast.b[nid]; ++i) {
                        self(self, m_ast.listPool[m_ast.a[nid] + i], outEdges);
                    }
                    break;
                case NodeKind::WithStmt:
                case NodeKind::CallExpr:
                case NodeKind::StructLitExpr:
                case NodeKind::GenericApplyExpr:
                case NodeKind::MatchExpr:
                    self(self, m_ast.c[nid], outEdges);
                    for (uint32_t i = 0; i < m_ast.b[nid]; ++i) {
                        self(self, m_ast.listPool[m_ast.a[nid] + i], outEdges);
                    }
                    break;
                case NodeKind::LambdaExpr:
                    self(self, m_ast.c[nid], outEdges);
                    self(self, m_ast.d[nid], outEdges);
                    for (uint32_t i = 0; i < m_ast.b[nid]; ++i) {
                        self(self, m_ast.listPool[m_ast.a[nid] + i], outEdges);
                    }
                    break;
                case NodeKind::MatchArm:
                case NodeKind::IfExpr:
                case NodeKind::ForStmt:
                case NodeKind::WeakStmt:
                case NodeKind::LetStmt:
                    self(self, m_ast.a[nid], outEdges);
                    self(self, m_ast.b[nid], outEdges);
                    self(self, m_ast.c[nid], outEdges);
                    break;
                case NodeKind::VarStmt:
                case NodeKind::CatchExpr:
                case NodeKind::BinaryExpr:
                case NodeKind::RangeExpr:
                case NodeKind::AssignStmt:
                case NodeKind::CoalesceExpr:
                case NodeKind::IndexExpr:
                    self(self, m_ast.a[nid], outEdges);
                    self(self, m_ast.b[nid], outEdges);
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
                case NodeKind::CapBind:
                    self(self, m_ast.a[nid], outEdges);
                    break;
                default:
                    break;
                }
            };
            for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
                if (m_sema.fns[fi].hasBody && m_sema.fns[fi].declNode != kInvalidNode) {
                    collectCalleeEdges(collectCalleeEdges, m_ast.d[m_sema.fns[fi].declNode], callEdges[fi]);
                }
            }
            std::vector<uint8_t> kernelReach(m_sema.fns.size(), 0U);
            std::vector<uint32_t> wl;
            for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
                if (m_sema.fns[fi].isKernel) {
                    kernelReach[fi] = 1U;
                    wl.push_back(static_cast<uint32_t>(fi));
                }
            }
            while (!wl.empty()) {
                const uint32_t cur = wl.back();
                wl.pop_back();
                for (uint32_t c : callEdges[cur]) {
                    if (kernelReach[c] == 0U) {
                        kernelReach[c] = 1U;
                        wl.push_back(c);
                    }
                }
            }
            std::vector<uint8_t> cpuReach(m_sema.fns.size(), 0U);
            if (m_sema.entryMainFnIdx < m_sema.fns.size()) {
                cpuReach[m_sema.entryMainFnIdx] = 1U;
                wl.push_back(m_sema.entryMainFnIdx);
            }
            if (m_emitObj) {
                for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
                    const auto& fn = m_sema.fns[fi];
                    const bool isExportRoot = !fn.isKernel && fn.hasBody && !fn.isExternC
                        && ((fn.moduleId == m_sema.entryModuleId && fn.isPub && !fn.isGenericInst && !fn.isImplMethod)
                            || (!m_allowExternCalls && fn.isPub));
                    if (isExportRoot && cpuReach[fi] == 0U) {
                        cpuReach[fi] = 1U;
                        wl.push_back(static_cast<uint32_t>(fi));
                    }
                }
            }
            while (!wl.empty()) {
                const uint32_t cur = wl.back();
                wl.pop_back();
                for (uint32_t c : callEdges[cur]) {
                    if (cpuReach[c] == 0U) {
                        cpuReach[c] = 1U;
                        wl.push_back(c);
                    }
                }
            }
            for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
                if ((m_allowExternCalls && cpuReach[fi] == 0U) || (kernelReach[fi] != 0U && cpuReach[fi] == 0U)) {
                    skipFn[fi] = 1U;
                }
            }
        }

        for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
            const auto& fn = m_sema.fns[fi];
            if (fn.isExternC && m_allowExternCalls) {
                continue;
            }
            if (!fn.hasBody || fn.isKernel || skipFn[fi] != 0U) {
                continue;
            }
            if (fn.isExternC || fn.isOverlayWrapper || fn.isCppBridge) {
                fail(m_ast.spans[fn.declNode], "x86-64 native backend does not support extern/C++ bridge functions");
                return false;
            }
            if (!emitFunction(fi, outMachSyms, outObjSyms)) {
                return false;
            }
            if (m_abi == X64Abi::SysVMacos && fi == m_sema.entryMainFnIdx) {
                entryOffset = m_cb.labels[m_fnLabels[fi]];
            }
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
    };

    const AstPool& m_ast;
    const StringPool& m_strings;
    const SemaResult& m_sema;
    DiagSink& m_diags;
    X64Abi m_abi;
    bool m_emitObj = false;
    bool m_emitDebugInfo = false;
    bool m_allowExternCalls = false;
    DwarfProgramInfo m_dwarfInfo;
    DwarfFuncInfo* m_curDbgFunc = nullptr;
    bool m_pendingPrologueEnd = false;

    X64Buf m_cb;
    std::vector<uint8_t> m_rodata;
    std::unordered_map<uint32_t, uint32_t> m_embedRodataOffs;
    std::optional<RvsdgModule> m_rvsdg;
    std::unordered_map<uint32_t, std::pair<uint32_t, uint32_t>> m_spirvRodata;
    std::vector<uint32_t> m_fnLabels;
    std::unordered_map<uint32_t, int32_t> m_localSlots; // negative RBP offsets
    std::unordered_map<uint32_t, bool> m_localIsPtr;
    std::unordered_map<NodeId, int32_t> m_exprSlots;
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
    TypeId m_curRetTy = kUnitType;
    std::vector<LoopTarget> m_loops;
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
        return !isUnitOrNever(ty) && !isScalarGp(ty) && !isFloat(ty);
    }

    bool isInt64(TypeId ty) const
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
        return k == TypeKind::I64 || k == TypeKind::U64 || k == TypeKind::ISize || k == TypeKind::USize
            || k == TypeKind::CPtr || k == TypeKind::CFn || k == TypeKind::CStr;
    }

    bool isSigned(TypeId ty) const
    {
        return m_sema.types.isSignedInt(unwrapDistinct(ty));
    }

    uint32_t typeSize(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isUnitOrNever(u)) {
            return 0U;
        }
        const auto lay = m_sema.types.layoutOf(u);
        return (lay.valid && lay.size > 0U) ? static_cast<uint32_t>(lay.size) : 8U;
    }

    int32_t allocSlot(uint32_t size)
    {
        m_frameBytes = alignUpU32(m_frameBytes + std::max<uint32_t>(size, 8U), 8U);
        return -static_cast<int32_t>(m_frameBytes);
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

    void collectLocals(NodeId id)
    {
        if (id == kInvalidNode || id >= m_ast.kinds.size()) {
            return;
        }
        const NodeKind k = m_ast.kinds[id];
        if (k == NodeKind::VarStmt) {
            const uint32_t lid = m_sema.nodeTargets[id];
            if (lid > 0U && lid < m_sema.locals.size() && !m_localSlots.contains(lid)) {
                m_localSlots[lid] = allocSlot(typeSize(m_sema.locals[lid].type));
                m_localIsPtr[lid] = false;
            }
            collectLocals(m_ast.b[id]);
            return;
        }
        if (k == NodeKind::LetStmt) {
            collectPat(m_ast.a[id]);
            collectLocals(m_ast.c[id]);
            return;
        }
        if (k == NodeKind::ForStmt) {
            m_exprSlots[id] = allocSlot(16U); // cur (+0) and end (+8)
            collectPat(m_ast.a[id]);
            collectLocals(m_ast.b[id]);
            collectLocals(m_ast.c[id]);
            return;
        }
        if (k == NodeKind::LiteralExpr && static_cast<TokenKind>(m_ast.c[id]) == TokenKind::StringLit) {
            if (m_sema.types.kindOf(unwrapDistinct(m_sema.nodeTypes[id])) != TypeKind::CStr) {
                m_exprSlots[id] = allocSlot(16U); // {ptr, len} fat pointer
            }
            return;
        }
        if (k == NodeKind::EmbedExpr) {
            m_exprSlots[id] = allocSlot(16U); // {ptr, len} fat pointer
            return;
        }
        if ((k == NodeKind::IdentExpr || k == NodeKind::FieldExpr) && m_sema.nodeTargetKinds[id] == TargetKind::Const) {
            const uint32_t cid = m_sema.nodeTargets[id];
            if (cid < m_sema.consts.size() && m_sema.consts[cid].foldedValue.kind == ConstValue::Kind::Embed) {
                m_exprSlots[id] = allocSlot(16U);
            }
        }
        if (k == NodeKind::StructLitExpr || k == NodeKind::ArrayExpr) {
            m_exprSlots[id] = allocSlot(typeSize(m_sema.nodeTypes[id]));
        }
        if (k == NodeKind::CallExpr
            && (m_sema.nodeTargetKinds[id] == TargetKind::KernelSpirv
                || m_sema.nodeTargetKinds[id] == TargetKind::SliceAsView
                || m_sema.nodeTargetKinds[id] == TargetKind::SliceAsMut)) {
            m_exprSlots[id] = allocSlot(16U);
        }
        if (k == NodeKind::CallExpr && m_sema.nodeTargetKinds[id] == TargetKind::Fn
            && isAggregate(m_sema.nodeTypes[id])) {
            m_exprSlots[id] = allocSlot(typeSize(m_sema.nodeTypes[id]));
        }
        switch (k) {
        case NodeKind::Block:
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr:
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                collectLocals(m_ast.listPool[m_ast.a[id] + i]);
            }
            break;
        case NodeKind::CallExpr:
        case NodeKind::StructLitExpr:
            collectLocals(m_ast.c[id]);
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                collectLocals(m_ast.a[m_ast.listPool[m_ast.a[id] + i]]);
            }
            break;
        case NodeKind::IfExpr:
            collectLocals(m_ast.a[id]);
            collectLocals(m_ast.b[id]);
            collectLocals(m_ast.c[id]);
            break;
        case NodeKind::LoopExpr:
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ExprStmt:
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
            collectLocals(m_ast.a[id]);
            break;
        case NodeKind::AssignStmt:
        case NodeKind::BinaryExpr:
        case NodeKind::RangeExpr:
        case NodeKind::IndexExpr:
            collectLocals(m_ast.a[id]);
            collectLocals(m_ast.b[id]);
            break;
        default:
            break;
        }
    }

    void collectPat(NodeId pat)
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return;
        }
        if (m_ast.kinds[pat] == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
            const uint32_t lid = m_sema.nodeTargets[pat];
            if (lid > 0U && lid < m_sema.locals.size() && !m_localSlots.contains(lid)) {
                m_localSlots[lid] = allocSlot(typeSize(m_sema.locals[lid].type));
                m_localIsPtr[lid] = false;
            }
        }
    }

    void loadTyped(uint8_t base, int32_t disp, TypeId ty)
    {
        const TypeId u = unwrapDistinct(ty);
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
        uint32_t off = 0U;
        while (off + 8U <= bytes) {
            m_cb.movRM64(kR11, srcReg, static_cast<int32_t>(off));
            m_cb.movMR64(dstReg, static_cast<int32_t>(off), kR11);
            off += 8U;
        }
        while (off + 4U <= bytes) {
            m_cb.movRM32(kR11, srcReg, static_cast<int32_t>(off));
            m_cb.movMR32(dstReg, static_cast<int32_t>(off), kR11);
            off += 4U;
        }
        while (off < bytes) {
            m_cb.movzxRM8(kR11, srcReg, static_cast<int32_t>(off));
            m_cb.movMR8(dstReg, static_cast<int32_t>(off), kR11);
            off += 1U;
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

    bool emitFunction(size_t fi, std::vector<ObjSymbol>* outMachSyms, std::vector<ObjectSymbol>* outObjSyms)
    {
        const auto& fn = m_sema.fns[fi];
        m_localSlots.clear();
        m_localIsPtr.clear();
        m_exprSlots.clear();
        m_loops.clear();
        m_frameBytes = 0U;
        m_curRetTy = unwrapDistinct(fn.returnType);
        m_hasSret = isAggregate(m_curRetTy);
        m_sretSlot = 0;
        m_destMode = 0;
        m_destSlot = 0;
        m_destOff = 0;
        m_destTy = kErrorType;
        m_destUsed = false;
        m_isEntryMain = (fi == m_sema.entryMainFnIdx);
        m_epilogueLabel = m_cb.newLabel();

        const size_t maxParams = (m_abi == X64Abi::Win64) ? 4U : 6U;
        const size_t totalParams = fn.params.size() + (m_hasSret ? 1U : 0U);
        if (totalParams > maxParams) {
            fail(m_ast.spans[fn.declNode], "x86-64 backend exceeded register parameter limit for target ABI");
            return false;
        }

        if (m_hasSret) {
            m_sretSlot = allocSlot(8U);
        }
        for (const auto& p : fn.params) {
            const bool byPtr = (p.mode == ParamMode::Inout) || isAggregate(p.type);
            m_localIsPtr[p.localId] = byPtr;
            m_localSlots[p.localId] = allocSlot(byPtr ? 8U : typeSize(p.type));
        }
        const NodeId body = m_ast.d[fn.declNode];
        collectLocals(body);

        // Keep the frame 16-byte aligned. Win64 call sites allocate 32-byte shadow space around each call.
        m_frameBytes = alignUpU32(m_frameBytes, 16U);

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
        }

        m_cb.pushedBytes = 0U;
        m_cb.pushReg(kRbp);
        m_cb.movRR(kRbp, kRsp, true);
        if (m_frameBytes > 0U) {
            m_cb.subRI32(kRsp, static_cast<int32_t>(m_frameBytes));
        }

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
        for (size_t i = 0; i < fn.params.size(); ++i) {
            const auto& p = fn.params[i];
            const int32_t slot = m_localSlots[p.localId];
            const bool byPtr = m_localIsPtr[p.localId];
            if (m_abi == X64Abi::Win64) {
                const size_t wIdx = winSlot++;
                if (!byPtr && isFloat(p.type)) {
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
                if (!byPtr && isFloat(p.type)) {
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

        if (m_emitDebugInfo) {
            m_pendingPrologueEnd = true;
        }
        const bool useBodySretDest = m_hasSret && !isUnitOrNever(m_curRetTy);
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
        if (m_hasSret && m_sema.nodeTypes[body] != kNeverType) {
            m_cb.movRM64(kR10, kRbp, m_sretSlot);
            if (!bodyDestUsed) {
                memcpyConst(kR10, kRax, typeSize(m_curRetTy));
            }
            m_cb.movRR(kRax, kR10, true);
        } else if (m_isEntryMain && isUnitOrNever(m_curRetTy)) {
            m_cb.xorRR(kRax, kRax, false);
        }

        m_cb.bindLabel(m_epilogueLabel);
        m_cb.movRR(kRsp, kRbp, true);
        m_cb.popReg(kRbp);
        m_cb.ret();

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
        }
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
            const auto it = m_localSlots.find(lid);
            if (it == m_localSlots.end()) {
                fail(m_ast.spans[id], "unknown local in x86-64 lowering");
                return false;
            }
            if (m_localIsPtr[lid]) {
                m_cb.movRM64(dstReg, kRbp, it->second);
            } else {
                m_cb.leaRM(dstReg, kRbp, it->second);
            }
            return true;
        }
        if (k == NodeKind::FieldExpr) {
            const NodeId base = m_ast.a[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (m_sema.types.kindOf(baseTy) != TypeKind::Struct) {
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
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            const TypeKind bk = m_sema.types.kindOf(baseTy);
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
                m_cb.jccLabel(kCcB, okLbl);
                m_cb.ud2();
                m_cb.bindLabel(okLbl);
                m_cb.movRM64(kR10, kR10, 0);
                const uint32_t elemSz = (bk == TypeKind::Str) ? 1U : typeSize(m_sema.types.viewSliceInfo(baseTy).elem);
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
            if (m_ast.kinds[pat] != NodeKind::PatternPath || m_sema.nodeTargetKinds[pat] != TargetKind::Local) {
                fail(m_ast.spans[st], "unsupported let pattern in x86-64 lowering");
                return false;
            }
            const uint32_t lid = m_sema.nodeTargets[pat];
            return emitInitLocal(lid, init);
        }
        case NodeKind::VarStmt:
            return emitInitLocal(m_sema.nodeTargets[st], m_ast.b[st]);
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
        case NodeKind::ReturnStmt: {
            const NodeId val = m_ast.a[st];
            if (val != kInvalidNode) {
                const bool useRetDest = m_hasSret && !isUnitOrNever(m_curRetTy);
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
                const bool retDestUsed = useRetDest && m_destUsed;
                m_destMode = 0U;
                m_destUsed = false;
                if (m_hasSret) {
                    m_cb.movRM64(kR10, kRbp, m_sretSlot);
                    if (!retDestUsed) {
                        memcpyConst(kR10, kRax, typeSize(m_curRetTy));
                    }
                    m_cb.movRR(kRax, kR10, true);
                }
            }
            if (m_isEntryMain && isUnitOrNever(m_curRetTy)) {
                m_cb.xorRR(kRax, kRax, false);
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

    bool emitInitLocal(uint32_t lid, NodeId init)
    {
        const TypeId ty = unwrapDistinct(m_sema.locals[lid].type);
        const bool useLocalDest = isAggregate(ty);
        if (useLocalDest) {
            m_destMode = 1U;
            m_destSlot = m_localSlots[lid];
            m_destOff = 0;
            m_destTy = ty;
            m_destUsed = false;
        }
        if (!emitExpr(init, true)) {
            m_destMode = 0U;
            m_destUsed = false;
            return false;
        }
        const bool usedDest = useLocalDest && m_destUsed;
        m_destMode = 0U;
        m_destUsed = false;
        if (isAggregate(ty)) {
            if (!usedDest) {
                m_cb.leaRM(kR10, kRbp, m_localSlots[lid]);
                memcpyConst(kR10, kRax, typeSize(ty));
            }
        } else {
            storeTyped(kRbp, m_localSlots[lid], ty);
        }
        return true;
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

        const int32_t forSlot = m_exprSlots[st];
        if (!emitExpr(m_ast.a[iter], true)) {
            return false;
        }
        m_cb.movMR64(kRbp, forSlot, kRax); // cur at [rbp + forSlot]
        if (!emitExpr(m_ast.b[iter], true)) {
            return false;
        }
        m_cb.movMR64(kRbp, forSlot + 8, kRax); // end at [rbp + forSlot + 8]

        uint32_t lid = 0U;
        if (m_ast.kinds[pat] == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
            lid = m_sema.nodeTargets[pat];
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

        m_loops.push_back(LoopTarget{m_ast.names[st], brkLbl, contLbl, m_cb.pushedBytes});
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
                return false;
            }
            if (wantValue && isLast) {
                lastDestUsed = m_destUsed;
            }
            m_destMode = 0U;
            m_destUsed = false;
        }
        m_destUsed = lastDestUsed;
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
        case NodeKind::DotVariantExpr:
            if (m_sema.nodeTargetKinds[id] == TargetKind::EnumVariant) {
                m_cb.movRI32(kRax, m_sema.nodeTargets[id]);
                return true;
            }
            fail(m_ast.spans[id], "unsupported dot-variant expression in x86-64 lowering");
            return false;
        case NodeKind::IndexExpr:
            return emitIndex(id, ty);
        case NodeKind::StructLitExpr:
            return emitStructLit(id, ty, hintMode, hintSlot, hintOff, hintTy);
        case NodeKind::ArrayExpr:
            return emitArrayLit(id, ty, hintMode, hintSlot, hintOff, hintTy);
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
            const auto slotIt = m_exprSlots.find(id);
            if (slotIt == m_exprSlots.end()) {
                fail(m_ast.spans[id], "missing preallocated stack slot for string literal");
                return false;
            }
            m_cb.leaRipRodata(kR10, off);
            m_cb.movRI64(kR11, decoded.size());
            m_cb.movMR64(kRbp, slotIt->second, kR10);
            m_cb.movMR64(kRbp, slotIt->second + 8, kR11);
            m_cb.leaRM(kRax, kRbp, slotIt->second);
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
        const auto slotIt = m_exprSlots.find(id);
        if (slotIt == m_exprSlots.end()) {
            fail(m_ast.spans[id], "missing preallocated stack slot for embedded asset");
            return false;
        }
        m_cb.leaRipRodata(kR10, off);
        m_cb.movRI64(kR11, m_sema.embeddedAssets[embedId].bytes.size());
        m_cb.movMR64(kRbp, slotIt->second, kR10);
        m_cb.movMR64(kRbp, slotIt->second + 8, kR11);
        m_cb.leaRM(kRax, kRbp, slotIt->second);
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
            const auto it = m_localSlots.find(target);
            if (it == m_localSlots.end()) {
                fail(m_ast.spans[id], "unknown local in x86-64 lowering");
                return false;
            }
            if (isAggregate(ty)) {
                if (m_localIsPtr[target]) {
                    m_cb.movRM64(kRax, kRbp, it->second);
                } else {
                    m_cb.leaRM(kRax, kRbp, it->second);
                }
            } else if (m_localIsPtr[target]) {
                m_cb.movRM64(kR10, kRbp, it->second);
                loadTyped(kR10, 0, ty);
            } else {
                loadTyped(kRbp, it->second, ty);
            }
            return true;
        }
        if (tk == TargetKind::Const) {
            const auto& ci = m_sema.consts[target];
            if (ci.foldedValue.kind == ConstValue::Kind::Signed) {
                m_cb.movRI64(kRax, static_cast<uint64_t>(ci.foldedValue.signedVal));
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Unsigned) {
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
        if (m_sema.types.isMatrix(rawTy) || m_sema.types.isBoolVec(rawTy)) {
            fail(m_ast.spans[id], "matrix and boolean vector unary operators are not supported in x86-64 lowering");
            return false;
        }
        const auto op = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId inner = m_ast.a[id];
        if (op == TokenKind::Minus && inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
            && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit && isSigned(ty)) {
            const uint64_t mag = parseU64Literal(m_strings.view(m_ast.names[inner]));
            m_cb.movRI64(kRax, 0ULL - mag);
            return true;
        }
        if (!emitExpr(inner, true)) {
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
        if (m_sema.types.isMatrix(lt) || m_sema.types.isMatrix(rt) || m_sema.types.isMatrix(resTy)
            || m_sema.types.isBoolVec(lt) || m_sema.types.isBoolVec(rt) || m_sema.types.isBoolVec(resTy)) {
            fail(m_ast.spans[id], "matrix and boolean vector binary operators are not supported in x86-64 lowering");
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

    bool emitLoop(NodeId id)
    {
        const uint32_t topLbl = m_cb.newLabel();
        const uint32_t brkLbl = m_cb.newLabel();
        m_cb.bindLabel(topLbl);
        m_loops.push_back(LoopTarget{m_ast.names[id], brkLbl, topLbl, m_cb.pushedBytes});
        if (!emitExpr(m_ast.a[id], false)) {
            m_loops.pop_back();
            return false;
        }
        m_loops.pop_back();
        m_cb.jmpLabel(topLbl);
        m_cb.bindLabel(brkLbl);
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

                        // Keep (cur_ptr, rem_len) in syscall-preserved registers (rsi, r8).
                        // FreeBSD cpu_set_syscall_retval clobbers rdx, so reload rdx every iteration.
                        m_cb.leaRipRodata(kRsi, off);
                        m_cb.movRI64(kR8, decoded.size());
                        m_cb.bindLabel(loopLbl);
                        m_cb.testRR(kR8, kR8, true);
                        m_cb.jccLabel(kCcE, doneLbl);
                        m_cb.movRI32(kRax, isFreeBsd ? kFreeBsdX64SysWrite : kLinuxX64SysWrite);
                        m_cb.movRI32(kRdi, fd); // stdout or stderr
                        m_cb.movRR(kRdx, kR8, true);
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
                        m_cb.addRR(kRsi, kRax, true);
                        m_cb.subRR(kR8, kRax, true);
                        m_cb.jccLabel(kCcA, loopLbl);
                        m_cb.bindLabel(doneLbl);
                    }
                    return true;
                }
            }
            fail(m_ast.spans[id], "unsupported print/println for this native target");
            return false;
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

        if (tk == TargetKind::KernelSpirv) {
            uint32_t roOff = 0U;
            uint32_t wordCount = 0U;
            if (!addRodataSpirv(m_ast.spans[id], target, roOff, wordCount)) {
                return false;
            }
            const auto slotIt = m_exprSlots.find(id);
            if (slotIt == m_exprSlots.end()) {
                fail(m_ast.spans[id], "missing preallocated stack slot for Shader.spirv");
                return false;
            }
            m_cb.leaRipRodata(kR10, roOff);
            m_cb.movRI64(kR11, wordCount);
            m_cb.movMR64(kRbp, slotIt->second, kR10);
            m_cb.movMR64(kRbp, slotIt->second + 8, kR11);
            m_cb.leaRM(kRax, kRbp, slotIt->second);
            return true;
        }

        if (tk == TargetKind::SysCaptureBacktrace && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            // RAX holds pointer to {data: *u64, len: usize} slice header.
            m_cb.movRM64(kRdi, kRax, 0);
            m_cb.movRM64(kRsi, kRax, 8);
            m_cb.xorRR(kRax, kRax, false); // count = 0
            const uint32_t capOkLbl = m_cb.newLabel();
            const uint32_t loopLbl = m_cb.newLabel();
            const uint32_t doneLbl = m_cb.newLabel();
            m_cb.testRR(kRdi, kRdi, true);
            m_cb.jccLabel(kCcE, doneLbl);
            m_cb.testRR(kRsi, kRsi, true);
            m_cb.jccLabel(kCcE, doneLbl);
            m_cb.movRI64(kR10, 128ULL);
            m_cb.cmpRR(kRsi, kR10, true);
            m_cb.jccLabel(kCcBe, capOkLbl);
            m_cb.movRI32(kRsi, 128U);
            m_cb.bindLabel(capOkLbl);
            m_cb.movRR(kR8, kRbp, true); // cur = rbp
            m_cb.bindLabel(loopLbl);
            m_cb.cmpRR(kRax, kRsi, true);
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
            m_cb.movRI64(kRcx, 8ULL * 1024ULL * 1024ULL);
            m_cb.cmpRR(kR11, kRcx, true);
            m_cb.jccLabel(kCcA, doneLbl);
            m_cb.movRM64(kR9, kR8, 8); // ret_addr = [cur + 8]
            m_cb.testRR(kR9, kR9, true);
            m_cb.jccLabel(kCcE, doneLbl);
            m_cb.movMR64(kRdi, 0, kR9);
            m_cb.addRI32(kRdi, 8);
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
            const auto slotIt = m_exprSlots.find(id);
            if (slotIt == m_exprSlots.end()) {
                fail(m_ast.spans[id], "missing preallocated stack slot for Slice.as_view/as_mut");
                return false;
            }
            if (ak == TypeKind::Array) {
                if (!emitPlaceAddr(argExpr, kR10)) {
                    return false;
                }
                m_cb.movRI64(kR11, m_sema.types.arrayInfo(argTy).length);
                m_cb.movMR64(kRbp, slotIt->second, kR10);
                m_cb.movMR64(kRbp, slotIt->second + 8, kR11);
                m_cb.leaRM(kRax, kRbp, slotIt->second);
                return true;
            }
            if (ak == TypeKind::ViewSlice || ak == TypeKind::Str) {
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                m_cb.movRM64(kR10, kRax, 0);
                m_cb.movRM64(kR11, kRax, 8);
                m_cb.movMR64(kRbp, slotIt->second, kR10);
                m_cb.movMR64(kRbp, slotIt->second + 8, kR11);
                m_cb.leaRM(kRax, kRbp, slotIt->second);
                return true;
            }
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
            if (!emitExpr(m_ast.c[id], true)) {
                return false;
            }
            m_cb.pushAligned(kRax);

            const size_t maxParams = (m_abi == X64Abi::Win64) ? 4U : 6U;
            struct ArgSlot
            {
                bool isFp = false;
                bool isF32 = false;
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
                if (isFloat(argTy)) {
                    const bool f32 = (m_sema.types.kindOf(argTy) == TypeKind::F32);
                    if (f32) {
                        m_cb.movdGpXmm(kRax, 0U);
                    } else {
                        m_cb.movqGpXmm(kRax, 0U);
                    }
                    m_cb.pushAligned(kRax);
                    slots.push_back(ArgSlot{true, f32});
                    ++fpCount;
                } else {
                    m_cb.pushAligned(kRax);
                    slots.push_back(ArgSlot{false, false});
                    ++gpCount;
                }
            }
            if ((m_abi == X64Abi::Win64 && slots.size() > 4U)
                || (m_abi != X64Abi::Win64 && (gpCount > maxParams || fpCount > maxParams))) {
                fail(m_ast.spans[id], "x86-64 CFn call exceeded register argument limit");
                return false;
            }
            constexpr std::array<uint8_t, 6> kSysVGpRegs = {kRdi, kRsi, kRdx, kRcx, kR8, kR9};
            constexpr std::array<uint8_t, 4> kWin64GpRegs = {kRcx, kRdx, kR8, kR9};
            if (m_abi == X64Abi::Win64) {
                for (size_t i = slots.size(); i > 0U; --i) {
                    const size_t idx = i - 1U;
                    m_cb.popAligned(kRax);
                    if (slots[idx].isFp) {
                        if (slots[idx].isF32) {
                            m_cb.movdXmmGp(static_cast<uint8_t>(idx), kRax);
                        } else {
                            m_cb.movqXmmGp(static_cast<uint8_t>(idx), kRax);
                        }
                    } else {
                        m_cb.movRR(kWin64GpRegs[idx], kRax, true);
                    }
                }
            } else {
                size_t gpPos = gpCount;
                size_t fpPos = fpCount;
                for (size_t i = slots.size(); i > 0U; --i) {
                    const auto& s = slots[i - 1U];
                    m_cb.popAligned(kRax);
                    if (s.isFp) {
                        const uint8_t xmm = static_cast<uint8_t>(--fpPos);
                        if (s.isF32) {
                            m_cb.movdXmmGp(xmm, kRax);
                        } else {
                            m_cb.movqXmmGp(xmm, kRax);
                        }
                    } else {
                        m_cb.movRR(kSysVGpRegs[--gpPos], kRax, true);
                    }
                }
            }
            m_cb.popAligned(kR10);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.testRR(kR10, kR10, true);
            m_cb.jccLabel(kCcNe, okLbl);
            m_cb.ud2();
            m_cb.bindLabel(okLbl);
            if (m_abi == X64Abi::Win64) {
                m_cb.subRI32(kRsp, 32);
                m_cb.callReg(kR10);
                m_cb.addRI32(kRsp, 32);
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

        if (tk == TargetKind::Fn && target < m_sema.fns.size()) {
            const auto& callee = m_sema.fns[target];
            const bool isExtern = callee.isExternC;
            if (isExtern && !m_allowExternCalls) {
                fail(m_ast.spans[id], "extern C call is not supported on this x86-64 target");
                return false;
            }
            const bool calleeSret = isAggregate(callee.returnType);
            if (isExtern && calleeSret) {
                fail(m_ast.spans[id],
                     "extern C call returning an aggregate by value is not supported in ELF64 object emission");
                return false;
            }
            const size_t maxParams = (m_abi == X64Abi::Win64) ? 4U : 6U;
            if (m_abi == X64Abi::Win64 && argCount + (calleeSret ? 1U : 0U) > maxParams) {
                fail(m_ast.spans[id], "x86-64 call exceeded register argument limit");
                return false;
            }
            struct ArgSlot
            {
                bool isFp = false;
                bool isF32 = false;
            };
            std::vector<ArgSlot> slots;
            slots.reserve(argCount + (calleeSret ? 1U : 0U));
            const bool useDestSret = calleeSret && (hintMode != 0U) && (hintTy == ty);
            if (calleeSret) {
                if (useDestSret) {
                    emitDestAddrToReg(kRax, hintMode, hintSlot, hintOff);
                } else {
                    const auto slotIt = m_exprSlots.find(id);
                    if (slotIt == m_exprSlots.end()) {
                        fail(m_ast.spans[id], "missing preallocated sret slot for x86-64 call");
                        return false;
                    }
                    m_cb.leaRM(kRax, kRbp, slotIt->second);
                }
                m_cb.pushAligned(kRax);
                slots.push_back(ArgSlot{false, false});
            }
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                const bool isInout = (i < callee.params.size()) && (callee.params[i].mode == ParamMode::Inout);
                const TypeId paramTy = (i < callee.params.size()) ? callee.params[i].type : m_sema.nodeTypes[argExpr];
                if (isExtern && !isInout && isAggregate(paramTy)) {
                    fail(m_ast.spans[id],
                         "extern C call with by-value aggregate parameter is not supported in ELF64 object emission");
                    return false;
                }
                const bool byPtr = isInout || ((i < callee.params.size()) && isAggregate(callee.params[i].type));
                if (byPtr) {
                    if (isInout) {
                        if (!emitPlaceAddr(argExpr, kRax)) {
                            return false;
                        }
                    } else {
                        if (!emitExpr(argExpr, true)) {
                            return false;
                        }
                    }
                    m_cb.pushAligned(kRax);
                    slots.push_back(ArgSlot{false, false});
                } else {
                    const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
                    if (!emitExpr(argExpr, true)) {
                        return false;
                    }
                    if (isFloat(argTy)) {
                        const bool isVarF32 = isExtern && (callee.externVariadicAfter > 0U)
                            && (i >= callee.externVariadicAfter) && (m_sema.types.kindOf(argTy) == TypeKind::F32);
                        if (isVarF32) {
                            m_cb.cvtss2sd(0U, 0U);
                        }
                        const bool f32 = !isVarF32 && (m_sema.types.kindOf(argTy) == TypeKind::F32);
                        if (f32) {
                            m_cb.movdGpXmm(kRax, 0U);
                        } else {
                            m_cb.movqGpXmm(kRax, 0U);
                        }
                        m_cb.pushAligned(kRax);
                        slots.push_back(ArgSlot{true, f32});
                    } else {
                        m_cb.pushAligned(kRax);
                        slots.push_back(ArgSlot{false, false});
                    }
                }
            }

            constexpr std::array<uint8_t, 6> kSysVGpRegs = {kRdi, kRsi, kRdx, kRcx, kR8, kR9};
            constexpr std::array<uint8_t, 4> kWin64GpRegs = {kRcx, kRdx, kR8, kR9};
            if (m_abi == X64Abi::Win64) {
                for (size_t i = slots.size(); i > 0U; --i) {
                    const size_t idx = i - 1U;
                    m_cb.popAligned(kRax);
                    if (slots[idx].isFp) {
                        if (slots[idx].isF32) {
                            m_cb.movdXmmGp(static_cast<uint8_t>(idx), kRax);
                        } else {
                            m_cb.movqXmmGp(static_cast<uint8_t>(idx), kRax);
                        }
                    } else {
                        m_cb.movRR(kWin64GpRegs[idx], kRax, true);
                    }
                }
                m_cb.subRI32(kRsp, 32); // Win64 32-byte shadow space
                m_cb.callLabel(m_fnLabels[target]);
                m_cb.addRI32(kRsp, 32);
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
                if (gpCount > maxParams || fpCount > maxParams) {
                    fail(m_ast.spans[id], "x86-64 call exceeded register argument limit");
                    return false;
                }
                const size_t savedFpCount = fpCount;
                for (size_t i = slots.size(); i > 0U; --i) {
                    const auto& s = slots[i - 1U];
                    m_cb.popAligned(kRax);
                    if (s.isFp) {
                        const uint8_t xmm = static_cast<uint8_t>(--fpCount);
                        if (s.isF32) {
                            m_cb.movdXmmGp(xmm, kRax);
                        } else {
                            m_cb.movqXmmGp(xmm, kRax);
                        }
                    } else {
                        m_cb.movRR(kSysVGpRegs[--gpCount], kRax, true);
                    }
                }
                if (isExtern) {
                    if (savedFpCount == 0U) {
                        m_cb.xorRR(kRax, kRax, false);
                    } else {
                        m_cb.movRI32(kRax, static_cast<uint32_t>(savedFpCount));
                    }
                    m_cb.u8(0xE8U);
                    const uint32_t patchOff = m_cb.pos();
                    m_cb.i32(0);
                    m_externRelocs.push_back(X64ExternReloc{patchOff, target});
                    if (!calleeSret && !isUnitOrNever(ty) && !isFloat(ty)) {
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
        if (m_sema.nodeTargetKinds[id] == TargetKind::EnumVariant) {
            m_cb.movRI32(kRax, m_sema.nodeTargets[id]);
            return true;
        }
        if (m_sema.nodeTargetKinds[id] == TargetKind::Const) {
            return emitIdent(id, ty);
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
        if (m_sema.types.kindOf(ty) != TypeKind::Struct) {
            fail(m_ast.spans[id], "unsupported struct literal type in x86-64 lowering");
            return false;
        }
        const auto& si = m_sema.types.structInfo(ty);
        const auto sl = m_sema.types.structLayoutOf(ty);
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        const uint32_t rawSz = typeSize(ty);
        bool allDense = !si.isUnion && (c == si.fields.size());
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
        bool canDest = (hintMode != 0U) && (hintTy == ty) && !si.isUnion;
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
                m_cb.xorRR(kR11, kR11, false);
                uint32_t off = 0U;
                while (off + 8U <= rawSz) {
                    m_cb.movMR64(kR10, static_cast<int32_t>(off), kR11);
                    off += 8U;
                }
                while (off + 4U <= rawSz) {
                    m_cb.movMR32(kR10, static_cast<int32_t>(off), kR11);
                    off += 4U;
                }
                while (off < rawSz) {
                    m_cb.movMR8(kR10, static_cast<int32_t>(off), kR11);
                    off += 1U;
                }
            }
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = m_ast.listPool[s + i];
                const SymId fname = m_ast.names[fi];
                for (size_t k = 0; k < si.fields.size() && k < sl.fields.size(); ++k) {
                    if (si.fields[k].name == fname) {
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
        const int32_t slot = m_exprSlots[id];
        if (!allDense) {
            const uint32_t sz = alignUpU32(std::max<uint32_t>(rawSz, 8U), 8U);
            m_cb.xorRR(kR11, kR11, false);
            for (uint32_t off = 0U; off < sz; off += 8U) {
                m_cb.movMR64(kRbp, slot + static_cast<int32_t>(off), kR11);
            }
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
        const int32_t slot = m_exprSlots[id];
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
    if (!opts.extraLinkLibs.empty() || !opts.rpaths.empty() || !opts.dynamicLinker.empty()) {
        const std::string msg =
            "bootstrap 'build-native' does not support '--link', '--rpath', or '--dynamic-linker'. Use 'stria' instead";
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

    switch (opts.target) {
    case NativeTarget::X86_64LinuxElf: {
        if (opts.emitObj || opts.emitStaticLib || opts.emitSharedLib) {
            return emitElfArtifact(ObjArch::X86_64, ElfOsAbi::SysV);
        }
        const bool wantDebug = opts.emitDebugInfo && (opts.sources != nullptr);
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::SysVLinux, false, wantDebug);
        auto payload = emitter.run();
        if (!payload) {
            return std::unexpected(payload.error());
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
        return buildElf64Executable(*payload);
    }
    case NativeTarget::Aarch64LinuxElf: {
        if (opts.emitObj || opts.emitStaticLib || opts.emitSharedLib) {
            return emitElfArtifact(ObjArch::AArch64, ElfOsAbi::SysV);
        }
        return emitProgramAarch64Elf64(ast, strings, sema, diags);
    }
    case NativeTarget::X86_64FreeBsdElf: {
        if (opts.emitObj || opts.emitStaticLib || opts.emitSharedLib) {
            return emitElfArtifact(ObjArch::X86_64, ElfOsAbi::FreeBsd);
        }
        const bool wantDebug = opts.emitDebugInfo && (opts.sources != nullptr);
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::SysVFreeBsd, false, wantDebug);
        auto payload = emitter.run();
        if (!payload) {
            return std::unexpected(payload.error());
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
        return buildElf64FreeBsdExecutable(*payload);
    }
    case NativeTarget::Aarch64FreeBsdElf: {
        if (opts.emitObj || opts.emitStaticLib || opts.emitSharedLib) {
            return emitElfArtifact(ObjArch::AArch64, ElfOsAbi::FreeBsd);
        }
        return emitProgramAarch64FreeBsdElf64(ast, strings, sema, diags);
    }
    case NativeTarget::Wasm32: {
        return emitProgramWasm32(ast, strings, sema, diags, false);
    }
    case NativeTarget::Wasm64: {
        return emitProgramWasm32(ast, strings, sema, diags, true);
    }
    case NativeTarget::X86_64WindowsPe: {
        const bool obj = opts.emitObj;
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::Win64, obj);
        auto payload = emitter.run();
        if (!payload) {
            return std::unexpected(payload.error());
        }
        return obj ? buildCoffObject(*payload) : buildPe32PlusExecutable(*payload);
    }
    case NativeTarget::X86_64WindowsCoff: {
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::Win64, true);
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
        auto payload = emitProgramAarch64Payload(ast, strings, sema, diags, aopts);
        if (!payload) {
            return std::unexpected(payload.error());
        }
        return opts.emitObj ? buildMachO64Object(*payload) : buildMachO64Executable(*payload);
    }
    case NativeTarget::X86_64MacosMacho: {
        X64Emitter emitter(ast, strings, sema, diags, X64Abi::SysVMacos, opts.emitObj);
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
