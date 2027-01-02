// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "EmitAarch64.h"

#include "NativeUtil.h"
#include "Rvsdg.h"
#include "SpirvEmit.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <limits>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace Stria {

namespace EmitAarch64Detail {

using NativeUtil::alignUpU32;
using NativeUtil::parseF64Literal;
using NativeUtil::parseU64Literal;
using NativeUtil::unquoteStringLit;

constexpr uint8_t kX0 = 0;
constexpr uint8_t kX1 = 1;
constexpr uint8_t kX2 = 2;
constexpr uint8_t kX3 = 3;
constexpr uint8_t kX4 = 4;
constexpr uint8_t kX5 = 5;
constexpr uint8_t kX8 = 8;
constexpr uint8_t kX9 = 9;
constexpr uint8_t kX10 = 10;
constexpr uint8_t kX11 = 11;
constexpr uint8_t kX12 = 12;
constexpr uint8_t kX13 = 13;
constexpr uint8_t kX14 = 14;
constexpr uint8_t kX15 = 15;
constexpr uint8_t kX16 = 16;
constexpr uint8_t kX17 = 17;
constexpr uint8_t kFp = 29;
constexpr uint8_t kLr = 30;
constexpr uint8_t kSp = 31;
constexpr uint8_t kXzr = 31;

constexpr uint8_t kV0 = 0;
constexpr uint8_t kV1 = 1;
constexpr uint8_t kV2 = 2;
constexpr uint8_t kV3 = 3;

// ARM64 condition codes.
constexpr uint8_t kCondEq = 0x0;
constexpr uint8_t kCondNe = 0x1;
constexpr uint8_t kCondCs = 0x2; // Unsigned >= / carry set
constexpr uint8_t kCondCc = 0x3; // Unsigned < / carry clear
constexpr uint8_t kCondMi = 0x4; // Negative / FP less-than
constexpr uint8_t kCondVs = 0x6; // Overflow set / FP unordered (NaN)
constexpr uint8_t kCondVc = 0x7; // Overflow clear
constexpr uint8_t kCondHi = 0x8; // Unsigned >
constexpr uint8_t kCondLs = 0x9; // Unsigned <=
constexpr uint8_t kCondGe = 0xA; // Signed >=
constexpr uint8_t kCondLt = 0xB; // Signed <
constexpr uint8_t kCondGt = 0xC; // Signed >
constexpr uint8_t kCondLe = 0xD; // Signed <=

constexpr uint32_t kInvalidLabelPos = 0xFFFFFFFFU;

constexpr uint16_t kLinuxAarch64SysWrite = 64U;
constexpr uint16_t kLinuxAarch64SysExitGroup = 94U;
constexpr uint16_t kLinuxAarch64SysMmap = 222U;
constexpr uint16_t kFreeBsdAarch64SysExit = 1U;
constexpr uint16_t kFreeBsdAarch64SysWrite = 4U;
constexpr uint16_t kFreeBsdAarch64SysMmap = 477U;

enum class ArmBranchKind : uint8_t {
    B26 = 0,
    BL26,
    BCond19,
    Cbz19,
    Cbnz19,
    Adr21,
};

struct ArmBranchFixup
{
    uint32_t insnOffset = 0;
    uint32_t labelId = 0;
    ArmBranchKind kind = ArmBranchKind::B26;
};

class Aarch64Buf
{
public:
    std::vector<uint8_t> bytes;
    std::vector<uint32_t> labels;
    std::vector<ArmBranchFixup> branchFixups;
    std::vector<Arm64RodataFixup> rodataFixups;
    std::vector<Arm64RodataFixup> rwFixups;
    bool hasEncodeError = false;
    std::string encodeError;

    void setEncodeError(std::string msg)
    {
        if (!hasEncodeError) {
            hasEncodeError = true;
            encodeError = std::move(msg);
        }
    }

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

    void emit32(uint32_t insn)
    {
        bytes.push_back(static_cast<uint8_t>(insn & 0xFFU));
        bytes.push_back(static_cast<uint8_t>((insn >> 8U) & 0xFFU));
        bytes.push_back(static_cast<uint8_t>((insn >> 16U) & 0xFFU));
        bytes.push_back(static_cast<uint8_t>((insn >> 24U) & 0xFFU));
    }

    void patch32(uint32_t off, uint32_t insn)
    {
        bytes[off] = static_cast<uint8_t>(insn & 0xFFU);
        bytes[off + 1U] = static_cast<uint8_t>((insn >> 8U) & 0xFFU);
        bytes[off + 2U] = static_cast<uint8_t>((insn >> 16U) & 0xFFU);
        bytes[off + 3U] = static_cast<uint8_t>((insn >> 24U) & 0xFFU);
    }

    uint32_t read32(uint32_t off) const
    {
        return static_cast<uint32_t>(bytes[off]) | (static_cast<uint32_t>(bytes[off + 1U]) << 8U)
            | (static_cast<uint32_t>(bytes[off + 2U]) << 16U) | (static_cast<uint32_t>(bytes[off + 3U]) << 24U);
    }

    // ---- Integer ALU ----
    void addReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0x8B000000U : 0x0B000000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void addsReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0xAB000000U : 0x2B000000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void adcsReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0xBA000000U : 0x3A000000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void addImm12(uint8_t rd, uint8_t rn, uint16_t imm12, bool is64 = true)
    {
        if (imm12 > 0xFFFU) {
            setEncodeError("AArch64 addImm12 immediate out of 12-bit range");
            return;
        }
        emit32((is64 ? 0x91000000U : 0x11000000U) | (uint32_t(imm12) << 10U) | (uint32_t(rn) << 5U) | rd);
    }

    void subReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0xCB000000U : 0x4B000000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void subsReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0xEB000000U : 0x6B000000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void sbcsReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0xFA000000U : 0x7A000000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void subImm12(uint8_t rd, uint8_t rn, uint16_t imm12, bool is64 = true)
    {
        if (imm12 > 0xFFFU) {
            setEncodeError("AArch64 subImm12 immediate out of 12-bit range");
            return;
        }
        emit32((is64 ? 0xD1000000U : 0x51000000U) | (uint32_t(imm12) << 10U) | (uint32_t(rn) << 5U) | rd);
    }

    void mulReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0x9B007C00U : 0x1B007C00U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void smull(uint8_t rd, uint8_t rn, uint8_t rm)
    {
        emit32(0x9B207C00U | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void umull(uint8_t rd, uint8_t rn, uint8_t rm)
    {
        emit32(0x9BA07C00U | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void smulh(uint8_t rd, uint8_t rn, uint8_t rm)
    {
        emit32(0x9B407C00U | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void umulh(uint8_t rd, uint8_t rn, uint8_t rm)
    {
        emit32(0x9BC07C00U | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void asrImm63(uint8_t rd, uint8_t rn)
    {
        emit32(0x937FFC00U | (uint32_t(rn) << 5U) | rd);
    }

    void lsrImm32(uint8_t rd, uint8_t rn)
    {
        emit32(0xD360FC00U | (uint32_t(rn) << 5U) | rd);
    }

    void csel(uint8_t rd, uint8_t rn, uint8_t rm, uint8_t cond, bool is64 = true)
    {
        emit32((is64 ? 0x9A800000U : 0x1A800000U) | (uint32_t(rm) << 16U) | (uint32_t(cond & 0xFU) << 12U)
               | (uint32_t(rn) << 5U) | rd);
    }

    void msubReg(uint8_t rd, uint8_t rn, uint8_t rm, uint8_t ra, bool is64 = true)
    {
        emit32((is64 ? 0x9B008000U : 0x1B008000U) | (uint32_t(rm) << 16U) | (uint32_t(ra) << 10U) | (uint32_t(rn) << 5U)
               | rd);
    }

    void sdivReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0x9AC00C00U : 0x1AC00C00U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void udivReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0x9AC00800U : 0x1AC00800U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void andReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0x8A000000U : 0x0A000000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void orrReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0xAA000000U : 0x2A000000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void eorReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0xCA000000U : 0x4A000000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void mvnReg(uint8_t rd, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0xAA2003E0U : 0x2A2003E0U) | (uint32_t(rm) << 16U) | rd);
    }

    void lslReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0x9AC02000U : 0x1AC02000U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void lsrReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0x9AC02400U : 0x1AC02400U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void asrReg(uint8_t rd, uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0x9AC02800U : 0x1AC02800U) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U) | rd);
    }

    void cmpReg(uint8_t rn, uint8_t rm, bool is64 = true)
    {
        emit32((is64 ? 0xEB00001FU : 0x6B00001FU) | (uint32_t(rm) << 16U) | (uint32_t(rn) << 5U));
    }

    void cmpImm12(uint8_t rn, uint16_t imm12, bool is64 = true)
    {
        if (imm12 > 0xFFFU) {
            setEncodeError("AArch64 cmpImm12 immediate out of 12-bit range");
            return;
        }
        emit32((is64 ? 0xF100001FU : 0x7100001FU) | (uint32_t(imm12) << 10U) | (uint32_t(rn) << 5U));
    }

    void cset(uint8_t rd, uint8_t cond, bool is64 = false)
    {
        const uint32_t inv = static_cast<uint32_t>(cond ^ 1U) & 0xFU;
        emit32((is64 ? 0x9A9F07E0U : 0x1A9F07E0U) | (inv << 12U) | rd);
    }

    void movReg(uint8_t rd, uint8_t rm, bool is64 = true)
    {
        if (rd == kSp || rm == kSp) {
            addImm12(rd, rm, 0U, true);
        } else {
            orrReg(rd, kXzr, rm, is64);
        }
    }

    void sxtw(uint8_t rd, uint8_t rn)
    {
        emit32(0x93407C00U | (uint32_t(rn) << 5U) | rd);
    }

    void sxtb(uint8_t rd, uint8_t rn)
    {
        emit32(0x93401C00U | (uint32_t(rn) << 5U) | rd);
    }

    void sxth(uint8_t rd, uint8_t rn)
    {
        emit32(0x93403C00U | (uint32_t(rn) << 5U) | rd);
    }

    void uxtb(uint8_t rd, uint8_t rn)
    {
        emit32(0x53001C00U | (uint32_t(rn) << 5U) | rd);
    }

    void uxth(uint8_t rd, uint8_t rn)
    {
        emit32(0x53003C00U | (uint32_t(rn) << 5U) | rd);
    }

    void movz(uint8_t rd, uint16_t imm16, uint8_t hw = 0, bool is64 = true)
    {
        emit32((is64 ? 0xD2800000U : 0x52800000U) | (uint32_t(hw & 3U) << 21U) | (uint32_t(imm16) << 5U) | rd);
    }

    void movk(uint8_t rd, uint16_t imm16, uint8_t hw, bool is64 = true)
    {
        emit32((is64 ? 0xF2800000U : 0x72800000U) | (uint32_t(hw & 3U) << 21U) | (uint32_t(imm16) << 5U) | rd);
    }

    void movImm64(uint8_t rd, uint64_t val)
    {
        movz(rd, static_cast<uint16_t>(val & 0xFFFFU), 0U, true);
        for (uint8_t hw = 1U; hw < 4U; ++hw) {
            const uint16_t part = static_cast<uint16_t>((val >> (hw * 16U)) & 0xFFFFU);
            if (part != 0U) {
                movk(rd, part, hw, true);
            }
        }
    }

    void adrpAddRodata(uint8_t rd, uint32_t rodataOff)
    {
        const uint32_t adrpOff = pos();
        emit32(0x90000000U | rd);
        const uint32_t addOff = pos();
        addImm12(rd, rd, 0U, true);
        rodataFixups.push_back(Arm64RodataFixup{adrpOff, addOff, rodataOff});
    }

    void adrpAddRw(uint8_t rd, uint32_t rwOff)
    {
        const uint32_t adrpOff = pos();
        emit32(0x90000000U | rd);
        const uint32_t addOff = pos();
        addImm12(rd, rd, 0U, true);
        rwFixups.push_back(Arm64RodataFixup{adrpOff, addOff, rwOff});
    }

    void adrLabel(uint8_t rd, uint32_t lbl)
    {
        branchFixups.push_back(ArmBranchFixup{pos(), lbl, ArmBranchKind::Adr21});
        emit32(0x10000000U | rd);
    }

    void blr(uint8_t rn)
    {
        emit32(0xD63F0000U | (uint32_t(rn) << 5U));
    }

    uint32_t emitPatchableFrameAlloc()
    {
        const uint32_t patchOff = pos();
        movz(kX17, 0U, 0U, true);
        movk(kX17, 0U, 1U, true);
        emit32(0xCB3163FFU); // sub sp, sp, x17
        return patchOff;
    }

    void patchFrameAlloc(uint32_t patchOff, uint32_t frameBytes)
    {
        const uint16_t lo = static_cast<uint16_t>(frameBytes & 0xFFFFU);
        const uint16_t hi = static_cast<uint16_t>((frameBytes >> 16U) & 0xFFFFU);
        patch32(patchOff, 0xD2800000U | (uint32_t(lo) << 5U) | kX17);
        patch32(patchOff + 4U, 0xF2800000U | (1U << 21U) | (uint32_t(hi) << 5U) | kX17);
    }

    // ---- Branches & Syscalls ----
    void bLabel(uint32_t lbl)
    {
        branchFixups.push_back(ArmBranchFixup{pos(), lbl, ArmBranchKind::B26});
        emit32(0x14000000U);
    }

    void blLabel(uint32_t lbl)
    {
        branchFixups.push_back(ArmBranchFixup{pos(), lbl, ArmBranchKind::BL26});
        emit32(0x94000000U);
    }

    void bCondLabel(uint8_t cond, uint32_t lbl)
    {
        branchFixups.push_back(ArmBranchFixup{pos(), lbl, ArmBranchKind::BCond19});
        emit32(0x54000000U | (cond & 0xFU));
    }

    void cbzLabel(uint8_t rt, uint32_t lbl, bool is64 = true)
    {
        branchFixups.push_back(ArmBranchFixup{pos(), lbl, ArmBranchKind::Cbz19});
        emit32((is64 ? 0xB4000000U : 0x34000000U) | rt);
    }

    void cbnzLabel(uint8_t rt, uint32_t lbl, bool is64 = true)
    {
        branchFixups.push_back(ArmBranchFixup{pos(), lbl, ArmBranchKind::Cbnz19});
        emit32((is64 ? 0xB5000000U : 0x35000000U) | rt);
    }

    void ret(uint8_t rn = kLr)
    {
        emit32(0xD65F0000U | (uint32_t(rn) << 5U));
    }

    void svc0()
    {
        emit32(0xD4000001U);
    }

    void brk0()
    {
        emit32(0xD4200000U);
    }

    // ---- Memory Loads/Stores ----
    void stpPre(uint8_t rt1, uint8_t rt2, uint8_t rn, int32_t byteOff)
    {
        if ((byteOff % 8) != 0 || byteOff < -512 || byteOff > 504) {
            setEncodeError("AArch64 stpPre offset out of range or misaligned");
            return;
        }
        const uint32_t imm7 = static_cast<uint32_t>(byteOff / 8) & 0x7FU;
        emit32(0xA9800000U | (imm7 << 15U) | (uint32_t(rt2) << 10U) | (uint32_t(rn) << 5U) | rt1);
    }

    void ldpPost(uint8_t rt1, uint8_t rt2, uint8_t rn, int32_t byteOff)
    {
        if ((byteOff % 8) != 0 || byteOff < -512 || byteOff > 504) {
            setEncodeError("AArch64 ldpPost offset out of range or misaligned");
            return;
        }
        const uint32_t imm7 = static_cast<uint32_t>(byteOff / 8) & 0x7FU;
        emit32(0xA8C00000U | (imm7 << 15U) | (uint32_t(rt2) << 10U) | (uint32_t(rn) << 5U) | rt1);
    }

    void checkScaledOff(uint32_t byteOff, uint32_t shift, const char* opName)
    {
        const uint32_t mask = (1U << shift) - 1U;
        if ((byteOff & mask) != 0U || (byteOff >> shift) > 0xFFFU) {
            setEncodeError(std::string("AArch64 ") + opName + " offset out of scaled 12-bit range");
        }
    }

    void ldr64(uint8_t rt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 3U, "ldr64");
        emit32(0xF9400000U | (((byteOff >> 3U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | rt);
    }

    void str64(uint8_t rt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 3U, "str64");
        emit32(0xF9000000U | (((byteOff >> 3U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | rt);
    }

    void ldr32(uint8_t rt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 2U, "ldr32");
        emit32(0xB9400000U | (((byteOff >> 2U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | rt);
    }

    void str32(uint8_t rt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 2U, "str32");
        emit32(0xB9000000U | (((byteOff >> 2U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | rt);
    }

    void ldr16(uint8_t rt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 1U, "ldr16");
        emit32(0x79400000U | (((byteOff >> 1U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | rt);
    }

    void str16(uint8_t rt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 1U, "str16");
        emit32(0x79000000U | (((byteOff >> 1U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | rt);
    }

    void ldr8(uint8_t rt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 0U, "ldr8");
        emit32(0x39400000U | ((byteOff & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | rt);
    }

    void str8(uint8_t rt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 0U, "str8");
        emit32(0x39000000U | ((byteOff & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | rt);
    }

    void ldrS(uint8_t vt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 2U, "ldrS");
        emit32(0xBD400000U | (((byteOff >> 2U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | vt);
    }

    void strS(uint8_t vt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 2U, "strS");
        emit32(0xBD000000U | (((byteOff >> 2U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | vt);
    }

    void ldrD(uint8_t vt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 3U, "ldrD");
        emit32(0xFD400000U | (((byteOff >> 3U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | vt);
    }

    void strD(uint8_t vt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 3U, "strD");
        emit32(0xFD000000U | (((byteOff >> 3U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | vt);
    }

    void ldrQ(uint8_t vt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 4U, "ldrQ");
        emit32(0x3DC00000U | (((byteOff >> 4U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | vt);
    }

    void strQ(uint8_t vt, uint8_t rn, uint32_t byteOff = 0U)
    {
        checkScaledOff(byteOff, 4U, "strQ");
        emit32(0x3D800000U | (((byteOff >> 4U) & 0xFFFU) << 10U) | (uint32_t(rn) << 5U) | vt);
    }

    // ---- Scalar Floating-Point ----
    void fadd(uint8_t vd, uint8_t vn, uint8_t vm, bool is64)
    {
        emit32(0x1E202800U | (uint32_t(is64 ? 1U : 0U) << 22U) | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void fsub(uint8_t vd, uint8_t vn, uint8_t vm, bool is64)
    {
        emit32(0x1E203800U | (uint32_t(is64 ? 1U : 0U) << 22U) | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void fmul(uint8_t vd, uint8_t vn, uint8_t vm, bool is64)
    {
        emit32(0x1E200800U | (uint32_t(is64 ? 1U : 0U) << 22U) | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void fdiv(uint8_t vd, uint8_t vn, uint8_t vm, bool is64)
    {
        emit32(0x1E201800U | (uint32_t(is64 ? 1U : 0U) << 22U) | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void fneg(uint8_t vd, uint8_t vn, bool is64)
    {
        emit32(0x1E214000U | (uint32_t(is64 ? 1U : 0U) << 22U) | (uint32_t(vn) << 5U) | vd);
    }

    void fcmp(uint8_t vn, uint8_t vm, bool is64)
    {
        emit32(0x1E202000U | (uint32_t(is64 ? 1U : 0U) << 22U) | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U));
    }

    void scvtf(uint8_t vd, uint8_t rn, bool gpIs64, bool fpIs64)
    {
        emit32(0x1E220000U | (uint32_t(gpIs64 ? 1U : 0U) << 31U) | (uint32_t(fpIs64 ? 1U : 0U) << 22U)
               | (uint32_t(rn) << 5U) | vd);
    }

    void ucvtf(uint8_t vd, uint8_t rn, bool gpIs64, bool fpIs64)
    {
        emit32(0x1E230000U | (uint32_t(gpIs64 ? 1U : 0U) << 31U) | (uint32_t(fpIs64 ? 1U : 0U) << 22U)
               | (uint32_t(rn) << 5U) | vd);
    }

    void fcvtzs(uint8_t rd, uint8_t vn, bool gpIs64, bool fpIs64)
    {
        emit32(0x1E380000U | (uint32_t(gpIs64 ? 1U : 0U) << 31U) | (uint32_t(fpIs64 ? 1U : 0U) << 22U)
               | (uint32_t(vn) << 5U) | rd);
    }

    void fcvtzu(uint8_t rd, uint8_t vn, bool gpIs64, bool fpIs64)
    {
        emit32(0x1E390000U | (uint32_t(gpIs64 ? 1U : 0U) << 31U) | (uint32_t(fpIs64 ? 1U : 0U) << 22U)
               | (uint32_t(vn) << 5U) | rd);
    }

    void fcvtS2D(uint8_t vd, uint8_t vn)
    {
        emit32(0x1E22C000U | (uint32_t(vn) << 5U) | vd);
    }

    void fcvtD2S(uint8_t vd, uint8_t vn)
    {
        emit32(0x1E624000U | (uint32_t(vn) << 5U) | vd);
    }

    void fmovFromGp32(uint8_t vd, uint8_t rn)
    {
        emit32(0x1E270000U | (uint32_t(rn) << 5U) | vd);
    }

    void fmovToGp32(uint8_t rd, uint8_t vn)
    {
        emit32(0x1E260000U | (uint32_t(vn) << 5U) | rd);
    }

    void fmovFromGp64(uint8_t vd, uint8_t rn)
    {
        emit32(0x9E670000U | (uint32_t(rn) << 5U) | vd);
    }

    void fmovToGp64(uint8_t rd, uint8_t vn)
    {
        emit32(0x9E660000U | (uint32_t(vn) << 5U) | rd);
    }

    void mrsFpcr(uint8_t rt)
    {
        emit32(0xD53B4400U | (rt & 31U));
    }

    void msrFpcr(uint8_t rt)
    {
        emit32(0xD51B4400U | (rt & 31U));
    }

    void fsqrt(uint8_t vd, uint8_t vn, bool is64)
    {
        emit32(0x1E21C000U | (is64 ? (1U << 22U) : 0U) | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    void fminnm(uint8_t vd, uint8_t vn, uint8_t vm, bool is64)
    {
        emit32(0x1E207800U | (is64 ? (1U << 22U) : 0U) | (static_cast<uint32_t>(vm & 31U) << 16U)
               | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    void fmaxnm(uint8_t vd, uint8_t vn, uint8_t vm, bool is64)
    {
        emit32(0x1E206800U | (is64 ? (1U << 22U) : 0U) | (static_cast<uint32_t>(vm & 31U) << 16U)
               | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    void fmadd(uint8_t vd, uint8_t vn, uint8_t vm, uint8_t va, bool is64)
    {
        emit32(0x1F000000U | (is64 ? (1U << 22U) : 0U) | (static_cast<uint32_t>(vm & 31U) << 16U)
               | (static_cast<uint32_t>(va & 31U) << 10U) | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    void frintm(uint8_t vd, uint8_t vn, bool is64)
    {
        emit32(0x1E254000U | (is64 ? (1U << 22U) : 0U) | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    void frintp(uint8_t vd, uint8_t vn, bool is64)
    {
        emit32(0x1E24C000U | (is64 ? (1U << 22U) : 0U) | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    void frintz(uint8_t vd, uint8_t vn, bool is64)
    {
        emit32(0x1E25C000U | (is64 ? (1U << 22U) : 0U) | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    void frinta(uint8_t vd, uint8_t vn, bool is64)
    {
        emit32(0x1E264000U | (is64 ? (1U << 22U) : 0U) | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    void clz32(uint8_t rd, uint8_t rn)
    {
        emit32(0x5AC01000U | (static_cast<uint32_t>(rn & 31U) << 5U) | (rd & 31U));
    }

    void rbit32(uint8_t rd, uint8_t rn)
    {
        emit32(0x5AC00000U | (static_cast<uint32_t>(rn & 31U) << 5U) | (rd & 31U));
    }

    void neonDup4SVec(uint8_t vd, uint8_t vn)
    {
        emit32(0x4E040400U | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    void neonDup2DVec(uint8_t vd, uint8_t vn)
    {
        emit32(0x4E080400U | (static_cast<uint32_t>(vn & 31U) << 5U) | (vd & 31U));
    }

    // ---- NEON 128-bit Advanced SIMD ----
    void neonFadd4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E20D400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFsub4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4EA0D400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFmul4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E20DC00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFdiv4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E20FC00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFadd2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E60D400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFsub2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4EE0D400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFmul2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E60DC00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFdiv2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E60FC00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonAdd4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4EA08400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonSub4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6EA08400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonMul4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4EA09C00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonAdd16B(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E208400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonSub16B(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E208400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonAnd16B(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E201C00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonOrr16B(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4EA01C00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonEor16B(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E201C00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonDup4SGp(uint8_t vd, uint8_t rn)
    {
        emit32(0x4E040C00U | (uint32_t(rn) << 5U) | vd);
    }

    void neonDup4SFloat(uint8_t vd, uint8_t vn)
    {
        emit32(0x4E040400U | (uint32_t(vn) << 5U) | vd);
    }

    void neonDup2DFloat(uint8_t vd, uint8_t vn)
    {
        emit32(0x4E080400U | (uint32_t(vn) << 5U) | vd);
    }

    void neonDup16BGp(uint8_t vd, uint8_t rn)
    {
        emit32(0x4E010C00U | (uint32_t(rn) << 5U) | vd);
    }

    void neonInsLane32Gp(uint8_t vd, uint8_t lane, uint8_t rn)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 3U) << 3U) | 4U;
        emit32(0x4E001C00U | (imm5 << 16U) | (uint32_t(rn) << 5U) | vd);
    }

    void neonInsLane32Fp(uint8_t vd, uint8_t lane, uint8_t vn)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 3U) << 3U) | 4U;
        emit32(0x6E000400U | (imm5 << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonInsLane64Fp(uint8_t vd, uint8_t lane, uint8_t vn)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 1U) << 4U) | 8U;
        emit32(0x6E000400U | (imm5 << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonInsLane8Gp(uint8_t vd, uint8_t lane, uint8_t rn)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 15U) << 1U) | 1U;
        emit32(0x4E001C00U | (imm5 << 16U) | (uint32_t(rn) << 5U) | vd);
    }

    void neonUmovLane32(uint8_t rd, uint8_t vn, uint8_t lane)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 3U) << 3U) | 4U;
        emit32(0x0E003C00U | (imm5 << 16U) | (uint32_t(vn) << 5U) | rd);
    }

    void neonUmovLane8(uint8_t rd, uint8_t vn, uint8_t lane)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 15U) << 1U) | 1U;
        emit32(0x0E003C00U | (imm5 << 16U) | (uint32_t(vn) << 5U) | rd);
    }

    void neonExtractLaneS(uint8_t vd, uint8_t vn, uint8_t lane)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 3U) << 3U) | 4U;
        emit32(0x5E000400U | (imm5 << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonExtractLaneD(uint8_t vd, uint8_t vn, uint8_t lane)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 1U) << 4U) | 8U;
        emit32(0x5E000400U | (imm5 << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFmla4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E20CC00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFmla2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E60CC00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFsqrt4S(uint8_t vd, uint8_t vn)
    {
        emit32(0x6EA1F800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonFsqrt2D(uint8_t vd, uint8_t vn)
    {
        emit32(0x6EE1F800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonFmin4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4EA0F400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFmin2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4EE0F400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFmax4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E20F400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFmax2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E60F400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFabs4S(uint8_t vd, uint8_t vn)
    {
        emit32(0x4EA0F800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonFabs2D(uint8_t vd, uint8_t vn)
    {
        emit32(0x4EE0F800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonFneg4S(uint8_t vd, uint8_t vn)
    {
        emit32(0x6EA0F800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonFneg2D(uint8_t vd, uint8_t vn)
    {
        emit32(0x6EE0F800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonFrint4S(uint8_t vd, uint8_t vn, uint32_t baseOp)
    {
        emit32(baseOp | (uint32_t(vn) << 5U) | vd);
    }

    void neonFaddp4S(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E20D400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonFaddp2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E60D400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonAdd2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4EE08400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonSub2D(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6EE08400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonAdd8H(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E608400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonSub8H(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E608400U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonMul8H(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x4E609C00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonBinOp(uint32_t baseOp, uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(baseOp | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonUnOp(uint32_t baseOp, uint8_t vd, uint8_t vn)
    {
        emit32(baseOp | (uint32_t(vn) << 5U) | vd);
    }

    void neonNot16B(uint8_t vd, uint8_t vn)
    {
        emit32(0x6E205800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonNeg4S(uint8_t vd, uint8_t vn)
    {
        emit32(0x6EA0B800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonNeg8H(uint8_t vd, uint8_t vn)
    {
        emit32(0x6E60B800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonNeg16B(uint8_t vd, uint8_t vn)
    {
        emit32(0x6E20B800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonNeg2D(uint8_t vd, uint8_t vn)
    {
        emit32(0x6EE0B800U | (uint32_t(vn) << 5U) | vd);
    }

    void neonBsl16B(uint8_t vd, uint8_t vn, uint8_t vm)
    {
        emit32(0x6E601C00U | (uint32_t(vm) << 16U) | (uint32_t(vn) << 5U) | vd);
    }

    void neonDup2DGp(uint8_t vd, uint8_t rn)
    {
        emit32(0x4E080C00U | (uint32_t(rn) << 5U) | vd);
    }

    void neonDup8HGp(uint8_t vd, uint8_t rn)
    {
        emit32(0x4E020C00U | (uint32_t(rn) << 5U) | vd);
    }

    void neonInsLane64Gp(uint8_t vd, uint8_t lane, uint8_t rn)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 1U) << 4U) | 8U;
        emit32(0x4E001C00U | (imm5 << 16U) | (uint32_t(rn) << 5U) | vd);
    }

    void neonInsLane16Gp(uint8_t vd, uint8_t lane, uint8_t rn)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 7U) << 2U) | 2U;
        emit32(0x4E001C00U | (imm5 << 16U) | (uint32_t(rn) << 5U) | vd);
    }

    void neonUmovLane64(uint8_t rd, uint8_t vn, uint8_t lane)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 1U) << 4U) | 8U;
        emit32(0x4E003C00U | (imm5 << 16U) | (uint32_t(vn) << 5U) | rd);
    }

    void neonUmovLane16(uint8_t rd, uint8_t vn, uint8_t lane)
    {
        const uint32_t imm5 = ((uint32_t(lane) & 7U) << 2U) | 2U;
        emit32(0x0E003C00U | (imm5 << 16U) | (uint32_t(vn) << 5U) | rd);
    }

    // ---- Helper stack/frame ops ----
    uint32_t pushedBytes = 0U;

    void pushGp(uint8_t rt)
    {
        subImm12(kSp, kSp, 16U, true);
        str64(rt, kSp, 0U);
        pushedBytes += 16U;
    }

    void popGp(uint8_t rt)
    {
        ldr64(rt, kSp, 0U);
        addImm12(kSp, kSp, 16U, true);
        if (pushedBytes >= 16U) {
            pushedBytes -= 16U;
        }
    }

    void pushQ(uint8_t vt)
    {
        subImm12(kSp, kSp, 16U, true);
        strQ(vt, kSp, 0U);
        pushedBytes += 16U;
    }

    void popQ(uint8_t vt)
    {
        ldrQ(vt, kSp, 0U);
        addImm12(kSp, kSp, 16U, true);
        if (pushedBytes >= 16U) {
            pushedBytes -= 16U;
        }
    }

    void subSp(uint32_t amount)
    {
        uint32_t rem = amount;
        while (rem > 0U) {
            const uint16_t step = static_cast<uint16_t>(std::min<uint32_t>(rem, 4080U));
            subImm12(kSp, kSp, step, true);
            rem -= step;
        }
    }

    void addSp(uint32_t amount)
    {
        uint32_t rem = amount;
        while (rem > 0U) {
            const uint16_t step = static_cast<uint16_t>(std::min<uint32_t>(rem, 4080U));
            addImm12(kSp, kSp, step, true);
            rem -= step;
        }
    }

    void computeFpAddr(uint8_t dstReg, uint32_t negOff)
    {
        if (negOff <= 4095U) {
            subImm12(dstReg, kFp, static_cast<uint16_t>(negOff), true);
        } else {
            movImm64(dstReg, negOff);
            subReg(dstReg, kFp, dstReg, true);
        }
    }

    std::expected<void, std::string> patchBranches()
    {
        if (hasEncodeError) {
            return std::unexpected(encodeError);
        }
        for (const auto& fx : branchFixups) {
            if (fx.labelId >= labels.size() || labels[fx.labelId] == kInvalidLabelPos) {
                return std::unexpected("unbound AArch64 branch label");
            }
            const int64_t diffBytes = static_cast<int64_t>(labels[fx.labelId]) - static_cast<int64_t>(fx.insnOffset);
            uint32_t word = read32(fx.insnOffset);
            if (fx.kind == ArmBranchKind::Adr21) {
                if (diffBytes < -(1LL << 20) || diffBytes >= (1LL << 20)) {
                    return std::unexpected("AArch64 ADR target exceeds 21-bit signed byte range");
                }
                const uint32_t imm = static_cast<uint32_t>(diffBytes);
                word = (word & 0x9F00001FU) | ((imm & 0x3U) << 29U) | (((imm >> 2U) & 0x7FFFFU) << 5U);
            } else if (fx.kind == ArmBranchKind::B26 || fx.kind == ArmBranchKind::BL26) {
                if ((diffBytes & 3LL) != 0LL) {
                    return std::unexpected("unaligned AArch64 branch target");
                }
                const int64_t diffInsns = diffBytes / 4LL;
                if (diffInsns < -(1LL << 25) || diffInsns >= (1LL << 25)) {
                    return std::unexpected("AArch64 branch target exceeds 26-bit range");
                }
                word = (word & 0xFC000000U) | (static_cast<uint32_t>(diffInsns) & 0x03FFFFFFU);
            } else {
                if ((diffBytes & 3LL) != 0LL) {
                    return std::unexpected("unaligned AArch64 branch target");
                }
                const int64_t diffInsns = diffBytes / 4LL;
                if (diffInsns < -(1LL << 18) || diffInsns >= (1LL << 18)) {
                    return std::unexpected("AArch64 conditional branch target exceeds 19-bit range");
                }
                word = (word & 0xFF00001FU) | ((static_cast<uint32_t>(diffInsns) & 0x7FFFFU) << 5U);
            }
            patch32(fx.insnOffset, word);
        }
        return {};
    }
};

class Aarch64Emitter
{
public:
    Aarch64Emitter(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags,
                   const Aarch64EmitOptions& opts)
        : m_ast(ast)
        , m_strings(strings)
        , m_sema(sema)
        , m_diags(diags)
        , m_opts(opts)
    {
    }

    std::expected<MachineCodePayload, std::string> run()
    {
        uint32_t entryOffset = 0U;
        std::vector<ObjSymbol> symbols;
        if (!runCore(entryOffset, &symbols, nullptr)) {
            return std::unexpected(m_errorMsg);
        }

        std::unordered_map<std::string, uint32_t> extSymByName;
        std::vector<std::string> externImportSyms;
        std::vector<std::string> externImportLibs;
        std::vector<ExternCallFixup> externCallFixups;
        std::vector<std::string> linkLibsOut;
        std::unordered_set<std::string> seenLinkLibs;
        externCallFixups.reserve(m_externRelocs.size());
        for (const auto& er : m_externRelocs) {
            const auto& fn = m_sema.fns[er.fnIdx];
            const std::string extName =
                !fn.externSymbol.empty() ? fn.externSymbol : std::string(m_strings.view(fn.name));
            uint32_t sidx = 0U;
            if (const auto it = extSymByName.find(extName); it != extSymByName.end()) {
                sidx = it->second;
                if (externImportLibs[sidx].empty() && !fn.externLinkLib.empty()) {
                    externImportLibs[sidx] = fn.externLinkLib;
                }
            } else {
                sidx = static_cast<uint32_t>(externImportSyms.size());
                extSymByName.emplace(extName, sidx);
                externImportSyms.push_back(extName);
                externImportLibs.push_back(fn.externLinkLib);
            }
            if (!fn.externLinkLib.empty() && seenLinkLibs.insert(fn.externLinkLib).second) {
                linkLibsOut.push_back(fn.externLinkLib);
            }
            externCallFixups.push_back(ExternCallFixup{er.insnOffset, er.insnOffset + 4U, sidx});
        }
        for (const auto& lb : m_opts.extraLinkLibs) {
            if (!lb.empty() && seenLinkLibs.insert(lb).second) {
                linkLibsOut.push_back(lb);
            }
        }

        MachineCodePayload payload;
        payload.arch = ObjArch::AArch64;
        payload.text = std::move(m_cb.bytes);
        payload.rodata = std::move(m_rodata);
        payload.bssSize = m_bssSize;
        payload.entryOffset = entryOffset;
        payload.symbols = std::move(symbols);
        payload.arm64RodataFixups = std::move(m_cb.rodataFixups);
        payload.arm64RwFixups = std::move(m_cb.rwFixups);
        payload.externImportSyms = std::move(externImportSyms);
        payload.externImportLibs = std::move(externImportLibs);
        payload.externCallFixups = std::move(externCallFixups);
        payload.linkLibs = std::move(linkLibsOut);
        payload.rpaths = m_opts.rpaths;
        payload.dynamicLinker = m_opts.dynamicLinker;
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
        relocs.reserve((m_cb.rodataFixups.size() * 2U) + (m_cb.rwFixups.size() * 2U) + m_externRelocs.size());
        for (const auto& fx : m_cb.rodataFixups) {
            relocs.push_back(ObjectReloc{fx.adrpOffset, ObjRelocKind::AArch64_ADR_PREL_PG_HI21, ObjSection::Rodata,
                                         kObjRelocSectionSym, static_cast<int64_t>(fx.rodataOffset)});
            relocs.push_back(ObjectReloc{fx.addOffset, ObjRelocKind::AArch64_ADD_ABS_LO12_NC, ObjSection::Rodata,
                                         kObjRelocSectionSym, static_cast<int64_t>(fx.rodataOffset)});
        }
        for (const auto& fx : m_cb.rwFixups) {
            relocs.push_back(ObjectReloc{fx.adrpOffset, ObjRelocKind::AArch64_ADR_PREL_PG_HI21, ObjSection::Bss,
                                         kObjRelocSectionSym, static_cast<int64_t>(fx.rodataOffset)});
            relocs.push_back(ObjectReloc{fx.addOffset, ObjRelocKind::AArch64_ADD_ABS_LO12_NC, ObjSection::Bss,
                                         kObjRelocSectionSym, static_cast<int64_t>(fx.rodataOffset)});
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
            relocs.push_back(ObjectReloc{er.insnOffset, ObjRelocKind::AArch64_CALL26, ObjSection::Undef, sidx, 0});
        }

        ObjectPayload payload;
        payload.text = std::move(m_cb.bytes);
        payload.rodata = std::move(m_rodata);
        payload.bssSize = m_bssSize;
        payload.symbols = std::move(symbols);
        payload.relocs = std::move(relocs);
        return payload;
    }

private:
    static constexpr uint32_t kBssAllocCtxOff = 0U;
    static constexpr uint32_t kBssAllocFnOff = 8U;
    static constexpr uint32_t kBssReallocFnOff = 16U;
    static constexpr uint32_t kBssFreeFnOff = 24U;
    static constexpr uint32_t kBssHeapCurOff = 32U;
    static constexpr uint32_t kBssHeapEndOff = 40U;
    static constexpr uint32_t kBssStaticPoolOff = 64U;
    static constexpr uint32_t kBssStaticPoolBytes = 65536U;

    struct ArmExternReloc
    {
        uint32_t insnOffset = 0;
        uint32_t fnIdx = 0;
    };

    enum class CleanupKind : uint8_t {
        Defer = 0,
        ErrDefer,
        AllocRestore,
    };

    struct CleanupItem
    {
        CleanupKind kind = CleanupKind::Defer;
        NodeId exprNode = kInvalidNode;
        uint32_t savedSlot = 0;
    };

    struct LoopTarget
    {
        SymId label = kInvalidSym;
        uint32_t breakLabel = 0;
        uint32_t continueLabel = 0;
        uint32_t pushedBytes = 0;
        size_t cleanupFloor = 0;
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
        m_withAllocTrampAlloc.resize(m_sema.withAllocBinds.size(), 0U);
        m_withAllocTrampRealloc.resize(m_sema.withAllocBinds.size(), 0U);
        m_withAllocTrampFree.resize(m_sema.withAllocBinds.size(), 0U);
        for (size_t i = 0; i < m_sema.withAllocBinds.size(); ++i) {
            m_withAllocTrampAlloc[i] = m_cb.newLabel();
            m_withAllocTrampRealloc[i] = m_cb.newLabel();
            m_withAllocTrampFree[i] = m_cb.newLabel();
        }
        m_rtAllocLabel = m_cb.newLabel();
        m_rtReallocLabel = m_cb.newLabel();
        m_rtFreeLabel = m_cb.newLabel();

        entryOffset = 0U;
        const bool isFreeBsd = (m_opts.targetOs == Aarch64TargetOs::FreeBsd);
        const bool emitElfStart = (m_opts.targetOs == Aarch64TargetOs::Linux || isFreeBsd) && !m_opts.emitObjectOnly;
        if (emitElfStart) {
            // Emit ELF AArch64 _start: call main, then exit via svc #0.
            if (m_sema.entryMainFnIdx < m_sema.fns.size()) {
                const auto& mainFn = m_sema.fns[m_sema.entryMainFnIdx];
                if (mainFn.errorType != kErrorType) {
                    const uint32_t rsz = alignUpU32(resultLayoutSize(mainFn.returnType, mainFn.errorType), 16U);
                    m_cb.subSp(rsz);
                    m_cb.movReg(kX8, kSp, true);
                    m_cb.blLabel(m_fnLabels[m_sema.entryMainFnIdx]);
                    m_cb.ldr8(kX9, kSp, 0U);
                    const uint32_t okLbl = m_cb.newLabel();
                    const uint32_t doneLbl = m_cb.newLabel();
                    m_cb.cbzLabel(kX9, okLbl, false);
                    m_cb.movz(kX0, 1U, 0U, true);
                    m_cb.bLabel(doneLbl);
                    m_cb.bindLabel(okLbl);
                    const TypeId retTy = unwrapDistinct(mainFn.returnType);
                    if (isUnitOrNever(retTy)) {
                        m_cb.movz(kX0, 0U, 0U, true);
                    } else {
                        const uint32_t poff = resultPayloadOffset(retTy, mainFn.errorType);
                        m_cb.addImm12(kX16, kSp, static_cast<uint16_t>(poff), true);
                        loadTypedFromAddr(kX16, retTy);
                    }
                    m_cb.bindLabel(doneLbl);
                    m_cb.addSp(rsz);
                } else {
                    m_cb.blLabel(m_fnLabels[m_sema.entryMainFnIdx]);
                    const TypeId retTy = unwrapDistinct(mainFn.returnType);
                    if (isUnitOrNever(retTy)) {
                        m_cb.movz(kX0, 0U, 0U, true);
                    }
                }
            } else {
                m_cb.movz(kX0, 0U, 0U, true);
            }
            m_cb.movz(kX8, isFreeBsd ? kFreeBsdAarch64SysExit : kLinuxAarch64SysExitGroup, 0U, true);
            m_cb.svc0();
        }

        std::vector<uint8_t> skipFn(m_sema.fns.size(), 0U);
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
                if (ntk == TargetKind::WithAllocBind) {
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
            std::vector<uint8_t> lamReach(m_sema.lambdas.size(), 0U);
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
            if (fn.isExternC && m_opts.allowExternCalls) {
                continue;
            }
            if (!fn.hasBody || fn.hasShaderHandleParam || skipFn[fi] != 0U) {
                continue;
            }
            if (fn.isExternC || fn.isOverlayWrapper || fn.isCppBridge) {
                fail(m_ast.spans[fn.declNode], "AArch64 native backend does not support extern/C++ bridge functions");
                return false;
            }
            if (!emitFunction(fi, outMachSyms, outObjSyms)) {
                return false;
            }
            if (m_opts.targetOs == Aarch64TargetOs::MacOs && fi == m_sema.entryMainFnIdx) {
                entryOffset = m_cb.labels[m_fnLabels[fi]];
            }
        }

        // Emit macOS LC_MAIN entry wrapper when main() is fallible (needs sret result buffer).
        if (m_opts.targetOs == Aarch64TargetOs::MacOs && !m_opts.emitObjectOnly
            && m_sema.entryMainFnIdx < m_sema.fns.size()) {
            const auto& mainFn = m_sema.fns[m_sema.entryMainFnIdx];
            if (mainFn.errorType != kErrorType) {
                entryOffset = m_cb.pos();
                m_cb.stpPre(kFp, kLr, kSp, -16);
                m_cb.movReg(kFp, kSp, true);
                const uint32_t rsz = alignUpU32(resultLayoutSize(mainFn.returnType, mainFn.errorType), 16U);
                m_cb.subSp(rsz);
                m_cb.movReg(kX8, kSp, true);
                m_cb.blLabel(m_fnLabels[m_sema.entryMainFnIdx]);
                m_cb.ldr8(kX9, kSp, 0U);
                const uint32_t okLbl = m_cb.newLabel();
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.cbzLabel(kX9, okLbl, false);
                m_cb.movz(kX0, 1U, 0U, true);
                m_cb.bLabel(doneLbl);
                m_cb.bindLabel(okLbl);
                const TypeId retTy = unwrapDistinct(mainFn.returnType);
                if (isUnitOrNever(retTy)) {
                    m_cb.movz(kX0, 0U, 0U, true);
                } else {
                    const uint32_t poff = resultPayloadOffset(retTy, mainFn.errorType);
                    m_cb.addImm12(kX16, kSp, static_cast<uint16_t>(poff), true);
                    loadTypedFromAddr(kX16, retTy);
                }
                m_cb.bindLabel(doneLbl);
                m_cb.movReg(kSp, kFp, true);
                m_cb.ldpPost(kFp, kLr, kSp, 16);
                m_cb.ret(kLr);
            }
        }

        // Emit all queued closure lambdas (including lambdas created inside other lambdas).
        for (size_t qi = 0; qi < m_lambdaQueue.size(); ++qi) {
            const uint32_t lamId = m_lambdaQueue[qi];
            if (!emitLambdaFunction(lamId)) {
                return false;
            }
        }

        // Emit runtime allocator stubs and with-Alloc trampolines if any feature requested them.
        if (m_needRtAlloc) {
            const bool useStaticPool = (m_opts.targetOs == Aarch64TargetOs::MacOs) || m_opts.emitObjectOnly;
            m_bssSize = useStaticPool ? (kBssStaticPoolOff + kBssStaticPoolBytes) : 64ULL;
            emitRtAllocStubs(useStaticPool);
            emitWithAllocTrampolines();
        }

        if (m_failed) {
            return false;
        }
        if (auto ok = m_cb.patchBranches(); !ok) {
            fail(Span{}, ok.error());
            return false;
        }
        return true;
    }

    const AstPool& m_ast;
    const StringPool& m_strings;
    const SemaResult& m_sema;
    DiagSink& m_diags;
    Aarch64EmitOptions m_opts;

    Aarch64Buf m_cb;
    std::vector<uint8_t> m_rodata;
    uint64_t m_bssSize = 0ULL;
    bool m_needRtAlloc = false;
    uint32_t m_rtAllocLabel = 0U;
    uint32_t m_rtReallocLabel = 0U;
    uint32_t m_rtFreeLabel = 0U;
    std::vector<uint32_t> m_lamLabels;
    std::vector<uint32_t> m_lambdaQueue;
    std::unordered_set<uint32_t> m_lambdaQueued;
    std::vector<uint32_t> m_withAllocTrampAlloc;
    std::vector<uint32_t> m_withAllocTrampRealloc;
    std::vector<uint32_t> m_withAllocTrampFree;
    std::unordered_set<uint32_t> m_usedWithAllocBinds;
    std::unordered_map<uint32_t, uint32_t> m_embedRodataOffs;
    std::unordered_map<uint32_t, uint32_t> m_constRodataOffs;
    std::optional<RvsdgModule> m_rvsdg;
    std::unordered_map<uint32_t, std::pair<uint32_t, uint32_t>> m_spirvRodata;
    std::vector<uint32_t> m_fnLabels;
    std::unordered_map<uint32_t, uint32_t> m_localOffsets; // localId -> positive offset below FP
    std::unordered_map<uint32_t, bool> m_localIsPtr;
    uint32_t m_frameBytes = 0;
    uint32_t m_epilogueLabel = 0;
    uint32_t m_sretSlot = 0;
    bool m_hasSret = false;
    bool m_isEntryMain = false;
    bool m_inKernel = false;
    TypeId m_curRetTy = kUnitType;
    TypeId m_curErrTy = kErrorType;
    std::vector<LoopTarget> m_loops;
    std::vector<CleanupItem> m_cleanups;
    std::vector<size_t> m_scopeFloors;
    std::vector<ArmExternReloc> m_externRelocs;
    bool m_failed = false;
    std::string m_errorMsg;

    void fail(Span sp, std::string msg)
    {
        if (!m_failed) {
            m_failed = true;
            m_errorMsg = msg;
            m_diags.error("E_EMIT_AARCH64", sp, std::move(msg));
        }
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
        const TypeId u = unwrapDistinct(ty);
        if (m_sema.types.kindOf(u) != TypeKind::SimdVec) {
            return false;
        }
        const auto lay = m_sema.types.layoutOf(u);
        return lay.valid && (lay.size == 8U || lay.size == 12U || lay.size == 16U);
    }

    bool isSimd64(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (m_sema.types.kindOf(u) != TypeKind::SimdVec) {
            return false;
        }
        const auto lay = m_sema.types.layoutOf(u);
        return lay.valid && lay.size == 8U;
    }

    bool isSimd96(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (m_sema.types.kindOf(u) != TypeKind::SimdVec) {
            return false;
        }
        const auto lay = m_sema.types.layoutOf(u);
        return lay.valid && lay.size == 12U;
    }

    bool isSimd128(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (m_sema.types.kindOf(u) != TypeKind::SimdVec) {
            return false;
        }
        const auto lay = m_sema.types.layoutOf(u);
        return lay.valid && lay.size == 16U;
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
            const auto& ei = m_sema.types.enumInfo(u);
            for (const auto& v : ei.variants) {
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

    uint32_t typeSize(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isUnitOrNever(u)) {
            return 0U;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        if (k == TypeKind::Table) {
            return 72U + static_cast<uint32_t>(m_sema.types.tableInfo(u).cols.size()) * 8U;
        }
        if (k == TypeKind::TableRow) {
            const TypeId tblTy = m_sema.types.tableRowTarget(u);
            const auto& ti = m_sema.types.tableInfo(tblTy);
            uint32_t off = 0U;
            uint32_t maxAl = 1U;
            for (const auto& col : ti.cols) {
                const uint32_t al = typeAlign(col.type);
                const uint32_t sz = typeSize(col.type);
                off = alignUpU32(off, al) + sz;
                maxAl = std::max(maxAl, al);
            }
            return std::max<uint32_t>(alignUpU32(off, maxAl), 1U);
        }
        if (k == TypeKind::Option) {
            const TypeId inner = m_sema.types.optionInfo(u).inner;
            if (isUnitOrNever(inner)) {
                return 1U;
            }
            const uint32_t al = std::max<uint32_t>(1U, typeAlign(inner));
            const uint32_t poff = alignUpU32(1U, al);
            return alignUpU32(poff + typeSize(inner), al);
        }
        if (k == TypeKind::FnType) {
            return 16U;
        }
        if (k == TypeKind::Id) {
            return 8U;
        }
        const auto lay = m_sema.types.layoutOf(u);
        if (lay.valid && lay.size > 0U) {
            return static_cast<uint32_t>(lay.size);
        }
        return 8U;
    }

    uint32_t typeAlign(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        const TypeKind k = m_sema.types.kindOf(u);
        if (k == TypeKind::Table) {
            return 8U;
        }
        if (k == TypeKind::TableRow) {
            const TypeId tblTy = m_sema.types.tableRowTarget(u);
            const auto& ti = m_sema.types.tableInfo(tblTy);
            uint32_t maxAl = 1U;
            for (const auto& col : ti.cols) {
                maxAl = std::max(maxAl, typeAlign(col.type));
            }
            return maxAl;
        }
        if (k == TypeKind::Option) {
            const TypeId inner = m_sema.types.optionInfo(u).inner;
            return isUnitOrNever(inner) ? 1U : std::max<uint32_t>(1U, typeAlign(inner));
        }
        if (k == TypeKind::FnType) {
            return 8U;
        }
        if (k == TypeKind::Id) {
            return 4U;
        }
        const auto lay = m_sema.types.layoutOf(u);
        if (lay.valid && lay.align > 0U) {
            return static_cast<uint32_t>(lay.align);
        }
        return 8U;
    }

    uint32_t tableRowColOffset(TypeId rowTy, size_t colIdx) const
    {
        const TypeId tblTy = m_sema.types.tableRowTarget(unwrapDistinct(rowTy));
        const auto& ti = m_sema.types.tableInfo(tblTy);
        uint32_t off = 0U;
        for (size_t i = 0; i < colIdx && i < ti.cols.size(); ++i) {
            off = alignUpU32(off, typeAlign(ti.cols[i].type)) + typeSize(ti.cols[i].type);
        }
        if (colIdx < ti.cols.size()) {
            off = alignUpU32(off, typeAlign(ti.cols[colIdx].type));
        }
        return off;
    }

    uint32_t tupleElemOffset(TypeId tupTy, size_t elemIdx) const
    {
        const auto& ti = m_sema.types.tupleInfo(unwrapDistinct(tupTy));
        uint32_t off = 0U;
        for (size_t i = 0; i < elemIdx && i < ti.elems.size(); ++i) {
            off = alignUpU32(off, typeAlign(ti.elems[i])) + typeSize(ti.elems[i]);
        }
        if (elemIdx < ti.elems.size()) {
            off = alignUpU32(off, typeAlign(ti.elems[elemIdx]));
        }
        return off;
    }

    uint32_t optionPayloadOffset(TypeId optTy) const
    {
        const TypeId inner = m_sema.types.optionInfo(unwrapDistinct(optTy)).inner;
        if (isUnitOrNever(inner)) {
            return 1U;
        }
        return alignUpU32(1U, std::max<uint32_t>(1U, typeAlign(inner)));
    }

    uint32_t errorUnionPayloadOffset(TypeId euTy) const
    {
        const auto& eu = m_sema.types.errorUnionInfo(unwrapDistinct(euTy));
        uint32_t maxAl = 4U;
        for (TypeId vt : eu.variants) {
            maxAl = std::max(maxAl, typeAlign(vt));
        }
        return alignUpU32(4U, maxAl);
    }

    uint32_t enumVariantPayloadOffset(TypeId enumTy, size_t varIdx, size_t payloadIdx) const
    {
        const auto& ei = m_sema.types.enumInfo(unwrapDistinct(enumTy));
        uint32_t unionAl = 1U;
        for (const auto& v : ei.variants) {
            for (TypeId pt : v.payloads) {
                unionAl = std::max(unionAl, typeAlign(pt));
            }
        }
        uint32_t off = alignUpU32(4U, unionAl);
        if (varIdx < ei.variants.size()) {
            const auto& v = ei.variants[varIdx];
            uint32_t inner = 0U;
            for (size_t i = 0; i < payloadIdx && i < v.payloads.size(); ++i) {
                inner = alignUpU32(inner, typeAlign(v.payloads[i])) + typeSize(v.payloads[i]);
            }
            if (payloadIdx < v.payloads.size()) {
                inner = alignUpU32(inner, typeAlign(v.payloads[payloadIdx]));
            }
            off += inner;
        }
        return off;
    }

    uint32_t resultLayoutAlign(TypeId okTy, TypeId errTy) const
    {
        uint32_t al = 1U;
        if (!isUnitOrNever(okTy)) {
            al = std::max(al, typeAlign(okTy));
        }
        if (errTy != kErrorType) {
            al = std::max(al, typeAlign(errTy));
        }
        return al;
    }

    uint32_t resultPayloadOffset(TypeId okTy, TypeId errTy) const
    {
        return alignUpU32(1U, resultLayoutAlign(okTy, errTy));
    }

    uint32_t resultLayoutSize(TypeId okTy, TypeId errTy) const
    {
        const uint32_t al = resultLayoutAlign(okTy, errTy);
        const uint32_t poff = alignUpU32(1U, al);
        uint32_t psz = 1U;
        if (!isUnitOrNever(okTy)) {
            psz = std::max(psz, typeSize(okTy));
        }
        if (errTy != kErrorType) {
            psz = std::max(psz, typeSize(errTy));
        }
        return alignUpU32(poff + psz, al);
    }

    uint32_t ownLambdaCaptureOffset(const LambdaInfo& lam, size_t capIdx) const
    {
        uint32_t off = 0U;
        for (size_t i = 0; i < lam.captures.size(); ++i) {
            const TypeId cty = unwrapDistinct(m_sema.locals[lam.captures[i].localId].type);
            const uint32_t al = std::max<uint32_t>(typeAlign(cty), 8U);
            off = alignUpU32(off, al);
            if (i == capIdx) {
                return off;
            }
            off += typeSize(cty);
        }
        return off;
    }

    uint32_t ownLambdaEnvSize(const LambdaInfo& lam) const
    {
        if (lam.captures.empty()) {
            return 0U;
        }
        uint32_t off = 0U;
        for (const auto& cap : lam.captures) {
            const TypeId cty = unwrapDistinct(m_sema.locals[cap.localId].type);
            const uint32_t al = std::max<uint32_t>(typeAlign(cty), 8U);
            off = alignUpU32(off, al) + typeSize(cty);
        }
        return alignUpU32(off, 16U);
    }

    bool isOwningClosureKind(ClosureKind ck) const
    {
        return ck == ClosureKind::OwnFn || ck == ClosureKind::OwnFnMut || ck == ClosureKind::OwnFnOnce;
    }

    uint32_t ensureLocalSlot(uint32_t lid)
    {
        if (const auto it = m_localOffsets.find(lid); it != m_localOffsets.end()) {
            return it->second;
        }
        const TypeId ty = (lid < m_sema.locals.size()) ? m_sema.locals[lid].type : kI64Type;
        const uint32_t sl = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
        m_localOffsets[lid] = sl;
        m_localIsPtr[lid] = false;
        return sl;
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

    uint32_t allocStackSlot(uint32_t size, uint32_t align)
    {
        const uint32_t sz = std::max<uint32_t>(size, 8U);
        const uint32_t al = std::max<uint32_t>(align, 8U);
        m_frameBytes = alignUpU32(m_frameBytes + sz, al);
        return m_frameBytes;
    }

    void loadTypedFromAddr(uint8_t addrReg, TypeId ty)
    {
        const TypeId u = unwrapDistinct(ty);
        if (isUnitOrNever(u)) {
            return;
        }
        if (isAggregate(u)) {
            if (addrReg != kX0) {
                m_cb.movReg(kX0, addrReg, true);
            }
            return;
        }
        if (isSimd128(u)) {
            m_cb.ldrQ(kV0, addrReg, 0U);
            return;
        }
        if (isSimd96(u)) {
            m_cb.movz(kX9, 0U, 0U, true);
            m_cb.neonDup4SGp(kV0, kX9);
            m_cb.ldr32(kX9, addrReg, 0U);
            m_cb.neonInsLane32Gp(kV0, 0U, kX9);
            m_cb.ldr32(kX9, addrReg, 4U);
            m_cb.neonInsLane32Gp(kV0, 1U, kX9);
            m_cb.ldr32(kX9, addrReg, 8U);
            m_cb.neonInsLane32Gp(kV0, 2U, kX9);
            return;
        }
        if (isSimd64(u)) {
            m_cb.ldrD(kV0, addrReg, 0U);
            return;
        }
        if (m_sema.types.isBoolVec(u)) {
            const uint32_t lanes = m_sema.types.simdVecInfo(u).lanes;
            if (lanes == 4U) {
                m_cb.ldr32(kX9, addrReg, 0U);
            } else if (lanes == 2U) {
                m_cb.ldr16(kX9, addrReg, 0U);
            } else {
                m_cb.ldr16(kX9, addrReg, 0U);
                m_cb.ldr8(kX10, addrReg, 2U);
                m_cb.movImm64(kX11, 16ULL);
                m_cb.lslReg(kX10, kX10, kX11, false);
                m_cb.orrReg(kX9, kX9, kX10, false);
            }
            m_cb.fmovFromGp32(kV0, kX9);
            return;
        }
        if (isFloat(u)) {
            if (m_sema.types.kindOf(u) == TypeKind::F32) {
                m_cb.ldrS(kV0, addrReg, 0U);
            } else {
                m_cb.ldrD(kV0, addrReg, 0U);
            }
            return;
        }
        const uint32_t sz = typeSize(u);
        if (sz == 1U) {
            m_cb.ldr8(kX0, addrReg, 0U);
            if (isSigned(u)) {
                m_cb.sxtb(kX0, kX0);
            }
        } else if (sz == 2U) {
            m_cb.ldr16(kX0, addrReg, 0U);
            if (isSigned(u)) {
                m_cb.sxth(kX0, kX0);
            }
        } else if (sz == 4U) {
            m_cb.ldr32(kX0, addrReg, 0U);
            if (isSigned(u)) {
                m_cb.sxtw(kX0, kX0);
            }
        } else {
            m_cb.ldr64(kX0, addrReg, 0U);
        }
    }

    void storeTypedToAddr(uint8_t addrReg, TypeId ty)
    {
        const TypeId u = unwrapDistinct(ty);
        if (isUnitOrNever(u)) {
            return;
        }
        if (isAggregate(u)) {
            emitMemcpyConst(addrReg, kX0, typeSize(u));
            return;
        }
        if (isSimd128(u)) {
            m_cb.strQ(kV0, addrReg, 0U);
            return;
        }
        if (isSimd96(u)) {
            m_cb.neonUmovLane32(kX9, kV0, 0U);
            m_cb.str32(kX9, addrReg, 0U);
            m_cb.neonUmovLane32(kX9, kV0, 1U);
            m_cb.str32(kX9, addrReg, 4U);
            m_cb.neonUmovLane32(kX9, kV0, 2U);
            m_cb.str32(kX9, addrReg, 8U);
            return;
        }
        if (isSimd64(u)) {
            m_cb.strD(kV0, addrReg, 0U);
            return;
        }
        if (m_sema.types.isBoolVec(u)) {
            const uint32_t lanes = m_sema.types.simdVecInfo(u).lanes;
            m_cb.fmovToGp32(kX9, kV0);
            if (lanes == 4U) {
                m_cb.str32(kX9, addrReg, 0U);
            } else if (lanes == 2U) {
                m_cb.str16(kX9, addrReg, 0U);
            } else {
                m_cb.str16(kX9, addrReg, 0U);
                m_cb.movImm64(kX11, 16ULL);
                m_cb.lsrReg(kX10, kX9, kX11, false);
                m_cb.str8(kX10, addrReg, 2U);
            }
            return;
        }
        if (isFloat(u)) {
            if (m_sema.types.kindOf(u) == TypeKind::F32) {
                m_cb.strS(kV0, addrReg, 0U);
            } else {
                m_cb.strD(kV0, addrReg, 0U);
            }
            return;
        }
        const uint32_t sz = typeSize(u);
        if (sz == 1U) {
            m_cb.str8(kX0, addrReg, 0U);
        } else if (sz == 2U) {
            m_cb.str16(kX0, addrReg, 0U);
        } else if (sz == 4U) {
            m_cb.str32(kX0, addrReg, 0U);
        } else {
            m_cb.str64(kX0, addrReg, 0U);
        }
    }

    void emitMemcpyConst(uint8_t dstReg, uint8_t srcReg, uint32_t bytes)
    {
        if (bytes == 0U) {
            return;
        }
        if (dstReg == kX12 && srcReg == kX13) {
            m_cb.movReg(kX14, kX13, true);
            m_cb.movReg(kX13, kX12, true);
            m_cb.movReg(kX12, kX14, true);
        } else if (srcReg == kX13) {
            m_cb.movReg(kX12, srcReg, true);
            if (dstReg != kX13) {
                m_cb.movReg(kX13, dstReg, true);
            }
        } else {
            if (dstReg != kX13) {
                m_cb.movReg(kX13, dstReg, true);
            }
            if (srcReg != kX12) {
                m_cb.movReg(kX12, srcReg, true);
            }
        }
        const uint32_t qwords = bytes / 8U;
        if (qwords >= 4U) {
            m_cb.movImm64(kX11, qwords);
            const uint32_t loopLbl = m_cb.newLabel();
            m_cb.bindLabel(loopLbl);
            m_cb.ldr64(kX14, kX12, 0U);
            m_cb.str64(kX14, kX13, 0U);
            m_cb.addImm12(kX12, kX12, 8U, true);
            m_cb.addImm12(kX13, kX13, 8U, true);
            m_cb.subImm12(kX11, kX11, 1U, true);
            m_cb.cbnzLabel(kX11, loopLbl, true);
        } else {
            for (uint32_t i = 0U; i < qwords; ++i) {
                m_cb.ldr64(kX14, kX12, 0U);
                m_cb.str64(kX14, kX13, 0U);
                m_cb.addImm12(kX12, kX12, 8U, true);
                m_cb.addImm12(kX13, kX13, 8U, true);
            }
        }
        uint32_t rem = bytes % 8U;
        if (rem >= 4U) {
            m_cb.ldr32(kX14, kX12, 0U);
            m_cb.str32(kX14, kX13, 0U);
            m_cb.addImm12(kX12, kX12, 4U, true);
            m_cb.addImm12(kX13, kX13, 4U, true);
            rem -= 4U;
        }
        while (rem > 0U) {
            m_cb.ldr8(kX14, kX12, 0U);
            m_cb.str8(kX14, kX13, 0U);
            m_cb.addImm12(kX12, kX12, 1U, true);
            m_cb.addImm12(kX13, kX13, 1U, true);
            --rem;
        }
    }

    void emitMemzeroConst(uint8_t dstReg, uint32_t bytes)
    {
        if (bytes == 0U) {
            return;
        }
        m_cb.movReg(kX13, dstReg, true);
        m_cb.movz(kX14, 0U, 0U, true);
        const uint32_t qwords = bytes / 8U;
        if (qwords >= 4U) {
            m_cb.movImm64(kX11, qwords);
            const uint32_t loopLbl = m_cb.newLabel();
            m_cb.bindLabel(loopLbl);
            m_cb.str64(kX14, kX13, 0U);
            m_cb.addImm12(kX13, kX13, 8U, true);
            m_cb.subImm12(kX11, kX11, 1U, true);
            m_cb.cbnzLabel(kX11, loopLbl, true);
        } else {
            for (uint32_t i = 0U; i < qwords; ++i) {
                m_cb.str64(kX14, kX13, 0U);
                m_cb.addImm12(kX13, kX13, 8U, true);
            }
        }
        uint32_t rem = bytes % 8U;
        if (rem >= 4U) {
            m_cb.str32(kX14, kX13, 0U);
            m_cb.addImm12(kX13, kX13, 4U, true);
            rem -= 4U;
        }
        while (rem > 0U) {
            m_cb.str8(kX14, kX13, 0U);
            m_cb.addImm12(kX13, kX13, 1U, true);
            --rem;
        }
    }

    void emitAddConst(uint8_t reg, uint32_t off)
    {
        if (off == 0U) {
            return;
        }
        if (off <= 4095U) {
            m_cb.addImm12(reg, reg, static_cast<uint16_t>(off), true);
        } else {
            m_cb.movImm64(kX17, off);
            m_cb.addReg(reg, reg, kX17, true);
        }
    }

    void emitNarrowScalar(TypeId ty)
    {
        const TypeKind dk = m_sema.types.kindOf(unwrapDistinct(ty));
        if (dk == TypeKind::I8) {
            m_cb.sxtb(kX0, kX0);
        } else if (dk == TypeKind::I16) {
            m_cb.sxth(kX0, kX0);
        } else if (dk == TypeKind::U8) {
            m_cb.uxtb(kX0, kX0);
        } else if (dk == TypeKind::U16) {
            m_cb.uxth(kX0, kX0);
        } else if (dk == TypeKind::I32) {
            m_cb.sxtw(kX0, kX0);
        } else if (dk == TypeKind::U32 || dk == TypeKind::Enum) {
            m_cb.movReg(kX0, kX0, false);
        } else if (dk == TypeKind::Bool) {
            m_cb.uxtb(kX0, kX0);
            m_cb.cmpImm12(kX0, 0U, false);
            m_cb.cset(kX0, kCondNe, false);
        }
    }

    void emitRtAllocStubs(bool useStaticPool)
    {
        const bool isFreeBsd = (m_opts.targetOs == Aarch64TargetOs::FreeBsd);

        // rt_alloc(x0=size, x1=align) -> x0=ptr
        m_cb.bindLabel(m_rtAllocLabel);
        m_cb.stpPre(kFp, kLr, kSp, -16);
        m_cb.movReg(kFp, kSp, true);
        // Check custom with-Alloc hook at bss + 8.
        m_cb.adrpAddRw(kX9, kBssAllocCtxOff);
        m_cb.ldr64(kX16, kX9, kBssAllocFnOff);
        const uint32_t defaultAllocLbl = m_cb.newLabel();
        m_cb.cbzLabel(kX16, defaultAllocLbl, true);
        // Dispatch to tramp_alloc(x0=ctx, x1=size, x2=align).
        m_cb.movReg(kX2, kX1, true);
        m_cb.movReg(kX1, kX0, true);
        m_cb.ldr64(kX0, kX9, kBssAllocCtxOff);
        m_cb.blr(kX16);
        m_cb.movReg(kSp, kFp, true);
        m_cb.ldpPost(kFp, kLr, kSp, 16);
        m_cb.ret(kLr);

        // Default bump allocator (mmap-backed on Linux/FreeBSD ELF, static .bss pool on macOS/object).
        m_cb.bindLabel(defaultAllocLbl);
        // Normalize size = max(size, 16), align = max(align, 16).
        const uint32_t szOkLbl = m_cb.newLabel();
        m_cb.cmpImm12(kX0, 16U, true);
        m_cb.bCondLabel(kCondCs, szOkLbl);
        m_cb.movz(kX0, 16U, 0U, true);
        m_cb.bindLabel(szOkLbl);
        const uint32_t alOkLbl = m_cb.newLabel();
        m_cb.cmpImm12(kX1, 16U, true);
        m_cb.bCondLabel(kCondCs, alOkLbl);
        m_cb.movz(kX1, 16U, 0U, true);
        m_cb.bindLabel(alOkLbl);
        // Guard against unsigned wraparound before rounding size up to a multiple of 16.
        const uint32_t szSafeLbl = m_cb.newLabel();
        m_cb.movImm64(kX10, std::numeric_limits<uint64_t>::max() - 65536ULL);
        m_cb.cmpReg(kX0, kX10, true);
        m_cb.bCondLabel(kCondLs, szSafeLbl);
        m_cb.brk0();
        m_cb.bindLabel(szSafeLbl);
        // Round size up to multiple of 16: size = (size + 15) & ~15.
        m_cb.addImm12(kX0, kX0, 15U, true);
        m_cb.movImm64(kX10, ~15ULL);
        m_cb.andReg(kX0, kX0, kX10, true);

        m_cb.adrpAddRw(kX9, kBssHeapCurOff);
        m_cb.ldr64(kX10, kX9, 0U); // heap_cur
        m_cb.ldr64(kX11, kX9, 8U); // heap_end
        const uint32_t havePoolLbl = m_cb.newLabel();
        m_cb.cbnzLabel(kX10, havePoolLbl, true);
        if (useStaticPool) {
            m_cb.adrpAddRw(kX10, kBssStaticPoolOff);
            m_cb.movImm64(kX12, kBssStaticPoolBytes);
            m_cb.addReg(kX11, kX10, kX12, true);
            m_cb.str64(kX10, kX9, 0U);
            m_cb.str64(kX11, kX9, 8U);
        }
        m_cb.bindLabel(havePoolLbl);
        // Align cur up to align: aligned = (cur + (align - 1)) & ~(align - 1).
        m_cb.subImm12(kX12, kX1, 1U, true);
        m_cb.addReg(kX13, kX10, kX12, true);
        m_cb.mvnReg(kX12, kX12, true);
        m_cb.andReg(kX13, kX13, kX12, true);
        m_cb.addReg(kX14, kX13, kX0, true); // next_cur = aligned + size
        const uint32_t growLbl = m_cb.newLabel();
        m_cb.cbzLabel(kX10, growLbl, true);
        // Reject bump overflow (next_cur < aligned_cur or aligned_cur < heap_cur).
        m_cb.cmpReg(kX13, kX10, true);
        m_cb.bCondLabel(kCondCc, growLbl);
        m_cb.cmpReg(kX14, kX13, true);
        m_cb.bCondLabel(kCondCc, growLbl);
        m_cb.cmpReg(kX14, kX11, true);
        m_cb.bCondLabel(kCondHi, growLbl);
        m_cb.str64(kX14, kX9, 0U);
        m_cb.movReg(kX0, kX13, true);
        m_cb.movReg(kSp, kFp, true);
        m_cb.ldpPost(kFp, kLr, kSp, 16);
        m_cb.ret(kLr);

        m_cb.bindLabel(growLbl);
        if (useStaticPool) {
            m_cb.brk0();
        } else {
            // Grow via mmap(NULL, max(size, 65536), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0).
            m_cb.movReg(kX12, kX0, true); // save size
            m_cb.movImm64(kX13, 65536ULL);
            m_cb.cmpReg(kX12, kX13, true);
            m_cb.csel(kX1, kX12, kX13, kCondHi, true); // mmap len in x1
            // Round mmap len to 64 KiB page.
            m_cb.movImm64(kX14, 65535ULL);
            m_cb.addReg(kX1, kX1, kX14, true);
            m_cb.mvnReg(kX14, kX14, true);
            m_cb.andReg(kX1, kX1, kX14, true);
            m_cb.movReg(kX13, kX1, true); // save mmap_len
            m_cb.movz(kX0, 0U, 0U, true); // addr = NULL
            m_cb.movz(kX2, 3U, 0U, true); // PROT_READ | PROT_WRITE
            m_cb.movz(kX3, isFreeBsd ? 0x1002U : 0x22U, 0U, true); // MAP_PRIVATE | MAP_ANON
            m_cb.movImm64(kX4, static_cast<uint64_t>(-1LL)); // fd = -1
            m_cb.movz(kX5, 0U, 0U, true); // offset = 0
            m_cb.movz(kX8, isFreeBsd ? kFreeBsdAarch64SysMmap : kLinuxAarch64SysMmap, 0U, true);
            m_cb.svc0();
            const uint32_t mmapOkLbl = m_cb.newLabel();
            if (isFreeBsd) {
                m_cb.bCondLabel(kCondCc, mmapOkLbl); // FreeBSD sets C flag on syscall failure
            } else {
                m_cb.movImm64(kX14, static_cast<uint64_t>(-4095LL));
                m_cb.cmpReg(kX0, kX14, true);
                m_cb.bCondLabel(kCondCc, mmapOkLbl); // Linux returns [-4095..-1] on errno
            }
            m_cb.brk0();
            m_cb.bindLabel(mmapOkLbl);
            m_cb.adrpAddRw(kX9, kBssHeapCurOff);
            m_cb.addReg(kX14, kX0, kX12, true); // new_cur = base + size
            m_cb.addReg(kX11, kX0, kX13, true); // new_end = base + mmap_len
            m_cb.str64(kX14, kX9, 0U);
            m_cb.str64(kX11, kX9, 8U);
            m_cb.movReg(kSp, kFp, true);
            m_cb.ldpPost(kFp, kLr, kSp, 16);
            m_cb.ret(kLr);
        }

        // rt_realloc(x0=old_ptr, x1=old_size, x2=new_size, x3=align) -> x0=new_ptr
        m_cb.bindLabel(m_rtReallocLabel);
        m_cb.stpPre(kFp, kLr, kSp, -16);
        m_cb.movReg(kFp, kSp, true);
        m_cb.subSp(32U);
        m_cb.str64(kX0, kSp, 0U); // old_ptr
        m_cb.str64(kX1, kSp, 8U); // old_size
        m_cb.str64(kX2, kSp, 16U); // new_size
        m_cb.str64(kX3, kSp, 24U); // align
        m_cb.adrpAddRw(kX9, kBssAllocCtxOff);
        m_cb.ldr64(kX16, kX9, kBssReallocFnOff);
        const uint32_t defaultReallocLbl = m_cb.newLabel();
        m_cb.cbzLabel(kX16, defaultReallocLbl, true);
        // Dispatch to tramp_realloc(x0=ctx, x1=old_ptr, x2=old_size, x3=new_size, x4=align).
        m_cb.ldr64(kX4, kSp, 24U);
        m_cb.ldr64(kX3, kSp, 16U);
        m_cb.ldr64(kX2, kSp, 8U);
        m_cb.ldr64(kX1, kSp, 0U);
        m_cb.ldr64(kX0, kX9, kBssAllocCtxOff);
        m_cb.blr(kX16);
        m_cb.movReg(kSp, kFp, true);
        m_cb.ldpPost(kFp, kLr, kSp, 16);
        m_cb.ret(kLr);

        m_cb.bindLabel(defaultReallocLbl);
        m_cb.ldr64(kX0, kSp, 16U); // new_size
        m_cb.ldr64(kX1, kSp, 24U); // align
        m_cb.blLabel(m_rtAllocLabel);
        // Copy min(old_size, new_size) bytes if old_ptr != 0.
        m_cb.ldr64(kX9, kSp, 0U); // old_ptr
        const uint32_t reallocDoneLbl = m_cb.newLabel();
        m_cb.cbzLabel(kX9, reallocDoneLbl, true);
        m_cb.ldr64(kX10, kSp, 8U); // old_size
        m_cb.ldr64(kX11, kSp, 16U); // new_size
        m_cb.cmpReg(kX10, kX11, true);
        m_cb.csel(kX10, kX10, kX11, kCondCc, true); // copy_len = min(old_size, new_size)
        m_cb.cbzLabel(kX10, reallocDoneLbl, true);
        m_cb.movReg(kX12, kX0, true); // dst cursor
        m_cb.movReg(kX13, kX9, true); // src cursor
        const uint32_t copyLp = m_cb.newLabel();
        m_cb.bindLabel(copyLp);
        m_cb.ldr8(kX14, kX13, 0U);
        m_cb.str8(kX14, kX12, 0U);
        m_cb.addImm12(kX13, kX13, 1U, true);
        m_cb.addImm12(kX12, kX12, 1U, true);
        m_cb.subImm12(kX10, kX10, 1U, true);
        m_cb.cbnzLabel(kX10, copyLp, true);
        m_cb.bindLabel(reallocDoneLbl);
        m_cb.movReg(kSp, kFp, true);
        m_cb.ldpPost(kFp, kLr, kSp, 16);
        m_cb.ret(kLr);

        // rt_free(x0=ptr, x1=size, x2=align)
        m_cb.bindLabel(m_rtFreeLabel);
        m_cb.stpPre(kFp, kLr, kSp, -16);
        m_cb.movReg(kFp, kSp, true);
        m_cb.adrpAddRw(kX9, kBssAllocCtxOff);
        m_cb.ldr64(kX16, kX9, kBssFreeFnOff);
        const uint32_t freeDoneLbl = m_cb.newLabel();
        m_cb.cbzLabel(kX16, freeDoneLbl, true);
        m_cb.movReg(kX3, kX2, true);
        m_cb.movReg(kX2, kX1, true);
        m_cb.movReg(kX1, kX0, true);
        m_cb.ldr64(kX0, kX9, kBssAllocCtxOff);
        m_cb.blr(kX16);
        m_cb.bindLabel(freeDoneLbl);
        m_cb.movReg(kSp, kFp, true);
        m_cb.ldpPost(kFp, kLr, kSp, 16);
        m_cb.ret(kLr);
    }

    void emitWithAllocTrampolines()
    {
        for (uint32_t bi : m_usedWithAllocBinds) {
            if (bi >= m_sema.withAllocBinds.size()) {
                continue;
            }
            const auto& wb = m_sema.withAllocBinds[bi];
            if (wb.allocFnIdx >= m_fnLabels.size() || wb.reallocFnIdx >= m_fnLabels.size()
                || wb.freeFnIdx >= m_fnLabels.size()) {
                continue;
            }
            const auto& afn = m_sema.fns[wb.allocFnIdx];
            const TypeId blkTy = unwrapDistinct(afn.returnType);
            const TypeId errTy = afn.errorType;
            const uint32_t resSize = alignUpU32(resultLayoutSize(blkTy, errTy), 16U);
            const uint32_t resPoff = resultPayloadOffset(blkTy, errTy);

            auto emitSaveClearHook = [&]() {
                m_cb.adrpAddRw(kX9, kBssAllocCtxOff);
                m_cb.ldr64(kX10, kX9, 0U);
                m_cb.str64(kX10, kSp, 0U);
                m_cb.ldr64(kX10, kX9, 8U);
                m_cb.str64(kX10, kSp, 8U);
                m_cb.ldr64(kX10, kX9, 16U);
                m_cb.str64(kX10, kSp, 16U);
                m_cb.ldr64(kX10, kX9, 24U);
                m_cb.str64(kX10, kSp, 24U);
                m_cb.movz(kX10, 0U, 0U, true);
                m_cb.str64(kX10, kX9, 0U);
                m_cb.str64(kX10, kX9, 8U);
                m_cb.str64(kX10, kX9, 16U);
                m_cb.str64(kX10, kX9, 24U);
            };
            auto emitRestoreHook = [&]() {
                m_cb.adrpAddRw(kX9, kBssAllocCtxOff);
                m_cb.ldr64(kX10, kSp, 0U);
                m_cb.str64(kX10, kX9, 0U);
                m_cb.ldr64(kX10, kSp, 8U);
                m_cb.str64(kX10, kX9, 8U);
                m_cb.ldr64(kX10, kSp, 16U);
                m_cb.str64(kX10, kX9, 16U);
                m_cb.ldr64(kX10, kSp, 24U);
                m_cb.str64(kX10, kX9, 24U);
            };

            // 1. tramp_alloc(x0=ctx, x1=size, x2=align) -> x0=ptr (0 on err).
            m_cb.bindLabel(m_withAllocTrampAlloc[bi]);
            m_cb.stpPre(kFp, kLr, kSp, -16);
            m_cb.movReg(kFp, kSp, true);
            m_cb.subSp(32U + resSize);
            emitSaveClearHook();
            m_cb.addImm12(kX8, kSp, 32U, true); // sret = sp + 32
            m_cb.blLabel(m_fnLabels[wb.allocFnIdx]);
            emitRestoreHook();
            m_cb.movz(kX0, 0U, 0U, true);
            m_cb.ldr8(kX10, kSp, 32U);
            const uint32_t aDone = m_cb.newLabel();
            m_cb.cbnzLabel(kX10, aDone, false);
            m_cb.ldr64(kX0, kSp, 32U + resPoff); // Block.ptr at offset 0 of Block
            m_cb.bindLabel(aDone);
            m_cb.movReg(kSp, kFp, true);
            m_cb.ldpPost(kFp, kLr, kSp, 16);
            m_cb.ret(kLr);

            // 2. tramp_realloc(x0=ctx, x1=old_ptr, x2=old_size, x3=new_size, x4=new_align) -> x0=new_ptr.
            // User signature: realloc(inout self, block: AllocBlock, new_size: usize, new_align: usize) -> AllocBlock
            // fails AllocError
            m_cb.bindLabel(m_withAllocTrampRealloc[bi]);
            m_cb.stpPre(kFp, kLr, kSp, -16);
            m_cb.movReg(kFp, kSp, true);
            m_cb.subSp(64U + resSize);
            // Build AllocBlock{ptr, size, align} at sp + 32 (24 bytes).
            m_cb.str64(kX1, kSp, 32U);
            m_cb.str64(kX2, kSp, 40U);
            m_cb.str64(kX4, kSp, 48U);
            m_cb.movReg(kX2, kX3, true); // new_size -> x2
            m_cb.movReg(kX3, kX4, true); // new_align -> x3
            m_cb.addImm12(kX1, kSp, 32U, true); // &block -> x1
            emitSaveClearHook();
            m_cb.addImm12(kX8, kSp, 64U, true); // sret = sp + 64
            m_cb.blLabel(m_fnLabels[wb.reallocFnIdx]);
            emitRestoreHook();
            m_cb.movz(kX0, 0U, 0U, true);
            m_cb.ldr8(kX10, kSp, 64U);
            const uint32_t rDone = m_cb.newLabel();
            m_cb.cbnzLabel(kX10, rDone, false);
            m_cb.ldr64(kX0, kSp, 64U + resPoff);
            m_cb.bindLabel(rDone);
            m_cb.movReg(kSp, kFp, true);
            m_cb.ldpPost(kFp, kLr, kSp, 16);
            m_cb.ret(kLr);

            // 3. tramp_free(x0=ctx, x1=ptr, x2=size, x3=align)
            // User signature: free(inout self, block: AllocBlock) fails AllocError
            const auto& ffn = m_sema.fns[wb.freeFnIdx];
            const uint32_t freeResSize = (ffn.errorType != kErrorType)
                ? alignUpU32(resultLayoutSize(unwrapDistinct(ffn.returnType), ffn.errorType), 16U)
                : 0U;
            m_cb.bindLabel(m_withAllocTrampFree[bi]);
            m_cb.stpPre(kFp, kLr, kSp, -16);
            m_cb.movReg(kFp, kSp, true);
            m_cb.subSp(64U + freeResSize);
            m_cb.str64(kX1, kSp, 32U);
            m_cb.str64(kX2, kSp, 40U);
            m_cb.str64(kX3, kSp, 48U);
            m_cb.addImm12(kX1, kSp, 32U, true);
            emitSaveClearHook();
            if (freeResSize > 0U) {
                m_cb.addImm12(kX8, kSp, 64U, true); // sret = sp + 64
            }
            m_cb.blLabel(m_fnLabels[wb.freeFnIdx]);
            emitRestoreHook();
            m_cb.movReg(kSp, kFp, true);
            m_cb.ldpPost(kFp, kLr, kSp, 16);
            m_cb.ret(kLr);
        }
    }

    bool emitCleanupsDownTo(size_t floor, bool isErrPath)
    {
        for (size_t i = m_cleanups.size(); i > floor; --i) {
            const CleanupItem item = m_cleanups[i - 1U];
            if (item.kind == CleanupKind::AllocRestore) {
                m_cb.computeFpAddr(kX16, item.savedSlot);
                m_cb.adrpAddRw(kX9, kBssAllocCtxOff);
                m_cb.ldr64(kX10, kX16, 0U);
                m_cb.str64(kX10, kX9, 0U);
                m_cb.ldr64(kX10, kX16, 8U);
                m_cb.str64(kX10, kX9, 8U);
                m_cb.ldr64(kX10, kX16, 16U);
                m_cb.str64(kX10, kX9, 16U);
                m_cb.ldr64(kX10, kX16, 24U);
                m_cb.str64(kX10, kX9, 24U);
            } else if (item.kind == CleanupKind::Defer || (item.kind == CleanupKind::ErrDefer && isErrPath)) {
                if (!emitExpr(item.exprNode, false)) {
                    return false;
                }
            }
        }
        return true;
    }

    void emitWidenError(uint32_t srcSlot, TypeId srcErrTy, uint8_t dstAddrReg, TypeId dstErrTy)
    {
        const TypeId su = unwrapDistinct(srcErrTy);
        const TypeId du = unwrapDistinct(dstErrTy);
        if (su == du) {
            m_cb.computeFpAddr(kX9, srcSlot);
            emitMemcpyConst(dstAddrReg, kX9, typeSize(du));
            return;
        }
        if (m_sema.types.kindOf(du) == TypeKind::ErrorUnion) {
            const auto& deu = m_sema.types.errorUnionInfo(du);
            const uint32_t dPoff = errorUnionPayloadOffset(du);
            const uint32_t dSz = typeSize(du);
            m_cb.pushGp(dstAddrReg);
            emitMemzeroConst(dstAddrReg, dSz);
            m_cb.popGp(dstAddrReg);
            if (m_sema.types.kindOf(su) == TypeKind::ErrorUnion) {
                const auto& seu = m_sema.types.errorUnionInfo(su);
                const uint32_t sPoff = errorUnionPayloadOffset(su);
                const uint32_t doneLbl = m_cb.newLabel();
                for (size_t si = 0; si < seu.variants.size(); ++si) {
                    const uint32_t nextLbl = m_cb.newLabel();
                    m_cb.computeFpAddr(kX9, srcSlot);
                    m_cb.ldr32(kX10, kX9, 0U);
                    m_cb.movImm64(kX11, si);
                    m_cb.cmpReg(kX10, kX11, false);
                    m_cb.bCondLabel(kCondNe, nextLbl);
                    for (size_t di = 0; di < deu.variants.size(); ++di) {
                        if (unwrapDistinct(deu.variants[di]) == unwrapDistinct(seu.variants[si])) {
                            m_cb.movImm64(kX10, di);
                            m_cb.str32(kX10, dstAddrReg, 0U);
                            m_cb.movReg(kX15, dstAddrReg, true);
                            emitAddConst(kX15, dPoff);
                            m_cb.computeFpAddr(kX9, srcSlot);
                            emitAddConst(kX9, sPoff);
                            emitMemcpyConst(kX15, kX9, typeSize(seu.variants[si]));
                            break;
                        }
                    }
                    m_cb.bLabel(doneLbl);
                    m_cb.bindLabel(nextLbl);
                }
                m_cb.bindLabel(doneLbl);
                return;
            }
            for (size_t di = 0; di < deu.variants.size(); ++di) {
                if (unwrapDistinct(deu.variants[di]) == su) {
                    m_cb.movImm64(kX10, di);
                    m_cb.str32(kX10, dstAddrReg, 0U);
                    m_cb.movReg(kX15, dstAddrReg, true);
                    emitAddConst(kX15, dPoff);
                    m_cb.computeFpAddr(kX9, srcSlot);
                    emitMemcpyConst(kX15, kX9, typeSize(su));
                    return;
                }
            }
        }
        m_cb.computeFpAddr(kX9, srcSlot);
        emitMemcpyConst(dstAddrReg, kX9, typeSize(su));
    }

    bool emitFunction(size_t fi, std::vector<ObjSymbol>* outMachSyms, std::vector<ObjectSymbol>* outObjSyms)
    {
        const auto& fn = m_sema.fns[fi];
        m_localOffsets.clear();
        m_localIsPtr.clear();
        m_loops.clear();
        m_cleanups.clear();
        m_scopeFloors.clear();
        m_frameBytes = 0U;
        m_curRetTy = unwrapDistinct(fn.returnType);
        m_curErrTy = fn.errorType;
        m_hasSret = isAggregate(m_curRetTy) || (m_curErrTy != kErrorType);
        m_sretSlot = 0U;
        m_isEntryMain = (fi == m_sema.entryMainFnIdx);
        m_inKernel = fn.isKernel;
        m_epilogueLabel = m_cb.newLabel();

        if (fn.params.size() > 8U) {
            fail(m_ast.spans[fn.declNode], "AArch64 backend supports up to 8 function parameters");
            return false;
        }

        if (m_hasSret) {
            m_sretSlot = allocStackSlot(8U, 16U);
        }

        // Allocate stack slots for all parameters.
        for (const auto& p : fn.params) {
            const bool byPtr = (p.mode == ParamMode::Inout) || isAggregate(p.type);
            m_localIsPtr[p.localId] = byPtr;
            if (byPtr) {
                m_localOffsets[p.localId] = allocStackSlot(8U, 16U);
            } else {
                m_localOffsets[p.localId] =
                    allocStackSlot(typeSize(p.type), std::max<uint32_t>(typeAlign(p.type), 16U));
            }
        }

        // Bind function label and record symbol.
        m_cb.bindLabel(m_fnLabels[fi]);
        const uint32_t fnStart = m_cb.labels[m_fnLabels[fi]];
        const std::string fnName(m_strings.view(fn.name));
        if (outMachSyms != nullptr && (fn.isPub || fi == m_sema.entryMainFnIdx)) {
            outMachSyms->push_back(ObjSymbol{fnName, fnStart, true});
        }

        // Prologue: save FP/LR, set FP = SP, reserve patchable stack frame.
        m_cb.pushedBytes = 0U;
        m_cb.stpPre(kFp, kLr, kSp, -16);
        m_cb.movReg(kFp, kSp, true);
        const uint32_t framePatchOff = m_cb.emitPatchableFrameAlloc();

        if (m_hasSret) {
            m_cb.computeFpAddr(kX16, m_sretSlot);
            m_cb.str64(kX8, kX16, 0U);
        }

        // Spill incoming register arguments into their stack slots.
        uint8_t nextGp = 0U;
        uint8_t nextFp = 0U;
        for (const auto& p : fn.params) {
            const uint32_t slot = m_localOffsets[p.localId];
            m_cb.computeFpAddr(kX16, slot);
            const bool byPtr = m_localIsPtr[p.localId];
            if (byPtr) {
                m_cb.str64(nextGp++, kX16, 0U);
            } else if (isSimd128(p.type)) {
                m_cb.strQ(nextFp++, kX16, 0U);
            } else if (isSimd96(p.type)) {
                const uint8_t vreg = nextFp++;
                m_cb.neonUmovLane32(kX9, vreg, 0U);
                m_cb.str32(kX9, kX16, 0U);
                m_cb.neonUmovLane32(kX9, vreg, 1U);
                m_cb.str32(kX9, kX16, 4U);
                m_cb.neonUmovLane32(kX9, vreg, 2U);
                m_cb.str32(kX9, kX16, 8U);
            } else if (isSimd64(p.type)) {
                m_cb.strD(nextFp++, kX16, 0U);
            } else if (isFloat(p.type)) {
                if (m_sema.types.kindOf(unwrapDistinct(p.type)) == TypeKind::F32) {
                    m_cb.strS(nextFp++, kX16, 0U);
                } else {
                    m_cb.strD(nextFp++, kX16, 0U);
                }
            } else {
                const uint32_t sz = typeSize(p.type);
                const uint8_t reg = nextGp++;
                if (sz == 1U) {
                    m_cb.str8(reg, kX16, 0U);
                } else if (sz == 2U) {
                    m_cb.str16(reg, kX16, 0U);
                } else if (sz == 4U) {
                    m_cb.str32(reg, kX16, 0U);
                } else {
                    m_cb.str64(reg, kX16, 0U);
                }
            }
        }

        const NodeId body = m_ast.d[fn.declNode];
        if (!emitExpr(body, !isUnitOrNever(m_curRetTy))) {
            return false;
        }
        if (m_sema.nodeTypes[body] != kNeverType) {
            if (!emitReturnValueStore()) {
                return false;
            }
            if (!m_cleanups.empty()) {
                const bool saveScalar = !m_hasSret && !isUnitOrNever(m_curRetTy);
                uint32_t rvSlot = 0U;
                if (saveScalar) {
                    rvSlot = allocStackSlot(typeSize(m_curRetTy), std::max<uint32_t>(typeAlign(m_curRetTy), 16U));
                    m_cb.computeFpAddr(kX16, rvSlot);
                    storeTypedToAddr(kX16, m_curRetTy);
                }
                if (!emitCleanupsDownTo(0U, false)) {
                    return false;
                }
                if (saveScalar) {
                    m_cb.computeFpAddr(kX16, rvSlot);
                    loadTypedFromAddr(kX16, m_curRetTy);
                } else if (m_hasSret) {
                    m_cb.computeFpAddr(kX16, m_sretSlot);
                    m_cb.ldr64(kX0, kX16, 0U);
                }
            }
        }

        // Epilogue.
        m_cb.bindLabel(m_epilogueLabel);
        m_cb.movReg(kSp, kFp, true);
        m_cb.ldpPost(kFp, kLr, kSp, 16);
        m_cb.ret(kLr);
        m_inKernel = false;

        m_frameBytes = alignUpU32(m_frameBytes, 16U);
        m_cb.patchFrameAlloc(framePatchOff, m_frameBytes);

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
        return !m_failed;
    }

    bool emitReturnValueStore()
    {
        if (m_curErrTy != kErrorType) {
            // Fallible return: write is_err = 0 and ok payload into sret.
            const uint32_t okSlot = isUnitOrNever(m_curRetTy)
                ? 0U
                : allocStackSlot(typeSize(m_curRetTy), std::max<uint32_t>(typeAlign(m_curRetTy), 16U));
            if (!isUnitOrNever(m_curRetTy)) {
                m_cb.computeFpAddr(kX16, okSlot);
                storeTypedToAddr(kX16, m_curRetTy);
            }
            m_cb.computeFpAddr(kX16, m_sretSlot);
            m_cb.ldr64(kX16, kX16, 0U);
            m_cb.movz(kX9, 0U, 0U, true);
            m_cb.str8(kX9, kX16, 0U);
            if (!isUnitOrNever(m_curRetTy)) {
                const uint32_t poff = resultPayloadOffset(m_curRetTy, m_curErrTy);
                m_cb.movReg(kX15, kX16, true);
                emitAddConst(kX15, poff);
                m_cb.computeFpAddr(kX9, okSlot);
                emitMemcpyConst(kX15, kX9, typeSize(m_curRetTy));
            }
            m_cb.movReg(kX0, kX16, true);
        } else if (m_hasSret) {
            m_cb.computeFpAddr(kX16, m_sretSlot);
            m_cb.ldr64(kX16, kX16, 0U);
            emitMemcpyConst(kX16, kX0, typeSize(m_curRetTy));
            m_cb.movReg(kX0, kX16, true);
        } else if (m_isEntryMain && isUnitOrNever(m_curRetTy)) {
            m_cb.movz(kX0, 0U, 0U, true);
        }
        return true;
    }

    bool emitLambdaFunction(uint32_t lamId)
    {
        if (lamId >= m_sema.lambdas.size()) {
            fail(Span{}, "invalid lambda id in AArch64 lowering");
            return false;
        }
        const auto& lam = m_sema.lambdas[lamId];
        m_localOffsets.clear();
        m_localIsPtr.clear();
        m_loops.clear();
        m_cleanups.clear();
        m_scopeFloors.clear();
        m_frameBytes = 0U;
        m_curRetTy = unwrapDistinct(lam.returnType);
        m_curErrTy = lam.errorType;
        m_hasSret = isAggregate(m_curRetTy) || (m_curErrTy != kErrorType);
        m_sretSlot = 0U;
        m_isEntryMain = false;
        m_epilogueLabel = m_cb.newLabel();

        if (lam.params.size() > 8U) {
            fail(m_ast.spans[lam.exprNode], "AArch64 lambda supports up to 8 parameters");
            return false;
        }
        if (m_hasSret) {
            m_sretSlot = allocStackSlot(8U, 16U);
        }
        const uint32_t envPtrSlot = allocStackSlot(8U, 16U);
        for (const auto& p : lam.params) {
            const bool byPtr = (p.mode == ParamMode::Inout) || isAggregate(p.type);
            m_localIsPtr[p.localId] = byPtr;
            if (byPtr) {
                m_localOffsets[p.localId] = allocStackSlot(8U, 16U);
            } else {
                m_localOffsets[p.localId] =
                    allocStackSlot(typeSize(p.type), std::max<uint32_t>(typeAlign(p.type), 16U));
            }
        }
        for (const auto& cap : lam.captures) {
            m_localIsPtr[cap.localId] = true;
            m_localOffsets[cap.localId] = allocStackSlot(8U, 16U);
        }

        m_cb.bindLabel(m_lamLabels[lamId]);
        m_cb.pushedBytes = 0U;
        m_cb.stpPre(kFp, kLr, kSp, -16);
        m_cb.movReg(kFp, kSp, true);
        const uint32_t framePatchOff = m_cb.emitPatchableFrameAlloc();

        // Save env_ptr passed in X15 and optional sret in X8.
        m_cb.computeFpAddr(kX16, envPtrSlot);
        m_cb.str64(kX15, kX16, 0U);
        if (m_hasSret) {
            m_cb.computeFpAddr(kX16, m_sretSlot);
            m_cb.str64(kX8, kX16, 0U);
        }

        // Spill register arguments.
        uint8_t nextGp = 0U;
        uint8_t nextFp = 0U;
        for (const auto& p : lam.params) {
            const uint32_t slot = m_localOffsets[p.localId];
            m_cb.computeFpAddr(kX16, slot);
            const bool byPtr = m_localIsPtr[p.localId];
            if (byPtr) {
                m_cb.str64(nextGp++, kX16, 0U);
            } else if (isSimd128(p.type)) {
                m_cb.strQ(nextFp++, kX16, 0U);
            } else if (isSimd96(p.type)) {
                const uint8_t vreg = nextFp++;
                m_cb.neonUmovLane32(kX9, vreg, 0U);
                m_cb.str32(kX9, kX16, 0U);
                m_cb.neonUmovLane32(kX9, vreg, 1U);
                m_cb.str32(kX9, kX16, 4U);
                m_cb.neonUmovLane32(kX9, vreg, 2U);
                m_cb.str32(kX9, kX16, 8U);
            } else if (isSimd64(p.type)) {
                m_cb.strD(nextFp++, kX16, 0U);
            } else if (isFloat(p.type)) {
                if (m_sema.types.kindOf(unwrapDistinct(p.type)) == TypeKind::F32) {
                    m_cb.strS(nextFp++, kX16, 0U);
                } else {
                    m_cb.strD(nextFp++, kX16, 0U);
                }
            } else {
                const uint32_t sz = typeSize(p.type);
                const uint8_t reg = nextGp++;
                if (sz == 1U) {
                    m_cb.str8(reg, kX16, 0U);
                } else if (sz == 2U) {
                    m_cb.str16(reg, kX16, 0U);
                } else if (sz == 4U) {
                    m_cb.str32(reg, kX16, 0U);
                } else {
                    m_cb.str64(reg, kX16, 0U);
                }
            }
        }

        // Unpack captured local pointers from env_ptr.
        const TypeId fnTyU = unwrapDistinct(lam.fnType);
        const bool isOwn = (m_sema.types.kindOf(fnTyU) == TypeKind::FnType)
            && isOwningClosureKind(m_sema.types.fnTypeInfo(fnTyU).kind);
        if (!lam.captures.empty()) {
            m_cb.computeFpAddr(kX16, envPtrSlot);
            m_cb.ldr64(kX15, kX16, 0U);
            for (size_t ci = 0; ci < lam.captures.size(); ++ci) {
                const uint32_t clid = lam.captures[ci].localId;
                m_cb.computeFpAddr(kX16, m_localOffsets[clid]);
                if (isOwn) {
                    const uint32_t off = ownLambdaCaptureOffset(lam, ci);
                    m_cb.movReg(kX9, kX15, true);
                    emitAddConst(kX9, off);
                    m_cb.str64(kX9, kX16, 0U);
                } else {
                    m_cb.ldr64(kX9, kX15, static_cast<uint32_t>(ci * 8U));
                    m_cb.str64(kX9, kX16, 0U);
                }
            }
        }

        const NodeId body = m_ast.d[lam.exprNode];
        if (!emitExpr(body, !isUnitOrNever(m_curRetTy))) {
            return false;
        }
        if (m_sema.nodeTypes[body] != kNeverType) {
            if (!emitReturnValueStore()) {
                return false;
            }
            if (!m_cleanups.empty()) {
                const bool saveScalar = !m_hasSret && !isUnitOrNever(m_curRetTy);
                uint32_t rvSlot = 0U;
                if (saveScalar) {
                    rvSlot = allocStackSlot(typeSize(m_curRetTy), std::max<uint32_t>(typeAlign(m_curRetTy), 16U));
                    m_cb.computeFpAddr(kX16, rvSlot);
                    storeTypedToAddr(kX16, m_curRetTy);
                }
                if (!emitCleanupsDownTo(0U, false)) {
                    return false;
                }
                if (saveScalar) {
                    m_cb.computeFpAddr(kX16, rvSlot);
                    loadTypedFromAddr(kX16, m_curRetTy);
                } else if (m_hasSret) {
                    m_cb.computeFpAddr(kX16, m_sretSlot);
                    m_cb.ldr64(kX0, kX16, 0U);
                }
            }
        }

        m_cb.bindLabel(m_epilogueLabel);
        m_cb.movReg(kSp, kFp, true);
        m_cb.ldpPost(kFp, kLr, kSp, 16);
        m_cb.ret(kLr);

        m_frameBytes = alignUpU32(m_frameBytes, 16U);
        m_cb.patchFrameAlloc(framePatchOff, m_frameBytes);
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
            m_cb.computeFpAddr(dstReg, m_localOffsets[lid]);
            if (m_localIsPtr[lid]) {
                m_cb.ldr64(dstReg, dstReg, 0U);
            }
            return true;
        }
        if (k == NodeKind::TupleIndexExpr) {
            const NodeId base = m_ast.a[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (m_sema.types.kindOf(baseTy) != TypeKind::Tuple) {
                fail(m_ast.spans[id], "unsupported tuple index address in AArch64 lowering");
                return false;
            }
            if (!emitPlaceAddr(base, dstReg)) {
                return false;
            }
            const uint32_t idx = static_cast<uint32_t>(parseU64Literal(m_strings.view(m_ast.names[id])));
            const uint32_t off = tupleElemOffset(baseTy, idx);
            emitAddConst(dstReg, off);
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
                        emitAddConst(dstReg, tableRowColOffset(baseTy, i));
                        return true;
                    }
                }
                fail(m_ast.spans[id], "table row field not found in AArch64 lowering");
                return false;
            }
            if (bk != TypeKind::Struct) {
                fail(m_ast.spans[id], "unsupported field address in AArch64 lowering");
                return false;
            }
            if (!emitPlaceAddr(base, dstReg)) {
                return false;
            }
            const auto& si = m_sema.types.structInfo(baseTy);
            const auto sl = m_sema.types.structLayoutOf(baseTy);
            for (size_t i = 0; i < si.fields.size() && i < sl.fields.size(); ++i) {
                if (si.fields[i].name == m_ast.names[id]) {
                    emitAddConst(dstReg, static_cast<uint32_t>(sl.fields[i].byteOffset));
                    return true;
                }
            }
            fail(m_ast.spans[id], "struct field not found in AArch64 lowering");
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
                    fail(m_ast.spans[id], "table column not found in AArch64 lowering");
                    return false;
                }
                if (!emitPlaceAddr(tblNode, kX9)) {
                    return false;
                }
                m_cb.pushGp(kX9);
                if (!emitExpr(idxNode, true)) {
                    return false;
                }
                m_cb.popGp(kX9);
                // Bounds check idx < tbl.len and alive check tbl._alive[idx] != 0.
                m_cb.ldr64(kX10, kX9, 0U);
                m_cb.cmpReg(kX0, kX10, true);
                const uint32_t bOkLbl = m_cb.newLabel();
                m_cb.bCondLabel(kCondCc, bOkLbl);
                m_cb.brk0();
                m_cb.bindLabel(bOkLbl);
                m_cb.ldr64(kX10, kX9, 40U); // _alive
                m_cb.addReg(kX10, kX10, kX0, true);
                m_cb.ldr8(kX11, kX10, 0U);
                const uint32_t aOkLbl = m_cb.newLabel();
                m_cb.cbnzLabel(kX11, aOkLbl, false);
                m_cb.brk0();
                m_cb.bindLabel(aOkLbl);
                m_cb.ldr64(kX10, kX9, static_cast<uint32_t>(72U + colIdx * 8U));
                const uint32_t elemSz = typeSize(ti.cols[colIdx].type);
                if (elemSz != 1U) {
                    m_cb.movImm64(kX11, elemSz);
                    m_cb.mulReg(kX0, kX0, kX11, true);
                }
                m_cb.addReg(dstReg, kX10, kX0, true);
                return true;
            }
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            const TypeKind bk = m_sema.types.kindOf(baseTy);
            if (m_sema.types.isMatrix(baseTy)) {
                const uint32_t dim = m_sema.types.matrixDim(baseTy);
                const uint32_t colStride = (dim == 2U) ? 8U : 16U;
                if (!emitPlaceAddr(base, kX9)) {
                    return false;
                }
                m_cb.pushGp(kX9);
                if (!emitExpr(idxNode, true)) {
                    return false;
                }
                m_cb.popGp(kX9);
                m_cb.movImm64(kX10, dim);
                m_cb.cmpReg(kX0, kX10, true);
                const uint32_t okLbl = m_cb.newLabel();
                if (m_inKernel) {
                    const uint32_t doneLbl = m_cb.newLabel();
                    m_cb.bCondLabel(kCondCc, okLbl);
                    const uint32_t oobSlot = allocStackSlot(16U, 16U);
                    m_cb.computeFpAddr(kX16, oobSlot);
                    emitMemzeroConst(kX16, 16U);
                    m_cb.movReg(dstReg, kX16, true);
                    m_cb.bLabel(doneLbl);
                    m_cb.bindLabel(okLbl);
                    m_cb.movImm64(kX10, colStride);
                    m_cb.mulReg(kX0, kX0, kX10, true);
                    m_cb.addReg(dstReg, kX9, kX0, true);
                    m_cb.bindLabel(doneLbl);
                    return true;
                }
                m_cb.bCondLabel(kCondCc, okLbl);
                m_cb.brk0();
                m_cb.bindLabel(okLbl);
                m_cb.movImm64(kX10, colStride);
                m_cb.mulReg(kX0, kX0, kX10, true);
                m_cb.addReg(dstReg, kX9, kX0, true);
                return true;
            }
            if (bk == TypeKind::ViewSlice || bk == TypeKind::Str) {
                if (!emitExpr(base, true)) {
                    return false;
                }
                m_cb.pushGp(kX0);
                if (!emitExpr(idxNode, true)) {
                    return false;
                }
                m_cb.popGp(kX9);
                m_cb.ldr64(kX10, kX9, 8U);
                m_cb.cmpReg(kX0, kX10, true);
                const uint32_t okLbl = m_cb.newLabel();
                const uint32_t elemSz = (bk == TypeKind::Str) ? 1U : typeSize(m_sema.types.viewSliceInfo(baseTy).elem);
                if (m_inKernel && bk == TypeKind::ViewSlice) {
                    const uint32_t doneLbl = m_cb.newLabel();
                    m_cb.bCondLabel(kCondCc, okLbl);
                    const uint32_t oobSz = std::max<uint32_t>(elemSz, 8U);
                    const uint32_t oobSlot = allocStackSlot(oobSz, 16U);
                    m_cb.computeFpAddr(kX16, oobSlot);
                    emitMemzeroConst(kX16, oobSz);
                    m_cb.movReg(dstReg, kX16, true);
                    m_cb.bLabel(doneLbl);
                    m_cb.bindLabel(okLbl);
                    m_cb.ldr64(kX9, kX9, 0U);
                    if (elemSz != 1U) {
                        m_cb.movImm64(kX10, elemSz);
                        m_cb.mulReg(kX0, kX0, kX10, true);
                    }
                    m_cb.addReg(dstReg, kX9, kX0, true);
                    m_cb.bindLabel(doneLbl);
                    return true;
                }
                m_cb.bCondLabel(kCondCc, okLbl);
                m_cb.brk0();
                m_cb.bindLabel(okLbl);
                m_cb.ldr64(kX9, kX9, 0U);
                if (elemSz != 1U) {
                    m_cb.movImm64(kX10, elemSz);
                    m_cb.mulReg(kX0, kX0, kX10, true);
                }
                m_cb.addReg(dstReg, kX9, kX0, true);
                return true;
            }
            if (bk != TypeKind::Array) {
                fail(m_ast.spans[id], "unsupported index address in AArch64 lowering");
                return false;
            }
            if (!emitPlaceAddr(base, kX9)) {
                return false;
            }
            m_cb.pushGp(kX9);
            if (!emitExpr(idxNode, true)) {
                return false;
            }
            m_cb.popGp(kX9);
            const auto& ai = m_sema.types.arrayInfo(baseTy);
            const uint32_t elemSz = typeSize(ai.elem);
            m_cb.movImm64(kX10, ai.length);
            m_cb.cmpReg(kX0, kX10, true);
            const uint32_t okLbl = m_cb.newLabel();
            if (m_inKernel) {
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.bCondLabel(kCondCc, okLbl);
                const uint32_t oobSz = std::max<uint32_t>(elemSz, 8U);
                const uint32_t oobSlot = allocStackSlot(oobSz, 16U);
                m_cb.computeFpAddr(kX16, oobSlot);
                emitMemzeroConst(kX16, oobSz);
                m_cb.movReg(dstReg, kX16, true);
                m_cb.bLabel(doneLbl);
                m_cb.bindLabel(okLbl);
                m_cb.movImm64(kX10, elemSz);
                m_cb.mulReg(kX0, kX0, kX10, true);
                m_cb.addReg(dstReg, kX9, kX0, true);
                m_cb.bindLabel(doneLbl);
                return true;
            }
            m_cb.bCondLabel(kCondCc, okLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
            m_cb.movImm64(kX10, elemSz);
            m_cb.mulReg(kX0, kX0, kX10, true);
            m_cb.addReg(dstReg, kX9, kX0, true);
            return true;
        }
        const TypeId exprTy = unwrapDistinct(m_sema.nodeTypes[id]);
        if (isAggregate(exprTy)) {
            if (!emitExpr(id, true)) {
                return false;
            }
            if (dstReg != kX0) {
                m_cb.movReg(dstReg, kX0, true);
            }
            return true;
        }
        fail(m_ast.spans[id], "unsupported lvalue in AArch64 lowering");
        return false;
    }

    bool emitPatternMatchAtAddr(NodeId pat, uint32_t scrutSlot, uint32_t baseByteOff, TypeId st, uint32_t failLbl,
                                bool isPtrSlot = false)
    {
        if (pat == kInvalidNode) {
            return true;
        }
        auto loadScrutAddr = [&](uint8_t dstReg) {
            m_cb.computeFpAddr(dstReg, scrutSlot);
            if (isPtrSlot) {
                m_cb.ldr64(dstReg, dstReg, 0U);
            }
            emitAddConst(dstReg, baseByteOff);
        };
        const TypeId sty = unwrapDistinct(st);
        const NodeKind pk = m_ast.kinds[pat];
        if (pk == NodeKind::PatternWild) {
            return true;
        }
        if (pk == NodeKind::PatternLit) {
            const auto tk = static_cast<TokenKind>(m_ast.c[pat]);
            const bool neg = (m_ast.flags[pat] & kFlagNeg) != 0U;
            loadScrutAddr(kX16);
            loadTypedFromAddr(kX16, sty);
            if (tk == TokenKind::KwTrue || tk == TokenKind::KwFalse) {
                m_cb.movz(kX9, tk == TokenKind::KwTrue ? 1U : 0U, 0U, true);
                m_cb.cmpReg(kX0, kX9, false);
                m_cb.bCondLabel(kCondNe, failLbl);
                return true;
            }
            if (tk == TokenKind::IntLit) {
                uint64_t val = parseU64Literal(m_strings.view(m_ast.names[pat]));
                if (neg) {
                    val = 0ULL - val;
                }
                m_cb.movImm64(kX9, val);
                m_cb.cmpReg(kX0, kX9, isInt64(sty));
                m_cb.bCondLabel(kCondNe, failLbl);
                return true;
            }
            fail(m_ast.spans[pat], "unsupported literal pattern in AArch64 lowering");
            return false;
        }
        if (pk == NodeKind::PatternOr) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const uint32_t matchedLbl = m_cb.newLabel();
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId alt = m_ast.listPool[s + i];
                const uint32_t nextAlt = (i + 1U < c) ? m_cb.newLabel() : failLbl;
                if (!emitPatternMatchAtAddr(alt, scrutSlot, baseByteOff, sty, nextAlt, isPtrSlot)) {
                    return false;
                }
                m_cb.bLabel(matchedLbl);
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
                const uint32_t eoff = tupleElemOffset(sty, i);
                if (!emitPatternMatchAtAddr(m_ast.listPool[s + i], scrutSlot, baseByteOff + eoff, elems[i], failLbl,
                                            isPtrSlot)) {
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
                    const uint32_t foff = static_cast<uint32_t>(sl.fields[fidx].byteOffset);
                    if (!emitPatternMatchAtAddr(m_ast.a[fp], scrutSlot, baseByteOff + foff, fields[fidx].type, failLbl,
                                                isPtrSlot)) {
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
                loadScrutAddr(kX9);
                m_cb.computeFpAddr(kX16, m_localOffsets[lid]);
                emitMemcpyConst(kX16, kX9, typeSize(sty));
                return true;
            }
            if (tk == TargetKind::OptionNone) {
                loadScrutAddr(kX16);
                m_cb.ldr8(kX9, kX16, 0U);
                m_cb.cbnzLabel(kX9, failLbl, false);
                return true;
            }
            if (tk == TargetKind::OptionSome) {
                loadScrutAddr(kX16);
                m_cb.ldr8(kX9, kX16, 0U);
                m_cb.cbzLabel(kX9, failLbl, false);
                if (m_ast.b[pat] == 1U) {
                    const TypeId inner = m_sema.types.optionInfo(sty).inner;
                    return emitPatternMatchAtAddr(m_ast.listPool[m_ast.a[pat]], scrutSlot,
                                                  baseByteOff + optionPayloadOffset(sty), inner, failLbl, isPtrSlot);
                }
                return true;
            }
            if (tk == TargetKind::EnumVariant) {
                const uint32_t vIdx = m_sema.nodeTargets[pat];
                loadScrutAddr(kX16);
                m_cb.ldr32(kX9, kX16, 0U);
                m_cb.movImm64(kX10, vIdx);
                m_cb.cmpReg(kX9, kX10, false);
                m_cb.bCondLabel(kCondNe, failLbl);
                if (m_sema.types.kindOf(sty) == TypeKind::Enum) {
                    const auto& payloads = m_sema.types.enumInfo(sty).variants[vIdx].payloads;
                    const uint32_t n = std::min(m_ast.b[pat], static_cast<uint32_t>(payloads.size()));
                    for (uint32_t j = 0; j < n; ++j) {
                        const uint32_t poff = enumVariantPayloadOffset(sty, vIdx, j);
                        if (!emitPatternMatchAtAddr(m_ast.listPool[m_ast.a[pat] + j], scrutSlot, baseByteOff + poff,
                                                    payloads[j], failLbl, isPtrSlot)) {
                            return false;
                        }
                    }
                }
                return true;
            }
            if (tk == TargetKind::ErrorUnionVariant) {
                const uint32_t vIdx = m_sema.nodeTargets[pat];
                loadScrutAddr(kX16);
                m_cb.ldr32(kX9, kX16, 0U);
                m_cb.movImm64(kX10, vIdx);
                m_cb.cmpReg(kX9, kX10, false);
                m_cb.bCondLabel(kCondNe, failLbl);
                if (m_ast.b[pat] == 1U) {
                    const TypeId varTy = m_sema.types.errorUnionInfo(sty).variants[vIdx];
                    const uint32_t poff = errorUnionPayloadOffset(sty);
                    return emitPatternMatchAtAddr(m_ast.listPool[m_ast.a[pat]], scrutSlot, baseByteOff + poff, varTy,
                                                  failLbl, isPtrSlot);
                }
                return true;
            }
        }
        fail(m_ast.spans[pat], "unsupported pattern in AArch64 lowering");
        return false;
    }

    bool emitSaveValueAcrossCleanups(TypeId ty, uint32_t& outSlot)
    {
        if (isUnitOrNever(ty)) {
            outSlot = 0U;
            return true;
        }
        outSlot = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
        m_cb.computeFpAddr(kX16, outSlot);
        if (isAggregate(ty)) {
            emitMemcpyConst(kX16, kX0, typeSize(ty));
        } else {
            storeTypedToAddr(kX16, ty);
        }
        return true;
    }

    void emitRestoreValueAfterCleanups(TypeId ty, uint32_t slot)
    {
        if (isUnitOrNever(ty)) {
            return;
        }
        m_cb.computeFpAddr(kX16, slot);
        if (isAggregate(ty)) {
            m_cb.movReg(kX0, kX16, true);
        } else {
            loadTypedFromAddr(kX16, ty);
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
                if (bindIdx >= m_withAllocTrampAlloc.size()) {
                    fail(m_ast.spans[bind], "invalid with Alloc bind index in AArch64 lowering");
                    return false;
                }
                m_needRtAlloc = true;
                m_usedWithAllocBinds.insert(bindIdx);
                // Evaluate allocator object place address into X9.
                const TypeId allocTy = unwrapDistinct(m_sema.nodeTypes[valNode]);
                if (m_ast.kinds[valNode] == NodeKind::IdentExpr || m_ast.kinds[valNode] == NodeKind::FieldExpr
                    || m_ast.kinds[valNode] == NodeKind::IndexExpr) {
                    if (!emitPlaceAddr(valNode, kX9)) {
                        return false;
                    }
                } else {
                    const uint32_t tmpSlot =
                        allocStackSlot(typeSize(allocTy), std::max<uint32_t>(typeAlign(allocTy), 16U));
                    if (!emitExprIntoSlot(valNode, tmpSlot, allocTy)) {
                        return false;
                    }
                    m_cb.computeFpAddr(kX9, tmpSlot);
                }
                // Save current 32-byte allocator hook in a stack slot.
                const uint32_t savedSlot = allocStackSlot(32U, 16U);
                m_cb.pushGp(kX9);
                m_cb.computeFpAddr(kX16, savedSlot);
                m_cb.adrpAddRw(kX15, kBssAllocCtxOff);
                emitMemcpyConst(kX16, kX15, 32U);
                m_cb.popGp(kX9);

                // Install new allocator hook {ctx, alloc_tramp, realloc_tramp, free_tramp}.
                m_cb.adrpAddRw(kX15, kBssAllocCtxOff);
                m_cb.str64(kX9, kX15, 0U);
                m_cb.adrLabel(kX10, m_withAllocTrampAlloc[bindIdx]);
                m_cb.str64(kX10, kX15, 8U);
                m_cb.adrLabel(kX10, m_withAllocTrampRealloc[bindIdx]);
                m_cb.str64(kX10, kX15, 16U);
                m_cb.adrLabel(kX10, m_withAllocTrampFree[bindIdx]);
                m_cb.str64(kX10, kX15, 24U);

                m_cleanups.push_back(CleanupItem{CleanupKind::AllocRestore, kInvalidNode, savedSlot});
                continue;
            }
            // Non-Alloc capability binding: evaluate value expression.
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
            uint32_t savedValSlot = 0U;
            if (hasVal) {
                emitSaveValueAcrossCleanups(stmtTy, savedValSlot);
            }
            if (!emitCleanupsDownTo(floor, false)) {
                m_cleanups.resize(floor);
                return false;
            }
            if (hasVal) {
                emitRestoreValueAfterCleanups(stmtTy, savedValSlot);
            }
        }
        m_cleanups.resize(floor);
        return true;
    }

    bool emitStmt(NodeId st, bool wantValue)
    {
        if (st == kInvalidNode) {
            return true;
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
                return emitExprIntoSlot(init, m_localOffsets[lid], m_sema.locals[lid].type);
            }
            const TypeId initTy = unwrapDistinct(m_sema.nodeTypes[init]);
            const uint32_t tmpSlot = allocStackSlot(typeSize(initTy), std::max<uint32_t>(typeAlign(initTy), 16U));
            if (!emitExprIntoSlot(init, tmpSlot, initTy)) {
                return false;
            }
            const uint32_t failLbl = m_cb.newLabel();
            const uint32_t okLbl = m_cb.newLabel();
            if (!emitPatternMatchAtAddr(pat, tmpSlot, 0U, initTy, failLbl)) {
                return false;
            }
            m_cb.bLabel(okLbl);
            m_cb.bindLabel(failLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
            return true;
        }
        case NodeKind::VarStmt: {
            const uint32_t lid = m_sema.nodeTargets[st];
            const NodeId init = m_ast.b[st];
            ensureLocalSlot(lid);
            return emitExprIntoSlot(init, m_localOffsets[lid], m_sema.locals[lid].type);
        }
        case NodeKind::AssignStmt: {
            const NodeId lhs = m_ast.a[st];
            const NodeId rhs = m_ast.b[st];
            const TypeId lhsTy = m_sema.nodeTypes[lhs];
            if (!emitPlaceAddr(lhs, kX9)) {
                return false;
            }
            m_cb.pushGp(kX9);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.popGp(kX16);
            if (isAggregate(lhsTy)) {
                emitMemcpyConst(kX16, kX0, typeSize(lhsTy));
            } else {
                storeTypedToAddr(kX16, lhsTy);
            }
            return true;
        }
        case NodeKind::DeferStmt:
            m_cleanups.push_back(CleanupItem{CleanupKind::Defer, m_ast.a[st], 0U});
            return true;
        case NodeKind::ErrDeferStmt:
            m_cleanups.push_back(CleanupItem{CleanupKind::ErrDefer, m_ast.a[st], 0U});
            return true;
        case NodeKind::WithStmt:
            return emitWithStmt(st, wantValue);
        case NodeKind::ReturnStmt: {
            const NodeId val = m_ast.a[st];
            if (val != kInvalidNode) {
                if (!emitExpr(val, !isUnitOrNever(m_curRetTy))) {
                    return false;
                }
            }
            if (!emitReturnValueStore()) {
                return false;
            }
            if (!m_cleanups.empty()) {
                const bool retInFp =
                    (m_curErrTy == kErrorType) && !m_hasSret && (isFloat(m_curRetTy) || isSimdVec(m_curRetTy));
                const uint32_t retSlot = allocStackSlot(16U, 16U);
                m_cb.computeFpAddr(kX16, retSlot);
                if (retInFp) {
                    m_cb.strQ(kV0, kX16, 0U);
                } else {
                    m_cb.str64(kX0, kX16, 0U);
                }
                if (!emitCleanupsDownTo(0U, false)) {
                    return false;
                }
                m_cb.computeFpAddr(kX16, retSlot);
                if (retInFp) {
                    m_cb.ldrQ(kV0, kX16, 0U);
                } else {
                    m_cb.ldr64(kX0, kX16, 0U);
                }
            }
            m_cb.bLabel(m_epilogueLabel);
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
                m_cb.addSp(m_cb.pushedBytes - tgt->pushedBytes);
            }
            m_cb.bLabel(tgt->breakLabel);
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
                m_cb.addSp(m_cb.pushedBytes - tgt->pushedBytes);
            }
            m_cb.bLabel(tgt->continueLabel);
            return true;
        }
        case NodeKind::ForStmt:
            return emitForStmt(st);
        case NodeKind::ExprStmt:
            return emitExpr(m_ast.a[st], wantValue);
        default:
            fail(m_ast.spans[st], "unsupported statement in AArch64 lowering");
            return false;
        }
    }

    bool emitForStmt(NodeId st)
    {
        const NodeId pat = m_ast.a[st];
        const NodeId iter = m_ast.b[st];
        const NodeId body = m_ast.c[st];
        if (iter == kInvalidNode || m_ast.kinds[iter] != NodeKind::RangeExpr) {
            fail(m_ast.spans[st], "AArch64 for loop requires a range expression");
            return false;
        }
        const bool inclusive = (m_ast.flags[iter] & kFlagInclusive) != 0U;
        const TypeId elemTy = unwrapDistinct(m_sema.nodeTypes[iter]);
        const bool is64 = isInt64(elemTy);
        const bool sgn = isSigned(elemTy);

        const uint32_t forSlot = allocStackSlot(16U, 16U);
        if (!emitExpr(m_ast.a[iter], true)) {
            return false;
        }
        m_cb.computeFpAddr(kX15, forSlot);
        m_cb.str64(kX0, kX15, 0U); // cur
        if (!emitExpr(m_ast.b[iter], true)) {
            return false;
        }
        m_cb.computeFpAddr(kX15, forSlot);
        m_cb.str64(kX0, kX15, 8U); // end

        uint32_t loopLid = 0U;
        if (m_ast.kinds[pat] == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
            loopLid = m_sema.nodeTargets[pat];
            ensureLocalSlot(loopLid);
        }

        const uint32_t topLbl = m_cb.newLabel();
        const uint32_t contLbl = m_cb.newLabel();
        const uint32_t brkLbl = m_cb.newLabel();

        m_cb.bindLabel(topLbl);
        m_cb.computeFpAddr(kX15, forSlot);
        m_cb.ldr64(kX9, kX15, 0U); // cur
        m_cb.ldr64(kX10, kX15, 8U); // end
        m_cb.cmpReg(kX9, kX10, is64);
        const uint8_t exitCond = inclusive ? (sgn ? kCondGt : kCondHi) : (sgn ? kCondGe : kCondCs);
        m_cb.bCondLabel(exitCond, brkLbl);

        if (loopLid != 0U) {
            m_cb.computeFpAddr(kX16, m_localOffsets[loopLid]);
            m_cb.movReg(kX0, kX9, true);
            storeTypedToAddr(kX16, elemTy);
        }

        m_loops.push_back(LoopTarget{m_ast.names[st], brkLbl, contLbl, m_cb.pushedBytes, m_cleanups.size()});
        if (!emitExpr(body, false)) {
            m_loops.pop_back();
            return false;
        }
        m_loops.pop_back();

        m_cb.bindLabel(contLbl);
        m_cb.computeFpAddr(kX15, forSlot);
        m_cb.ldr64(kX9, kX15, 0U);
        if (inclusive) {
            m_cb.ldr64(kX10, kX15, 8U);
            m_cb.cmpReg(kX9, kX10, is64);
            m_cb.bCondLabel(kCondEq, brkLbl);
        }
        m_cb.addImm12(kX9, kX9, 1U, is64);
        m_cb.str64(kX9, kX15, 0U);
        m_cb.bLabel(topLbl);

        m_cb.bindLabel(brkLbl);
        return true;
    }

    bool emitExprIntoSlot(NodeId expr, uint32_t slotOff, TypeId ty)
    {
        if (isAggregate(ty)) {
            if (!emitExpr(expr, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, slotOff);
            emitMemcpyConst(kX16, kX0, typeSize(ty));
            return true;
        }
        if (!emitExpr(expr, true)) {
            return false;
        }
        m_cb.computeFpAddr(kX16, slotOff);
        storeTypedToAddr(kX16, ty);
        return true;
    }

    bool emitBlock(NodeId id, bool wantValue)
    {
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        const size_t floor = m_cleanups.size();
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = m_ast.listPool[s + i];
            const bool isLast = (i + 1U == c);
            if (!emitStmt(st, wantValue && isLast)) {
                m_cleanups.resize(floor);
                return false;
            }
        }
        if (m_sema.nodeTypes[id] != kNeverType && m_cleanups.size() > floor) {
            const TypeId blkTy = unwrapDistinct(m_sema.nodeTypes[id]);
            const bool hasVal = wantValue && !isUnitOrNever(blkTy);
            uint32_t savedValSlot = 0U;
            if (hasVal) {
                emitSaveValueAcrossCleanups(blkTy, savedValSlot);
            }
            if (!emitCleanupsDownTo(floor, false)) {
                m_cleanups.resize(floor);
                return false;
            }
            if (hasVal) {
                emitRestoreValueAfterCleanups(blkTy, savedValSlot);
            }
        }
        m_cleanups.resize(floor);
        return true;
    }

    bool emitLambdaExpr(NodeId id)
    {
        const uint32_t lamId = m_sema.nodeTargets[id];
        if (lamId >= m_sema.lambdas.size() || lamId >= m_lamLabels.size()) {
            fail(m_ast.spans[id], "invalid lambda target in AArch64 lowering");
            return false;
        }
        if (m_lambdaQueued.insert(lamId).second) {
            m_lambdaQueue.push_back(lamId);
        }
        const auto& lam = m_sema.lambdas[lamId];
        const TypeId fnTyU = unwrapDistinct(lam.fnType);
        const bool isOwn = (m_sema.types.kindOf(fnTyU) == TypeKind::FnType)
            && isOwningClosureKind(m_sema.types.fnTypeInfo(fnTyU).kind);

        const uint32_t closSlot = allocStackSlot(16U, 16U);
        if (lam.captures.empty()) {
            m_cb.computeFpAddr(kX16, closSlot);
            m_cb.adrLabel(kX9, m_lamLabels[lamId]);
            m_cb.movz(kX10, 0U, 0U, true);
            m_cb.str64(kX9, kX16, 0U);
            m_cb.str64(kX10, kX16, 8U);
            m_cb.movReg(kX0, kX16, true);
            return true;
        }

        if (isOwn) {
            m_needRtAlloc = true;
            const uint32_t envSz = ownLambdaEnvSize(lam);
            m_cb.movImm64(kX0, envSz);
            m_cb.movz(kX1, 16U, 0U, true);
            m_cb.blLabel(m_rtAllocLabel);
            const uint32_t envPtrSlot = allocStackSlot(8U, 16U);
            m_cb.computeFpAddr(kX16, envPtrSlot);
            m_cb.str64(kX0, kX16, 0U);
            for (size_t ci = 0; ci < lam.captures.size(); ++ci) {
                const uint32_t clid = lam.captures[ci].localId;
                ensureLocalSlot(clid);
                m_cb.computeFpAddr(kX9, m_localOffsets[clid]);
                if (m_localIsPtr[clid]) {
                    m_cb.ldr64(kX9, kX9, 0U);
                }
                m_cb.computeFpAddr(kX16, envPtrSlot);
                m_cb.ldr64(kX15, kX16, 0U);
                emitAddConst(kX15, ownLambdaCaptureOffset(lam, ci));
                emitMemcpyConst(kX15, kX9, typeSize(m_sema.locals[clid].type));
            }
            m_cb.computeFpAddr(kX16, closSlot);
            m_cb.adrLabel(kX9, m_lamLabels[lamId]);
            m_cb.computeFpAddr(kX15, envPtrSlot);
            m_cb.ldr64(kX10, kX15, 0U);
            m_cb.str64(kX9, kX16, 0U);
            m_cb.str64(kX10, kX16, 8U);
            m_cb.movReg(kX0, kX16, true);
            return true;
        }

        // Borrowing closure: stack array of pointers to captured locals.
        const uint32_t envSlot = allocStackSlot(static_cast<uint32_t>(lam.captures.size() * 8U), 16U);
        for (size_t ci = 0; ci < lam.captures.size(); ++ci) {
            const uint32_t clid = lam.captures[ci].localId;
            ensureLocalSlot(clid);
            m_cb.computeFpAddr(kX9, m_localOffsets[clid]);
            if (m_localIsPtr[clid]) {
                m_cb.ldr64(kX9, kX9, 0U);
            }
            m_cb.computeFpAddr(kX16, envSlot);
            m_cb.str64(kX9, kX16, static_cast<uint32_t>(ci * 8U));
        }
        m_cb.computeFpAddr(kX16, closSlot);
        m_cb.adrLabel(kX9, m_lamLabels[lamId]);
        m_cb.computeFpAddr(kX10, envSlot);
        m_cb.str64(kX9, kX16, 0U);
        m_cb.str64(kX10, kX16, 8U);
        m_cb.movReg(kX0, kX16, true);
        return true;
    }

    bool emitFailExpr(NodeId id)
    {
        const NodeId valNode = m_ast.a[id];
        const TypeId srcErrTy = unwrapDistinct(m_sema.nodeTypes[valNode]);
        const uint32_t srcSlot = allocStackSlot(typeSize(srcErrTy), std::max<uint32_t>(typeAlign(srcErrTy), 16U));
        if (!emitExprIntoSlot(valNode, srcSlot, srcErrTy)) {
            return false;
        }
        const uint32_t dstSlot = allocStackSlot(typeSize(m_curErrTy), std::max<uint32_t>(typeAlign(m_curErrTy), 16U));
        m_cb.computeFpAddr(kX15, dstSlot);
        emitWidenError(srcSlot, srcErrTy, kX15, m_curErrTy);

        // Write is_err = 1 and error payload into sret.
        m_cb.computeFpAddr(kX16, m_sretSlot);
        m_cb.ldr64(kX16, kX16, 0U);
        m_cb.movz(kX9, 1U, 0U, true);
        m_cb.str8(kX9, kX16, 0U);
        const uint32_t poff = resultPayloadOffset(m_curRetTy, m_curErrTy);
        m_cb.movReg(kX15, kX16, true);
        emitAddConst(kX15, poff);
        m_cb.computeFpAddr(kX9, dstSlot);
        emitMemcpyConst(kX15, kX9, typeSize(m_curErrTy));

        if (!emitCleanupsDownTo(0U, true)) {
            return false;
        }
        m_cb.computeFpAddr(kX16, m_sretSlot);
        m_cb.ldr64(kX0, kX16, 0U);
        m_cb.bLabel(m_epilogueLabel);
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
        const uint32_t resPtrSlot = allocStackSlot(8U, 16U);
        m_cb.computeFpAddr(kX16, resPtrSlot);
        m_cb.str64(kX0, kX16, 0U);

        const uint32_t okLbl = m_cb.newLabel();
        m_cb.ldr8(kX9, kX0, 0U);
        m_cb.cbzLabel(kX9, okLbl, false);

        // Error path: widen callee error into current function's error type and return.
        const uint32_t calleeErrOff = resultPayloadOffset(ty, calleeErrTy);
        const uint32_t srcErrSlot =
            allocStackSlot(typeSize(calleeErrTy), std::max<uint32_t>(typeAlign(calleeErrTy), 16U));
        m_cb.computeFpAddr(kX16, resPtrSlot);
        m_cb.ldr64(kX9, kX16, 0U);
        emitAddConst(kX9, calleeErrOff);
        m_cb.computeFpAddr(kX15, srcErrSlot);
        emitMemcpyConst(kX15, kX9, typeSize(calleeErrTy));

        const uint32_t dstErrSlot =
            allocStackSlot(typeSize(m_curErrTy), std::max<uint32_t>(typeAlign(m_curErrTy), 16U));
        m_cb.computeFpAddr(kX15, dstErrSlot);
        emitWidenError(srcErrSlot, calleeErrTy, kX15, m_curErrTy);

        m_cb.computeFpAddr(kX16, m_sretSlot);
        m_cb.ldr64(kX16, kX16, 0U);
        m_cb.movz(kX9, 1U, 0U, true);
        m_cb.str8(kX9, kX16, 0U);
        m_cb.movReg(kX15, kX16, true);
        emitAddConst(kX15, resultPayloadOffset(m_curRetTy, m_curErrTy));
        m_cb.computeFpAddr(kX9, dstErrSlot);
        emitMemcpyConst(kX15, kX9, typeSize(m_curErrTy));

        if (!emitCleanupsDownTo(0U, true)) {
            return false;
        }
        m_cb.computeFpAddr(kX16, m_sretSlot);
        m_cb.ldr64(kX0, kX16, 0U);
        m_cb.bLabel(m_epilogueLabel);

        m_cb.bindLabel(okLbl);
        if (unwrapDistinct(ty) == kNeverType) {
            m_cb.brk0();
        } else if (!isUnitOrNever(ty)) {
            m_cb.computeFpAddr(kX16, resPtrSlot);
            m_cb.ldr64(kX16, kX16, 0U);
            emitAddConst(kX16, calleeErrOff);
            if (isAggregate(ty)) {
                m_cb.movReg(kX0, kX16, true);
            } else {
                loadTypedFromAddr(kX16, ty);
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
        const uint32_t resPtrSlot = allocStackSlot(8U, 16U);
        m_cb.computeFpAddr(kX16, resPtrSlot);
        m_cb.str64(kX0, kX16, 0U);

        const uint32_t outSlot = hasVal ? allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U)) : 0U;
        const uint32_t errLbl = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        m_cb.ldr8(kX9, kX0, 0U);
        m_cb.cbnzLabel(kX9, errLbl, false);

        // Ok path.
        const uint32_t poff = resultPayloadOffset(okTy, ci.errType);
        if (okTy == kNeverType) {
            m_cb.brk0();
        } else if (hasVal) {
            m_cb.computeFpAddr(kX16, resPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            emitAddConst(kX9, poff);
            m_cb.computeFpAddr(kX15, outSlot);
            emitMemcpyConst(kX15, kX9, typeSize(okTy));
        }
        m_cb.bLabel(doneLbl);

        // Error path.
        m_cb.bindLabel(errLbl);
        if (ci.errLocalId != 0U) {
            ensureLocalSlot(ci.errLocalId);
            m_cb.computeFpAddr(kX16, resPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            emitAddConst(kX9, poff);
            m_cb.computeFpAddr(kX15, m_localOffsets[ci.errLocalId]);
            emitMemcpyConst(kX15, kX9, typeSize(ci.errType));
        }
        if (ci.traceLocalId != 0U) {
            ensureLocalSlot(ci.traceLocalId);
            m_cb.computeFpAddr(kX15, m_localOffsets[ci.traceLocalId]);
            emitMemzeroConst(kX15, typeSize(m_sema.locals[ci.traceLocalId].type));
        }
        if (!emitExpr(handler, hasVal)) {
            return false;
        }
        if (m_sema.nodeTypes[handler] != kNeverType && hasVal) {
            m_cb.computeFpAddr(kX16, outSlot);
            if (isAggregate(ty)) {
                emitMemcpyConst(kX16, kX0, typeSize(ty));
            } else {
                storeTypedToAddr(kX16, ty);
            }
        }

        m_cb.bindLabel(doneLbl);
        if (hasVal) {
            m_cb.computeFpAddr(kX16, outSlot);
            if (isAggregate(ty)) {
                m_cb.movReg(kX0, kX16, true);
            } else {
                loadTypedFromAddr(kX16, ty);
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
        const uint32_t optPtrSlot = allocStackSlot(8U, 16U);
        m_cb.computeFpAddr(kX16, optPtrSlot);
        m_cb.str64(kX0, kX16, 0U);

        const uint32_t outSlot = hasVal ? allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U)) : 0U;
        const uint32_t noneLbl = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        m_cb.ldr8(kX9, kX0, 0U);
        m_cb.cbzLabel(kX9, noneLbl, false);

        if (hasVal) {
            m_cb.computeFpAddr(kX16, optPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            emitAddConst(kX9, optionPayloadOffset(optTy));
            m_cb.computeFpAddr(kX15, outSlot);
            emitMemcpyConst(kX15, kX9, typeSize(ty));
        }
        m_cb.bLabel(doneLbl);

        m_cb.bindLabel(noneLbl);
        if (!emitExpr(fbNode, hasVal)) {
            return false;
        }
        if (m_sema.nodeTypes[fbNode] != kNeverType && hasVal) {
            m_cb.computeFpAddr(kX16, outSlot);
            if (isAggregate(ty)) {
                emitMemcpyConst(kX16, kX0, typeSize(ty));
            } else {
                storeTypedToAddr(kX16, ty);
            }
        }

        m_cb.bindLabel(doneLbl);
        if (hasVal) {
            m_cb.computeFpAddr(kX16, outSlot);
            if (isAggregate(ty)) {
                m_cb.movReg(kX0, kX16, true);
            } else {
                loadTypedFromAddr(kX16, ty);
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

        uint32_t scrutSlot = 0U;
        if (isBorrowMatch) {
            if (!emitPlaceAddr(scrut, kX0)) {
                return false;
            }
            scrutSlot = allocStackSlot(8U, 8U);
            m_cb.computeFpAddr(kX16, scrutSlot);
            m_cb.str64(kX0, kX16, 0U);
        } else {
            scrutSlot = allocStackSlot(typeSize(scrutTy), std::max<uint32_t>(typeAlign(scrutTy), 16U));
            if (!emitExprIntoSlot(scrut, scrutSlot, scrutTy)) {
                return false;
            }
        }
        const uint32_t outSlot = hasVal ? allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U)) : 0U;
        const uint32_t endLbl = m_cb.newLabel();

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId arm = m_ast.listPool[s + i];
            const NodeId pat = m_ast.a[arm];
            const NodeId guard = m_ast.b[arm];
            const NodeId body = m_ast.c[arm];
            const uint32_t nextLbl = m_cb.newLabel();
            if (!emitPatternMatchAtAddr(pat, scrutSlot, 0U, scrutTy, nextLbl, isBorrowMatch)) {
                return false;
            }
            if (guard != kInvalidNode) {
                if (!emitExpr(guard, true)) {
                    return false;
                }
                m_cb.cbzLabel(kX0, nextLbl, false);
            }
            if (!emitExpr(body, hasVal)) {
                return false;
            }
            if (m_sema.nodeTypes[body] != kNeverType) {
                if (hasVal) {
                    m_cb.computeFpAddr(kX16, outSlot);
                    if (isAggregate(ty)) {
                        emitMemcpyConst(kX16, kX0, typeSize(ty));
                    } else {
                        storeTypedToAddr(kX16, ty);
                    }
                }
                m_cb.bLabel(endLbl);
            }
            m_cb.bindLabel(nextLbl);
        }
        m_cb.brk0(); // non-exhaustive match trap
        m_cb.bindLabel(endLbl);
        if (hasVal) {
            m_cb.computeFpAddr(kX16, outSlot);
            if (isAggregate(ty)) {
                m_cb.movReg(kX0, kX16, true);
            } else {
                loadTypedFromAddr(kX16, ty);
            }
        }
        return true;
    }

    bool emitTupleExpr(NodeId id, TypeId ty)
    {
        const uint32_t sz = alignUpU32(std::max<uint32_t>(typeSize(ty), 8U), 16U);
        const uint32_t tmpSlot = allocStackSlot(sz, 16U);
        m_cb.computeFpAddr(kX15, tmpSlot);
        emitMemzeroConst(kX15, sz);

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        const auto& elems = m_sema.types.tupleInfo(ty).elems;
        for (uint32_t i = 0; i < c && i < elems.size(); ++i) {
            const NodeId elemExpr = m_ast.listPool[s + i];
            if (!emitExpr(elemExpr, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, tmpSlot);
            emitAddConst(kX16, tupleElemOffset(ty, i));
            if (isAggregate(elems[i])) {
                emitMemcpyConst(kX16, kX0, typeSize(elems[i]));
            } else {
                storeTypedToAddr(kX16, elems[i]);
            }
        }
        m_cb.computeFpAddr(kX0, tmpSlot);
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
        m_cb.movReg(kX16, kX0, true);
        emitAddConst(kX16, tupleElemOffset(baseTy, idx));
        if (isAggregate(ty)) {
            m_cb.movReg(kX0, kX16, true);
        } else {
            loadTypedFromAddr(kX16, ty);
        }
        return true;
    }

    bool emitExpr(NodeId id, bool wantValue)
    {
        if (id == kInvalidNode) {
            return true;
        }
        const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
        switch (m_ast.kinds[id]) {
        case NodeKind::Block:
            return emitBlock(id, wantValue);
        case NodeKind::LiteralExpr:
            return emitLiteral(id, ty);
        case NodeKind::EmbedExpr:
            return emitEmbed(id);
        case NodeKind::IdentExpr:
            return emitIdent(id, ty);
        case NodeKind::MoveExpr:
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
            return emitCall(id, ty);
        case NodeKind::FieldExpr:
            return emitField(id, ty);
        case NodeKind::DotVariantExpr: {
            const TargetKind dtk = m_sema.nodeTargetKinds[id];
            if (dtk == TargetKind::OptionNone) {
                const uint32_t slot = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
                m_cb.computeFpAddr(kX15, slot);
                emitMemzeroConst(kX15, typeSize(ty));
                m_cb.computeFpAddr(kX0, slot);
                return true;
            }
            if (dtk == TargetKind::EnumVariant) {
                const uint32_t tag = m_sema.nodeTargets[id];
                if (isAggregate(ty)) {
                    const uint32_t slot = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
                    m_cb.computeFpAddr(kX15, slot);
                    emitMemzeroConst(kX15, typeSize(ty));
                    m_cb.movImm64(kX9, tag);
                    m_cb.str32(kX9, kX15, 0U);
                    m_cb.computeFpAddr(kX0, slot);
                } else {
                    m_cb.movImm64(kX0, tag);
                }
                return true;
            }
            fail(m_ast.spans[id], "unsupported dot-variant expression in AArch64 lowering");
            return false;
        }
        case NodeKind::IndexExpr:
            return emitIndex(id, ty);
        case NodeKind::StructLitExpr:
            return emitStructLit(id, ty);
        case NodeKind::ArrayExpr:
            return emitArrayLit(id, ty);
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
                 std::string("unsupported expression in AArch64 lowering: ") + nodeKindName(m_ast.kinds[id]));
            return false;
        }
    }

    bool emitLiteral(NodeId id, TypeId ty)
    {
        const auto tk = static_cast<TokenKind>(m_ast.c[id]);
        const std::string_view raw = m_strings.view(m_ast.names[id]);
        if (tk == TokenKind::KwTrue) {
            m_cb.movz(kX0, 1U, 0U, true);
            return true;
        }
        if (tk == TokenKind::KwFalse) {
            m_cb.movz(kX0, 0U, 0U, true);
            return true;
        }
        if (tk == TokenKind::IntLit) {
            if (isInt128(ty)) {
                const auto p128 = NativeUtil::parseU128Literal(raw);
                const uint32_t slot = allocStackSlot(16U, 16U);
                m_cb.computeFpAddr(kX16, slot);
                m_cb.movImm64(kX9, p128.lo);
                m_cb.movImm64(kX10, p128.hi);
                m_cb.str64(kX9, kX16, 0U);
                m_cb.str64(kX10, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            const uint64_t val = parseU64Literal(raw);
            m_cb.movImm64(kX0, val);
            return true;
        }
        if (tk == TokenKind::FloatLit) {
            const double dv = parseF64Literal(raw);
            if (m_sema.types.kindOf(ty) == TypeKind::F32) {
                const float fv = static_cast<float>(dv);
                const uint32_t bits = std::bit_cast<uint32_t>(fv);
                m_cb.movImm64(kX9, bits);
                m_cb.fmovFromGp32(kV0, kX9);
            } else {
                const uint64_t bits = std::bit_cast<uint64_t>(dv);
                m_cb.movImm64(kX9, bits);
                m_cb.fmovFromGp64(kV0, kX9);
            }
            return true;
        }
        if (tk == TokenKind::StringLit) {
            const std::string decoded = unquoteStringLit(raw);
            const uint32_t off = addRodataString(decoded);
            if (m_sema.types.kindOf(ty) == TypeKind::CStr) {
                m_cb.adrpAddRodata(kX0, off);
                return true;
            }
            const uint32_t slot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX16, slot);
            m_cb.adrpAddRodata(kX9, off);
            m_cb.movImm64(kX10, decoded.size());
            m_cb.str64(kX9, kX16, 0U);
            m_cb.str64(kX10, kX16, 8U);
            m_cb.movReg(kX0, kX16, true);
            return true;
        }
        fail(m_ast.spans[id], "unsupported literal in AArch64 lowering");
        return false;
    }

    bool emitEmbedValue(NodeId id, uint32_t embedId)
    {
        if (embedId >= m_sema.embeddedAssets.size()) {
            fail(m_ast.spans[id], "invalid embedded asset id in AArch64 lowering");
            return false;
        }
        const uint32_t off = addRodataEmbed(embedId);
        const uint32_t slot = allocStackSlot(16U, 16U);
        m_cb.computeFpAddr(kX16, slot);
        m_cb.adrpAddRodata(kX9, off);
        m_cb.movImm64(kX10, m_sema.embeddedAssets[embedId].bytes.size());
        m_cb.str64(kX9, kX16, 0U);
        m_cb.str64(kX10, kX16, 8U);
        m_cb.movReg(kX0, kX16, true);
        return true;
    }

    bool emitEmbed(NodeId id)
    {
        if (m_sema.nodeTargetKinds[id] != TargetKind::EmbedAsset) {
            fail(m_ast.spans[id], "unresolved embedded asset in AArch64 lowering");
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
            m_cb.computeFpAddr(kX16, m_localOffsets[target]);
            if (m_localIsPtr[target]) {
                m_cb.ldr64(kX16, kX16, 0U);
            }
            if (isAggregate(ty)) {
                m_cb.movReg(kX0, kX16, true);
            } else {
                loadTypedFromAddr(kX16, ty);
            }
            return true;
        }
        if (tk == TargetKind::FnValue) {
            if (target >= m_fnLabels.size()) {
                fail(m_ast.spans[id], "invalid function value target in AArch64 lowering");
                return false;
            }
            const uint32_t closSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX16, closSlot);
            m_cb.adrLabel(kX9, m_fnLabels[target]);
            m_cb.movz(kX10, 0U, 0U, true);
            m_cb.str64(kX9, kX16, 0U);
            m_cb.str64(kX10, kX16, 8U);
            m_cb.movReg(kX0, kX16, true);
            return true;
        }
        if (tk == TargetKind::OptionNone) {
            const uint32_t slot = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
            m_cb.computeFpAddr(kX15, slot);
            emitMemzeroConst(kX15, typeSize(ty));
            m_cb.computeFpAddr(kX0, slot);
            return true;
        }
        if (tk == TargetKind::IdNull) {
            m_cb.movz(kX0, 0U, 0U, true);
            return true;
        }
        if (tk == TargetKind::Const) {
            const auto& ci = m_sema.consts[target];
            if (ci.foldedValue.kind == ConstValue::Kind::Signed) {
                const uint64_t lo = static_cast<uint64_t>(ci.foldedValue.signedVal);
                if (isInt128(ty)) {
                    const uint32_t slot = allocStackSlot(16U, 16U);
                    const uint64_t hi = (ci.foldedValue.signedVal < 0) ? ~0ULL : 0ULL;
                    m_cb.computeFpAddr(kX16, slot);
                    m_cb.movImm64(kX9, lo);
                    m_cb.movImm64(kX10, hi);
                    m_cb.str64(kX9, kX16, 0U);
                    m_cb.str64(kX10, kX16, 8U);
                    m_cb.movReg(kX0, kX16, true);
                    return true;
                }
                m_cb.movImm64(kX0, lo);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Unsigned) {
                if (isInt128(ty)) {
                    const uint32_t slot = allocStackSlot(16U, 16U);
                    m_cb.computeFpAddr(kX16, slot);
                    m_cb.movImm64(kX9, ci.foldedValue.unsignedVal);
                    m_cb.movz(kX10, 0U, 0U, true);
                    m_cb.str64(kX9, kX16, 0U);
                    m_cb.str64(kX10, kX16, 8U);
                    m_cb.movReg(kX0, kX16, true);
                    return true;
                }
                m_cb.movImm64(kX0, ci.foldedValue.unsignedVal);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Bool) {
                m_cb.movz(kX0, ci.foldedValue.boolVal ? 1U : 0U, 0U, true);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Float) {
                if (m_sema.types.kindOf(ty) == TypeKind::F32) {
                    const float fv = static_cast<float>(ci.foldedValue.floatVal);
                    m_cb.movImm64(kX9, std::bit_cast<uint32_t>(fv));
                    m_cb.fmovFromGp32(kV0, kX9);
                } else {
                    m_cb.movImm64(kX9, std::bit_cast<uint64_t>(ci.foldedValue.floatVal));
                    m_cb.fmovFromGp64(kV0, kX9);
                }
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Embed) {
                return emitEmbedValue(id, static_cast<uint32_t>(ci.foldedValue.unsignedVal));
            }
            if (ci.foldedValue.kind == ConstValue::Kind::IdNull) {
                m_cb.movz(kX0, 0U, 0U, true);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Enum) {
                const TypeId u = unwrapDistinct(ty);
                if (m_sema.types.kindOf(u) == TypeKind::Enum && !isScalarGp(u)) {
                    if (!ci.foldedValue.elements.empty()) {
                        fail(m_ast.spans[id], "unsupported payload enum constant in AArch64 lowering");
                        return false;
                    }
                    const uint32_t sz = typeSize(u);
                    const uint32_t slot = allocStackSlot(sz, typeAlign(u));
                    m_cb.computeFpAddr(kX15, slot);
                    emitMemzeroConst(kX15, sz);
                    m_cb.movImm64(kX9, static_cast<uint32_t>(ci.foldedValue.unsignedVal));
                    m_cb.str32(kX9, kX15, 0U);
                    m_cb.movReg(kX0, kX15, true);
                    return true;
                }
                uint64_t ev = ci.foldedValue.unsignedVal;
                if (m_sema.types.kindOf(u) == TypeKind::Enum) {
                    const auto& ei = m_sema.types.enumInfo(u);
                    if (ei.isOpenExternC && ev < ei.variants.size()) {
                        ev = static_cast<uint64_t>(ei.variants[ev].value);
                    }
                }
                m_cb.movImm64(kX0, ev);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Array || ci.foldedValue.kind == ConstValue::Kind::Tuple
                || ci.foldedValue.kind == ConstValue::Kind::Struct
                || (ci.foldedValue.kind == ConstValue::Kind::Zeroed && isAggregate(ty))) {
                uint32_t roOff = 0U;
                if (addRodataConst(target, ty, roOff)) {
                    m_cb.adrpAddRodata(kX0, roOff);
                    return true;
                }
            }
        }
        if (tk == TargetKind::ConstParam) {
            m_cb.movImm64(kX0, m_sema.constParamValues[target]);
            return true;
        }
        fail(m_ast.spans[id], "unsupported identifier target in AArch64 lowering");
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
            m_cb.sxtw(kX11, kX0);
            m_cb.movImm64(kX12, lo);
            m_cb.cmpReg(kX11, kX12, true);
            m_cb.bCondLabel(kCondLt, trapLbl);
            m_cb.movImm64(kX12, hi);
            m_cb.cmpReg(kX11, kX12, true);
            m_cb.bCondLabel(kCondLe, okLbl);
            m_cb.bindLabel(trapLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
        } else if (kind == TypeKind::U8 || kind == TypeKind::U16) {
            const uint64_t hi = (kind == TypeKind::U8) ? 255ULL : 65535ULL;
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.movImm64(kX12, hi);
            m_cb.cmpReg(kX0, kX12, false);
            m_cb.bCondLabel(kCondLs, okLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
        }
    }

    bool emitUnary(NodeId id, TypeId ty)
    {
        const auto op = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId inner = m_ast.a[id];
        if (op == TokenKind::Minus && inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
            && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit && isSigned(ty)) {
            if (isInt128(ty)) {
                const auto p128 = NativeUtil::parseU128Literal(m_strings.view(m_ast.names[inner]));
                const uint64_t nlo = 0ULL - p128.lo;
                const uint64_t borrow = (p128.lo != 0ULL) ? 1ULL : 0ULL;
                const uint64_t nhi = (0ULL - p128.hi) - borrow;
                const uint32_t slot = allocStackSlot(16U, 16U);
                m_cb.computeFpAddr(kX16, slot);
                m_cb.movImm64(kX9, nlo);
                m_cb.movImm64(kX10, nhi);
                m_cb.str64(kX9, kX16, 0U);
                m_cb.str64(kX10, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            const uint64_t mag = parseU64Literal(m_strings.view(m_ast.names[inner]));
            m_cb.movImm64(kX0, 0ULL - mag);
            return true;
        }
        if (!emitExpr(inner, true)) {
            return false;
        }
        if (isInt128(ty)) {
            const uint32_t outSlot = allocStackSlot(16U, 16U);
            m_cb.ldr64(kX9, kX0, 0U);
            m_cb.ldr64(kX10, kX0, 8U);
            if (op == TokenKind::Tilde) {
                m_cb.mvnReg(kX9, kX9, true);
                m_cb.mvnReg(kX10, kX10, true);
            } else if (op == TokenKind::Minus) {
                if (isSigned(ty)) {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.movz(kX11, 0U, 0U, true);
                    m_cb.cmpReg(kX9, kX11, true);
                    m_cb.bCondLabel(kCondNe, okLbl);
                    m_cb.movImm64(kX12, 0x8000000000000000ULL);
                    m_cb.cmpReg(kX10, kX12, true);
                    m_cb.bCondLabel(kCondNe, okLbl);
                    m_cb.brk0();
                    m_cb.bindLabel(okLbl);
                }
                m_cb.movz(kX11, 0U, 0U, true);
                m_cb.subsReg(kX9, kX11, kX9, true);
                m_cb.sbcsReg(kX10, kX11, kX10, true);
            }
            m_cb.computeFpAddr(kX16, outSlot);
            m_cb.str64(kX9, kX16, 0U);
            m_cb.str64(kX10, kX16, 8U);
            m_cb.movReg(kX0, kX16, true);
            return true;
        }
        const TypeId rawTy = unwrapDistinct(ty);
        if (m_sema.types.isMatrix(rawTy) && op == TokenKind::Minus) {
            const uint32_t dim = m_sema.types.matrixDim(rawTy);
            const uint32_t colStride = (dim == 2U) ? 8U : 16U;
            const uint32_t sz = typeSize(rawTy);
            const uint32_t srcSlot = allocStackSlot(8U, 16U);
            const uint32_t outSlot = allocStackSlot(sz, 16U);
            m_cb.computeFpAddr(kX16, srcSlot);
            m_cb.str64(kX0, kX16, 0U);
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, sz);
            m_cb.computeFpAddr(kX16, srcSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX17, outSlot);
            m_cb.movImm64(kX11, 0x80000000ULL);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    const uint32_t off = c * colStride + r * 4U;
                    m_cb.ldr32(kX10, kX9, off);
                    m_cb.eorReg(kX10, kX10, kX11, false);
                    m_cb.str32(kX10, kX17, off);
                }
            }
            m_cb.movReg(kX0, kX17, true);
            return true;
        }
        if (m_sema.types.isBoolVec(rawTy) && op == TokenKind::Bang) {
            const uint32_t lanes = m_sema.types.simdVecInfo(rawTy).lanes;
            const uint64_t mask = (lanes == 2U) ? 0x00000101ULL : ((lanes == 3U) ? 0x00010101ULL : 0x01010101ULL);
            m_cb.fmovToGp32(kX9, kV0);
            m_cb.movImm64(kX10, mask);
            m_cb.eorReg(kX9, kX9, kX10, false);
            m_cb.andReg(kX9, kX9, kX10, false);
            m_cb.fmovFromGp32(kV0, kX9);
            return true;
        }
        if (isSimdVec(ty)) {
            const auto& sv = m_sema.types.simdVecInfo(ty);
            const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
            if (op == TokenKind::Minus) {
                if (ek == TypeKind::F32) {
                    m_cb.neonFneg4S(kV0, kV0);
                    return true;
                }
                if (ek == TypeKind::F64) {
                    m_cb.neonFneg2D(kV0, kV0);
                    return true;
                }
                if (ek == TypeKind::I32 || ek == TypeKind::U32) {
                    m_cb.neonNeg4S(kV0, kV0);
                    return true;
                }
                if (ek == TypeKind::I16 || ek == TypeKind::U16) {
                    m_cb.neonNeg8H(kV0, kV0);
                    return true;
                }
                if (ek == TypeKind::I8 || ek == TypeKind::U8) {
                    m_cb.neonNeg16B(kV0, kV0);
                    return true;
                }
                if (ek == TypeKind::I64 || ek == TypeKind::U64) {
                    m_cb.neonNeg2D(kV0, kV0);
                    return true;
                }
            }
            if (op == TokenKind::Tilde) {
                m_cb.neonNot16B(kV0, kV0);
                return true;
            }
            fail(m_ast.spans[id], "unsupported NEON unary operator in AArch64 lowering");
            return false;
        }
        if (op == TokenKind::Minus) {
            if (isFloat(ty)) {
                m_cb.fneg(kV0, kV0, m_sema.types.kindOf(ty) == TypeKind::F64);
            } else if (isSigned(ty)) {
                const bool is64 = isInt64(ty);
                const uint32_t okLbl = m_cb.newLabel();
                m_cb.subsReg(kX0, kXzr, kX0, is64);
                m_cb.bCondLabel(kCondVc, okLbl);
                m_cb.brk0();
                m_cb.bindLabel(okLbl);
                emitNarrowRangeCheck(m_sema.types.kindOf(unwrapDistinct(ty)));
                emitNarrowScalar(ty);
            } else {
                m_cb.subReg(kX0, kXzr, kX0, isInt64(ty));
                emitNarrowScalar(ty);
            }
            return true;
        }
        if (op == TokenKind::Bang) {
            m_cb.cmpImm12(kX0, 0U, false);
            m_cb.cset(kX0, kCondEq, false);
            return true;
        }
        if (op == TokenKind::Tilde) {
            m_cb.mvnReg(kX0, kX0, isInt64(ty));
            emitNarrowScalar(ty);
            return true;
        }
        fail(m_ast.spans[id], "unsupported unary operator in AArch64 lowering");
        return false;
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
            const uint32_t aSlot = allocStackSlot(16U, 16U);
            const uint32_t bSlot = allocStackSlot(16U, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.ldr64(kX9, kX0, 0U);
            m_cb.ldr64(kX10, kX0, 8U);
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.str64(kX9, kX16, 0U);
            m_cb.str64(kX10, kX16, 8U);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, bSlot);
            if (isInt128(rt)) {
                m_cb.ldr64(kX9, kX0, 0U);
                m_cb.ldr64(kX10, kX0, 8U);
                m_cb.str64(kX9, kX16, 0U);
                m_cb.str64(kX10, kX16, 8U);
            } else {
                m_cb.str64(kX0, kX16, 0U);
                m_cb.movz(kX10, 0U, 0U, true);
                m_cb.str64(kX10, kX16, 8U);
            }
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.ldr64(kX9, kX16, 0U); // a_lo
            m_cb.ldr64(kX10, kX16, 8U); // a_hi
            m_cb.computeFpAddr(kX17, bSlot);
            m_cb.ldr64(kX11, kX17, 0U); // b_lo
            m_cb.ldr64(kX12, kX17, 8U); // b_hi

            if (op == TokenKind::EqEq || op == TokenKind::BangEq) {
                m_cb.eorReg(kX9, kX9, kX11, true);
                m_cb.eorReg(kX10, kX10, kX12, true);
                m_cb.orrReg(kX9, kX9, kX10, true);
                m_cb.movz(kX13, 0U, 0U, true);
                m_cb.cmpReg(kX9, kX13, true);
                m_cb.cset(kX0, op == TokenKind::EqEq ? kCondEq : kCondNe, false);
                return true;
            }
            if (op == TokenKind::Lt || op == TokenKind::LtEq || op == TokenKind::Gt || op == TokenKind::GtEq) {
                const uint32_t hiEq = m_cb.newLabel();
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.cmpReg(kX10, kX12, true);
                m_cb.bCondLabel(kCondEq, hiEq);
                const uint8_t ccHi = sgn ? ((op == TokenKind::Lt || op == TokenKind::LtEq) ? kCondLt : kCondGt)
                                         : ((op == TokenKind::Lt || op == TokenKind::LtEq) ? kCondCc : kCondHi);
                m_cb.cset(kX0, ccHi, false);
                m_cb.bLabel(doneLbl);
                m_cb.bindLabel(hiEq);
                m_cb.cmpReg(kX9, kX11, true);
                const uint8_t ccLo = (op == TokenKind::Lt)
                    ? kCondCc
                    : ((op == TokenKind::LtEq) ? kCondLs : ((op == TokenKind::Gt) ? kCondHi : kCondCs));
                m_cb.cset(kX0, ccLo, false);
                m_cb.bindLabel(doneLbl);
                return true;
            }

            const uint32_t outSlot = allocStackSlot(16U, 16U);
            if (op == TokenKind::Plus || op == TokenKind::PlusPercent) {
                m_cb.addsReg(kX13, kX9, kX11, true);
                m_cb.adcsReg(kX14, kX10, kX12, true);
                if (op == TokenKind::Plus) {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.bCondLabel(sgn ? kCondVc : kCondCc, okLbl);
                    m_cb.brk0();
                    m_cb.bindLabel(okLbl);
                }
                m_cb.computeFpAddr(kX16, outSlot);
                m_cb.str64(kX13, kX16, 0U);
                m_cb.str64(kX14, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            if (op == TokenKind::Minus || op == TokenKind::MinusPercent) {
                m_cb.subsReg(kX13, kX9, kX11, true);
                m_cb.sbcsReg(kX14, kX10, kX12, true);
                if (op == TokenKind::Minus) {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.bCondLabel(sgn ? kCondVc : kCondCs, okLbl);
                    m_cb.brk0();
                    m_cb.bindLabel(okLbl);
                }
                m_cb.computeFpAddr(kX16, outSlot);
                m_cb.str64(kX13, kX16, 0U);
                m_cb.str64(kX14, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            if (op == TokenKind::StarPercent) {
                m_cb.mulReg(kX13, kX9, kX11, true);
                m_cb.umulh(kX14, kX9, kX11);
                m_cb.mulReg(kX15, kX9, kX12, true);
                m_cb.addReg(kX14, kX14, kX15, true);
                m_cb.mulReg(kX15, kX10, kX11, true);
                m_cb.addReg(kX14, kX14, kX15, true);
                m_cb.computeFpAddr(kX16, outSlot);
                m_cb.str64(kX13, kX16, 0U);
                m_cb.str64(kX14, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            if (op == TokenKind::Star) {
                const uint32_t ovfLbl = m_cb.newLabel();
                const uint32_t okLbl = m_cb.newLabel();
                const uint32_t negSlot = allocStackSlot(8U, 8U);
                if (sgn) {
                    // Record the result sign and convert both operands to unsigned magnitudes.
                    m_cb.eorReg(kX13, kX10, kX12, true);
                    m_cb.computeFpAddr(kX16, negSlot);
                    m_cb.str64(kX13, kX16, 0U);
                    m_cb.movz(kX15, 0U, 0U, true);
                    const uint32_t aPos = m_cb.newLabel();
                    m_cb.cmpReg(kX10, kX15, true);
                    m_cb.bCondLabel(kCondGe, aPos);
                    m_cb.subsReg(kX9, kX15, kX9, true);
                    m_cb.sbcsReg(kX10, kX15, kX10, true);
                    m_cb.bindLabel(aPos);
                    const uint32_t bPos = m_cb.newLabel();
                    m_cb.cmpReg(kX12, kX15, true);
                    m_cb.bCondLabel(kCondGe, bPos);
                    m_cb.subsReg(kX11, kX15, kX11, true);
                    m_cb.sbcsReg(kX12, kX15, kX12, true);
                    m_cb.bindLabel(bPos);
                }
                // Trap if both high halves are nonzero, a cross product exceeds 64 bits, or the high sum carries.
                m_cb.movz(kX15, 0U, 0U, true);
                const uint32_t noBothHi = m_cb.newLabel();
                m_cb.cmpReg(kX10, kX15, true);
                m_cb.bCondLabel(kCondEq, noBothHi);
                m_cb.cmpReg(kX12, kX15, true);
                m_cb.bCondLabel(kCondNe, ovfLbl);
                m_cb.bindLabel(noBothHi);
                m_cb.mulReg(kX13, kX9, kX11, true);
                m_cb.umulh(kX14, kX9, kX11);
                m_cb.umulh(kX16, kX9, kX12);
                m_cb.cmpReg(kX16, kX15, true);
                m_cb.bCondLabel(kCondNe, ovfLbl);
                m_cb.mulReg(kX16, kX9, kX12, true);
                m_cb.addsReg(kX14, kX14, kX16, true);
                m_cb.bCondLabel(kCondCs, ovfLbl);
                m_cb.umulh(kX16, kX10, kX11);
                m_cb.cmpReg(kX16, kX15, true);
                m_cb.bCondLabel(kCondNe, ovfLbl);
                m_cb.mulReg(kX16, kX10, kX11, true);
                m_cb.addsReg(kX14, kX14, kX16, true);
                m_cb.bCondLabel(kCondCs, ovfLbl);
                if (sgn) {
                    // Verify the magnitude fits signed 128-bit range and apply the sign.
                    const uint32_t negRes = m_cb.newLabel();
                    m_cb.computeFpAddr(kX16, negSlot);
                    m_cb.ldr64(kX16, kX16, 0U);
                    m_cb.cmpReg(kX16, kX15, true);
                    m_cb.bCondLabel(kCondLt, negRes);
                    m_cb.cmpReg(kX14, kX15, true);
                    m_cb.bCondLabel(kCondLt, ovfLbl);
                    m_cb.bLabel(okLbl);
                    m_cb.bindLabel(negRes);
                    const uint32_t negApply = m_cb.newLabel();
                    m_cb.cmpReg(kX14, kX15, true);
                    m_cb.bCondLabel(kCondGe, negApply);
                    m_cb.cmpReg(kX13, kX15, true);
                    m_cb.bCondLabel(kCondNe, ovfLbl);
                    m_cb.movImm64(kX16, 0x8000000000000000ULL);
                    m_cb.cmpReg(kX14, kX16, true);
                    m_cb.bCondLabel(kCondNe, ovfLbl);
                    m_cb.bindLabel(negApply);
                    m_cb.subsReg(kX13, kX15, kX13, true);
                    m_cb.sbcsReg(kX14, kX15, kX14, true);
                }
                m_cb.bLabel(okLbl);
                m_cb.bindLabel(ovfLbl);
                m_cb.brk0();
                m_cb.bindLabel(okLbl);
                m_cb.computeFpAddr(kX16, outSlot);
                m_cb.str64(kX13, kX16, 0U);
                m_cb.str64(kX14, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            if (op == TokenKind::Amp || op == TokenKind::Pipe || op == TokenKind::Caret) {
                if (op == TokenKind::Amp) {
                    m_cb.andReg(kX13, kX9, kX11, true);
                    m_cb.andReg(kX14, kX10, kX12, true);
                } else if (op == TokenKind::Pipe) {
                    m_cb.orrReg(kX13, kX9, kX11, true);
                    m_cb.orrReg(kX14, kX10, kX12, true);
                } else {
                    m_cb.eorReg(kX13, kX9, kX11, true);
                    m_cb.eorReg(kX14, kX10, kX12, true);
                }
                m_cb.computeFpAddr(kX16, outSlot);
                m_cb.str64(kX13, kX16, 0U);
                m_cb.str64(kX14, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            if (op == TokenKind::Shl || op == TokenKind::Shr) {
                m_cb.movImm64(kX13, 127ULL);
                m_cb.andReg(kX11, kX11, kX13, true); // sh = b_lo & 127
                const uint32_t doneLbl = m_cb.newLabel();
                const uint32_t ge64Lbl = m_cb.newLabel();
                m_cb.movz(kX13, 0U, 0U, true);
                m_cb.cmpReg(kX11, kX13, true);
                m_cb.bCondLabel(kCondEq, doneLbl);
                m_cb.movImm64(kX13, 64ULL);
                m_cb.cmpReg(kX11, kX13, true);
                m_cb.bCondLabel(kCondCs, ge64Lbl);
                // 0 < sh < 64: rev = 64 - sh
                m_cb.subReg(kX12, kX13, kX11, true);
                if (op == TokenKind::Shl) {
                    m_cb.lslReg(kX10, kX10, kX11, true);
                    m_cb.lsrReg(kX14, kX9, kX12, true);
                    m_cb.orrReg(kX10, kX10, kX14, true);
                    m_cb.lslReg(kX9, kX9, kX11, true);
                } else {
                    m_cb.lsrReg(kX9, kX9, kX11, true);
                    m_cb.lslReg(kX14, kX10, kX12, true);
                    m_cb.orrReg(kX9, kX9, kX14, true);
                    if (sgn) {
                        m_cb.asrReg(kX10, kX10, kX11, true);
                    } else {
                        m_cb.lsrReg(kX10, kX10, kX11, true);
                    }
                }
                m_cb.bLabel(doneLbl);
                m_cb.bindLabel(ge64Lbl);
                m_cb.subReg(kX11, kX11, kX13, true); // sh - 64
                if (op == TokenKind::Shl) {
                    m_cb.lslReg(kX10, kX9, kX11, true);
                    m_cb.movz(kX9, 0U, 0U, true);
                } else {
                    if (sgn) {
                        m_cb.asrReg(kX9, kX10, kX11, true);
                        m_cb.asrImm63(kX10, kX10);
                    } else {
                        m_cb.lsrReg(kX9, kX10, kX11, true);
                        m_cb.movz(kX10, 0U, 0U, true);
                    }
                }
                m_cb.bindLabel(doneLbl);
                m_cb.computeFpAddr(kX16, outSlot);
                m_cb.str64(kX9, kX16, 0U);
                m_cb.str64(kX10, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            fail(m_ast.spans[id], "unsupported 128-bit binary operator in AArch64 lowering");
            return false;
        }
        if (m_sema.types.isMatrix(lt) || m_sema.types.isMatrix(rt)) {
            return emitMatrixBinary(id, op, lt, rt, resTy, lhs, rhs);
        }
        if (op == TokenKind::Star && isSimdVec(lt) && !isSimdVec(rt) && isFloat(rt)) {
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.pushQ(kV0);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.popQ(kV1);
            if (m_sema.types.kindOf(rt) == TypeKind::F32) {
                m_cb.neonDup4SVec(kV0, kV0);
                m_cb.neonFmul4S(kV0, kV1, kV0);
            } else {
                m_cb.neonDup2DVec(kV0, kV0);
                m_cb.neonFmul2D(kV0, kV1, kV0);
            }
            return true;
        }
        if (op == TokenKind::Star && !isSimdVec(lt) && isSimdVec(rt) && isFloat(lt)) {
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.pushQ(kV0);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.popQ(kV1);
            if (m_sema.types.kindOf(lt) == TypeKind::F32) {
                m_cb.neonDup4SVec(kV1, kV1);
                m_cb.neonFmul4S(kV0, kV1, kV0);
            } else {
                m_cb.neonDup2DVec(kV1, kV1);
                m_cb.neonFmul2D(kV0, kV1, kV0);
            }
            return true;
        }
        if (m_sema.types.isBoolVec(lt) && m_sema.types.isBoolVec(rt)) {
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.fmovToGp32(kX9, kV0);
            m_cb.pushGp(kX9);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.fmovToGp32(kX10, kV0);
            m_cb.popGp(kX9);
            const uint32_t lanes = m_sema.types.simdVecInfo(lt).lanes;
            const uint64_t mask = (lanes == 2U) ? 0x00000101ULL : ((lanes == 3U) ? 0x00010101ULL : 0x01010101ULL);
            m_cb.movImm64(kX11, mask);
            m_cb.andReg(kX9, kX9, kX11, false);
            m_cb.andReg(kX10, kX10, kX11, false);
            if (op == TokenKind::Amp || op == TokenKind::KwAnd) {
                m_cb.andReg(kX9, kX9, kX10, false);
                m_cb.fmovFromGp32(kV0, kX9);
                return true;
            }
            if (op == TokenKind::Pipe || op == TokenKind::KwOr) {
                m_cb.orrReg(kX9, kX9, kX10, false);
                m_cb.fmovFromGp32(kV0, kX9);
                return true;
            }
            if (op == TokenKind::Caret || (op == TokenKind::BangEq && m_sema.types.isBoolVec(resTy))) {
                m_cb.eorReg(kX9, kX9, kX10, false);
                m_cb.fmovFromGp32(kV0, kX9);
                return true;
            }
            if (op == TokenKind::EqEq && m_sema.types.isBoolVec(resTy)) {
                m_cb.eorReg(kX9, kX9, kX10, false);
                m_cb.eorReg(kX9, kX9, kX11, false);
                m_cb.fmovFromGp32(kV0, kX9);
                return true;
            }
            if (op == TokenKind::EqEq || op == TokenKind::BangEq) {
                m_cb.cmpReg(kX9, kX10, false);
                m_cb.cset(kX0, op == TokenKind::EqEq ? kCondEq : kCondNe, false);
                return true;
            }
            fail(m_ast.spans[id], "unsupported boolean vector binary operator in AArch64 lowering");
            return false;
        }

        // Short-circuit boolean operators.
        if (op == TokenKind::KwAnd || op == TokenKind::KwOr) {
            if (!emitExpr(lhs, true)) {
                return false;
            }
            const uint32_t skipLbl = m_cb.newLabel();
            if (op == TokenKind::KwAnd) {
                m_cb.cbzLabel(kX0, skipLbl, false);
            } else {
                m_cb.cbnzLabel(kX0, skipLbl, false);
            }
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.bindLabel(skipLbl);
            return true;
        }

        // NEON SIMD vector arithmetic and comparisons (64/96/128-bit).
        if (isSimdVec(lt) && isSimdVec(rt)) {
            if (!emitSimdBinary(id, op, lt, lhs, rhs)) {
                return false;
            }
            if (m_sema.types.isBoolVec(resTy)) {
                const auto& sv = m_sema.types.simdVecInfo(lt);
                const uint32_t elemSz = typeSize(sv.elem);
                const uint32_t tmpSlot = allocStackSlot(16U, 16U);
                m_cb.computeFpAddr(kX16, tmpSlot);
                m_cb.strQ(kV0, kX16, 0U);
                m_cb.movz(kX9, 0U, 0U, false);
                m_cb.movImm64(kX12, 1ULL);
                for (uint32_t l = 0U; l < sv.lanes; ++l) {
                    m_cb.ldr8(kX10, kX16, l * elemSz);
                    m_cb.andReg(kX10, kX10, kX12, false);
                    if (l > 0U) {
                        m_cb.movImm64(kX11, static_cast<uint64_t>(l * 8U));
                        m_cb.lslReg(kX10, kX10, kX11, false);
                    }
                    m_cb.orrReg(kX9, kX9, kX10, false);
                }
                m_cb.fmovFromGp32(kV0, kX9);
            }
            return true;
        }

        // Scalar floating-point binary ops.
        if (isFloat(lt)) {
            const bool is64 = (m_sema.types.kindOf(lt) == TypeKind::F64);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.pushQ(kV0);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.popQ(kV1); // v1 = lhs, v0 = rhs
            switch (op) {
            case TokenKind::Plus:
                m_cb.fadd(kV0, kV1, kV0, is64);
                return true;
            case TokenKind::Minus:
                m_cb.fsub(kV0, kV1, kV0, is64);
                return true;
            case TokenKind::Star:
                m_cb.fmul(kV0, kV1, kV0, is64);
                return true;
            case TokenKind::Slash:
                m_cb.fdiv(kV0, kV1, kV0, is64);
                return true;
            case TokenKind::EqEq:
                m_cb.fcmp(kV1, kV0, is64);
                m_cb.cset(kX0, kCondEq);
                return true;
            case TokenKind::BangEq:
                m_cb.fcmp(kV1, kV0, is64);
                m_cb.cset(kX0, kCondNe);
                return true;
            case TokenKind::Lt:
                m_cb.fcmp(kV1, kV0, is64);
                m_cb.cset(kX0, kCondCc);
                return true;
            case TokenKind::LtEq:
                m_cb.fcmp(kV1, kV0, is64);
                m_cb.cset(kX0, kCondLs);
                return true;
            case TokenKind::Gt:
                m_cb.fcmp(kV1, kV0, is64);
                m_cb.cset(kX0, kCondGt);
                return true;
            case TokenKind::GtEq:
                m_cb.fcmp(kV1, kV0, is64);
                m_cb.cset(kX0, kCondGe);
                return true;
            default:
                fail(m_ast.spans[id], "unsupported floating-point operator in AArch64 lowering");
                return false;
            }
        }

        // Scalar integer binary ops.
        const bool is64 = isInt64(lt);
        const bool sgn = isSigned(lt);
        if (!emitExpr(lhs, true)) {
            return false;
        }
        m_cb.pushGp(kX0);
        if (!emitExpr(rhs, true)) {
            return false;
        }
        m_cb.popGp(kX9); // x9 = lhs, x0 = rhs

        const TypeKind ltk = m_sema.types.kindOf(lt);

        switch (op) {
        case TokenKind::Plus: {
            m_cb.addsReg(kX0, kX9, kX0, is64);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.bCondLabel(sgn ? kCondVc : kCondCc, okLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
            emitNarrowRangeCheck(ltk);
            break;
        }
        case TokenKind::PlusPercent:
            m_cb.addReg(kX0, kX9, kX0, is64);
            break;
        case TokenKind::Minus: {
            m_cb.subsReg(kX0, kX9, kX0, is64);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.bCondLabel(sgn ? kCondVc : kCondCs, okLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
            emitNarrowRangeCheck(ltk);
            break;
        }
        case TokenKind::MinusPercent:
            m_cb.subReg(kX0, kX9, kX0, is64);
            break;
        case TokenKind::Star: {
            const uint32_t okLbl = m_cb.newLabel();
            if (!is64 && sgn) {
                m_cb.smull(kX0, kX9, kX0);
                m_cb.sxtw(kX10, kX0);
                m_cb.cmpReg(kX0, kX10, true);
                m_cb.bCondLabel(kCondEq, okLbl);
                m_cb.brk0();
                m_cb.bindLabel(okLbl);
                emitNarrowRangeCheck(ltk);
            } else if (!is64 && !sgn) {
                m_cb.umull(kX0, kX9, kX0);
                m_cb.lsrImm32(kX10, kX0);
                m_cb.cbzLabel(kX10, okLbl, true);
                m_cb.brk0();
                m_cb.bindLabel(okLbl);
                emitNarrowRangeCheck(ltk);
            } else if (sgn) {
                m_cb.mulReg(kX11, kX9, kX0, true);
                m_cb.smulh(kX10, kX9, kX0);
                m_cb.asrImm63(kX12, kX11);
                m_cb.cmpReg(kX10, kX12, true);
                m_cb.bCondLabel(kCondEq, okLbl);
                m_cb.brk0();
                m_cb.bindLabel(okLbl);
                m_cb.movReg(kX0, kX11, true);
            } else {
                m_cb.mulReg(kX11, kX9, kX0, true);
                m_cb.umulh(kX10, kX9, kX0);
                m_cb.cbzLabel(kX10, okLbl, true);
                m_cb.brk0();
                m_cb.bindLabel(okLbl);
                m_cb.movReg(kX0, kX11, true);
            }
            break;
        }
        case TokenKind::StarPercent:
            m_cb.mulReg(kX0, kX9, kX0, is64);
            break;
        case TokenKind::Slash:
        case TokenKind::Percent: {
            const uint32_t nzLbl = m_cb.newLabel();
            m_cb.cbnzLabel(kX0, nzLbl, is64);
            m_cb.brk0();
            m_cb.bindLabel(nzLbl);
            if (sgn) {
                const uint32_t divOkLbl = m_cb.newLabel();
                m_cb.movImm64(kX11, static_cast<uint64_t>(-1LL));
                m_cb.cmpReg(kX0, kX11, is64);
                m_cb.bCondLabel(kCondNe, divOkLbl);
                m_cb.movImm64(kX11, is64 ? 0x8000000000000000ULL : 0x80000000ULL);
                m_cb.cmpReg(kX9, kX11, is64);
                m_cb.bCondLabel(kCondNe, divOkLbl);
                m_cb.brk0();
                m_cb.bindLabel(divOkLbl);
            }
            if (op == TokenKind::Slash) {
                if (sgn) {
                    m_cb.sdivReg(kX0, kX9, kX0, is64);
                    emitNarrowRangeCheck(ltk);
                } else {
                    m_cb.udivReg(kX0, kX9, kX0, is64);
                }
            } else {
                if (sgn) {
                    m_cb.sdivReg(kX10, kX9, kX0, is64);
                } else {
                    m_cb.udivReg(kX10, kX9, kX0, is64);
                }
                m_cb.msubReg(kX0, kX10, kX0, kX9, is64);
            }
            break;
        }
        case TokenKind::Amp:
            m_cb.andReg(kX0, kX9, kX0, is64);
            break;
        case TokenKind::Pipe:
            m_cb.orrReg(kX0, kX9, kX0, is64);
            break;
        case TokenKind::Caret:
            m_cb.eorReg(kX0, kX9, kX0, is64);
            break;
        case TokenKind::Shl:
            m_cb.lslReg(kX0, kX9, kX0, is64);
            break;
        case TokenKind::Shr:
            if (sgn) {
                m_cb.asrReg(kX0, kX9, kX0, is64);
            } else {
                m_cb.lsrReg(kX0, kX9, kX0, is64);
            }
            break;
        case TokenKind::EqEq:
            m_cb.cmpReg(kX9, kX0, is64);
            m_cb.cset(kX0, kCondEq);
            return true;
        case TokenKind::BangEq:
            m_cb.cmpReg(kX9, kX0, is64);
            m_cb.cset(kX0, kCondNe);
            return true;
        case TokenKind::Lt:
            m_cb.cmpReg(kX9, kX0, is64);
            m_cb.cset(kX0, sgn ? kCondLt : kCondCc);
            return true;
        case TokenKind::LtEq:
            m_cb.cmpReg(kX9, kX0, is64);
            m_cb.cset(kX0, sgn ? kCondLe : kCondLs);
            return true;
        case TokenKind::Gt:
            m_cb.cmpReg(kX9, kX0, is64);
            m_cb.cset(kX0, sgn ? kCondGt : kCondHi);
            return true;
        case TokenKind::GtEq:
            m_cb.cmpReg(kX9, kX0, is64);
            m_cb.cset(kX0, sgn ? kCondGe : kCondCs);
            return true;
        default:
            fail(m_ast.spans[id], "unsupported binary operator in AArch64 lowering");
            return false;
        }
        emitNarrowScalar(ty);
        return true;
    }

    bool emitSimdBinary(NodeId id, TokenKind op, TypeId vecTy, NodeId lhs, NodeId rhs)
    {
        const auto& sv = m_sema.types.simdVecInfo(vecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));

        if (!emitExpr(lhs, true)) {
            return false;
        }
        m_cb.pushQ(kV0);
        if (!emitExpr(rhs, true)) {
            return false;
        }
        m_cb.popQ(kV1); // v1 = lhs, v0 = rhs

        // Bitwise operators work identically on any SIMD vector width.
        if (op == TokenKind::Amp) {
            m_cb.neonAnd16B(kV0, kV1, kV0);
            return true;
        }
        if (op == TokenKind::Pipe) {
            m_cb.neonOrr16B(kV0, kV1, kV0);
            return true;
        }
        if (op == TokenKind::Caret) {
            m_cb.neonEor16B(kV0, kV1, kV0);
            return true;
        }

        if (ek == TypeKind::F32) {
            switch (op) {
            case TokenKind::Plus:
                m_cb.neonFadd4S(kV0, kV1, kV0);
                return true;
            case TokenKind::Minus:
                m_cb.neonFsub4S(kV0, kV1, kV0);
                return true;
            case TokenKind::Star:
                m_cb.neonFmul4S(kV0, kV1, kV0);
                return true;
            case TokenKind::Slash:
                m_cb.neonFdiv4S(kV0, kV1, kV0);
                return true;
            case TokenKind::EqEq:
                m_cb.neonBinOp(0x4E20E400U, kV0, kV1, kV0); // fcmeq.4s
                return true;
            case TokenKind::BangEq:
                m_cb.neonBinOp(0x4E20E400U, kV0, kV1, kV0);
                m_cb.neonNot16B(kV0, kV0);
                return true;
            case TokenKind::Gt:
                m_cb.neonBinOp(0x6EA0E400U, kV0, kV1, kV0); // fcmgt.4s
                return true;
            case TokenKind::GtEq:
                m_cb.neonBinOp(0x6E20E400U, kV0, kV1, kV0); // fcmge.4s
                return true;
            case TokenKind::Lt:
                m_cb.neonBinOp(0x6EA0E400U, kV0, kV0, kV1); // fcmgt.4s(rhs, lhs)
                return true;
            case TokenKind::LtEq:
                m_cb.neonBinOp(0x6E20E400U, kV0, kV0, kV1); // fcmge.4s(rhs, lhs)
                return true;
            default:
                break;
            }
        } else if (ek == TypeKind::F64) {
            switch (op) {
            case TokenKind::Plus:
                m_cb.neonFadd2D(kV0, kV1, kV0);
                return true;
            case TokenKind::Minus:
                m_cb.neonFsub2D(kV0, kV1, kV0);
                return true;
            case TokenKind::Star:
                m_cb.neonFmul2D(kV0, kV1, kV0);
                return true;
            case TokenKind::Slash:
                m_cb.neonFdiv2D(kV0, kV1, kV0);
                return true;
            case TokenKind::EqEq:
                m_cb.neonBinOp(0x4E60E400U, kV0, kV1, kV0); // fcmeq.2d
                return true;
            case TokenKind::BangEq:
                m_cb.neonBinOp(0x4E60E400U, kV0, kV1, kV0);
                m_cb.neonNot16B(kV0, kV0);
                return true;
            case TokenKind::Gt:
                m_cb.neonBinOp(0x6EE0E400U, kV0, kV1, kV0); // fcmgt.2d
                return true;
            case TokenKind::GtEq:
                m_cb.neonBinOp(0x6E60E400U, kV0, kV1, kV0); // fcmge.2d
                return true;
            case TokenKind::Lt:
                m_cb.neonBinOp(0x6EE0E400U, kV0, kV0, kV1);
                return true;
            case TokenKind::LtEq:
                m_cb.neonBinOp(0x6E60E400U, kV0, kV0, kV1);
                return true;
            default:
                break;
            }
        } else if (ek == TypeKind::I32 || ek == TypeKind::U32) {
            const bool u = (ek == TypeKind::U32);
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                m_cb.neonAdd4S(kV0, kV1, kV0);
                return true;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                m_cb.neonSub4S(kV0, kV1, kV0);
                return true;
            case TokenKind::Star:
            case TokenKind::StarPercent:
                m_cb.neonMul4S(kV0, kV1, kV0);
                return true;
            case TokenKind::EqEq:
                m_cb.neonBinOp(0x6EA08C00U, kV0, kV1, kV0);
                return true;
            case TokenKind::BangEq:
                m_cb.neonBinOp(0x6EA08C00U, kV0, kV1, kV0);
                m_cb.neonNot16B(kV0, kV0);
                return true;
            case TokenKind::Gt:
                m_cb.neonBinOp(u ? 0x6EA03400U : 0x4EA03400U, kV0, kV1, kV0);
                return true;
            case TokenKind::GtEq:
                m_cb.neonBinOp(u ? 0x6EA03C00U : 0x4EA03C00U, kV0, kV1, kV0);
                return true;
            case TokenKind::Lt:
                m_cb.neonBinOp(u ? 0x6EA03400U : 0x4EA03400U, kV0, kV0, kV1);
                return true;
            case TokenKind::LtEq:
                m_cb.neonBinOp(u ? 0x6EA03C00U : 0x4EA03C00U, kV0, kV0, kV1);
                return true;
            default:
                break;
            }
        } else if (ek == TypeKind::I64 || ek == TypeKind::U64) {
            const bool u = (ek == TypeKind::U64);
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                m_cb.neonAdd2D(kV0, kV1, kV0);
                return true;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                m_cb.neonSub2D(kV0, kV1, kV0);
                return true;
            case TokenKind::EqEq:
                m_cb.neonBinOp(0x6EE08C00U, kV0, kV1, kV0);
                return true;
            case TokenKind::BangEq:
                m_cb.neonBinOp(0x6EE08C00U, kV0, kV1, kV0);
                m_cb.neonNot16B(kV0, kV0);
                return true;
            case TokenKind::Gt:
                m_cb.neonBinOp(u ? 0x6EE03400U : 0x4EE03400U, kV0, kV1, kV0);
                return true;
            case TokenKind::GtEq:
                m_cb.neonBinOp(u ? 0x6EE03C00U : 0x4EE03C00U, kV0, kV1, kV0);
                return true;
            case TokenKind::Lt:
                m_cb.neonBinOp(u ? 0x6EE03400U : 0x4EE03400U, kV0, kV0, kV1);
                return true;
            case TokenKind::LtEq:
                m_cb.neonBinOp(u ? 0x6EE03C00U : 0x4EE03C00U, kV0, kV0, kV1);
                return true;
            default:
                break;
            }
        } else if (ek == TypeKind::I16 || ek == TypeKind::U16) {
            const bool u = (ek == TypeKind::U16);
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                m_cb.neonAdd8H(kV0, kV1, kV0);
                return true;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                m_cb.neonSub8H(kV0, kV1, kV0);
                return true;
            case TokenKind::Star:
            case TokenKind::StarPercent:
                m_cb.neonMul8H(kV0, kV1, kV0);
                return true;
            case TokenKind::EqEq:
                m_cb.neonBinOp(0x6E608C00U, kV0, kV1, kV0);
                return true;
            case TokenKind::BangEq:
                m_cb.neonBinOp(0x6E608C00U, kV0, kV1, kV0);
                m_cb.neonNot16B(kV0, kV0);
                return true;
            case TokenKind::Gt:
                m_cb.neonBinOp(u ? 0x6E603400U : 0x4E603400U, kV0, kV1, kV0);
                return true;
            case TokenKind::GtEq:
                m_cb.neonBinOp(u ? 0x6E603C00U : 0x4E603C00U, kV0, kV1, kV0);
                return true;
            case TokenKind::Lt:
                m_cb.neonBinOp(u ? 0x6E603400U : 0x4E603400U, kV0, kV0, kV1);
                return true;
            case TokenKind::LtEq:
                m_cb.neonBinOp(u ? 0x6E603C00U : 0x4E603C00U, kV0, kV0, kV1);
                return true;
            default:
                break;
            }
        } else if (ek == TypeKind::U8 || ek == TypeKind::I8) {
            const bool u = (ek == TypeKind::U8);
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                m_cb.neonAdd16B(kV0, kV1, kV0);
                return true;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                m_cb.neonSub16B(kV0, kV1, kV0);
                return true;
            case TokenKind::EqEq:
                m_cb.neonBinOp(0x6E208C00U, kV0, kV1, kV0);
                return true;
            case TokenKind::BangEq:
                m_cb.neonBinOp(0x6E208C00U, kV0, kV1, kV0);
                m_cb.neonNot16B(kV0, kV0);
                return true;
            case TokenKind::Gt:
                m_cb.neonBinOp(u ? 0x6E203400U : 0x4E203400U, kV0, kV1, kV0);
                return true;
            case TokenKind::GtEq:
                m_cb.neonBinOp(u ? 0x6E203C00U : 0x4E203C00U, kV0, kV1, kV0);
                return true;
            case TokenKind::Lt:
                m_cb.neonBinOp(u ? 0x6E203400U : 0x4E203400U, kV0, kV0, kV1);
                return true;
            case TokenKind::LtEq:
                m_cb.neonBinOp(u ? 0x6E203C00U : 0x4E203C00U, kV0, kV0, kV1);
                return true;
            default:
                break;
            }
        }

        fail(m_ast.spans[id], "unsupported NEON SIMD operator in AArch64 lowering");
        return false;
    }

    bool emitIf(NodeId id, bool wantValue)
    {
        if (!emitExpr(m_ast.a[id], true)) {
            return false;
        }
        const uint32_t elseLbl = m_cb.newLabel();
        const uint32_t endLbl = m_cb.newLabel();
        m_cb.cbzLabel(kX0, elseLbl, false);

        if (!emitExpr(m_ast.b[id], wantValue)) {
            return false;
        }
        if (m_ast.c[id] != kInvalidNode) {
            m_cb.bLabel(endLbl);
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
        m_loops.push_back(LoopTarget{m_ast.names[id], brkLbl, topLbl, m_cb.pushedBytes, m_cleanups.size()});
        if (!emitExpr(m_ast.a[id], false)) {
            m_loops.pop_back();
            return false;
        }
        m_loops.pop_back();
        m_cb.bLabel(topLbl);
        m_cb.bindLabel(brkLbl);
        return true;
    }

    void emitTableGrow(uint32_t tblPtrSlot, TypeId tblTy, uint8_t newCapReg)
    {
        const auto& ti = m_sema.types.tableInfo(tblTy);
        m_needRtAlloc = true;
        const uint32_t oldCapSlot = allocStackSlot(8U, 16U);
        const uint32_t newCapSlot = allocStackSlot(8U, 16U);
        m_cb.computeFpAddr(kX16, newCapSlot);
        m_cb.str64(newCapReg, kX16, 0U);
        m_cb.computeFpAddr(kX16, tblPtrSlot);
        m_cb.ldr64(kX9, kX16, 0U);
        m_cb.ldr64(kX10, kX9, 8U); // old cap
        m_cb.computeFpAddr(kX16, oldCapSlot);
        m_cb.str64(kX10, kX16, 0U);

        // Helper to realloc one pointer field at `fieldOff` of element size `elemSz`.
        auto reallocField = [&](uint32_t fieldOff, uint32_t elemSz, bool zeroTail) {
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.ldr64(kX0, kX9, fieldOff); // old ptr
            m_cb.computeFpAddr(kX16, oldCapSlot);
            m_cb.ldr64(kX1, kX16, 0U);
            m_cb.movImm64(kX10, elemSz);
            m_cb.mulReg(kX1, kX1, kX10, true); // old_size
            m_cb.computeFpAddr(kX16, newCapSlot);
            m_cb.ldr64(kX2, kX16, 0U);
            m_cb.mulReg(kX2, kX2, kX10, true); // new_size
            m_cb.movz(kX3, 16U, 0U, true); // align
            m_cb.blLabel(m_rtReallocLabel);
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.str64(kX0, kX9, fieldOff);
            if (zeroTail) {
                // Zero [oldCap*elemSz .. newCap*elemSz)
                m_cb.computeFpAddr(kX16, oldCapSlot);
                m_cb.ldr64(kX10, kX16, 0U);
                m_cb.computeFpAddr(kX16, newCapSlot);
                m_cb.ldr64(kX11, kX16, 0U);
                m_cb.subReg(kX11, kX11, kX10, true);
                m_cb.movImm64(kX12, elemSz);
                m_cb.mulReg(kX10, kX10, kX12, true);
                m_cb.mulReg(kX11, kX11, kX12, true);
                m_cb.addReg(kX9, kX0, kX10, true);
                const uint32_t zTop = m_cb.newLabel();
                const uint32_t zDone = m_cb.newLabel();
                m_cb.bindLabel(zTop);
                m_cb.cbzLabel(kX11, zDone, true);
                m_cb.str8(kXzr, kX9, 0U);
                m_cb.addImm12(kX9, kX9, 1U, true);
                m_cb.subImm12(kX11, kX11, 1U, true);
                m_cb.bLabel(zTop);
                m_cb.bindLabel(zDone);
            }
        };

        reallocField(32U, 4U, true); // _gen
        reallocField(40U, 1U, true); // _alive
        for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
            reallocField(static_cast<uint32_t>(72U + ci * 8U), typeSize(ti.cols[ci].type), false);
        }

        // Update tbl.cap = newCap.
        m_cb.computeFpAddr(kX16, tblPtrSlot);
        m_cb.ldr64(kX9, kX16, 0U);
        m_cb.computeFpAddr(kX16, newCapSlot);
        m_cb.ldr64(kX10, kX16, 0U);
        m_cb.str64(kX10, kX9, 8U);
    }

    bool emitSimdCall(NodeId id, TargetKind tk, uint32_t target, TypeId ty, uint32_t argStart, uint32_t argCount)
    {
        const TypeId vecTy = unwrapDistinct(static_cast<TypeId>(target));
        const TypeId resVecTy = isSimdVec(vecTy) ? vecTy : ty;
        const auto& sv = m_sema.types.simdVecInfo(resVecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));

        if (tk == TargetKind::SimdSplat) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            if (ek == TypeKind::F32) {
                m_cb.neonDup4SFloat(kV0, kV0);
                return true;
            }
            if (ek == TypeKind::F64) {
                m_cb.neonDup2DFloat(kV0, kV0);
                return true;
            }
            if (ek == TypeKind::I32 || ek == TypeKind::U32) {
                m_cb.neonDup4SGp(kV0, kX0);
                return true;
            }
            if (ek == TypeKind::I64 || ek == TypeKind::U64) {
                m_cb.neonDup2DGp(kV0, kX0);
                return true;
            }
            if (ek == TypeKind::I16 || ek == TypeKind::U16) {
                m_cb.neonDup8HGp(kV0, kX0);
                return true;
            }
            if (ek == TypeKind::U8 || ek == TypeKind::I8) {
                m_cb.neonDup16BGp(kV0, kX0);
                return true;
            }
            fail(m_ast.spans[id], "unsupported NEON splat type");
            return false;
        }

        if (tk == TargetKind::SimdNew) {
            m_cb.subImm12(kSp, kSp, 16U, true);
            m_cb.pushedBytes += 16U;
            m_cb.str64(kXzr, kSp, 0U);
            m_cb.str64(kXzr, kSp, 8U);
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                m_cb.ldrQ(kV2, kSp, 0U);
                if (ek == TypeKind::F32) {
                    m_cb.neonInsLane32Fp(kV2, static_cast<uint8_t>(i), kV0);
                } else if (ek == TypeKind::F64) {
                    m_cb.neonInsLane64Fp(kV2, static_cast<uint8_t>(i), kV0);
                } else if (ek == TypeKind::I32 || ek == TypeKind::U32) {
                    m_cb.neonInsLane32Gp(kV2, static_cast<uint8_t>(i), kX0);
                } else if (ek == TypeKind::I64 || ek == TypeKind::U64) {
                    m_cb.neonInsLane64Gp(kV2, static_cast<uint8_t>(i), kX0);
                } else if (ek == TypeKind::I16 || ek == TypeKind::U16) {
                    m_cb.neonInsLane16Gp(kV2, static_cast<uint8_t>(i), kX0);
                } else if (ek == TypeKind::U8 || ek == TypeKind::I8) {
                    m_cb.neonInsLane8Gp(kV2, static_cast<uint8_t>(i), kX0);
                } else {
                    fail(m_ast.spans[id], "unsupported NEON vec.new element type");
                    return false;
                }
                m_cb.strQ(kV2, kSp, 0U);
            }
            m_cb.ldrQ(kV0, kSp, 0U);
            m_cb.addImm12(kSp, kSp, 16U, true);
            m_cb.pushedBytes -= 16U;
            return true;
        }

        if (tk == TargetKind::SimdLoad) {
            const NodeId srcExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId offExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const uint32_t elemSz = typeSize(sv.elem);
            const TypeId srcTy = unwrapDistinct(m_sema.nodeTypes[srcExpr]);
            if (m_sema.types.kindOf(srcTy) == TypeKind::ViewSlice || m_sema.types.kindOf(srcTy) == TypeKind::Str) {
                if (!emitExpr(srcExpr, true)) {
                    return false;
                }
                m_cb.pushGp(kX0);
                if (!emitExpr(offExpr, true)) {
                    return false;
                }
                m_cb.popGp(kX9);
                m_cb.ldr64(kX10, kX9, 8U); // len
                m_cb.movImm64(kX11, sv.lanes);
                m_cb.cmpReg(kX10, kX11, true);
                const uint32_t lenOkLbl = m_cb.newLabel();
                m_cb.bCondLabel(kCondCs, lenOkLbl);
                m_cb.emit32(0xD4200020U);
                m_cb.bindLabel(lenOkLbl);
                m_cb.subReg(kX10, kX10, kX11, true); // len - lanes
                m_cb.cmpReg(kX0, kX10, true);
                const uint32_t okLbl = m_cb.newLabel();
                m_cb.bCondLabel(kCondLs, okLbl);
                m_cb.emit32(0xD4200020U);
                m_cb.bindLabel(okLbl);
                m_cb.ldr64(kX9, kX9, 0U); // data ptr
            } else {
                if (!emitPlaceAddr(srcExpr, kX9)) {
                    return false;
                }
                m_cb.pushGp(kX9);
                if (!emitExpr(offExpr, true)) {
                    return false;
                }
                m_cb.popGp(kX9);
                if (m_sema.types.kindOf(srcTy) == TypeKind::Array) {
                    const auto& ai = m_sema.types.arrayInfo(srcTy);
                    if (sv.lanes > ai.length) {
                        m_cb.emit32(0xD4200020U);
                    } else {
                        const uint32_t okLbl = m_cb.newLabel();
                        m_cb.movImm64(kX10, ai.length - sv.lanes);
                        m_cb.cmpReg(kX0, kX10, true);
                        m_cb.bCondLabel(kCondLs, okLbl);
                        m_cb.emit32(0xD4200020U);
                        m_cb.bindLabel(okLbl);
                    }
                }
            }
            m_cb.movImm64(kX10, elemSz);
            m_cb.mulReg(kX0, kX0, kX10, true);
            m_cb.addReg(kX16, kX9, kX0, true);
            loadTypedFromAddr(kX16, resVecTy);
            return true;
        }

        if (tk == TargetKind::SimdStore) {
            const NodeId dstExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId offExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const NodeId valExpr = m_ast.a[m_ast.listPool[argStart + 2U]];
            const uint32_t elemSz = typeSize(sv.elem);
            const TypeId dstTy = unwrapDistinct(m_sema.nodeTypes[dstExpr]);
            const bool isSlice = (m_sema.types.kindOf(dstTy) == TypeKind::ViewSlice);
            if (isSlice) {
                if (!emitExpr(dstExpr, true)) {
                    return false;
                }
                m_cb.pushGp(kX0);
            } else {
                if (!emitPlaceAddr(dstExpr, kX9)) {
                    return false;
                }
                m_cb.pushGp(kX9);
            }
            if (!emitExpr(offExpr, true)) {
                return false;
            }
            m_cb.pushGp(kX0);
            if (!emitExpr(valExpr, true)) {
                return false;
            }
            m_cb.popGp(kX10); // off
            m_cb.popGp(kX9); // base / slice ptr
            if (isSlice) {
                m_cb.ldr64(kX11, kX9, 8U); // len
                m_cb.movImm64(kX12, sv.lanes);
                m_cb.cmpReg(kX11, kX12, true);
                const uint32_t lenOkLbl = m_cb.newLabel();
                m_cb.bCondLabel(kCondCs, lenOkLbl);
                m_cb.emit32(0xD4200020U);
                m_cb.bindLabel(lenOkLbl);
                m_cb.subReg(kX11, kX11, kX12, true); // len - lanes
                m_cb.cmpReg(kX10, kX11, true);
                const uint32_t okLbl = m_cb.newLabel();
                m_cb.bCondLabel(kCondLs, okLbl);
                m_cb.emit32(0xD4200020U);
                m_cb.bindLabel(okLbl);
                m_cb.ldr64(kX9, kX9, 0U);
            } else if (m_sema.types.kindOf(dstTy) == TypeKind::Array) {
                const auto& ai = m_sema.types.arrayInfo(dstTy);
                if (sv.lanes > ai.length) {
                    m_cb.emit32(0xD4200020U);
                } else {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.movImm64(kX11, ai.length - sv.lanes);
                    m_cb.cmpReg(kX10, kX11, true);
                    m_cb.bCondLabel(kCondLs, okLbl);
                    m_cb.emit32(0xD4200020U);
                    m_cb.bindLabel(okLbl);
                }
            }
            m_cb.movImm64(kX11, elemSz);
            m_cb.mulReg(kX10, kX10, kX11, true);
            m_cb.addReg(kX16, kX9, kX10, true);
            storeTypedToAddr(kX16, resVecTy);
            return true;
        }

        if (tk == TargetKind::SimdFma) {
            // fma(a, b, c) = a * b + c -> FMLA vd, vn, vm does vd = vd + vn * vm
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.pushQ(kV0);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.pushQ(kV0);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            m_cb.popQ(kV2); // b
            m_cb.popQ(kV1); // a; v0 = c
            if (ek == TypeKind::F32) {
                m_cb.neonFmla4S(kV0, kV1, kV2);
                return true;
            }
            if (ek == TypeKind::F64) {
                m_cb.neonFmla2D(kV0, kV1, kV2);
                return true;
            }
            fail(m_ast.spans[id], "unsupported NEON fma element type");
            return false;
        }

        if (tk == TargetKind::SimdMin || tk == TargetKind::SimdMax) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.pushQ(kV0);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.popQ(kV1); // v1 = a, v0 = b
            const bool isMin = (tk == TargetKind::SimdMin);
            if (ek == TypeKind::F32) {
                if (isMin) {
                    m_cb.neonFmin4S(kV0, kV1, kV0);
                } else {
                    m_cb.neonFmax4S(kV0, kV1, kV0);
                }
                return true;
            }
            if (ek == TypeKind::F64) {
                if (isMin) {
                    m_cb.neonFmin2D(kV0, kV1, kV0);
                } else {
                    m_cb.neonFmax2D(kV0, kV1, kV0);
                }
                return true;
            }
            if (ek == TypeKind::I32 || ek == TypeKind::U32) {
                const uint32_t op = isMin ? (ek == TypeKind::U32 ? 0x6EA06C00U : 0x4EA06C00U)
                                          : (ek == TypeKind::U32 ? 0x6EA06400U : 0x4EA06400U);
                m_cb.neonBinOp(op, kV0, kV1, kV0);
                return true;
            }
            if (ek == TypeKind::I16 || ek == TypeKind::U16) {
                const uint32_t op = isMin ? (ek == TypeKind::U16 ? 0x6E606C00U : 0x4E606C00U)
                                          : (ek == TypeKind::U16 ? 0x6E606400U : 0x4E606400U);
                m_cb.neonBinOp(op, kV0, kV1, kV0);
                return true;
            }
            if (ek == TypeKind::I8 || ek == TypeKind::U8) {
                const uint32_t op = isMin ? (ek == TypeKind::U8 ? 0x6E206C00U : 0x4E206C00U)
                                          : (ek == TypeKind::U8 ? 0x6E206400U : 0x4E206400U);
                m_cb.neonBinOp(op, kV0, kV1, kV0);
                return true;
            }
            // I64/U64 fallback via compare + BSL.
            const uint32_t cmpOp = isMin ? (ek == TypeKind::U64 ? 0x6EE03400U : 0x4EE03400U)
                                         : (ek == TypeKind::U64 ? 0x6EE03400U : 0x4EE03400U);
            if (isMin) {
                m_cb.neonBinOp(cmpOp, kV2, kV0, kV1); // v2 = (b > a)
            } else {
                m_cb.neonBinOp(cmpOp, kV2, kV1, kV0); // v2 = (a > b)
            }
            m_cb.neonBsl16B(kV2, kV1, kV0);
            m_cb.neonOrr16B(kV0, kV2, kV2);
            return true;
        }

        if (tk == TargetKind::SimdAbs || tk == TargetKind::SimdSqrt || tk == TargetKind::SimdFloor
            || tk == TargetKind::SimdCeil || tk == TargetKind::SimdRound || tk == TargetKind::SimdTrunc) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            if (tk == TargetKind::SimdAbs) {
                if (ek == TypeKind::F32) {
                    m_cb.neonFabs4S(kV0, kV0);
                } else if (ek == TypeKind::F64) {
                    m_cb.neonFabs2D(kV0, kV0);
                } else if (ek == TypeKind::I32) {
                    m_cb.neonUnOp(0x4EA0B800U, kV0, kV0);
                } else if (ek == TypeKind::I16) {
                    m_cb.neonUnOp(0x4E60B800U, kV0, kV0);
                } else if (ek == TypeKind::I8) {
                    m_cb.neonUnOp(0x4E20B800U, kV0, kV0);
                } else if (ek == TypeKind::I64) {
                    m_cb.neonUnOp(0x4EE0B800U, kV0, kV0);
                }
                return true;
            }
            if (tk == TargetKind::SimdSqrt) {
                if (ek == TypeKind::F32) {
                    m_cb.neonFsqrt4S(kV0, kV0);
                    return true;
                }
                if (ek == TypeKind::F64) {
                    m_cb.neonFsqrt2D(kV0, kV0);
                    return true;
                }
            }
            if (ek == TypeKind::F32) {
                const uint32_t op = (tk == TargetKind::SimdFloor) ? 0x4E219800U
                    : (tk == TargetKind::SimdCeil)                ? 0x4EA18800U
                    : (tk == TargetKind::SimdRound)               ? 0x6E218800U
                                                                  : 0x4EA19800U;
                m_cb.neonFrint4S(kV0, kV0, op);
                return true;
            }
            if (ek == TypeKind::F64) {
                const uint32_t op = (tk == TargetKind::SimdFloor) ? 0x4E619800U
                    : (tk == TargetKind::SimdCeil)                ? 0x4EE18800U
                    : (tk == TargetKind::SimdRound)               ? 0x6E618800U
                                                                  : 0x4EE19800U;
                m_cb.neonFrint4S(kV0, kV0, op);
                return true;
            }
            fail(m_ast.spans[id], "unsupported NEON unary math op");
            return false;
        }

        if (tk == TargetKind::SimdSelect) {
            // select(mask, a, b): lane-wise (mask != 0) ? a : b -> BSL works on all-1s/all-0s masks.
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.pushQ(kV0);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.pushQ(kV0);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            m_cb.popQ(kV1); // a
            m_cb.popQ(kV2); // mask; v0 = b
            m_cb.neonBsl16B(kV2, kV1, kV0);
            m_cb.neonOrr16B(kV0, kV2, kV2);
            return true;
        }

        if (tk == TargetKind::SimdDot || tk == TargetKind::SimdSum || tk == TargetKind::SimdReduceMin
            || tk == TargetKind::SimdReduceMax) {
            if (tk == TargetKind::SimdDot) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                    return false;
                }
                m_cb.pushQ(kV0);
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                    return false;
                }
                m_cb.popQ(kV1);
                if (ek == TypeKind::F32) {
                    m_cb.neonFmul4S(kV0, kV1, kV0);
                } else if (ek == TypeKind::F64) {
                    m_cb.neonFmul2D(kV0, kV1, kV0);
                } else if (ek == TypeKind::I32 || ek == TypeKind::U32) {
                    m_cb.neonMul4S(kV0, kV1, kV0);
                } else if (ek == TypeKind::I16 || ek == TypeKind::U16) {
                    m_cb.neonMul8H(kV0, kV1, kV0);
                } else {
                    fail(m_ast.spans[id], "unsupported NEON dot element type");
                    return false;
                }
            } else {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                    return false;
                }
            }
            // Spill vector to stack and horizontally combine sv.lanes elements cleanly.
            const uint32_t tmpSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX16, tmpSlot);
            m_cb.strQ(kV0, kX16, 0U);
            const uint32_t elemSz = typeSize(sv.elem);
            const bool isFp = isFloat(sv.elem);
            const bool isFp64 = (ek == TypeKind::F64);
            const bool sgn = isSigned(sv.elem);
            const bool is64 = isInt64(sv.elem);
            loadTypedFromAddr(kX16, sv.elem); // lane 0 in X0 / V0
            for (uint32_t lane = 1U; lane < sv.lanes; ++lane) {
                m_cb.computeFpAddr(kX16, tmpSlot);
                if (isFp) {
                    if (isFp64) {
                        m_cb.ldrD(kV1, kX16, lane * elemSz);
                    } else {
                        m_cb.ldrS(kV1, kX16, lane * elemSz);
                    }
                    if (tk == TargetKind::SimdDot || tk == TargetKind::SimdSum) {
                        m_cb.fadd(kV0, kV0, kV1, isFp64);
                    } else if (tk == TargetKind::SimdReduceMin) {
                        if (isFp64) {
                            m_cb.neonFmin2D(kV0, kV0, kV1);
                        } else {
                            m_cb.neonFmin4S(kV0, kV0, kV1);
                        }
                    } else {
                        if (isFp64) {
                            m_cb.neonFmax2D(kV0, kV0, kV1);
                        } else {
                            m_cb.neonFmax4S(kV0, kV0, kV1);
                        }
                    }
                } else {
                    if (elemSz == 1U) {
                        m_cb.ldr8(kX9, kX16, lane);
                        if (sgn) {
                            m_cb.sxtb(kX9, kX9);
                        }
                    } else if (elemSz == 2U) {
                        m_cb.ldr16(kX9, kX16, lane * 2U);
                        if (sgn) {
                            m_cb.sxth(kX9, kX9);
                        }
                    } else if (elemSz == 4U) {
                        m_cb.ldr32(kX9, kX16, lane * 4U);
                        if (sgn) {
                            m_cb.sxtw(kX9, kX9);
                        }
                    } else {
                        m_cb.ldr64(kX9, kX16, lane * 8U);
                    }
                    if (tk == TargetKind::SimdDot || tk == TargetKind::SimdSum) {
                        m_cb.addReg(kX0, kX0, kX9, is64);
                    } else if (tk == TargetKind::SimdReduceMin) {
                        m_cb.cmpReg(kX9, kX0, is64);
                        m_cb.csel(kX0, kX9, kX0, sgn ? kCondLt : kCondCc, is64);
                    } else {
                        m_cb.cmpReg(kX9, kX0, is64);
                        m_cb.csel(kX0, kX9, kX0, sgn ? kCondGt : kCondHi, is64);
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
            const uint32_t tmpSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX16, tmpSlot);
            m_cb.strQ(kV0, kX16, 0U);
            const uint32_t elemSz = typeSize(sv.elem);
            m_cb.movz(kX0, 0U, 0U, true);
            for (uint32_t lane = 0U; lane < sv.lanes; ++lane) {
                m_cb.computeFpAddr(kX16, tmpSlot);
                if (elemSz == 1U) {
                    m_cb.ldr8(kX9, kX16, lane);
                } else if (elemSz == 2U) {
                    m_cb.ldr16(kX9, kX16, lane * 2U);
                } else if (elemSz == 4U) {
                    m_cb.ldr32(kX9, kX16, lane * 4U);
                } else {
                    m_cb.ldr64(kX9, kX16, lane * 8U);
                }
                if (tk == TargetKind::SimdBitmask) {
                    const uint32_t shiftAmt = (elemSz * 8U) - 1U;
                    m_cb.movImm64(kX10, shiftAmt);
                    m_cb.lsrReg(kX9, kX9, kX10, true);
                    m_cb.movz(kX10, 1U, 0U, true);
                    m_cb.andReg(kX9, kX9, kX10, true);
                } else {
                    m_cb.cmpImm12(kX9, 0U, true);
                    m_cb.cset(kX9, kCondNe, true);
                }
                if (lane > 0U) {
                    m_cb.movImm64(kX10, lane);
                    m_cb.lslReg(kX9, kX9, kX10, true);
                }
                m_cb.orrReg(kX0, kX0, kX9, true);
            }
            if (tk == TargetKind::SimdAny) {
                m_cb.cmpImm12(kX0, 0U, true);
                m_cb.cset(kX0, kCondNe, false);
            } else if (tk == TargetKind::SimdAll) {
                const uint64_t allMask = (sv.lanes >= 64U) ? ~0ULL : ((1ULL << sv.lanes) - 1ULL);
                m_cb.movImm64(kX10, allMask);
                m_cb.cmpReg(kX0, kX10, true);
                m_cb.cset(kX0, kCondEq, false);
            }
            return true;
        }

        if (tk == TargetKind::SimdExtract) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const uint32_t tmpSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX16, tmpSlot);
            m_cb.strQ(kV0, kX16, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.movImm64(kX10, sv.lanes);
            m_cb.cmpReg(kX0, kX10, true);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.bCondLabel(kCondCc, okLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
            m_cb.movImm64(kX10, typeSize(sv.elem));
            m_cb.mulReg(kX0, kX0, kX10, true);
            m_cb.computeFpAddr(kX16, tmpSlot);
            m_cb.addReg(kX16, kX16, kX0, true);
            loadTypedFromAddr(kX16, sv.elem);
            return true;
        }

        if (tk == TargetKind::SimdInsert) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const uint32_t tmpSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX16, tmpSlot);
            m_cb.strQ(kV0, kX16, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.movImm64(kX10, sv.lanes);
            m_cb.cmpReg(kX0, kX10, true);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.bCondLabel(kCondCc, okLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
            m_cb.pushGp(kX0);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            m_cb.popGp(kX9);
            m_cb.movImm64(kX10, typeSize(sv.elem));
            m_cb.mulReg(kX9, kX9, kX10, true);
            m_cb.computeFpAddr(kX16, tmpSlot);
            m_cb.addReg(kX16, kX16, kX9, true);
            storeTypedToAddr(kX16, sv.elem);
            m_cb.computeFpAddr(kX16, tmpSlot);
            m_cb.ldrQ(kV0, kX16, 0U);
            return true;
        }

        fail(m_ast.spans[id], "unsupported NEON SIMD call in AArch64 lowering");
        return false;
    }

    bool emitTableCall(NodeId id, TargetKind tk, uint32_t target, TypeId ty, uint32_t argStart)
    {
        if (tk == TargetKind::TableNew) {
            m_needRtAlloc = true;
            const TypeId tblTy = unwrapDistinct(ty);
            const auto& ti = m_sema.types.tableInfo(tblTy);
            const uint32_t tblSlot = allocStackSlot(typeSize(tblTy), 16U);
            m_cb.computeFpAddr(kX15, tblSlot);
            emitMemzeroConst(kX15, typeSize(tblTy));
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            const uint32_t capSlot = allocStackSlot(8U, 16U);
            m_cb.computeFpAddr(kX16, capSlot);
            m_cb.str64(kX0, kX16, 0U);
            const uint32_t zeroCapLbl = m_cb.newLabel();
            m_cb.cbzLabel(kX0, zeroCapLbl, true);

            // tbl.cap = cap, tbl._free_cap = cap
            m_cb.computeFpAddr(kX16, tblSlot);
            m_cb.str64(kX0, kX16, 8U);
            m_cb.str64(kX0, kX16, 64U);

            auto allocCol = [&](uint32_t fieldOff, uint32_t elemSz, bool zeroAll) {
                m_cb.computeFpAddr(kX16, capSlot);
                m_cb.ldr64(kX0, kX16, 0U);
                m_cb.movImm64(kX10, elemSz);
                m_cb.mulReg(kX0, kX0, kX10, true);
                m_cb.movz(kX1, 16U, 0U, true);
                m_cb.blLabel(m_rtAllocLabel);
                m_cb.computeFpAddr(kX16, tblSlot);
                m_cb.str64(kX0, kX16, fieldOff);
                if (zeroAll) {
                    m_cb.computeFpAddr(kX16, capSlot);
                    m_cb.ldr64(kX11, kX16, 0U);
                    m_cb.movImm64(kX10, elemSz);
                    m_cb.mulReg(kX11, kX11, kX10, true);
                    m_cb.movReg(kX9, kX0, true);
                    const uint32_t zt = m_cb.newLabel();
                    const uint32_t zd = m_cb.newLabel();
                    m_cb.bindLabel(zt);
                    m_cb.cbzLabel(kX11, zd, true);
                    m_cb.str8(kXzr, kX9, 0U);
                    m_cb.addImm12(kX9, kX9, 1U, true);
                    m_cb.subImm12(kX11, kX11, 1U, true);
                    m_cb.bLabel(zt);
                    m_cb.bindLabel(zd);
                }
            };
            allocCol(32U, 4U, true); // _gen
            allocCol(40U, 1U, true); // _alive
            allocCol(48U, 4U, false); // _free
            for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
                allocCol(static_cast<uint32_t>(72U + ci * 8U), typeSize(ti.cols[ci].type), false);
            }
            m_cb.bindLabel(zeroCapLbl);
            m_cb.computeFpAddr(kX0, tblSlot);
            return true;
        }

        if (tk == TargetKind::TableLen || tk == TargetKind::TableCapacity || tk == TargetKind::TableIsEmpty) {
            const NodeId tblNode = m_ast.a[m_ast.listPool[argStart]];
            if (!emitPlaceAddr(tblNode, kX16)) {
                return false;
            }
            if (tk == TargetKind::TableCapacity) {
                m_cb.ldr64(kX0, kX16, 8U);
            } else if (tk == TargetKind::TableLen) {
                m_cb.ldr64(kX0, kX16, 24U);
            } else {
                m_cb.ldr64(kX9, kX16, 24U);
                m_cb.cmpImm12(kX9, 0U, true);
                m_cb.cset(kX0, kCondEq, false);
            }
            return true;
        }

        if (tk == TargetKind::TableClear) {
            const NodeId tblNode = m_ast.a[m_ast.listPool[argStart]];
            if (!emitPlaceAddr(tblNode, kX16)) {
                return false;
            }
            m_cb.str64(kXzr, kX16, 0U); // len = 0
            m_cb.str64(kXzr, kX16, 24U); // _alive_count = 0
            m_cb.str64(kXzr, kX16, 56U); // _free_len = 0
            m_cb.ldr64(kX9, kX16, 16U);
            m_cb.addImm12(kX9, kX9, 1U, true);
            m_cb.str64(kX9, kX16, 16U); // epoch++
            return true;
        }

        if (tk == TargetKind::TableReserve) {
            const NodeId tblNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId exNode = m_ast.a[m_ast.listPool[argStart + 1U]];
            const TypeId tblTy = unwrapDistinct(static_cast<TypeId>(target));
            const uint32_t tblPtrSlot = allocStackSlot(8U, 16U);
            if (!emitPlaceAddr(tblNode, kX9)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.str64(kX9, kX16, 0U);
            if (!emitExpr(exNode, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.ldr64(kX10, kX9, 0U); // len
            m_cb.addReg(kX10, kX10, kX0, true); // need = len + extra
            m_cb.ldr64(kX11, kX9, 8U); // cap
            const uint32_t doneLbl = m_cb.newLabel();
            m_cb.cmpReg(kX10, kX11, true);
            m_cb.bCondLabel(kCondLs, doneLbl);
            // newCap = max(cap * 2, need, 4)
            m_cb.addReg(kX11, kX11, kX11, true);
            m_cb.cmpReg(kX11, kX10, true);
            m_cb.csel(kX11, kX10, kX11, kCondCc, true);
            m_cb.movImm64(kX12, 4U);
            m_cb.cmpReg(kX11, kX12, true);
            m_cb.csel(kX11, kX12, kX11, kCondCc, true);
            emitTableGrow(tblPtrSlot, tblTy, kX11);
            m_cb.bindLabel(doneLbl);
            return true;
        }

        if (tk == TargetKind::TableInsert || tk == TargetKind::TablePush) {
            const NodeId tblNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId rowNode = m_ast.a[m_ast.listPool[argStart + 1U]];
            const TypeId tblTy = unwrapDistinct(static_cast<TypeId>(target));
            const TypeId rowTy = unwrapDistinct(m_sema.nodeTypes[rowNode]);
            const auto& ti = m_sema.types.tableInfo(tblTy);

            const uint32_t tblPtrSlot = allocStackSlot(8U, 16U);
            if (!emitPlaceAddr(tblNode, kX9)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.str64(kX9, kX16, 0U);

            const uint32_t rowSlot = allocStackSlot(typeSize(rowTy), std::max<uint32_t>(typeAlign(rowTy), 16U));
            if (!emitExprIntoSlot(rowNode, rowSlot, rowTy)) {
                return false;
            }

            const uint32_t slotIdxSlot = allocStackSlot(8U, 16U);
            const uint32_t haveSlotLbl = m_cb.newLabel();
            const uint32_t appendLbl = m_cb.newLabel();
            if (tk == TargetKind::TableInsert) {
                m_cb.computeFpAddr(kX16, tblPtrSlot);
                m_cb.ldr64(kX9, kX16, 0U);
                m_cb.ldr64(kX10, kX9, 56U); // _free_len
                m_cb.cbzLabel(kX10, appendLbl, true);
                m_cb.subImm12(kX10, kX10, 1U, true);
                m_cb.str64(kX10, kX9, 56U);
                m_cb.ldr64(kX11, kX9, 48U); // _free
                m_cb.movImm64(kX12, 4U);
                m_cb.mulReg(kX10, kX10, kX12, true);
                m_cb.addReg(kX11, kX11, kX10, true);
                m_cb.ldr32(kX10, kX11, 0U); // reused slot
                m_cb.computeFpAddr(kX16, slotIdxSlot);
                m_cb.str64(kX10, kX16, 0U);
                m_cb.bLabel(haveSlotLbl);
            }

            m_cb.bindLabel(appendLbl);
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.ldr64(kX10, kX9, 0U); // len
            m_cb.ldr64(kX11, kX9, 8U); // cap
            const uint32_t capOkLbl = m_cb.newLabel();
            m_cb.cmpReg(kX10, kX11, true);
            m_cb.bCondLabel(kCondCc, capOkLbl);
            // Grow: newCap = cap == 0 ? 4 : cap * 2
            m_cb.addReg(kX11, kX11, kX11, true);
            m_cb.movImm64(kX12, 4U);
            m_cb.cmpReg(kX11, kX12, true);
            m_cb.csel(kX11, kX12, kX11, kCondCc, true);
            emitTableGrow(tblPtrSlot, tblTy, kX11);
            m_cb.bindLabel(capOkLbl);

            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.ldr64(kX10, kX9, 0U); // slot = len
            m_cb.computeFpAddr(kX16, slotIdxSlot);
            m_cb.str64(kX10, kX16, 0U);
            m_cb.addImm12(kX10, kX10, 1U, true);
            m_cb.str64(kX10, kX9, 0U); // len++

            m_cb.bindLabel(haveSlotLbl);
            // Update _gen[slot], _alive[slot] = 1, _alive_count++, epoch++.
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX16, slotIdxSlot);
            m_cb.ldr64(kX10, kX16, 0U); // slot

            m_cb.ldr64(kX11, kX9, 32U); // _gen
            m_cb.movImm64(kX12, 4U);
            m_cb.mulReg(kX12, kX10, kX12, true);
            m_cb.addReg(kX11, kX11, kX12, true);
            m_cb.ldr32(kX13, kX11, 0U);
            m_cb.addImm12(kX13, kX13, 1U, false);
            const uint32_t genNzLbl = m_cb.newLabel();
            m_cb.cbnzLabel(kX13, genNzLbl, false);
            m_cb.movz(kX13, 1U, 0U, false);
            m_cb.bindLabel(genNzLbl);
            m_cb.str32(kX13, kX11, 0U);
            const uint32_t genSlot = allocStackSlot(8U, 16U);
            m_cb.computeFpAddr(kX16, genSlot);
            m_cb.str64(kX13, kX16, 0U);

            m_cb.ldr64(kX11, kX9, 40U); // _alive
            m_cb.addReg(kX11, kX11, kX10, true);
            m_cb.movz(kX12, 1U, 0U, true);
            m_cb.str8(kX12, kX11, 0U);

            m_cb.ldr64(kX11, kX9, 24U);
            m_cb.addImm12(kX11, kX11, 1U, true);
            m_cb.str64(kX11, kX9, 24U); // _alive_count++
            m_cb.ldr64(kX11, kX9, 16U);
            m_cb.addImm12(kX11, kX11, 1U, true);
            m_cb.str64(kX11, kX9, 16U); // epoch++

            // Copy each column value from rowSlot into col_ptr[ci] + slot * colSz.
            for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
                const uint32_t colSz = typeSize(ti.cols[ci].type);
                m_cb.computeFpAddr(kX16, tblPtrSlot);
                m_cb.ldr64(kX9, kX16, 0U);
                m_cb.ldr64(kX11, kX9, static_cast<uint32_t>(72U + ci * 8U));
                m_cb.computeFpAddr(kX16, slotIdxSlot);
                m_cb.ldr64(kX10, kX16, 0U);
                m_cb.movImm64(kX12, colSz);
                m_cb.mulReg(kX10, kX10, kX12, true);
                m_cb.addReg(kX15, kX11, kX10, true); // dst
                m_cb.computeFpAddr(kX14, rowSlot);
                emitAddConst(kX14, tableRowColOffset(rowTy, ci)); // src
                emitMemcpyConst(kX15, kX14, colSz);
            }

            if (tk == TargetKind::TablePush) {
                m_cb.computeFpAddr(kX16, slotIdxSlot);
                m_cb.ldr64(kX0, kX16, 0U);
            } else {
                // Pack Id[T]: slot (low 32) | (gen << 32).
                m_cb.computeFpAddr(kX16, slotIdxSlot);
                m_cb.ldr32(kX0, kX16, 0U);
                m_cb.computeFpAddr(kX16, genSlot);
                m_cb.ldr32(kX9, kX16, 0U);
                m_cb.movImm64(kX10, 32U);
                m_cb.lslReg(kX9, kX9, kX10, true);
                m_cb.orrReg(kX0, kX0, kX9, true);
            }
            return true;
        }

        if (tk == TargetKind::TableIsAlive || tk == TargetKind::TableGet || tk == TargetKind::TableRemove) {
            const NodeId tblNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId idNode = m_ast.a[m_ast.listPool[argStart + 1U]];
            const TypeId tblTy = unwrapDistinct(static_cast<TypeId>(target));
            const auto& ti = m_sema.types.tableInfo(tblTy);

            const uint32_t tblPtrSlot = allocStackSlot(8U, 16U);
            if (!emitPlaceAddr(tblNode, kX9)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.str64(kX9, kX16, 0U);
            if (!emitExpr(idNode, true)) {
                return false;
            }
            const uint32_t idSlot = allocStackSlot(8U, 16U);
            m_cb.computeFpAddr(kX16, idSlot);
            m_cb.str64(kX0, kX16, 0U);

            const uint32_t optSlot = (tk == TargetKind::TableGet)
                ? allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U))
                : 0U;
            if (tk == TargetKind::TableGet) {
                m_cb.computeFpAddr(kX15, optSlot);
                emitMemzeroConst(kX15, typeSize(ty));
            }

            const uint32_t deadLbl = m_cb.newLabel();
            const uint32_t doneLbl = m_cb.newLabel();

            // Unpack slot = low 32, gen = high 32.
            m_cb.computeFpAddr(kX16, idSlot);
            m_cb.ldr32(kX10, kX16, 0U); // slot (zero-extended)
            m_cb.ldr32(kX11, kX16, 4U); // gen (zero-extended)
            m_cb.cbzLabel(kX11, deadLbl, false); // gen == 0 -> null id
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.ldr64(kX12, kX9, 0U); // len
            m_cb.cmpReg(kX10, kX12, true);
            m_cb.bCondLabel(kCondCs, deadLbl); // slot >= len
            m_cb.ldr64(kX12, kX9, 40U); // _alive
            m_cb.cbzLabel(kX12, deadLbl, true);
            m_cb.addReg(kX12, kX12, kX10, true);
            m_cb.ldr8(kX13, kX12, 0U);
            m_cb.cbzLabel(kX13, deadLbl, false);
            m_cb.ldr64(kX12, kX9, 32U); // _gen
            m_cb.movImm64(kX13, 4U);
            m_cb.mulReg(kX13, kX10, kX13, true);
            m_cb.addReg(kX12, kX12, kX13, true);
            m_cb.ldr32(kX13, kX12, 0U);
            m_cb.cmpReg(kX13, kX11, false);
            m_cb.bCondLabel(kCondNe, deadLbl);

            // Alive!
            if (tk == TargetKind::TableIsAlive) {
                m_cb.movz(kX0, 1U, 0U, true);
                m_cb.bLabel(doneLbl);
                m_cb.bindLabel(deadLbl);
                m_cb.movz(kX0, 0U, 0U, true);
                m_cb.bindLabel(doneLbl);
                return true;
            }
            if (tk == TargetKind::TableGet) {
                const TypeId rowTy = unwrapDistinct(m_sema.types.optionInfo(ty).inner);
                const uint32_t pOff = optionPayloadOffset(ty);
                m_cb.computeFpAddr(kX15, optSlot);
                m_cb.movz(kX12, 1U, 0U, true);
                m_cb.str8(kX12, kX15, 0U); // has_value = 1
                for (size_t ci = 0; ci < ti.cols.size(); ++ci) {
                    const uint32_t colSz = typeSize(ti.cols[ci].type);
                    m_cb.computeFpAddr(kX16, tblPtrSlot);
                    m_cb.ldr64(kX9, kX16, 0U);
                    m_cb.ldr64(kX11, kX9, static_cast<uint32_t>(72U + ci * 8U));
                    m_cb.computeFpAddr(kX16, idSlot);
                    m_cb.ldr32(kX10, kX16, 0U);
                    m_cb.movImm64(kX12, colSz);
                    m_cb.mulReg(kX10, kX10, kX12, true);
                    m_cb.addReg(kX14, kX11, kX10, true); // src
                    m_cb.computeFpAddr(kX15, optSlot);
                    emitAddConst(kX15, pOff + tableRowColOffset(rowTy, ci)); // dst
                    emitMemcpyConst(kX15, kX14, colSz);
                }
                m_cb.bindLabel(deadLbl);
                m_cb.computeFpAddr(kX0, optSlot);
                return true;
            }
            // TableRemove:
            m_cb.ldr64(kX12, kX9, 40U); // _alive
            m_cb.addReg(kX12, kX12, kX10, true);
            m_cb.str8(kXzr, kX12, 0U);
            m_cb.ldr64(kX12, kX9, 24U);
            m_cb.subImm12(kX12, kX12, 1U, true);
            m_cb.str64(kX12, kX9, 24U); // _alive_count--
            m_cb.ldr64(kX12, kX9, 16U);
            m_cb.addImm12(kX12, kX12, 1U, true);
            m_cb.str64(kX12, kX9, 16U); // epoch++
            // Bump _gen[slot] so old IDs never match even before reuse.
            m_cb.ldr64(kX12, kX9, 32U);
            m_cb.movImm64(kX13, 4U);
            m_cb.mulReg(kX13, kX10, kX13, true);
            m_cb.addReg(kX12, kX12, kX13, true);
            m_cb.ldr32(kX13, kX12, 0U);
            m_cb.addImm12(kX13, kX13, 1U, false);
            const uint32_t gnz = m_cb.newLabel();
            m_cb.cbnzLabel(kX13, gnz, false);
            m_cb.movz(kX13, 1U, 0U, false);
            m_cb.bindLabel(gnz);
            m_cb.str32(kX13, kX12, 0U);

            // Push slot onto _free list (growing _free if needed).
            m_cb.ldr64(kX11, kX9, 56U); // _free_len
            m_cb.ldr64(kX12, kX9, 64U); // _free_cap
            const uint32_t freeCapOk = m_cb.newLabel();
            m_cb.cmpReg(kX11, kX12, true);
            m_cb.bCondLabel(kCondCc, freeCapOk);
            m_needRtAlloc = true;
            m_cb.ldr64(kX0, kX9, 48U); // old _free
            m_cb.movImm64(kX13, 4U);
            m_cb.mulReg(kX1, kX12, kX13, true); // old_sz
            m_cb.addReg(kX12, kX12, kX12, true);
            m_cb.movImm64(kX14, 4U);
            m_cb.cmpReg(kX12, kX14, true);
            m_cb.csel(kX12, kX14, kX12, kCondCc, true);
            m_cb.pushGp(kX12);
            m_cb.mulReg(kX2, kX12, kX13, true); // new_sz
            m_cb.movz(kX3, 16U, 0U, true); // align
            m_cb.blLabel(m_rtReallocLabel);
            m_cb.popGp(kX12);
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.str64(kX0, kX9, 48U);
            m_cb.str64(kX12, kX9, 64U);
            m_cb.bindLabel(freeCapOk);

            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX16, idSlot);
            m_cb.ldr32(kX10, kX16, 0U);
            m_cb.ldr64(kX11, kX9, 56U); // _free_len
            m_cb.ldr64(kX12, kX9, 48U); // _free
            m_cb.movImm64(kX13, 4U);
            m_cb.mulReg(kX13, kX11, kX13, true);
            m_cb.addReg(kX12, kX12, kX13, true);
            m_cb.str32(kX10, kX12, 0U);
            m_cb.addImm12(kX11, kX11, 1U, true);
            m_cb.str64(kX11, kX9, 56U);
            m_cb.movz(kX0, 1U, 0U, true);
            m_cb.bLabel(doneLbl);
            m_cb.bindLabel(deadLbl);
            m_cb.movz(kX0, 0U, 0U, true);
            m_cb.bindLabel(doneLbl);
            return true;
        }

        if (tk == TargetKind::TableEach || tk == TargetKind::TableParEach) {
            const auto& te = m_sema.tableEaches[target];
            const auto& ti = m_sema.types.tableInfo(te.tableType);
            const uint32_t tblPtrSlot = allocStackSlot(8U, 16U);
            if (!emitPlaceAddr(te.tableExpr, kX9)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.str64(kX9, kX16, 0U);

            const uint32_t fnSlot = allocStackSlot(16U, 16U);
            if (!emitExprIntoSlot(te.lambdaExpr, fnSlot, te.fnType)) {
                return false;
            }

            const uint32_t idxSlot = allocStackSlot(8U, 16U);
            m_cb.computeFpAddr(kX16, idxSlot);
            m_cb.str64(kXzr, kX16, 0U);

            const uint32_t loopTop = m_cb.newLabel();
            const uint32_t loopNext = m_cb.newLabel();
            const uint32_t loopEnd = m_cb.newLabel();

            m_cb.bindLabel(loopTop);
            m_cb.computeFpAddr(kX16, idxSlot);
            m_cb.ldr64(kX9, kX16, 0U); // i
            m_cb.computeFpAddr(kX16, tblPtrSlot);
            m_cb.ldr64(kX10, kX16, 0U);
            m_cb.ldr64(kX11, kX10, 0U); // tbl.len
            m_cb.cmpReg(kX9, kX11, true);
            m_cb.bCondLabel(kCondCs, loopEnd);

            // Check _alive[i] != 0.
            m_cb.ldr64(kX11, kX10, 40U);
            m_cb.cbzLabel(kX11, loopNext, true);
            m_cb.addReg(kX11, kX11, kX9, true);
            m_cb.ldr8(kX12, kX11, 0U);
            m_cb.cbzLabel(kX12, loopNext, false);

            // Prepare call arguments: spill all column values/ptrs first so >=2 float/SIMD columns never clobber V0.
            std::vector<uint8_t> argIsFp;
            argIsFp.reserve(te.cols.size());
            uint8_t gpCount = 1U; // X0 reserved for row index i
            uint8_t fpCount = 0U;
            for (const auto& col : te.cols) {
                const auto& cinfo = ti.cols[col.colIndex];
                const TypeId cty = unwrapDistinct(cinfo.type);
                const uint32_t csz = typeSize(cty);
                m_cb.computeFpAddr(kX16, tblPtrSlot);
                m_cb.ldr64(kX10, kX16, 0U);
                m_cb.ldr64(kX11, kX10, static_cast<uint32_t>(72U + col.colIndex * 8U));
                m_cb.computeFpAddr(kX16, idxSlot);
                m_cb.ldr64(kX9, kX16, 0U);
                m_cb.movImm64(kX12, csz);
                m_cb.mulReg(kX9, kX9, kX12, true);
                m_cb.addReg(kX16, kX11, kX9, true); // &col[i]
                if (col.isInout || isAggregate(cty)) {
                    m_cb.pushGp(kX16);
                    argIsFp.push_back(0U);
                    ++gpCount;
                } else if (isFloat(cty) || isSimdVec(cty)) {
                    loadTypedFromAddr(kX16, cty);
                    m_cb.pushQ(kV0);
                    argIsFp.push_back(1U);
                    ++fpCount;
                } else {
                    loadTypedFromAddr(kX16, cty);
                    m_cb.pushGp(kX0);
                    argIsFp.push_back(0U);
                    ++gpCount;
                }
            }
            if (gpCount > 8U || fpCount > 8U) {
                fail(m_ast.spans[id], "AArch64 Table.each supports up to 7 GP and 8 FP columns");
                return false;
            }
            for (size_t ri = argIsFp.size(); ri > 0U; --ri) {
                if (argIsFp[ri - 1U] != 0U) {
                    m_cb.popQ(--fpCount);
                } else {
                    m_cb.popGp(--gpCount);
                }
            }
            m_cb.computeFpAddr(kX16, idxSlot);
            m_cb.ldr64(kX0, kX16, 0U); // arg 0 = i
            m_cb.computeFpAddr(kX16, fnSlot);
            m_cb.ldr64(kX15, kX16, 8U); // env_ptr
            m_cb.ldr64(kX16, kX16, 0U); // fn_ptr
            m_cb.blr(kX16);

            m_cb.bindLabel(loopNext);
            m_cb.computeFpAddr(kX16, idxSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.addImm12(kX9, kX9, 1U, true);
            m_cb.str64(kX9, kX16, 0U);
            m_cb.bLabel(loopTop);
            m_cb.bindLabel(loopEnd);
            return true;
        }

        fail(m_ast.spans[id], "unsupported Table operation in AArch64 lowering");
        return false;
    }

    // Emit f32-to-f16 conversion matching EmitC: input f32 bits in x10 (32-bit), output u16 in x0.
    void emitF32ToF16()
    {
        const uint32_t signSlot = allocStackSlot(8U, 16U);
        const uint32_t expSlot = allocStackSlot(8U, 16U);
        const uint32_t mantSlot = allocStackSlot(8U, 16U);
        const uint32_t notNanInf = m_cb.newLabel();
        const uint32_t nanLbl = m_cb.newLabel();
        const uint32_t notSub = m_cb.newLabel();
        const uint32_t subRetZero = m_cb.newLabel();
        const uint32_t subNoInc = m_cb.newLabel();
        const uint32_t notOvf = m_cb.newLabel();
        const uint32_t normNoInc = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        // sign = (x >> 16) & 0x8000
        m_cb.movImm64(kX11, 16ULL);
        m_cb.lsrReg(kX9, kX10, kX11, false);
        m_cb.movImm64(kX11, 0x8000ULL);
        m_cb.andReg(kX9, kX9, kX11, false);
        m_cb.computeFpAddr(kX16, signSlot);
        m_cb.str32(kX9, kX16, 0U);

        // raw_exp = (x >> 23) & 0xFF
        m_cb.movImm64(kX11, 23ULL);
        m_cb.lsrReg(kX9, kX10, kX11, false);
        m_cb.movImm64(kX11, 0xFFULL);
        m_cb.andReg(kX9, kX9, kX11, false);
        m_cb.computeFpAddr(kX16, expSlot);
        m_cb.str32(kX9, kX16, 0U);

        // mant = x & 0x7FFFFF
        m_cb.movImm64(kX11, 0x7FFFFFULL);
        m_cb.andReg(kX10, kX10, kX11, false);
        m_cb.computeFpAddr(kX16, mantSlot);
        m_cb.str32(kX10, kX16, 0U);

        m_cb.cmpImm12(kX9, 255U, false);
        m_cb.bCondLabel(kCondNe, notNanInf);
        m_cb.cbnzLabel(kX10, nanLbl, false);
        m_cb.computeFpAddr(kX16, signSlot);
        m_cb.ldr32(kX0, kX16, 0U);
        m_cb.movImm64(kX11, 0x7C00ULL);
        m_cb.orrReg(kX0, kX0, kX11, false);
        m_cb.bLabel(doneLbl);
        m_cb.bindLabel(nanLbl);
        m_cb.movImm64(kX11, 13ULL);
        m_cb.lsrReg(kX10, kX10, kX11, false);
        m_cb.movImm64(kX11, 0x0200ULL);
        m_cb.orrReg(kX10, kX10, kX11, false);
        m_cb.computeFpAddr(kX16, signSlot);
        m_cb.ldr32(kX0, kX16, 0U);
        m_cb.movImm64(kX11, 0x7C00ULL);
        m_cb.orrReg(kX0, kX0, kX11, false);
        m_cb.orrReg(kX0, kX0, kX10, false);
        m_cb.bLabel(doneLbl);

        m_cb.bindLabel(notNanInf);
        m_cb.subImm12(kX9, kX9, 112U, false);
        m_cb.cmpImm12(kX9, 0U, false);
        m_cb.bCondLabel(kCondGt, notSub);
        m_cb.movImm64(kX11, static_cast<uint64_t>(static_cast<int64_t>(-10)));
        m_cb.cmpReg(kX9, kX11, false);
        m_cb.bCondLabel(kCondLt, subRetZero);
        // shift = 14 - exp (in x12)
        m_cb.movImm64(kX12, 14ULL);
        m_cb.subReg(kX12, kX12, kX9, false);
        m_cb.computeFpAddr(kX16, mantSlot);
        m_cb.ldr32(kX10, kX16, 0U);
        m_cb.movImm64(kX11, 0x800000ULL);
        m_cb.orrReg(kX10, kX10, kX11, false); // sig
        m_cb.lsrReg(kX0, kX10, kX12, false); // res = sig >> shift
        m_cb.subImm12(kX13, kX12, 1U, false);
        m_cb.movImm64(kX14, 1ULL);
        m_cb.lslReg(kX14, kX14, kX13, false); // half_bit
        m_cb.movImm64(kX11, 1ULL);
        m_cb.lslReg(kX11, kX14, kX11, false);
        m_cb.subImm12(kX11, kX11, 1U, false); // rem_mask
        m_cb.andReg(kX10, kX10, kX11, false); // rem
        m_cb.cmpReg(kX10, kX14, false);
        m_cb.bCondLabel(kCondCc, subNoInc);
        const uint32_t subInc = m_cb.newLabel();
        m_cb.bCondLabel(kCondHi, subInc);
        m_cb.movImm64(kX11, 1ULL);
        m_cb.andReg(kX11, kX0, kX11, false);
        m_cb.cbzLabel(kX11, subNoInc, false);
        m_cb.bindLabel(subInc);
        m_cb.addImm12(kX0, kX0, 1U, false);
        m_cb.bindLabel(subNoInc);
        m_cb.computeFpAddr(kX16, signSlot);
        m_cb.ldr32(kX11, kX16, 0U);
        m_cb.orrReg(kX0, kX0, kX11, false);
        m_cb.bLabel(doneLbl);
        m_cb.bindLabel(subRetZero);
        m_cb.computeFpAddr(kX16, signSlot);
        m_cb.ldr32(kX0, kX16, 0U);
        m_cb.bLabel(doneLbl);

        m_cb.bindLabel(notSub);
        m_cb.cmpImm12(kX9, 31U, false);
        m_cb.bCondLabel(kCondLt, notOvf);
        m_cb.computeFpAddr(kX16, signSlot);
        m_cb.ldr32(kX0, kX16, 0U);
        m_cb.movImm64(kX11, 0x7C00ULL);
        m_cb.orrReg(kX0, kX0, kX11, false);
        m_cb.bLabel(doneLbl);

        m_cb.bindLabel(notOvf);
        m_cb.movImm64(kX11, 10ULL);
        m_cb.lslReg(kX0, kX9, kX11, false);
        m_cb.computeFpAddr(kX16, mantSlot);
        m_cb.ldr32(kX10, kX16, 0U);
        m_cb.movImm64(kX11, 13ULL);
        m_cb.lsrReg(kX12, kX10, kX11, false);
        m_cb.addReg(kX0, kX0, kX12, false);
        m_cb.movImm64(kX11, 0x1FFFULL);
        m_cb.andReg(kX10, kX10, kX11, false);
        m_cb.movImm64(kX14, 0x1000ULL);
        m_cb.cmpReg(kX10, kX14, false);
        m_cb.bCondLabel(kCondCc, normNoInc);
        const uint32_t normInc = m_cb.newLabel();
        m_cb.bCondLabel(kCondHi, normInc);
        m_cb.movImm64(kX11, 1ULL);
        m_cb.andReg(kX11, kX0, kX11, false);
        m_cb.cbzLabel(kX11, normNoInc, false);
        m_cb.bindLabel(normInc);
        m_cb.addImm12(kX0, kX0, 1U, false);
        m_cb.bindLabel(normNoInc);
        m_cb.movImm64(kX11, 0x7C00ULL);
        m_cb.cmpReg(kX0, kX11, false);
        m_cb.csel(kX0, kX11, kX0, kCondCs, false);
        m_cb.computeFpAddr(kX16, signSlot);
        m_cb.ldr32(kX11, kX16, 0U);
        m_cb.orrReg(kX0, kX0, kX11, false);
        m_cb.bindLabel(doneLbl);
    }

    // Emit f16-to-f32 conversion matching EmitC: input u16 in x10, output f32 bits in x0.
    void emitF16ToF32()
    {
        const uint32_t expNotZero = m_cb.newLabel();
        const uint32_t expNot31 = m_cb.newLabel();
        const uint32_t subLoop = m_cb.newLabel();
        const uint32_t subDone = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        m_cb.movImm64(kX11, 0x8000ULL);
        m_cb.andReg(kX12, kX10, kX11, false);
        m_cb.movImm64(kX11, 16ULL);
        m_cb.lslReg(kX12, kX12, kX11, false); // sign

        m_cb.movImm64(kX11, 10ULL);
        m_cb.lsrReg(kX13, kX10, kX11, false);
        m_cb.movImm64(kX11, 0x1FULL);
        m_cb.andReg(kX13, kX13, kX11, false); // exp

        m_cb.movImm64(kX11, 0x3FFULL);
        m_cb.andReg(kX10, kX10, kX11, false); // mant

        m_cb.cbnzLabel(kX13, expNotZero, false);
        const uint32_t subNonZero = m_cb.newLabel();
        m_cb.cbnzLabel(kX10, subNonZero, false);
        m_cb.movReg(kX0, kX12, false);
        m_cb.bLabel(doneLbl);
        m_cb.bindLabel(subNonZero);
        m_cb.movImm64(kX13, 113ULL);
        m_cb.bindLabel(subLoop);
        m_cb.movImm64(kX11, 0x400ULL);
        m_cb.andReg(kX14, kX10, kX11, false);
        m_cb.cbnzLabel(kX14, subDone, false);
        m_cb.movImm64(kX11, 1ULL);
        m_cb.lslReg(kX10, kX10, kX11, false);
        m_cb.subImm12(kX13, kX13, 1U, false);
        m_cb.bLabel(subLoop);
        m_cb.bindLabel(subDone);
        m_cb.movImm64(kX11, 0x3FFULL);
        m_cb.andReg(kX10, kX10, kX11, false);
        m_cb.movImm64(kX11, 23ULL);
        m_cb.lslReg(kX13, kX13, kX11, false);
        m_cb.movImm64(kX11, 13ULL);
        m_cb.lslReg(kX10, kX10, kX11, false);
        m_cb.orrReg(kX0, kX12, kX13, false);
        m_cb.orrReg(kX0, kX0, kX10, false);
        m_cb.bLabel(doneLbl);

        m_cb.bindLabel(expNotZero);
        m_cb.cmpImm12(kX13, 31U, false);
        m_cb.bCondLabel(kCondNe, expNot31);
        m_cb.movImm64(kX11, 13ULL);
        m_cb.lslReg(kX10, kX10, kX11, false);
        m_cb.movImm64(kX0, 0x7F800000ULL);
        m_cb.orrReg(kX0, kX0, kX12, false);
        m_cb.orrReg(kX0, kX0, kX10, false);
        m_cb.bLabel(doneLbl);

        m_cb.bindLabel(expNot31);
        m_cb.addImm12(kX13, kX13, 112U, false);
        m_cb.movImm64(kX11, 23ULL);
        m_cb.lslReg(kX13, kX13, kX11, false);
        m_cb.movImm64(kX11, 13ULL);
        m_cb.lslReg(kX10, kX10, kX11, false);
        m_cb.orrReg(kX0, kX12, kX13, false);
        m_cb.orrReg(kX0, kX0, kX10, false);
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
        const uint32_t aSlot = allocStackSlot(8U, 16U);
        const uint32_t bSlot = allocStackSlot(8U, 16U);
        const uint32_t fbSlot = allocStackSlot(8U, 16U);
        if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
            return false;
        }
        m_cb.computeFpAddr(kX16, aSlot);
        m_cb.str64(kX0, kX16, 0U);
        if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
            return false;
        }
        m_cb.computeFpAddr(kX16, bSlot);
        m_cb.str64(kX0, kX16, 0U);
        if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
            return false;
        }
        m_cb.computeFpAddr(kX16, fbSlot);
        m_cb.str64(kX0, kX16, 0U);

        const uint32_t useFb = m_cb.newLabel();
        const uint32_t doDiv = m_cb.newLabel();
        const uint32_t doneLbl = m_cb.newLabel();

        m_cb.computeFpAddr(kX16, bSlot);
        m_cb.ldr64(kX10, kX16, 0U);
        m_cb.cbzLabel(kX10, useFb, is64);
        m_cb.computeFpAddr(kX16, aSlot);
        m_cb.ldr64(kX9, kX16, 0U);
        if (sgn) {
            const uint32_t sz = typeSize(u);
            if (sz == 1U) {
                m_cb.sxtb(kX9, kX9);
                m_cb.sxtb(kX10, kX10);
            } else if (sz == 2U) {
                m_cb.sxth(kX9, kX9);
                m_cb.sxth(kX10, kX10);
            }
            const uint64_t minVal = (sz == 1U) ? 0xFFFFFFFFFFFFFF80ULL
                : (sz == 2U)                   ? 0xFFFFFFFFFFFF8000ULL
                : (sz == 4U)                   ? 0x0000000080000000ULL
                                               : 0x8000000000000000ULL;
            const bool chk64 = (sz != 4U);
            m_cb.movImm64(kX11, minVal);
            m_cb.cmpReg(kX9, kX11, chk64);
            m_cb.bCondLabel(kCondNe, doDiv);
            m_cb.movImm64(kX11, UINT64_MAX);
            m_cb.cmpReg(kX10, kX11, chk64);
            m_cb.bCondLabel(kCondEq, useFb);
            m_cb.bindLabel(doDiv);
            m_cb.sdivReg(kX0, kX9, kX10, chk64);
            if (isRem) {
                m_cb.msubReg(kX0, kX0, kX10, kX9, chk64);
            }
        } else {
            const uint32_t sz = typeSize(u);
            if (sz == 1U) {
                m_cb.uxtb(kX9, kX9);
                m_cb.uxtb(kX10, kX10);
            } else if (sz == 2U) {
                m_cb.uxth(kX9, kX9);
                m_cb.uxth(kX10, kX10);
            }
            m_cb.udivReg(kX0, kX9, kX10, is64);
            if (isRem) {
                m_cb.msubReg(kX0, kX0, kX10, kX9, is64);
            }
        }
        emitNarrowScalar(u);
        m_cb.bLabel(doneLbl);
        m_cb.bindLabel(useFb);
        m_cb.computeFpAddr(kX16, fbSlot);
        m_cb.ldr64(kX0, kX16, 0U);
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
            m_cb.fsqrt(kV0, kV0, is64);
            return true;
        }
        if ((tk == TargetKind::FloatMin || tk == TargetKind::FloatMax) && argCount == 2U) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.pushQ(kV0);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.popQ(kV1);
            if (tk == TargetKind::FloatMin) {
                m_cb.fminnm(kV0, kV1, kV0, is64);
            } else {
                m_cb.fmaxnm(kV0, kV1, kV0, is64);
            }
            return true;
        }
        if (tk == TargetKind::FloatFma && argCount == 3U) {
            const uint32_t aSlot = allocStackSlot(16U, 16U);
            const uint32_t bSlot = allocStackSlot(16U, 16U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.strQ(kV0, kX16, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.strQ(kV0, kX16, 0U);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.ldrQ(kV1, kX16, 0U);
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.ldrQ(kV2, kX16, 0U);
            m_cb.fmadd(kV0, kV1, kV2, kV0, is64);
            return true;
        }
        fail(m_ast.spans[id], "unsupported scalar float op in AArch64 lowering");
        return false;
    }

    bool emitMatrixCall(NodeId id, TargetKind tk, TypeId matTy, uint32_t argStart, uint32_t argCount)
    {
        const uint32_t dim = m_sema.types.matrixDim(matTy);
        const uint32_t colStride = (dim == 2U) ? 8U : 16U;
        const uint32_t sz = typeSize(matTy);
        const uint32_t outSlot = allocStackSlot(sz, 16U);
        m_cb.computeFpAddr(kX17, outSlot);
        emitMemzeroConst(kX17, sz);
        if (tk == TargetKind::MatrixDiag) {
            if (argCount != 1U || !emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            m_cb.computeFpAddr(kX17, outSlot);
            for (uint32_t i = 0U; i < dim; ++i) {
                m_cb.strS(kV0, kX17, i * colStride + i * 4U);
            }
            m_cb.movReg(kX0, kX17, true);
            return true;
        }
        if (tk == TargetKind::MatrixNew) {
            const uint32_t colTmp = allocStackSlot(16U, 16U);
            for (uint32_t c = 0U; c < dim && c < argCount; ++c) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart + c]], true)) {
                    return false;
                }
                m_cb.computeFpAddr(kX16, colTmp);
                m_cb.strQ(kV0, kX16, 0U);
                m_cb.computeFpAddr(kX17, outSlot);
                for (uint32_t r = 0U; r < dim; ++r) {
                    m_cb.ldr32(kX9, kX16, r * 4U);
                    m_cb.str32(kX9, kX17, c * colStride + r * 4U);
                }
            }
            m_cb.computeFpAddr(kX0, outSlot);
            return true;
        }
        fail(m_ast.spans[id], "unsupported matrix call in AArch64 lowering");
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
            const uint32_t aSlot = allocStackSlot(8U, 16U);
            const uint32_t bSlot = allocStackSlot(8U, 16U);
            const uint32_t outSlot = allocStackSlot(matSz, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.str64(kX0, kX16, 0U);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.str64(kX0, kX16, 0U);
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, matSz);
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.ldr64(kX10, kX16, 0U);
            m_cb.computeFpAddr(kX17, outSlot);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    const uint32_t off = c * colStride + r * 4U;
                    m_cb.ldrS(kV0, kX9, off);
                    m_cb.ldrS(kV1, kX10, off);
                    if (op == TokenKind::Plus) {
                        m_cb.fadd(kV0, kV0, kV1, false);
                    } else {
                        m_cb.fsub(kV0, kV0, kV1, false);
                    }
                    m_cb.strS(kV0, kX17, off);
                }
            }
            m_cb.movReg(kX0, kX17, true);
            return true;
        }
        if (lMat && rMat && (op == TokenKind::EqEq || op == TokenKind::BangEq)) {
            const uint32_t aSlot = allocStackSlot(8U, 16U);
            const uint32_t bSlot = allocStackSlot(8U, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.str64(kX0, kX16, 0U);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.str64(kX0, kX16, 0U);
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.ldr64(kX10, kX16, 0U);
            const uint32_t neqLbl = m_cb.newLabel();
            const uint32_t doneLbl = m_cb.newLabel();
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    const uint32_t off = c * colStride + r * 4U;
                    m_cb.ldrS(kV0, kX9, off);
                    m_cb.ldrS(kV1, kX10, off);
                    m_cb.fcmp(kV0, kV1, false);
                    m_cb.bCondLabel(kCondNe, neqLbl);
                }
            }
            m_cb.movz(kX0, op == TokenKind::EqEq ? 1U : 0U, 0U, false);
            m_cb.bLabel(doneLbl);
            m_cb.bindLabel(neqLbl);
            m_cb.movz(kX0, op == TokenKind::EqEq ? 0U : 1U, 0U, false);
            m_cb.bindLabel(doneLbl);
            return true;
        }
        if (op == TokenKind::Star && lMat && rMat) {
            const uint32_t aSlot = allocStackSlot(8U, 16U);
            const uint32_t bSlot = allocStackSlot(8U, 16U);
            const uint32_t outSlot = allocStackSlot(matSz, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.str64(kX0, kX16, 0U);
            if (!emitExpr(rhs, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.str64(kX0, kX16, 0U);
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, matSz);
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.ldr64(kX10, kX16, 0U);
            m_cb.computeFpAddr(kX17, outSlot);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    m_cb.fmovFromGp32(kV0, kXzr);
                    for (uint32_t k = 0U; k < dim; ++k) {
                        m_cb.ldrS(kV1, kX9, k * colStride + r * 4U);
                        m_cb.ldrS(kV2, kX10, c * colStride + k * 4U);
                        m_cb.fmul(kV1, kV1, kV2, false);
                        m_cb.fadd(kV0, kV0, kV1, false);
                    }
                    m_cb.strS(kV0, kX17, c * colStride + r * 4U);
                }
            }
            m_cb.movReg(kX0, kX17, true);
            return true;
        }
        if (op == TokenKind::Star && ((lMat && rt == kF32Type) || (lt == kF32Type && rMat))) {
            const uint32_t matSlot = allocStackSlot(8U, 16U);
            const uint32_t scSlot = allocStackSlot(8U, 16U);
            const uint32_t outSlot = allocStackSlot(matSz, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            if (lMat) {
                m_cb.computeFpAddr(kX16, matSlot);
                m_cb.str64(kX0, kX16, 0U);
            } else {
                m_cb.computeFpAddr(kX16, scSlot);
                m_cb.strS(kV0, kX16, 0U);
            }
            if (!emitExpr(rhs, true)) {
                return false;
            }
            if (rMat) {
                m_cb.computeFpAddr(kX16, matSlot);
                m_cb.str64(kX0, kX16, 0U);
            } else {
                m_cb.computeFpAddr(kX16, scSlot);
                m_cb.strS(kV0, kX16, 0U);
            }
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, matSz);
            m_cb.computeFpAddr(kX16, matSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX16, scSlot);
            m_cb.ldrS(kV1, kX16, 0U);
            m_cb.computeFpAddr(kX17, outSlot);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    const uint32_t off = c * colStride + r * 4U;
                    m_cb.ldrS(kV0, kX9, off);
                    m_cb.fmul(kV0, kV0, kV1, false);
                    m_cb.strS(kV0, kX17, off);
                }
            }
            m_cb.movReg(kX0, kX17, true);
            return true;
        }
        if (op == TokenKind::Star && ((lMat && isSimdVec(rt)) || (isSimdVec(lt) && rMat))) {
            const uint32_t matSlot = allocStackSlot(8U, 16U);
            const uint32_t vecSlot = allocStackSlot(16U, 16U);
            const uint32_t outSlot = allocStackSlot(16U, 16U);
            if (!emitExpr(lhs, true)) {
                return false;
            }
            if (lMat) {
                m_cb.computeFpAddr(kX16, matSlot);
                m_cb.str64(kX0, kX16, 0U);
            } else {
                m_cb.computeFpAddr(kX16, vecSlot);
                m_cb.strQ(kV0, kX16, 0U);
            }
            if (!emitExpr(rhs, true)) {
                return false;
            }
            if (rMat) {
                m_cb.computeFpAddr(kX16, matSlot);
                m_cb.str64(kX0, kX16, 0U);
            } else {
                m_cb.computeFpAddr(kX16, vecSlot);
                m_cb.strQ(kV0, kX16, 0U);
            }
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, 16U);
            m_cb.computeFpAddr(kX16, matSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX10, vecSlot);
            m_cb.computeFpAddr(kX17, outSlot);
            for (uint32_t i = 0U; i < dim; ++i) {
                m_cb.fmovFromGp32(kV0, kXzr);
                for (uint32_t j = 0U; j < dim; ++j) {
                    const uint32_t c = lMat ? j : i;
                    const uint32_t r = lMat ? i : j;
                    m_cb.ldrS(kV1, kX9, c * colStride + r * 4U);
                    m_cb.ldrS(kV2, kX10, j * 4U);
                    m_cb.fmul(kV1, kV1, kV2, false);
                    m_cb.fadd(kV0, kV0, kV1, false);
                }
                m_cb.strS(kV0, kX17, i * 4U);
            }
            m_cb.ldrQ(kV0, kX17, 0U);
            (void)resTy;
            return true;
        }
        fail(m_ast.spans[id], "unsupported matrix binary operator in AArch64 lowering");
        return false;
    }

    bool emitGpuMathCall(NodeId id, GpuMathOp mop, TypeId ty, uint32_t argStart, uint32_t argCount)
    {
        std::vector<uint32_t> argSlots;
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
                const uint32_t pSlot = allocStackSlot(8U, 16U);
                m_cb.computeFpAddr(kX16, pSlot);
                m_cb.str64(kX0, kX16, 0U);
                argSlots.push_back(pSlot);
            } else {
                const uint32_t vSlot = allocStackSlot(16U, 16U);
                m_cb.computeFpAddr(kX16, vSlot);
                if (isSimdVec(at) || isFloat(at)) {
                    m_cb.strQ(kV0, kX16, 0U);
                } else {
                    m_cb.str64(kX0, kX16, 0U);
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

        auto loadF32Lane = [&](uint8_t vreg, size_t argIdx, uint32_t lane) {
            const uint32_t l = isSimdVec(argTys[argIdx]) ? lane : 0U;
            m_cb.computeFpAddr(kX16, argSlots[argIdx]);
            m_cb.ldrS(vreg, kX16, l * 4U);
        };
        auto loadU32Lane = [&](uint8_t gpReg, size_t argIdx, uint32_t lane) {
            const uint32_t l = isSimdVec(argTys[argIdx]) ? lane : 0U;
            m_cb.computeFpAddr(kX16, argSlots[argIdx]);
            m_cb.ldr32(gpReg, kX16, l * 4U);
        };

        if (mop == GpuMathOp::Transpose) {
            const uint32_t dim = m_sema.types.matrixDim(argTys[0]);
            const uint32_t colStride = (dim == 2U) ? 8U : 16U;
            const uint32_t sz = typeSize(resBaseTy);
            const uint32_t outSlot = allocStackSlot(sz, 16U);
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, sz);
            m_cb.computeFpAddr(kX16, argSlots[0]);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX17, outSlot);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    m_cb.ldr32(kX10, kX9, r * colStride + c * 4U);
                    m_cb.str32(kX10, kX17, c * colStride + r * 4U);
                }
            }
            m_cb.movReg(kX0, kX17, true);
            return true;
        }
        if (mop == GpuMathOp::Determinant) {
            const uint32_t dim = m_sema.types.matrixDim(argTys[0]);
            const uint32_t colStride = (dim == 2U) ? 8U : 16U;
            m_cb.computeFpAddr(kX16, argSlots[0]);
            m_cb.ldr64(kX9, kX16, 0U);
            auto loadM = [&](uint8_t vreg, uint32_t c, uint32_t r) {
                m_cb.ldrS(vreg, kX9, c * colStride + r * 4U);
            };
            if (dim == 2U) {
                loadM(kV0, 0U, 0U);
                loadM(kV1, 1U, 1U);
                m_cb.fmul(kV0, kV0, kV1, false);
                loadM(kV1, 1U, 0U);
                loadM(kV2, 0U, 1U);
                m_cb.fmul(kV1, kV1, kV2, false);
                m_cb.fsub(kV0, kV0, kV1, false);
                return true;
            }
            if (dim == 3U) {
                m_cb.fmovFromGp32(kV3, kXzr);
                const uint32_t c1[3] = {1U, 0U, 0U};
                const uint32_t c2[3] = {2U, 2U, 1U};
                for (uint32_t i = 0U; i < 3U; ++i) {
                    loadM(kV0, c1[i], 1U);
                    loadM(kV1, c2[i], 2U);
                    m_cb.fmul(kV0, kV0, kV1, false);
                    loadM(kV1, c2[i], 1U);
                    loadM(kV2, c1[i], 2U);
                    m_cb.fmul(kV1, kV1, kV2, false);
                    m_cb.fsub(kV0, kV0, kV1, false);
                    loadM(kV1, i, 0U);
                    m_cb.fmul(kV0, kV0, kV1, false);
                    if (i == 1U) {
                        m_cb.fsub(kV3, kV3, kV0, false);
                    } else {
                        m_cb.fadd(kV3, kV3, kV0, false);
                    }
                }
                m_cb.fmovToGp32(kX10, kV3);
                m_cb.fmovFromGp32(kV0, kX10);
                return true;
            }
            const uint32_t subSlot = allocStackSlot(64U, 16U);
            m_cb.computeFpAddr(kX17, subSlot);
            const uint32_t pairs[6][2] = {{0U, 1U}, {0U, 2U}, {0U, 3U}, {1U, 2U}, {1U, 3U}, {2U, 3U}};
            for (uint32_t p = 0U; p < 6U; ++p) {
                loadM(kV0, pairs[p][0], 0U);
                loadM(kV1, pairs[p][1], 1U);
                m_cb.fmul(kV0, kV0, kV1, false);
                loadM(kV1, pairs[p][1], 0U);
                loadM(kV2, pairs[p][0], 1U);
                m_cb.fmul(kV1, kV1, kV2, false);
                m_cb.fsub(kV0, kV0, kV1, false);
                m_cb.strS(kV0, kX17, p * 4U);

                loadM(kV0, pairs[p][0], 2U);
                loadM(kV1, pairs[p][1], 3U);
                m_cb.fmul(kV0, kV0, kV1, false);
                loadM(kV1, pairs[p][1], 2U);
                loadM(kV2, pairs[p][0], 3U);
                m_cb.fmul(kV1, kV1, kV2, false);
                m_cb.fsub(kV0, kV0, kV1, false);
                m_cb.strS(kV0, kX17, 24U + p * 4U);
            }
            const bool negTerm[6] = {false, true, false, false, true, false};
            m_cb.fmovFromGp32(kV0, kXzr);
            for (uint32_t p = 0U; p < 6U; ++p) {
                m_cb.ldrS(kV1, kX17, p * 4U);
                m_cb.ldrS(kV2, kX17, 24U + (5U - p) * 4U);
                m_cb.fmul(kV1, kV1, kV2, false);
                if (negTerm[p]) {
                    m_cb.fsub(kV0, kV0, kV1, false);
                } else {
                    m_cb.fadd(kV0, kV0, kV1, false);
                }
            }
            return true;
        }
        if (mop == GpuMathOp::Inverse) {
            const uint32_t dim = m_sema.types.matrixDim(argTys[0]);
            const uint32_t colStride = (dim == 2U) ? 8U : 16U;
            const uint32_t sz = typeSize(resBaseTy);
            const uint32_t outSlot = allocStackSlot(sz, 16U);
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, sz);
            m_cb.computeFpAddr(kX16, argSlots[0]);
            m_cb.ldr64(kX9, kX16, 0U);
            auto loadM = [&](uint8_t vreg, uint32_t c, uint32_t r) {
                m_cb.ldrS(vreg, kX9, c * colStride + r * 4U);
            };
            if (dim == 2U) {
                loadM(kV0, 0U, 0U);
                loadM(kV1, 1U, 1U);
                m_cb.fmul(kV0, kV0, kV1, false);
                loadM(kV1, 1U, 0U);
                loadM(kV2, 0U, 1U);
                m_cb.fmul(kV1, kV1, kV2, false);
                m_cb.fsub(kV0, kV0, kV1, false);
                m_cb.movImm64(kX10, 0x3F800000ULL);
                m_cb.fmovFromGp32(kV3, kX10);
                m_cb.fdiv(kV3, kV3, kV0, false); // invDet in v3
                m_cb.computeFpAddr(kX17, outSlot);
                auto emitEntry = [&](uint32_t dc, uint32_t dr, uint32_t sc, uint32_t sr, bool neg) {
                    loadM(kV0, sc, sr);
                    m_cb.fmul(kV0, kV0, kV3, false);
                    if (neg) {
                        m_cb.fneg(kV0, kV0, false);
                    }
                    m_cb.strS(kV0, kX17, dc * colStride + dr * 4U);
                };
                emitEntry(0U, 0U, 1U, 1U, false);
                emitEntry(0U, 1U, 0U, 1U, true);
                emitEntry(1U, 0U, 1U, 0U, true);
                emitEntry(1U, 1U, 0U, 0U, false);
                m_cb.movReg(kX0, kX17, true);
                return true;
            }
            const uint32_t cofSlot = allocStackSlot(dim == 3U ? 48U : 64U, 16U);
            m_cb.computeFpAddr(kX10, cofSlot);
            if (dim == 3U) {
                for (uint32_t c = 0U; c < 3U; ++c) {
                    const uint32_t c1 = (c + 1U) % 3U;
                    const uint32_t c2 = (c + 2U) % 3U;
                    for (uint32_t r = 0U; r < 3U; ++r) {
                        const uint32_t r1 = (r + 1U) % 3U;
                        const uint32_t r2 = (r + 2U) % 3U;
                        loadM(kV0, c1, r1);
                        loadM(kV1, c2, r2);
                        m_cb.fmul(kV0, kV0, kV1, false);
                        loadM(kV1, c2, r1);
                        loadM(kV2, c1, r2);
                        m_cb.fmul(kV1, kV1, kV2, false);
                        m_cb.fsub(kV0, kV0, kV1, false);
                        m_cb.strS(kV0, kX10, r * 16U + c * 4U);
                    }
                }
            } else {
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
                        m_cb.fmovFromGp32(kV3, kXzr);
                        const uint32_t p1[3] = {1U, 0U, 0U};
                        const uint32_t p2[3] = {2U, 2U, 1U};
                        for (uint32_t i = 0U; i < 3U; ++i) {
                            loadM(kV0, cs[p1[i]], rs[1]);
                            loadM(kV1, cs[p2[i]], rs[2]);
                            m_cb.fmul(kV0, kV0, kV1, false);
                            loadM(kV1, cs[p2[i]], rs[1]);
                            loadM(kV2, cs[p1[i]], rs[2]);
                            m_cb.fmul(kV1, kV1, kV2, false);
                            m_cb.fsub(kV0, kV0, kV1, false);
                            loadM(kV1, cs[i], rs[0]);
                            m_cb.fmul(kV0, kV0, kV1, false);
                            if (i == 1U) {
                                m_cb.fsub(kV3, kV3, kV0, false);
                            } else {
                                m_cb.fadd(kV3, kV3, kV0, false);
                            }
                        }
                        if (((c + r) & 1U) != 0U) {
                            m_cb.fneg(kV3, kV3, false);
                        }
                        m_cb.strS(kV3, kX10, r * 16U + c * 4U);
                    }
                }
            }
            m_cb.fmovFromGp32(kV0, kXzr);
            for (uint32_t c = 0U; c < dim; ++c) {
                loadM(kV1, c, 0U);
                m_cb.ldrS(kV2, kX10, c * 4U);
                m_cb.fmul(kV1, kV1, kV2, false);
                m_cb.fadd(kV0, kV0, kV1, false);
            }
            m_cb.movImm64(kX11, 0x3F800000ULL);
            m_cb.fmovFromGp32(kV3, kX11);
            m_cb.fdiv(kV3, kV3, kV0, false);
            m_cb.computeFpAddr(kX17, outSlot);
            for (uint32_t c = 0U; c < dim; ++c) {
                for (uint32_t r = 0U; r < dim; ++r) {
                    const uint32_t off = c * 16U + r * 4U;
                    m_cb.ldrS(kV0, kX10, off);
                    m_cb.fmul(kV0, kV0, kV3, false);
                    m_cb.strS(kV0, kX17, off);
                }
            }
            m_cb.movReg(kX0, kX17, true);
            return true;
        }

        if (mop == GpuMathOp::Any || mop == GpuMathOp::All) {
            const uint32_t lanes = m_sema.types.simdVecInfo(argTys[0]).lanes;
            const uint64_t mask = (lanes == 2U) ? 0x00000101ULL : ((lanes == 3U) ? 0x00010101ULL : 0x01010101ULL);
            m_cb.computeFpAddr(kX16, argSlots[0]);
            m_cb.ldr32(kX9, kX16, 0U);
            m_cb.movImm64(kX10, mask);
            m_cb.andReg(kX9, kX9, kX10, false);
            if (mop == GpuMathOp::Any) {
                m_cb.cmpImm12(kX9, 0U, false);
                m_cb.cset(kX0, kCondNe, false);
            } else {
                m_cb.cmpReg(kX9, kX10, false);
                m_cb.cset(kX0, kCondEq, false);
            }
            return true;
        }

        if (mop == GpuMathOp::Select) {
            const bool condIsVec = m_sema.types.isBoolVec(argTys[0]);
            if (resIsVec) {
                const uint32_t elemSz = typeSize(resElemTy);
                const uint32_t outSlot = allocStackSlot(16U, 16U);
                m_cb.computeFpAddr(kX17, outSlot);
                emitMemzeroConst(kX17, 16U);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    const uint32_t falseLbl = m_cb.newLabel();
                    const uint32_t nextLbl = m_cb.newLabel();
                    m_cb.computeFpAddr(kX16, argSlots[0]);
                    m_cb.ldr8(kX9, kX16, condIsVec ? l : 0U);
                    m_cb.cbzLabel(kX9, falseLbl, false);
                    const uint32_t off = l * elemSz;
                    m_cb.computeFpAddr(kX16, argSlots[1]);
                    m_cb.computeFpAddr(kX17, outSlot);
                    if (elemSz == 1U) {
                        m_cb.ldr8(kX9, kX16, off);
                        m_cb.str8(kX9, kX17, off);
                    } else {
                        m_cb.ldr32(kX9, kX16, off);
                        m_cb.str32(kX9, kX17, off);
                    }
                    m_cb.bLabel(nextLbl);
                    m_cb.bindLabel(falseLbl);
                    m_cb.computeFpAddr(kX16, argSlots[2]);
                    m_cb.computeFpAddr(kX17, outSlot);
                    if (elemSz == 1U) {
                        m_cb.ldr8(kX9, kX16, off);
                        m_cb.str8(kX9, kX17, off);
                    } else {
                        m_cb.ldr32(kX9, kX16, off);
                        m_cb.str32(kX9, kX17, off);
                    }
                    m_cb.bindLabel(nextLbl);
                }
                m_cb.computeFpAddr(kX17, outSlot);
                m_cb.ldrQ(kV0, kX17, 0U);
                return true;
            }
            const uint32_t falseLbl = m_cb.newLabel();
            const uint32_t doneLbl = m_cb.newLabel();
            m_cb.computeFpAddr(kX16, argSlots[0]);
            m_cb.ldr8(kX9, kX16, 0U);
            m_cb.cbzLabel(kX9, falseLbl, false);
            m_cb.computeFpAddr(kX16, argSlots[1]);
            loadTypedFromAddr(kX16, resBaseTy);
            m_cb.bLabel(doneLbl);
            m_cb.bindLabel(falseLbl);
            m_cb.computeFpAddr(kX16, argSlots[2]);
            loadTypedFromAddr(kX16, resBaseTy);
            m_cb.bindLabel(doneLbl);
            return true;
        }

        if (mop == GpuMathOp::Dot || mop == GpuMathOp::Length || mop == GpuMathOp::Distance) {
            const uint32_t n0 = isSimdVec(argTys[0]) ? m_sema.types.simdVecInfo(argTys[0]).lanes : 1U;
            m_cb.fmovFromGp32(kV0, kXzr);
            for (uint32_t l = 0U; l < n0; ++l) {
                loadF32Lane(kV1, 0U, l);
                if (mop == GpuMathOp::Dot) {
                    loadF32Lane(kV2, 1U, l);
                    m_cb.fmul(kV1, kV1, kV2, false);
                } else if (mop == GpuMathOp::Length) {
                    m_cb.fmul(kV1, kV1, kV1, false);
                } else {
                    loadF32Lane(kV2, 1U, l);
                    m_cb.fsub(kV1, kV1, kV2, false);
                    m_cb.fmul(kV1, kV1, kV1, false);
                }
                m_cb.fadd(kV0, kV0, kV1, false);
            }
            if (mop != GpuMathOp::Dot) {
                m_cb.fsqrt(kV0, kV0, false);
            }
            return true;
        }

        if (mop == GpuMathOp::Normalize) {
            const uint32_t outSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, 16U);
            m_cb.fmovFromGp32(kV2, kXzr);
            for (uint32_t l = 0U; l < resLanes; ++l) {
                loadF32Lane(kV1, 0U, l);
                m_cb.fmul(kV1, kV1, kV1, false);
                m_cb.fadd(kV2, kV2, kV1, false);
            }
            m_cb.fsqrt(kV2, kV2, false);
            m_cb.computeFpAddr(kX17, outSlot);
            for (uint32_t l = 0U; l < resLanes; ++l) {
                loadF32Lane(kV0, 0U, l);
                m_cb.fdiv(kV0, kV0, kV2, false);
                m_cb.strS(kV0, kX17, l * 4U);
            }
            m_cb.ldrQ(kV0, kX17, 0U);
            return true;
        }

        if (mop == GpuMathOp::Cross) {
            const uint32_t outSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, 16U);
            const uint32_t a1[3] = {1U, 2U, 0U};
            const uint32_t b1[3] = {2U, 0U, 1U};
            for (uint32_t l = 0U; l < 3U; ++l) {
                loadF32Lane(kV0, 0U, a1[l]);
                loadF32Lane(kV1, 1U, b1[l]);
                m_cb.fmul(kV0, kV0, kV1, false);
                loadF32Lane(kV1, 0U, b1[l]);
                loadF32Lane(kV2, 1U, a1[l]);
                m_cb.fmul(kV1, kV1, kV2, false);
                m_cb.fsub(kV0, kV0, kV1, false);
                m_cb.strS(kV0, kX17, l * 4U);
            }
            m_cb.ldrQ(kV0, kX17, 0U);
            return true;
        }

        if (mop == GpuMathOp::Reflect || mop == GpuMathOp::FaceForward || mop == GpuMathOp::Refract) {
            const uint32_t outSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, 16U);
            const size_t dotA = (mop == GpuMathOp::FaceForward) ? 2U : 1U;
            const size_t dotB = (mop == GpuMathOp::FaceForward) ? 1U : 0U;
            m_cb.fmovFromGp32(kV3, kXzr);
            for (uint32_t l = 0U; l < resLanes; ++l) {
                loadF32Lane(kV1, dotA, l);
                loadF32Lane(kV2, dotB, l);
                m_cb.fmul(kV1, kV1, kV2, false);
                m_cb.fadd(kV3, kV3, kV1, false);
            }
            if (mop == GpuMathOp::Reflect) {
                m_cb.movImm64(kX10, 0x40000000ULL);
                m_cb.fmovFromGp32(kV2, kX10);
                m_cb.fmul(kV3, kV3, kV2, false);
                m_cb.computeFpAddr(kX17, outSlot);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    loadF32Lane(kV0, 0U, l);
                    loadF32Lane(kV1, 1U, l);
                    m_cb.fmul(kV1, kV1, kV3, false);
                    m_cb.fsub(kV0, kV0, kV1, false);
                    m_cb.strS(kV0, kX17, l * 4U);
                }
            } else if (mop == GpuMathOp::FaceForward) {
                const uint32_t keepLbl = m_cb.newLabel();
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.fmovFromGp32(kV1, kXzr);
                m_cb.fcmp(kV3, kV1, false);
                m_cb.bCondLabel(kCondMi, keepLbl);
                m_cb.computeFpAddr(kX17, outSlot);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    loadF32Lane(kV0, 0U, l);
                    m_cb.fneg(kV0, kV0, false);
                    m_cb.strS(kV0, kX17, l * 4U);
                }
                m_cb.bLabel(doneLbl);
                m_cb.bindLabel(keepLbl);
                m_cb.computeFpAddr(kX17, outSlot);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    loadF32Lane(kV0, 0U, l);
                    m_cb.strS(kV0, kX17, l * 4U);
                }
                m_cb.bindLabel(doneLbl);
            } else {
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.fmul(kV0, kV3, kV3, false); // d*d
                m_cb.movImm64(kX10, 0x3F800000ULL);
                m_cb.fmovFromGp32(kV1, kX10);
                m_cb.fsub(kV1, kV1, kV0, false); // 1 - d*d
                loadF32Lane(kV2, 2U, 0U); // eta
                m_cb.fmul(kV0, kV2, kV2, false); // eta*eta
                m_cb.fmul(kV1, kV1, kV0, false);
                m_cb.fmovFromGp32(kV0, kX10);
                m_cb.fsub(kV0, kV0, kV1, false); // k
                m_cb.fmovFromGp32(kV1, kXzr);
                m_cb.fcmp(kV0, kV1, false);
                m_cb.bCondLabel(kCondMi, doneLbl);
                m_cb.fsqrt(kV0, kV0, false); // sqrt(k)
                m_cb.fmul(kV1, kV2, kV3, false); // eta*d
                m_cb.fadd(kV3, kV1, kV0, false); // coeff = eta*d + sqrt(k)
                m_cb.computeFpAddr(kX17, outSlot);
                for (uint32_t l = 0U; l < resLanes; ++l) {
                    loadF32Lane(kV0, 0U, l);
                    m_cb.fmul(kV0, kV0, kV2, false);
                    loadF32Lane(kV1, 1U, l);
                    m_cb.fmul(kV1, kV1, kV3, false);
                    m_cb.fsub(kV0, kV0, kV1, false);
                    m_cb.strS(kV0, kX17, l * 4U);
                }
                m_cb.bindLabel(doneLbl);
            }
            m_cb.computeFpAddr(kX17, outSlot);
            if (resIsVec) {
                m_cb.ldrQ(kV0, kX17, 0U);
            } else {
                loadTypedFromAddr(kX17, resBaseTy);
            }
            return true;
        }

        if (mop == GpuMathOp::PackUnorm4x8 || mop == GpuMathOp::PackSnorm4x8 || mop == GpuMathOp::PackUnorm2x16
            || mop == GpuMathOp::PackSnorm2x16 || mop == GpuMathOp::PackHalf2x16) {
            const uint32_t accSlot = allocStackSlot(8U, 16U);
            m_cb.computeFpAddr(kX16, accSlot);
            m_cb.str32(kXzr, kX16, 0U);
            if (mop == GpuMathOp::PackHalf2x16) {
                m_cb.computeFpAddr(kX16, argSlots[0]);
                m_cb.ldr32(kX10, kX16, 0U);
                emitF32ToF16();
                m_cb.computeFpAddr(kX16, accSlot);
                m_cb.str32(kX0, kX16, 0U);
                m_cb.computeFpAddr(kX16, argSlots[0]);
                m_cb.ldr32(kX10, kX16, 4U);
                emitF32ToF16();
                m_cb.movImm64(kX11, 16ULL);
                m_cb.lslReg(kX0, kX0, kX11, false);
                m_cb.computeFpAddr(kX16, accSlot);
                m_cb.ldr32(kX9, kX16, 0U);
                m_cb.orrReg(kX0, kX0, kX9, false);
                return true;
            }
            const bool is4x8 = (mop == GpuMathOp::PackUnorm4x8 || mop == GpuMathOp::PackSnorm4x8);
            const bool isSignedNorm = (mop == GpuMathOp::PackSnorm4x8 || mop == GpuMathOp::PackSnorm2x16);
            const uint32_t cnt = is4x8 ? 4U : 2U;
            const uint32_t shift = is4x8 ? 8U : 16U;
            const uint64_t scaleBits =
                is4x8 ? (isSignedNorm ? 0x42FE0000ULL : 0x437F0000ULL) : (isSignedNorm ? 0x46FFFE00ULL : 0x477FFF00ULL);
            const uint64_t loBits = isSignedNorm ? 0xBF800000ULL : 0ULL;
            const uint64_t mask = is4x8 ? 0xFFULL : 0xFFFFULL;
            for (uint32_t l = 0U; l < cnt; ++l) {
                loadF32Lane(kV0, 0U, l);
                m_cb.movImm64(kX10, loBits);
                m_cb.fmovFromGp32(kV1, kX10);
                m_cb.fmaxnm(kV0, kV0, kV1, false);
                m_cb.movImm64(kX10, 0x3F800000ULL);
                m_cb.fmovFromGp32(kV1, kX10);
                m_cb.fminnm(kV0, kV0, kV1, false);
                m_cb.movImm64(kX10, scaleBits);
                m_cb.fmovFromGp32(kV1, kX10);
                m_cb.fmul(kV0, kV0, kV1, false);
                m_cb.frinta(kV0, kV0, false);
                m_cb.fcvtzs(kX9, kV0, false, false);
                m_cb.movImm64(kX10, mask);
                m_cb.andReg(kX9, kX9, kX10, false);
                if (l > 0U) {
                    m_cb.movImm64(kX11, static_cast<uint64_t>(l * shift));
                    m_cb.lslReg(kX9, kX9, kX11, false);
                }
                m_cb.computeFpAddr(kX16, accSlot);
                m_cb.ldr32(kX10, kX16, 0U);
                m_cb.orrReg(kX10, kX10, kX9, false);
                m_cb.str32(kX10, kX16, 0U);
            }
            m_cb.computeFpAddr(kX16, accSlot);
            m_cb.ldr32(kX0, kX16, 0U);
            return true;
        }

        if (mop == GpuMathOp::UnpackUnorm4x8 || mop == GpuMathOp::UnpackSnorm4x8 || mop == GpuMathOp::UnpackUnorm2x16
            || mop == GpuMathOp::UnpackSnorm2x16 || mop == GpuMathOp::UnpackHalf2x16) {
            const uint32_t outSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX17, outSlot);
            emitMemzeroConst(kX17, 16U);
            if (mop == GpuMathOp::UnpackHalf2x16) {
                m_cb.computeFpAddr(kX16, argSlots[0]);
                m_cb.ldr32(kX10, kX16, 0U);
                m_cb.movImm64(kX11, 0xFFFFULL);
                m_cb.andReg(kX10, kX10, kX11, false);
                emitF16ToF32();
                m_cb.computeFpAddr(kX17, outSlot);
                m_cb.str32(kX0, kX17, 0U);
                m_cb.computeFpAddr(kX16, argSlots[0]);
                m_cb.ldr32(kX10, kX16, 0U);
                m_cb.movImm64(kX11, 16ULL);
                m_cb.lsrReg(kX10, kX10, kX11, false);
                emitF16ToF32();
                m_cb.computeFpAddr(kX17, outSlot);
                m_cb.str32(kX0, kX17, 4U);
                m_cb.ldrQ(kV0, kX17, 0U);
                return true;
            }
            const bool is4x8 = (mop == GpuMathOp::UnpackUnorm4x8 || mop == GpuMathOp::UnpackSnorm4x8);
            const bool isSignedNorm = (mop == GpuMathOp::UnpackSnorm4x8 || mop == GpuMathOp::UnpackSnorm2x16);
            const uint32_t cnt = is4x8 ? 4U : 2U;
            const uint32_t shift = is4x8 ? 8U : 16U;
            const uint64_t divBits =
                is4x8 ? (isSignedNorm ? 0x42FE0000ULL : 0x437F0000ULL) : (isSignedNorm ? 0x46FFFE00ULL : 0x477FFF00ULL);
            for (uint32_t l = 0U; l < cnt; ++l) {
                m_cb.computeFpAddr(kX16, argSlots[0]);
                m_cb.ldr32(kX9, kX16, 0U);
                if (l > 0U) {
                    m_cb.movImm64(kX11, static_cast<uint64_t>(l * shift));
                    m_cb.lsrReg(kX9, kX9, kX11, false);
                }
                if (isSignedNorm) {
                    if (is4x8) {
                        m_cb.sxtb(kX9, kX9);
                    } else {
                        m_cb.sxth(kX9, kX9);
                    }
                    m_cb.scvtf(kV0, kX9, true, false);
                } else {
                    if (is4x8) {
                        m_cb.uxtb(kX9, kX9);
                    } else {
                        m_cb.uxth(kX9, kX9);
                    }
                    m_cb.ucvtf(kV0, kX9, true, false);
                }
                m_cb.movImm64(kX10, divBits);
                m_cb.fmovFromGp32(kV1, kX10);
                m_cb.fdiv(kV0, kV0, kV1, false);
                if (isSignedNorm) {
                    m_cb.movImm64(kX10, 0xBF800000ULL);
                    m_cb.fmovFromGp32(kV1, kX10);
                    m_cb.fmaxnm(kV0, kV0, kV1, false);
                }
                m_cb.computeFpAddr(kX17, outSlot);
                m_cb.strS(kV0, kX17, l * 4U);
            }
            m_cb.computeFpAddr(kX17, outSlot);
            m_cb.ldrQ(kV0, kX17, 0U);
            return true;
        }

        const uint32_t outSlot = allocStackSlot(16U, 16U);
        m_cb.computeFpAddr(kX17, outSlot);
        emitMemzeroConst(kX17, 16U);
        const uint32_t outElemSz = typeSize(resElemTy);
        for (uint32_t l = 0U; l < resLanes; ++l) {
            const uint32_t outOff = l * outElemSz;
            m_cb.computeFpAddr(kX17, outSlot);
            switch (mop) {
            case GpuMathOp::Abs:
                if (resIsFloat) {
                    loadU32Lane(kX9, 0U, l);
                    m_cb.movImm64(kX10, 0x7FFFFFFFULL);
                    m_cb.andReg(kX9, kX9, kX10, false);
                    m_cb.str32(kX9, kX17, outOff);
                } else if (resIsSigned) {
                    loadU32Lane(kX9, 0U, l);
                    const uint32_t nonNeg = m_cb.newLabel();
                    const uint32_t doneL = m_cb.newLabel();
                    m_cb.cmpImm12(kX9, 0U, false);
                    m_cb.bCondLabel(kCondGe, nonNeg);
                    m_cb.movImm64(kX10, 0x80000000ULL);
                    m_cb.cmpReg(kX9, kX10, false);
                    const uint32_t notMin = m_cb.newLabel();
                    m_cb.bCondLabel(kCondNe, notMin);
                    m_cb.movImm64(kX9, 0x7FFFFFFFULL);
                    m_cb.bLabel(doneL);
                    m_cb.bindLabel(notMin);
                    m_cb.subReg(kX9, kXzr, kX9, false);
                    m_cb.bindLabel(nonNeg);
                    m_cb.bindLabel(doneL);
                    m_cb.str32(kX9, kX17, outOff);
                } else {
                    loadU32Lane(kX9, 0U, l);
                    m_cb.str32(kX9, kX17, outOff);
                }
                break;
            case GpuMathOp::Floor:
                loadF32Lane(kV0, 0U, l);
                m_cb.frintm(kV0, kV0, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::Ceil:
                loadF32Lane(kV0, 0U, l);
                m_cb.frintp(kV0, kV0, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::Trunc:
                loadF32Lane(kV0, 0U, l);
                m_cb.frintz(kV0, kV0, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::Round:
                loadF32Lane(kV0, 0U, l);
                m_cb.frinta(kV0, kV0, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::Fract:
                loadF32Lane(kV0, 0U, l);
                m_cb.frintm(kV1, kV0, false);
                m_cb.fsub(kV0, kV0, kV1, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::Sqrt:
                loadF32Lane(kV0, 0U, l);
                m_cb.fsqrt(kV0, kV0, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::InverseSqrt:
                loadF32Lane(kV1, 0U, l);
                m_cb.fsqrt(kV1, kV1, false);
                m_cb.movImm64(kX10, 0x3F800000ULL);
                m_cb.fmovFromGp32(kV0, kX10);
                m_cb.fdiv(kV0, kV0, kV1, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::Radians:
            case GpuMathOp::Degrees:
                loadF32Lane(kV0, 0U, l);
                m_cb.movImm64(kX10, (mop == GpuMathOp::Radians) ? 0x3C8EFA35ULL : 0x42652EE1ULL);
                m_cb.fmovFromGp32(kV1, kX10);
                m_cb.fmul(kV0, kV0, kV1, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::Sign:
                if (resIsFloat) {
                    const uint32_t posLbl = m_cb.newLabel();
                    const uint32_t negLbl = m_cb.newLabel();
                    const uint32_t doneL = m_cb.newLabel();
                    loadF32Lane(kV0, 0U, l);
                    m_cb.fmovFromGp32(kV1, kXzr);
                    m_cb.fcmp(kV0, kV1, false);
                    m_cb.bCondLabel(kCondGt, posLbl);
                    m_cb.bCondLabel(kCondMi, negLbl);
                    m_cb.movz(kX9, 0U, 0U, false);
                    m_cb.bLabel(doneL);
                    m_cb.bindLabel(posLbl);
                    m_cb.movImm64(kX9, 0x3F800000ULL);
                    m_cb.bLabel(doneL);
                    m_cb.bindLabel(negLbl);
                    m_cb.movImm64(kX9, 0xBF800000ULL);
                    m_cb.bindLabel(doneL);
                    m_cb.str32(kX9, kX17, outOff);
                } else {
                    const uint32_t posLbl = m_cb.newLabel();
                    const uint32_t negLbl = m_cb.newLabel();
                    const uint32_t doneL = m_cb.newLabel();
                    loadU32Lane(kX10, 0U, l);
                    m_cb.cmpImm12(kX10, 0U, false);
                    m_cb.bCondLabel(kCondGt, posLbl);
                    m_cb.bCondLabel(kCondLt, negLbl);
                    m_cb.movz(kX9, 0U, 0U, false);
                    m_cb.bLabel(doneL);
                    m_cb.bindLabel(posLbl);
                    m_cb.movz(kX9, 1U, 0U, false);
                    m_cb.bLabel(doneL);
                    m_cb.bindLabel(negLbl);
                    m_cb.movImm64(kX9, 0xFFFFFFFFULL);
                    m_cb.bindLabel(doneL);
                    m_cb.str32(kX9, kX17, outOff);
                }
                break;
            case GpuMathOp::Min:
            case GpuMathOp::Max:
                if (resIsFloat) {
                    loadF32Lane(kV0, 0U, l);
                    loadF32Lane(kV1, 1U, l);
                    if (mop == GpuMathOp::Min) {
                        m_cb.fminnm(kV0, kV0, kV1, false);
                    } else {
                        m_cb.fmaxnm(kV0, kV0, kV1, false);
                    }
                    m_cb.strS(kV0, kX17, outOff);
                } else {
                    loadU32Lane(kX9, 0U, l);
                    loadU32Lane(kX10, 1U, l);
                    m_cb.cmpReg(kX9, kX10, false);
                    const uint8_t takeX9 =
                        (mop == GpuMathOp::Min) ? (resIsSigned ? kCondLt : kCondCc) : (resIsSigned ? kCondGt : kCondHi);
                    m_cb.csel(kX9, kX9, kX10, takeX9, false);
                    m_cb.str32(kX9, kX17, outOff);
                }
                break;
            case GpuMathOp::Clamp:
                if (resIsFloat) {
                    loadF32Lane(kV0, 0U, l);
                    loadF32Lane(kV1, 1U, l);
                    m_cb.fmaxnm(kV0, kV0, kV1, false);
                    loadF32Lane(kV1, 2U, l);
                    m_cb.fminnm(kV0, kV0, kV1, false);
                    m_cb.strS(kV0, kX17, outOff);
                } else {
                    loadU32Lane(kX9, 0U, l);
                    loadU32Lane(kX10, 1U, l);
                    m_cb.cmpReg(kX9, kX10, false);
                    m_cb.csel(kX9, kX10, kX9, resIsSigned ? kCondLt : kCondCc, false);
                    loadU32Lane(kX10, 2U, l);
                    m_cb.cmpReg(kX9, kX10, false);
                    m_cb.csel(kX9, kX10, kX9, resIsSigned ? kCondGt : kCondHi, false);
                    m_cb.str32(kX9, kX17, outOff);
                }
                break;
            case GpuMathOp::Step: {
                loadF32Lane(kV0, 0U, l);
                loadF32Lane(kV1, 1U, l);
                m_cb.fcmp(kV1, kV0, false);
                m_cb.movz(kX9, 0U, 0U, false);
                m_cb.movImm64(kX10, 0x3F800000ULL);
                m_cb.csel(kX9, kX9, kX10, kCondMi, false);
                m_cb.str32(kX9, kX17, outOff);
                break;
            }
            case GpuMathOp::Mix:
                loadF32Lane(kV0, 0U, l);
                loadF32Lane(kV1, 1U, l);
                loadF32Lane(kV2, 2U, l);
                m_cb.fmul(kV1, kV1, kV2, false);
                m_cb.movImm64(kX10, 0x3F800000ULL);
                m_cb.fmovFromGp32(kV3, kX10);
                m_cb.fsub(kV3, kV3, kV2, false);
                m_cb.fmul(kV0, kV0, kV3, false);
                m_cb.fadd(kV0, kV0, kV1, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::SmoothStep:
                loadF32Lane(kV0, 2U, l);
                loadF32Lane(kV1, 0U, l);
                loadF32Lane(kV2, 1U, l);
                m_cb.fsub(kV0, kV0, kV1, false);
                m_cb.fsub(kV2, kV2, kV1, false);
                m_cb.fdiv(kV0, kV0, kV2, false);
                m_cb.fmovFromGp32(kV1, kXzr);
                m_cb.fmaxnm(kV0, kV0, kV1, false);
                m_cb.movImm64(kX10, 0x3F800000ULL);
                m_cb.fmovFromGp32(kV1, kX10);
                m_cb.fminnm(kV0, kV0, kV1, false);
                m_cb.fmul(kV1, kV0, kV0, false);
                m_cb.movImm64(kX10, 0x40000000ULL);
                m_cb.fmovFromGp32(kV2, kX10);
                m_cb.fmul(kV0, kV0, kV2, false);
                m_cb.movImm64(kX10, 0x40400000ULL);
                m_cb.fmovFromGp32(kV2, kX10);
                m_cb.fsub(kV2, kV2, kV0, false);
                m_cb.fmul(kV1, kV1, kV2, false);
                m_cb.strS(kV1, kX17, outOff);
                break;
            case GpuMathOp::Fma:
                loadF32Lane(kV0, 0U, l);
                loadF32Lane(kV1, 1U, l);
                loadF32Lane(kV2, 2U, l);
                m_cb.fmadd(kV0, kV0, kV1, kV2, false);
                m_cb.strS(kV0, kX17, outOff);
                break;
            case GpuMathOp::Clz:
                loadU32Lane(kX9, 0U, l);
                m_cb.clz32(kX9, kX9);
                m_cb.str32(kX9, kX17, outOff);
                break;
            case GpuMathOp::Ctz:
                loadU32Lane(kX9, 0U, l);
                m_cb.rbit32(kX9, kX9);
                m_cb.clz32(kX9, kX9);
                m_cb.str32(kX9, kX17, outOff);
                break;
            case GpuMathOp::ReverseBits:
                loadU32Lane(kX9, 0U, l);
                m_cb.rbit32(kX9, kX9);
                m_cb.str32(kX9, kX17, outOff);
                break;
            case GpuMathOp::Popcnt:
                loadU32Lane(kX9, 0U, l);
                m_cb.movImm64(kX12, 1ULL);
                m_cb.lsrReg(kX10, kX9, kX12, false);
                m_cb.movImm64(kX11, 0x55555555ULL);
                m_cb.andReg(kX10, kX10, kX11, false);
                m_cb.subReg(kX9, kX9, kX10, false);
                m_cb.movImm64(kX12, 2ULL);
                m_cb.lsrReg(kX10, kX9, kX12, false);
                m_cb.movImm64(kX11, 0x33333333ULL);
                m_cb.andReg(kX9, kX9, kX11, false);
                m_cb.andReg(kX10, kX10, kX11, false);
                m_cb.addReg(kX9, kX9, kX10, false);
                m_cb.movImm64(kX12, 4ULL);
                m_cb.lsrReg(kX10, kX9, kX12, false);
                m_cb.addReg(kX9, kX9, kX10, false);
                m_cb.movImm64(kX11, 0x0F0F0F0FULL);
                m_cb.andReg(kX9, kX9, kX11, false);
                m_cb.movImm64(kX11, 0x01010101ULL);
                m_cb.mulReg(kX9, kX9, kX11, false);
                m_cb.movImm64(kX12, 24ULL);
                m_cb.lsrReg(kX9, kX9, kX12, false);
                m_cb.str32(kX9, kX17, outOff);
                break;
            case GpuMathOp::BitfieldExtract: {
                const uint32_t zeroL = m_cb.newLabel();
                const uint32_t fullL = m_cb.newLabel();
                const uint32_t doneL = m_cb.newLabel();
                loadU32Lane(kX9, 0U, l);
                m_cb.computeFpAddr(kX16, argSlots[1]);
                m_cb.ldr32(kX10, kX16, 0U); // off
                m_cb.computeFpAddr(kX16, argSlots[2]);
                m_cb.ldr32(kX11, kX16, 0U); // cnt
                m_cb.cbzLabel(kX11, zeroL, false);
                m_cb.cmpImm12(kX10, 32U, false);
                m_cb.bCondLabel(kCondCs, zeroL);
                m_cb.cmpImm12(kX11, 32U, false);
                m_cb.bCondLabel(kCondCs, fullL);
                if (resIsSigned) {
                    m_cb.addReg(kX12, kX10, kX11, false);
                    m_cb.cmpImm12(kX12, 32U, false);
                    const uint32_t noClamp = m_cb.newLabel();
                    m_cb.bCondLabel(kCondLs, noClamp);
                    m_cb.movImm64(kX11, 32ULL);
                    m_cb.subReg(kX11, kX11, kX10, false);
                    m_cb.bindLabel(noClamp);
                    m_cb.movImm64(kX12, 32ULL);
                    m_cb.subReg(kX12, kX12, kX10, false);
                    m_cb.subReg(kX12, kX12, kX11, false);
                    m_cb.lslReg(kX9, kX9, kX12, false);
                    m_cb.movImm64(kX12, 32ULL);
                    m_cb.subReg(kX12, kX12, kX11, false);
                    m_cb.asrReg(kX9, kX9, kX12, false);
                } else {
                    m_cb.lsrReg(kX9, kX9, kX10, false);
                    m_cb.movImm64(kX12, 1ULL);
                    m_cb.lslReg(kX12, kX12, kX11, false);
                    m_cb.subImm12(kX12, kX12, 1U, false);
                    m_cb.andReg(kX9, kX9, kX12, false);
                }
                m_cb.bLabel(doneL);
                m_cb.bindLabel(fullL);
                if (resIsSigned) {
                    m_cb.asrReg(kX9, kX9, kX10, false);
                } else {
                    m_cb.lsrReg(kX9, kX9, kX10, false);
                }
                m_cb.bLabel(doneL);
                m_cb.bindLabel(zeroL);
                m_cb.movz(kX9, 0U, 0U, false);
                m_cb.bindLabel(doneL);
                m_cb.str32(kX9, kX17, outOff);
                break;
            }
            case GpuMathOp::BitfieldInsert: {
                const uint32_t doneL = m_cb.newLabel();
                const uint32_t maskFull = m_cb.newLabel();
                const uint32_t haveMask = m_cb.newLabel();
                loadU32Lane(kX9, 0U, l); // base
                loadU32Lane(kX10, 1U, l); // ins
                m_cb.computeFpAddr(kX16, argSlots[2]);
                m_cb.ldr32(kX11, kX16, 0U); // off
                m_cb.computeFpAddr(kX16, argSlots[3]);
                m_cb.ldr32(kX12, kX16, 0U); // cnt
                m_cb.cbzLabel(kX12, doneL, false);
                m_cb.cmpImm12(kX11, 32U, false);
                m_cb.bCondLabel(kCondCs, doneL);
                m_cb.cmpImm12(kX12, 32U, false);
                m_cb.bCondLabel(kCondCs, maskFull);
                m_cb.movImm64(kX13, 1ULL);
                m_cb.lslReg(kX13, kX13, kX12, false);
                m_cb.subImm12(kX13, kX13, 1U, false);
                m_cb.bLabel(haveMask);
                m_cb.bindLabel(maskFull);
                m_cb.movImm64(kX13, 0xFFFFFFFFULL);
                m_cb.bindLabel(haveMask);
                m_cb.andReg(kX10, kX10, kX13, false);
                m_cb.lslReg(kX10, kX10, kX11, false);
                m_cb.lslReg(kX13, kX13, kX11, false);
                m_cb.mvnReg(kX13, kX13, false);
                m_cb.andReg(kX9, kX9, kX13, false);
                m_cb.orrReg(kX9, kX9, kX10, false);
                m_cb.bindLabel(doneL);
                m_cb.str32(kX9, kX17, outOff);
                break;
            }
            case GpuMathOp::IsNan:
                loadF32Lane(kV0, 0U, l);
                m_cb.fcmp(kV0, kV0, false);
                m_cb.cset(kX9, kCondVs, false);
                m_cb.str8(kX9, kX17, outOff);
                break;
            case GpuMathOp::IsInf:
                loadU32Lane(kX9, 0U, l);
                m_cb.movImm64(kX10, 0x7FFFFFFFULL);
                m_cb.andReg(kX9, kX9, kX10, false);
                m_cb.movImm64(kX10, 0x7F800000ULL);
                m_cb.cmpReg(kX9, kX10, false);
                m_cb.cset(kX9, kCondEq, false);
                m_cb.str8(kX9, kX17, outOff);
                break;
            default:
                fail(m_ast.spans[id], "unsupported gpu math operation in AArch64 lowering");
                return false;
            }
        }

        m_cb.computeFpAddr(kX17, outSlot);
        if (resIsVec) {
            m_cb.ldrQ(kV0, kX17, 0U);
        } else {
            loadTypedFromAddr(kX17, resBaseTy);
        }
        return true;
    }

    bool emitKernelDispatchCpu(NodeId id, uint32_t kIdx, uint32_t argStart, uint32_t argCount)
    {
        if (kIdx >= m_sema.kernels.size() || argCount < 2U) {
            fail(m_ast.spans[id], "invalid Shader.dispatch_cpu call in AArch64 lowering");
            return false;
        }
        const auto& ki = m_sema.kernels[kIdx];
        const auto& kfn = m_sema.fns[ki.fnIdx];
        if (kfn.params.size() > 8U) {
            fail(m_ast.spans[id], "AArch64 Shader.dispatch_cpu supports up to 8 parameters");
            return false;
        }

        const NodeId gridExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
        if (!emitExpr(gridExpr, true)) {
            return false;
        }
        const uint32_t txSlot = allocStackSlot(8U, 16U);
        const uint32_t tySlot = allocStackSlot(8U, 16U);
        const uint32_t tzSlot = allocStackSlot(8U, 16U);
        const uint32_t kxSlot = allocStackSlot(8U, 16U);
        const uint32_t kySlot = allocStackSlot(8U, 16U);
        const uint32_t kzSlot = allocStackSlot(8U, 16U);

        m_cb.movReg(kX9, kX0, true);
        m_cb.ldr32(kX10, kX9, 0U);
        m_cb.movImm64(kX11, ki.wgX);
        m_cb.mulReg(kX10, kX10, kX11, true);
        m_cb.computeFpAddr(kX16, txSlot);
        m_cb.str64(kX10, kX16, 0U);

        m_cb.ldr32(kX10, kX9, 4U);
        m_cb.movImm64(kX11, ki.wgY);
        m_cb.mulReg(kX10, kX10, kX11, true);
        m_cb.computeFpAddr(kX16, tySlot);
        m_cb.str64(kX10, kX16, 0U);

        m_cb.ldr32(kX10, kX9, 8U);
        m_cb.movImm64(kX11, ki.wgZ);
        m_cb.mulReg(kX10, kX10, kX11, true);
        m_cb.computeFpAddr(kX16, tzSlot);
        m_cb.str64(kX10, kX16, 0U);

        m_cb.computeFpAddr(kX16, txSlot);
        m_cb.ldr64(kX9, kX16, 0U);
        m_cb.computeFpAddr(kX16, tySlot);
        m_cb.ldr64(kX10, kX16, 0U);
        m_cb.orrReg(kX9, kX9, kX10, true);
        m_cb.computeFpAddr(kX16, tzSlot);
        m_cb.ldr64(kX10, kX16, 0U);
        m_cb.orrReg(kX9, kX9, kX10, true);
        m_cb.lsrImm32(kX9, kX9);
        const uint32_t dimOkLbl = m_cb.newLabel();
        m_cb.cbzLabel(kX9, dimOkLbl, true);
        m_cb.brk0();
        m_cb.bindLabel(dimOkLbl);

        struct DispatchArg
        {
            bool isFp = false;
            uint32_t slot = 0U;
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
            if (byPtr) {
                const uint32_t psz = typeSize(paramTy);
                const uint32_t copySlot =
                    allocStackSlot(std::max<uint32_t>(psz, 16U), std::max<uint32_t>(typeAlign(paramTy), 16U));
                const uint32_t ptrSlot = allocStackSlot(8U, 16U);
                m_cb.computeFpAddr(kX17, copySlot);
                emitMemcpyConst(kX17, kX0, psz);
                m_cb.computeFpAddr(kX16, ptrSlot);
                m_cb.str64(kX17, kX16, 0U);
                paramArgs[b.paramIdx] = DispatchArg{false, ptrSlot};
            } else if (isSimdVec(paramTy) || isFloat(paramTy)) {
                const uint32_t sp = allocStackSlot(16U, 16U);
                m_cb.computeFpAddr(kX16, sp);
                m_cb.strQ(kV0, kX16, 0U);
                paramArgs[b.paramIdx] = DispatchArg{true, sp};
            } else {
                const uint32_t sp = allocStackSlot(8U, 16U);
                m_cb.computeFpAddr(kX16, sp);
                m_cb.str64(kX0, kX16, 0U);
                paramArgs[b.paramIdx] = DispatchArg{false, sp};
            }
        }

        uint32_t gidSlot = 0U;
        if (ki.hasGlobalId) {
            gidSlot = allocStackSlot(16U, 16U);
            paramArgs[ki.globalIdParamIdx] = DispatchArg{ki.globalIdIsVec3, gidSlot};
        }

        uint32_t fpcrSavedSlot = 0U;
        if (ki.fpMode == KernelFpMode::Exact) {
            fpcrSavedSlot = allocStackSlot(8U, 16U);
            m_cb.mrsFpcr(kX9);
            m_cb.computeFpAddr(kX16, fpcrSavedSlot);
            m_cb.str64(kX9, kX16, 0U);
            m_cb.movImm64(kX10, ~(3ULL << 22U));
            m_cb.andReg(kX9, kX9, kX10, true);
            m_cb.movImm64(kX10, 1ULL << 24U);
            m_cb.orrReg(kX9, kX9, kX10, true);
            m_cb.msrFpcr(kX9);
        }

        const uint32_t zLoop = m_cb.newLabel();
        const uint32_t zDone = m_cb.newLabel();
        const uint32_t yLoop = m_cb.newLabel();
        const uint32_t yDone = m_cb.newLabel();
        const uint32_t xLoop = m_cb.newLabel();
        const uint32_t xDone = m_cb.newLabel();

        m_cb.computeFpAddr(kX16, kzSlot);
        m_cb.str64(kXzr, kX16, 0U);
        m_cb.bindLabel(zLoop);
        m_cb.computeFpAddr(kX16, kzSlot);
        m_cb.ldr64(kX9, kX16, 0U);
        m_cb.computeFpAddr(kX16, tzSlot);
        m_cb.ldr64(kX10, kX16, 0U);
        m_cb.cmpReg(kX9, kX10, true);
        m_cb.bCondLabel(kCondCs, zDone);

        m_cb.computeFpAddr(kX16, kySlot);
        m_cb.str64(kXzr, kX16, 0U);
        m_cb.bindLabel(yLoop);
        m_cb.computeFpAddr(kX16, kySlot);
        m_cb.ldr64(kX9, kX16, 0U);
        m_cb.computeFpAddr(kX16, tySlot);
        m_cb.ldr64(kX10, kX16, 0U);
        m_cb.cmpReg(kX9, kX10, true);
        m_cb.bCondLabel(kCondCs, yDone);

        m_cb.computeFpAddr(kX16, kxSlot);
        m_cb.str64(kXzr, kX16, 0U);
        m_cb.bindLabel(xLoop);
        m_cb.computeFpAddr(kX16, kxSlot);
        m_cb.ldr64(kX9, kX16, 0U);
        m_cb.computeFpAddr(kX16, txSlot);
        m_cb.ldr64(kX10, kX16, 0U);
        m_cb.cmpReg(kX9, kX10, true);
        m_cb.bCondLabel(kCondCs, xDone);

        if (ki.hasGlobalId) {
            m_cb.computeFpAddr(kX17, gidSlot);
            if (ki.globalIdIsVec3) {
                m_cb.computeFpAddr(kX16, kxSlot);
                m_cb.ldr32(kX9, kX16, 0U);
                m_cb.str32(kX9, kX17, 0U);
                m_cb.computeFpAddr(kX16, kySlot);
                m_cb.ldr32(kX9, kX16, 0U);
                m_cb.str32(kX9, kX17, 4U);
                m_cb.computeFpAddr(kX16, kzSlot);
                m_cb.ldr32(kX9, kX16, 0U);
                m_cb.str32(kX9, kX17, 8U);
                m_cb.str32(kXzr, kX17, 12U);
            } else {
                m_cb.computeFpAddr(kX16, kxSlot);
                m_cb.ldr32(kX9, kX16, 0U);
                m_cb.str64(kX9, kX17, 0U);
            }
        }

        uint8_t gpIdx = 0U;
        uint8_t fpIdx = 0U;
        for (const auto& pa : paramArgs) {
            m_cb.computeFpAddr(kX16, pa.slot);
            if (pa.isFp) {
                m_cb.ldrQ(fpIdx++, kX16, 0U);
            } else {
                m_cb.ldr64(gpIdx++, kX16, 0U);
            }
        }
        m_cb.blLabel(m_fnLabels[ki.fnIdx]);

        m_cb.computeFpAddr(kX16, kxSlot);
        m_cb.ldr64(kX9, kX16, 0U);
        m_cb.addImm12(kX9, kX9, 1U, true);
        m_cb.str64(kX9, kX16, 0U);
        m_cb.bLabel(xLoop);
        m_cb.bindLabel(xDone);

        m_cb.computeFpAddr(kX16, kySlot);
        m_cb.ldr64(kX9, kX16, 0U);
        m_cb.addImm12(kX9, kX9, 1U, true);
        m_cb.str64(kX9, kX16, 0U);
        m_cb.bLabel(yLoop);
        m_cb.bindLabel(yDone);

        m_cb.computeFpAddr(kX16, kzSlot);
        m_cb.ldr64(kX9, kX16, 0U);
        m_cb.addImm12(kX9, kX9, 1U, true);
        m_cb.str64(kX9, kX16, 0U);
        m_cb.bLabel(zLoop);
        m_cb.bindLabel(zDone);

        if (ki.fpMode == KernelFpMode::Exact) {
            m_cb.computeFpAddr(kX16, fpcrSavedSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.msrFpcr(kX9);
        }
        m_cb.movz(kX0, 0U, 0U, true);
        return true;
    }

    bool emitCall(NodeId id, TypeId ty)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const uint32_t target = m_sema.nodeTargets[id];
        const uint32_t argStart = m_ast.a[id];
        const uint32_t argCount = m_ast.b[id];

        if (tk == TargetKind::BuiltinAssert) {
            if (argCount < 1U) {
                return true;
            }
            const NodeId cond = m_ast.a[m_ast.listPool[argStart]];
            if (!emitExpr(cond, true)) {
                return false;
            }
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.cbnzLabel(kX0, okLbl, false);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
            return true;
        }

        if (tk == TargetKind::BuiltinPrint || tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinEprint
            || tk == TargetKind::BuiltinEprintln) {
            const uint16_t fd = (tk == TargetKind::BuiltinEprint || tk == TargetKind::BuiltinEprintln) ? 2U : 1U;
            const bool addNl = (tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinEprintln);
            const bool isFreeBsd = (m_opts.targetOs == Aarch64TargetOs::FreeBsd);
            const bool allowElfSyscalls =
                (m_opts.targetOs == Aarch64TargetOs::Linux || isFreeBsd) && !m_opts.emitObjectOnly;
            if (!allowElfSyscalls) {
                fail(m_ast.spans[id], "AArch64 print/println is only supported on Linux and FreeBSD ELF executables");
                return false;
            }
            if (argCount == 1U) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
                const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
                if (m_sema.types.kindOf(argTy) == TypeKind::Str && m_ast.kinds[argExpr] == NodeKind::LiteralExpr
                    && static_cast<TokenKind>(m_ast.c[argExpr]) == TokenKind::StringLit) {
                    std::string decoded = unquoteStringLit(m_strings.view(m_ast.names[argExpr]));
                    if (addNl) {
                        decoded.push_back('\n');
                    }
                    if (!decoded.empty()) {
                        const uint32_t off = addRodataString(decoded);
                        const uint32_t loopLbl = m_cb.newLabel();
                        const uint32_t advanceLbl = m_cb.newLabel();
                        const uint32_t doneLbl = m_cb.newLabel();

                        m_cb.adrpAddRodata(kX10, off);
                        m_cb.movImm64(kX11, decoded.size());
                        m_cb.bindLabel(loopLbl);
                        m_cb.cbzLabel(kX11, doneLbl, true);
                        m_cb.movz(kX0, fd, 0U, true);
                        m_cb.movReg(kX1, kX10, true);
                        m_cb.movReg(kX2, kX11, true);
                        m_cb.movz(kX8, isFreeBsd ? kFreeBsdAarch64SysWrite : kLinuxAarch64SysWrite, 0U, true);
                        m_cb.svc0();
                        if (isFreeBsd) {
                            m_cb.subReg(kX9, kXzr, kX0, true);
                            m_cb.csel(kX0, kX9, kX0, kCondCs, true);
                        }
                        m_cb.cmpImm12(kX0, 0U, true);
                        m_cb.bCondLabel(kCondGt, advanceLbl);
                        m_cb.addImm12(kX9, kX0, 4U, true);
                        m_cb.cbzLabel(kX9, loopLbl, true);
                        m_cb.bLabel(doneLbl);
                        m_cb.bindLabel(advanceLbl);
                        m_cb.addReg(kX10, kX10, kX0, true);
                        m_cb.subsReg(kX11, kX11, kX0, true);
                        m_cb.bCondLabel(kCondHi, loopLbl);
                        m_cb.bindLabel(doneLbl);
                    }
                    return true;
                }
            }
            fail(m_ast.spans[id], "AArch64 print/println supports string literals");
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
            const uint32_t aSlot = allocStackSlot(8U, 8U);
            const uint32_t bSlot = allocStackSlot(8U, 8U);
            const NodeId aExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId bExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            if (!emitExpr(aExpr, true)) {
                return false;
            }
            if (!src64) {
                emitNarrowScalar(srcTy);
            }
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.str64(kX0, kX16, 0U);
            if (!emitExpr(bExpr, true)) {
                return false;
            }
            if (!src64) {
                emitNarrowScalar(srcTy);
            }
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.str64(kX0, kX16, 0U);
            m_cb.computeFpAddr(kX16, aSlot);
            m_cb.ldr64(kX9, kX16, 0U);
            m_cb.computeFpAddr(kX16, bSlot);
            m_cb.ldr64(kX10, kX16, 0U);
            if (src64) {
                const uint32_t outSlot = allocStackSlot(16U, 16U);
                m_cb.mulReg(kX11, kX9, kX10, true);
                if (sgn) {
                    m_cb.smulh(kX12, kX9, kX10);
                } else {
                    m_cb.umulh(kX12, kX9, kX10);
                }
                m_cb.computeFpAddr(kX16, outSlot);
                m_cb.str64(kX11, kX16, 0U);
                m_cb.str64(kX12, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            m_cb.mulReg(kX0, kX9, kX10, true);
            emitNarrowScalar(ty);
            return true;
        }

        if (tk == TargetKind::BuiltinCastFrom || tk == TargetKind::BuiltinCastTrunc || tk == TargetKind::BuiltinCastSat
            || tk == TargetKind::BuiltinBitcast) {
            if (argCount != 1U) {
                fail(m_ast.spans[id], "cast requires one argument");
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
                        m_cb.ldrQ(kV0, kX0, 0U);
                        return true;
                    }
                    if (srcSimd && dst128 && typeSize(srcTy) == 16U) {
                        const uint32_t outSlot = allocStackSlot(16U, 16U);
                        m_cb.computeFpAddr(kX16, outSlot);
                        m_cb.strQ(kV0, kX16, 0U);
                        m_cb.movReg(kX0, kX16, true);
                        return true;
                    }
                    if (isAggregate(srcTy) && isAggregate(ty) && typeSize(srcTy) == 16U && typeSize(ty) == 16U) {
                        const uint32_t outSlot = allocStackSlot(16U, 16U);
                        m_cb.ldr64(kX9, kX0, 0U);
                        m_cb.ldr64(kX10, kX0, 8U);
                        m_cb.computeFpAddr(kX16, outSlot);
                        m_cb.str64(kX9, kX16, 0U);
                        m_cb.str64(kX10, kX16, 8U);
                        m_cb.movReg(kX0, kX16, true);
                        return true;
                    }
                    fail(m_ast.spans[id], "unsupported 128-bit bitcast in AArch64 lowering");
                    return false;
                }
                if ((tk != TargetKind::BuiltinCastFrom && tk != TargetKind::BuiltinCastTrunc) || srcFp || dstFp) {
                    fail(m_ast.spans[id], "unsupported 128-bit cast in AArch64 lowering");
                    return false;
                }
                if (src128 && dst128) {
                    const uint32_t outSlot = allocStackSlot(16U, 16U);
                    m_cb.ldr64(kX9, kX0, 0U);
                    m_cb.ldr64(kX10, kX0, 8U);
                    m_cb.computeFpAddr(kX16, outSlot);
                    m_cb.str64(kX9, kX16, 0U);
                    m_cb.str64(kX10, kX16, 8U);
                    m_cb.movReg(kX0, kX16, true);
                    return true;
                }
                if (src128) {
                    m_cb.ldr64(kX0, kX0, 0U);
                    emitNarrowScalar(ty);
                    return true;
                }
                const uint32_t outSlot = allocStackSlot(16U, 16U);
                if (!isInt64(srcTy)) {
                    emitNarrowScalar(srcTy);
                }
                if (isSigned(srcTy)) {
                    m_cb.asrImm63(kX10, kX0);
                } else {
                    m_cb.movz(kX10, 0U, 0U, true);
                }
                m_cb.computeFpAddr(kX16, outSlot);
                m_cb.str64(kX0, kX16, 0U);
                m_cb.str64(kX10, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            const bool srcFp64 = (m_sema.types.kindOf(srcTy) == TypeKind::F64);
            const bool dstFp64 = (m_sema.types.kindOf(ty) == TypeKind::F64);
            const TypeKind dk = m_sema.types.kindOf(ty);
            if (tk == TargetKind::BuiltinBitcast) {
                if (srcFp && !dstFp) {
                    if (srcFp64) {
                        m_cb.fmovToGp64(kX0, kV0);
                    } else {
                        m_cb.fmovToGp32(kX0, kV0);
                    }
                } else if (!srcFp && dstFp) {
                    if (dstFp64) {
                        m_cb.fmovFromGp64(kV0, kX0);
                    } else {
                        m_cb.fmovFromGp32(kV0, kX0);
                    }
                }
                return true;
            }
            if (!srcFp && dstFp) {
                if (isSigned(srcTy)) {
                    m_cb.scvtf(kV0, kX0, isInt64(srcTy), dstFp64);
                } else {
                    m_cb.ucvtf(kV0, kX0, isInt64(srcTy), dstFp64);
                }
                return true;
            }
            auto emitClampSigned64 = [&](int64_t lo, int64_t hi) {
                m_cb.movImm64(kX10, static_cast<uint64_t>(lo));
                m_cb.cmpReg(kX0, kX10, true);
                m_cb.csel(kX0, kX10, kX0, kCondLt, true);
                m_cb.movImm64(kX10, static_cast<uint64_t>(hi));
                m_cb.cmpReg(kX0, kX10, true);
                m_cb.csel(kX0, kX10, kX0, kCondGt, true);
            };
            auto emitClampUnsigned64 = [&](uint64_t hi) {
                m_cb.movImm64(kX10, hi);
                m_cb.cmpReg(kX0, kX10, true);
                m_cb.csel(kX0, kX10, kX0, kCondHi, true);
            };
            if (srcFp && !dstFp) {
                if (isSigned(ty)) {
                    m_cb.fcvtzs(kX0, kV0, isInt64(ty), srcFp64);
                    if (tk == TargetKind::BuiltinCastSat && (dk == TypeKind::I8 || dk == TypeKind::I16)) {
                        m_cb.sxtw(kX0, kX0);
                        emitClampSigned64(dk == TypeKind::I8 ? -128 : -32768, dk == TypeKind::I8 ? 127 : 32767);
                    }
                } else {
                    m_cb.fcvtzu(kX0, kV0, isInt64(ty), srcFp64);
                    if (tk == TargetKind::BuiltinCastSat && (dk == TypeKind::U8 || dk == TypeKind::U16)) {
                        emitClampUnsigned64(dk == TypeKind::U8 ? 255ULL : 65535ULL);
                    }
                }
                emitNarrowScalar(ty);
                return true;
            }
            if (srcFp && dstFp) {
                if (!srcFp64 && dstFp64) {
                    m_cb.fcvtS2D(kV0, kV0);
                } else if (srcFp64 && !dstFp64) {
                    m_cb.fcvtD2S(kV0, kV0);
                }
                return true;
            }
            if (tk == TargetKind::BuiltinCastSat) {
                const bool srcSigned = isSigned(srcTy);
                const bool dstSigned = isSigned(ty);
                if (!isInt64(srcTy)) {
                    if (srcSigned) {
                        m_cb.sxtw(kX0, kX0);
                    } else {
                        m_cb.movReg(kX0, kX0, false);
                    }
                }
                if (dstSigned) {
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
                    if (!srcSigned) {
                        emitClampUnsigned64(static_cast<uint64_t>(hi));
                    } else if (dk != TypeKind::I64 && dk != TypeKind::ISize) {
                        emitClampSigned64(lo, hi);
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
                    if (srcSigned) {
                        m_cb.cmpImm12(kX0, 0U, true);
                        m_cb.csel(kX0, kXzr, kX0, kCondLt, true);
                    }
                    if (hi != std::numeric_limits<uint64_t>::max()) {
                        emitClampUnsigned64(hi);
                    }
                }
                emitNarrowScalar(ty);
                return true;
            }
            if (dk == TypeKind::I8) {
                m_cb.sxtb(kX0, kX0);
            } else if (dk == TypeKind::I16) {
                m_cb.sxth(kX0, kX0);
            } else if (dk == TypeKind::U8) {
                m_cb.uxtb(kX0, kX0);
            } else if (dk == TypeKind::U16) {
                m_cb.uxth(kX0, kX0);
            } else if (dk == TypeKind::U32) {
                m_cb.movReg(kX0, kX0, false);
            } else if (dk == TypeKind::I32) {
                m_cb.sxtw(kX0, kX0);
            } else if ((dk == TypeKind::I64 || dk == TypeKind::ISize) && isSigned(srcTy) && !isInt64(srcTy)) {
                m_cb.sxtw(kX0, kX0);
            } else if ((dk == TypeKind::U64 || dk == TypeKind::USize) && !isSigned(srcTy) && !isInt64(srcTy)) {
                m_cb.movReg(kX0, kX0, false);
            }
            return true;
        }

        if (tk == TargetKind::DistinctNew || tk == TargetKind::DistinctRaw) {
            return emitExpr(m_ast.a[m_ast.listPool[argStart]], true);
        }

        if (tk == TargetKind::OptionSome) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            const TypeId inner = unwrapDistinct(m_sema.types.optionInfo(ty).inner);
            const uint32_t slot = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
            m_cb.computeFpAddr(kX15, slot);
            emitMemzeroConst(kX15, typeSize(ty));
            if (!isUnitOrNever(inner)) {
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                m_cb.computeFpAddr(kX16, slot);
                emitAddConst(kX16, optionPayloadOffset(ty));
                if (isAggregate(inner)) {
                    emitMemcpyConst(kX16, kX0, typeSize(inner));
                } else {
                    storeTypedToAddr(kX16, inner);
                }
            }
            m_cb.computeFpAddr(kX16, slot);
            m_cb.movz(kX9, 1U, 0U, true);
            m_cb.str8(kX9, kX16, 0U);
            m_cb.movReg(kX0, kX16, true);
            return true;
        }

        if (tk == TargetKind::EnumVariant) {
            const uint32_t tag = target;
            if (!isAggregate(ty)) {
                m_cb.movImm64(kX0, tag);
                return true;
            }
            const uint32_t slot = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
            m_cb.computeFpAddr(kX15, slot);
            emitMemzeroConst(kX15, typeSize(ty));
            m_cb.movImm64(kX9, tag);
            m_cb.str32(kX9, kX15, 0U);
            const auto& payloads = m_sema.types.enumInfo(ty).variants[tag].payloads;
            for (uint32_t i = 0; i < argCount && i < payloads.size(); ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                m_cb.computeFpAddr(kX16, slot);
                emitAddConst(kX16, enumVariantPayloadOffset(ty, tag, i));
                if (isAggregate(payloads[i])) {
                    emitMemcpyConst(kX16, kX0, typeSize(payloads[i]));
                } else {
                    storeTypedToAddr(kX16, payloads[i]);
                }
            }
            m_cb.computeFpAddr(kX0, slot);
            return true;
        }

        if (tk == TargetKind::SysCaptureBacktrace && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            m_cb.movz(kX0, 0U, 0U, true);
            return true;
        }

        // All NEON SIMD calls.
        if (tk == TargetKind::SimdSplat || tk == TargetKind::SimdNew || tk == TargetKind::SimdLoad
            || tk == TargetKind::SimdStore || tk == TargetKind::SimdMin || tk == TargetKind::SimdMax
            || tk == TargetKind::SimdAbs || tk == TargetKind::SimdDot || tk == TargetKind::SimdFma
            || tk == TargetKind::SimdSum || tk == TargetKind::SimdBitmask || tk == TargetKind::SimdSelect
            || tk == TargetKind::SimdExtract || tk == TargetKind::SimdInsert || tk == TargetKind::SimdReduceMin
            || tk == TargetKind::SimdReduceMax || tk == TargetKind::SimdAny || tk == TargetKind::SimdAll
            || tk == TargetKind::SimdSqrt || tk == TargetKind::SimdFloor || tk == TargetKind::SimdCeil
            || tk == TargetKind::SimdRound || tk == TargetKind::SimdTrunc) {
            return emitSimdCall(id, tk, target, ty, argStart, argCount);
        }

        // All Table[T] SoA calls.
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
            const uint32_t slot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX16, slot);
            m_cb.adrpAddRodata(kX9, roOff);
            m_cb.movImm64(kX10, wordCount);
            m_cb.str64(kX9, kX16, 0U);
            m_cb.str64(kX10, kX16, 8U);
            m_cb.movReg(kX0, kX16, true);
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

        if ((tk == TargetKind::SliceAsView || tk == TargetKind::SliceAsMut) && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
            const TypeKind ak = m_sema.types.kindOf(argTy);
            const uint32_t slot = allocStackSlot(16U, 16U);
            if (ak == TypeKind::Array) {
                if (!emitPlaceAddr(argExpr, kX9)) {
                    return false;
                }
                m_cb.computeFpAddr(kX16, slot);
                m_cb.movImm64(kX10, m_sema.types.arrayInfo(argTy).length);
                m_cb.str64(kX9, kX16, 0U);
                m_cb.str64(kX10, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
            if (ak == TypeKind::ViewSlice || ak == TypeKind::Str) {
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                m_cb.computeFpAddr(kX16, slot);
                m_cb.ldr64(kX9, kX0, 0U);
                m_cb.ldr64(kX10, kX0, 8U);
                m_cb.str64(kX9, kX16, 0U);
                m_cb.str64(kX10, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
                return true;
            }
        }

        if ((tk == TargetKind::SysSlicePtr || tk == TargetKind::SysMutSlicePtr) && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            m_cb.ldr64(kX0, kX0, 0U);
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
                m_cb.ldr64(kX0, kX0, 8U);
                return true;
            }
            if (ak == TypeKind::Array) {
                m_cb.movImm64(kX0, m_sema.types.arrayInfo(argTy).length);
                return true;
            }
        }

        if (tk == TargetKind::ClosureCall) {
            if (argCount > 8U) {
                fail(m_ast.spans[id], "AArch64 closure call supports up to 8 arguments");
                return false;
            }
            const NodeId calleeExpr = m_ast.c[id];
            const TypeId fnTyU = unwrapDistinct(m_sema.nodeTypes[calleeExpr]);
            const auto& fti = m_sema.types.fnTypeInfo(fnTyU);
            const uint32_t closSlot = allocStackSlot(16U, 16U);
            if (!emitExprIntoSlot(calleeExpr, closSlot, fnTyU)) {
                return false;
            }
            std::vector<uint8_t> argIsFp;
            argIsFp.reserve(argCount);
            uint8_t gpCount = 0U;
            uint8_t fpCount = 0U;
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                const bool isInout = (i < fti.paramModes.size()) && (fti.paramModes[i] == ParamMode::Inout);
                const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
                const bool byPtr = isInout || isAggregate(argTy);
                if (byPtr) {
                    if (isInout) {
                        if (!emitPlaceAddr(argExpr, kX0)) {
                            return false;
                        }
                    } else {
                        if (!emitExpr(argExpr, true)) {
                            return false;
                        }
                    }
                    m_cb.pushGp(kX0);
                    argIsFp.push_back(0U);
                    ++gpCount;
                } else {
                    if (!emitExpr(argExpr, true)) {
                        return false;
                    }
                    if (isFloat(argTy) || isSimdVec(argTy)) {
                        m_cb.pushQ(kV0);
                        argIsFp.push_back(1U);
                        ++fpCount;
                    } else {
                        m_cb.pushGp(kX0);
                        argIsFp.push_back(0U);
                        ++gpCount;
                    }
                }
            }
            if (gpCount > 8U || fpCount > 8U) {
                fail(m_ast.spans[id], "AArch64 closure call supports up to 8 GP and 8 FP arguments");
                return false;
            }
            for (size_t i = argIsFp.size(); i > 0U; --i) {
                if (argIsFp[i - 1U] != 0U) {
                    m_cb.popQ(--fpCount);
                } else {
                    m_cb.popGp(--gpCount);
                }
            }
            if (fti.errorType != kErrorType) {
                const uint32_t sretSlot = allocStackSlot(resultLayoutSize(fti.retType, fti.errorType), 16U);
                m_cb.computeFpAddr(kX8, sretSlot);
            } else if (isAggregate(fti.retType)) {
                const uint32_t sretSlot = allocStackSlot(typeSize(fti.retType), 16U);
                m_cb.computeFpAddr(kX8, sretSlot);
            }
            m_cb.computeFpAddr(kX16, closSlot);
            m_cb.ldr64(kX15, kX16, 8U); // env_ptr in X15
            m_cb.ldr64(kX16, kX16, 0U); // fn_ptr in X16
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.cbnzLabel(kX16, okLbl, true);
            m_cb.emit32(0xD4200020U);
            m_cb.bindLabel(okLbl);
            m_cb.blr(kX16);
            return true;
        }

        if (tk == TargetKind::CFnCall) {
            if (argCount > 8U) {
                fail(m_ast.spans[id], "AArch64 backend supports up to 8 call arguments");
                return false;
            }
            if (isAggregate(ty)) {
                fail(m_ast.spans[id], "CFn call returning an aggregate by value is not supported in AArch64");
                return false;
            }
            if (!emitExpr(m_ast.c[id], true)) {
                return false;
            }
            m_cb.pushGp(kX0);

            std::vector<uint8_t> argIsFp;
            argIsFp.reserve(argCount);
            uint8_t gpCount = 0U;
            uint8_t fpCount = 0U;
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
                if (isAggregate(argTy)) {
                    fail(m_ast.spans[id], "CFn call with by-value aggregate parameter is not supported in AArch64");
                    return false;
                }
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                if (isFloat(argTy) || isSimdVec(argTy)) {
                    m_cb.pushQ(kV0);
                    argIsFp.push_back(1U);
                    ++fpCount;
                } else {
                    m_cb.pushGp(kX0);
                    argIsFp.push_back(0U);
                    ++gpCount;
                }
            }
            if (gpCount > 8U || fpCount > 8U) {
                fail(m_ast.spans[id], "AArch64 backend supports up to 8 GP and 8 FP call arguments");
                return false;
            }
            for (size_t i = argIsFp.size(); i > 0U; --i) {
                if (argIsFp[i - 1U] != 0U) {
                    m_cb.popQ(--fpCount);
                } else {
                    m_cb.popGp(--gpCount);
                }
            }
            m_cb.popGp(kX16);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.cbnzLabel(kX16, okLbl, true);
            m_cb.emit32(0xD4200020U);
            m_cb.bindLabel(okLbl);
            m_cb.blr(kX16);
            if (!isUnitOrNever(ty) && !isFloat(ty) && !isSimdVec(ty)) {
                emitNarrowScalar(ty);
            }
            return true;
        }

        if (tk == TargetKind::Fn && target < m_sema.fns.size()) {
            const auto& callee = m_sema.fns[target];
            const bool isExtern = callee.isExternC;
            if (isExtern && !m_opts.allowExternCalls) {
                fail(m_ast.spans[id], "extern C call is not supported in this AArch64 output mode");
                return false;
            }
            if (isExtern && isAggregate(callee.returnType)) {
                fail(m_ast.spans[id],
                     "extern C call returning an aggregate by value is not supported in AArch64 lowering");
                return false;
            }
            if (argCount > 8U) {
                fail(m_ast.spans[id], "AArch64 backend supports up to 8 call arguments");
                return false;
            }
            struct EvalArg
            {
                bool isFp = false;
                bool isSimd = false;
                bool isF32 = false;
            };
            std::vector<EvalArg> evalArgs;
            evalArgs.reserve(argCount);
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                const bool isInout = (i < callee.params.size()) && (callee.params[i].mode == ParamMode::Inout);
                const TypeId paramTy = (i < callee.params.size()) ? callee.params[i].type : m_sema.nodeTypes[argExpr];
                if (isExtern && !isInout && isAggregate(paramTy)) {
                    fail(m_ast.spans[id],
                         "extern C call with by-value aggregate parameter is not supported in AArch64 lowering");
                    return false;
                }
                const bool byPtr = isInout || ((i < callee.params.size()) && isAggregate(callee.params[i].type));
                if (byPtr) {
                    if (isInout) {
                        if (!emitPlaceAddr(argExpr, kX0)) {
                            return false;
                        }
                    } else {
                        if (!emitExpr(argExpr, true)) {
                            return false;
                        }
                    }
                    m_cb.pushGp(kX0);
                    evalArgs.push_back(EvalArg{false, false, false});
                } else {
                    const TypeId argTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
                    if (!emitExpr(argExpr, true)) {
                        return false;
                    }
                    if (isSimdVec(argTy)) {
                        m_cb.pushQ(kV0);
                        evalArgs.push_back(EvalArg{true, true, false});
                    } else if (isFloat(argTy)) {
                        const bool isVarF32 = isExtern && (callee.externVariadicAfter > 0U)
                            && (i >= callee.externVariadicAfter) && (m_sema.types.kindOf(argTy) == TypeKind::F32);
                        if (isVarF32) {
                            m_cb.emit32(0x1E22C000U); // fcvt d0, s0
                        }
                        m_cb.pushQ(kV0);
                        evalArgs.push_back(
                            EvalArg{true, false, !isVarF32 && m_sema.types.kindOf(argTy) == TypeKind::F32});
                    } else {
                        m_cb.pushGp(kX0);
                        evalArgs.push_back(EvalArg{false, false, false});
                    }
                }
            }

            const bool appleVariadic = (m_opts.targetOs == Aarch64TargetOs::MacOs) && isExtern
                && (callee.externVariadicAfter > 0U) && (evalArgs.size() > callee.externVariadicAfter);
            const size_t regArgLimit = appleVariadic ? callee.externVariadicAfter : evalArgs.size();
            const size_t varArgCount = appleVariadic ? (evalArgs.size() - regArgLimit) : 0U;

            uint8_t gpCount = 0U;
            uint8_t fpCount = 0U;
            for (size_t i = 0; i < regArgLimit; ++i) {
                if (evalArgs[i].isFp) {
                    ++fpCount;
                } else {
                    ++gpCount;
                }
            }
            if (gpCount > 8U || fpCount > 8U) {
                fail(m_ast.spans[id], "AArch64 backend supports up to 8 GP and 8 FP call arguments");
                return false;
            }

            // Spill Apple ARM64 variadic arguments to a temporary frame buffer before popping fixed register args.
            uint32_t varSaveSlot = 0U;
            const uint32_t varStackBytes =
                appleVariadic ? alignUpU32(static_cast<uint32_t>(varArgCount) * 8U, 16U) : 0U;
            if (appleVariadic) {
                varSaveSlot = allocStackSlot(varStackBytes, 16U);
                for (size_t i = evalArgs.size(); i > regArgLimit; --i) {
                    const size_t vi = (i - 1U) - regArgLimit;
                    const auto& ea = evalArgs[i - 1U];
                    m_cb.computeFpAddr(kX16, varSaveSlot);
                    if (ea.isFp) {
                        m_cb.popQ(kV0);
                        m_cb.strD(kV0, kX16, static_cast<uint32_t>(vi * 8U));
                    } else {
                        m_cb.popGp(kX9);
                        m_cb.str64(kX9, kX16, static_cast<uint32_t>(vi * 8U));
                    }
                }
            }
            for (size_t i = regArgLimit; i > 0U; --i) {
                const auto& ea = evalArgs[i - 1U];
                if (ea.isFp) {
                    m_cb.popQ(--fpCount);
                } else {
                    m_cb.popGp(--gpCount);
                }
            }
            if (appleVariadic) {
                m_cb.subSp(varStackBytes);
                m_cb.computeFpAddr(kX16, varSaveSlot);
                for (size_t vi = 0; vi < varArgCount; ++vi) {
                    m_cb.ldr64(kX9, kX16, static_cast<uint32_t>(vi * 8U));
                    m_cb.str64(kX9, kSp, static_cast<uint32_t>(vi * 8U));
                }
            }

            if (callee.errorType != kErrorType) {
                const uint32_t sretSlot = allocStackSlot(resultLayoutSize(callee.returnType, callee.errorType), 16U);
                m_cb.computeFpAddr(kX8, sretSlot);
            } else if (isAggregate(callee.returnType)) {
                const uint32_t sretSlot = allocStackSlot(typeSize(callee.returnType), 16U);
                m_cb.computeFpAddr(kX8, sretSlot);
            }

            if (isExtern) {
                const uint32_t callOff = m_cb.pos();
                m_cb.emit32(0x94000000U); // bl #0 (relocated via R_AARCH64_CALL26 / PLT stub)
                m_externRelocs.push_back(ArmExternReloc{callOff, target});
                if (appleVariadic) {
                    m_cb.addSp(varStackBytes);
                }
                if (!isAggregate(ty) && !isUnitOrNever(ty) && !isFloat(ty) && !isSimdVec(ty)) {
                    emitNarrowScalar(ty);
                }
            } else {
                m_cb.blLabel(m_fnLabels[target]);
            }
            return true;
        }

        fail(m_ast.spans[id], "unsupported call target in AArch64 lowering");
        return false;
    }

    bool emitField(NodeId id, TypeId ty)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        if (tk == TargetKind::OptionNone) {
            const uint32_t slot = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
            m_cb.computeFpAddr(kX15, slot);
            emitMemzeroConst(kX15, typeSize(ty));
            m_cb.computeFpAddr(kX0, slot);
            return true;
        }
        if (tk == TargetKind::IdNull) {
            m_cb.movz(kX0, 0U, 0U, true);
            return true;
        }
        if (tk == TargetKind::EnumVariant) {
            const uint32_t tag = m_sema.nodeTargets[id];
            if (isAggregate(ty)) {
                const uint32_t slot = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
                m_cb.computeFpAddr(kX15, slot);
                emitMemzeroConst(kX15, typeSize(ty));
                m_cb.movImm64(kX9, tag);
                m_cb.str32(kX9, kX15, 0U);
                m_cb.computeFpAddr(kX0, slot);
            } else {
                m_cb.movImm64(kX0, tag);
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
                fail(m_ast.spans[id], "table column not found in AArch64 lowering");
                return false;
            }
            if (!emitPlaceAddr(tblNode, kX9)) {
                return false;
            }
            // Dense check: _alive_count == len.
            m_cb.ldr64(kX10, kX9, 0U);
            m_cb.ldr64(kX11, kX9, 24U);
            m_cb.cmpReg(kX10, kX11, true);
            const uint32_t denseOk = m_cb.newLabel();
            m_cb.bCondLabel(kCondEq, denseOk);
            m_cb.brk0();
            m_cb.bindLabel(denseOk);
            const uint32_t sliceSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX16, sliceSlot);
            m_cb.ldr64(kX11, kX9, static_cast<uint32_t>(72U + colIdx * 8U));
            m_cb.str64(kX11, kX16, 0U);
            m_cb.str64(kX10, kX16, 8U);
            m_cb.movReg(kX0, kX16, true);
            return true;
        }
        const NodeId base = m_ast.a[id];
        if (tk == TargetKind::SimdLane) {
            const uint8_t lane = static_cast<uint8_t>(m_sema.nodeTargets[id]);
            const TypeId vecTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (!emitExpr(base, true)) {
                return false;
            }
            const auto& sv = m_sema.types.simdVecInfo(vecTy);
            const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
            if (ek == TypeKind::F32) {
                m_cb.neonExtractLaneS(kV0, kV0, lane);
                return true;
            }
            if (ek == TypeKind::F64) {
                m_cb.neonExtractLaneD(kV0, kV0, lane);
                return true;
            }
            if (ek == TypeKind::I32 || ek == TypeKind::U32) {
                m_cb.neonUmovLane32(kX0, kV0, lane);
                if (ek == TypeKind::I32) {
                    m_cb.sxtw(kX0, kX0);
                }
                return true;
            }
            if (ek == TypeKind::I64 || ek == TypeKind::U64) {
                m_cb.neonUmovLane64(kX0, kV0, lane);
                return true;
            }
            if (ek == TypeKind::I16 || ek == TypeKind::U16) {
                m_cb.neonUmovLane16(kX0, kV0, lane);
                if (ek == TypeKind::I16) {
                    m_cb.sxth(kX0, kX0);
                }
                return true;
            }
            if (ek == TypeKind::U8 || ek == TypeKind::I8) {
                m_cb.neonUmovLane8(kX0, kV0, lane);
                if (ek == TypeKind::I8) {
                    m_cb.sxtb(kX0, kX0);
                }
                return true;
            }
            fail(m_ast.spans[id], "unsupported NEON lane extract type");
            return false;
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
            const uint32_t srcSlot = allocStackSlot(16U, 16U);
            const uint32_t dstSlot = allocStackSlot(16U, 16U);
            m_cb.computeFpAddr(kX16, srcSlot);
            m_cb.strQ(kV0, kX16, 0U);
            m_cb.computeFpAddr(kX15, dstSlot);
            m_cb.str64(kXzr, kX15, 0U);
            m_cb.str64(kXzr, kX15, 8U);
            for (uint32_t i = 0U; i < count; ++i) {
                const uint32_t lane = (mask >> (i * 2U)) & 3U;
                m_cb.computeFpAddr(kX16, srcSlot);
                emitAddConst(kX16, lane * elemSz);
                m_cb.computeFpAddr(kX15, dstSlot);
                emitAddConst(kX15, i * elemSz);
                emitMemcpyConst(kX15, kX16, elemSz);
            }
            m_cb.computeFpAddr(kX16, dstSlot);
            m_cb.ldrQ(kV0, kX16, 0U);
            return true;
        }

        const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
        const TypeKind bk = m_sema.types.kindOf(baseTy);
        if (m_ast.kinds[base] != NodeKind::IdentExpr && m_ast.kinds[base] != NodeKind::FieldExpr
            && m_ast.kinds[base] != NodeKind::IndexExpr && m_ast.kinds[base] != NodeKind::TupleIndexExpr) {
            // Field access on an rvalue aggregate (e.g., returned TableRow or Struct).
            if (!emitExpr(base, true)) {
                return false;
            }
            m_cb.movReg(kX16, kX0, true);
            if (bk == TypeKind::TableRow) {
                const auto& ti = m_sema.types.tableInfo(m_sema.types.tableRowTarget(baseTy));
                for (size_t i = 0; i < ti.cols.size(); ++i) {
                    if (ti.cols[i].name == m_ast.names[id]) {
                        emitAddConst(kX16, tableRowColOffset(baseTy, i));
                        break;
                    }
                }
            } else if (bk == TypeKind::Struct) {
                const auto& si = m_sema.types.structInfo(baseTy);
                const auto sl = m_sema.types.structLayoutOf(baseTy);
                for (size_t i = 0; i < si.fields.size() && i < sl.fields.size(); ++i) {
                    if (si.fields[i].name == m_ast.names[id]) {
                        emitAddConst(kX16, static_cast<uint32_t>(sl.fields[i].byteOffset));
                        break;
                    }
                }
            }
            if (isAggregate(ty)) {
                m_cb.movReg(kX0, kX16, true);
            } else {
                loadTypedFromAddr(kX16, ty);
            }
            return true;
        }

        if (!emitPlaceAddr(id, kX16)) {
            return false;
        }
        if (isAggregate(ty)) {
            m_cb.movReg(kX0, kX16, true);
        } else {
            loadTypedFromAddr(kX16, ty);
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
            m_cb.pushQ(kV0);
            if (!emitExpr(idxNode, true)) {
                return false;
            }
            const auto& sv = m_sema.types.simdVecInfo(baseTy);
            const uint32_t elemSz = typeSize(sv.elem);
            m_cb.movImm64(kX10, sv.lanes);
            m_cb.cmpReg(kX0, kX10, true);
            const uint32_t okLbl = m_cb.newLabel();
            if (m_inKernel) {
                const uint32_t doneLbl = m_cb.newLabel();
                m_cb.bCondLabel(kCondCc, okLbl);
                const uint32_t oobSlot = allocStackSlot(16U, 16U);
                m_cb.computeFpAddr(kX16, oobSlot);
                emitMemzeroConst(kX16, 16U);
                loadTypedFromAddr(kX16, sv.elem);
                m_cb.bLabel(doneLbl);
                m_cb.bindLabel(okLbl);
                m_cb.movImm64(kX10, elemSz);
                m_cb.mulReg(kX0, kX0, kX10, true);
                m_cb.movReg(kX16, kSp, true);
                m_cb.addReg(kX16, kX16, kX0, true);
                loadTypedFromAddr(kX16, sv.elem);
                m_cb.bindLabel(doneLbl);
                m_cb.addImm12(kSp, kSp, 16U, true);
                if (m_cb.pushedBytes >= 16U) {
                    m_cb.pushedBytes -= 16U;
                }
                return true;
            }
            m_cb.bCondLabel(kCondCc, okLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
            m_cb.movImm64(kX10, elemSz);
            m_cb.mulReg(kX0, kX0, kX10, true);
            m_cb.movReg(kX16, kSp, true);
            m_cb.addReg(kX16, kX16, kX0, true);
            loadTypedFromAddr(kX16, sv.elem);
            m_cb.addImm12(kSp, kSp, 16U, true);
            if (m_cb.pushedBytes >= 16U) {
                m_cb.pushedBytes -= 16U;
            }
            return true;
        }

        if (!emitPlaceAddr(id, kX16)) {
            return false;
        }
        if (isAggregate(ty)) {
            m_cb.movReg(kX0, kX16, true);
        } else {
            loadTypedFromAddr(kX16, ty);
        }
        return true;
    }

    bool emitStructLit(NodeId id, TypeId ty)
    {
        const TypeKind tk = m_sema.types.kindOf(ty);
        if (tk != TypeKind::Struct && tk != TypeKind::TableRow) {
            fail(m_ast.spans[id], "unsupported struct literal type in AArch64 lowering");
            return false;
        }
        const uint32_t sz = alignUpU32(std::max<uint32_t>(typeSize(ty), 8U), 16U);
        const uint32_t tmpSlot = allocStackSlot(sz, 16U);

        m_cb.computeFpAddr(kX15, tmpSlot);
        emitMemzeroConst(kX15, sz);

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        const NodeId baseExpr = m_ast.d[id];
        const bool hasZeroed = (m_ast.flags[id] & kFlagZeroed) != 0;
        if (tk == TypeKind::TableRow) {
            const auto& ti = m_sema.types.tableInfo(m_sema.types.tableRowTarget(ty));
            std::vector<uint8_t> providedCols(ti.cols.size(), 0U);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = m_ast.listPool[s + i];
                const SymId fname = m_ast.names[fi];
                const NodeId fval = m_ast.a[fi];
                for (size_t k = 0; k < ti.cols.size(); ++k) {
                    if (ti.cols[k].name == fname) {
                        providedCols[k] = 1U;
                        if (!emitExpr(fval, true)) {
                            return false;
                        }
                        m_cb.computeFpAddr(kX16, tmpSlot);
                        emitAddConst(kX16, tableRowColOffset(ty, k));
                        if (isAggregate(ti.cols[k].type)) {
                            emitMemcpyConst(kX16, kX0, typeSize(ti.cols[k].type));
                        } else {
                            storeTypedToAddr(kX16, ti.cols[k].type);
                        }
                        break;
                    }
                }
            }
            if (baseExpr != kInvalidNode) {
                if (!emitExpr(baseExpr, true)) {
                    return false;
                }
                const uint32_t basePtrSlot = allocStackSlot(8U, 8U);
                m_cb.computeFpAddr(kX15, basePtrSlot);
                m_cb.str64(kX0, kX15, 0U);
                for (size_t k = 0; k < ti.cols.size(); ++k) {
                    if (providedCols[k] != 0U) {
                        continue;
                    }
                    const uint32_t colOff = tableRowColOffset(ty, k);
                    const uint32_t colSz = typeSize(ti.cols[k].type);
                    if (colSz == 0U) {
                        continue;
                    }
                    m_cb.computeFpAddr(kX15, basePtrSlot);
                    m_cb.ldr64(kX15, kX15, 0U);
                    emitAddConst(kX15, colOff);
                    m_cb.computeFpAddr(kX16, tmpSlot);
                    emitAddConst(kX16, colOff);
                    emitMemcpyConst(kX16, kX15, colSz);
                }
            }
            m_cb.computeFpAddr(kX0, tmpSlot);
            return true;
        }

        const auto& si = m_sema.types.structInfo(ty);
        const auto sl = m_sema.types.structLayoutOf(ty);
        std::vector<uint8_t> providedFields(si.fields.size(), 0U);
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId fi = m_ast.listPool[s + i];
            const SymId fname = m_ast.names[fi];
            const NodeId fval = m_ast.a[fi];
            for (size_t k = 0; k < si.fields.size() && k < sl.fields.size(); ++k) {
                if (si.fields[k].name == fname) {
                    providedFields[k] = 1U;
                    if (!emitExpr(fval, true)) {
                        return false;
                    }
                    m_cb.computeFpAddr(kX16, tmpSlot);
                    emitAddConst(kX16, static_cast<uint32_t>(sl.fields[k].byteOffset));
                    if (isAggregate(si.fields[k].type)) {
                        emitMemcpyConst(kX16, kX0, typeSize(si.fields[k].type));
                    } else {
                        storeTypedToAddr(kX16, si.fields[k].type);
                    }
                    break;
                }
            }
        }
        if (baseExpr != kInvalidNode) {
            if (!emitExpr(baseExpr, true)) {
                return false;
            }
            const uint32_t basePtrSlot = allocStackSlot(8U, 8U);
            m_cb.computeFpAddr(kX15, basePtrSlot);
            m_cb.str64(kX0, kX15, 0U);
            for (size_t k = 0; k < si.fields.size() && k < sl.fields.size(); ++k) {
                if (providedFields[k] != 0U) {
                    continue;
                }
                const uint32_t fieldOff = static_cast<uint32_t>(sl.fields[k].byteOffset);
                const uint32_t fieldSz = typeSize(si.fields[k].type);
                if (fieldSz == 0U) {
                    continue;
                }
                m_cb.computeFpAddr(kX15, basePtrSlot);
                m_cb.ldr64(kX15, kX15, 0U);
                emitAddConst(kX15, fieldOff);
                m_cb.computeFpAddr(kX16, tmpSlot);
                emitAddConst(kX16, fieldOff);
                emitMemcpyConst(kX16, kX15, fieldSz);
            }
        } else if (!hasZeroed) {
            for (size_t k = 0; k < si.fields.size() && k < sl.fields.size(); ++k) {
                if (providedFields[k] != 0U || si.fields[k].defaultExpr == kInvalidNode) {
                    continue;
                }
                if (!emitExpr(si.fields[k].defaultExpr, true)) {
                    return false;
                }
                m_cb.computeFpAddr(kX16, tmpSlot);
                emitAddConst(kX16, static_cast<uint32_t>(sl.fields[k].byteOffset));
                if (isAggregate(si.fields[k].type)) {
                    emitMemcpyConst(kX16, kX0, typeSize(si.fields[k].type));
                } else {
                    storeTypedToAddr(kX16, si.fields[k].type);
                }
            }
        }
        m_cb.computeFpAddr(kX0, tmpSlot);
        return true;
    }

    bool emitArrayLit(NodeId id, TypeId ty)
    {
        const auto& ai = m_sema.types.arrayInfo(ty);
        const uint32_t elemSz = typeSize(ai.elem);
        const uint32_t tmpSlot = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId elemExpr = m_ast.listPool[s + i];
            if (!emitExpr(elemExpr, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, tmpSlot);
            emitAddConst(kX16, i * elemSz);
            if (isAggregate(ai.elem)) {
                emitMemcpyConst(kX16, kX0, elemSz);
            } else {
                storeTypedToAddr(kX16, ai.elem);
            }
        }
        m_cb.computeFpAddr(kX0, tmpSlot);
        return true;
    }
};

} // namespace EmitAarch64Detail

std::expected<MachineCodePayload, std::string> emitProgramAarch64Payload(const AstPool& ast, const StringPool& strings,
                                                                         const SemaResult& sema, DiagSink& diags,
                                                                         const Aarch64EmitOptions& opts)
{
    EmitAarch64Detail::Aarch64Emitter emitter(ast, strings, sema, diags, opts);
    return emitter.run();
}

std::expected<ObjectPayload, std::string> emitProgramAarch64ObjectPayload(const AstPool& ast, const StringPool& strings,
                                                                          const SemaResult& sema,
                                                                          Aarch64TargetOs targetOs, DiagSink& diags)
{
    if (targetOs != Aarch64TargetOs::Linux && targetOs != Aarch64TargetOs::FreeBsd) {
        const std::string msg = "unsupported AArch64 ELF object target OS";
        diags.error("E_EMIT_AARCH64", Span{}, msg);
        return std::unexpected(msg);
    }
    Aarch64EmitOptions opts;
    opts.targetOs = targetOs;
    opts.emitObjectOnly = true;
    opts.allowExternCalls = true;
    EmitAarch64Detail::Aarch64Emitter emitter(ast, strings, sema, diags, opts);
    return emitter.runObject();
}

std::expected<std::vector<uint8_t>, std::string> emitProgramAarch64Elf64(const AstPool& ast, const StringPool& strings,
                                                                         const SemaResult& sema, DiagSink& diags,
                                                                         const Aarch64EmitOptions& inOpts)
{
    Aarch64EmitOptions opts = inOpts;
    opts.targetOs = Aarch64TargetOs::Linux;
    opts.emitObjectOnly = false;
    opts.allowExternCalls = true;
    auto payload = emitProgramAarch64Payload(ast, strings, sema, diags, opts);
    if (!payload) {
        return std::unexpected(payload.error());
    }
    if (!payload->externImportSyms.empty() || !payload->linkLibs.empty() || !payload->rpaths.empty()
        || !payload->dynamicLinker.empty()) {
        return buildElf64DynamicExecutable(*payload, ElfOsAbi::SysV);
    }
    return buildElf64Executable(*payload);
}

std::expected<std::vector<uint8_t>, std::string> emitProgramAarch64FreeBsdElf64(const AstPool& ast,
                                                                                const StringPool& strings,
                                                                                const SemaResult& sema, DiagSink& diags,
                                                                                const Aarch64EmitOptions& inOpts)
{
    Aarch64EmitOptions opts = inOpts;
    opts.targetOs = Aarch64TargetOs::FreeBsd;
    opts.emitObjectOnly = false;
    opts.allowExternCalls = true;
    auto payload = emitProgramAarch64Payload(ast, strings, sema, diags, opts);
    if (!payload) {
        return std::unexpected(payload.error());
    }
    if (!payload->externImportSyms.empty() || !payload->linkLibs.empty() || !payload->rpaths.empty()
        || !payload->dynamicLinker.empty()) {
        return buildElf64DynamicExecutable(*payload, ElfOsAbi::FreeBsd);
    }
    return buildElf64FreeBsdExecutable(*payload);
}

} // namespace Stria
