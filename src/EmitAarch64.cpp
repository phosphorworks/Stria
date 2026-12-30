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

// ARM64 condition codes.
constexpr uint8_t kCondEq = 0x0;
constexpr uint8_t kCondNe = 0x1;
constexpr uint8_t kCondCs = 0x2; // Unsigned >= / carry set
constexpr uint8_t kCondCc = 0x3; // Unsigned < / carry clear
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
constexpr uint16_t kFreeBsdAarch64SysExit = 1U;
constexpr uint16_t kFreeBsdAarch64SysWrite = 4U;

enum class ArmBranchKind : uint8_t {
    B26 = 0,
    BL26,
    BCond19,
    Cbz19,
    Cbnz19,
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
            if ((diffBytes & 3LL) != 0LL) {
                return std::unexpected("unaligned AArch64 branch target");
            }
            const int64_t diffInsns = diffBytes / 4LL;
            uint32_t word = read32(fx.insnOffset);
            if (fx.kind == ArmBranchKind::B26 || fx.kind == ArmBranchKind::BL26) {
                if (diffInsns < -(1LL << 25) || diffInsns >= (1LL << 25)) {
                    return std::unexpected("AArch64 branch target exceeds 26-bit range");
                }
                word = (word & 0xFC000000U) | (static_cast<uint32_t>(diffInsns) & 0x03FFFFFFU);
            } else {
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

        MachineCodePayload payload;
        payload.arch = ObjArch::AArch64;
        payload.text = std::move(m_cb.bytes);
        payload.rodata = std::move(m_rodata);
        payload.entryOffset = entryOffset;
        payload.symbols = std::move(symbols);
        payload.arm64RodataFixups = std::move(m_cb.rodataFixups);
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
        relocs.reserve((m_cb.rodataFixups.size() * 2U) + m_externRelocs.size());
        for (const auto& fx : m_cb.rodataFixups) {
            relocs.push_back(ObjectReloc{fx.adrpOffset, ObjRelocKind::AArch64_ADR_PREL_PG_HI21, ObjSection::Rodata,
                                         kObjRelocSectionSym, static_cast<int64_t>(fx.rodataOffset)});
            relocs.push_back(ObjectReloc{fx.addOffset, ObjRelocKind::AArch64_ADD_ABS_LO12_NC, ObjSection::Rodata,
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
        payload.symbols = std::move(symbols);
        payload.relocs = std::move(relocs);
        return payload;
    }

private:
    struct ArmExternReloc
    {
        uint32_t insnOffset = 0;
        uint32_t fnIdx = 0;
    };

    bool runCore(uint32_t& entryOffset, std::vector<ObjSymbol>* outMachSyms, std::vector<ObjectSymbol>* outObjSyms)
    {
        m_fnLabels.resize(m_sema.fns.size(), 0U);
        for (size_t i = 0; i < m_sema.fns.size(); ++i) {
            m_fnLabels[i] = m_cb.newLabel();
        }

        entryOffset = 0U;
        const bool isFreeBsd = (m_opts.targetOs == Aarch64TargetOs::FreeBsd);
        const bool emitElfStart = (m_opts.targetOs == Aarch64TargetOs::Linux || isFreeBsd) && !m_opts.emitObjectOnly;
        if (emitElfStart) {
            // Emit ELF AArch64 _start: call main, then exit via svc #0.
            if (m_sema.entryMainFnIdx < m_sema.fns.size()) {
                m_cb.blLabel(m_fnLabels[m_sema.entryMainFnIdx]);
                const TypeId retTy = unwrapDistinct(m_sema.fns[m_sema.entryMainFnIdx].returnType);
                if (isUnitOrNever(retTy)) {
                    m_cb.movz(kX0, 0U, 0U, true);
                }
            } else {
                m_cb.movz(kX0, 0U, 0U, true);
            }
            m_cb.movz(kX8, isFreeBsd ? kFreeBsdAarch64SysExit : kLinuxAarch64SysExitGroup, 0U, true);
            m_cb.svc0();
        }

        std::vector<uint8_t> skipFn(m_sema.fns.size(), 0U);
        if (!m_sema.kernels.empty() || m_opts.emitObjectOnly) {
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
            if (m_opts.emitObjectOnly) {
                for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
                    const auto& fn = m_sema.fns[fi];
                    const bool isExportRoot = !fn.isKernel && fn.hasBody && !fn.isExternC
                        && ((fn.moduleId == m_sema.entryModuleId && fn.isPub && !fn.isGenericInst && !fn.isImplMethod)
                            || (!m_opts.allowExternCalls && fn.isPub));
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
                if ((m_opts.allowExternCalls && cpuReach[fi] == 0U) || (kernelReach[fi] != 0U && cpuReach[fi] == 0U)) {
                    skipFn[fi] = 1U;
                }
            }
        }

        for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
            const auto& fn = m_sema.fns[fi];
            if (fn.isExternC && m_opts.allowExternCalls) {
                continue;
            }
            if (!fn.hasBody || fn.isKernel || skipFn[fi] != 0U) {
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

        if (m_failed) {
            return false;
        }
        if (auto ok = m_cb.patchBranches(); !ok) {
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
    Aarch64EmitOptions m_opts;

    Aarch64Buf m_cb;
    std::vector<uint8_t> m_rodata;
    std::unordered_map<uint32_t, uint32_t> m_embedRodataOffs;
    std::optional<RvsdgModule> m_rvsdg;
    std::unordered_map<uint32_t, std::pair<uint32_t, uint32_t>> m_spirvRodata;
    std::vector<uint32_t> m_fnLabels;
    std::unordered_map<uint32_t, uint32_t> m_localOffsets; // localId -> positive offset below FP
    std::unordered_map<uint32_t, bool> m_localIsPtr;
    std::unordered_map<NodeId, uint32_t> m_exprSlots; // temp stack slots for struct/array/str/for/sret
    uint32_t m_frameBytes = 0;
    uint32_t m_epilogueLabel = 0;
    uint32_t m_sretSlot = 0;
    bool m_hasSret = false;
    bool m_isEntryMain = false;
    TypeId m_curRetTy = kUnitType;
    std::vector<LoopTarget> m_loops;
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
        return !isUnitOrNever(ty) && !isScalarGp(ty) && !isFloat(ty) && !isSimd128(ty);
    }

    uint32_t typeSize(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isUnitOrNever(u)) {
            return 0U;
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
        const auto lay = m_sema.types.layoutOf(u);
        if (lay.valid && lay.align > 0U) {
            return static_cast<uint32_t>(lay.align);
        }
        return 8U;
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

    void collectLocals(NodeId id)
    {
        if (id == kInvalidNode || id >= m_ast.kinds.size()) {
            return;
        }
        const NodeKind k = m_ast.kinds[id];
        if (k == NodeKind::VarStmt) {
            const uint32_t lid = m_sema.nodeTargets[id];
            if (lid > 0U && lid < m_sema.locals.size() && !m_localOffsets.contains(lid)) {
                const TypeId ty = m_sema.locals[lid].type;
                m_localOffsets[lid] = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
                m_localIsPtr[lid] = false;
            }
            collectLocals(m_ast.b[id]);
            return;
        }
        if (k == NodeKind::LetStmt) {
            collectPatternLocals(m_ast.a[id]);
            collectLocals(m_ast.c[id]);
            return;
        }
        if (k == NodeKind::ForStmt) {
            m_exprSlots[id] = allocStackSlot(16U, 16U); // cur (+0) and end (+8)
            collectPatternLocals(m_ast.a[id]);
            collectLocals(m_ast.b[id]);
            collectLocals(m_ast.c[id]);
            return;
        }
        if (k == NodeKind::LiteralExpr && static_cast<TokenKind>(m_ast.c[id]) == TokenKind::StringLit) {
            if (m_sema.types.kindOf(unwrapDistinct(m_sema.nodeTypes[id])) != TypeKind::CStr) {
                m_exprSlots[id] = allocStackSlot(16U, 16U); // {ptr, len} fat pointer
            }
            return;
        }
        if (k == NodeKind::EmbedExpr) {
            m_exprSlots[id] = allocStackSlot(16U, 16U); // {ptr, len} fat pointer
            return;
        }
        if ((k == NodeKind::IdentExpr || k == NodeKind::FieldExpr) && m_sema.nodeTargetKinds[id] == TargetKind::Const) {
            const uint32_t cid = m_sema.nodeTargets[id];
            if (cid < m_sema.consts.size() && m_sema.consts[cid].foldedValue.kind == ConstValue::Kind::Embed) {
                m_exprSlots[id] = allocStackSlot(16U, 16U);
            }
        }
        switch (k) {
        case NodeKind::ArrayExpr: {
            const TypeId arrTy = unwrapDistinct(m_sema.nodeTypes[id]);
            const uint32_t sz = alignUpU32(std::max<uint32_t>(typeSize(arrTy), 8U), 16U);
            m_exprSlots[id] = allocStackSlot(sz, 16U);
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                collectLocals(m_ast.listPool[m_ast.a[id] + i]);
            }
            break;
        }
        case NodeKind::Block:
        case NodeKind::TupleExpr:
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                collectLocals(m_ast.listPool[m_ast.a[id] + i]);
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
        case NodeKind::StructLitExpr: {
            const TypeId stTy = unwrapDistinct(m_sema.nodeTypes[id]);
            const uint32_t sz = alignUpU32(std::max<uint32_t>(typeSize(stTy), 8U), 16U);
            m_exprSlots[id] = allocStackSlot(sz, 16U);
            collectLocals(m_ast.c[id]);
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                const NodeId item = m_ast.listPool[m_ast.a[id] + i];
                collectLocals(m_ast.a[item]);
            }
            break;
        }
        case NodeKind::CallExpr: {
            const TypeId retTy = unwrapDistinct(m_sema.nodeTypes[id]);
            if (m_sema.nodeTargetKinds[id] == TargetKind::KernelSpirv
                || m_sema.nodeTargetKinds[id] == TargetKind::SliceAsView
                || m_sema.nodeTargetKinds[id] == TargetKind::SliceAsMut) {
                m_exprSlots[id] = allocStackSlot(16U, 16U);
            } else if (m_sema.nodeTargetKinds[id] == TargetKind::Fn && isAggregate(retTy)) {
                const uint32_t sz = alignUpU32(std::max<uint32_t>(typeSize(retTy), 8U), 16U);
                m_exprSlots[id] = allocStackSlot(sz, 16U);
            }
            collectLocals(m_ast.c[id]);
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                const NodeId item = m_ast.listPool[m_ast.a[id] + i];
                collectLocals(m_ast.a[item]);
            }
            break;
        }
        default:
            break;
        }
    }

    void collectPatternLocals(NodeId pat)
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return;
        }
        if (m_ast.kinds[pat] == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
            const uint32_t lid = m_sema.nodeTargets[pat];
            if (lid > 0U && lid < m_sema.locals.size() && !m_localOffsets.contains(lid)) {
                const TypeId ty = m_sema.locals[lid].type;
                m_localOffsets[lid] = allocStackSlot(typeSize(ty), std::max<uint32_t>(typeAlign(ty), 16U));
                m_localIsPtr[lid] = false;
            }
        }
    }

    void loadTypedFromAddr(uint8_t addrReg, TypeId ty)
    {
        const TypeId u = unwrapDistinct(ty);
        if (isSimd128(u)) {
            m_cb.ldrQ(kV0, addrReg, 0U);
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
        if (isSimd128(u)) {
            m_cb.strQ(kV0, addrReg, 0U);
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
        m_cb.movReg(kX13, dstReg, true);
        m_cb.movReg(kX12, srcReg, true);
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
        } else if (dk == TypeKind::Bool) {
            m_cb.uxtb(kX0, kX0);
            m_cb.cmpImm12(kX0, 0U, false);
            m_cb.cset(kX0, kCondNe, false);
        }
    }

    bool emitFunction(size_t fi, std::vector<ObjSymbol>* outMachSyms, std::vector<ObjectSymbol>* outObjSyms)
    {
        const auto& fn = m_sema.fns[fi];
        m_localOffsets.clear();
        m_localIsPtr.clear();
        m_exprSlots.clear();
        m_loops.clear();
        m_frameBytes = 0U;
        m_curRetTy = unwrapDistinct(fn.returnType);
        m_hasSret = isAggregate(m_curRetTy);
        m_sretSlot = 0U;
        m_isEntryMain = (fi == m_sema.entryMainFnIdx);
        m_epilogueLabel = m_cb.newLabel();

        if (fn.params.size() > 8U) {
            fail(m_ast.spans[fn.declNode], "AArch64 backend supports up to 8 function parameters");
            return false;
        }

        if (m_hasSret) {
            m_sretSlot = allocStackSlot(8U, 16U);
        }

        // Allocate stack slots for all parameters and local variables.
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
        const NodeId body = m_ast.d[fn.declNode];
        collectLocals(body);
        m_frameBytes = alignUpU32(m_frameBytes, 16U);

        // Bind function label and record symbol.
        m_cb.bindLabel(m_fnLabels[fi]);
        const uint32_t fnStart = m_cb.labels[m_fnLabels[fi]];
        const std::string fnName(m_strings.view(fn.name));
        if (outMachSyms != nullptr && (fn.isPub || fi == m_sema.entryMainFnIdx)) {
            outMachSyms->push_back(ObjSymbol{fnName, fnStart, true});
        }

        // Prologue: save FP/LR, set FP = SP, allocate stack frame.
        m_cb.pushedBytes = 0U;
        m_cb.stpPre(kFp, kLr, kSp, -16);
        m_cb.movReg(kFp, kSp, true);
        if (m_frameBytes > 0U) {
            m_cb.subSp(m_frameBytes);
        }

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

        // Emit body expression/block.
        if (!emitExpr(body, !isUnitOrNever(m_curRetTy))) {
            return false;
        }
        if (m_hasSret && m_sema.nodeTypes[body] != kNeverType) {
            m_cb.computeFpAddr(kX16, m_sretSlot);
            m_cb.ldr64(kX16, kX16, 0U);
            emitMemcpyConst(kX16, kX0, typeSize(m_curRetTy));
            m_cb.movReg(kX0, kX16, true);
        } else if (m_isEntryMain && isUnitOrNever(m_curRetTy)) {
            m_cb.movz(kX0, 0U, 0U, true);
        }

        // Epilogue.
        m_cb.bindLabel(m_epilogueLabel);
        m_cb.movReg(kSp, kFp, true);
        m_cb.ldpPost(kFp, kLr, kSp, 16);
        m_cb.ret(kLr);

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

    bool emitPlaceAddr(NodeId id, uint8_t dstReg)
    {
        if (id == kInvalidNode) {
            return false;
        }
        const NodeKind k = m_ast.kinds[id];
        if (k == NodeKind::IdentExpr && m_sema.nodeTargetKinds[id] == TargetKind::Local) {
            const uint32_t lid = m_sema.nodeTargets[id];
            const auto it = m_localOffsets.find(lid);
            if (it == m_localOffsets.end()) {
                fail(m_ast.spans[id], "unknown local variable in AArch64 lowering");
                return false;
            }
            m_cb.computeFpAddr(dstReg, it->second);
            if (m_localIsPtr[lid]) {
                m_cb.ldr64(dstReg, dstReg, 0U);
            }
            return true;
        }
        if (k == NodeKind::FieldExpr) {
            const NodeId base = m_ast.a[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (m_sema.types.kindOf(baseTy) != TypeKind::Struct) {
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
                    const uint32_t off = static_cast<uint32_t>(sl.fields[i].byteOffset);
                    if (off > 0U) {
                        if (off <= 4095U) {
                            m_cb.addImm12(dstReg, dstReg, static_cast<uint16_t>(off), true);
                        } else {
                            m_cb.movImm64(kX17, off);
                            m_cb.addReg(dstReg, dstReg, kX17, true);
                        }
                    }
                    return true;
                }
            }
            fail(m_ast.spans[id], "struct field not found in AArch64 lowering");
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
                m_cb.pushGp(kX0);
                if (!emitExpr(idxNode, true)) {
                    return false;
                }
                m_cb.popGp(kX9);
                m_cb.ldr64(kX10, kX9, 8U);
                m_cb.cmpReg(kX0, kX10, true);
                const uint32_t okLbl = m_cb.newLabel();
                m_cb.bCondLabel(kCondCc, okLbl);
                m_cb.brk0();
                m_cb.bindLabel(okLbl);
                m_cb.ldr64(kX9, kX9, 0U);
                const uint32_t elemSz = (bk == TypeKind::Str) ? 1U : typeSize(m_sema.types.viewSliceInfo(baseTy).elem);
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
            // Unsigned array bounds check: idx < len.
            m_cb.movImm64(kX10, ai.length);
            m_cb.cmpReg(kX0, kX10, true);
            const uint32_t okLbl = m_cb.newLabel();
            m_cb.bCondLabel(kCondCc, okLbl);
            m_cb.brk0();
            m_cb.bindLabel(okLbl);
            m_cb.movImm64(kX10, elemSz);
            m_cb.mulReg(kX0, kX0, kX10, true);
            m_cb.addReg(dstReg, kX9, kX0, true);
            return true;
        }
        fail(m_ast.spans[id], "unsupported lvalue in AArch64 lowering");
        return false;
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
            if (m_ast.kinds[pat] != NodeKind::PatternPath) {
                if (m_ast.kinds[pat] == NodeKind::PatternWild) {
                    return emitExpr(init, false);
                }
                fail(m_ast.spans[st], "unsupported let pattern in AArch64 lowering");
                return false;
            }
            const uint32_t lid = m_sema.nodeTargets[pat];
            const TypeId ty = m_sema.locals[lid].type;
            if (!emitExprIntoSlot(init, m_localOffsets[lid], ty)) {
                return false;
            }
            return true;
        }
        case NodeKind::VarStmt: {
            const uint32_t lid = m_sema.nodeTargets[st];
            const NodeId init = m_ast.b[st];
            const TypeId ty = m_sema.locals[lid].type;
            return emitExprIntoSlot(init, m_localOffsets[lid], ty);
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
        case NodeKind::ReturnStmt: {
            const NodeId val = m_ast.a[st];
            if (val != kInvalidNode) {
                if (!emitExpr(val, !isUnitOrNever(m_curRetTy))) {
                    return false;
                }
                if (m_hasSret) {
                    m_cb.computeFpAddr(kX16, m_sretSlot);
                    m_cb.ldr64(kX16, kX16, 0U);
                    emitMemcpyConst(kX16, kX0, typeSize(m_curRetTy));
                    m_cb.movReg(kX0, kX16, true);
                }
            }
            if (m_isEntryMain && isUnitOrNever(m_curRetTy)) {
                m_cb.movz(kX0, 0U, 0U, true);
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

        const uint32_t forSlot = m_exprSlots[st];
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

        m_loops.push_back(LoopTarget{m_ast.names[st], brkLbl, contLbl, m_cb.pushedBytes});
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
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = m_ast.listPool[s + i];
            const bool isLast = (i + 1U == c);
            if (!emitStmt(st, wantValue && isLast)) {
                return false;
            }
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
        case NodeKind::DotVariantExpr:
            if (m_sema.nodeTargetKinds[id] == TargetKind::EnumVariant) {
                m_cb.movImm64(kX0, m_sema.nodeTargets[id]);
                return true;
            }
            fail(m_ast.spans[id], "unsupported dot-variant expression in AArch64 lowering");
            return false;
        case NodeKind::IndexExpr:
            return emitIndex(id, ty);
        case NodeKind::StructLitExpr:
            return emitStructLit(id, ty);
        case NodeKind::ArrayExpr:
            return emitArrayLit(id, ty);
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
            const auto slotIt = m_exprSlots.find(id);
            if (slotIt == m_exprSlots.end()) {
                fail(m_ast.spans[id], "missing preallocated stack slot for string literal");
                return false;
            }
            m_cb.computeFpAddr(kX16, slotIt->second);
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
        const auto slotIt = m_exprSlots.find(id);
        if (slotIt == m_exprSlots.end()) {
            fail(m_ast.spans[id], "missing preallocated stack slot for embedded asset");
            return false;
        }
        m_cb.computeFpAddr(kX16, slotIt->second);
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
            const auto it = m_localOffsets.find(target);
            if (it == m_localOffsets.end()) {
                fail(m_ast.spans[id], "unknown local in AArch64 lowering");
                return false;
            }
            m_cb.computeFpAddr(kX16, it->second);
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
        if (tk == TargetKind::Const) {
            const auto& ci = m_sema.consts[target];
            if (ci.foldedValue.kind == ConstValue::Kind::Signed) {
                m_cb.movImm64(kX0, static_cast<uint64_t>(ci.foldedValue.signedVal));
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Unsigned) {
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
            const uint64_t mag = parseU64Literal(m_strings.view(m_ast.names[inner]));
            m_cb.movImm64(kX0, 0ULL - mag);
            return true;
        }
        if (!emitExpr(inner, true)) {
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

        // NEON 128-bit SIMD vector arithmetic.
        if (isSimd128(lt) && isSimd128(rt)) {
            return emitSimdBinary(id, op, lt, lhs, rhs);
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
        const TypeKind elemKind = m_sema.types.kindOf(unwrapDistinct(sv.elem));

        if (!emitExpr(lhs, true)) {
            return false;
        }
        m_cb.pushQ(kV0);
        if (!emitExpr(rhs, true)) {
            return false;
        }
        m_cb.popQ(kV1); // v1 = lhs, v0 = rhs

        if (elemKind == TypeKind::F32 && sv.lanes == 4U) {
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
            default:
                break;
            }
        } else if (elemKind == TypeKind::F64 && sv.lanes == 2U) {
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
            default:
                break;
            }
        } else if ((elemKind == TypeKind::I32 || elemKind == TypeKind::U32) && sv.lanes == 4U) {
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
            case TokenKind::Amp:
                m_cb.neonAnd16B(kV0, kV1, kV0);
                return true;
            case TokenKind::Pipe:
                m_cb.neonOrr16B(kV0, kV1, kV0);
                return true;
            case TokenKind::Caret:
                m_cb.neonEor16B(kV0, kV1, kV0);
                return true;
            default:
                break;
            }
        } else if ((elemKind == TypeKind::U8 || elemKind == TypeKind::I8) && sv.lanes == 16U) {
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                m_cb.neonAdd16B(kV0, kV1, kV0);
                return true;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                m_cb.neonSub16B(kV0, kV1, kV0);
                return true;
            case TokenKind::Amp:
                m_cb.neonAnd16B(kV0, kV1, kV0);
                return true;
            case TokenKind::Pipe:
                m_cb.neonOrr16B(kV0, kV1, kV0);
                return true;
            case TokenKind::Caret:
                m_cb.neonEor16B(kV0, kV1, kV0);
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
        m_loops.push_back(LoopTarget{m_ast.names[id], brkLbl, topLbl, m_cb.pushedBytes});
        if (!emitExpr(m_ast.a[id], false)) {
            m_loops.pop_back();
            return false;
        }
        m_loops.pop_back();
        m_cb.bLabel(topLbl);
        m_cb.bindLabel(brkLbl);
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

                        // Keep (cur_ptr, rem_len) in syscall-preserved registers (x10, x11).
                        // FreeBSD cpu_set_syscall_retval clobbers x1, so reload x0..x2 and x8 every iteration.
                        m_cb.adrpAddRodata(kX10, off);
                        m_cb.movImm64(kX11, decoded.size());
                        m_cb.bindLabel(loopLbl);
                        m_cb.cbzLabel(kX11, doneLbl, true);
                        m_cb.movz(kX0, fd, 0U, true); // fd = stdout or stderr
                        m_cb.movReg(kX1, kX10, true);
                        m_cb.movReg(kX2, kX11, true);
                        m_cb.movz(kX8, isFreeBsd ? kFreeBsdAarch64SysWrite : kLinuxAarch64SysWrite, 0U, true);
                        m_cb.svc0();
                        if (isFreeBsd) {
                            // FreeBSD sets carry flag C=1 with positive errno in X0 on failure. Normalize to -errno.
                            m_cb.subReg(kX9, kXzr, kX0, true);
                            m_cb.csel(kX0, kX9, kX0, kCondCs, true);
                        }
                        m_cb.cmpImm12(kX0, 0U, true);
                        m_cb.bCondLabel(kCondGt, advanceLbl);
                        // Retry on -EINTR (-4). Stop cleanly on 0 or any other error.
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
                // ARMv8 fcvtzs/fcvtzu saturate out-of-range floats & NaN->0 natively for 32/64-bit.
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
                        m_cb.movReg(kX0, kX0, false); // zero-extend 32 -> 64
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
                m_cb.movReg(kX0, kX0, false); // zero-extend 32-bit
            } else if (dk == TypeKind::I32) {
                m_cb.sxtw(kX0, kX0);
            } else if ((dk == TypeKind::I64 || dk == TypeKind::ISize) && isSigned(srcTy) && !isInt64(srcTy)) {
                m_cb.sxtw(kX0, kX0);
            } else if ((dk == TypeKind::U64 || dk == TypeKind::USize) && !isSigned(srcTy) && !isInt64(srcTy)) {
                m_cb.movReg(kX0, kX0, false);
            }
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

        // NEON SIMD constructors & memory ops.
        if (tk == TargetKind::SimdSplat && isSimd128(ty)) {
            const auto& sv = m_sema.types.simdVecInfo(ty);
            const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            if (ek == TypeKind::F32 && sv.lanes == 4U) {
                m_cb.neonDup4SFloat(kV0, kV0);
                return true;
            }
            if (ek == TypeKind::F64 && sv.lanes == 2U) {
                m_cb.neonDup2DFloat(kV0, kV0);
                return true;
            }
            if ((ek == TypeKind::I32 || ek == TypeKind::U32) && sv.lanes == 4U) {
                m_cb.neonDup4SGp(kV0, kX0);
                return true;
            }
            if ((ek == TypeKind::U8 || ek == TypeKind::I8) && sv.lanes == 16U) {
                m_cb.neonDup16BGp(kV0, kX0);
                return true;
            }
            fail(m_ast.spans[id], "unsupported NEON splat type");
            return false;
        }

        if (tk == TargetKind::SimdNew && isSimd128(ty)) {
            const auto& sv = m_sema.types.simdVecInfo(ty);
            const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
            // Reserve 16-byte accumulator on stack, initialize lane by lane with NEON INS.
            m_cb.subImm12(kSp, kSp, 16U, true);
            m_cb.pushedBytes += 16U;
            m_cb.movz(kX9, 0U, 0U, true);
            m_cb.str64(kX9, kSp, 0U);
            m_cb.str64(kX9, kSp, 8U);
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
                m_cb.ldrQ(kV2, kSp, 0U);
                if (ek == TypeKind::F32 && sv.lanes == 4U) {
                    m_cb.neonInsLane32Fp(kV2, static_cast<uint8_t>(i), kV0);
                } else if (ek == TypeKind::F64 && sv.lanes == 2U) {
                    m_cb.neonInsLane64Fp(kV2, static_cast<uint8_t>(i), kV0);
                } else if ((ek == TypeKind::I32 || ek == TypeKind::U32) && sv.lanes == 4U) {
                    m_cb.neonInsLane32Gp(kV2, static_cast<uint8_t>(i), kX0);
                } else if ((ek == TypeKind::U8 || ek == TypeKind::I8) && sv.lanes == 16U) {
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

        if (tk == TargetKind::SimdLoad && isSimd128(static_cast<TypeId>(target))) {
            const NodeId srcExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId offExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const auto& sv = m_sema.types.simdVecInfo(static_cast<TypeId>(target));
            const uint32_t elemSz = typeSize(sv.elem);
            const TypeId srcTy = unwrapDistinct(m_sema.nodeTypes[srcExpr]);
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
                    m_cb.emit32(0xD4200020U); // brk #1
                } else {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.movImm64(kX10, ai.length - sv.lanes);
                    m_cb.cmpReg(kX0, kX10, true);
                    m_cb.bCondLabel(kCondLs, okLbl);
                    m_cb.emit32(0xD4200020U); // brk #1
                    m_cb.bindLabel(okLbl);
                }
            }
            m_cb.movImm64(kX10, elemSz);
            m_cb.mulReg(kX0, kX0, kX10, true);
            m_cb.addReg(kX16, kX9, kX0, true);
            m_cb.ldrQ(kV0, kX16, 0U);
            return true;
        }

        if (tk == TargetKind::SimdStore && isSimd128(static_cast<TypeId>(target))) {
            const NodeId dstExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId offExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const NodeId valExpr = m_ast.a[m_ast.listPool[argStart + 2U]];
            const auto& sv = m_sema.types.simdVecInfo(static_cast<TypeId>(target));
            const uint32_t elemSz = typeSize(sv.elem);
            const TypeId dstTy = unwrapDistinct(m_sema.nodeTypes[dstExpr]);
            if (!emitPlaceAddr(dstExpr, kX9)) {
                return false;
            }
            m_cb.pushGp(kX9);
            if (!emitExpr(offExpr, true)) {
                return false;
            }
            m_cb.pushGp(kX0);
            if (!emitExpr(valExpr, true)) {
                return false;
            }
            m_cb.popGp(kX10);
            m_cb.popGp(kX9);
            if (m_sema.types.kindOf(dstTy) == TypeKind::Array) {
                const auto& ai = m_sema.types.arrayInfo(dstTy);
                if (sv.lanes > ai.length) {
                    m_cb.emit32(0xD4200020U); // brk #1
                } else {
                    const uint32_t okLbl = m_cb.newLabel();
                    m_cb.movImm64(kX11, ai.length - sv.lanes);
                    m_cb.cmpReg(kX10, kX11, true);
                    m_cb.bCondLabel(kCondLs, okLbl);
                    m_cb.emit32(0xD4200020U); // brk #1
                    m_cb.bindLabel(okLbl);
                }
            }
            m_cb.movImm64(kX11, elemSz);
            m_cb.mulReg(kX10, kX10, kX11, true);
            m_cb.addReg(kX16, kX9, kX10, true);
            m_cb.strQ(kV0, kX16, 0U);
            return true;
        }

        // Direct Stria function call.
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
            m_cb.computeFpAddr(kX16, slotIt->second);
            m_cb.adrpAddRodata(kX9, roOff);
            m_cb.movImm64(kX10, wordCount);
            m_cb.str64(kX9, kX16, 0U);
            m_cb.str64(kX10, kX16, 8U);
            m_cb.movReg(kX0, kX16, true);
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
                if (!emitPlaceAddr(argExpr, kX9)) {
                    return false;
                }
                m_cb.computeFpAddr(kX16, slotIt->second);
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
                m_cb.computeFpAddr(kX16, slotIt->second);
                m_cb.ldr64(kX9, kX0, 0U);
                m_cb.ldr64(kX10, kX0, 8U);
                m_cb.str64(kX9, kX16, 0U);
                m_cb.str64(kX10, kX16, 8U);
                m_cb.movReg(kX0, kX16, true);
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
                m_cb.ldr64(kX0, kX0, 8U);
                return true;
            }
            if (ak == TypeKind::Array) {
                m_cb.movImm64(kX0, m_sema.types.arrayInfo(argTy).length);
                return true;
            }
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
                if (isFloat(argTy) || isSimd128(argTy)) {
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
            m_cb.emit32(0xD4200020U); // brk #1
            m_cb.bindLabel(okLbl);
            m_cb.emit32(0xD63F0200U); // blr x16
            if (!isUnitOrNever(ty) && !isFloat(ty) && !isSimd128(ty)) {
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
                     "extern C call returning an aggregate by value is not supported in AArch64 ELF64 object emission");
                return false;
            }
            if (argCount > 8U) {
                fail(m_ast.spans[id], "AArch64 backend supports up to 8 call arguments");
                return false;
            }
            // Evaluate all arguments onto the stack, then pop into AAPCS64 argument registers.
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
                         "extern C call with by-value aggregate parameter is not supported in AArch64 ELF64 object "
                         "emission");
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
                    if (isSimd128(argTy)) {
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

            uint8_t gpCount = 0U;
            uint8_t fpCount = 0U;
            for (const auto& ea : evalArgs) {
                if (ea.isFp) {
                    ++fpCount;
                } else {
                    ++gpCount;
                }
            }
            if (gpCount > 8U || fpCount > 8U) {
                fail(m_ast.spans[id], "AArch64 backend supports up to 8 GP and 8 FP call arguments");
                return false;
            }
            for (size_t i = evalArgs.size(); i > 0U; --i) {
                const auto& ea = evalArgs[i - 1U];
                if (ea.isFp) {
                    const uint8_t reg = --fpCount;
                    m_cb.popQ(reg);
                } else {
                    const uint8_t reg = --gpCount;
                    m_cb.popGp(reg);
                }
            }

            if (isAggregate(callee.returnType)) {
                const auto slotIt = m_exprSlots.find(id);
                if (slotIt == m_exprSlots.end()) {
                    fail(m_ast.spans[id], "missing preallocated sret slot for aggregate call");
                    return false;
                }
                m_cb.computeFpAddr(kX8, slotIt->second);
            }

            if (isExtern) {
                const uint32_t callOff = m_cb.pos();
                m_cb.emit32(0x94000000U); // bl #0 (relocated via R_AARCH64_CALL26)
                m_externRelocs.push_back(ArmExternReloc{callOff, target});
                if (!isAggregate(ty) && !isUnitOrNever(ty) && !isFloat(ty) && !isSimd128(ty)) {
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
        if (m_sema.nodeTargetKinds[id] == TargetKind::EnumVariant) {
            m_cb.movImm64(kX0, m_sema.nodeTargets[id]);
            return true;
        }
        if (m_sema.nodeTargetKinds[id] == TargetKind::Const) {
            return emitIdent(id, ty);
        }
        const NodeId base = m_ast.a[id];
        if (m_sema.nodeTargetKinds[id] == TargetKind::SimdLane) {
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

        if (isSimd128(baseTy)) {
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
        if (m_sema.types.kindOf(ty) != TypeKind::Struct) {
            fail(m_ast.spans[id], "unsupported struct literal type in AArch64 lowering");
            return false;
        }
        const uint32_t sz = alignUpU32(std::max<uint32_t>(typeSize(ty), 8U), 16U);
        const auto slotIt = m_exprSlots.find(id);
        if (slotIt == m_exprSlots.end()) {
            fail(m_ast.spans[id], "missing preallocated stack slot for struct literal");
            return false;
        }
        const uint32_t tmpSlot = slotIt->second;

        // Zero-initialize struct padding safely for any struct size.
        m_cb.computeFpAddr(kX15, tmpSlot);
        emitMemzeroConst(kX15, sz);

        const auto& si = m_sema.types.structInfo(ty);
        const auto sl = m_sema.types.structLayoutOf(ty);
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId fi = m_ast.listPool[s + i];
            const SymId fname = m_ast.names[fi];
            const NodeId fval = m_ast.a[fi];
            for (size_t k = 0; k < si.fields.size() && k < sl.fields.size(); ++k) {
                if (si.fields[k].name == fname) {
                    if (!emitExpr(fval, true)) {
                        return false;
                    }
                    m_cb.computeFpAddr(kX16, tmpSlot);
                    const uint32_t foff = static_cast<uint32_t>(sl.fields[k].byteOffset);
                    if (foff > 0U) {
                        if (foff <= 4095U) {
                            m_cb.addImm12(kX16, kX16, static_cast<uint16_t>(foff), true);
                        } else {
                            m_cb.movImm64(kX17, foff);
                            m_cb.addReg(kX16, kX16, kX17, true);
                        }
                    }
                    if (isAggregate(si.fields[k].type)) {
                        emitMemcpyConst(kX16, kX0, typeSize(si.fields[k].type));
                    } else {
                        storeTypedToAddr(kX16, si.fields[k].type);
                    }
                    break;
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
        const auto slotIt = m_exprSlots.find(id);
        if (slotIt == m_exprSlots.end()) {
            fail(m_ast.spans[id], "missing preallocated stack slot for array literal");
            return false;
        }
        const uint32_t tmpSlot = slotIt->second;

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId elemExpr = m_ast.listPool[s + i];
            if (!emitExpr(elemExpr, true)) {
                return false;
            }
            m_cb.computeFpAddr(kX16, tmpSlot);
            const uint32_t off = i * elemSz;
            if (off > 0U) {
                if (off <= 4095U) {
                    m_cb.addImm12(kX16, kX16, static_cast<uint16_t>(off), true);
                } else {
                    m_cb.movImm64(kX17, off);
                    m_cb.addReg(kX16, kX16, kX17, true);
                }
            }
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
                                                                         const SemaResult& sema, DiagSink& diags)
{
    Aarch64EmitOptions opts;
    opts.targetOs = Aarch64TargetOs::Linux;
    opts.emitObjectOnly = false;
    auto payload = emitProgramAarch64Payload(ast, strings, sema, diags, opts);
    if (!payload) {
        return std::unexpected(payload.error());
    }
    return buildElf64Executable(*payload);
}

std::expected<std::vector<uint8_t>, std::string>
emitProgramAarch64FreeBsdElf64(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags)
{
    Aarch64EmitOptions opts;
    opts.targetOs = Aarch64TargetOs::FreeBsd;
    opts.emitObjectOnly = false;
    auto payload = emitProgramAarch64Payload(ast, strings, sema, diags, opts);
    if (!payload) {
        return std::unexpected(payload.error());
    }
    return buildElf64FreeBsdExecutable(*payload);
}

} // namespace Stria
