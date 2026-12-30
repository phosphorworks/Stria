// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "ObjectFormats.h"

#include "NativeUtil.h"

#include <algorithm>
#include <cstring>
#include <limits>

namespace Stria {

namespace ObjectFormatsDetail {

using NativeUtil::checkedAlignUpU64;
using NativeUtil::checkedU32;

void pushU16Le(std::vector<uint8_t>& out, uint16_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
}

void pushU32Le(std::vector<uint8_t>& out, uint32_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
}

void pushU64Le(std::vector<uint8_t>& out, uint64_t v)
{
    pushU32Le(out, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    pushU32Le(out, static_cast<uint32_t>((v >> 32U) & 0xFFFFFFFFULL));
}

void pushFixedName(std::vector<uint8_t>& out, const std::string& name, size_t width)
{
    for (size_t i = 0; i < width; ++i) {
        out.push_back(i < name.size() ? static_cast<uint8_t>(name[i]) : 0U);
    }
}

void padTo(std::vector<uint8_t>& out, size_t targetSize)
{
    if (out.size() < targetSize) {
        out.resize(targetSize, 0U);
    }
}

uint32_t readU32Le(const std::vector<uint8_t>& buf, size_t offset)
{
    return static_cast<uint32_t>(buf[offset]) | (static_cast<uint32_t>(buf[offset + 1U]) << 8U)
        | (static_cast<uint32_t>(buf[offset + 2U]) << 16U) | (static_cast<uint32_t>(buf[offset + 3U]) << 24U);
}

void patchU32Le(std::vector<uint8_t>& buf, size_t offset, uint32_t v)
{
    buf[offset] = static_cast<uint8_t>(v & 0xFFU);
    buf[offset + 1U] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    buf[offset + 2U] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    buf[offset + 3U] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

std::expected<void, std::string> validateArchFixups(const MachineCodePayload& payload)
{
    if (payload.arch == ObjArch::X86_64 && !payload.arm64RodataFixups.empty()) {
        return std::unexpected("x86-64 payload contains AArch64 .rodata fixups");
    }
    if (payload.arch == ObjArch::AArch64 && !payload.x86RodataFixups.empty()) {
        return std::unexpected("AArch64 payload contains x86-64 .rodata fixups");
    }
    return {};
}

std::expected<void, std::string> patchX86RodataFixups(std::vector<uint8_t>& text,
                                                      const std::vector<X86RodataFixup>& fixups, uint64_t textVaddr,
                                                      uint64_t rodataVaddr, uint64_t rodataSize)
{
    for (const auto& fx : fixups) {
        if (rodataSize == 0U || fx.rodataOffset > rodataSize
            || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()
            || static_cast<uint64_t>(fx.nextIpOffset) > text.size()) {
            return std::unexpected("x86-64 .rodata fixup is out of bounds");
        }
        const uint64_t targetVa = rodataVaddr + fx.rodataOffset;
        const uint64_t nextVa = textVaddr + fx.nextIpOffset;
        const int64_t disp = static_cast<int64_t>(targetVa) - static_cast<int64_t>(nextVa);
        if (disp < std::numeric_limits<int32_t>::min() || disp > std::numeric_limits<int32_t>::max()) {
            return std::unexpected("x86-64 .rodata displacement exceeds 32-bit range");
        }
        patchU32Le(text, fx.patchOffset, static_cast<uint32_t>(static_cast<int32_t>(disp)));
    }
    return {};
}

std::expected<void, std::string> patchArm64RodataFixups(std::vector<uint8_t>& text,
                                                        const std::vector<Arm64RodataFixup>& fixups, uint64_t textVaddr,
                                                        uint64_t rodataVaddr, uint64_t rodataSize)
{
    for (const auto& fx : fixups) {
        if (rodataSize == 0U || fx.rodataOffset > rodataSize || (fx.adrpOffset & 3U) != 0U || (fx.addOffset & 3U) != 0U
            || static_cast<uint64_t>(fx.adrpOffset) + 4ULL > text.size()
            || static_cast<uint64_t>(fx.addOffset) + 4ULL > text.size()) {
            return std::unexpected("AArch64 .rodata fixup is out of bounds or misaligned");
        }
        const uint64_t pcVa = textVaddr + fx.adrpOffset;
        const uint64_t targetVa = rodataVaddr + fx.rodataOffset;
        const int64_t pageDelta =
            (static_cast<int64_t>(targetVa & ~0xFFFULL) - static_cast<int64_t>(pcVa & ~0xFFFULL)) >> 12;
        if (pageDelta < -(1LL << 20) || pageDelta >= (1LL << 20)) {
            return std::unexpected("AArch64 ADRP page delta exceeds signed 21-bit range");
        }
        const uint32_t imm = static_cast<uint32_t>(pageDelta);
        const uint32_t immlo = imm & 0x3U;
        const uint32_t immhi = (imm >> 2U) & 0x7FFFFU;
        const uint32_t adrpWord = readU32Le(text, fx.adrpOffset);
        patchU32Le(text, fx.adrpOffset, (adrpWord & 0x9F00001FU) | (immlo << 29U) | (immhi << 5U));

        const uint32_t pageOff = static_cast<uint32_t>(targetVa & 0xFFFULL);
        const uint32_t addWord = readU32Le(text, fx.addOffset);
        patchU32Le(text, fx.addOffset, (addWord & 0xFFC003FFU) | (pageOff << 10U));
    }
    return {};
}

void pushMachOReloc(std::vector<uint8_t>& relocs, uint32_t rAddress, uint32_t rSymbolNum, bool pcrel, uint8_t rLength,
                    bool isExtern, uint8_t rType)
{
    pushU32Le(relocs, rAddress);
    const uint32_t bits = (rSymbolNum & 0x00FFFFFFU) | (pcrel ? (1U << 24U) : 0U)
        | ((static_cast<uint32_t>(rLength) & 0x3U) << 25U) | (isExtern ? (1U << 27U) : 0U)
        | ((static_cast<uint32_t>(rType) & 0xFU) << 28U);
    pushU32Le(relocs, bits);
}

} // namespace ObjectFormatsDetail

std::expected<std::vector<uint8_t>, std::string> buildElf64Executable(const MachineCodePayload& payload, ElfOsAbi osAbi)
{
    using namespace ObjectFormatsDetail;

    if (osAbi != ElfOsAbi::SysV && osAbi != ElfOsAbi::FreeBsd) {
        return std::unexpected("unsupported ELF64 OS/ABI value");
    }
    if (auto ok = validateArchFixups(payload); !ok) {
        return std::unexpected(ok.error());
    }
    if (payload.text.empty() || payload.entryOffset >= payload.text.size()) {
        return std::unexpected("cannot build ELF64 executable with empty text or invalid entry offset");
    }
    if (payload.data.size() > std::numeric_limits<uint64_t>::max() - payload.bssSize) {
        return std::unexpected("ELF64 RW segment size overflow");
    }

    constexpr uint64_t kBaseVaddr = 0x400000ULL;
    const uint64_t pageSize = (payload.arch == ObjArch::AArch64) ? 0x10000ULL : 0x1000ULL;
    constexpr uint64_t kEhdrSize = 64ULL;
    constexpr uint64_t kPhdrSize = 56ULL;
    constexpr uint16_t kEtExec = 2U;
    constexpr uint16_t kEmX86_64 = 62U;
    constexpr uint16_t kEmAArch64 = 183U;
    constexpr uint32_t kPtLoad = 1U;
    constexpr uint32_t kPtNote = 4U;
    constexpr uint32_t kPfX = 1U;
    constexpr uint32_t kPfW = 2U;
    constexpr uint32_t kPfR = 4U;
    constexpr uint64_t kFreeBsdAbiNoteSize = 24ULL;
    constexpr uint32_t kNtFreeBsdAbiTag = 1U;
    constexpr uint32_t kFreeBsdAbiVersion = 1400000U; // FreeBSD 14.0

    const bool isFreeBsd = (osAbi == ElfOsAbi::FreeBsd);
    const bool hasRodata = !payload.rodata.empty();
    const bool hasRw = !payload.data.empty() || payload.bssSize > 0U;

    uint16_t phnum = 1U;
    if (hasRodata) {
        ++phnum;
    }
    if (hasRw) {
        ++phnum;
    }
    if (isFreeBsd) {
        ++phnum;
    }

    const uint64_t headersEnd = kEhdrSize + (static_cast<uint64_t>(phnum) * kPhdrSize);
    const uint64_t noteFileOff = headersEnd;
    const uint64_t noteVaddr = kBaseVaddr + noteFileOff;
    const uint64_t textAlignBase = isFreeBsd ? (noteFileOff + kFreeBsdAbiNoteSize) : headersEnd;
    const auto textFileOffExp = checkedAlignUpU64(textAlignBase, 16ULL);
    if (!textFileOffExp) {
        return std::unexpected(textFileOffExp.error());
    }
    const uint64_t textFileOff = *textFileOffExp;
    const uint64_t textVaddr = kBaseVaddr + textFileOff;
    const uint64_t entryVaddr = textVaddr + payload.entryOffset;
    if (payload.text.size() > std::numeric_limits<uint64_t>::max() - textFileOff) {
        return std::unexpected("ELF64 text segment size overflow");
    }
    const uint64_t seg0End = textFileOff + payload.text.size();

    uint64_t rodataFileOff = 0U;
    uint64_t rodataVaddr = 0U;
    uint64_t prevEnd = seg0End;
    if (hasRodata) {
        const auto roOffExp = checkedAlignUpU64(seg0End, pageSize);
        if (!roOffExp) {
            return std::unexpected(roOffExp.error());
        }
        rodataFileOff = *roOffExp;
        rodataVaddr = kBaseVaddr + rodataFileOff;
        if (payload.rodata.size() > std::numeric_limits<uint64_t>::max() - rodataFileOff) {
            return std::unexpected("ELF64 rodata segment size overflow");
        }
        prevEnd = rodataFileOff + payload.rodata.size();
    }

    uint64_t rwFileOff = 0U;
    uint64_t rwVaddr = 0U;
    if (hasRw) {
        const auto rwOffExp = checkedAlignUpU64(prevEnd, pageSize);
        if (!rwOffExp) {
            return std::unexpected(rwOffExp.error());
        }
        rwFileOff = *rwOffExp;
        rwVaddr = kBaseVaddr + rwFileOff;
    }

    std::vector<uint8_t> text = payload.text;
    if (payload.arch == ObjArch::X86_64) {
        if (auto ok =
                patchX86RodataFixups(text, payload.x86RodataFixups, textVaddr, rodataVaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
    } else {
        if (auto ok =
                patchArm64RodataFixups(text, payload.arm64RodataFixups, textVaddr, rodataVaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
    }

    const uint64_t totalFileSize =
        hasRw ? (rwFileOff + payload.data.size()) : (hasRodata ? (rodataFileOff + payload.rodata.size()) : seg0End);

    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(totalFileSize));

    // Elf64_Ehdr (64 bytes).
    out.push_back(0x7FU);
    out.push_back(static_cast<uint8_t>('E'));
    out.push_back(static_cast<uint8_t>('L'));
    out.push_back(static_cast<uint8_t>('F'));
    out.push_back(2U); // ELFCLASS64
    out.push_back(1U); // ELFDATA2LSB
    out.push_back(1U); // EV_CURRENT
    out.push_back(static_cast<uint8_t>(osAbi)); // EI_OSABI
    for (int i = 0; i < 8; ++i) {
        out.push_back(0U); // EI_ABIVERSION (0) and EI_PAD
    }
    pushU16Le(out, kEtExec);
    pushU16Le(out, payload.arch == ObjArch::AArch64 ? kEmAArch64 : kEmX86_64);
    pushU32Le(out, 1U); // EV_CURRENT
    pushU64Le(out, entryVaddr);
    pushU64Le(out, kEhdrSize); // e_phoff
    pushU64Le(out, 0ULL); // e_shoff
    pushU32Le(out, 0U); // e_flags
    pushU16Le(out, static_cast<uint16_t>(kEhdrSize));
    pushU16Le(out, static_cast<uint16_t>(kPhdrSize));
    pushU16Le(out, phnum);
    pushU16Le(out, 0U);
    pushU16Le(out, 0U);
    pushU16Le(out, 0U);

    auto pushPhdr = [&](uint32_t type, uint32_t flags, uint64_t offset, uint64_t vaddr, uint64_t filesz, uint64_t memsz,
                        uint64_t align) {
        pushU32Le(out, type);
        pushU32Le(out, flags);
        pushU64Le(out, offset);
        pushU64Le(out, vaddr);
        pushU64Le(out, vaddr);
        pushU64Le(out, filesz);
        pushU64Le(out, memsz);
        pushU64Le(out, align);
    };

    pushPhdr(kPtLoad, kPfR | kPfX, 0ULL, kBaseVaddr, seg0End, seg0End, pageSize);
    if (hasRodata) {
        pushPhdr(kPtLoad, kPfR, rodataFileOff, rodataVaddr, payload.rodata.size(), payload.rodata.size(), pageSize);
    }
    if (hasRw) {
        pushPhdr(kPtLoad, kPfR | kPfW, rwFileOff, rwVaddr, payload.data.size(), payload.data.size() + payload.bssSize,
                 pageSize);
    }
    if (isFreeBsd) {
        // Place PT_NOTE inside the first mapped page so the FreeBSD loader reads the ABI brand note.
        pushPhdr(kPtNote, kPfR, noteFileOff, noteVaddr, kFreeBsdAbiNoteSize, kFreeBsdAbiNoteSize, 4ULL);
    }

    if (isFreeBsd) {
        padTo(out, static_cast<size_t>(noteFileOff));
        pushU32Le(out, 8U); // n_namesz: "FreeBSD\0"
        pushU32Le(out, 4U); // n_descsz: u32 ABI version
        pushU32Le(out, kNtFreeBsdAbiTag);
        pushFixedName(out, "FreeBSD", 8U);
        pushU32Le(out, kFreeBsdAbiVersion);
    }

    padTo(out, static_cast<size_t>(textFileOff));
    out.insert(out.end(), text.begin(), text.end());

    if (hasRodata) {
        padTo(out, static_cast<size_t>(rodataFileOff));
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
    }
    if (hasRw) {
        padTo(out, static_cast<size_t>(rwFileOff));
        out.insert(out.end(), payload.data.begin(), payload.data.end());
    }

    return out;
}

std::expected<uint64_t, std::string> elf64StaticTextVaddr(const MachineCodePayload& payload, ElfOsAbi osAbi)
{
    using namespace ObjectFormatsDetail;

    if (osAbi != ElfOsAbi::SysV && osAbi != ElfOsAbi::FreeBsd) {
        return std::unexpected("unsupported ELF64 OS/ABI value");
    }
    constexpr uint64_t kBaseVaddr = 0x400000ULL;
    constexpr uint64_t kEhdrSize = 64ULL;
    constexpr uint64_t kPhdrSize = 56ULL;
    constexpr uint64_t kFreeBsdAbiNoteSize = 24ULL;

    const bool isFreeBsd = (osAbi == ElfOsAbi::FreeBsd);
    const bool hasRodata = !payload.rodata.empty();
    const bool hasRw = !payload.data.empty() || payload.bssSize > 0U;

    uint16_t phnum = 1U;
    if (hasRodata) {
        ++phnum;
    }
    if (hasRw) {
        ++phnum;
    }
    if (isFreeBsd) {
        ++phnum;
    }

    const uint64_t headersEnd = kEhdrSize + (static_cast<uint64_t>(phnum) * kPhdrSize);
    const uint64_t textAlignBase = isFreeBsd ? (headersEnd + kFreeBsdAbiNoteSize) : headersEnd;
    const auto textFileOffExp = checkedAlignUpU64(textAlignBase, 16ULL);
    if (!textFileOffExp) {
        return std::unexpected(textFileOffExp.error());
    }
    return kBaseVaddr + *textFileOffExp;
}

std::expected<std::vector<uint8_t>, std::string>
buildElf64ExecutableWithDebug(const MachineCodePayload& payload, const ElfDebugSections& debugSecs, ElfOsAbi osAbi)
{
    using namespace ObjectFormatsDetail;

    auto baseImgExp = buildElf64Executable(payload, osAbi);
    if (!baseImgExp) {
        return std::unexpected(baseImgExp.error());
    }
    std::vector<uint8_t> out = std::move(*baseImgExp);

    constexpr uint64_t kBaseVaddr = 0x400000ULL;
    const uint64_t pageSize = (payload.arch == ObjArch::AArch64) ? 0x10000ULL : 0x1000ULL;
    constexpr uint64_t kEhdrSize = 64ULL;
    constexpr uint64_t kPhdrSize = 56ULL;
    constexpr uint64_t kShdrSize = 64ULL;
    constexpr uint64_t kSymSize = 24ULL;
    constexpr uint64_t kFreeBsdAbiNoteSize = 24ULL;

    constexpr uint32_t kShtNull = 0U;
    constexpr uint32_t kShtProgbits = 1U;
    constexpr uint32_t kShtSymtab = 2U;
    constexpr uint32_t kShtStrtab = 3U;
    constexpr uint32_t kShtNobits = 8U;

    constexpr uint64_t kShfWrite = 0x1ULL;
    constexpr uint64_t kShfAlloc = 0x2ULL;
    constexpr uint64_t kShfExecinstr = 0x4ULL;

    constexpr uint8_t kStbLocal = 0U;
    constexpr uint8_t kStbGlobal = 1U;
    constexpr uint8_t kSttFunc = 2U;

    const bool isFreeBsd = (osAbi == ElfOsAbi::FreeBsd);
    const bool hasRodata = !payload.rodata.empty();
    const bool hasData = !payload.data.empty();
    const bool hasBss = payload.bssSize > 0U;
    const bool hasRw = hasData || hasBss;

    uint16_t phnum = 1U;
    if (hasRodata) {
        ++phnum;
    }
    if (hasRw) {
        ++phnum;
    }
    if (isFreeBsd) {
        ++phnum;
    }

    const uint64_t headersEnd = kEhdrSize + (static_cast<uint64_t>(phnum) * kPhdrSize);
    const uint64_t textAlignBase = isFreeBsd ? (headersEnd + kFreeBsdAbiNoteSize) : headersEnd;
    const auto textFileOffExp = checkedAlignUpU64(textAlignBase, 16ULL);
    if (!textFileOffExp) {
        return std::unexpected(textFileOffExp.error());
    }
    const uint64_t textFileOff = *textFileOffExp;
    const uint64_t textVaddr = kBaseVaddr + textFileOff;
    const uint64_t seg0End = textFileOff + payload.text.size();

    uint64_t rodataFileOff = 0U;
    uint64_t rodataVaddr = 0U;
    uint64_t prevEnd = seg0End;
    if (hasRodata) {
        const auto roOffExp = checkedAlignUpU64(seg0End, pageSize);
        if (!roOffExp) {
            return std::unexpected(roOffExp.error());
        }
        rodataFileOff = *roOffExp;
        rodataVaddr = kBaseVaddr + rodataFileOff;
        prevEnd = rodataFileOff + payload.rodata.size();
    }

    uint64_t rwFileOff = 0U;
    uint64_t rwVaddr = 0U;
    if (hasRw) {
        const auto rwOffExp = checkedAlignUpU64(prevEnd, pageSize);
        if (!rwOffExp) {
            return std::unexpected(rwOffExp.error());
        }
        rwFileOff = *rwOffExp;
        rwVaddr = kBaseVaddr + rwFileOff;
    }

    // Section indices: [0]=NULL, [1]=.text, optional .rodata/.data/.bss, .symtab, .strtab, .debug_*, .shstrtab.
    const uint16_t textShndx = 1U;
    uint32_t nextIdx = 2U;
    if (hasRodata) {
        ++nextIdx;
    }
    if (hasData) {
        ++nextIdx;
    }
    if (hasBss) {
        ++nextIdx;
    }
    const uint32_t symtabIdx = nextIdx++;
    const uint32_t strtabIdx = nextIdx++;
    (void)symtabIdx;
    const uint32_t debugInfoIdx = nextIdx++;
    const uint32_t debugAbbrevIdx = nextIdx++;
    const uint32_t debugLineIdx = nextIdx++;
    const uint32_t debugStrIdx = nextIdx++;
    const uint32_t shstrtabIdx = nextIdx++;
    (void)debugInfoIdx;
    (void)debugAbbrevIdx;
    (void)debugLineIdx;
    (void)debugStrIdx;

    // Build .strtab and .symtab (ELF rule: all STB_LOCAL entries precede STB_GLOBAL entries).
    std::vector<uint8_t> strtab;
    strtab.push_back(0U);
    std::vector<uint8_t> symtab;
    symtab.resize(kSymSize, 0U); // Index 0 = STN_UNDEF.

    auto appendSym = [&](const ElfFuncSymbol& sym, uint8_t binding) {
        const uint32_t nameOff = static_cast<uint32_t>(strtab.size());
        for (char c : sym.name) {
            const uint8_t b = static_cast<uint8_t>(c);
            strtab.push_back(b == 0U ? static_cast<uint8_t>('?') : b);
        }
        strtab.push_back(0U);

        pushU32Le(symtab, nameOff);
        symtab.push_back(static_cast<uint8_t>((binding << 4U) | kSttFunc));
        symtab.push_back(0U); // st_other = STV_DEFAULT
        pushU16Le(symtab, textShndx);
        pushU64Le(symtab, textVaddr + sym.textOffset);
        pushU64Le(symtab, sym.size);
    };

    uint32_t firstGlobalSym = 1U;
    for (const auto& sym : debugSecs.funcSymbols) {
        if (!sym.isGlobal) {
            appendSym(sym, kStbLocal);
            ++firstGlobalSym;
        }
    }
    for (const auto& sym : debugSecs.funcSymbols) {
        if (sym.isGlobal) {
            appendSym(sym, kStbGlobal);
        }
    }

    // Build .shstrtab.
    std::vector<uint8_t> shstrtab;
    shstrtab.push_back(0U);
    auto addShName = [&](std::string_view name) -> uint32_t {
        const uint32_t off = static_cast<uint32_t>(shstrtab.size());
        for (char c : name) {
            shstrtab.push_back(static_cast<uint8_t>(c));
        }
        shstrtab.push_back(0U);
        return off;
    };

    const uint32_t shnText = addShName(".text");
    const uint32_t shnRodata = hasRodata ? addShName(".rodata") : 0U;
    const uint32_t shnData = hasData ? addShName(".data") : 0U;
    const uint32_t shnBss = hasBss ? addShName(".bss") : 0U;
    const uint32_t shnSymtab = addShName(".symtab");
    const uint32_t shnStrtab = addShName(".strtab");
    const uint32_t shnDbgInfo = addShName(".debug_info");
    const uint32_t shnDbgAbbrev = addShName(".debug_abbrev");
    const uint32_t shnDbgLine = addShName(".debug_line");
    const uint32_t shnDbgStr = addShName(".debug_str");
    const uint32_t shnShstrtab = addShName(".shstrtab");

    auto alignOut = [&](uint64_t align) {
        if (align <= 1ULL) {
            return;
        }
        const size_t rem = out.size() % static_cast<size_t>(align);
        if (rem != 0U) {
            out.resize(out.size() + (static_cast<size_t>(align) - rem), 0U);
        }
    };

    alignOut(8ULL);
    const uint64_t symtabOff = out.size();
    out.insert(out.end(), symtab.begin(), symtab.end());

    const uint64_t strtabOff = out.size();
    out.insert(out.end(), strtab.begin(), strtab.end());

    const uint64_t dbgInfoOff = out.size();
    out.insert(out.end(), debugSecs.debugInfo.begin(), debugSecs.debugInfo.end());

    const uint64_t dbgAbbrevOff = out.size();
    out.insert(out.end(), debugSecs.debugAbbrev.begin(), debugSecs.debugAbbrev.end());

    const uint64_t dbgLineOff = out.size();
    out.insert(out.end(), debugSecs.debugLine.begin(), debugSecs.debugLine.end());

    const uint64_t dbgStrOff = out.size();
    out.insert(out.end(), debugSecs.debugStr.begin(), debugSecs.debugStr.end());

    const uint64_t shstrtabOff = out.size();
    out.insert(out.end(), shstrtab.begin(), shstrtab.end());

    alignOut(8ULL);
    const uint64_t shoff = out.size();

    auto pushShdr = [&](uint32_t name, uint32_t type, uint64_t flags, uint64_t addr, uint64_t off, uint64_t sz,
                        uint32_t link, uint32_t info, uint64_t align, uint64_t entsz) {
        pushU32Le(out, name);
        pushU32Le(out, type);
        pushU64Le(out, flags);
        pushU64Le(out, addr);
        pushU64Le(out, off);
        pushU64Le(out, sz);
        pushU32Le(out, link);
        pushU32Le(out, info);
        pushU64Le(out, align);
        pushU64Le(out, entsz);
    };

    pushShdr(0U, kShtNull, 0ULL, 0ULL, 0ULL, 0ULL, 0U, 0U, 0ULL, 0ULL);
    pushShdr(shnText, kShtProgbits, kShfAlloc | kShfExecinstr, textVaddr, textFileOff, payload.text.size(), 0U, 0U,
             16ULL, 0ULL);
    if (hasRodata) {
        pushShdr(shnRodata, kShtProgbits, kShfAlloc, rodataVaddr, rodataFileOff, payload.rodata.size(), 0U, 0U, 16ULL,
                 0ULL);
    }
    if (hasData) {
        pushShdr(shnData, kShtProgbits, kShfAlloc | kShfWrite, rwVaddr, rwFileOff, payload.data.size(), 0U, 0U, 8ULL,
                 0ULL);
    }
    if (hasBss) {
        pushShdr(shnBss, kShtNobits, kShfAlloc | kShfWrite, rwVaddr + payload.data.size(),
                 rwFileOff + payload.data.size(), payload.bssSize, 0U, 0U, 8ULL, 0ULL);
    }
    pushShdr(shnSymtab, kShtSymtab, 0ULL, 0ULL, symtabOff, symtab.size(), strtabIdx, firstGlobalSym, 8ULL, kSymSize);
    pushShdr(shnStrtab, kShtStrtab, 0ULL, 0ULL, strtabOff, strtab.size(), 0U, 0U, 1ULL, 0ULL);
    pushShdr(shnDbgInfo, kShtProgbits, 0ULL, 0ULL, dbgInfoOff, debugSecs.debugInfo.size(), 0U, 0U, 1ULL, 0ULL);
    pushShdr(shnDbgAbbrev, kShtProgbits, 0ULL, 0ULL, dbgAbbrevOff, debugSecs.debugAbbrev.size(), 0U, 0U, 1ULL, 0ULL);
    pushShdr(shnDbgLine, kShtProgbits, 0ULL, 0ULL, dbgLineOff, debugSecs.debugLine.size(), 0U, 0U, 1ULL, 0ULL);
    pushShdr(shnDbgStr, kShtProgbits, 0ULL, 0ULL, dbgStrOff, debugSecs.debugStr.size(), 0U, 0U, 1ULL, 0ULL);
    pushShdr(shnShstrtab, kShtStrtab, 0ULL, 0ULL, shstrtabOff, shstrtab.size(), 0U, 0U, 1ULL, 0ULL);

    // Patch Elf64_Ehdr fields: e_shoff (offset 40), e_shentsize (58), e_shnum (60), e_shstrndx (62).
    patchU32Le(out, 40U, static_cast<uint32_t>(shoff & 0xFFFFFFFFULL));
    patchU32Le(out, 44U, static_cast<uint32_t>((shoff >> 32U) & 0xFFFFFFFFULL));
    out[58U] = static_cast<uint8_t>(kShdrSize & 0xFFU);
    out[59U] = static_cast<uint8_t>((kShdrSize >> 8U) & 0xFFU);
    const uint16_t shnum = static_cast<uint16_t>(nextIdx);
    out[60U] = static_cast<uint8_t>(shnum & 0xFFU);
    out[61U] = static_cast<uint8_t>((shnum >> 8U) & 0xFFU);
    const uint16_t shstrndx = static_cast<uint16_t>(shstrtabIdx);
    out[62U] = static_cast<uint8_t>(shstrndx & 0xFFU);
    out[63U] = static_cast<uint8_t>((shstrndx >> 8U) & 0xFFU);

    return out;
}

std::expected<std::vector<uint8_t>, std::string> buildElf64FreeBsdExecutable(const MachineCodePayload& payload)
{
    return buildElf64Executable(payload, ElfOsAbi::FreeBsd);
}

std::expected<std::vector<uint8_t>, std::string> buildPe32PlusExecutable(const MachineCodePayload& payload)
{
    using namespace ObjectFormatsDetail;

    if (payload.arch != ObjArch::X86_64) {
        return std::unexpected("PE32+ executable output requires x86-64 machine code");
    }
    if (auto ok = validateArchFixups(payload); !ok) {
        return std::unexpected(ok.error());
    }
    if (!payload.data.empty() || payload.bssSize > 0U) {
        return std::unexpected("PE32+ executable output does not support mutable .data or .bss sections");
    }
    if (payload.text.empty() || payload.entryOffset >= payload.text.size()) {
        return std::unexpected("cannot build PE32+ executable with empty text or invalid entry offset");
    }

    constexpr uint64_t kImageBase = 0x140000000ULL;
    constexpr uint64_t kSectionAlign = 0x1000ULL;
    constexpr uint64_t kFileAlign = 0x0200ULL;
    constexpr uint32_t kPeOffset = 0x80U;
    constexpr uint16_t kMachineAmd64 = 0x8664U;
    constexpr uint16_t kOptHeaderSize = 240U;
    constexpr uint16_t kPe32PlusMagic = 0x020BU;
    constexpr uint16_t kSubsystemConsole = 3U;

    const bool hasRdata = !payload.rodata.empty();
    const uint16_t numSections = hasRdata ? 2U : 1U;
    const uint64_t headersEnd =
        kPeOffset + 4ULL + 20ULL + kOptHeaderSize + (static_cast<uint64_t>(numSections) * 40ULL);
    const auto sizeOfHeadersExp = checkedAlignUpU64(headersEnd, kFileAlign);
    if (!sizeOfHeadersExp) {
        return std::unexpected(sizeOfHeadersExp.error());
    }
    const auto sizeOfHeadersU32 = checkedU32(*sizeOfHeadersExp, "PE SizeOfHeaders");
    if (!sizeOfHeadersU32) {
        return std::unexpected(sizeOfHeadersU32.error());
    }
    const uint32_t sizeOfHeaders = *sizeOfHeadersU32;

    const uint64_t textRva64 = kSectionAlign;
    const auto textVSizeExp = checkedU32(payload.text.size(), "PE .text VirtualSize");
    if (!textVSizeExp) {
        return std::unexpected(textVSizeExp.error());
    }
    const uint32_t textVirtualSize = *textVSizeExp;
    const auto textRawSize64 = checkedAlignUpU64(textVirtualSize, kFileAlign);
    if (!textRawSize64) {
        return std::unexpected(textRawSize64.error());
    }
    const auto textRawSizeExp = checkedU32(*textRawSize64, "PE .text SizeOfRawData");
    if (!textRawSizeExp) {
        return std::unexpected(textRawSizeExp.error());
    }
    const uint32_t textRawSize = *textRawSizeExp;
    const uint32_t textRawOff = sizeOfHeaders;

    uint32_t rdataRva = 0U;
    uint32_t rdataVirtualSize = 0U;
    uint32_t rdataRawSize = 0U;
    uint32_t rdataRawOff = 0U;
    uint64_t lastEndRva = textRva64 + textVirtualSize;
    uint64_t lastRawEnd = static_cast<uint64_t>(textRawOff) + textRawSize;

    if (hasRdata) {
        const auto rdataRva64 = checkedAlignUpU64(lastEndRva, kSectionAlign);
        if (!rdataRva64) {
            return std::unexpected(rdataRva64.error());
        }
        const auto rdataRvaExp = checkedU32(*rdataRva64, "PE .rdata RVA");
        const auto rdataVSizeExp = checkedU32(payload.rodata.size(), "PE .rdata VirtualSize");
        const auto rdataRawSize64 = checkedAlignUpU64(payload.rodata.size(), kFileAlign);
        if (!rdataRvaExp || !rdataVSizeExp || !rdataRawSize64) {
            return std::unexpected("PE .rdata size overflow");
        }
        const auto rdataRawSizeExp = checkedU32(*rdataRawSize64, "PE .rdata SizeOfRawData");
        const auto rdataRawOffExp = checkedU32(lastRawEnd, "PE .rdata PointerToRawData");
        if (!rdataRawSizeExp || !rdataRawOffExp) {
            return std::unexpected("PE .rdata offset overflow");
        }
        rdataRva = *rdataRvaExp;
        rdataVirtualSize = *rdataVSizeExp;
        rdataRawSize = *rdataRawSizeExp;
        rdataRawOff = *rdataRawOffExp;
        lastEndRva = static_cast<uint64_t>(rdataRva) + rdataVirtualSize;
        lastRawEnd = static_cast<uint64_t>(rdataRawOff) + rdataRawSize;
    }

    const auto sizeOfImage64 = checkedAlignUpU64(lastEndRva, kSectionAlign);
    if (!sizeOfImage64 || *sizeOfImage64 >= 0x80000000ULL) {
        return std::unexpected("PE SizeOfImage exceeds 2 GiB PE32+ limit");
    }
    const uint32_t sizeOfImage = static_cast<uint32_t>(*sizeOfImage64);
    if (lastRawEnd > std::numeric_limits<uint32_t>::max()) {
        return std::unexpected("PE file size exceeds 32-bit range");
    }

    const uint32_t textRva = static_cast<uint32_t>(textRva64);
    std::vector<uint8_t> text = payload.text;
    if (auto ok = patchX86RodataFixups(text, payload.x86RodataFixups, kImageBase + textRva, kImageBase + rdataRva,
                                       payload.rodata.size());
        !ok) {
        return std::unexpected(ok.error());
    }

    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(lastRawEnd));

    // DOS header + minimal stub up to e_lfanew = 0x80.
    pushU16Le(out, 0x5A4DU); // "MZ"
    padTo(out, 0x3CU);
    pushU32Le(out, kPeOffset);
    padTo(out, kPeOffset);

    // PE signature ("PE\0\0").
    out.push_back(static_cast<uint8_t>('P'));
    out.push_back(static_cast<uint8_t>('E'));
    out.push_back(0U);
    out.push_back(0U);

    // COFF File Header (20 bytes).
    pushU16Le(out, kMachineAmd64);
    pushU16Le(out, numSections);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);
    pushU16Le(out, kOptHeaderSize);
    pushU16Le(out, 0x0022U); // IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE

    // Optional Header PE32+ (240 bytes).
    pushU16Le(out, kPe32PlusMagic);
    out.push_back(14U);
    out.push_back(0U);
    pushU32Le(out, textRawSize);
    pushU32Le(out, rdataRawSize);
    pushU32Le(out, 0U);
    pushU32Le(out, textRva + payload.entryOffset);
    pushU32Le(out, textRva);
    pushU64Le(out, kImageBase);
    pushU32Le(out, static_cast<uint32_t>(kSectionAlign));
    pushU32Le(out, static_cast<uint32_t>(kFileAlign));
    pushU16Le(out, 6U);
    pushU16Le(out, 0U);
    pushU16Le(out, 0U);
    pushU16Le(out, 0U);
    pushU16Le(out, 6U);
    pushU16Le(out, 0U);
    pushU32Le(out, 0U);
    pushU32Le(out, sizeOfImage);
    pushU32Le(out, sizeOfHeaders);
    pushU32Le(out, 0U);
    pushU16Le(out, kSubsystemConsole);
    pushU16Le(out, 0x8160U); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
    pushU64Le(out, 0x100000ULL);
    pushU64Le(out, 0x1000ULL);
    pushU64Le(out, 0x100000ULL);
    pushU64Le(out, 0x1000ULL);
    pushU32Le(out, 0U);
    pushU32Le(out, 16U);
    for (int i = 0; i < 16; ++i) {
        pushU64Le(out, 0ULL);
    }

    // Section header: .text (40 bytes).
    pushFixedName(out, ".text", 8U);
    pushU32Le(out, textVirtualSize);
    pushU32Le(out, textRva);
    pushU32Le(out, textRawSize);
    pushU32Le(out, textRawOff);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);
    pushU16Le(out, 0U);
    pushU16Le(out, 0U);
    pushU32Le(out, 0x60000020U);

    if (hasRdata) {
        pushFixedName(out, ".rdata", 8U);
        pushU32Le(out, rdataVirtualSize);
        pushU32Le(out, rdataRva);
        pushU32Le(out, rdataRawSize);
        pushU32Le(out, rdataRawOff);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU16Le(out, 0U);
        pushU16Le(out, 0U);
        pushU32Le(out, 0x40000040U);
    }

    padTo(out, textRawOff);
    out.insert(out.end(), text.begin(), text.end());
    padTo(out, static_cast<size_t>(textRawOff) + textRawSize);

    if (hasRdata) {
        padTo(out, rdataRawOff);
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
        padTo(out, static_cast<size_t>(rdataRawOff) + rdataRawSize);
    }

    return out;
}

std::expected<std::vector<uint8_t>, std::string> buildCoffObject(const MachineCodePayload& payload)
{
    using namespace ObjectFormatsDetail;

    if (payload.arch != ObjArch::X86_64) {
        return std::unexpected("COFF object output requires x86-64 machine code");
    }
    if (auto ok = validateArchFixups(payload); !ok) {
        return std::unexpected(ok.error());
    }
    if (!payload.data.empty() || payload.bssSize > 0U) {
        return std::unexpected("COFF object output does not support mutable .data or .bss sections");
    }
    if (payload.text.empty()) {
        return std::unexpected("cannot build COFF object with empty text");
    }
    if (payload.x86RodataFixups.size() > 0xFFFFU) {
        return std::unexpected("COFF .text relocation count exceeds 16-bit limit");
    }

    constexpr uint16_t kMachineAmd64 = 0x8664U;
    constexpr uint16_t kRelAmd64Rel32 = 0x0004U;

    const bool hasRdata = !payload.rodata.empty();
    if (!payload.x86RodataFixups.empty() && !hasRdata) {
        return std::unexpected("COFF .rodata fixup references empty .rdata section");
    }

    const uint16_t numSections = hasRdata ? 2U : 1U;
    const uint64_t textRawOff64 = 20ULL + (static_cast<uint64_t>(numSections) * 40ULL);
    const auto textRawSizeExp = checkedU32(payload.text.size(), "COFF .text SizeOfRawData");
    if (!textRawSizeExp) {
        return std::unexpected(textRawSizeExp.error());
    }
    const uint32_t textRawOff = static_cast<uint32_t>(textRawOff64);
    const uint32_t textRawSize = *textRawSizeExp;

    // Validate fixups and patch in-section rodata offset addend for COFF REL32 relocations.
    std::vector<uint8_t> text = payload.text;
    std::vector<uint16_t> relocTypes;
    relocTypes.reserve(payload.x86RodataFixups.size());
    for (const auto& fx : payload.x86RodataFixups) {
        if (fx.rodataOffset > payload.rodata.size() || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()
            || static_cast<uint64_t>(fx.nextIpOffset) > text.size()
            || static_cast<uint64_t>(fx.nextIpOffset) < static_cast<uint64_t>(fx.patchOffset) + 4ULL) {
            return std::unexpected("COFF .rodata relocation is out of bounds");
        }
        const uint64_t delta = static_cast<uint64_t>(fx.nextIpOffset) - (static_cast<uint64_t>(fx.patchOffset) + 4ULL);
        if (delta > 5ULL) {
            return std::unexpected("COFF REL32 relocation trailing immediate exceeds 5 bytes");
        }
        relocTypes.push_back(static_cast<uint16_t>(kRelAmd64Rel32 + delta));
        patchU32Le(text, fx.patchOffset, fx.rodataOffset);
    }

    const uint64_t relocBytes = static_cast<uint64_t>(payload.x86RodataFixups.size()) * 10ULL;
    const uint64_t textRelocOff64 = payload.x86RodataFixups.empty() ? 0ULL : (textRawOff64 + textRawSize);
    const uint64_t afterText = textRawOff64 + textRawSize + relocBytes;
    const auto rdataRawOff64 =
        hasRdata ? checkedAlignUpU64(afterText, 16ULL) : std::expected<uint64_t, std::string>(0ULL);
    if (!rdataRawOff64) {
        return std::unexpected(rdataRawOff64.error());
    }
    const auto rdataRawSizeExp = checkedU32(payload.rodata.size(), "COFF .rdata SizeOfRawData");
    const auto rdataRawOffExp = checkedU32(*rdataRawOff64, "COFF .rdata PointerToRawData");
    const auto textRelocOffExp = checkedU32(textRelocOff64, "COFF .text PointerToRelocations");
    if (!rdataRawSizeExp || !rdataRawOffExp || !textRelocOffExp) {
        return std::unexpected("COFF section offset overflow");
    }
    const uint32_t rdataRawOff = *rdataRawOffExp;
    const uint32_t rdataRawSize = *rdataRawSizeExp;
    const uint32_t textRelocOff = *textRelocOffExp;

    const uint64_t beforeSymtab = hasRdata ? (*rdataRawOff64 + rdataRawSize) : afterText;
    const auto symtabOff64 = checkedAlignUpU64(beforeSymtab, 4ULL);
    if (!symtabOff64) {
        return std::unexpected(symtabOff64.error());
    }
    const auto symtabOffExp = checkedU32(*symtabOff64, "COFF PointerToSymbolTable");
    if (!symtabOffExp) {
        return std::unexpected(symtabOffExp.error());
    }
    const uint32_t symtabOff = *symtabOffExp;

    // Build symbol table entries: section symbols (.text, optional .rdata) + defined symbols.
    const uint64_t sectionSymCount = hasRdata ? 2ULL : 1ULL;
    const auto totalSymCountExp = checkedU32(sectionSymCount + payload.symbols.size(), "COFF NumberOfSymbols");
    if (!totalSymCountExp) {
        return std::unexpected(totalSymCountExp.error());
    }
    const uint32_t totalSymCount = *totalSymCountExp;

    std::vector<uint8_t> strtab;
    pushU32Le(strtab, 4U); // String table byte size placeholder.

    std::vector<uint8_t> symtab;
    symtab.reserve(static_cast<size_t>(totalSymCount) * 18U);

    auto pushCoffSym = [&](const std::string& name, uint32_t value, int16_t sectionNumber, uint16_t type,
                           uint8_t storageClass) -> std::expected<void, std::string> {
        if (name.size() <= 8U) {
            pushFixedName(symtab, name, 8U);
        } else {
            const auto strOffExp = checkedU32(strtab.size(), "COFF string table offset");
            if (!strOffExp) {
                return std::unexpected(strOffExp.error());
            }
            strtab.insert(strtab.end(), name.begin(), name.end());
            strtab.push_back(0U);
            pushU32Le(symtab, 0U);
            pushU32Le(symtab, *strOffExp);
        }
        pushU32Le(symtab, value);
        pushU16Le(symtab, static_cast<uint16_t>(sectionNumber));
        pushU16Le(symtab, type);
        symtab.push_back(storageClass);
        symtab.push_back(0U);
        return {};
    };

    if (auto ok = pushCoffSym(".text", 0U, 1, 0U, 3U); !ok) {
        return std::unexpected(ok.error());
    }
    if (hasRdata) {
        if (auto ok = pushCoffSym(".rdata", 0U, 2, 0U, 3U); !ok) {
            return std::unexpected(ok.error());
        }
    }
    for (const auto& sym : payload.symbols) {
        if (sym.offset > payload.text.size()) {
            return std::unexpected("COFF symbol offset exceeds .text size");
        }
        if (auto ok = pushCoffSym(sym.name, sym.offset, 1, 0x0020U, sym.isGlobal ? 2U : 3U); !ok) {
            return std::unexpected(ok.error());
        }
    }
    const auto strtabSizeExp = checkedU32(strtab.size(), "COFF string table size");
    if (!strtabSizeExp) {
        return std::unexpected(strtabSizeExp.error());
    }
    patchU32Le(strtab, 0U, *strtabSizeExp);

    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(symtabOff) + symtab.size() + strtab.size());

    // COFF File Header (20 bytes).
    pushU16Le(out, kMachineAmd64);
    pushU16Le(out, numSections);
    pushU32Le(out, 0U);
    pushU32Le(out, symtabOff);
    pushU32Le(out, totalSymCount);
    pushU16Le(out, 0U);
    pushU16Le(out, 0U);

    // Section header: .text.
    pushFixedName(out, ".text", 8U);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);
    pushU32Le(out, textRawSize);
    pushU32Le(out, textRawOff);
    pushU32Le(out, textRelocOff);
    pushU32Le(out, 0U);
    pushU16Le(out, static_cast<uint16_t>(payload.x86RodataFixups.size()));
    pushU16Le(out, 0U);
    pushU32Le(out, 0x60500020U); // CNT_CODE | ALIGN_16BYTES | MEM_EXECUTE | MEM_READ

    if (hasRdata) {
        pushFixedName(out, ".rdata", 8U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, rdataRawSize);
        pushU32Le(out, rdataRawOff);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU16Le(out, 0U);
        pushU16Le(out, 0U);
        pushU32Le(out, 0x40500040U); // CNT_INITIALIZED_DATA | ALIGN_16BYTES | MEM_READ
    }

    padTo(out, textRawOff);
    out.insert(out.end(), text.begin(), text.end());

    // IMAGE_RELOCATION entries (10 bytes each), targeting symbol index 1 (.rdata).
    for (size_t i = 0; i < payload.x86RodataFixups.size(); ++i) {
        pushU32Le(out, payload.x86RodataFixups[i].patchOffset);
        pushU32Le(out, 1U); // Symbol index of .rdata section symbol
        pushU16Le(out, relocTypes[i]);
    }

    if (hasRdata) {
        padTo(out, rdataRawOff);
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
    }

    padTo(out, symtabOff);
    out.insert(out.end(), symtab.begin(), symtab.end());
    out.insert(out.end(), strtab.begin(), strtab.end());

    return out;
}

std::expected<std::vector<uint8_t>, std::string> buildMachO64Executable(const MachineCodePayload& payload)
{
    using namespace ObjectFormatsDetail;

    if (auto ok = validateArchFixups(payload); !ok) {
        return std::unexpected(ok.error());
    }
    if (!payload.data.empty() || payload.bssSize > 0U) {
        return std::unexpected("Mach-O 64 executable output does not support mutable .data or .bss sections");
    }
    if (payload.text.empty() || payload.entryOffset >= payload.text.size()) {
        return std::unexpected("cannot build Mach-O 64 executable with empty text or invalid entry offset");
    }

    constexpr uint32_t kMhMagic64 = 0xFEEDFACFU;
    constexpr uint32_t kCpuTypeX86_64 = 0x01000007U;
    constexpr uint32_t kCpuTypeArm64 = 0x0100000CU;
    constexpr uint32_t kCpuSubtypeX86_64All = 3U;
    constexpr uint32_t kCpuSubtypeArm64All = 0U;
    constexpr uint32_t kMhExecute = 2U;
    constexpr uint32_t kMhFlags = 0x00200085U; // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE
    constexpr uint32_t kLcSegment64 = 0x19U;
    constexpr uint32_t kLcLoadDylib = 0x0CU;
    constexpr uint32_t kLcLoadDylinker = 0x0EU;
    constexpr uint32_t kLcMain = 0x80000028U;
    constexpr uint32_t kVmProtR = 1U;
    constexpr uint32_t kVmProtX = 4U;
    constexpr uint32_t kSecAttrPureInstr = 0x80000400U;
    constexpr uint64_t kTextBaseVmaddr = 0x100000000ULL;

    const std::string dyldPath = "/usr/lib/dyld";
    const std::string libSystemPath = "/usr/lib/libSystem.B.dylib";

    const bool isArm64 = (payload.arch == ObjArch::AArch64);
    const uint64_t pageSize = isArm64 ? 0x4000ULL : 0x1000ULL;
    const bool hasRodata = !payload.rodata.empty();
    const uint32_t textNSects = hasRodata ? 2U : 1U;

    const uint32_t pagezeroCmdSize = 72U;
    const uint32_t textCmdSize = 72U + (textNSects * 80U);
    const uint32_t dylinkerCmdSize = NativeUtil::alignUpU32(12U + static_cast<uint32_t>(dyldPath.size()) + 1U, 8U);
    const uint32_t dylibCmdSize = NativeUtil::alignUpU32(24U + static_cast<uint32_t>(libSystemPath.size()) + 1U, 8U);
    const uint32_t mainCmdSize = 24U;
    const uint32_t sizeofcmds = pagezeroCmdSize + textCmdSize + dylinkerCmdSize + dylibCmdSize + mainCmdSize;
    const uint64_t headerAndCmdsEnd = 32ULL + sizeofcmds;

    const auto textFileOffExp = checkedAlignUpU64(headerAndCmdsEnd, 16ULL);
    if (!textFileOffExp) {
        return std::unexpected(textFileOffExp.error());
    }
    const auto textFileOffU32 = checkedU32(*textFileOffExp, "Mach-O __text file offset");
    if (!textFileOffU32) {
        return std::unexpected(textFileOffU32.error());
    }
    const uint32_t textFileOff = *textFileOffU32;
    const uint64_t textVmaddr = kTextBaseVmaddr + textFileOff;
    const uint64_t textEnd = static_cast<uint64_t>(textFileOff) + payload.text.size();

    uint32_t rodataFileOff = 0U;
    uint64_t rodataVmaddr = 0U;
    uint64_t contentEnd = textEnd;
    if (hasRodata) {
        const auto roOff64 = checkedAlignUpU64(textEnd, 16ULL);
        if (!roOff64) {
            return std::unexpected(roOff64.error());
        }
        const auto roOffU32 = checkedU32(*roOff64, "Mach-O __const file offset");
        if (!roOffU32) {
            return std::unexpected(roOffU32.error());
        }
        rodataFileOff = *roOffU32;
        rodataVmaddr = kTextBaseVmaddr + rodataFileOff;
        contentEnd = static_cast<uint64_t>(rodataFileOff) + payload.rodata.size();
    }

    const auto textSegSizeExp = checkedAlignUpU64(contentEnd, pageSize);
    if (!textSegSizeExp) {
        return std::unexpected(textSegSizeExp.error());
    }
    const uint64_t textSegSize = *textSegSizeExp;

    std::vector<uint8_t> text = payload.text;
    if (isArm64) {
        if (auto ok = patchArm64RodataFixups(text, payload.arm64RodataFixups, textVmaddr, rodataVmaddr,
                                             payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
    } else {
        if (auto ok =
                patchX86RodataFixups(text, payload.x86RodataFixups, textVmaddr, rodataVmaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
    }

    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(textSegSize));

    // mach_header_64 (32 bytes).
    pushU32Le(out, kMhMagic64);
    pushU32Le(out, isArm64 ? kCpuTypeArm64 : kCpuTypeX86_64);
    pushU32Le(out, isArm64 ? kCpuSubtypeArm64All : kCpuSubtypeX86_64All);
    pushU32Le(out, kMhExecute);
    pushU32Le(out, 5U); // __PAGEZERO, __TEXT, LC_LOAD_DYLINKER, LC_LOAD_DYLIB, LC_MAIN
    pushU32Le(out, sizeofcmds);
    pushU32Le(out, kMhFlags);
    pushU32Le(out, 0U);

    // Load command 1: __PAGEZERO (72 bytes).
    pushU32Le(out, kLcSegment64);
    pushU32Le(out, pagezeroCmdSize);
    pushFixedName(out, "__PAGEZERO", 16U);
    pushU64Le(out, 0ULL);
    pushU64Le(out, kTextBaseVmaddr);
    pushU64Le(out, 0ULL);
    pushU64Le(out, 0ULL);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);

    // Load command 2: __TEXT (72 + 80*nsects bytes).
    pushU32Le(out, kLcSegment64);
    pushU32Le(out, textCmdSize);
    pushFixedName(out, "__TEXT", 16U);
    pushU64Le(out, kTextBaseVmaddr);
    pushU64Le(out, textSegSize);
    pushU64Le(out, 0ULL);
    pushU64Le(out, textSegSize);
    pushU32Le(out, kVmProtR | kVmProtX);
    pushU32Le(out, kVmProtR | kVmProtX);
    pushU32Le(out, textNSects);
    pushU32Le(out, 0U);

    // Section 1: __TEXT,__text (80 bytes).
    pushFixedName(out, "__text", 16U);
    pushFixedName(out, "__TEXT", 16U);
    pushU64Le(out, textVmaddr);
    pushU64Le(out, payload.text.size());
    pushU32Le(out, textFileOff);
    pushU32Le(out, isArm64 ? 2U : 4U);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);
    pushU32Le(out, kSecAttrPureInstr);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);

    if (hasRodata) {
        // Section 2: __TEXT,__const (80 bytes).
        pushFixedName(out, "__const", 16U);
        pushFixedName(out, "__TEXT", 16U);
        pushU64Le(out, rodataVmaddr);
        pushU64Le(out, payload.rodata.size());
        pushU32Le(out, rodataFileOff);
        pushU32Le(out, 4U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
    }

    // Load command 3: LC_LOAD_DYLINKER.
    const size_t dylinkerStart = out.size();
    pushU32Le(out, kLcLoadDylinker);
    pushU32Le(out, dylinkerCmdSize);
    pushU32Le(out, 12U);
    out.insert(out.end(), dyldPath.begin(), dyldPath.end());
    out.push_back(0U);
    padTo(out, dylinkerStart + dylinkerCmdSize);

    // Load command 4: LC_LOAD_DYLIB (/usr/lib/libSystem.B.dylib).
    const size_t dylibStart = out.size();
    pushU32Le(out, kLcLoadDylib);
    pushU32Le(out, dylibCmdSize);
    pushU32Le(out, 24U);
    pushU32Le(out, 2U); // timestamp
    pushU32Le(out, 0x00010000U); // current_version 1.0.0
    pushU32Le(out, 0x00010000U); // compatibility_version 1.0.0
    out.insert(out.end(), libSystemPath.begin(), libSystemPath.end());
    out.push_back(0U);
    padTo(out, dylibStart + dylibCmdSize);

    // Load command 5: LC_MAIN (24 bytes).
    pushU32Le(out, kLcMain);
    pushU32Le(out, mainCmdSize);
    pushU64Le(out, static_cast<uint64_t>(textFileOff) + payload.entryOffset);
    pushU64Le(out, 0ULL);

    padTo(out, textFileOff);
    out.insert(out.end(), text.begin(), text.end());
    if (hasRodata) {
        padTo(out, rodataFileOff);
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
    }
    padTo(out, static_cast<size_t>(textSegSize));

    return out;
}

std::expected<std::vector<uint8_t>, std::string> buildMachO64Object(const MachineCodePayload& payload)
{
    using namespace ObjectFormatsDetail;

    if (auto ok = validateArchFixups(payload); !ok) {
        return std::unexpected(ok.error());
    }
    if (!payload.data.empty() || payload.bssSize > 0U) {
        return std::unexpected("Mach-O 64 object output does not support mutable .data or .bss sections");
    }
    if (payload.text.empty()) {
        return std::unexpected("cannot build Mach-O 64 object with empty text");
    }

    constexpr uint32_t kMhMagic64 = 0xFEEDFACFU;
    constexpr uint32_t kCpuTypeX86_64 = 0x01000007U;
    constexpr uint32_t kCpuTypeArm64 = 0x0100000CU;
    constexpr uint32_t kCpuSubtypeX86_64All = 3U;
    constexpr uint32_t kCpuSubtypeArm64All = 0U;
    constexpr uint32_t kMhObject = 1U;
    constexpr uint32_t kLcSegment64 = 0x19U;
    constexpr uint32_t kLcSymtab = 0x02U;
    constexpr uint32_t kSecAttrPureInstr = 0x80000400U;

    const bool isArm64 = (payload.arch == ObjArch::AArch64);
    const bool hasRodata = !payload.rodata.empty();
    const uint32_t nsects = hasRodata ? 2U : 1U;

    const uint32_t segCmdSize = 72U + (nsects * 80U);
    const uint32_t symCmdSize = 24U;
    const uint32_t sizeofcmds = segCmdSize + symCmdSize;
    const uint32_t textFileOff = NativeUtil::alignUpU32(32U + sizeofcmds, 16U);
    const auto textSizeExp = checkedU32(payload.text.size(), "Mach-O __text size");
    if (!textSizeExp) {
        return std::unexpected(textSizeExp.error());
    }
    const uint32_t textSize = *textSizeExp;

    uint32_t rodataFileOff = 0U;
    uint64_t rodataVmaddr = 0U;
    uint64_t segDataEnd = static_cast<uint64_t>(textFileOff) + textSize;
    if (hasRodata) {
        const auto roOff64 = checkedAlignUpU64(segDataEnd, 16ULL);
        if (!roOff64) {
            return std::unexpected(roOff64.error());
        }
        const auto roOffU32 = checkedU32(*roOff64, "Mach-O __const file offset");
        if (!roOffU32) {
            return std::unexpected(roOffU32.error());
        }
        rodataFileOff = *roOffU32;
        rodataVmaddr = static_cast<uint64_t>(rodataFileOff - textFileOff);
        segDataEnd = static_cast<uint64_t>(rodataFileOff) + payload.rodata.size();
    }
    const uint64_t segFileSize = segDataEnd - textFileOff;

    // Build Mach-O symbol table (nlist_64, 16 bytes each) and string table.
    std::vector<uint8_t> strtab;
    strtab.push_back(0U);

    const bool needArm64RodataSym = isArm64 && !payload.arm64RodataFixups.empty();
    std::vector<uint8_t> symtab;
    symtab.reserve((payload.symbols.size() + (needArm64RodataSym ? 1U : 0U)) * 16U);
    uint32_t nsyms = 0U;

    for (const auto& sym : payload.symbols) {
        if (sym.offset > payload.text.size()) {
            return std::unexpected("Mach-O symbol offset exceeds __text size");
        }
        const auto strxExp = checkedU32(strtab.size(), "Mach-O string table offset");
        if (!strxExp) {
            return std::unexpected(strxExp.error());
        }
        const std::string mangled = "_" + sym.name;
        strtab.insert(strtab.end(), mangled.begin(), mangled.end());
        strtab.push_back(0U);

        pushU32Le(symtab, *strxExp);
        symtab.push_back(sym.isGlobal ? 0x0FU : 0x0EU); // N_SECT | (N_EXT if global)
        symtab.push_back(1U); // Section 1 (__text)
        pushU16Le(symtab, 0U);
        pushU64Le(symtab, sym.offset);
        ++nsyms;
    }

    uint32_t rodataSymIdx = 0U;
    if (needArm64RodataSym) {
        if (!hasRodata) {
            return std::unexpected("Mach-O AArch64 .rodata fixup references empty __const section");
        }
        rodataSymIdx = nsyms;
        const auto strxExp = checkedU32(strtab.size(), "Mach-O string table offset");
        if (!strxExp) {
            return std::unexpected(strxExp.error());
        }
        const std::string localName = "L_stria_rodata";
        strtab.insert(strtab.end(), localName.begin(), localName.end());
        strtab.push_back(0U);

        pushU32Le(symtab, *strxExp);
        symtab.push_back(0x0EU); // N_SECT (local)
        symtab.push_back(2U); // Section 2 (__const)
        pushU16Le(symtab, 0U);
        pushU64Le(symtab, rodataVmaddr);
        ++nsyms;
    }

    // Build __TEXT,__text Mach-O relocations and patch text placeholders.
    std::vector<uint8_t> text = payload.text;
    std::vector<uint8_t> textRelocs;
    uint32_t nreloc = 0U;
    if (isArm64) {
        for (const auto& fx : payload.arm64RodataFixups) {
            if (!hasRodata || fx.rodataOffset > payload.rodata.size() || (fx.adrpOffset & 3U) != 0U
                || (fx.addOffset & 3U) != 0U || static_cast<uint64_t>(fx.adrpOffset) + 4ULL > text.size()
                || static_cast<uint64_t>(fx.addOffset) + 4ULL > text.size()) {
                return std::unexpected("Mach-O AArch64 .rodata relocation is out of bounds or misaligned");
            }
            if (fx.rodataOffset >= (1U << 23U)) {
                return std::unexpected("Mach-O ARM64_RELOC_ADDEND offset exceeds signed 24-bit limit");
            }
            // Zero immediate fields. The linker applies PAGE21 + PAGEOFF12 (+ ADDEND).
            const uint32_t adrpWord = readU32Le(text, fx.adrpOffset);
            patchU32Le(text, fx.adrpOffset, adrpWord & 0x9F00001FU);
            const uint32_t addWord = readU32Le(text, fx.addOffset);
            patchU32Le(text, fx.addOffset, addWord & 0xFFC003FFU);

            if (fx.rodataOffset != 0U) {
                pushMachOReloc(textRelocs, fx.adrpOffset, fx.rodataOffset, false, 2U, false, 10U); // ARM64_RELOC_ADDEND
                ++nreloc;
            }
            pushMachOReloc(textRelocs, fx.adrpOffset, rodataSymIdx, true, 2U, true, 3U); // ARM64_RELOC_PAGE21
            ++nreloc;
            if (fx.rodataOffset != 0U) {
                pushMachOReloc(textRelocs, fx.addOffset, fx.rodataOffset, false, 2U, false, 10U); // ARM64_RELOC_ADDEND
                ++nreloc;
            }
            pushMachOReloc(textRelocs, fx.addOffset, rodataSymIdx, false, 2U, true, 4U); // ARM64_RELOC_PAGEOFF12
            ++nreloc;
        }
    } else {
        if (auto ok = patchX86RodataFixups(text, payload.x86RodataFixups, 0ULL, rodataVmaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
        for (const auto& fx : payload.x86RodataFixups) {
            if (static_cast<uint64_t>(fx.nextIpOffset) < static_cast<uint64_t>(fx.patchOffset) + 4ULL) {
                return std::unexpected("Mach-O x86-64 .rodata relocation has invalid next-IP offset");
            }
            const uint64_t delta =
                static_cast<uint64_t>(fx.nextIpOffset) - (static_cast<uint64_t>(fx.patchOffset) + 4ULL);
            uint8_t relType = 1U; // X86_64_RELOC_SIGNED
            if (delta == 0ULL) {
                relType = 1U;
            } else if (delta == 1ULL) {
                relType = 6U; // X86_64_RELOC_SIGNED_1
            } else if (delta == 2ULL) {
                relType = 7U; // X86_64_RELOC_SIGNED_2
            } else if (delta == 4ULL) {
                relType = 8U; // X86_64_RELOC_SIGNED_4
            } else {
                return std::unexpected("Mach-O x86-64 RIP-relative relocation has unsupported trailing size");
            }
            pushMachOReloc(textRelocs, fx.patchOffset, 2U, true, 2U, false, relType);
            ++nreloc;
        }
    }

    uint32_t reloff = 0U;
    uint64_t afterRelocs = segDataEnd;
    if (nreloc > 0U) {
        const auto reloff64 = checkedAlignUpU64(segDataEnd, 4ULL);
        if (!reloff64) {
            return std::unexpected(reloff64.error());
        }
        const auto reloffExp = checkedU32(*reloff64, "Mach-O reloff");
        if (!reloffExp) {
            return std::unexpected(reloffExp.error());
        }
        reloff = *reloffExp;
        afterRelocs = static_cast<uint64_t>(reloff) + textRelocs.size();
    }

    const auto symoff64 = checkedAlignUpU64(afterRelocs, 8ULL);
    if (!symoff64) {
        return std::unexpected(symoff64.error());
    }
    const auto symoffExp = checkedU32(*symoff64, "Mach-O symoff");
    const auto stroffExp = checkedU32(*symoff64 + symtab.size(), "Mach-O stroff");
    const auto strsize64 = checkedAlignUpU64(strtab.size(), 4ULL);
    if (!symoffExp || !stroffExp || !strsize64) {
        return std::unexpected("Mach-O symbol table offset overflow");
    }
    const auto strsizeExp = checkedU32(*strsize64, "Mach-O strsize");
    if (!strsizeExp) {
        return std::unexpected(strsizeExp.error());
    }
    const uint32_t symoff = *symoffExp;
    const uint32_t stroff = *stroffExp;
    const uint32_t strsize = *strsizeExp;
    padTo(strtab, strsize);

    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(stroff) + strtab.size());

    // mach_header_64 (32 bytes): flags = 0 (no MH_SUBSECTIONS_VIA_SYMBOLS for intra-text calls).
    pushU32Le(out, kMhMagic64);
    pushU32Le(out, isArm64 ? kCpuTypeArm64 : kCpuTypeX86_64);
    pushU32Le(out, isArm64 ? kCpuSubtypeArm64All : kCpuSubtypeX86_64All);
    pushU32Le(out, kMhObject);
    pushU32Le(out, 2U); // LC_SEGMENT_64, LC_SYMTAB
    pushU32Le(out, sizeofcmds);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);

    // Load command 1: unnamed LC_SEGMENT_64 covering all sections.
    pushU32Le(out, kLcSegment64);
    pushU32Le(out, segCmdSize);
    pushFixedName(out, "", 16U);
    pushU64Le(out, 0ULL);
    pushU64Le(out, segFileSize);
    pushU64Le(out, textFileOff);
    pushU64Le(out, segFileSize);
    pushU32Le(out, 7U); // VM_PROT_READ | WRITE | EXECUTE
    pushU32Le(out, 7U);
    pushU32Le(out, nsects);
    pushU32Le(out, 0U);

    // Section 1: __TEXT,__text.
    pushFixedName(out, "__text", 16U);
    pushFixedName(out, "__TEXT", 16U);
    pushU64Le(out, 0ULL);
    pushU64Le(out, textSize);
    pushU32Le(out, textFileOff);
    pushU32Le(out, isArm64 ? 2U : 4U);
    pushU32Le(out, reloff);
    pushU32Le(out, nreloc);
    pushU32Le(out, kSecAttrPureInstr);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);
    pushU32Le(out, 0U);

    if (hasRodata) {
        // Section 2: __TEXT,__const.
        pushFixedName(out, "__const", 16U);
        pushFixedName(out, "__TEXT", 16U);
        pushU64Le(out, rodataVmaddr);
        pushU64Le(out, payload.rodata.size());
        pushU32Le(out, rodataFileOff);
        pushU32Le(out, 4U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
    }

    // Load command 2: LC_SYMTAB (24 bytes).
    pushU32Le(out, kLcSymtab);
    pushU32Le(out, symCmdSize);
    pushU32Le(out, symoff);
    pushU32Le(out, nsyms);
    pushU32Le(out, stroff);
    pushU32Le(out, strsize);

    padTo(out, textFileOff);
    out.insert(out.end(), text.begin(), text.end());
    if (hasRodata) {
        padTo(out, rodataFileOff);
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
    }
    if (nreloc > 0U) {
        padTo(out, reloff);
        out.insert(out.end(), textRelocs.begin(), textRelocs.end());
    }
    padTo(out, symoff);
    out.insert(out.end(), symtab.begin(), symtab.end());
    out.insert(out.end(), strtab.begin(), strtab.end());

    return out;
}

} // namespace Stria
