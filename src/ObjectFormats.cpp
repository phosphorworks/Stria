// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "ObjectFormats.h"

#include "NativeUtil.h"

#include <algorithm>
#include <bit>
#include <cstring>
#include <limits>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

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

void pushU32Be(std::vector<uint8_t>& out, uint32_t v)
{
    out.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void pushU64Le(std::vector<uint8_t>& out, uint64_t v)
{
    pushU32Le(out, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    pushU32Le(out, static_cast<uint32_t>((v >> 32U) & 0xFFFFFFFFULL));
}

std::expected<uint64_t, std::string> checkedAddU64(uint64_t a, uint64_t b, std::string_view what)
{
    if (b > std::numeric_limits<uint64_t>::max() - a) {
        return std::unexpected(std::string(what) + " overflow");
    }
    return a + b;
}

std::expected<int64_t, std::string> checkedAddI64(int64_t a, int64_t b, std::string_view what)
{
    if ((b > 0LL && a > std::numeric_limits<int64_t>::max() - b)
        || (b < 0LL && a < std::numeric_limits<int64_t>::min() - b)) {
        return std::unexpected(std::string(what) + " overflow");
    }
    return a + b;
}

std::expected<int64_t, std::string> checkedSubI64(int64_t a, int64_t b, std::string_view what)
{
    if ((b < 0LL && a > std::numeric_limits<int64_t>::max() + b)
        || (b > 0LL && a < std::numeric_limits<int64_t>::min() + b)) {
        return std::unexpected(std::string(what) + " overflow");
    }
    return a - b;
}

bool strHasNul(std::string_view s)
{
    return s.find('\0') != std::string_view::npos;
}

uint32_t sysvElfHash(std::string_view name)
{
    uint32_t h = 0U;
    for (char ch : name) {
        h = (h << 4U) + static_cast<uint32_t>(static_cast<uint8_t>(ch));
        const uint32_t g = h & 0xF0000000U;
        if (g != 0U) {
            h ^= (g >> 24U);
        }
        h &= ~g;
    }
    return h;
}

uint32_t elf64RelocType(ObjArch arch, ObjRelocKind kind)
{
    if (arch == ObjArch::X86_64) {
        switch (kind) {
        case ObjRelocKind::X86_64_64:
            return 1U;
        case ObjRelocKind::X86_64_PC32:
            return 2U;
        case ObjRelocKind::X86_64_PLT32:
            return 4U;
        default:
            return 0U;
        }
    }
    if (arch == ObjArch::AArch64) {
        switch (kind) {
        case ObjRelocKind::AArch64_ABS64:
            return 257U;
        case ObjRelocKind::AArch64_ADR_PREL_PG_HI21:
            return 275U;
        case ObjRelocKind::AArch64_ADD_ABS_LO12_NC:
            return 277U;
        case ObjRelocKind::AArch64_CALL26:
            return 283U;
        default:
            return 0U;
        }
    }
    return 0U;
}

std::expected<uint32_t, std::string> pushElfStrtab(std::vector<uint8_t>& out, std::string_view s)
{
    const auto offExp = checkedU32(out.size(), "ELF string table offset");
    if (!offExp) {
        return std::unexpected(offExp.error());
    }
    for (char c : s) {
        out.push_back(static_cast<uint8_t>(c));
    }
    out.push_back(0U);
    return *offExp;
}

void pushElf64Sym(std::vector<uint8_t>& out, uint32_t stName, uint8_t bind, uint8_t type, uint16_t shndx,
                  uint64_t value, uint64_t size)
{
    pushU32Le(out, stName);
    out.push_back(static_cast<uint8_t>((bind << 4U) | (type & 0x0FU)));
    out.push_back(0U); // STV_DEFAULT
    pushU16Le(out, shndx);
    pushU64Le(out, value);
    pushU64Le(out, size);
}

void pushElf64Shdr(std::vector<uint8_t>& out, uint32_t name, uint32_t type, uint64_t flags, uint64_t addr,
                   uint64_t offset, uint64_t size, uint32_t link, uint32_t info, uint64_t align, uint64_t entsize)
{
    pushU32Le(out, name);
    pushU32Le(out, type);
    pushU64Le(out, flags);
    pushU64Le(out, addr);
    pushU64Le(out, offset);
    pushU64Le(out, size);
    pushU32Le(out, link);
    pushU32Le(out, info);
    pushU64Le(out, align);
    pushU64Le(out, entsize);
}

void pushElf64Phdr(std::vector<uint8_t>& out, uint32_t type, uint32_t flags, uint64_t offset, uint64_t vaddr,
                   uint64_t filesz, uint64_t memsz, uint64_t align)
{
    pushU32Le(out, type);
    pushU32Le(out, flags);
    pushU64Le(out, offset);
    pushU64Le(out, vaddr);
    pushU64Le(out, vaddr);
    pushU64Le(out, filesz);
    pushU64Le(out, memsz);
    pushU64Le(out, align);
}

void pushDynEntry(std::vector<uint8_t>& out, uint64_t tag, uint64_t val)
{
    pushU64Le(out, tag);
    pushU64Le(out, val);
}

void pushArField(std::vector<uint8_t>& out, std::string_view s, size_t width)
{
    for (size_t i = 0; i < width; ++i) {
        out.push_back(i < s.size() ? static_cast<uint8_t>(s[i]) : static_cast<uint8_t>(' '));
    }
}

bool pushArHeader(std::vector<uint8_t>& out, std::string_view name, std::string_view mode, uint64_t size)
{
    const std::string sizeStr = std::to_string(size);
    if (name.size() > 16U || sizeStr.size() > 10U) {
        return false;
    }
    pushArField(out, name, 16U);
    pushArField(out, "0", 12U); // mtime = 0 (deterministic)
    pushArField(out, "0", 6U); // uid = 0
    pushArField(out, "0", 6U); // gid = 0
    pushArField(out, mode, 8U);
    pushArField(out, sizeStr, 10U);
    out.push_back(0x60U); // '`'
    out.push_back(static_cast<uint8_t>('\n'));
    return true;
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

void patchU64Le(std::vector<uint8_t>& buf, size_t offset, uint64_t v)
{
    patchU32Le(buf, offset, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    patchU32Le(buf, offset + 4U, static_cast<uint32_t>((v >> 32U) & 0xFFFFFFFFULL));
}

std::expected<void, std::string> validateArchFixups(const MachineCodePayload& payload)
{
    if (payload.arch == ObjArch::X86_64 && (!payload.arm64RodataFixups.empty() || !payload.arm64RwFixups.empty())) {
        return std::unexpected("x86-64 payload contains AArch64 fixups");
    }
    if (payload.arch == ObjArch::AArch64 && (!payload.x86RodataFixups.empty() || !payload.x86RwFixups.empty())) {
        return std::unexpected("AArch64 payload contains x86-64 fixups");
    }
    return {};
}

void objFmtPushUleb128(std::vector<uint8_t>& out, uint64_t val)
{
    do {
        uint8_t byte = static_cast<uint8_t>(val & 0x7FU);
        val >>= 7U;
        if (val != 0ULL) {
            byte |= 0x80U;
        }
        out.push_back(byte);
    } while (val != 0ULL);
}

std::string normalizeElfSoname(std::string_view raw, bool isFreeBsd)
{
    if (raw.empty()) {
        return isFreeBsd ? "libc.so.7" : "libc.so.6";
    }
    if (raw.find('/') != std::string_view::npos || raw.find(".so") != std::string_view::npos) {
        return std::string(raw);
    }
    if (raw == "c") {
        return isFreeBsd ? "libc.so.7" : "libc.so.6";
    }
    if (raw == "m") {
        return isFreeBsd ? "libm.so.5" : "libm.so.6";
    }
    if (raw == "dl") {
        return isFreeBsd ? "libc.so.7" : "libdl.so.2";
    }
    if (raw == "pthread") {
        return isFreeBsd ? "libthr.so.3" : "libpthread.so.0";
    }
    if (raw.starts_with("lib")) {
        return std::string(raw) + ".so";
    }
    return "lib" + std::string(raw) + ".so";
}

std::string normalizePeDllName(std::string_view raw)
{
    if (raw.empty()) {
        return "kernel32.dll";
    }
    std::string out(raw);
    std::string lower = out;
    for (char& ch : lower) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    if (lower.ends_with(".dll")) {
        return out;
    }
    if (lower == "c" || lower == "m") {
        return "ucrtbase.dll";
    }
    if (lower == "kernel32") {
        return "kernel32.dll";
    }
    return out + ".dll";
}

std::string normalizeMachODylibPath(std::string_view raw)
{
    if (raw.empty() || raw == "c" || raw == "m" || raw == "pthread" || raw == "System" || raw == "System.B") {
        return "/usr/lib/libSystem.B.dylib";
    }
    if (raw.find('/') != std::string_view::npos || raw.starts_with("@") || raw.ends_with(".dylib")) {
        return std::string(raw);
    }
    if (raw.starts_with("lib")) {
        return "@rpath/" + std::string(raw) + ".dylib";
    }
    return "@rpath/lib" + std::string(raw) + ".dylib";
}

bool isKnownWindowsCrtSymbol(std::string_view sym)
{
    static constexpr std::string_view kCrtSyms[] = {
        "puts",  "printf", "fprintf", "sprintf", "snprintf", "malloc", "calloc", "realloc",
        "free",  "strlen", "memcpy",  "memmove", "memset",   "memcmp", "strcmp", "exit",
        "_exit", "abort",  "atoi",    "abs",     "sin",      "cos",    "tan",    "sqrt",
        "fabs",  "floor",  "ceil",    "fopen",   "fclose",   "fread",  "fwrite", "fflush",
    };
    for (std::string_view s : kCrtSyms) {
        if (s == sym) {
            return true;
        }
    }
    return false;
}

bool isKnownWindowsKernel32Symbol(std::string_view sym)
{
    static constexpr std::string_view kK32Syms[] = {
        "ExitProcess",
        "GetStdHandle",
        "WriteFile",
        "ReadFile",
        "CloseHandle",
        "VirtualAlloc",
        "VirtualFree",
        "GetProcessHeap",
        "HeapAlloc",
        "HeapFree",
        "HeapReAlloc",
        "LoadLibraryA",
        "GetProcAddress",
        "FreeLibrary",
        "GetLastError",
        "Sleep",
        "GetCommandLineA",
        "GetTickCount64",
        "QueryPerformanceCounter",
        "QueryPerformanceFrequency",
    };
    for (std::string_view s : kK32Syms) {
        if (s == sym) {
            return true;
        }
    }
    return false;
}

std::string objFmtToLowerAscii(std::string_view s)
{
    std::string out(s);
    for (char& ch : out) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    return out;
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

    const uint64_t rwMemSize = payload.data.size() + payload.bssSize;
    std::vector<uint8_t> text = payload.text;
    if (payload.arch == ObjArch::X86_64) {
        if (auto ok =
                patchX86RodataFixups(text, payload.x86RodataFixups, textVaddr, rodataVaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
        if (auto ok = patchX86RodataFixups(text, payload.x86RwFixups, textVaddr, rwVaddr, rwMemSize); !ok) {
            return std::unexpected(ok.error());
        }
    } else {
        if (auto ok =
                patchArm64RodataFixups(text, payload.arm64RodataFixups, textVaddr, rodataVaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
        if (auto ok = patchArm64RodataFixups(text, payload.arm64RwFixups, textVaddr, rwVaddr, rwMemSize); !ok) {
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

std::expected<std::vector<uint8_t>, std::string>
buildElf64DynamicExecutable(const MachineCodePayload& payload, ElfOsAbi osAbi, const ElfDebugSections* debugSecs)
{
    using namespace ObjectFormatsDetail;

    if (osAbi != ElfOsAbi::SysV && osAbi != ElfOsAbi::FreeBsd) {
        return std::unexpected("unsupported ELF64 OS/ABI value");
    }
    if (auto ok = validateArchFixups(payload); !ok) {
        return std::unexpected(ok.error());
    }
    if (payload.text.empty() || payload.entryOffset >= payload.text.size()) {
        return std::unexpected("cannot build dynamic ELF64 executable with empty text or invalid entry offset");
    }
    if (payload.data.size() > std::numeric_limits<uint64_t>::max() - payload.bssSize) {
        return std::unexpected("ELF64 dynamic RW segment size overflow");
    }

    const bool isArm64 = (payload.arch == ObjArch::AArch64);
    const bool isFreeBsd = (osAbi == ElfOsAbi::FreeBsd);
    constexpr uint64_t kBaseVaddr = 0x400000ULL;
    const uint64_t pageSize = isArm64 ? 0x10000ULL : 0x1000ULL;
    constexpr uint64_t kEhdrSize = 64ULL;
    constexpr uint64_t kPhdrSize = 56ULL;
    constexpr uint64_t kShdrSize = 64ULL;
    constexpr uint64_t kSymSize = 24ULL;
    constexpr uint64_t kRelaSize = 24ULL;
    constexpr uint64_t kFreeBsdAbiNoteSize = 24ULL;
    constexpr uint32_t kNtFreeBsdAbiTag = 1U;
    constexpr uint32_t kFreeBsdAbiVersion = 1400000U;

    constexpr uint16_t kEtExec = 2U;
    constexpr uint16_t kEmX86_64 = 62U;
    constexpr uint16_t kEmAArch64 = 183U;
    constexpr uint32_t kPtLoad = 1U;
    constexpr uint32_t kPtDynamic = 2U;
    constexpr uint32_t kPtInterp = 3U;
    constexpr uint32_t kPtNote = 4U;
    constexpr uint32_t kPtPhdr = 6U;
    constexpr uint32_t kPtGnuStack = 0x6474E551U;
    constexpr uint32_t kPtGnuRelro = 0x6474E552U;
    constexpr uint32_t kPfX = 1U;
    constexpr uint32_t kPfW = 2U;
    constexpr uint32_t kPfR = 4U;

    constexpr uint32_t kShtNull = 0U;
    constexpr uint32_t kShtProgbits = 1U;
    constexpr uint32_t kShtStrtab = 3U;
    constexpr uint32_t kShtRela = 4U;
    constexpr uint32_t kShtHash = 5U;
    constexpr uint32_t kShtDynamic = 6U;
    constexpr uint32_t kShtNote = 7U;
    constexpr uint32_t kShtNobits = 8U;
    constexpr uint32_t kShtDynsym = 11U;
    constexpr uint64_t kShfWrite = 0x1ULL;
    constexpr uint64_t kShfAlloc = 0x2ULL;
    constexpr uint64_t kShfExecinstr = 0x4ULL;

    constexpr uint64_t kDtNull = 0ULL;
    constexpr uint64_t kDtNeeded = 1ULL;
    constexpr uint64_t kDtHash = 4ULL;
    constexpr uint64_t kDtStrtab = 5ULL;
    constexpr uint64_t kDtSymtab = 6ULL;
    constexpr uint64_t kDtRela = 7ULL;
    constexpr uint64_t kDtRelasz = 8ULL;
    constexpr uint64_t kDtRelaent = 9ULL;
    constexpr uint64_t kDtStrsz = 10ULL;
    constexpr uint64_t kDtSyment = 11ULL;
    constexpr uint64_t kDtRunpath = 29ULL;
    constexpr uint64_t kDtFlags = 30ULL;
    constexpr uint64_t kDtFlags1 = 0x6FFFFFFBULL;
    constexpr uint64_t kDfBindNow = 0x8ULL;
    constexpr uint64_t kDf1Now = 0x1ULL;

    constexpr uint8_t kStbGlobal = 1U;
    constexpr uint8_t kSttFunc = 2U;
    constexpr uint16_t kShnUndef = 0U;
    constexpr uint32_t kRX86_64GlobDat = 6U;
    constexpr uint32_t kRAArch64GlobDat = 1025U;

    const std::string interpStr = !payload.dynamicLinker.empty()
        ? payload.dynamicLinker
        : (isFreeBsd
               ? std::string("/libexec/ld-elf.so.1")
               : (isArm64 ? std::string("/lib/ld-linux-aarch64.so.1") : std::string("/lib64/ld-linux-x86-64.so.2")));

    // Deduplicate DT_NEEDED library names, always including default libc when external imports are present.
    std::vector<std::string> neededLibs;
    std::unordered_set<std::string> seenLibs;
    for (const auto& raw : payload.linkLibs) {
        const std::string norm = normalizeElfSoname(raw, isFreeBsd);
        if (seenLibs.insert(norm).second) {
            neededLibs.push_back(norm);
        }
    }
    const std::string defaultLibc = isFreeBsd ? "libc.so.7" : "libc.so.6";
    if ((neededLibs.empty() || !payload.externImportSyms.empty()) && seenLibs.insert(defaultLibc).second) {
        neededLibs.push_back(defaultLibc);
    }

    std::string runpathStr;
    for (size_t i = 0; i < payload.rpaths.size(); ++i) {
        if (i > 0U) {
            runpathStr.push_back(':');
        }
        runpathStr += payload.rpaths[i];
    }
    const bool hasRunpath = !runpathStr.empty();
    const size_t symCount = payload.externImportSyms.size();
    const bool hasImports = symCount > 0U;
    const bool hasRodata = !payload.rodata.empty();
    const bool hasData = !payload.data.empty();
    const bool hasBss = payload.bssSize > 0U;

    // Build .dynstr.
    std::vector<uint8_t> dynstr;
    dynstr.push_back(0U);
    std::vector<uint32_t> libStrOffs;
    libStrOffs.reserve(neededLibs.size());
    for (const auto& lib : neededLibs) {
        auto off = pushElfStrtab(dynstr, lib);
        if (!off) {
            return std::unexpected(off.error());
        }
        libStrOffs.push_back(*off);
    }
    uint32_t runpathStrOff = 0U;
    if (hasRunpath) {
        auto off = pushElfStrtab(dynstr, runpathStr);
        if (!off) {
            return std::unexpected(off.error());
        }
        runpathStrOff = *off;
    }
    std::vector<uint32_t> symStrOffs;
    symStrOffs.reserve(symCount);
    for (const auto& sym : payload.externImportSyms) {
        auto off = pushElfStrtab(dynstr, sym);
        if (!off) {
            return std::unexpected(off.error());
        }
        symStrOffs.push_back(*off);
    }

    // SysV .hash table.
    const uint32_t nchain = static_cast<uint32_t>(1U + symCount);
    const uint32_t nbucket = nchain;
    std::vector<uint32_t> buckets(nbucket, 0U);
    std::vector<uint32_t> chains(nchain, 0U);
    for (size_t i = 0; i < symCount; ++i) {
        const uint32_t sidx = static_cast<uint32_t>(i + 1U);
        const uint32_t b = sysvElfHash(payload.externImportSyms[i]) % nbucket;
        chains[sidx] = buckets[b];
        buckets[b] = sidx;
    }

    const uint16_t phnum = isFreeBsd ? 9U : 8U;
    const uint64_t phdrOff = kEhdrSize;
    const uint64_t phdrSize = static_cast<uint64_t>(phnum) * kPhdrSize;
    const uint64_t interpOff = phdrOff + phdrSize;
    const uint64_t interpLen = interpStr.size() + 1U;
    uint64_t cursor = interpOff + interpLen;

    uint64_t noteOff = 0ULL;
    if (isFreeBsd) {
        auto no = checkedAlignUpU64(cursor, 4ULL);
        if (!no) {
            return std::unexpected(no.error());
        }
        noteOff = *no;
        cursor = noteOff + kFreeBsdAbiNoteSize;
    }
    auto hashOffExp = checkedAlignUpU64(cursor, 4ULL);
    if (!hashOffExp) {
        return std::unexpected(hashOffExp.error());
    }
    const uint64_t hashOff = *hashOffExp;
    const uint64_t hashSize = (2ULL + nbucket + nchain) * 4ULL;
    auto dynsymOffExp = checkedAlignUpU64(hashOff + hashSize, 8ULL);
    if (!dynsymOffExp) {
        return std::unexpected(dynsymOffExp.error());
    }
    const uint64_t dynsymOff = *dynsymOffExp;
    const uint64_t dynsymSize = static_cast<uint64_t>(nchain) * kSymSize;
    const uint64_t dynstrOff = dynsymOff + dynsymSize;
    const uint64_t dynstrLen = dynstr.size();
    cursor = dynstrOff + dynstrLen;

    uint64_t relaOff = 0ULL;
    uint64_t relaSize = 0ULL;
    if (hasImports) {
        auto ro = checkedAlignUpU64(cursor, 8ULL);
        if (!ro) {
            return std::unexpected(ro.error());
        }
        relaOff = *ro;
        relaSize = static_cast<uint64_t>(symCount) * kRelaSize;
        cursor = relaOff + relaSize;
    }
    uint64_t rodataOff = 0ULL;
    if (hasRodata) {
        auto ro = checkedAlignUpU64(cursor, 16ULL);
        if (!ro) {
            return std::unexpected(ro.error());
        }
        rodataOff = *ro;
        cursor = rodataOff + payload.rodata.size();
    }
    const uint64_t roEnd = cursor;

    // RX segment: .text + optional .plt
    auto textOffExp = checkedAlignUpU64(roEnd, pageSize);
    if (!textOffExp) {
        return std::unexpected(textOffExp.error());
    }
    const uint64_t textOff = *textOffExp;
    const uint64_t textLen = payload.text.size();
    const uint64_t pltEntrySize = isArm64 ? 16ULL : 8ULL;
    uint64_t pltOff = 0ULL;
    uint64_t pltSize = 0ULL;
    uint64_t rxEnd = textOff + textLen;
    if (hasImports) {
        auto po = checkedAlignUpU64(rxEnd, 16ULL);
        if (!po) {
            return std::unexpected(po.error());
        }
        pltOff = *po;
        pltSize = static_cast<uint64_t>(symCount) * pltEntrySize;
        rxEnd = pltOff + pltSize;
    }

    // RW segment: Full RELRO (.dynamic + .got padded to page boundary) followed by .data + .bss.
    auto rwOffExp = checkedAlignUpU64(rxEnd, pageSize);
    if (!rwOffExp) {
        return std::unexpected(rwOffExp.error());
    }
    const uint64_t rwOff = *rwOffExp;
    const uint64_t rwVaddr = kBaseVaddr + rwOff;
    const uint64_t dynEntryCount = neededLibs.size() + (hasRunpath ? 1ULL : 0ULL) + (hasImports ? 3ULL : 0ULL) + 8ULL;
    const uint64_t dynSize = dynEntryCount * 16ULL;
    const uint64_t gotOff = rwOff + dynSize;
    const uint64_t gotVaddr = kBaseVaddr + gotOff;
    const uint64_t gotSize = static_cast<uint64_t>(symCount) * 8ULL;
    auto relroEndExp = checkedAlignUpU64(dynSize + gotSize, pageSize);
    if (!relroEndExp) {
        return std::unexpected(relroEndExp.error());
    }
    const uint64_t relroEndInRw = *relroEndExp;
    const uint64_t dataOff = rwOff + relroEndInRw;
    const uint64_t dataVaddr = kBaseVaddr + dataOff;
    const uint64_t bssOff = dataOff + payload.data.size();
    const uint64_t bssVaddr = kBaseVaddr + bssOff;
    const uint64_t rwFilesz = relroEndInRw + payload.data.size();
    const uint64_t rwMemsz = rwFilesz + payload.bssSize;

    const uint64_t textVaddr = kBaseVaddr + textOff;
    const uint64_t pltVaddr = kBaseVaddr + pltOff;
    const uint64_t rodataVaddr = kBaseVaddr + rodataOff;
    const uint64_t entryVaddr = textVaddr + payload.entryOffset;

    // Build .plt stubs targeting each import's .got slot.
    std::vector<uint8_t> pltBytes;
    pltBytes.reserve(static_cast<size_t>(pltSize));
    for (size_t i = 0; i < symCount; ++i) {
        const uint64_t stubVa = pltVaddr + (static_cast<uint64_t>(i) * pltEntrySize);
        const uint64_t slotVa = gotVaddr + (static_cast<uint64_t>(i) * 8ULL);
        if (isArm64) {
            const int64_t pageDelta =
                (static_cast<int64_t>(slotVa & ~0xFFFULL) - static_cast<int64_t>(stubVa & ~0xFFFULL)) >> 12;
            if (pageDelta < -(1LL << 20) || pageDelta >= (1LL << 20)) {
                return std::unexpected("AArch64 dynamic PLT ADRP page delta out of range");
            }
            const uint32_t imm = static_cast<uint32_t>(pageDelta);
            const uint32_t adrpWord = 0x90000010U | ((imm & 0x3U) << 29U) | (((imm >> 2U) & 0x7FFFFU) << 5U);
            const uint32_t pageOff = static_cast<uint32_t>(slotVa & 0xFFFULL);
            const uint32_t ldrWord = 0xF9400210U | ((pageOff >> 3U) << 10U);
            pushU32Le(pltBytes, adrpWord); // adrp x16, slot@PAGE
            pushU32Le(pltBytes, ldrWord); // ldr x16, [x16, slot@PAGEOFF]
            pushU32Le(pltBytes, 0xD61F0200U); // br x16
            pushU32Le(pltBytes, 0xD503201FU); // nop
        } else {
            const int64_t disp = static_cast<int64_t>(slotVa) - static_cast<int64_t>(stubVa + 6ULL);
            if (disp < std::numeric_limits<int32_t>::min() || disp > std::numeric_limits<int32_t>::max()) {
                return std::unexpected("x86-64 dynamic PLT GOT displacement out of range");
            }
            pltBytes.push_back(0xFFU);
            pltBytes.push_back(0x25U);
            pushU32Le(pltBytes, static_cast<uint32_t>(static_cast<int32_t>(disp)));
            pltBytes.push_back(0x66U);
            pltBytes.push_back(0x90U);
        }
    }

    // Patch .rodata, .data/.bss, and external call fixups in .text.
    std::vector<uint8_t> text = payload.text;
    const uint64_t rwUserSize = payload.data.size() + payload.bssSize;
    if (isArm64) {
        if (auto ok =
                patchArm64RodataFixups(text, payload.arm64RodataFixups, textVaddr, rodataVaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
        if (auto ok = patchArm64RodataFixups(text, payload.arm64RwFixups, textVaddr, dataVaddr, rwUserSize); !ok) {
            return std::unexpected(ok.error());
        }
        for (const auto& fx : payload.externCallFixups) {
            if (fx.importIndex >= symCount || (fx.patchOffset & 3U) != 0U
                || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()) {
                return std::unexpected("AArch64 dynamic extern call fixup out of bounds");
            }
            const uint64_t placeVa = textVaddr + fx.patchOffset;
            const uint64_t targetVa = pltVaddr + (static_cast<uint64_t>(fx.importIndex) * pltEntrySize);
            const int64_t diffBytes = static_cast<int64_t>(targetVa) - static_cast<int64_t>(placeVa);
            const int64_t diffInsns = diffBytes / 4LL;
            if ((diffBytes & 3LL) != 0LL || diffInsns < -(1LL << 25) || diffInsns >= (1LL << 25)) {
                return std::unexpected("AArch64 dynamic PLT BL target out of range");
            }
            const uint32_t word = readU32Le(text, fx.patchOffset);
            patchU32Le(text, fx.patchOffset, (word & 0xFC000000U) | (static_cast<uint32_t>(diffInsns) & 0x03FFFFFFU));
        }
    } else {
        if (auto ok =
                patchX86RodataFixups(text, payload.x86RodataFixups, textVaddr, rodataVaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
        if (auto ok = patchX86RodataFixups(text, payload.x86RwFixups, textVaddr, dataVaddr, rwUserSize); !ok) {
            return std::unexpected(ok.error());
        }
        for (const auto& fx : payload.externCallFixups) {
            if (fx.importIndex >= symCount || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()
                || static_cast<uint64_t>(fx.nextIpOffset) > text.size()) {
                return std::unexpected("x86-64 dynamic extern call fixup out of bounds");
            }
            const uint64_t nextVa = textVaddr + fx.nextIpOffset;
            const uint64_t targetVa = pltVaddr + (static_cast<uint64_t>(fx.importIndex) * pltEntrySize);
            const int64_t disp = static_cast<int64_t>(targetVa) - static_cast<int64_t>(nextVa);
            if (disp < std::numeric_limits<int32_t>::min() || disp > std::numeric_limits<int32_t>::max()) {
                return std::unexpected("x86-64 dynamic PLT call displacement out of range");
            }
            patchU32Le(text, fx.patchOffset, static_cast<uint32_t>(static_cast<int32_t>(disp)));
        }
    }

    // Build .shstrtab and section indices.
    constexpr uint32_t kShtSymtab = 2U;
    constexpr uint8_t kStbLocal = 0U;
    const bool includeSymtab = (debugSecs != nullptr);
    const bool includeDwarf = includeSymtab
        && (!debugSecs->debugInfo.empty() || !debugSecs->debugAbbrev.empty() || !debugSecs->debugLine.empty()
            || !debugSecs->debugStr.empty());

    std::vector<uint8_t> strtab;
    std::vector<uint8_t> symtab;
    uint32_t firstGlobalSym = 1U;
    if (includeSymtab) {
        strtab.push_back(0U);
        symtab.resize(kSymSize, 0U);
    }

    std::vector<uint8_t> shstrtab;
    shstrtab.push_back(0U);
    uint16_t secIdx = 1U;
    const uint16_t secInterp = secIdx++;
    const uint16_t secNote = isFreeBsd ? secIdx++ : 0U;
    const uint16_t secHash = secIdx++;
    const uint16_t secDynsym = secIdx++;
    const uint16_t secDynstr = secIdx++;
    const uint16_t secRelaDyn = hasImports ? secIdx++ : 0U;
    const uint16_t secRodata = hasRodata ? secIdx++ : 0U;
    const uint16_t secText = secIdx++;
    const uint16_t secPlt = hasImports ? secIdx++ : 0U;
    const uint16_t secDynamic = secIdx++;
    const uint16_t secGot = hasImports ? secIdx++ : 0U;
    const uint16_t secData = hasData ? secIdx++ : 0U;
    const uint16_t secBss = hasBss ? secIdx++ : 0U;
    const uint16_t secSymtab = includeSymtab ? secIdx++ : 0U;
    const uint16_t secStrtab = includeSymtab ? secIdx++ : 0U;
    const uint16_t secDbgInfo = includeDwarf ? secIdx++ : 0U;
    const uint16_t secDbgAbbrev = includeDwarf ? secIdx++ : 0U;
    const uint16_t secDbgLine = includeDwarf ? secIdx++ : 0U;
    const uint16_t secDbgStr = includeDwarf ? secIdx++ : 0U;
    const uint16_t secShstrtab = secIdx++;
    const uint16_t shnum = secIdx;
    (void)secInterp;
    (void)secNote;
    (void)secHash;
    (void)secRelaDyn;
    (void)secRodata;
    (void)secPlt;
    (void)secDynamic;
    (void)secGot;
    (void)secData;
    (void)secBss;
    (void)secSymtab;
    (void)secDbgInfo;
    (void)secDbgAbbrev;
    (void)secDbgLine;
    (void)secDbgStr;

    if (includeSymtab) {
        auto appendSym = [&](const ElfFuncSymbol& sym, uint8_t binding) {
            const uint32_t nameOff = static_cast<uint32_t>(strtab.size());
            for (char c : sym.name) {
                const uint8_t b = static_cast<uint8_t>(c);
                strtab.push_back(b == 0U ? static_cast<uint8_t>('?') : b);
            }
            strtab.push_back(0U);
            pushU32Le(symtab, nameOff);
            symtab.push_back(static_cast<uint8_t>((binding << 4U) | kSttFunc));
            symtab.push_back(0U);
            pushU16Le(symtab, secText);
            pushU64Le(symtab, textVaddr + sym.textOffset);
            pushU64Le(symtab, sym.size);
        };
        for (const auto& sym : debugSecs->funcSymbols) {
            if (!sym.isGlobal) {
                appendSym(sym, kStbLocal);
                ++firstGlobalSym;
            }
        }
        for (const auto& sym : debugSecs->funcSymbols) {
            if (sym.isGlobal) {
                appendSym(sym, kStbGlobal);
            }
        }
    }

    const auto shnInterp = pushElfStrtab(shstrtab, ".interp");
    const auto shnNote = isFreeBsd ? pushElfStrtab(shstrtab, ".note.tag") : std::expected<uint32_t, std::string>(0U);
    const auto shnHash = pushElfStrtab(shstrtab, ".hash");
    const auto shnDynsym = pushElfStrtab(shstrtab, ".dynsym");
    const auto shnDynstr = pushElfStrtab(shstrtab, ".dynstr");
    const auto shnRelaDyn =
        hasImports ? pushElfStrtab(shstrtab, ".rela.dyn") : std::expected<uint32_t, std::string>(0U);
    const auto shnRodata = hasRodata ? pushElfStrtab(shstrtab, ".rodata") : std::expected<uint32_t, std::string>(0U);
    const auto shnText = pushElfStrtab(shstrtab, ".text");
    const auto shnPlt = hasImports ? pushElfStrtab(shstrtab, ".plt") : std::expected<uint32_t, std::string>(0U);
    const auto shnDynamic = pushElfStrtab(shstrtab, ".dynamic");
    const auto shnGot = hasImports ? pushElfStrtab(shstrtab, ".got") : std::expected<uint32_t, std::string>(0U);
    const auto shnData = hasData ? pushElfStrtab(shstrtab, ".data") : std::expected<uint32_t, std::string>(0U);
    const auto shnBss = hasBss ? pushElfStrtab(shstrtab, ".bss") : std::expected<uint32_t, std::string>(0U);
    const auto shnSymtab =
        includeSymtab ? pushElfStrtab(shstrtab, ".symtab") : std::expected<uint32_t, std::string>(0U);
    const auto shnStrtab =
        includeSymtab ? pushElfStrtab(shstrtab, ".strtab") : std::expected<uint32_t, std::string>(0U);
    const auto shnDbgInfo =
        includeDwarf ? pushElfStrtab(shstrtab, ".debug_info") : std::expected<uint32_t, std::string>(0U);
    const auto shnDbgAbbrev =
        includeDwarf ? pushElfStrtab(shstrtab, ".debug_abbrev") : std::expected<uint32_t, std::string>(0U);
    const auto shnDbgLine =
        includeDwarf ? pushElfStrtab(shstrtab, ".debug_line") : std::expected<uint32_t, std::string>(0U);
    const auto shnDbgStr =
        includeDwarf ? pushElfStrtab(shstrtab, ".debug_str") : std::expected<uint32_t, std::string>(0U);
    const auto shnShstrtab = pushElfStrtab(shstrtab, ".shstrtab");
    if (!shnInterp || !shnNote || !shnHash || !shnDynsym || !shnDynstr || !shnRelaDyn || !shnRodata || !shnText
        || !shnPlt || !shnDynamic || !shnGot || !shnData || !shnBss || !shnSymtab || !shnStrtab || !shnDbgInfo
        || !shnDbgAbbrev || !shnDbgLine || !shnDbgStr || !shnShstrtab) {
        return std::unexpected("ELF64 dynamic .shstrtab overflow");
    }

    uint64_t afterRw = rwOff + rwFilesz;
    uint64_t symtabOff = 0ULL;
    uint64_t strtabOff = 0ULL;
    uint64_t dbgInfoOff = 0ULL;
    uint64_t dbgAbbrevOff = 0ULL;
    uint64_t dbgLineOff = 0ULL;
    uint64_t dbgStrOff = 0ULL;
    if (includeSymtab) {
        auto symOffExp = checkedAlignUpU64(afterRw, 8ULL);
        if (!symOffExp) {
            return std::unexpected(symOffExp.error());
        }
        symtabOff = *symOffExp;
        strtabOff = symtabOff + symtab.size();
        afterRw = strtabOff + strtab.size();
        if (includeDwarf) {
            dbgInfoOff = afterRw;
            dbgAbbrevOff = dbgInfoOff + debugSecs->debugInfo.size();
            dbgLineOff = dbgAbbrevOff + debugSecs->debugAbbrev.size();
            dbgStrOff = dbgLineOff + debugSecs->debugLine.size();
            afterRw = dbgStrOff + debugSecs->debugStr.size();
        }
    }
    const uint64_t shstrOff = afterRw;
    auto shoffExp = checkedAlignUpU64(shstrOff + shstrtab.size(), 8ULL);
    if (!shoffExp) {
        return std::unexpected(shoffExp.error());
    }
    const uint64_t shoff = *shoffExp;

    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(shoff + (static_cast<uint64_t>(shnum) * kShdrSize)));

    // Elf64_Ehdr.
    out.push_back(0x7FU);
    out.push_back(static_cast<uint8_t>('E'));
    out.push_back(static_cast<uint8_t>('L'));
    out.push_back(static_cast<uint8_t>('F'));
    out.push_back(2U);
    out.push_back(1U);
    out.push_back(1U);
    out.push_back(static_cast<uint8_t>(osAbi));
    for (int i = 0; i < 8; ++i) {
        out.push_back(0U);
    }
    pushU16Le(out, kEtExec);
    pushU16Le(out, isArm64 ? kEmAArch64 : kEmX86_64);
    pushU32Le(out, 1U);
    pushU64Le(out, entryVaddr);
    pushU64Le(out, phdrOff);
    pushU64Le(out, shoff);
    pushU32Le(out, 0U);
    pushU16Le(out, static_cast<uint16_t>(kEhdrSize));
    pushU16Le(out, static_cast<uint16_t>(kPhdrSize));
    pushU16Le(out, phnum);
    pushU16Le(out, static_cast<uint16_t>(kShdrSize));
    pushU16Le(out, shnum);
    pushU16Le(out, secShstrtab);

    // Program Headers.
    pushElf64Phdr(out, kPtPhdr, kPfR, phdrOff, kBaseVaddr + phdrOff, phdrSize, phdrSize, 8ULL);
    pushElf64Phdr(out, kPtInterp, kPfR, interpOff, kBaseVaddr + interpOff, interpLen, interpLen, 1ULL);
    pushElf64Phdr(out, kPtLoad, kPfR, 0ULL, kBaseVaddr, roEnd, roEnd, pageSize);
    pushElf64Phdr(out, kPtLoad, kPfR | kPfX, textOff, textVaddr, rxEnd - textOff, rxEnd - textOff, pageSize);
    pushElf64Phdr(out, kPtLoad, kPfR | kPfW, rwOff, rwVaddr, rwFilesz, rwMemsz, pageSize);
    pushElf64Phdr(out, kPtDynamic, kPfR | kPfW, rwOff, rwVaddr, dynSize, dynSize, 8ULL);
    pushElf64Phdr(out, kPtGnuStack, kPfR | kPfW, 0ULL, 0ULL, 0ULL, 0ULL, 16ULL);
    pushElf64Phdr(out, kPtGnuRelro, kPfR, rwOff, rwVaddr, relroEndInRw, relroEndInRw, 1ULL);
    if (isFreeBsd) {
        pushElf64Phdr(out, kPtNote, kPfR, noteOff, kBaseVaddr + noteOff, kFreeBsdAbiNoteSize, kFreeBsdAbiNoteSize,
                      4ULL);
    }

    // .interp
    padTo(out, static_cast<size_t>(interpOff));
    out.insert(out.end(), interpStr.begin(), interpStr.end());
    out.push_back(0U);

    if (isFreeBsd) {
        padTo(out, static_cast<size_t>(noteOff));
        pushU32Le(out, 8U);
        pushU32Le(out, 4U);
        pushU32Le(out, kNtFreeBsdAbiTag);
        pushFixedName(out, "FreeBSD", 8U);
        pushU32Le(out, kFreeBsdAbiVersion);
    }

    // .hash
    padTo(out, static_cast<size_t>(hashOff));
    pushU32Le(out, nbucket);
    pushU32Le(out, nchain);
    for (uint32_t b : buckets) {
        pushU32Le(out, b);
    }
    for (uint32_t c : chains) {
        pushU32Le(out, c);
    }

    // .dynsym
    padTo(out, static_cast<size_t>(dynsymOff));
    pushElf64Sym(out, 0U, 0U, 0U, kShnUndef, 0ULL, 0ULL);
    for (size_t i = 0; i < symCount; ++i) {
        pushElf64Sym(out, symStrOffs[i], kStbGlobal, kSttFunc, kShnUndef, 0ULL, 0ULL);
    }

    // .dynstr
    padTo(out, static_cast<size_t>(dynstrOff));
    out.insert(out.end(), dynstr.begin(), dynstr.end());

    // .rela.dyn
    if (hasImports) {
        padTo(out, static_cast<size_t>(relaOff));
        const uint32_t globDat = isArm64 ? kRAArch64GlobDat : kRX86_64GlobDat;
        for (size_t i = 0; i < symCount; ++i) {
            const uint64_t rOff = gotVaddr + (static_cast<uint64_t>(i) * 8ULL);
            const uint64_t rInfo = (static_cast<uint64_t>(i + 1U) << 32U) | static_cast<uint64_t>(globDat);
            pushU64Le(out, rOff);
            pushU64Le(out, rInfo);
            pushU64Le(out, 0ULL);
        }
    }

    // .rodata
    if (hasRodata) {
        padTo(out, static_cast<size_t>(rodataOff));
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
    }

    // .text and .plt
    padTo(out, static_cast<size_t>(textOff));
    out.insert(out.end(), text.begin(), text.end());
    if (hasImports) {
        padTo(out, static_cast<size_t>(pltOff));
        out.insert(out.end(), pltBytes.begin(), pltBytes.end());
    }

    // RW segment: .dynamic, .got (zeroed), RELRO padding, .data
    padTo(out, static_cast<size_t>(rwOff));
    for (uint32_t off : libStrOffs) {
        pushDynEntry(out, kDtNeeded, off);
    }
    if (hasRunpath) {
        pushDynEntry(out, kDtRunpath, runpathStrOff);
    }
    pushDynEntry(out, kDtHash, kBaseVaddr + hashOff);
    pushDynEntry(out, kDtStrtab, kBaseVaddr + dynstrOff);
    pushDynEntry(out, kDtSymtab, kBaseVaddr + dynsymOff);
    pushDynEntry(out, kDtStrsz, dynstrLen);
    pushDynEntry(out, kDtSyment, kSymSize);
    if (hasImports) {
        pushDynEntry(out, kDtRela, kBaseVaddr + relaOff);
        pushDynEntry(out, kDtRelasz, relaSize);
        pushDynEntry(out, kDtRelaent, kRelaSize);
    }
    pushDynEntry(out, kDtFlags, kDfBindNow);
    pushDynEntry(out, kDtFlags1, kDf1Now);
    pushDynEntry(out, kDtNull, 0ULL);

    padTo(out, static_cast<size_t>(dataOff));
    if (hasData) {
        out.insert(out.end(), payload.data.begin(), payload.data.end());
    }

    // Optional .symtab/.strtab/.debug_*, then .shstrtab + section headers
    if (includeSymtab) {
        padTo(out, static_cast<size_t>(symtabOff));
        out.insert(out.end(), symtab.begin(), symtab.end());
        padTo(out, static_cast<size_t>(strtabOff));
        out.insert(out.end(), strtab.begin(), strtab.end());
        if (includeDwarf) {
            padTo(out, static_cast<size_t>(dbgInfoOff));
            out.insert(out.end(), debugSecs->debugInfo.begin(), debugSecs->debugInfo.end());
            padTo(out, static_cast<size_t>(dbgAbbrevOff));
            out.insert(out.end(), debugSecs->debugAbbrev.begin(), debugSecs->debugAbbrev.end());
            padTo(out, static_cast<size_t>(dbgLineOff));
            out.insert(out.end(), debugSecs->debugLine.begin(), debugSecs->debugLine.end());
            padTo(out, static_cast<size_t>(dbgStrOff));
            out.insert(out.end(), debugSecs->debugStr.begin(), debugSecs->debugStr.end());
        }
    }
    padTo(out, static_cast<size_t>(shstrOff));
    out.insert(out.end(), shstrtab.begin(), shstrtab.end());
    padTo(out, static_cast<size_t>(shoff));

    pushElf64Shdr(out, 0U, kShtNull, 0ULL, 0ULL, 0ULL, 0ULL, 0U, 0U, 0ULL, 0ULL);
    pushElf64Shdr(out, *shnInterp, kShtProgbits, kShfAlloc, kBaseVaddr + interpOff, interpOff, interpLen, 0U, 0U, 1ULL,
                  0ULL);
    if (isFreeBsd) {
        pushElf64Shdr(out, *shnNote, kShtNote, kShfAlloc, kBaseVaddr + noteOff, noteOff, kFreeBsdAbiNoteSize, 0U, 0U,
                      4ULL, 0ULL);
    }
    pushElf64Shdr(out, *shnHash, kShtHash, kShfAlloc, kBaseVaddr + hashOff, hashOff, hashSize, secDynsym, 0U, 4ULL,
                  4ULL);
    pushElf64Shdr(out, *shnDynsym, kShtDynsym, kShfAlloc, kBaseVaddr + dynsymOff, dynsymOff, dynsymSize, secDynstr, 1U,
                  8ULL, kSymSize);
    pushElf64Shdr(out, *shnDynstr, kShtStrtab, kShfAlloc, kBaseVaddr + dynstrOff, dynstrOff, dynstrLen, 0U, 0U, 1ULL,
                  0ULL);
    if (hasImports) {
        pushElf64Shdr(out, *shnRelaDyn, kShtRela, kShfAlloc, kBaseVaddr + relaOff, relaOff, relaSize, secDynsym, 0U,
                      8ULL, kRelaSize);
    }
    if (hasRodata) {
        pushElf64Shdr(out, *shnRodata, kShtProgbits, kShfAlloc, rodataVaddr, rodataOff, payload.rodata.size(), 0U, 0U,
                      16ULL, 0ULL);
    }
    pushElf64Shdr(out, *shnText, kShtProgbits, kShfAlloc | kShfExecinstr, textVaddr, textOff, textLen, 0U, 0U, 16ULL,
                  0ULL);
    if (hasImports) {
        pushElf64Shdr(out, *shnPlt, kShtProgbits, kShfAlloc | kShfExecinstr, pltVaddr, pltOff, pltSize, 0U, 0U, 16ULL,
                      pltEntrySize);
    }
    pushElf64Shdr(out, *shnDynamic, kShtDynamic, kShfAlloc | kShfWrite, rwVaddr, rwOff, dynSize, secDynstr, 0U, 8ULL,
                  16ULL);
    if (hasImports) {
        pushElf64Shdr(out, *shnGot, kShtProgbits, kShfAlloc | kShfWrite, gotVaddr, gotOff, gotSize, 0U, 0U, 8ULL, 8ULL);
    }
    if (hasData) {
        pushElf64Shdr(out, *shnData, kShtProgbits, kShfAlloc | kShfWrite, dataVaddr, dataOff, payload.data.size(), 0U,
                      0U, 8ULL, 0ULL);
    }
    if (hasBss) {
        pushElf64Shdr(out, *shnBss, kShtNobits, kShfAlloc | kShfWrite, bssVaddr, bssOff, payload.bssSize, 0U, 0U, 8ULL,
                      0ULL);
    }
    if (includeSymtab) {
        pushElf64Shdr(out, *shnSymtab, kShtSymtab, 0ULL, 0ULL, symtabOff, symtab.size(), secStrtab, firstGlobalSym,
                      8ULL, kSymSize);
        pushElf64Shdr(out, *shnStrtab, kShtStrtab, 0ULL, 0ULL, strtabOff, strtab.size(), 0U, 0U, 1ULL, 0ULL);
        if (includeDwarf) {
            pushElf64Shdr(out, *shnDbgInfo, kShtProgbits, 0ULL, 0ULL, dbgInfoOff, debugSecs->debugInfo.size(), 0U, 0U,
                          1ULL, 0ULL);
            pushElf64Shdr(out, *shnDbgAbbrev, kShtProgbits, 0ULL, 0ULL, dbgAbbrevOff, debugSecs->debugAbbrev.size(), 0U,
                          0U, 1ULL, 0ULL);
            pushElf64Shdr(out, *shnDbgLine, kShtProgbits, 0ULL, 0ULL, dbgLineOff, debugSecs->debugLine.size(), 0U, 0U,
                          1ULL, 0ULL);
            pushElf64Shdr(out, *shnDbgStr, kShtProgbits, 0ULL, 0ULL, dbgStrOff, debugSecs->debugStr.size(), 0U, 0U,
                          1ULL, 0ULL);
        }
    }
    pushElf64Shdr(out, *shnShstrtab, kShtStrtab, 0ULL, 0ULL, shstrOff, shstrtab.size(), 0U, 0U, 1ULL, 0ULL);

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

    // Section indices: [0]=NULL, [1]=.text, optional .rodata/.data/.bss, .symtab, .strtab, optional .debug_*,
    // .shstrtab.
    const bool hasDwarf = !debugSecs.debugInfo.empty() || !debugSecs.debugAbbrev.empty() || !debugSecs.debugLine.empty()
        || !debugSecs.debugStr.empty();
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
    if (hasDwarf) {
        nextIdx += 4U; // .debug_info, .debug_abbrev, .debug_line, .debug_str
    }
    const uint32_t shstrtabIdx = nextIdx++;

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
    const uint32_t shnDbgInfo = hasDwarf ? addShName(".debug_info") : 0U;
    const uint32_t shnDbgAbbrev = hasDwarf ? addShName(".debug_abbrev") : 0U;
    const uint32_t shnDbgLine = hasDwarf ? addShName(".debug_line") : 0U;
    const uint32_t shnDbgStr = hasDwarf ? addShName(".debug_str") : 0U;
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

    uint64_t dbgInfoOff = 0ULL;
    uint64_t dbgAbbrevOff = 0ULL;
    uint64_t dbgLineOff = 0ULL;
    uint64_t dbgStrOff = 0ULL;
    if (hasDwarf) {
        dbgInfoOff = out.size();
        out.insert(out.end(), debugSecs.debugInfo.begin(), debugSecs.debugInfo.end());

        dbgAbbrevOff = out.size();
        out.insert(out.end(), debugSecs.debugAbbrev.begin(), debugSecs.debugAbbrev.end());

        dbgLineOff = out.size();
        out.insert(out.end(), debugSecs.debugLine.begin(), debugSecs.debugLine.end());

        dbgStrOff = out.size();
        out.insert(out.end(), debugSecs.debugStr.begin(), debugSecs.debugStr.end());
    }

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
    if (hasDwarf) {
        pushShdr(shnDbgInfo, kShtProgbits, 0ULL, 0ULL, dbgInfoOff, debugSecs.debugInfo.size(), 0U, 0U, 1ULL, 0ULL);
        pushShdr(shnDbgAbbrev, kShtProgbits, 0ULL, 0ULL, dbgAbbrevOff, debugSecs.debugAbbrev.size(), 0U, 0U, 1ULL,
                 0ULL);
        pushShdr(shnDbgLine, kShtProgbits, 0ULL, 0ULL, dbgLineOff, debugSecs.debugLine.size(), 0U, 0U, 1ULL, 0ULL);
        pushShdr(shnDbgStr, kShtProgbits, 0ULL, 0ULL, dbgStrOff, debugSecs.debugStr.size(), 0U, 0U, 1ULL, 0ULL);
    }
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

std::vector<std::string> collectExportedSymbols(const ObjectPayload& payload)
{
    std::vector<std::string> out;
    out.reserve(payload.symbols.size());
    for (const auto& sym : payload.symbols) {
        if (sym.isGlobal && sym.section != ObjSection::Undef) {
            out.push_back(sym.name);
        }
    }
    return out;
}

std::expected<std::vector<uint8_t>, std::string> buildElf64Object(const ObjectPayload& payload, ObjArch arch,
                                                                  ElfOsAbi osAbi)
{
    using namespace ObjectFormatsDetail;

    if (arch != ObjArch::X86_64 && arch != ObjArch::AArch64) {
        return std::unexpected("unsupported ELF64 object architecture");
    }
    if (osAbi != ElfOsAbi::SysV && osAbi != ElfOsAbi::FreeBsd) {
        return std::unexpected("unsupported ELF64 OS/ABI value");
    }
    const uint64_t textLen = payload.text.size();
    if (textLen == 0ULL) {
        return std::unexpected("cannot build ELF64 object with empty text");
    }
    if (arch == ObjArch::AArch64 && (textLen & 3ULL) != 0ULL) {
        return std::unexpected("AArch64 ELF64 object text length must be a multiple of 4 bytes");
    }

    constexpr uint16_t kEtRel = 1U;
    constexpr uint16_t kEmX86_64 = 62U;
    constexpr uint16_t kEmAArch64 = 183U;
    constexpr uint64_t kEhdrSize = 64ULL;
    constexpr uint64_t kShdrSize = 64ULL;
    constexpr uint64_t kSymSize = 24ULL;
    constexpr uint64_t kRelaSize = 24ULL;

    constexpr uint32_t kShtNull = 0U;
    constexpr uint32_t kShtProgbits = 1U;
    constexpr uint32_t kShtSymtab = 2U;
    constexpr uint32_t kShtStrtab = 3U;
    constexpr uint32_t kShtRela = 4U;
    constexpr uint32_t kShtNobits = 8U;

    constexpr uint64_t kShfWrite = 0x1ULL;
    constexpr uint64_t kShfAlloc = 0x2ULL;
    constexpr uint64_t kShfExecinstr = 0x4ULL;
    constexpr uint64_t kShfInfoLink = 0x40ULL;

    constexpr uint8_t kStbLocal = 0U;
    constexpr uint8_t kStbGlobal = 1U;
    constexpr uint8_t kSttNotype = 0U;
    constexpr uint8_t kSttObject = 1U;
    constexpr uint8_t kSttFunc = 2U;
    constexpr uint8_t kSttSection = 3U;
    constexpr uint16_t kShnUndef = 0U;

    const uint64_t rodataLen = payload.rodata.size();
    const uint64_t dataLen = payload.data.size();
    const uint64_t bssLen = payload.bssSize;
    const bool hasRodata = rodataLen > 0ULL;
    const bool hasData = dataLen > 0ULL;
    const bool hasBss = bssLen > 0ULL;
    const bool hasRelocs = !payload.relocs.empty();

    uint16_t nextSec = 1U;
    const uint16_t secText = nextSec++;
    const uint16_t secRodata = hasRodata ? nextSec++ : 0U;
    const uint16_t secData = hasData ? nextSec++ : 0U;
    const uint16_t secBss = hasBss ? nextSec++ : 0U;
    const uint16_t secRelaText = hasRelocs ? nextSec++ : 0U;
    const uint16_t secNoteGnuStack = nextSec++;
    const uint16_t secSymtab = nextSec++;
    const uint16_t secStrtab = nextSec++;
    const uint16_t secShstrtab = nextSec++;
    (void)secRelaText;
    (void)secNoteGnuStack;
    const uint16_t shnum = nextSec;

    // Validate all input symbols before building tables.
    std::unordered_set<std::string_view> seenGlobals;
    for (const auto& sym : payload.symbols) {
        if (sym.name.empty() || strHasNul(sym.name)) {
            return std::unexpected("ELF64 object symbol name is empty or contains NUL");
        }
        if (sym.isGlobal && !seenGlobals.insert(sym.name).second) {
            return std::unexpected("duplicate global symbol in ELF64 object: " + sym.name);
        }
        if (sym.section == ObjSection::Undef) {
            if (!sym.isGlobal || sym.offset != 0ULL || sym.size != 0ULL) {
                return std::unexpected("undefined ELF64 symbol must be global with zero offset and size");
            }
        } else if (sym.section == ObjSection::Text) {
            if (sym.offset > textLen || sym.size > textLen - sym.offset) {
                return std::unexpected("ELF64 .text symbol bounds exceed section size");
            }
        } else if (sym.section == ObjSection::Rodata) {
            if (!hasRodata || sym.offset > rodataLen || sym.size > rodataLen - sym.offset) {
                return std::unexpected("ELF64 .rodata symbol bounds exceed section size");
            }
        } else if (sym.section == ObjSection::Data) {
            if (!hasData || sym.offset > dataLen || sym.size > dataLen - sym.offset) {
                return std::unexpected("ELF64 .data symbol bounds exceed section size");
            }
        } else if (sym.section == ObjSection::Bss) {
            if (!hasBss || sym.offset > bssLen || sym.size > bssLen - sym.offset) {
                return std::unexpected("ELF64 .bss symbol bounds exceed section size");
            }
        } else {
            return std::unexpected("unsupported ELF64 symbol section");
        }
    }

    // Build .shstrtab.
    std::vector<uint8_t> shstrtab;
    shstrtab.reserve(128U);
    shstrtab.push_back(0U);
    auto addShName = [&](std::string_view name) -> std::expected<uint32_t, std::string> {
        return pushElfStrtab(shstrtab, name);
    };
    const auto shnTextExp = addShName(".text");
    const auto shnRodataExp = hasRodata ? addShName(".rodata") : std::expected<uint32_t, std::string>(0U);
    const auto shnDataExp = hasData ? addShName(".data") : std::expected<uint32_t, std::string>(0U);
    const auto shnBssExp = hasBss ? addShName(".bss") : std::expected<uint32_t, std::string>(0U);
    const auto shnRelaTextExp = hasRelocs ? addShName(".rela.text") : std::expected<uint32_t, std::string>(0U);
    const auto shnNoteExp = addShName(".note.GNU-stack");
    const auto shnSymtabExp = addShName(".symtab");
    const auto shnStrtabExp = addShName(".strtab");
    const auto shnShstrtabExp = addShName(".shstrtab");
    if (!shnTextExp || !shnRodataExp || !shnDataExp || !shnBssExp || !shnRelaTextExp || !shnNoteExp || !shnSymtabExp
        || !shnStrtabExp || !shnShstrtabExp) {
        return std::unexpected("ELF64 .shstrtab offset overflow");
    }

    // Build .symtab and .strtab with all STB_LOCAL entries before STB_GLOBAL entries.
    std::vector<uint8_t> strtab;
    strtab.reserve(128U);
    strtab.push_back(0U);

    std::vector<uint8_t> symtab;
    symtab.reserve((payload.symbols.size() + 5U) * static_cast<size_t>(kSymSize));
    std::vector<uint32_t> symMap(payload.symbols.size(), 0U);

    pushElf64Sym(symtab, 0U, kStbLocal, kSttNotype, kShnUndef, 0ULL, 0ULL);
    const uint32_t textSecSymIdx = 1U;
    pushElf64Sym(symtab, 0U, kStbLocal, kSttSection, secText, 0ULL, 0ULL);
    uint64_t nextSymIdx = 2ULL;
    uint32_t rodataSecSymIdx = 0U;
    if (hasRodata) {
        rodataSecSymIdx = static_cast<uint32_t>(nextSymIdx++);
        pushElf64Sym(symtab, 0U, kStbLocal, kSttSection, secRodata, 0ULL, 0ULL);
    }
    uint32_t dataSecSymIdx = 0U;
    if (hasData) {
        dataSecSymIdx = static_cast<uint32_t>(nextSymIdx++);
        pushElf64Sym(symtab, 0U, kStbLocal, kSttSection, secData, 0ULL, 0ULL);
    }
    uint32_t bssSecSymIdx = 0U;
    if (hasBss) {
        bssSecSymIdx = static_cast<uint32_t>(nextSymIdx++);
        pushElf64Sym(symtab, 0U, kStbLocal, kSttSection, secBss, 0ULL, 0ULL);
    }

    auto sectionIndexOf = [&](ObjSection sec) -> uint16_t {
        switch (sec) {
        case ObjSection::Undef:
            return kShnUndef;
        case ObjSection::Text:
            return secText;
        case ObjSection::Rodata:
            return secRodata;
        case ObjSection::Data:
            return secData;
        case ObjSection::Bss:
            return secBss;
        }
        return kShnUndef;
    };

    for (size_t i = 0U; i < payload.symbols.size(); ++i) {
        const auto& sym = payload.symbols[i];
        if (sym.isGlobal) {
            continue;
        }
        const auto symIdxExp = checkedU32(nextSymIdx, "ELF64 symbol index");
        const auto stNameExp = pushElfStrtab(strtab, sym.name);
        if (!symIdxExp || !stNameExp) {
            return std::unexpected("ELF64 local symbol table overflow");
        }
        pushElf64Sym(symtab, *stNameExp, kStbLocal, sym.isFunc ? kSttFunc : kSttObject, sectionIndexOf(sym.section),
                     sym.offset, sym.size);
        symMap[i] = *symIdxExp;
        ++nextSymIdx;
    }

    const auto firstGlobalExp = checkedU32(nextSymIdx, "ELF64 first global symbol index");
    if (!firstGlobalExp) {
        return std::unexpected(firstGlobalExp.error());
    }
    const uint32_t firstGlobalSymIdx = *firstGlobalExp;

    for (size_t i = 0U; i < payload.symbols.size(); ++i) {
        const auto& sym = payload.symbols[i];
        if (!sym.isGlobal) {
            continue;
        }
        const auto symIdxExp = checkedU32(nextSymIdx, "ELF64 symbol index");
        const auto stNameExp = pushElfStrtab(strtab, sym.name);
        if (!symIdxExp || !stNameExp) {
            return std::unexpected("ELF64 global symbol table overflow");
        }
        const uint8_t stType = (sym.section == ObjSection::Undef) ? kSttNotype : (sym.isFunc ? kSttFunc : kSttObject);
        pushElf64Sym(symtab, *stNameExp, kStbGlobal, stType, sectionIndexOf(sym.section), sym.offset, sym.size);
        symMap[i] = *symIdxExp;
        ++nextSymIdx;
    }

    // Validate relocations, zero/mask placeholders in .text, and build .rela.text.
    std::vector<uint8_t> text = payload.text;
    std::vector<uint8_t> relaBuf;
    relaBuf.reserve(payload.relocs.size() * static_cast<size_t>(kRelaSize));
    for (const auto& rel : payload.relocs) {
        const uint32_t rType = elf64RelocType(arch, rel.kind);
        if (rType == 0U) {
            return std::unexpected("ELF64 relocation kind does not match target architecture");
        }
        if (rel.kind == ObjRelocKind::X86_64_64 || rel.kind == ObjRelocKind::AArch64_ABS64) {
            if (rel.offset > textLen || textLen - rel.offset < 8ULL) {
                return std::unexpected("64-bit ELF64 relocation offset out of bounds");
            }
            patchU64Le(text, static_cast<size_t>(rel.offset), 0ULL);
        } else if (rel.kind == ObjRelocKind::X86_64_PC32 || rel.kind == ObjRelocKind::X86_64_PLT32) {
            if (rel.offset > textLen || textLen - rel.offset < 4ULL) {
                return std::unexpected("32-bit x86-64 ELF64 relocation offset out of bounds");
            }
            patchU32Le(text, static_cast<size_t>(rel.offset), 0U);
        } else {
            if ((rel.offset & 3ULL) != 0ULL || rel.offset > textLen || textLen - rel.offset < 4ULL) {
                return std::unexpected("AArch64 ELF64 relocation offset is out of bounds or misaligned");
            }
            const size_t offU = static_cast<size_t>(rel.offset);
            const uint32_t word = readU32Le(text, offU);
            if (rel.kind == ObjRelocKind::AArch64_ADR_PREL_PG_HI21) {
                patchU32Le(text, offU, word & 0x9F00001FU);
            } else if (rel.kind == ObjRelocKind::AArch64_ADD_ABS_LO12_NC) {
                patchU32Le(text, offU, word & 0xFFC003FFU);
            } else {
                patchU32Le(text, offU, word & 0xFC000000U);
            }
        }

        uint32_t elfSymIdx = 0U;
        if (rel.symIndex == kObjRelocSectionSym) {
            if (rel.targetSec == ObjSection::Text) {
                elfSymIdx = textSecSymIdx;
            } else if (rel.targetSec == ObjSection::Rodata && hasRodata) {
                elfSymIdx = rodataSecSymIdx;
            } else if (rel.targetSec == ObjSection::Data && hasData) {
                elfSymIdx = dataSecSymIdx;
            } else if (rel.targetSec == ObjSection::Bss && hasBss) {
                elfSymIdx = bssSecSymIdx;
            } else {
                return std::unexpected("ELF64 section relocation targets an absent section");
            }
        } else {
            if (rel.symIndex >= payload.symbols.size()) {
                return std::unexpected("ELF64 relocation symbol index out of bounds");
            }
            elfSymIdx = symMap[rel.symIndex];
        }

        const uint64_t rInfo = (static_cast<uint64_t>(elfSymIdx) << 32U) | static_cast<uint64_t>(rType);
        pushU64Le(relaBuf, rel.offset);
        pushU64Le(relaBuf, rInfo);
        pushU64Le(relaBuf, std::bit_cast<uint64_t>(rel.addend));
    }

    // Compute aligned file offsets for all sections and the section header table.
    const uint64_t textOff = kEhdrSize;
    auto cursorExp = checkedAddU64(textOff, textLen, "ELF64 .text end");
    if (!cursorExp) {
        return std::unexpected(cursorExp.error());
    }
    uint64_t cursor = *cursorExp;

    uint64_t rodataOff = 0ULL;
    if (hasRodata) {
        const auto offExp = checkedAlignUpU64(cursor, 16ULL);
        if (!offExp) {
            return std::unexpected(offExp.error());
        }
        rodataOff = *offExp;
        cursorExp = checkedAddU64(rodataOff, rodataLen, "ELF64 .rodata end");
        if (!cursorExp) {
            return std::unexpected(cursorExp.error());
        }
        cursor = *cursorExp;
    }

    uint64_t dataOff = 0ULL;
    if (hasData) {
        const auto offExp = checkedAlignUpU64(cursor, 8ULL);
        if (!offExp) {
            return std::unexpected(offExp.error());
        }
        dataOff = *offExp;
        cursorExp = checkedAddU64(dataOff, dataLen, "ELF64 .data end");
        if (!cursorExp) {
            return std::unexpected(cursorExp.error());
        }
        cursor = *cursorExp;
    }

    uint64_t bssOff = cursor;
    if (hasBss) {
        const auto offExp = checkedAlignUpU64(cursor, 8ULL);
        if (!offExp) {
            return std::unexpected(offExp.error());
        }
        bssOff = *offExp;
        cursor = bssOff;
    }

    const uint64_t relaLen = relaBuf.size();
    uint64_t relaOff = 0ULL;
    if (hasRelocs) {
        const auto offExp = checkedAlignUpU64(cursor, 8ULL);
        if (!offExp) {
            return std::unexpected(offExp.error());
        }
        relaOff = *offExp;
        cursorExp = checkedAddU64(relaOff, relaLen, "ELF64 .rela.text end");
        if (!cursorExp) {
            return std::unexpected(cursorExp.error());
        }
        cursor = *cursorExp;
    }

    const uint64_t noteOff = cursor;

    const uint64_t symtabLen = symtab.size();
    const auto symtabOffExp = checkedAlignUpU64(cursor, 8ULL);
    if (!symtabOffExp) {
        return std::unexpected(symtabOffExp.error());
    }
    const uint64_t symtabOff = *symtabOffExp;
    cursorExp = checkedAddU64(symtabOff, symtabLen, "ELF64 .symtab end");
    if (!cursorExp) {
        return std::unexpected(cursorExp.error());
    }
    cursor = *cursorExp;

    const uint64_t strtabLen = strtab.size();
    const uint64_t strtabOff = cursor;
    cursorExp = checkedAddU64(strtabOff, strtabLen, "ELF64 .strtab end");
    if (!cursorExp) {
        return std::unexpected(cursorExp.error());
    }
    cursor = *cursorExp;

    const uint64_t shstrtabLen = shstrtab.size();
    const uint64_t shstrtabOff = cursor;
    cursorExp = checkedAddU64(shstrtabOff, shstrtabLen, "ELF64 .shstrtab end");
    if (!cursorExp) {
        return std::unexpected(cursorExp.error());
    }
    cursor = *cursorExp;

    const auto shoffExp = checkedAlignUpU64(cursor, 8ULL);
    if (!shoffExp) {
        return std::unexpected(shoffExp.error());
    }
    const uint64_t shoff = *shoffExp;
    const auto totalSizeExp = checkedAddU64(shoff, static_cast<uint64_t>(shnum) * kShdrSize, "ELF64 object size");
    if (!totalSizeExp || *totalSizeExp > std::numeric_limits<size_t>::max()) {
        return std::unexpected("ELF64 object total size overflow");
    }

    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(*totalSizeExp));

    // Elf64_Ehdr (64 bytes).
    out.push_back(0x7FU);
    out.push_back(static_cast<uint8_t>('E'));
    out.push_back(static_cast<uint8_t>('L'));
    out.push_back(static_cast<uint8_t>('F'));
    out.push_back(2U); // ELFCLASS64
    out.push_back(1U); // ELFDATA2LSB
    out.push_back(1U); // EV_CURRENT
    out.push_back(static_cast<uint8_t>(osAbi));
    for (int i = 0; i < 8; ++i) {
        out.push_back(0U);
    }
    pushU16Le(out, kEtRel);
    pushU16Le(out, arch == ObjArch::AArch64 ? kEmAArch64 : kEmX86_64);
    pushU32Le(out, 1U); // EV_CURRENT
    pushU64Le(out, 0ULL); // e_entry
    pushU64Le(out, 0ULL); // e_phoff
    pushU64Le(out, shoff); // e_shoff
    pushU32Le(out, 0U); // e_flags
    pushU16Le(out, static_cast<uint16_t>(kEhdrSize));
    pushU16Le(out, 0U); // e_phentsize
    pushU16Le(out, 0U); // e_phnum
    pushU16Le(out, static_cast<uint16_t>(kShdrSize));
    pushU16Le(out, shnum);
    pushU16Le(out, secShstrtab);

    // Section payloads.
    padTo(out, static_cast<size_t>(textOff));
    out.insert(out.end(), text.begin(), text.end());
    if (hasRodata) {
        padTo(out, static_cast<size_t>(rodataOff));
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
    }
    if (hasData) {
        padTo(out, static_cast<size_t>(dataOff));
        out.insert(out.end(), payload.data.begin(), payload.data.end());
    }
    if (hasRelocs) {
        padTo(out, static_cast<size_t>(relaOff));
        out.insert(out.end(), relaBuf.begin(), relaBuf.end());
    }
    padTo(out, static_cast<size_t>(symtabOff));
    out.insert(out.end(), symtab.begin(), symtab.end());
    out.insert(out.end(), strtab.begin(), strtab.end());
    out.insert(out.end(), shstrtab.begin(), shstrtab.end());

    // Section header table.
    padTo(out, static_cast<size_t>(shoff));
    pushElf64Shdr(out, 0U, kShtNull, 0ULL, 0ULL, 0ULL, 0ULL, 0U, 0U, 0ULL, 0ULL);
    pushElf64Shdr(out, *shnTextExp, kShtProgbits, kShfAlloc | kShfExecinstr, 0ULL, textOff, textLen, 0U, 0U, 16ULL,
                  0ULL);
    if (hasRodata) {
        pushElf64Shdr(out, *shnRodataExp, kShtProgbits, kShfAlloc, 0ULL, rodataOff, rodataLen, 0U, 0U, 16ULL, 0ULL);
    }
    if (hasData) {
        pushElf64Shdr(out, *shnDataExp, kShtProgbits, kShfAlloc | kShfWrite, 0ULL, dataOff, dataLen, 0U, 0U, 8ULL,
                      0ULL);
    }
    if (hasBss) {
        pushElf64Shdr(out, *shnBssExp, kShtNobits, kShfAlloc | kShfWrite, 0ULL, bssOff, bssLen, 0U, 0U, 8ULL, 0ULL);
    }
    if (hasRelocs) {
        pushElf64Shdr(out, *shnRelaTextExp, kShtRela, kShfInfoLink, 0ULL, relaOff, relaLen, secSymtab, secText, 8ULL,
                      kRelaSize);
    }
    pushElf64Shdr(out, *shnNoteExp, kShtProgbits, 0ULL, 0ULL, noteOff, 0ULL, 0U, 0U, 1ULL, 0ULL);
    pushElf64Shdr(out, *shnSymtabExp, kShtSymtab, 0ULL, 0ULL, symtabOff, symtabLen, secStrtab, firstGlobalSymIdx, 8ULL,
                  kSymSize);
    pushElf64Shdr(out, *shnStrtabExp, kShtStrtab, 0ULL, 0ULL, strtabOff, strtabLen, 0U, 0U, 1ULL, 0ULL);
    pushElf64Shdr(out, *shnShstrtabExp, kShtStrtab, 0ULL, 0ULL, shstrtabOff, shstrtabLen, 0U, 0U, 1ULL, 0ULL);

    return out;
}

std::expected<std::vector<uint8_t>, std::string> buildArArchive(std::string_view memberName,
                                                                const std::vector<uint8_t>& objBytes,
                                                                const std::vector<std::string>& exportedSyms)
{
    using namespace ObjectFormatsDetail;

    constexpr uint64_t kMaxArField = 9999999999ULL;
    const uint64_t objLen = objBytes.size();
    if (memberName.empty() || memberName.size() > 255U || objLen == 0ULL || objLen > kMaxArField) {
        return std::unexpected("invalid ar archive member name or empty object payload");
    }
    if (memberName == "." || memberName == "..") {
        return std::unexpected("invalid ar archive member name");
    }
    for (char ch : memberName) {
        const uint8_t b = static_cast<uint8_t>(ch);
        if (b < 0x20U || b == 0x7FU || ch == '/' || ch == '\\') {
            return std::unexpected("ar archive member name contains invalid characters");
        }
    }

    const size_t nsyms = exportedSyms.size();
    uint64_t symNamesBytes = 0ULL;
    for (const auto& s : exportedSyms) {
        if (s.empty() || strHasNul(s)) {
            return std::unexpected("ar archive exported symbol name is empty or contains NUL");
        }
        auto addExp = checkedAddU64(symNamesBytes, static_cast<uint64_t>(s.size()) + 1ULL, "ar symbol names");
        if (!addExp) {
            return std::unexpected(addExp.error());
        }
        symNamesBytes = *addExp;
    }
    const auto nsymsU32Exp = checkedU32(nsyms, "ar symbol count");
    if (!nsymsU32Exp) {
        return std::unexpected(nsymsU32Exp.error());
    }

    const bool useLongNames = memberName.size() > 15U;
    const uint64_t longBodyLen = useLongNames ? (static_cast<uint64_t>(memberName.size()) + 2ULL) : 0ULL;
    const uint64_t longMemberTotal = useLongNames ? (60ULL + longBodyLen + (longBodyLen & 1ULL)) : 0ULL;

    uint64_t symtabBodyLen = 0ULL;
    uint64_t symtabMemberTotal = 0ULL;
    if (nsyms > 0U) {
        auto headerOffsExp = checkedAddU64(4ULL, static_cast<uint64_t>(nsyms) * 4ULL, "ar symtab offsets");
        if (!headerOffsExp) {
            return std::unexpected(headerOffsExp.error());
        }
        auto bodyExp = checkedAddU64(*headerOffsExp, symNamesBytes, "ar symtab body");
        if (!bodyExp) {
            return std::unexpected(bodyExp.error());
        }
        symtabBodyLen = *bodyExp;
        auto paddedExp = checkedAddU64(symtabBodyLen, symtabBodyLen & 1ULL, "ar symtab padded");
        if (!paddedExp) {
            return std::unexpected(paddedExp.error());
        }
        auto totalExp = checkedAddU64(60ULL, *paddedExp, "ar symtab member");
        if (!totalExp) {
            return std::unexpected(totalExp.error());
        }
        symtabMemberTotal = *totalExp;
    }

    auto afterSymtabExp = checkedAddU64(8ULL, symtabMemberTotal, "ar symtab end");
    if (!afterSymtabExp) {
        return std::unexpected(afterSymtabExp.error());
    }
    auto memberOffExp = checkedAddU64(*afterSymtabExp, longMemberTotal, "ar member offset");
    if (!memberOffExp) {
        return std::unexpected(memberOffExp.error());
    }
    const uint64_t memberFileOff = *memberOffExp;
    if (nsyms > 0U && memberFileOff > std::numeric_limits<uint32_t>::max()) {
        return std::unexpected("ar member offset exceeds 32-bit SysV symbol table limit");
    }
    auto objPaddedExp = checkedAddU64(objLen, objLen & 1ULL, "ar object padded");
    if (!objPaddedExp) {
        return std::unexpected(objPaddedExp.error());
    }
    auto objMemberTotalExp = checkedAddU64(60ULL, *objPaddedExp, "ar object member");
    if (!objMemberTotalExp) {
        return std::unexpected(objMemberTotalExp.error());
    }
    auto totalSizeExp = checkedAddU64(memberFileOff, *objMemberTotalExp, "ar archive total size");
    if (!totalSizeExp || symtabBodyLen > kMaxArField || longBodyLen > kMaxArField
        || *totalSizeExp > std::numeric_limits<size_t>::max()) {
        return std::unexpected("ar archive size exceeds format limits");
    }

    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(*totalSizeExp));
    const std::string_view magic = "!<arch>\n";
    out.insert(out.end(), magic.begin(), magic.end());

    if (nsyms > 0U) {
        if (!pushArHeader(out, "/", "0", symtabBodyLen)) {
            return std::unexpected("cannot encode ar '/' symbol table header");
        }
        pushU32Be(out, *nsymsU32Exp);
        const uint32_t offU32 = static_cast<uint32_t>(memberFileOff);
        for (size_t i = 0U; i < nsyms; ++i) {
            pushU32Be(out, offU32);
        }
        for (const auto& s : exportedSyms) {
            out.insert(out.end(), s.begin(), s.end());
            out.push_back(0U);
        }
        if ((symtabBodyLen & 1ULL) != 0ULL) {
            out.push_back(static_cast<uint8_t>('\n'));
        }
    }

    if (useLongNames) {
        if (!pushArHeader(out, "//", "0", longBodyLen)) {
            return std::unexpected("cannot encode ar '//' long-names header");
        }
        out.insert(out.end(), memberName.begin(), memberName.end());
        out.push_back(static_cast<uint8_t>('/'));
        out.push_back(static_cast<uint8_t>('\n'));
        if ((longBodyLen & 1ULL) != 0ULL) {
            out.push_back(static_cast<uint8_t>('\n'));
        }
    }

    const std::string hdrName = useLongNames ? std::string("/0") : (std::string(memberName) + "/");
    if (!pushArHeader(out, hdrName, "100644", objLen)) {
        return std::unexpected("cannot encode ar object member header");
    }
    out.insert(out.end(), objBytes.begin(), objBytes.end());
    if ((objLen & 1ULL) != 0ULL) {
        out.push_back(static_cast<uint8_t>('\n'));
    }

    return out;
}

std::expected<std::vector<uint8_t>, std::string> buildElf64SharedLibrary(const ObjectPayload& payload, ObjArch arch,
                                                                         ElfOsAbi osAbi, std::string_view soname)
{
    using namespace ObjectFormatsDetail;

    if (arch != ObjArch::X86_64 && arch != ObjArch::AArch64) {
        return std::unexpected("unsupported ELF64 shared library architecture");
    }
    if (osAbi != ElfOsAbi::SysV && osAbi != ElfOsAbi::FreeBsd) {
        return std::unexpected("unsupported ELF64 OS/ABI value");
    }
    if (strHasNul(soname)) {
        return std::unexpected("ELF64 shared library SONAME contains NUL");
    }
    const uint64_t textLen = payload.text.size();
    if (textLen == 0ULL) {
        return std::unexpected("cannot build ELF64 shared library with empty text");
    }
    if (arch == ObjArch::AArch64 && (textLen & 3ULL) != 0ULL) {
        return std::unexpected("AArch64 ELF64 shared library text length must be a multiple of 4 bytes");
    }
    const uint64_t rodataLen = payload.rodata.size();
    const uint64_t dataLen = payload.data.size();
    const uint64_t bssLen = payload.bssSize;
    if (dataLen > std::numeric_limits<uint64_t>::max() - bssLen) {
        return std::unexpected("ELF64 shared library RW segment size overflow");
    }

    constexpr uint16_t kEtDyn = 3U;
    constexpr uint16_t kEmX86_64 = 62U;
    constexpr uint16_t kEmAArch64 = 183U;
    constexpr uint64_t kEhdrSize = 64ULL;
    constexpr uint64_t kPhdrSize = 56ULL;
    constexpr uint64_t kShdrSize = 64ULL;
    constexpr uint64_t kSymSize = 24ULL;
    constexpr uint64_t kRelaSize = 24ULL;
    constexpr uint64_t kFreeBsdAbiNoteSize = 24ULL;
    constexpr uint32_t kNtFreeBsdAbiTag = 1U;
    constexpr uint32_t kFreeBsdAbiVersion = 1400000U;

    constexpr uint32_t kPtLoad = 1U;
    constexpr uint32_t kPtDynamic = 2U;
    constexpr uint32_t kPtNote = 4U;
    constexpr uint32_t kPtGnuStack = 0x6474E551U;
    constexpr uint32_t kPtGnuRelro = 0x6474E552U;
    constexpr uint32_t kPfX = 1U;
    constexpr uint32_t kPfW = 2U;
    constexpr uint32_t kPfR = 4U;

    constexpr uint32_t kShtNull = 0U;
    constexpr uint32_t kShtProgbits = 1U;
    constexpr uint32_t kShtStrtab = 3U;
    constexpr uint32_t kShtRela = 4U;
    constexpr uint32_t kShtHash = 5U;
    constexpr uint32_t kShtDynamic = 6U;
    constexpr uint32_t kShtNote = 7U;
    constexpr uint32_t kShtNobits = 8U;
    constexpr uint32_t kShtDynsym = 11U;

    constexpr uint64_t kShfWrite = 0x1ULL;
    constexpr uint64_t kShfAlloc = 0x2ULL;
    constexpr uint64_t kShfExecinstr = 0x4ULL;

    constexpr uint8_t kStbGlobal = 1U;
    constexpr uint8_t kSttNotype = 0U;
    constexpr uint8_t kSttObject = 1U;
    constexpr uint8_t kSttFunc = 2U;
    constexpr uint16_t kShnUndef = 0U;

    constexpr uint64_t kDtNull = 0ULL;
    constexpr uint64_t kDtHash = 4ULL;
    constexpr uint64_t kDtStrtab = 5ULL;
    constexpr uint64_t kDtSymtab = 6ULL;
    constexpr uint64_t kDtRela = 7ULL;
    constexpr uint64_t kDtRelasz = 8ULL;
    constexpr uint64_t kDtRelaent = 9ULL;
    constexpr uint64_t kDtStrsz = 10ULL;
    constexpr uint64_t kDtSyment = 11ULL;
    constexpr uint64_t kDtSoname = 14ULL;
    constexpr uint64_t kDtFlags = 30ULL;
    constexpr uint64_t kDtFlags1 = 0x6FFFFFFBULL;
    constexpr uint64_t kDfBindNow = 8ULL;
    constexpr uint64_t kDf1Now = 1ULL;

    constexpr uint32_t kRX86_64GlobDat = 6U;
    constexpr uint32_t kRAArch64GlobDat = 1025U;

    const bool isArm64 = (arch == ObjArch::AArch64);
    const bool isFreeBsd = (osAbi == ElfOsAbi::FreeBsd);
    const uint64_t pageSize = isArm64 ? 0x10000ULL : 0x1000ULL;
    const bool hasRodata = rodataLen > 0ULL;
    const bool hasData = dataLen > 0ULL;
    const bool hasBss = bssLen > 0ULL;
    const bool hasSoname = !soname.empty();

    // Validate symbols and collect dynamic global symbols and undefined imports.
    std::unordered_set<std::string_view> seenGlobals;
    std::vector<size_t> dynSymInputIdx;
    std::vector<uint32_t> inputToImportSlot(payload.symbols.size(), std::numeric_limits<uint32_t>::max());
    std::vector<uint32_t> importDynSymIdx;
    for (size_t i = 0U; i < payload.symbols.size(); ++i) {
        const auto& sym = payload.symbols[i];
        if (sym.name.empty() || strHasNul(sym.name)) {
            return std::unexpected("ELF64 shared library symbol name is empty or contains NUL");
        }
        if (sym.isGlobal && !seenGlobals.insert(sym.name).second) {
            return std::unexpected("duplicate global symbol in ELF64 shared library: " + sym.name);
        }
        if (sym.section == ObjSection::Undef) {
            if (!sym.isGlobal || sym.offset != 0ULL || sym.size != 0ULL) {
                return std::unexpected("undefined ELF64 symbol must be global with zero offset and size");
            }
        } else if (sym.section == ObjSection::Text) {
            if (sym.offset > textLen || sym.size > textLen - sym.offset) {
                return std::unexpected("ELF64 shared library .text symbol bounds exceed section size");
            }
        } else if (sym.section == ObjSection::Rodata) {
            if (!hasRodata || sym.offset > rodataLen || sym.size > rodataLen - sym.offset) {
                return std::unexpected("ELF64 shared library .rodata symbol bounds exceed section size");
            }
        } else if (sym.section == ObjSection::Data) {
            if (!hasData || sym.offset > dataLen || sym.size > dataLen - sym.offset) {
                return std::unexpected("ELF64 shared library .data symbol bounds exceed section size");
            }
        } else if (sym.section == ObjSection::Bss) {
            if (!hasBss || sym.offset > bssLen || sym.size > bssLen - sym.offset) {
                return std::unexpected("ELF64 shared library .bss symbol bounds exceed section size");
            }
        } else {
            return std::unexpected("unsupported ELF64 shared library symbol section");
        }

        if (sym.isGlobal) {
            const auto dynIdxExp = checkedU32(dynSymInputIdx.size() + 1U, "ELF64 .dynsym index");
            if (!dynIdxExp) {
                return std::unexpected(dynIdxExp.error());
            }
            const uint32_t dynIdx = *dynIdxExp;
            dynSymInputIdx.push_back(i);
            if (sym.section == ObjSection::Undef) {
                if (importDynSymIdx.size() >= std::numeric_limits<uint32_t>::max()) {
                    return std::unexpected("ELF64 shared library import count exceeds u32 sentinel");
                }
                inputToImportSlot[i] = static_cast<uint32_t>(importDynSymIdx.size());
                importDynSymIdx.push_back(dynIdx);
            }
        }
    }

    const size_t numDynSyms = dynSymInputIdx.size();
    const size_t numImports = importDynSymIdx.size();
    const bool hasImports = numImports > 0U;

    // Assign section indices in canonical order.
    uint16_t nextSec = 1U;
    const uint16_t secNote = isFreeBsd ? nextSec++ : 0U;
    const uint16_t secHash = nextSec++;
    const uint16_t secDynsym = nextSec++;
    const uint16_t secDynstr = nextSec++;
    const uint16_t secRelaDyn = hasImports ? nextSec++ : 0U;
    const uint16_t secRodata = hasRodata ? nextSec++ : 0U;
    const uint16_t secText = nextSec++;
    const uint16_t secPlt = hasImports ? nextSec++ : 0U;
    const uint16_t secDynamic = nextSec++;
    const uint16_t secGot = hasImports ? nextSec++ : 0U;
    const uint16_t secData = hasData ? nextSec++ : 0U;
    const uint16_t secBss = hasBss ? nextSec++ : 0U;
    const uint16_t secShstrtab = nextSec++;
    (void)secNote;
    (void)secHash;
    (void)secRelaDyn;
    (void)secPlt;
    (void)secDynamic;
    (void)secGot;
    const uint16_t shnum = nextSec;

    // Build .dynstr.
    std::vector<uint8_t> dynstr;
    dynstr.reserve(128U + (numDynSyms * 16U));
    dynstr.push_back(0U);
    uint32_t sonameStrOff = 0U;
    if (hasSoname) {
        const auto offExp = pushElfStrtab(dynstr, soname);
        if (!offExp) {
            return std::unexpected(offExp.error());
        }
        sonameStrOff = *offExp;
    }
    std::vector<uint32_t> dynSymStrOffs;
    dynSymStrOffs.reserve(numDynSyms);
    for (size_t idx : dynSymInputIdx) {
        const auto offExp = pushElfStrtab(dynstr, payload.symbols[idx].name);
        if (!offExp) {
            return std::unexpected(offExp.error());
        }
        dynSymStrOffs.push_back(*offExp);
    }
    const uint64_t dynstrLen = dynstr.size();

    // Build SysV .hash table: nbucket = nchain = 1 + numDynSyms.
    const size_t nchain = 1U + numDynSyms;
    const auto nchainU32Exp = checkedU32(nchain, "ELF64 .hash chain count");
    if (!nchainU32Exp) {
        return std::unexpected(nchainU32Exp.error());
    }
    const uint32_t nchainU32 = *nchainU32Exp;
    const uint32_t nbucketU32 = nchainU32;
    const size_t nbucket = nchain;
    std::vector<uint32_t> buckets(nbucket, 0U);
    std::vector<uint32_t> chains(nchain, 0U);
    for (size_t di = 0U; di < numDynSyms; ++di) {
        const uint32_t symIdx = static_cast<uint32_t>(di + 1U);
        const uint32_t h = sysvElfHash(payload.symbols[dynSymInputIdx[di]].name);
        const size_t b = static_cast<size_t>(h % nbucketU32);
        chains[symIdx] = buckets[b];
        buckets[b] = symIdx;
    }

    // Build .shstrtab.
    std::vector<uint8_t> shstrtab;
    shstrtab.reserve(160U);
    shstrtab.push_back(0U);
    auto addShName = [&](std::string_view name) -> std::expected<uint32_t, std::string> {
        return pushElfStrtab(shstrtab, name);
    };
    const auto shnNoteExp = isFreeBsd ? addShName(".note.ABI-tag") : std::expected<uint32_t, std::string>(0U);
    const auto shnHashExp = addShName(".hash");
    const auto shnDynsymExp = addShName(".dynsym");
    const auto shnDynstrExp = addShName(".dynstr");
    const auto shnRelaDynExp = hasImports ? addShName(".rela.dyn") : std::expected<uint32_t, std::string>(0U);
    const auto shnRodataExp = hasRodata ? addShName(".rodata") : std::expected<uint32_t, std::string>(0U);
    const auto shnTextExp = addShName(".text");
    const auto shnPltExp = hasImports ? addShName(".plt") : std::expected<uint32_t, std::string>(0U);
    const auto shnDynamicExp = addShName(".dynamic");
    const auto shnGotExp = hasImports ? addShName(".got") : std::expected<uint32_t, std::string>(0U);
    const auto shnDataExp = hasData ? addShName(".data") : std::expected<uint32_t, std::string>(0U);
    const auto shnBssExp = hasBss ? addShName(".bss") : std::expected<uint32_t, std::string>(0U);
    const auto shnShstrtabExp = addShName(".shstrtab");
    if (!shnNoteExp || !shnHashExp || !shnDynsymExp || !shnDynstrExp || !shnRelaDynExp || !shnRodataExp || !shnTextExp
        || !shnPltExp || !shnDynamicExp || !shnGotExp || !shnDataExp || !shnBssExp || !shnShstrtabExp) {
        return std::unexpected("ELF64 shared library .shstrtab overflow");
    }

    // Compute segment & section layout (base vaddr = 0, so vaddr == file offset for ALLOC sections).
    const uint16_t phnum = isFreeBsd ? 7U : 6U;
    const uint64_t phdrsEnd = kEhdrSize + (static_cast<uint64_t>(phnum) * kPhdrSize);
    const uint64_t noteOff = phdrsEnd;
    const uint64_t afterNote = isFreeBsd ? (noteOff + kFreeBsdAbiNoteSize) : phdrsEnd;

    const auto hashOffExp = checkedAlignUpU64(afterNote, 4ULL);
    if (!hashOffExp) {
        return std::unexpected(hashOffExp.error());
    }
    const uint64_t hashOff = *hashOffExp;
    const uint64_t hashSize = (2ULL + static_cast<uint64_t>(nbucket) + static_cast<uint64_t>(nchain)) * 4ULL;
    const auto afterHashExp = checkedAddU64(hashOff, hashSize, "ELF64 .hash end");
    if (!afterHashExp) {
        return std::unexpected(afterHashExp.error());
    }

    const auto dynsymOffExp = checkedAlignUpU64(*afterHashExp, 8ULL);
    if (!dynsymOffExp) {
        return std::unexpected(dynsymOffExp.error());
    }
    const uint64_t dynsymOff = *dynsymOffExp;
    const uint64_t dynsymSize = static_cast<uint64_t>(nchain) * kSymSize;
    const auto dynstrOffExp = checkedAddU64(dynsymOff, dynsymSize, "ELF64 .dynsym end");
    if (!dynstrOffExp) {
        return std::unexpected(dynstrOffExp.error());
    }
    const uint64_t dynstrOff = *dynstrOffExp;
    const auto afterDynstrExp = checkedAddU64(dynstrOff, dynstrLen, "ELF64 .dynstr end");
    if (!afterDynstrExp) {
        return std::unexpected(afterDynstrExp.error());
    }

    uint64_t relaOff = 0ULL;
    const uint64_t relaSize = static_cast<uint64_t>(numImports) * kRelaSize;
    uint64_t afterRela = *afterDynstrExp;
    if (hasImports) {
        const auto offExp = checkedAlignUpU64(afterRela, 8ULL);
        if (!offExp) {
            return std::unexpected(offExp.error());
        }
        relaOff = *offExp;
        const auto endExp = checkedAddU64(relaOff, relaSize, "ELF64 .rela.dyn end");
        if (!endExp) {
            return std::unexpected(endExp.error());
        }
        afterRela = *endExp;
    }

    uint64_t rodataOff = 0ULL;
    uint64_t roEnd = afterRela;
    if (hasRodata) {
        const auto offExp = checkedAlignUpU64(afterRela, 16ULL);
        if (!offExp) {
            return std::unexpected(offExp.error());
        }
        rodataOff = *offExp;
        const auto endExp = checkedAddU64(rodataOff, rodataLen, "ELF64 .rodata end");
        if (!endExp) {
            return std::unexpected(endExp.error());
        }
        roEnd = *endExp;
    }

    // RX segment: .text followed by optional .plt.
    const auto rxOffExp = checkedAlignUpU64(roEnd, pageSize);
    if (!rxOffExp) {
        return std::unexpected(rxOffExp.error());
    }
    const uint64_t rxOff = *rxOffExp;
    const uint64_t textOff = rxOff;
    const auto textEndExp = checkedAddU64(textOff, textLen, "ELF64 .text end");
    if (!textEndExp) {
        return std::unexpected(textEndExp.error());
    }

    const uint64_t pltEntrySize = isArm64 ? 16ULL : 8ULL;
    uint64_t pltOff = 0ULL;
    const uint64_t pltSize = static_cast<uint64_t>(numImports) * pltEntrySize;
    uint64_t rxEnd = *textEndExp;
    if (hasImports) {
        const auto offExp = checkedAlignUpU64(rxEnd, 16ULL);
        if (!offExp) {
            return std::unexpected(offExp.error());
        }
        pltOff = *offExp;
        const auto endExp = checkedAddU64(pltOff, pltSize, "ELF64 .plt end");
        if (!endExp) {
            return std::unexpected(endExp.error());
        }
        rxEnd = *endExp;
    }
    const uint64_t rxLen = rxEnd - rxOff;

    // RW segment: Full RELRO (.dynamic + optional .got, page-aligned) followed by optional .data + .bss.
    const auto rwOffExp = checkedAlignUpU64(rxEnd, pageSize);
    if (!rwOffExp) {
        return std::unexpected(rwOffExp.error());
    }
    const uint64_t rwOff = *rwOffExp;
    const uint64_t dynEntryCount = (hasSoname ? 1ULL : 0ULL) + 5ULL + (hasImports ? 3ULL : 0ULL) + 2ULL + 1ULL;
    const uint64_t dynSize = dynEntryCount * 16ULL;
    const uint64_t gotOff = rwOff + dynSize;
    const uint64_t gotSize = static_cast<uint64_t>(numImports) * 8ULL;
    const auto gotEndInRwExp = checkedAddU64(dynSize, gotSize, "ELF64 .got size");
    if (!gotEndInRwExp) {
        return std::unexpected(gotEndInRwExp.error());
    }
    const auto relroEndInRwExp = checkedAlignUpU64(*gotEndInRwExp, pageSize);
    if (!relroEndInRwExp) {
        return std::unexpected(relroEndInRwExp.error());
    }
    const uint64_t relroEndInRw = *relroEndInRwExp;
    const auto dataOffExp = checkedAddU64(rwOff, relroEndInRw, "ELF64 .data offset");
    if (!dataOffExp) {
        return std::unexpected(dataOffExp.error());
    }
    const uint64_t dataOff = *dataOffExp;
    const auto dataEndExp = checkedAddU64(dataOff, dataLen, "ELF64 .data end");
    if (!dataEndExp) {
        return std::unexpected(dataEndExp.error());
    }
    uint64_t bssOff = *dataEndExp;
    if (hasBss) {
        const auto bssOffExp = checkedAlignUpU64(*dataEndExp, 8ULL);
        if (!bssOffExp) {
            return std::unexpected(bssOffExp.error());
        }
        bssOff = *bssOffExp;
    }
    const auto rwFileszExp = hasBss ? std::expected<uint64_t, std::string>(bssOff - rwOff)
                                    : checkedAddU64(relroEndInRw, dataLen, "ELF64 RW filesz");
    if (!rwFileszExp) {
        return std::unexpected(rwFileszExp.error());
    }
    const uint64_t rwFilesz = *rwFileszExp;
    const auto rwMemszExp = checkedAddU64(rwFilesz, bssLen, "ELF64 RW memsz");
    if (!rwMemszExp) {
        return std::unexpected(rwMemszExp.error());
    }
    const uint64_t rwMemsz = *rwMemszExp;
    const auto afterRwExp = checkedAddU64(rwOff, rwFilesz, "ELF64 RW end");
    if (!afterRwExp) {
        return std::unexpected(afterRwExp.error());
    }

    const uint64_t shstrOff = *afterRwExp;
    const uint64_t shstrLen = shstrtab.size();
    const auto afterShstrExp = checkedAddU64(shstrOff, shstrLen, "ELF64 .shstrtab end");
    if (!afterShstrExp) {
        return std::unexpected(afterShstrExp.error());
    }
    const auto shoffExp = checkedAlignUpU64(*afterShstrExp, 8ULL);
    if (!shoffExp) {
        return std::unexpected(shoffExp.error());
    }
    const uint64_t shoff = *shoffExp;
    const auto totalSizeExp =
        checkedAddU64(shoff, static_cast<uint64_t>(shnum) * kShdrSize, "ELF64 shared library total size");
    if (!totalSizeExp || *totalSizeExp > std::numeric_limits<size_t>::max()) {
        return std::unexpected("ELF64 shared library total size overflow");
    }

    // Build .plt stubs targeting each import's .got slot.
    std::vector<uint8_t> pltBytes;
    pltBytes.reserve(static_cast<size_t>(pltSize));
    for (size_t i = 0U; i < numImports; ++i) {
        const uint64_t stubVa = pltOff + (static_cast<uint64_t>(i) * pltEntrySize);
        const uint64_t slotVa = gotOff + (static_cast<uint64_t>(i) * 8ULL);
        if (isArm64) {
            const int64_t pageDelta =
                (static_cast<int64_t>(slotVa & ~0xFFFULL) - static_cast<int64_t>(stubVa & ~0xFFFULL)) >> 12;
            if (pageDelta < -(1LL << 20) || pageDelta >= (1LL << 20)) {
                return std::unexpected("AArch64 PLT ADRP page delta exceeds signed 21-bit range");
            }
            const uint32_t imm = static_cast<uint32_t>(pageDelta);
            const uint32_t adrpWord = 0x90000010U | ((imm & 0x3U) << 29U) | (((imm >> 2U) & 0x7FFFFU) << 5U);
            const uint32_t pageOff = static_cast<uint32_t>(slotVa & 0xFFFULL);
            const uint32_t ldrWord = 0xF9400210U | ((pageOff >> 3U) << 10U);
            pushU32Le(pltBytes, adrpWord); // adrp x16, slot@PAGE
            pushU32Le(pltBytes, ldrWord); // ldr x16, [x16, slot@PAGEOFF]
            pushU32Le(pltBytes, 0xD61F0200U); // br x16
            pushU32Le(pltBytes, 0xD503201FU); // nop
        } else {
            const int64_t disp = static_cast<int64_t>(slotVa) - static_cast<int64_t>(stubVa + 6ULL);
            if (disp < std::numeric_limits<int32_t>::min() || disp > std::numeric_limits<int32_t>::max()) {
                return std::unexpected("x86-64 PLT GOT displacement exceeds 32-bit range");
            }
            pltBytes.push_back(0xFFU);
            pltBytes.push_back(0x25U);
            pushU32Le(pltBytes, static_cast<uint32_t>(static_cast<int32_t>(disp)));
            pltBytes.push_back(0x66U);
            pltBytes.push_back(0x90U);
        }
    }

    // Patch PIC-safe .text relocations against section bases and .plt trampolines.
    std::vector<uint8_t> text = payload.text;
    auto sectionBaseVa = [&](ObjSection sec) -> std::expected<uint64_t, std::string> {
        switch (sec) {
        case ObjSection::Text:
            return textOff;
        case ObjSection::Rodata:
            if (!hasRodata) {
                return std::unexpected("ELF64 shared library relocation references empty .rodata");
            }
            return rodataOff;
        case ObjSection::Data:
            if (!hasData) {
                return std::unexpected("ELF64 shared library relocation references empty .data");
            }
            return dataOff;
        case ObjSection::Bss:
            if (!hasBss) {
                return std::unexpected("ELF64 shared library relocation references empty .bss");
            }
            return bssOff;
        case ObjSection::Undef:
            return std::unexpected("ELF64 shared library section relocation cannot target UNDEF");
        }
        return std::unexpected("unsupported ELF64 shared library relocation target section");
    };

    for (const auto& rel : payload.relocs) {
        if (elf64RelocType(arch, rel.kind) == 0U) {
            return std::unexpected("ELF64 shared library relocation kind does not match architecture");
        }
        if (rel.kind == ObjRelocKind::X86_64_64 || rel.kind == ObjRelocKind::AArch64_ABS64) {
            return std::unexpected("ELF64 shared library does not allow non-PIC 64-bit relocations in .text");
        }

        uint64_t targetVa = 0ULL;
        if (rel.symIndex == kObjRelocSectionSym) {
            auto baseExp = sectionBaseVa(rel.targetSec);
            if (!baseExp) {
                return std::unexpected(baseExp.error());
            }
            targetVa = *baseExp;
        } else {
            if (rel.symIndex >= payload.symbols.size()) {
                return std::unexpected("ELF64 shared library relocation symbol index out of bounds");
            }
            const auto& sym = payload.symbols[rel.symIndex];
            if (sym.section == ObjSection::Undef) {
                const uint32_t slot = inputToImportSlot[rel.symIndex];
                if (slot == std::numeric_limits<uint32_t>::max()) {
                    return std::unexpected("ELF64 shared library relocation targets unindexed import");
                }
                if (rel.kind != ObjRelocKind::X86_64_PLT32 && rel.kind != ObjRelocKind::AArch64_CALL26) {
                    return std::unexpected("ELF64 shared library undefined symbol relocation must be PLT32 or CALL26");
                }
                targetVa = pltOff + (static_cast<uint64_t>(slot) * pltEntrySize);
            } else {
                auto baseExp = sectionBaseVa(sym.section);
                if (!baseExp) {
                    return std::unexpected(baseExp.error());
                }
                targetVa = *baseExp + sym.offset;
            }
        }

        constexpr uint64_t kMaxSignedVa = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
        if (targetVa > kMaxSignedVa) {
            return std::unexpected("ELF64 shared library relocation target VA exceeds signed 64-bit range");
        }
        const auto symTargetExp =
            checkedAddI64(static_cast<int64_t>(targetVa), rel.addend, "ELF64 shared library relocation target");
        if (!symTargetExp || *symTargetExp < 0LL) {
            return std::unexpected("ELF64 shared library relocation target overflows or is negative");
        }
        const int64_t symTargetSigned = *symTargetExp;

        if (rel.kind == ObjRelocKind::X86_64_PC32 || rel.kind == ObjRelocKind::X86_64_PLT32) {
            if (rel.offset > textLen || textLen - rel.offset < 4ULL) {
                return std::unexpected("x86-64 shared library relocation offset out of bounds");
            }
            const uint64_t placeVa = textOff + rel.offset;
            if (placeVa > kMaxSignedVa) {
                return std::unexpected("x86-64 shared library relocation place VA exceeds signed 64-bit range");
            }
            const auto dispExp = checkedSubI64(symTargetSigned, static_cast<int64_t>(placeVa),
                                               "x86-64 shared library PC-relative displacement");
            if (!dispExp || *dispExp < std::numeric_limits<int32_t>::min()
                || *dispExp > std::numeric_limits<int32_t>::max()) {
                return std::unexpected("x86-64 shared library PC-relative displacement exceeds 32-bit range");
            }
            patchU32Le(text, static_cast<size_t>(rel.offset), static_cast<uint32_t>(static_cast<int32_t>(*dispExp)));
        } else {
            if ((rel.offset & 3ULL) != 0ULL || rel.offset > textLen || textLen - rel.offset < 4ULL) {
                return std::unexpected("AArch64 shared library relocation offset is out of bounds or misaligned");
            }
            const size_t offU = static_cast<size_t>(rel.offset);
            const uint64_t placeVa = textOff + rel.offset;
            if (placeVa > kMaxSignedVa) {
                return std::unexpected("AArch64 shared library relocation place VA exceeds signed 64-bit range");
            }
            const uint64_t symTargetVa = static_cast<uint64_t>(symTargetSigned);
            const uint32_t word = readU32Le(text, offU);
            if (rel.kind == ObjRelocKind::AArch64_ADR_PREL_PG_HI21) {
                const auto pageDiffExp =
                    checkedSubI64(static_cast<int64_t>(symTargetVa & ~0xFFFULL),
                                  static_cast<int64_t>(placeVa & ~0xFFFULL), "AArch64 shared library ADRP page delta");
                if (!pageDiffExp) {
                    return std::unexpected(pageDiffExp.error());
                }
                const int64_t pageDelta = *pageDiffExp >> 12;
                if (pageDelta < -(1LL << 20) || pageDelta >= (1LL << 20)) {
                    return std::unexpected("AArch64 shared library ADRP page delta exceeds signed 21-bit range");
                }
                const uint32_t imm = static_cast<uint32_t>(pageDelta);
                patchU32Le(text, offU, (word & 0x9F00001FU) | ((imm & 0x3U) << 29U) | (((imm >> 2U) & 0x7FFFFU) << 5U));
            } else if (rel.kind == ObjRelocKind::AArch64_ADD_ABS_LO12_NC) {
                const uint32_t pageOff = static_cast<uint32_t>(symTargetVa & 0xFFFULL);
                patchU32Le(text, offU, (word & 0xFFC003FFU) | (pageOff << 10U));
            } else {
                const auto diffBytesExp = checkedSubI64(symTargetSigned, static_cast<int64_t>(placeVa),
                                                        "AArch64 shared library CALL26 displacement");
                if (!diffBytesExp) {
                    return std::unexpected(diffBytesExp.error());
                }
                const int64_t diffBytes = *diffBytesExp;
                if ((diffBytes & 3LL) != 0LL) {
                    return std::unexpected("AArch64 shared library CALL26 target is misaligned");
                }
                const int64_t diffInsns = diffBytes / 4LL;
                if (diffInsns < -(1LL << 25) || diffInsns >= (1LL << 25)) {
                    return std::unexpected("AArch64 shared library CALL26 target exceeds 26-bit range");
                }
                patchU32Le(text, offU, (word & 0xFC000000U) | (static_cast<uint32_t>(diffInsns) & 0x03FFFFFFU));
            }
        }
    }

    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(*totalSizeExp));

    // Elf64_Ehdr (64 bytes).
    out.push_back(0x7FU);
    out.push_back(static_cast<uint8_t>('E'));
    out.push_back(static_cast<uint8_t>('L'));
    out.push_back(static_cast<uint8_t>('F'));
    out.push_back(2U); // ELFCLASS64
    out.push_back(1U); // ELFDATA2LSB
    out.push_back(1U); // EV_CURRENT
    out.push_back(static_cast<uint8_t>(osAbi));
    for (int i = 0; i < 8; ++i) {
        out.push_back(0U);
    }
    pushU16Le(out, kEtDyn);
    pushU16Le(out, isArm64 ? kEmAArch64 : kEmX86_64);
    pushU32Le(out, 1U); // EV_CURRENT
    pushU64Le(out, 0ULL); // e_entry = 0 for shared library
    pushU64Le(out, kEhdrSize); // e_phoff
    pushU64Le(out, shoff); // e_shoff
    pushU32Le(out, 0U); // e_flags
    pushU16Le(out, static_cast<uint16_t>(kEhdrSize));
    pushU16Le(out, static_cast<uint16_t>(kPhdrSize));
    pushU16Le(out, phnum);
    pushU16Le(out, static_cast<uint16_t>(kShdrSize));
    pushU16Le(out, shnum);
    pushU16Le(out, secShstrtab);

    // Program Headers: RO LOAD, RX LOAD, RW LOAD, DYNAMIC, GNU_STACK, GNU_RELRO, optional FreeBSD PT_NOTE.
    pushElf64Phdr(out, kPtLoad, kPfR, 0ULL, 0ULL, roEnd, roEnd, pageSize);
    pushElf64Phdr(out, kPtLoad, kPfR | kPfX, rxOff, rxOff, rxLen, rxLen, pageSize);
    pushElf64Phdr(out, kPtLoad, kPfR | kPfW, rwOff, rwOff, rwFilesz, rwMemsz, pageSize);
    pushElf64Phdr(out, kPtDynamic, kPfR | kPfW, rwOff, rwOff, dynSize, dynSize, 8ULL);
    pushElf64Phdr(out, kPtGnuStack, kPfR | kPfW, 0ULL, 0ULL, 0ULL, 0ULL, 16ULL);
    pushElf64Phdr(out, kPtGnuRelro, kPfR, rwOff, rwOff, relroEndInRw, relroEndInRw, 1ULL);
    if (isFreeBsd) {
        pushElf64Phdr(out, kPtNote, kPfR, noteOff, noteOff, kFreeBsdAbiNoteSize, kFreeBsdAbiNoteSize, 4ULL);
    }

    if (isFreeBsd) {
        padTo(out, static_cast<size_t>(noteOff));
        pushU32Le(out, 8U);
        pushU32Le(out, 4U);
        pushU32Le(out, kNtFreeBsdAbiTag);
        pushFixedName(out, "FreeBSD", 8U);
        pushU32Le(out, kFreeBsdAbiVersion);
    }

    // .hash
    padTo(out, static_cast<size_t>(hashOff));
    pushU32Le(out, nbucketU32);
    pushU32Le(out, nchainU32);
    for (uint32_t b : buckets) {
        pushU32Le(out, b);
    }
    for (uint32_t c : chains) {
        pushU32Le(out, c);
    }

    // .dynsym
    padTo(out, static_cast<size_t>(dynsymOff));
    pushElf64Sym(out, 0U, 0U, kSttNotype, kShnUndef, 0ULL, 0ULL);
    for (size_t di = 0U; di < numDynSyms; ++di) {
        const auto& sym = payload.symbols[dynSymInputIdx[di]];
        uint16_t stShndx = kShnUndef;
        uint64_t stVal = 0ULL;
        uint8_t stType = kSttNotype;
        if (sym.section == ObjSection::Text) {
            stShndx = secText;
            stVal = textOff + sym.offset;
            stType = sym.isFunc ? kSttFunc : kSttObject;
        } else if (sym.section == ObjSection::Rodata) {
            stShndx = secRodata;
            stVal = rodataOff + sym.offset;
            stType = sym.isFunc ? kSttFunc : kSttObject;
        } else if (sym.section == ObjSection::Data) {
            stShndx = secData;
            stVal = dataOff + sym.offset;
            stType = sym.isFunc ? kSttFunc : kSttObject;
        } else if (sym.section == ObjSection::Bss) {
            stShndx = secBss;
            stVal = bssOff + sym.offset;
            stType = sym.isFunc ? kSttFunc : kSttObject;
        }
        pushElf64Sym(out, dynSymStrOffs[di], kStbGlobal, stType, stShndx, stVal, sym.size);
    }

    // .dynstr
    padTo(out, static_cast<size_t>(dynstrOff));
    out.insert(out.end(), dynstr.begin(), dynstr.end());

    // .rela.dyn
    if (hasImports) {
        padTo(out, static_cast<size_t>(relaOff));
        const uint32_t globDatType = isArm64 ? kRAArch64GlobDat : kRX86_64GlobDat;
        for (size_t i = 0U; i < numImports; ++i) {
            const uint64_t rOffset = gotOff + (static_cast<uint64_t>(i) * 8ULL);
            const uint64_t rInfo =
                (static_cast<uint64_t>(importDynSymIdx[i]) << 32U) | static_cast<uint64_t>(globDatType);
            pushU64Le(out, rOffset);
            pushU64Le(out, rInfo);
            pushU64Le(out, 0ULL);
        }
    }

    // .rodata
    if (hasRodata) {
        padTo(out, static_cast<size_t>(rodataOff));
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
    }

    // .text and optional .plt
    padTo(out, static_cast<size_t>(textOff));
    out.insert(out.end(), text.begin(), text.end());
    if (hasImports) {
        padTo(out, static_cast<size_t>(pltOff));
        out.insert(out.end(), pltBytes.begin(), pltBytes.end());
    }

    // RW segment: .dynamic, optional .got (zeroed), RELRO padding, optional .data.
    padTo(out, static_cast<size_t>(rwOff));
    if (hasSoname) {
        pushDynEntry(out, kDtSoname, sonameStrOff);
    }
    pushDynEntry(out, kDtHash, hashOff);
    pushDynEntry(out, kDtStrtab, dynstrOff);
    pushDynEntry(out, kDtSymtab, dynsymOff);
    pushDynEntry(out, kDtStrsz, dynstrLen);
    pushDynEntry(out, kDtSyment, kSymSize);
    if (hasImports) {
        pushDynEntry(out, kDtRela, relaOff);
        pushDynEntry(out, kDtRelasz, relaSize);
        pushDynEntry(out, kDtRelaent, kRelaSize);
    }
    pushDynEntry(out, kDtFlags, kDfBindNow);
    pushDynEntry(out, kDtFlags1, kDf1Now);
    pushDynEntry(out, kDtNull, 0ULL);

    padTo(out, static_cast<size_t>(dataOff));
    if (hasData) {
        out.insert(out.end(), payload.data.begin(), payload.data.end());
    }
    if (hasBss) {
        padTo(out, static_cast<size_t>(bssOff));
    }

    // .shstrtab and section header table.
    padTo(out, static_cast<size_t>(shstrOff));
    out.insert(out.end(), shstrtab.begin(), shstrtab.end());
    padTo(out, static_cast<size_t>(shoff));

    pushElf64Shdr(out, 0U, kShtNull, 0ULL, 0ULL, 0ULL, 0ULL, 0U, 0U, 0ULL, 0ULL);
    if (isFreeBsd) {
        pushElf64Shdr(out, *shnNoteExp, kShtNote, kShfAlloc, noteOff, noteOff, kFreeBsdAbiNoteSize, 0U, 0U, 4ULL, 0ULL);
    }
    pushElf64Shdr(out, *shnHashExp, kShtHash, kShfAlloc, hashOff, hashOff, hashSize, secDynsym, 0U, 4ULL, 4ULL);
    pushElf64Shdr(out, *shnDynsymExp, kShtDynsym, kShfAlloc, dynsymOff, dynsymOff, dynsymSize, secDynstr, 1U, 8ULL,
                  kSymSize);
    pushElf64Shdr(out, *shnDynstrExp, kShtStrtab, kShfAlloc, dynstrOff, dynstrOff, dynstrLen, 0U, 0U, 1ULL, 0ULL);
    if (hasImports) {
        pushElf64Shdr(out, *shnRelaDynExp, kShtRela, kShfAlloc, relaOff, relaOff, relaSize, secDynsym, 0U, 8ULL,
                      kRelaSize);
    }
    if (hasRodata) {
        pushElf64Shdr(out, *shnRodataExp, kShtProgbits, kShfAlloc, rodataOff, rodataOff, rodataLen, 0U, 0U, 16ULL,
                      0ULL);
    }
    pushElf64Shdr(out, *shnTextExp, kShtProgbits, kShfAlloc | kShfExecinstr, textOff, textOff, textLen, 0U, 0U, 16ULL,
                  0ULL);
    if (hasImports) {
        pushElf64Shdr(out, *shnPltExp, kShtProgbits, kShfAlloc | kShfExecinstr, pltOff, pltOff, pltSize, 0U, 0U, 16ULL,
                      pltEntrySize);
    }
    pushElf64Shdr(out, *shnDynamicExp, kShtDynamic, kShfAlloc | kShfWrite, rwOff, rwOff, dynSize, secDynstr, 0U, 8ULL,
                  16ULL);
    if (hasImports) {
        pushElf64Shdr(out, *shnGotExp, kShtProgbits, kShfAlloc | kShfWrite, gotOff, gotOff, gotSize, 0U, 0U, 8ULL,
                      8ULL);
    }
    if (hasData) {
        pushElf64Shdr(out, *shnDataExp, kShtProgbits, kShfAlloc | kShfWrite, dataOff, dataOff, dataLen, 0U, 0U, 8ULL,
                      0ULL);
    }
    if (hasBss) {
        pushElf64Shdr(out, *shnBssExp, kShtNobits, kShfAlloc | kShfWrite, bssOff, bssOff, bssLen, 0U, 0U, 8ULL, 0ULL);
    }
    pushElf64Shdr(out, *shnShstrtabExp, kShtStrtab, 0ULL, 0ULL, shstrOff, shstrLen, 0U, 0U, 1ULL, 0ULL);

    return out;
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
    const bool hasImports = !payload.externImportSyms.empty();
    const bool hasRw = !payload.data.empty() || payload.bssSize > 0U;

    // Group imported symbols across DLLs (multi-DLL PE IAT support).
    struct PeDllGroup
    {
        std::string dllName;
        std::vector<uint32_t> importIndices;
    };
    std::vector<PeDllGroup> dllGroups;
    if (hasImports) {
        std::vector<std::string> candidateDlls;
        std::unordered_set<std::string> seenLower;
        auto addCandidateDll = [&](std::string_view rawLib) -> int {
            const std::string norm = normalizePeDllName(rawLib);
            const std::string low = objFmtToLowerAscii(norm);
            if (seenLower.insert(low).second) {
                candidateDlls.push_back(norm);
                return static_cast<int>(candidateDlls.size() - 1U);
            }
            for (size_t i = 0; i < candidateDlls.size(); ++i) {
                if (objFmtToLowerAscii(candidateDlls[i]) == low) {
                    return static_cast<int>(i);
                }
            }
            return 0;
        };
        for (const auto& lib : payload.linkLibs) {
            (void)addCandidateDll(lib);
        }
        for (const auto& lib : payload.externImportLibs) {
            if (!lib.empty()) {
                (void)addCandidateDll(lib);
            }
        }
        bool needAutoCrt = false;
        bool needAutoK32 = false;
        for (size_t si = 0; si < payload.externImportSyms.size(); ++si) {
            const bool hasExplicit = si < payload.externImportLibs.size() && !payload.externImportLibs[si].empty();
            if (!hasExplicit) {
                if (isKnownWindowsKernel32Symbol(payload.externImportSyms[si])) {
                    needAutoK32 = true;
                } else if (isKnownWindowsCrtSymbol(payload.externImportSyms[si])) {
                    needAutoCrt = true;
                }
            }
        }
        if (needAutoK32 && !seenLower.contains("kernel32.dll")) {
            (void)addCandidateDll("kernel32.dll");
        }
        if (needAutoCrt && !seenLower.contains("msvcrt.dll") && !seenLower.contains("ucrtbase.dll")) {
            (void)addCandidateDll("msvcrt.dll");
        }
        if (candidateDlls.empty()) {
            (void)addCandidateDll("kernel32.dll");
        }
        auto findDllIdx = [&](std::string_view needleLower) -> int {
            for (size_t i = 0; i < candidateDlls.size(); ++i) {
                if (objFmtToLowerAscii(candidateDlls[i]) == needleLower) {
                    return static_cast<int>(i);
                }
            }
            return -1;
        };
        const int k32Idx = findDllIdx("kernel32.dll");
        int crtIdx = findDllIdx("msvcrt.dll");
        if (crtIdx < 0) {
            crtIdx = findDllIdx("ucrtbase.dll");
        }
        int fallbackIdx = 0;
        for (size_t i = 0; i < candidateDlls.size(); ++i) {
            const std::string low = objFmtToLowerAscii(candidateDlls[i]);
            if (low != "kernel32.dll" && low != "msvcrt.dll" && low != "ucrtbase.dll") {
                fallbackIdx = static_cast<int>(i);
                break;
            }
        }
        std::vector<std::vector<uint32_t>> buckets(candidateDlls.size());
        for (uint32_t si = 0; si < payload.externImportSyms.size(); ++si) {
            const std::string& sym = payload.externImportSyms[si];
            int targetDll = fallbackIdx;
            if (si < payload.externImportLibs.size() && !payload.externImportLibs[si].empty()) {
                const int explicitIdx =
                    findDllIdx(objFmtToLowerAscii(normalizePeDllName(payload.externImportLibs[si])));
                if (explicitIdx >= 0) {
                    targetDll = explicitIdx;
                }
            } else if (isKnownWindowsKernel32Symbol(sym) && k32Idx >= 0) {
                targetDll = k32Idx;
            } else if (isKnownWindowsCrtSymbol(sym) && crtIdx >= 0) {
                targetDll = crtIdx;
            }
            buckets[static_cast<size_t>(targetDll)].push_back(si);
        }
        for (size_t i = 0; i < candidateDlls.size(); ++i) {
            if (!buckets[i].empty()) {
                dllGroups.push_back(PeDllGroup{candidateDlls[i], std::move(buckets[i])});
            }
        }
    }

    uint16_t numSections = 1U;
    if (hasRdata) {
        ++numSections;
    }
    if (hasImports) {
        ++numSections;
    }
    if (hasRw) {
        ++numSections;
    }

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

    // Optional .idata section containing Import Directory Table, IAT, ILT, Hint/Name table, and DLL strings.
    uint32_t idataRva = 0U;
    uint32_t idataVirtualSize = 0U;
    uint32_t idataRawSize = 0U;
    uint32_t idataRawOff = 0U;
    uint32_t importDirRva = 0U;
    uint32_t importDirSize = 0U;
    uint32_t iatDirRva = 0U;
    uint32_t iatDirSize = 0U;
    std::vector<uint8_t> idataBytes;
    std::vector<uint32_t> symIatRva(payload.externImportSyms.size(), 0U);

    if (hasImports) {
        const auto idataRva64 = checkedAlignUpU64(lastEndRva, kSectionAlign);
        if (!idataRva64) {
            return std::unexpected(idataRva64.error());
        }
        const auto idataRvaExp = checkedU32(*idataRva64, "PE .idata RVA");
        if (!idataRvaExp) {
            return std::unexpected(idataRvaExp.error());
        }
        idataRva = *idataRvaExp;

        // Layout inside .idata:
        //   [0 .. importDirSize)     : IMAGE_IMPORT_DESCRIPTOR[dllGroups.size() + 1]
        //   [iatOff .. iltOff)       : IAT (8-byte thunks + 8-byte null per DLL)
        //   [iltOff .. hintsOff)     : ILT (8-byte thunks + 8-byte null per DLL)
        //   [hintsOff .. namesOff)   : IMAGE_IMPORT_BY_NAME entries (2-byte aligned)
        //   [namesOff .. end)        : NUL-terminated DLL name strings
        importDirRva = idataRva;
        importDirSize = static_cast<uint32_t>((dllGroups.size() + 1U) * 20U);
        const uint32_t iatOff = NativeUtil::alignUpU32(importDirSize, 8U);
        uint32_t totalThunks = 0U;
        for (const auto& grp : dllGroups) {
            totalThunks += static_cast<uint32_t>(grp.importIndices.size() + 1U);
        }
        const uint32_t iatBytes = totalThunks * 8U;
        const uint32_t iltOff = iatOff + iatBytes;
        const uint32_t hintsOff = iltOff + iatBytes;

        iatDirRva = idataRva + iatOff;
        iatDirSize = iatBytes;

        std::vector<uint8_t> hintsBlob;
        std::vector<uint32_t> symHintRva(payload.externImportSyms.size(), 0U);
        for (uint32_t si = 0; si < payload.externImportSyms.size(); ++si) {
            if ((hintsBlob.size() & 1U) != 0U) {
                hintsBlob.push_back(0U);
            }
            symHintRva[si] = idataRva + hintsOff + static_cast<uint32_t>(hintsBlob.size());
            pushU16Le(hintsBlob, 0U); // Hint
            const auto& nm = payload.externImportSyms[si];
            hintsBlob.insert(hintsBlob.end(), nm.begin(), nm.end());
            hintsBlob.push_back(0U);
        }
        if ((hintsBlob.size() & 1U) != 0U) {
            hintsBlob.push_back(0U);
        }
        const uint32_t dllNamesOff = hintsOff + static_cast<uint32_t>(hintsBlob.size());
        std::vector<uint8_t> dllNamesBlob;
        std::vector<uint32_t> dllNameRvas(dllGroups.size(), 0U);
        for (size_t gi = 0; gi < dllGroups.size(); ++gi) {
            dllNameRvas[gi] = idataRva + dllNamesOff + static_cast<uint32_t>(dllNamesBlob.size());
            const auto& dn = dllGroups[gi].dllName;
            dllNamesBlob.insert(dllNamesBlob.end(), dn.begin(), dn.end());
            dllNamesBlob.push_back(0U);
        }

        const uint32_t totalIdata = dllNamesOff + static_cast<uint32_t>(dllNamesBlob.size());
        idataBytes.assign(totalIdata, 0U);

        uint32_t curThunkOff = 0U;
        for (size_t gi = 0; gi < dllGroups.size(); ++gi) {
            const uint32_t descOff = static_cast<uint32_t>(gi * 20U);
            const uint32_t grpIltRva = idataRva + iltOff + curThunkOff;
            const uint32_t grpIatRva = idataRva + iatOff + curThunkOff;
            patchU32Le(idataBytes, descOff + 0U, grpIltRva); // OriginalFirstThunk
            patchU32Le(idataBytes, descOff + 4U, 0U); // TimeDateStamp
            patchU32Le(idataBytes, descOff + 8U, 0U); // ForwarderChain
            patchU32Le(idataBytes, descOff + 12U, dllNameRvas[gi]); // Name RVA
            patchU32Le(idataBytes, descOff + 16U, grpIatRva); // FirstThunk

            for (uint32_t si : dllGroups[gi].importIndices) {
                symIatRva[si] = idataRva + iatOff + curThunkOff;
                patchU64Le(idataBytes, iatOff + curThunkOff, symHintRva[si]);
                patchU64Le(idataBytes, iltOff + curThunkOff, symHintRva[si]);
                curThunkOff += 8U;
            }
            curThunkOff += 8U; // Null terminator thunk
        }
        std::memcpy(idataBytes.data() + hintsOff, hintsBlob.data(), hintsBlob.size());
        std::memcpy(idataBytes.data() + dllNamesOff, dllNamesBlob.data(), dllNamesBlob.size());

        idataVirtualSize = static_cast<uint32_t>(idataBytes.size());
        const auto idataRawSize64 = checkedAlignUpU64(idataVirtualSize, kFileAlign);
        if (!idataRawSize64) {
            return std::unexpected(idataRawSize64.error());
        }
        const auto idataRawSizeExp = checkedU32(*idataRawSize64, "PE .idata SizeOfRawData");
        const auto idataRawOffExp = checkedU32(lastRawEnd, "PE .idata PointerToRawData");
        if (!idataRawSizeExp || !idataRawOffExp) {
            return std::unexpected("PE .idata offset overflow");
        }
        idataRawSize = *idataRawSizeExp;
        idataRawOff = *idataRawOffExp;
        lastEndRva = static_cast<uint64_t>(idataRva) + idataVirtualSize;
        lastRawEnd = static_cast<uint64_t>(idataRawOff) + idataRawSize;
    }

    // Optional .data / .bss section.
    uint32_t rwRva = 0U;
    uint32_t rwVirtualSize = 0U;
    uint32_t rwRawSize = 0U;
    uint32_t rwRawOff = 0U;
    const uint64_t rwMemSize = payload.data.size() + payload.bssSize;
    if (hasRw) {
        const auto rwRva64 = checkedAlignUpU64(lastEndRva, kSectionAlign);
        if (!rwRva64) {
            return std::unexpected(rwRva64.error());
        }
        const auto rwRvaExp = checkedU32(*rwRva64, "PE .bss RVA");
        const auto rwVSizeExp = checkedU32(rwMemSize, "PE .bss VirtualSize");
        if (!rwRvaExp || !rwVSizeExp) {
            return std::unexpected("PE .bss size overflow");
        }
        rwRva = *rwRvaExp;
        rwVirtualSize = *rwVSizeExp;
        if (!payload.data.empty()) {
            const auto rwRawSize64 = checkedAlignUpU64(payload.data.size(), kFileAlign);
            if (!rwRawSize64) {
                return std::unexpected(rwRawSize64.error());
            }
            const auto rwRawSizeExp = checkedU32(*rwRawSize64, "PE .data SizeOfRawData");
            const auto rwRawOffExp = checkedU32(lastRawEnd, "PE .data PointerToRawData");
            if (!rwRawSizeExp || !rwRawOffExp) {
                return std::unexpected("PE .data offset overflow");
            }
            rwRawSize = *rwRawSizeExp;
            rwRawOff = *rwRawOffExp;
            lastRawEnd = static_cast<uint64_t>(rwRawOff) + rwRawSize;
        }
        lastEndRva = static_cast<uint64_t>(rwRva) + rwVirtualSize;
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
    if (auto ok = patchX86RodataFixups(text, payload.x86RwFixups, kImageBase + textRva, kImageBase + rwRva, rwMemSize);
        !ok) {
        return std::unexpected(ok.error());
    }
    for (const auto& fx : payload.externCallFixups) {
        if (fx.importIndex >= symIatRva.size() || symIatRva[fx.importIndex] == 0U
            || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()
            || static_cast<uint64_t>(fx.nextIpOffset) > text.size()) {
            return std::unexpected("PE extern IAT call fixup out of bounds");
        }
        const int64_t disp =
            static_cast<int64_t>(symIatRva[fx.importIndex]) - static_cast<int64_t>(textRva + fx.nextIpOffset);
        if (disp < std::numeric_limits<int32_t>::min() || disp > std::numeric_limits<int32_t>::max()) {
            return std::unexpected("PE IAT call displacement out of 32-bit range");
        }
        patchU32Le(text, fx.patchOffset, static_cast<uint32_t>(static_cast<int32_t>(disp)));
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
    pushU32Le(out, rdataRawSize + idataRawSize + rwRawSize);
    pushU32Le(out, hasRw && payload.data.empty() ? rwVirtualSize : 0U);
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
        if (i == 1 && hasImports) {
            pushU32Le(out, importDirRva);
            pushU32Le(out, importDirSize);
        } else if (i == 12 && hasImports) {
            pushU32Le(out, iatDirRva);
            pushU32Le(out, iatDirSize);
        } else {
            pushU64Le(out, 0ULL);
        }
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

    if (hasImports) {
        pushFixedName(out, ".idata", 8U);
        pushU32Le(out, idataVirtualSize);
        pushU32Le(out, idataRva);
        pushU32Le(out, idataRawSize);
        pushU32Le(out, idataRawOff);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU16Le(out, 0U);
        pushU16Le(out, 0U);
        pushU32Le(out, 0xC0000040U); // CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE
    }

    if (hasRw) {
        pushFixedName(out, payload.data.empty() ? ".bss" : ".data", 8U);
        pushU32Le(out, rwVirtualSize);
        pushU32Le(out, rwRva);
        pushU32Le(out, rwRawSize);
        pushU32Le(out, rwRawOff);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU16Le(out, 0U);
        pushU16Le(out, 0U);
        pushU32Le(out, payload.data.empty() ? 0xC0000080U : 0xC0000040U);
    }

    padTo(out, textRawOff);
    out.insert(out.end(), text.begin(), text.end());
    padTo(out, static_cast<size_t>(textRawOff) + textRawSize);

    if (hasRdata) {
        padTo(out, rdataRawOff);
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
        padTo(out, static_cast<size_t>(rdataRawOff) + rdataRawSize);
    }

    if (hasImports) {
        padTo(out, idataRawOff);
        out.insert(out.end(), idataBytes.begin(), idataBytes.end());
        padTo(out, static_cast<size_t>(idataRawOff) + idataRawSize);
    }

    if (hasRw && !payload.data.empty()) {
        padTo(out, rwRawOff);
        out.insert(out.end(), payload.data.begin(), payload.data.end());
        padTo(out, static_cast<size_t>(rwRawOff) + rwRawSize);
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
    if (payload.text.empty()) {
        return std::unexpected("cannot build COFF object with empty text");
    }
    const size_t totalRelocs =
        payload.x86RodataFixups.size() + payload.x86RwFixups.size() + payload.externCallFixups.size();
    if (totalRelocs > 0xFFFFU) {
        return std::unexpected("COFF .text relocation count exceeds 16-bit limit");
    }

    constexpr uint16_t kMachineAmd64 = 0x8664U;
    constexpr uint16_t kRelAmd64Rel32 = 0x0004U;

    const bool hasRdata = !payload.rodata.empty();
    const bool hasRw = !payload.data.empty() || payload.bssSize > 0U;
    if (!payload.x86RodataFixups.empty() && !hasRdata) {
        return std::unexpected("COFF .rodata fixup references empty .rdata section");
    }
    if (!payload.x86RwFixups.empty() && !hasRw) {
        return std::unexpected("COFF .bss/.data fixup references empty RW section");
    }

    uint16_t numSections = 1U;
    uint16_t rdataSecNum = 0U;
    uint16_t rwSecNum = 0U;
    uint32_t rdataSymIdx = 0U;
    uint32_t rwSymIdx = 0U;
    if (hasRdata) {
        rdataSecNum = ++numSections;
        rdataSymIdx = static_cast<uint32_t>(rdataSecNum - 1U);
    }
    if (hasRw) {
        rwSecNum = ++numSections;
        rwSymIdx = static_cast<uint32_t>(rwSecNum - 1U);
    }

    const uint64_t textRawOff64 = 20ULL + (static_cast<uint64_t>(numSections) * 40ULL);
    const auto textRawSizeExp = checkedU32(payload.text.size(), "COFF .text SizeOfRawData");
    if (!textRawSizeExp) {
        return std::unexpected(textRawSizeExp.error());
    }
    const uint32_t textRawOff = static_cast<uint32_t>(textRawOff64);
    const uint32_t textRawSize = *textRawSizeExp;

    // Build symbol indices: [section syms] [defined syms] [extern undef syms].
    const uint32_t sectionSymCount = static_cast<uint32_t>(numSections);
    const uint32_t firstExternSymIdx = sectionSymCount + static_cast<uint32_t>(payload.symbols.size());
    const auto totalSymCountExp =
        checkedU32(static_cast<uint64_t>(firstExternSymIdx) + payload.externImportSyms.size(), "COFF NumberOfSymbols");
    if (!totalSymCountExp) {
        return std::unexpected(totalSymCountExp.error());
    }
    const uint32_t totalSymCount = *totalSymCountExp;

    // Validate fixups and build COFF IMAGE_RELOCATION records.
    struct CoffRelocEntry
    {
        uint32_t vaddr = 0;
        uint32_t symIdx = 0;
        uint16_t type = 0;
    };
    std::vector<uint8_t> text = payload.text;
    std::vector<CoffRelocEntry> relocs;
    relocs.reserve(totalRelocs);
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
        relocs.push_back(CoffRelocEntry{fx.patchOffset, rdataSymIdx, static_cast<uint16_t>(kRelAmd64Rel32 + delta)});
        patchU32Le(text, fx.patchOffset, fx.rodataOffset);
    }
    const uint64_t rwSize = payload.data.size() + payload.bssSize;
    for (const auto& fx : payload.x86RwFixups) {
        if (fx.rodataOffset > rwSize || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()
            || static_cast<uint64_t>(fx.nextIpOffset) > text.size()
            || static_cast<uint64_t>(fx.nextIpOffset) < static_cast<uint64_t>(fx.patchOffset) + 4ULL) {
            return std::unexpected("COFF .bss/.data relocation is out of bounds");
        }
        const uint64_t delta = static_cast<uint64_t>(fx.nextIpOffset) - (static_cast<uint64_t>(fx.patchOffset) + 4ULL);
        if (delta > 5ULL) {
            return std::unexpected("COFF RW REL32 relocation trailing immediate exceeds 5 bytes");
        }
        relocs.push_back(CoffRelocEntry{fx.patchOffset, rwSymIdx, static_cast<uint16_t>(kRelAmd64Rel32 + delta)});
        patchU32Le(text, fx.patchOffset, fx.rodataOffset);
    }
    for (const auto& fx : payload.externCallFixups) {
        if (fx.importIndex >= payload.externImportSyms.size()
            || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()
            || static_cast<uint64_t>(fx.nextIpOffset) != static_cast<uint64_t>(fx.patchOffset) + 4ULL) {
            return std::unexpected("COFF extern call relocation is out of bounds");
        }
        relocs.push_back(CoffRelocEntry{fx.patchOffset, firstExternSymIdx + fx.importIndex, kRelAmd64Rel32});
        patchU32Le(text, fx.patchOffset, 0U);
    }

    const uint64_t relocBytes = static_cast<uint64_t>(relocs.size()) * 10ULL;
    const uint64_t textRelocOff64 = relocs.empty() ? 0ULL : (textRawOff64 + textRawSize);
    uint64_t cursor = textRawOff64 + textRawSize + relocBytes;

    uint32_t rdataRawOff = 0U;
    uint32_t rdataRawSize = 0U;
    if (hasRdata) {
        const auto roOff64 = checkedAlignUpU64(cursor, 16ULL);
        if (!roOff64) {
            return std::unexpected(roOff64.error());
        }
        const auto roSizeExp = checkedU32(payload.rodata.size(), "COFF .rdata SizeOfRawData");
        const auto roOffExp = checkedU32(*roOff64, "COFF .rdata PointerToRawData");
        if (!roSizeExp || !roOffExp) {
            return std::unexpected("COFF .rdata offset overflow");
        }
        rdataRawOff = *roOffExp;
        rdataRawSize = *roSizeExp;
        cursor = *roOff64 + rdataRawSize;
    }

    uint32_t rwRawOff = 0U;
    uint32_t rwRawSize = 0U;
    const bool rwIsBssOnly = hasRw && payload.data.empty();
    if (hasRw) {
        const auto rwSzExp = checkedU32(rwSize, "COFF .bss/.data SizeOfRawData");
        if (!rwSzExp) {
            return std::unexpected(rwSzExp.error());
        }
        rwRawSize = *rwSzExp;
        if (!rwIsBssOnly) {
            const auto rwOff64 = checkedAlignUpU64(cursor, 16ULL);
            if (!rwOff64) {
                return std::unexpected(rwOff64.error());
            }
            const auto rwOffExp = checkedU32(*rwOff64, "COFF .data PointerToRawData");
            if (!rwOffExp) {
                return std::unexpected(rwOffExp.error());
            }
            rwRawOff = *rwOffExp;
            cursor = *rwOff64 + rwRawSize;
        }
    }

    const auto textRelocOffExp = checkedU32(textRelocOff64, "COFF .text PointerToRelocations");
    if (!textRelocOffExp) {
        return std::unexpected(textRelocOffExp.error());
    }
    const uint32_t textRelocOff = *textRelocOffExp;

    const auto symtabOff64 = checkedAlignUpU64(cursor, 4ULL);
    if (!symtabOff64) {
        return std::unexpected(symtabOff64.error());
    }
    const auto symtabOffExp = checkedU32(*symtabOff64, "COFF PointerToSymbolTable");
    if (!symtabOffExp) {
        return std::unexpected(symtabOffExp.error());
    }
    const uint32_t symtabOff = *symtabOffExp;

    std::vector<uint8_t> strtab;
    pushU32Le(strtab, 4U);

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
        if (auto ok = pushCoffSym(".rdata", 0U, static_cast<int16_t>(rdataSecNum), 0U, 3U); !ok) {
            return std::unexpected(ok.error());
        }
    }
    if (hasRw) {
        if (auto ok = pushCoffSym(rwIsBssOnly ? ".bss" : ".data", 0U, static_cast<int16_t>(rwSecNum), 0U, 3U); !ok) {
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
    for (const auto& extName : payload.externImportSyms) {
        if (auto ok = pushCoffSym(extName, 0U, 0, 0x0020U, 2U); !ok) {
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
    pushU16Le(out, static_cast<uint16_t>(relocs.size()));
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

    if (hasRw) {
        pushFixedName(out, rwIsBssOnly ? ".bss" : ".data", 8U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, rwRawSize);
        pushU32Le(out, rwRawOff);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU16Le(out, 0U);
        pushU16Le(out, 0U);
        pushU32Le(out, rwIsBssOnly ? 0xC0500080U : 0xC0500040U);
    }

    padTo(out, textRawOff);
    out.insert(out.end(), text.begin(), text.end());

    // IMAGE_RELOCATION entries (10 bytes each).
    for (const auto& r : relocs) {
        pushU32Le(out, r.vaddr);
        pushU32Le(out, r.symIdx);
        pushU16Le(out, r.type);
    }

    if (hasRdata) {
        padTo(out, rdataRawOff);
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
    }
    if (hasRw && !rwIsBssOnly) {
        padTo(out, rwRawOff);
        out.insert(out.end(), payload.data.begin(), payload.data.end());
        if (payload.bssSize > 0ULL) {
            out.insert(out.end(), static_cast<size_t>(payload.bssSize), 0U);
        }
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
    constexpr uint32_t kLcSymtab = 0x02U;
    constexpr uint32_t kLcDysymtab = 0x0BU;
    constexpr uint32_t kLcLoadDylib = 0x0CU;
    constexpr uint32_t kLcLoadDylinker = 0x0EU;
    constexpr uint32_t kLcSegment64 = 0x19U;
    constexpr uint32_t kLcBuildVersion = 0x32U;
    constexpr uint32_t kLcRpath = 0x8000001CU;
    constexpr uint32_t kLcDyldInfoOnly = 0x80000022U;
    constexpr uint32_t kLcMain = 0x80000028U;
    constexpr uint32_t kVmProtR = 1U;
    constexpr uint32_t kVmProtW = 2U;
    constexpr uint32_t kVmProtX = 4U;
    constexpr uint32_t kSecAttrPureInstr = 0x80000400U;
    constexpr uint32_t kSecSymbolStubs = 0x80000408U;
    constexpr uint32_t kSecNonLazySymPtrs = 0x00000006U;
    constexpr uint32_t kSecZerofill = 0x00000001U;
    constexpr uint64_t kTextBaseVmaddr = 0x100000000ULL;

    const std::string dyldPath = payload.dynamicLinker.empty() ? std::string("/usr/lib/dyld") : payload.dynamicLinker;
    std::vector<std::string> dylibPaths;
    dylibPaths.push_back("/usr/lib/libSystem.B.dylib");
    std::unordered_set<std::string> seenDylibs;
    seenDylibs.insert(dylibPaths[0]);
    for (const auto& rawLib : payload.linkLibs) {
        const std::string p = normalizeMachODylibPath(rawLib);
        if (seenDylibs.insert(p).second) {
            dylibPaths.push_back(p);
        }
    }
    for (const auto& rawLib : payload.externImportLibs) {
        if (!rawLib.empty()) {
            const std::string p = normalizeMachODylibPath(rawLib);
            if (seenDylibs.insert(p).second) {
                dylibPaths.push_back(p);
            }
        }
    }

    const bool isArm64 = (payload.arch == ObjArch::AArch64);
    const uint64_t pageSize = isArm64 ? 0x4000ULL : 0x1000ULL;
    const bool hasRodata = !payload.rodata.empty();
    const bool hasImports = !payload.externImportSyms.empty();
    const bool hasData = !payload.data.empty();
    const bool hasBss = payload.bssSize > 0U;
    const bool hasRw = hasData || hasBss;
    const bool hasDataSeg = hasImports || hasRw;
    const size_t symCount = payload.externImportSyms.size();
    const uint32_t stubEntrySize = isArm64 ? 12U : 6U;

    const uint32_t textNSects = 1U + (hasImports ? 1U : 0U) + (hasRodata ? 1U : 0U);
    const uint32_t dataNSects = (hasImports ? 1U : 0U) + (hasData ? 1U : 0U) + (hasBss ? 1U : 0U);

    const uint32_t pagezeroCmdSize = 72U;
    const uint32_t textCmdSize = 72U + (textNSects * 80U);
    const uint32_t dataCmdSize = hasDataSeg ? (72U + (dataNSects * 80U)) : 0U;
    const uint32_t linkeditCmdSize = hasImports ? 72U : 0U;
    const uint32_t dyldInfoCmdSize = hasImports ? 48U : 0U;
    const uint32_t symtabCmdSize = hasImports ? 24U : 0U;
    const uint32_t dysymtabCmdSize = hasImports ? 80U : 0U;
    const uint32_t dylinkerCmdSize = NativeUtil::alignUpU32(12U + static_cast<uint32_t>(dyldPath.size()) + 1U, 8U);
    const uint32_t buildVerCmdSize = 24U;
    const uint32_t mainCmdSize = 24U;

    uint32_t allDylibCmdSize = 0U;
    std::vector<uint32_t> dylibCmdSizes;
    dylibCmdSizes.reserve(dylibPaths.size());
    for (const auto& dp : dylibPaths) {
        const uint32_t sz = NativeUtil::alignUpU32(24U + static_cast<uint32_t>(dp.size()) + 1U, 8U);
        dylibCmdSizes.push_back(sz);
        allDylibCmdSize += sz;
    }
    uint32_t allRpathCmdSize = 0U;
    std::vector<uint32_t> rpathCmdSizes;
    rpathCmdSizes.reserve(payload.rpaths.size());
    for (const auto& rp : payload.rpaths) {
        const uint32_t sz = NativeUtil::alignUpU32(12U + static_cast<uint32_t>(rp.size()) + 1U, 8U);
        rpathCmdSizes.push_back(sz);
        allRpathCmdSize += sz;
    }

    const uint32_t ncmds = 5U + static_cast<uint32_t>(dylibPaths.size()) + static_cast<uint32_t>(payload.rpaths.size())
        + (hasDataSeg ? 1U : 0U) + (hasImports ? 4U : 0U);
    const uint32_t sizeofcmds = pagezeroCmdSize + textCmdSize + dataCmdSize + linkeditCmdSize + dyldInfoCmdSize
        + symtabCmdSize + dysymtabCmdSize + dylinkerCmdSize + buildVerCmdSize + allDylibCmdSize + allRpathCmdSize
        + mainCmdSize;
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
    uint64_t contentEnd = static_cast<uint64_t>(textFileOff) + payload.text.size();

    uint32_t stubsFileOff = 0U;
    uint64_t stubsVmaddr = 0ULL;
    const uint64_t stubsSize = static_cast<uint64_t>(symCount) * stubEntrySize;
    if (hasImports) {
        const auto stOff64 = checkedAlignUpU64(contentEnd, 16ULL);
        if (!stOff64) {
            return std::unexpected(stOff64.error());
        }
        const auto stOffU32 = checkedU32(*stOff64, "Mach-O __stubs file offset");
        if (!stOffU32) {
            return std::unexpected(stOffU32.error());
        }
        stubsFileOff = *stOffU32;
        stubsVmaddr = kTextBaseVmaddr + stubsFileOff;
        contentEnd = static_cast<uint64_t>(stubsFileOff) + stubsSize;
    }

    uint32_t rodataFileOff = 0U;
    uint64_t rodataVmaddr = 0ULL;
    if (hasRodata) {
        const auto roOff64 = checkedAlignUpU64(contentEnd, 16ULL);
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

    // Optional __DATA segment layout: __got, __data, __bss.
    uint64_t dataSegVmaddr = kTextBaseVmaddr + textSegSize;
    uint64_t dataSegFileOff = textSegSize;
    uint64_t dataSegFileSize = 0ULL;
    uint64_t dataSegVmSize = 0ULL;
    uint64_t gotVmaddr = 0ULL;
    uint32_t gotFileOff = 0U;
    const uint64_t gotSize = static_cast<uint64_t>(symCount) * 8ULL;
    uint64_t dataSecVmaddr = 0ULL;
    uint32_t dataSecFileOff = 0U;
    uint64_t bssSecVmaddr = 0ULL;
    uint64_t rwUserBaseVmaddr = 0ULL;

    if (hasDataSeg) {
        uint64_t dCur = 0ULL;
        if (hasImports) {
            gotVmaddr = dataSegVmaddr;
            gotFileOff = static_cast<uint32_t>(dataSegFileOff);
            dCur += gotSize;
        }
        if (hasData) {
            auto dOff = checkedAlignUpU64(dCur, 16ULL);
            if (!dOff) {
                return std::unexpected(dOff.error());
            }
            dataSecVmaddr = dataSegVmaddr + *dOff;
            dataSecFileOff = static_cast<uint32_t>(dataSegFileOff + *dOff);
            rwUserBaseVmaddr = dataSecVmaddr;
            dCur = *dOff + payload.data.size();
        }
        const uint64_t rawDataBytes = dCur;
        if (rawDataBytes > 0ULL) {
            auto fsExp = checkedAlignUpU64(rawDataBytes, pageSize);
            if (!fsExp) {
                return std::unexpected(fsExp.error());
            }
            dataSegFileSize = *fsExp;
        }
        if (hasBss) {
            // Keep .bss contiguous immediately after .data when .data is present so rwFixups need no alignment delta.
            uint64_t bOff = dCur;
            if (!hasData) {
                auto bOffExp = checkedAlignUpU64(dCur, 16ULL);
                if (!bOffExp) {
                    return std::unexpected(bOffExp.error());
                }
                bOff = *bOffExp;
            }
            bssSecVmaddr = dataSegVmaddr + bOff;
            if (!hasData) {
                rwUserBaseVmaddr = bssSecVmaddr;
            }
            dCur = bOff + payload.bssSize;
        }
        auto vsExp = checkedAlignUpU64(std::max(dCur, dataSegFileSize), pageSize);
        if (!vsExp) {
            return std::unexpected(vsExp.error());
        }
        dataSegVmSize = *vsExp;
    }

    // Build __TEXT,__stubs machine code targeting __DATA,__got slots.
    std::vector<uint8_t> stubsBytes;
    stubsBytes.reserve(static_cast<size_t>(stubsSize));
    for (size_t i = 0; i < symCount; ++i) {
        const uint64_t stubVa = stubsVmaddr + (static_cast<uint64_t>(i) * stubEntrySize);
        const uint64_t slotVa = gotVmaddr + (static_cast<uint64_t>(i) * 8ULL);
        if (isArm64) {
            const int64_t pageDelta =
                (static_cast<int64_t>(slotVa & ~0xFFFULL) - static_cast<int64_t>(stubVa & ~0xFFFULL)) >> 12;
            if (pageDelta < -(1LL << 20) || pageDelta >= (1LL << 20)) {
                return std::unexpected("Mach-O ARM64 stub ADRP page delta out of range");
            }
            const uint32_t imm = static_cast<uint32_t>(pageDelta);
            const uint32_t adrpWord = 0x90000010U | ((imm & 0x3U) << 29U) | (((imm >> 2U) & 0x7FFFFU) << 5U);
            const uint32_t pageOff = static_cast<uint32_t>(slotVa & 0xFFFULL);
            const uint32_t ldrWord = 0xF9400210U | ((pageOff >> 3U) << 10U);
            pushU32Le(stubsBytes, adrpWord); // adrp x16, got_slot@PAGE
            pushU32Le(stubsBytes, ldrWord); // ldr x16, [x16, got_slot@PAGEOFF]
            pushU32Le(stubsBytes, 0xD61F0200U); // br x16
        } else {
            const int64_t disp = static_cast<int64_t>(slotVa) - static_cast<int64_t>(stubVa + 6ULL);
            if (disp < std::numeric_limits<int32_t>::min() || disp > std::numeric_limits<int32_t>::max()) {
                return std::unexpected("Mach-O x86-64 stub GOT displacement out of range");
            }
            stubsBytes.push_back(0xFFU);
            stubsBytes.push_back(0x25U);
            pushU32Le(stubsBytes, static_cast<uint32_t>(static_cast<int32_t>(disp)));
        }
    }

    // Build __LINKEDIT contents when imports are present: dyld bind info + symtab + indirect symtab + strtab.
    std::vector<uint8_t> bindInfo;
    std::vector<uint8_t> symtabBytes;
    std::vector<uint8_t> indirectSymBytes;
    std::vector<uint8_t> strtabBytes;
    uint32_t bindFileOff = 0U;
    uint32_t symtabFileOff = 0U;
    uint32_t indirectSymFileOff = 0U;
    uint32_t strtabFileOff = 0U;
    uint64_t linkeditVmaddr = dataSegVmaddr + dataSegVmSize;
    uint64_t linkeditFileOff = dataSegFileOff + dataSegFileSize;
    uint64_t linkeditFileSize = 0ULL;
    uint64_t linkeditVmSize = 0ULL;

    if (hasImports) {
        strtabBytes.push_back(0U);
        auto findDylibOrdinal = [&](std::string_view rawLib) -> uint32_t {
            if (rawLib.empty()) {
                return 0U;
            }
            const std::string norm = normalizeMachODylibPath(rawLib);
            for (size_t di = 0; di < dylibPaths.size(); ++di) {
                if (dylibPaths[di] == norm) {
                    return static_cast<uint32_t>(di + 1U);
                }
            }
            return 0U;
        };
        for (size_t i = 0; i < symCount; ++i) {
            const std::string mangled = "_" + payload.externImportSyms[i];
            uint32_t ord = 0U;
            if (i < payload.externImportLibs.size() && !payload.externImportLibs[i].empty()) {
                ord = findDylibOrdinal(payload.externImportLibs[i]);
            }
            if (ord == 0U && dylibPaths.size() == 1U) {
                ord = 1U;
            }
            const bool useFlatLookup = (ord == 0U);
            // Dyld bind opcode sequence for __DATA,__got[i].
            if (useFlatLookup) {
                bindInfo.push_back(0x3EU); // BIND_OPCODE_SET_DYLIB_SPECIAL_IMM | (BIND_SPECIAL_DYLIB_FLAT_LOOKUP & 0xF)
            } else if (ord <= 15U) {
                bindInfo.push_back(static_cast<uint8_t>(0x10U | ord)); // BIND_OPCODE_SET_DYLIB_ORDINAL_IMM
            } else {
                bindInfo.push_back(0x20U); // BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB
                objFmtPushUleb128(bindInfo, ord);
            }
            bindInfo.push_back(0x40U); // BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM (flags=0)
            bindInfo.insert(bindInfo.end(), mangled.begin(), mangled.end());
            bindInfo.push_back(0U);
            bindInfo.push_back(0x51U); // BIND_OPCODE_SET_TYPE_IMM | BIND_TYPE_POINTER
            bindInfo.push_back(0x72U); // BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | seg 2 (__DATA)
            objFmtPushUleb128(bindInfo, static_cast<uint64_t>(i) * 8ULL);
            bindInfo.push_back(0x90U); // BIND_OPCODE_DO_BIND

            const uint32_t strx = static_cast<uint32_t>(strtabBytes.size());
            strtabBytes.insert(strtabBytes.end(), mangled.begin(), mangled.end());
            strtabBytes.push_back(0U);
            pushU32Le(symtabBytes, strx);
            symtabBytes.push_back(0x01U); // N_UNDF | N_EXT
            symtabBytes.push_back(0U); // NO_SECT
            const uint16_t descOrd = useFlatLookup ? 0xFE00U : static_cast<uint16_t>(static_cast<uint16_t>(ord) << 8U);
            pushU16Le(symtabBytes, descOrd);
            pushU64Le(symtabBytes, 0ULL);
        }
        // Indirect symbol table: first symCount entries for __stubs, next symCount entries for __got.
        for (size_t i = 0; i < symCount; ++i) {
            pushU32Le(indirectSymBytes, static_cast<uint32_t>(i));
        }
        for (size_t i = 0; i < symCount; ++i) {
            pushU32Le(indirectSymBytes, static_cast<uint32_t>(i));
        }
        bindInfo.push_back(0x00U); // BIND_OPCODE_DONE
        while ((bindInfo.size() % 8U) != 0U) {
            bindInfo.push_back(0U);
        }
        while ((indirectSymBytes.size() % 8U) != 0U) {
            indirectSymBytes.push_back(0U);
        }
        while ((strtabBytes.size() % 8U) != 0U) {
            strtabBytes.push_back(0U);
        }
        bindFileOff = static_cast<uint32_t>(linkeditFileOff);
        symtabFileOff = bindFileOff + static_cast<uint32_t>(bindInfo.size());
        indirectSymFileOff = symtabFileOff + static_cast<uint32_t>(symtabBytes.size());
        strtabFileOff = indirectSymFileOff + static_cast<uint32_t>(indirectSymBytes.size());
        linkeditFileSize = bindInfo.size() + symtabBytes.size() + indirectSymBytes.size() + strtabBytes.size();
        auto lvExp = checkedAlignUpU64(linkeditFileSize, pageSize);
        if (!lvExp) {
            return std::unexpected(lvExp.error());
        }
        linkeditVmSize = *lvExp;
    }

    // Patch .rodata, .bss/.data, and extern calls in __TEXT,__text.
    std::vector<uint8_t> text = payload.text;
    const uint64_t rwUserSize = payload.data.size() + payload.bssSize;
    if (isArm64) {
        if (auto ok = patchArm64RodataFixups(text, payload.arm64RodataFixups, textVmaddr, rodataVmaddr,
                                             payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
        if (auto ok = patchArm64RodataFixups(text, payload.arm64RwFixups, textVmaddr, rwUserBaseVmaddr, rwUserSize);
            !ok) {
            return std::unexpected(ok.error());
        }
        for (const auto& fx : payload.externCallFixups) {
            if (fx.importIndex >= symCount || (fx.patchOffset & 3U) != 0U
                || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()) {
                return std::unexpected("Mach-O ARM64 extern call fixup out of bounds");
            }
            const uint64_t placeVa = textVmaddr + fx.patchOffset;
            const uint64_t targetVa = stubsVmaddr + (static_cast<uint64_t>(fx.importIndex) * stubEntrySize);
            const int64_t diffBytes = static_cast<int64_t>(targetVa) - static_cast<int64_t>(placeVa);
            const int64_t diffInsns = diffBytes / 4LL;
            if ((diffBytes & 3LL) != 0LL || diffInsns < -(1LL << 25) || diffInsns >= (1LL << 25)) {
                return std::unexpected("Mach-O ARM64 stub BL target out of range");
            }
            const uint32_t word = readU32Le(text, fx.patchOffset);
            patchU32Le(text, fx.patchOffset, (word & 0xFC000000U) | (static_cast<uint32_t>(diffInsns) & 0x03FFFFFFU));
        }
    } else {
        if (auto ok =
                patchX86RodataFixups(text, payload.x86RodataFixups, textVmaddr, rodataVmaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
        if (auto ok = patchX86RodataFixups(text, payload.x86RwFixups, textVmaddr, rwUserBaseVmaddr, rwUserSize); !ok) {
            return std::unexpected(ok.error());
        }
        for (const auto& fx : payload.externCallFixups) {
            if (fx.importIndex >= symCount || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()
                || static_cast<uint64_t>(fx.nextIpOffset) > text.size()) {
                return std::unexpected("Mach-O x86-64 extern call fixup out of bounds");
            }
            const uint64_t nextVa = textVmaddr + fx.nextIpOffset;
            const uint64_t targetVa = stubsVmaddr + (static_cast<uint64_t>(fx.importIndex) * stubEntrySize);
            const int64_t disp = static_cast<int64_t>(targetVa) - static_cast<int64_t>(nextVa);
            if (disp < std::numeric_limits<int32_t>::min() || disp > std::numeric_limits<int32_t>::max()) {
                return std::unexpected("Mach-O x86-64 stub call displacement out of range");
            }
            patchU32Le(text, fx.patchOffset, static_cast<uint32_t>(static_cast<int32_t>(disp)));
        }
    }

    const uint64_t finalFileSize = textSegSize + dataSegFileSize + linkeditFileSize;
    std::vector<uint8_t> out;
    out.reserve(static_cast<size_t>(finalFileSize));

    // mach_header_64 (32 bytes).
    pushU32Le(out, kMhMagic64);
    pushU32Le(out, isArm64 ? kCpuTypeArm64 : kCpuTypeX86_64);
    pushU32Le(out, isArm64 ? kCpuSubtypeArm64All : kCpuSubtypeX86_64All);
    pushU32Le(out, kMhExecute);
    pushU32Le(out, ncmds);
    pushU32Le(out, sizeofcmds);
    pushU32Le(out, kMhFlags);
    pushU32Le(out, 0U);

    // Load command: __PAGEZERO (72 bytes).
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

    // Load command: __TEXT.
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

    // Section: __TEXT,__text.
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

    if (hasImports) {
        // Section: __TEXT,__stubs.
        pushFixedName(out, "__stubs", 16U);
        pushFixedName(out, "__TEXT", 16U);
        pushU64Le(out, stubsVmaddr);
        pushU64Le(out, stubsSize);
        pushU32Le(out, stubsFileOff);
        pushU32Le(out, isArm64 ? 2U : 1U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, kSecSymbolStubs);
        pushU32Le(out, 0U); // reserved1 (indirect sym index)
        pushU32Le(out, stubEntrySize); // reserved2 (stub size)
        pushU32Le(out, 0U);
    }

    if (hasRodata) {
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

    if (hasDataSeg) {
        pushU32Le(out, kLcSegment64);
        pushU32Le(out, dataCmdSize);
        pushFixedName(out, "__DATA", 16U);
        pushU64Le(out, dataSegVmaddr);
        pushU64Le(out, dataSegVmSize);
        pushU64Le(out, dataSegFileSize > 0ULL ? dataSegFileOff : 0ULL);
        pushU64Le(out, dataSegFileSize);
        pushU32Le(out, kVmProtR | kVmProtW);
        pushU32Le(out, kVmProtR | kVmProtW);
        pushU32Le(out, dataNSects);
        pushU32Le(out, 0U);

        if (hasImports) {
            pushFixedName(out, "__got", 16U);
            pushFixedName(out, "__DATA", 16U);
            pushU64Le(out, gotVmaddr);
            pushU64Le(out, gotSize);
            pushU32Le(out, gotFileOff);
            pushU32Le(out, 3U);
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
            pushU32Le(out, kSecNonLazySymPtrs);
            pushU32Le(out, static_cast<uint32_t>(symCount)); // reserved1 (indirect sym index for __got)
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
        }
        if (hasData) {
            pushFixedName(out, "__data", 16U);
            pushFixedName(out, "__DATA", 16U);
            pushU64Le(out, dataSecVmaddr);
            pushU64Le(out, payload.data.size());
            pushU32Le(out, dataSecFileOff);
            pushU32Le(out, 4U);
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
        }
        if (hasBss) {
            pushFixedName(out, "__bss", 16U);
            pushFixedName(out, "__DATA", 16U);
            pushU64Le(out, bssSecVmaddr);
            pushU64Le(out, payload.bssSize);
            pushU32Le(out, 0U);
            pushU32Le(out, 4U);
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
            pushU32Le(out, kSecZerofill);
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
            pushU32Le(out, 0U);
        }
    }

    if (hasImports) {
        // __LINKEDIT
        pushU32Le(out, kLcSegment64);
        pushU32Le(out, linkeditCmdSize);
        pushFixedName(out, "__LINKEDIT", 16U);
        pushU64Le(out, linkeditVmaddr);
        pushU64Le(out, linkeditVmSize);
        pushU64Le(out, linkeditFileOff);
        pushU64Le(out, linkeditFileSize);
        pushU32Le(out, kVmProtR);
        pushU32Le(out, kVmProtR);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);

        // LC_DYLD_INFO_ONLY (48 bytes)
        pushU32Le(out, kLcDyldInfoOnly);
        pushU32Le(out, dyldInfoCmdSize);
        pushU32Le(out, 0U); // rebase_off
        pushU32Le(out, 0U); // rebase_size
        pushU32Le(out, bindFileOff); // bind_off
        pushU32Le(out, static_cast<uint32_t>(bindInfo.size())); // bind_size
        pushU32Le(out, 0U); // weak_bind_off
        pushU32Le(out, 0U); // weak_bind_size
        pushU32Le(out, 0U); // lazy_bind_off
        pushU32Le(out, 0U); // lazy_bind_size
        pushU32Le(out, 0U); // export_off
        pushU32Le(out, 0U); // export_size

        // LC_SYMTAB (24 bytes)
        pushU32Le(out, kLcSymtab);
        pushU32Le(out, symtabCmdSize);
        pushU32Le(out, symtabFileOff);
        pushU32Le(out, static_cast<uint32_t>(symCount));
        pushU32Le(out, strtabFileOff);
        pushU32Le(out, static_cast<uint32_t>(strtabBytes.size()));

        // LC_DYSYMTAB (80 bytes)
        pushU32Le(out, kLcDysymtab);
        pushU32Le(out, dysymtabCmdSize);
        pushU32Le(out, 0U); // ilocalsym
        pushU32Le(out, 0U); // nlocalsym
        pushU32Le(out, 0U); // iextdefsym
        pushU32Le(out, 0U); // nextdefsym
        pushU32Le(out, 0U); // iundefsym
        pushU32Le(out, static_cast<uint32_t>(symCount)); // nundefsym
        pushU32Le(out, 0U); // tocoff
        pushU32Le(out, 0U); // ntoc
        pushU32Le(out, 0U); // modtaboff
        pushU32Le(out, 0U); // nmodtab
        pushU32Le(out, 0U); // extrefsymoff
        pushU32Le(out, 0U); // nextrefsyms
        pushU32Le(out, indirectSymFileOff); // indirectsymoff
        pushU32Le(out, static_cast<uint32_t>(symCount * 2U)); // nindirectsyms
        pushU32Le(out, 0U); // extreloff
        pushU32Le(out, 0U); // nextrel
        pushU32Le(out, 0U); // locreloff
        pushU32Le(out, 0U); // nlocrel
    }

    // LC_LOAD_DYLINKER.
    const size_t dylinkerStart = out.size();
    pushU32Le(out, kLcLoadDylinker);
    pushU32Le(out, dylinkerCmdSize);
    pushU32Le(out, 12U);
    out.insert(out.end(), dyldPath.begin(), dyldPath.end());
    out.push_back(0U);
    padTo(out, dylinkerStart + dylinkerCmdSize);

    // LC_BUILD_VERSION (24 bytes: macOS 14.0.0).
    pushU32Le(out, kLcBuildVersion);
    pushU32Le(out, buildVerCmdSize);
    pushU32Le(out, 1U); // PLATFORM_MACOS
    pushU32Le(out, 0x000E0000U); // minos 14.0.0
    pushU32Le(out, 0x000E0000U); // sdk 14.0.0
    pushU32Le(out, 0U); // ntools

    // LC_LOAD_DYLIB entries.
    for (size_t di = 0; di < dylibPaths.size(); ++di) {
        const size_t dylibStart = out.size();
        pushU32Le(out, kLcLoadDylib);
        pushU32Le(out, dylibCmdSizes[di]);
        pushU32Le(out, 24U);
        pushU32Le(out, 2U);
        pushU32Le(out, 0x00010000U);
        pushU32Le(out, 0x00010000U);
        out.insert(out.end(), dylibPaths[di].begin(), dylibPaths[di].end());
        out.push_back(0U);
        padTo(out, dylibStart + dylibCmdSizes[di]);
    }

    // Optional LC_RPATH entries.
    for (size_t ri = 0; ri < payload.rpaths.size(); ++ri) {
        const size_t rpathStart = out.size();
        pushU32Le(out, kLcRpath);
        pushU32Le(out, rpathCmdSizes[ri]);
        pushU32Le(out, 12U);
        out.insert(out.end(), payload.rpaths[ri].begin(), payload.rpaths[ri].end());
        out.push_back(0U);
        padTo(out, rpathStart + rpathCmdSizes[ri]);
    }

    // LC_MAIN (24 bytes).
    pushU32Le(out, kLcMain);
    pushU32Le(out, mainCmdSize);
    pushU64Le(out, static_cast<uint64_t>(textFileOff) + payload.entryOffset);
    pushU64Le(out, 0ULL);

    // __TEXT contents.
    padTo(out, textFileOff);
    out.insert(out.end(), text.begin(), text.end());
    if (hasImports) {
        padTo(out, stubsFileOff);
        out.insert(out.end(), stubsBytes.begin(), stubsBytes.end());
    }
    if (hasRodata) {
        padTo(out, rodataFileOff);
        out.insert(out.end(), payload.rodata.begin(), payload.rodata.end());
    }
    padTo(out, static_cast<size_t>(textSegSize));

    // __DATA contents.
    if (hasDataSeg && dataSegFileSize > 0ULL) {
        if (hasData) {
            padTo(out, dataSecFileOff);
            out.insert(out.end(), payload.data.begin(), payload.data.end());
        }
        padTo(out, static_cast<size_t>(dataSegFileOff + dataSegFileSize));
    }

    // __LINKEDIT contents.
    if (hasImports) {
        padTo(out, static_cast<size_t>(linkeditFileOff));
        out.insert(out.end(), bindInfo.begin(), bindInfo.end());
        out.insert(out.end(), symtabBytes.begin(), symtabBytes.end());
        out.insert(out.end(), indirectSymBytes.begin(), indirectSymBytes.end());
        out.insert(out.end(), strtabBytes.begin(), strtabBytes.end());
    }

    return out;
}

std::expected<std::vector<uint8_t>, std::string> buildMachO64Object(const MachineCodePayload& payload)
{
    using namespace ObjectFormatsDetail;

    if (auto ok = validateArchFixups(payload); !ok) {
        return std::unexpected(ok.error());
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
    constexpr uint32_t kSecZerofill = 0x00000001U;

    const bool isArm64 = (payload.arch == ObjArch::AArch64);
    const bool hasRodata = !payload.rodata.empty();
    const bool hasData = !payload.data.empty();
    const bool hasBss = payload.bssSize > 0U;
    const bool hasRw = hasData || hasBss;
    uint32_t nsects = 1U;
    uint8_t rodataSecNum = 0U;
    uint8_t rwSecNum = 0U;
    if (hasRodata) {
        rodataSecNum = static_cast<uint8_t>(++nsects);
    }
    if (hasRw) {
        rwSecNum = static_cast<uint8_t>(++nsects);
    }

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
    uint64_t rodataVmaddr = 0ULL;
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

    uint32_t rwFileOff = 0U;
    uint64_t rwVmaddr = 0ULL;
    const uint64_t rwSize = payload.data.size() + payload.bssSize;
    const bool rwIsBssOnly = hasRw && !hasData;
    uint64_t segVmEnd = segDataEnd - textFileOff;
    if (hasRw) {
        const auto rwVm64 = checkedAlignUpU64(segVmEnd, 16ULL);
        if (!rwVm64) {
            return std::unexpected(rwVm64.error());
        }
        rwVmaddr = *rwVm64;
        if (!rwIsBssOnly) {
            const auto rwOffExp = checkedU32(textFileOff + rwVmaddr, "Mach-O __data file offset");
            if (!rwOffExp) {
                return std::unexpected(rwOffExp.error());
            }
            rwFileOff = *rwOffExp;
            segDataEnd = static_cast<uint64_t>(rwFileOff) + rwSize;
        }
        segVmEnd = rwVmaddr + rwSize;
    }
    const uint64_t segFileSize = segDataEnd - textFileOff;

    // Build Mach-O symbol table (nlist_64, 16 bytes each) and string table.
    std::vector<uint8_t> strtab;
    strtab.push_back(0U);

    const bool needArm64RodataSym = isArm64 && !payload.arm64RodataFixups.empty();
    const bool needArm64RwSym = isArm64 && !payload.arm64RwFixups.empty();
    std::vector<uint8_t> symtab;
    symtab.reserve((payload.symbols.size() + payload.externImportSyms.size() + 2U) * 16U);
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
        symtab.push_back(0x0EU);
        symtab.push_back(rodataSecNum);
        pushU16Le(symtab, 0U);
        pushU64Le(symtab, rodataVmaddr);
        ++nsyms;
    }

    uint32_t rwSymIdx = 0U;
    if (needArm64RwSym) {
        if (!hasRw) {
            return std::unexpected("Mach-O AArch64 RW fixup references empty __bss/__data section");
        }
        rwSymIdx = nsyms;
        const auto strxExp = checkedU32(strtab.size(), "Mach-O string table offset");
        if (!strxExp) {
            return std::unexpected(strxExp.error());
        }
        const std::string localName = "L_stria_bss";
        strtab.insert(strtab.end(), localName.begin(), localName.end());
        strtab.push_back(0U);

        pushU32Le(symtab, *strxExp);
        symtab.push_back(0x0EU);
        symtab.push_back(rwSecNum);
        pushU16Le(symtab, 0U);
        pushU64Le(symtab, rwVmaddr);
        ++nsyms;
    }

    const uint32_t firstExternSymIdx = nsyms;
    for (const auto& extName : payload.externImportSyms) {
        const auto strxExp = checkedU32(strtab.size(), "Mach-O extern string table offset");
        if (!strxExp) {
            return std::unexpected(strxExp.error());
        }
        const std::string mangled = "_" + extName;
        strtab.insert(strtab.end(), mangled.begin(), mangled.end());
        strtab.push_back(0U);

        pushU32Le(symtab, *strxExp);
        symtab.push_back(0x01U); // N_UNDF | N_EXT
        symtab.push_back(0U);
        pushU16Le(symtab, 0U);
        pushU64Le(symtab, 0ULL);
        ++nsyms;
    }

    // Build __TEXT,__text Mach-O relocations and patch text placeholders.
    std::vector<uint8_t> text = payload.text;
    std::vector<uint8_t> textRelocs;
    uint32_t nreloc = 0U;
    if (isArm64) {
        auto emitArm64PageRelocs = [&](const std::vector<Arm64RodataFixup>& fixups, uint32_t symIdx,
                                       uint64_t secSize) -> std::expected<void, std::string> {
            for (const auto& fx : fixups) {
                if (secSize == 0U || fx.rodataOffset > secSize || (fx.adrpOffset & 3U) != 0U
                    || (fx.addOffset & 3U) != 0U || static_cast<uint64_t>(fx.adrpOffset) + 4ULL > text.size()
                    || static_cast<uint64_t>(fx.addOffset) + 4ULL > text.size()) {
                    return std::unexpected("Mach-O AArch64 section relocation is out of bounds or misaligned");
                }
                if (fx.rodataOffset >= (1U << 23U)) {
                    return std::unexpected("Mach-O ARM64_RELOC_ADDEND offset exceeds signed 24-bit limit");
                }
                const uint32_t adrpWord = readU32Le(text, fx.adrpOffset);
                patchU32Le(text, fx.adrpOffset, adrpWord & 0x9F00001FU);
                const uint32_t addWord = readU32Le(text, fx.addOffset);
                patchU32Le(text, fx.addOffset, addWord & 0xFFC003FFU);

                if (fx.rodataOffset != 0U) {
                    pushMachOReloc(textRelocs, fx.adrpOffset, fx.rodataOffset, false, 2U, false, 10U);
                    ++nreloc;
                }
                pushMachOReloc(textRelocs, fx.adrpOffset, symIdx, true, 2U, true, 3U); // ARM64_RELOC_PAGE21
                ++nreloc;
                if (fx.rodataOffset != 0U) {
                    pushMachOReloc(textRelocs, fx.addOffset, fx.rodataOffset, false, 2U, false, 10U);
                    ++nreloc;
                }
                pushMachOReloc(textRelocs, fx.addOffset, symIdx, false, 2U, true, 4U); // ARM64_RELOC_PAGEOFF12
                ++nreloc;
            }
            return {};
        };
        if (auto ok = emitArm64PageRelocs(payload.arm64RodataFixups, rodataSymIdx, payload.rodata.size()); !ok) {
            return std::unexpected(ok.error());
        }
        if (auto ok = emitArm64PageRelocs(payload.arm64RwFixups, rwSymIdx, rwSize); !ok) {
            return std::unexpected(ok.error());
        }
        for (const auto& fx : payload.externCallFixups) {
            if (fx.importIndex >= payload.externImportSyms.size() || (fx.patchOffset & 3U) != 0U
                || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()) {
                return std::unexpected("Mach-O ARM64 extern branch relocation out of bounds");
            }
            const uint32_t word = readU32Le(text, fx.patchOffset);
            patchU32Le(text, fx.patchOffset, word & 0xFC000000U);
            pushMachOReloc(textRelocs, fx.patchOffset, firstExternSymIdx + fx.importIndex, true, 2U, true,
                           2U); // ARM64_RELOC_BRANCH26
            ++nreloc;
        }
    } else {
        auto emitX64SecRelocs = [&](const std::vector<X86RodataFixup>& fixups, uint8_t secNum, uint64_t secVmaddr,
                                    uint64_t secSize) -> std::expected<void, std::string> {
            if (auto ok = patchX86RodataFixups(text, fixups, 0ULL, secVmaddr, secSize); !ok) {
                return std::unexpected(ok.error());
            }
            for (const auto& fx : fixups) {
                if (static_cast<uint64_t>(fx.nextIpOffset) < static_cast<uint64_t>(fx.patchOffset) + 4ULL) {
                    return std::unexpected("Mach-O x86-64 relocation has invalid next-IP offset");
                }
                const uint64_t delta =
                    static_cast<uint64_t>(fx.nextIpOffset) - (static_cast<uint64_t>(fx.patchOffset) + 4ULL);
                uint8_t relType = 1U;
                if (delta == 0ULL) {
                    relType = 1U;
                } else if (delta == 1ULL) {
                    relType = 6U;
                } else if (delta == 2ULL) {
                    relType = 7U;
                } else if (delta == 4ULL) {
                    relType = 8U;
                } else {
                    return std::unexpected("Mach-O x86-64 RIP-relative relocation has unsupported trailing size");
                }
                pushMachOReloc(textRelocs, fx.patchOffset, secNum, true, 2U, false, relType);
                ++nreloc;
            }
            return {};
        };
        if (auto ok = emitX64SecRelocs(payload.x86RodataFixups, rodataSecNum, rodataVmaddr, payload.rodata.size());
            !ok) {
            return std::unexpected(ok.error());
        }
        if (auto ok = emitX64SecRelocs(payload.x86RwFixups, rwSecNum, rwVmaddr, rwSize); !ok) {
            return std::unexpected(ok.error());
        }
        for (const auto& fx : payload.externCallFixups) {
            if (fx.importIndex >= payload.externImportSyms.size()
                || static_cast<uint64_t>(fx.patchOffset) + 4ULL > text.size()) {
                return std::unexpected("Mach-O x86-64 extern call relocation out of bounds");
            }
            patchU32Le(text, fx.patchOffset, 0U);
            pushMachOReloc(textRelocs, fx.patchOffset, firstExternSymIdx + fx.importIndex, true, 2U, true,
                           2U); // X86_64_RELOC_BRANCH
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
    pushU64Le(out, segVmEnd);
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

    if (hasRw) {
        pushFixedName(out, rwIsBssOnly ? "__bss" : "__data", 16U);
        pushFixedName(out, "__DATA", 16U);
        pushU64Le(out, rwVmaddr);
        pushU64Le(out, rwSize);
        pushU32Le(out, rwIsBssOnly ? 0U : rwFileOff);
        pushU32Le(out, 4U);
        pushU32Le(out, 0U);
        pushU32Le(out, 0U);
        pushU32Le(out, rwIsBssOnly ? kSecZerofill : 0U);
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
    if (hasRw && !rwIsBssOnly) {
        padTo(out, rwFileOff);
        out.insert(out.end(), payload.data.begin(), payload.data.end());
        if (payload.bssSize > 0ULL) {
            out.insert(out.end(), static_cast<size_t>(payload.bssSize), 0U);
        }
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
