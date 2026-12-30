// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

enum class ObjArch : uint8_t {
    X86_64 = 0,
    AArch64,
};

enum class ElfOsAbi : uint8_t {
    SysV = 0,
    FreeBsd = 9,
};

enum class ObjSection : uint8_t {
    Undef = 0,
    Text = 1,
    Rodata = 2,
    Data = 3,
    Bss = 4,
};

enum class ObjRelocKind : uint8_t {
    X86_64_64 = 1,
    X86_64_PC32 = 2,
    X86_64_PLT32 = 3,
    AArch64_ABS64 = 4,
    AArch64_ADR_PREL_PG_HI21 = 5,
    AArch64_ADD_ABS_LO12_NC = 6,
    AArch64_CALL26 = 7,
};

constexpr uint32_t kObjRelocSectionSym = 0xFFFFFFFFU;

struct ObjectSymbol
{
    std::string name;
    ObjSection section = ObjSection::Text;
    uint64_t offset = 0;
    uint64_t size = 0;
    bool isGlobal = true;
    bool isFunc = true;
};

struct ObjectReloc
{
    uint64_t offset = 0;
    ObjRelocKind kind = ObjRelocKind::X86_64_PC32;
    ObjSection targetSec = ObjSection::Rodata;
    uint32_t symIndex = kObjRelocSectionSym;
    int64_t addend = 0;
};

struct ObjectPayload
{
    std::vector<uint8_t> text;
    std::vector<uint8_t> rodata;
    std::vector<uint8_t> data;
    uint64_t bssSize = 0;
    std::vector<ObjectSymbol> symbols;
    std::vector<ObjectReloc> relocs;
};

struct ObjSymbol
{
    std::string name;
    uint32_t offset = 0; // Byte offset inside .text.
    bool isGlobal = true;
};

struct X86RodataFixup
{
    uint32_t patchOffset = 0;
    uint32_t nextIpOffset = 0;
    uint32_t rodataOffset = 0;
};

struct Arm64RodataFixup
{
    uint32_t adrpOffset = 0;
    uint32_t addOffset = 0;
    uint32_t rodataOffset = 0;
};

struct ExternCallFixup
{
    uint32_t patchOffset = 0;
    uint32_t nextIpOffset = 0;
    uint32_t importIndex = 0;
};

struct MachineCodePayload
{
    ObjArch arch = ObjArch::X86_64;
    std::vector<uint8_t> text;
    std::vector<uint8_t> rodata;
    std::vector<uint8_t> data;
    uint64_t bssSize = 0;
    uint32_t entryOffset = 0;
    std::vector<ObjSymbol> symbols;
    std::vector<X86RodataFixup> x86RodataFixups;
    std::vector<X86RodataFixup> x86RwFixups;
    std::vector<Arm64RodataFixup> arm64RodataFixups;
    std::vector<Arm64RodataFixup> arm64RwFixups;
    std::vector<std::string> externImportSyms;
    std::vector<std::string> externImportLibs;
    std::vector<ExternCallFixup> externCallFixups;
    std::vector<std::string> linkLibs;
    std::vector<std::string> rpaths;
    std::string dynamicLinker;
};

struct ElfFuncSymbol
{
    std::string name;
    uint32_t textOffset = 0; // Byte offset inside .text.
    uint32_t size = 0; // Byte length inside .text.
    bool isGlobal = true;
};

struct ElfDebugSections
{
    std::vector<uint8_t> debugInfo;
    std::vector<uint8_t> debugAbbrev;
    std::vector<uint8_t> debugLine;
    std::vector<uint8_t> debugStr;
    std::vector<ElfFuncSymbol> funcSymbols;
};

std::expected<uint64_t, std::string> elf64StaticTextVaddr(const MachineCodePayload& payload,
                                                          ElfOsAbi osAbi = ElfOsAbi::SysV);
std::expected<std::vector<uint8_t>, std::string> buildElf64Executable(const MachineCodePayload& payload,
                                                                      ElfOsAbi osAbi = ElfOsAbi::SysV);
std::expected<std::vector<uint8_t>, std::string> buildElf64DynamicExecutable(const MachineCodePayload& payload,
                                                                             ElfOsAbi osAbi = ElfOsAbi::SysV);
std::expected<std::vector<uint8_t>, std::string> buildElf64ExecutableWithDebug(const MachineCodePayload& payload,
                                                                               const ElfDebugSections& debugSecs,
                                                                               ElfOsAbi osAbi = ElfOsAbi::SysV);
std::expected<std::vector<uint8_t>, std::string> buildElf64FreeBsdExecutable(const MachineCodePayload& payload);
std::vector<std::string> collectExportedSymbols(const ObjectPayload& payload);
std::expected<std::vector<uint8_t>, std::string> buildElf64Object(const ObjectPayload& payload, ObjArch arch,
                                                                  ElfOsAbi osAbi = ElfOsAbi::SysV);
std::expected<std::vector<uint8_t>, std::string> buildArArchive(std::string_view memberName,
                                                                const std::vector<uint8_t>& objBytes,
                                                                const std::vector<std::string>& exportedSyms);
std::expected<std::vector<uint8_t>, std::string> buildElf64SharedLibrary(const ObjectPayload& payload, ObjArch arch,
                                                                         ElfOsAbi osAbi = ElfOsAbi::SysV,
                                                                         std::string_view soname = {});
std::expected<std::vector<uint8_t>, std::string> buildPe32PlusExecutable(const MachineCodePayload& payload);
std::expected<std::vector<uint8_t>, std::string> buildCoffObject(const MachineCodePayload& payload);
std::expected<std::vector<uint8_t>, std::string> buildMachO64Executable(const MachineCodePayload& payload);
std::expected<std::vector<uint8_t>, std::string> buildMachO64Object(const MachineCodePayload& payload);

} // namespace Stria
