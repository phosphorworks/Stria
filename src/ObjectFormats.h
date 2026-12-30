// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <expected>
#include <string>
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
    std::vector<Arm64RodataFixup> arm64RodataFixups;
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
std::expected<std::vector<uint8_t>, std::string> buildElf64ExecutableWithDebug(const MachineCodePayload& payload,
                                                                               const ElfDebugSections& debugSecs,
                                                                               ElfOsAbi osAbi = ElfOsAbi::SysV);
std::expected<std::vector<uint8_t>, std::string> buildElf64FreeBsdExecutable(const MachineCodePayload& payload);
std::expected<std::vector<uint8_t>, std::string> buildPe32PlusExecutable(const MachineCodePayload& payload);
std::expected<std::vector<uint8_t>, std::string> buildCoffObject(const MachineCodePayload& payload);
std::expected<std::vector<uint8_t>, std::string> buildMachO64Executable(const MachineCodePayload& payload);
std::expected<std::vector<uint8_t>, std::string> buildMachO64Object(const MachineCodePayload& payload);

} // namespace Stria
