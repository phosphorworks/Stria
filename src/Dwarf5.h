// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Lexer.h"
#include "ObjectFormats.h"
#include "Source.h"
#include "Types.h"

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

namespace Stria {

struct DwarfLineEntry
{
    uint32_t codeOffset = 0; // Byte offset relative to .text start.
    Span span{};
    bool isStmt = true;
    bool prologueEnd = false;
};

struct DwarfVarInfo
{
    std::string name;
    Span span{};
    TypeId type = kErrorType;
    int32_t rbpOffset = 0; // Signed offset from RBP (frame_base = DW_OP_reg6).
    bool isPtr = false; // True when [rbp + rbpOffset] stores a pointer to the value.
    bool isParam = false;
};

struct DwarfFuncInfo
{
    std::string name;
    Span declSpan{};
    uint32_t codeStart = 0; // Byte offset relative to .text start.
    uint32_t codeEnd = 0; // Exclusive byte offset relative to .text start.
    TypeId returnType = kUnitType;
    bool hasReturnType = false;
    bool isGlobal = true;
    std::vector<DwarfVarInfo> vars;
    std::vector<DwarfLineEntry> lines;
};

struct DwarfProgramInfo
{
    FileId primaryFile = kInvalidFile;
    uint32_t entryStubStart = 0;
    uint32_t entryStubEnd = 0;
    std::vector<DwarfFuncInfo> funcs;
};

// Encodes DWARF v5 .debug_info, .debug_abbrev, .debug_line, .debug_str and ELF function symbols.
std::expected<ElfDebugSections, std::string> encodeDwarf5(const DwarfProgramInfo& info, const SourceManager& sources,
                                                          const TypePool& types, const StringPool& strings,
                                                          uint64_t textVaddr);

} // namespace Stria
