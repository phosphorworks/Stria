// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Dwarf5.h"

#include <algorithm>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace Stria {

namespace {

// DWARF v5 constants (DWARF Debugging Information Format Version 5).
constexpr uint64_t kMaxDwarf32UnitLength = 0xFFFFFFEFULL; // DWARF v5 §7.4 reserved initial length boundary.
constexpr uint64_t kMaxU32 = 0xFFFFFFFFULL;

constexpr uint8_t kDwUtCompile = 0x01U;
constexpr uint16_t kDwLangC11 = 0x001DU;

constexpr uint8_t kDwChildrenNo = 0x00U;
constexpr uint8_t kDwChildrenYes = 0x01U;

constexpr uint32_t kDwTagFormalParameter = 0x05U;
constexpr uint32_t kDwTagMember = 0x0DU;
constexpr uint32_t kDwTagPointerType = 0x0FU;
constexpr uint32_t kDwTagCompileUnit = 0x11U;
constexpr uint32_t kDwTagStructureType = 0x13U;
constexpr uint32_t kDwTagUnionType = 0x17U;
constexpr uint32_t kDwTagBaseType = 0x24U;
constexpr uint32_t kDwTagSubprogram = 0x2EU;
constexpr uint32_t kDwTagVariable = 0x34U;

constexpr uint32_t kDwAtLocation = 0x02U;
constexpr uint32_t kDwAtName = 0x03U;
constexpr uint32_t kDwAtByteSize = 0x0BU;
constexpr uint32_t kDwAtStmtList = 0x10U;
constexpr uint32_t kDwAtLowPc = 0x11U;
constexpr uint32_t kDwAtHighPc = 0x12U;
constexpr uint32_t kDwAtLanguage = 0x13U;
constexpr uint32_t kDwAtCompDir = 0x1BU;
constexpr uint32_t kDwAtProducer = 0x25U;
constexpr uint32_t kDwAtDataMemberLocation = 0x38U;
constexpr uint32_t kDwAtDeclFile = 0x3AU;
constexpr uint32_t kDwAtDeclLine = 0x3BU;
constexpr uint32_t kDwAtEncoding = 0x3EU;
constexpr uint32_t kDwAtExternal = 0x3FU;
constexpr uint32_t kDwAtFrameBase = 0x40U;
constexpr uint32_t kDwAtType = 0x49U;

constexpr uint32_t kDwFormAddr = 0x01U;
constexpr uint32_t kDwFormData2 = 0x05U;
constexpr uint32_t kDwFormString = 0x08U;
constexpr uint32_t kDwFormData1 = 0x0BU;
constexpr uint32_t kDwFormFlag = 0x0CU;
constexpr uint32_t kDwFormStrp = 0x0EU;
constexpr uint32_t kDwFormUdata = 0x0FU;
constexpr uint32_t kDwFormRef4 = 0x13U;
constexpr uint32_t kDwFormSecOffset = 0x17U;
constexpr uint32_t kDwFormExprloc = 0x18U;

constexpr uint8_t kDwAteBoolean = 0x02U;
constexpr uint8_t kDwAteFloat = 0x04U;
constexpr uint8_t kDwAteSigned = 0x05U;
constexpr uint8_t kDwAteUnsigned = 0x07U;

constexpr uint8_t kDwOpDeref = 0x06U;
constexpr uint8_t kDwOpReg6 = 0x56U; // RBP in x86-64 System V DWARF register numbering.
constexpr uint8_t kDwOpFbreg = 0x91U;

constexpr uint32_t kDwLnctPath = 0x01U;
constexpr uint32_t kDwLnctDirectoryIndex = 0x02U;

constexpr uint8_t kDwLnsCopy = 0x01U;
constexpr uint8_t kDwLnsAdvancePc = 0x02U;
constexpr uint8_t kDwLnsAdvanceLine = 0x03U;
constexpr uint8_t kDwLnsSetFile = 0x04U;
constexpr uint8_t kDwLnsSetColumn = 0x05U;
constexpr uint8_t kDwLnsNegateStmt = 0x06U;
constexpr uint8_t kDwLnsSetPrologueEnd = 0x0AU;

constexpr uint8_t kDwLneEndSequence = 0x01U;
constexpr uint8_t kDwLneSetAddress = 0x02U;

constexpr uint32_t kAbbrevCompileUnit = 1U;
constexpr uint32_t kAbbrevBaseType = 2U;
constexpr uint32_t kAbbrevPointerType = 3U;
constexpr uint32_t kAbbrevStructType = 4U;
constexpr uint32_t kAbbrevMember = 5U;
constexpr uint32_t kAbbrevSubprogramVoid = 6U;
constexpr uint32_t kAbbrevSubprogramTyped = 7U;
constexpr uint32_t kAbbrevFormalParam = 8U;
constexpr uint32_t kAbbrevVariable = 9U;
constexpr uint32_t kAbbrevStructOpaque = 10U;
constexpr uint32_t kAbbrevUnionType = 11U;
constexpr uint32_t kAbbrevUnionOpaque = 12U;

void pushU16(std::vector<uint8_t>& out, uint16_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
}

void pushU32(std::vector<uint8_t>& out, uint32_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
}

void pushU64(std::vector<uint8_t>& out, uint64_t v)
{
    pushU32(out, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    pushU32(out, static_cast<uint32_t>((v >> 32U) & 0xFFFFFFFFULL));
}

void patchU32(std::vector<uint8_t>& out, size_t off, uint32_t v)
{
    out[off] = static_cast<uint8_t>(v & 0xFFU);
    out[off + 1U] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    out[off + 2U] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    out[off + 3U] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

void pushUleb128(std::vector<uint8_t>& out, uint64_t v)
{
    do {
        uint8_t b = static_cast<uint8_t>(v & 0x7FU);
        v >>= 7U;
        if (v != 0ULL) {
            b |= 0x80U;
        }
        out.push_back(b);
    } while (v != 0ULL);
}

void pushSleb128(std::vector<uint8_t>& out, int64_t v)
{
    for (;;) {
        const uint8_t b = static_cast<uint8_t>(static_cast<uint64_t>(v) & 0x7FU);
        v >>= 7;
        const bool signBit = (b & 0x40U) != 0U;
        if ((v == 0 && !signBit) || (v == -1 && signBit)) {
            out.push_back(b);
            break;
        }
        out.push_back(static_cast<uint8_t>(b | 0x80U));
    }
}

void pushCString(std::vector<uint8_t>& out, std::string_view s)
{
    for (char c : s) {
        const uint8_t b = static_cast<uint8_t>(c);
        out.push_back(b == 0U ? static_cast<uint8_t>('?') : b);
    }
    out.push_back(0U);
}

struct DebugStrTable
{
    std::vector<uint8_t> bytes;
    std::unordered_map<std::string, uint32_t> index;
    bool overflow = false;

    DebugStrTable()
    {
        bytes.push_back(0U);
        index.emplace("", 0U);
    }

    uint32_t intern(std::string_view s)
    {
        const std::string key(s);
        if (const auto it = index.find(key); it != index.end()) {
            return it->second;
        }
        if (bytes.size() > kMaxU32) {
            overflow = true;
            return 0U;
        }
        const uint32_t off = static_cast<uint32_t>(bytes.size());
        pushCString(bytes, key);
        if (bytes.size() > kMaxU32) {
            overflow = true;
        }
        index.emplace(key, off);
        return off;
    }
};

struct SplitPath
{
    std::string dir;
    std::string file;
};

SplitPath splitSourcePath(std::string_view fullPath)
{
    if (fullPath.empty()) {
        return SplitPath{".", "unknown.stria"};
    }
    const size_t slash = fullPath.find_last_of("/\\");
    if (slash == std::string_view::npos) {
        return SplitPath{".", std::string(fullPath)};
    }
    std::string dir = (slash == 0U) ? std::string("/") : std::string(fullPath.substr(0U, slash));
    std::string file(fullPath.substr(slash + 1U));
    if (file.empty()) {
        file = "unknown.stria";
    }
    return SplitPath{std::move(dir), std::move(file)};
}

struct DwarfFileEntry
{
    std::string name;
    uint32_t dirIdx = 0;
};

struct FileTable
{
    std::vector<std::string> dirs;
    std::vector<DwarfFileEntry> files;
    std::unordered_map<FileId, uint32_t> fileIdToIdx;

    uint32_t internDir(const std::string& dir)
    {
        for (size_t i = 0; i < dirs.size(); ++i) {
            if (dirs[i] == dir) {
                return static_cast<uint32_t>(i);
            }
        }
        const uint32_t idx = static_cast<uint32_t>(dirs.size());
        dirs.push_back(dir);
        return idx;
    }

    uint32_t internFile(FileId fid, const SourceManager& sources)
    {
        if (fid != kInvalidFile) {
            if (const auto it = fileIdToIdx.find(fid); it != fileIdToIdx.end()) {
                return it->second;
            }
        }
        std::string_view rawPath;
        if (fid != kInvalidFile && fid <= sources.fileCount()) {
            rawPath = sources.file(fid).path;
        }
        const SplitPath sp = splitSourcePath(rawPath);
        const uint32_t dirIdx = internDir(sp.dir);
        for (size_t i = 0; i < files.size(); ++i) {
            if (files[i].dirIdx == dirIdx && files[i].name == sp.file) {
                const uint32_t existing = static_cast<uint32_t>(i);
                if (fid != kInvalidFile) {
                    fileIdToIdx[fid] = existing;
                }
                return existing;
            }
        }
        const uint32_t idx = static_cast<uint32_t>(files.size());
        files.push_back(DwarfFileEntry{sp.file, dirIdx});
        if (fid != kInvalidFile) {
            fileIdToIdx[fid] = idx;
        }
        return idx;
    }
};

void emitAbbrevEntry(std::vector<uint8_t>& out, uint32_t code, uint32_t tag, uint8_t hasChildren,
                     std::initializer_list<std::pair<uint32_t, uint32_t>> attrs)
{
    pushUleb128(out, code);
    pushUleb128(out, tag);
    out.push_back(hasChildren);
    for (const auto& [attr, form] : attrs) {
        pushUleb128(out, attr);
        pushUleb128(out, form);
    }
    pushUleb128(out, 0U);
    pushUleb128(out, 0U);
}

std::vector<uint8_t> buildDebugAbbrev()
{
    std::vector<uint8_t> out;
    out.reserve(256U);

    emitAbbrevEntry(out, kAbbrevCompileUnit, kDwTagCompileUnit, kDwChildrenYes,
                    {
                        {kDwAtProducer, kDwFormStrp},
                        {kDwAtLanguage, kDwFormData2},
                        {kDwAtName, kDwFormStrp},
                        {kDwAtCompDir, kDwFormStrp},
                        {kDwAtLowPc, kDwFormAddr},
                        {kDwAtHighPc, kDwFormUdata},
                        {kDwAtStmtList, kDwFormSecOffset},
                    });

    emitAbbrevEntry(out, kAbbrevBaseType, kDwTagBaseType, kDwChildrenNo,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtEncoding, kDwFormData1},
                        {kDwAtByteSize, kDwFormData1},
                    });

    emitAbbrevEntry(out, kAbbrevPointerType, kDwTagPointerType, kDwChildrenNo,
                    {
                        {kDwAtByteSize, kDwFormData1},
                    });

    emitAbbrevEntry(out, kAbbrevStructType, kDwTagStructureType, kDwChildrenYes,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtByteSize, kDwFormUdata},
                    });

    emitAbbrevEntry(out, kAbbrevMember, kDwTagMember, kDwChildrenNo,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtType, kDwFormRef4},
                        {kDwAtDataMemberLocation, kDwFormUdata},
                    });

    emitAbbrevEntry(out, kAbbrevSubprogramVoid, kDwTagSubprogram, kDwChildrenYes,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtDeclFile, kDwFormUdata},
                        {kDwAtDeclLine, kDwFormUdata},
                        {kDwAtLowPc, kDwFormAddr},
                        {kDwAtHighPc, kDwFormUdata},
                        {kDwAtFrameBase, kDwFormExprloc},
                        {kDwAtExternal, kDwFormFlag},
                    });

    emitAbbrevEntry(out, kAbbrevSubprogramTyped, kDwTagSubprogram, kDwChildrenYes,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtDeclFile, kDwFormUdata},
                        {kDwAtDeclLine, kDwFormUdata},
                        {kDwAtLowPc, kDwFormAddr},
                        {kDwAtHighPc, kDwFormUdata},
                        {kDwAtFrameBase, kDwFormExprloc},
                        {kDwAtType, kDwFormRef4},
                        {kDwAtExternal, kDwFormFlag},
                    });

    emitAbbrevEntry(out, kAbbrevFormalParam, kDwTagFormalParameter, kDwChildrenNo,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtDeclFile, kDwFormUdata},
                        {kDwAtDeclLine, kDwFormUdata},
                        {kDwAtType, kDwFormRef4},
                        {kDwAtLocation, kDwFormExprloc},
                    });

    emitAbbrevEntry(out, kAbbrevVariable, kDwTagVariable, kDwChildrenNo,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtDeclFile, kDwFormUdata},
                        {kDwAtDeclLine, kDwFormUdata},
                        {kDwAtType, kDwFormRef4},
                        {kDwAtLocation, kDwFormExprloc},
                    });

    emitAbbrevEntry(out, kAbbrevStructOpaque, kDwTagStructureType, kDwChildrenNo,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtByteSize, kDwFormUdata},
                    });

    emitAbbrevEntry(out, kAbbrevUnionType, kDwTagUnionType, kDwChildrenYes,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtByteSize, kDwFormUdata},
                    });

    emitAbbrevEntry(out, kAbbrevUnionOpaque, kDwTagUnionType, kDwChildrenNo,
                    {
                        {kDwAtName, kDwFormStrp},
                        {kDwAtByteSize, kDwFormUdata},
                    });

    out.push_back(0U); // End of abbreviation table.
    return out;
}

struct ResolvedLineRow
{
    uint32_t codeOffset = 0;
    uint32_t fileIdx = 0;
    uint32_t line = 1;
    uint32_t col = 1;
    bool isStmt = true;
    bool prologueEnd = false;
};

std::expected<std::vector<uint8_t>, std::string> buildDebugLine(const DwarfProgramInfo& info, const FileTable& ftab,
                                                                const SourceManager& sources, uint64_t textVaddr)
{
    std::vector<uint8_t> out;
    out.reserve(512U);

    // DWARF v5 Line Number Program Header.
    const size_t unitLenPos = out.size();
    pushU32(out, 0U); // unit_length (patched at end)
    pushU16(out, 5U); // version = 5
    out.push_back(8U); // address_size = 8
    out.push_back(0U); // segment_selector_size = 0
    const size_t hdrLenPos = out.size();
    pushU32(out, 0U); // header_length (patched after header)
    const size_t hdrStart = out.size();

    out.push_back(1U); // minimum_instruction_length
    out.push_back(1U); // maximum_operations_per_instruction
    out.push_back(1U); // default_is_stmt
    out.push_back(static_cast<uint8_t>(static_cast<int8_t>(-5))); // line_base
    out.push_back(14U); // line_range
    out.push_back(13U); // opcode_base
    // standard_opcode_lengths for opcodes 1..12:
    const uint8_t stdLengths[12] = {0U, 1U, 1U, 1U, 1U, 0U, 0U, 0U, 1U, 0U, 0U, 1U};
    for (uint8_t l : stdLengths) {
        out.push_back(l);
    }

    // directory_entry_format_count = 1: (DW_LNCT_path, DW_FORM_string)
    out.push_back(1U);
    pushUleb128(out, kDwLnctPath);
    pushUleb128(out, kDwFormString);
    pushUleb128(out, static_cast<uint64_t>(ftab.dirs.size()));
    for (const auto& d : ftab.dirs) {
        pushCString(out, d);
    }

    // file_name_entry_format_count = 2: (DW_LNCT_path, DW_FORM_string), (DW_LNCT_directory_index, DW_FORM_udata)
    out.push_back(2U);
    pushUleb128(out, kDwLnctPath);
    pushUleb128(out, kDwFormString);
    pushUleb128(out, kDwLnctDirectoryIndex);
    pushUleb128(out, kDwFormUdata);
    pushUleb128(out, static_cast<uint64_t>(ftab.files.size()));
    for (const auto& f : ftab.files) {
        pushCString(out, f.name);
        pushUleb128(out, f.dirIdx);
    }

    const uint64_t hdrLen = static_cast<uint64_t>(out.size() - hdrStart);
    if (hdrLen > kMaxU32) {
        return std::unexpected("DWARF v5 .debug_line header exceeds 32-bit length limit");
    }
    patchU32(out, hdrLenPos, static_cast<uint32_t>(hdrLen));

    auto lookupFileIdx = [&](FileId fid) -> uint32_t {
        if (fid != kInvalidFile) {
            if (const auto it = ftab.fileIdToIdx.find(fid); it != ftab.fileIdToIdx.end()) {
                return it->second;
            }
        }
        return 0U;
    };

    for (const auto& fn : info.funcs) {
        if (fn.codeEnd <= fn.codeStart) {
            continue;
        }
        std::vector<ResolvedLineRow> rows;
        rows.reserve(fn.lines.size() + 2U);
        for (const auto& raw : fn.lines) {
            if (raw.codeOffset < fn.codeStart || raw.codeOffset >= fn.codeEnd) {
                continue;
            }
            const FileId fid = (raw.span.file != kInvalidFile) ? raw.span.file : fn.declSpan.file;
            const LineCol lc =
                (raw.span.file != kInvalidFile) ? sources.lineCol(raw.span) : sources.lineCol(fn.declSpan);
            const uint32_t fidx = lookupFileIdx(fid);
            const uint32_t line = (lc.line == 0U) ? 1U : lc.line;
            const uint32_t col = (lc.col == 0U) ? 1U : lc.col;

            if (!rows.empty()) {
                auto& prev = rows.back();
                if (raw.codeOffset < prev.codeOffset) {
                    continue;
                }
                if (raw.codeOffset == prev.codeOffset) {
                    prev.fileIdx = fidx;
                    prev.line = line;
                    prev.col = col;
                    prev.isStmt = prev.isStmt || raw.isStmt;
                    prev.prologueEnd = prev.prologueEnd || raw.prologueEnd;
                    continue;
                }
                if (prev.fileIdx == fidx && prev.line == line && !raw.prologueEnd) {
                    continue;
                }
            }
            rows.push_back(ResolvedLineRow{raw.codeOffset, fidx, line, col, raw.isStmt, raw.prologueEnd});
        }
        if (rows.empty()) {
            const LineCol lc = sources.lineCol(fn.declSpan);
            rows.push_back(ResolvedLineRow{
                fn.codeStart,
                lookupFileIdx(fn.declSpan.file),
                (lc.line == 0U) ? 1U : lc.line,
                (lc.col == 0U) ? 1U : lc.col,
                true,
                false,
            });
        }

        // Start a contiguous line sequence for this function.
        // Initial state machine registers after sequence reset: address=0, file=1, line=1, col=0, is_stmt=1.
        uint64_t curAddr = textVaddr + rows.front().codeOffset;
        uint32_t curFile = 1U;
        uint32_t curLine = 1U;
        uint32_t curCol = 0U;
        bool curIsStmt = true;

        // DW_LNE_set_address(curAddr)
        out.push_back(0U);
        pushUleb128(out, 9U);
        out.push_back(kDwLneSetAddress);
        pushU64(out, curAddr);

        for (const auto& row : rows) {
            const uint64_t targetAddr = textVaddr + row.codeOffset;
            if (targetAddr > curAddr) {
                out.push_back(kDwLnsAdvancePc);
                pushUleb128(out, targetAddr - curAddr);
                curAddr = targetAddr;
            }
            if (row.fileIdx != curFile) {
                out.push_back(kDwLnsSetFile);
                pushUleb128(out, row.fileIdx);
                curFile = row.fileIdx;
            }
            if (row.line != curLine) {
                out.push_back(kDwLnsAdvanceLine);
                pushSleb128(out, static_cast<int64_t>(row.line) - static_cast<int64_t>(curLine));
                curLine = row.line;
            }
            if (row.col != curCol) {
                out.push_back(kDwLnsSetColumn);
                pushUleb128(out, row.col);
                curCol = row.col;
            }
            if (row.isStmt != curIsStmt) {
                out.push_back(kDwLnsNegateStmt);
                curIsStmt = row.isStmt;
            }
            if (row.prologueEnd) {
                out.push_back(kDwLnsSetPrologueEnd);
            }
            out.push_back(kDwLnsCopy);
        }

        const uint64_t endAddr = textVaddr + fn.codeEnd;
        if (endAddr > curAddr) {
            out.push_back(kDwLnsAdvancePc);
            pushUleb128(out, endAddr - curAddr);
        }
        // DW_LNE_end_sequence
        out.push_back(0U);
        pushUleb128(out, 1U);
        out.push_back(kDwLneEndSequence);
    }

    const uint64_t unitLen = static_cast<uint64_t>(out.size() - (unitLenPos + 4U));
    if (unitLen > kMaxDwarf32UnitLength) {
        return std::unexpected("DWARF v5 .debug_line unit exceeds 32-bit length limit");
    }
    patchU32(out, unitLenPos, static_cast<uint32_t>(unitLen));
    return out;
}

class TypeDieEmitter
{
public:
    TypeDieEmitter(std::vector<uint8_t>& infoOut, DebugStrTable& strtab, const TypePool& types,
                   const StringPool& strings)
        : m_out(infoOut)
        , m_strtab(strtab)
        , m_types(types)
        , m_strings(strings)
    {
    }

    void emitPrimitives()
    {
        m_i8Off = emitBase("i8", kDwAteSigned, 1U);
        m_i16Off = emitBase("i16", kDwAteSigned, 2U);
        m_i32Off = emitBase("i32", kDwAteSigned, 4U);
        m_i64Off = emitBase("i64", kDwAteSigned, 8U);
        m_isizeOff = emitBase("isize", kDwAteSigned, 8U);
        m_u8Off = emitBase("u8", kDwAteUnsigned, 1U);
        m_u16Off = emitBase("u16", kDwAteUnsigned, 2U);
        m_u32Off = emitBase("u32", kDwAteUnsigned, 4U);
        m_u64Off = emitBase("u64", kDwAteUnsigned, 8U);
        m_usizeOff = emitBase("usize", kDwAteUnsigned, 8U);
        m_f32Off = emitBase("f32", kDwAteFloat, 4U);
        m_f64Off = emitBase("f64", kDwAteFloat, 8U);
        m_boolOff = emitBase("bool", kDwAteBoolean, 1U);

        m_ptrOff = curDieOff();
        pushUleb128(m_out, kAbbrevPointerType);
        m_out.push_back(8U);

        // Emit slice fat-pointer struct for Str / view [T].
        m_strOff = curDieOff();
        pushUleb128(m_out, kAbbrevStructType);
        pushU32(m_out, m_strtab.intern("Str"));
        pushUleb128(m_out, 16U);
        emitMember("ptr", m_ptrOff, 0U);
        emitMember("len", m_usizeOff, 8U);
        m_out.push_back(0U);
    }

    uint32_t ensureTypeDie(TypeId ty)
    {
        TypeId u = ty;
        for (int i = 0; i < 16; ++i) {
            if (m_types.kindOf(u) == TypeKind::Distinct) {
                u = m_types.distinctInfo(u).underlying;
            } else {
                break;
            }
        }
        switch (m_types.kindOf(u)) {
        case TypeKind::I8:
            return m_i8Off;
        case TypeKind::I16:
        case TypeKind::I16Le:
        case TypeKind::I16Be:
            return m_i16Off;
        case TypeKind::I32:
        case TypeKind::I32Le:
        case TypeKind::I32Be:
            return m_i32Off;
        case TypeKind::I64:
        case TypeKind::I64Le:
        case TypeKind::I64Be:
            return m_i64Off;
        case TypeKind::ISize:
            return m_isizeOff;
        case TypeKind::U8:
            return m_u8Off;
        case TypeKind::U16:
        case TypeKind::U16Le:
        case TypeKind::U16Be:
            return m_u16Off;
        case TypeKind::U32:
        case TypeKind::U32Le:
        case TypeKind::U32Be:
            return m_u32Off;
        case TypeKind::U64:
        case TypeKind::U64Le:
        case TypeKind::U64Be:
            return m_u64Off;
        case TypeKind::USize:
            return m_usizeOff;
        case TypeKind::F32:
            return m_f32Off;
        case TypeKind::F64:
            return m_f64Off;
        case TypeKind::Bool:
            return m_boolOff;
        case TypeKind::CPtr:
        case TypeKind::CStr:
        case TypeKind::CFn:
        case TypeKind::ScopeHandle:
        case TypeKind::Task:
            return m_ptrOff;
        case TypeKind::Str:
        case TypeKind::ViewSlice:
            return m_strOff;
        case TypeKind::Enum: {
            const auto& ei = m_types.enumInfo(u);
            bool hasPayload = false;
            for (const auto& v : ei.variants) {
                if (!v.payloads.empty()) {
                    hasPayload = true;
                    break;
                }
            }
            if (!hasPayload) {
                return ei.isOpenExternC ? m_i32Off : m_u32Off;
            }
            return emitOpaqueAggregate(u, "enum");
        }
        case TypeKind::Struct:
            return ensureStructDie(u);
        default:
            return emitOpaqueAggregate(u, "value");
        }
    }

    bool overflow() const
    {
        return m_overflow;
    }

private:
    std::vector<uint8_t>& m_out;
    DebugStrTable& m_strtab;
    const TypePool& m_types;
    const StringPool& m_strings;

    uint32_t m_i8Off = 0;
    uint32_t m_i16Off = 0;
    uint32_t m_i32Off = 0;
    uint32_t m_i64Off = 0;
    uint32_t m_isizeOff = 0;
    uint32_t m_u8Off = 0;
    uint32_t m_u16Off = 0;
    uint32_t m_u32Off = 0;
    uint32_t m_u64Off = 0;
    uint32_t m_usizeOff = 0;
    uint32_t m_f32Off = 0;
    uint32_t m_f64Off = 0;
    uint32_t m_boolOff = 0;
    uint32_t m_ptrOff = 0;
    uint32_t m_strOff = 0;
    bool m_overflow = false;

    std::unordered_map<TypeId, uint32_t> m_emittedTypes;
    std::unordered_set<TypeId> m_inProgress;

    uint32_t curDieOff()
    {
        if (m_out.size() > kMaxU32) {
            m_overflow = true;
            return 0U;
        }
        return static_cast<uint32_t>(m_out.size());
    }

    uint32_t emitBase(std::string_view name, uint8_t enc, uint8_t sz)
    {
        const uint32_t off = curDieOff();
        pushUleb128(m_out, kAbbrevBaseType);
        pushU32(m_out, m_strtab.intern(name));
        m_out.push_back(enc);
        m_out.push_back(sz);
        return off;
    }

    void emitMember(std::string_view name, uint32_t typeOff, uint64_t byteOff)
    {
        pushUleb128(m_out, kAbbrevMember);
        pushU32(m_out, m_strtab.intern(name));
        pushU32(m_out, typeOff);
        pushUleb128(m_out, byteOff);
    }

    uint32_t emitOpaqueAggregate(TypeId u, std::string_view fallbackName)
    {
        if (const auto it = m_emittedTypes.find(u); it != m_emittedTypes.end()) {
            return it->second;
        }
        const auto lay = m_types.layoutOf(u);
        const uint64_t sz = (lay.valid && lay.size > 0U) ? lay.size : 8U;
        const uint32_t off = curDieOff();
        pushUleb128(m_out, kAbbrevStructOpaque);
        pushU32(m_out, m_strtab.intern(fallbackName));
        pushUleb128(m_out, sz);
        m_emittedTypes[u] = off;
        return off;
    }

    uint32_t ensureStructDie(TypeId u)
    {
        if (const auto it = m_emittedTypes.find(u); it != m_emittedTypes.end()) {
            return it->second;
        }
        if (m_inProgress.contains(u)) {
            return m_ptrOff;
        }
        m_inProgress.insert(u);

        const auto& si = m_types.structInfo(u);
        const auto sl = m_types.structLayoutOf(u);
        const std::string_view sname = (si.name != kInvalidSym) ? m_strings.view(si.name) : std::string_view("struct");
        const uint64_t byteSize = (sl.valid && sl.size > 0U) ? sl.size : 1U;

        struct MemberDesc
        {
            std::string_view name;
            uint32_t typeOff;
            uint64_t byteOff;
        };
        std::vector<MemberDesc> members;
        if (sl.valid && si.fields.size() == sl.fields.size()) {
            members.reserve(si.fields.size());
            for (size_t i = 0; i < si.fields.size(); ++i) {
                const TypeId fty = si.fields[i].type;
                const TypeKind fk = m_types.kindOf(fty);
                if (fk == TypeKind::Unit || fk == TypeKind::Never || fk == TypeKind::Error) {
                    continue;
                }
                const uint32_t fTypeOff = ensureTypeDie(fty);
                const std::string_view fname =
                    (si.fields[i].name != kInvalidSym) ? m_strings.view(si.fields[i].name) : std::string_view("field");
                const uint64_t foff = si.isUnion ? 0ULL : sl.fields[i].byteOffset;
                members.push_back(MemberDesc{fname, fTypeOff, foff});
            }
        }

        const uint32_t off = curDieOff();
        if (members.empty()) {
            pushUleb128(m_out, si.isUnion ? kAbbrevUnionOpaque : kAbbrevStructOpaque);
            pushU32(m_out, m_strtab.intern(sname));
            pushUleb128(m_out, byteSize);
        } else {
            pushUleb128(m_out, si.isUnion ? kAbbrevUnionType : kAbbrevStructType);
            pushU32(m_out, m_strtab.intern(sname));
            pushUleb128(m_out, byteSize);
            for (const auto& m : members) {
                emitMember(m.name, m.typeOff, m.byteOff);
            }
            m_out.push_back(0U);
        }

        m_inProgress.erase(u);
        m_emittedTypes[u] = off;
        return off;
    }
};

} // namespace

std::expected<ElfDebugSections, std::string> encodeDwarf5(const DwarfProgramInfo& info, const SourceManager& sources,
                                                          const TypePool& types, const StringPool& strings,
                                                          uint64_t textVaddr)
{
    ElfDebugSections secs;
    DebugStrTable strtab;
    FileTable ftab;

    // Register primary source file at index 0 (DWARF v5 convention: file_names[0] matches DW_AT_name,
    // directories[0] matches DW_AT_comp_dir).
    (void)ftab.internFile(info.primaryFile, sources);
    for (const auto& fn : info.funcs) {
        if (fn.declSpan.file != kInvalidFile) {
            (void)ftab.internFile(fn.declSpan.file, sources);
        }
        for (const auto& line : fn.lines) {
            if (line.span.file != kInvalidFile) {
                (void)ftab.internFile(line.span.file, sources);
            }
        }
        for (const auto& v : fn.vars) {
            if (v.span.file != kInvalidFile) {
                (void)ftab.internFile(v.span.file, sources);
            }
        }
    }

    uint64_t cuLowPc = std::numeric_limits<uint64_t>::max();
    uint64_t cuHighPc = 0ULL;
    for (const auto& fn : info.funcs) {
        if (fn.codeEnd <= fn.codeStart) {
            continue;
        }
        const uint64_t lo = textVaddr + fn.codeStart;
        const uint64_t hi = textVaddr + fn.codeEnd;
        if (lo < cuLowPc) {
            cuLowPc = lo;
        }
        if (hi > cuHighPc) {
            cuHighPc = hi;
        }
    }
    if (cuLowPc == std::numeric_limits<uint64_t>::max() || cuHighPc <= cuLowPc) {
        cuLowPc = textVaddr;
        cuHighPc = textVaddr + 1ULL;
    }

    secs.debugAbbrev = buildDebugAbbrev();
    auto debugLineExp = buildDebugLine(info, ftab, sources, textVaddr);
    if (!debugLineExp) {
        return std::unexpected(debugLineExp.error());
    }
    secs.debugLine = std::move(*debugLineExp);

    // Build .debug_info (DWARF v5 32-bit Compile Unit).
    std::vector<uint8_t> dinfo;
    dinfo.reserve(1024U);

    // 12-byte DWARF v5 CU header: unit_length (4), version (2), unit_type (1), address_size (1), abbrev_offset (4).
    const size_t cuLenPos = dinfo.size();
    pushU32(dinfo, 0U);
    pushU16(dinfo, 5U);
    dinfo.push_back(kDwUtCompile);
    dinfo.push_back(8U);
    pushU32(dinfo, 0U);

    // DW_TAG_compile_unit
    pushUleb128(dinfo, kAbbrevCompileUnit);
    pushU32(dinfo, strtab.intern("stria"));
    pushU16(dinfo, kDwLangC11);
    pushU32(dinfo, strtab.intern(ftab.files[0].name));
    pushU32(dinfo, strtab.intern(ftab.dirs[0]));
    pushU64(dinfo, cuLowPc);
    pushUleb128(dinfo, cuHighPc - cuLowPc);
    pushU32(dinfo, 0U); // DW_AT_stmt_list = 0

    TypeDieEmitter typeEmitter(dinfo, strtab, types, strings);
    typeEmitter.emitPrimitives();

    // Pre-emit any struct/complex types referenced by function signatures or locals so all DW_FORM_ref4 are valid.
    for (const auto& fn : info.funcs) {
        if (fn.codeEnd <= fn.codeStart) {
            continue;
        }
        if (fn.hasReturnType) {
            (void)typeEmitter.ensureTypeDie(fn.returnType);
        }
        for (const auto& v : fn.vars) {
            const TypeKind vk = types.kindOf(v.type);
            if (vk != TypeKind::Unit && vk != TypeKind::Never && vk != TypeKind::Error) {
                (void)typeEmitter.ensureTypeDie(v.type);
            }
        }
    }

    auto lookupFileIdx = [&](FileId fid) -> uint32_t {
        if (fid != kInvalidFile) {
            if (const auto it = ftab.fileIdToIdx.find(fid); it != ftab.fileIdToIdx.end()) {
                return it->second;
            }
        }
        return 0U;
    };

    for (const auto& fn : info.funcs) {
        if (fn.codeEnd <= fn.codeStart) {
            continue;
        }
        const uint32_t fnFileIdx = lookupFileIdx(fn.declSpan.file);
        const LineCol fnLc = sources.lineCol(fn.declSpan);
        const uint32_t fnLine = (fnLc.line == 0U) ? 1U : fnLc.line;
        const uint64_t fnLowPc = textVaddr + fn.codeStart;
        const uint64_t fnSize = static_cast<uint64_t>(fn.codeEnd - fn.codeStart);

        if (fn.hasReturnType) {
            const uint32_t retTypeOff = typeEmitter.ensureTypeDie(fn.returnType);
            pushUleb128(dinfo, kAbbrevSubprogramTyped);
            pushU32(dinfo, strtab.intern(fn.name));
            pushUleb128(dinfo, fnFileIdx);
            pushUleb128(dinfo, fnLine);
            pushU64(dinfo, fnLowPc);
            pushUleb128(dinfo, fnSize);
            // DW_AT_frame_base = [DW_OP_reg6] (rbp)
            pushUleb128(dinfo, 1U);
            dinfo.push_back(kDwOpReg6);
            pushU32(dinfo, retTypeOff);
            dinfo.push_back(fn.isGlobal ? 1U : 0U);
        } else {
            pushUleb128(dinfo, kAbbrevSubprogramVoid);
            pushU32(dinfo, strtab.intern(fn.name));
            pushUleb128(dinfo, fnFileIdx);
            pushUleb128(dinfo, fnLine);
            pushU64(dinfo, fnLowPc);
            pushUleb128(dinfo, fnSize);
            pushUleb128(dinfo, 1U);
            dinfo.push_back(kDwOpReg6);
            dinfo.push_back(fn.isGlobal ? 1U : 0U);
        }

        for (const auto& v : fn.vars) {
            if (v.name.empty() || v.rbpOffset == 0) {
                continue;
            }
            const TypeKind vk = types.kindOf(v.type);
            if (vk == TypeKind::Unit || vk == TypeKind::Never || vk == TypeKind::Error) {
                continue;
            }
            const uint32_t vTypeOff = typeEmitter.ensureTypeDie(v.type);
            const FileId vFid = (v.span.file != kInvalidFile) ? v.span.file : fn.declSpan.file;
            const uint32_t vFileIdx = lookupFileIdx(vFid);
            const LineCol vLc = (v.span.file != kInvalidFile) ? sources.lineCol(v.span) : fnLc;
            const uint32_t vLine = (vLc.line == 0U) ? fnLine : vLc.line;

            std::vector<uint8_t> locExpr;
            locExpr.push_back(kDwOpFbreg);
            pushSleb128(locExpr, static_cast<int64_t>(v.rbpOffset));
            if (v.isPtr) {
                locExpr.push_back(kDwOpDeref);
            }

            pushUleb128(dinfo, v.isParam ? kAbbrevFormalParam : kAbbrevVariable);
            pushU32(dinfo, strtab.intern(v.name));
            pushUleb128(dinfo, vFileIdx);
            pushUleb128(dinfo, vLine);
            pushU32(dinfo, vTypeOff);
            pushUleb128(dinfo, static_cast<uint64_t>(locExpr.size()));
            dinfo.insert(dinfo.end(), locExpr.begin(), locExpr.end());
        }

        dinfo.push_back(0U); // End children of DW_TAG_subprogram.
    }

    dinfo.push_back(0U); // End children of DW_TAG_compile_unit.
    const uint64_t cuLen = static_cast<uint64_t>(dinfo.size() - (cuLenPos + 4U));
    if (cuLen > kMaxDwarf32UnitLength || typeEmitter.overflow() || strtab.overflow || strtab.bytes.size() > kMaxU32) {
        return std::unexpected("DWARF v5 .debug_info or .debug_str exceeds 32-bit offset limit");
    }
    patchU32(dinfo, cuLenPos, static_cast<uint32_t>(cuLen));

    secs.debugInfo = std::move(dinfo);
    secs.debugStr = std::move(strtab.bytes);

    // Populate ELF .symtab function symbols (_start + all emitted functions).
    if (info.entryStubEnd > info.entryStubStart) {
        secs.funcSymbols.push_back(ElfFuncSymbol{
            "_start",
            info.entryStubStart,
            info.entryStubEnd - info.entryStubStart,
            true,
        });
    }
    for (const auto& fn : info.funcs) {
        if (fn.codeEnd <= fn.codeStart || fn.name.empty()) {
            continue;
        }
        secs.funcSymbols.push_back(ElfFuncSymbol{
            fn.name,
            fn.codeStart,
            fn.codeEnd - fn.codeStart,
            fn.isGlobal,
        });
    }

    return secs;
}

} // namespace Stria
