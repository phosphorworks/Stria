// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "ObjectFormats.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>
#include <sys/stat.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace NativeTargetsDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

bool readBinaryFile(const std::filesystem::path& path, std::string& out)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    out = oss.str();
    return in.good() || in.eof();
}

uint16_t readLe16(std::string_view b, size_t off)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(b[off])
                                 | (static_cast<uint16_t>(static_cast<uint8_t>(b[off + 1U])) << 8U));
}

uint32_t readLe32(std::string_view b, size_t off)
{
    return static_cast<uint32_t>(static_cast<uint8_t>(b[off]))
        | (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 1U])) << 8U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 2U])) << 16U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 3U])) << 24U);
}

uint64_t readLe64(std::string_view b, size_t off)
{
    return static_cast<uint64_t>(readLe32(b, off)) | (static_cast<uint64_t>(readLe32(b, off + 4U)) << 32U);
}

bool readUleb128(std::string_view b, size_t& pos, uint64_t& out)
{
    uint64_t result = 0ULL;
    unsigned shift = 0U;
    while (pos < b.size()) {
        const uint8_t byte = static_cast<uint8_t>(b[pos++]);
        result |= static_cast<uint64_t>(byte & 0x7FU) << shift;
        if ((byte & 0x80U) == 0U) {
            out = result;
            return true;
        }
        shift += 7U;
        if (shift >= 64U) {
            return false;
        }
    }
    return false;
}

void verifyAarch64Elf64(const std::filesystem::path& exePath, std::string& bytesOut)
{
    ASSERT_TRUE(readBinaryFile(exePath, bytesOut)) << "cannot read " << exePath;
    ASSERT_GE(bytesOut.size(), 64U + 56U);

    EXPECT_EQ(static_cast<uint8_t>(bytesOut[0]), 0x7FU);
    EXPECT_EQ(bytesOut[1], 'E');
    EXPECT_EQ(bytesOut[2], 'L');
    EXPECT_EQ(bytesOut[3], 'F');
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[4]), 2U); // ELFCLASS64
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[5]), 1U); // ELFDATA2LSB
    EXPECT_EQ(readLe16(bytesOut, 16), 2U); // ET_EXEC
    EXPECT_EQ(readLe16(bytesOut, 18), 183U); // EM_AARCH64

    const uint64_t entry = readLe64(bytesOut, 24);
    const uint64_t phoff = readLe64(bytesOut, 32);
    const uint16_t phentsize = readLe16(bytesOut, 54);
    const uint16_t phnum = readLe16(bytesOut, 56);
    EXPECT_EQ(phoff, 64ULL);
    EXPECT_EQ(phentsize, 56U);
    ASSERT_GE(phnum, 1U);
    ASSERT_GE(bytesOut.size(), phoff + (static_cast<uint64_t>(phnum) * phentsize));

    bool entryCovered = false;
    uint64_t textFileOff = 0U;
    uint64_t textEnd = 0U;
    for (uint16_t i = 0; i < phnum; ++i) {
        const size_t base = static_cast<size_t>(phoff) + (static_cast<size_t>(i) * phentsize);
        const uint32_t pType = readLe32(bytesOut, base);
        const uint32_t pFlags = readLe32(bytesOut, base + 4);
        const uint64_t pOffset = readLe64(bytesOut, base + 8);
        const uint64_t pVaddr = readLe64(bytesOut, base + 16);
        const uint64_t pFilesz = readLe64(bytesOut, base + 32);
        const uint64_t pMemsz = readLe64(bytesOut, base + 40);
        if (pType == 1U) {
            EXPECT_EQ(pOffset % 4096ULL, pVaddr % 4096ULL);
            EXPECT_GE(pMemsz, pFilesz);
            EXPECT_LE(pOffset + pFilesz, bytesOut.size());
            if ((pFlags & 1U) != 0U && entry >= pVaddr && (entry - pVaddr) < pMemsz) {
                entryCovered = true;
                textFileOff = pOffset + (entry - pVaddr);
                textEnd = pOffset + pFilesz;
            }
        }
    }
    EXPECT_TRUE(entryCovered);
    ASSERT_GT(textEnd, textFileOff);
    EXPECT_EQ((textEnd - textFileOff) % 4ULL, 0ULL) << "AArch64 instructions must be 4-byte aligned";

    // Decode emitted 32-bit AArch64 words to verify svc #0 and ret are present.
    bool sawSvc0 = false;
    bool sawRet = false;
    for (size_t off = static_cast<size_t>(textFileOff); off + 4U <= static_cast<size_t>(textEnd); off += 4U) {
        const uint32_t word = readLe32(bytesOut, off);
        if (word == 0xD4000001U) {
            sawSvc0 = true;
        }
        if (word == 0xD65F03C0U) {
            sawRet = true;
        }
    }
    EXPECT_TRUE(sawSvc0) << "expected Linux AArch64 svc #0 syscall instruction";
    EXPECT_TRUE(sawRet) << "expected AArch64 ret instruction";

    struct stat st{};
    ASSERT_EQ(::stat(exePath.c_str(), &st), 0);
    EXPECT_NE(st.st_mode & S_IXUSR, 0U);
}

void verifyWasmBinaryStructure(const std::filesystem::path& wasmPath, std::string& bytesOut,
                               const std::vector<std::string>& expectedExports, bool expectMemory64 = false)
{
    ASSERT_TRUE(readBinaryFile(wasmPath, bytesOut)) << "cannot read " << wasmPath;
    ASSERT_GE(bytesOut.size(), 8U);
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[0]), 0x00U);
    EXPECT_EQ(bytesOut[1], 'a');
    EXPECT_EQ(bytesOut[2], 's');
    EXPECT_EQ(bytesOut[3], 'm');
    EXPECT_EQ(readLe32(bytesOut, 4), 1U);

    size_t pos = 8U;
    uint8_t prevSecId = 0U;
    bool sawType = false;
    bool sawFunc = false;
    bool sawMem = false;
    bool sawExport = false;
    bool sawCode = false;
    std::vector<std::string> foundExports;

    while (pos < bytesOut.size()) {
        const uint8_t secId = static_cast<uint8_t>(bytesOut[pos++]);
        if (secId != 0U) {
            EXPECT_GT(secId, prevSecId) << "Wasm sections must appear in strictly increasing ID order";
            prevSecId = secId;
        }
        uint64_t secLen = 0ULL;
        ASSERT_TRUE(readUleb128(bytesOut, pos, secLen));
        ASSERT_LE(pos + secLen, bytesOut.size());
        const size_t secEnd = pos + static_cast<size_t>(secLen);

        if (secId == 1U) {
            sawType = true;
        } else if (secId == 3U) {
            sawFunc = true;
        } else if (secId == 5U) {
            sawMem = true;
            size_t mpos = pos;
            uint64_t memCount = 0ULL;
            ASSERT_TRUE(readUleb128(bytesOut, mpos, memCount));
            ASSERT_GE(memCount, 1ULL);
            ASSERT_LT(mpos, secEnd);
            const uint8_t memFlags = static_cast<uint8_t>(bytesOut[mpos]);
            EXPECT_EQ((memFlags & 0x04U) != 0U, expectMemory64)
                << "memory section flags mismatch (memFlags=" << static_cast<unsigned>(memFlags) << ")";
        } else if (secId == 7U) {
            sawExport = true;
            size_t epos = pos;
            uint64_t count = 0ULL;
            ASSERT_TRUE(readUleb128(bytesOut, epos, count));
            for (uint64_t i = 0; i < count; ++i) {
                uint64_t nameLen = 0ULL;
                ASSERT_TRUE(readUleb128(bytesOut, epos, nameLen));
                ASSERT_LE(epos + nameLen + 1U, secEnd);
                foundExports.emplace_back(bytesOut.substr(epos, static_cast<size_t>(nameLen)));
                epos += static_cast<size_t>(nameLen);
                ++epos; // export kind
                uint64_t idx = 0ULL;
                ASSERT_TRUE(readUleb128(bytesOut, epos, idx));
            }
            EXPECT_EQ(epos, secEnd);
        } else if (secId == 10U) {
            sawCode = true;
            size_t cpos = pos;
            uint64_t fnCount = 0ULL;
            ASSERT_TRUE(readUleb128(bytesOut, cpos, fnCount));
            EXPECT_GT(fnCount, 0ULL);
            for (uint64_t i = 0; i < fnCount; ++i) {
                uint64_t bodySize = 0ULL;
                ASSERT_TRUE(readUleb128(bytesOut, cpos, bodySize));
                ASSERT_GT(bodySize, 0ULL);
                ASSERT_LE(cpos + bodySize, secEnd);
                EXPECT_EQ(static_cast<uint8_t>(bytesOut[cpos + static_cast<size_t>(bodySize) - 1U]), 0x0BU);
                cpos += static_cast<size_t>(bodySize);
            }
            EXPECT_EQ(cpos, secEnd);
        }

        pos = secEnd;
    }
    EXPECT_EQ(pos, bytesOut.size());
    EXPECT_TRUE(sawType);
    EXPECT_TRUE(sawFunc);
    EXPECT_TRUE(sawMem);
    EXPECT_TRUE(sawExport);
    EXPECT_TRUE(sawCode);

    for (const auto& expected : expectedExports) {
        bool found = false;
        for (const auto& got : foundExports) {
            if (got == expected) {
                found = true;
                break;
            }
        }
        EXPECT_TRUE(found) << "missing expected Wasm export: " << expected;
    }
}

std::string extractWasmCodeSection(std::string_view bytes)
{
    size_t pos = 8U;
    while (pos < bytes.size()) {
        const uint8_t secId = static_cast<uint8_t>(bytes[pos++]);
        uint64_t secLen = 0ULL;
        if (!readUleb128(bytes, pos, secLen) || pos + secLen > bytes.size()) {
            return {};
        }
        if (secId == 10U) {
            return std::string(bytes.substr(pos, static_cast<size_t>(secLen)));
        }
        pos += static_cast<size_t>(secLen);
    }
    return {};
}

std::string extractWasmFunctionBody(std::string_view bytes, uint32_t fnIdx)
{
    const std::string codeSec = extractWasmCodeSection(bytes);
    size_t pos = 0U;
    uint64_t count = 0ULL;
    if (!readUleb128(codeSec, pos, count) || fnIdx >= count) {
        return {};
    }
    for (uint64_t i = 0ULL; i < count; ++i) {
        uint64_t bodySize = 0ULL;
        if (!readUleb128(codeSec, pos, bodySize) || pos + bodySize > codeSec.size()) {
            return {};
        }
        if (i == fnIdx) {
            return codeSec.substr(pos, static_cast<size_t>(bodySize));
        }
        pos += static_cast<size_t>(bodySize);
    }
    return {};
}

size_t countByteSeq(std::string_view haystack, std::initializer_list<uint8_t> needle)
{
    if (needle.size() == 0U || needle.size() > haystack.size()) {
        return 0U;
    }
    const std::vector<uint8_t> pat(needle);
    size_t count = 0U;
    for (size_t i = 0; i + pat.size() <= haystack.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < pat.size(); ++j) {
            if (static_cast<uint8_t>(haystack[i + j]) != pat[j]) {
                match = false;
                break;
            }
        }
        if (match) {
            ++count;
        }
    }
    return count;
}

bool bytesContainSeq(std::string_view haystack, std::initializer_list<uint8_t> needle)
{
    return countByteSeq(haystack, needle) > 0U;
}

void verifyPe32PlusExecutable(const std::filesystem::path& pePath)
{
    std::string b;
    ASSERT_TRUE(readBinaryFile(pePath, b)) << "cannot read " << pePath;
    ASSERT_GE(b.size(), 0x200U);

    EXPECT_EQ(b[0], 'M');
    EXPECT_EQ(b[1], 'Z');
    const uint32_t lfanew = readLe32(b, 0x3C);
    ASSERT_LE(static_cast<uint64_t>(lfanew) + 4ULL + 20ULL + 240ULL, static_cast<uint64_t>(b.size()));
    EXPECT_EQ(b[lfanew], 'P');
    EXPECT_EQ(b[lfanew + 1U], 'E');
    EXPECT_EQ(b[lfanew + 2U], '\0');
    EXPECT_EQ(b[lfanew + 3U], '\0');

    const size_t coff = lfanew + 4U;
    EXPECT_EQ(readLe16(b, coff), 0x8664U); // IMAGE_FILE_MACHINE_AMD64
    const uint16_t numSecs = readLe16(b, coff + 2U);
    EXPECT_GE(numSecs, 1U);
    const uint16_t optSize = readLe16(b, coff + 16U);
    EXPECT_EQ(optSize, 240U);

    const size_t opt = coff + 20U;
    EXPECT_EQ(readLe16(b, opt), 0x020BU); // PE32+
    const uint32_t entryRva = readLe32(b, opt + 16U);
    const uint64_t imageBase = readLe64(b, opt + 24U);
    const uint32_t secAlign = readLe32(b, opt + 32U);
    const uint32_t fileAlign = readLe32(b, opt + 36U);
    const uint32_t sizeOfImage = readLe32(b, opt + 56U);
    const uint32_t sizeOfHeaders = readLe32(b, opt + 60U);
    const uint16_t subsystem = readLe16(b, opt + 68U);
    EXPECT_EQ(imageBase, 0x140000000ULL);
    EXPECT_EQ(secAlign, 0x1000U);
    EXPECT_EQ(fileAlign, 0x200U);
    EXPECT_EQ(subsystem, 3U); // CONSOLE
    EXPECT_EQ(sizeOfImage % secAlign, 0U);
    EXPECT_EQ(sizeOfHeaders % fileAlign, 0U);

    bool entryInText = false;
    const size_t secTable = opt + optSize;
    ASSERT_LE(secTable + (static_cast<size_t>(numSecs) * 40U), b.size());
    for (uint16_t i = 0; i < numSecs; ++i) {
        const size_t sh = secTable + (static_cast<size_t>(i) * 40U);
        const uint32_t vsize = readLe32(b, sh + 8U);
        const uint32_t rva = readLe32(b, sh + 12U);
        const uint32_t rawSz = readLe32(b, sh + 16U);
        const uint32_t rawPtr = readLe32(b, sh + 20U);
        EXPECT_EQ(rva % secAlign, 0U);
        EXPECT_EQ(rawSz % fileAlign, 0U);
        EXPECT_EQ(rawPtr % fileAlign, 0U);
        EXPECT_LE(static_cast<uint64_t>(rawPtr) + static_cast<uint64_t>(rawSz), static_cast<uint64_t>(b.size()));
        if (b.substr(sh, 5U) == ".text" && entryRva >= rva
            && static_cast<uint64_t>(entryRva) < static_cast<uint64_t>(rva) + static_cast<uint64_t>(vsize)) {
            entryInText = true;
        }
    }
    EXPECT_TRUE(entryInText);
}

void verifyCoffObject(const std::filesystem::path& objPath, const std::vector<std::string>& expectedSyms,
                      bool expectRelocs = false)
{
    std::string b;
    ASSERT_TRUE(readBinaryFile(objPath, b)) << "cannot read " << objPath;
    ASSERT_GE(b.size(), 20U + 40U);

    EXPECT_EQ(readLe16(b, 0U), 0x8664U); // IMAGE_FILE_MACHINE_AMD64
    const uint16_t numSecs = readLe16(b, 2U);
    const uint32_t symtabOff = readLe32(b, 8U);
    const uint32_t symCount = readLe32(b, 12U);
    const uint16_t optSize = readLe16(b, 16U);
    EXPECT_GE(numSecs, 1U);
    EXPECT_EQ(optSize, 0U);
    ASSERT_GT(symCount, 0U);

    const uint64_t secTableEnd = 20ULL + (static_cast<uint64_t>(numSecs) * 40ULL);
    ASSERT_LE(secTableEnd, static_cast<uint64_t>(b.size()));
    uint16_t textNreloc = 0U;
    for (uint16_t s = 0; s < numSecs; ++s) {
        const size_t sh = 20U + (static_cast<size_t>(s) * 40U);
        const uint64_t rawSz = readLe32(b, sh + 16U);
        const uint64_t rawPtr = readLe32(b, sh + 20U);
        const uint64_t relPtr = readLe32(b, sh + 24U);
        const uint16_t nrel = readLe16(b, sh + 32U);
        EXPECT_LE(rawPtr + rawSz, static_cast<uint64_t>(b.size()));
        if (nrel > 0U) {
            EXPECT_LE(relPtr + (static_cast<uint64_t>(nrel) * 10ULL), static_cast<uint64_t>(b.size()));
        }
        if (b.substr(sh, 5U) == ".text") {
            textNreloc = nrel;
        }
    }
    if (expectRelocs) {
        EXPECT_GT(textNreloc, 0U) << "expected COFF .text relocations for .rdata";
    }

    const uint64_t strtabOff64 = static_cast<uint64_t>(symtabOff) + (static_cast<uint64_t>(symCount) * 18ULL);
    ASSERT_LE(strtabOff64 + 4ULL, static_cast<uint64_t>(b.size()));
    const size_t strtabOff = static_cast<size_t>(strtabOff64);
    const uint32_t strtabSize = readLe32(b, strtabOff);
    ASSERT_LE(strtabOff64 + static_cast<uint64_t>(strtabSize), static_cast<uint64_t>(b.size()));

    std::vector<std::string> foundSyms;
    for (uint32_t i = 0; i < symCount; ++i) {
        const size_t entry = static_cast<size_t>(symtabOff) + (static_cast<size_t>(i) * 18U);
        if (readLe32(b, entry) == 0U) {
            const uint32_t off = readLe32(b, entry + 4U);
            ASSERT_LT(off, strtabSize);
            const size_t maxLen = static_cast<size_t>(strtabSize - off);
            const char* cstr = b.data() + strtabOff + off;
            foundSyms.emplace_back(cstr, strnlen(cstr, maxLen));
        } else {
            foundSyms.emplace_back(b.data() + entry, strnlen(b.data() + entry, 8U));
        }
    }

    for (const auto& expected : expectedSyms) {
        bool found = false;
        for (const auto& got : foundSyms) {
            if (got == expected) {
                found = true;
                break;
            }
        }
        EXPECT_TRUE(found) << "missing COFF symbol: " << expected;
    }
}

void verifyMachO64(const std::filesystem::path& path, uint32_t expectedCpuType, bool isObject,
                   const std::vector<std::string>& expectedObjSyms, bool expectRelocs = false)
{
    std::string b;
    ASSERT_TRUE(readBinaryFile(path, b)) << "cannot read " << path;
    ASSERT_GE(b.size(), 32U);

    EXPECT_EQ(readLe32(b, 0U), 0xFEEDFACFU); // MH_MAGIC_64
    EXPECT_EQ(readLe32(b, 4U), expectedCpuType);
    const uint32_t filetype = readLe32(b, 12U);
    const uint32_t ncmds = readLe32(b, 16U);
    const uint32_t sizeofcmds = readLe32(b, 20U);
    const uint32_t flags = readLe32(b, 24U);
    EXPECT_EQ(filetype, isObject ? 1U : 2U); // MH_OBJECT : MH_EXECUTE
    if (isObject) {
        EXPECT_EQ(flags, 0U) << "MH_OBJECT should not set MH_SUBSECTIONS_VIA_SYMBOLS";
    }
    ASSERT_LE(32ULL + static_cast<uint64_t>(sizeofcmds), static_cast<uint64_t>(b.size()));

    size_t pos = 32U;
    bool sawPagezero = false;
    bool sawTextSeg = false;
    bool sawMain = false;
    bool sawDylinker = false;
    bool sawDylib = false;
    bool sawSymtab = false;
    uint32_t textNreloc = 0U;
    std::vector<std::string> foundSyms;

    const uint64_t expectedPage = (expectedCpuType == 0x0100000CU) ? 0x4000ULL : 0x1000ULL;

    for (uint32_t i = 0; i < ncmds; ++i) {
        ASSERT_LE(pos + 8U, 32U + static_cast<size_t>(sizeofcmds));
        const uint32_t cmd = readLe32(b, pos);
        const uint32_t cmdsize = readLe32(b, pos + 4U);
        ASSERT_GE(cmdsize, 8U);
        ASSERT_LE(static_cast<uint64_t>(pos) + static_cast<uint64_t>(cmdsize),
                  32ULL + static_cast<uint64_t>(sizeofcmds));

        if (cmd == 0x19U) { // LC_SEGMENT_64
            ASSERT_GE(cmdsize, 72U);
            const std::string segname(b.data() + pos + 8U, strnlen(b.data() + pos + 8U, 16U));
            const uint64_t vmsize = readLe64(b, pos + 32U);
            const uint64_t fileoff = readLe64(b, pos + 40U);
            const uint64_t filesize = readLe64(b, pos + 48U);
            const uint32_t nsects = readLe32(b, pos + 64U);
            ASSERT_LE(fileoff, static_cast<uint64_t>(b.size()));
            EXPECT_LE(filesize, static_cast<uint64_t>(b.size()) - fileoff);
            if (!isObject && segname == "__PAGEZERO") {
                sawPagezero = true;
            }
            if (!isObject && segname == "__TEXT") {
                sawTextSeg = true;
                EXPECT_EQ(vmsize % expectedPage, 0ULL);
                EXPECT_GE(nsects, 1U);
            }
            if (isObject) {
                sawTextSeg = true;
                EXPECT_GE(nsects, 1U);
                ASSERT_GE(cmdsize, 72U + (static_cast<uint64_t>(nsects) * 80ULL));
                for (uint32_t s = 0; s < nsects; ++s) {
                    const size_t sect = pos + 72U + (static_cast<size_t>(s) * 80U);
                    const std::string sectname(b.data() + sect, strnlen(b.data() + sect, 16U));
                    const uint32_t reloff = readLe32(b, sect + 56U);
                    const uint32_t nreloc = readLe32(b, sect + 60U);
                    if (nreloc > 0U) {
                        EXPECT_LE(static_cast<uint64_t>(reloff) + (static_cast<uint64_t>(nreloc) * 8ULL),
                                  static_cast<uint64_t>(b.size()));
                    }
                    if (sectname == "__text") {
                        textNreloc = nreloc;
                    }
                }
            }
        } else if (cmd == 0x80000028U) { // LC_MAIN
            sawMain = true;
            const uint64_t entryoff = readLe64(b, pos + 8U);
            EXPECT_LT(entryoff, b.size());
        } else if (cmd == 0x0EU) { // LC_LOAD_DYLINKER
            sawDylinker = true;
        } else if (cmd == 0x0CU) { // LC_LOAD_DYLIB
            sawDylib = true;
        } else if (cmd == 0x02U) { // LC_SYMTAB
            sawSymtab = true;
            const uint64_t symoff = readLe32(b, pos + 8U);
            const uint64_t nsyms = readLe32(b, pos + 12U);
            const uint64_t stroff = readLe32(b, pos + 16U);
            const uint64_t strsize = readLe32(b, pos + 20U);
            ASSERT_LE(symoff + (nsyms * 16ULL), static_cast<uint64_t>(b.size()));
            ASSERT_LE(stroff + strsize, static_cast<uint64_t>(b.size()));
            for (uint64_t s = 0; s < nsyms; ++s) {
                const uint32_t strx = readLe32(b, static_cast<size_t>(symoff + (s * 16ULL)));
                ASSERT_LT(static_cast<uint64_t>(strx), strsize);
                const char* cstr = b.data() + static_cast<size_t>(stroff + strx);
                foundSyms.emplace_back(cstr, strnlen(cstr, static_cast<size_t>(strsize - strx)));
            }
        }

        pos += cmdsize;
    }

    EXPECT_TRUE(sawTextSeg);
    if (!isObject) {
        EXPECT_TRUE(sawPagezero);
        EXPECT_TRUE(sawMain);
        EXPECT_TRUE(sawDylinker);
        EXPECT_TRUE(sawDylib);
    } else {
        EXPECT_TRUE(sawSymtab);
        if (expectRelocs) {
            EXPECT_GT(textNreloc, 0U) << "expected Mach-O __text relocations for __const";
        }
        for (const auto& expected : expectedObjSyms) {
            bool found = false;
            for (const auto& got : foundSyms) {
                if (got == expected) {
                    found = true;
                    break;
                }
            }
            EXPECT_TRUE(found) << "missing Mach-O symbol: " << expected;
        }
    }
}

void runNodeWasmVerification(const std::filesystem::path& wasmPath, const std::filesystem::path& workDir)
{
    if (!StriaTest::hasExecutableInPath("node")) {
        return;
    }
    const auto scriptPath = workDir / "verify_wasm.mjs";
    constexpr std::string_view kJs = R"(
import fs from 'node:fs';
const wasmPath = process.argv[2];
const bytes = fs.readFileSync(wasmPath);
if (!WebAssembly.validate(bytes)) {
    console.error('WebAssembly.validate returned false');
    process.exit(2);
}
const { instance } = await WebAssembly.instantiate(bytes, {});
const ex = instance.exports;
const check = (name, got, want) => {
    if (got !== want) {
        console.error(`MISMATCH ${name}: got=${got} want=${want}`);
        process.exit(3);
    }
};
check('add_i32', ex.add_i32(19, 23), 42);
check('arith_i64', ex.arith_i64(100n, 7n), 714n);
check('sum_for', ex.sum_for(10), 55);
check('fact_rec', ex.fact_rec(6), 720);
check('loop_break_cont', ex.loop_break_cont(10), 25);
check('float_calc', ex.float_calc(2.5, 4.0), 12.5);
check('struct_and_array', ex.struct_and_array(10, 20), 66);
check('main', ex.main(), 42);
console.log('WASM_OK');
)";
    ASSERT_TRUE(StriaTest::writeTextFile(scriptPath, kJs));
    const ProcResult res = runCommand({"node", scriptPath.string(), wasmPath.string()});
    ASSERT_EQ(res.exitCode, 0) << "node stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_NE(res.stdoutText.find("WASM_OK"), std::string::npos) << res.stdoutText;
}

constexpr std::string_view kAarch64NeonSource = R"(module aarch64_neon

pub fn vec_f32_math(a: f32x4, b: f32x4) -> f32x4 {
    let s = a + b
    let m = s * b
    m - a
}

pub fn vec_i32_math(a: i32x4, b: i32x4) -> i32x4 {
    let s = a +% b
    s *% b
}

pub fn vec_u8_add(a: u8x16, b: u8x16) -> u8x16 {
    a +% b
}

fn sum_loop(n: i32) -> i32 {
    var total: i32 = 0
    for i in 1..=n {
        total = total + i
    }
    total
}

fn main() -> i32 {
    let fa = f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32)
    let fb = f32x4.splat(2.0f32)
    let fr = vec_f32_math(fa, fb)
    let ia = i32x4.new(1, 2, 3, 4)
    let ib = i32x4.splat(3)
    let ir = vec_i32_math(ia, ib)
    let ba = u8x16.splat(4u8)
    let bb = u8x16.splat(5u8)
    let br = vec_u8_add(ba, bb)
    var buf = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    u8x16.store(inout buf, 0usize, br)
    let loaded = u8x16.load(buf, 0usize)
    u8x16.store(inout buf, 0usize, loaded)
    io.println("aarch64 neon ready")
    sum_loop(5) + i32.trunc(fr.x) + ir.y + i32.from(buf[0usize])
}
)";

constexpr std::string_view kWasmSuiteSource = R"(module wasm_suite

struct Pair {
    a: i32,
    b: i32,
}

pub fn add_i32(x: i32, y: i32) -> i32 {
    x + y
}

pub fn arith_i64(x: i64, y: i64) -> i64 {
    (x * y) + (y * 2i64)
}

pub fn sum_for(n: i32) -> i32 {
    var acc: i32 = 0
    for i in 1..=n {
        acc = acc + i
    }
    acc
}

pub fn fact_rec(n: i32) -> i32 {
    if n <= 1 {
        1
    } else {
        n * fact_rec(n - 1)
    }
}

pub fn loop_break_cont(limit: i32) -> i32 {
    var i: i32 = 0
    var sum: i32 = 0
    loop {
        if i >= limit {
            break
        }
        i = i + 1
        if (i % 2) == 0 {
            continue
        }
        sum = sum + i
    }
    sum
}

pub fn float_calc(a: f64, b: f64) -> f64 {
    (a * b) + a
}

fn bump_pair(inout p: Pair, delta: i32) {
    p.a = p.a + delta
    p.b = p.b + delta
}

pub fn struct_and_array(x: i32, y: i32) -> i32 {
    var p = Pair.{ a: x, b: y }
    bump_pair(inout p, 3)
    var arr = [p.a, p.b, 10, 20]
    arr[2] = arr[2] + 0
    var total: i32 = 0
    for i in 0..4 {
        total = total + arr[usize.from(i)]
    }
    total
}

fn main() -> i32 {
    add_i32(20, 22)
}
)";

constexpr std::string_view kObjTargetSource = R"(module obj_target

pub fn compute_sum(a: i32, b: i32) -> i32 {
    var total: i32 = a
    for i in 0..b {
        total = total + i
    }
    total
}

fn main() -> i32 {
    compute_sum(12, 8)
}
)";

TEST(NativeTargetsTest, Aarch64LinuxElfWithNeonAndObjdumpCrossValidation)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_aarch64");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "neon.stria";
    const auto outPath = guard.path() / "neon_aarch64";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kAarch64NeonSource));

    const ProcResult res = runCommand(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "aarch64-linux-elf", "-o", outPath.string()});
    ASSERT_EQ(res.exitCode, 0) << "stderr:\n" << res.stderrText << "\nstdout:\n" << res.stdoutText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;

    std::string elfBytes;
    ASSERT_NO_FATAL_FAILURE(verifyAarch64Elf64(outPath, elfBytes));
    ASSERT_GE(elfBytes.size(), 32U);

    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const uint64_t entry = readLe64(elfBytes, 24);
        std::ostringstream startFlag;
        startFlag << "--start-address=0x" << std::hex << entry;
        const ProcResult dis =
            runCommand({"llvm-objdump", "-d", "--triple=aarch64-linux-gnu", startFlag.str(), outPath.string()});
        ASSERT_EQ(dis.exitCode, 0) << "llvm-objdump stderr:\n" << dis.stderrText;
        EXPECT_EQ(dis.stdoutText.find("<unknown>"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("fadd"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("fmul"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("add"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("svc"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("ret"), std::string::npos) << dis.stdoutText;
    }
}

TEST(NativeTargetsTest, Wasm32ValidatesAndExecutesUnderNodeV8)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_wasm32");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "suite.stria";
    const auto wasmPath = guard.path() / "suite.wasm";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kWasmSuiteSource));

    const ProcResult res =
        runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "--target=wasm32", "-o", wasmPath.string()});
    ASSERT_EQ(res.exitCode, 0) << "stderr:\n" << res.stderrText << "\nstdout:\n" << res.stdoutText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;

    std::string wasmBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(wasmPath, wasmBytes,
                                                      {"memory", "main", "add_i32", "arith_i64", "sum_for", "fact_rec",
                                                       "loop_break_cont", "float_calc", "struct_and_array"}));

    runNodeWasmVerification(wasmPath, guard.path());
}

TEST(NativeTargetsTest, WindowsPe32PlusAndCoffObjectWithObjdump)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_win");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "app.stria";
    const auto pePath = guard.path() / "app.exe";
    const auto coffPath = guard.path() / "app.obj";
    const auto peObjPath = guard.path() / "app_emit_obj.obj";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kObjTargetSource));

    const ProcResult peRes = runCommand(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "x86_64-windows-pe", "-o", pePath.string()});
    ASSERT_EQ(peRes.exitCode, 0) << peRes.stderrText;
    EXPECT_TRUE(peRes.stderrText.empty()) << peRes.stderrText;
    verifyPe32PlusExecutable(pePath);

    const ProcResult coffRes = runCommand(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "x86_64-windows-coff", "-o", coffPath.string()});
    ASSERT_EQ(coffRes.exitCode, 0) << coffRes.stderrText;
    EXPECT_TRUE(coffRes.stderrText.empty()) << coffRes.stderrText;
    verifyCoffObject(coffPath, {".text", "compute_sum", "main"});

    const ProcResult peObjRes = runCommand({STRIA_BIN_PATH, "build-native", srcPath.string(), "--target",
                                            "x86_64-windows-pe", "--emit-obj", "-o", peObjPath.string()});
    ASSERT_EQ(peObjRes.exitCode, 0) << peObjRes.stderrText;
    EXPECT_TRUE(peObjRes.stderrText.empty()) << peObjRes.stderrText;
    verifyCoffObject(peObjPath, {".text", "compute_sum", "main"});

    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const ProcResult disPe = runCommand({"llvm-objdump", "-p", "-d", pePath.string()});
        ASSERT_EQ(disPe.exitCode, 0) << "PE objdump stderr:\n" << disPe.stderrText;
        EXPECT_NE(disPe.stdoutText.find("retq"), std::string::npos) << disPe.stdoutText;

        const ProcResult disCoff = runCommand({"llvm-objdump", "-t", "-d", coffPath.string()});
        ASSERT_EQ(disCoff.exitCode, 0) << "COFF objdump stderr:\n" << disCoff.stderrText;
        EXPECT_NE(disCoff.stdoutText.find("compute_sum"), std::string::npos) << disCoff.stdoutText;
        EXPECT_NE(disCoff.stdoutText.find("main"), std::string::npos) << disCoff.stdoutText;
    }
}

TEST(NativeTargetsTest, MacosMachO64Arm64AndX64ExeAndObjectWithObjdump)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_macho");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "app.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kObjTargetSource));

    const auto armExe = guard.path() / "app_arm64_macho";
    const auto armObj = guard.path() / "app_arm64.o";
    const auto x64Exe = guard.path() / "app_x64_macho";
    const auto x64Obj = guard.path() / "app_x64.o";

    const ProcResult rArmExe = runCommand(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "aarch64-macos-macho", "-o", armExe.string()});
    ASSERT_EQ(rArmExe.exitCode, 0) << rArmExe.stderrText;
    EXPECT_TRUE(rArmExe.stderrText.empty()) << rArmExe.stderrText;
    const ProcResult rArmObj = runCommand({STRIA_BIN_PATH, "build-native", srcPath.string(), "--target",
                                           "aarch64-macos-macho", "--emit-obj", "-o", armObj.string()});
    ASSERT_EQ(rArmObj.exitCode, 0) << rArmObj.stderrText;
    EXPECT_TRUE(rArmObj.stderrText.empty()) << rArmObj.stderrText;
    const ProcResult rX64Exe = runCommand(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "x86_64-macos-macho", "-o", x64Exe.string()});
    ASSERT_EQ(rX64Exe.exitCode, 0) << rX64Exe.stderrText;
    EXPECT_TRUE(rX64Exe.stderrText.empty()) << rX64Exe.stderrText;
    const ProcResult rX64Obj = runCommand({STRIA_BIN_PATH, "build-native", srcPath.string(), "--target",
                                           "x86_64-macos-macho", "--emit-obj", "-o", x64Obj.string()});
    ASSERT_EQ(rX64Obj.exitCode, 0) << rX64Obj.stderrText;
    EXPECT_TRUE(rX64Obj.stderrText.empty()) << rX64Obj.stderrText;

    verifyMachO64(armExe, 0x0100000CU, false, {});
    verifyMachO64(armObj, 0x0100000CU, true, {"_compute_sum", "_main"});
    verifyMachO64(x64Exe, 0x01000007U, false, {});
    verifyMachO64(x64Obj, 0x01000007U, true, {"_compute_sum", "_main"});

    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const ProcResult dArmExe = runCommand({"llvm-objdump", "--macho", "--private-headers", "-d", armExe.string()});
        ASSERT_EQ(dArmExe.exitCode, 0) << dArmExe.stderrText;
        EXPECT_NE(dArmExe.stdoutText.find("LC_MAIN"), std::string::npos) << dArmExe.stdoutText;
        EXPECT_NE(dArmExe.stdoutText.find("ret"), std::string::npos) << dArmExe.stdoutText;

        const ProcResult dArmObj =
            runCommand({"llvm-objdump", "--macho", "--private-headers", "--syms", "-d", armObj.string()});
        ASSERT_EQ(dArmObj.exitCode, 0) << dArmObj.stderrText;
        EXPECT_NE(dArmObj.stdoutText.find("_compute_sum"), std::string::npos) << dArmObj.stdoutText;
        EXPECT_NE(dArmObj.stdoutText.find("_main"), std::string::npos) << dArmObj.stdoutText;

        const ProcResult dX64Exe = runCommand({"llvm-objdump", "--macho", "--private-headers", "-d", x64Exe.string()});
        ASSERT_EQ(dX64Exe.exitCode, 0) << dX64Exe.stderrText;
        EXPECT_NE(dX64Exe.stdoutText.find("LC_MAIN"), std::string::npos) << dX64Exe.stdoutText;
        EXPECT_NE(dX64Exe.stdoutText.find("retq"), std::string::npos) << dX64Exe.stdoutText;

        const ProcResult dX64Obj =
            runCommand({"llvm-objdump", "--macho", "--private-headers", "--syms", "-d", x64Obj.string()});
        ASSERT_EQ(dX64Obj.exitCode, 0) << dX64Obj.stderrText;
        EXPECT_NE(dX64Obj.stdoutText.find("_compute_sum"), std::string::npos) << dX64Obj.stdoutText;
        EXPECT_NE(dX64Obj.stdoutText.find("_main"), std::string::npos) << dX64Obj.stdoutText;
    }
}

TEST(NativeTargetsTest, NegativeUnknownTargetAndUnsupportedConstructsFailCleanly)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_neg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto okSrc = guard.path() / "ok.stria";
    const auto outBad = guard.path() / "should_not_exist";
    ASSERT_TRUE(StriaTest::writeTextFile(okSrc, "module ok\nfn main() -> i32 { 0 }\n"));

    // Unknown target via build-native.
    const ProcResult bad1 = runCommand(
        {STRIA_BIN_PATH, "build-native", okSrc.string(), "--target", "riscv64-mars-os", "-o", outBad.string()});
    EXPECT_NE(bad1.exitCode, 0);
    EXPECT_NE(bad1.stderrText.find("unknown target"), std::string::npos) << bad1.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    // Unknown target via build --target=...
    const ProcResult bad2 =
        runCommand({STRIA_BIN_PATH, "build", okSrc.string(), "--target=mips-unknown", "-o", outBad.string()});
    EXPECT_NE(bad2.exitCode, 0);
    EXPECT_NE(bad2.stderrText.find("unknown target"), std::string::npos) << bad2.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    // Unsupported --emit-obj on wasm32 and wasm64.
    const ProcResult bad3 = runCommand(
        {STRIA_BIN_PATH, "build-native", okSrc.string(), "--target", "wasm32", "--emit-obj", "-o", outBad.string()});
    EXPECT_NE(bad3.exitCode, 0);
    EXPECT_NE(bad3.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos) << bad3.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    const ProcResult bad3b = runCommand(
        {STRIA_BIN_PATH, "build-native", okSrc.string(), "--target", "wasm64", "--emit-obj", "-o", outBad.string()});
    EXPECT_NE(bad3b.exitCode, 0);
    EXPECT_NE(bad3b.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos) << bad3b.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    // Incompatible C-backend flag (--keep-c) rejected when --target is set.
    const ProcResult bad4 =
        runCommand({STRIA_BIN_PATH, "build", okSrc.string(), "--target", "wasm32", "--keep-c", "-o", outBad.string()});
    EXPECT_NE(bad4.exitCode, 0);
    EXPECT_NE(bad4.stderrText.find("cannot be combined"), std::string::npos) << bad4.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    // Unsupported construct (Shader.dispatch_cpu) fails cleanly on Wasm without writing a corrupt binary.
    const auto kernelSrc = guard.path() / "unsupported_kernel.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(kernelSrc,
                                         "module unsup\n"
                                         "@compute(wg = (4, 1, 1))\n"
                                         "fn k(gid: u32, dst: view mut [f32]) { dst[gid] = 1.0f32 }\n"
                                         "fn main() -> i32 {\n"
                                         "    var buf: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]\n"
                                         "    Shader.dispatch_cpu(k, (1u32, 1u32, 1u32), Slice.as_mut(inout buf))\n"
                                         "    0\n"
                                         "}\n"));
    const ProcResult badWasm =
        runCommand({STRIA_BIN_PATH, "build-native", kernelSrc.string(), "--target", "wasm32", "-o", outBad.string()});
    EXPECT_NE(badWasm.exitCode, 0);
    EXPECT_NE(badWasm.stderrText.find("E_EMIT_WASM32"), std::string::npos) << badWasm.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    const ProcResult badWasm64 =
        runCommand({STRIA_BIN_PATH, "build-native", kernelSrc.string(), "--target", "wasm64", "-o", outBad.string()});
    EXPECT_NE(badWasm64.exitCode, 0);
    EXPECT_NE(badWasm64.stderrText.find("E_EMIT_WASM64"), std::string::npos) << badWasm64.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    // Unsupported construct (gpu.sin in CPU dispatch) fails cleanly on AArch64 without writing a corrupt binary.
    const auto dispatchSrc = guard.path() / "unsupported_aarch64_dispatch.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(dispatchSrc,
                                         "module unsup_a64\n"
                                         "@compute(wg = (4, 1, 1))\n"
                                         "fn k(gid: u32, dst: view mut [f32]) { dst[gid] = gpu.sin(1.0f32) }\n"
                                         "fn main() -> i32 {\n"
                                         "    var buf: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]\n"
                                         "    Shader.dispatch_cpu(k, (1u32, 1u32, 1u32), Slice.as_mut(inout buf))\n"
                                         "    0\n"
                                         "}\n"));
    const ProcResult badArm = runCommand(
        {STRIA_BIN_PATH, "build-native", dispatchSrc.string(), "--target", "aarch64-linux-elf", "-o", outBad.string()});
    EXPECT_NE(badArm.exitCode, 0);
    EXPECT_NE(badArm.stderrText.find("E_EMIT_AARCH64"), std::string::npos) << badArm.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    // macOS ARM64 rejects Linux svc #0 println cleanly.
    const auto printSrc = guard.path() / "macos_print.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(printSrc,
                                         "module mp\n"
                                         "fn main() -> i32 {\n"
                                         "    io.println(\"hi\")\n"
                                         "    0\n"
                                         "}\n"));
    const ProcResult badMacosPrint = runCommand(
        {STRIA_BIN_PATH, "build-native", printSrc.string(), "--target", "aarch64-macos-macho", "-o", outBad.string()});
    EXPECT_NE(badMacosPrint.exitCode, 0);
    EXPECT_NE(badMacosPrint.stderrText.find("E_EMIT_AARCH64"), std::string::npos) << badMacosPrint.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));
}

TEST(NativeTargetsTest, X86_64LinuxElfSretNanAndBuildNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_x64_elf");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "x64_checks.stria";
    const auto exePath = guard.path() / "x64_checks";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath,
                                         "module x64_checks\n"
                                         "struct Pt { x: i32, y: i32 }\n"
                                         "fn make_pt(a: i32, b: i32) -> Pt { Pt.{ x: a, y: b } }\n"
                                         "fn sum_pts(p: Pt, q: Pt) -> i32 { p.x + p.y + q.x + q.y }\n"
                                         "fn nan_score(z: f64) -> i32 {\n"
                                         "    let n = z / z\n"
                                         "    var s: i32 = 0\n"
                                         "    if n == n { s = s + 1 }\n"
                                         "    if n < 0.0 { s = s + 2 }\n"
                                         "    if n <= 0.0 { s = s + 4 }\n"
                                         "    if n > 0.0 { s = s + 8 }\n"
                                         "    if n >= 0.0 { s = s + 16 }\n"
                                         "    if n != n { s = s + 10 }\n"
                                         "    s\n"
                                         "}\n"
                                         "fn main() -> i32 {\n"
                                         "    let pts = sum_pts(make_pt(10, 12), make_pt(4, 6))\n"
                                         "    pts + nan_score(0.0)\n"
                                         "}\n"));

    const ProcResult res = runCommand(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "x86_64-linux-elf", "-o", exePath.string()});
    ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;

#if defined(__linux__) && defined(__x86_64__)
    const ProcResult run = runCommand({exePath.string()});
    EXPECT_EQ(run.exitCode, 42) << "stdout:\n" << run.stdoutText << "\nstderr:\n" << run.stderrText;
#endif
}

TEST(NativeTargetsTest, ObjectRelocationsWin64AbiAndLargeAarch64Struct)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_relocs_abi");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Source referencing string literal (.rodata) and 4 parameters (Win64 RCX/RDX/R8/R9 + 32-byte shadow space).
    const auto roSrc = guard.path() / "ro_win64.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(roSrc,
                                         "module ro_win64\n"
                                         "pub fn sum4(a: i32, b: i32, c: i32, d: i32) -> i32 { a + b + c + d }\n"
                                         "pub fn with_str(x: i32) -> i32 {\n"
                                         "    let s = \"hello rodata\"\n"
                                         "    let _ = s\n"
                                         "    sum4(x, 1, 2, 3)\n"
                                         "}\n"
                                         "fn main() -> i32 { with_str(36) }\n"));

    const auto coffObj = guard.path() / "ro_win64.obj";
    const auto armObj = guard.path() / "ro_arm64.o";
    const auto x64Obj = guard.path() / "ro_x64.o";

    const ProcResult rCoff = runCommand(
        {STRIA_BIN_PATH, "build-native", roSrc.string(), "--target", "x86_64-windows-coff", "-o", coffObj.string()});
    ASSERT_EQ(rCoff.exitCode, 0) << rCoff.stderrText;
    EXPECT_TRUE(rCoff.stderrText.empty()) << rCoff.stderrText;
    verifyCoffObject(coffObj, {".text", ".rdata", "sum4", "with_str", "main"}, true);

    const ProcResult rArm = runCommand({STRIA_BIN_PATH, "build-native", roSrc.string(), "--target",
                                        "aarch64-macos-macho", "--emit-obj", "-o", armObj.string()});
    ASSERT_EQ(rArm.exitCode, 0) << rArm.stderrText;
    EXPECT_TRUE(rArm.stderrText.empty()) << rArm.stderrText;
    verifyMachO64(armObj, 0x0100000CU, true, {"_sum4", "_with_str", "_main"}, true);

    const ProcResult rX64 = runCommand({STRIA_BIN_PATH, "build-native", roSrc.string(), "--target",
                                        "x86_64-macos-macho", "--emit-obj", "-o", x64Obj.string()});
    ASSERT_EQ(rX64.exitCode, 0) << rX64.stderrText;
    EXPECT_TRUE(rX64.stderrText.empty()) << rX64.stderrText;
    verifyMachO64(x64Obj, 0x01000007U, true, {"_sum4", "_with_str", "_main"}, true);

    // Large AArch64 struct (> 4096 bytes) verifies pointer-advancing zero/copy loops and large field offset.
    const auto bigSrc = guard.path() / "big_struct.stria";
    const auto bigExe = guard.path() / "big_aarch64";
    ASSERT_TRUE(StriaTest::writeTextFile(
        bigSrc,
        "module big_struct\n"
        "@flat struct S64 { a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64 }\n"
        "@flat struct S512 { b0: S64, b1: S64, b2: S64, b3: S64, b4: S64, b5: S64, b6: S64, b7: S64 }\n"
        "struct Big { c0: S512, c1: S512, c2: S512, c3: S512, c4: S512, c5: S512, c6: S512, c7: S512, c8: S512, tail: "
        "i32 }\n"
        "fn z64() -> S64 { S64.{ a0: 0u64, a1: 0u64, a2: 0u64, a3: 0u64, a4: 0u64, a5: 0u64, a6: 0u64, a7: 0u64 } }\n"
        "fn z512() -> S512 {\n"
        "    let z = z64()\n"
        "    S512.{ b0: z, b1: z, b2: z, b3: z, b4: z, b5: z, b6: z, b7: z }\n"
        "}\n"
        "fn make_big(v: i32) -> Big {\n"
        "    let z = z512()\n"
        "    Big.{ c0: z, c1: z, c2: z, c3: z, c4: z, c5: z, c6: z, c7: z, c8: z, tail: v }\n"
        "}\n"
        "fn main() -> i32 {\n"
        "    let b = make_big(42)\n"
        "    b.tail\n"
        "}\n"));
    const ProcResult rBig = runCommand(
        {STRIA_BIN_PATH, "build-native", bigSrc.string(), "--target", "aarch64-linux-elf", "-o", bigExe.string()});
    ASSERT_EQ(rBig.exitCode, 0) << rBig.stderrText;
    EXPECT_TRUE(rBig.stderrText.empty()) << rBig.stderrText;
    std::string bigBytes;
    ASSERT_NO_FATAL_FAILURE(verifyAarch64Elf64(bigExe, bigBytes));
    ASSERT_GE(bigBytes.size(), 32U);

    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const ProcResult disCoff = runCommand({"llvm-objdump", "-r", "-d", coffObj.string()});
        ASSERT_EQ(disCoff.exitCode, 0) << disCoff.stderrText;
        EXPECT_NE(disCoff.stdoutText.find("IMAGE_REL_AMD64_REL32"), std::string::npos) << disCoff.stdoutText;
        EXPECT_NE(disCoff.stdoutText.find("%rcx"), std::string::npos) << disCoff.stdoutText;
        EXPECT_NE(disCoff.stdoutText.find("%r9"), std::string::npos) << disCoff.stdoutText;
        EXPECT_NE(disCoff.stdoutText.find("$0x20, %rsp"), std::string::npos) << disCoff.stdoutText;

        const ProcResult relArm = runCommand({"llvm-objdump", "--macho", "-r", armObj.string()});
        ASSERT_EQ(relArm.exitCode, 0) << relArm.stderrText;
        EXPECT_NE(relArm.stdoutText.find("PAGE21"), std::string::npos) << relArm.stdoutText;
        EXPECT_NE(relArm.stdoutText.find("PAGOF12"), std::string::npos) << relArm.stdoutText;
        EXPECT_NE(relArm.stdoutText.find("L_stria_rodata"), std::string::npos) << relArm.stdoutText;

        const ProcResult relX64 = runCommand({"llvm-objdump", "--macho", "-r", x64Obj.string()});
        ASSERT_EQ(relX64.exitCode, 0) << relX64.stderrText;
        EXPECT_NE(relX64.stdoutText.find("SIGNED"), std::string::npos) << relX64.stdoutText;
        EXPECT_NE(relX64.stdoutText.find("__const"), std::string::npos) << relX64.stdoutText;

        const uint64_t entry = readLe64(bigBytes, 24);
        std::ostringstream startFlag;
        startFlag << "--start-address=0x" << std::hex << entry;
        const ProcResult disBig =
            runCommand({"llvm-objdump", "-d", "--triple=aarch64-linux-gnu", startFlag.str(), bigExe.string()});
        ASSERT_EQ(disBig.exitCode, 0) << disBig.stderrText;
        EXPECT_EQ(disBig.stdoutText.find("<unknown>"), std::string::npos) << disBig.stdoutText;
    }
}

TEST(NativeTargetsTest, Wasm32EdgeCasesNeverInoutSatAndCheckedOverflow)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_wasm_edge");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "wasm_edge.stria";
    const auto wasmPath = guard.path() / "wasm_edge.wasm";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath,
                                         "module wasm_edge\n"
                                         "fn bump_var(inout v: i32) { v = v + 10 }\n"
                                         "pub fn for_inout_var() -> i32 {\n"
                                         "    var acc: i32 = 0\n"
                                         "    for i in 1..=3 {\n"
                                         "        var k = i\n"
                                         "        bump_var(inout k)\n"
                                         "        acc = acc + k\n"
                                         "    }\n"
                                         "    acc\n"
                                         "}\n"
                                         "pub fn never_branch(x: i32) -> i32 {\n"
                                         "    let v: i32 = if x > 0 {\n"
                                         "        return x + 1\n"
                                         "    } else {\n"
                                         "        return x - 1\n"
                                         "    }\n"
                                         "    v\n"
                                         "}\n"
                                         "pub fn sat_casts(a: f32, b: f64) -> i64 {\n"
                                         "    let x = f32.to_i32_sat(a)\n"
                                         "    let y = f64.to_i64_sat(b)\n"
                                         "    i64.from(x) +% y\n"
                                         "}\n"
                                         "pub fn checked_add(a: i32, b: i32) -> i32 { a + b }\n"
                                         "pub fn div_i8(a: i8, b: i8) -> i8 { a / b }\n"
                                         "pub fn div_i16(a: i16, b: i16) -> i16 { a / b }\n"
                                         "pub fn neg_i8(a: i8) -> i8 { -a }\n"
                                         "pub fn neg_i32(a: i32) -> i32 { -a }\n"
                                         "pub fn neg_i64(a: i64) -> i64 { -a }\n"
                                         "fn main() -> i32 { for_inout_var() }\n"));

    const ProcResult res =
        runCommand({STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "wasm32", "-o", wasmPath.string()});
    ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;

    std::string wasmBytes;
    ASSERT_NO_FATAL_FAILURE(
        verifyWasmBinaryStructure(wasmPath, wasmBytes,
                                  {"memory", "main", "for_inout_var", "never_branch", "sat_casts", "checked_add",
                                   "div_i8", "div_i16", "neg_i8", "neg_i32", "neg_i64"}));

    if (StriaTest::hasExecutableInPath("node")) {
        const auto scriptPath = guard.path() / "verify_edge.mjs";
        ASSERT_TRUE(StriaTest::writeTextFile(scriptPath, R"(
import fs from 'node:fs';
const bytes = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(bytes)) { process.exit(2); }
const { instance } = await WebAssembly.instantiate(bytes, {});
const ex = instance.exports;
const check = (name, got, want) => {
    if (got !== want) { console.error(`${name}: got=${got} want=${want}`); process.exit(3); }
};
const mustTrap = (name, fn) => {
    let trapped = false;
    try { fn(); } catch (e) { trapped = e instanceof WebAssembly.RuntimeError; }
    if (!trapped) { console.error(`${name} did not trap`); process.exit(4); }
};
check('for_inout_var', ex.for_inout_var(), 36);
check('never_branch_pos', ex.never_branch(5), 6);
check('never_branch_neg', ex.never_branch(-5), -6);
check('sat_casts_hi', ex.sat_casts(1e20, 100.5), 2147483647n + 100n);
check('sat_casts_lo', ex.sat_casts(-1e20, -42.5), -2147483648n - 42n);
check('sat_casts_nan', ex.sat_casts(NaN, NaN), 0n);
check('checked_add_ok', ex.checked_add(10, 32), 42);
mustTrap('checked_add_ovf', () => ex.checked_add(2147483647, 1));
check('div_i8_ok', ex.div_i8(-128, 2), -64);
mustTrap('div_i8_min_neg1', () => ex.div_i8(-128, -1));
check('div_i16_ok', ex.div_i16(-32768, 2), -16384);
mustTrap('div_i16_min_neg1', () => ex.div_i16(-32768, -1));
check('neg_i8_ok', ex.neg_i8(-127), 127);
mustTrap('neg_i8_min', () => ex.neg_i8(-128));
check('neg_i32_ok', ex.neg_i32(-42), 42);
mustTrap('neg_i32_min', () => ex.neg_i32(-2147483648));
check('neg_i64_ok', ex.neg_i64(-42n), 42n);
mustTrap('neg_i64_min', () => ex.neg_i64(-9223372036854775808n));
console.log('WASM_EDGE_OK');
)"));
        const ProcResult run = runCommand({"node", scriptPath.string(), wasmPath.string()});
        ASSERT_EQ(run.exitCode, 0) << "stdout:\n" << run.stdoutText << "\nstderr:\n" << run.stderrText;
        EXPECT_NE(run.stdoutText.find("WASM_EDGE_OK"), std::string::npos) << run.stdoutText;
    }
}

constexpr std::string_view kWasmV2SimdBulkSextSource = R"(module wasm_v2_features

type i64x2 = vec[i64, 2]
type u64x2 = vec[u64, 2]

struct VecBlock {
    a: i32,
    b: i32,
    c: i64,
    v: f32x4,
}

fn f32_pipeline(x: f32x4, y: f32x4) -> f32x4 {
    let added = x + y
    let subbed = added - f32x4.splat(1.0f32)
    let scaled = subbed * y
    let divided = scaled / f32x4.splat(2.0f32)
    let neg_y = -y
    let hi = vec.max(divided, neg_y)
    vec.min(hi, f32x4.splat(50.0f32))
}

fn f64_pipeline(a: f64x2, b: f64x2) -> f64x2 {
    let r = ((a + b) * b) - a
    vec.min(vec.max(r / f64x2.splat(2.0), -b), f64x2.splat(100.0))
}

fn i32_pipeline(a: i32x4, b: i32x4) -> i32x4 {
    let s = (a +% b) *% b
    let d = s -% a
    let mask = ~i32x4.splat(0)
    ((d & mask) | i32x4.splat(0)) ^ i32x4.splat(0)
}

fn u8_pipeline(a: u8x16, b: u8x16) -> u8x16 {
    let sat_add = a +| b
    let sat_sub = sat_add -| u8x16.splat(10u8)
    let wrap_add = (a +% b) -% u8x16.splat(1u8)
    vec.min(vec.max(sat_sub, wrap_add), u8x16.splat(250u8))
}

pub fn test_f32x4() -> i32 {
    let a = f32x4.new(2.0f32, 4.0f32, 6.0f32, 8.0f32)
    let b = f32x4.splat(2.0f32)
    var r = f32_pipeline(a, b)
    r.w = 10.0f32
    r.z = r.z + 1.0f32
    var buf = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    f32x4.store(inout buf, 1usize, r)
    let loaded = f32x4.load(buf, 1usize)
    let dot_val = vec.dot(f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32), f32x4.splat(2.0f32))
    let fma_v = vec.fma(f32x4.splat(2.0f32), f32x4.splat(3.0f32), f32x4.splat(4.0f32))
    let sq = f32.sqrt(16.0f32)
    let eq_bonus: i32 = if loaded == r { 1 } else { 0 }
    i32.trunc(loaded.x + loaded.y + loaded.z + loaded.w + dot_val + fma_v.x + sq) + eq_bonus
}

pub fn test_f64x2() -> f64 {
    let a = f64x2.new(3.0, 5.0)
    let b = f64x2.new(2.0, 4.0)
    let r = f64_pipeline(a, b)
    var arr = [0.0, 0.0, 0.0, 0.0]
    f64x2.store(inout arr, 1usize, r)
    let ld = f64x2.load(arr, 1usize)
    ld.x + ld.y + f64.sqrt(25.0)
}

pub fn test_i32x4() -> i32 {
    let a = i32x4.new(1, 2, 3, 4)
    let b = i32x4.splat(3)
    var r = i32_pipeline(a, b)
    r.x = r.x + 1
    var arr = [0, 0, 0, 0]
    i32x4.store(inout arr, 0usize, r)
    let ld = i32x4.load(arr, 0usize)
    let mask = i32x4.new(1, 0, 1, 0)
    let sel = vec.select(mask, ld, i32x4.splat(100))
    let neg_v = i32x4.new(-5, 3, -7, 2)
    let bm = i32.trunc(vec.bitmask(neg_v))
    let abs_s = vec.sum(vec.abs(neg_v))
    vec.sum(sel) + bm + abs_s
}

pub fn test_u8x16() -> i32 {
    let a = u8x16.splat(200u8)
    let b = u8x16.splat(100u8)
    let r = u8_pipeline(a, b)
    var buf = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    u8x16.store(inout buf, 1usize, r)
    let ld = u8x16.load(buf, 1usize)
    var out_buf = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    u8x16.store(inout out_buf, 0usize, ld)
    i32.from(out_buf[5usize]) + i32.from(buf[1usize])
}

pub fn simd_load_oob(off: usize) -> i32 {
    let buf = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    let v = f32x4.load(buf, off)
    i32.trunc(v.x)
}

pub fn test_bulk_copy_and_zero(x: i32) -> i32 {
    let s1 = VecBlock.{ a: x, b: x + 1, c: 100i64, v: f32x4.splat(3.0f32) }
    var s2 = VecBlock.{ a: 0, b: 0, c: 0i64, v: f32x4.splat(0.0f32) }
    s2 = s1
    s2.a + s2.b + i32.trunc(s2.c) + i32.trunc(s2.v.y)
}

pub fn test_sign_ext(x: i32) -> i64 {
    let a: i8 = i8.trunc(x)
    let b: i16 = i16.trunc(x)
    let wa: i64 = i64.from(a)
    let wb: i64 = i64.from(b)
    wa + wb
}

pub fn test_simd_extra() -> i64 {
    let s8a = i8x16.splat(i8.trunc(-20))
    let s8b = i8x16.splat(10i8)
    let s8m = s8a *% s8b
    let u8m = u8x16.splat(200u8) *% u8x16.splat(3u8)
    let s8_abs = vec.abs(i8x16.splat(i8.trunc(-128)))
    var b8s = [0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8]
    i8x16.store(inout b8s, 0usize, s8m)
    let s8m0 = i64.from(b8s[0usize])
    i8x16.store(inout b8s, 0usize, s8_abs)
    let s8_abs0 = i64.from(b8s[0usize])
    var b8u = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    u8x16.store(inout b8u, 0usize, u8m)
    let u8m0 = i64.from(b8u[0usize])
    let s8_sum = i64.from(vec.sum(i8x16.splat(i8.trunc(-3))))

    var b16s = [0i16, 0i16, 0i16, 0i16, 0i16, 0i16, 0i16, 0i16]
    i16x8.store(inout b16s, 0usize, vec.abs(i16x8.splat(i16.trunc(-32768))))
    let s16_abs0 = i64.from(b16s[0usize])
    let s16_sum = i64.from(vec.sum(i16x8.splat(i16.trunc(-10))))
    let u16_sum = i64.from(vec.sum(u16x8.splat(5000u16)))

    let i32_min = bitcast.[i32](0x80000000u32)
    let i32_abs_min = i64.from(vec.abs(i32x4.splat(i32_min)).x)
    let i32_sadd = i64.from((i32x4.splat(2000000000) +| i32x4.splat(2000000000)).x)
    let i32_ssub_min = i64.from((i32x4.splat(-2000000000) -| i32x4.splat(2000000000)).x)
    let i32_ssub_z = i64.from((i32x4.splat(0) -| i32x4.splat(i32_min)).x)
    let u32_sadd = i64.from((u32x4.splat(4000000000u32) +| u32x4.splat(1000000000u32)).x)
    let u32_ssub = i64.from((u32x4.splat(5u32) -| u32x4.splat(10u32)).x)

    let i64_min = bitcast.[i64](0x8000000000000000u64)
    let i64_max = 9223372036854775807i64
    var checks: i64 = 0i64
    if vec.abs(i64x2.splat(i64_min)).x == i64_max { checks = checks + 1i64 }
    if vec.min(i64x2.new(-50i64, 100i64), i64x2.new(10i64, -20i64)).x == -50i64 { checks = checks + 2i64 }
    if vec.max(i64x2.new(-50i64, 100i64), i64x2.new(10i64, -20i64)).y == 100i64 { checks = checks + 4i64 }
    let u64_hi = 0xF000000000000000u64
    if vec.min(u64x2.new(u64_hi, 5u64), u64x2.new(10u64, u64_hi)).x == 10u64 { checks = checks + 8i64 }
    if vec.max(u64x2.new(u64_hi, 5u64), u64x2.new(10u64, u64_hi)).x == u64_hi { checks = checks + 16i64 }
    if (i64x2.splat(i64_max) +| i64x2.splat(5i64)).x == i64_max { checks = checks + 32i64 }
    if (i64x2.splat(i64_min) -| i64x2.splat(5i64)).x == i64_min { checks = checks + 64i64 }
    if (u64x2.splat(u64_hi) +| u64x2.splat(u64_hi)).x == 0xFFFFFFFFFFFFFFFFu64 { checks = checks + 128i64 }
    if (u64x2.splat(5u64) -| u64x2.splat(u64_hi)).x == 0u64 { checks = checks + 256i64 }
    if i32_abs_min == 2147483647i64 { checks = checks + 512i64 }
    if i32_sadd == 2147483647i64 { checks = checks + 1024i64 }
    if i32_ssub_min == -2147483648i64 { checks = checks + 2048i64 }
    if i32_ssub_z == 2147483647i64 { checks = checks + 4096i64 }
    if u32_sadd == 4294967295i64 { checks = checks + 8192i64 }
    if u32_ssub == 0i64 { checks = checks + 16384i64 }

    s8m0 + s8_abs0 + u8m0 + s8_sum + s16_abs0 + s16_sum + u16_sum + checks
}

pub fn test_shifts_and_bitcasts(x: usize, s_u32: u32, s_usize: usize) -> i64 {
    let sh_usize = bitcast.[i64](u64.from(x << 3u32))
    let sh_u32 = i64.from(1u32 << s_usize)
    let sh_i64 = (1i64 << s_u32) + (64i64 >> s_u32)
    let sh_u8 = i64.from(1u8 << 9u8)
    let sh_i8 = i64.from(i8.trunc(-16) >> 10i8)
    let sh_u16 = i64.from(1u16 << 18u16)
    let bc_i8 = i64.from(bitcast.[i8](255u8))
    let bc_u8 = i64.from(bitcast.[u8](i8.trunc(-1)))
    let bc_i16 = i64.from(bitcast.[i16](65535u16))
    let bc_u16 = i64.from(bitcast.[u16](i16.trunc(-1)))
    sh_usize + sh_u32 + sh_i64 + sh_u8 + sh_i8 + sh_u16 + bc_i8 + bc_u8 + bc_i16 + bc_u16
}

fn diverge_now() -> Never {
    assert(false)
    loop {}
}

pub fn test_never_call(c: i32) -> i32 {
    if c > 0 {
        c + 10
    } else {
        diverge_now()
    }
}

fn main() -> i32 {
    test_f32x4()
}
)";

void runNodeWasmV2SimdBulkSext(const std::filesystem::path& wasmPath, const std::filesystem::path& workDir,
                               bool isMem64)
{
    if (!StriaTest::hasExecutableInPath("node")) {
        return;
    }
    const auto scriptPath = workDir / (isMem64 ? "verify_v2_64.mjs" : "verify_v2_32.mjs");
    const std::string offOk = isMem64 ? "0n" : "0";
    const std::string offBad = isMem64 ? "1n" : "1";
    const std::string shX = isMem64 ? "5n" : "5";
    const std::string shS = isMem64 ? "4n" : "4";
    const std::string js =
        "import fs from 'node:fs';\n"
        "const bytes = fs.readFileSync(process.argv[2]);\n"
        "if (!WebAssembly.validate(bytes)) { console.error('validate failed'); process.exit(2); }\n"
        "const { instance } = await WebAssembly.instantiate(bytes, {});\n"
        "const ex = instance.exports;\n"
        "const check = (name, got, want) => {\n"
        "    if (got !== want) { console.error(`${name}: got=${got} want=${want}`); process.exit(3); }\n"
        "};\n"
        "const mustTrap = (name, fn) => {\n"
        "    let trapped = false;\n"
        "    try { fn(); } catch (e) { trapped = e instanceof WebAssembly.RuntimeError; }\n"
        "    if (!trapped) { console.error(`${name} did not trap`); process.exit(4); }\n"
        "};\n"
        "// f32x4: a=(2,4,6,8), b=(2,2,2,2), r=(3,5,8,10), sum=26, dot=20, fma=10, sqrt=4, eq=1, total=61\n"
        "check('test_f32x4', ex.test_f32x4(), 61);\n"
        "// f64x2: a=(3,5), b=(2,4), r=(3.5, 15.5), sum=19.0 + 5.0 = 24.0\n"
        "check('test_f64x2', ex.test_f64x2(), 24.0);\n"
        "// i32x4: r=(12,13,15,17), sel=(12,100,15,100), sum=227, bm=5, abs_s=17, total=249\n"
        "check('test_i32x4', ex.test_i32x4(), 249);\n"
        "// u8x16: sat_add=255, sat_sub=245, wrap_add=(44-1)=43, max=245, min(245,250)=245 => 245+245=490\n"
        "check('test_u8x16', ex.test_u8x16(), 490);\n"
        "check('simd_load_ok', ex.simd_load_oob(" + offOk + "), 1);\n"
        "mustTrap('simd_load_oob', () => ex.simd_load_oob(" + offBad + "));\n"
        "check('bulk_copy_zero', ex.test_bulk_copy_and_zero(10), 124);\n"
        "// test_sign_ext(0x0000FF80): i8.trunc -> -128, i16.trunc -> -128 => -256n\n"
        "check('sign_ext_neg', ex.test_sign_ext(0x0000FF80), -256n);\n"
        "// test_sign_ext(0x0000807F): i8.trunc -> 127, i16.trunc -> -32641 => -32514n\n"
        "check('sign_ext_mixed', ex.test_sign_ext(0x0000807F), -32514n);\n"
        "check('test_simd_extra', ex.test_simd_extra(), 105677n);\n"
        "check('test_shifts_and_bitcasts', ex.test_shifts_and_bitcasts(" + shX + ", 3, " + shS + "), 65862n);\n"
        "check('test_never_call_ok', ex.test_never_call(5), 15);\n"
        "mustTrap('test_never_call_trap', () => ex.test_never_call(0));\n"
        "console.log('WASM_V2_OK');\n";
    ASSERT_TRUE(StriaTest::writeTextFile(scriptPath, js));
    const ProcResult run = runCommand({"node", scriptPath.string(), wasmPath.string()});
    ASSERT_EQ(run.exitCode, 0) << "stdout:\n" << run.stdoutText << "\nstderr:\n" << run.stderrText;
    EXPECT_NE(run.stdoutText.find("WASM_V2_OK"), std::string::npos) << run.stdoutText;
}

constexpr std::string_view kWasmV3TailCallSource = R"(module wasm_v3_tail

struct Step {
    a: i64,
    b: i64,
}

pub fn tail_sum(n: i64, acc: i64) -> i64 {
    if n == 0i64 {
        acc
    } else {
        tail_sum(n - 1i64, acc + n)
    }
}

pub fn tail_sum_with_frame(n: i64, acc: i64) -> i64 {
    if n == 0i64 {
        return acc
    }
    let st = Step.{ a: n - 1i64, b: acc + n }
    return tail_sum_with_frame(st.a, st.b)
}

pub fn mutual_even(n: i32) -> i32 {
    if n == 0 {
        1
    } else {
        mutual_odd(n - 1)
    }
}

pub fn mutual_odd(n: i32) -> i32 {
    if n == 0 {
        0
    } else {
        mutual_even(n - 1)
    }
}

fn main() -> i32 {
    mutual_even(1000)
}
)";

constexpr std::string_view kWasmV3TailInoutFallbackSource = R"(module wasm_v3_tail_inout

struct Pair {
    a: i32,
    b: i32,
}

fn add_into(inout x: i32, delta: i32) -> i32 {
    x = x + delta
    x
}

pub fn caller_borrows_local(v: i32) -> i32 {
    var local_x: i32 = v
    return add_into(inout local_x, 17)
}

fn sum_pair(p: Pair) -> i32 {
    p.a + p.b
}

pub fn caller_agg_param(v: i32) -> i32 {
    let p = Pair.{ a: v, b: 10 }
    return sum_pair(p)
}

fn make_pair(a: i32, b: i32) -> Pair {
    Pair.{ a: a, b: b }
}

pub fn caller_sret(v: i32) -> Pair {
    return make_pair(v, 20)
}

pub fn test_sret_caller(v: i32) -> i32 {
    let p = caller_sret(v)
    p.a + p.b
}

fn main() -> i32 {
    caller_borrows_local(25)
}
)";

void runNodeWasmV3TailCalls(const std::filesystem::path& tailWasm, const std::filesystem::path& fallbackWasm,
                            const std::filesystem::path& workDir)
{
    if (!StriaTest::hasExecutableInPath("node")) {
        return;
    }
    const auto scriptPath = workDir / "verify_v3_tail.mjs";
    constexpr std::string_view kJs = R"(
import fs from 'node:fs';
const tailBytes = fs.readFileSync(process.argv[2]);
const fbBytes = fs.readFileSync(process.argv[3]);
if (!WebAssembly.validate(tailBytes)) { console.error('tail validate failed'); process.exit(2); }
if (!WebAssembly.validate(fbBytes)) { console.error('fallback validate failed'); process.exit(2); }
const { instance: tInst } = await WebAssembly.instantiate(tailBytes, {});
const { instance: fInst } = await WebAssembly.instantiate(fbBytes, {});
const tex = tInst.exports;
const fex = fInst.exports;
const check = (name, got, want) => {
    if (got !== want) { console.error(`${name}: got=${got} want=${want}`); process.exit(3); }
};
check('tail_sum_1M', tex.tail_sum(1000000n, 0n), 500000500000n);
check('tail_sum_with_frame_1M', tex.tail_sum_with_frame(1000000n, 0n), 500000500000n);
check('mutual_even_1M', tex.mutual_even(1000000), 1);
check('mutual_odd_1M', tex.mutual_odd(1000000), 0);
check('inout_fallback', fex.caller_borrows_local(25), 42);
check('agg_param_fallback', fex.caller_agg_param(32), 42);
check('sret_fallback', fex.test_sret_caller(22), 42);
console.log('WASM_V3_TAIL_OK');
)";
    ASSERT_TRUE(StriaTest::writeTextFile(scriptPath, kJs));
    const ProcResult run = runCommand({"node", scriptPath.string(), tailWasm.string(), fallbackWasm.string()});
    ASSERT_EQ(run.exitCode, 0) << "stdout:\n" << run.stdoutText << "\nstderr:\n" << run.stderrText;
    EXPECT_NE(run.stdoutText.find("WASM_V3_TAIL_OK"), std::string::npos) << run.stdoutText;
}

constexpr std::string_view kWasm64SuiteSource = R"(module wasm64_suite

struct WideRec {
    a: usize,
    tag: i8,
    b: usize,
    vec: f32x4,
}

fn bump_wide(inout r: WideRec, delta: usize) {
    r.a = r.a + delta
    r.b = r.b + delta
}

pub fn wide_usize_arith(x: usize, y: usize) -> usize {
    (x * y) + 7usize
}

pub fn wide_struct_and_array(base: usize) -> usize {
    var r = WideRec.{ a: base, tag: i8.trunc(-5), b: base + 10usize, vec: f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32) }
    bump_wide(inout r, 3usize)
    var copy = WideRec.{ a: 0usize, tag: 0i8, b: 0usize, vec: f32x4.splat(0.0f32) }
    copy = r
    var arr = [copy.a, copy.b, 100usize, 200usize]
    var sum: usize = 0usize
    for i in 0usize..4usize {
        sum = sum + arr[i]
    }
    var fbuf = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    f32x4.store(inout fbuf, 0usize, copy.vec + f32x4.splat(1.0f32))
    let loaded = f32x4.load(fbuf, 0usize)
    sum + usize.from(i32.trunc(loaded.w))
}

pub fn tail_sum64(n: usize, acc: usize) -> usize {
    if n == 0usize {
        acc
    } else {
        tail_sum64(n - 1usize, acc + n)
    }
}

pub fn main() -> i32 {
    i32.trunc(wide_usize_arith(5usize, 7usize))
}
)";

void runNodeWasm64Suite(const std::filesystem::path& wasmPath, const std::filesystem::path& workDir)
{
    if (!StriaTest::hasExecutableInPath("node")) {
        return;
    }
    const auto scriptPath = workDir / "verify_wasm64.mjs";
    constexpr std::string_view kJs = R"(
import fs from 'node:fs';
const bytes = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(bytes)) { console.error('wasm64 validate failed'); process.exit(2); }
const { instance } = await WebAssembly.instantiate(bytes, {});
const ex = instance.exports;
const check = (name, got, want) => {
    if (got !== want) { console.error(`${name}: got=${got} want=${want}`); process.exit(3); }
};
// Verify 64-bit usize arithmetic beyond 32-bit range.
check('wide_usize_big', ex.wide_usize_arith(1000000n, 5000000n), 5000000000007n);
// base=10000000000n gives r.a=10000000003n, r.b=10000000013n, arr sum=20000000316n, loaded.w=5, total=20000000321n
check('wide_struct_and_array', ex.wide_struct_and_array(10000000000n), 20000000321n);
check('tail_sum64_1M', ex.tail_sum64(1000000n, 0n), 500000500000n);
check('main', ex.main(), 42);
console.log('WASM64_OK');
)";
    ASSERT_TRUE(StriaTest::writeTextFile(scriptPath, kJs));
    const ProcResult run = runCommand({"node", scriptPath.string(), wasmPath.string()});
    ASSERT_EQ(run.exitCode, 0) << "stdout:\n" << run.stdoutText << "\nstderr:\n" << run.stderrText;
    EXPECT_NE(run.stdoutText.find("WASM64_OK"), std::string::npos) << run.stdoutText;
}

TEST(NativeTargetsTest, Wasm2SimdBulkMemoryAndSignExtensionLiveInNodeV8)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_wasm2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "wasm2.stria";
    const auto wasmPath = guard.path() / "wasm2.wasm";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kWasmV2SimdBulkSextSource));

    const ProcResult res =
        runCommand({STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "wasm32", "-o", wasmPath.string()});
    ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;

    std::string wasmBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(
        wasmPath, wasmBytes,
        {"memory", "main", "test_f32x4", "test_f64x2", "test_i32x4", "test_u8x16", "simd_load_oob",
         "test_bulk_copy_and_zero", "test_sign_ext", "test_simd_extra", "test_shifts_and_bitcasts", "test_never_call"},
        false));

    const std::string codeSec = extractWasmCodeSection(wasmBytes);
    ASSERT_FALSE(codeSec.empty());
    // Verify emitted Wasm 2.0 opcodes for bulk memory, sign extension, and v128 SIMD.
    EXPECT_TRUE(bytesContainSeq(codeSec, {0xFCU, 0x0AU, 0x00U, 0x00U})) << "expected memory.copy opcode";
    EXPECT_TRUE(bytesContainSeq(codeSec, {0xFCU, 0x0BU, 0x00U})) << "expected memory.fill opcode";
    EXPECT_TRUE(bytesContainSeq(codeSec, {0xFDU})) << "expected v128 SIMD prefix";
    const std::string sextBody = extractWasmFunctionBody(wasmBytes, 10U);
    ASSERT_FALSE(sextBody.empty());
    EXPECT_TRUE(bytesContainSeq(sextBody, {0xC0U})) << "expected i32.extend8_s opcode in test_sign_ext";
    EXPECT_TRUE(bytesContainSeq(sextBody, {0xC1U})) << "expected i32.extend16_s opcode in test_sign_ext";
    EXPECT_TRUE(bytesContainSeq(sextBody, {0xADU, 0xC2U})) << "expected i64.extend8_s opcode in test_sign_ext";
    EXPECT_TRUE(bytesContainSeq(sextBody, {0xADU, 0xC3U})) << "expected i64.extend16_s opcode in test_sign_ext";

    runNodeWasmV2SimdBulkSext(wasmPath, guard.path(), false);

    // Also verify dynamic SIMD lane extract/replace indexing, memory-backed lane assignment, and OOB trap.
    const auto laneSrc = guard.path() / "wasm2_lane.stria";
    const auto laneWasm = guard.path() / "wasm2_lane.wasm";
    ASSERT_TRUE(StriaTest::writeTextFile(
        laneSrc,
        "module wasm2_lane\n"
        "struct VecHolder { v: i32x4 }\n"
        "pub fn set_and_get(idx: usize, val: i32) -> i32 {\n"
        "    var v = i32x4.new(10, 20, 30, 40)\n"
        "    v[idx] = val\n"
        "    v[idx]\n"
        "}\n"
        "pub fn mem_lane_assign(idx: usize, val: i32) -> i32 {\n"
        "    var h = VecHolder.{ v: i32x4.new(1, 2, 3, 4) }\n"
        "    h.v.x = 77\n"
        "    h.v[idx] = val\n"
        "    h.v.x * 100 + h.v[idx]\n"
        "}\n"
        "pub fn narrow_extract_signs(idx: usize) -> i32 {\n"
        "    let s8 = i8x16.splat(i8.trunc(-20))\n"
        "    let u8v = u8x16.splat(200u8)\n"
        "    let s16 = i16x8.splat(i16.trunc(-1234))\n"
        "    let u16v = u16x8.splat(50000u16)\n"
        "    i32.from(s8[idx]) + i32.from(u8v[idx]) + i32.from(s16[idx]) + i32.from(u16v[idx])\n"
        "}\n"
        "fn main() -> i32 { set_and_get(2usize, 99) }\n"));
    const ProcResult rLane =
        runCommand({STRIA_BIN_PATH, "build-native", laneSrc.string(), "--target", "wasm32", "-o", laneWasm.string()});
    ASSERT_EQ(rLane.exitCode, 0) << rLane.stderrText;
    EXPECT_TRUE(rLane.stderrText.empty()) << rLane.stderrText;
    std::string laneBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(
        laneWasm, laneBytes, {"memory", "main", "set_and_get", "mem_lane_assign", "narrow_extract_signs"}, false));
    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(laneBytes, 0U), {0xFDU}))
        << "expected v128 SIMD prefix in set_and_get";
    if (StriaTest::hasExecutableInPath("node")) {
        const auto laneJs = guard.path() / "verify_lane.mjs";
        ASSERT_TRUE(StriaTest::writeTextFile(laneJs, R"(
import fs from 'node:fs';
const bytes = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(bytes)) { process.exit(2); }
const { instance } = await WebAssembly.instantiate(bytes, {});
const ex = instance.exports;
if (ex.set_and_get(3, 77) !== 77) { process.exit(3); }
if (ex.mem_lane_assign(1, 99) !== 7799) { process.exit(5); }
if (ex.narrow_extract_signs(1) !== (-20 + 200 - 1234 + 50000)) { process.exit(6); }
let trapped = false;
try { ex.set_and_get(4, 1); } catch (e) { trapped = e instanceof WebAssembly.RuntimeError; }
if (!trapped) { process.exit(4); }
console.log('LANE_OK');
)"));
        const ProcResult runLane = runCommand({"node", laneJs.string(), laneWasm.string()});
        ASSERT_EQ(runLane.exitCode, 0) << runLane.stdoutText << "\n" << runLane.stderrText;
        EXPECT_NE(runLane.stdoutText.find("LANE_OK"), std::string::npos);
    }
}

TEST(NativeTargetsTest, Wasm3TailCallsDepthOneMillionAndInoutSafeFallbackLiveInNodeV8)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_wasm3_tail");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto tailSrc = guard.path() / "tail.stria";
    const auto tailWasm = guard.path() / "tail.wasm";
    const auto fbSrc = guard.path() / "fallback.stria";
    const auto fbWasm = guard.path() / "fallback.wasm";
    ASSERT_TRUE(StriaTest::writeTextFile(tailSrc, kWasmV3TailCallSource));
    ASSERT_TRUE(StriaTest::writeTextFile(fbSrc, kWasmV3TailInoutFallbackSource));

    const ProcResult rTail =
        runCommand({STRIA_BIN_PATH, "build-native", tailSrc.string(), "--target", "wasm32", "-o", tailWasm.string()});
    ASSERT_EQ(rTail.exitCode, 0) << rTail.stderrText;
    EXPECT_TRUE(rTail.stderrText.empty()) << rTail.stderrText;

    const ProcResult rFb =
        runCommand({STRIA_BIN_PATH, "build-native", fbSrc.string(), "--target", "wasm32", "-o", fbWasm.string()});
    ASSERT_EQ(rFb.exitCode, 0) << rFb.stderrText;
    EXPECT_TRUE(rFb.stderrText.empty()) << rFb.stderrText;

    std::string tailBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(
        tailWasm, tailBytes, {"memory", "main", "tail_sum", "tail_sum_with_frame", "mutual_even", "mutual_odd"},
        false));
    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(tailBytes, 0U), {0x12U, 0x00U}))
        << "expected return_call 0 in tail_sum";
    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(tailBytes, 1U), {0x12U, 0x01U}))
        << "expected return_call 1 in tail_sum_with_frame";
    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(tailBytes, 2U), {0x12U, 0x03U}))
        << "expected return_call 3 in mutual_even";
    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(tailBytes, 3U), {0x12U, 0x02U}))
        << "expected return_call 2 in mutual_odd";

    std::string fbBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(
        fbWasm, fbBytes,
        {"memory", "main", "caller_borrows_local", "caller_agg_param", "caller_sret", "test_sret_caller"}, false));
    const std::string callerBody = extractWasmFunctionBody(fbBytes, 1U);
    ASSERT_FALSE(callerBody.empty());
    // caller_borrows_local (func 1) borrows its local by inout, so it must emit regular call 0 (0x10 0x00),
    // never return_call 0 (0x12 0x00).
    EXPECT_TRUE(bytesContainSeq(callerBody, {0x10U, 0x00U})) << "expected regular call 0 fallback";
    EXPECT_FALSE(bytesContainSeq(callerBody, {0x12U, 0x00U}))
        << "must not emit return_call when tail call borrows caller local by inout";
    const std::string aggCallerBody = extractWasmFunctionBody(fbBytes, 3U);
    ASSERT_FALSE(aggCallerBody.empty());
    EXPECT_TRUE(bytesContainSeq(aggCallerBody, {0x10U, 0x02U}))
        << "expected regular call 2 fallback for aggregate param";
    EXPECT_FALSE(bytesContainSeq(aggCallerBody, {0x12U, 0x02U}))
        << "must not emit return_call when caller has frame and passes aggregate pointer";
    const std::string sretCallerBody = extractWasmFunctionBody(fbBytes, 5U);
    ASSERT_FALSE(sretCallerBody.empty());
    EXPECT_TRUE(bytesContainSeq(sretCallerBody, {0x10U, 0x04U})) << "expected regular call 4 fallback for sret";
    EXPECT_FALSE(bytesContainSeq(sretCallerBody, {0x12U, 0x04U})) << "must not emit return_call on sret caller/callee";

    runNodeWasmV3TailCalls(tailWasm, fbWasm, guard.path());
}

TEST(NativeTargetsTest, Wasm3Memory64LiveInNodeV8)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_wasm64");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "wasm64.stria";
    const auto wasmPath = guard.path() / "wasm64.wasm";
    const auto simdSrc = guard.path() / "wasm64_v2.stria";
    const auto simdWasm = guard.path() / "wasm64_v2.wasm";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kWasm64SuiteSource));
    ASSERT_TRUE(StriaTest::writeTextFile(simdSrc, kWasmV2SimdBulkSextSource));

    const ProcResult res =
        runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "--target=wasm64", "-o", wasmPath.string()});
    ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;

    std::string wasmBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(
        wasmPath, wasmBytes, {"memory", "main", "wide_usize_arith", "wide_struct_and_array", "tail_sum64"}, true));
    const std::string codeSec = extractWasmCodeSection(wasmBytes);
    ASSERT_FALSE(codeSec.empty());
    EXPECT_TRUE(bytesContainSeq(codeSec, {0xFCU, 0x0AU, 0x00U, 0x00U})) << "expected memory.copy on wasm64";
    EXPECT_TRUE(bytesContainSeq(codeSec, {0xFCU, 0x0BU, 0x00U})) << "expected memory.fill on wasm64";
    EXPECT_TRUE(bytesContainSeq(codeSec, {0xFDU})) << "expected v128 SIMD on wasm64";
    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(wasmBytes, 3U), {0x12U, 0x03U}))
        << "expected return_call 3 in tail_sum64 on wasm64";

    runNodeWasm64Suite(wasmPath, guard.path());

    // Also run the full Wasm 2.0 SIMD + bulk memory + sign-extension suite on wasm64.
    const ProcResult rSimd64 =
        runCommand({STRIA_BIN_PATH, "build-native", simdSrc.string(), "--target", "wasm64", "-o", simdWasm.string()});
    ASSERT_EQ(rSimd64.exitCode, 0) << rSimd64.stderrText;
    EXPECT_TRUE(rSimd64.stderrText.empty()) << rSimd64.stderrText;
    std::string simdBytes;
    ASSERT_NO_FATAL_FAILURE(
        verifyWasmBinaryStructure(simdWasm, simdBytes, {"memory", "main", "test_f32x4", "test_u8x16"}, true));
    runNodeWasmV2SimdBulkSext(simdWasm, guard.path(), true);
}

#if defined(__linux__) && defined(__x86_64__)
TEST(NativeTargetsTest, SelfHostNativeParityAcrossAllNewTargets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_selfhost_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string selfHostBin = selfHost->native.string();

    const auto armSrc = guard.path() / "neon.stria";
    const auto wasmSrc = guard.path() / "suite.stria";
    const auto objSrc = guard.path() / "app.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(armSrc, kAarch64NeonSource));
    ASSERT_TRUE(StriaTest::writeTextFile(wasmSrc, kWasmSuiteSource));
    ASSERT_TRUE(StriaTest::writeTextFile(objSrc, kObjTargetSource));

    // 1. Unknown target rejected by self-hosted stria.
    const auto badOut = guard.path() / "selfhost_bad";
    const ProcResult badTarget =
        runCommand({selfHostBin, "build-native", objSrc.string(), "--target", "sparc-solaris", "-o", badOut.string()});
    EXPECT_NE(badTarget.exitCode, 0);
    EXPECT_NE(badTarget.stderrText.find("unknown target"), std::string::npos) << badTarget.stderrText;
    EXPECT_FALSE(std::filesystem::exists(badOut));

    // 2. aarch64-linux-elf via self-hosted stria.
    const auto shArm = guard.path() / "selfhost_aarch64";
    const ProcResult rArm = runCommand(
        {selfHostBin, "build-native", armSrc.string(), "--target", "aarch64-linux-elf", "-o", shArm.string()});
    ASSERT_EQ(rArm.exitCode, 0) << rArm.stderrText;
    EXPECT_TRUE(rArm.stderrText.empty()) << rArm.stderrText;
    std::string armBytes;
    ASSERT_NO_FATAL_FAILURE(verifyAarch64Elf64(shArm, armBytes));

    // 3. wasm32 & wasm64 (Wasm 2.0/3.0 SIMD, bulk memory, sign-ext, return_call, memory64) via self-hosted stria.
    const auto shWasm = guard.path() / "selfhost_suite.wasm";
    const ProcResult rWasm =
        runCommand({selfHostBin, "build-native", wasmSrc.string(), "--target=wasm32", "-o", shWasm.string()});
    ASSERT_EQ(rWasm.exitCode, 0) << rWasm.stderrText;
    EXPECT_TRUE(rWasm.stderrText.empty()) << rWasm.stderrText;
    std::string wasmBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(shWasm, wasmBytes,
                                                      {"memory", "main", "add_i32", "arith_i64", "sum_for", "fact_rec",
                                                       "loop_break_cont", "float_calc", "struct_and_array"},
                                                      false));
    runNodeWasmVerification(shWasm, guard.path());

    const auto v2Src = guard.path() / "selfhost_v2.stria";
    const auto v2Wasm32 = guard.path() / "selfhost_v2_32.wasm";
    const auto v2Wasm64 = guard.path() / "selfhost_v2_64.wasm";
    const auto tailSrc = guard.path() / "selfhost_tail.stria";
    const auto tailWasm = guard.path() / "selfhost_tail.wasm";
    const auto fbSrc = guard.path() / "selfhost_fb.stria";
    const auto fbWasm = guard.path() / "selfhost_fb.wasm";
    const auto w64Src = guard.path() / "selfhost_w64.stria";
    const auto w64Wasm = guard.path() / "selfhost_w64.wasm";
    ASSERT_TRUE(StriaTest::writeTextFile(v2Src, kWasmV2SimdBulkSextSource));
    ASSERT_TRUE(StriaTest::writeTextFile(tailSrc, kWasmV3TailCallSource));
    ASSERT_TRUE(StriaTest::writeTextFile(fbSrc, kWasmV3TailInoutFallbackSource));
    ASSERT_TRUE(StriaTest::writeTextFile(w64Src, kWasm64SuiteSource));

    const ProcResult rShV2 =
        runCommand({selfHostBin, "build-native", v2Src.string(), "--target=wasm32", "-o", v2Wasm32.string()});
    ASSERT_EQ(rShV2.exitCode, 0) << rShV2.stderrText;
    EXPECT_TRUE(rShV2.stderrText.empty()) << rShV2.stderrText;
    std::string shV2Bytes;
    ASSERT_NO_FATAL_FAILURE(
        verifyWasmBinaryStructure(v2Wasm32, shV2Bytes,
                                  {"memory", "main", "test_f32x4", "test_u8x16", "test_sign_ext", "test_simd_extra",
                                   "test_shifts_and_bitcasts", "test_never_call"},
                                  false));
    const std::string shV2Code = extractWasmCodeSection(shV2Bytes);
    ASSERT_FALSE(shV2Code.empty());
    EXPECT_TRUE(bytesContainSeq(shV2Code, {0xFCU, 0x0AU, 0x00U, 0x00U}));
    EXPECT_TRUE(bytesContainSeq(shV2Code, {0xFCU, 0x0BU, 0x00U}));
    EXPECT_TRUE(bytesContainSeq(shV2Code, {0xFDU}));
    const std::string shSextBody = extractWasmFunctionBody(shV2Bytes, 10U);
    ASSERT_FALSE(shSextBody.empty());
    EXPECT_TRUE(bytesContainSeq(shSextBody, {0xC0U}));
    EXPECT_TRUE(bytesContainSeq(shSextBody, {0xC1U}));
    EXPECT_TRUE(bytesContainSeq(shSextBody, {0xADU, 0xC2U}));
    EXPECT_TRUE(bytesContainSeq(shSextBody, {0xADU, 0xC3U}));
    runNodeWasmV2SimdBulkSext(v2Wasm32, guard.path(), false);

    const ProcResult rShV2W64 =
        runCommand({selfHostBin, "build-native", v2Src.string(), "--target=wasm64", "-o", v2Wasm64.string()});
    ASSERT_EQ(rShV2W64.exitCode, 0) << rShV2W64.stderrText;
    EXPECT_TRUE(rShV2W64.stderrText.empty()) << rShV2W64.stderrText;
    std::string shV2W64Bytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(
        v2Wasm64, shV2W64Bytes,
        {"memory", "main", "test_f32x4", "test_simd_extra", "test_shifts_and_bitcasts", "test_never_call"}, true));
    runNodeWasmV2SimdBulkSext(v2Wasm64, guard.path(), true);

    const ProcResult rShTail =
        runCommand({selfHostBin, "build-native", tailSrc.string(), "--target=wasm32", "-o", tailWasm.string()});
    ASSERT_EQ(rShTail.exitCode, 0) << rShTail.stderrText;
    EXPECT_TRUE(rShTail.stderrText.empty()) << rShTail.stderrText;
    const ProcResult rShFb =
        runCommand({selfHostBin, "build-native", fbSrc.string(), "--target=wasm32", "-o", fbWasm.string()});
    ASSERT_EQ(rShFb.exitCode, 0) << rShFb.stderrText;
    EXPECT_TRUE(rShFb.stderrText.empty()) << rShFb.stderrText;
    std::string shTailBytes;
    ASSERT_NO_FATAL_FAILURE(
        verifyWasmBinaryStructure(tailWasm, shTailBytes, {"memory", "main", "tail_sum", "tail_sum_with_frame"}, false));
    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(shTailBytes, 0U), {0x12U, 0x00U}));
    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(shTailBytes, 1U), {0x12U, 0x01U}));
    std::string shFbBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(
        fbWasm, shFbBytes,
        {"memory", "main", "caller_borrows_local", "caller_agg_param", "caller_sret", "test_sret_caller"}, false));
    const std::string shCallerBody = extractWasmFunctionBody(shFbBytes, 1U);
    EXPECT_TRUE(bytesContainSeq(shCallerBody, {0x10U, 0x00U}));
    EXPECT_FALSE(bytesContainSeq(shCallerBody, {0x12U, 0x00U}));
    const std::string shAggBody = extractWasmFunctionBody(shFbBytes, 3U);
    EXPECT_TRUE(bytesContainSeq(shAggBody, {0x10U, 0x02U}));
    EXPECT_FALSE(bytesContainSeq(shAggBody, {0x12U, 0x02U}));
    const std::string shSretBody = extractWasmFunctionBody(shFbBytes, 5U);
    EXPECT_TRUE(bytesContainSeq(shSretBody, {0x10U, 0x04U}));
    EXPECT_FALSE(bytesContainSeq(shSretBody, {0x12U, 0x04U}));
    runNodeWasmV3TailCalls(tailWasm, fbWasm, guard.path());

    const ProcResult rShW64 =
        runCommand({selfHostBin, "build-native", w64Src.string(), "--target=wasm64", "-o", w64Wasm.string()});
    ASSERT_EQ(rShW64.exitCode, 0) << rShW64.stderrText;
    EXPECT_TRUE(rShW64.stderrText.empty()) << rShW64.stderrText;
    std::string shW64Bytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(
        w64Wasm, shW64Bytes, {"memory", "main", "wide_usize_arith", "wide_struct_and_array", "tail_sum64"}, true));
    const std::string shW64Code = extractWasmCodeSection(shW64Bytes);
    ASSERT_FALSE(shW64Code.empty());
    EXPECT_TRUE(bytesContainSeq(shW64Code, {0xFCU, 0x0AU, 0x00U, 0x00U}));
    EXPECT_TRUE(bytesContainSeq(shW64Code, {0xFCU, 0x0BU, 0x00U}));
    EXPECT_TRUE(bytesContainSeq(shW64Code, {0xFDU}));
    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(shW64Bytes, 3U), {0x12U, 0x03U}));
    runNodeWasm64Suite(w64Wasm, guard.path());

    // 4. x86_64-windows-pe & COFF via self-hosted stria.
    const auto shPe = guard.path() / "selfhost_app.exe";
    const auto shCoff = guard.path() / "selfhost_app.obj";
    const ProcResult rShPe = runCommand(
        {selfHostBin, "build-native", objSrc.string(), "--target", "x86_64-windows-pe", "-o", shPe.string()});
    ASSERT_EQ(rShPe.exitCode, 0) << rShPe.stderrText;
    EXPECT_TRUE(rShPe.stderrText.empty()) << rShPe.stderrText;
    verifyPe32PlusExecutable(shPe);
    const ProcResult rShCoff = runCommand(
        {selfHostBin, "build-native", objSrc.string(), "--target", "x86_64-windows-coff", "-o", shCoff.string()});
    ASSERT_EQ(rShCoff.exitCode, 0) << rShCoff.stderrText;
    EXPECT_TRUE(rShCoff.stderrText.empty()) << rShCoff.stderrText;
    verifyCoffObject(shCoff, {".text", "compute_sum", "main"});

    // 5. aarch64-macos-macho & x86_64-macos-macho (exe + object) via self-hosted stria.
    const auto shArmMacho = guard.path() / "selfhost_arm64_macho";
    const auto shArmMachoObj = guard.path() / "selfhost_arm64_macho.o";
    const auto shX64Macho = guard.path() / "selfhost_x64_macho";
    const auto shX64MachoObj = guard.path() / "selfhost_x64_macho.o";

    const ProcResult rShArmMacho = runCommand(
        {selfHostBin, "build-native", objSrc.string(), "--target", "aarch64-macos-macho", "-o", shArmMacho.string()});
    ASSERT_EQ(rShArmMacho.exitCode, 0) << rShArmMacho.stderrText;
    EXPECT_TRUE(rShArmMacho.stderrText.empty()) << rShArmMacho.stderrText;
    verifyMachO64(shArmMacho, 0x0100000CU, false, {});
    const ProcResult rShArmMachoObj = runCommand({selfHostBin, "build-native", objSrc.string(), "--target",
                                                  "aarch64-macos-macho", "--emit-obj", "-o", shArmMachoObj.string()});
    ASSERT_EQ(rShArmMachoObj.exitCode, 0) << rShArmMachoObj.stderrText;
    EXPECT_TRUE(rShArmMachoObj.stderrText.empty()) << rShArmMachoObj.stderrText;
    verifyMachO64(shArmMachoObj, 0x0100000CU, true, {"_compute_sum", "_main"});

    const ProcResult rShX64Macho = runCommand(
        {selfHostBin, "build-native", objSrc.string(), "--target", "x86_64-macos-macho", "-o", shX64Macho.string()});
    ASSERT_EQ(rShX64Macho.exitCode, 0) << rShX64Macho.stderrText;
    EXPECT_TRUE(rShX64Macho.stderrText.empty()) << rShX64Macho.stderrText;
    verifyMachO64(shX64Macho, 0x01000007U, false, {});
    const ProcResult rShX64MachoObj = runCommand({selfHostBin, "build-native", objSrc.string(), "--target",
                                                  "x86_64-macos-macho", "--emit-obj", "-o", shX64MachoObj.string()});
    ASSERT_EQ(rShX64MachoObj.exitCode, 0) << rShX64MachoObj.stderrText;
    EXPECT_TRUE(rShX64MachoObj.stderrText.empty()) << rShX64MachoObj.stderrText;
    verifyMachO64(shX64MachoObj, 0x01000007U, true, {"_compute_sum", "_main"});

    // 6. Verify self-hosted CxEmitter passes scalar and float params by value (not pointer deref) on Win64 & SysV.
    const auto sfSrc = guard.path() / "selfhost_scalar_float.stria";
    const auto sfWinObj = guard.path() / "selfhost_sf_win64.obj";
    const auto sfMacObj = guard.path() / "selfhost_sf_macos.o";
    ASSERT_TRUE(StriaTest::writeTextFile(sfSrc,
                                         "module sf\n"
                                         "type Meter = distinct i32\n"
                                         "pub fn scalar_and_float(a: i32, b: f64) -> f64 { f64.from(a) + b }\n"
                                         "pub fn unwrap_distinct(m: Meter) -> i32 { Meter.raw(m) + 1 }\n"
                                         "fn main() -> i32 {\n"
                                         "    assert(scalar_and_float(2, 3.0) > 4.0)\n"
                                         "    unwrap_distinct(Meter.new(41))\n"
                                         "}\n"));
    const ProcResult rSfWin = runCommand(
        {selfHostBin, "build-native", sfSrc.string(), "--target", "x86_64-windows-coff", "-o", sfWinObj.string()});
    ASSERT_EQ(rSfWin.exitCode, 0) << rSfWin.stderrText;
    EXPECT_TRUE(rSfWin.stderrText.empty()) << rSfWin.stderrText;
    verifyCoffObject(sfWinObj, {".text", "scalar_and_float", "unwrap_distinct", "main"});

    const ProcResult rSfMac = runCommand({selfHostBin, "build-native", sfSrc.string(), "--target", "x86_64-macos-macho",
                                          "--emit-obj", "-o", sfMacObj.string()});
    ASSERT_EQ(rSfMac.exitCode, 0) << rSfMac.stderrText;
    EXPECT_TRUE(rSfMac.stderrText.empty()) << rSfMac.stderrText;
    verifyMachO64(sfMacObj, 0x01000007U, true, {"_scalar_and_float", "_unwrap_distinct", "_main"});

    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const ProcResult disWin = runCommand({"llvm-objdump", "-d", sfWinObj.string()});
        ASSERT_EQ(disWin.exitCode, 0) << disWin.stderrText;
        EXPECT_NE(disWin.stdoutText.find("%xmm1"), std::string::npos) << disWin.stdoutText;
        EXPECT_EQ(disWin.stdoutText.find("(%r8)"), std::string::npos)
            << "scalar/float params must not be dereferenced through pointer register %r8:\n"
            << disWin.stdoutText;

        const ProcResult disMac = runCommand({"llvm-objdump", "--macho", "-d", sfMacObj.string()});
        ASSERT_EQ(disMac.exitCode, 0) << disMac.stderrText;
        EXPECT_NE(disMac.stdoutText.find("%xmm0"), std::string::npos) << disMac.stdoutText;
        EXPECT_EQ(disMac.stdoutText.find("(%r8)"), std::string::npos)
            << "scalar/float params must not be dereferenced through pointer register %r8:\n"
            << disMac.stdoutText;
    }
}
#endif

TEST(NativeTargetsTest, WasmTailCallAnnotationEmitsReturnCallAndFailsClosed)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_wasm_tailcall_attr");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr const char* kAnnotatedTailCallSrc = R"(
module tc_wasm

@tailcall
pub fn sum_tc(n: i64, acc: i64) -> i64 {
    if n <= 0i64 {
        return acc
    }
    sum_tc(n - 1i64, acc + n)
}

@tailcall
pub fn sum_tc_frame(n: i64, acc: i64) -> i64 {
    let scratch: [i64; 4] = [1i64, 2i64, 3i64, 4i64]
    if n <= 0i64 {
        return acc + scratch[0usize] - 1i64
    }
    return sum_tc_frame(n - 1i64, acc + n)
}

pub fn main() -> i32 {
    let a = sum_tc(1000000i64, 0i64)
    let b = sum_tc_frame(1000000i64, 0i64)
    if (a == 500000500000i64) and (b == 500000500000i64) {
        return 42
    }
    1
}
)";

    constexpr const char* kSretTailCallFailSrc = R"(
module tc_sret_fail

struct Pair {
    a: i32,
    b: i32,
}

@tailcall
pub fn rec_pair(n: i32, acc: i32) -> Pair {
    if n <= 0 {
        return Pair.{ a: acc, b: 1 }
    }
    rec_pair(n - 1, acc + n)
}

pub fn main() -> i32 {
    let p = rec_pair(10, 0)
    p.a
}
)";

    constexpr const char* kFramePtrTailCallFailSrc = R"(
module tc_frame_ptr_fail

struct Boxed {
    v: i32,
}

@tailcall
pub fn rec_boxed(n: i32, b: Boxed) -> i32 {
    let arr: [i32; 4] = [1, 2, 3, 4]
    if n <= 0 {
        return b.v + arr[0usize]
    }
    rec_boxed(n - 1, Boxed.{ v: b.v + 1 })
}

pub fn main() -> i32 {
    rec_boxed(10, Boxed.{ v: 0 })
}
)";

    const auto okSrc = guard.path() / "tc_ok.stria";
    const auto sretSrc = guard.path() / "tc_sret.stria";
    const auto fptrSrc = guard.path() / "tc_fptr.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(okSrc, kAnnotatedTailCallSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(sretSrc, kSretTailCallFailSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(fptrSrc, kFramePtrTailCallFailSrc));

    auto verifyCompiler = [&](const std::string& compilerBin, const std::string& tag) {
        for (const bool isMem64 : {false, true}) {
            const std::string target = isMem64 ? "wasm64" : "wasm32";
            SCOPED_TRACE(tag + "_" + target);

            const auto okWasm = guard.path() / (tag + "_" + target + "_ok.wasm");
            const ProcResult rOk =
                runCommand({compilerBin, "build-native", okSrc.string(), "--target", target, "-o", okWasm.string()});
            EXPECT_EQ(rOk.exitCode, 0) << rOk.stderrText;
            EXPECT_TRUE(rOk.stderrText.empty()) << rOk.stderrText;

            if (rOk.exitCode == 0) {
                std::string okBytes;
                verifyWasmBinaryStructure(okWasm, okBytes, {"memory", "main", "sum_tc", "sum_tc_frame"}, isMem64);
                if (!okBytes.empty()) {
                    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(okBytes, 0U), {0x12U, 0x00U}))
                        << "expected return_call 0 in @tailcall sum_tc";
                    EXPECT_TRUE(bytesContainSeq(extractWasmFunctionBody(okBytes, 1U), {0x12U, 0x01U}))
                        << "expected return_call 1 in @tailcall sum_tc_frame";
                }

                if (StriaTest::hasExecutableInPath("node")) {
                    const auto runnerJs = guard.path() / (tag + "_" + target + "_run.mjs");
                    const bool wroteJs = StriaTest::writeTextFile(runnerJs, R"(
import fs from 'node:fs';
const bytes = fs.readFileSync(process.argv[2]);
const { instance } = await WebAssembly.instantiate(bytes, {});
const ex = instance.exports;
if (ex.sum_tc(1000000n, 0n) !== 500000500000n) { process.exit(2); }
if (ex.sum_tc_frame(1000000n, 0n) !== 500000500000n) { process.exit(3); }
if (ex.main() !== 42) { process.exit(4); }
console.log('TC_WASM_OK');
)");
                    EXPECT_TRUE(wroteJs);
                    if (wroteJs) {
                        const ProcResult rNode = runCommand({"node", runnerJs.string(), okWasm.string()});
                        EXPECT_EQ(rNode.exitCode, 0) << rNode.stdoutText << "\n" << rNode.stderrText;
                        if (rNode.exitCode == 0) {
                            EXPECT_NE(rNode.stdoutText.find("TC_WASM_OK"), std::string::npos);
                        }
                    }
                }
            }

            // Negative fail-closed #1: @tailcall with aggregate return (hidden sret) must fail closed.
            const auto badSret = guard.path() / (tag + "_" + target + "_sret.wasm");
            const ProcResult rSret =
                runCommand({compilerBin, "build-native", sretSrc.string(), "--target", target, "-o", badSret.string()});
            EXPECT_NE(rSret.exitCode, 0) << "expected fail-closed error for @tailcall sret in " << target;
            EXPECT_NE(rSret.stderrText.find("return_call"), std::string::npos) << rSret.stderrText;
            EXPECT_FALSE(std::filesystem::exists(badSret));

            // Negative fail-closed #2: @tailcall with shadow-stack frame + aggregate parameter must fail closed.
            const auto badFptr = guard.path() / (tag + "_" + target + "_fptr.wasm");
            const ProcResult rFptr =
                runCommand({compilerBin, "build-native", fptrSrc.string(), "--target", target, "-o", badFptr.string()});
            EXPECT_NE(rFptr.exitCode, 0) << "expected fail-closed error for @tailcall frame+agg in " << target;
            EXPECT_NE(rFptr.stderrText.find("return_call"), std::string::npos) << rFptr.stderrText;
            EXPECT_FALSE(std::filesystem::exists(badFptr));
        }
    };

    verifyCompiler(STRIA_BIN_PATH, "bootstrap");

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifyCompiler(selfHost->native.string(), "selfhost-native");
#endif
}

void verifyFreeBsdElf64(const std::filesystem::path& exePath, uint16_t expectedMachine, std::string& bytesOut,
                        uint64_t& textFileOffOut, uint64_t& textEndOut)
{
    ASSERT_TRUE(readBinaryFile(exePath, bytesOut)) << "cannot read " << exePath;
    ASSERT_GE(bytesOut.size(), 64U + (2U * 56U) + 24U);

    EXPECT_EQ(static_cast<uint8_t>(bytesOut[0]), 0x7FU);
    EXPECT_EQ(bytesOut[1], 'E');
    EXPECT_EQ(bytesOut[2], 'L');
    EXPECT_EQ(bytesOut[3], 'F');
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[4]), 2U); // ELFCLASS64
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[5]), 1U); // ELFDATA2LSB
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[6]), 1U); // EV_CURRENT
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[7]), 9U); // ELFOSABI_FREEBSD
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[8]), 0U); // EI_ABIVERSION
    EXPECT_EQ(readLe16(bytesOut, 16), 2U); // ET_EXEC
    EXPECT_EQ(readLe16(bytesOut, 18), expectedMachine);

    const uint64_t entry = readLe64(bytesOut, 24);
    const uint64_t phoff = readLe64(bytesOut, 32);
    const uint16_t phentsize = readLe16(bytesOut, 54);
    const uint16_t phnum = readLe16(bytesOut, 56);
    EXPECT_EQ(phoff, 64ULL);
    EXPECT_EQ(phentsize, 56U);
    ASSERT_GE(phnum, 2U);
    ASSERT_GE(bytesOut.size(), phoff + (static_cast<uint64_t>(phnum) * phentsize));

    bool entryCovered = false;
    bool sawNote = false;
    bool sawSeg0 = false;
    uint64_t seg0Vaddr = 0ULL;
    uint64_t seg0Filesz = 0ULL;
    uint64_t seg0Memsz = 0ULL;
    uint64_t noteOffset = 0ULL;
    uint64_t noteVaddr = 0ULL;
    uint64_t noteFilesz = 0ULL;
    uint64_t noteMemsz = 0ULL;
    textFileOffOut = 0ULL;
    textEndOut = 0ULL;
    const uint64_t expectedPageSize = (expectedMachine == 183U) ? 0x10000ULL : 0x1000ULL;

    for (uint16_t i = 0; i < phnum; ++i) {
        const size_t base = static_cast<size_t>(phoff) + (static_cast<size_t>(i) * phentsize);
        const uint32_t pType = readLe32(bytesOut, base);
        const uint32_t pFlags = readLe32(bytesOut, base + 4U);
        const uint64_t pOffset = readLe64(bytesOut, base + 8U);
        const uint64_t pVaddr = readLe64(bytesOut, base + 16U);
        const uint64_t pPaddr = readLe64(bytesOut, base + 24U);
        const uint64_t pFilesz = readLe64(bytesOut, base + 32U);
        const uint64_t pMemsz = readLe64(bytesOut, base + 40U);
        const uint64_t pAlign = readLe64(bytesOut, base + 48U);
        EXPECT_EQ(pPaddr, pVaddr);

        if (pType == 1U) { // PT_LOAD
            ASSERT_LE(pOffset, bytesOut.size());
            ASSERT_LE(pFilesz, bytesOut.size() - pOffset);
            EXPECT_EQ(pAlign, expectedPageSize);
            EXPECT_EQ(pOffset % pAlign, pVaddr % pAlign);
            EXPECT_GE(pMemsz, pFilesz);
            if (pOffset == 0ULL) {
                sawSeg0 = true;
                seg0Vaddr = pVaddr;
                seg0Filesz = pFilesz;
                seg0Memsz = pMemsz;
            }
            if ((pFlags & 1U) != 0U && entry >= pVaddr && (entry - pVaddr) < pMemsz) {
                entryCovered = true;
                textFileOffOut = pOffset + (entry - pVaddr);
                textEndOut = pOffset + pFilesz;
            }
        } else if (pType == 4U) { // PT_NOTE
            sawNote = true;
            noteOffset = pOffset;
            noteVaddr = pVaddr;
            noteFilesz = pFilesz;
            noteMemsz = pMemsz;
            EXPECT_EQ(pFlags, 4U); // PF_R
            EXPECT_EQ(pAlign, 4ULL);
            EXPECT_EQ(pFilesz, 24ULL);
            EXPECT_EQ(pMemsz, 24ULL);
        }
    }

    EXPECT_TRUE(entryCovered);
    ASSERT_TRUE(sawSeg0);
    ASSERT_TRUE(sawNote);
    EXPECT_GE(noteOffset, phoff + (static_cast<uint64_t>(phnum) * phentsize));
    EXPECT_LE(noteOffset + noteFilesz, textFileOffOut);
    EXPECT_LE(noteOffset + noteFilesz, seg0Filesz);
    EXPECT_LE(noteOffset + noteFilesz, 4096ULL) << "FreeBSD PT_NOTE must lie in the first mapped page";
    EXPECT_EQ(noteVaddr, seg0Vaddr + noteOffset);
    EXPECT_LE(noteVaddr + noteMemsz, seg0Vaddr + seg0Memsz);
    ASSERT_LE(noteOffset, bytesOut.size());
    ASSERT_LE(24ULL, bytesOut.size() - noteOffset);

    const size_t nOff = static_cast<size_t>(noteOffset);
    EXPECT_EQ(readLe32(bytesOut, nOff), 8U); // n_namesz = strlen("FreeBSD") + 1
    EXPECT_EQ(readLe32(bytesOut, nOff + 4U), 4U); // n_descsz = sizeof(uint32_t)
    EXPECT_EQ(readLe32(bytesOut, nOff + 8U), 1U); // NT_FREEBSD_ABI_TAG
    EXPECT_EQ(bytesOut.substr(nOff + 12U, 8U), std::string("FreeBSD\0", 8U));
    EXPECT_EQ(readLe32(bytesOut, nOff + 20U), 1400000U); // FreeBSD 14.0 ABI version

    struct stat st{};
    ASSERT_EQ(::stat(exePath.c_str(), &st), 0);
    EXPECT_NE(st.st_mode & S_IXUSR, 0U);

    if (StriaTest::hasExecutableInPath("readelf")) {
        const ProcResult re = runCommand({"readelf", "-h", "-l", "-n", exePath.string()});
        ASSERT_EQ(re.exitCode, 0) << "readelf stderr:\n" << re.stderrText << "\nstdout:\n" << re.stdoutText;
        EXPECT_TRUE(re.stderrText.empty()) << "unexpected readelf warning/error:\n" << re.stderrText;
        EXPECT_NE(re.stdoutText.find("UNIX - FreeBSD"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("NOTE"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("FreeBSD"), std::string::npos) << re.stdoutText;
        const bool hasAbiNoteTag = (re.stdoutText.find("NT_FREEBSD_ABI_TAG") != std::string::npos)
            || (re.stdoutText.find("NT_VERSION") != std::string::npos);
        EXPECT_TRUE(hasAbiNoteTag) << re.stdoutText;
        const bool hasAbiVersion = (re.stdoutText.find("1400000") != std::string::npos)
            || (re.stdoutText.find("c0 5c 15 00") != std::string::npos);
        EXPECT_TRUE(hasAbiVersion) << re.stdoutText;
    }

    if (StriaTest::hasExecutableInPath("llvm-readelf")) {
        const ProcResult lre = runCommand({"llvm-readelf", "-h", "-l", "-n", exePath.string()});
        ASSERT_EQ(lre.exitCode, 0) << "llvm-readelf stderr:\n" << lre.stderrText << "\nstdout:\n" << lre.stdoutText;
        EXPECT_TRUE(lre.stderrText.empty()) << "unexpected llvm-readelf warning/error:\n" << lre.stderrText;
        EXPECT_NE(lre.stdoutText.find("UNIX - FreeBSD"), std::string::npos) << lre.stdoutText;
        EXPECT_NE(lre.stdoutText.find("NT_FREEBSD_ABI_TAG"), std::string::npos) << lre.stdoutText;
        EXPECT_NE(lre.stdoutText.find("ABI tag: 1400000"), std::string::npos) << lre.stdoutText;
    }
}

TEST(NativeTargetsTest, FreeBsdX86_64AndAarch64ElfWithReadelfAndObjdump)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_freebsd");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kFreeBsdPrintSource = R"(module freebsd_demo

pub fn sum_to(n: i32) -> i32 {
    var acc: i32 = 0
    for i in 1..=n {
        acc = acc + i
    }
    acc
}

fn main() -> i32 {
    io.println("freebsd ready")
    sum_to(9) - 3
}
)";
    constexpr std::string_view kFreeBsdNoRodataSource = R"(module freebsd_min

fn main() -> i32 {
    42
}
)";

    const auto srcPath = guard.path() / "freebsd_demo.stria";
    const auto minSrcPath = guard.path() / "freebsd_min.stria";
    const auto x64Path = guard.path() / "demo_x64_freebsd";
    const auto x64MinPath = guard.path() / "min_x64_freebsd";
    const auto armPath = guard.path() / "demo_arm64_freebsd";
    const auto armMinPath = guard.path() / "min_arm64_freebsd";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kFreeBsdPrintSource));
    ASSERT_TRUE(StriaTest::writeTextFile(minSrcPath, kFreeBsdNoRodataSource));

    // Help output lists both FreeBSD targets.
    const ProcResult helpRes = runCommand({STRIA_BIN_PATH, "--help"});
    ASSERT_EQ(helpRes.exitCode, 0);
    EXPECT_NE(helpRes.stdoutText.find("x86_64-freebsd-elf"), std::string::npos) << helpRes.stdoutText;
    EXPECT_NE(helpRes.stdoutText.find("aarch64-freebsd-elf"), std::string::npos) << helpRes.stdoutText;

    // 1. Bootstrap x86_64-freebsd-elf (with and without .rodata).
    const ProcResult rX64 = runCommand(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target=x86_64-freebsd-elf", "-o", x64Path.string()});
    ASSERT_EQ(rX64.exitCode, 0) << rX64.stderrText;
    EXPECT_TRUE(rX64.stderrText.empty()) << rX64.stderrText;

    std::string x64Bytes;
    uint64_t x64TextOff = 0ULL;
    uint64_t x64TextEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(x64Path, 62U, x64Bytes, x64TextOff, x64TextEnd));
    ASSERT_GT(x64TextEnd, x64TextOff);
    const std::string_view x64Text(x64Bytes.data() + x64TextOff, static_cast<size_t>(x64TextEnd - x64TextOff));
    // Verify contiguous FreeBSD SYS_exit (1) + syscall sequence.
    EXPECT_TRUE(bytesContainSeq(x64Text, {0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U}))
        << "expected contiguous FreeBSD SYS_exit (1) + syscall";
    // Verify contiguous FreeBSD write_all syscall + callee-saved (rsi, rdx) reload + JNC + neg rax + test rax, rax.
    EXPECT_TRUE(bytesContainSeq(x64Text, {0xB8U, 0x04U, 0x00U, 0x00U, 0x00U, 0xBFU, 0x01U, 0x00U, 0x00U, 0x00U,
                                          0x48U, 0x89U, 0xDEU, 0x4CU, 0x89U, 0xE2U, 0x0FU, 0x05U, 0x0FU, 0x83U,
                                          0x03U, 0x00U, 0x00U, 0x00U, 0x48U, 0xF7U, 0xD8U, 0x48U, 0x85U, 0xC0U}))
        << "expected contiguous FreeBSD SYS_write (4) + callee-saved reload + JNC + neg rax sequence";
    // Verify contiguous -EINTR (-4) retry and short-write advance sequences.
    EXPECT_TRUE(bytesContainSeq(
        x64Text,
        {0x48U, 0xB9U, 0xFCU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x48U, 0x39U, 0xC8U, 0x0FU, 0x84U}))
        << "expected contiguous -EINTR (-4) retry check";
    EXPECT_TRUE(bytesContainSeq(x64Text, {0x48U, 0x01U, 0xC3U, 0x49U, 0x29U, 0xC4U, 0x0FU, 0x87U}))
        << "expected contiguous callee-saved short-write pointer/length advance loop";
    EXPECT_FALSE(bytesContainSeq(x64Text, {0xB8U, 0xE7U, 0x00U, 0x00U, 0x00U}))
        << "FreeBSD x86-64 must not emit Linux SYS_exit_group (231)";

    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const uint64_t entry = readLe64(x64Bytes, 24);
        std::ostringstream startFlag;
        startFlag << "--start-address=0x" << std::hex << entry;
        const ProcResult dis =
            runCommand({"llvm-objdump", "-d", "--triple=x86_64-unknown-freebsd", startFlag.str(), x64Path.string()});
        ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
        EXPECT_EQ(dis.stdoutText.find("<unknown>"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("syscall"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("jae"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("negq"), std::string::npos) << dis.stdoutText;
    }

    const ProcResult rX64Min = runCommand(
        {STRIA_BIN_PATH, "build", minSrcPath.string(), "--target=x86_64-freebsd-elf", "-o", x64MinPath.string()});
    ASSERT_EQ(rX64Min.exitCode, 0) << rX64Min.stderrText;
    EXPECT_TRUE(rX64Min.stderrText.empty()) << rX64Min.stderrText;
    std::string x64MinBytes;
    uint64_t x64MinOff = 0ULL;
    uint64_t x64MinEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(x64MinPath, 62U, x64MinBytes, x64MinOff, x64MinEnd));

    // 2. Bootstrap aarch64-freebsd-elf (with and without .rodata).
    const ProcResult rArm = runCommand(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target=aarch64-freebsd-elf", "-o", armPath.string()});
    ASSERT_EQ(rArm.exitCode, 0) << rArm.stderrText;
    EXPECT_TRUE(rArm.stderrText.empty()) << rArm.stderrText;

    std::string armBytes;
    uint64_t armTextOff = 0ULL;
    uint64_t armTextEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(armPath, 183U, armBytes, armTextOff, armTextEnd));
    auto verifyFreeBsdArm64Code = [&](const std::filesystem::path& binPath, const std::string& binBytes,
                                      uint64_t textOff, uint64_t textEnd) {
        ASSERT_GT(textEnd, textOff);
        EXPECT_EQ((textEnd - textOff) % 4ULL, 0ULL);

        std::vector<uint32_t> armWords;
        armWords.reserve(static_cast<size_t>((textEnd - textOff) / 4ULL));
        for (size_t off = static_cast<size_t>(textOff); off + 4U <= static_cast<size_t>(textEnd); off += 4U) {
            armWords.push_back(readLe32(binBytes, off));
        }

        auto hasWordSeq = [&](std::initializer_list<uint32_t> pat) -> bool {
            const std::vector<uint32_t> seq(pat);
            if (seq.empty() || seq.size() > armWords.size()) {
                return false;
            }
            for (size_t i = 0; i + seq.size() <= armWords.size(); ++i) {
                bool ok = true;
                for (size_t j = 0; j < seq.size(); ++j) {
                    if (armWords[i + j] != seq[j]) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    return true;
                }
            }
            return false;
        };

        bool sawRet = false;
        bool sawLinuxExit = false;
        bool sawLinuxWrite = false;
        bool sawEintrRetry = false;
        bool sawShortWriteAdvance = false;
        for (size_t i = 0; i < armWords.size(); ++i) {
            const uint32_t word = armWords[i];
            if (word == 0xD65F03C0U) {
                sawRet = true;
            } else if (word == 0xD2800BC8U || word == 0xD2800BA8U) { // Linux SYS_exit_group (94) / SYS_exit (93)
                sawLinuxExit = true;
            } else if (word == 0xD2800808U) { // Linux SYS_write (64)
                sawLinuxWrite = true;
            }
            if (word == 0x91001009U && i + 1U < armWords.size() && (armWords[i + 1U] & 0xFF00001FU) == 0xB4000009U) {
                sawEintrRetry = true; // add x9, x0, #4 followed by cbz x9, loop
            }
            if (word == 0x8B00014AU && i + 2U < armWords.size() && armWords[i + 1U] == 0xEB00016BU
                && (armWords[i + 2U] & 0xFF00001FU) == 0x54000008U) {
                sawShortWriteAdvance = true; // add x10, x10, x0; subs x11, x11, x0; b.hi loop
            }
        }
        EXPECT_TRUE(sawRet) << "expected AArch64 ret in " << binPath;
        EXPECT_TRUE(hasWordSeq({0xD2800028U, 0xD4000001U}))
            << "expected contiguous FreeBSD SYS_exit (movz x8, #1; svc #0) in " << binPath;
        const bool hasWriteInline = hasWordSeq(
            {0xD2800020U, 0xAA0A03E1U, 0xAA0B03E2U, 0xD2800088U, 0xD4000001U, 0xCB0003E9U, 0x9A802120U, 0xF100001FU});
        const bool hasWriteHelper = hasWordSeq(
            {0xAA0C03E0U, 0xAA0A03E1U, 0xAA0B03E2U, 0xD2800088U, 0xD4000001U, 0xCB0003E9U, 0x9A802120U, 0xF100001FU});
        EXPECT_TRUE(hasWriteInline || hasWriteHelper)
            << "expected contiguous FreeBSD SYS_write (4) + x1/x2 reload + svc #0 + carry csel + cmp sequence in "
            << binPath;
        EXPECT_TRUE(sawEintrRetry) << "expected contiguous AArch64 -EINTR (-4) retry sequence in " << binPath;
        EXPECT_TRUE(sawShortWriteAdvance) << "expected contiguous AArch64 short-write advance loop in " << binPath;
        EXPECT_FALSE(sawLinuxExit) << "FreeBSD AArch64 must not emit Linux SYS_exit/SYS_exit_group (93/94) in "
                                   << binPath;
        EXPECT_FALSE(sawLinuxWrite) << "FreeBSD AArch64 must not emit Linux SYS_write (64) in " << binPath;

        if (StriaTest::hasExecutableInPath("llvm-objdump")) {
            const uint64_t entry = readLe64(binBytes, 24);
            std::ostringstream startFlag;
            startFlag << "--start-address=0x" << std::hex << entry;
            const ProcResult dis = runCommand(
                {"llvm-objdump", "-d", "--triple=aarch64-unknown-freebsd", startFlag.str(), binPath.string()});
            ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
            EXPECT_EQ(dis.stdoutText.find("<unknown>"), std::string::npos) << dis.stdoutText;
            EXPECT_EQ(dis.stdoutText.find(".word"), std::string::npos) << dis.stdoutText;
            EXPECT_NE(dis.stdoutText.find("svc"), std::string::npos) << dis.stdoutText;
            EXPECT_NE(dis.stdoutText.find("csel"), std::string::npos) << dis.stdoutText;
            EXPECT_NE(dis.stdoutText.find("ret"), std::string::npos) << dis.stdoutText;
            auto isHexChar = [](char c) -> bool {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            };
            auto isRegChar = [](char c) -> bool {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
            };
            size_t inspectedInsns = 0U;
            std::istringstream iss(dis.stdoutText);
            std::string line;
            while (std::getline(iss, line)) {
                size_t p = 0U;
                while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) {
                    ++p;
                }
                const size_t hexStart = p;
                while (p < line.size() && isHexChar(line[p])) {
                    ++p;
                }
                if (p == hexStart || p + 1U >= line.size() || line[p] != ':'
                    || (line[p + 1U] != ' ' && line[p + 1U] != '\t')) {
                    continue;
                }
                const size_t mnemTab = line.find('\t', p + 1U);
                if (mnemTab == std::string::npos) {
                    continue;
                }
                ++inspectedInsns;
                const std::string_view ops = std::string_view(line).substr(mnemTab + 1U);
                for (const std::string_view reg : {"x18", "w18"}) {
                    size_t pos = ops.find(reg);
                    while (pos != std::string_view::npos) {
                        const bool leftOk = (pos == 0U) || !isRegChar(ops[pos - 1U]);
                        const bool rightOk = (pos + reg.size() >= ops.size()) || !isRegChar(ops[pos + reg.size()]);
                        EXPECT_FALSE(leftOk && rightOk) << "platform-reserved " << reg << " used in: " << line;
                        pos = ops.find(reg, pos + reg.size());
                    }
                }
            }
            EXPECT_GT(inspectedInsns, 0U) << "inspected zero instructions in:\n" << dis.stdoutText;
        }
    };

    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdArm64Code(armPath, armBytes, armTextOff, armTextEnd));

    const ProcResult rArmMin = runCommand(
        {STRIA_BIN_PATH, "build", minSrcPath.string(), "--target=aarch64-freebsd-elf", "-o", armMinPath.string()});
    ASSERT_EQ(rArmMin.exitCode, 0) << rArmMin.stderrText;
    EXPECT_TRUE(rArmMin.stderrText.empty()) << rArmMin.stderrText;
    std::string armMinBytes;
    uint64_t armMinOff = 0ULL;
    uint64_t armMinEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(armMinPath, 183U, armMinBytes, armMinOff, armMinEnd));

    // 3. Verify bootstrap --emit-obj on both FreeBSD ELF targets emits valid ET_REL objects with EI_OSABI = 9.
    for (const std::pair<const char*, uint16_t> entry :
         std::vector<std::pair<const char*, uint16_t>>{{"x86_64-freebsd-elf", 62U}, {"aarch64-freebsd-elf", 183U}}) {
        const auto bootObj = guard.path() / (std::string("boot_") + entry.first + ".o");
        ProcResult rBootObj;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            rBootObj = runCommand({STRIA_BIN_PATH, "build-native", minSrcPath.string(), "--target", entry.first,
                                   "--emit-obj", "-o", bootObj.string()});
        }
        ASSERT_EQ(rBootObj.exitCode, 0) << rBootObj.stderrText;
        EXPECT_TRUE(rBootObj.stderrText.empty()) << rBootObj.stderrText;
        std::string objBytes;
        ASSERT_TRUE(readBinaryFile(bootObj, objBytes));
        ASSERT_GE(objBytes.size(), 64U);
        EXPECT_EQ(static_cast<uint8_t>(objBytes[0]), 0x7FU);
        EXPECT_EQ(objBytes[1], 'E');
        EXPECT_EQ(objBytes[2], 'L');
        EXPECT_EQ(objBytes[3], 'F');
        EXPECT_EQ(static_cast<uint8_t>(objBytes[7]), 9U);
        EXPECT_EQ(readLe16(objBytes, 16U), 1U); // ET_REL
        EXPECT_EQ(readLe16(objBytes, 18U), entry.second);
        struct stat st{};
        ASSERT_EQ(::stat(bootObj.c_str(), &st), 0);
        EXPECT_EQ(st.st_mode & S_IXUSR, 0U);
    }

    // 3b. Direct buildElf64FreeBsdExecutable unit coverage for 4 program headers
    // (.text > 64 KiB + .rodata + .data + .bss + PT_NOTE) and invalid OS/ABI rejection.
    for (const Stria::ObjArch arch : {Stria::ObjArch::X86_64, Stria::ObjArch::AArch64}) {
        Stria::MachineCodePayload payload;
        payload.arch = arch;
        payload.text.assign(70000U, arch == Stria::ObjArch::AArch64 ? 0x1FU : 0x90U);
        if (arch == Stria::ObjArch::AArch64) {
            // Fill with valid AArch64 NOP words (0xD503201F) and trailing RET (0xD65F03C0).
            for (size_t off = 0; off + 4U <= payload.text.size(); off += 4U) {
                const uint32_t w = (off + 4U == payload.text.size()) ? 0xD65F03C0U : 0xD503201FU;
                payload.text[off] = static_cast<uint8_t>(w & 0xFFU);
                payload.text[off + 1U] = static_cast<uint8_t>((w >> 8U) & 0xFFU);
                payload.text[off + 2U] = static_cast<uint8_t>((w >> 16U) & 0xFFU);
                payload.text[off + 3U] = static_cast<uint8_t>((w >> 24U) & 0xFFU);
            }
        } else {
            payload.text.back() = 0xC3U; // ret
        }
        payload.rodata = {'f', 'b', 's', 'd', '\0'};
        payload.data = {0x01U, 0x02U, 0x03U, 0x04U};
        payload.bssSize = 128ULL;
        payload.entryOffset = 0U;

        const auto badOs = Stria::buildElf64Executable(payload, static_cast<Stria::ElfOsAbi>(255U));
        EXPECT_FALSE(badOs.has_value()) << "unsupported ELF OS/ABI must fail closed";

        const auto built = Stria::buildElf64FreeBsdExecutable(payload);
        ASSERT_TRUE(built.has_value()) << built.error();
        const auto multiPath = guard.path() / (arch == Stria::ObjArch::AArch64 ? "fbsd_multi_arm64" : "fbsd_multi_x64");
        {
            std::ofstream out(multiPath, std::ios::binary | std::ios::trunc);
            ASSERT_TRUE(out.good());
            out.write(reinterpret_cast<const char*>(built->data()), static_cast<std::streamsize>(built->size()));
            ASSERT_TRUE(out.good());
        }
        ASSERT_EQ(::chmod(multiPath.c_str(), 0755), 0);

        std::string multiBytes;
        uint64_t multiOff = 0ULL;
        uint64_t multiEnd = 0ULL;
        const uint16_t mach = (arch == Stria::ObjArch::AArch64) ? 183U : 62U;
        ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(multiPath, mach, multiBytes, multiOff, multiEnd));
        EXPECT_EQ(readLe16(multiBytes, 56U), 4U) << "expected 3 PT_LOAD + 1 PT_NOTE program headers";
    }

#if defined(__linux__) && defined(__x86_64__)
    // 4. Self-hosted native parity and determinism for aarch64-freebsd-elf and x86_64-freebsd-elf.
    const auto selfHostNative = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();

    const auto natArmPath = guard.path() / "native_arm64_freebsd";
    const ProcResult rNatArm = runCommand({selfHostNative->native.string(), "build-native", srcPath.string(),
                                           "--target=aarch64-freebsd-elf", "-o", natArmPath.string()});
    ASSERT_EQ(rNatArm.exitCode, 0) << rNatArm.stderrText;
    EXPECT_TRUE(rNatArm.stderrText.empty()) << rNatArm.stderrText;
    std::string natArmBytes;
    uint64_t natOff = 0ULL;
    uint64_t natEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(natArmPath, 183U, natArmBytes, natOff, natEnd));
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdArm64Code(natArmPath, natArmBytes, natOff, natEnd));

    // Self-hosted aarch64-freebsd-elf uses the shared LIR pipeline and emits deterministic ELF64 output.
    const auto natArmPath2 = guard.path() / "native_arm64_freebsd_2";
    const ProcResult rNatArmSecond = runCommand({selfHostNative->native.string(), "build-native", srcPath.string(),
                                                 "--target=aarch64-freebsd-elf", "-o", natArmPath2.string()});
    ASSERT_EQ(rNatArmSecond.exitCode, 0) << rNatArmSecond.stderrText;
    EXPECT_TRUE(rNatArmSecond.stderrText.empty()) << rNatArmSecond.stderrText;
    std::string natArmBytes2;
    uint64_t natOff2 = 0ULL;
    uint64_t natEnd2 = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(natArmPath2, 183U, natArmBytes2, natOff2, natEnd2));
    EXPECT_EQ(natArmBytes, natArmBytes2) << "self-hosted native aarch64-freebsd-elf output must be deterministic";

    // Self-hosted x86_64-freebsd-elf emits a deterministic FreeBSD 14 static ELF64 with FreeBSD runtime syscalls.
    const auto natX64Path = guard.path() / "native_x64_freebsd";
    const ProcResult rNatX64 = runCommand({selfHostNative->native.string(), "build-native", srcPath.string(),
                                           "--target=x86_64-freebsd-elf", "-o", natX64Path.string()});
    ASSERT_EQ(rNatX64.exitCode, 0) << rNatX64.stderrText;
    EXPECT_TRUE(rNatX64.stderrText.empty()) << rNatX64.stderrText;
    std::string natX64Bytes;
    uint64_t natX64Off = 0ULL;
    uint64_t natX64End = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(natX64Path, 62U, natX64Bytes, natX64Off, natX64End));
    EXPECT_EQ(readLe16(natX64Bytes, 56U), 4U) << "expected PT_NOTE + 3 PT_LOAD program headers";
    ASSERT_GT(natX64End, natX64Off);
    ASSERT_LE(natX64End, natX64Bytes.size());

    const auto natX64Path2 = guard.path() / "native_x64_freebsd_2";
    const ProcResult rNatX64Second = runCommand({selfHostNative->native.string(), "build-native", srcPath.string(),
                                                 "--target=x86_64-freebsd-elf", "-o", natX64Path2.string()});
    ASSERT_EQ(rNatX64Second.exitCode, 0) << rNatX64Second.stderrText;
    EXPECT_TRUE(rNatX64Second.stderrText.empty()) << rNatX64Second.stderrText;
    std::string natX64Bytes2;
    uint64_t natX64Off2 = 0ULL;
    uint64_t natX64End2 = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(natX64Path2, 62U, natX64Bytes2, natX64Off2, natX64End2));
    EXPECT_EQ(natX64Bytes2, natX64Bytes) << "self-hosted x86_64-freebsd-elf output must be deterministic";

    const std::string_view natX64Text(natX64Bytes.data() + natX64Off, static_cast<size_t>(natX64End - natX64Off));
    // FreeBSD amd64 _start loads argc from [rdi] and argv from [rdi + 8].
    EXPECT_TRUE(bytesContainSeq(natX64Text, {0x4CU, 0x8BU, 0x27U, 0x4CU, 0x8DU, 0x6FU, 0x08U}))
        << "expected FreeBSD _start argc/argv load from rdi";
    // FreeBSD SYS_exit (1) + syscall.
    EXPECT_TRUE(bytesContainSeq(natX64Text, {0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U}))
        << "expected FreeBSD SYS_exit (1) + syscall";
    // FreeBSD SYS_write (4) + syscall + JAE +3 + neg rax.
    EXPECT_TRUE(bytesContainSeq(natX64Text,
                                {0xB8U, 0x04U, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U, 0x0FU, 0x83U, 0x03U, 0x00U, 0x00U,
                                 0x00U, 0x48U, 0xF7U, 0xD8U}))
        << "expected FreeBSD SYS_write (4) + CF error normalization";
    // FreeBSD MAP_PRIVATE | MAP_ANON (0x1002 in r10d) and SYS_mmap (477) + syscall.
    EXPECT_TRUE(bytesContainSeq(natX64Text, {0x41U, 0xBAU, 0x02U, 0x10U, 0x00U, 0x00U}))
        << "expected FreeBSD MAP_PRIVATE | MAP_ANON (0x1002)";
    EXPECT_TRUE(bytesContainSeq(natX64Text, {0xB8U, 0xDDU, 0x01U, 0x00U, 0x00U, 0x0FU, 0x05U}))
        << "expected FreeBSD SYS_mmap (477) + syscall";
    // FreeBSD SYS_munmap (73) + syscall, SYS_sigaction (416) + syscall, and SIGSTOP = 17 guard (cmp edi, 17).
    EXPECT_TRUE(bytesContainSeq(natX64Text, {0xB8U, 0x49U, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U}))
        << "expected FreeBSD SYS_munmap (73) + syscall";
    EXPECT_TRUE(bytesContainSeq(natX64Text, {0xB8U, 0xA0U, 0x01U, 0x00U, 0x00U, 0x0FU, 0x05U}))
        << "expected FreeBSD SYS_sigaction (416) + syscall";
    EXPECT_TRUE(bytesContainSeq(natX64Text, {0x83U, 0xFFU, 0x11U}))
        << "expected FreeBSD SIGSTOP = 17 guard (cmp edi, 17)";
    // Must not emit Linux SYS_exit_group (231), SYS_rt_sigreturn (15), SA_RESTORER (0x04000000), or Linux vDSO strings.
    EXPECT_FALSE(bytesContainSeq(natX64Text, {0xB8U, 0xE7U, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U}))
        << "self-hosted FreeBSD x86-64 must not emit Linux SYS_exit_group (231)";
    EXPECT_FALSE(bytesContainSeq(natX64Text, {0xB8U, 0x0FU, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U}))
        << "self-hosted FreeBSD x86-64 must not emit Linux SYS_rt_sigreturn (15)";
    EXPECT_FALSE(bytesContainSeq(natX64Text, {0xB8U, 0x00U, 0x00U, 0x00U, 0x04U}))
        << "self-hosted FreeBSD x86-64 must not emit Linux SA_RESTORER (0x04000000)";
    EXPECT_EQ(natX64Bytes.find("__vdso_clock_gettime"), std::string::npos)
        << "self-hosted FreeBSD x86-64 must not embed Linux vDSO symbols";

    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const uint64_t entry = readLe64(natX64Bytes, 24);
        std::ostringstream startFlag;
        startFlag << "--start-address=0x" << std::hex << entry;
        const ProcResult dis =
            runCommand({"llvm-objdump", "-d", "--triple=x86_64-unknown-freebsd", startFlag.str(), natX64Path.string()});
        ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
        EXPECT_EQ(dis.stdoutText.find("<unknown>"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("syscall"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("jae"), std::string::npos) << dis.stdoutText;
        EXPECT_NE(dis.stdoutText.find("negq"), std::string::npos) << dis.stdoutText;
    }

    // Self-hosted x86_64-freebsd-elf with main(args: view [Str]) also builds cleanly.
    const auto argsSrcPath = guard.path() / "freebsd_args.stria";
    const auto natX64ArgsPath = guard.path() / "native_x64_freebsd_args";
    ASSERT_TRUE(StriaTest::writeTextFile(argsSrcPath, R"(module fbsd_args
fn main(args: view [Str]) -> i32 {
    i32.trunc(Slice.len(args))
}
)"));
    const ProcResult rNatX64Args = runCommand({selfHostNative->native.string(), "build", argsSrcPath.string(),
                                               "--target=x86_64-freebsd-elf", "-o", natX64ArgsPath.string()});
    ASSERT_EQ(rNatX64Args.exitCode, 0) << rNatX64Args.stderrText;
    EXPECT_TRUE(rNatX64Args.stderrText.empty()) << rNatX64Args.stderrText;
    std::string natX64ArgsBytes;
    uint64_t natX64ArgsOff = 0ULL;
    uint64_t natX64ArgsEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(natX64ArgsPath, 62U, natX64ArgsBytes, natX64ArgsOff, natX64ArgsEnd));

    // Self-hosted --emit-obj on both FreeBSD ELF targets emits valid ET_REL objects with EI_OSABI = 9.
    for (const std::pair<const char*, uint16_t> entry :
         std::vector<std::pair<const char*, uint16_t>>{{"x86_64-freebsd-elf", 62U}, {"aarch64-freebsd-elf", 183U}}) {
        const auto natObj = guard.path() / (std::string("nat_") + entry.first + ".o");
        ProcResult rNatObj;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            rNatObj = runCommand({selfHostNative->native.string(), "build-native", minSrcPath.string(),
                                  std::string("--target=") + entry.first, "--emit-obj", "-o", natObj.string()});
        }
        ASSERT_EQ(rNatObj.exitCode, 0) << rNatObj.stderrText;
        EXPECT_TRUE(rNatObj.stderrText.empty()) << rNatObj.stderrText;
        std::string objBytes;
        ASSERT_TRUE(readBinaryFile(natObj, objBytes));
        ASSERT_GE(objBytes.size(), 64U);
        EXPECT_EQ(static_cast<uint8_t>(objBytes[0]), 0x7FU);
        EXPECT_EQ(objBytes[1], 'E');
        EXPECT_EQ(objBytes[2], 'L');
        EXPECT_EQ(objBytes[3], 'F');
        EXPECT_EQ(static_cast<uint8_t>(objBytes[7]), 9U);
        EXPECT_EQ(readLe16(objBytes, 16U), 1U); // ET_REL
        EXPECT_EQ(readLe16(objBytes, 18U), entry.second);
        struct stat st{};
        ASSERT_EQ(::stat(natObj.c_str(), &st), 0);
        EXPECT_EQ(st.st_mode & S_IXUSR, 0U);
    }
#endif
}

TEST(NativeTargetsTest, StdOsFreeBsdCheckEmitTestAndQuarantine)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_os_freebsd");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kUseFreeBsdSource = R"(module use_std_freebsd

import std/os/freebsd as freebsd

fn main() -> i32 {
    if freebsd.SYS_WRITE != 4i64 {
        freebsd.exit(1)
    }
    let nw = freebsd.write(1, "")
    let ok = freebsd.decode_result(nw) catch |e| {
        return e
    }
    if ok != 0i64 {
        return 2
    }
    if freebsd.errno_name(freebsd.EAGAIN) != "EAGAIN" {
        return 3
    }
    if (freebsd.EAGAIN != 35) or (freebsd.ENOSYS != 78) or (freebsd.MAP_ANON != 0x1000) {
        return 4
    }
    0
}
)";
    constexpr std::string_view kBadUserSyscallSource = R"(module bad_user_freebsd_sys

fn main() -> i32 {
    let _ = Sys.syscall0(20i64)
    0
}
)";
    constexpr std::string_view kSpoofFreeBsdSource = R"(module std/os/freebsd

fn main() -> i32 {
    let _ = Sys.syscall0(20i64)
    0
}
)";

    const auto usePath = guard.path() / "use_freebsd.stria";
    const auto badPath = guard.path() / "bad_user_sys.stria";
    const auto spoofPath = guard.path() / "spoof_freebsd.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(usePath, kUseFreeBsdSource));
    ASSERT_TRUE(StriaTest::writeTextFile(badPath, kBadUserSyscallSource));
    ASSERT_TRUE(StriaTest::writeTextFile(spoofPath, kSpoofFreeBsdSource));

    const auto stdFreeBsdPath = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "os" / "freebsd.stria";
    ASSERT_TRUE(std::filesystem::exists(stdFreeBsdPath));

    const std::vector<std::pair<std::string, std::string>> bins = {
        {"bootstrap", STRIA_BOOTSTRAP_BIN_PATH},
        {"selfhost", STRIA_SELFHOST_BIN_PATH},
    };
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    for (const auto& [label, binPath] : bins) {
        SCOPED_TRACE(label);

        // 1. Importing std/os/freebsd passes check.
        const ProcResult chk = runCommand({binPath, "check", usePath.string()});
        ASSERT_EQ(chk.exitCode, 0) << "stdout:\n" << chk.stdoutText << "\nstderr:\n" << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;

        // 2. Emitting C11 for a program calling std/os/freebsd wrappers succeeds, carries FreeBSD syscall support,
        //    and compiles cleanly with every detected C11 compiler.
        const auto emittedC = guard.path() / ("use_freebsd_" + label + ".c");
        const ProcResult emitRes = runCommand({binPath, "emit-c", usePath.string(), "-o", emittedC.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

        std::string emittedCText;
        ASSERT_TRUE(readBinaryFile(emittedC, emittedCText));
        EXPECT_NE(emittedCText.find("#elif defined(__FreeBSD__)"), std::string::npos);
        EXPECT_NE(emittedCText.find("#define _ISOC11_SOURCE 1"), std::string::npos);
        EXPECT_NE(emittedCText.find("__asm__ __volatile__(\"syscall\\n\\tjnc 1f\\n\\tnegq %0\\n\\t1:\" : \"+a\"(ret) : "
                                    ": \"rcx\", \"rdx\", \"rsi\", \"rdi\", \"r8\", \"r9\", \"r10\", \"r11\", \"cc\", "
                                    "\"memory\");"),
                  std::string::npos);
        EXPECT_NE(emittedCText.find("\"+a\"(ret), \"+D\"(a0), \"+S\"(a1), \"+d\"(a2), \"+r\"(r_a3), \"+r\"(r_a4), "
                                    "\"+r\"(r_a5) : : \"rcx\", \"r11\", \"cc\", \"memory\");"),
                  std::string::npos);
        EXPECT_NE(emittedCText.find("extern off_t __syscall(int64_t number, ...);"), std::string::npos);

        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const auto emittedBin = guard.path() / ("use_freebsd_" + label + "_" + std::to_string(ci));
            const ProcResult ccRes =
                runCommand({compilers[ci], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1", "-pthread",
                            emittedC.string(), "-o", emittedBin.string(), "-lm"});
            ASSERT_EQ(ccRes.exitCode, 0) << compilers[ci] << ":\n" << ccRes.stderrText;
            const ProcResult runRes = runCommand({emittedBin.string()});
            ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
            EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        }

        // 3. Inline unit tests in std/os/freebsd.stria pass without invoking FreeBSD syscalls.
        const ProcResult unitRes =
            runCommand({binPath, "test", stdFreeBsdPath.string(), "--filter", "std/os/freebsd::", "--no-tests=error"});
        ASSERT_EQ(unitRes.exitCode, 0) << "stdout:\n" << unitRes.stdoutText << "\nstderr:\n" << unitRes.stderrText;
        EXPECT_TRUE(unitRes.stderrText.empty()) << unitRes.stderrText;
        EXPECT_NE(unitRes.stdoutText.find(
                      "PASS std/os/freebsd::freebsd 14 syscall numbers errno and abi flags match specification"),
                  std::string::npos)
            << unitRes.stdoutText;
        EXPECT_NE(unitRes.stdoutText.find(
                      "PASS std/os/freebsd::freebsd error decoding and pure buffer helpers work without syscalls"),
                  std::string::npos)
            << unitRes.stdoutText;
        EXPECT_NE(unitRes.stdoutText.find("test result: ok. 2 passed, 0 failed"), std::string::npos)
            << unitRes.stdoutText;

        // 4. Non-whitelisted user modules and spoofed std/os/freebsd modules still fail Sema quarantine.
        const ProcResult badRes = runCommand({binPath, "check", badPath.string()});
        EXPECT_NE(badRes.exitCode, 0);
        EXPECT_NE(badRes.stderrText.find("E_SEMA_FFI_QUARANTINE"), std::string::npos) << badRes.stderrText;

        const ProcResult spoofRes = runCommand({binPath, "check", spoofPath.string()});
        EXPECT_NE(spoofRes.exitCode, 0);
        EXPECT_NE(spoofRes.stderrText.find("E_SEMA_FFI_QUARANTINE"), std::string::npos) << spoofRes.stderrText;
    }

#if defined(__linux__) && defined(__x86_64__)
    // 5. Self-hosted native x86_64-freebsd-elf compiles std/os/freebsd wrappers cleanly into a valid FreeBSD ELF64.
    const auto selfHostNative = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();

    const auto fullFreeBsdSrc = guard.path() / "use_freebsd_native.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(fullFreeBsdSrc, R"(module use_freebsd_native

import std/os/freebsd as freebsd

fn main() -> i32 {
    let pid = freebsd.getpid()
    let nw = freebsd.write(1, "freebsd\n")
    let ok = freebsd.decode_result(nw) catch |e| {
        return e
    }
    let ts = freebsd.clock_monotonic_ns()
    let _ = freebsd.nanosleep_ns(1000i64)
    var rnd: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    var rsl = Slice.as_mut(inout rnd)
    let _ = freebsd.getrandom(inout rsl, 0u32)
    let mres = freebsd.mmap(0u64, 4096usize, freebsd.PROT_READ | freebsd.PROT_WRITE,
                            freebsd.MAP_PRIVATE | freebsd.MAP_ANON, -1, 0i64)
    if (mres.0 == 0) and (mres.1 != 0u64) {
        let _ = freebsd.munmap(mres.1, 4096usize)
    }
    if (pid < 0) or (ok < 0i64) or (ts < 0i64) {
        freebsd.exit(1)
    }
    0
}
)"));
    const auto fullFreeBsdBin = guard.path() / "use_freebsd_native_x64";
    const ProcResult natFbsd = runCommand({selfHostNative->native.string(), "build-native", fullFreeBsdSrc.string(),
                                           "--target=x86_64-freebsd-elf", "-o", fullFreeBsdBin.string()});
    ASSERT_EQ(natFbsd.exitCode, 0) << natFbsd.stderrText;
    EXPECT_TRUE(natFbsd.stderrText.empty()) << natFbsd.stderrText;

    std::string natFbsdBytes;
    uint64_t natFbsdOff = 0ULL;
    uint64_t natFbsdEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(fullFreeBsdBin, 62U, natFbsdBytes, natFbsdOff, natFbsdEnd));
    ASSERT_GT(natFbsdEnd, natFbsdOff);
    ASSERT_LE(natFbsdEnd, natFbsdBytes.size());
    const std::string_view natFbsdText(natFbsdBytes.data() + natFbsdOff, static_cast<size_t>(natFbsdEnd - natFbsdOff));

    // Compare against a minimal FreeBSD binary with no Sys.syscall* calls so this check fails if
    // emit_sys_syscall_from_slots stops emitting FreeBSD CF=1 error normalization.
    const auto baseFbsdSrc = guard.path() / "base_freebsd_native.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(baseFbsdSrc, "module base_fbsd\nfn main() -> i32 { 0 }\n"));
    const auto baseFbsdBin = guard.path() / "base_freebsd_native_x64";
    const ProcResult natBase = runCommand({selfHostNative->native.string(), "build-native", baseFbsdSrc.string(),
                                           "--target=x86_64-freebsd-elf", "-o", baseFbsdBin.string()});
    ASSERT_EQ(natBase.exitCode, 0) << natBase.stderrText;
    std::string baseFbsdBytes;
    uint64_t baseFbsdOff = 0ULL;
    uint64_t baseFbsdEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(baseFbsdBin, 62U, baseFbsdBytes, baseFbsdOff, baseFbsdEnd));
    ASSERT_GT(baseFbsdEnd, baseFbsdOff);
    ASSERT_LE(baseFbsdEnd, baseFbsdBytes.size());
    const std::string_view baseFbsdText(baseFbsdBytes.data() + baseFbsdOff,
                                        static_cast<size_t>(baseFbsdEnd - baseFbsdOff));

    const std::initializer_list<uint8_t> kCfNormSeq = {0x0FU, 0x05U, 0x0FU, 0x83U, 0x03U, 0x00U,
                                                       0x00U, 0x00U, 0x48U, 0xF7U, 0xD8U};
    const size_t baseCfCount = countByteSeq(baseFbsdText, kCfNormSeq);
    const size_t fullCfCount = countByteSeq(natFbsdText, kCfNormSeq);
    EXPECT_EQ(baseCfCount, 4U)
        << "expected 4 runtime-stub CF error normalizations (write_all, os_entropy, sig_install, sig_restore)";
    EXPECT_GE(fullCfCount, baseCfCount + 8U)
        << "expected additional FreeBSD Sys.syscall* CF error normalizations beyond runtime stubs";
    EXPECT_EQ(natFbsdBytes.find("__vdso_clock_gettime"), std::string::npos);
#endif
}

TEST(NativeTargetsTest, UnitFailsWithInoutEarlyReturnNativeAndC11)
{
#if !defined(__linux__) || !defined(__x86_64__)
    GTEST_SKIP() << "Native x86-64 execution requires Linux x86-64 host";
#else
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_unit_fails_inout");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHostNative = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();

    const auto inoutTrySrc = guard.path() / "unit_fails_inout_try.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(inoutTrySrc, R"(module unit_fails_inout_try

struct Pair {
    a: i32,
    b: i32,
}

fn check_pos(v: i32) -> i32 fails i32 {
    if v < 0 {
        fail -v
    }
    v * 2
}

fn check_unit(v: i32) fails i32 {
    if v < 0 {
        fail -v
    }
}

fn mut_scalar_before_try(inout x: i32, v: i32) fails i32 {
    x = x + 10
    let r = check_pos(v)?
    x = x + r
}

fn mut_scalar_chain(inout x: i32, v1: i32, v2: i32) fails i32 {
    mut_scalar_before_try(inout x, v1)?
    check_unit(v2)?
    x = x + 1
}

fn mut_slice_try(inout buf: view mut [u8], off: usize, v: i32) fails i32 {
    let r = check_pos(v)?
    buf[off] = u8.trunc(r & 0xFF)
}

fn mut_struct_try(inout p: Pair, v1: i32, v2: i32) fails i32 {
    p.a = p.a + check_pos(v1)?
    p.b = p.b + check_pos(v2)?
}

fn mut_vec_with_cleanup(inout out: Vec[i32], v: i32) needs Alloc fails i32 {
    var tmp = String.from_str("hello")
    String.push_str(inout tmp, "_world")
    let r = check_pos(v)?
    Vec.push(inout out, r + i32.trunc(String.len(tmp)))
}

fn main() -> i32 needs Alloc {
    var x: i32 = 5
    var err_code: i32 = 0
    mut_scalar_chain(inout x, 3, 4) catch |e| { err_code = e }
    if (err_code != 0) or (x != 22) { return 1 }

    err_code = 0
    mut_scalar_chain(inout x, 2, -7) catch |e| { err_code = e }
    if (err_code != 7) or (x != 36) { return 2 }

    err_code = 0
    mut_scalar_before_try(inout x, -9) catch |e| { err_code = e }
    if (err_code != 9) or (x != 46) { return 3 }

    var arr: [u8; 4] = [0u8, 0u8, 0u8, 0u8]
    var sl = Slice.as_mut(inout arr)
    err_code = 0
    mut_slice_try(inout sl, 2usize, 15) catch |e| { err_code = e }
    if (err_code != 0) or (arr[2usize] != 30u8) { return 4 }
    err_code = 0
    mut_slice_try(inout sl, 1usize, -11) catch |e| { err_code = e }
    if (err_code != 11) or (arr[1usize] != 0u8) { return 5 }

    var p = Pair.{ a: 1, b: 2 }
    err_code = 0
    mut_struct_try(inout p, 5, -13) catch |e| { err_code = e }
    if (err_code != 13) or (p.a != 11) or (p.b != 2) { return 6 }

    var v = Vec.[i32].new()
    err_code = 0
    mut_vec_with_cleanup(inout v, 4) catch |e| { err_code = e }
    if (err_code != 0) or (Vec.len(v) != 1usize) or (v[0usize] != 19) { return 7 }
    err_code = 0
    mut_vec_with_cleanup(inout v, -21) catch |e| { err_code = e }
    if (err_code != 21) or (Vec.len(v) != 1usize) { return 8 }
    0
}
)"));

    const auto inoutNativeBin = guard.path() / "unit_fails_inout_native";
    const ProcResult buildInoutNative = runCommand(
        {selfHostNative->native.string(), "build-native", inoutTrySrc.string(), "-o", inoutNativeBin.string()});
    ASSERT_EQ(buildInoutNative.exitCode, 0) << buildInoutNative.stderrText;
    const ProcResult runInoutNative = runCommand({inoutNativeBin.string()});
    ASSERT_EQ(runInoutNative.exitCode, 0) << runInoutNative.stderrText;

    const auto inoutC = guard.path() / "unit_fails_inout.c";
    const auto inoutCBin = guard.path() / "unit_fails_inout_c";
    const ProcResult emitInoutC =
        runCommand({selfHostNative->native.string(), "emit-c", inoutTrySrc.string(), "-o", inoutC.string()});
    ASSERT_EQ(emitInoutC.exitCode, 0) << emitInoutC.stderrText;
    const ProcResult ccInout = runCommand({compilers[0], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1",
                                           "-pthread", inoutC.string(), "-o", inoutCBin.string(), "-lm"});
    ASSERT_EQ(ccInout.exitCode, 0) << ccInout.stderrText;
    const ProcResult runInoutC = runCommand({inoutCBin.string()});
    ASSERT_EQ(runInoutC.exitCode, 0) << runInoutC.stderrText;
#endif
}

constexpr std::string_view kWasmPersistentSoaSimSource = R"(module wasm_persistent_soa_sim

table Boids {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
}

table Entities {
    val: i32,
    tag: u8,
}

struct Sim {
    boids: Boids,
    fb: Vec[u8],
    width: u32,
    height: u32,
    frame: u32,
}

pub fn sim_size() -> usize {
    size_of.[Sim]()
}

pub fn init_sim(n: usize, w: u32, h: u32) -> Sim needs Alloc {
    var b = Boids.new(n)
    for i in 0usize..n {
        let fi = f32.from(i)
        Table.push(inout b, Boids.{
            x: fi,
            y: fi * 0.5f32,
            vx: 1.0f32,
            vy: 0.5f32,
        })
    }
    let fb_bytes = usize.from(w) * usize.from(h) * 4usize
    var fb = Vec.[u8].with_capacity(fb_bytes)
    Vec.resize(inout fb, fb_bytes, 0u8)
    Sim.{
        boids: move b,
        fb: move fb,
        width: w,
        height: h,
        frame: 0u32,
    }
}

pub fn step_sim(inout sim: Sim, dt: f32) needs Alloc {
    let n = Table.len(sim.boids)
    let dt_v = f32x4.splat(dt)
    var i: usize = 0usize
    loop {
        if (i + 4usize) > n {
            break
        }
        let x4 = f32x4.load(sim.boids.col.x, i)
        let vx4 = f32x4.load(sim.boids.col.vx, i)
        let nx4 = x4 + (vx4 * dt_v)
        f32x4.store(inout sim.boids.col.x, i, nx4)

        let y4 = f32x4.load(sim.boids.col.y, i)
        let vy4 = f32x4.load(sim.boids.col.vy, i)
        let ny4 = y4 + (vy4 * dt_v)
        f32x4.store(inout sim.boids.col.y, i, ny4)
        i = i + 4usize
    }

    // Clear RGBA framebuffer to dark background (10, 20, 30, 255) via Slice.fill + pixel writes.
    var fb_sl = Vec.as_mut_slice(inout sim.fb)
    Slice.fill(inout fb_sl, 0u8)
    let w = usize.from(sim.width)
    let h = usize.from(sim.height)
    let total_px = w * h
    for p in 0usize..total_px {
        let base = p * 4usize
        sim.fb[base + 0usize] = 10u8
        sim.fb[base + 1usize] = 20u8
        sim.fb[base + 2usize] = 30u8
        sim.fb[base + 3usize] = 255u8
    }

    // Plot each boid into the persistent RGBA framebuffer.
    for bi in 0usize..n {
        let xi = i32.trunc(sim.boids.col.x[bi])
        let yi = i32.trunc(sim.boids.col.y[bi])
        if (xi >= 0) and (yi >= 0) {
            let ux = usize.from(xi)
            let uy = usize.from(yi)
            if (ux < w) and (uy < h) {
                let off = ((uy * w) + ux) * 4usize
                sim.fb[off + 0usize] = 255u8
                sim.fb[off + 1usize] = u8.trunc(100u32 + (sim.frame * 10u32))
                sim.fb[off + 2usize] = 64u8
                sim.fb[off + 3usize] = 255u8
            }
        }
    }

    // Allocate and drop a temporary scratch Vec every frame to prove zero heap leak across steps.
    var scratch = Vec.[f32].with_capacity(64usize)
    for k in 0usize..32usize {
        Vec.push(inout scratch, f32.from(k) * dt)
    }
    Vec.clear(inout scratch)
    sim.frame = sim.frame + 1u32
}

pub fn fb_ptr(in sim: Sim) -> i64 {
    Sys.slice_ptr(Vec.as_slice(sim.fb))
}

pub fn fb_slice(in sim: Sim) -> view [u8] {
    Vec.as_slice(sim.fb)
}

pub fn fb_len(in sim: Sim) -> usize {
    Vec.len(sim.fb)
}

pub fn boid_count(in sim: Sim) -> usize {
    Table.len(sim.boids)
}

pub fn boid_x(in sim: Sim, idx: usize) -> f32 {
    sim.boids.col.x[idx]
}

pub fn boid_y(in sim: Sim, idx: usize) -> f32 {
    sim.boids.col.y[idx]
}

pub fn sim_frame(in sim: Sim) -> u32 {
    sim.frame
}

pub fn destroy_sim(move sim: Sim) {}

pub fn churn_vecs(iters: u32) -> i32 needs Alloc {
    var acc: i32 = 0
    for it in 0u32..iters {
        var v = Vec.[i32].new()
        for k in 0i32..64i32 {
            Vec.push(inout v, k + i32.trunc(it))
        }
        let popped = Vec.pop(inout v) ?? -1
        acc = acc + popped
        var extra = [1, 2, 3, 4]
        Vec.extend_from_slice(inout v, Slice.as_view(extra))
        Vec.resize(inout v, 16usize, 0)
        acc = acc + i32.trunc(Vec.len(v))
        Vec.clear(inout v)
    }
    acc
}

@align(64)
struct Aligned64 {
    a: [u8; 16],
}

table OwnedRows {
    id: u32,
    items: Vec[i32],
}

fn check_align64_inner() -> i64 {
    var x = Aligned64.{ a: [10u8, 20u8, 30u8, 40u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8] }
    let ptr = Sys.slice_ptr(Slice.as_view(x.a))
    if (ptr & 63i64) != 0i64 { return -1i64 }
    i64.from(u32.from(x.a[0]) + u32.from(x.a[3]))
}

pub fn test_align64_stack_and_sp_restore() -> i64 {
    // Shift $sp by 16 bytes so entry $sp into check_align64_inner is not 64-byte aligned.
    var pad = [1u32, 2u32, 3u32, 4u32]
    var acc: i64 = 0i64
    // Run 2000 times: any $sp restore drift would exhaust the 64 KiB shadow stack and trap.
    for _ in 0u32..2000u32 {
        let r = check_align64_inner()
        if r < 0i64 { return r }
        acc = acc + r
    }
    acc + i64.from(pad[0] + pad[3])
}

fn make_vec_with_items(n: usize) -> Vec[i32] needs Alloc {
    var v = Vec.[i32].with_capacity(n)
    for k in 0usize..n {
        Vec.push(inout v, i32.trunc(k) + 1)
    }
    v
}

fn make_f32_vec(n: usize) -> Vec[f32] needs Alloc {
    var v = Vec.[f32].with_capacity(n)
    for k in 0usize..n {
        Vec.push(inout v, f32.from(k) + 1.0)
    }
    v
}

fn make_boids_table(n: usize) -> Boids needs Alloc {
    var b = Boids.new(n)
    for k in 0usize..n {
        let fk = f32.from(k)
        let _ = Table.push(inout b, Boids.{ x: fk + 2.0, y: fk, vx: 1.0, vy: 0.5 })
    }
    b
}

fn sum_vec_in(in v: Vec[i32]) -> i32 {
    var s: i32 = 0
    let n = Vec.len(v)
    for i in 0usize..n {
        s = s + v[i]
    }
    s
}

pub fn test_nested_owning_containers(iters: u32) -> i32 needs Alloc {
    var acc: i32 = 0
    for _ in 0u32..iters {
        // Vec[Vec[i32]] owning element drop.
        var vv = Vec.[Vec[i32]].with_capacity(4usize)
        Vec.push(inout vv, make_vec_with_items(16usize))
        Vec.push(inout vv, make_vec_with_items(16usize))
        acc = acc + vv[0][3] + vv[1][5]
        Vec.clear(inout vv)

        // Table with Vec[i32] column: insert, remove (drops column), and Table drop.
        var tbl = OwnedRows.new(4usize)
        let r0 = Table.insert(inout tbl, OwnedRows.{ id: 1u32, items: make_vec_with_items(16usize) })
        let _ = Table.insert(inout tbl, OwnedRows.{ id: 2u32, items: make_vec_with_items(16usize) })
        if !Table.remove(inout tbl, r0) { return -1 }
        acc = acc + i32.trunc(Table.len(tbl))

        // Standalone TableRow with owning Vec[i32] column must drop cleanly.
        let standalone_row = OwnedRows.{ id: 9u32, items: make_vec_with_items(16usize) }
        acc = acc + standalone_row.items[0]
    }
    acc
}

pub fn test_borrow_discard_and_move(iters: u32) -> i32 needs Alloc {
    var acc: i32 = 0
    for _ in 0u32..iters {
        var s = init_sim(4usize, 4u32, 4u32)
        // Borrowing a live field into an `in` param or Vec.len must leave s.fb alive.
        if Vec.len(s.fb) != 64usize { return -1 }
        s.fb[0] = 77u8

        var vecs = Vec.[Vec[i32]].new()
        Vec.push(inout vecs, make_vec_with_items(8usize))
        // Borrowing a live Vec element into an `in` param must leave vecs[0] alive.
        let elem_sum = sum_vec_in(vecs[0])
        if Vec.len(vecs[0]) != 8usize { return -2 }
        acc = acc + vecs[0][2] + (elem_sum - 36)

        // Moving s must zero the source slot so dropping s does not double-free.
        var moved_sim = move s
        if Vec.len(moved_sim.fb) != 64usize { return -3 }
        acc = acc + i32.from(moved_sim.fb[0])
        moved_sim.fb[1] = 88u8

        // Discarding a live owning local via wildcard must not double-free at scope exit.
        let discarded_live = make_vec_with_items(8usize)
        let _ = discarded_live
    }
    acc
}

pub fn test_rvalue_temp_drops(iters: u32) -> i32 needs Alloc {
    var acc: i32 = 0
    for _ in 0u32..iters {
        // Rvalue owning Vec passed to `in` parameter.
        acc = acc + sum_vec_in(make_vec_with_items(8usize))
        // Discarded rvalue owning Vec must drop immediately.
        let _ = make_vec_with_items(16usize)
        // Rvalue owning struct field projection.
        let fr = init_sim(4usize, 4u32, 4u32).frame
        acc = acc + i32.trunc(fr)
        // Rvalue owning array [Vec[i32]; 2] through Slice.len, plus rvalue Vec indexing and Vec.len.
        acc = acc + i32.trunc(Slice.len([make_vec_with_items(8usize), make_vec_with_items(8usize)]))
        acc = acc + make_vec_with_items(16usize)[3]
        acc = acc + i32.trunc(Vec.len(make_vec_with_items(16usize)))
        // Rvalue owning Table through Table.len, Table.is_alive, and t.col.<field>.
        acc = acc + i32.trunc(Table.len(make_boids_table(8usize)))
        if Table.is_alive(make_boids_table(8usize), Id.[Boids].NULL) { return -1 }
        let fv = make_f32_vec(8usize)
        let v4 = f32x4.load(Vec.as_slice(fv), 0usize)
        acc = acc + i32.trunc(v4.x)
        acc = acc + i32.trunc(make_boids_table(8usize).col.x[0])
    }
    acc
}

pub fn test_option_none_vec(iters: u32) -> i32 needs Alloc {
    var acc: i32 = 0
    for _ in 0u32..iters {
        let _ = Option.[Vec[i32]].None
        let o: Option[Vec[i32]] = Option.[Vec[i32]].None
        let v = o ?? make_vec_with_items(8usize)
        acc = acc + sum_vec_in(v)
    }
    acc
}

@tailcall
pub fn test_tailcall_rvalue_temp(n: u32, acc: i32) -> i32 needs Alloc {
    if n == 0u32 {
        return acc
    }
    test_tailcall_rvalue_temp(n - 1u32, acc + sum_vec_in(make_vec_with_items(8usize)))
}

pub fn trap_sparse_col() -> i32 needs Alloc {
    var t = Entities.new(4usize)
    let id0 = Table.insert(inout t, Entities.{ val: 10, tag: 1u8 })
    let _ = Table.insert(inout t, Entities.{ val: 20, tag: 2u8 })
    let _ = Table.remove(inout t, id0)
    // Table is now sparse (alive_count != len), so col access must trap.
    t.col.val[0]
}

pub fn trap_simd_oob() -> f32 needs Alloc {
    let v = make_f32_vec(8usize)
    let r = f32x4.load(Vec.as_slice(v), 5usize)
    r.x
}

pub fn trap_simd_short() -> f32 needs Alloc {
    let v = make_f32_vec(2usize)
    let r = f32x4.load(Vec.as_slice(v), 0usize)
    r.x
}

pub fn trap_slice_sub_oob() -> usize needs Alloc {
    let v = make_vec_with_items(4usize)
    Slice.len(Slice.sub(Vec.as_slice(v), 2usize, 10usize))
}

pub fn test_table_lifecycle() -> i32 needs Alloc {
    var t = Entities.new(4usize)
    let id0 = Table.insert(inout t, Entities.{ val: 100, tag: 1u8 })
    let id1 = Table.insert(inout t, Entities.{ val: 200, tag: 2u8 })
    let id2 = Table.insert(inout t, Entities.{ val: 300, tag: 3u8 })
    if Table.len(t) != 3usize { return -1 }
    if !Table.is_alive(t, id1) { return -2 }
    if !Table.remove(inout t, id1) { return -3 }
    if Table.is_alive(t, id1) { return -4 }
    if Table.len(t) != 2usize { return -5 }
    // Re-insert reuses the tombstoned slot with a bumped generation. Stale id1 remains dead.
    let id3 = Table.insert(inout t, Entities.{ val: 400, tag: 4u8 })
    if Table.is_alive(t, id1) { return -6 }
    if !Table.is_alive(t, id3) { return -7 }
    let r0 = Table.get(t, id0) ?? Entities.{ val: -10, tag: 0u8 }
    let r1 = Table.get(t, id1) ?? Entities.{ val: -20, tag: 0u8 }
    let r2 = Table.get(t, id2) ?? Entities.{ val: -30, tag: 0u8 }
    let r3 = Table.get(t, id3) ?? Entities.{ val: -40, tag: 0u8 }
    r0.val + r1.val + r2.val + r3.val
}

fn main() -> i32 needs Alloc {
    test_table_lifecycle()
}
)";

void runOptionalWasmValidate(const std::filesystem::path& wasmPath)
{
    if (!StriaTest::hasExecutableInPath("wasm-validate")) {
        return;
    }
    const ProcResult val = runCommand({"wasm-validate", "--enable-all", wasmPath.string()});
    ASSERT_EQ(val.exitCode, 0) << "wasm-validate failed:\n" << val.stderrText;
}

void runNodePersistentSoaSim(const std::filesystem::path& wasmPath, const std::filesystem::path& workDir, bool isMem64)
{
    if (!StriaTest::hasExecutableInPath("node")) {
        return;
    }
    const auto scriptPath = workDir / (isMem64 ? "verify_soa_sim_64.mjs" : "verify_soa_sim_32.mjs");
    const std::string ptrCast = isMem64 ? "BigInt" : "Number";
    const std::string js =
        "import fs from 'node:fs';\n"
        "const bytes = fs.readFileSync(process.argv[2]);\n"
        "if (!WebAssembly.validate(bytes)) { console.error('WebAssembly.validate failed'); process.exit(2); }\n"
        "const { instance } = await WebAssembly.instantiate(bytes, {});\n"
        "const ex = instance.exports;\n"
        "const P = (n) => " + ptrCast + "(n);\n"
        "const check = (name, got, want) => {\n"
        "    if (got !== want) { console.error(`${name}: got=${got} want=${want}`); process.exit(3); }\n"
        "};\n"
        "const checkNear = (name, got, want) => {\n"
        "    if (Math.abs(got - want) > 1e-4) { console.error(`${name}: got=${got} want=${want}`); process.exit(3); }\n"
        "};\n"
        "// 1. Verify Table insert/remove/is_alive/get/slot-reuse lifecycle.\n"
        "// r0=100, r1(stale)=-20, r2=300, r3=400 => 780.\n"
        "check('table_lifecycle', ex.test_table_lifecycle(), 780);\n"
        "// 2. Allocate persistent Sim state in linear memory and run multiple steps.\n"
        "const simSize = Number(ex.sim_size());\n"
        "if (simSize < 32) { console.error(`unexpected sim_size=${simSize}`); process.exit(3); }\n"
        "const simPtr = ex.__stria_alloc(P(simSize), P(16));\n"
        "if (Number(simPtr) < 131072) { console.error(`heap ptr collided with stack: ${simPtr}`); process.exit(3); }\n"
        "const W = 16, H = 16, N = 8;\n"
        "ex.init_sim(simPtr, P(N), W, H);\n"
        "check('boid_count', Number(ex.boid_count(simPtr)), N);\n"
        "check('fb_len', Number(ex.fb_len(simPtr)), W * H * 4);\n"
        "checkNear('init_x0', ex.boid_x(simPtr, P(0)), 0.0);\n"
        "checkNear('init_x5', ex.boid_x(simPtr, P(5)), 5.0);\n"
        "// Step 1 (dt=1.0): x[0]=1.0, y[0]=0.5 -> pixel (1,0) gets (255, 100, 64, 255).\n"
        "ex.step_sim(simPtr, 1.0);\n"
        "check('frame1', ex.sim_frame(simPtr), 1);\n"
        "checkNear('step1_x0', ex.boid_x(simPtr, P(0)), 1.0);\n"
        "checkNear('step1_x7', ex.boid_x(simPtr, P(7)), 8.0);\n"
        "let fbOff = Number(ex.fb_ptr(simPtr));\n"
        "const slSlot = ex.__stria_alloc(P(16), P(8));\n"
        "ex.fb_slice(slSlot, simPtr);\n"
        "const slView = new DataView(ex.memory.buffer, Number(slSlot), 16);\n"
        "const slData = " + std::string(isMem64 ? "Number(slView.getBigUint64(0, true))" : "slView.getUint32(0, true)") + ";\n"
        "const slLen = " + std::string(isMem64 ? "Number(slView.getBigUint64(8, true))" : "slView.getUint32(4, true)") + ";\n"
        "check('fb_slice_data_eq_ptr', slData, fbOff);\n"
        "check('fb_slice_len', slLen, W * H * 4);\n"
        "ex.__stria_free(slSlot);\n"
        "let fb = new Uint8ClampedArray(ex.memory.buffer, fbOff, W * H * 4);\n"
        "check('px0_bg_r', fb[0], 10);\n"
        "check('px0_bg_a', fb[3], 255);\n"
        "check('px1_boid_r', fb[4], 255);\n"
        "check('px1_boid_g', fb[5], 100);\n"
        "check('px1_boid_b', fb[6], 64);\n"
        "check('px1_boid_a', fb[7], 255);\n"
        "// Step 2 (dt=1.0): x[0]=2.0, y[0]=1.0 -> pixel (2,1) gets (255, 110, 64, 255).\n"
        "ex.step_sim(simPtr, 1.0);\n"
        "check('frame2', ex.sim_frame(simPtr), 2);\n"
        "checkNear('step2_x0', ex.boid_x(simPtr, P(0)), 2.0);\n"
        "checkNear('step2_y0', ex.boid_y(simPtr, P(0)), 1.0);\n"
        "fbOff = Number(ex.fb_ptr(simPtr));\n"
        "fb = new Uint8ClampedArray(ex.memory.buffer, fbOff, W * H * 4);\n"
        "const px21 = (1 * W + 2) * 4;\n"
        "check('px21_boid_r', fb[px21 + 0], 255);\n"
        "check('px21_boid_g', fb[px21 + 1], 110);\n"
        "check('px21_boid_b', fb[px21 + 2], 64);\n"
        "check('px21_boid_a', fb[px21 + 3], 255);\n"
        "// 3. Repeated steps & heavy Vec churn must NOT grow linear memory (free-list reuse).\n"
        "ex.churn_vecs(8);\n"
        "const memBefore = ex.memory.buffer.byteLength;\n"
        "for (let s = 0; s < 50; ++s) { ex.step_sim(simPtr, 0.25); }\n"
        "const churnSum = ex.churn_vecs(200);\n"
        "// Each iter: popped = 63 + it, len = 16 => sum_{it=0..199} (79 + it) = 200*79 + 19900 = 35700.\n"
        "check('churn_sum', churnSum, 35700);\n"
        "const memAfter = ex.memory.buffer.byteLength;\n"
        "check('no_memory_leak', memAfter, memBefore);\n"
        "// 4. Clean destroy + free, then verify allocator reuses freed block cleanly.\n"
        "ex.destroy_sim(simPtr);\n"
        "ex.__stria_free(simPtr);\n"
        "const simPtr2 = ex.__stria_alloc(P(simSize), P(16));\n"
        "if (Number(simPtr2) <= 0) { console.error('realloc after free failed'); process.exit(3); }\n"
        "ex.__stria_free(simPtr2);\n"
        "check('no_leak_after_free_reuse', ex.memory.buffer.byteLength, memBefore);\n"
        "// 5. Test align > 16 (32 and 64) alloc/realloc/free + @align(64) stack local.\n"
        "for (const al of [32, 64]) {\n"
        "    const p = ex.__stria_alloc(P(48), P(al));\n"
        "    check(`align_${al}_mod`, Number(p) % al, 0);\n"
        "    let u8v = new Uint8Array(ex.memory.buffer, Number(p), 48);\n"
        "    for (let i = 0; i < 48; ++i) { u8v[i] = (i * 7 + al) & 0xFF; }\n"
        "    const p2 = ex.__stria_realloc(p, P(192), P(al));\n"
        "    check(`realloc_align_${al}_mod`, Number(p2) % al, 0);\n"
        "    u8v = new Uint8Array(ex.memory.buffer, Number(p2), 48);\n"
        "    for (let i = 0; i < 48; ++i) { check(`realloc_align_${al}_b${i}`, u8v[i], (i * 7 + al) & 0xFF); }\n"
        "    ex.__stria_free(p2);\n"
        "}\n"
        "// 2000 * (10 + 40) + (1 + 4) = 100005.\n"
        "check('align64_stack', Number(ex.test_align64_stack_and_sp_restore()), 100005);\n"
        "// 6. Test __stria_free validation and post-coalesce double-free trap.\n"
        "const mustTrap = (name, fn) => {\n"
        "    let trapped = false;\n"
        "    try { fn(); } catch (e) { trapped = e instanceof WebAssembly.RuntimeError; }\n"
        "    if (!trapped) { console.error(`${name}: expected trap`); process.exit(3); }\n"
        "};\n"
        "ex.__stria_free(P(0)); // Null free is a no-op.\n"
        "mustTrap('free_lt16', () => ex.__stria_free(P(8)));\n"
        "mustTrap('free_static_region_1024', () => ex.__stria_free(P(1024)));\n"
        "mustTrap('free_stack_region', () => ex.__stria_free(P(65536)));\n"
        "mustTrap('free_init_sp', () => ex.__stria_free(P(131072)));\n"
        "mustTrap('free_oob', () => ex.__stria_free(P(0x70000000)));\n"
        "const c1 = ex.__stria_alloc(P(8192), P(16));\n"
        "const c2 = ex.__stria_alloc(P(8192), P(16));\n"
        "check('c2_adjacent_to_c1', Number(c2), Number(c1) + 8192 + 16);\n"
        "mustTrap('free_unaligned', () => ex.__stria_free(c1 + P(4)));\n"
        "ex.__stria_free(c1);\n"
        "ex.__stria_free(c2); // Backward coalesces with c1.\n"
        "mustTrap('double_free_coalesced_c2', () => ex.__stria_free(c2));\n"
        "mustTrap('double_free_c1', () => ex.__stria_free(c1));\n"
        "const c3 = ex.__stria_alloc(P(8192), P(16));\n"
        "if (Number(c3) <= 0) { console.error('alloc after double-free guard failed'); process.exit(3); }\n"
        "ex.__stria_free(c3);\n"
        "// 7. Test owning elements inside Vec[Vec], Table with Vec col, TableRow drop, borrow discard, move, Option.None, tailcall temps, and rvalue temps.\n"
        "check('nested_warmup', ex.test_nested_owning_containers(2), 2 * (4 + 6 + 1 + 1));\n"
        "check('borrow_move_warmup', ex.test_borrow_discard_and_move(2), 2 * (3 + 77));\n"
        "check('rvalue_warmup', ex.test_rvalue_temp_drops(2), 2 * (36 + 0 + 2 + 4 + 16 + 8 + 1 + 2));\n"
        "check('option_none_warmup', ex.test_option_none_vec(2), 2 * 36);\n"
        "check('tailcall_temp_warmup', ex.test_tailcall_rvalue_temp(2, 0), 2 * 36);\n"
        "const memStable = ex.memory.buffer.byteLength;\n"
        "check('nested_100', ex.test_nested_owning_containers(100), 100 * 12);\n"
        "check('borrow_move_100', ex.test_borrow_discard_and_move(100), 100 * 80);\n"
        "check('rvalue_100', ex.test_rvalue_temp_drops(100), 100 * 69);\n"
        "check('option_none_100', ex.test_option_none_vec(100), 100 * 36);\n"
        "check('tailcall_temp_100', ex.test_tailcall_rvalue_temp(100, 0), 100 * 36);\n"
        "check('zero_page_growth_owning_and_rvalues', ex.memory.buffer.byteLength, memStable);\n"
        "// 8. Test sparse t.col.<field>, SIMD OOB, and Slice.sub OOB traps.\n"
        "mustTrap('trap_sparse_col', () => ex.trap_sparse_col());\n"
        "mustTrap('trap_simd_oob', () => ex.trap_simd_oob());\n"
        "mustTrap('trap_simd_short', () => ex.trap_simd_short());\n"
        "mustTrap('trap_slice_sub_oob', () => ex.trap_slice_sub_oob());\n"
        "console.log('WASM_SOA_SIM_OK');\n";
    ASSERT_TRUE(StriaTest::writeTextFile(scriptPath, js));
    const ProcResult run = runCommand({"node", scriptPath.string(), wasmPath.string()});
    ASSERT_EQ(run.exitCode, 0) << "stdout:\n" << run.stdoutText << "\nstderr:\n" << run.stderrText;
    EXPECT_NE(run.stdoutText.find("WASM_SOA_SIM_OK"), std::string::npos) << run.stdoutText;
}

TEST(NativeTargetsTest, WasmPersistentHeapVecTableSoaSimBootstrapAndSelfHost)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_wasm_soa_sim");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto pkgDir = guard.path() / "pkg";
    const auto srcPath = pkgDir / "src" / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "stria.toml", R"([package]
name = "wasm_persistent_soa_sim"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["wasm_persistent_soa_sim"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kWasmPersistentSoaSimSource));

    const std::vector<std::string> expectedExports = {
        "memory",
        "main",
        "sim_size",
        "init_sim",
        "step_sim",
        "fb_ptr",
        "fb_slice",
        "fb_len",
        "boid_count",
        "boid_x",
        "boid_y",
        "sim_frame",
        "destroy_sim",
        "churn_vecs",
        "test_align64_stack_and_sp_restore",
        "test_nested_owning_containers",
        "test_borrow_discard_and_move",
        "test_rvalue_temp_drops",
        "test_option_none_vec",
        "test_tailcall_rvalue_temp",
        "trap_sparse_col",
        "trap_simd_oob",
        "trap_simd_short",
        "trap_slice_sub_oob",
        "test_table_lifecycle",
        "__stria_alloc",
        "__stria_free",
        "__stria_realloc",
    };

    // 1. Bootstrap compiler: wasm32 and wasm64.
    const auto bootWasm32 = guard.path() / "soa_sim_boot32.wasm";
    const ProcResult b32 =
        runCommand({STRIA_BIN_PATH, "build-native", pkgDir.string(), "--target", "wasm32", "-o", bootWasm32.string()});
    ASSERT_EQ(b32.exitCode, 0) << b32.stderrText;
    EXPECT_TRUE(b32.stderrText.empty()) << b32.stderrText;
    std::string boot32Bytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(bootWasm32, boot32Bytes, expectedExports, false));
    ASSERT_NO_FATAL_FAILURE(runOptionalWasmValidate(bootWasm32));
    ASSERT_NO_FATAL_FAILURE(runNodePersistentSoaSim(bootWasm32, guard.path(), false));
    if (StriaTest::hasExecutableInPath("wasmtime")) {
        const ProcResult wt = runCommand({"wasmtime", "--invoke", "main", bootWasm32.string()});
        ASSERT_EQ(wt.exitCode, 0) << wt.stderrText;
        EXPECT_NE(wt.stdoutText.find("780"), std::string::npos) << wt.stdoutText;
    }

    const auto bootWasm64 = guard.path() / "soa_sim_boot64.wasm";
    const ProcResult b64 =
        runCommand({STRIA_BIN_PATH, "build-native", pkgDir.string(), "--target", "wasm64", "-o", bootWasm64.string()});
    ASSERT_EQ(b64.exitCode, 0) << b64.stderrText;
    EXPECT_TRUE(b64.stderrText.empty()) << b64.stderrText;
    std::string boot64Bytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(bootWasm64, boot64Bytes, expectedExports, true));
    ASSERT_NO_FATAL_FAILURE(runOptionalWasmValidate(bootWasm64));
    ASSERT_NO_FATAL_FAILURE(runNodePersistentSoaSim(bootWasm64, guard.path(), true));

#if defined(__linux__) && defined(__x86_64__)
    // 2. Self-hosted native compiler: wasm32 and wasm64 dual-compiler parity.
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHostNative = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();

    const auto selfWasm32 = guard.path() / "soa_sim_self32.wasm";
    const ProcResult s32 = runCommand({selfHostNative->native.string(), "build-native", pkgDir.string(), "--target",
                                       "wasm32", "-o", selfWasm32.string()});
    ASSERT_EQ(s32.exitCode, 0) << s32.stderrText;
    EXPECT_TRUE(s32.stderrText.empty()) << s32.stderrText;
    std::string self32Bytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(selfWasm32, self32Bytes, expectedExports, false));
    ASSERT_NO_FATAL_FAILURE(runOptionalWasmValidate(selfWasm32));
    ASSERT_NO_FATAL_FAILURE(runNodePersistentSoaSim(selfWasm32, guard.path(), false));

    const auto selfWasm64 = guard.path() / "soa_sim_self64.wasm";
    const ProcResult s64 = runCommand({selfHostNative->native.string(), "build-native", pkgDir.string(), "--target",
                                       "wasm64", "-o", selfWasm64.string()});
    ASSERT_EQ(s64.exitCode, 0) << s64.stderrText;
    EXPECT_TRUE(s64.stderrText.empty()) << s64.stderrText;
    std::string self64Bytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(selfWasm64, self64Bytes, expectedExports, true));
    ASSERT_NO_FATAL_FAILURE(runOptionalWasmValidate(selfWasm64));
    ASSERT_NO_FATAL_FAILURE(runNodePersistentSoaSim(selfWasm64, guard.path(), true));
#endif
}

std::string extractKeyValueToken(std::string_view text, std::string_view key)
{
    const std::string needle = std::string(key) + "=";
    const size_t pos = text.find(needle);
    if (pos == std::string_view::npos) {
        return {};
    }
    const size_t start = pos + needle.size();
    size_t end = start;
    while (end < text.size() && text[end] != ' ' && text[end] != '\n' && text[end] != '\r') {
        ++end;
    }
    return std::string(text.substr(start, end - start));
}

void runNodeBoidsWasm(const std::filesystem::path& wasmPath, const std::filesystem::path& workDir,
                      std::string& outChecksum)
{
    if (!StriaTest::hasExecutableInPath("node")) {
        return;
    }
    const auto scriptPath = workDir / "verify_boids_wasm32.mjs";
    const std::string js =
        "import fs from 'node:fs';\n"
        "const bytes = fs.readFileSync(process.argv[2]);\n"
        "if (!WebAssembly.validate(bytes)) { console.error('WebAssembly.validate failed'); process.exit(2); }\n"
        "const { instance } = await WebAssembly.instantiate(bytes, {});\n"
        "const ex = instance.exports;\n"
        "if (ex.main() !== 0) { console.error('main() returned non-zero'); process.exit(3); }\n"
        "const W = 160, H = 120, N = 130, SEED = 42;\n"
        "const stateSize = ex.state_size() >>> 0;\n"
        "if (stateSize < 32) { console.error(`unexpected state_size=${stateSize}`); process.exit(3); }\n"
        "const ptr = ex.__stria_alloc(stateSize, 16) >>> 0;\n"
        "if (ptr < 131072) { console.error(`heap ptr collided with stack: ${ptr}`); process.exit(3); }\n"
        "new Uint8Array(ex.memory.buffer, ptr, stateSize).fill(0);\n"
        "ex.init(ptr, N, W, H, SEED);\n"
        "if ((ex.boid_count(ptr) >>> 0) !== N) { console.error('boid_count mismatch'); process.exit(3); }\n"
        "if ((ex.fb_len(ptr) >>> 0) !== W * H * 4) { console.error('fb_len mismatch'); process.exit(3); }\n"
        "for (let i = 0; i < 10; ++i) { ex.step(ptr, 0.016); }\n"
        "const ck10 = BigInt.asUintN(64, ex.checksum(ptr)).toString();\n"
        "if (ck10 === '0') { console.error('zero checksum'); process.exit(3); }\n"
        "ex.render(ptr);\n"
        "const fbOff = Number(BigInt.asUintN(64, ex.fb_ptr(ptr)));\n"
        "const fbLen = ex.fb_len(ptr) >>> 0;\n"
        "const fb = new Uint8ClampedArray(ex.memory.buffer, fbOff, fbLen);\n"
        "let nonBg = 0;\n"
        "for (let i = 0; i < fbLen; i += 4) {\n"
        "    if (fb[i + 3] !== 255) { console.error(`alpha!=255 at ${i}`); process.exit(3); }\n"
        "    if (fb[i] !== 11 || fb[i + 1] !== 16 || fb[i + 2] !== 28) { nonBg += 1; }\n"
        "}\n"
        "if (nonBg < N) { console.error(`too few rendered pixels: ${nonBg}`); process.exit(3); }\n"
        "const memBefore = ex.memory.buffer.byteLength;\n"
        "for (let f = 0; f < 30; ++f) { ex.step(ptr, 0.016); ex.render(ptr); }\n"
        "const memAfter = ex.memory.buffer.byteLength;\n"
        "if (memAfter !== memBefore) {\n"
        "    console.error(`wasm memory grew: ${memBefore} -> ${memAfter}`);\n"
        "    process.exit(3);\n"
        "}\n"
        "const ck40 = BigInt.asUintN(64, ex.checksum(ptr)).toString();\n"
        "if (ck40 === ck10) { console.error('flock did not advance over 30 frames'); process.exit(3); }\n"
        "// Reinit with non-multiple-of-16 pixel count (161 x 121 => fb_len % 16 === 4) to exercise scalar fade tail.\n"
        "const W2 = 161, H2 = 121;\n"
        "ex.reinit(ptr, N, W2, H2, 99);\n"
        "if ((ex.boid_count(ptr) >>> 0) !== N) { console.error('reinit boid_count mismatch'); process.exit(3); }\n"
        "const fbLen2 = ex.fb_len(ptr) >>> 0;\n"
        "if (fbLen2 !== W2 * H2 * 4 || (fbLen2 % 16) !== 4) { console.error(`bad odd fbLen2=${fbLen2}`); "
        "process.exit(3); }\n"
        "ex.step(ptr, 0.016);\n"
        "ex.render(ptr);\n"
        "const memAfterReinit = ex.memory.buffer.byteLength;\n"
        "for (let f = 0; f < 10; ++f) { ex.step(ptr, 0.016); ex.render(ptr); }\n"
        "if (ex.memory.buffer.byteLength !== memAfterReinit) { console.error('memory grew after reinit'); "
        "process.exit(3); }\n"
        "const fbOff2 = Number(BigInt.asUintN(64, ex.fb_ptr(ptr)));\n"
        "const fb2 = new Uint8ClampedArray(ex.memory.buffer, fbOff2, fbLen2);\n"
        "let nonBg2 = 0;\n"
        "for (let i = 0; i < fbLen2; i += 4) {\n"
        "    if (fb2[i + 3] !== 255) { console.error(`reinit alpha!=255 at ${i}`); process.exit(3); }\n"
        "    if (fb2[i] !== 11 || fb2[i + 1] !== 16 || fb2[i + 2] !== 28) { nonBg2 += 1; }\n"
        "}\n"
        "if (nonBg2 < N) { console.error(`reinit too few rendered pixels: ${nonBg2}`); process.exit(3); }\n"
        "ex.destroy(ptr);\n"
        "ex.__stria_free(ptr);\n"
        "if (ex.memory.buffer.byteLength !== memAfterReinit) { console.error('memory grew on destroy'); "
        "process.exit(3); }\n"
        "console.log(`BOIDS_WASM_OK checksum=${ck10}`);\n";
    ASSERT_TRUE(StriaTest::writeTextFile(scriptPath, js));
    const ProcResult run = runCommand({"node", scriptPath.string(), wasmPath.string()});
    ASSERT_EQ(run.exitCode, 0) << "stdout:\n" << run.stdoutText << "\nstderr:\n" << run.stderrText;
    EXPECT_NE(run.stdoutText.find("BOIDS_WASM_OK"), std::string::npos) << run.stdoutText;
    outChecksum = extractKeyValueToken(run.stdoutText, "checksum");
    ASSERT_FALSE(outChecksum.empty()) << run.stdoutText;
}

TEST(NativeTargetsTest, BoidsFlagshipDemoWasmNativeAndC11Parity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_boids_flagship");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto boidsDir = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "boids";
    const auto wasmMainSrc = boidsDir / "wasm_main.stria";
    const auto nativeMainSrc = boidsDir / "native_main.stria";
    const auto benchCSrc = boidsDir / "bench_c.c";

    const std::vector<std::string> expectedWasmExports = {
        "memory", "main",       "state_size", "init",    "reinit",        "step",         "render",          "fb_ptr",
        "fb_len", "boid_count", "checksum",   "destroy", "__stria_alloc", "__stria_free", "__stria_realloc",
    };

    // 1. Compile examples/boids/wasm_main.stria to wasm32 via stria-bootstrap and verify live under Node.js.
    const auto bootWasm = guard.path() / "boids_boot.wasm";
    const ProcResult bootRes = runCommand(
        {STRIA_BIN_PATH, "build-native", wasmMainSrc.string(), "--target", "wasm32", "-o", bootWasm.string()});
    ASSERT_EQ(bootRes.exitCode, 0) << bootRes.stderrText;
    EXPECT_TRUE(bootRes.stderrText.empty()) << bootRes.stderrText;
    std::string bootBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(bootWasm, bootBytes, expectedWasmExports, false));
    ASSERT_NO_FATAL_FAILURE(runOptionalWasmValidate(bootWasm));
    std::string wasmBootChecksum;
    ASSERT_NO_FATAL_FAILURE(runNodeBoidsWasm(bootWasm, guard.path(), wasmBootChecksum));

    // 2. Compile examples/boids/native_main.stria via strict C11 and compile/run portable examples/boids/bench_c.c.
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto emittedC = guard.path() / "boids_native_main.c";
    const ProcResult emitCRes = runCommand({STRIA_BIN_PATH, "emit-c", nativeMainSrc.string(), "-o", emittedC.string()});
    ASSERT_EQ(emitCRes.exitCode, 0) << emitCRes.stderrText;
    EXPECT_TRUE(emitCRes.stderrText.empty()) << emitCRes.stderrText;

    const auto c11Bin = guard.path() / "boids_stria_c11";
    const ProcResult ccStria = runCommand({compilers[0], "-std=c11", "-O2", "-ffp-contract=off", "-Wall", "-Wextra",
                                           "-Werror", "-pthread", emittedC.string(), "-o", c11Bin.string(), "-lm"});
    ASSERT_EQ(ccStria.exitCode, 0) << ccStria.stderrText;

    const auto refCBin = guard.path() / "boids_bench_c";
    const ProcResult ccRef = runCommand({compilers[0], "-std=c11", "-O3", "-ffp-contract=off", "-Wall", "-Wextra",
                                         "-Werror", benchCSrc.string(), "-o", refCBin.string(), "-lm"});
    ASSERT_EQ(ccRef.exitCode, 0) << ccRef.stderrText;
    const ProcResult runRefC = runCommand(
        {refCBin.string(), "--count", "130", "--steps", "10", "--width", "160", "--height", "120", "--seed", "42"});
    ASSERT_EQ(runRefC.exitCode, 0) << runRefC.stderrText;
    const std::string refCChecksum = extractKeyValueToken(runRefC.stdoutText, "checksum");
    ASSERT_FALSE(refCChecksum.empty()) << runRefC.stdoutText;
    if (!wasmBootChecksum.empty()) {
        EXPECT_EQ(refCChecksum, wasmBootChecksum);
    }

#if defined(__linux__) && defined(__x86_64__)
    // 3. Execute Linux x86-64 C11 binary and verify self-hosted native compiler parity (wasm32 + native x86-64).
    const ProcResult runC11 = runCommand(
        {c11Bin.string(), "--count", "130", "--steps", "10", "--width", "160", "--height", "120", "--seed", "42"});
    ASSERT_EQ(runC11.exitCode, 0) << runC11.stderrText;
    const std::string striaC11Checksum = extractKeyValueToken(runC11.stdoutText, "checksum");
    ASSERT_FALSE(striaC11Checksum.empty()) << runC11.stdoutText;
    EXPECT_EQ(striaC11Checksum, refCChecksum);

    const auto selfHostNative = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();

    const auto selfWasm = guard.path() / "boids_self.wasm";
    const ProcResult selfWasmRes = runCommand({selfHostNative->native.string(), "build-native", wasmMainSrc.string(),
                                               "--target", "wasm32", "-o", selfWasm.string()});
    ASSERT_EQ(selfWasmRes.exitCode, 0) << selfWasmRes.stderrText;
    EXPECT_TRUE(selfWasmRes.stderrText.empty()) << selfWasmRes.stderrText;
    std::string selfBytes;
    ASSERT_NO_FATAL_FAILURE(verifyWasmBinaryStructure(selfWasm, selfBytes, expectedWasmExports, false));
    ASSERT_NO_FATAL_FAILURE(runOptionalWasmValidate(selfWasm));
    std::string wasmSelfChecksum;
    ASSERT_NO_FATAL_FAILURE(runNodeBoidsWasm(selfWasm, guard.path(), wasmSelfChecksum));
    if (!wasmSelfChecksum.empty()) {
        EXPECT_EQ(wasmSelfChecksum, refCChecksum);
    }

    const auto nativeExe = guard.path() / "boids_native_x64";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult nativeBuild = runCommand(
            {selfHostNative->native.string(), "build-native", nativeMainSrc.string(), "-o", nativeExe.string()});
        ASSERT_EQ(nativeBuild.exitCode, 0) << nativeBuild.stderrText;
        EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;
    }

    const ProcResult runNative = runCommand(
        {nativeExe.string(), "--count", "130", "--steps", "10", "--width", "160", "--height", "120", "--seed", "42"});
    ASSERT_EQ(runNative.exitCode, 0) << runNative.stderrText;
    EXPECT_TRUE(runNative.stderrText.empty()) << runNative.stderrText;
    const std::string nativeChecksum = extractKeyValueToken(runNative.stdoutText, "checksum");
    ASSERT_FALSE(nativeChecksum.empty()) << runNative.stdoutText;
    EXPECT_EQ(nativeChecksum, refCChecksum);

    // 4. Verify Kitty Graphics Protocol, multi-chunk framing, half-block SGR, auto-detect, and CLI errors.
    const ProcResult runHeadlessSmall =
        runCommand({nativeExe.string(), "--count", "64", "--steps", "2", "--width", "160", "--height", "120"});
    ASSERT_EQ(runHeadlessSmall.exitCode, 0) << runHeadlessSmall.stderrText;
    const std::string headlessSmallChecksum = extractKeyValueToken(runHeadlessSmall.stdoutText, "checksum");
    ASSERT_FALSE(headlessSmallChecksum.empty()) << runHeadlessSmall.stdoutText;

    auto countOccurrences = [](std::string_view haystack, std::string_view needle) {
        size_t count = 0U;
        size_t pos = 0U;
        while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
            ++count;
            pos += needle.size();
        }
        return count;
    };
    auto isBase64DataChar = [](unsigned char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
    };
    auto verifyKittyStream = [&](std::string_view output, std::string_view expectedSize, size_t expectedFrames,
                                 bool expectZlib, bool requireContinuations) {
        const size_t hidePos = output.find("\x1b[?25l");
        const size_t showPos = output.rfind("\x1b[?25h");
        ASSERT_NE(hidePos, std::string_view::npos);
        ASSERT_NE(showPos, std::string_view::npos);
        EXPECT_LT(hidePos, showPos);
        EXPECT_EQ(countOccurrences(output, "\x1b[?2026h"), expectedFrames);
        EXPECT_EQ(countOccurrences(output, "\x1b[?2026l"), expectedFrames);

        size_t starts = 0U;
        size_t ends = 0U;
        size_t continuationChunks = 0U;
        size_t payloadBytes = 0U;
        bool inChunkedTransfer = false;
        size_t apcPos = 0U;
        while ((apcPos = output.find("\x1b_G", apcPos)) != std::string_view::npos) {
            const size_t bodyStart = apcPos + 3U;
            const size_t stPos = output.find("\x1b\\", bodyStart);
            ASSERT_NE(stPos, std::string_view::npos) << "unterminated Kitty Graphics APC sequence";
            const std::string_view apcBody = output.substr(bodyStart, stPos - bodyStart);
            const size_t semi = apcBody.find(';');
            const std::string_view keys = semi == std::string_view::npos ? apcBody : apcBody.substr(0U, semi);
            const std::string_view payload =
                semi == std::string_view::npos ? std::string_view{} : apcBody.substr(semi + 1U);

            if (keys.find("a=d") != std::string_view::npos) {
                EXPECT_FALSE(inChunkedTransfer);
                apcPos = stPos + 2U;
                continue;
            }

            const bool isStart = keys.find("a=T") != std::string_view::npos;
            const bool hasMore1 = keys.find("m=1") != std::string_view::npos;
            const bool hasMore0 = keys.find("m=0") != std::string_view::npos;
            ASSERT_NE(hasMore1, hasMore0) << keys;

            if (isStart) {
                EXPECT_FALSE(inChunkedTransfer) << "new transmit started before previous transfer finished";
                ++starts;
                EXPECT_NE(keys.find("f=24"), std::string_view::npos) << keys;
                if (expectZlib) {
                    EXPECT_NE(keys.find("o=z"), std::string_view::npos) << keys;
                }
                EXPECT_NE(keys.find(expectedSize), std::string_view::npos) << keys;
                EXPECT_NE(keys.find("i=1"), std::string_view::npos) << keys;
                EXPECT_NE(keys.find("p=1"), std::string_view::npos) << keys;
                EXPECT_NE(keys.find("q=2"), std::string_view::npos) << keys;
                EXPECT_NE(keys.find("C=1"), std::string_view::npos) << keys;
                inChunkedTransfer = hasMore1;
            } else {
                EXPECT_TRUE(inChunkedTransfer) << "unexpected continuation chunk: " << keys;
                EXPECT_NE(keys.find("q=2"), std::string_view::npos) << keys;
                ++continuationChunks;
                if (hasMore0) {
                    inChunkedTransfer = false;
                }
            }
            if (hasMore0) {
                ++ends;
            }

            ASSERT_FALSE(payload.empty()) << keys;
            EXPECT_LE(payload.size(), 4096U);
            EXPECT_EQ(payload.size() % 4U, 0U);
            size_t padCount = 0U;
            for (size_t idx = 0U; idx < payload.size(); ++idx) {
                const unsigned char ch = static_cast<unsigned char>(payload[idx]);
                if (ch == '=') {
                    ++padCount;
                } else {
                    ASSERT_EQ(padCount, 0U) << "non-trailing '=' padding in Kitty base64 payload";
                    ASSERT_TRUE(isBase64DataChar(ch)) << "invalid base64 char in Kitty payload";
                }
            }
            if (hasMore1) {
                EXPECT_EQ(padCount, 0U) << "non-final chunk must not carry base64 padding";
            } else {
                EXPECT_LE(padCount, 2U);
            }
            payloadBytes += payload.size();
            apcPos = stPos + 2U;
        }
        EXPECT_FALSE(inChunkedTransfer);
        EXPECT_EQ(starts, expectedFrames);
        EXPECT_EQ(ends, expectedFrames);
        EXPECT_GT(payloadBytes, 0U);
        if (requireContinuations) {
            EXPECT_GT(continuationChunks, 0U);
        }
    };

    const ProcResult runKitty = runCommand({nativeExe.string(), "--term=kitty", "--count", "64", "--steps", "2",
                                            "--width", "160", "--height", "120", "--fps", "0"});
    ASSERT_EQ(runKitty.exitCode, 0) << runKitty.stderrText;
    EXPECT_TRUE(runKitty.stderrText.empty()) << runKitty.stderrText;
    ASSERT_NO_FATAL_FAILURE(verifyKittyStream(runKitty.stdoutText, "s=160,v=120", 2U, true, false));
    const std::string kittyChecksum = extractKeyValueToken(runKitty.stdoutText, "checksum");
    ASSERT_FALSE(kittyChecksum.empty()) << runKitty.stdoutText;
    EXPECT_EQ(kittyChecksum, headlessSmallChecksum);

    // Denser Kitty frame must span multiple 4096-byte base64 chunks (m=1 -> m=0).
    const ProcResult runKittyChunked = runCommand({nativeExe.string(), "--term=kitty", "--count", "400", "--steps", "1",
                                                   "--width", "400", "--height", "300", "--fps", "0"});
    ASSERT_EQ(runKittyChunked.exitCode, 0) << runKittyChunked.stderrText;
    EXPECT_TRUE(runKittyChunked.stderrText.empty()) << runKittyChunked.stderrText;
    ASSERT_NO_FATAL_FAILURE(verifyKittyStream(runKittyChunked.stdoutText, "s=400,v=300", 1U, true, true));

    const ProcResult runHalf = runCommand({nativeExe.string(), "--term=halfblock", "--count", "64", "--steps", "2",
                                           "--width", "160", "--height", "120", "--fps", "0"});
    ASSERT_EQ(runHalf.exitCode, 0) << runHalf.stderrText;
    EXPECT_TRUE(runHalf.stderrText.empty()) << runHalf.stderrText;
    const size_t halfHide = runHalf.stdoutText.find("\x1b[?25l");
    const size_t halfShow = runHalf.stdoutText.rfind("\x1b[?25h");
    ASSERT_NE(halfHide, std::string::npos);
    ASSERT_NE(halfShow, std::string::npos);
    EXPECT_LT(halfHide, halfShow);
    EXPECT_EQ(countOccurrences(runHalf.stdoutText, "\x1b[?2026h"), 2U);
    EXPECT_EQ(countOccurrences(runHalf.stdoutText, "\x1b[?2026l"), 2U);
    EXPECT_NE(runHalf.stdoutText.find("\x1b[38;2;"), std::string::npos);
    EXPECT_NE(runHalf.stdoutText.find("\x1b[48;2;"), std::string::npos);
    EXPECT_NE(runHalf.stdoutText.find("\x1b[0m\n"), std::string::npos);
    EXPECT_NE(runHalf.stdoutText.find("\xe2\x96\x80"), std::string::npos);
    const std::string halfChecksum = extractKeyValueToken(runHalf.stdoutText, "checksum");
    ASSERT_FALSE(halfChecksum.empty()) << runHalf.stdoutText;
    EXPECT_EQ(halfChecksum, headlessSmallChecksum);

    // Verify --term auto-detection across Afterglow, Kitty, and generic terminals.
    {
        const StriaTest::ScopedSetEnv setTp("TERM_PROGRAM", "afterglow");
        const StriaTest::ScopedUnsetEnv unsetKw("KITTY_WINDOW_ID");
        const StriaTest::ScopedSetEnv setTerm("TERM", "xterm-256color");
        const ProcResult autoAfterglow = runCommand({nativeExe.string(), "--term", "--count", "32", "--steps", "1",
                                                     "--width", "160", "--height", "120", "--fps", "0"});
        ASSERT_EQ(autoAfterglow.exitCode, 0) << autoAfterglow.stderrText;
        EXPECT_NE(autoAfterglow.stdoutText.find("[kitty]"), std::string::npos);
        EXPECT_NE(autoAfterglow.stdoutText.find("\x1b_G"), std::string::npos);
    }
    {
        const StriaTest::ScopedUnsetEnv unsetTp("TERM_PROGRAM");
        const StriaTest::ScopedSetEnv setKw("KITTY_WINDOW_ID", "7");
        const StriaTest::ScopedSetEnv setTerm("TERM", "xterm-256color");
        const ProcResult autoKittyId = runCommand({nativeExe.string(), "--term", "--count", "32", "--steps", "1",
                                                   "--width", "160", "--height", "120", "--fps", "0"});
        ASSERT_EQ(autoKittyId.exitCode, 0) << autoKittyId.stderrText;
        EXPECT_NE(autoKittyId.stdoutText.find("[kitty]"), std::string::npos);
    }
    {
        const StriaTest::ScopedUnsetEnv unsetTp("TERM_PROGRAM");
        const StriaTest::ScopedUnsetEnv unsetKw("KITTY_WINDOW_ID");
        const StriaTest::ScopedSetEnv setTerm("TERM", "xterm-kitty");
        const ProcResult autoTermKitty = runCommand({nativeExe.string(), "--term", "--count", "32", "--steps", "1",
                                                     "--width", "160", "--height", "120", "--fps", "0"});
        ASSERT_EQ(autoTermKitty.exitCode, 0) << autoTermKitty.stderrText;
        EXPECT_NE(autoTermKitty.stdoutText.find("[kitty]"), std::string::npos);
    }
    {
        const StriaTest::ScopedUnsetEnv unsetTp("TERM_PROGRAM");
        const StriaTest::ScopedUnsetEnv unsetKw("KITTY_WINDOW_ID");
        const StriaTest::ScopedSetEnv setTerm("TERM", "afterglow");
        const ProcResult autoTermAfterglow = runCommand({nativeExe.string(), "--term", "--count", "32", "--steps", "1",
                                                         "--width", "160", "--height", "120", "--fps", "0"});
        ASSERT_EQ(autoTermAfterglow.exitCode, 0) << autoTermAfterglow.stderrText;
        EXPECT_NE(autoTermAfterglow.stdoutText.find("[kitty]"), std::string::npos);
    }
    {
        const StriaTest::ScopedUnsetEnv unsetTp("TERM_PROGRAM");
        const StriaTest::ScopedUnsetEnv unsetKw("KITTY_WINDOW_ID");
        const StriaTest::ScopedSetEnv setTerm("TERM", "xterm-256color");
        const ProcResult autoFallback = runCommand({nativeExe.string(), "--term", "--count", "32", "--steps", "1",
                                                    "--width", "160", "--height", "120", "--fps", "0"});
        ASSERT_EQ(autoFallback.exitCode, 0) << autoFallback.stderrText;
        EXPECT_NE(autoFallback.stdoutText.find("[halfblock]"), std::string::npos);
        EXPECT_EQ(autoFallback.stdoutText.find("\x1b_G"), std::string::npos);
    }

    // Verify invalid --term and --fps arguments fail cleanly with exit code 1.
    EXPECT_EQ(runCommand({nativeExe.string(), "--term="}).exitCode, 1);
    EXPECT_EQ(runCommand({nativeExe.string(), "--term=unknown"}).exitCode, 1);
    EXPECT_EQ(runCommand({nativeExe.string(), "--fps"}).exitCode, 1);
    EXPECT_EQ(runCommand({nativeExe.string(), "--fps", "abc"}).exitCode, 1);
#endif
}

#if defined(__linux__) && defined(__x86_64__)
void verifyElf64RelocatableObject(const std::filesystem::path& objPath, uint16_t expectedMachine, uint8_t expectedOsAbi,
                                  const std::vector<std::string>& expectedDefinedGlobals,
                                  const std::vector<std::string>& expectedUndefGlobals,
                                  const std::vector<std::string>& expectedLocals,
                                  const std::vector<uint32_t>& expectedRelocTypes)
{
    std::string b;
    ASSERT_TRUE(readBinaryFile(objPath, b)) << "cannot read " << objPath;
    ASSERT_GE(b.size(), 64U);

    EXPECT_EQ(static_cast<uint8_t>(b[0]), 0x7FU);
    EXPECT_EQ(b[1], 'E');
    EXPECT_EQ(b[2], 'L');
    EXPECT_EQ(b[3], 'F');
    EXPECT_EQ(static_cast<uint8_t>(b[4]), 2U); // ELFCLASS64
    EXPECT_EQ(static_cast<uint8_t>(b[5]), 1U); // ELFDATA2LSB
    EXPECT_EQ(static_cast<uint8_t>(b[6]), 1U); // EV_CURRENT
    EXPECT_EQ(static_cast<uint8_t>(b[7]), expectedOsAbi);
    EXPECT_EQ(readLe16(b, 16U), 1U); // ET_REL
    EXPECT_EQ(readLe16(b, 18U), expectedMachine);
    EXPECT_EQ(readLe16(b, 56U), 0U); // e_phnum == 0

    const uint64_t shoff = readLe64(b, 40U);
    const uint16_t shentsize = readLe16(b, 58U);
    const uint16_t shnum = readLe16(b, 60U);
    const uint16_t shstrndx = readLe16(b, 62U);
    EXPECT_EQ(shentsize, 64U);
    ASSERT_GE(shnum, 6U);
    ASSERT_LT(shstrndx, shnum);
    ASSERT_LE(shoff + (static_cast<uint64_t>(shnum) * 64ULL), static_cast<uint64_t>(b.size()));

    const size_t shstrHdr = static_cast<size_t>(shoff) + (static_cast<size_t>(shstrndx) * 64U);
    const uint64_t shstrOff = readLe64(b, shstrHdr + 24U);
    const uint64_t shstrSize = readLe64(b, shstrHdr + 32U);
    ASSERT_LE(shstrOff + shstrSize, static_cast<uint64_t>(b.size()));

    auto readCStringAt = [&](uint64_t baseOff, uint64_t tableSize, uint32_t nameOff) -> std::string {
        if (nameOff >= tableSize) {
            return {};
        }
        const char* p = b.data() + static_cast<size_t>(baseOff) + static_cast<size_t>(nameOff);
        return std::string(p, strnlen(p, static_cast<size_t>(tableSize - nameOff)));
    };

    bool sawText = false;
    bool sawRodata = false;
    bool sawNoteGnuStack = false;
    uint16_t textIdx = 0U;
    uint16_t symtabIdx = 0U;
    uint16_t strtabIdx = 0U;
    uint64_t symtabOff = 0U;
    uint64_t symtabSize = 0U;
    uint32_t symtabLink = 0U;
    uint32_t symtabInfo = 0U;
    uint64_t strtabOff = 0U;
    uint64_t strtabSize = 0U;
    uint64_t relaOff = 0U;
    uint64_t relaSize = 0U;
    uint32_t relaLink = 0U;
    uint32_t relaInfo = 0U;

    for (uint16_t i = 0; i < shnum; ++i) {
        const size_t sh = static_cast<size_t>(shoff) + (static_cast<size_t>(i) * 64U);
        const uint32_t shName = readLe32(b, sh);
        const uint32_t shType = readLe32(b, sh + 4U);
        const uint64_t shFlags = readLe64(b, sh + 8U);
        const uint64_t shOffset = readLe64(b, sh + 24U);
        const uint64_t shSize = readLe64(b, sh + 32U);
        const uint32_t shLink = readLe32(b, sh + 40U);
        const uint32_t shInfo = readLe32(b, sh + 44U);
        const uint64_t shAlign = readLe64(b, sh + 48U);
        const uint64_t shEntsize = readLe64(b, sh + 56U);
        if (shType != 0U) {
            ASSERT_LE(shOffset + shSize, static_cast<uint64_t>(b.size()));
        }
        const std::string name = readCStringAt(shstrOff, shstrSize, shName);
        if (name == ".text") {
            sawText = true;
            textIdx = i;
            EXPECT_EQ(shType, 1U); // SHT_PROGBITS
            EXPECT_EQ(shFlags, 6ULL); // SHF_ALLOC | SHF_EXECINSTR
            EXPECT_EQ(shAlign, 16ULL);
            EXPECT_GT(shSize, 0ULL);
        } else if (name == ".rodata") {
            sawRodata = true;
            EXPECT_EQ(shType, 1U);
            EXPECT_EQ(shFlags, 2ULL); // SHF_ALLOC
            EXPECT_EQ(shAlign, 16ULL);
        } else if (name == ".note.GNU-stack") {
            sawNoteGnuStack = true;
            EXPECT_EQ(shType, 1U);
            EXPECT_EQ(shFlags, 0ULL); // Non-executable stack
            EXPECT_EQ(shSize, 0ULL);
        } else if (name == ".symtab") {
            symtabIdx = i;
            symtabOff = shOffset;
            symtabSize = shSize;
            symtabLink = shLink;
            symtabInfo = shInfo;
            EXPECT_EQ(shType, 2U); // SHT_SYMTAB
            EXPECT_EQ(shEntsize, 24ULL);
        } else if (name == ".strtab") {
            strtabIdx = i;
            strtabOff = shOffset;
            strtabSize = shSize;
            EXPECT_EQ(shType, 3U); // SHT_STRTAB
        } else if (name == ".rela.text") {
            relaOff = shOffset;
            relaSize = shSize;
            relaLink = shLink;
            relaInfo = shInfo;
            EXPECT_EQ(shType, 4U); // SHT_RELA
            EXPECT_EQ(shFlags, 0x40ULL); // SHF_INFO_LINK
            EXPECT_EQ(shEntsize, 24ULL);
        }
    }

    EXPECT_TRUE(sawText);
    EXPECT_TRUE(sawNoteGnuStack);
    ASSERT_NE(symtabIdx, 0U);
    ASSERT_NE(strtabIdx, 0U);
    EXPECT_EQ(symtabLink, static_cast<uint32_t>(strtabIdx));
    ASSERT_EQ(symtabSize % 24ULL, 0ULL);

    const uint32_t symCount = static_cast<uint32_t>(symtabSize / 24ULL);
    ASSERT_LE(symtabInfo, symCount);
    ASSERT_GE(symtabInfo, 2U); // At least STN_UNDEF + .text section sym.

    std::vector<std::string> foundDefGlobals;
    std::vector<std::string> foundUndefGlobals;
    std::vector<std::string> foundLocals;
    for (uint32_t si = 0U; si < symCount; ++si) {
        const size_t pos = static_cast<size_t>(symtabOff) + (static_cast<size_t>(si) * 24U);
        const uint32_t stName = readLe32(b, pos);
        const uint8_t stInfo = static_cast<uint8_t>(b[pos + 4U]);
        const uint8_t bind = static_cast<uint8_t>(stInfo >> 4U);
        const uint16_t stShndx = readLe16(b, pos + 6U);
        if (si < symtabInfo) {
            EXPECT_EQ(bind, 0U) << "symbol " << si << " below sh_info must be STB_LOCAL";
        } else {
            EXPECT_EQ(bind, 1U) << "symbol " << si << " at/above sh_info must be STB_GLOBAL";
        }
        if (stName != 0U) {
            const std::string symName = readCStringAt(strtabOff, strtabSize, stName);
            if (bind == 0U) {
                foundLocals.push_back(symName);
            } else if (stShndx == 0U) {
                foundUndefGlobals.push_back(symName);
            } else {
                foundDefGlobals.push_back(symName);
            }
        }
    }

    auto countStr = [](const std::vector<std::string>& v, const std::string& want) {
        size_t cnt = 0U;
        for (const auto& s : v) {
            if (s == want) {
                ++cnt;
            }
        }
        return cnt;
    };
    auto hasLocalSym = [](const std::vector<std::string>& v, const std::string& want) {
        const std::string suffix = "_" + want;
        for (const auto& s : v) {
            if (s == want) {
                return true;
            }
            if (s.rfind("stria_m", 0U) == 0U && s.size() > suffix.size()
                && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0) {
                return true;
            }
        }
        return false;
    };
    for (const auto& g : expectedDefinedGlobals) {
        EXPECT_EQ(countStr(foundDefGlobals, g), 1U) << "expected single defined global ELF symbol: " << g;
    }
    for (const auto& u : expectedUndefGlobals) {
        EXPECT_EQ(countStr(foundUndefGlobals, u), 1U) << "expected single undefined global ELF symbol: " << u;
    }
    for (const auto& l : expectedLocals) {
        EXPECT_TRUE(hasLocalSym(foundLocals, l)) << "missing local ELF symbol: " << l;
    }

    if (!expectedRelocTypes.empty()) {
        EXPECT_TRUE(sawRodata || !expectedUndefGlobals.empty());
        ASSERT_GT(relaSize, 0ULL) << "expected non-empty .rela.text";
        EXPECT_EQ(relaLink, static_cast<uint32_t>(symtabIdx));
        EXPECT_EQ(relaInfo, static_cast<uint32_t>(textIdx));
        ASSERT_EQ(relaSize % 24ULL, 0ULL);

        std::vector<uint32_t> foundRTypes;
        const size_t nrel = static_cast<size_t>(relaSize / 24ULL);
        for (size_t ri = 0U; ri < nrel; ++ri) {
            const size_t pos = static_cast<size_t>(relaOff) + (ri * 24U);
            const uint64_t rInfo = readLe64(b, pos + 8U);
            const uint32_t rSym = static_cast<uint32_t>(rInfo >> 32U);
            const uint32_t rType = static_cast<uint32_t>(rInfo & 0xFFFFFFFFULL);
            EXPECT_LT(rSym, symCount);
            foundRTypes.push_back(rType);
        }
        for (const uint32_t wantType : expectedRelocTypes) {
            bool found = false;
            for (const uint32_t got : foundRTypes) {
                if (got == wantType) {
                    found = true;
                    break;
                }
            }
            EXPECT_TRUE(found) << "missing expected ELF relocation type: " << wantType;
        }
    }

    struct stat st{};
    ASSERT_EQ(::stat(objPath.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & S_IXUSR, 0U) << "ET_REL object must not be marked executable";
}

constexpr std::string_view kElfObjectLibManifest = R"([package]
name = "elf_obj_lib"
version = "0.1.0"
edition = "2026"
entry = "src/lib.stria"
ffi_modules = ["elf_obj_lib"]
)";

constexpr std::string_view kElfObjectHelperSource = R"(module helper

pub fn compute_with_c(x: i32) -> i32 {
    x + 100
}

pub fn helper_bump(x: i32) -> i32 {
    x + 1
}
)";

constexpr std::string_view kElfObjectLibSource = R"(module elf_obj_lib

import helper

@extern("C")
fn c_scale_add(x: i32, y: i32) -> i32

@extern("C", symbol = "c_aliased_mul")
fn aliased_a(x: i32, y: i32) -> i32

@extern("C", symbol = "c_aliased_mul")
fn aliased_b(x: i32, y: i32) -> i32

@extern("C")
fn c_dirty_false() -> bool

@flat
pub struct Acc {
    sum: i32,
    count: i32,
}

fn local_double(v: i32) -> i32 {
    v * 2
}

pub fn compute_with_c(a: i32, b: i32) -> i32 needs Ffi {
    c_scale_add(local_double(a), helper.helper_bump(b)) + 7
}

pub fn aliased_sum(a: i32, b: i32) -> i32 needs Ffi {
    aliased_a(a, b) + aliased_b(b, a) + helper.compute_with_c(1)
}

pub fn check_dirty_bool() -> i32 needs Ffi {
    if c_dirty_false() { 1 } else { 0 }
}

pub fn bump_acc(inout acc: Acc, delta: i32) -> i32 {
    acc.sum = acc.sum + delta
    acc.count = acc.count + 1
    acc.sum
}

pub fn banner_cstr() -> CStr {
    "stria-elf64-ok"
}

pub fn str_checksum() -> i32 {
    let s: Str = "ABCD"
    var total: i32 = i32.trunc(Slice.len(s))
    for i in 0usize..Slice.len(s) {
        total = total + i32.from(s[i])
    }
    total
}
)";

constexpr std::string_view kElfObjectCDriver = R"(#include <stdint.h>
#include <stdio.h>

typedef struct {
    int32_t sum;
    int32_t count;
} Acc;

extern int32_t compute_with_c(int32_t a, int32_t b);
extern int32_t aliased_sum(int32_t a, int32_t b);
extern int32_t check_dirty_bool(void);
extern int32_t bump_acc(Acc* acc, int32_t delta);
extern const char* banner_cstr(void);
extern int32_t str_checksum(void);

int32_t c_scale_add(int32_t x, int32_t y)
{
    return (x * 3) + y;
}

int32_t c_aliased_mul(int32_t x, int32_t y)
{
    return x * y;
}

uint32_t c_dirty_false(void)
{
    return 0x12345600U;
}

int main(void)
{
    int32_t v = compute_with_c(5, 4);
    int32_t al = aliased_sum(3, 4);
    int32_t db = check_dirty_bool();
    Acc acc = {10, 1};
    int32_t s = bump_acc(&acc, 19);
    const char* msg = banner_cstr();
    int32_t ck = str_checksum();
    printf("%d %d %d %d %d %s %d\n", v, al, db, s, acc.count, msg, ck);
    return 0;
}
)";

TEST(NativeTargetsTest, Elf64RelocatableObjectLinksAndExecutesWithC)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_elf64_obj");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto pkgDir = guard.path() / "pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "stria.toml", kElfObjectLibManifest));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "helper.stria", kElfObjectHelperSource));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "lib.stria", kElfObjectLibSource));

    const auto objPath = guard.path() / "elf_obj_lib.o";
    ProcResult emitRes;
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        emitRes = runCommand({selfHost->native.string(), "build-native", pkgDir.string(), "--target",
                              "x86_64-linux-elf", "--emit-obj", "-o", objPath.string()});
    }
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    ASSERT_NO_FATAL_FAILURE(verifyElf64RelocatableObject(
        objPath, 62U, 0U,
        {"compute_with_c", "aliased_sum", "check_dirty_bool", "bump_acc", "banner_cstr", "str_checksum"},
        {"c_scale_add", "c_aliased_mul", "c_dirty_false"}, {"local_double", "helper_bump", "compute_with_c"},
        {2U, 4U}));

    if (StriaTest::hasExecutableInPath("readelf")) {
        const ProcResult re = runCommand({"readelf", "-W", "-h", "-S", "-s", "-r", objPath.string()});
        ASSERT_EQ(re.exitCode, 0) << re.stderrText;
        EXPECT_NE(re.stdoutText.find("REL (Relocatable file)"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("Advanced Micro Devices X86-64"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find(".note.GNU-stack"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("R_X86_64_PC32"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("R_X86_64_PLT32"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("c_scale_add"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("c_aliased_mul"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("c_dirty_false"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("local_double"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("helper_bump"), std::string::npos) << re.stdoutText;
    }

    if (StriaTest::hasExecutableInPath("objdump")) {
        const ProcResult od = runCommand({"objdump", "-dr", objPath.string()});
        ASSERT_EQ(od.exitCode, 0) << od.stderrText;
        EXPECT_NE(od.stdoutText.find("<compute_with_c>:"), std::string::npos) << od.stdoutText;
        EXPECT_NE(od.stdoutText.find("R_X86_64_PLT32"), std::string::npos) << od.stdoutText;
        EXPECT_NE(od.stdoutText.find("R_X86_64_PC32"), std::string::npos) << od.stdoutText;
    }

    const auto cMainPath = guard.path() / "main.c";
    const auto linkedBin = guard.path() / "linked_from_obj";
    ASSERT_TRUE(StriaTest::writeTextFile(cMainPath, kElfObjectCDriver));

    const ProcResult linkRes = runCommand({compilers[0], "-std=c11", "-Wall", "-Wextra", "-Werror", cMainPath.string(),
                                           objPath.string(), "-o", linkedBin.string()});
    ASSERT_EQ(linkRes.exitCode, 0) << "link stderr:\n" << linkRes.stderrText;
    EXPECT_EQ(linkRes.stderrText.find("executable stack"), std::string::npos) << linkRes.stderrText;

    const ProcResult runRes = runCommand({linkedBin.string()});
    ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "42 125 0 29 2 stria-elf64-ok 270\n");
}

TEST(NativeTargetsTest, Elf64StaticArchiveLinksWithoutRanlibAndExecutes)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_elf64_ar");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto pkgDir = guard.path() / "pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "stria.toml", kElfObjectLibManifest));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "helper.stria", kElfObjectHelperSource));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "lib.stria", kElfObjectLibSource));

    const auto arPath1 = guard.path() / "libelf_obj_lib_1.a";
    const auto arPath2 = guard.path() / "libelf_obj_lib_2.a";
    ProcResult r1;
    ProcResult r2;
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        r1 = runCommand({selfHost->native.string(), "build-native", pkgDir.string(), "--target", "x86_64-linux-elf",
                         "--emit-staticlib", "-o", arPath1.string()});
        r2 = runCommand({selfHost->native.string(), "build", pkgDir.string(), "--target=x86_64-linux-elf",
                         "--emit-staticlib", "-o", arPath2.string()});
    }
    ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
    EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;
    ASSERT_EQ(r2.exitCode, 0) << r2.stderrText;
    EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;

    std::string arBytes1;
    std::string arBytes2;
    ASSERT_TRUE(readBinaryFile(arPath1, arBytes1));
    ASSERT_TRUE(readBinaryFile(arPath2, arBytes2));
    ASSERT_GE(arBytes1.size(), 8U);
    EXPECT_EQ(arBytes1.substr(0, 8), "!<arch>\n");
    EXPECT_EQ(arBytes1, arBytes2) << "native ar archive output must be byte-for-byte deterministic";

    struct stat st{};
    ASSERT_EQ(::stat(arPath1.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & S_IXUSR, 0U);

    if (StriaTest::hasExecutableInPath("ar")) {
        const ProcResult arT = runCommand({"ar", "t", arPath1.string()});
        ASSERT_EQ(arT.exitCode, 0) << arT.stderrText;
        EXPECT_NE(arT.stdoutText.find("elf_obj_lib.o"), std::string::npos) << arT.stdoutText;
    }

    if (StriaTest::hasExecutableInPath("nm")) {
        const ProcResult nmS = runCommand({"nm", "-s", arPath1.string()});
        ASSERT_EQ(nmS.exitCode, 0) << nmS.stderrText;
        EXPECT_NE(nmS.stdoutText.find("compute_with_c in elf_obj_lib.o"), std::string::npos) << nmS.stdoutText;
        EXPECT_NE(nmS.stdoutText.find("aliased_sum in elf_obj_lib.o"), std::string::npos) << nmS.stdoutText;
        EXPECT_NE(nmS.stdoutText.find("check_dirty_bool in elf_obj_lib.o"), std::string::npos) << nmS.stdoutText;
        EXPECT_NE(nmS.stdoutText.find("bump_acc in elf_obj_lib.o"), std::string::npos) << nmS.stdoutText;
        EXPECT_NE(nmS.stdoutText.find("banner_cstr in elf_obj_lib.o"), std::string::npos) << nmS.stdoutText;
        EXPECT_NE(nmS.stdoutText.find("str_checksum in elf_obj_lib.o"), std::string::npos) << nmS.stdoutText;
        EXPECT_EQ(nmS.stdoutText.find("c_scale_add in elf_obj_lib.o"), std::string::npos) << nmS.stdoutText;
        EXPECT_EQ(nmS.stdoutText.find("local_double in elf_obj_lib.o"), std::string::npos) << nmS.stdoutText;
        EXPECT_EQ(nmS.stdoutText.find("helper_bump in elf_obj_lib.o"), std::string::npos) << nmS.stdoutText;
    }

    // Link directly against libelf_obj_lib_1.a WITHOUT running ranlib, then execute.
    const auto cMainPath = guard.path() / "main.c";
    const auto linkedBin = guard.path() / "linked_from_ar";
    ASSERT_TRUE(StriaTest::writeTextFile(cMainPath, kElfObjectCDriver));

    const ProcResult linkRes = runCommand({compilers[0], "-std=c11", "-Wall", "-Wextra", "-Werror", cMainPath.string(),
                                           arPath1.string(), "-o", linkedBin.string()});
    ASSERT_EQ(linkRes.exitCode, 0) << "link stderr:\n" << linkRes.stderrText;
    EXPECT_EQ(linkRes.stderrText.find("executable stack"), std::string::npos) << linkRes.stderrText;

    const ProcResult runRes = runCommand({linkedBin.string()});
    ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "42 125 0 29 2 stria-elf64-ok 270\n");

    // Verify negative CLI combinations fail closed cleanly for both build-native and build.
    const auto badOut = guard.path() / "bad.a";
    const ProcResult badTarget = runCommand({selfHost->native.string(), "build-native", pkgDir.string(), "--target",
                                             "wasm32", "--emit-staticlib", "-o", badOut.string()});
    EXPECT_NE(badTarget.exitCode, 0);
    EXPECT_NE(badTarget.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos) << badTarget.stderrText;
    EXPECT_FALSE(std::filesystem::exists(badOut));

    const ProcResult badBoth =
        runCommand({selfHost->native.string(), "build-native", pkgDir.string(), "--target", "x86_64-linux-elf",
                    "--emit-obj", "--emit-staticlib", "-o", badOut.string()});
    EXPECT_NE(badBoth.exitCode, 0);
    EXPECT_NE(badBoth.stderrText.find("cannot be combined"), std::string::npos) << badBoth.stderrText;
    EXPECT_FALSE(std::filesystem::exists(badOut));

    const ProcResult badBuildBackendC = runCommand({selfHost->native.string(), "build", pkgDir.string(), "--backend=c",
                                                    "--emit-staticlib", "-o", badOut.string()});
    EXPECT_NE(badBuildBackendC.exitCode, 0);
    EXPECT_NE(badBuildBackendC.stderrText.find("cannot be combined"), std::string::npos) << badBuildBackendC.stderrText;
    EXPECT_FALSE(std::filesystem::exists(badOut));

    const ProcResult badBuildKeepC =
        runCommand({selfHost->native.string(), "build", pkgDir.string(), "--target=x86_64-linux-elf",
                    "--emit-staticlib", "--keep-c", "-o", badOut.string()});
    EXPECT_NE(badBuildKeepC.exitCode, 0);
    EXPECT_NE(badBuildKeepC.stderrText.find("cannot be combined"), std::string::npos) << badBuildKeepC.stderrText;
    EXPECT_FALSE(std::filesystem::exists(badOut));

    const ProcResult badBuildWinTarget =
        runCommand({selfHost->native.string(), "build", pkgDir.string(), "--target=x86_64-windows-pe",
                    "--emit-staticlib", "-o", badOut.string()});
    EXPECT_NE(badBuildWinTarget.exitCode, 0);
    EXPECT_NE(badBuildWinTarget.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos)
        << badBuildWinTarget.stderrText;
    EXPECT_FALSE(std::filesystem::exists(badOut));
}

TEST(NativeTargetsTest, Elf64CrossTargetObjectsAarch64AndFreeBsd)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_elf64_cross");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto pkgDir = guard.path() / "pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "stria.toml", kElfObjectLibManifest));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "helper.stria", kElfObjectHelperSource));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "lib.stria", R"(module elf_obj_lib

import helper

@extern("C")
fn c_scale_add(x: i32, y: i32) -> i32

@extern("C", symbol = "c_aliased_mul")
fn aliased_a(x: i32, y: i32) -> i32

@extern("C", symbol = "c_aliased_mul")
fn aliased_b(x: i32, y: i32) -> i32

fn local_double(v: i32) -> i32 {
    v * 2
}

pub fn compute_with_c(a: i32, b: i32) -> i32 needs Ffi {
    c_scale_add(local_double(a), helper.helper_bump(b)) + aliased_a(a, b) + aliased_b(b, a) + helper.compute_with_c(1)
}

pub fn banner_cstr() -> CStr {
    "cross-elf64-ok"
}
)"));

    struct TargetCase
    {
        const char* triple;
        uint16_t machine;
        uint8_t osabi;
        std::vector<uint32_t> relocTypes;
        const char* readelfMachine;
        const char* readelfOsAbi;
    };
    const std::vector<TargetCase> cases = {
        {"aarch64-linux-elf", 183U, 0U, {275U, 277U, 283U}, "AArch64", "UNIX - System V"},
        {"x86_64-freebsd-elf", 62U, 9U, {2U, 4U}, "Advanced Micro Devices X86-64", "UNIX - FreeBSD"},
        {"aarch64-freebsd-elf", 183U, 9U, {275U, 277U, 283U}, "AArch64", "UNIX - FreeBSD"},
    };

    for (const auto& tc : cases) {
        const auto objPath = guard.path() / (std::string(tc.triple) + ".o");
        ProcResult rObj;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            rObj = runCommand({selfHost->native.string(), "build-native", pkgDir.string(), "--target", tc.triple,
                               "--emit-obj", "-o", objPath.string()});
        }
        ASSERT_EQ(rObj.exitCode, 0) << tc.triple << " stderr:\n" << rObj.stderrText;
        EXPECT_TRUE(rObj.stderrText.empty()) << rObj.stderrText;

        ASSERT_NO_FATAL_FAILURE(verifyElf64RelocatableObject(
            objPath, tc.machine, tc.osabi, {"compute_with_c", "banner_cstr"}, {"c_scale_add", "c_aliased_mul"},
            {"local_double", "helper_bump", "compute_with_c"}, tc.relocTypes));

        if (StriaTest::hasExecutableInPath("readelf")) {
            const ProcResult re = runCommand({"readelf", "-W", "-h", "-S", "-s", "-r", objPath.string()});
            ASSERT_EQ(re.exitCode, 0) << tc.triple << " readelf stderr:\n" << re.stderrText;
            EXPECT_NE(re.stdoutText.find("REL (Relocatable file)"), std::string::npos) << re.stdoutText;
            EXPECT_NE(re.stdoutText.find(tc.readelfMachine), std::string::npos) << re.stdoutText;
            EXPECT_NE(re.stdoutText.find(tc.readelfOsAbi), std::string::npos) << re.stdoutText;
            EXPECT_NE(re.stdoutText.find(".note.GNU-stack"), std::string::npos) << re.stdoutText;
            if (tc.machine == 183U) {
                EXPECT_NE(re.stdoutText.find("R_AARCH64_CALL26"), std::string::npos) << re.stdoutText;
                EXPECT_NE(re.stdoutText.find("R_AARCH64_ADR_PREL_PG_HI"), std::string::npos) << re.stdoutText;
                EXPECT_NE(re.stdoutText.find("R_AARCH64_ADD_ABS_LO12_N"), std::string::npos) << re.stdoutText;
            } else {
                EXPECT_NE(re.stdoutText.find("R_X86_64_PLT32"), std::string::npos) << re.stdoutText;
                EXPECT_NE(re.stdoutText.find("R_X86_64_PC32"), std::string::npos) << re.stdoutText;
            }
        }

        if (tc.machine == 183U && StriaTest::hasExecutableInPath("aarch64-linux-gnu-objdump")) {
            const ProcResult dis = runCommand({"aarch64-linux-gnu-objdump", "-dr", objPath.string()});
            ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
            EXPECT_NE(dis.stdoutText.find("R_AARCH64_CALL26"), std::string::npos) << dis.stdoutText;
        } else if (tc.machine == 183U && StriaTest::hasExecutableInPath("llvm-objdump")) {
            const ProcResult dis = runCommand({"llvm-objdump", "-dr", objPath.string()});
            ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
            EXPECT_NE(dis.stdoutText.find("R_AARCH64_CALL26"), std::string::npos) << dis.stdoutText;
            EXPECT_NE(dis.stdoutText.find("R_AARCH64_ADR_PREL_PG_HI21"), std::string::npos) << dis.stdoutText;
            EXPECT_NE(dis.stdoutText.find("R_AARCH64_ADD_ABS_LO12_NC"), std::string::npos) << dis.stdoutText;
        }

        // Also verify --emit-staticlib emits a valid ar archive for every cross ELF target.
        const auto arPath = guard.path() / (std::string("lib_") + tc.triple + ".a");
        ProcResult rAr;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            rAr = runCommand({selfHost->native.string(), "build-native", pkgDir.string(), "--target", tc.triple,
                              "--emit-staticlib", "-o", arPath.string()});
        }
        ASSERT_EQ(rAr.exitCode, 0) << tc.triple << " staticlib stderr:\n" << rAr.stderrText;
        EXPECT_TRUE(rAr.stderrText.empty()) << rAr.stderrText;
        struct stat arSt{};
        ASSERT_EQ(::stat(arPath.c_str(), &arSt), 0);
        EXPECT_EQ(arSt.st_mode & S_IXUSR, 0U);
        std::string arBytes;
        ASSERT_TRUE(readBinaryFile(arPath, arBytes));
        ASSERT_GE(arBytes.size(), 8U);
        EXPECT_EQ(arBytes.substr(0, 8), "!<arch>\n");
    }
}
#endif

TEST(NativeTargetsTest, FreeBsdX64NativeSyscallAbiAndGetrandomNumber)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_freebsd_x64_sysabi");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Verify bootstrap x86-64 FreeBSD io.println holds (cur_ptr, rem_len) in callee-saved (rbx, r12).
    const auto bootSrc = guard.path() / "boot_print.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(bootSrc, R"(module boot_print

fn main() -> i32 {
    io.println("freebsd boot write")
    0
}
)"));
    const auto bootBin = guard.path() / "boot_print_freebsd";
    const ProcResult rBoot = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", bootSrc.string(),
                                         "--target=x86_64-freebsd-elf", "-o", bootBin.string()});
    ASSERT_EQ(rBoot.exitCode, 0) << rBoot.stderrText;
    EXPECT_TRUE(rBoot.stderrText.empty()) << rBoot.stderrText;

    std::string bootBytes;
    uint64_t bootOff = 0ULL;
    uint64_t bootEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(bootBin, 62U, bootBytes, bootOff, bootEnd));
    EXPECT_LE(bootBytes.size(), 16384U);
    ASSERT_GT(bootEnd, bootOff);
    ASSERT_LE(bootEnd, bootBytes.size());
    const std::string_view bootText(bootBytes.data() + bootOff, static_cast<size_t>(bootEnd - bootOff));

    // mov eax, 4; mov edi, 1; mov rsi, rbx; mov rdx, r12; syscall
    const std::initializer_list<uint8_t> kBootReloadWrite = {
        0xB8U, 0x04U, 0x00U, 0x00U, 0x00U, 0xBFU, 0x01U, 0x00U, 0x00U,
        0x00U, 0x48U, 0x89U, 0xDEU, 0x4CU, 0x89U, 0xE2U, 0x0FU, 0x05U,
    };
    // add rbx, rax; sub r12, rax
    const std::initializer_list<uint8_t> kBootAdvanceCalleeSaved = {
        0x48U, 0x01U, 0xC3U, 0x49U, 0x29U, 0xC4U,
    };
    // Former clobbered advance: add rsi, rax; sub r8, rax
    const std::initializer_list<uint8_t> kOldClobberedWriteAdvance = {
        0x48U, 0x01U, 0xC6U, 0x49U, 0x29U, 0xC0U,
    };
    EXPECT_EQ(countByteSeq(bootText, kBootReloadWrite), 1U);
    EXPECT_EQ(countByteSeq(bootText, kBootAdvanceCalleeSaved), 1U);
    EXPECT_EQ(countByteSeq(bootText, kOldClobberedWriteAdvance), 0U);

    // 2. Verify self-hosted x86-64 FreeBSD rt_write_all and rt_os_entropy preserve loop state and use
    // SYS_getrandom=563.
    const auto selfSrc = guard.path() / "self_freebsd_abi.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(selfSrc, R"(module self_freebsd_abi

import std/rand as rand

fn main() -> i32 needs Alloc, Rng {
    io.println("freebsd selfhost write")
    var buf = Vec.[u8].with_capacity(320usize)
    Vec.resize(inout buf, 320usize, 0u8)
    var sl = Vec.as_mut_slice(inout buf)
    let ok = rand.fill_os_entropy(inout sl)
    let r = Rng.next_u64()
    if ok and (r != 0u64) {
        io.println("entropy ok")
    }
    0
}
)"));
    const auto selfBin = guard.path() / "self_freebsd_abi_bin";
    const ProcResult rSelf = runCommand({STRIA_SELFHOST_BIN_PATH, "build-native", selfSrc.string(),
                                         "--target=x86_64-freebsd-elf", "-o", selfBin.string()});
    ASSERT_EQ(rSelf.exitCode, 0) << rSelf.stderrText;
    EXPECT_TRUE(rSelf.stderrText.empty()) << rSelf.stderrText;

    std::string selfBytes;
    uint64_t selfOff = 0ULL;
    uint64_t selfEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(selfBin, 62U, selfBytes, selfOff, selfEnd));
    ASSERT_GT(selfEnd, selfOff);
    ASSERT_LE(selfEnd, selfBytes.size());
    const std::string_view selfText(selfBytes.data() + selfOff, static_cast<size_t>(selfEnd - selfOff));

    // rt_write_all reload: mov rdi, rbx; mov rsi, r12; mov rdx, r13; mov eax, 4; syscall
    const std::initializer_list<uint8_t> kRtWriteReload = {
        0x48U, 0x89U, 0xDFU, 0x4CU, 0x89U, 0xE6U, 0x4CU, 0x89U, 0xEAU, 0xB8U, 0x04U, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U,
    };
    // rt_write_all advance: add r12, rax; sub r13, rax
    const std::initializer_list<uint8_t> kRtWriteAdvance = {
        0x49U, 0x01U, 0xC4U, 0x49U, 0x29U, 0xC5U,
    };
    // rt_os_entropy reload: mov rdi, rbx; xor edx, edx; mov eax, 563 (0x233); syscall
    const std::initializer_list<uint8_t> kRtGetrandom563 = {
        0x48U, 0x89U, 0xDFU, 0x31U, 0xD2U, 0xB8U, 0x33U, 0x02U, 0x00U, 0x00U, 0x0FU, 0x05U,
    };
    // rt_os_entropy advance: add r13, rax; add rbx, rax
    const std::initializer_list<uint8_t> kRtEntropyAdvance = {
        0x49U, 0x01U, 0xC5U, 0x48U, 0x01U, 0xC3U,
    };
    // Wrong syscall number 571 (0x23b, SYS_shm_open2): mov eax, 571; syscall
    const std::initializer_list<uint8_t> kWrongGetrandom571 = {
        0xB8U, 0x3BU, 0x02U, 0x00U, 0x00U, 0x0FU, 0x05U,
    };
    // Former clobbered entropy advance: add r10, rax; add r8, rax
    const std::initializer_list<uint8_t> kOldClobberedEntropyAdvance = {
        0x49U, 0x01U, 0xC2U, 0x49U, 0x01U, 0xC0U,
    };

    EXPECT_EQ(countByteSeq(selfText, kRtWriteReload), 1U);
    EXPECT_EQ(countByteSeq(selfText, kRtWriteAdvance), 1U);
    EXPECT_EQ(countByteSeq(selfText, kOldClobberedWriteAdvance), 0U);
    EXPECT_EQ(countByteSeq(selfText, kRtGetrandom563), 1U);
    EXPECT_EQ(countByteSeq(selfText, kRtEntropyAdvance), 1U);
    EXPECT_EQ(countByteSeq(selfText, kWrongGetrandom571), 0U);
    EXPECT_EQ(countByteSeq(selfText, kOldClobberedEntropyAdvance), 0U);

    // 3. Verify tiny FreeBSD ELF64 stays within the 16 KiB size budget.
    const auto tinySrc = guard.path() / "tiny_freebsd.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(tinySrc, "module tiny_freebsd\nfn main() -> i32 { 0 }\n"));
    const auto tinyBin = guard.path() / "tiny_freebsd_bin";
    const ProcResult rTiny = runCommand({STRIA_SELFHOST_BIN_PATH, "build-native", tinySrc.string(),
                                         "--target=x86_64-freebsd-elf", "-o", tinyBin.string()});
    ASSERT_EQ(rTiny.exitCode, 0) << rTiny.stderrText;
    std::string tinyBytes;
    uint64_t tinyOff = 0ULL;
    uint64_t tinyEnd = 0ULL;
    ASSERT_NO_FATAL_FAILURE(verifyFreeBsdElf64(tinyBin, 62U, tinyBytes, tinyOff, tinyEnd));
    EXPECT_LE(tinyBytes.size(), 16384U);
}

#if defined(__FreeBSD__) && defined(__x86_64__)
TEST(NativeTargetsTest, FreeBsdX64NativeRuntimeExecution)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_freebsd_x64_exec");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Bootstrap x86-64 FreeBSD ELF64 executes io.println cleanly.
    const auto bootSrc = guard.path() / "boot_exec.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(bootSrc, R"(module boot_exec

fn main() -> i32 {
    io.println("boot-line-1")
    io.println("boot-line-2")
    0
}
)"));
    const auto bootBin = guard.path() / "boot_exec_bin";
    const ProcResult rBootBuild = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", bootSrc.string(),
                                              "--target=x86_64-freebsd-elf", "-o", bootBin.string()});
    ASSERT_EQ(rBootBuild.exitCode, 0) << rBootBuild.stderrText;
    const ProcResult rBootRun = runCommand({bootBin.string()});
    ASSERT_EQ(rBootRun.exitCode, 0) << rBootRun.stderrText;
    EXPECT_EQ(rBootRun.stdoutText, "boot-line-1\nboot-line-2\n");

    // 2. Self-hosted x86-64 FreeBSD ELF64 exercises rt_write_all, multi-chunk rt_os_entropy, Rng, and std/os/freebsd.
    const auto selfSrc = guard.path() / "self_exec.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(selfSrc, R"(module self_exec

import std/os/freebsd as freebsd
import std/rand as rand

fn main() -> i32 needs Alloc, Rng {
    io.println("self-line-1")
    var msg = String.from_str("self-dyn-")
    String.push_str(inout msg, "ok")
    io.println(String.as_str(msg))

    // Request 320 bytes so rt_os_entropy loops across two 256-byte SYS_getrandom calls.
    var buf = Vec.[u8].with_capacity(320usize)
    Vec.resize(inout buf, 320usize, 0u8)
    var sl = Vec.as_mut_slice(inout buf)
    if !rand.fill_os_entropy(inout sl) {
        return 1
    }
    var head_or: u8 = 0u8
    for i in 0usize..256usize {
        head_or = head_or | buf[i]
    }
    var tail_or: u8 = 0u8
    for i in 256usize..320usize {
        tail_or = tail_or | buf[i]
    }
    if (head_or == 0u8) or (tail_or == 0u8) {
        return 2
    }

    let r1 = Rng.next_u64()
    let r2 = Rng.next_u64()
    let bounded = Rng.range_u64(100u64)
    if (r1 == r2) or (bounded >= 100u64) {
        return 3
    }

    let pid = freebsd.getpid()
    let mono = freebsd.clock_monotonic_ns()
    if (pid <= 0) or (mono <= 0i64) {
        return 4
    }

    io.println("freebsd-native-ok")
    0
}
)"));
    const auto selfBin = guard.path() / "self_exec_bin";
    const ProcResult rSelfBuild = runCommand({STRIA_SELFHOST_BIN_PATH, "build-native", selfSrc.string(),
                                              "--target=x86_64-freebsd-elf", "-o", selfBin.string()});
    ASSERT_EQ(rSelfBuild.exitCode, 0) << rSelfBuild.stderrText;
    const ProcResult rSelfRun = runCommand({selfBin.string()});
    ASSERT_EQ(rSelfRun.exitCode, 0) << rSelfRun.stderrText;
    EXPECT_EQ(rSelfRun.stdoutText, "self-line-1\nself-dyn-ok\nfreebsd-native-ok\n");
}
#endif

} // namespace NativeTargetsDetail
