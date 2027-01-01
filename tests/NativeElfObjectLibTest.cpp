// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "ObjectFormats.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <string_view>
#if defined(__linux__) && defined(__x86_64__)
#include <sys/stat.h>
#endif
#include <vector>

namespace NativeElfObjectLibDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

bool readBinaryFile(const std::filesystem::path& path, std::string& out)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    out.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return true;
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

uint32_t readBe32(std::string_view b, size_t off)
{
    return (static_cast<uint32_t>(static_cast<uint8_t>(b[off])) << 24U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 1U])) << 16U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 2U])) << 8U)
        | static_cast<uint32_t>(static_cast<uint8_t>(b[off + 3U]));
}

uint64_t readLe64(std::string_view b, size_t off)
{
    return static_cast<uint64_t>(readLe32(b, off)) | (static_cast<uint64_t>(readLe32(b, off + 4U)) << 32U);
}

std::string readCStringAt(std::string_view b, uint64_t baseOff, uint64_t tableSize, uint32_t nameOff)
{
    if (nameOff >= tableSize || baseOff > b.size() || tableSize > static_cast<uint64_t>(b.size()) - baseOff) {
        return {};
    }
    const char* p = b.data() + static_cast<size_t>(baseOff) + static_cast<size_t>(nameOff);
    return std::string(p, strnlen(p, static_cast<size_t>(tableSize - nameOff)));
}

bool parseArDecimalSize(std::string_view field, uint64_t& out)
{
    uint64_t val = 0ULL;
    bool sawDigit = false;
    for (char ch : field) {
        if (ch == ' ') {
            if (sawDigit) {
                break;
            }
            continue;
        }
        if (ch < '0' || ch > '9') {
            return false;
        }
        sawDigit = true;
        val = (val * 10ULL) + static_cast<uint64_t>(ch - '0');
    }
    if (!sawDigit) {
        return false;
    }
    out = val;
    return true;
}

#if defined(__linux__) && defined(__x86_64__)
void assertNotExecutable(const std::filesystem::path& path)
{
    struct stat st{};
    ASSERT_EQ(::stat(path.c_str(), &st), 0) << path;
    EXPECT_EQ(st.st_mode & S_IXUSR, 0U) << path;
}
#endif

void verifyElf64RelObjectBytes(std::string_view b, uint16_t expectedMachine, uint8_t expectedOsAbi,
                               const std::vector<std::string>& expectedDefinedGlobals,
                               const std::vector<std::string>& expectedUndefGlobals,
                               const std::vector<uint32_t>& expectedRelocTypes, uint64_t expectedDataSize = 0ULL,
                               uint64_t expectedBssSize = 0ULL)
{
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
    const uint64_t shTableBytes = static_cast<uint64_t>(shnum) * 64ULL;
    ASSERT_LE(shoff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(shTableBytes, static_cast<uint64_t>(b.size()) - shoff);

    const size_t shstrHdr = static_cast<size_t>(shoff) + (static_cast<size_t>(shstrndx) * 64U);
    const uint64_t shstrOff = readLe64(b, shstrHdr + 24U);
    const uint64_t shstrSize = readLe64(b, shstrHdr + 32U);
    ASSERT_LE(shstrOff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(shstrSize, static_cast<uint64_t>(b.size()) - shstrOff);

    bool sawText = false;
    bool sawNoteGnuStack = false;
    bool sawData = false;
    bool sawBss = false;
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
        if (shType != 0U && shType != 8U) {
            ASSERT_LE(shOffset, static_cast<uint64_t>(b.size()));
            ASSERT_LE(shSize, static_cast<uint64_t>(b.size()) - shOffset);
        }
        const std::string name = readCStringAt(b, shstrOff, shstrSize, shName);
        if (name == ".text") {
            sawText = true;
            textIdx = i;
            EXPECT_EQ(shType, 1U);
            EXPECT_EQ(shFlags, 6ULL);
        } else if (name == ".data") {
            sawData = true;
            EXPECT_EQ(shType, 1U);
            EXPECT_EQ(shFlags, 3ULL);
            EXPECT_EQ(shAlign, 8ULL);
            EXPECT_EQ(shOffset % 8ULL, 0ULL);
            if (expectedDataSize > 0ULL) {
                EXPECT_EQ(shSize, expectedDataSize);
            }
        } else if (name == ".bss") {
            sawBss = true;
            EXPECT_EQ(shType, 8U);
            EXPECT_EQ(shFlags, 3ULL);
            EXPECT_EQ(shAlign, 8ULL);
            EXPECT_EQ(shOffset % 8ULL, 0ULL);
            if (expectedBssSize > 0ULL) {
                EXPECT_EQ(shSize, expectedBssSize);
            }
        } else if (name == ".note.GNU-stack") {
            sawNoteGnuStack = true;
            EXPECT_EQ(shType, 1U);
            EXPECT_EQ(shFlags, 0ULL);
            EXPECT_EQ(shSize, 0ULL);
        } else if (name == ".symtab") {
            symtabIdx = i;
            symtabOff = shOffset;
            symtabSize = shSize;
            symtabLink = shLink;
            symtabInfo = shInfo;
            EXPECT_EQ(shType, 2U);
            EXPECT_EQ(shEntsize, 24ULL);
        } else if (name == ".strtab") {
            strtabIdx = i;
            strtabOff = shOffset;
            strtabSize = shSize;
            EXPECT_EQ(shType, 3U);
        } else if (name == ".rela.text") {
            relaOff = shOffset;
            relaSize = shSize;
            relaLink = shLink;
            relaInfo = shInfo;
            EXPECT_EQ(shType, 4U);
            EXPECT_EQ(shEntsize, 24ULL);
        }
    }

    EXPECT_TRUE(sawText);
    EXPECT_TRUE(sawNoteGnuStack);
    if (expectedDataSize > 0ULL) {
        EXPECT_TRUE(sawData);
    }
    if (expectedBssSize > 0ULL) {
        EXPECT_TRUE(sawBss);
    }
    ASSERT_NE(symtabIdx, 0U);
    ASSERT_NE(strtabIdx, 0U);
    EXPECT_EQ(symtabLink, static_cast<uint32_t>(strtabIdx));
    ASSERT_EQ(symtabSize % 24ULL, 0ULL);
    ASSERT_LE(symtabOff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(symtabSize, static_cast<uint64_t>(b.size()) - symtabOff);
    ASSERT_LE(strtabOff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(strtabSize, static_cast<uint64_t>(b.size()) - strtabOff);

    const uint32_t symCount = static_cast<uint32_t>(symtabSize / 24ULL);
    ASSERT_LE(symtabInfo, symCount);
    ASSERT_GE(symtabInfo, 2U);

    std::vector<std::string> foundDefGlobals;
    std::vector<std::string> foundUndefGlobals;
    for (uint32_t si = 0U; si < symCount; ++si) {
        const size_t pos = static_cast<size_t>(symtabOff) + (static_cast<size_t>(si) * 24U);
        const uint32_t stName = readLe32(b, pos);
        const uint8_t bind = static_cast<uint8_t>(static_cast<uint8_t>(b[pos + 4U]) >> 4U);
        const uint16_t stShndx = readLe16(b, pos + 6U);
        if (si < symtabInfo) {
            EXPECT_EQ(bind, 0U);
        } else {
            EXPECT_EQ(bind, 1U);
        }
        if (stName != 0U && bind == 1U) {
            const std::string symName = readCStringAt(b, strtabOff, strtabSize, stName);
            if (stShndx == 0U) {
                foundUndefGlobals.push_back(symName);
            } else {
                foundDefGlobals.push_back(symName);
            }
        }
    }

    auto hasSym = [](const std::vector<std::string>& v, const std::string& want) {
        for (const auto& s : v) {
            if (s == want) {
                return true;
            }
        }
        return false;
    };
    for (const auto& g : expectedDefinedGlobals) {
        EXPECT_TRUE(hasSym(foundDefGlobals, g)) << "missing defined global: " << g;
    }
    for (const auto& u : expectedUndefGlobals) {
        EXPECT_TRUE(hasSym(foundUndefGlobals, u)) << "missing undefined global: " << u;
    }

    if (!expectedRelocTypes.empty()) {
        ASSERT_GT(relaSize, 0ULL);
        ASSERT_EQ(relaSize % 24ULL, 0ULL);
        ASSERT_LE(relaOff, static_cast<uint64_t>(b.size()));
        ASSERT_LE(relaSize, static_cast<uint64_t>(b.size()) - relaOff);
        EXPECT_EQ(relaLink, static_cast<uint32_t>(symtabIdx));
        EXPECT_EQ(relaInfo, static_cast<uint32_t>(textIdx));
        std::vector<uint32_t> foundRTypes;
        const size_t nrel = static_cast<size_t>(relaSize / 24ULL);
        for (size_t ri = 0U; ri < nrel; ++ri) {
            const uint64_t rInfo = readLe64(b, static_cast<size_t>(relaOff) + (ri * 24U) + 8U);
            foundRTypes.push_back(static_cast<uint32_t>(rInfo & 0xFFFFFFFFULL));
        }
        for (const uint32_t wantType : expectedRelocTypes) {
            bool found = false;
            for (const uint32_t got : foundRTypes) {
                if (got == wantType) {
                    found = true;
                    break;
                }
            }
            EXPECT_TRUE(found) << "missing expected relocation type: " << wantType;
        }
    }
}

void verifyElf64RelObject(const std::filesystem::path& objPath, uint16_t expectedMachine, uint8_t expectedOsAbi,
                          const std::vector<std::string>& expectedDefinedGlobals,
                          const std::vector<std::string>& expectedUndefGlobals,
                          const std::vector<uint32_t>& expectedRelocTypes)
{
    std::string b;
    ASSERT_TRUE(readBinaryFile(objPath, b)) << objPath;
    ASSERT_NO_FATAL_FAILURE(verifyElf64RelObjectBytes(b, expectedMachine, expectedOsAbi, expectedDefinedGlobals,
                                                      expectedUndefGlobals, expectedRelocTypes));
}

void verifyArArchiveBytes(std::string_view b, uint16_t expectedMachine, uint8_t expectedOsAbi,
                          const std::vector<std::string>& expectedSymbols)
{
    ASSERT_GE(b.size(), 72U);
    EXPECT_EQ(b.substr(0U, 8U), "!<arch>\n");
    EXPECT_EQ(b[8U], '/');
    EXPECT_EQ(b[9U], ' ');
    EXPECT_EQ(b.substr(66U, 2U), "`\n");

    uint64_t symTabSize = 0ULL;
    ASSERT_TRUE(parseArDecimalSize(b.substr(56U, 10U), symTabSize));
    ASSERT_LE(symTabSize, static_cast<uint64_t>(b.size()) - 68ULL);
    ASSERT_GE(symTabSize, 4ULL);

    const uint32_t symCount = readBe32(b, 68U);
    ASSERT_GE(symCount, static_cast<uint32_t>(expectedSymbols.size()));
    const uint64_t offsetsBytes = 4ULL + (static_cast<uint64_t>(symCount) * 4ULL);
    ASSERT_LE(offsetsBytes, symTabSize);

    uint32_t firstMemberOff = 0U;
    for (uint32_t i = 0U; i < symCount; ++i) {
        const uint32_t off = readBe32(b, 72U + (static_cast<size_t>(i) * 4U));
        if (i == 0U) {
            firstMemberOff = off;
        } else {
            EXPECT_EQ(off, firstMemberOff);
        }
    }

    std::vector<std::string> foundSyms;
    size_t pos = static_cast<size_t>(68ULL + offsetsBytes);
    const size_t symTabEnd = static_cast<size_t>(68ULL + symTabSize);
    for (uint32_t i = 0U; i < symCount; ++i) {
        ASSERT_LT(pos, symTabEnd);
        const char* p = b.data() + pos;
        const size_t len = strnlen(p, symTabEnd - pos);
        ASSERT_LT(pos + len, symTabEnd);
        foundSyms.emplace_back(p, len);
        pos += len + 1U;
    }

    for (const auto& want : expectedSymbols) {
        bool found = false;
        for (const auto& got : foundSyms) {
            if (got == want) {
                found = true;
                break;
            }
        }
        EXPECT_TRUE(found) << "missing symbol in SysV '/' index: " << want;
    }

    if (symCount > 0U) {
        ASSERT_LE(static_cast<uint64_t>(firstMemberOff), static_cast<uint64_t>(b.size()));
        ASSERT_GE(static_cast<uint64_t>(b.size()) - static_cast<uint64_t>(firstMemberOff), 60ULL + 64ULL);
        EXPECT_EQ(b.substr(static_cast<size_t>(firstMemberOff) + 58U, 2U), "`\n");
        const size_t elfOff = static_cast<size_t>(firstMemberOff) + 60U;
        EXPECT_EQ(static_cast<uint8_t>(b[elfOff]), 0x7FU);
        EXPECT_EQ(b[elfOff + 1U], 'E');
        EXPECT_EQ(b[elfOff + 2U], 'L');
        EXPECT_EQ(b[elfOff + 3U], 'F');
        EXPECT_EQ(static_cast<uint8_t>(b[elfOff + 7U]), expectedOsAbi);
        EXPECT_EQ(readLe16(b, elfOff + 16U), 1U); // ET_REL
        EXPECT_EQ(readLe16(b, elfOff + 18U), expectedMachine);
    }
}

void verifyArArchive(const std::filesystem::path& arPath, uint16_t expectedMachine, uint8_t expectedOsAbi,
                     const std::vector<std::string>& expectedSymbols)
{
    std::string b;
    ASSERT_TRUE(readBinaryFile(arPath, b)) << arPath;
    ASSERT_NO_FATAL_FAILURE(verifyArArchiveBytes(b, expectedMachine, expectedOsAbi, expectedSymbols));
}

void verifyElf64SharedObjectBytes(std::string_view b, uint16_t expectedMachine, uint8_t expectedOsAbi,
                                  const std::vector<std::string>& expectedExports,
                                  const std::vector<std::string>& expectedImports,
                                  const std::vector<std::string>& forbiddenExports,
                                  std::string_view expectedSoname = "", uint64_t expectedDataSize = 0ULL,
                                  uint64_t expectedBssSize = 0ULL)
{
    ASSERT_GE(b.size(), 64U);
    EXPECT_EQ(static_cast<uint8_t>(b[0]), 0x7FU);
    EXPECT_EQ(b[1], 'E');
    EXPECT_EQ(b[2], 'L');
    EXPECT_EQ(b[3], 'F');
    EXPECT_EQ(static_cast<uint8_t>(b[4]), 2U); // ELFCLASS64
    EXPECT_EQ(static_cast<uint8_t>(b[5]), 1U); // ELFDATA2LSB
    EXPECT_EQ(static_cast<uint8_t>(b[6]), 1U); // EV_CURRENT
    EXPECT_EQ(static_cast<uint8_t>(b[7]), expectedOsAbi);
    EXPECT_EQ(readLe16(b, 16U), 3U); // ET_DYN
    EXPECT_EQ(readLe16(b, 18U), expectedMachine);
    EXPECT_EQ(readLe64(b, 24U), 0ULL); // e_entry == 0

    const uint64_t phoff = readLe64(b, 32U);
    const uint64_t shoff = readLe64(b, 40U);
    const uint16_t phentsize = readLe16(b, 54U);
    const uint16_t phnum = readLe16(b, 56U);
    const uint16_t shentsize = readLe16(b, 58U);
    const uint16_t shnum = readLe16(b, 60U);
    const uint16_t shstrndx = readLe16(b, 62U);
    EXPECT_EQ(phentsize, 56U);
    EXPECT_EQ(shentsize, 64U);
    EXPECT_EQ(phnum, expectedOsAbi == 9U ? 7U : 6U);
    const uint64_t phTableBytes = static_cast<uint64_t>(phnum) * 56ULL;
    const uint64_t shTableBytes = static_cast<uint64_t>(shnum) * 64ULL;
    ASSERT_LE(phoff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(phTableBytes, static_cast<uint64_t>(b.size()) - phoff);
    ASSERT_LE(shoff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(shTableBytes, static_cast<uint64_t>(b.size()) - shoff);
    ASSERT_LT(shstrndx, shnum);

    const uint64_t pageSize = (expectedMachine == 183U) ? 65536ULL : 4096ULL;
    bool sawRoLoad = false;
    bool sawRxLoad = false;
    bool sawRwLoad = false;
    bool sawDynamic = false;
    bool sawGnuStack = false;
    bool sawGnuRelro = false;
    bool sawNote = false;
    uint64_t dynOff = 0ULL;
    uint64_t dynSize = 0ULL;
    uint64_t rwLoadFilesz = 0ULL;
    uint64_t rwLoadMemsz = 0ULL;
    uint64_t relroVaddr = 0ULL;
    uint64_t relroMemsz = 0ULL;
    for (uint16_t i = 0; i < phnum; ++i) {
        const size_t ph = static_cast<size_t>(phoff) + (static_cast<size_t>(i) * 56U);
        const uint32_t pType = readLe32(b, ph);
        const uint32_t pFlags = readLe32(b, ph + 4U);
        const uint64_t pOffset = readLe64(b, ph + 8U);
        const uint64_t pVaddr = readLe64(b, ph + 16U);
        const uint64_t pFilesz = readLe64(b, ph + 32U);
        const uint64_t pMemsz = readLe64(b, ph + 40U);
        const uint64_t pAlign = readLe64(b, ph + 48U);
        if (pType == 1U) { // PT_LOAD
            EXPECT_TRUE(pFlags == 4U || pFlags == 5U || pFlags == 6U) << "unexpected PT_LOAD flags: " << pFlags;
            EXPECT_FALSE((pFlags & 1U) != 0U && (pFlags & 2U) != 0U) << "W^X violation in PT_LOAD";
            EXPECT_EQ(pOffset, pVaddr);
            EXPECT_EQ(pOffset % pageSize, pVaddr % pageSize);
            EXPECT_LE(pFilesz, pMemsz);
            ASSERT_LE(pFilesz, static_cast<uint64_t>(b.size()));
            EXPECT_LE(pOffset, static_cast<uint64_t>(b.size()) - pFilesz);
            EXPECT_EQ(pAlign, pageSize);
            if (pFlags == 4U) {
                sawRoLoad = true;
            } else if (pFlags == 5U) {
                sawRxLoad = true;
            } else if (pFlags == 6U) {
                sawRwLoad = true;
                rwLoadFilesz = pFilesz;
                rwLoadMemsz = pMemsz;
            }
        } else if (pType == 2U) { // PT_DYNAMIC
            sawDynamic = true;
            dynOff = pOffset;
            dynSize = pFilesz;
        } else if (pType == 4U) { // PT_NOTE
            sawNote = true;
        } else if (pType == 0x6474E551U) { // PT_GNU_STACK
            sawGnuStack = true;
            EXPECT_EQ(pFlags, 6U); // PF_R | PF_W (non-executable stack)
        } else if (pType == 0x6474E552U) { // PT_GNU_RELRO
            sawGnuRelro = true;
            relroVaddr = pVaddr;
            relroMemsz = pMemsz;
        }
    }
    EXPECT_TRUE(sawRoLoad);
    EXPECT_TRUE(sawRxLoad);
    EXPECT_TRUE(sawRwLoad);
    EXPECT_TRUE(sawDynamic);
    EXPECT_TRUE(sawGnuStack);
    EXPECT_TRUE(sawGnuRelro);
    EXPECT_EQ(sawNote, expectedOsAbi == 9U);
    EXPECT_GE(rwLoadMemsz, rwLoadFilesz + expectedBssSize);

    // Inspect PT_DYNAMIC tags with overflow-safe bounds checks.
    ASSERT_LE(dynOff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(dynSize, static_cast<uint64_t>(b.size()) - dynOff);
    bool sawDtHash = false;
    bool sawDtStrtab = false;
    bool sawDtSymtab = false;
    bool sawDtStrsz = false;
    bool sawDtSyment = false;
    bool sawDtRela = false;
    bool sawDtRelasz = false;
    bool sawDtRelaent = false;
    bool sawDtFlagsBindNow = false;
    bool sawDtFlags1Now = false;
    bool sawDtSoname = false;
    uint32_t dtSonameOff = 0U;
    for (uint64_t off = 0ULL; off + 16ULL <= dynSize; off += 16ULL) {
        const uint64_t tag = readLe64(b, static_cast<size_t>(dynOff + off));
        const uint64_t val = readLe64(b, static_cast<size_t>(dynOff + off + 8ULL));
        if (tag == 0ULL) {
            break;
        }
        if (tag == 4ULL) {
            sawDtHash = true;
        } else if (tag == 5ULL) {
            sawDtStrtab = true;
        } else if (tag == 6ULL) {
            sawDtSymtab = true;
        } else if (tag == 10ULL) {
            sawDtStrsz = true;
        } else if (tag == 11ULL) {
            sawDtSyment = (val == 24ULL);
        } else if (tag == 7ULL) {
            sawDtRela = true;
        } else if (tag == 8ULL) {
            sawDtRelasz = (val > 0ULL);
        } else if (tag == 9ULL) {
            sawDtRelaent = (val == 24ULL);
        } else if (tag == 14ULL) { // DT_SONAME
            sawDtSoname = true;
            dtSonameOff = static_cast<uint32_t>(val);
        } else if (tag == 30ULL) { // DT_FLAGS
            sawDtFlagsBindNow = ((val & 0x8ULL) != 0ULL); // DF_BIND_NOW
        } else if (tag == 0x6FFFFFFBULL) { // DT_FLAGS_1
            sawDtFlags1Now = ((val & 0x1ULL) != 0ULL); // DF_1_NOW
        }
    }
    EXPECT_TRUE(sawDtHash);
    EXPECT_TRUE(sawDtStrtab);
    EXPECT_TRUE(sawDtSymtab);
    EXPECT_TRUE(sawDtStrsz);
    EXPECT_TRUE(sawDtSyment);
    EXPECT_TRUE(sawDtFlagsBindNow);
    EXPECT_TRUE(sawDtFlags1Now);
    if (!expectedImports.empty()) {
        EXPECT_TRUE(sawDtRela);
        EXPECT_TRUE(sawDtRelasz);
        EXPECT_TRUE(sawDtRelaent);
    } else {
        EXPECT_FALSE(sawDtRela);
        EXPECT_FALSE(sawDtRelasz);
        EXPECT_FALSE(sawDtRelaent);
    }

    // Inspect section headers, alignment invariants, .dynsym, and .dynstr.
    const size_t shstrHdr = static_cast<size_t>(shoff) + (static_cast<size_t>(shstrndx) * 64U);
    const uint64_t shstrOff = readLe64(b, shstrHdr + 24U);
    const uint64_t shstrSize = readLe64(b, shstrHdr + 32U);
    ASSERT_LE(shstrOff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(shstrSize, static_cast<uint64_t>(b.size()) - shstrOff);

    uint64_t dynsymOff = 0ULL;
    uint64_t dynsymSize = 0ULL;
    uint64_t dynstrOff = 0ULL;
    uint64_t dynstrSize = 0ULL;
    uint64_t relaDynOff = 0ULL;
    uint64_t relaDynSize = 0ULL;
    uint64_t dynamicSecAddr = 0ULL;
    uint64_t dynamicSecSize = 0ULL;
    uint64_t gotSecAddr = 0ULL;
    uint64_t gotSecSize = 0ULL;
    bool sawHashSec = false;
    bool sawPltSec = false;
    bool sawGotSec = false;
    bool sawDataSec = false;
    bool sawBssSec = false;
    for (uint16_t i = 0; i < shnum; ++i) {
        const size_t sh = static_cast<size_t>(shoff) + (static_cast<size_t>(i) * 64U);
        const uint32_t shName = readLe32(b, sh);
        const uint32_t shType = readLe32(b, sh + 4U);
        const uint64_t shFlags = readLe64(b, sh + 8U);
        const uint64_t shAddr = readLe64(b, sh + 16U);
        const uint64_t shOffset = readLe64(b, sh + 24U);
        const uint64_t shSize = readLe64(b, sh + 32U);
        const uint64_t shAlign = readLe64(b, sh + 48U);
        if ((shFlags & 2ULL) != 0ULL && shAlign > 0ULL) {
            EXPECT_EQ(shAddr, shOffset);
            EXPECT_EQ(shAddr % shAlign, 0ULL);
        }
        if (shType != 0U && shType != 8U) {
            ASSERT_LE(shOffset, static_cast<uint64_t>(b.size()));
            ASSERT_LE(shSize, static_cast<uint64_t>(b.size()) - shOffset);
        }
        const std::string name = readCStringAt(b, shstrOff, shstrSize, shName);
        if (name == ".dynsym") {
            dynsymOff = shOffset;
            dynsymSize = shSize;
        } else if (name == ".dynstr") {
            dynstrOff = shOffset;
            dynstrSize = shSize;
        } else if (name == ".rela.dyn") {
            relaDynOff = shOffset;
            relaDynSize = shSize;
        } else if (name == ".hash") {
            sawHashSec = true;
        } else if (name == ".plt") {
            sawPltSec = true;
        } else if (name == ".dynamic") {
            dynamicSecAddr = shAddr;
            dynamicSecSize = shSize;
        } else if (name == ".got") {
            sawGotSec = true;
            gotSecAddr = shAddr;
            gotSecSize = shSize;
        } else if (name == ".data") {
            sawDataSec = true;
            EXPECT_EQ(shType, 1U);
            EXPECT_EQ(shAddr % 8ULL, 0ULL);
            if (expectedDataSize > 0ULL) {
                EXPECT_EQ(shSize, expectedDataSize);
            }
        } else if (name == ".bss") {
            sawBssSec = true;
            EXPECT_EQ(shType, 8U);
            EXPECT_EQ(shAddr, shOffset);
            EXPECT_EQ(shAddr % 8ULL, 0ULL);
            EXPECT_EQ(shAlign, 8ULL);
            if (expectedBssSize > 0ULL) {
                EXPECT_EQ(shSize, expectedBssSize);
            }
        }
    }
    EXPECT_TRUE(sawHashSec);
    if (expectedDataSize > 0ULL) {
        EXPECT_TRUE(sawDataSec);
    }
    if (expectedBssSize > 0ULL) {
        EXPECT_TRUE(sawBssSec);
    }
    ASSERT_GT(dynsymSize, 0ULL);
    ASSERT_EQ(dynsymSize % 24ULL, 0ULL);
    ASSERT_LE(dynsymOff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(dynsymSize, static_cast<uint64_t>(b.size()) - dynsymOff);
    ASSERT_GT(dynstrSize, 0ULL);
    ASSERT_LE(dynstrOff, static_cast<uint64_t>(b.size()));
    ASSERT_LE(dynstrSize, static_cast<uint64_t>(b.size()) - dynstrOff);

    // Full RELRO must cover .dynamic and (when present) .got.
    EXPECT_GE(dynamicSecAddr, relroVaddr);
    EXPECT_LE(dynamicSecAddr + dynamicSecSize, relroVaddr + relroMemsz);
    if (!expectedImports.empty()) {
        EXPECT_TRUE(sawPltSec);
        EXPECT_TRUE(sawGotSec);
        EXPECT_GE(gotSecAddr, relroVaddr);
        EXPECT_LE(gotSecAddr + gotSecSize, relroVaddr + relroMemsz);
        ASSERT_EQ(relaDynSize, static_cast<uint64_t>(expectedImports.size()) * 24ULL);
        ASSERT_LE(relaDynOff, static_cast<uint64_t>(b.size()));
        ASSERT_LE(relaDynSize, static_cast<uint64_t>(b.size()) - relaDynOff);
        const uint32_t expectedGlobDat = (expectedMachine == 183U) ? 1025U : 6U;
        for (size_t ri = 0U; ri < expectedImports.size(); ++ri) {
            const uint64_t rInfo = readLe64(b, static_cast<size_t>(relaDynOff) + (ri * 24U) + 8U);
            EXPECT_EQ(static_cast<uint32_t>(rInfo & 0xFFFFFFFFULL), expectedGlobDat);
        }
    } else {
        EXPECT_FALSE(sawPltSec);
        EXPECT_FALSE(sawGotSec);
        EXPECT_EQ(relaDynSize, 0ULL);
    }

    if (!expectedSoname.empty()) {
        EXPECT_TRUE(sawDtSoname);
        EXPECT_EQ(readCStringAt(b, dynstrOff, dynstrSize, dtSonameOff), expectedSoname);
    } else {
        EXPECT_FALSE(sawDtSoname);
    }

    std::vector<std::string> foundExports;
    std::vector<std::string> foundImports;
    const size_t nsyms = static_cast<size_t>(dynsymSize / 24ULL);
    for (size_t si = 1U; si < nsyms; ++si) {
        const size_t pos = static_cast<size_t>(dynsymOff) + (si * 24U);
        const uint32_t stName = readLe32(b, pos);
        const uint16_t stShndx = readLe16(b, pos + 6U);
        const std::string name = readCStringAt(b, dynstrOff, dynstrSize, stName);
        if (stShndx == 0U) {
            foundImports.push_back(name);
        } else {
            foundExports.push_back(name);
        }
    }
    auto contains = [](const std::vector<std::string>& v, const std::string& want) {
        for (const auto& s : v) {
            if (s == want) {
                return true;
            }
        }
        return false;
    };
    for (const auto& e : expectedExports) {
        EXPECT_TRUE(contains(foundExports, e)) << "missing .dynsym export: " << e;
    }
    for (const auto& imp : expectedImports) {
        EXPECT_TRUE(contains(foundImports, imp)) << "missing .dynsym import: " << imp;
    }
    for (const auto& forb : forbiddenExports) {
        EXPECT_FALSE(contains(foundExports, forb)) << "local symbol leaked into .dynsym: " << forb;
    }
}

void verifyElf64SharedObject(const std::filesystem::path& soPath, uint16_t expectedMachine, uint8_t expectedOsAbi,
                             const std::vector<std::string>& expectedExports,
                             const std::vector<std::string>& expectedImports,
                             const std::vector<std::string>& forbiddenExports, std::string_view expectedSoname = "")
{
    std::string b;
    ASSERT_TRUE(readBinaryFile(soPath, b)) << soPath;
    ASSERT_NO_FATAL_FAILURE(verifyElf64SharedObjectBytes(b, expectedMachine, expectedOsAbi, expectedExports,
                                                         expectedImports, forbiddenExports, expectedSoname));
}

constexpr std::string_view kRichLibManifest = R"([package]
name = "elf_rich_lib"
version = "0.1.0"
edition = "2026"
entry = "src/lib.stria"
ffi_modules = ["elf_rich_lib"]
)";

constexpr std::string_view kRichHelperSource = R"(module helper

pub fn helper_bump(x: i32) -> i32 {
    x + 1
}

pub fn helper_add_hundred(x: i32) -> i32 {
    x + 100
}
)";

constexpr std::string_view kRichLibSource = R"(module elf_rich_lib

import helper

@extern("C")
fn c_scale_add(x: i32, y: i32) -> i32

@extern("C", symbol = "c_aliased_mul")
fn aliased_a(x: i32, y: i32) -> i32

@extern("C", symbol = "c_aliased_mul")
fn aliased_b(x: i32, y: i32) -> i32

@extern("C")
fn c_dirty_false() -> bool

@extern("C")
fn c_check_banner(s: CStr) -> i32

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
    aliased_a(a, b) + aliased_b(b, a) + helper.helper_add_hundred(1)
}

pub fn check_dirty_bool() -> i32 needs Ffi {
    if c_dirty_false() { 1 } else { 0 }
}

pub fn apply_cb(cb: CFn[fn(i32, i32) -> i32], x: i32, y: i32) -> i32 needs Ffi {
    cb(local_double(x), y + 3) + 5
}

pub fn bump_acc(inout acc: Acc, delta: i32) -> i32 {
    acc.sum = acc.sum + delta
    acc.count = acc.count + 1
    acc.sum
}

pub fn verify_banner() -> i32 needs Ffi {
    c_check_banner("stria-elf64-parity")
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

#if defined(__linux__) && defined(__x86_64__)
constexpr std::string_view kPureSharedSource = R"(module pure_so

fn internal_triple(x: i32) -> i32 {
    x * 3
}

pub fn pure_compute(a: i32, b: i32) -> i32 {
    internal_triple(a) + b
}

pub fn pure_apply_cb(cb: CFn[fn(i32, i32) -> i32], x: i32, y: i32) -> i32 needs Ffi {
    cb(internal_triple(x), y)
}

pub fn pure_banner_checksum() -> i32 {
    let s: Str = "pure-stria-so"
    var acc: i32 = i32.trunc(Slice.len(s))
    for i in 0usize..Slice.len(s) {
        acc = acc + i32.from(s[i])
    }
    acc
}
)";
#endif

constexpr std::string_view kAarch64PruningSource = R"(module a64_prune

fn dead_nine_params(a1: i32, a2: i32, a3: i32, a4: i32, a5: i32, a6: i32, a7: i32, a8: i32, a9: i32) -> i32 {
    a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9
}

fn live_helper(v: i32) -> i32 {
    v + 11
}

pub fn keep_me(x: i32) -> i32 {
    live_helper(x) * 2
}
)";

constexpr std::string_view kPrivateOnlySource = R"(module priv_only

fn hidden_a(x: i32) -> i32 {
    x + 1
}

fn hidden_b(x: i32) -> i32 {
    hidden_a(x) * 2
}
)";

TEST(NativeElfObjectLibTest, DirectObjectFormatsElf64RelArchiveAndSharedLib)
{
    Stria::ObjectPayload x64Payload;
    // lea rax, [rip + disp32] (7 bytes), call rel32 (5 bytes), ret (1 byte)
    x64Payload.text = {0x48U, 0x8DU, 0x05U, 0x78U, 0x56U, 0x34U, 0x12U, 0xE8U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xC3U};
    x64Payload.rodata = {'h', 'i', '-', 'e', 'l', 'f', '\0'};
    // 4-byte .data followed by 64-byte .bss exercises 8-byte .bss alignment padding.
    x64Payload.data = {0x11U, 0x22U, 0x33U, 0x44U};
    x64Payload.bssSize = 64ULL;
    x64Payload.symbols = {
        Stria::ObjectSymbol{"exported_fn", Stria::ObjSection::Text, 0ULL, 13ULL, true, true},
        Stria::ObjectSymbol{"local_helper", Stria::ObjSection::Text, 12ULL, 1ULL, false, true},
        Stria::ObjectSymbol{"ext_c_fn", Stria::ObjSection::Undef, 0ULL, 0ULL, true, false},
        Stria::ObjectSymbol{"mut_global", Stria::ObjSection::Data, 0ULL, 4ULL, true, false},
        Stria::ObjectSymbol{"zero_global", Stria::ObjSection::Bss, 0ULL, 64ULL, false, false},
    };
    x64Payload.relocs = {
        Stria::ObjectReloc{3ULL, Stria::ObjRelocKind::X86_64_PC32, Stria::ObjSection::Rodata,
                           Stria::kObjRelocSectionSym, -4},
        Stria::ObjectReloc{8ULL, Stria::ObjRelocKind::X86_64_PLT32, Stria::ObjSection::Undef, 2U, -4},
    };

    const auto x64Obj = Stria::buildElf64Object(x64Payload, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV);
    ASSERT_TRUE(x64Obj.has_value()) << x64Obj.error();
    const std::string_view xv(reinterpret_cast<const char*>(x64Obj->data()), x64Obj->size());
    ASSERT_GE(xv.size(), 64U);
    // Sections: null, .text, .rodata, .data, .bss, .rela.text, .note.GNU-stack, .symtab, .strtab, .shstrtab = 10.
    EXPECT_EQ(readLe16(xv, 60U), 10U);
    ASSERT_NO_FATAL_FAILURE(
        verifyElf64RelObjectBytes(xv, 62U, 0U, {"exported_fn", "mut_global"}, {"ext_c_fn"}, {2U, 4U}, 4ULL, 64ULL));

    // Exported symbols include defined globals only (not local or UNDEF).
    const auto exported = Stria::collectExportedSymbols(x64Payload);
    ASSERT_EQ(exported.size(), 2U);
    EXPECT_EQ(exported[0], "exported_fn");
    EXPECT_EQ(exported[1], "mut_global");

    // Archive encodes deterministic SysV '/' symbol table and long member names via '//'.
    const auto ar1 = Stria::buildArArchive("very_long_member_name.o", *x64Obj, exported);
    const auto ar2 = Stria::buildArArchive("very_long_member_name.o", *x64Obj, exported);
    ASSERT_TRUE(ar1.has_value()) << ar1.error();
    ASSERT_TRUE(ar2.has_value()) << ar2.error();
    EXPECT_EQ(*ar1, *ar2);
    const std::string_view av(reinterpret_cast<const char*>(ar1->data()), ar1->size());
    ASSERT_NO_FATAL_FAILURE(verifyArArchiveBytes(av, 62U, 0U, {"exported_fn", "mut_global"}));

    // Shared library builds cleanly for Linux and FreeBSD x86-64 with SONAME, Full RELRO, and aligned .bss.
    const auto soLinux =
        Stria::buildElf64SharedLibrary(x64Payload, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV, "libunit.so");
    ASSERT_TRUE(soLinux.has_value()) << soLinux.error();
    const std::string_view slv(reinterpret_cast<const char*>(soLinux->data()), soLinux->size());
    ASSERT_NO_FATAL_FAILURE(verifyElf64SharedObjectBytes(slv, 62U, 0U, {"exported_fn", "mut_global"}, {"ext_c_fn"},
                                                         {"local_helper", "zero_global"}, "libunit.so", 4ULL, 64ULL));

    const auto soFreeBsd =
        Stria::buildElf64SharedLibrary(x64Payload, Stria::ObjArch::X86_64, Stria::ElfOsAbi::FreeBsd, "");
    ASSERT_TRUE(soFreeBsd.has_value()) << soFreeBsd.error();
    const std::string_view sfv(reinterpret_cast<const char*>(soFreeBsd->data()), soFreeBsd->size());
    ASSERT_NO_FATAL_FAILURE(verifyElf64SharedObjectBytes(sfv, 62U, 9U, {"exported_fn", "mut_global"}, {"ext_c_fn"},
                                                         {"local_helper", "zero_global"}, "", 4ULL, 64ULL));

    // AArch64 shared library with ADRP/ADD/CALL26, PLT/GOT, and 8-byte aligned .bss after 4-byte .data.
    Stria::ObjectPayload armPayload;
    armPayload.text = {
        0x00U, 0x00U, 0x00U, 0x90U, // adrp x0, ...
        0x00U, 0x00U, 0x00U, 0x91U, // add x0, x0, #0
        0x00U, 0x00U, 0x00U, 0x94U, // bl ...
        0xC0U, 0x03U, 0x5FU, 0xD6U, // ret
    };
    armPayload.rodata = {'a', 'r', 'm', '\0'};
    armPayload.data = {0xAAU, 0xBBU, 0xCCU, 0xDDU};
    armPayload.bssSize = 24ULL;
    armPayload.symbols = {
        Stria::ObjectSymbol{"arm_fn", Stria::ObjSection::Text, 0ULL, 16ULL, true, true},
        Stria::ObjectSymbol{"arm_ext", Stria::ObjSection::Undef, 0ULL, 0ULL, true, false},
    };
    armPayload.relocs = {
        Stria::ObjectReloc{0ULL, Stria::ObjRelocKind::AArch64_ADR_PREL_PG_HI21, Stria::ObjSection::Rodata,
                           Stria::kObjRelocSectionSym, 0},
        Stria::ObjectReloc{4ULL, Stria::ObjRelocKind::AArch64_ADD_ABS_LO12_NC, Stria::ObjSection::Rodata,
                           Stria::kObjRelocSectionSym, 0},
        Stria::ObjectReloc{8ULL, Stria::ObjRelocKind::AArch64_CALL26, Stria::ObjSection::Undef, 1U, 0},
    };
    const auto armSoLinux = Stria::buildElf64SharedLibrary(armPayload, Stria::ObjArch::AArch64, Stria::ElfOsAbi::SysV);
    ASSERT_TRUE(armSoLinux.has_value()) << armSoLinux.error();
    const std::string_view alv(reinterpret_cast<const char*>(armSoLinux->data()), armSoLinux->size());
    ASSERT_NO_FATAL_FAILURE(verifyElf64SharedObjectBytes(alv, 183U, 0U, {"arm_fn"}, {"arm_ext"}, {}, "", 4ULL, 24ULL));

    const auto armSoFreeBsd =
        Stria::buildElf64SharedLibrary(armPayload, Stria::ObjArch::AArch64, Stria::ElfOsAbi::FreeBsd);
    ASSERT_TRUE(armSoFreeBsd.has_value()) << armSoFreeBsd.error();
    const std::string_view afv(reinterpret_cast<const char*>(armSoFreeBsd->data()), armSoFreeBsd->size());
    ASSERT_NO_FATAL_FAILURE(verifyElf64SharedObjectBytes(afv, 183U, 9U, {"arm_fn"}, {"arm_ext"}, {}, "", 4ULL, 24ULL));

    // Negative-path unit checks: non-PIC relocations, extreme signed addends, invalid symbols, arch/alignment, ar.
    Stria::ObjectPayload badPicX64;
    badPicX64.text.assign(16U, 0x90U);
    badPicX64.relocs = {
        Stria::ObjectReloc{0ULL, Stria::ObjRelocKind::X86_64_64, Stria::ObjSection::Text, Stria::kObjRelocSectionSym,
                           0},
    };
    EXPECT_FALSE(Stria::buildElf64SharedLibrary(badPicX64, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV).has_value());

    Stria::ObjectPayload badPicArm;
    badPicArm.text.assign(16U, 0x00U);
    badPicArm.relocs = {
        Stria::ObjectReloc{0ULL, Stria::ObjRelocKind::AArch64_ABS64, Stria::ObjSection::Text,
                           Stria::kObjRelocSectionSym, 0},
    };
    EXPECT_FALSE(Stria::buildElf64SharedLibrary(badPicArm, Stria::ObjArch::AArch64, Stria::ElfOsAbi::SysV).has_value());

    // Extreme INT64_MAX and INT64_MIN addends must fail closed without signed overflow.
    for (const int64_t extremeAddend : {std::numeric_limits<int64_t>::max(), std::numeric_limits<int64_t>::min()}) {
        Stria::ObjectPayload badX64Add;
        badX64Add.text.assign(16U, 0x90U);
        badX64Add.relocs = {
            Stria::ObjectReloc{0ULL, Stria::ObjRelocKind::X86_64_PC32, Stria::ObjSection::Text,
                               Stria::kObjRelocSectionSym, extremeAddend},
        };
        EXPECT_FALSE(
            Stria::buildElf64SharedLibrary(badX64Add, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV).has_value());

        Stria::ObjectPayload badArmAdd;
        badArmAdd.text = {0x00U, 0x00U, 0x00U, 0x94U, 0xC0U, 0x03U, 0x5FU, 0xD6U};
        badArmAdd.relocs = {
            Stria::ObjectReloc{0ULL, Stria::ObjRelocKind::AArch64_CALL26, Stria::ObjSection::Text,
                               Stria::kObjRelocSectionSym, extremeAddend},
        };
        EXPECT_FALSE(
            Stria::buildElf64SharedLibrary(badArmAdd, Stria::ObjArch::AArch64, Stria::ElfOsAbi::SysV).has_value());
    }

    // Duplicate global symbol names fail closed.
    Stria::ObjectPayload dupGlobal;
    dupGlobal.text = {0xC3U};
    dupGlobal.symbols = {
        Stria::ObjectSymbol{"dup_sym", Stria::ObjSection::Text, 0ULL, 1ULL, true, true},
        Stria::ObjectSymbol{"dup_sym", Stria::ObjSection::Text, 0ULL, 1ULL, true, true},
    };
    EXPECT_FALSE(Stria::buildElf64Object(dupGlobal, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV).has_value());
    EXPECT_FALSE(Stria::buildElf64SharedLibrary(dupGlobal, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV).has_value());

    // Undefined non-global symbol fails closed.
    Stria::ObjectPayload localUndef;
    localUndef.text = {0xC3U};
    localUndef.symbols = {
        Stria::ObjectSymbol{"bad_undef", Stria::ObjSection::Undef, 0ULL, 0ULL, false, false},
    };
    EXPECT_FALSE(Stria::buildElf64Object(localUndef, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV).has_value());
    EXPECT_FALSE(Stria::buildElf64SharedLibrary(localUndef, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV).has_value());

    // Architecture / relocation kind mismatch fails closed.
    Stria::ObjectPayload archMismatch;
    archMismatch.text.assign(8U, 0x00U);
    archMismatch.relocs = {
        Stria::ObjectReloc{0ULL, Stria::ObjRelocKind::X86_64_PC32, Stria::ObjSection::Text, Stria::kObjRelocSectionSym,
                           0},
    };
    EXPECT_FALSE(Stria::buildElf64Object(archMismatch, Stria::ObjArch::AArch64, Stria::ElfOsAbi::SysV).has_value());
    EXPECT_FALSE(
        Stria::buildElf64SharedLibrary(archMismatch, Stria::ObjArch::AArch64, Stria::ElfOsAbi::SysV).has_value());

    // Misaligned AArch64 relocation offset fails closed.
    Stria::ObjectPayload misalignedArm;
    misalignedArm.text.assign(8U, 0x00U);
    misalignedArm.relocs = {
        Stria::ObjectReloc{2ULL, Stria::ObjRelocKind::AArch64_CALL26, Stria::ObjSection::Text,
                           Stria::kObjRelocSectionSym, 0},
    };
    EXPECT_FALSE(Stria::buildElf64Object(misalignedArm, Stria::ObjArch::AArch64, Stria::ElfOsAbi::SysV).has_value());
    EXPECT_FALSE(
        Stria::buildElf64SharedLibrary(misalignedArm, Stria::ObjArch::AArch64, Stria::ElfOsAbi::SysV).has_value());

    // Empty .text fails closed.
    Stria::ObjectPayload emptyText;
    EXPECT_FALSE(Stria::buildElf64Object(emptyText, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV).has_value());
    EXPECT_FALSE(Stria::buildElf64SharedLibrary(emptyText, Stria::ObjArch::X86_64, Stria::ElfOsAbi::SysV).has_value());

    // Invalid ar member names and empty object payload fail closed.
    for (const char* badName : {"bad/slash.o", "bad\\back.o", ".", "..", "bad\x07.o", "bad\x7f.o"}) {
        EXPECT_FALSE(Stria::buildArArchive(badName, *x64Obj, exported).has_value()) << badName;
    }
    EXPECT_FALSE(Stria::buildArArchive("empty.o", std::vector<uint8_t>{}, exported).has_value());
}

#if defined(__linux__) && defined(__x86_64__)
TEST(NativeElfObjectLibTest, DualCompilerX86_64LinuxObjectArchiveAndSharedLibLiveExecution)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_elf_live_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const StriaTest::ScopedSetEnv xdgEnv("XDG_CACHE_HOME", (guard.path() / "xdg_cache").string());
    const StriaTest::ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");
    const StriaTest::ScopedSetEnv noCacheEnv("STRIA_NO_CACHE", "1");

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto pkgDir = guard.path() / "pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "stria.toml", kRichLibManifest));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "helper.stria", kRichHelperSource));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "lib.stria", kRichLibSource));

    const auto pureSrc = guard.path() / "pure_so.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(pureSrc, kPureSharedSource));

    constexpr std::string_view kLinkDriverC = R"(#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int32_t sum;
    int32_t count;
} Acc;

typedef int32_t (*CbFn)(int32_t, int32_t);

extern int32_t compute_with_c(int32_t a, int32_t b);
extern int32_t aliased_sum(int32_t a, int32_t b);
extern int32_t check_dirty_bool(void);
extern int32_t apply_cb(CbFn cb, int32_t x, int32_t y);
extern int32_t bump_acc(Acc* acc, int32_t delta);
extern int32_t verify_banner(void);
extern int32_t str_checksum(void);

int32_t c_scale_add(int32_t x, int32_t y) { return (x * 3) + y; }
int32_t c_aliased_mul(int32_t x, int32_t y) { return x * y; }
uint32_t c_dirty_false(void) { return 0x12345600U; }
int32_t c_check_banner(const char* s) { return strcmp(s, "stria-elf64-parity") == 0 ? 18 : -1; }
static int32_t host_cb(int32_t a, int32_t b) { return (a * 10) + b; }

int main(void)
{
    int32_t v = compute_with_c(5, 4);
    int32_t al = aliased_sum(3, 4);
    int32_t db = check_dirty_bool();
    int32_t cb = apply_cb(host_cb, 4, 6);
    Acc acc = {10, 1};
    int32_t s = bump_acc(&acc, 19);
    int32_t bn = verify_banner();
    int32_t ck = str_checksum();
    printf("%d %d %d %d %d %d %d %d\n", v, al, db, cb, s, acc.count, bn, ck);
    return 0;
}
)";

    constexpr std::string_view kDlopenDriverC = R"(#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int32_t sum;
    int32_t count;
} Acc;

typedef int32_t (*CbFn)(int32_t, int32_t);

int32_t c_scale_add(int32_t x, int32_t y) { return (x * 3) + y; }
int32_t c_aliased_mul(int32_t x, int32_t y) { return x * y; }
uint32_t c_dirty_false(void) { return 0x12345600U; }
int32_t c_check_banner(const char* s) { return strcmp(s, "stria-elf64-parity") == 0 ? 18 : -1; }
static int32_t host_cb(int32_t a, int32_t b) { return (a * 10) + b; }

int main(int argc, char** argv)
{
    if (argc < 2) {
        fprintf(stderr, "missing so path\n");
        return 2;
    }
    void* h = dlopen(argv[1], RTLD_NOW);
    if (!h) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 3;
    }
    int32_t (*fn_compute)(int32_t, int32_t) = NULL;
    int32_t (*fn_aliased)(int32_t, int32_t) = NULL;
    int32_t (*fn_dirty)(void) = NULL;
    int32_t (*fn_cb)(CbFn, int32_t, int32_t) = NULL;
    int32_t (*fn_bump)(Acc*, int32_t) = NULL;
    int32_t (*fn_banner)(void) = NULL;
    int32_t (*fn_ck)(void) = NULL;
    *(void**)(&fn_compute) = dlsym(h, "compute_with_c");
    *(void**)(&fn_aliased) = dlsym(h, "aliased_sum");
    *(void**)(&fn_dirty) = dlsym(h, "check_dirty_bool");
    *(void**)(&fn_cb) = dlsym(h, "apply_cb");
    *(void**)(&fn_bump) = dlsym(h, "bump_acc");
    *(void**)(&fn_banner) = dlsym(h, "verify_banner");
    *(void**)(&fn_ck) = dlsym(h, "str_checksum");
    if (!fn_compute || !fn_aliased || !fn_dirty || !fn_cb || !fn_bump || !fn_banner || !fn_ck) {
        fprintf(stderr, "dlsym failed: %s\n", dlerror());
        return 4;
    }
    if (dlsym(h, "local_double") != NULL) {
        fprintf(stderr, "local_double must not be exported\n");
        return 5;
    }
    int32_t v = fn_compute(5, 4);
    int32_t al = fn_aliased(3, 4);
    int32_t db = fn_dirty();
    int32_t cb = fn_cb(host_cb, 4, 6);
    Acc acc = {10, 1};
    int32_t s = fn_bump(&acc, 19);
    int32_t bn = fn_banner();
    int32_t ck = fn_ck();
    printf("%d %d %d %d %d %d %d %d\n", v, al, db, cb, s, acc.count, bn, ck);
    dlclose(h);
    return 0;
}
)";

    constexpr std::string_view kPureLinkDriverC = R"(#include <stdint.h>
#include <stdio.h>

typedef int32_t (*CbFn)(int32_t, int32_t);
extern int32_t pure_compute(int32_t a, int32_t b);
extern int32_t pure_apply_cb(CbFn cb, int32_t x, int32_t y);
extern int32_t pure_banner_checksum(void);
static int32_t add_cb(int32_t a, int32_t b) { return a + b; }

int main(void)
{
    printf("%d %d %d\n", pure_compute(7, 5), pure_apply_cb(add_cb, 4, 9), pure_banner_checksum());
    return 0;
}
)";

    const auto linkDriverPath = guard.path() / "driver.c";
    const auto dlopenDriverPath = guard.path() / "dlopen_driver.c";
    const auto pureDriverPath = guard.path() / "pure_driver.c";
    ASSERT_TRUE(StriaTest::writeTextFile(linkDriverPath, kLinkDriverC));
    ASSERT_TRUE(StriaTest::writeTextFile(dlopenDriverPath, kDlopenDriverC));
    ASSERT_TRUE(StriaTest::writeTextFile(pureDriverPath, kPureLinkDriverC));

    const auto dlopenHarnessBin = guard.path() / "dlopen_harness";
    const ProcResult buildDlopen = runCommand({compilers[0], "-std=c11", "-Wall", "-Wextra", "-Werror", "-rdynamic",
                                               dlopenDriverPath.string(), "-ldl", "-o", dlopenHarnessBin.string()});
    ASSERT_EQ(buildDlopen.exitCode, 0) << buildDlopen.stderrText;

    const std::string kExpectedOut = "42 125 0 94 29 2 18 270\n";
    const std::vector<std::pair<std::string, std::string>> striaBins = {
        {"bootstrap", STRIA_BOOTSTRAP_BIN_PATH},
        {"selfhost", selfHost->native.string()},
    };

    for (const auto& [label, striaBin] : striaBins) {
        SCOPED_TRACE(label);
        const auto subDir = guard.path() / label;
        std::filesystem::create_directories(subDir);

        // 1. Relocatable .o via build-native --emit-obj.
        const auto objPath = subDir / "libelf.o";
        ProcResult rObj;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            rObj = runCommand({striaBin, "build-native", pkgDir.string(), "--target", "x86_64-linux-elf", "--emit-obj",
                               "-o", objPath.string()});
        }
        ASSERT_EQ(rObj.exitCode, 0) << rObj.stderrText;
        EXPECT_TRUE(rObj.stderrText.empty()) << rObj.stderrText;
        ASSERT_NO_FATAL_FAILURE(assertNotExecutable(objPath));
        ASSERT_NO_FATAL_FAILURE(
            verifyElf64RelObject(objPath, 62U, 0U,
                                 {"compute_with_c", "aliased_sum", "check_dirty_bool", "apply_cb", "bump_acc",
                                  "verify_banner", "str_checksum"},
                                 {"c_scale_add", "c_aliased_mul", "c_dirty_false", "c_check_banner"}, {2U, 4U}));

        const auto binFromObj = subDir / "bin_from_obj";
        const ProcResult linkObj = runCommand({compilers[0], "-std=c11", "-Wall", "-Wextra", "-Werror",
                                               linkDriverPath.string(), objPath.string(), "-o", binFromObj.string()});
        ASSERT_EQ(linkObj.exitCode, 0) << linkObj.stderrText;
        EXPECT_EQ(linkObj.stderrText.find("executable stack"), std::string::npos) << linkObj.stderrText;
        const ProcResult runObj = runCommand({binFromObj.string()});
        ASSERT_EQ(runObj.exitCode, 0) << runObj.stderrText;
        EXPECT_EQ(runObj.stdoutText, kExpectedOut);

        // 2. Static archive .a via build-native --emit-staticlib (and determinism vs build).
        const auto arPath = subDir / "libelf.a";
        const auto arPath2 = subDir / "libelf_2.a";
        ProcResult rAr1;
        ProcResult rAr2;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            rAr1 = runCommand({striaBin, "build-native", pkgDir.string(), "--target", "x86_64-linux-elf",
                               "--emit-staticlib", "-o", arPath.string()});
            rAr2 = runCommand({striaBin, "build", pkgDir.string(), "--target=x86_64-linux-elf", "--emit-staticlib",
                               "-o", arPath2.string()});
        }
        ASSERT_EQ(rAr1.exitCode, 0) << rAr1.stderrText;
        ASSERT_EQ(rAr2.exitCode, 0) << rAr2.stderrText;
        ASSERT_NO_FATAL_FAILURE(assertNotExecutable(arPath));
        std::string arB1;
        std::string arB2;
        ASSERT_TRUE(readBinaryFile(arPath, arB1));
        ASSERT_TRUE(readBinaryFile(arPath2, arB2));
        EXPECT_EQ(arB1, arB2);
        ASSERT_NO_FATAL_FAILURE(verifyArArchiveBytes(arB1, 62U, 0U,
                                                     {"compute_with_c", "aliased_sum", "check_dirty_bool", "apply_cb",
                                                      "bump_acc", "verify_banner", "str_checksum"}));

        const auto binFromAr = subDir / "bin_from_ar";
        const ProcResult linkAr = runCommand({compilers[0], "-std=c11", "-Wall", "-Wextra", "-Werror",
                                              linkDriverPath.string(), arPath.string(), "-o", binFromAr.string()});
        ASSERT_EQ(linkAr.exitCode, 0) << linkAr.stderrText;
        const ProcResult runAr = runCommand({binFromAr.string()});
        ASSERT_EQ(runAr.exitCode, 0) << runAr.stderrText;
        EXPECT_EQ(runAr.stdoutText, kExpectedOut);

        // 3. Shared library .so (ET_DYN) with external C imports via --emit-sharedlib.
        const auto soPath = subDir / "libelf_rich.so";
        const auto soPath2 = subDir / "libelf_rich_2.so";
        ProcResult rSo1;
        ProcResult rSo2;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            rSo1 = runCommand({striaBin, "build-native", pkgDir.string(), "--target", "x86_64-linux-elf",
                               "--emit-sharedlib", "-o", soPath.string()});
            rSo2 = runCommand({striaBin, "build", pkgDir.string(), "--target=x86_64-linux-elf", "--emit-sharedlib",
                               "-o", soPath2.string()});
        }
        ASSERT_EQ(rSo1.exitCode, 0) << rSo1.stderrText;
        EXPECT_TRUE(rSo1.stderrText.empty()) << rSo1.stderrText;
        ASSERT_EQ(rSo2.exitCode, 0) << rSo2.stderrText;
        ASSERT_NO_FATAL_FAILURE(assertNotExecutable(soPath));
        std::string soB1;
        std::string soB2;
        ASSERT_TRUE(readBinaryFile(soPath, soB1));
        ASSERT_TRUE(readBinaryFile(soPath2, soB2));
        EXPECT_EQ(soB1, soB2);

        ASSERT_NO_FATAL_FAILURE(verifyElf64SharedObject(
            soPath, 62U, 0U,
            {"compute_with_c", "aliased_sum", "check_dirty_bool", "apply_cb", "bump_acc", "verify_banner",
             "str_checksum"},
            {"c_scale_add", "c_aliased_mul", "c_dirty_false", "c_check_banner"}, {"local_double", "helper_bump"}));

        if (StriaTest::hasExecutableInPath("readelf")) {
            const ProcResult re =
                runCommand({"readelf", "-W", "-h", "-l", "-S", "-d", "-r", "--dyn-syms", soPath.string()});
            ASSERT_EQ(re.exitCode, 0) << re.stderrText;
            EXPECT_NE(re.stdoutText.find("DYN (Shared object file)"), std::string::npos) << re.stdoutText;
            EXPECT_NE(re.stdoutText.find("GNU_STACK"), std::string::npos) << re.stdoutText;
            EXPECT_NE(re.stdoutText.find("GNU_RELRO"), std::string::npos) << re.stdoutText;
            EXPECT_NE(re.stdoutText.find("R_X86_64_GLOB_DAT"), std::string::npos) << re.stdoutText;
            EXPECT_NE(re.stdoutText.find("compute_with_c"), std::string::npos) << re.stdoutText;
        }

        // 3a. Live dlopen + dlsym execution.
        const ProcResult runDlopen = runCommand({dlopenHarnessBin.string(), soPath.string()});
        ASSERT_EQ(runDlopen.exitCode, 0) << "stdout:\n"
                                         << runDlopen.stdoutText << "\nstderr:\n"
                                         << runDlopen.stderrText;
        EXPECT_EQ(runDlopen.stdoutText, kExpectedOut);

        // 3b. Live dynamic linking with cc -L<dir> -lelf_rich -Wl,-rpath,$ORIGIN.
        const auto binFromSo = subDir / "bin_from_so";
        const ProcResult linkSo =
            runCommand({compilers[0], "-std=c11", "-Wall", "-Wextra", "-Werror", "-rdynamic", linkDriverPath.string(),
                        "-L" + subDir.string(), "-lelf_rich", "-Wl,-rpath,$ORIGIN", "-o", binFromSo.string()});
        ASSERT_EQ(linkSo.exitCode, 0) << linkSo.stderrText;
        const ProcResult runSo = runCommand({binFromSo.string()});
        ASSERT_EQ(runSo.exitCode, 0) << runSo.stderrText;
        EXPECT_EQ(runSo.stdoutText, kExpectedOut);

        // 4. Pure self-contained Stria .so (no external imports, no -rdynamic needed).
        const auto pureSoPath = subDir / "libpure_so.so";
        ProcResult rPureSo;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            rPureSo = runCommand({striaBin, "build-native", pureSrc.string(), "--target", "x86_64-linux-elf",
                                  "--emit-sharedlib", "-o", pureSoPath.string()});
        }
        ASSERT_EQ(rPureSo.exitCode, 0) << rPureSo.stderrText;
        ASSERT_NO_FATAL_FAILURE(assertNotExecutable(pureSoPath));
        ASSERT_NO_FATAL_FAILURE(verifyElf64SharedObject(
            pureSoPath, 62U, 0U, {"pure_compute", "pure_apply_cb", "pure_banner_checksum"}, {}, {"internal_triple"}));

        const auto binFromPureSo = subDir / "bin_from_pure_so";
        const ProcResult linkPureSo =
            runCommand({compilers[0], "-std=c11", "-Wall", "-Wextra", "-Werror", pureDriverPath.string(),
                        "-L" + subDir.string(), "-lpure_so", "-Wl,-rpath,$ORIGIN", "-o", binFromPureSo.string()});
        ASSERT_EQ(linkPureSo.exitCode, 0) << linkPureSo.stderrText;
        const ProcResult runPureSo = runCommand({binFromPureSo.string()});
        ASSERT_EQ(runPureSo.exitCode, 0) << runPureSo.stderrText;
        EXPECT_EQ(runPureSo.stdoutText, "26 21 1320\n");

        const auto binFromDirectSo = subDir / "bin_from_direct_so";
        const ProcResult linkDirectSo =
            runCommand({compilers[0], "-std=c11", "-Wall", "-Wextra", "-Werror", pureDriverPath.string(),
                        pureSoPath.string(), "-Wl,-rpath,$ORIGIN", "-o", binFromDirectSo.string()});
        ASSERT_EQ(linkDirectSo.exitCode, 0) << linkDirectSo.stderrText;
        const ProcResult runDirectSo = runCommand({binFromDirectSo.string()});
        ASSERT_EQ(runDirectSo.exitCode, 0) << runDirectSo.stderrText;
        EXPECT_EQ(runDirectSo.stdoutText, "26 21 1320\n");
    }
}
#endif

TEST(NativeElfObjectLibTest, DualCompilerCrossTargetsElfObjectArchiveAndSharedLib)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_elf_cross_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const StriaTest::ScopedSetEnv xdgEnv("XDG_CACHE_HOME", (guard.path() / "xdg_cache").string());
    const StriaTest::ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");
    const StriaTest::ScopedSetEnv noCacheEnv("STRIA_NO_CACHE", "1");

    const auto pkgDir = guard.path() / "pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "stria.toml", kRichLibManifest));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "helper.stria", kRichHelperSource));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "lib.stria", kRichLibSource));

    const auto pruneSrc = guard.path() / "a64_prune.stria";
    const auto privOnlySrc = guard.path() / "priv_only.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(pruneSrc, kAarch64PruningSource));
    ASSERT_TRUE(StriaTest::writeTextFile(privOnlySrc, kPrivateOnlySource));

    std::vector<std::pair<std::string, std::string>> striaBins = {
        {"bootstrap", STRIA_BOOTSTRAP_BIN_PATH},
    };
#if defined(__linux__) && defined(__x86_64__)
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    striaBins.emplace_back("selfhost", selfHost->native.string());
#endif

    struct CrossCase
    {
        const char* triple;
        uint16_t machine;
        uint8_t osabi;
        std::vector<uint32_t> relocTypes;
    };
    const std::vector<CrossCase> cases = {
        {"aarch64-linux-elf", 183U, 0U, {275U, 277U, 283U}},
        {"x86_64-freebsd-elf", 62U, 9U, {2U, 4U}},
        {"aarch64-freebsd-elf", 183U, 9U, {275U, 277U, 283U}},
    };

    for (const auto& [label, striaBin] : striaBins) {
        SCOPED_TRACE(label);
        for (const auto& tc : cases) {
            SCOPED_TRACE(tc.triple);
            const auto stem = label + "_" + tc.triple;
            const auto objPath = guard.path() / (stem + ".o");
            const auto arPath = guard.path() / ("lib" + stem + ".a");
            const auto soPath = guard.path() / ("lib" + stem + ".so");

            ProcResult rObj;
            ProcResult rAr;
            ProcResult rSo;
            {
                const StriaTest::ScopedSetEnv emptyPath("PATH", "");
                rObj = runCommand({striaBin, "build-native", pkgDir.string(), "--target", tc.triple, "--emit-obj", "-o",
                                   objPath.string()});
                rAr = runCommand({striaBin, "build-native", pkgDir.string(), "--target", tc.triple, "--emit-staticlib",
                                  "-o", arPath.string()});
                rSo = runCommand({striaBin, "build-native", pkgDir.string(), "--target", tc.triple, "--emit-sharedlib",
                                  "-o", soPath.string()});
            }
            ASSERT_EQ(rObj.exitCode, 0) << rObj.stderrText;
            ASSERT_EQ(rAr.exitCode, 0) << rAr.stderrText;
            ASSERT_EQ(rSo.exitCode, 0) << rSo.stderrText;

            ASSERT_NO_FATAL_FAILURE(verifyElf64RelObject(
                objPath, tc.machine, tc.osabi, {"compute_with_c", "aliased_sum", "apply_cb", "verify_banner"},
                {"c_scale_add", "c_aliased_mul", "c_dirty_false", "c_check_banner"}, tc.relocTypes));

            ASSERT_NO_FATAL_FAILURE(verifyArArchive(arPath, tc.machine, tc.osabi,
                                                    {"compute_with_c", "aliased_sum", "apply_cb", "verify_banner"}));

            ASSERT_NO_FATAL_FAILURE(verifyElf64SharedObject(
                soPath, tc.machine, tc.osabi, {"compute_with_c", "aliased_sum", "apply_cb", "verify_banner"},
                {"c_scale_add", "c_aliased_mul", "c_dirty_false", "c_check_banner"}, {"local_double", "helper_bump"}));

            if (StriaTest::hasExecutableInPath("readelf")) {
                const ProcResult re = runCommand({"readelf", "-W", "-h", "-l", "-d", "--dyn-syms", soPath.string()});
                ASSERT_EQ(re.exitCode, 0) << re.stderrText;
                EXPECT_NE(re.stdoutText.find("DYN (Shared object file)"), std::string::npos) << re.stdoutText;
                if (tc.machine == 183U) {
                    EXPECT_NE(re.stdoutText.find("AArch64"), std::string::npos) << re.stdoutText;
                }
                if (tc.osabi == 9U) {
                    EXPECT_NE(re.stdoutText.find("UNIX - FreeBSD"), std::string::npos) << re.stdoutText;
                }
            }
            if (tc.machine == 183U && StriaTest::hasExecutableInPath("llvm-objdump")) {
                const ProcResult dis = runCommand({"llvm-objdump", "-dr", objPath.string()});
                ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
                EXPECT_NE(dis.stdoutText.find("R_AARCH64_CALL26"), std::string::npos) << dis.stdoutText;
                EXPECT_NE(dis.stdoutText.find("R_AARCH64_ADR_PREL_PG_HI21"), std::string::npos) << dis.stdoutText;
                EXPECT_NE(dis.stdoutText.find("R_AARCH64_ADD_ABS_LO12_NC"), std::string::npos) << dis.stdoutText;
            }
        }

        // Regression test: AArch64 object/shared-lib mode prunes unreachable private functions (>8 params)
        // and fails cleanly when a module defines only private functions.
        const auto pruneObj = guard.path() / (label + "_a64_prune.o");
        const auto pruneSo = guard.path() / ("lib" + label + "_a64_prune.so");
        const auto privObj = guard.path() / (label + "_a64_priv.o");
        const auto privSo = guard.path() / ("lib" + label + "_a64_priv.so");
        ProcResult rPruneObj;
        ProcResult rPruneSo;
        ProcResult rPrivObj;
        ProcResult rPrivSo;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            rPruneObj = runCommand({striaBin, "build-native", pruneSrc.string(), "--target", "aarch64-linux-elf",
                                    "--emit-obj", "-o", pruneObj.string()});
            rPruneSo = runCommand({striaBin, "build-native", pruneSrc.string(), "--target", "aarch64-linux-elf",
                                   "--emit-sharedlib", "-o", pruneSo.string()});
            rPrivObj = runCommand({striaBin, "build-native", privOnlySrc.string(), "--target", "aarch64-linux-elf",
                                   "--emit-obj", "-o", privObj.string()});
            rPrivSo = runCommand({striaBin, "build-native", privOnlySrc.string(), "--target", "aarch64-linux-elf",
                                  "--emit-sharedlib", "-o", privSo.string()});
        }
        ASSERT_EQ(rPruneObj.exitCode, 0) << rPruneObj.stderrText;
        ASSERT_EQ(rPruneSo.exitCode, 0) << rPruneSo.stderrText;
        ASSERT_NO_FATAL_FAILURE(verifyElf64RelObject(pruneObj, 183U, 0U, {"keep_me"}, {}, {}));
        ASSERT_NO_FATAL_FAILURE(
            verifyElf64SharedObject(pruneSo, 183U, 0U, {"keep_me"}, {}, {"dead_nine_params", "live_helper"}));

        EXPECT_NE(rPrivObj.exitCode, 0);
        EXPECT_FALSE(std::filesystem::exists(privObj));
        EXPECT_NE(rPrivSo.exitCode, 0);
        EXPECT_FALSE(std::filesystem::exists(privSo));
    }
}

TEST(NativeElfObjectLibTest, DualCompilerCliValidationAndBuildCacheSeparation)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_elf_cli_cache_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const StriaTest::ScopedSetEnv xdgEnv("XDG_CACHE_HOME", (guard.path() / "xdg_cache").string());
    const StriaTest::ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");

    const auto srcPath = guard.path() / "cache_mod.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"(module cache_mod

pub fn answer() -> i32 {
    42
}

fn main() -> i32 {
    answer() - 42
}
)"));

    std::vector<std::pair<std::string, std::string>> striaBins = {
        {"bootstrap", STRIA_BOOTSTRAP_BIN_PATH},
    };
#if defined(__linux__) && defined(__x86_64__)
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    striaBins.emplace_back("selfhost", selfHost->native.string());
#endif

    for (const auto& [label, striaBin] : striaBins) {
        SCOPED_TRACE(label);
        const auto cacheDir = guard.path() / ("cache_" + label);
        const auto outPath = guard.path() / ("artifact_" + label);
        const auto badOut = guard.path() / ("bad_" + label);

        // Negative CLI checks.
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            const ProcResult badCombo1 = runCommand(
                {striaBin, "build-native", srcPath.string(), "--emit-obj", "--emit-sharedlib", "-o", badOut.string()});
            EXPECT_NE(badCombo1.exitCode, 0);
            EXPECT_NE(badCombo1.stderrText.find("cannot be combined"), std::string::npos) << badCombo1.stderrText;

            const ProcResult badCombo2 = runCommand({striaBin, "build-native", srcPath.string(), "--emit-staticlib",
                                                     "--emit-sharedlib", "-o", badOut.string()});
            EXPECT_NE(badCombo2.exitCode, 0);
            EXPECT_NE(badCombo2.stderrText.find("cannot be combined"), std::string::npos) << badCombo2.stderrText;

            const ProcResult badTargetWasm = runCommand({striaBin, "build-native", srcPath.string(), "--target",
                                                         "wasm32", "--emit-sharedlib", "-o", badOut.string()});
            EXPECT_NE(badTargetWasm.exitCode, 0);
            EXPECT_NE(badTargetWasm.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos)
                << badTargetWasm.stderrText;

            const ProcResult badTargetWin =
                runCommand({striaBin, "build", srcPath.string(), "--target=x86_64-windows-pe", "--emit-sharedlib", "-o",
                            badOut.string()});
            EXPECT_NE(badTargetWin.exitCode, 0);
            EXPECT_NE(badTargetWin.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos)
                << badTargetWin.stderrText;

            const ProcResult badBackendC = runCommand(
                {striaBin, "build", srcPath.string(), "--backend=c", "--emit-sharedlib", "-o", badOut.string()});
            EXPECT_NE(badBackendC.exitCode, 0);
            EXPECT_NE(badBackendC.stderrText.find("cannot be combined"), std::string::npos) << badBackendC.stderrText;

            const ProcResult badKeepC = runCommand(
                {striaBin, "build", srcPath.string(), "--emit-sharedlib", "--keep-c", "-o", badOut.string()});
            EXPECT_NE(badKeepC.exitCode, 0);
            EXPECT_NE(badKeepC.stderrText.find("cannot be combined"), std::string::npos) << badKeepC.stderrText;

            const ProcResult badLink = runCommand(
                {striaBin, "build-native", srcPath.string(), "--emit-sharedlib", "--link", "z", "-o", badOut.string()});
            EXPECT_NE(badLink.exitCode, 0);
            EXPECT_FALSE(std::filesystem::exists(badOut));
        }

        // BuildCache separation: building exe -> obj -> staticlib -> sharedlib -> exe to the same output path.
        {
            const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");

            const ProcResult rExe = runCommand(
                {striaBin, "build-native", "--cache-dir", cacheDir.string(), srcPath.string(), "-o", outPath.string()});
            ASSERT_EQ(rExe.exitCode, 0) << rExe.stderrText;
            std::string bExe;
            ASSERT_TRUE(readBinaryFile(outPath, bExe));
            ASSERT_GE(bExe.size(), 64U);
            EXPECT_EQ(readLe16(bExe, 16U), 2U); // ET_EXEC

            const ProcResult rObj = runCommand({striaBin, "build-native", "--emit-obj", "--cache-dir",
                                                cacheDir.string(), srcPath.string(), "-o", outPath.string()});
            ASSERT_EQ(rObj.exitCode, 0) << rObj.stderrText;
            std::string bObj;
            ASSERT_TRUE(readBinaryFile(outPath, bObj));
            ASSERT_GE(bObj.size(), 64U);
            EXPECT_EQ(readLe16(bObj, 16U), 1U); // ET_REL

            const ProcResult rAr = runCommand({striaBin, "build-native", "--emit-staticlib", "--cache-dir",
                                               cacheDir.string(), srcPath.string(), "-o", outPath.string()});
            ASSERT_EQ(rAr.exitCode, 0) << rAr.stderrText;
            std::string bAr;
            ASSERT_TRUE(readBinaryFile(outPath, bAr));
            ASSERT_GE(bAr.size(), 8U);
            EXPECT_EQ(bAr.substr(0U, 8U), "!<arch>\n");

            const ProcResult rSo = runCommand({striaBin, "build-native", "--emit-sharedlib", "--cache-dir",
                                               cacheDir.string(), srcPath.string(), "-o", outPath.string()});
            ASSERT_EQ(rSo.exitCode, 0) << rSo.stderrText;
            std::string bSo;
            ASSERT_TRUE(readBinaryFile(outPath, bSo));
            ASSERT_GE(bSo.size(), 64U);
            EXPECT_EQ(readLe16(bSo, 16U), 3U); // ET_DYN

            const ProcResult rExeAgain = runCommand(
                {striaBin, "build-native", "--cache-dir", cacheDir.string(), srcPath.string(), "-o", outPath.string()});
            ASSERT_EQ(rExeAgain.exitCode, 0) << rExeAgain.stderrText;
            std::string bExe2;
            ASSERT_TRUE(readBinaryFile(outPath, bExe2));
            ASSERT_GE(bExe2.size(), 64U);
            EXPECT_EQ(readLe16(bExe2, 16U), 2U); // ET_EXEC
        }

        // Default output path conventions when -o is omitted in `stria build`.
        {
            const auto defDir = guard.path() / ("default_out_" + label);
            std::filesystem::create_directories(defDir);
            const auto savedCwd = std::filesystem::current_path();
            std::filesystem::current_path(defDir);
            struct CwdGuard
            {
                std::filesystem::path prev;
                ~CwdGuard()
                {
                    std::error_code ec;
                    std::filesystem::current_path(prev, ec);
                }
            } cwdGuard{savedCwd};

            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            const StriaTest::ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
            const ProcResult dObj = runCommand({striaBin, "build", srcPath.string(), "--emit-obj"});
            ASSERT_EQ(dObj.exitCode, 0) << dObj.stderrText;
            EXPECT_TRUE(std::filesystem::exists(defDir / "cache_mod.o"));

            const ProcResult dAr = runCommand({striaBin, "build", srcPath.string(), "--emit-staticlib"});
            ASSERT_EQ(dAr.exitCode, 0) << dAr.stderrText;
            EXPECT_TRUE(std::filesystem::exists(defDir / "libcache_mod.a"));

            const ProcResult dSo = runCommand({striaBin, "build", srcPath.string(), "--emit-sharedlib"});
            ASSERT_EQ(dSo.exitCode, 0) << dSo.stderrText;
            EXPECT_TRUE(std::filesystem::exists(defDir / "libcache_mod.so"));
        }
    }
}

TEST(NativeElfObjectLibTest, WyhashMulWideAndInt128EmitObjStaticSharedParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_wyhash_obj_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto srcPath = guard.path() / "wyhash_obj.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath,
                                         R"(module wyhash_obj

import std/hash/wyhash

pub fn mix_u64(v: u64, seed: u64) -> u64 {
    wyhash.hash_u64(v, seed)
}

pub fn wide_hi_u64(a: u64, b: u64) -> u64 {
    let p = u64.mul_wide(a, b)
    u64.trunc(p >> 64u128)
}

pub fn wide_hi_i64(a: i64, b: i64) -> i64 {
    let p = i64.mul_wide(a, b)
    i64.trunc(p >> 64i128)
}

pub fn mix_u128_ops(a: u64, b: u64) -> u64 {
    let x = (u128.from(a) << 64u128) | u128.from(b)
    let y = (x +% 0x10000000000000001u128) ^ 0xFFu128
    u64.trunc(y) ^ u64.trunc(y >> 64u128)
}

pub fn narrow_mul_wide_sum() -> i64 {
    let a = i64.from(u8.mul_wide(200u8, 200u8))
    let b = i64.from(i8.mul_wide(-100i8, 50i8))
    let c = i64.from(u16.mul_wide(40000u16, 3u16))
    let d = i64.from(i16.mul_wide(-30000i16, 3i16))
    let e = i64.trunc(u32.mul_wide(100000u32, 100000u32))
    let f = i32.mul_wide(-100000i32, 3i32)
    a + b + c + d + e + f
}

pub fn shift_boundaries_check() -> i32 {
    let v = (1u128 << 64u128) | 0x8000000000000001u128
    let s0 = v >> 0u128
    let s63 = v >> 63u128
    let s64 = v >> 64u128
    let s65 = v >> 65u128
    let s127 = (1u128 << 127u128) >> 127u128
    let neg_i = i128.from(-2i32)
    let neg_hi = i64.trunc(neg_i >> 64i128)
    let neg_sh127 = i64.trunc((i128.from(-1i64) << 127i128) >> 127i128)
    let bc_u = bitcast.[u128](neg_i)
    if (s0 == v) and (u64.trunc(s63) == 3u64) and (u64.trunc(s64) == 1u64) and (u64.trunc(s65) == 0u64) and
        (u64.trunc(s127) == 1u64) and (neg_hi == -1i64) and (neg_sh127 == -1i64) and
        (u64.trunc(bc_u >> 64u128) == 0xFFFFFFFFFFFFFFFFu64) {
        1i32
    } else {
        0i32
    }
}

pub fn checked_mul128_ok() -> i32 {
    let u = (1u128 << 64u128) * 3u128
    let s_neg = (i128.from(-1i64) << 64i128) * i128.from(3i64)
    let min_v = i128.from(1i64) << 127i128
    let min_times_one = min_v * i128.from(1i64)
    if (u64.trunc(u >> 64u128) == 3u64) and (i64.trunc(s_neg >> 64i128) == -3i64) and (min_times_one == min_v) {
        1i32
    } else {
        0i32
    }
}

pub fn trap_u128_mul_ovf(a_hi: u64, b_hi: u64) -> u64 {
    let a = u128.from(a_hi) << 64u128
    let b = u128.from(b_hi) << 64u128
    u64.trunc(a * b)
}

pub fn trap_i128_mul_pos_ovf(k: i64) -> i64 {
    let a = i128.from(1i64) << 64i128
    let b = i128.from(k) << 63i128
    i64.trunc(a * b)
}

pub fn trap_i128_mul_min_neg1(k: i64) -> i64 {
    let min_v = i128.from(1i64) << 127i128
    i64.trunc(min_v * i128.from(k))
}

pub fn trap_i128_neg_min() -> i64 {
    let min_v = i128.from(1i64) << 127i128
    let neg_v = -min_v
    i64.trunc(neg_v)
}
)"));

    struct TargetSpec
    {
        const char* triple;
        uint16_t machine;
        uint8_t osAbi;
    };
    const TargetSpec targets[] = {
        {"x86_64-linux-elf", 62U, 0U},
        {"x86_64-freebsd-elf", 62U, 9U},
        {"aarch64-linux-elf", 183U, 0U},
        {"aarch64-freebsd-elf", 183U, 9U},
    };

    std::vector<std::pair<std::string, std::string>> compilers;
    compilers.emplace_back("bootstrap", std::string(STRIA_BOOTSTRAP_BIN_PATH));
#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    compilers.emplace_back("selfhost", selfHost->native.string());
#endif

    const std::vector<std::string> expectedSyms = {
        "mix_u64",
        "wide_hi_u64",
        "wide_hi_i64",
        "mix_u128_ops",
        "narrow_mul_wide_sum",
        "shift_boundaries_check",
        "checked_mul128_ok",
        "trap_u128_mul_ovf",
        "trap_i128_mul_pos_ovf",
        "trap_i128_mul_min_neg1",
        "trap_i128_neg_min",
    };

    for (const auto& [label, striaBin] : compilers) {
        const StriaTest::ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        for (const auto& spec : targets) {
            const std::string stem = label + "_" + spec.triple;
            const auto objPath = guard.path() / (stem + ".o");
            const auto arPath = guard.path() / ("lib" + stem + ".a");
            const auto soPath = guard.path() / ("lib" + stem + ".so");

            const ProcResult rObj = runCommand({striaBin, "build", "--backend=native", "--target", spec.triple,
                                                "--emit-obj", srcPath.string(), "-o", objPath.string()});
            ASSERT_EQ(rObj.exitCode, 0) << stem << ": " << rObj.stderrText;
            ASSERT_NO_FATAL_FAILURE(verifyElf64RelObject(objPath, spec.machine, spec.osAbi, expectedSyms, {}, {}));

            const ProcResult rAr = runCommand({striaBin, "build", "--backend=native", "--target", spec.triple,
                                               "--emit-staticlib", srcPath.string(), "-o", arPath.string()});
            ASSERT_EQ(rAr.exitCode, 0) << stem << ": " << rAr.stderrText;
            ASSERT_NO_FATAL_FAILURE(verifyArArchive(arPath, spec.machine, spec.osAbi, expectedSyms));

            const ProcResult rSo = runCommand({striaBin, "build", "--backend=native", "--target", spec.triple,
                                               "--emit-sharedlib", srcPath.string(), "-o", soPath.string()});
            ASSERT_EQ(rSo.exitCode, 0) << stem << ": " << rSo.stderrText;
            ASSERT_NO_FATAL_FAILURE(verifyElf64SharedObject(soPath, spec.machine, spec.osAbi, expectedSyms, {}, {}));
        }
    }

#if defined(__linux__) && defined(__x86_64__)
    const auto cCompilers = StriaTest::detectCCompilers();
    if (!cCompilers.empty()) {
        const auto driverPath = guard.path() / "driver.c";
        ASSERT_TRUE(StriaTest::writeTextFile(driverPath,
                                             R"(#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern uint64_t mix_u64(uint64_t v, uint64_t seed);
extern uint64_t wide_hi_u64(uint64_t a, uint64_t b);
extern int64_t wide_hi_i64(int64_t a, int64_t b);
extern uint64_t mix_u128_ops(uint64_t a, uint64_t b);
extern int64_t narrow_mul_wide_sum(void);
extern int32_t shift_boundaries_check(void);
extern int32_t checked_mul128_ok(void);
extern uint64_t trap_u128_mul_ovf(uint64_t a_hi, uint64_t b_hi);
extern int64_t trap_i128_mul_pos_ovf(int64_t k);
extern int64_t trap_i128_mul_min_neg1(int64_t k);
extern int64_t trap_i128_neg_min(void);

int main(int argc, char** argv) {
    if (argc > 1) {
        if (strcmp(argv[1], "trap_u128_mul") == 0) {
            return (int)trap_u128_mul_ovf(1ULL, 1ULL);
        }
        if (strcmp(argv[1], "trap_i128_mul_pos") == 0) {
            return (int)trap_i128_mul_pos_ovf(1LL);
        }
        if (strcmp(argv[1], "trap_i128_mul_min") == 0) {
            return (int)trap_i128_mul_min_neg1(-1LL);
        }
        if (strcmp(argv[1], "trap_i128_neg_min") == 0) {
            return (int)trap_i128_neg_min();
        }
        return 99;
    }
    uint64_t h1 = mix_u64(1ULL, 0ULL);
    uint64_t h2 = mix_u64(2ULL, 0ULL);
    if (h1 == h2) {
        return 10;
    }
    if (wide_hi_u64(0x100000000ULL, 0x200000000ULL) != 2ULL) {
        return 11;
    }
    if (wide_hi_i64(-1LL, 2LL) != -1LL) {
        return 12;
    }
    uint64_t exp_lo = 10ULL + 1ULL;
    uint64_t exp_hi = 5ULL + 1ULL;
    if (mix_u128_ops(5ULL, 10ULL) != ((exp_lo ^ 0xFFULL) ^ exp_hi)) {
        return 13;
    }
    int64_t exp_narrow = 40000LL - 5000LL + 120000LL - 90000LL + 10000000000LL - 300000LL;
    if (narrow_mul_wide_sum() != exp_narrow) {
        return 14;
    }
    if (shift_boundaries_check() != 1) {
        return 15;
    }
    if (checked_mul128_ok() != 1) {
        return 16;
    }
    printf("%" PRIu64 "\n", h1);
    return 0;
}
)"));

        std::string firstHash;
        for (const auto& [label, striaBin] : compilers) {
            (void)striaBin;
            const auto objPath = guard.path() / (label + "_x86_64-linux-elf.o");
            const auto exePath = guard.path() / ("wyhash_driver_" + label);
            const ProcResult link = runCommand(
                {cCompilers[0], "-std=c11", "-no-pie", driverPath.string(), objPath.string(), "-o", exePath.string()});
            ASSERT_EQ(link.exitCode, 0) << label << ": " << link.stderrText;
            const ProcResult run = runCommand({exePath.string()});
            ASSERT_EQ(run.exitCode, 0) << label << ": " << run.stderrText;
            if (firstHash.empty()) {
                firstHash = run.stdoutText;
                ASSERT_FALSE(firstHash.empty());
            } else {
                EXPECT_EQ(run.stdoutText, firstHash) << label << " wyhash digest mismatch";
            }
            for (const char* trapCase :
                 {"trap_u128_mul", "trap_i128_mul_pos", "trap_i128_mul_min", "trap_i128_neg_min"}) {
                const ProcResult trapRun = runCommand({exePath.string(), trapCase});
                EXPECT_NE(trapRun.exitCode, 0) << label << " failed to trap on " << trapCase;
            }
        }
    }
#endif
}

} // namespace NativeElfObjectLibDetail
