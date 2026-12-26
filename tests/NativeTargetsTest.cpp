// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>
#include <sys/stat.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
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
                               const std::vector<std::string>& expectedExports)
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
    verifyWasmBinaryStructure(wasmPath, wasmBytes,
                              {"memory", "main", "add_i32", "arith_i64", "sum_for", "fact_rec", "loop_break_cont",
                               "float_calc", "struct_and_array"});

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

    // Unsupported --emit-obj on wasm32.
    const ProcResult bad3 = runCommand(
        {STRIA_BIN_PATH, "build-native", okSrc.string(), "--target", "wasm32", "--emit-obj", "-o", outBad.string()});
    EXPECT_NE(bad3.exitCode, 0);
    EXPECT_NE(bad3.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos) << bad3.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    // Incompatible C-backend flag (--keep-c) rejected when --target is set.
    const ProcResult bad4 =
        runCommand({STRIA_BIN_PATH, "build", okSrc.string(), "--target", "wasm32", "--keep-c", "-o", outBad.string()});
    EXPECT_NE(bad4.exitCode, 0);
    EXPECT_NE(bad4.stderrText.find("cannot be combined"), std::string::npos) << bad4.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    // Unsupported construct (@kernel) fails cleanly without writing a corrupt binary.
    const auto kernelSrc = guard.path() / "unsupported_kernel.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(kernelSrc,
                                         "module unsup\n"
                                         "@kernel(wg = (4, 1, 1))\n"
                                         "fn k(gid: u32, dst: view mut [f32]) { dst[gid] = 1.0f32 }\n"
                                         "fn main() -> i32 { 0 }\n"));
    const ProcResult badWasm =
        runCommand({STRIA_BIN_PATH, "build-native", kernelSrc.string(), "--target", "wasm32", "-o", outBad.string()});
    EXPECT_NE(badWasm.exitCode, 0);
    EXPECT_NE(badWasm.stderrText.find("E_EMIT_WASM32"), std::string::npos) << badWasm.stderrText;
    EXPECT_FALSE(std::filesystem::exists(outBad));

    const ProcResult badArm = runCommand(
        {STRIA_BIN_PATH, "build-native", kernelSrc.string(), "--target", "aarch64-linux-elf", "-o", outBad.string()});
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
    verifyWasmBinaryStructure(wasmPath, wasmBytes,
                              {"memory", "main", "for_inout_var", "never_branch", "sat_casts", "checked_add", "div_i8",
                               "div_i16", "neg_i8", "neg_i32", "neg_i64"});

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

#if defined(__linux__) && defined(__x86_64__)
TEST(NativeTargetsTest, SelfHostGen2ParityAcrossAllNewTargets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_gen2_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string gen2 = selfHost->gen2.string();

    const auto armSrc = guard.path() / "neon.stria";
    const auto wasmSrc = guard.path() / "suite.stria";
    const auto objSrc = guard.path() / "app.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(armSrc, kAarch64NeonSource));
    ASSERT_TRUE(StriaTest::writeTextFile(wasmSrc, kWasmSuiteSource));
    ASSERT_TRUE(StriaTest::writeTextFile(objSrc, kObjTargetSource));

    // 1. Unknown target rejected by stria_gen2.
    const auto badOut = guard.path() / "gen2_bad";
    const ProcResult badTarget =
        runCommand({gen2, "build-native", objSrc.string(), "--target", "sparc-solaris", "-o", badOut.string()});
    EXPECT_NE(badTarget.exitCode, 0);
    EXPECT_NE(badTarget.stderrText.find("unknown target"), std::string::npos) << badTarget.stderrText;
    EXPECT_FALSE(std::filesystem::exists(badOut));

    // 2. aarch64-linux-elf via stria_gen2.
    const auto gen2Arm = guard.path() / "gen2_aarch64";
    const ProcResult rArm =
        runCommand({gen2, "build-native", armSrc.string(), "--target", "aarch64-linux-elf", "-o", gen2Arm.string()});
    ASSERT_EQ(rArm.exitCode, 0) << rArm.stderrText;
    EXPECT_TRUE(rArm.stderrText.empty()) << rArm.stderrText;
    std::string armBytes;
    ASSERT_NO_FATAL_FAILURE(verifyAarch64Elf64(gen2Arm, armBytes));

    // 3. wasm32 via stria_gen2 with live execution under node V8.
    const auto gen2Wasm = guard.path() / "gen2_suite.wasm";
    const ProcResult rWasm =
        runCommand({gen2, "build-native", wasmSrc.string(), "--target=wasm32", "-o", gen2Wasm.string()});
    ASSERT_EQ(rWasm.exitCode, 0) << rWasm.stderrText;
    EXPECT_TRUE(rWasm.stderrText.empty()) << rWasm.stderrText;
    std::string wasmBytes;
    verifyWasmBinaryStructure(gen2Wasm, wasmBytes,
                              {"memory", "main", "add_i32", "arith_i64", "sum_for", "fact_rec", "loop_break_cont",
                               "float_calc", "struct_and_array"});
    runNodeWasmVerification(gen2Wasm, guard.path());

    // 4. x86_64-windows-pe & COFF via stria_gen2.
    const auto gen2Pe = guard.path() / "gen2_app.exe";
    const auto gen2Coff = guard.path() / "gen2_app.obj";
    const ProcResult rGen2Pe =
        runCommand({gen2, "build-native", objSrc.string(), "--target", "x86_64-windows-pe", "-o", gen2Pe.string()});
    ASSERT_EQ(rGen2Pe.exitCode, 0) << rGen2Pe.stderrText;
    EXPECT_TRUE(rGen2Pe.stderrText.empty()) << rGen2Pe.stderrText;
    verifyPe32PlusExecutable(gen2Pe);
    const ProcResult rGen2Coff =
        runCommand({gen2, "build-native", objSrc.string(), "--target", "x86_64-windows-coff", "-o", gen2Coff.string()});
    ASSERT_EQ(rGen2Coff.exitCode, 0) << rGen2Coff.stderrText;
    EXPECT_TRUE(rGen2Coff.stderrText.empty()) << rGen2Coff.stderrText;
    verifyCoffObject(gen2Coff, {".text", "compute_sum", "main"});

    // 5. aarch64-macos-macho & x86_64-macos-macho (exe + object) via stria_gen2.
    const auto gen2ArmMacho = guard.path() / "gen2_arm64_macho";
    const auto gen2ArmMachoObj = guard.path() / "gen2_arm64_macho.o";
    const auto gen2X64Macho = guard.path() / "gen2_x64_macho";
    const auto gen2X64MachoObj = guard.path() / "gen2_x64_macho.o";

    const ProcResult rGen2ArmMacho = runCommand(
        {gen2, "build-native", objSrc.string(), "--target", "aarch64-macos-macho", "-o", gen2ArmMacho.string()});
    ASSERT_EQ(rGen2ArmMacho.exitCode, 0) << rGen2ArmMacho.stderrText;
    EXPECT_TRUE(rGen2ArmMacho.stderrText.empty()) << rGen2ArmMacho.stderrText;
    verifyMachO64(gen2ArmMacho, 0x0100000CU, false, {});
    const ProcResult rGen2ArmMachoObj =
        runCommand({gen2, "build-native", objSrc.string(), "--target", "aarch64-macos-macho", "--emit-obj", "-o",
                    gen2ArmMachoObj.string()});
    ASSERT_EQ(rGen2ArmMachoObj.exitCode, 0) << rGen2ArmMachoObj.stderrText;
    EXPECT_TRUE(rGen2ArmMachoObj.stderrText.empty()) << rGen2ArmMachoObj.stderrText;
    verifyMachO64(gen2ArmMachoObj, 0x0100000CU, true, {"_compute_sum", "_main"});

    const ProcResult rGen2X64Macho = runCommand(
        {gen2, "build-native", objSrc.string(), "--target", "x86_64-macos-macho", "-o", gen2X64Macho.string()});
    ASSERT_EQ(rGen2X64Macho.exitCode, 0) << rGen2X64Macho.stderrText;
    EXPECT_TRUE(rGen2X64Macho.stderrText.empty()) << rGen2X64Macho.stderrText;
    verifyMachO64(gen2X64Macho, 0x01000007U, false, {});
    const ProcResult rGen2X64MachoObj =
        runCommand({gen2, "build-native", objSrc.string(), "--target", "x86_64-macos-macho", "--emit-obj", "-o",
                    gen2X64MachoObj.string()});
    ASSERT_EQ(rGen2X64MachoObj.exitCode, 0) << rGen2X64MachoObj.stderrText;
    EXPECT_TRUE(rGen2X64MachoObj.stderrText.empty()) << rGen2X64MachoObj.stderrText;
    verifyMachO64(gen2X64MachoObj, 0x01000007U, true, {"_compute_sum", "_main"});

    // 6. Verify gen2 CxEmitter passes scalar and float params by value (not pointer deref) on Win64 & SysV.
    const auto sfSrc = guard.path() / "gen2_scalar_float.stria";
    const auto sfWinObj = guard.path() / "gen2_sf_win64.obj";
    const auto sfMacObj = guard.path() / "gen2_sf_macos.o";
    ASSERT_TRUE(StriaTest::writeTextFile(sfSrc,
                                         "module sf\n"
                                         "type Meter = distinct i32\n"
                                         "pub fn scalar_and_float(a: i32, b: f64) -> f64 { f64.from(a) + b }\n"
                                         "pub fn unwrap_distinct(m: Meter) -> i32 { Meter.raw(m) + 1 }\n"
                                         "fn main() -> i32 {\n"
                                         "    assert(scalar_and_float(2, 3.0) > 4.0)\n"
                                         "    unwrap_distinct(Meter.new(41))\n"
                                         "}\n"));
    const ProcResult rSfWin =
        runCommand({gen2, "build-native", sfSrc.string(), "--target", "x86_64-windows-coff", "-o", sfWinObj.string()});
    ASSERT_EQ(rSfWin.exitCode, 0) << rSfWin.stderrText;
    EXPECT_TRUE(rSfWin.stderrText.empty()) << rSfWin.stderrText;
    verifyCoffObject(sfWinObj, {".text", "scalar_and_float", "unwrap_distinct", "main"});

    const ProcResult rSfMac = runCommand({gen2, "build-native", sfSrc.string(), "--target", "x86_64-macos-macho",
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

} // namespace NativeTargetsDetail
