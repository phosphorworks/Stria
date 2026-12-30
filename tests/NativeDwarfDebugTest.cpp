// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include <gtest/gtest.h>

#include "TestHelpers.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace NativeDwarfDebugDetail {

using namespace StriaTest;

#if defined(__linux__) && defined(__x86_64__)

constexpr std::string_view kDebugProbeSource = R"STRIA(module main

struct Pair {
    x: i32,
    y: i64,
}

fn inner(a: i32, b: i64, u: u64, flag: bool, p: Pair) -> i64 {
    let sum: i64 = i64.from(a) + b + i64.from(p.x) + p.y
    let tag: u64 = u + 57u64
    if flag and (tag == 99u64) {
        return sum
    }
    0i64
}

fn outer(v: i32, u: u64) -> i64 {
    let p = Pair.{ x: 7, y: 100i64 }
    let doubled: i32 = v + 10
    inner(doubled, 200i64, u, true, p)
}

fn main() -> i32 {
    let res = outer(5, 42u64)
    if res == 322i64 {
        return 0
    }
    1
}
)STRIA";

constexpr int kInnerFirstLine = 9;
constexpr int kInnerReturnLine = 12;
constexpr int kOuterCallLine = 20;
constexpr int kMainCallLine = 24;

constexpr std::string_view kDynDebugProbeSource = R"STRIA(module main

@extern("C")
fn abs(x: i32) -> i32

fn compute_abs(n: i32, bonus: i64) -> i64 needs Ffi {
    let mag: i32 = abs(n)
    let total: i64 = i64.from(mag) + bonus
    total
}

fn main() -> i32 needs Ffi {
    let r = compute_abs(-25, 17i64)
    if r == 42i64 {
        return 0
    }
    1
}
)STRIA";

constexpr int kDynReturnLine = 9;

std::vector<uint8_t> readBinaryFile(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in.good()) {
        return {};
    }
    const auto sz = in.tellg();
    if (sz <= 0) {
        return {};
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes(static_cast<size_t>(sz));
    in.read(reinterpret_cast<char*>(bytes.data()), sz);
    if (!in.good()) {
        return {};
    }
    return bytes;
}

uint16_t readU16Le(const std::vector<uint8_t>& b, size_t off)
{
    return static_cast<uint16_t>(static_cast<uint16_t>(b[off]) | (static_cast<uint16_t>(b[off + 1U]) << 8U));
}

uint32_t readU32Le(const std::vector<uint8_t>& b, size_t off)
{
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1U]) << 8U)
        | (static_cast<uint32_t>(b[off + 2U]) << 16U) | (static_cast<uint32_t>(b[off + 3U]) << 24U);
}

uint64_t readU64Le(const std::vector<uint8_t>& b, size_t off)
{
    return static_cast<uint64_t>(readU32Le(b, off)) | (static_cast<uint64_t>(readU32Le(b, off + 4U)) << 32U);
}

struct ElfSectionSummary
{
    std::string name;
    uint32_t type = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
};

std::vector<ElfSectionSummary> parseElfSections(const std::vector<uint8_t>& bytes)
{
    std::vector<ElfSectionSummary> out;
    if (bytes.size() < 64U || bytes[0] != 0x7FU || bytes[1] != 'E' || bytes[2] != 'L' || bytes[3] != 'F'
        || bytes[4] != 2U) {
        return out;
    }
    const uint64_t shoff = readU64Le(bytes, 40U);
    const uint16_t shentsize = readU16Le(bytes, 58U);
    const uint16_t shnum = readU16Le(bytes, 60U);
    const uint16_t shstrndx = readU16Le(bytes, 62U);
    if (shoff == 0U || shnum == 0U || shentsize < 64U) {
        return out;
    }
    if (shoff + static_cast<uint64_t>(shnum) * shentsize > bytes.size()) {
        return out;
    }
    if (shstrndx >= shnum) {
        return out;
    }
    const size_t strHdrOff = static_cast<size_t>(shoff + static_cast<uint64_t>(shstrndx) * shentsize);
    const uint64_t strTabOff = readU64Le(bytes, strHdrOff + 24U);
    const uint64_t strTabSz = readU64Le(bytes, strHdrOff + 32U);
    if (strTabOff + strTabSz > bytes.size()) {
        return out;
    }

    out.reserve(shnum);
    for (uint16_t i = 0U; i < shnum; ++i) {
        const size_t off = static_cast<size_t>(shoff + static_cast<uint64_t>(i) * shentsize);
        const uint32_t nameOff = readU32Le(bytes, off);
        const uint32_t shType = readU32Le(bytes, off + 4U);
        const uint64_t secOff = readU64Le(bytes, off + 24U);
        const uint64_t secSz = readU64Le(bytes, off + 32U);

        std::string name;
        if (nameOff < strTabSz) {
            for (size_t p = static_cast<size_t>(strTabOff + nameOff);
                 p < static_cast<size_t>(strTabOff + strTabSz) && bytes[p] != 0U; ++p) {
                name.push_back(static_cast<char>(bytes[p]));
            }
        }
        out.push_back(ElfSectionSummary{std::move(name), shType, secOff, secSz});
    }
    return out;
}

const ElfSectionSummary* findSection(const std::vector<ElfSectionSummary>& secs, std::string_view name)
{
    for (const auto& s : secs) {
        if (s.name == name) {
            return &s;
        }
    }
    return nullptr;
}

bool hasAnyDebugSection(const std::vector<uint8_t>& bytes)
{
    const auto secs = parseElfSections(bytes);
    for (const auto& s : secs) {
        if (s.name.starts_with(".debug_")) {
            return true;
        }
    }
    return false;
}

bool isGdbPtraceDenied(const ProcResult& res)
{
    const std::string combined = res.stdoutText + "\n" + res.stderrText;
    return combined.find("Operation not permitted") != std::string::npos
        || combined.find("Could not trace the inferior process") != std::string::npos
        || combined.find("ptrace:") != std::string::npos;
}

void verifyLlvmDwarfDump(const std::filesystem::path& binPath)
{
    if (!hasExecutableInPath("llvm-dwarfdump")) {
        return;
    }
    const auto res = runCommand({"llvm-dwarfdump", "--verify", binPath.string()});
    EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_NE(res.stdoutText.find("No errors."), std::string::npos) << res.stdoutText;
    EXPECT_EQ(res.stdoutText.find("warning:"), std::string::npos) << res.stdoutText;
    EXPECT_EQ(res.stderrText.find("warning:"), std::string::npos) << res.stderrText;
}

void verifyDwarf5BinaryStructure(const std::vector<uint8_t>& bytes, bool expectDynamic)
{
    ASSERT_GT(bytes.size(), 64U);
    const auto secs = parseElfSections(bytes);
    ASSERT_FALSE(secs.empty());

    const auto* dinfo = findSection(secs, ".debug_info");
    const auto* dabbrev = findSection(secs, ".debug_abbrev");
    const auto* dline = findSection(secs, ".debug_line");
    const auto* dstr = findSection(secs, ".debug_str");
    const auto* symtab = findSection(secs, ".symtab");
    const auto* strtab = findSection(secs, ".strtab");
    const auto* shstrtab = findSection(secs, ".shstrtab");

    ASSERT_NE(dinfo, nullptr);
    ASSERT_NE(dabbrev, nullptr);
    ASSERT_NE(dline, nullptr);
    ASSERT_NE(dstr, nullptr);
    ASSERT_NE(symtab, nullptr);
    ASSERT_NE(strtab, nullptr);
    ASSERT_NE(shstrtab, nullptr);

    EXPECT_EQ(symtab->type, 2U); // SHT_SYMTAB
    EXPECT_EQ(strtab->type, 3U); // SHT_STRTAB
    EXPECT_EQ(shstrtab->type, 3U); // SHT_STRTAB
    EXPECT_GT(symtab->size, 24U);
    EXPECT_GT(strtab->size, 1U);
    EXPECT_GT(dabbrev->size, 10U);
    EXPECT_GT(dstr->size, 10U);

    // Verify DWARF v5 Compile Unit header in .debug_info:
    // unit_length (4), version=5 (2), unit_type=DW_UT_compile (1), address_size=8 (1), abbrev_offset=0 (4).
    ASSERT_GE(dinfo->size, 12U);
    ASSERT_LE(dinfo->offset + dinfo->size, bytes.size());
    const size_t ioff = static_cast<size_t>(dinfo->offset);
    EXPECT_EQ(readU32Le(bytes, ioff) + 4U, dinfo->size);
    EXPECT_EQ(readU16Le(bytes, ioff + 4U), 5U);
    EXPECT_EQ(bytes[ioff + 6U], 0x01U); // DW_UT_compile
    EXPECT_EQ(bytes[ioff + 7U], 8U); // address_size
    EXPECT_EQ(readU32Le(bytes, ioff + 8U), 0U); // debug_abbrev_offset

    // Verify DWARF v5 Line Number Program header in .debug_line:
    // unit_length (4), version=5 (2), address_size=8 (1), segment_selector_size=0 (1).
    ASSERT_GE(dline->size, 12U);
    ASSERT_LE(dline->offset + dline->size, bytes.size());
    const size_t loff = static_cast<size_t>(dline->offset);
    EXPECT_EQ(readU32Le(bytes, loff) + 4U, dline->size);
    EXPECT_EQ(readU16Le(bytes, loff + 4U), 5U);
    EXPECT_EQ(bytes[loff + 6U], 8U); // address_size
    EXPECT_EQ(bytes[loff + 7U], 0U); // segment_selector_size

    if (expectDynamic) {
        EXPECT_NE(findSection(secs, ".interp"), nullptr);
        EXPECT_NE(findSection(secs, ".dynsym"), nullptr);
        EXPECT_NE(findSection(secs, ".dynstr"), nullptr);
        EXPECT_NE(findSection(secs, ".dynamic"), nullptr);
        EXPECT_NE(findSection(secs, ".got"), nullptr);
    }
}

void verifyGdbOfflineDwarf(const std::filesystem::path& binPath, const std::string& fnName,
                           const std::string& sourceFileName, int targetLine)
{
    const auto offlineRes = runCommand({
        "gdb",
        "-q",
        "-nx",
        "-nh",
        "-batch",
        "-iex",
        "set debuginfod enabled off",
        "-iex",
        "set disable-randomization off",
        "-ex",
        "info functions",
        "-ex",
        "info line " + fnName,
        "-ex",
        "info line " + sourceFileName + ":" + std::to_string(targetLine),
        binPath.string(),
    });
    EXPECT_EQ(offlineRes.exitCode, 0) << "stdout:\n" << offlineRes.stdoutText << "\nstderr:\n" << offlineRes.stderrText;
    EXPECT_NE(offlineRes.stdoutText.find(fnName), std::string::npos) << offlineRes.stdoutText;
    EXPECT_NE(offlineRes.stdoutText.find(sourceFileName), std::string::npos) << offlineRes.stdoutText;
    EXPECT_NE(offlineRes.stdoutText.find("Line " + std::to_string(targetLine)), std::string::npos)
        << offlineRes.stdoutText;
}

void verifyExternalToolsForProbe(const std::filesystem::path& binPath, const std::filesystem::path& homeDir,
                                 const std::string& sourceFileName)
{
    verifyLlvmDwarfDump(binPath);

    if (hasExecutableInPath("readelf")) {
        const auto lineRes = runCommand({"readelf", "--debug-dump=decodedline", binPath.string()});
        EXPECT_EQ(lineRes.exitCode, 0) << lineRes.stderrText;
        EXPECT_NE(lineRes.stdoutText.find(sourceFileName), std::string::npos) << lineRes.stdoutText;
        EXPECT_NE(lineRes.stdoutText.find(std::to_string(kInnerReturnLine)), std::string::npos) << lineRes.stdoutText;

        const auto infoRes = runCommand({"readelf", "--debug-dump=info", binPath.string()});
        EXPECT_EQ(infoRes.exitCode, 0) << infoRes.stderrText;
        EXPECT_NE(infoRes.stdoutText.find("DW_TAG_compile_unit"), std::string::npos) << infoRes.stdoutText;
        EXPECT_NE(infoRes.stdoutText.find("DW_TAG_subprogram"), std::string::npos) << infoRes.stdoutText;
        EXPECT_NE(infoRes.stdoutText.find("inner"), std::string::npos) << infoRes.stdoutText;
        EXPECT_NE(infoRes.stdoutText.find("outer"), std::string::npos) << infoRes.stdoutText;
        EXPECT_NE(infoRes.stdoutText.find("main"), std::string::npos) << infoRes.stdoutText;
        EXPECT_NE(infoRes.stdoutText.find("Pair"), std::string::npos) << infoRes.stdoutText;
    }

    if (hasExecutableInPath("gdb")) {
        ScopedSetEnv homeEnv("HOME", homeDir.string());

        // 1. Breakpoint by function name: verify backtrace and parameter values.
        const auto fnBpRes = runCommand({
            "gdb",
            "-q",
            "-nx",
            "-nh",
            "-batch",
            "-iex",
            "set debuginfod enabled off",
            "-iex",
            "set disable-randomization off",
            "-ex",
            "break inner",
            "-ex",
            "run",
            "-ex",
            "bt",
            "-ex",
            "print a",
            "-ex",
            "print b",
            "-ex",
            "print u",
            "-ex",
            "print flag",
            "-ex",
            "print p",
            "-ex",
            "continue",
            binPath.string(),
        });
        if (isGdbPtraceDenied(fnBpRes)) {
            verifyGdbOfflineDwarf(binPath, "inner", sourceFileName, kInnerFirstLine);
            return;
        }
        EXPECT_EQ(fnBpRes.exitCode, 0) << "stdout:\n" << fnBpRes.stdoutText << "\nstderr:\n" << fnBpRes.stderrText;
        EXPECT_NE(fnBpRes.stdoutText.find("inner ("), std::string::npos) << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find("outer ("), std::string::npos) << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find("main ()"), std::string::npos) << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find(sourceFileName + ":" + std::to_string(kOuterCallLine)), std::string::npos)
            << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find(sourceFileName + ":" + std::to_string(kMainCallLine)), std::string::npos)
            << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find("$1 = 15"), std::string::npos) << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find("$2 = 200"), std::string::npos) << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find("$3 = 42"), std::string::npos) << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find("$4 = true"), std::string::npos) << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find("x = 7"), std::string::npos) << fnBpRes.stdoutText;
        EXPECT_NE(fnBpRes.stdoutText.find("y = 100"), std::string::npos) << fnBpRes.stdoutText;

        // 2. Breakpoint by file:line: verify exact line hit, backtrace, and initialized local variables.
        const auto lineBpRes = runCommand({
            "gdb",
            "-q",
            "-nx",
            "-nh",
            "-batch",
            "-iex",
            "set debuginfod enabled off",
            "-iex",
            "set disable-randomization off",
            "-ex",
            "break " + sourceFileName + ":" + std::to_string(kInnerReturnLine),
            "-ex",
            "run",
            "-ex",
            "bt",
            "-ex",
            "print sum",
            "-ex",
            "print tag",
            "-ex",
            "continue",
            binPath.string(),
        });
        EXPECT_EQ(lineBpRes.exitCode, 0) << "stdout:\n"
                                         << lineBpRes.stdoutText << "\nstderr:\n"
                                         << lineBpRes.stderrText;
        EXPECT_NE(lineBpRes.stdoutText.find(sourceFileName + ":" + std::to_string(kInnerReturnLine)), std::string::npos)
            << lineBpRes.stdoutText;
        EXPECT_NE(lineBpRes.stdoutText.find("$1 = 322"), std::string::npos) << lineBpRes.stdoutText;
        EXPECT_NE(lineBpRes.stdoutText.find("$2 = 99"), std::string::npos) << lineBpRes.stdoutText;
    }
}

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace NativeDwarfDebugDetail

#if defined(__linux__) && defined(__x86_64__)

TEST(NativeDwarfDebugTest, BootstrapStaticElf64Dwarf5AndZeroOverheadWithoutG)
{
    using namespace NativeDwarfDebugDetail;

    const auto tmpDir = makeUniqueTempDir("stria_dwarf5_bs_");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    const auto srcPath = tmpDir / "probe.stria";
    ASSERT_TRUE(writeTextFile(srcPath, kDebugProbeSource));

    const auto noDbgBin = tmpDir / "probe_nodbg";
    const auto dbgBin = tmpDir / "probe_dbg";
    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDir);
    ScopedSetEnv xdgEnv("XDG_CACHE_HOME", (tmpDir / "cache").string());
    ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");
    ScopedSetEnv noCacheEnv("STRIA_NO_CACHE", "1");

    // Build without -g under empty PATH: must have zero .debug_* sections and stay compact.
    {
        ScopedSetEnv emptyPath("PATH", "");
        const auto res = runCommand({
            STRIA_BOOTSTRAP_BIN_PATH,
            "build-native",
            srcPath.string(),
            "-o",
            noDbgBin.string(),
        });
        ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    }
    const auto noDbgBytes = readBinaryFile(noDbgBin);
    ASSERT_FALSE(noDbgBytes.empty());
    EXPECT_LE(noDbgBytes.size(), 16384U);
    EXPECT_FALSE(hasAnyDebugSection(noDbgBytes));
    EXPECT_EQ(runCommand({noDbgBin.string()}).exitCode, 0);

    // Build with -g under empty PATH: must emit valid DWARF v5 sections and run cleanly.
    {
        ScopedSetEnv emptyPath("PATH", "");
        const auto res = runCommand({
            STRIA_BOOTSTRAP_BIN_PATH,
            "build-native",
            "-g",
            srcPath.string(),
            "-o",
            dbgBin.string(),
        });
        ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    }
    const auto dbgBytes = readBinaryFile(dbgBin);
    verifyDwarf5BinaryStructure(dbgBytes, false);
    EXPECT_EQ(runCommand({dbgBin.string()}).exitCode, 0);
    verifyExternalToolsForProbe(dbgBin, tmpDir, "probe.stria");
}

TEST(NativeDwarfDebugTest, SelfHostStaticElf64Dwarf5BuildNativeAndBuild)
{
    using namespace NativeDwarfDebugDetail;

    const auto selfHost = ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = makeUniqueTempDir("stria_dwarf5_sh_");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    const auto srcPath = tmpDir / "sh_probe.stria";
    ASSERT_TRUE(writeTextFile(srcPath, kDebugProbeSource));

    const auto noDbgBin = tmpDir / "sh_nodbg";
    const auto dbgNativeBin = tmpDir / "sh_dbg_native";
    const auto dbgBuildBin = tmpDir / "sh_dbg_build";

    ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    ScopedSetEnv xdgEnv("XDG_CACHE_HOME", (tmpDir / "cache").string());
    ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");
    ScopedSetEnv noCacheEnv("STRIA_NO_CACHE", "1");

    // Without -g: zero .debug_* sections and compact <= 16384 B static ELF64.
    {
        ScopedSetEnv emptyPath("PATH", "");
        const auto res = runCommand({
            selfHost->native.string(),
            "build-native",
            srcPath.string(),
            "-o",
            noDbgBin.string(),
        });
        ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    }
    const auto noDbgBytes = readBinaryFile(noDbgBin);
    ASSERT_FALSE(noDbgBytes.empty());
    EXPECT_LE(noDbgBytes.size(), 16384U);
    EXPECT_FALSE(hasAnyDebugSection(noDbgBytes));
    EXPECT_EQ(runCommand({noDbgBin.string()}).exitCode, 0);

    // Self-hosted build-native -g under empty PATH.
    {
        ScopedSetEnv emptyPath("PATH", "");
        const auto res = runCommand({
            selfHost->native.string(),
            "build-native",
            "-g",
            srcPath.string(),
            "-o",
            dbgNativeBin.string(),
        });
        ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    }
    const auto dbgNativeBytes = readBinaryFile(dbgNativeBin);
    verifyDwarf5BinaryStructure(dbgNativeBytes, false);
    EXPECT_EQ(runCommand({dbgNativeBin.string()}).exitCode, 0);
    verifyExternalToolsForProbe(dbgNativeBin, tmpDir, "sh_probe.stria");

    // Self-hosted build --backend=native --debug-info under empty PATH.
    {
        ScopedSetEnv emptyPath("PATH", "");
        const auto res = runCommand({
            selfHost->native.string(),
            "build",
            "--backend=native",
            "--debug-info",
            srcPath.string(),
            "-o",
            dbgBuildBin.string(),
        });
        ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    }
    const auto dbgBuildBytes = readBinaryFile(dbgBuildBin);
    verifyDwarf5BinaryStructure(dbgBuildBytes, false);
    EXPECT_EQ(runCommand({dbgBuildBin.string()}).exitCode, 0);
    verifyLlvmDwarfDump(dbgBuildBin);
}

TEST(NativeDwarfDebugTest, SelfHostDynamicElf64PreservesDynamicSectionsAndDwarf5)
{
    using namespace NativeDwarfDebugDetail;

    const auto selfHost = ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = makeUniqueTempDir("stria_dwarf5_dyn_");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    const auto srcPath = tmpDir / "dyn_probe.stria";
    ASSERT_TRUE(writeTextFile(srcPath, kDynDebugProbeSource));

    const auto dynBin = tmpDir / "dyn_probe_dbg";

    ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    ScopedSetEnv xdgEnv("XDG_CACHE_HOME", (tmpDir / "cache").string());
    ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");
    ScopedSetEnv noCacheEnv("STRIA_NO_CACHE", "1");

    {
        ScopedSetEnv emptyPath("PATH", "");
        const auto res = runCommand({
            selfHost->native.string(),
            "build-native",
            "-g",
            srcPath.string(),
            "-o",
            dynBin.string(),
        });
        ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    }

    const auto dynBytes = readBinaryFile(dynBin);
    verifyDwarf5BinaryStructure(dynBytes, true);
    EXPECT_EQ(runCommand({dynBin.string()}).exitCode, 0);
    verifyLlvmDwarfDump(dynBin);

    if (hasExecutableInPath("gdb")) {
        ScopedSetEnv homeEnv("HOME", tmpDir.string());
        const auto gdbRes = runCommand({
            "gdb",
            "-q",
            "-nx",
            "-nh",
            "-batch",
            "-iex",
            "set debuginfod enabled off",
            "-iex",
            "set disable-randomization off",
            "-ex",
            "break dyn_probe.stria:" + std::to_string(kDynReturnLine),
            "-ex",
            "run",
            "-ex",
            "bt",
            "-ex",
            "print n",
            "-ex",
            "print bonus",
            "-ex",
            "print mag",
            "-ex",
            "print total",
            "-ex",
            "continue",
            dynBin.string(),
        });
        if (isGdbPtraceDenied(gdbRes)) {
            verifyGdbOfflineDwarf(dynBin, "compute_abs", "dyn_probe.stria", kDynReturnLine);
            return;
        }
        EXPECT_EQ(gdbRes.exitCode, 0) << "stdout:\n" << gdbRes.stdoutText << "\nstderr:\n" << gdbRes.stderrText;
        EXPECT_NE(gdbRes.stdoutText.find("compute_abs ("), std::string::npos) << gdbRes.stdoutText;
        EXPECT_NE(gdbRes.stdoutText.find("main ()"), std::string::npos) << gdbRes.stdoutText;
        EXPECT_NE(gdbRes.stdoutText.find("$1 = -25"), std::string::npos) << gdbRes.stdoutText;
        EXPECT_NE(gdbRes.stdoutText.find("$2 = 17"), std::string::npos) << gdbRes.stdoutText;
        EXPECT_NE(gdbRes.stdoutText.find("$3 = 25"), std::string::npos) << gdbRes.stdoutText;
        EXPECT_NE(gdbRes.stdoutText.find("$4 = 42"), std::string::npos) << gdbRes.stdoutText;
    }
}

TEST(NativeDwarfDebugTest, RejectsDebugInfoOnUnsupportedNativeTargets)
{
    using namespace NativeDwarfDebugDetail;

    const auto selfHost = ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = makeUniqueTempDir("stria_dwarf5_unsup_");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    const auto srcPath = tmpDir / "unsup.stria";
    ASSERT_TRUE(writeTextFile(srcPath, kDebugProbeSource));

    ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    ScopedSetEnv xdgEnv("XDG_CACHE_HOME", (tmpDir / "cache").string());
    ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");
    ScopedSetEnv noCacheEnv("STRIA_NO_CACHE", "1");

    const std::vector<std::string> compilers = {
        STRIA_BOOTSTRAP_BIN_PATH,
        selfHost->native.string(),
    };
    for (const auto& compiler : compilers) {
        ScopedSetEnv emptyPath("PATH", "");
        const auto wasmRes = runCommand({
            compiler,
            "build-native",
            "--target",
            "wasm32",
            "-g",
            srcPath.string(),
            "-o",
            (tmpDir / "out.wasm").string(),
        });
        EXPECT_NE(wasmRes.exitCode, 0) << compiler;
        EXPECT_NE(wasmRes.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos)
            << compiler << ": " << wasmRes.stderrText;

        const auto objRes = runCommand({
            compiler,
            "build-native",
            "--target",
            "x86_64-windows-pe",
            "--emit-obj",
            "--debug-info",
            srcPath.string(),
            "-o",
            (tmpDir / "out.obj").string(),
        });
        EXPECT_NE(objRes.exitCode, 0) << compiler;
        EXPECT_NE(objRes.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos)
            << compiler << ": " << objRes.stderrText;
    }

    // Also verify both compilers reject -g for --emit-obj, --emit-staticlib, and --emit-sharedlib on x86_64-linux-elf.
    for (const auto& compiler : compilers) {
        ScopedSetEnv emptyPath("PATH", "");
        const auto objRes = runCommand({
            compiler,
            "build-native",
            "--emit-obj",
            "-g",
            srcPath.string(),
            "-o",
            (tmpDir / "linux.o").string(),
        });
        EXPECT_NE(objRes.exitCode, 0) << compiler;
        EXPECT_NE(objRes.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos)
            << compiler << ": " << objRes.stderrText;

        const auto arRes = runCommand({
            compiler,
            "build-native",
            "--emit-staticlib",
            "-g",
            srcPath.string(),
            "-o",
            (tmpDir / "liblinux.a").string(),
        });
        EXPECT_NE(arRes.exitCode, 0) << compiler;
        EXPECT_NE(arRes.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos)
            << compiler << ": " << arRes.stderrText;

        const auto soRes = runCommand({
            compiler,
            "build-native",
            "--emit-sharedlib",
            "-g",
            srcPath.string(),
            "-o",
            (tmpDir / "liblinux.so").string(),
        });
        EXPECT_NE(soRes.exitCode, 0) << compiler;
        EXPECT_NE(soRes.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos)
            << compiler << ": " << soRes.stderrText;
    }
}

TEST(NativeDwarfDebugTest, BuildCacheSeparatesDebugInfoAndNonDebugBuilds)
{
    using namespace NativeDwarfDebugDetail;

    const auto selfHost = ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = makeUniqueTempDir("stria_dwarf5_cache_");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    const auto srcPath = tmpDir / "cache_probe.stria";
    ASSERT_TRUE(writeTextFile(srcPath, kDebugProbeSource));

    const auto cacheDir = tmpDir / "cache";
    const auto outBin = tmpDir / "out_bin";

    ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    ScopedSetEnv xdgEnv("XDG_CACHE_HOME", cacheDir.string());
    ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");
    ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    // Test cache key separation on both bootstrap and self-hosted native binaries.
    const std::vector<std::string> compilers = {
        STRIA_BOOTSTRAP_BIN_PATH,
        selfHost->native.string(),
    };
    for (const auto& compiler : compilers) {
        // 1. Build without -g.
        {
            ScopedSetEnv emptyPath("PATH", "");
            const auto r1 = runCommand({
                compiler,
                "build-native",
                "--cache-dir",
                cacheDir.string(),
                srcPath.string(),
                "-o",
                outBin.string(),
            });
            ASSERT_EQ(r1.exitCode, 0) << compiler << ": " << r1.stderrText;
        }
        EXPECT_FALSE(hasAnyDebugSection(readBinaryFile(outBin))) << compiler;

        // 2. Build WITH -g to the exact same output path: cache must miss and emit DWARF v5.
        {
            ScopedSetEnv emptyPath("PATH", "");
            const auto r2 = runCommand({
                compiler,
                "build-native",
                "-g",
                "--cache-dir",
                cacheDir.string(),
                srcPath.string(),
                "-o",
                outBin.string(),
            });
            ASSERT_EQ(r2.exitCode, 0) << compiler << ": " << r2.stderrText;
        }
        EXPECT_TRUE(hasAnyDebugSection(readBinaryFile(outBin))) << compiler;

        // 3. Build WITHOUT -g again to the same output path: cache must miss and strip DWARF.
        {
            ScopedSetEnv emptyPath("PATH", "");
            const auto r3 = runCommand({
                compiler,
                "build-native",
                "--cache-dir",
                cacheDir.string(),
                srcPath.string(),
                "-o",
                outBin.string(),
            });
            ASSERT_EQ(r3.exitCode, 0) << compiler << ": " << r3.stderrText;
        }
        EXPECT_FALSE(hasAnyDebugSection(readBinaryFile(outBin))) << compiler;
    }

    // 4. Verify C11 backend forwards -g cleanly and separates cache keys (non-g -> -g -> non-g).
    const auto cCompilers = detectCCompilers();
    if (!cCompilers.empty()) {
        const auto cOut = tmpDir / "c_dbg_bin";
        const auto c1 = runCommand({
            selfHost->native.string(),
            "build",
            "--backend=c",
            "--cc",
            cCompilers.front(),
            "--cache-dir",
            cacheDir.string(),
            srcPath.string(),
            "-o",
            cOut.string(),
        });
        ASSERT_EQ(c1.exitCode, 0) << c1.stderrText;
        EXPECT_FALSE(hasAnyDebugSection(readBinaryFile(cOut)));
        EXPECT_EQ(runCommand({cOut.string()}).exitCode, 0);

        const auto c2 = runCommand({
            selfHost->native.string(),
            "build",
            "--backend=c",
            "--cc",
            cCompilers.front(),
            "-g",
            "--cache-dir",
            cacheDir.string(),
            srcPath.string(),
            "-o",
            cOut.string(),
        });
        ASSERT_EQ(c2.exitCode, 0) << c2.stderrText;
        EXPECT_TRUE(hasAnyDebugSection(readBinaryFile(cOut)));
        EXPECT_EQ(runCommand({cOut.string()}).exitCode, 0);

        const auto c3 = runCommand({
            selfHost->native.string(),
            "build",
            "--backend=c",
            "--cc",
            cCompilers.front(),
            "--cache-dir",
            cacheDir.string(),
            srcPath.string(),
            "-o",
            cOut.string(),
        });
        ASSERT_EQ(c3.exitCode, 0) << c3.stderrText;
        EXPECT_FALSE(hasAnyDebugSection(readBinaryFile(cOut)));
        EXPECT_EQ(runCommand({cOut.string()}).exitCode, 0);
    }
}

#endif // defined(__linux__) && defined(__x86_64__)
