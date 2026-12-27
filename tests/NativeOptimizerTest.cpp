// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "Rvsdg.h"
#include "Sema.h"
#include "Source.h"
#include "SpirvEmit.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#if defined(__linux__) && defined(__x86_64__)
#include "SelfHostTestHelpers.h"
#endif

namespace NativeOptimizerDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

struct CheckedSourceUnit
{
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    Stria::NodeId root = Stria::kInvalidNode;
    Stria::SemaResult sema;
};

CheckedSourceUnit checkSingleSource(std::string_view code)
{
    CheckedSourceUnit u;
    const auto fid = u.sources.addFile("<opt_test>", std::string(code));
    const auto tokens = Stria::lexFile(fid, u.sources, u.strings, u.diags);
    u.root = Stria::parseFile(tokens, u.sources, u.strings, u.ast, u.diags);
    if (!u.diags.hasErrors()) {
        u.sema = Stria::checkModule(u.ast, u.root, u.strings, u.diags);
    }
    return u;
}

bool regionHasOp(const Stria::RvsdgGraph& g, Stria::RvsdgRegionId reg, Stria::RvsdgOp targetOp)
{
    for (Stria::RvsdgNodeId cur = g.regionFirstNode[reg]; cur != Stria::kInvalidRvsdgNode;
         cur = g.nodeNextInRegion[cur]) {
        const Stria::RvsdgOp op = g.nodeOps[cur];
        if (op == targetOp) {
            return true;
        }
        if (op == Stria::RvsdgOp::Gamma) {
            const Stria::RvsdgRegionId greg = g.nodeAux[cur];
            const uint32_t ss = g.regionSubStart[greg];
            const uint32_t sc = g.regionSubCount[greg];
            for (uint32_t si = 0; si < sc; ++si) {
                if (regionHasOp(g, g.subregionPool[ss + si], targetOp)) {
                    return true;
                }
            }
        } else if (op == Stria::RvsdgOp::Theta) {
            if (regionHasOp(g, g.nodeAux[cur], targetOp)) {
                return true;
            }
        }
    }
    return false;
}

bool regionHasConstInt(const Stria::RvsdgGraph& g, Stria::RvsdgRegionId reg, uint64_t expectedVal)
{
    for (Stria::RvsdgNodeId cur = g.regionFirstNode[reg]; cur != Stria::kInvalidRvsdgNode;
         cur = g.nodeNextInRegion[cur]) {
        const Stria::RvsdgOp op = g.nodeOps[cur];
        if (op == Stria::RvsdgOp::ConstInt && g.nodeImmU64[cur] == expectedVal) {
            return true;
        }
        if (op == Stria::RvsdgOp::Gamma) {
            const Stria::RvsdgRegionId greg = g.nodeAux[cur];
            const uint32_t ss = g.regionSubStart[greg];
            const uint32_t sc = g.regionSubCount[greg];
            for (uint32_t si = 0; si < sc; ++si) {
                if (regionHasConstInt(g, g.subregionPool[ss + si], expectedVal)) {
                    return true;
                }
            }
        } else if (op == Stria::RvsdgOp::Theta) {
            if (regionHasConstInt(g, g.nodeAux[cur], expectedVal)) {
                return true;
            }
        }
    }
    return false;
}

const Stria::RvsdgFunction* findRvsdgFn(const Stria::RvsdgModule& mod, const Stria::StringPool& strings,
                                        std::string_view name)
{
    for (const auto& rf : mod.functions) {
        if (strings.view(rf.name) == name) {
            return &rf;
        }
    }
    return nullptr;
}

struct SpirvArrayLengthStats
{
    uint32_t totalArrayLengths = 0;
    uint32_t entryBlockArrayLengths = 0;
    uint32_t nonEntryArrayLengths = 0;
    uint32_t distinctBuffers = 0;
};

SpirvArrayLengthStats inspectSpirvArrayLengths(const std::vector<uint32_t>& words)
{
    SpirvArrayLengthStats stats;
    constexpr uint16_t kOpArrayLength = 68U;
    constexpr uint16_t kOpLabel = 248U;
    constexpr uint16_t kOpFunction = 54U;
    constexpr uint16_t kOpFunctionEnd = 56U;

    bool inFn = false;
    uint32_t labelIndex = 0;
    std::unordered_set<uint32_t> buffers;

    size_t i = 5U;
    while (i < words.size()) {
        const uint32_t hdr = words[i];
        const uint16_t wc = static_cast<uint16_t>(hdr >> 16U);
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || i + wc > words.size()) {
            break;
        }
        if (op == kOpFunction) {
            inFn = true;
            labelIndex = 0U;
        } else if (op == kOpFunctionEnd) {
            inFn = false;
        } else if (inFn && op == kOpLabel) {
            ++labelIndex;
        } else if (inFn && op == kOpArrayLength && wc >= 5U) {
            ++stats.totalArrayLengths;
            buffers.insert(words[i + 3U]);
            if (labelIndex == 1U) {
                ++stats.entryBlockArrayLengths;
            } else {
                ++stats.nonEntryArrayLengths;
            }
        }
        i += wc;
    }
    stats.distinctBuffers = static_cast<uint32_t>(buffers.size());
    return stats;
}

void validateSpirvWithVulkan11(const std::vector<uint32_t>& words, const char* label)
{
    ASSERT_GE(words.size(), 5U) << label;
    EXPECT_EQ(words[0], 0x07230203U) << label;
    EXPECT_EQ(words[1], 0x00010300U) << label;

    if (!StriaTest::hasExecutableInPath("spirv-val")) {
        return;
    }
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_opt_spv");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto spvPath = tmpDir / "kernel.spv";
    {
        std::ofstream out(spvPath, std::ios::binary);
        out.write(reinterpret_cast<const char*>(words.data()),
                  static_cast<std::streamsize>(words.size() * sizeof(uint32_t)));
        ASSERT_TRUE(out.good());
    }
    const ProcResult valRes = runCommand({"spirv-val", "--target-env", "vulkan1.1", spvPath.string()});
    if (valRes.exitCode != 0 && StriaTest::hasExecutableInPath("spirv-dis")) {
        const ProcResult disRes = runCommand({"spirv-dis", spvPath.string()});
        ADD_FAILURE() << "spirv-val failed for " << label << "\nstderr:\n"
                      << valRes.stderrText << "\ndisassembly:\n"
                      << disRes.stdoutText;
    } else {
        EXPECT_EQ(valRes.exitCode, 0) << label << "\nstderr:\n" << valRes.stderrText;
    }
}

#if defined(__linux__) && defined(__x86_64__)

using ScopedEnvValue = StriaTest::ScopedSetEnv;

// Counts actual stack-frame memory accesses ([rbp-disp]) while excluding lea address calculations.
uint32_t countRbpMemoryAccesses(std::string_view disasm)
{
    uint32_t count = 0U;
    size_t pos = 0U;
    while (pos < disasm.size()) {
        const size_t nl = disasm.find('\n', pos);
        const std::string_view line =
            (nl == std::string_view::npos) ? disasm.substr(pos) : disasm.substr(pos, nl - pos);
        const bool isLea =
            (line.find("lea ") != std::string_view::npos) || (line.find("lea\t") != std::string_view::npos);
        if (!isLea && (line.find("(%rbp)") != std::string_view::npos || line.find("[rbp-") != std::string_view::npos)) {
            ++count;
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1U;
    }
    return count;
}

bool extractSpirvWordsFromGeneratedC(std::string_view cSrc, std::vector<uint32_t>& wordsOut)
{
    wordsOut.clear();
    const size_t magicPos = cSrc.find("0x07230203");
    if (magicPos == std::string_view::npos) {
        return false;
    }
    const size_t openBrace = cSrc.rfind('{', magicPos);
    if (openBrace == std::string_view::npos) {
        return false;
    }
    const size_t closeBrace = cSrc.find('}', magicPos);
    if (closeBrace == std::string_view::npos) {
        return false;
    }
    size_t i = openBrace + 1U;
    while (i < closeBrace) {
        while (i < closeBrace
               && (cSrc[i] == ' ' || cSrc[i] == '\t' || cSrc[i] == '\n' || cSrc[i] == '\r' || cSrc[i] == ',')) {
            ++i;
        }
        if (i >= closeBrace) {
            break;
        }
        size_t end = i;
        while (end < closeBrace && cSrc[end] != ',' && cSrc[end] != ' ' && cSrc[end] != '\n' && cSrc[end] != '\r') {
            ++end;
        }
        std::string tok(cSrc.substr(i, end - i));
        while (!tok.empty() && (tok.back() == 'U' || tok.back() == 'u')) {
            tok.pop_back();
        }
        if (!tok.empty()) {
            char* parseEnd = nullptr;
            const unsigned long val = std::strtoul(tok.c_str(), &parseEnd, 0);
            if (parseEnd != tok.c_str()) {
                wordsOut.push_back(static_cast<uint32_t>(val));
            }
        }
        i = end;
    }
    return wordsOut.size() >= 5U;
}

#endif

TEST(NativeOptimizerTest, RvsdgAlgebraicBitStrengthAndSaturatingRewrites)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_opt_rvsdg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(
module rvsdg_opt_suite

fn algebraic_identities(x: u32) -> u32 {
    let a = (x + 0u32) - 0u32
    let b = a * 1u32
    let c = (b & 0xFFFFFFFFu32) | 0u32
    let d = c ^ 0u32
    let e = (d & d) | d
    e
}

fn algebraic_zero_fold(x: u32) -> u32 {
    let z1 = x - x
    let z2 = x * 0u32
    let z3 = x & 0u32
    let z4 = x ^ x
    z1 +% z2 +% z3 +% z4
}

fn shift_roundtrip_elided(x: u32, b: u8, s: i8) -> u32 {
    let masked = x & 0xFFu32
    let r1 = (masked << 8u32) >> 8u32
    let w = u32.from(b)
    let r2 = (w << 16u32) >> 16u32
    let sw = i32.from(s)
    let r3 = (sw << 16) >> 16
    r1 +% r2 +% bitcast.[u32](r3)
}

fn shift_roundtrip_preserved(x: u32) -> u32 {
    (x << 8u32) >> 8u32
}

fn strength_reduce_pow2(x: u32) -> u32 {
    let m = x *% 8u32
    let d = x / 16u32
    let r = x % 32u32
    let d2 = div_or(x, 8u32, 99u32)
    let r2 = rem_or(x, 16u32, 99u32)
    m +% d +% r +% d2 +% r2
}

fn bounded_mul_strength_reduce() -> u32 {
    var acc = 0u32
    for i in 0u32..128u32 {
        acc = acc +% (i * 8u32)
    }
    acc
}

fn saturating_const_fold(x: u32) -> u32 {
    let s1 = 250u8 +| 20u8
    let s2 = 10u8 -| 40u8
    let s3 = 120i8 +| 20i8
    let s4 = -120i8 -| 20i8
    let id1 = (x +| 0u32) -| 0u32
    let z = x -| x
    u32.from(s1) +% u32.from(s2) +% bitcast.[u32](i32.from(s3)) +% bitcast.[u32](i32.from(s4)) +% id1 +% z
}

fn main() -> i32 {
    let a = algebraic_identities(42u32)
    let z = algebraic_zero_fold(99u32)
    let sh = shift_roundtrip_elided(0x123456ABu32, 7u8, -5i8)
    let shp = shift_roundtrip_preserved(0x12345678u32)
    let sr = strength_reduce_pow2(100u32)
    let bm = bounded_mul_strength_reduce()
    let sc = saturating_const_fold(10u32)
    io.println(a)
    io.println(z)
    io.println(sh)
    io.println(shp)
    io.println(sr)
    io.println(bm)
    io.println(sc)
    0
}
)";

    const CheckedSourceUnit unit = checkSingleSource(kSrc);
    ASSERT_FALSE(unit.diags.hasErrors()) << unit.diags.renderHuman(unit.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(unit.ast, unit.strings, unit.sema);
    EXPECT_GT(mod.totalConstFolded, 15U);

    // Verify algebraic identities reduce to the parameter with no arithmetic/bitwise ops left.
    const auto* fId = findRvsdgFn(mod, unit.strings, "algebraic_identities");
    ASSERT_NE(fId, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fId->rootRegion, Stria::RvsdgOp::Add));
    EXPECT_FALSE(regionHasOp(mod.graph, fId->rootRegion, Stria::RvsdgOp::Sub));
    EXPECT_FALSE(regionHasOp(mod.graph, fId->rootRegion, Stria::RvsdgOp::Mul));
    EXPECT_FALSE(regionHasOp(mod.graph, fId->rootRegion, Stria::RvsdgOp::BitAnd));
    EXPECT_FALSE(regionHasOp(mod.graph, fId->rootRegion, Stria::RvsdgOp::BitOr));
    EXPECT_FALSE(regionHasOp(mod.graph, fId->rootRegion, Stria::RvsdgOp::BitXor));

    // Verify self-canceling and zero-annihilating expressions fold completely to 0.
    const auto* fZero = findRvsdgFn(mod, unit.strings, "algebraic_zero_fold");
    ASSERT_NE(fZero, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fZero->rootRegion, Stria::RvsdgOp::Sub));
    EXPECT_FALSE(regionHasOp(mod.graph, fZero->rootRegion, Stria::RvsdgOp::Mul));
    EXPECT_FALSE(regionHasOp(mod.graph, fZero->rootRegion, Stria::RvsdgOp::BitAnd));
    EXPECT_FALSE(regionHasOp(mod.graph, fZero->rootRegion, Stria::RvsdgOp::BitXor));
    EXPECT_FALSE(regionHasOp(mod.graph, fZero->rootRegion, Stria::RvsdgOp::WrapAdd));
    EXPECT_TRUE(regionHasConstInt(mod.graph, fZero->rootRegion, 0ULL));

    // Verify (x << k) >> k elides when known bits prove no high-bit loss.
    const auto* fShiftElide = findRvsdgFn(mod, unit.strings, "shift_roundtrip_elided");
    ASSERT_NE(fShiftElide, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fShiftElide->rootRegion, Stria::RvsdgOp::Shl));
    EXPECT_FALSE(regionHasOp(mod.graph, fShiftElide->rootRegion, Stria::RvsdgOp::Shr));

    // Verify (x << 8) >> 8 stays intact when high bits of x are unknown.
    const auto* fShiftKeep = findRvsdgFn(mod, unit.strings, "shift_roundtrip_preserved");
    ASSERT_NE(fShiftKeep, nullptr);
    EXPECT_TRUE(regionHasOp(mod.graph, fShiftKeep->rootRegion, Stria::RvsdgOp::Shl));
    EXPECT_TRUE(regionHasOp(mod.graph, fShiftKeep->rootRegion, Stria::RvsdgOp::Shr));

    // Verify power-of-two unsigned mul, div, and rem reduce to shifts and masks.
    const auto* fStrength = findRvsdgFn(mod, unit.strings, "strength_reduce_pow2");
    ASSERT_NE(fStrength, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fStrength->rootRegion, Stria::RvsdgOp::WrapMul));
    EXPECT_FALSE(regionHasOp(mod.graph, fStrength->rootRegion, Stria::RvsdgOp::Div));
    EXPECT_FALSE(regionHasOp(mod.graph, fStrength->rootRegion, Stria::RvsdgOp::Rem));
    EXPECT_FALSE(regionHasOp(mod.graph, fStrength->rootRegion, Stria::RvsdgOp::DivOr));
    EXPECT_FALSE(regionHasOp(mod.graph, fStrength->rootRegion, Stria::RvsdgOp::RemOr));
    EXPECT_TRUE(regionHasOp(mod.graph, fStrength->rootRegion, Stria::RvsdgOp::Shl));
    EXPECT_TRUE(regionHasOp(mod.graph, fStrength->rootRegion, Stria::RvsdgOp::Shr));
    EXPECT_TRUE(regionHasOp(mod.graph, fStrength->rootRegion, Stria::RvsdgOp::BitAnd));

    // Verify checked unsigned multiply in a bounded loop reduces to Shl when overflow is impossible.
    const auto* fBounded = findRvsdgFn(mod, unit.strings, "bounded_mul_strength_reduce");
    ASSERT_NE(fBounded, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fBounded->rootRegion, Stria::RvsdgOp::Mul));
    EXPECT_TRUE(regionHasOp(mod.graph, fBounded->rootRegion, Stria::RvsdgOp::Shl));

    // Verify saturating arithmetic constant folding and identity rules eliminate SatAdd and SatSub.
    const auto* fSat = findRvsdgFn(mod, unit.strings, "saturating_const_fold");
    ASSERT_NE(fSat, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fSat->rootRegion, Stria::RvsdgOp::SatAdd));
    EXPECT_FALSE(regionHasOp(mod.graph, fSat->rootRegion, Stria::RvsdgOp::SatSub));

    // Verify `stria query ir` CLI reflects the rewrites.
    const auto srcPath = guard.path() / "rvsdg_opt.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));
    const ProcResult irRes =
        runCommand({STRIA_BIN_PATH, "query", "ir", srcPath.string(), "strength_reduce_pow2", "--json"});
    ASSERT_EQ(irRes.exitCode, 0) << irRes.stderrText;
    EXPECT_NE(irRes.stdoutText.find("\"ok\":true"), std::string::npos) << irRes.stdoutText;
    EXPECT_EQ(irRes.stdoutText.find("\"WrapMul\""), std::string::npos) << irRes.stdoutText;
    EXPECT_EQ(irRes.stdoutText.find("\"Div\""), std::string::npos) << irRes.stdoutText;
    EXPECT_EQ(irRes.stdoutText.find("\"Rem\""), std::string::npos) << irRes.stdoutText;
    EXPECT_NE(irRes.stdoutText.find("\"Shl\""), std::string::npos) << irRes.stdoutText;
    EXPECT_NE(irRes.stdoutText.find("\"Shr\""), std::string::npos) << irRes.stdoutText;
    EXPECT_NE(irRes.stdoutText.find("\"BitAnd\""), std::string::npos) << irRes.stdoutText;
}

TEST(NativeOptimizerTest, SpirvEntryBlockHoistsOpArrayLength)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_opt_spirv");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kKernelSrc = R"(
module spirv_hoist_test

@flat @layout(std430)
struct Params {
    iters: u32,
}

@kernel(wg = (64, 1, 1), fp = .exact)
fn loop_slice_len(gid: u32, p: Params, src: view [f32], dst: view mut [f32]) {
    var acc: f32 = 0.0f32
    var i: u32 = 0u32
    loop {
        if i >= p.iters {
            break
        }
        let n = u32.trunc(Slice.len(src))
        if i < n {
            acc = acc + src[i]
        }
        let n2 = u32.trunc(Slice.len(src))
        if (i +% 1u32) < n2 {
            acc = acc + src[i +% 1u32]
        }
        i = i +% 1u32
    }
    if gid < u32.trunc(Slice.len(dst)) {
        dst[gid] = acc
    }
}

fn main() -> i32 {
    let spv = Kernel.spirv(loop_slice_len)
    if Slice.len(spv) >= 5usize { 0 } else { 1 }
}
)";

    const CheckedSourceUnit unit = checkSingleSource(kKernelSrc);
    ASSERT_FALSE(unit.diags.hasErrors()) << unit.diags.renderHuman(unit.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(unit.ast, unit.strings, unit.sema);
    const auto* rf = findRvsdgFn(mod, unit.strings, "loop_slice_len");
    ASSERT_NE(rf, nullptr);

    uint32_t fnIdx = 0U;
    for (uint32_t i = 0U; i < mod.functions.size(); ++i) {
        if (unit.strings.view(mod.functions[i].name) == "loop_slice_len") {
            fnIdx = i;
            break;
        }
    }

    const Stria::SpirvEmitResult spv = Stria::emitKernelSpirv(mod, fnIdx, unit.sema, unit.strings);
    ASSERT_TRUE(spv.ok) << spv.error;

    const SpirvArrayLengthStats stats = inspectSpirvArrayLengths(spv.words);
    // Exactly one OpArrayLength per referenced storage buffer, all hoisted into the entry block.
    EXPECT_EQ(stats.distinctBuffers, 2U);
    EXPECT_EQ(stats.totalArrayLengths, 2U);
    EXPECT_EQ(stats.entryBlockArrayLengths, 2U);
    EXPECT_EQ(stats.nonEntryArrayLengths, 0U);
    ASSERT_NO_FATAL_FAILURE(validateSpirvWithVulkan11(spv.words, "cpp_hoisted_loop_slice_len"));

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostGen2();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& gen2Bin = selfHost->gen2;

    const auto kernelPath = guard.path() / "hoist_kernel.stria";
    const auto emittedCPath = guard.path() / "hoist_kernel.c";
    ASSERT_TRUE(StriaTest::writeTextFile(kernelPath, kKernelSrc));
    const ProcResult emitRes =
        runCommand({gen2Bin.string(), "emit-c", kernelPath.string(), "-o", emittedCPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;

    std::string emittedCSrc;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(emittedCPath, emittedCSrc));
    std::vector<uint32_t> selfHostWords;
    ASSERT_TRUE(extractSpirvWordsFromGeneratedC(emittedCSrc, selfHostWords));

    const SpirvArrayLengthStats shStats = inspectSpirvArrayLengths(selfHostWords);
    EXPECT_EQ(shStats.distinctBuffers, 2U);
    EXPECT_EQ(shStats.totalArrayLengths, 2U);
    EXPECT_EQ(shStats.entryBlockArrayLengths, 2U);
    EXPECT_EQ(shStats.nonEntryArrayLengths, 0U);
    EXPECT_EQ(selfHostWords, spv.words) << "C++ and self-hosted SPIR-V emitters diverged";
    ASSERT_NO_FATAL_FAILURE(validateSpirvWithVulkan11(selfHostWords, "selfhost_hoisted_loop_slice_len"));
#endif
}

#if defined(__linux__) && defined(__x86_64__)

TEST(NativeOptimizerTest, NativeVsC11ParityTortureAndRegallocVerification)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_opt_torture");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& native2 = selfHost->native;

    // Comprehensive native-vs-C11 parity torture program.
    constexpr std::string_view kTortureSrc = R"(
module regalloc_torture

@flat
struct Pair {
    x: i64,
    y: i64,
}

enum Tag {
    Zero,
    One(i64),
    Two(i64, i64),
}

table Entity {
    id: u32,
    hp: i32,
    tag: u8,
}

fn sum10(a0: i64, a1: i64, a2: i64, a3: i64, a4: i64, a5: i64, a6: i64, a7: i64, a8: i64, a9: i64) -> i64 {
    let s1 = a0 + a1 + a2 + a3 + a4
    let s2 = a5 + a6 + a7 + a8 + a9
    s1 + s2
}

fn fib_rec(n: i64, bias: i64) -> i64 {
    if n <= 1i64 {
        return n + bias
    }
    let keep_a = n * 3i64
    let keep_b = bias + 1i64
    let lhs = fib_rec(n - 1i64, bias)
    let rhs = fib_rec(n - 2i64, bias)
    lhs + rhs + (keep_a - (n * 3i64)) + (keep_b - (bias + 1i64))
}

fn bump_inout(inout v: i64, delta: i64) {
    v = v + delta
}

fn nested_pressure(n: i64) -> i64 {
    // 10 live locals across nested loops force register allocation and spilling.
    var l0: i64 = 1i64
    var l1: i64 = 2i64
    var l2: i64 = 3i64
    var l3: i64 = 5i64
    var l4: i64 = 7i64
    var l5: i64 = 11i64
    var l6: i64 = 13i64
    var l7: i64 = 17i64
    var addr_acc: i64 = 0i64
    for i in 0i64..n {
        var inner: i64 = 0i64
        for j in 0i64..4i64 {
            let step = (i << 2i64) + j
            l0 = l0 +% step
            l1 = l1 ^ (step +% l0)
            l2 = l2 +% (l1 & 255i64)
            l3 = l3 +% (j + 1i64)
            l4 = l4 -% (j & 1i64)
            inner = inner +% (step & 15i64)
        }
        bump_inout(inout addr_acc, inner)
        l5 = l5 +% (l0 & 31i64)
        l6 = l6 +% (l2 & 63i64)
        l7 = l7 +% sum10(i, l0 & 7i64, l1 & 7i64, l2 & 7i64, l3 & 7i64, l4 & 7i64, l5 & 7i64, l6 & 7i64, l7 & 7i64, addr_acc & 7i64)
    }
    l0 +% l1 +% l2 +% l3 +% l4 +% l5 +% l6 +% l7 +% addr_acc
}

fn test_defer_and_early_return(flag: bool) -> i64 {
    var acc: i64 = 100i64
    var out: i64 = 0i64
    {
        var local_reg: i64 = 7i64
        defer {
            bump_inout(inout out, local_reg + acc)
        }
        for i in 0i64..5i64 {
            local_reg = local_reg + i
            acc = acc + 1i64
            if flag and (i == 3i64) {
                return local_reg + acc
            }
        }
    }
    out + acc
}

fn test_table_each_lambda() -> i64 needs Alloc {
    var tbl = Entity.new(8usize)
    let _ = Table.insert(inout tbl, Entity.{ id: 10u32, hp: 100, tag: 1u8 })
    let _ = Table.insert(inout tbl, Entity.{ id: 20u32, hp: 50, tag: 0u8 })
    let _ = Table.insert(inout tbl, Entity.{ id: 30u32, hp: 75, tag: 1u8 })
    var sum: i64 = 0i64
    var visited: i64 = 0i64
    Table.each(in tbl.col.id, inout tbl.col.hp, in tbl.col.tag, |idx, id, inout hp, tag| {
        visited = visited + 1i64
        if tag == 0u8 {
            return
        }
        hp = hp + 10
        sum = sum + i64.from(id) + i64.from(hp) + i64.from(idx)
    })
    sum + (visited * 1000i64)
}

fn test_match_struct_sat_bits(v: i64) -> i64 {
    let p = Pair.{ x: v + 3i64, y: v * 2i64 }
    let t = if (v & 1i64) == 0i64 { Tag.Two(p.x, p.y) } else { Tag.One(p.x + p.y) }
    let m = match t {
        .Zero => 0i64,
        .One(a) if a > 10i64 => a * 2i64,
        .One(a) => a + 1i64,
        .Two(a, b) => (a << 1i64) + (b >> 1i64),
    }
    let su = 250u8 +| 30u8
    let sd = 10u8 -| 40u8
    let si = 120i8 +| 30i8
    let sn = -120i8 -| 30i8
    let bits = ((0xF0u32 & 0x3Cu32) | 0x05u32) ^ 0x0Au32
    m + i64.from(su) + i64.from(sd) + i64.from(si) + i64.from(sn) + i64.from(bits)
}

fn test_scratch_with_regalloc(n: usize) -> usize needs Alloc {
    var arena = BumpArena.new(4096usize)
    var total: usize = 0usize
    with Scratch = inout arena {
        var tv = TempVec.[usize].with_capacity(n)
        for i in 0usize..n {
            TempVec.push(inout tv, (i * 3usize) + 1usize)
        }
        let sv = TempVec.as_slice(tv)
        let len = Slice.len(sv)
        for j in 0usize..len {
            total = total + sv[j]
        }
    }
    total
}

fn test_for_end_last_use(n: i64) -> i64 {
    var limit: i64 = n
    limit = limit + 5i64
    var total: i64 = 0i64
    for i in 1i64..limit {
        let _unused_in_loop: i64 = i * 7i64
        total = total + i
    }
    total
}

fn test_for_end_block_locals(seed: i64) -> i64 {
    var acc: i64 = 0i64
    for i in 3i64..{
        var t0: i64 = seed + 2i64
        var t1: i64 = t0 + 4i64
        var t2: i64 = t1 + 1i64
        var t3: i64 = t2 + 1i64
        t0 = t0 + 1i64
        t1 = t1 + 1i64
        t2 = t2 + 1i64
        t3 = t3 + 1i64
        t0 + t1 + t2 + t3 - (t0 + t1 + t2) + 3i64
    } {
        acc = acc + (i * 2i64)
    }
    acc
}

fn test_immut_lhs_rhs_block_reuse(seed: i64) -> i64 {
    let a: i64 = (seed * 100i64) + 7i64
    let b: i64 = a + 1i64
    let c: i64 = a + {
        var r0: i64 = seed + 1i64
        var r1: i64 = seed + 2i64
        var r2: i64 = seed + 3i64
        var r3: i64 = seed + 4i64
        var r4: i64 = seed + 5i64
        r0 = r0 * 2i64
        r1 = r1 * 3i64
        r2 = r2 * 4i64
        r3 = r3 * 5i64
        r4 = r4 * 6i64
        if r0 > 0i64 {
            r0 + r1 + r2 + r3 + r4
        } else {
            0i64
        }
    }
    b + c
}

fn main() -> i32 needs Alloc {
    io.println(nested_pressure(12i64))
    io.println(fib_rec(9i64, 2i64))
    io.println(sum10(1i64, 2i64, 3i64, 4i64, 5i64, 6i64, 7i64, 8i64, 9i64, 10i64))
    io.println(test_defer_and_early_return(false))
    io.println(test_defer_and_early_return(true))
    io.println(test_table_each_lambda())
    io.println(test_match_struct_sat_bits(6i64))
    io.println(test_match_struct_sat_bits(7i64))
    io.println(test_scratch_with_regalloc(16usize))
    io.println(test_for_end_last_use(10i64))
    io.println(test_for_end_block_locals(4i64))
    io.println(test_immut_lhs_rhs_block_reuse(5i64))
    0
}
)";

    const auto torturePath = guard.path() / "torture.stria";
    const auto tortureC = guard.path() / "torture.c";
    const auto tortureCBin = guard.path() / "torture_c";
    const auto tortureNativeBin = guard.path() / "torture_native";
    ASSERT_TRUE(StriaTest::writeTextFile(torturePath, kTortureSrc));

    // Build and run via C11 backend.
    const ProcResult emitC = runCommand({STRIA_BIN_PATH, "emit-c", torturePath.string(), "-o", tortureC.string()});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string cBuildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(tortureC, compilers[0], tortureCBin, cBuildErr)) << cBuildErr;
    const ProcResult runC = runCommand({tortureCBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;

    // Build and run via native x86-64 ELF64 backend with empty PATH.
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNative =
            runCommand({native2.string(), "build-native", torturePath.string(), "-o", tortureNativeBin.string()});
        ASSERT_EQ(buildNative.exitCode, 0) << buildNative.stderrText;
    }
    const ProcResult runNative = runCommand({tortureNativeBin.string()});
    EXPECT_EQ(runNative.exitCode, runC.exitCode) << "stderr:\n" << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, runC.stdoutText);

    // Verify hot-loop register allocation uses callee-saved registers and eliminates rbp stack reloads.
    constexpr std::string_view kHotLoopSrc = R"(
module hot_loop_probe

fn hot_sum(n: u64, seed: u64) -> u64 {
    var acc: u64 = seed
    for i in 0u64..n {
        acc = acc +% i
        let shifted = i << 1u64
        acc = acc ^ shifted
    }
    acc
}

fn main() -> i32 {
    if hot_sum(1000u64, 7u64) != 0u64 { 0 } else { 1 }
}
)";
    const auto probePath = guard.path() / "hot_loop.stria";
    const auto probeBin = guard.path() / "hot_loop_native";
    ASSERT_TRUE(StriaTest::writeTextFile(probePath, kHotLoopSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bProbe =
            runCommand({native2.string(), "build-native", probePath.string(), "-o", probeBin.string()});
        ASSERT_EQ(bProbe.exitCode, 0) << bProbe.stderrText;
    }
    const ProcResult runProbe = runCommand({probeBin.string()});
    EXPECT_EQ(runProbe.exitCode, 0) << runProbe.stderrText;

    if (StriaTest::hasExecutableInPath("objdump")) {
        // Extract the executable PT_LOAD segment from the sectionless ELF64 so objdump disassembles raw x86-64 bytes.
        std::string probeBytes;
        ASSERT_TRUE(StriaSelfHost::readFileBytes(probeBin, probeBytes));
        ASSERT_GE(probeBytes.size(), 64U + 56U);
        auto readLe16 = [&](size_t off) -> uint16_t {
            return static_cast<uint16_t>(static_cast<uint8_t>(probeBytes[off])
                                         | (static_cast<uint16_t>(static_cast<uint8_t>(probeBytes[off + 1U])) << 8U));
        };
        auto readLe32 = [&](size_t off) -> uint32_t {
            return static_cast<uint32_t>(static_cast<uint8_t>(probeBytes[off]))
                | (static_cast<uint32_t>(static_cast<uint8_t>(probeBytes[off + 1U])) << 8U)
                | (static_cast<uint32_t>(static_cast<uint8_t>(probeBytes[off + 2U])) << 16U)
                | (static_cast<uint32_t>(static_cast<uint8_t>(probeBytes[off + 3U])) << 24U);
        };
        auto readLe64 = [&](size_t off) -> uint64_t {
            return static_cast<uint64_t>(readLe32(off)) | (static_cast<uint64_t>(readLe32(off + 4U)) << 32U);
        };
        const uint64_t phoff = readLe64(32U);
        const uint16_t phentsize = readLe16(54U);
        const uint16_t phnum = readLe16(56U);
        ASSERT_GE(phentsize, 40U);
        ASSERT_LE(phoff, probeBytes.size());
        ASSERT_LE(static_cast<uint64_t>(phnum) * phentsize, probeBytes.size() - phoff);
        std::string textBytes;
        for (uint16_t pi = 0U; pi < phnum; ++pi) {
            const size_t base = static_cast<size_t>(phoff) + (static_cast<size_t>(pi) * phentsize);
            const uint32_t pType = readLe32(base);
            const uint32_t pFlags = readLe32(base + 4U);
            if (pType == 1U && (pFlags & 1U) != 0U) {
                const uint64_t pOffset = readLe64(base + 8U);
                const uint64_t pFilesz = readLe64(base + 32U);
                ASSERT_LE(pOffset, probeBytes.size());
                ASSERT_LE(pFilesz, probeBytes.size() - pOffset);
                textBytes = probeBytes.substr(static_cast<size_t>(pOffset), static_cast<size_t>(pFilesz));
                break;
            }
        }
        ASSERT_FALSE(textBytes.empty());
        const auto textBinPath = guard.path() / "hot_text.bin";
        {
            std::ofstream out(textBinPath, std::ios::binary);
            out.write(textBytes.data(), static_cast<std::streamsize>(textBytes.size()));
            ASSERT_TRUE(out.good());
        }
        const ProcResult dis =
            runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", textBinPath.string()});
        ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
        // Isolate hot_sum from its prologue push rbx through its ret instruction.
        const size_t hotPushPos = dis.stdoutText.rfind("push   rbx");
        ASSERT_NE(hotPushPos, std::string::npos) << "expected callee-saved push rbx in hot_sum\n";
        const std::string_view fromHot = std::string_view(dis.stdoutText).substr(hotPushPos);
        const size_t hotRetPos = fromHot.find("\tret");
        ASSERT_NE(hotRetPos, std::string_view::npos);
        const std::string_view hotFn = fromHot.substr(0U, hotRetPos + 4U);
        EXPECT_NE(hotFn.find("pop    rbx"), std::string_view::npos);
        EXPECT_NE(hotFn.find("inc    "), std::string_view::npos);
        EXPECT_EQ(countRbpMemoryAccesses(hotFn), 0U)
            << "expected zero [rbp-...] memory accesses in register-allocated hot_sum:\n"
            << hotFn;
    }
}

std::string extractElfExecSegment(const std::string& elfBytes)
{
    if (elfBytes.size() < 64U + 56U) {
        return {};
    }
    auto readLe16 = [&](size_t off) -> uint16_t {
        return static_cast<uint16_t>(static_cast<uint8_t>(elfBytes[off])
                                     | (static_cast<uint16_t>(static_cast<uint8_t>(elfBytes[off + 1U])) << 8U));
    };
    auto readLe32 = [&](size_t off) -> uint32_t {
        return static_cast<uint32_t>(static_cast<uint8_t>(elfBytes[off]))
            | (static_cast<uint32_t>(static_cast<uint8_t>(elfBytes[off + 1U])) << 8U)
            | (static_cast<uint32_t>(static_cast<uint8_t>(elfBytes[off + 2U])) << 16U)
            | (static_cast<uint32_t>(static_cast<uint8_t>(elfBytes[off + 3U])) << 24U);
    };
    auto readLe64 = [&](size_t off) -> uint64_t {
        return static_cast<uint64_t>(readLe32(off)) | (static_cast<uint64_t>(readLe32(off + 4U)) << 32U);
    };
    const uint64_t phoff = readLe64(32U);
    const uint16_t phentsize = readLe16(54U);
    const uint16_t phnum = readLe16(56U);
    if (phentsize < 40U || phoff > elfBytes.size()
        || static_cast<uint64_t>(phnum) * phentsize > elfBytes.size() - phoff) {
        return {};
    }
    for (uint16_t pi = 0U; pi < phnum; ++pi) {
        const size_t base = static_cast<size_t>(phoff) + (static_cast<size_t>(pi) * phentsize);
        const uint32_t pType = readLe32(base);
        const uint32_t pFlags = readLe32(base + 4U);
        if (pType == 1U && (pFlags & 1U) != 0U) {
            const uint64_t pOffset = readLe64(base + 8U);
            const uint64_t pFilesz = readLe64(base + 32U);
            if (pOffset <= elfBytes.size() && pFilesz <= elfBytes.size() - pOffset) {
                return elfBytes.substr(static_cast<size_t>(pOffset), static_cast<size_t>(pFilesz));
            }
        }
    }
    return {};
}

std::string disassembleElfExecSegment(const std::filesystem::path& binPath, const std::filesystem::path& scratchDir,
                                      const std::string& tag)
{
    std::string binBytes;
    if (!StriaSelfHost::readFileBytes(binPath, binBytes)) {
        return {};
    }
    const std::string textBytes = extractElfExecSegment(binBytes);
    if (textBytes.empty()) {
        return {};
    }
    const auto textPath = scratchDir / (tag + "_text.bin");
    {
        std::ofstream out(textPath, std::ios::binary);
        out.write(textBytes.data(), static_cast<std::streamsize>(textBytes.size()));
        if (!out.good()) {
            return {};
        }
    }
    const ProcResult dis =
        runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", textPath.string()});
    return (dis.exitCode == 0) ? dis.stdoutText : std::string{};
}

std::string extractCFunctionBody(std::string_view cSrc, std::string_view fnName)
{
    const size_t namePos = cSrc.find(fnName);
    if (namePos == std::string_view::npos) {
        return {};
    }
    // Skip forward declarations ending in ';' and locate the function definition '{'.
    size_t searchPos = namePos;
    while (searchPos != std::string_view::npos) {
        const size_t bracePos = cSrc.find('{', searchPos);
        const size_t semiPos = cSrc.find(';', searchPos);
        if (bracePos != std::string_view::npos && (semiPos == std::string_view::npos || bracePos < semiPos)) {
            int depth = 0;
            for (size_t i = bracePos; i < cSrc.size(); ++i) {
                if (cSrc[i] == '{') {
                    ++depth;
                } else if (cSrc[i] == '}') {
                    --depth;
                    if (depth == 0) {
                        return std::string(cSrc.substr(bracePos, i - bracePos + 1U));
                    }
                }
            }
            return {};
        }
        searchPos = cSrc.find(fnName, searchPos + fnName.size());
    }
    return {};
}

TEST(NativeOptimizerTest, RangeElisionLoopsDivAndContractsElideTraps)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_range_elide_pos");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    // 1. Verify that statically proven arithmetic, division, modulo, and contracts elide runtime traps.
    constexpr std::string_view kFullyProvenSrc = R"(
module range_elide_proven

fn counted_up(n: i64) -> i64 {
    var i: i64 = 0
    var acc: i64 = 0
    loop {
        if i >= n { break }
        acc = acc +% i
        i = i + 1
    }
    acc
}

fn counted_down(lo: i64, hi: i64) -> i64 {
    var i: i64 = hi
    var steps: i64 = 0
    loop {
        if i <= lo { break }
        steps = steps +% 1
        i = i - 1
    }
    steps
}

fn for_next(n: u64) -> u64 {
    var acc: u64 = 0u64
    for i in 0u64..n {
        acc = acc +% (i + 1u64)
    }
    acc
}

fn bounded_arith(x: i64, y: i64) -> i64 {
    if (x >= 0) and (x <= 100) and (y >= 0) and (y <= 100) {
        return (x * y) + x - y
    }
    0
}

fn guarded_signed_div(a: i64, d: i64) -> i64 {
    if d > 0 {
        return (a / d) +% (a % d)
    }
    0
}

fn early_ret_unsigned_div(a: u64, d: u64) -> u64 {
    if d == 0u64 { return 0u64 }
    (a / d) +% (a % d)
}

fn nonneg_div_nonzero(a: i64, d: i64) -> i64 {
    if (a >= 0) and (d != 0) {
        return a / d
    }
    0
}

fn proven_ensures_branch(x: i64) -> i64 ensures(result >= 0) {
    if x >= 0 { x } else { 0 }
}

fn proven_ensures_u32_to_i64(x: u32) -> i64 ensures(result >= 0) {
    i64.from(x)
}

fn tautology_requires(u: u64) -> u64 requires(u >= 0u64) {
    u
}

fn inlined_req_helper(x: i64) -> i64 requires(x > 0) ensures(result >= 0) {
    100 / x
}

fn call_inlined_guarded(a: i64) -> i64 {
    if a > 0 {
        return inlined_req_helper(a)
    }
    0
}

fn main() -> i32 {
    let r1 = counted_up(10)
    let r2 = counted_down(2, 9)
    let r3 = for_next(5u64)
    let r4 = bounded_arith(20, 10)
    let r5 = guarded_signed_div(-43, 7)
    let r6 = early_ret_unsigned_div(43u64, 7u64)
    let r7 = nonneg_div_nonzero(42, -7)
    let r8 = proven_ensures_branch(-5) +% proven_ensures_branch(9)
    let r9 = proven_ensures_u32_to_i64(77u32)
    let r10 = tautology_requires(12u64)
    let r11 = call_inlined_guarded(4)
    if (r1 == 45) and (r2 == 7) and (r3 == 15u64) and (r4 == 210) and
        (r5 == (-6 +% -1)) and (r6 == 7u64) and (r7 == -6) and
        (r8 == 9) and (r9 == 77) and (r10 == 12u64) and (r11 == 25) {
        return 0
    }
    1
}
)";
    const auto provenSrcPath = guard.path() / "proven.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(provenSrcPath, kFullyProvenSrc));

    // Check that both C++ bootstrap emit-c and self-hosted emit-c elide every proven check.
    const auto bootCPath = guard.path() / "proven_boot.c";
    const auto selfCPath = guard.path() / "proven_self.c";
    const ProcResult bootEmit =
        runCommand({STRIA_BIN_PATH, "emit-c", provenSrcPath.string(), "-o", bootCPath.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    const ProcResult selfEmit =
        runCommand({nativeCompiler.string(), "emit-c", provenSrcPath.string(), "-o", selfCPath.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;

    for (const auto& [label, cPath] :
         std::vector<std::pair<const char*, std::filesystem::path>>{{"bootstrap-c11", bootCPath},
                                                                    {"selfhost-c11", selfCPath}}) {
        SCOPED_TRACE(label);
        std::string cSrc;
        if (!StriaSelfHost::readFileBytes(cPath, cSrc)) {
            ADD_FAILURE() << "failed to read C output";
            continue;
        }

        for (std::string_view fnName :
             {"counted_up", "counted_down", "for_next", "bounded_arith", "guarded_signed_div", "early_ret_unsigned_div",
              "nonneg_div_nonzero", "proven_ensures_branch", "proven_ensures_u32_to_i64", "tautology_requires"}) {
            SCOPED_TRACE(std::string(fnName));
            const std::string body = extractCFunctionBody(cSrc, fnName);
            if (body.empty()) {
                ADD_FAILURE() << "missing C function " << fnName;
                continue;
            }
            EXPECT_EQ(body.find("stria_add_"), std::string::npos) << body;
            EXPECT_EQ(body.find("stria_sub_"), std::string::npos) << body;
            EXPECT_EQ(body.find("stria_mul_"), std::string::npos) << body;
            EXPECT_EQ(body.find("stria_div_"), std::string::npos) << body;
            EXPECT_EQ(body.find("stria_mod_"), std::string::npos) << body;
            EXPECT_EQ(body.find("postcondition failed"), std::string::npos) << body;
            EXPECT_EQ(body.find("precondition failed"), std::string::npos) << body;
        }

        const std::string helperBody = extractCFunctionBody(cSrc, "inlined_req_helper");
        if (helperBody.empty()) {
            ADD_FAILURE() << "missing C function inlined_req_helper";
        } else {
            EXPECT_NE(helperBody.find("precondition failed"), std::string::npos)
                << "standalone inlined_req_helper must keep entry requires:\n"
                << helperBody;
            EXPECT_EQ(helperBody.find("stria_div_"), std::string::npos) << helperBody;
            EXPECT_EQ(helperBody.find("postcondition failed"), std::string::npos) << helperBody;
        }

        const auto cBin = guard.path() / (std::string("proven_") + label);
        std::string buildErr;
        if (!StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, buildErr)) {
            ADD_FAILURE() << buildErr;
            continue;
        }
        const ProcResult runC = runCommand({cBin.string()});
        EXPECT_EQ(runC.exitCode, 0) << runC.stderrText;
    }

    // Build and run the native x86-64 ELF64 binary with an empty PATH.
    const auto provenNativeBin = guard.path() / "proven_native";
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bNat = runCommand(
            {nativeCompiler.string(), "build-native", provenSrcPath.string(), "-o", provenNativeBin.string()});
        ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
    }
    const ProcResult runNat = runCommand({provenNativeBin.string()});
    EXPECT_EQ(runNat.exitCode, 0) << runNat.stderrText;

    std::string natBytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(provenNativeBin, natBytes));
    EXPECT_EQ(natBytes.find("postcondition failed"), std::string::npos)
        << "expected all proven ensures traps to be elided in native binary";

    // Build a focused contract probe without standalone requires and verify no contract trap strings remain.
    constexpr std::string_view kContractProbeSrc = R"(
module contract_elide_probe

fn proven_ensures_branch(x: i64) -> i64 ensures(result >= 0) {
    if x >= 0 { x } else { 0 }
}

fn proven_ensures_u32_to_i64(x: u32) -> i64 ensures(result >= 0) {
    i64.from(x)
}

fn tautology_requires(u: u64) -> u64 requires(u >= 0u64) {
    u
}

fn main() -> i32 {
    let a = proven_ensures_branch(-5) +% proven_ensures_branch(9)
    let b = proven_ensures_u32_to_i64(77u32)
    let c = tautology_requires(12u64)
    if (a == 9) and (b == 77) and (c == 12u64) { 0 } else { 1 }
}
)";
    const auto contractSrcPath = guard.path() / "contract_probe.stria";
    const auto contractNatBin = guard.path() / "contract_probe_native";
    ASSERT_TRUE(StriaTest::writeTextFile(contractSrcPath, kContractProbeSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bCon = runCommand(
            {nativeCompiler.string(), "build-native", contractSrcPath.string(), "-o", contractNatBin.string()});
        ASSERT_EQ(bCon.exitCode, 0) << bCon.stderrText;
    }
    const ProcResult runCon = runCommand({contractNatBin.string()});
    EXPECT_EQ(runCon.exitCode, 0) << runCon.stderrText;
    std::string conNatBytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(contractNatBin, conNatBytes));
    EXPECT_EQ(conNatBytes.find("precondition failed"), std::string::npos)
        << "expected tautology requires trap to be elided in native binary";
    EXPECT_EQ(conNatBytes.find("postcondition failed"), std::string::npos)
        << "expected all proven ensures traps to be elided in native binary";

    if (StriaTest::hasExecutableInPath("objdump")) {
        // Verify that counted_up elides signed overflow jo and jb traps in native disassembly.
        constexpr std::string_view kLoopProbeSrc = R"(
module loop_elide_probe

fn counted_up(n: i64) -> i64 {
    var i: i64 = 0
    var acc: i64 = 0
    loop {
        if i >= n { break }
        acc = acc +% i
        i = i + 1
    }
    acc
}

fn main() -> i32 {
    if counted_up(10) == 45 { 0 } else { 1 }
}
)";
        const auto loopSrcPath = guard.path() / "loop_probe.stria";
        const auto loopNatBin = guard.path() / "loop_probe_native";
        ASSERT_TRUE(StriaTest::writeTextFile(loopSrcPath, kLoopProbeSrc));
        {
            const ScopedEnvValue emptyPath("PATH", "");
            const ProcResult bLoop =
                runCommand({nativeCompiler.string(), "build-native", loopSrcPath.string(), "-o", loopNatBin.string()});
            ASSERT_EQ(bLoop.exitCode, 0) << bLoop.stderrText;
        }
        EXPECT_EQ(runCommand({loopNatBin.string()}).exitCode, 0);
        const std::string loopDis = disassembleElfExecSegment(loopNatBin, guard.path(), "loop_probe");
        ASSERT_FALSE(loopDis.empty());
        // Locate counted_up via the push rbp immediately preceding main.
        const size_t mainPush = loopDis.rfind("push   rbp");
        ASSERT_NE(mainPush, std::string::npos);
        ASSERT_GT(mainPush, 0U);
        const size_t fnPush = loopDis.rfind("push   rbp", mainPush - 1U);
        ASSERT_NE(fnPush, std::string::npos);
        const std::string_view countedUpFn = std::string_view(loopDis).substr(fnPush, mainPush - fnPush);
        EXPECT_NE(countedUpFn.find("\tcmp "), std::string_view::npos) << countedUpFn;
        EXPECT_TRUE(countedUpFn.find("\tadd ") != std::string_view::npos
                    || countedUpFn.find("\tinc ") != std::string_view::npos)
            << countedUpFn;
        EXPECT_NE(countedUpFn.find("\tret"), std::string_view::npos) << countedUpFn;
        EXPECT_EQ(countedUpFn.find("\tjo "), std::string_view::npos)
            << "counted_up must elide signed overflow jo trap:\n"
            << countedUpFn;
        EXPECT_EQ(countedUpFn.find("\tjb "), std::string_view::npos) << "counted_up must not emit jb trap:\n"
                                                                     << countedUpFn;

        // Verify that guarded signed and unsigned division emit inline idiv/div with no trap calls.
        constexpr std::string_view kDivProbeSrc = R"(
module div_elide_probe

fn guarded_signed_div(a: i64, d: i64) -> i64 {
    if d > 0 {
        return (a / d) +% (a % d)
    }
    0
}

fn early_ret_unsigned_div(a: u64, d: u64) -> u64 {
    if d == 0u64 { return 0u64 }
    (a / d) +% (a % d)
}

fn main() -> i32 {
    let x = guarded_signed_div(-43, 7) +% guarded_signed_div(100, 3)
    let y = early_ret_unsigned_div(43u64, 7u64) +% early_ret_unsigned_div(100u64, 3u64)
    if (x != 0) and (y != 0u64) { 0 } else { 1 }
}
)";
        const auto divSrcPath = guard.path() / "div_probe.stria";
        const auto divNatBin = guard.path() / "div_probe_native";
        ASSERT_TRUE(StriaTest::writeTextFile(divSrcPath, kDivProbeSrc));
        {
            const ScopedEnvValue emptyPath("PATH", "");
            const ProcResult bDiv =
                runCommand({nativeCompiler.string(), "build-native", divSrcPath.string(), "-o", divNatBin.string()});
            ASSERT_EQ(bDiv.exitCode, 0) << bDiv.stderrText;
        }
        EXPECT_EQ(runCommand({divNatBin.string()}).exitCode, 0);
        const std::string divDis = disassembleElfExecSegment(divNatBin, guard.path(), "div_probe");
        ASSERT_FALSE(divDis.empty());
        // Extract guarded_signed_div and early_ret_unsigned_div immediately before main.
        const size_t divMainPush = divDis.rfind("push   rbp");
        ASSERT_NE(divMainPush, std::string::npos);
        ASSERT_GT(divMainPush, 0U);
        const size_t divFn2Push = divDis.rfind("push   rbp", divMainPush - 1U);
        ASSERT_NE(divFn2Push, std::string::npos);
        ASSERT_GT(divFn2Push, 0U);
        const size_t divFn1Push = divDis.rfind("push   rbp", divFn2Push - 1U);
        ASSERT_NE(divFn1Push, std::string::npos);
        const std::string_view bothDivFns = std::string_view(divDis).substr(divFn1Push, divMainPush - divFn1Push);
        EXPECT_NE(bothDivFns.find("idiv"), std::string_view::npos) << "expected inline idiv in guarded_signed_div:\n"
                                                                   << bothDivFns;
        EXPECT_NE(bothDivFns.find("\tdiv "), std::string_view::npos)
            << "expected inline div in early_ret_unsigned_div:\n"
            << bothDivFns;
        EXPECT_EQ(bothDivFns.find("\tcall "), std::string_view::npos)
            << "guarded div/mod functions must emit zero calls to runtime division trap stubs:\n"
            << bothDivFns;

        // Verify that call_inlined_guarded inlines inlined_req_helper and elides its requires trap stub.
        constexpr std::string_view kInlinedReqProbeSrc = R"(
module inlined_req_probe

fn inlined_req_helper(x: i64) -> i64 requires(x > 0) ensures(result >= 0) {
    100 / x
}

fn call_inlined_guarded(a: i64) -> i64 {
    if a > 0 {
        return inlined_req_helper(a)
    }
    0
}

fn main() -> i32 {
    if call_inlined_guarded(4) == 25 { 0 } else { 1 }
}
)";
        const auto inlSrcPath = guard.path() / "inlined_req_probe.stria";
        const auto inlNatBin = guard.path() / "inlined_req_probe_native";
        ASSERT_TRUE(StriaTest::writeTextFile(inlSrcPath, kInlinedReqProbeSrc));
        {
            const ScopedEnvValue emptyPath("PATH", "");
            const ProcResult bInl =
                runCommand({nativeCompiler.string(), "build-native", inlSrcPath.string(), "-o", inlNatBin.string()});
            ASSERT_EQ(bInl.exitCode, 0) << bInl.stderrText;
        }
        EXPECT_EQ(runCommand({inlNatBin.string()}).exitCode, 0);
        const std::string inlDis = disassembleElfExecSegment(inlNatBin, guard.path(), "inlined_req_probe");
        ASSERT_FALSE(inlDis.empty());
        const size_t inlMainPush = inlDis.rfind("push   rbp");
        ASSERT_NE(inlMainPush, std::string::npos);
        ASSERT_GT(inlMainPush, 0U);
        const size_t inlCallerPush = inlDis.rfind("push   rbp", inlMainPush - 1U);
        ASSERT_NE(inlCallerPush, std::string::npos);
        const std::string_view callerAsm = std::string_view(inlDis).substr(inlCallerPush, inlMainPush - inlCallerPush);
        EXPECT_NE(callerAsm.find("idiv"), std::string_view::npos)
            << "call_inlined_guarded must inline inlined_req_helper with inline idiv:\n"
            << callerAsm;
        EXPECT_EQ(callerAsm.find("\tcall "), std::string_view::npos)
            << "call_inlined_guarded must not call helper or trap runtime:\n"
            << callerAsm;
        EXPECT_EQ(callerAsm.find("lea    rdi,[rip"), std::string_view::npos)
            << "call_inlined_guarded must elide the cold trap stub for inlined requires(x > 0):\n"
            << callerAsm;
    }

    // 2. Verify that an implied second requires clause elides its redundant check while keeping the first.
    constexpr std::string_view kImpliedReqSrc = R"(
module implied_req_probe

fn div_pos(a: i64, d: i64) -> i64 requires(d > 0) requires(d != 0) {
    a / d
}

fn main() -> i32 {
    if div_pos(42, 6) == 7 { 0 } else { 1 }
}
)";
    const auto impSrcPath = guard.path() / "implied_req.stria";
    const auto impBootCPath = guard.path() / "implied_req_boot.c";
    const auto impSelfCPath = guard.path() / "implied_req_self.c";
    const auto impNatBin = guard.path() / "implied_req_native";
    ASSERT_TRUE(StriaTest::writeTextFile(impSrcPath, kImpliedReqSrc));
    const ProcResult impBootEmit =
        runCommand({STRIA_BIN_PATH, "emit-c", impSrcPath.string(), "-o", impBootCPath.string()});
    ASSERT_EQ(impBootEmit.exitCode, 0) << impBootEmit.stderrText;
    const ProcResult impSelfEmit =
        runCommand({nativeCompiler.string(), "emit-c", impSrcPath.string(), "-o", impSelfCPath.string()});
    ASSERT_EQ(impSelfEmit.exitCode, 0) << impSelfEmit.stderrText;
    for (const auto& [label, cPath] :
         std::vector<std::pair<const char*, std::filesystem::path>>{{"bootstrap-c11", impBootCPath},
                                                                    {"selfhost-c11", impSelfCPath}}) {
        SCOPED_TRACE(label);
        std::string impCSrc;
        if (!StriaSelfHost::readFileBytes(cPath, impCSrc)) {
            ADD_FAILURE() << "failed to read C output";
            continue;
        }
        const std::string divPosBody = extractCFunctionBody(impCSrc, "div_pos");
        if (divPosBody.empty()) {
            ADD_FAILURE() << "missing C function div_pos";
            continue;
        }
        const size_t firstPre = divPosBody.find("precondition failed");
        if (firstPre == std::string::npos) {
            ADD_FAILURE() << "first requires(d > 0) must remain on non-inlined entry:\n" << divPosBody;
            continue;
        }
        EXPECT_EQ(divPosBody.find("precondition failed", firstPre + 1U), std::string::npos)
            << "second implied requires(d != 0) must be elided:\n"
            << divPosBody;
        EXPECT_EQ(divPosBody.find("stria_div_"), std::string::npos)
            << "division after requires(d > 0) must be elided:\n"
            << divPosBody;
    }

    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bImp =
            runCommand({nativeCompiler.string(), "build-native", impSrcPath.string(), "-o", impNatBin.string()});
        ASSERT_EQ(bImp.exitCode, 0) << bImp.stderrText;
    }
    const ProcResult runImp = runCommand({impNatBin.string()});
    EXPECT_EQ(runImp.exitCode, 0) << runImp.stderrText;
    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string impDis = disassembleElfExecSegment(impNatBin, guard.path(), "imp");
        ASSERT_FALSE(impDis.empty());
        const size_t impMainPush = impDis.rfind("push   rbp");
        ASSERT_NE(impMainPush, std::string::npos);
        ASSERT_GT(impMainPush, 0U);
        const size_t divPosPush = impDis.rfind("push   rbp", impMainPush - 1U);
        ASSERT_NE(divPosPush, std::string::npos);
        const std::string_view divPosAsm = std::string_view(impDis).substr(divPosPush, impMainPush - divPosPush);
        EXPECT_NE(divPosAsm.find("idiv"), std::string_view::npos)
            << "div_pos must use inline idiv after requires(d > 0):\n"
            << divPosAsm;
        EXPECT_EQ(divPosAsm.find("\tcall "), std::string_view::npos)
            << "div_pos must not call runtime division trap stub:\n"
            << divPosAsm;
    }

    // 3. Verify portable C11 target-width safety for usize constant vs relational proofs.
    constexpr std::string_view kUsizePortabilitySrc = R"(
module usize_portability_probe

fn usize_const_add(x: usize) -> usize {
    if x <= 3000000000usize {
        return x + 2000000000usize
    }
    0usize
}

fn usize_counted_up(n: usize) -> usize {
    var i: usize = 0usize
    var acc: usize = 0usize
    loop {
        if i >= n { break }
        acc = acc +% i
        i = i + 1usize
    }
    acc
}

fn main() -> i32 {
    let a = usize_const_add(1usize)
    let b = usize_counted_up(5usize)
    if (a == 2000000001usize) and (b == 10usize) { 0 } else { 1 }
}
)";
    const auto usizeSrcPath = guard.path() / "usize_portability.stria";
    const auto usizeBootCPath = guard.path() / "usize_portability_boot.c";
    const auto usizeSelfCPath = guard.path() / "usize_portability_self.c";
    ASSERT_TRUE(StriaTest::writeTextFile(usizeSrcPath, kUsizePortabilitySrc));
    const ProcResult usizeBootEmit =
        runCommand({STRIA_BIN_PATH, "emit-c", usizeSrcPath.string(), "-o", usizeBootCPath.string()});
    ASSERT_EQ(usizeBootEmit.exitCode, 0) << usizeBootEmit.stderrText;
    const ProcResult usizeSelfEmit =
        runCommand({nativeCompiler.string(), "emit-c", usizeSrcPath.string(), "-o", usizeSelfCPath.string()});
    ASSERT_EQ(usizeSelfEmit.exitCode, 0) << usizeSelfEmit.stderrText;
    for (const auto& [label, cPath] :
         std::vector<std::pair<const char*, std::filesystem::path>>{{"bootstrap-c11", usizeBootCPath},
                                                                    {"selfhost-c11", usizeSelfCPath}}) {
        SCOPED_TRACE(label);
        std::string cSrc;
        if (!StriaSelfHost::readFileBytes(cPath, cSrc)) {
            ADD_FAILURE() << "failed to read C output";
            continue;
        }
        const std::string constAddBody = extractCFunctionBody(cSrc, "usize_const_add");
        if (constAddBody.empty()) {
            ADD_FAILURE() << "missing C function usize_const_add";
        } else {
            EXPECT_NE(constAddBody.find("stria_add_usize"), std::string::npos)
                << "portable C11 must keep overflow check for 32-bit-unsafe usize addition:\n"
                << constAddBody;
        }
        const std::string countedBody = extractCFunctionBody(cSrc, "usize_counted_up");
        if (countedBody.empty()) {
            ADD_FAILURE() << "missing C function usize_counted_up";
        } else {
            EXPECT_EQ(countedBody.find("stria_add_usize"), std::string::npos)
                << "portable C11 must elide width-independent relational usize loop increment:\n"
                << countedBody;
        }
    }
}

TEST(NativeOptimizerTest, RangeElisionSoundnessUnprovenTrapsStillFire)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_range_elide_sound");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    struct TrapCase
    {
        const char* name;
        const char* expectedStderrSubstr;
        const char* source;
        bool testNative = true;
        bool testSelfHostBuild = true;
        const char* expectedSelfHostCSubstr = nullptr;
    };

    const std::vector<TrapCase> cases = {
        {
            "unproven_add_max",
            "overflow",
            R"(
module trap_add_max
fn add1(x: i64) -> i64 { x + 1 }
fn main() -> i32 {
    let v = add1(9223372036854775807)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "le_loop_bound_overflow",
            "overflow",
            R"(
module trap_le_loop
fn run_le(start: i64, n: i64) -> i64 {
    var i: i64 = start
    loop {
        if i > n { break }
        i = i + 1
    }
    i
}
fn main() -> i32 {
    let v = run_le(9223372036854775807, 9223372036854775807)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "signed_min_div_neg_one_with_only_nonzero",
            "stria trap:",
            R"(
module trap_min_div_neg1
fn div_nz(a: i64, d: i64) -> i64 {
    if d != 0 {
        return a / d
    }
    0
}
fn main() -> i32 {
    let min_val: i64 = -9223372036854775807 - 1
    let v = div_nz(min_val, -1)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "signed_min_rem_neg_one_with_only_nonzero",
            "stria trap:",
            R"(
module trap_min_rem_neg1
fn rem_nz(a: i64, d: i64) -> i64 {
    if d != 0 {
        return a % d
    }
    0
}
fn main() -> i32 {
    let min_val: i64 = -9223372036854775807 - 1
    let v = rem_nz(min_val, -1)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "unproven_requires_traps",
            "precondition failed",
            R"(
module trap_req
fn need_pos(x: i64) -> i64 requires(x > 0) { x }
fn main() -> i32 {
    let v = need_pos(0)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "unproven_ensures_traps",
            "postcondition failed",
            R"(
module trap_ens
fn must_nonneg(x: i64) -> i64 ensures(result >= 0) { x }
fn main() -> i32 {
    let v = must_nonneg(-1)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "double_modified_iv_traps",
            "overflow",
            R"(
module trap_double_iv
fn run_double(start: i64, n: i64) -> i64 {
    var i: i64 = start
    loop {
        if i >= n { break }
        i = i + 1
        i = i + 1
    }
    i
}
fn main() -> i32 {
    let v = run_double(9223372036854775806, 9223372036854775807)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "inout_modified_iv_traps",
            "overflow",
            R"(
module trap_inout_iv
fn bump(inout v: i64) {
    v = v +% 1
}
fn run_inout(start: i64, n: i64) -> i64 {
    var i: i64 = start
    loop {
        if i >= n { break }
        bump(inout i)
        i = i + 1
    }
    i
}
fn main() -> i32 {
    let v = run_inout(9223372036854775806, 9223372036854775807)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "ensures_reads_leaf_param_rdi_traps",
            "postcondition failed",
            R"(
module trap_ens_rdi
fn add_gt_a(a: i64, b: i64) -> i64 ensures(result > a) { a +% b }
fn main() -> i32 {
    let ok = add_gt_a(10, 5)
    if ok != 15 { return 2 }
    let bad = add_gt_a(10, -1)
    if bad == 0 { 0 } else { 1 }
}
)",
        },
        {
            "ensures_fallible_reads_param_rdi_traps",
            "postcondition failed",
            R"(
module trap_ens_fallible_rdi
enum Err { Bad }
fn add_gt_a(a: i64, b: i64) -> i64 fails Err ensures(result > a) {
    if b == 999 { fail Err.Bad }
    a +% b
}
fn main() -> i32 {
    let ok = add_gt_a(10, 5) catch |_e| { 0 }
    if ok != 15 { return 2 }
    let bad = add_gt_a(10, -1) catch |_e| { 0 }
    if bad == 0 { 0 } else { 1 }
}
)",
        },
        {
            "if_return_fastpath_checks_ensures_traps",
            "postcondition failed",
            R"(
module trap_if_ret_ens
fn fix_pos(inout x: i64) ensures(x > 0) {
    if x == 0 { return }
    x = 1
}
fn main() -> i32 {
    var v: i64 = 0
    fix_pos(inout v)
    if v == 1 { 0 } else { 1 }
}
)",
        },
        {
            "unrolled_for_iv_alias_does_not_leak_traps",
            "division by zero",
            R"(
module trap_unroll_for_iv_leak
fn run() -> i64 {
    var prev: i64 = 0
    var acc: i64 = 0
    for i in 0i64..4i64 {
        if i >= 1 {
            acc = acc +% (10 / prev)
        }
        prev = i
    }
    acc
}
fn main() -> i32 {
    let v = run()
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "rotated_loop_continue_does_not_leak_to_cond_traps",
            "division by zero",
            R"(
module trap_rotated_loop_cont
fn run(n: i64) -> i64 {
    var i: i64 = 0
    var d: i64 = 1
    var acc: i64 = 0
    loop {
        if i >= (n / d) { break }
        i = i + 1
        if i == 1 {
            d = 0
            continue
        }
        d = 1
        acc = acc +% i
    }
    acc
}
fn main() -> i32 {
    let v = run(10)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "catch_handler_mutates_div_traps",
            "division by zero",
            R"(
module trap_catch_mut
enum Err { Fail }
fn might_fail(b: bool) -> i64 fails Err {
    if b { fail Err.Fail }
    1
}
fn run(b: bool) -> i64 {
    var x: i64 = 2
    let _ = might_fail(b) catch |_e| {
        x = 0
        0
    }
    10 / x
}
fn main() -> i32 {
    let v = run(true)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "coalesce_fallback_mutates_div_traps",
            "division by zero",
            R"(
module trap_coalesce_mut
fn maybe_val(b: bool) -> Option[i64] {
    if b { Option.[i64].None } else { Option.[i64].Some(1) }
}
fn run(b: bool) -> i64 {
    var x: i64 = 2
    let _ = maybe_val(b) ?? {
        x = 0
        0
    }
    10 / x
}
fn main() -> i32 {
    let v = run(true)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "try_defer_does_not_leak_to_ok_path_traps",
            "division by zero",
            R"(
module trap_try_defer_leak
enum Err { Fail }
fn ok_val(b: bool) -> i64 fails Err {
    if b { fail Err.Fail }
    1
}
fn run(b: bool) -> i64 fails Err {
    var x: i64 = 0
    defer { x = 2 }
    let _ = ok_val(b)?
    10 / x
}
fn main() -> i32 {
    let v = run(false) catch |_e| { 0 }
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "try_errdefer_does_not_leak_to_ok_path_traps",
            "division by zero",
            R"(
module trap_try_errdefer_leak
enum Err { Fail }
fn ok_val(b: bool) -> i64 fails Err {
    if b { fail Err.Fail }
    1
}
fn run(b: bool) -> i64 fails Err {
    var x: i64 = 0
    errdefer { x = 2 }
    let _ = ok_val(b)?
    10 / x
}
fn main() -> i32 {
    let v = run(false) catch |_e| { 0 }
    if v == 0 { 0 } else { 1 }
}
)",
            false,
        },
        {
            "match_guard_mutation_invalidates_later_arm_traps",
            "division by zero",
            R"(
module trap_match_guard_mut
fn check_and_zero(inout x: i64) -> bool {
    x = 0
    false
}
fn run(k: i64) -> i64 {
    var x: i64 = 2
    match k {
        1 if check_and_zero(inout x) => 1,
        _ => 10 / x,
    }
}
fn main() -> i32 {
    let v = run(1)
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "inlined_call_arg_mutation_does_not_elide_requires_traps",
            "precondition failed",
            R"(
module trap_inline_arg_order
fn need_lt(a: i64, b: i64) -> i64 requires(a < b) {
    10 / (b - a)
}
fn run() -> i64 {
    var x: i64 = 5
    var y: i64 = 10
    need_lt(x, {
        y = 0
        y
    })
}
fn main() -> i32 {
    let v = run()
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "for_lo_mutating_hi_does_not_assume_stale_bound_traps",
            "overflow",
            R"(
module trap_for_lo_mut_hi
fn run() -> i64 {
    var hi: i64 = 5
    var acc: i64 = 0
    for i in {
        hi = 9223372036854775807i64
        9223372036854775805i64
    }..=hi {
        acc = acc +% (i + 1i64)
    }
    acc
}
fn main() -> i32 {
    let v = run()
    if v == 0 { 0 } else { 1 }
}
)",
        },
        {
            "cap_call_mutating_captured_var_traps",
            "overflow",
            R"(
module trap_cap_call_mut
cap Bump {
    mut fn bump()
}
fn run() -> i32 {
    var x: i32 = 0
    with Bump = Bump.{ bump: || { x = 2147483647 } } {
        Bump.bump()
    }
    x + 1
}
fn main() -> i32 {
    let v = run()
    if v == 0 { 0 } else { 1 }
}
)",
            false,
            false,
            "stria_add_i32",
        },
        {
            "cap_call_inout_handler_traps",
            "overflow",
            R"(
module trap_cap_call_inout
cap Bump {
    mut fn bump(inout v: i32)
}
fn bump_max(inout v: i32) {
    v = 2147483647
}
fn run() -> i32 {
    var x: i32 = 0
    with Bump = Bump.{ bump: bump_max } {
        Bump.bump(inout x)
    }
    x + 1
}
fn main() -> i32 {
    let v = run()
    if v == 0 { 0 } else { 1 }
}
)",
            false,
        },
    };

    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.name);
        const auto srcPath = guard.path() / (std::string(tc.name) + ".stria");
        const auto bootCPath = guard.path() / (std::string(tc.name) + "_boot.c");
        const auto selfCPath = guard.path() / (std::string(tc.name) + "_self.c");
        const auto bootCBin = guard.path() / (std::string(tc.name) + "_boot_c");
        const auto selfCBin = guard.path() / (std::string(tc.name) + "_self_c");
        const auto natBin = guard.path() / (std::string(tc.name) + "_native");
        if (!StriaTest::writeTextFile(srcPath, tc.source)) {
            ADD_FAILURE() << "failed to write source file";
            continue;
        }

        // Bootstrap C11
        const ProcResult bEmit = runCommand({STRIA_BIN_PATH, "emit-c", srcPath.string(), "-o", bootCPath.string()});
        if (bEmit.exitCode != 0) {
            ADD_FAILURE() << "bootstrap emit-c failed: " << bEmit.stderrText;
            continue;
        }
        std::string err;
        if (!StriaSelfHost::buildStandaloneProgram(bootCPath, compilers[0], bootCBin, err)) {
            ADD_FAILURE() << "bootstrap C build failed: " << err;
            continue;
        }
        const ProcResult runBootC = runCommand({bootCBin.string()});
        EXPECT_NE(runBootC.exitCode, 0) << "bootstrap C11 must trap";
        EXPECT_NE(runBootC.stderrText.find(tc.expectedStderrSubstr), std::string::npos) << "bootstrap C11 stderr:\n"
                                                                                        << runBootC.stderrText;

        // Self-hosted C11
        const ProcResult sEmit =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", selfCPath.string()});
        if (sEmit.exitCode != 0) {
            ADD_FAILURE() << "selfhost emit-c failed: " << sEmit.stderrText;
            continue;
        }
        if (tc.expectedSelfHostCSubstr != nullptr) {
            std::string selfCSrc;
            if (!StriaSelfHost::readFileBytes(selfCPath, selfCSrc)) {
                ADD_FAILURE() << "failed to read selfhost C output";
            } else {
                const std::string runBody = extractCFunctionBody(selfCSrc, "fn_run");
                EXPECT_NE(runBody.find(tc.expectedSelfHostCSubstr), std::string::npos)
                    << "selfhost C11 must keep " << tc.expectedSelfHostCSubstr << ":\n"
                    << runBody;
            }
        }
        if (tc.testSelfHostBuild) {
            if (!StriaSelfHost::buildStandaloneProgram(selfCPath, compilers[0], selfCBin, err)) {
                ADD_FAILURE() << "selfhost C build failed: " << err;
                continue;
            }
            const ProcResult runSelfC = runCommand({selfCBin.string()});
            EXPECT_NE(runSelfC.exitCode, 0) << "selfhost C11 must trap";
            EXPECT_NE(runSelfC.stderrText.find(tc.expectedStderrSubstr), std::string::npos) << "selfhost C11 stderr:\n"
                                                                                            << runSelfC.stderrText;
        }

        // Native x86-64
        if (tc.testNative) {
            {
                const ScopedEnvValue emptyPath("PATH", "");
                const ProcResult bNat =
                    runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
                if (bNat.exitCode != 0) {
                    ADD_FAILURE() << "build-native failed: " << bNat.stderrText;
                    continue;
                }
            }
            const ProcResult runNat = runCommand({natBin.string()});
            EXPECT_NE(runNat.exitCode, 0) << "native must trap";
            EXPECT_NE(runNat.stderrText.find(tc.expectedStderrSubstr), std::string::npos) << "native stderr:\n"
                                                                                          << runNat.stderrText;
        }
    }
}

TEST(NativeOptimizerTest, ContractSemaRejectsMovesAndControlFlow)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_contract_sema");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    struct RejectCase
    {
        const char* name;
        const char* expectedCode;
        const char* source;
    };

    const std::vector<RejectCase> cases = {
        {
            "ensures_move_result",
            "E_SEMA_CONTRACT_MOVE",
            R"(
module bad_contract_move_result
struct Box { v: Vec[u8] }
fn consume_box(move b: Box) -> bool { Vec.len(b.v) == 0usize }
fn make_box() -> Box needs Alloc ensures(consume_box(move result)) {
    Box.{ v: Vec.[u8].new() }
}
fn main() -> i32 { 0 }
)",
        },
        {
            "requires_move_param",
            "E_SEMA_CONTRACT_MOVE",
            R"(
module bad_contract_move_param_req
struct Box { v: Vec[u8] }
fn consume_box(move b: Box) -> bool { Vec.len(b.v) == 0usize }
fn use_box(move b: Box) -> usize requires(consume_box(move b)) {
    Vec.len(b.v)
}
fn main() -> i32 { 0 }
)",
        },
        {
            "requires_closure_move_capture_param",
            "E_SEMA_CONTRACT_MOVE",
            R"(
module bad_contract_closure_move_req
struct Box { v: Vec[u8] }
fn consume_box(move b: Box) -> bool { Vec.len(b.v) == 0usize }
fn run_once(f: par fn once() -> bool) -> bool { f() }
fn use_box(move b: Box) -> usize requires(run_once(par || { consume_box(move b) })) {
    Vec.len(b.v)
}
fn main() -> i32 { 0 }
)",
        },
        {
            "ensures_use_after_move_early_ret",
            "E_SEMA_USE_AFTER_MOVE",
            R"(
module bad_contract_uam_early_ret
struct Box { v: Vec[u8] }
fn consume_box(move b: Box) -> usize { Vec.len(b.v) }
fn use_box(move b: Box, flag: bool) -> usize ensures(Vec.len(b.v) == 0usize) {
    if flag {
        return consume_box(move b)
    }
    Vec.len(b.v)
}
fn main() -> i32 { 0 }
)",
        },
        {
            "ensures_use_after_move_tail",
            "E_SEMA_USE_AFTER_MOVE",
            R"(
module bad_contract_uam_tail
struct Box { v: Vec[u8] }
fn consume_box(move b: Box) -> usize { Vec.len(b.v) }
fn use_box(move b: Box) -> usize ensures(Vec.len(b.v) == 0usize) {
    consume_box(move b)
}
fn main() -> i32 { 0 }
)",
        },
        {
            "ensures_return_control_flow",
            "E_SEMA_CONTRACT_CONTROL_FLOW",
            R"(
module bad_contract_ret
fn f(x: i64) -> i64 ensures({
    return 0
    true
}) {
    x
}
fn main() -> i32 { 0 }
)",
        },
        {
            "requires_fail_control_flow",
            "E_SEMA_CONTRACT_CONTROL_FLOW",
            R"(
module bad_contract_fail
enum Err { E }
fn f(x: i64) -> i64 fails Err requires({
    fail Err.E
    true
}) {
    x
}
fn main() -> i32 { 0 }
)",
        },
        {
            "ensures_try_control_flow",
            "E_SEMA_CONTRACT_CONTROL_FLOW",
            R"(
module bad_contract_try
enum Err { E }
fn g() -> bool fails Err { true }
fn f(x: i64) -> i64 fails Err ensures(g()?) {
    x
}
fn main() -> i32 { 0 }
)",
        },
        {
            "requires_break_control_flow",
            "E_SEMA_CONTRACT_CONTROL_FLOW",
            R"(
module bad_contract_break
fn f(x: i64) -> i64 requires({
    loop {
        break
    }
    true
}) {
    x
}
fn main() -> i32 { 0 }
)",
        },
        {
            "ensures_continue_control_flow",
            "E_SEMA_CONTRACT_CONTROL_FLOW",
            R"(
module bad_contract_continue
fn f(x: i64) -> i64 ensures({
    for i in 0..2 {
        continue
    }
    true
}) {
    x
}
fn main() -> i32 { 0 }
)",
        },
    };

    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.name);
        const CheckedSourceUnit bootRes = checkSingleSource(tc.source);
        bool hasBootCode = false;
        for (const auto& d : bootRes.diags.diagnostics()) {
            if (d.code == tc.expectedCode) {
                hasBootCode = true;
                break;
            }
        }
        EXPECT_TRUE(bootRes.diags.hasErrors()) << "bootstrap sema must reject " << tc.name;
        EXPECT_TRUE(hasBootCode) << "bootstrap sema expected " << tc.expectedCode << ", got:\n"
                                 << bootRes.diags.renderHuman(bootRes.sources);

        const auto srcPath = guard.path() / (std::string(tc.name) + ".stria");
        if (!StriaTest::writeTextFile(srcPath, tc.source)) {
            ADD_FAILURE() << "failed to write source file";
            continue;
        }
        const ProcResult selfRes = runCommand({nativeCompiler.string(), "check", srcPath.string()});
        EXPECT_NE(selfRes.exitCode, 0) << "selfhost sema must reject " << tc.name;
        const std::string combined = selfRes.stdoutText + selfRes.stderrText;
        EXPECT_NE(combined.find(tc.expectedCode), std::string::npos)
            << "selfhost sema expected " << tc.expectedCode << ", got:\n"
            << combined;
    }
}

#endif

} // namespace NativeOptimizerDetail
