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

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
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

void validateSpirvWithVulkan12(const std::vector<uint32_t>& words, const char* label)
{
    ASSERT_GE(words.size(), 5U) << label;
    EXPECT_EQ(words[0], 0x07230203U) << label;
    EXPECT_EQ(words[1], 0x00010500U) << label;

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
    const ProcResult valRes = runCommand({"spirv-val", "--target-env", "vulkan1.2", spvPath.string()});
    if (valRes.exitCode != 0 && StriaTest::hasExecutableInPath("spirv-dis")) {
        const ProcResult disRes = runCommand({"spirv-dis", spvPath.string()});
        ADD_FAILURE() << "spirv-val failed for " << label << "\nstderr:\n"
                      << valRes.stderrText << "\ndisassembly:\n"
                      << disRes.stdoutText;
    } else {
        EXPECT_EQ(valRes.exitCode, 0) << label << "\nstderr:\n" << valRes.stderrText;
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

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

@compute(wg = (64, 1, 1), fp = .exact)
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
    let spv = Shader.spirv(loop_slice_len)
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
    ASSERT_NO_FATAL_FAILURE(validateSpirvWithVulkan12(spv.words, "cpp_hoisted_loop_slice_len"));

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& selfHostBin = selfHost->native;

    const auto kernelPath = guard.path() / "hoist_kernel.stria";
    const auto emittedCPath = guard.path() / "hoist_kernel.c";
    ASSERT_TRUE(StriaTest::writeTextFile(kernelPath, kKernelSrc));
    const ProcResult emitRes =
        runCommand({selfHostBin.string(), "emit-c", kernelPath.string(), "-o", emittedCPath.string()});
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
    ASSERT_NO_FATAL_FAILURE(validateSpirvWithVulkan12(selfHostWords, "selfhost_hoisted_loop_slice_len"));
#endif
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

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

    // Verify hot-loop register allocation keeps loop state in registers and eliminates rbp stack reloads.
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

    if (StriaTest::hasGnuObjdump()) {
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
        const ProcResult dis = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64", "-M",
                                           "intel", textBinPath.string()});
        ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
        // Isolate hot_sum from its prologue push rbp (immediately before main) through its ret instruction.
        const size_t mainPushPos = dis.stdoutText.rfind("push   rbp");
        ASSERT_NE(mainPushPos, std::string::npos);
        ASSERT_GT(mainPushPos, 0U);
        const size_t hotPushPos = dis.stdoutText.rfind("push   rbp", mainPushPos - 1U);
        ASSERT_NE(hotPushPos, std::string::npos) << "expected prologue push rbp in hot_sum\n";
        const std::string_view hotFn = std::string_view(dis.stdoutText).substr(hotPushPos, mainPushPos - hotPushPos);
        EXPECT_NE(hotFn.find("inc    "), std::string_view::npos) << hotFn;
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
    const ProcResult dis = runCommand(
        {StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", textPath.string()});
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

    if (StriaTest::hasGnuObjdump()) {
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
    if (StriaTest::hasGnuObjdump()) {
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

TEST(NativeOptimizerTest, XmmRegallocAndFpParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_xmm_fp_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    constexpr std::string_view kXmmParitySrc = R"(
module xmm_fp_parity

import std/io as io
import std/mem as mem

const K_SCALE_F32: f32 = 1.25f32
const K_NEG_ZERO_F32: f32 = -0.0f32
const K_NEG_ZERO_F64: f64 = -0.0

table XmmRow {
    id: u32,
    weight: f32,
}

struct XmmClobberAlloc {
    inner: mem.FixedBufferAllocator,
    noise: f64,
    alloc_calls: usize,
    realloc_calls: usize,
    free_calls: usize,
}

impl XmmClobberAlloc {
    pub fn new(byte_cap: usize) -> XmmClobberAlloc needs Alloc {
        XmmClobberAlloc.{
            inner: mem.FixedBufferAllocator.new(byte_cap),
            noise: 0.75,
            alloc_calls: 0usize,
            realloc_calls: 0usize,
            free_calls: 0usize,
        }
    }
}

impl mem.Allocator for XmmClobberAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.alloc_calls = self.alloc_calls + 1usize
        self.noise = (self.noise * 0.25) + (clobber_xmms(self.noise + 0.5, 0) * 0.0009765625)
        mem.FixedBufferAllocator.alloc(inout self.inner, size, align)?
    }

    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        self.realloc_calls = self.realloc_calls + 1usize
        self.noise = (self.noise * 0.25) + (clobber_xmms(self.noise + 1.0, 0) * 0.0009765625)
        mem.FixedBufferAllocator.realloc(inout self.inner, block, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        self.free_calls = self.free_calls + 1usize
        self.noise = (self.noise * 0.25) + (clobber_xmms(self.noise + 1.5, 0) * 0.0009765625)
        mem.FixedBufferAllocator.free(inout self.inner, block)?
    }

    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.read_bytes(in self.inner, block, offset, inout dst)?
    }

    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.write_bytes(inout self.inner, block, offset, src)?
    }
}

// Leaf function with high f32 XMM register pressure and 10 float parameters (8 reg + 2 stack).
fn leaf_ten_params_f32(
    a0: f32, a1: f32, a2: f32, a3: f32, a4: f32,
    a5: f32, a6: f32, a7: f32, a8: f32, a9: f32,
    n: usize,
) -> f32 {
    var x0: f32 = a0 + 0.5f32
    var x1: f32 = a1 - 0.25f32
    var x2: f32 = a2 * K_SCALE_F32
    var x3: f32 = a3 + a8
    var x4: f32 = a4 + a9
    var x5: f32 = a5 - a0
    var x6: f32 = a6 + a1
    var x7: f32 = a7 * 0.5f32
    var x8: f32 = a8 * a9
    var x9: f32 = a9 - a2
    var x10: f32 = a0 + a3
    var x11: f32 = a1 + a4
    var x12: f32 = a2 + a5
    var x13: f32 = a6 - a7
    var x14: f32 = a8 + 1.0f32
    var x15: f32 = a9 + 2.0f32
    for i in 0usize..n {
        let fi = f32.trunc(f64.from(i))
        x0 = x0 + (x1 * 0.125f32)
        x1 = x1 + (x2 * 0.0625f32)
        x2 = x2 - (x3 * 0.03125f32)
        x3 = x3 + (x4 * 0.015625f32)
        x4 = x4 - (x5 * 0.0625f32)
        x5 = x5 + (x6 * 0.03125f32)
        x6 = x6 + (x7 * 0.015625f32)
        x7 = x7 - (x8 * 0.0078125f32)
        x8 = x8 + (x9 * 0.0078125f32)
        x9 = x9 + (x10 * 0.00390625f32)
        x10 = x10 - (x11 * 0.00390625f32)
        x11 = x11 + (x12 * 0.001953125f32)
        x12 = x12 + (x13 * 0.001953125f32)
        x13 = x13 - (x14 * 0.0009765625f32)
        x14 = x14 + (x15 * 0.0009765625f32)
        x15 = x15 + (fi * 0.00048828125f32)
        if x0 > 50.0f32 {
            x0 = x0 - 25.0f32
        }
        if x1 < -50.0f32 {
            x1 = x1 + 25.0f32
        }
    }
    ((((x0 + x1) + (x2 + x3)) + ((x4 + x5) + (x6 + x7))) +
     (((x8 + x9) + (x10 + x11)) + ((x12 + x13) + (x14 + x15))))
}

// Non-inlineable helper that clobbers many XMM registers internally.
fn clobber_xmms(seed: f64, depth: i64) -> f64 {
    var a0: f64 = seed + 1.125
    var a1: f64 = seed + 2.25
    var a2: f64 = seed + 3.375
    var a3: f64 = seed + 4.5
    var a4: f64 = seed + 5.625
    var a5: f64 = seed + 6.75
    var a6: f64 = seed + 7.875
    var a7: f64 = seed + 8.125
    var a8: f64 = seed + 9.25
    var a9: f64 = seed + 10.375
    var a10: f64 = seed + 11.5
    var a11: f64 = seed + 12.625
    var a12: f64 = seed + 13.75
    var a13: f64 = seed + 14.875
    var i: i64 = 0
    loop {
        if i >= 4 { break }
        a0 = a0 + (a1 * 0.25)
        a1 = a1 - (a2 * 0.125)
        a2 = a2 + (a3 * 0.0625)
        a3 = a3 + (a4 * 0.03125)
        a4 = a4 - (a5 * 0.0625)
        a5 = a5 + (a6 * 0.03125)
        a6 = a6 + (a7 * 0.015625)
        a7 = a7 - (a8 * 0.015625)
        a8 = a8 + (a9 * 0.0078125)
        a9 = a9 + (a10 * 0.0078125)
        a10 = a10 - (a11 * 0.00390625)
        a11 = a11 + (a12 * 0.00390625)
        a12 = a12 + (a13 * 0.001953125)
        a13 = a13 + 0.125
        i = i + 1
    }
    let cur = (((a0 + a1) + (a2 + a3)) + ((a4 + a5) + (a6 + a7))) +
              (((a8 + a9) + (a10 + a11)) + (a12 + a13))
    if depth <= 0 {
        return cur
    }
    let sub = clobber_xmms(seed * 0.5 + 0.25, depth - 1)
    (cur * 0.25) + (sub * 0.5)
}

// Non-leaf function with 14 live f32/f64 locals crossing nested and recursive calls plus Vec growth.
fn non_leaf_call_crossing(n: usize) -> u64 needs Alloc {
    var d0: f64 = 1.5
    var d1: f64 = -2.25
    var d2: f64 = 3.75
    var d3: f64 = 0.125
    var d4: f64 = 7.5
    var d5: f64 = -4.5
    var f0: f32 = 1.25f32
    var f1: f32 = -0.75f32
    var f2: f32 = 2.5f32
    var f3: f32 = 4.25f32
    var f4: f32 = -3.5f32
    var f5: f32 = 0.5f32
    var f6: f32 = 8.0f32
    var f7: f32 = 1.75f32
    var log = Vec.[f32].new()
    for i in 0usize..n {
        let c = clobber_xmms(d0 + d1, 2)
        d0 = d0 + (d2 * 0.125) + (c * 0.0009765625)
        d1 = d1 - (d3 * 0.25)
        d2 = d2 + (d4 * 0.0625)
        d3 = d3 + (d5 * 0.03125)
        d4 = d4 - (d0 * 0.015625)
        d5 = d5 + (d1 * 0.015625)
        f0 = f0 + (f1 * 0.25f32)
        f1 = f1 - (f2 * 0.125f32)
        f2 = f2 + (f3 * 0.0625f32)
        f3 = f3 + (f4 * 0.03125f32)
        f4 = f4 - (f5 * 0.0625f32)
        f5 = f5 + (f6 * 0.03125f32)
        f6 = f6 - (f7 * 0.015625f32)
        f7 = f7 + (f0 * 0.015625f32)
        Vec.push(inout log, f0 + f7)
        if i == 3usize {
            continue
        }
        d0 = d0 + 0.0625
        if d0 > 1000.0 {
            break
        }
    }
    var sum_v: f32 = 0.0f32
    let ln = Vec.len(log)
    for j in 0usize..ln {
        sum_v = sum_v + log[j]
    }
    let d_all = ((d0 + d1) + (d2 + d3)) + (d4 + d5)
    let f_all = (((f0 + f1) + (f2 + f3)) + ((f4 + f5) + (f6 + f7))) + sum_v
    bitcast.[u64](d_all) ^ u64.from(bitcast.[u32](f_all))
}

// Tests mutable float LHS last-use liveness across calls with loop-weighted XMM locals.
fn mut_lhs_last_use_across_call(seed: f64) -> u64 {
    var x: f64 = seed + 12.5
    var y: f64 = seed * 3.5 + 1.25
    var xf: f32 = f32.trunc(seed) + 9.5f32
    var yf: f32 = f32.trunc(seed) + 21.25f32
    for i in 0usize..4usize {
        let step = f64.from(i) * 0.25
        x = x + 1.0 + step
        y = y + 50.0 + step
        xf = xf + 0.5f32
        yf = yf + 1.5f32
    }

    // Last use of mutable x as LHS across a call that clobbers XMM registers.
    let r_call_f64 = x + clobber_xmms(seed + 0.5, 1)

    // Last use of mutable y as LHS of a branch condition across a call.
    var r_call_br64: u64 = 0u64
    if y > clobber_xmms(seed + 1.5, 1) {
        r_call_br64 = 17u64
    } else {
        r_call_br64 = 53u64
    }

    // Last use of mutable xf and yf as LHS across calls.
    let r_call_f32 = xf + f32.trunc(clobber_xmms(seed + 2.5, 1))
    var r_call_br32: u64 = 0u64
    if yf >= f32.trunc(clobber_xmms(seed + 3.5, 1)) {
        r_call_br32 = 71u64
    } else {
        r_call_br32 = 97u64
    }

    bitcast.[u64](r_call_f64) ^ u64.from(bitcast.[u32](r_call_f32)) ^ r_call_br64 ^ r_call_br32
}

// Tests mutable float LHS last-use liveness across XMM-saturating RHS blocks in a call-free function.
fn mut_lhs_last_use_across_block(seed: f64) -> u64 {
    var z: f64 = seed + 47.75
    var b: f64 = seed + 19.25
    var wf: f32 = f32.trunc(seed) + 9.5f32
    var bf: f32 = f32.trunc(seed) + 21.25f32
    z = z + 3.5
    b = b + 2.5
    wf = wf + 1.25f32
    bf = bf + 3.75f32

    // Last use of mutable z as LHS across an RHS block that saturates all 13 XMM registers.
    let r_blk_f64 = z + {
        var t0: f64 = seed + 1.0
        var t1: f64 = seed + 2.0
        var t2: f64 = seed + 3.0
        var t3: f64 = seed + 4.0
        var t4: f64 = seed + 5.0
        var t5: f64 = seed + 6.0
        var t6: f64 = seed + 7.0
        var t7: f64 = seed + 8.0
        var t8: f64 = seed + 9.0
        var t9: f64 = seed + 10.0
        var t10: f64 = seed + 11.0
        var t11: f64 = seed + 12.0
        var t12: f64 = seed + 13.0
        var t13: f64 = seed + 14.0
        t0 = t0 * t1
        t2 = t2 * t3
        t4 = t4 * t5
        t6 = t6 * t7
        t8 = t8 * t9
        t10 = t10 * t11
        t12 = t12 * t13
        (((t0 + t2) + (t4 + t6)) + ((t8 + t10) + t12)) * 0.125
    }

    // Last use of mutable b as LHS of a branch across an XMM-saturating RHS block.
    var r_blk_br: u64 = 0u64
    if b > {
        var u0: f64 = seed + 0.5
        var u1: f64 = seed + 1.5
        var u2: f64 = seed + 2.5
        var u3: f64 = seed + 3.5
        var u4: f64 = seed + 4.5
        var u5: f64 = seed + 5.5
        var u6: f64 = seed + 6.5
        var u7: f64 = seed + 7.5
        var u8: f64 = seed + 8.5
        var u9: f64 = seed + 9.5
        var u10: f64 = seed + 10.5
        var u11: f64 = seed + 11.5
        var u12: f64 = seed + 12.5
        var u13: f64 = seed + 13.5
        (((u0 + u1) + (u2 + u3)) + ((u4 + u5) + (u6 + u7))) +
            (((u8 + u9) + (u10 + u11)) + (u12 + u13)) - 80.0
    } {
        r_blk_br = 101u64
    } else {
        r_blk_br = 202u64
    }

    // Last use of mutable f32 locals across an XMM-saturating block and branch.
    let r_blk_f32 = wf + {
        var s0: f32 = 1.25f32
        var s1: f32 = 2.25f32
        var s2: f32 = 3.25f32
        var s3: f32 = 4.25f32
        var s4: f32 = 5.25f32
        var s5: f32 = 6.25f32
        var s6: f32 = 7.25f32
        var s7: f32 = 8.25f32
        var s8: f32 = 9.25f32
        var s9: f32 = 10.25f32
        var s10: f32 = 11.25f32
        var s11: f32 = 12.25f32
        var s12: f32 = 13.25f32
        var s13: f32 = 14.25f32
        (((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7))) +
            (((s8 + s9) + (s10 + s11)) + (s12 + s13))
    }
    var r_f32_br: u64 = 0u64
    if bf >= {
        var q0: f32 = 1.0f32
        var q1: f32 = 2.0f32
        var q2: f32 = 3.0f32
        var q3: f32 = 4.0f32
        var q4: f32 = 5.0f32
        var q5: f32 = 6.0f32
        var q6: f32 = 7.0f32
        var q7: f32 = 8.0f32
        var q8: f32 = 9.0f32
        var q9: f32 = 10.0f32
        var q10: f32 = 11.0f32
        var q11: f32 = 12.0f32
        var q12: f32 = 13.0f32
        var q13: f32 = 14.0f32
        (((q0 + q1) + (q2 + q3)) + ((q4 + q5) + (q6 + q7))) +
            (((q8 + q9) + (q10 + q11)) + (q12 + q13)) - 90.0f32
    } {
        r_f32_br = 303u64
    } else {
        r_f32_br = 404u64
    }

    bitcast.[u64](r_blk_f64) ^ u64.from(bitcast.[u32](r_blk_f32)) ^ r_blk_br ^ r_f32_br
}

// Preserves 14 live float locals across Vec, String, Table, and drop callbacks in a custom allocator.
fn custom_alloc_xmm_preservation() -> u64 needs Alloc {
    var d0: f64 = 1.125
    var d1: f64 = -2.375
    var d2: f64 = 3.625
    var d3: f64 = 4.875
    var d4: f64 = -5.25
    var d5: f64 = 6.75
    var d6: f64 = -7.125
    var f0: f32 = 1.5f32
    var f1: f32 = -2.25f32
    var f2: f32 = 3.75f32
    var f3: f32 = -4.125f32
    var f4: f32 = 5.625f32
    var f5: f32 = -6.875f32
    var f6: f32 = 7.375f32

    var clob_alloc = XmmClobberAlloc.new(65536usize)
    let inner_hash: u64 = {
        with Alloc = clob_alloc {
            var v = Vec.[f32].new()
            for i in 0usize..20usize {
                Vec.push(inout v, f0 + f32.trunc(f64.from(i)) * 0.25f32)
            }
            var s = String.fmt("v={} n={}", Vec.len(v), 42usize)
            String.push_str(inout s, "-grown-string-payload-to-force-realloc-on-custom-allocator")
            var tbl = XmmRow.new(4usize)
            for k in 0usize..6usize {
                let _ = Table.insert(inout tbl, XmmRow.{ id: u32.trunc(k + 1usize), weight: f1 + f32.trunc(f64.from(k)) })
            }
            var vsum: f32 = 0.0f32
            for j in 0usize..Vec.len(v) {
                vsum = vsum + v[j]
            }
            u64.from(bitcast.[u32](vsum)) ^ u64.from(String.len(s)) ^ (u64.from(Table.len(tbl)) << 16u64)
        }
    }

    // Weight all 14 live float locals above 2 * total_call_w so all 13 XMM pool regs allocate across the with Alloc block.
    for o in 0usize..2usize {
        for t in 0usize..2usize {
            let delta64 = f64.from(o + t) * 0.0625
            let delta32 = f32.trunc(delta64)
            d0 = d0 + 0.125 + delta64
            d1 = d1 - 0.0625
            d2 = d2 + 0.25
            d3 = d3 - 0.125
            d4 = d4 + 0.0625
            d5 = d5 - 0.25
            d6 = d6 + 0.125
            f0 = f0 + 0.125f32 + delta32
            f1 = f1 - 0.0625f32
            f2 = f2 + 0.25f32
            f3 = f3 - 0.125f32
            f4 = f4 + 0.0625f32
            f5 = f5 - 0.25f32
            f6 = f6 + 0.125f32
        }
    }

    assert(clob_alloc.alloc_calls >= 4usize)
    assert(clob_alloc.realloc_calls >= 2usize)
    assert(clob_alloc.free_calls >= 4usize)
    assert(clob_alloc.noise > 0.0)
    var h: u64 = inner_hash
    h = (h *% 131u64) +% bitcast.[u64](d0)
    h = (h *% 131u64) +% bitcast.[u64](d1)
    h = (h *% 131u64) +% bitcast.[u64](d2)
    h = (h *% 131u64) +% bitcast.[u64](d3)
    h = (h *% 131u64) +% bitcast.[u64](d4)
    h = (h *% 131u64) +% bitcast.[u64](d5)
    h = (h *% 131u64) +% bitcast.[u64](d6)
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f0))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f1))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f2))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f3))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f4))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f5))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f6))
    h
}

// Preserves 14 live float locals (including XMM3) across auto-vectorized scalar-broadcast loops.
fn autovec_scalar_broadcast_preserves_xmm3(
    inout dst32: view mut [f32],
    src32: view [f32],
    scale32: f32,
    inout dst64: view mut [f64],
    src64: view [f64],
    scale64: f64,
) -> u64 {
    var d0: f64 = 1.25
    var d1: f64 = -2.5
    var d2: f64 = 3.75
    var d3: f64 = -4.125
    var d4: f64 = 5.375
    var d5: f64 = -6.625
    var d6: f64 = 7.875
    var f0: f32 = 1.125f32
    var f1: f32 = -2.25f32
    var f2: f32 = 3.375f32
    var f3: f32 = -4.5f32
    var f4: f32 = 5.625f32
    var f5: f32 = -6.75f32
    var f6: f32 = 7.875f32

    let n32 = Slice.len(dst32)
    for i in 0usize..n32 {
        dst32[i] = src32[i] * scale32
    }
    let n64 = Slice.len(dst64)
    for j in 0usize..n64 {
        dst64[j] = src64[j] * scale64
    }

    var h: u64 = 0u64
    h = (h *% 131u64) +% bitcast.[u64](d0)
    h = (h *% 131u64) +% bitcast.[u64](d1)
    h = (h *% 131u64) +% bitcast.[u64](d2)
    h = (h *% 131u64) +% bitcast.[u64](d3)
    h = (h *% 131u64) +% bitcast.[u64](d4)
    h = (h *% 131u64) +% bitcast.[u64](d5)
    h = (h *% 131u64) +% bitcast.[u64](d6)
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f0))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f1))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f2))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f3))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f4))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f5))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f6))
    for k in 0usize..n32 {
        h = (h *% 131u64) +% u64.from(bitcast.[u32](dst32[k]))
    }
    for m in 0usize..n64 {
        h = (h *% 131u64) +% bitcast.[u64](dst64[m])
    }
    h
}

fn mutate_inout_f32(inout x: f32, in scale: f32) {
    x = (x * scale) + 1.5f32
}

// Mixes f32, f64, u8x16 SIMD, inout address-taken floats, and closure-captured floats.
fn mixed_simd_inout_closure() -> u64 {
    var addr_f: f32 = 2.5f32
    var cap_f: f64 = 3.25
    let scale_in: f32 = 2.0f32
    var live_a: f32 = 1.5f32
    var live_b: f64 = 4.5
    var v: u8x16 = u8x16.splat(10u8)
    var bump: fn mut(f64) -> f64 = |delta: f64| -> f64 {
        cap_f = cap_f + delta
        cap_f * 2.0
    }
    for i in 0usize..6usize {
        mutate_inout_f32(inout addr_f, scale_in)
        let r = bump(live_b * 0.25)
        live_a = live_a + addr_f
        live_b = live_b + (r * 0.125)
        v = v +% u8x16.splat(u8.trunc(i + 1usize))
        v = v -| u8x16.splat(2u8)
    }
    var buf: [u8; 16] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    var sl = Slice.as_mut(inout buf)
    u8x16.store(inout sl, 0usize, v)
    var ssum: u64 = 0u64
    for k in 0usize..16usize {
        ssum = ssum +% u64.from(buf[k])
    }
    (bitcast.[u64](live_b) ^ bitcast.[u64](cap_f)) ^ (u64.from(bitcast.[u32](live_a)) ^ u64.from(bitcast.[u32](addr_f))) ^ ssum
}

// Checks ordered IEEE-754 comparisons (<, <=, >, >= and negations) in branch and value forms.
fn cmp_ord_mask_f32(a: f32, b: f32) -> u64 {
    var m: u64 = 0u64
    if a < b { m = m | 1u64 }
    if a <= b { m = m | 2u64 }
    if a > b { m = m | 4u64 }
    if a >= b { m = m | 8u64 }
    if !(a < b) { m = m | 64u64 }
    if !(a <= b) { m = m | 128u64 }
    if !(a > b) { m = m | 256u64 }
    if !(a >= b) { m = m | 512u64 }
    if a < 0.0f32 { m = m | 4096u64 }
    if a <= 0.0f32 { m = m | 8192u64 }
    if a > 0.0f32 { m = m | 16384u64 }
    if a >= 0.0f32 { m = m | 32768u64 }
    if a < 1.5f32 { m = m | (1u64 << 26u64) }
    if a <= -1.5f32 { m = m | (1u64 << 27u64) }
    if a > 1.5f32 { m = m | (1u64 << 28u64) }
    if a >= -1.5f32 { m = m | (1u64 << 29u64) }
    if 1.5f32 < a { m = m | (1u64 << 30u64) }
    if -0.0f32 <= a { m = m | (1u64 << 31u64) }
    if 1.5f32 > a { m = m | (1u64 << 32u64) }
    if 0.0f32 >= a { m = m | (1u64 << 33u64) }
    if (a < b) and (b >= 0.0f32) { m = m | 262144u64 }
    let v_lt = a < b
    let v_le = a <= b
    let v_gt = a > b
    let v_ge = a >= b
    if v_lt { m = m | (1u64 << 20u64) }
    if v_le { m = m | (1u64 << 21u64) }
    if v_gt { m = m | (1u64 << 22u64) }
    if v_ge { m = m | (1u64 << 23u64) }
    m
}

// Checks equality IEEE-754 comparisons (==, != and negations) in branch and value forms.
// Kept separate from cmp_ord_mask_f32 to avoid a GCC 16 -O2 NaN jump-threading bug in the C11 oracle.
fn cmp_eq_mask_f32(a: f32, b: f32) -> u64 {
    var m: u64 = 0u64
    if a == b { m = m | 16u64 }
    if a != b { m = m | 32u64 }
    if !(a == b) { m = m | 1024u64 }
    if !(a != b) { m = m | 2048u64 }
    if a == 0.0f32 { m = m | 65536u64 }
    if a != 0.0f32 { m = m | 131072u64 }
    if a == 1.5f32 { m = m | (1u64 << 34u64) }
    if a != -1.5f32 { m = m | (1u64 << 35u64) }
    if 1.5f32 == a { m = m | (1u64 << 36u64) }
    if 0.0f32 != a { m = m | (1u64 << 37u64) }
    if (a == b) or (a != b) { m = m | 524288u64 }
    let v_eq = a == b
    let v_ne = a != b
    if v_eq { m = m | (1u64 << 24u64) }
    if v_ne { m = m | (1u64 << 25u64) }
    m
}

fn cmp_ord_mask_f64(a: f64, b: f64) -> u64 {
    var m: u64 = 0u64
    if a < b { m = m | 1u64 }
    if a <= b { m = m | 2u64 }
    if a > b { m = m | 4u64 }
    if a >= b { m = m | 8u64 }
    if !(a < b) { m = m | 64u64 }
    if !(a <= b) { m = m | 128u64 }
    if !(a > b) { m = m | 256u64 }
    if !(a >= b) { m = m | 512u64 }
    if a < -0.0 { m = m | 4096u64 }
    if a <= 1.5 { m = m | 8192u64 }
    if a > -1.5 { m = m | 16384u64 }
    if a >= 0.0 { m = m | 32768u64 }
    if 1.5 < a { m = m | (1u64 << 30u64) }
    if -0.0 <= a { m = m | (1u64 << 31u64) }
    if 1.5 > a { m = m | (1u64 << 32u64) }
    if 0.0 >= a { m = m | (1u64 << 33u64) }
    if (a < b) and (b >= 0.0) { m = m | 262144u64 }
    let v_lt = a < b
    let v_le = a <= b
    let v_gt = a > b
    let v_ge = a >= b
    if v_lt { m = m | (1u64 << 20u64) }
    if v_le { m = m | (1u64 << 21u64) }
    if v_gt { m = m | (1u64 << 22u64) }
    if v_ge { m = m | (1u64 << 23u64) }
    m
}

fn cmp_eq_mask_f64(a: f64, b: f64) -> u64 {
    var m: u64 = 0u64
    if a == b { m = m | 16u64 }
    if a != b { m = m | 32u64 }
    if !(a == b) { m = m | 1024u64 }
    if !(a != b) { m = m | 2048u64 }
    if a == -0.0 { m = m | 65536u64 }
    if a != 0.0 { m = m | 131072u64 }
    if 1.5 == a { m = m | (1u64 << 36u64) }
    if -0.0 != a { m = m | (1u64 << 37u64) }
    if (a == b) or (a != b) { m = m | 524288u64 }
    let v_eq = a == b
    let v_ne = a != b
    if v_eq { m = m | (1u64 << 24u64) }
    if v_ne { m = m | (1u64 << 25u64) }
    m
}

// Checks rotated-loop ordered FP break guards and negated break guards for f32.
fn cmp_loop_ord_mask_f32(a: f32, b: f32) -> u64 {
    var m: u64 = 0u64
    var k0: i64 = 0
    loop {
        if a < b { break }
        m = m | 1u64
        k0 = k0 + 1
        if k0 >= 1 { break }
    }
    var k1: i64 = 0
    loop {
        if a <= b { break }
        m = m | 2u64
        k1 = k1 + 1
        if k1 >= 1 { break }
    }
    var k2: i64 = 0
    loop {
        if a > b { break }
        m = m | 4u64
        k2 = k2 + 1
        if k2 >= 1 { break }
    }
    var k3: i64 = 0
    loop {
        if a >= b { break }
        m = m | 8u64
        k3 = k3 + 1
        if k3 >= 1 { break }
    }
    var k4: i64 = 0
    loop {
        if !(a < b) { break }
        m = m | 64u64
        k4 = k4 + 1
        if k4 >= 1 { break }
    }
    var k5: i64 = 0
    loop {
        if !(a <= b) { break }
        m = m | 128u64
        k5 = k5 + 1
        if k5 >= 1 { break }
    }
    var k6: i64 = 0
    loop {
        if !(a > b) { break }
        m = m | 256u64
        k6 = k6 + 1
        if k6 >= 1 { break }
    }
    var k7: i64 = 0
    loop {
        if !(a >= b) { break }
        m = m | 512u64
        k7 = k7 + 1
        if k7 >= 1 { break }
    }
    m
}

// Checks rotated-loop equality FP break guards and negated break guards for f32.
fn cmp_loop_eq_mask_f32(a: f32, b: f32) -> u64 {
    var m: u64 = 0u64
    var k0: i64 = 0
    loop {
        if a == b { break }
        m = m | 16u64
        k0 = k0 + 1
        if k0 >= 1 { break }
    }
    var k1: i64 = 0
    loop {
        if a != b { break }
        m = m | 32u64
        k1 = k1 + 1
        if k1 >= 1 { break }
    }
    var k2: i64 = 0
    loop {
        if !(a == b) { break }
        m = m | 1024u64
        k2 = k2 + 1
        if k2 >= 1 { break }
    }
    var k3: i64 = 0
    loop {
        if !(a != b) { break }
        m = m | 2048u64
        k3 = k3 + 1
        if k3 >= 1 { break }
    }
    m
}

// Checks rotated-loop ordered FP break guards and negated break guards for f64.
fn cmp_loop_ord_mask_f64(a: f64, b: f64) -> u64 {
    var m: u64 = 0u64
    var k0: i64 = 0
    loop {
        if a < b { break }
        m = m | 1u64
        k0 = k0 + 1
        if k0 >= 1 { break }
    }
    var k1: i64 = 0
    loop {
        if a <= b { break }
        m = m | 2u64
        k1 = k1 + 1
        if k1 >= 1 { break }
    }
    var k2: i64 = 0
    loop {
        if a > b { break }
        m = m | 4u64
        k2 = k2 + 1
        if k2 >= 1 { break }
    }
    var k3: i64 = 0
    loop {
        if a >= b { break }
        m = m | 8u64
        k3 = k3 + 1
        if k3 >= 1 { break }
    }
    var k4: i64 = 0
    loop {
        if !(a < b) { break }
        m = m | 64u64
        k4 = k4 + 1
        if k4 >= 1 { break }
    }
    var k5: i64 = 0
    loop {
        if !(a <= b) { break }
        m = m | 128u64
        k5 = k5 + 1
        if k5 >= 1 { break }
    }
    var k6: i64 = 0
    loop {
        if !(a > b) { break }
        m = m | 256u64
        k6 = k6 + 1
        if k6 >= 1 { break }
    }
    var k7: i64 = 0
    loop {
        if !(a >= b) { break }
        m = m | 512u64
        k7 = k7 + 1
        if k7 >= 1 { break }
    }
    m
}

// Checks rotated-loop equality FP break guards and negated break guards for f64.
fn cmp_loop_eq_mask_f64(a: f64, b: f64) -> u64 {
    var m: u64 = 0u64
    var k0: i64 = 0
    loop {
        if a == b { break }
        m = m | 16u64
        k0 = k0 + 1
        if k0 >= 1 { break }
    }
    var k1: i64 = 0
    loop {
        if a != b { break }
        m = m | 32u64
        k1 = k1 + 1
        if k1 >= 1 { break }
    }
    var k2: i64 = 0
    loop {
        if !(a == b) { break }
        m = m | 1024u64
        k2 = k2 + 1
        if k2 >= 1 { break }
    }
    var k3: i64 = 0
    loop {
        if !(a != b) { break }
        m = m | 2048u64
        k3 = k3 + 1
        if k3 >= 1 { break }
    }
    m
}

fn test_ieee_edge_cases() -> u64 {
    let pz32: f32 = 0.0f32
    let nz32: f32 = -0.0f32
    let nan32: f32 = pz32 / pz32
    let pinf32: f32 = 1.0f32 / pz32
    let ninf32: f32 = 1.0f32 / nz32
    let sub32: f32 = bitcast.[f32](1u32)

    let pz64: f64 = 0.0
    let nz64: f64 = -0.0
    let nan64: f64 = pz64 / pz64
    let pinf64: f64 = 1.0 / pz64
    let ninf64: f64 = 1.0 / nz64
    let sub64: f64 = bitcast.[f64](1u64)

    var h: u64 = 0u64
    h = (h *% 131u64) +% u64.from(bitcast.[u32](pz32))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](nz32))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](K_NEG_ZERO_F32))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](pinf32))
    h = (h *% 131u64) +% u64.from(bitcast.[u32](ninf32))
    h = (h *% 131u64) +% bitcast.[u64](pz64)
    h = (h *% 131u64) +% bitcast.[u64](nz64)
    h = (h *% 131u64) +% bitcast.[u64](K_NEG_ZERO_F64)
    h = (h *% 131u64) +% bitcast.[u64](pinf64)
    h = (h *% 131u64) +% bitcast.[u64](ninf64)
    h = (h *% 131u64) +% u64.from(bitcast.[u32](f32.sqrt(9.0f32)))
    h = (h *% 131u64) +% bitcast.[u64](f64.sqrt(16.0))

    let vals32: [f32; 8] = [ninf32, -1.5f32, nz32, pz32, sub32, 1.5f32, pinf32, nan32]
    for i in 0usize..8usize {
        for j in 0usize..8usize {
            h = (h *% 131u64) +% (cmp_ord_mask_f32(vals32[i], vals32[j]) | cmp_eq_mask_f32(vals32[i], vals32[j]))
            h = (h *% 131u64) +% (cmp_loop_ord_mask_f32(vals32[i], vals32[j]) | cmp_loop_eq_mask_f32(vals32[i], vals32[j]))
        }
    }
    let vals64: [f64; 8] = [ninf64, -1.5, nz64, pz64, sub64, 1.5, pinf64, nan64]
    for i in 0usize..8usize {
        for j in 0usize..8usize {
            h = (h *% 131u64) +% (cmp_ord_mask_f64(vals64[i], vals64[j]) | cmp_eq_mask_f64(vals64[i], vals64[j]))
            h = (h *% 131u64) +% (cmp_loop_ord_mask_f64(vals64[i], vals64[j]) | cmp_loop_eq_mask_f64(vals64[i], vals64[j]))
        }
    }
    h
}

fn early_return_loop_fp(xs: view [f32], thresh: f32) -> f32 {
    var acc: f32 = 0.0f32
    let n = Slice.len(xs)
    for i in 0usize..n {
        let v = xs[i]
        if v < 0.0f32 { continue }
        acc = acc + f32.sqrt(v + 1.0f32)
        if acc >= thresh {
            return acc
        }
    }
    acc
}

fn main() -> i32 needs Alloc {
    let r1 = leaf_ten_params_f32(
        1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32,
        6.0f32, 7.0f32, 8.0f32, 9.0f32, 10.0f32,
        25usize,
    )
    io.println(u64.from(bitcast.[u32](r1)))
    io.println(non_leaf_call_crossing(10usize))
    io.println(mut_lhs_last_use_across_call(3.25))
    io.println(mut_lhs_last_use_across_block(3.25))
    io.println(custom_alloc_xmm_preservation())
    var src32 = Vec.[f32].new()
    var dst32 = Vec.[f32].new()
    for i in 0usize..40usize {
        Vec.push(inout src32, f32.trunc(f64.from(i)) * 0.5f32 + 1.0f32)
        Vec.push(inout dst32, 0.0f32)
    }
    var src64 = Vec.[f64].new()
    var dst64 = Vec.[f64].new()
    for i in 0usize..36usize {
        Vec.push(inout src64, f64.from(i) * 0.25 + 2.0)
        Vec.push(inout dst64, 0.0)
    }
    var dst32_sl = Vec.as_mut_slice(inout dst32)
    var dst64_sl = Vec.as_mut_slice(inout dst64)
    io.println(autovec_scalar_broadcast_preserves_xmm3(
        inout dst32_sl,
        Vec.as_slice(src32),
        1.75f32,
        inout dst64_sl,
        Vec.as_slice(src64),
        -0.625,
    ))
    io.println(mixed_simd_inout_closure())
    io.println(test_ieee_edge_cases())
    let arr: [f32; 6] = [-2.0f32, 3.0f32, 8.0f32, 15.0f32, -1.0f32, 24.0f32]
    let r5 = early_return_loop_fp(Slice.as_view(arr), 8.5f32)
    io.println(u64.from(bitcast.[u32](r5)))
    0
}
)";

    const auto srcPath = guard.path() / "xmm_fp_parity.stria";
    const auto cPath = guard.path() / "xmm_fp_parity.c";
    const auto cBin = guard.path() / "xmm_fp_parity_c";
    const auto natBin = guard.path() / "xmm_fp_parity_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kXmmParitySrc));

    const ProcResult emitC = runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string cBuildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cBuildErr)) << cBuildErr;
    const ProcResult runC = runCommand({cBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;

    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNative =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNative.exitCode, 0) << buildNative.stderrText;
    }
    const ProcResult runNative = runCommand({natBin.string()});
    EXPECT_EQ(runNative.exitCode, runC.exitCode) << "stderr:\n" << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, runC.stdoutText);
}

TEST(NativeOptimizerTest, XmmFpBranchFusionAndCallSpillDisassembly)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_xmm_fp_disasm");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    if (!StriaTest::hasGnuObjdump()) {
        GTEST_SKIP() << "objdump is unavailable";
    }

    const auto hasLineWithBoth = [](std::string_view text, std::string_view a, std::string_view b) -> bool {
        size_t pos = 0U;
        while (pos < text.size()) {
            const size_t nl = text.find('\n', pos);
            const std::string_view line =
                (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
            if ((line.find(a) != std::string_view::npos) && (line.find(b) != std::string_view::npos)) {
                return true;
            }
            if (nl == std::string_view::npos) {
                break;
            }
            pos = nl + 1U;
        }
        return false;
    };

    // 1. Verify fused ucomiss+jcc branches, RIP-relative float constants, and xorps zero in a leaf FP loop.
    constexpr std::string_view kFpBranchProbeSrc = R"(
module fp_branch_probe

fn fp_loop_step(xs: view [f32], bound: f32) -> f32 {
    var acc: f32 = 0.0f32
    let n = Slice.len(xs)
    for i in 0usize..n {
        let v = xs[i]
        if v > bound {
            acc = acc + (v * 0.5f32)
        } else if v < -bound {
            acc = acc - (v * 0.25f32)
        }
    }
    f32.sqrt(acc + 1.0f32)
}

fn main() -> i32 {
    let arr: [f32; 4] = [3.0f32, -4.0f32, 0.5f32, 11.0f32]
    let r = fp_loop_step(Slice.as_view(arr), 1.0f32)
    if bitcast.[u32](r) == 0x40400000u32 { 0 } else { 1 }
}
)";
    const auto brSrc = guard.path() / "fp_branch_probe.stria";
    const auto brC = guard.path() / "fp_branch_probe.c";
    const auto brCBin = guard.path() / "fp_branch_probe_c";
    const auto brBin = guard.path() / "fp_branch_probe_native";
    ASSERT_TRUE(StriaTest::writeTextFile(brSrc, kFpBranchProbeSrc));
    {
        const ProcResult emitBrC = runCommand({nativeCompiler.string(), "emit-c", brSrc.string(), "-o", brC.string()});
        ASSERT_EQ(emitBrC.exitCode, 0) << emitBrC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(brC, compilers[0], brCBin, cErr)) << cErr;
    }
    EXPECT_EQ(runCommand({brCBin.string()}).exitCode, 0);
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bBr =
            runCommand({nativeCompiler.string(), "build-native", brSrc.string(), "-o", brBin.string()});
        ASSERT_EQ(bBr.exitCode, 0) << bBr.stderrText;
    }
    EXPECT_EQ(runCommand({brBin.string()}).exitCode, 0);
    const std::string brDis = disassembleElfExecSegment(brBin, guard.path(), "fp_branch_probe");
    ASSERT_FALSE(brDis.empty());
    const size_t brMainPush = brDis.rfind("push   rbp");
    ASSERT_NE(brMainPush, std::string::npos);
    ASSERT_GT(brMainPush, 0U);
    const size_t brFnPush = brDis.rfind("push   rbp", brMainPush - 1U);
    ASSERT_NE(brFnPush, std::string::npos);
    const std::string_view brFnAsm = std::string_view(brDis).substr(brFnPush, brMainPush - brFnPush);
    EXPECT_NE(brFnAsm.find("ucomiss"), std::string_view::npos) << brFnAsm;
    EXPECT_NE(brFnAsm.find("sqrtss"), std::string_view::npos) << brFnAsm;
    EXPECT_NE(brFnAsm.find("xorps"), std::string_view::npos) << brFnAsm;
    const bool hasFusedFpBranch = (brFnAsm.find("\tjbe ") != std::string_view::npos)
        || (brFnAsm.find("\tjae ") != std::string_view::npos) || (brFnAsm.find("\tja ") != std::string_view::npos)
        || (brFnAsm.find("\tjb ") != std::string_view::npos);
    EXPECT_TRUE(hasFusedFpBranch) << "fp_loop_step must emit fused ucomiss+jcc branch:\n" << brFnAsm;
    const bool hasRipFloatConst =
        hasLineWithBoth(brFnAsm, "mulss", "[rip+") || hasLineWithBoth(brFnAsm, "addss", "[rip+");
    EXPECT_TRUE(hasRipFloatConst) << "fp_loop_step must reference RIP-relative rodata float constants on mulss/addss:\n"
                                  << brFnAsm;
    EXPECT_EQ(brFnAsm.find("seta"), std::string_view::npos)
        << "fp_loop_step must fuse float comparisons directly into jcc without seta/setae:\n"
        << brFnAsm;
    EXPECT_EQ(brFnAsm.find("setb"), std::string_view::npos)
        << "fp_loop_step must fuse float comparisons directly into jcc without setb/setbe:\n"
        << brFnAsm;
    EXPECT_EQ(brFnAsm.find("sete"), std::string_view::npos)
        << "fp_loop_step must fuse float comparisons directly into jcc without sete:\n"
        << brFnAsm;
    EXPECT_EQ(brFnAsm.find("setne"), std::string_view::npos)
        << "fp_loop_step must fuse float comparisons directly into jcc without setne:\n"
        << brFnAsm;

    // 2. Verify non-leaf hot FP locals stay in XMM registers and either avoid spills or save/restore via movdqu.
    constexpr std::string_view kFpCallProbeSrc = R"(
module fp_call_probe

fn non_inline_sink(x: f64) -> f64 {
    var a: f64 = x + 1.0
    var b: f64 = x + 2.0
    var c: f64 = x + 3.0
    var d: f64 = x + 4.0
    var i: i64 = 0
    loop {
        if i >= 3 { break }
        a = a + (b * 0.5)
        b = b + (c * 0.25)
        c = c + (d * 0.125)
        d = d + (a * 0.0625)
        i = i + 1
    }
    let s = (a + b) + (c + d)
    if s > 1000000.0 {
        return non_inline_sink(x * 0.5)
    }
    s
}

fn non_leaf_hot_fp(n: usize) -> f64 {
    var acc: f64 = 1.0
    var step: f64 = 0.5
    let seed = non_inline_sink(2.0)
    for i in 0usize..n {
        acc = acc + (step * seed)
        step = step + 0.125
        if acc > 500.0 {
            acc = acc - 250.0
        }
    }
    acc + step
}

fn main() -> i32 {
    if bitcast.[u64](non_leaf_hot_fp(30usize)) == 0x40776a2f80000000u64 { 0 } else { 1 }
}
)";
    const auto callSrc = guard.path() / "fp_call_probe.stria";
    const auto callC = guard.path() / "fp_call_probe.c";
    const auto callCBin = guard.path() / "fp_call_probe_c";
    const auto callBin = guard.path() / "fp_call_probe_native";
    ASSERT_TRUE(StriaTest::writeTextFile(callSrc, kFpCallProbeSrc));
    {
        const ProcResult emitCallC =
            runCommand({nativeCompiler.string(), "emit-c", callSrc.string(), "-o", callC.string()});
        ASSERT_EQ(emitCallC.exitCode, 0) << emitCallC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(callC, compilers[0], callCBin, cErr)) << cErr;
    }
    EXPECT_EQ(runCommand({callCBin.string()}).exitCode, 0);
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bCall =
            runCommand({nativeCompiler.string(), "build-native", callSrc.string(), "-o", callBin.string()});
        ASSERT_EQ(bCall.exitCode, 0) << bCall.stderrText;
    }
    EXPECT_EQ(runCommand({callBin.string()}).exitCode, 0);
    const std::string callDis = disassembleElfExecSegment(callBin, guard.path(), "fp_call_probe");
    ASSERT_FALSE(callDis.empty());
    const size_t callMainPush = callDis.rfind("push   rbp");
    ASSERT_NE(callMainPush, std::string::npos);
    ASSERT_GT(callMainPush, 0U);
    const size_t callFnPush = callDis.rfind("push   rbp", callMainPush - 1U);
    ASSERT_NE(callFnPush, std::string::npos);
    const std::string_view callFnAsm = std::string_view(callDis).substr(callFnPush, callMainPush - callFnPush);
    const size_t callPos = callFnAsm.find("\tcall ");
    ASSERT_NE(callPos, std::string_view::npos) << callFnAsm;
    // SSA rematerializes pre-call constants after the call, eliminating stack spills entirely,
    // or spills call-crossing XMM registers via movdqu when needed.
    const bool zeroSpills = (countRbpMemoryAccesses(callFnAsm) == 0U);
    const bool hasMovdquSaveRestore = (callFnAsm.substr(0U, callPos).find("movdqu") != std::string_view::npos)
        && (callFnAsm.substr(callPos).find("movdqu") != std::string_view::npos);
    EXPECT_TRUE(zeroSpills || hasMovdquSaveRestore)
        << "non_leaf_hot_fp must avoid rbp spills or save/restore XMM registers via movdqu:\n"
        << callFnAsm;
    EXPECT_NE(callFnAsm.find("xmm4"), std::string_view::npos)
        << "non_leaf_hot_fp must allocate hot FP locals into XMM4..XMM15:\n"
        << callFnAsm;
}

TEST(NativeOptimizerTest, AllocatorCacheMremapVectorFillAndWithAllocParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_alloc_vec_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    constexpr std::string_view kParitySrc = R"(
module alloc_vec_parity

import std/mem as mem

@flat
struct Entry24 {
    a: u64,
    b: u64,
    c: u64,
}

fn hash_bytes(xs: view [u8]) -> u64 {
    var h: u64 = 14695981039346656037u64
    let n = Slice.len(xs)
    for i in 0usize..n {
        h = (h ^ u64.from(xs[i])) *% 1099511628211u64
    }
    h
}

fn hash_str(s: Str, n: usize) -> u64 {
    var h: u64 = 14695981039346656037u64
    for i in 0usize..n {
        h = (h ^ u64.from(s[i])) *% 1099511628211u64
    }
    h
}

fn check_boundary_fills_and_copies() -> u64 needs Alloc {
    let lens: [usize; 24] = [
        0usize, 1usize, 2usize, 3usize, 4usize, 7usize, 8usize, 15usize,
        16usize, 17usize, 31usize, 32usize, 33usize, 63usize, 64usize, 65usize,
        127usize, 128usize, 129usize, 255usize, 256usize, 257usize, 513usize, 4097usize,
    ]
    var f0: f64 = 1.25
    var f1: f64 = 2.5
    var f2: f64 = 3.75
    var f3: f64 = 5.0
    var f4: f64 = 6.25
    var f5: f64 = 7.5
    var f6: f64 = 8.75
    var f7: f64 = 10.0
    var f8: f64 = 11.25
    var f9: f64 = 12.5
    var f10: f64 = 13.75
    var f11: f64 = 15.0
    var f12: f64 = 16.25
    var acc: u64 = 0u64
    for li in 0usize..24usize {
        let n = lens[li]
        var v8 = Vec.[u8].new()
        let fill8 = u8.trunc((li * 13usize) + 5usize)
        Vec.resize(inout v8, n, fill8)
        for i in 0usize..n {
            if v8[i] != fill8 { return 1u64 }
        }
        var v8_s = Vec.as_mut_slice(inout v8)
        Slice.fill(inout v8_s, u8.trunc(fill8 ^ 0x5Au8))
        for i in 0usize..n {
            if v8[i] != u8.trunc(fill8 ^ 0x5Au8) { return 1u64 }
            v8[i] = u8.trunc(((i *% 31usize) +% (li *% 7usize)) +% 1usize)
        }
        var dst8 = Vec.[u8].new()
        Vec.resize(inout dst8, n, 0u8)
        if n > 0usize {
            var dst_s = Vec.as_mut_slice(inout dst8)
            let _ = Slice.copy(inout dst_s, Vec.as_slice(v8))
            for i in 0usize..n {
                if dst8[i] != v8[i] { return 2u64 }
            }
        }
        acc = acc ^ hash_bytes(Vec.as_slice(dst8))

        var v16 = Vec.[u16].new()
        let fill16 = u16.trunc(0x3100usize + li)
        Vec.resize(inout v16, n, fill16)
        for i in 0usize..n {
            if v16[i] != fill16 { return 3u64 }
        }
        let fill16_b = u16.trunc(0x4200usize + li)
        var s16 = Vec.as_mut_slice(inout v16)
        Slice.fill(inout s16, fill16_b)
        for i in 0usize..n {
            if v16[i] != fill16_b { return 3u64 }
        }
        if n > 0usize {
            acc = acc +% u64.from(v16[n / 2usize])
        }

        var v32 = Vec.[u32].new()
        let fill32 = u32.trunc(0x55AA0000usize + li)
        Vec.resize(inout v32, n, fill32)
        for i in 0usize..n {
            if v32[i] != fill32 { return 4u64 }
        }
        let fill32_b = u32.trunc(0x77CC0000usize + li)
        var s32 = Vec.as_mut_slice(inout v32)
        Slice.fill(inout s32, fill32_b)
        for i in 0usize..n {
            if v32[i] != fill32_b { return 4u64 }
        }
        if n > 0usize {
            acc = acc +% u64.from(v32[n / 2usize])
        }

        var v64 = Vec.[u64].new()
        let fill64 = 0x1122334455660000u64 | u64.from(li)
        Vec.resize(inout v64, n, fill64)
        for i in 0usize..n {
            if v64[i] != fill64 { return 5u64 }
        }
        let fill64_b = 0x8899AABBCCDD0000u64 | u64.from(li)
        var s64 = Vec.as_mut_slice(inout v64)
        Slice.fill(inout s64, fill64_b)
        for i in 0usize..n {
            if v64[i] != fill64_b { return 5u64 }
        }
        if n > 0usize {
            acc = acc ^ v64[n - 1usize]
        }

        f0 = f0 + 0.5
        f1 = f1 + 0.25
        f2 = f2 + 0.125
        f3 = f3 + 0.5
        f4 = f4 + 0.25
        f5 = f5 + 0.125
        f6 = f6 + 0.5
        f7 = f7 + 0.25
        f8 = f8 + 0.125
        f9 = f9 + 0.5
        f10 = f10 + 0.25
        f11 = f11 + 0.125
        f12 = f12 + 0.5
    }

    // Exercise struct element resize and Slice.fill (24-byte Entry24) plus shrink and regrow.
    var vs = Vec.[Entry24].new()
    Vec.resize(inout vs, 130usize, Entry24.{ a: 11u64, b: 22u64, c: 33u64 })
    for i in 0usize..130usize {
        if (vs[i].a != 11u64) or (vs[i].b != 22u64) or (vs[i].c != 33u64) { return 6u64 }
    }
    Vec.resize(inout vs, 10usize, Entry24.{ a: 0u64, b: 0u64, c: 0u64 })
    Vec.resize(inout vs, 70usize, Entry24.{ a: 44u64, b: 55u64, c: 66u64 })
    if (vs[9usize].b != 22u64) or (vs[69usize].b != 55u64) { return 7u64 }
    var vs_s = Vec.as_mut_slice(inout vs)
    Slice.fill(inout vs_s, Entry24.{ a: 77u64, b: 88u64, c: 99u64 })
    for i in 0usize..70usize {
        if (vs[i].a != 77u64) or (vs[i].b != 88u64) or (vs[i].c != 99u64) { return 8u64 }
    }
    let fp_sum = (((f0 + f1) + (f2 + f3)) + ((f4 + f5) + (f6 + f7))) + (((f8 + f9) + (f10 + f11)) + f12)
    acc +% vs[69usize].c +% bitcast.[u64](fp_sum)
}

fn check_large_cache_and_mremap() -> u64 needs Alloc {
    var acc: u64 = 0u64
    // Allocate and release an 8 MiB block, then repeatedly reuse smaller 4 KiB..512 KiB bins.
    for round in 0usize..3usize {
        var big = Vec.[u8].new()
        Vec.resize(inout big, 8388608usize, u8.trunc(0x40usize + round))
        if (big[0usize] != u8.trunc(0x40usize + round)) or (big[8388607usize] != u8.trunc(0x40usize + round)) {
            return 10u64
        }
        acc = acc +% u64.from(big[4096usize])
    }
    let classes: [usize; 6] = [4096usize, 8192usize, 16384usize, 65536usize, 262144usize, 1048576usize]
    for _ in 0usize..8usize {
        for ci in 0usize..6usize {
            var buf = Vec.[u8].new()
            let sz = classes[ci]
            let tag = u8.trunc(ci + 17usize)
            Vec.resize(inout buf, sz, tag)
            if (buf[0usize] != tag) or (buf[sz - 1usize] != tag) { return 11u64 }
            acc = acc +% u64.from(buf[sz / 2usize])
        }
    }
    // Grow a single Vec past 2 MiB -> 4 MiB -> 8 MiB to exercise Linux mremap growth.
    var grow = Vec.[u64].with_capacity(300000usize)
    for i in 0u64..300000u64 {
        Vec.push(inout grow, i *% 3u64 +% 7u64)
    }
    for i in 300000u64..1100000u64 {
        Vec.push(inout grow, i *% 3u64 +% 7u64)
    }
    if (grow[0usize] != 7u64) or (grow[299999usize] != (299999u64 *% 3u64 +% 7u64)) or
        (grow[1099999usize] != (1099999u64 *% 3u64 +% 7u64)) {
        return 12u64
    }
    acc +% grow[1099999usize]
}

fn check_strings_and_tempstr() -> u64 needs Alloc, Scratch {
    var s = String.with_capacity(8usize)
    String.push_str(inout s, "")
    for i in 0usize..200usize {
        if (i & 1usize) == 0usize {
            String.push_str(inout s, "alpha_")
        } else {
            String.push_str(inout s, "beta0123456789_")
        }
    }
    var ts = TempStr.from_str("")
    TempStr.push_str(inout ts, "")
    for i in 0usize..64usize {
        TempStr.push_str(inout ts, "chunk")
        if (i & 3usize) == 0usize {
            TempStr.push_str(inout ts, "_0123456789abcdef")
        }
    }
    hash_bytes(String.as_bytes(s)) ^ hash_str(TempStr.as_str(ts), TempStr.len(ts))
}

fn check_with_alloc_hook() -> u64 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(262144usize, 2048usize)
    var out: u64 = 0u64
    with Alloc = ta {
        var v = Vec.[u64].new()
        for i in 0u64..2000u64 {
            Vec.push(inout v, i +% 1u64)
        }
        Vec.resize(inout v, 4096usize, 99u64)
        var s = String.new()
        for _ in 0usize..120usize {
            String.push_str(inout s, "custom_alloc_segment_")
        }
        out = v[0usize] +% v[4095usize] +% u64.from(String.len(s))
    }
    let st = mem.TestingAllocator.stats(in ta)
    if st.alloc_count == 0usize { return 20u64 }
    if st.free_count != st.alloc_count { return 21u64 }
    if st.live_allocs != 0usize { return 22u64 }
    if st.live_bytes != 0usize { return 23u64 }
    if mem.TestingAllocator.double_free_count(in ta) != 0usize { return 24u64 }
    if mem.TestingAllocator.invalid_free_count(in ta) != 0usize { return 25u64 }
    out
}

pub fn main() -> i32 needs Alloc {
    let a = check_boundary_fills_and_copies()
    let b = check_large_cache_and_mremap()
    var arena = BumpArena.new(65536usize)
    var c: u64 = 0u64
    with Scratch = inout arena {
        c = check_strings_and_tempstr()
    }
    let d = check_with_alloc_hook()
    let total = (a ^ b) +% (c ^ d)
    if total == 0u64 { 1 } else { i32.trunc((total % 100u64) + 10u64) }
}
)";

    const auto srcPath = guard.path() / "alloc_vec_parity.stria";
    const auto cPath = guard.path() / "alloc_vec_parity.c";
    const auto cBin = guard.path() / "alloc_vec_parity_c";
    const auto natBin = guard.path() / "alloc_vec_parity_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kParitySrc));

    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
    }

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    EXPECT_GE(runC.exitCode, 10) << "unexpected sentinel failure code: " << runC.exitCode;
    EXPECT_EQ(runNat.exitCode, runC.exitCode) << "stderr:\n" << runNat.stderrText;

    // Verify capacity overflow traps cleanly instead of wrapping allocation size.
    constexpr std::string_view kOomTrapSrc = R"(
module oom_trap_probe

pub fn main() -> i32 needs Alloc {
    let huge: usize = 0x4000000000000000usize
    let v = Vec.[u64].with_capacity(huge)
    i32.trunc(Vec.len(v))
}
)";
    const auto trapSrc = guard.path() / "oom_trap_probe.stria";
    const auto trapBin = guard.path() / "oom_trap_probe_native";
    ASSERT_TRUE(StriaTest::writeTextFile(trapSrc, kOomTrapSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bTrap =
            runCommand({nativeCompiler.string(), "build-native", trapSrc.string(), "-o", trapBin.string()});
        ASSERT_EQ(bTrap.exitCode, 0) << bTrap.stderrText;
    }
    const ProcResult runTrap = runCommand({trapBin.string()});
    EXPECT_NE(runTrap.exitCode, 0) << "overflowing Vec.with_capacity must trap";

    // Verify FreeBSD x86-64 target emits cleanly without Linux SYS_mremap (25).
    const auto fbsdBin = guard.path() / "alloc_vec_parity_freebsd";
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildFbsd = runCommand({nativeCompiler.string(), "build-native", srcPath.string(),
                                                 "--target=x86_64-freebsd-elf", "-o", fbsdBin.string()});
        ASSERT_EQ(buildFbsd.exitCode, 0) << buildFbsd.stderrText;
    }
    std::ifstream fbsdIn(fbsdBin, std::ios::binary);
    ASSERT_TRUE(fbsdIn.is_open());
    const std::string fbsdBytes((std::istreambuf_iterator<char>(fbsdIn)), std::istreambuf_iterator<char>());
    ASSERT_GE(fbsdBytes.size(), 4096U);
    const std::string linuxMremapSeq("\xB8\x19\x00\x00\x00\x0F\x05", 7U);
    EXPECT_EQ(fbsdBytes.find(linuxMremapSeq), std::string::npos)
        << "FreeBSD x86-64 binary must not emit Linux SYS_mremap syscall sequence";
}

TEST(NativeOptimizerTest, ByPtrRegallocInlineVecPushAndOutlinedDropGlue)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_byptr_drop_glue");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    constexpr std::string_view kSrc = R"(
module byptr_drop_glue

import std/mem as mem

struct WorkCtx {
    xs: Vec[u64],
    ys: Vec[u64],
    tag: String,
    items: Vec[String],
}

struct Wrapper {
    inner: String,
    id: u32,
}

enum Payload {
    Empty,
    Text(String),
    Pair(String, Vec[u32]),
}

struct Composite {
    a: String,
    b: Vec[String],
    c: Option[String],
    d: Payload,
    e: [String; 2],
    w: Wrapper,
}

// Exercises Vec.pop zero_before_args on a register-allocated by_ptr struct param.
fn pop_last_item_len(inout ctx: WorkCtx) -> usize {
    match Vec.pop(inout ctx.items) {
        .Some(s) => String.len(s),
        .None => 0usize,
    }
}

// Exercises full reassignment of a register-allocated inout aggregate parameter.
fn replace_string(inout out: String, seed: u64) needs Alloc {
    if (seed & 1u64) == 0u64 {
        out = String.from_str("even_replaced_value")
    } else {
        out = String.from_str("odd_replaced_value_longer")
    }
}

// Exercises tail recursion carrying a by_ptr aggregate parameter.
@tailcall
fn sum_ctx_tco(in ctx: WorkCtx, idx: usize, acc: u64) -> u64 {
    if idx >= Vec.len(ctx.xs) {
        return acc
    }
    let next_acc = acc +% ctx.xs[idx] +% ctx.ys[idx]
    sum_ctx_tco(in ctx, idx + 1usize, next_acc)
}

// Exercises inline scalar GP Vec.push across multiple widths and live XMM locals across grow.
fn push_scalars_with_live_fp(n: usize) -> u64 needs Alloc {
    var acc_f: f64 = 1.25
    var v8 = Vec.[u8].new()
    var v16 = Vec.[u16].new()
    var v32 = Vec.[u32].new()
    var v64 = Vec.[u64].new()
    for i in 0usize..n {
        Vec.push(inout v8, u8.trunc(i))
        Vec.push(inout v16, u16.trunc(i * 3usize))
        Vec.push(inout v32, u32.trunc(i * 7usize))
        Vec.push(inout v64, u64.from(i * 11usize))
        acc_f = acc_f + 0.5
    }
    var sum: u64 = 0u64
    for i in 0usize..n {
        sum = sum +% u64.from(v8[i]) +% u64.from(v16[i]) +% u64.from(v32[i]) +% v64[i]
    }
    sum +% bitcast.[u64](acc_f)
}

fn make_composite(kind: u32) -> Composite needs Alloc {
    var b = Vec.[String].new()
    Vec.push(inout b, String.from_str("item_zero"))
    Vec.push(inout b, String.from_str("item_one"))
    let c = if (kind & 1u32) == 0u32 {
        Option.[String].Some(String.from_str("opt_present"))
    } else {
        Option.[String].None
    }
    let d = if kind == 0u32 {
        Payload.Empty
    } else if kind == 1u32 {
        Payload.Text(String.from_str("enum_text"))
    } else {
        var nums = Vec.[u32].new()
        Vec.push(inout nums, 10u32)
        Vec.push(inout nums, 20u32)
        Payload.Pair(String.from_str("enum_pair"), move nums)
    }
    Composite.{
        a: String.from_str("root_a"),
        b: move b,
        c: move c,
        d: move d,
        e: [String.from_str("arr_0"), String.from_str("arr_1")],
        w: Wrapper.{ inner: String.from_str("wrap_inner"), id: kind },
    }
}

struct FpClobberAlloc {
    inner: mem.TestingAllocator,
    fp_acc: f64,
}

impl mem.Allocator for FpClobberAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        mem.TestingAllocator.alloc(inout self.inner, size, align)?
    }

    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        mem.TestingAllocator.realloc(inout self.inner, block, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        var x0: f64 = self.fp_acc + 1.125
        var x1: f64 = self.fp_acc + 2.25
        var x2: f64 = self.fp_acc + 3.375
        var x3: f64 = self.fp_acc + 4.5
        var x4: f64 = self.fp_acc + 5.625
        var x5: f64 = self.fp_acc + 6.75
        var x6: f64 = self.fp_acc + 7.875
        var x7: f64 = self.fp_acc + 9.0
        var x8: f64 = self.fp_acc + 10.125
        var x9: f64 = self.fp_acc + 11.25
        var x10: f64 = self.fp_acc + 12.375
        var x11: f64 = self.fp_acc + 13.5
        var x12: f64 = self.fp_acc + 14.625
        for _ in 0usize..3usize {
            x0 = x0 * 1.0625 + x1
            x1 = x1 * 1.0625 + x2
            x2 = x2 * 1.0625 + x3
            x3 = x3 * 1.0625 + x4
            x4 = x4 * 1.0625 + x5
            x5 = x5 * 1.0625 + x6
            x6 = x6 * 1.0625 + x7
            x7 = x7 * 1.0625 + x8
            x8 = x8 * 1.0625 + x9
            x9 = x9 * 1.0625 + x10
            x10 = x10 * 1.0625 + x11
            x11 = x11 * 1.0625 + x12
            x12 = x12 * 1.0625 + x0
        }
        self.fp_acc = (((x0 + x1) + (x2 + x3)) + ((x4 + x5) + (x6 + x7))) + (((x8 + x9) + (x10 + x11)) + x12)
        mem.TestingAllocator.free(inout self.inner, block)?
    }

    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        mem.TestingAllocator.read_bytes(in self.inner, block, offset, inout dst)?
    }

    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        mem.TestingAllocator.write_bytes(inout self.inner, block, offset, src)?
    }
}

// Exercises live XMM3..XMM15 preservation across outlined drops whose allocator free() clobbers FP regs.
fn exercise_drops_with_live_xmm(rounds: usize) -> u64 needs Alloc {
    var f0: f64 = 1.5
    var f1: f64 = 2.5
    var f2: f64 = 3.5
    var f3: f64 = 4.5
    var f4: f64 = 5.5
    var f5: f64 = 6.5
    var f6: f64 = 7.5
    var f7: f64 = 8.5
    var f8: f64 = 9.5
    var f9: f64 = 10.5
    var f10: f64 = 11.5
    var f11: f64 = 12.5
    var f12: f64 = 13.5
    var acc: u64 = 0u64
    for r in 0usize..rounds {
        let c = make_composite(u32.trunc(r % 3usize))
        acc = acc +% u64.from(String.len(c.a) + Vec.len(c.b))
        f0 = f0 + 0.25
        f1 = f1 + 0.5
        f2 = f2 + 0.75
        f3 = f3 + 1.0
        f4 = f4 + 0.25
        f5 = f5 + 0.5
        f6 = f6 + 0.75
        f7 = f7 + 1.0
        f8 = f8 + 0.25
        f9 = f9 + 0.5
        f10 = f10 + 0.75
        f11 = f11 + 1.0
        f12 = f12 + 0.25
    }
    let total = (((f0 + f1) + (f2 + f3)) + ((f4 + f5) + (f6 + f7))) + (((f8 + f9) + (f10 + f11)) + f12)
    acc +% bitcast.[u64](total)
}

fn mutate_via_inout(inout x: u64, delta: u64) {
    x = x +% delta
}

// Exercises [RBP+disp] forwarding invalidation across a label join, aliasing inout store, and source overwrite.
fn rbp_forwarding_negative_cases(cond: bool, seed: u64) -> u64 {
    var slot: u64 = seed
    if cond {
        slot = seed +% 17u64
    }
    let after_join = slot
    mutate_via_inout(inout slot, 29u64)
    let after_alias = slot
    var src = seed ^ 0x55AAu64
    slot = src
    src = src +% 101u64
    let after_overwrite = slot
    after_join +% after_alias +% after_overwrite +% src
}

// Exercises outlined drop glue across multiple early returns and composite types under TestingAllocator.
fn exercise_outlined_drops(branch: u32) -> usize needs Alloc {
    let c0 = make_composite(0u32)
    if branch == 0u32 {
        return String.len(c0.a) + Vec.len(c0.b)
    }
    let c1 = make_composite(1u32)
    if branch == 1u32 {
        return String.len(c0.a) + String.len(c1.a)
    }
    let c2 = make_composite(2u32)
    let tup = (String.from_str("tup_s"), move c2)
    String.len(c0.a) + String.len(c1.a) + String.len(tup.0) + String.len(tup.1.w.inner)
}

pub fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(524288usize, 4096usize)
    var check: u64 = 0u64
    with Alloc = ta {
        var ctx = WorkCtx.{
            xs: Vec.[u64].new(),
            ys: Vec.[u64].new(),
            tag: String.from_str("init"),
            items: Vec.[String].new(),
        }
        Vec.resize(inout ctx.xs, 64usize, 0u64)
        Vec.resize(inout ctx.ys, 64usize, 0u64)
        for i in 0usize..64usize {
            ctx.xs[i] = u64.from(i + 1usize)
            ctx.ys[i] = u64.from((i * 2usize) + 3usize)
        }
        Vec.push(inout ctx.items, String.from_str("first"))
        Vec.push(inout ctx.items, String.from_str("second_item"))
        let popped = pop_last_item_len(inout ctx)
        replace_string(inout ctx.tag, 2u64)
        let s1 = String.len(ctx.tag)
        replace_string(inout ctx.tag, 3u64)
        let s2 = String.len(ctx.tag)
        let tco = sum_ctx_tco(in ctx, 0usize, 0u64)
        let pushed = push_scalars_with_live_fp(130usize)
        let d0 = exercise_outlined_drops(0u32)
        let d1 = exercise_outlined_drops(1u32)
        let d2 = exercise_outlined_drops(2u32)
        let neg0 = rbp_forwarding_negative_cases(true, 41u64)
        let neg1 = rbp_forwarding_negative_cases(false, 73u64)
        check = u64.from(popped + s1 + s2 + d0 + d1 + d2) +% tco +% pushed +% neg0 +% neg1
    }
    let st = mem.TestingAllocator.stats(in ta)
    if st.alloc_count == 0usize { return 1 }
    if st.free_count != st.alloc_count { return 2 }
    if st.live_allocs != 0usize { return 3 }
    if st.live_bytes != 0usize { return 4 }
    if mem.TestingAllocator.double_free_count(in ta) != 0usize { return 5 }
    if mem.TestingAllocator.invalid_free_count(in ta) != 0usize { return 6 }

    var fpa = FpClobberAlloc.{
        inner: mem.TestingAllocator.with_capacity(524288usize, 4096usize),
        fp_acc: 0.25,
    }
    var xmm_check: u64 = 0u64
    with Alloc = fpa {
        xmm_check = exercise_drops_with_live_xmm(6usize)
    }
    let fst = mem.TestingAllocator.stats(in fpa.inner)
    if fst.alloc_count == 0usize { return 7 }
    if fst.free_count != fst.alloc_count { return 8 }
    if fst.live_allocs != 0usize { return 9 }
    if fst.live_bytes != 0usize { return 1 }
    if mem.TestingAllocator.double_free_count(in fpa.inner) != 0usize { return 2 }
    if mem.TestingAllocator.invalid_free_count(in fpa.inner) != 0usize { return 3 }
    i32.trunc(((check +% xmm_check) % 100u64) + 10u64)
}
)";

    const auto srcPath = guard.path() / "byptr_drop_glue.stria";
    const auto cPath = guard.path() / "byptr_drop_glue.c";
    const auto cBin = guard.path() / "byptr_drop_glue_c";
    const auto natBin = guard.path() / "byptr_drop_glue_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
    }

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    EXPECT_GE(runC.exitCode, 10) << "unexpected failure code: " << runC.exitCode;
    EXPECT_EQ(runNat.exitCode, runC.exitCode) << "stderr:\n" << runNat.stderrText;

    // Disassembly check: verify by_ptr aggregate param stays in a GP register inside a hot loop
    // and outlined drop glue shares one drop helper across multiple drop sites.
    if (StriaTest::hasGnuObjdump()) {
        constexpr std::string_view kDisasmProbeSrc = R"(
module byptr_disasm_probe

struct PairVecs {
    a: Vec[u64],
    b: Vec[u64],
}

fn sum_pair_vecs(in p: PairVecs, n: usize) -> u64 {
    var acc: u64 = 0u64
    for i in 0usize..n {
        acc = acc +% p.a[i] +% p.b[i]
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    var p = PairVecs.{ a: Vec.[u64].new(), b: Vec.[u64].new() }
    for i in 0u64..16u64 {
        Vec.push(inout p.a, i)
        Vec.push(inout p.b, i +% 1u64)
    }
    let s = sum_pair_vecs(in p, 16usize)
    if s == 256u64 { 0 } else { 1 }
}
)";
        const auto dpSrc = guard.path() / "byptr_disasm_probe.stria";
        const auto dpBin = guard.path() / "byptr_disasm_probe_native";
        ASSERT_TRUE(StriaTest::writeTextFile(dpSrc, kDisasmProbeSrc));
        {
            const ScopedEnvValue emptyPath("PATH", "");
            const ProcResult bDp =
                runCommand({nativeCompiler.string(), "build-native", dpSrc.string(), "-o", dpBin.string()});
            ASSERT_EQ(bDp.exitCode, 0) << bDp.stderrText;
        }
        EXPECT_EQ(runCommand({dpBin.string()}).exitCode, 0);
        const std::string dis = disassembleElfExecSegment(dpBin, guard.path(), "byptr_disasm_probe");
        ASSERT_FALSE(dis.empty());
        const size_t mainPush = dis.rfind("push   rbp");
        ASSERT_NE(mainPush, std::string::npos);
        ASSERT_GT(mainPush, 0U);
        const size_t fnPush = dis.rfind("push   rbp", mainPush - 1U);
        ASSERT_NE(fnPush, std::string::npos);
        const std::string_view fnAsm = std::string_view(dis).substr(fnPush, mainPush - fnPush);
        // p.b is at struct offset +0x18 (data) and +0x20 (len), loaded directly from p's GP register.
        EXPECT_NE(fnAsm.find("+0x18]"), std::string_view::npos)
            << "sum_pair_vecs must address p.b directly via register-allocated by_ptr param:\n"
            << fnAsm;

        // Verify multiple drop sites of one composite struct share a single outlined drop helper address.
        constexpr std::string_view kDropProbeSrc = R"(
module drop_glue_disasm_probe

struct MultiDrop {
    a: String,
    b: String,
    c: Vec[u64],
}

fn drop_three_paths(branch: u32) -> usize needs Alloc {
    let x = MultiDrop.{
        a: String.from_str("alpha"),
        b: String.from_str("beta"),
        c: Vec.[u64].new(),
    }
    if branch == 0u32 {
        return String.len(x.a)
    }
    if branch == 1u32 {
        return String.len(x.b)
    }
    if branch == 2u32 {
        return Vec.len(x.c)
    }
    String.len(x.a) + String.len(x.b)
}

pub fn main() -> i32 needs Alloc {
    let s = drop_three_paths(0u32) + drop_three_paths(1u32) + drop_three_paths(2u32) + drop_three_paths(3u32)
    if s == 18usize { 0 } else { 1 }
}
)";
        const auto dgSrc = guard.path() / "drop_glue_disasm_probe.stria";
        const auto dgBin = guard.path() / "drop_glue_disasm_probe_native";
        ASSERT_TRUE(StriaTest::writeTextFile(dgSrc, kDropProbeSrc));
        {
            const ScopedEnvValue emptyPath("PATH", "");
            const ProcResult bDg =
                runCommand({nativeCompiler.string(), "build-native", dgSrc.string(), "-o", dgBin.string()});
            ASSERT_EQ(bDg.exitCode, 0) << bDg.stderrText;
        }
        EXPECT_EQ(runCommand({dgBin.string()}).exitCode, 0);
        const std::string dgDis = disassembleElfExecSegment(dgBin, guard.path(), "drop_glue_disasm_probe");
        ASSERT_FALSE(dgDis.empty());
        const size_t dgMainPush = dgDis.rfind("push   rbp");
        ASSERT_NE(dgMainPush, std::string::npos);
        ASSERT_GT(dgMainPush, 0U);
        const size_t dgMainLineStart = dgDis.rfind('\n', dgMainPush);
        const std::string_view dgMainLine =
            std::string_view(dgDis).substr(dgMainLineStart == std::string::npos ? 0U : dgMainLineStart + 1U, 32U);
        const size_t colonPos = dgMainLine.find(':');
        ASSERT_NE(colonPos, std::string_view::npos);
        const uint64_t dgMainAddr = std::stoull(std::string(dgMainLine.substr(0U, colonPos)), nullptr, 16);
        const size_t dgFnPush = dgDis.rfind("push   rbp", dgMainPush - 1U);
        ASSERT_NE(dgFnPush, std::string::npos);
        const std::string_view dgFnAsm = std::string_view(dgDis).substr(dgFnPush, dgMainPush - dgFnPush);
        std::vector<uint64_t> outlinedTargets;
        size_t scanPos = 0U;
        while ((scanPos = dgFnAsm.find("\tcall ", scanPos)) != std::string_view::npos) {
            const size_t hexPos = dgFnAsm.find("0x", scanPos);
            if (hexPos != std::string_view::npos) {
                const size_t lineEnd = dgFnAsm.find('\n', hexPos);
                if ((lineEnd == std::string_view::npos) || (hexPos < lineEnd)) {
                    const uint64_t tgt = std::stoull(std::string(dgFnAsm.substr(hexPos + 2U, 16U)), nullptr, 16);
                    if (tgt > dgMainAddr) {
                        outlinedTargets.push_back(tgt);
                    }
                }
            }
            scanPos += 6U;
        }
        size_t maxSharedCalls = 0U;
        for (const uint64_t t : outlinedTargets) {
            size_t count = 0U;
            for (const uint64_t u : outlinedTargets) {
                if (u == t) {
                    ++count;
                }
            }
            if (count > maxSharedCalls) {
                maxSharedCalls = count;
            }
        }
        EXPECT_GE(maxSharedCalls, 3U) << "drop_three_paths must share one outlined drop helper across early returns:\n"
                                      << dgFnAsm;
    }
}

TEST(NativeOptimizerTest, ByPtrTemporaryAffineRvalueDropsWithoutLeaks)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_byptr_temp_drop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    constexpr std::string_view kSrc = R"(
module byptr_temp_drop

import std/mem as mem

struct SemVer {
    major: u32,
    minor: u32,
    label: String,
    tags: Vec[String],
}

fn make_ver(maj: u32, min: u32, label: Str) -> SemVer needs Alloc {
    var tags = Vec.[String].with_capacity(4usize)
    Vec.push(inout tags, String.from_str(label))
    Vec.push(inout tags, String.fmt("{}.{}", maj, min))
    SemVer.{
        major: maj,
        minor: min,
        label: String.from_str(label),
        tags: move tags,
    }
}

fn make_str(prefix: Str, n: u32) -> String needs Alloc {
    String.fmt("{}-{}", prefix, n)
}

fn make_vec(n: usize) -> Vec[u64] needs Alloc {
    var v = Vec.[u64].with_capacity(n)
    for i in 0usize..n {
        Vec.push(inout v, u64.from(i) +% 1u64)
    }
    v
}

// Small helper receiving a temporary Affine rvalue by pointer.
fn inline_str_len(in s: String) -> usize {
    String.len(s)
}

// Non-inlined helper returning i64 from two temporary Affine by_ptr arguments.
fn score_pair(in a: SemVer, in b: SemVer) -> i64 {
    var acc: i64 = i64.from(a.major) +% i64.from(b.major)
    var i: usize = 0usize
    loop {
        if i >= Vec.len(a.tags) { break }
        acc = acc +% i64.from(String.len(a.tags[i]))
        i = i + 1usize
    }
    var j: usize = 0usize
    loop {
        if j >= Vec.len(b.tags) { break }
        acc = acc +% i64.from(String.len(b.tags[j]))
        j = j + 1usize
    }
    acc +% i64.from(String.len(a.label)) +% i64.from(String.len(b.label))
}

// Non-inlined helper returning f64 across post-call temporary drops.
fn ratio_str(in s: String, in v: Vec[u64]) -> f64 {
    var total: u64 = 0u64
    for i in 0usize..Vec.len(v) {
        total = total +% v[i]
    }
    f64.from(total) + (f64.from(String.len(s)) * 0.25)
}

// Non-inlined helper returning an Affine String (sret) across post-call temporary drops.
fn join_ver_and_vec(in v: SemVer, in extra: String, in nums: Vec[u64]) -> String needs Alloc {
    var sum: u64 = 0u64
    for i in 0usize..Vec.len(nums) {
        sum = sum +% nums[i]
    }
    String.fmt("{}:{}:{}", String.as_str(v.label), String.as_str(extra), sum)
}

// Non-inlined helper returning f32x4 (XMM0) across post-call temporary drops.
fn ver_to_simd(in v: SemVer) -> f32x4 {
    var s: u32 = v.major +% v.minor
    for i in 0usize..Vec.len(v.tags) {
        s = s +% u32.trunc(String.len(v.tags[i]))
    }
    f32x4.new(f32.from(v.major), f32.from(v.minor), f32.from(String.len(v.label)), f32.from(s))
}

fn apply_closure(f: fn(in SemVer) -> usize, in v: SemVer) -> usize {
    f(in v)
}

pub fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(524288usize, 4096usize)
    var out_i64: i64 = 0
    var out_f64: f64 = 0.0
    var out_simd_sum: f32 = 0.0f32
    var out_str_len: usize = 0usize
    var out_inline_len: usize = 0usize
    var out_clos_len: usize = 0usize

    with Alloc = ta {
        // 1. Direct temporary Affine rvalues passed to non-inlined i64-returning call.
        out_i64 = score_pair(in make_ver(1u32, 3u32, "1.3.0-alpha"), in make_ver(2u32, 0u32, "2.0.0-beta"))

        // 2. Temporary String and Vec passed to f64-returning call.
        out_f64 = ratio_str(in make_str("item", 42u32), in make_vec(6usize))

        // 3. Temporary Affine args passed to Affine-returning (sret) call + nested temporary call.
        let joined = join_ver_and_vec(
            in make_ver(4u32, 5u32, "release"),
            in join_ver_and_vec(in make_ver(0u32, 1u32, "inner"), in make_str("tag", 7u32), in make_vec(3usize)),
            in make_vec(4usize),
        )
        out_str_len = String.len(joined)

        // 4. Temporary Affine arg passed to f32x4-returning call.
        let sv = ver_to_simd(in make_ver(3u32, 4u32, "simd-ver"))
        out_simd_sum = vec.sum(sv)

        // 5. Small helper call with temporary String rvalue.
        out_inline_len = inline_str_len(in make_str("inline-temp", 99u32))

        // 6. Closure call with temporary SemVer rvalue.
        let cb: fn(in SemVer) -> usize = |in v| String.len(v.label) + Vec.len(v.tags)
        out_clos_len = cb(in make_ver(7u32, 8u32, "closure-arg")) + apply_closure(cb, in make_ver(9u32, 0u32, "via-fn"))
    }

    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })

    io.println(out_i64)
    io.println(bitcast.[u64](out_f64))
    io.println(bitcast.[u32](out_simd_sum))
    io.println(out_str_len)
    io.println(out_inline_len)
    io.println(out_clos_len)
    0
}
)";

    const auto srcPath = guard.path() / "byptr_temp_drop.stria";
    const auto cPath = guard.path() / "byptr_temp_drop.c";
    const auto cBin = guard.path() / "byptr_temp_drop_c11";
    const auto natBin = guard.path() / "byptr_temp_drop_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    // 7. Field, index, and slice projections of temporary Affine composites drop the owning root on native.
    constexpr std::string_view kProjSrc = R"(
module byptr_proj_temp_drop

import std/mem as mem

struct Composite {
    major: u32,
    minor: u32,
    label: String,
    extra: String,
    tags: Vec[String],
}

fn make_composite(maj: u32, min: u32, label: Str) -> Composite needs Alloc {
    var tags = Vec.[String].with_capacity(4usize)
    Vec.push(inout tags, String.from_str(label))
    Vec.push(inout tags, String.fmt("{}.{}", maj, min))
    Composite.{
        major: maj,
        minor: min,
        label: String.from_str(label),
        extra: String.fmt("extra-{}", label),
        tags: move tags,
    }
}

fn str_len_in(in s: String) -> usize {
    String.len(s)
}

pub fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(524288usize, 4096usize)
    var out_proj_len: usize = 0usize
    with Alloc = ta {
        let c2 = make_composite(12u32, 3u32, "slice-tag")
        let c3 = make_composite(13u32, 4u32, "sub-tag")
        out_proj_len = str_len_in(in make_composite(10u32, 1u32, "proj-label").label) +
            str_len_in(in make_composite(11u32, 2u32, "proj-tag").tags[0usize]) +
            str_len_in(in Vec.as_slice(c2.tags)[1usize]) +
            str_len_in(in Slice.sub(Vec.as_slice(c3.tags), 1usize, 2usize)[0usize])
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
    io.println(out_proj_len)
    0
}
)";
    const auto projSrcPath = guard.path() / "byptr_proj_temp_drop.stria";
    const auto projNatBin = guard.path() / "byptr_proj_temp_drop_native";
    ASSERT_TRUE(StriaTest::writeTextFile(projSrcPath, kProjSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildProj =
            runCommand({nativeCompiler.string(), "build-native", projSrcPath.string(), "-o", projNatBin.string()});
        ASSERT_EQ(buildProj.exitCode, 0) << buildProj.stderrText;
        EXPECT_TRUE(buildProj.stderrText.empty()) << buildProj.stderrText;
    }
    const ProcResult runProj = runCommand({projNatBin.string()});
    ASSERT_EQ(runProj.exitCode, 0) << runProj.stderrText;
    EXPECT_TRUE(runProj.stderrText.empty()) << runProj.stderrText;
    EXPECT_EQ(runProj.stdoutText, "26\n");
}

TEST(NativeOptimizerTest, PackedSimd128And256BitExactC11ParityAndDisassembly)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_simd_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    constexpr std::string_view kSrc = R"(
module simd_full_parity

fn hash_u64(h: u64, x: u64) -> u64 {
    (h ^ x) *% 0x9E3779B97F4A7C15u64
}

fn test_f32x4(zero: f32) -> u64 needs Alloc {
    let nan = zero / zero
    let a = f32x4.new(1.5f32, -2.25f32, 3.75f32, -4.5f32)
    let b = f32x4.splat(2.0f32)
    let c = f32x4.new(-0.5f32, 4.0f32, -1.25f32, 0.25f32)
    let add_v = a + b
    let sub_v = a - c
    let mul_v = a * b
    let div_v = mul_v / b
    let sc2 = a * 2.5f32
    assert(sc2.x == 3.75f32)
    assert(div_v == a)
    assert(add_v != a)
    let neg_v = -a
    let abs_v = vec.abs(a)
    let fma_v = vec.fma(a, b, c)
    let mn_v = vec.min(f32x4.new(nan, 2.0f32, -3.0f32, 5.0f32), f32x4.new(1.0f32, nan, -1.0f32, 4.0f32))
    let mx_v = vec.max(f32x4.new(nan, 2.0f32, -3.0f32, 5.0f32), f32x4.new(1.0f32, nan, -1.0f32, 4.0f32))
    let sel_v = vec.select(i32x4.new(-1, 0, 7, -5), a, c)
    var buf = Vec.[f32].new()
    Vec.resize(inout buf, 8usize, 0.0f32)
    var mbuf = Vec.as_mut_slice(inout buf)
    f32x4.store(inout mbuf, 2usize, fma_v)
    let loaded = f32x4.load(Vec.as_slice(buf), 2usize)
    assert(loaded == fma_v)
    let nz32 = -zero
    assert(bitcast.[u32](f32.min(nz32, zero)) == 0x80000000u32)
    assert(bitcast.[u32](f32.min(zero, nz32)) == 0x80000000u32)
    assert(bitcast.[u32](f32.max(nz32, zero)) == 0u32)
    assert(bitcast.[u32](f32.max(zero, nz32)) == 0u32)
    let z4a = f32x4.new(nz32, zero, nz32, zero)
    let z4b = f32x4.new(zero, nz32, nz32, zero)
    let z4_mn = vec.min(z4a, z4b)
    let z4_mx = vec.max(z4a, z4b)
    assert(bitcast.[u32](z4_mn.x) == 0x80000000u32)
    assert(bitcast.[u32](z4_mn.y) == 0x80000000u32)
    assert(bitcast.[u32](z4_mx.x) == 0u32)
    assert(bitcast.[u32](z4_mx.y) == 0u32)
    let fma_cancel32 = vec.fma(
        f32x4.new(1.0000001f32, 1.5f32, 16777215.0f32, -1.0000001f32),
        f32x4.new(0.99999994f32, 1.5f32, 16777215.0f32, 0.99999994f32),
        f32x4.new(-1.0f32, -2.25f32, -281474943156225.0f32, 1.0f32),
    )
    var h: u64 = 14695981039346656037u64
    h = hash_u64(h, u64.from(bitcast.[u32](fma_cancel32.x)))
    h = hash_u64(h, u64.from(bitcast.[u32](fma_cancel32.y)))
    h = hash_u64(h, u64.from(bitcast.[u32](fma_cancel32.z)))
    h = hash_u64(h, u64.from(bitcast.[u32](fma_cancel32.w)))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(add_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(sub_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(sc2))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.dot(a, c))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(neg_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(abs_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(fma_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](mn_v.x)))
    h = hash_u64(h, u64.from(bitcast.[u32](mn_v.y)))
    h = hash_u64(h, u64.from(bitcast.[u32](mn_v.z)))
    h = hash_u64(h, u64.from(bitcast.[u32](mn_v.w)))
    h = hash_u64(h, u64.from(bitcast.[u32](mx_v.x)))
    h = hash_u64(h, u64.from(bitcast.[u32](mx_v.y)))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(sel_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](loaded.y)))
    h
}

fn test_f64x2(zero: f64) -> u64 needs Alloc {
    let nan = zero / zero
    let a = f64x2.new(-3.25, 7.5)
    let b = f64x2.splat(4.0)
    let c = f64x2.new(1.5, -2.5)
    let add_v = a + b
    let sub_v = a - c
    let mul_v = a * b
    let div_v = mul_v / b
    assert(div_v == a)
    let sc = a * 3.0
    assert(sc.x == -9.75)
    let fma_v = vec.fma(a, b, c)
    let abs_v = vec.abs(a)
    let neg_v = -a
    let mn_v = vec.min(f64x2.new(nan, 5.0), f64x2.new(2.0, nan))
    let mx_v = vec.max(f64x2.new(nan, 5.0), f64x2.new(2.0, nan))
    let sel_v = vec.select(i64x2.new(0i64, 9i64), a, c)
    var buf = Vec.[f64].new()
    Vec.resize(inout buf, 4usize, 0.0)
    var mbuf = Vec.as_mut_slice(inout buf)
    f64x2.store(inout mbuf, 1usize, fma_v)
    let loaded = f64x2.load(Vec.as_slice(buf), 1usize)
    assert(loaded == fma_v)
    let nz64 = -zero
    assert(bitcast.[u64](f64.min(nz64, zero)) == 0x8000000000000000u64)
    assert(bitcast.[u64](f64.min(zero, nz64)) == 0x8000000000000000u64)
    assert(bitcast.[u64](f64.max(nz64, zero)) == 0u64)
    assert(bitcast.[u64](f64.max(zero, nz64)) == 0u64)
    let z2_mn = vec.min(f64x2.new(nz64, zero), f64x2.new(zero, nz64))
    let z2_mx = vec.max(f64x2.new(nz64, zero), f64x2.new(zero, nz64))
    assert(bitcast.[u64](z2_mn.x) == 0x8000000000000000u64)
    assert(bitcast.[u64](z2_mn.y) == 0x8000000000000000u64)
    assert(bitcast.[u64](z2_mx.x) == 0u64)
    assert(bitcast.[u64](z2_mx.y) == 0u64)
    let fma_cancel64 = vec.fma(
        f64x2.new(1.0000000149011612, 3.0),
        f64x2.new(0.9999999850988388, 3.0),
        f64x2.new(-1.0, -9.0),
    )
    var h: u64 = 14695981039346656037u64
    h = hash_u64(h, bitcast.[u64](fma_cancel64.x))
    h = hash_u64(h, bitcast.[u64](fma_cancel64.y))
    h = hash_u64(h, bitcast.[u64](vec.sum(add_v)))
    h = hash_u64(h, bitcast.[u64](vec.sum(sub_v)))
    h = hash_u64(h, bitcast.[u64](vec.sum(sc)))
    h = hash_u64(h, bitcast.[u64](vec.dot(a, c)))
    h = hash_u64(h, bitcast.[u64](vec.sum(fma_v)))
    h = hash_u64(h, bitcast.[u64](vec.sum(abs_v)))
    h = hash_u64(h, bitcast.[u64](vec.sum(neg_v)))
    h = hash_u64(h, bitcast.[u64](mn_v.x))
    h = hash_u64(h, bitcast.[u64](mn_v.y))
    h = hash_u64(h, bitcast.[u64](mx_v.x))
    h = hash_u64(h, bitcast.[u64](mx_v.y))
    h = hash_u64(h, bitcast.[u64](vec.sum(sel_v)))
    h
}

fn test_i32x4_u8x16() -> u64 needs Alloc {
    let imin: i32 = -2147483647 - 1
    let a = i32x4.new(imin, -17, 0, 42)
    let b = i32x4.new(5, -30, 100, -1)
    let abs_a = vec.abs(a)
    assert(abs_a.x == 2147483647)
    assert(abs_a.y == 17)
    let add_v = a +% b
    let sub_v = a -% b
    let mul_v = i32x4.new(-3, 7, 11, -13) *% b
    let mn_v = vec.min(a, b)
    let mx_v = vec.max(a, b)
    let sel_v = vec.select(i32x4.new(0, 7, -1, 0), a, b)
    let bw = (a & b) | ((~a) ^ b)

    let u1 = u8x16.splat(200u8)
    let u2 = u8x16.splat(100u8)
    let usat_add = u1 +| u2
    let usat_sub = u2 -| u1
    let uwrap = u1 +% u2
    var ub = Vec.[u8].new()
    Vec.resize(inout ub, 48usize, 0u8)
    var mub = Vec.as_mut_slice(inout ub)
    u8x16.store(inout mub, 0usize, usat_add)
    u8x16.store(inout mub, 16usize, usat_sub)
    u8x16.store(inout mub, 32usize, uwrap)
    assert(ub[0usize] == 255u8)
    assert(ub[31usize] == 0u8)
    assert(ub[32usize] == 44u8)
    assert(vec.bitmask(u1) == 0xFFFFu32)
    assert(vec.bitmask(u2) == 0u32)

    let i8_arr: [i8; 16] = [-128i8, -5i8, 0i8, 7i8, -1i8, 127i8, -64i8, 32i8, -128i8, -1i8, 1i8, 2i8, -3i8, 4i8, -5i8, 6i8]
    let i8_b_arr: [i8; 16] = [3i8, -10i8, 2i8, 5i8, -2i8, 100i8, -60i8, 40i8, 2i8, 3i8, 4i8, 5i8, 6i8, 7i8, 8i8, 9i8]
    let i8a = i8x16.load(Slice.as_view(i8_arr), 0usize)
    let i8b = i8x16.load(Slice.as_view(i8_b_arr), 0usize)
    let i8_abs = vec.abs(i8a)
    let i8_mn = vec.min(i8a, i8b)
    let i8_mx = vec.max(i8a, i8b)
    let i8_mul = i8a *% i8b

    let i16_arr: [i16; 8] = [-32768i16, -7i16, 0i16, 15i16, -1i16, 32767i16, -500i16, 900i16]
    let i16_b_arr: [i16; 8] = [1i16, -9i16, 3i16, 12i16, -5i16, 100i16, -400i16, 1000i16]
    let i16a = i16x8.load(Slice.as_view(i16_arr), 0usize)
    let i16b = i16x8.load(Slice.as_view(i16_b_arr), 0usize)
    let i16_abs = vec.abs(i16a)
    let i16_mn = vec.min(i16a, i16b)
    let i16_mx = vec.max(i16a, i16b)
    let u16_arr: [u16; 8] = [0u16, 65535u16, 32768u16, 32767u16, 100u16, 50000u16, 1u16, 40000u16]
    let u16_b_arr: [u16; 8] = [1u16, 32768u16, 32767u16, 32768u16, 200u16, 40000u16, 0u16, 65535u16]
    let u16a = u16x8.load(Slice.as_view(u16_arr), 0usize)
    let u16b = u16x8.load(Slice.as_view(u16_b_arr), 0usize)
    let u16_mn = vec.min(u16a, u16b)
    let u16_mx = vec.max(u16a, u16b)

    let i64min: i64 = -9223372036854775807 - 1
    let i64a = i64x2.new(i64min, -1234567890123)
    let i64b = i64x2.new(77, -9999999999999)
    let i64_abs = vec.abs(i64a)
    assert(i64_abs.x == 9223372036854775807)
    assert(i64_abs.y == 1234567890123)
    let i64_mn = vec.min(i64a, i64b)
    let i64_mx = vec.max(i64a, i64b)
    let i64_mul = i64x2.new(1000003, -7) *% i64b
    let u64a = u64x2.new(0xFFFFFFFFFFFFFFFFu64, 5u64)
    let u64b = u64x2.new(0x8000000000000000u64, 0x7FFFFFFFFFFFFFFFu64)
    let u64_mn = vec.min(u64a, u64b)
    let u64_mx = vec.max(u64a, u64b)
    let u64_mul = u64x2.new(13u64, 9u64) *% u64b

    var h: u64 = 14695981039346656037u64
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(add_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(sub_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(mul_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(mn_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(mx_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(sel_v))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(bw))))
    h = hash_u64(h, u64.from(vec.bitmask(a)))
    h = hash_u64(h, u64.from(vec.sum(usat_add)))
    h = hash_u64(h, u64.from(vec.sum(uwrap)))
    h = hash_u64(h, u64.from(bitcast.[u8](vec.sum(i8_abs))))
    h = hash_u64(h, u64.from(bitcast.[u8](vec.sum(i8_mn))))
    h = hash_u64(h, u64.from(bitcast.[u8](vec.sum(i8_mx))))
    h = hash_u64(h, u64.from(bitcast.[u8](vec.sum(i8_mul))))
    h = hash_u64(h, u64.from(vec.bitmask(i8a)))
    h = hash_u64(h, u64.from(bitcast.[u16](vec.sum(i16_abs))))
    h = hash_u64(h, u64.from(bitcast.[u16](vec.sum(i16_mn))))
    h = hash_u64(h, u64.from(bitcast.[u16](vec.sum(i16_mx))))
    h = hash_u64(h, u64.from(vec.bitmask(i16a)))
    h = hash_u64(h, u64.from(vec.sum(u16_mn)))
    h = hash_u64(h, u64.from(vec.sum(u16_mx)))
    h = hash_u64(h, u64.from(vec.bitmask(u16a)))
    h = hash_u64(h, bitcast.[u64](vec.sum(i64_abs)))
    h = hash_u64(h, bitcast.[u64](vec.sum(i64_mn)))
    h = hash_u64(h, bitcast.[u64](vec.sum(i64_mx)))
    h = hash_u64(h, bitcast.[u64](vec.sum(i64_mul)))
    h = hash_u64(h, vec.sum(u64_mn))
    h = hash_u64(h, vec.sum(u64_mx))
    h = hash_u64(h, vec.sum(u64_mul))
    h
}

fn test_simd_256_and_64(zero: f32) -> u64 needs Alloc {
    let nan = zero / zero
    let src_f32: [f32; 8] = [1.0f32, -2.0f32, 3.5f32, -4.25f32, 5.0f32, -6.5f32, 7.25f32, -8.0f32]
    let src_b32: [f32; 8] = [2.0f32, 2.0f32, 2.0f32, 2.0f32, 2.0f32, 2.0f32, 2.0f32, 2.0f32]
    let v8a = f32x8.load(Slice.as_view(src_f32), 0usize)
    let v8b = f32x8.splat(2.0f32)
    let v8c = f32x8.load(Slice.as_view(src_b32), 0usize)
    assert(v8b == v8c)
    let v8_add = v8a + v8b
    let v8_sub = v8a - v8b
    let v8_mul = v8a * v8b
    let v8_div = v8_mul / v8b
    assert(v8_div == v8a)
    let v8_fma = vec.fma(v8a, v8b, v8c)
    let v8_abs = vec.abs(v8a)
    let v8_neg = -v8a
    let nan_arr: [f32; 8] = [nan, 1.0f32, -2.0f32, 3.0f32, 4.0f32, nan, -6.0f32, 7.0f32]
    let v8_nan = f32x8.load(Slice.as_view(nan_arr), 0usize)
    let v8_mn = vec.min(v8_nan, v8a)
    let v8_mx = vec.max(v8_nan, v8a)
    let mask8_arr: [i32; 8] = [-1, 0, 5, 0, -2, 0, 1, -1]
    let mask8 = i32x8.load(Slice.as_view(mask8_arr), 0usize)
    let v8_sel = vec.select(mask8, v8a, v8b)
    var dst8 = Vec.[f32].new()
    Vec.resize(inout dst8, 8usize, 0.0f32)
    var mdst8 = Vec.as_mut_slice(inout dst8)
    f32x8.store(inout mdst8, 0usize, v8_fma)
    let v8_reload = f32x8.load(Vec.as_slice(dst8), 0usize)
    assert(v8_reload == v8_fma)

    let src_f64: [f64; 4] = [1.25, -2.5, 3.75, -4.5]
    let d4a = f64x4.load(Slice.as_view(src_f64), 0usize)
    let d4b = f64x4.splat(3.0)
    let d4_fma = vec.fma(d4a, d4b, d4a)
    let d4_abs = vec.abs(d4a)
    let d4_mn = vec.min(d4a, d4b)
    let d4_mx = vec.max(d4a, d4b)

    let u32a = u8x32.splat(210u8)
    let u32b = u8x32.splat(90u8)
    let u32_sat = u32a +| u32b
    let u32_sub = u32b -| u32a
    let u32_mul = u32a *% u8x32.splat(3u8)
    var ub32 = Vec.[u8].new()
    Vec.resize(inout ub32, 64usize, 0u8)
    var mub32 = Vec.as_mut_slice(inout ub32)
    u8x32.store(inout mub32, 0usize, u32_sat)
    u8x32.store(inout mub32, 32usize, u32_sub)
    assert(ub32[0usize] == 255u8)
    assert(ub32[63usize] == 0u8)

    let nz32 = -zero
    let z8a_arr: [f32; 8] = [nz32, zero, nz32, zero, 1.0f32, -2.0f32, nz32, zero]
    let z8b_arr: [f32; 8] = [zero, nz32, nz32, zero, -1.0f32, 2.0f32, zero, nz32]
    let z8a = f32x8.load(Slice.as_view(z8a_arr), 0usize)
    let z8b = f32x8.load(Slice.as_view(z8b_arr), 0usize)
    let z8_mn = vec.min(z8a, z8b)
    let z8_mx = vec.max(z8a, z8b)
    var z8_out = Vec.[f32].new()
    Vec.resize(inout z8_out, 16usize, 0.0f32)
    var mz8 = Vec.as_mut_slice(inout z8_out)
    f32x8.store(inout mz8, 0usize, z8_mn)
    f32x8.store(inout mz8, 8usize, z8_mx)
    assert(bitcast.[u32](z8_out[0usize]) == 0x80000000u32)
    assert(bitcast.[u32](z8_out[1usize]) == 0x80000000u32)
    assert(bitcast.[u32](z8_out[8usize]) == 0u32)
    assert(bitcast.[u32](z8_out[9usize]) == 0u32)

    let z4d_a: [f64; 4] = [-0.0, 0.0, -0.0, 0.0]
    let z4d_b: [f64; 4] = [0.0, -0.0, -0.0, 0.0]
    let d4_zmn = vec.min(f64x4.load(Slice.as_view(z4d_a), 0usize), f64x4.load(Slice.as_view(z4d_b), 0usize))
    let d4_zmx = vec.max(f64x4.load(Slice.as_view(z4d_a), 0usize), f64x4.load(Slice.as_view(z4d_b), 0usize))
    var d4_out = Vec.[f64].new()
    Vec.resize(inout d4_out, 8usize, 0.0)
    var md4 = Vec.as_mut_slice(inout d4_out)
    f64x4.store(inout md4, 0usize, d4_zmn)
    f64x4.store(inout md4, 4usize, d4_zmx)
    assert(bitcast.[u64](d4_out[0usize]) == 0x8000000000000000u64)
    assert(bitcast.[u64](d4_out[1usize]) == 0x8000000000000000u64)
    assert(bitcast.[u64](d4_out[4usize]) == 0u64)
    assert(bitcast.[u64](d4_out[5usize]) == 0u64)

    let f2a = f32x2.new(3.0f32, -4.0f32)
    let f2b = f32x2.splat(2.0f32)
    let f2_add = f2a + f2b
    let f2_abs = vec.abs(f2a)

    var h: u64 = 14695981039346656037u64
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(v8_add))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(v8_sub))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(v8_fma))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(v8_abs))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(v8_neg))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(v8_mn))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(v8_mx))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(v8_sel))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.dot(v8a, v8b))))
    h = hash_u64(h, u64.from(vec.bitmask(mask8)))
    h = hash_u64(h, bitcast.[u64](vec.sum(d4_fma)))
    h = hash_u64(h, bitcast.[u64](vec.sum(d4_abs)))
    h = hash_u64(h, bitcast.[u64](vec.sum(d4_mn)))
    h = hash_u64(h, bitcast.[u64](vec.sum(d4_mx)))
    h = hash_u64(h, u64.from(vec.bitmask(u32a)))
    h = hash_u64(h, u64.from(vec.sum(u32_mul)))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.sum(f2_add))))
    h = hash_u64(h, u64.from(bitcast.[u32](vec.dot(f2_abs, f2b))))
    h
}

pub fn main() -> i32 needs Alloc {
    io.println(test_f32x4(0.0f32))
    io.println(test_f64x2(0.0))
    io.println(test_i32x4_u8x16())
    io.println(test_simd_256_and_64(0.0f32))
    0
}
)";

    const auto srcPath = guard.path() / "simd_full_parity.stria";
    const auto cPath = guard.path() / "simd_full_parity.c";
    const auto cBin = guard.path() / "simd_full_parity_c11";
    const auto natBin = guard.path() / "simd_full_parity_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;
        std::vector<std::string> ccArgs = {
            compilers[0], "-std=c11", "-Wall",        "-Wextra", "-Wpedantic",  "-Werror",
            "-Wno-psabi", "-O2",      cPath.string(), "-o",      cBin.string(), "-lm",
        };
        StriaSelfHost::addActiveSanitizerFlags(ccArgs);
        const ProcResult ccRes = runCommand(ccArgs);
        ASSERT_EQ(ccRes.exitCode, 0) << ccRes.stderrText;
        EXPECT_TRUE(ccRes.stderrText.empty()) << ccRes.stderrText;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleElfExecSegment(natBin, guard.path(), "simd_full_parity");
        ASSERT_FALSE(dis.empty());
        EXPECT_NE(dis.find("\taddps "), std::string::npos) << "expected packed SSE2 addps in native SIMD binary";
        EXPECT_NE(dis.find("\tmulps "), std::string::npos) << "expected packed SSE2 mulps in native SIMD binary";
        EXPECT_NE(dis.find("\taddpd "), std::string::npos) << "expected packed SSE2 addpd in native SIMD binary";
        EXPECT_NE(dis.find("\tmulpd "), std::string::npos) << "expected packed SSE2 mulpd in native SIMD binary";
        EXPECT_NE(dis.find("\tminps "), std::string::npos) << "expected packed SSE2 minps in native SIMD binary";
        EXPECT_NE(dis.find("\tvaddps "), std::string::npos)
            << "expected packed AVX2 vaddps in native 256-bit SIMD binary";
        EXPECT_NE(dis.find("\tvmulps "), std::string::npos)
            << "expected packed AVX2 vmulps in native 256-bit SIMD binary";
    }
}

TEST(NativeOptimizerTest, StructVecDominatedBceVersioningSoundnessAndFailClosedTraps)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_svd_bce");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    constexpr std::string_view kSrc = R"(
module svd_bce_probe

@flat @zero_pad
struct BigPod {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    e: u64,
}

struct Cols {
    next: Vec[i32],
    x: Vec[f32],
    y: Vec[f32],
    pods: Vec[BigPod],
}

fn walk_cols(in c: Cols, start: i32, skip_i: usize) -> f32 {
    var j_i32 = start
    var acc: f32 = 0.0f32
    var steps: u32 = 0u32
    loop {
        if (j_i32 < 0) or (steps >= 16u32) {
            break
        }
        let j = usize.from(j_i32)
        j_i32 = c.next[j]
        if j == skip_i {
            continue
        }
        acc = acc + c.x[j]
        acc = acc + c.y[j]
        steps = steps + 1u32
    }
    acc
}

fn walk_cols_with_agg_ops(in c: Cols, start: i32, in target: BigPod) -> u64 {
    var j_i32 = start
    var acc: u64 = 0u64
    var steps: u32 = 0u32
    loop {
        if (j_i32 < 0) or (steps >= 16u32) {
            break
        }
        let j = usize.from(j_i32)
        j_i32 = c.next[j]
        let p: BigPod = c.pods[j]
        if p == target {
            acc = acc +% 100u64
        }
        acc = acc +% p.a +% p.e +% u64.from(bitcast.[u32](c.x[j]))
        steps = steps + 1u32
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    // 1. Equal-length columns take the versioned fast loop.
    var c1 = Cols.{ next: Vec.[i32].new(), x: Vec.[f32].new(), y: Vec.[f32].new(), pods: Vec.[BigPod].new() }
    Vec.push(inout c1.next, 1)
    Vec.push(inout c1.next, 2)
    Vec.push(inout c1.next, -1)
    Vec.push(inout c1.x, 1.5f32)
    Vec.push(inout c1.x, 2.5f32)
    Vec.push(inout c1.x, 3.5f32)
    Vec.push(inout c1.y, 10.0f32)
    Vec.push(inout c1.y, 20.0f32)
    Vec.push(inout c1.y, 30.0f32)
    Vec.push(inout c1.pods, BigPod.{ a: 1u64, b: 2u64, c: 3u64, d: 4u64, e: 5u64 })
    Vec.push(inout c1.pods, BigPod.{ a: 6u64, b: 7u64, c: 8u64, d: 9u64, e: 10u64 })
    Vec.push(inout c1.pods, BigPod.{ a: 11u64, b: 12u64, c: 13u64, d: 14u64, e: 15u64 })
    let r1 = walk_cols(in c1, 0, 1usize)
    assert(r1 == 45.0f32)
    let tgt = BigPod.{ a: 6u64, b: 7u64, c: 8u64, d: 9u64, e: 10u64 }
    let r_agg = walk_cols_with_agg_ops(in c1, 0, in tgt)

    // 2. Shorter x/y columns fall back to the checked loop and do not trap when skip_i skips the OOB index.
    var c2 = Cols.{ next: Vec.[i32].new(), x: Vec.[f32].new(), y: Vec.[f32].new(), pods: Vec.[BigPod].new() }
    Vec.push(inout c2.next, 2)
    Vec.push(inout c2.next, -1)
    Vec.push(inout c2.next, -1)
    Vec.push(inout c2.x, 4.0f32)
    Vec.push(inout c2.y, 5.0f32)
    let r2 = walk_cols(in c2, 0, 2usize)
    assert(r2 == 9.0f32)

    io.println(bitcast.[u32](r1))
    io.println(bitcast.[u32](r2))
    io.println(r_agg)
    0
}
)";

    const auto srcPath = guard.path() / "svd_bce_probe.stria";
    const auto cPath = guard.path() / "svd_bce_probe.c";
    const auto cBin = guard.path() / "svd_bce_probe_c11";
    const auto natBin = guard.path() / "svd_bce_probe_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    // 3. Mismatched columns that access x[2] out of bounds trap on native.
    constexpr std::string_view kTrapSrc = R"(
module svd_bce_trap

struct Cols {
    next: Vec[i32],
    x: Vec[f32],
    y: Vec[f32],
}

fn walk_cols(in c: Cols, start: i32, skip_i: usize) -> f32 {
    var j_i32 = start
    var acc: f32 = 0.0f32
    var steps: u32 = 0u32
    loop {
        if (j_i32 < 0) or (steps >= 16u32) {
            break
        }
        let j = usize.from(j_i32)
        j_i32 = c.next[j]
        if j == skip_i {
            continue
        }
        acc = acc + c.x[j]
        acc = acc + c.y[j]
        steps = steps + 1u32
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    var c2 = Cols.{ next: Vec.[i32].new(), x: Vec.[f32].new(), y: Vec.[f32].new() }
    Vec.push(inout c2.next, 2)
    Vec.push(inout c2.next, -1)
    Vec.push(inout c2.next, -1)
    Vec.push(inout c2.x, 4.0f32)
    Vec.push(inout c2.y, 5.0f32)
    let r = walk_cols(in c2, 0, 99usize)
    if r == 0.0f32 { 0 } else { 1 }
}
)";
    const auto trapSrcPath = guard.path() / "svd_bce_trap.stria";
    const auto trapNatBin = guard.path() / "svd_bce_trap_native";
    ASSERT_TRUE(StriaTest::writeTextFile(trapSrcPath, kTrapSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildTrap =
            runCommand({nativeCompiler.string(), "build-native", trapSrcPath.string(), "-o", trapNatBin.string()});
        ASSERT_EQ(buildTrap.exitCode, 0) << buildTrap.stderrText;
        EXPECT_TRUE(buildTrap.stderrText.empty()) << buildTrap.stderrText;
    }
    const ProcResult runTrap = runCommand({trapNatBin.string()});
    EXPECT_NE(runTrap.exitCode, 0);
    EXPECT_NE(runTrap.stderrText.find("index out of bounds"), std::string::npos) << runTrap.stderrText;

    // 4. A mutating rotate_cond prevents versioning and preserves bounds traps when a column shrinks.
    constexpr std::string_view kMutCondTrapSrc = R"(
module svd_mut_cond_trap

struct Cols {
    next: Vec[i32],
    x: Vec[f32],
}

fn check_and_pop(inout c: Cols, steps: u32) -> bool {
    if steps == 1u32 {
        let _ = Vec.pop(inout c.x)
    }
    steps >= 4u32
}

fn walk_mut(inout c: Cols, start: i32) -> f32 {
    var j_i32 = start
    var acc: f32 = 0.0f32
    var steps: u32 = 0u32
    loop {
        if check_and_pop(inout c, steps) or (j_i32 < 0) {
            break
        }
        let j = usize.from(j_i32)
        j_i32 = c.next[j]
        acc = acc + c.x[j]
        steps = steps + 1u32
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    var c = Cols.{ next: Vec.[i32].new(), x: Vec.[f32].new() }
    Vec.push(inout c.next, 1)
    Vec.push(inout c.next, -1)
    Vec.push(inout c.x, 1.0f32)
    Vec.push(inout c.x, 2.0f32)
    let r = walk_mut(inout c, 0)
    if r == 0.0f32 { 0 } else { 1 }
}
)";
    const auto mutSrcPath = guard.path() / "svd_mut_cond_trap.stria";
    const auto mutNatBin = guard.path() / "svd_mut_cond_trap_native";
    ASSERT_TRUE(StriaTest::writeTextFile(mutSrcPath, kMutCondTrapSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildMut =
            runCommand({nativeCompiler.string(), "build-native", mutSrcPath.string(), "-o", mutNatBin.string()});
        ASSERT_EQ(buildMut.exitCode, 0) << buildMut.stderrText;
        EXPECT_TRUE(buildMut.stderrText.empty()) << buildMut.stderrText;
    }
    const ProcResult runMut = runCommand({mutNatBin.string()});
    EXPECT_NE(runMut.exitCode, 0);
    EXPECT_NE(runMut.stderrText.find("index out of bounds"), std::string::npos) << runMut.stderrText;

    // 5. Short-circuit AND RHS checks do not leak struct_vec_dom_checked past a false LHS.
    constexpr std::string_view kShortCircuitTrapSrc = R"(
module svd_sc_trap

struct Cols {
    next: Vec[i32],
    x: Vec[f32],
}

fn walk_sc(in c: Cols, start: i32, flag: bool) -> f32 {
    var j_i32 = start
    var acc: f32 = 0.0f32
    var steps: u32 = 0u32
    loop {
        if (j_i32 < 0) or (steps >= 4u32) {
            break
        }
        let j = usize.from(j_i32)
        if flag and (c.next[j] >= 0) {
            acc = acc + 1.0f32
        }
        acc = acc + c.x[j]
        j_i32 = c.next[j]
        steps = steps + 1u32
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    var c = Cols.{ next: Vec.[i32].new(), x: Vec.[f32].new() }
    Vec.push(inout c.next, -1)
    Vec.push(inout c.x, 1.0f32)
    let r = walk_sc(in c, 5, false)
    if r == 0.0f32 { 0 } else { 1 }
}
)";
    const auto scSrcPath = guard.path() / "svd_sc_trap.stria";
    const auto scNatBin = guard.path() / "svd_sc_trap_native";
    ASSERT_TRUE(StriaTest::writeTextFile(scSrcPath, kShortCircuitTrapSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildSc =
            runCommand({nativeCompiler.string(), "build-native", scSrcPath.string(), "-o", scNatBin.string()});
        ASSERT_EQ(buildSc.exitCode, 0) << buildSc.stderrText;
        EXPECT_TRUE(buildSc.stderrText.empty()) << buildSc.stderrText;
    }
    const ProcResult runSc = runCommand({scNatBin.string()});
    EXPECT_NE(runSc.exitCode, 0);
    EXPECT_NE(runSc.stderrText.find("index out of bounds"), std::string::npos) << runSc.stderrText;
}

TEST(NativeOptimizerTest, DirectCallArgMarshalingSoundnessAndDisassembly)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_direct_arg_marshal");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    // 1. Verify strict left-to-right evaluation when later arguments mutate earlier locals.
    constexpr std::string_view kSoundSrc = R"(
module direct_arg_sound

import std/io as io

@flat
struct Pair {
    a: u64,
    b: u64,
    c: u64,
}

fn bump(inout x: u64, delta: u64) -> u64 {
    x = x +% delta
    x
}

fn combine6(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
    var acc: u64 = 14695981039346656037u64
    for i in 0u64..4u64 {
        acc = (acc ^ (a +% i)) *% 1099511628211u64
        acc = (acc ^ (b +% i)) *% 1099511628211u64
        acc = (acc ^ (c +% i)) *% 1099511628211u64
        acc = (acc ^ (d +% i)) *% 1099511628211u64
        acc = (acc ^ (e +% i)) *% 1099511628211u64
        acc = (acc ^ (f +% i)) *% 1099511628211u64
    }
    acc
}

fn sum_pair_and_args(in p: Pair, inout slot: u64, k1: u64, k2: u64) -> u64 {
    var acc: u64 = p.a +% p.b +% p.c +% slot
    for i in 0u64..4u64 {
        acc = (acc *% 31u64) +% k1 +% k2 +% i
    }
    slot = slot +% 3u64
    acc
}

pub fn main() -> i32 {
    var x: u64 = 10u64
    let r1 = combine6(x, bump(inout x, 5u64), x, bump(inout x, 7u64), x, 99u64)
    var p = Pair.{ a: 11u64, b: 22u64, c: 33u64 }
    var q = Pair.{ a: 44u64, b: 55u64, c: 66u64 }
    var s: u64 = 100u64
    let r2 = sum_pair_and_args(in p, inout s, 42u64, x)
    let r3 = sum_pair_and_args(in p, inout q.b, s, 7u64)
    io.println(r1)
    io.println(r2)
    io.println(r3)
    io.println(x)
    io.println(s)
    io.println(q.b)
    0
}
)";

    const auto srcPath = guard.path() / "direct_arg_sound.stria";
    const auto cPath = guard.path() / "direct_arg_sound.c";
    const auto cBin = guard.path() / "direct_arg_sound_c11";
    const auto natBin = guard.path() / "direct_arg_sound_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSoundSrc));

    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    // Native evaluates combine6(x, bump(inout x, 5), x, bump(inout x, 7), x, 99) strictly left-to-right.
    EXPECT_EQ(runNat.stdoutText, "1486768576204340241\n155275688\n115133307\n22\n103\n58\n");
    // Compare the non-aliasing tail lines against C11 as well.
    const size_t natNl = runNat.stdoutText.find('\n');
    const size_t cNl = runC.stdoutText.find('\n');
    ASSERT_NE(natNl, std::string::npos);
    ASSERT_NE(cNl, std::string::npos);
    EXPECT_EQ(runNat.stdoutText.substr(natNl), runC.stdoutText.substr(cNl));

    // 2. Verify trivial direct-call arguments load straight into SysV GP registers without stack spills.
    constexpr std::string_view kDisSrc = R"(
module direct_arg_dis

@flat
struct Pair24 {
    a: u64,
    b: u64,
    c: u64,
}

fn non_inline_sink(in p: Pair24, x: u64, k1: u64, k2: u64) -> u64 {
    var acc: u64 = p.a +% p.b +% p.c
    for i in 0u64..8u64 {
        acc = (acc *% 131u64) +% x +% k1 +% k2 +% i
    }
    acc
}

fn forward_direct(in p: Pair24, x: u64) -> u64 {
    let a = non_inline_sink(in p, x, 42u64, 7u64)
    let b = non_inline_sink(in p, x, 99u64, 13u64)
    a +% b
}

pub fn main() -> i32 {
    let p = Pair24.{ a: 1u64, b: 2u64, c: 3u64 }
    if forward_direct(in p, 5u64) != 0u64 { 0 } else { 1 }
}
)";
    const auto disSrcPath = guard.path() / "direct_arg_dis.stria";
    const auto disBin = guard.path() / "direct_arg_dis_native";
    ASSERT_TRUE(StriaTest::writeTextFile(disSrcPath, kDisSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildDis =
            runCommand({nativeCompiler.string(), "build-native", disSrcPath.string(), "-o", disBin.string()});
        ASSERT_EQ(buildDis.exitCode, 0) << buildDis.stderrText;
        EXPECT_TRUE(buildDis.stderrText.empty()) << buildDis.stderrText;
    }
    const ProcResult runDis = runCommand({disBin.string()});
    EXPECT_EQ(runDis.exitCode, 0) << runDis.stderrText;
    EXPECT_TRUE(runDis.stderrText.empty()) << runDis.stderrText;
    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleElfExecSegment(disBin, guard.path(), "direct_arg_dis");
        ASSERT_FALSE(dis.empty());
        const size_t mainPush = dis.rfind("push   rbp");
        ASSERT_NE(mainPush, std::string::npos);
        ASSERT_GT(mainPush, 0U);
        const size_t fnPush = dis.rfind("push   rbp", mainPush - 1U);
        ASSERT_NE(fnPush, std::string::npos);
        const std::string_view fnAsm = std::string_view(dis).substr(fnPush, mainPush - fnPush);
        const size_t firstCall = fnAsm.find("\tcall ");
        ASSERT_NE(firstCall, std::string_view::npos) << fnAsm;
        const std::string_view preCall = fnAsm.substr(0U, firstCall);
        EXPECT_NE(preCall.find("0x2a"), std::string_view::npos) << fnAsm;
        EXPECT_NE(preCall.find("0x7"), std::string_view::npos) << fnAsm;
        EXPECT_EQ(preCall.find("mov    QWORD PTR [rbp-"), std::string_view::npos)
            << "forward_direct must marshal trivial GP args directly without spilling to [rbp-]:\n"
            << fnAsm;
    }
}

TEST(NativeOptimizerTest, DestinationSretAndAggregateMoveCopyElision)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_dest_sret_elision");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    // 1. Verify direct sret, return move, and Option.Some construction with zero leaks or double drops.
    constexpr std::string_view kSrc = R"(
module dest_sret_elision

import std/io as io
import std/mem as mem

struct Record {
    tag: u64,
    name: String,
    items: Vec[String],
}

fn make_record(tag: u64, label: Str) -> Record needs Alloc {
    var items = Vec.[String].with_capacity(4usize)
    Vec.push(inout items, String.from_str(label))
    Vec.push(inout items, String.fmt("{}-{}", label, tag))
    Record.{
        tag: tag,
        name: String.from_str(label),
        items: move items,
    }
}

fn return_moved_record(tag: u64, early: bool) -> Record needs Alloc {
    let scratch = String.from_str("ephemeral-local")
    let rec = make_record(tag, "moved-rec")
    if early {
        return move rec
    }
    var extra = make_record(tag +% u64.from(String.len(scratch)), "tail-rec")
    Vec.push(inout extra.items, String.from_str("tail-extra"))
    move extra
}

fn make_opt_record(tag: u64, present: bool) -> Option[Record] needs Alloc {
    if !present {
        return Option.None
    }
    Option.Some(Record.{
        tag: tag,
        name: String.fmt("opt-{}", tag),
        items: Vec.[String].new(),
    })
}

fn forward_opt_record(tag: u64, present: bool) -> Option[Record] needs Alloc {
    make_opt_record(tag +% 1u64, present)
}

pub fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(524288usize, 4096usize)
    var acc: u64 = 0u64
    with Alloc = ta {
        let r1 = make_record(10u64, "direct-let")
        var r2 = return_moved_record(20u64, true)
        let r3 = return_moved_record(30u64, false)
        let o1 = forward_opt_record(40u64, true)
        let o2 = forward_opt_record(50u64, false)
        Vec.push(inout r2.items, String.from_str("mut-var"))
        acc = r1.tag +% r2.tag +% r3.tag +% u64.from(Vec.len(r1.items)) +% u64.from(Vec.len(r2.items)) +% u64.from(Vec.len(r3.items))
        match o1 {
            .Some(rec) => { acc = acc +% rec.tag +% u64.from(String.len(rec.name)) }
            .None => {}
        }
        match o2 {
            .Some(rec) => { acc = acc +% rec.tag }
            .None => { acc = acc +% 7u64 }
        }
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
    io.println(acc)
    0
}
)";

    const auto srcPath = guard.path() / "dest_sret_elision.stria";
    const auto cPath = guard.path() / "dest_sret_elision.c";
    const auto cBin = guard.path() / "dest_sret_elision_c11";
    const auto natBin = guard.path() / "dest_sret_elision_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    // 2. Verify Option.Some(BigPod.{...}) constructs straight into caller sret with zero memcpy calls.
    constexpr std::string_view kDisSrc = R"(
module dest_sret_dis

@flat
struct BigPod {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    e: u64,
}

fn make_opt_pod(x: u64, y: u64) -> Option[BigPod] {
    Option.Some(BigPod.{ a: x, b: y, c: x +% y, d: x ^ y, e: 99u64 })
}

pub fn main() -> i32 {
    let o = make_opt_pod(11u64, 22u64)
    match o {
        .Some(p) => { if (p.c == 33u64) and (p.e == 99u64) { 0 } else { 1 } }
        .None => 2
    }
}
)";
    const auto disSrcPath = guard.path() / "dest_sret_dis.stria";
    const auto disBin = guard.path() / "dest_sret_dis_native";
    ASSERT_TRUE(StriaTest::writeTextFile(disSrcPath, kDisSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildDis =
            runCommand({nativeCompiler.string(), "build-native", disSrcPath.string(), "-o", disBin.string()});
        ASSERT_EQ(buildDis.exitCode, 0) << buildDis.stderrText;
        EXPECT_TRUE(buildDis.stderrText.empty()) << buildDis.stderrText;
    }
    const ProcResult runDis = runCommand({disBin.string()});
    EXPECT_EQ(runDis.exitCode, 0) << runDis.stderrText;
    EXPECT_TRUE(runDis.stderrText.empty()) << runDis.stderrText;
    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleElfExecSegment(disBin, guard.path(), "dest_sret_dis");
        ASSERT_FALSE(dis.empty());
        const size_t mainPush = dis.rfind("push   rbp");
        ASSERT_NE(mainPush, std::string::npos);
        ASSERT_GT(mainPush, 0U);
        const size_t fnPush = dis.rfind("push   rbp", mainPush - 1U);
        ASSERT_NE(fnPush, std::string::npos);
        const std::string_view fnAsm = std::string_view(dis).substr(fnPush, mainPush - fnPush);
        EXPECT_NE(fnAsm.find("0x63"), std::string_view::npos) << fnAsm;
        EXPECT_NE(fnAsm.find("\txor "), std::string_view::npos) << fnAsm;
        EXPECT_NE(fnAsm.find("\tret"), std::string_view::npos) << fnAsm;
        EXPECT_EQ(fnAsm.find("\tcall "), std::string_view::npos)
            << "make_opt_pod must write Option.Some(BigPod.{...}) straight into sret with no rt.memcpy call:\n"
            << fnAsm;
    }
}

TEST(NativeOptimizerTest, LeafLoopExtendedGpBorrowOuterSvdHoistAndBoidsParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_outer_svd_boids");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    // 1. Verify outer-loop struct_vec_dom hoisting and 5-column extended GP borrowing match C11.
    constexpr std::string_view kNestedSrc = R"(
module outer_svd_probe

import std/io as io

struct Sim {
    next: Vec[i32],
    px: Vec[f32],
    py: Vec[f32],
    vx: Vec[f32],
    vy: Vec[f32],
}

fn nested_walk(in s: Sim, start: i32) -> f32 {
    var acc: f32 = 0.0f32
    for ry in 0usize..3usize {
        for rx in 0usize..3usize {
            var j_i32 = start
            var seen: u32 = 0u32
            loop {
                if (j_i32 < 0) or (seen >= 8u32) {
                    break
                }
                let j = usize.from(j_i32)
                j_i32 = s.next[j]
                let dx = s.px[j] - f32.from(rx)
                let dy = s.py[j] - f32.from(ry)
                acc = acc + dx + dy + s.vx[j] + s.vy[j]
                seen = seen + 1u32
            }
        }
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    var s = Sim.{
        next: Vec.[i32].new(),
        px: Vec.[f32].new(),
        py: Vec.[f32].new(),
        vx: Vec.[f32].new(),
        vy: Vec.[f32].new(),
    }
    Vec.push(inout s.next, 1)
    Vec.push(inout s.next, 2)
    Vec.push(inout s.next, -1)
    Vec.push(inout s.px, 1.0f32)
    Vec.push(inout s.px, 2.0f32)
    Vec.push(inout s.px, 3.0f32)
    Vec.push(inout s.py, 4.0f32)
    Vec.push(inout s.py, 5.0f32)
    Vec.push(inout s.py, 6.0f32)
    Vec.push(inout s.vx, 0.25f32)
    Vec.push(inout s.vx, 0.5f32)
    Vec.push(inout s.vx, 0.75f32)
    Vec.push(inout s.vy, 1.25f32)
    Vec.push(inout s.vy, 1.5f32)
    Vec.push(inout s.vy, 1.75f32)
    io.println(bitcast.[u32](nested_walk(in s, 0)))
    0
}
)";
    const auto nestedSrcPath = guard.path() / "outer_svd_probe.stria";
    const auto nestedCPath = guard.path() / "outer_svd_probe.c";
    const auto nestedCBin = guard.path() / "outer_svd_probe_c11";
    const auto nestedNatBin = guard.path() / "outer_svd_probe_native";
    ASSERT_TRUE(StriaTest::writeTextFile(nestedSrcPath, kNestedSrc));
    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", nestedSrcPath.string(), "-o", nestedCPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(nestedCPath, compilers[0], nestedCBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", nestedSrcPath.string(), "-o", nestedNatBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    const ProcResult runNC = runCommand({nestedCBin.string()});
    const ProcResult runNN = runCommand({nestedNatBin.string()});
    ASSERT_EQ(runNC.exitCode, 0) << runNC.stderrText;
    EXPECT_TRUE(runNC.stderrText.empty()) << runNC.stderrText;
    ASSERT_EQ(runNN.exitCode, 0) << runNN.stderrText;
    EXPECT_TRUE(runNN.stderrText.empty()) << runNN.stderrText;
    EXPECT_EQ(runNN.stdoutText, runNC.stdoutText);

    // 2. Verify mismatched column lengths still trap under outer-loop hoisting.
    constexpr std::string_view kTrapSrc = R"(
module outer_svd_trap

struct Sim {
    next: Vec[i32],
    px: Vec[f32],
    py: Vec[f32],
    vx: Vec[f32],
    vy: Vec[f32],
}

fn nested_walk(in s: Sim, start: i32) -> f32 {
    var acc: f32 = 0.0f32
    for ry in 0usize..2usize {
        var j_i32 = start
        var seen: u32 = 0u32
        loop {
            if (j_i32 < 0) or (seen >= 4u32) {
                break
            }
            let j = usize.from(j_i32)
            j_i32 = s.next[j]
            acc = acc + s.px[j] + s.py[j] + s.vx[j] + s.vy[j] + f32.from(ry)
            seen = seen + 1u32
        }
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    var s = Sim.{
        next: Vec.[i32].new(),
        px: Vec.[f32].new(),
        py: Vec.[f32].new(),
        vx: Vec.[f32].new(),
        vy: Vec.[f32].new(),
    }
    Vec.push(inout s.next, 1)
    Vec.push(inout s.next, -1)
    Vec.push(inout s.px, 1.0f32)
    Vec.push(inout s.py, 2.0f32)
    Vec.push(inout s.vx, 3.0f32)
    Vec.push(inout s.vy, 4.0f32)
    if nested_walk(in s, 0) == 0.0f32 { 0 } else { 1 }
}
)";
    const auto trapSrcPath = guard.path() / "outer_svd_trap.stria";
    const auto trapBin = guard.path() / "outer_svd_trap_native";
    ASSERT_TRUE(StriaTest::writeTextFile(trapSrcPath, kTrapSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildTrap =
            runCommand({nativeCompiler.string(), "build-native", trapSrcPath.string(), "-o", trapBin.string()});
        ASSERT_EQ(buildTrap.exitCode, 0) << buildTrap.stderrText;
        EXPECT_TRUE(buildTrap.stderrText.empty()) << buildTrap.stderrText;
    }
    const ProcResult runTrap = runCommand({trapBin.string()});
    EXPECT_NE(runTrap.exitCode, 0);
    EXPECT_NE(runTrap.stderrText.find("index out of bounds"), std::string::npos) << runTrap.stderrText;

#if defined(__linux__)
    // 3. Verify examples/boids native prints the expected reference checksum.
    const auto boidsDir = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "boids";
    const auto boidsBin = guard.path() / "boids_native";
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildBoids =
            runCommand({nativeCompiler.string(), "build-native", boidsDir.string(), "-o", boidsBin.string()});
        ASSERT_EQ(buildBoids.exitCode, 0) << buildBoids.stderrText;
        EXPECT_TRUE(buildBoids.stderrText.empty()) << buildBoids.stderrText;
    }
    const ProcResult runBoids = runCommand(
        {boidsBin.string(), "--count", "4000", "--steps", "400", "--seed", "42", "--width", "800", "--height", "600"});
    ASSERT_EQ(runBoids.exitCode, 0) << runBoids.stderrText;
    EXPECT_TRUE(runBoids.stderrText.empty()) << runBoids.stderrText;
    EXPECT_NE(runBoids.stdoutText.find("checksum=10753819802300872771"), std::string::npos) << runBoids.stdoutText;
#endif
}

TEST(NativeOptimizerTest, InlinedCheckedArithAndNativeTableColLowering)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_checked_table_col");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    // 1. Verify checked_add, checked_sub, checked_mul and Table t.col.<field> operations match C11.
    constexpr std::string_view kSrc = R"(
module checked_table_col

import std/io as io

table Particle {
    x: f32,
    y: f32,
    tag: u32,
}

fn opt_u64_score(o: Option[u64]) -> u64 {
    match o {
        .Some(v) => v ^ 0xA5A5u64,
        .None => 0xDEADu64,
    }
}

fn opt_i64_score(o: Option[i64]) -> u64 {
    match o {
        .Some(v) => bitcast.[u64](v) ^ 0x5A5Au64,
        .None => 0xBEEFu64,
    }
}

fn opt_u32_score(o: Option[u32]) -> u64 {
    match o {
        .Some(v) => u64.from(v) ^ 0x1357u64,
        .None => 0xCAFEu64,
    }
}

fn opt_i32_score(o: Option[i32]) -> u64 {
    match o {
        .Some(v) => u64.from(bitcast.[u32](v)) ^ 0x2468u64,
        .None => 0xF00Du64,
    }
}

pub fn main() -> i32 needs Alloc {
    var acc: u64 = 0u64
    let u64_max: u64 = 0xFFFFFFFFFFFFFFFFu64
    let i64_max: i64 = 9223372036854775807i64
    let i64_min: i64 = -9223372036854775807i64 - 1i64
    let u32_max: u32 = 0xFFFFFFFFu32
    let i32_max: i32 = 2147483647i32
    let i32_min: i32 = -2147483647i32 - 1i32

    acc = (acc *% 131u64) +% opt_u64_score(u64.checked_add(10u64, 20u64))
    acc = (acc *% 131u64) +% opt_u64_score(u64.checked_add(u64_max, 1u64))
    acc = (acc *% 131u64) +% opt_u64_score(u64.checked_sub(20u64, 7u64))
    acc = (acc *% 131u64) +% opt_u64_score(u64.checked_sub(5u64, 6u64))
    acc = (acc *% 131u64) +% opt_u64_score(u64.checked_mul(70000u64, 70000u64))
    acc = (acc *% 131u64) +% opt_u64_score(u64.checked_mul(0x100000000u64, 0x100000000u64))

    acc = (acc *% 131u64) +% opt_i64_score(i64.checked_add(i64_max, 1i64))
    acc = (acc *% 131u64) +% opt_i64_score(i64.checked_sub(i64_min, 1i64))
    acc = (acc *% 131u64) +% opt_i64_score(i64.checked_mul(i64_min, -1i64))
    acc = (acc *% 131u64) +% opt_i64_score(i64.checked_mul(-12345i64, 6789i64))

    acc = (acc *% 131u64) +% opt_u32_score(u32.checked_add(u32_max, 1u32))
    acc = (acc *% 131u64) +% opt_u32_score(u32.checked_sub(10u32, 3u32))
    acc = (acc *% 131u64) +% opt_u32_score(u32.checked_mul(u32_max, 2u32))
    acc = (acc *% 131u64) +% opt_i32_score(i32.checked_add(i32_max, 1i32))
    acc = (acc *% 131u64) +% opt_i32_score(i32.checked_mul(i32_min, -1i32))

    var t = Particle.new(4usize)
    let id0 = Table.insert(inout t, Particle.{ x: 1.5f32, y: 10.0f32, tag: 100u32 })
    let id1 = Table.insert(inout t, Particle.{ x: 2.5f32, y: 20.0f32, tag: 200u32 })
    let id2 = Table.insert(inout t, Particle.{ x: 3.5f32, y: 30.0f32, tag: 300u32 })
    let _ = id0
    let _ = id2

    // Dense table column slice and index read.
    let xs: view [f32] = t.col.x
    assert(Slice.len(xs) == 3usize)
    let dense_x0 = xs[0usize] + t.col.x[2usize]
    assert(t.col.tag[1usize] == 200u32)

    // Remove row 1 so the table becomes sparse, then iterate and mutate via Table.each.
    let _ = Table.remove(inout t, id1)
    var sum_x: f32 = 0.0f32
    for v in t.col.x {
        sum_x = sum_x + v
    }
    Table.each(inout t.col.y, |_, inout yv| {
        yv = yv + 5.0f32
    })
    var sum_y: f32 = 0.0f32
    for yv in t.col.y {
        sum_y = sum_y + yv
    }
    var sum_tags: u64 = 0u64
    for tg in t.col.tag {
        sum_tags = sum_tags +% u64.from(tg)
    }
    io.println(acc)
    io.println(bitcast.[u32](dense_x0))
    io.println(bitcast.[u32](sum_x))
    io.println(bitcast.[u32](sum_y))
    io.println(sum_tags)
    0
}
)";

    const auto srcPath = guard.path() / "checked_table_col.stria";
    const auto cPath = guard.path() / "checked_table_col.c";
    const auto cBin = guard.path() / "checked_table_col_c11";
    const auto natBin = guard.path() / "checked_table_col_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));
    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    // 2. Verify sparse table column indexing traps on a dead slot and dense slice traps on sparse table.
    constexpr std::string_view kDeadIdxTrap = R"(
module table_col_dead_trap

table Particle {
    x: f32,
}

pub fn main() -> i32 needs Alloc {
    var t = Particle.new(4usize)
    let id0 = Table.insert(inout t, Particle.{ x: 1.0f32 })
    let _ = Table.insert(inout t, Particle.{ x: 2.0f32 })
    let _ = Table.remove(inout t, id0)
    if t.col.x[0usize] == 0.0f32 { 0 } else { 1 }
}
)";
    const auto deadSrc = guard.path() / "table_col_dead_trap.stria";
    const auto deadBin = guard.path() / "table_col_dead_trap_native";
    ASSERT_TRUE(StriaTest::writeTextFile(deadSrc, kDeadIdxTrap));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildDead =
            runCommand({nativeCompiler.string(), "build-native", deadSrc.string(), "-o", deadBin.string()});
        ASSERT_EQ(buildDead.exitCode, 0) << buildDead.stderrText;
        EXPECT_TRUE(buildDead.stderrText.empty()) << buildDead.stderrText;
    }
    const ProcResult runDead = runCommand({deadBin.string()});
    EXPECT_NE(runDead.exitCode, 0);
    EXPECT_NE(runDead.stderrText.find("index out of bounds"), std::string::npos) << runDead.stderrText;

    constexpr std::string_view kSparseSliceTrap = R"(
module table_col_sparse_trap

table Particle {
    x: f32,
}

pub fn main() -> i32 needs Alloc {
    var t = Particle.new(4usize)
    let id0 = Table.insert(inout t, Particle.{ x: 1.0f32 })
    let _ = Table.insert(inout t, Particle.{ x: 2.0f32 })
    let _ = Table.remove(inout t, id0)
    let xs: view [f32] = t.col.x
    if Slice.len(xs) == 0usize { 0 } else { 1 }
}
)";
    const auto sparseSrc = guard.path() / "table_col_sparse_trap.stria";
    const auto sparseBin = guard.path() / "table_col_sparse_trap_native";
    ASSERT_TRUE(StriaTest::writeTextFile(sparseSrc, kSparseSliceTrap));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildSparse =
            runCommand({nativeCompiler.string(), "build-native", sparseSrc.string(), "-o", sparseBin.string()});
        ASSERT_EQ(buildSparse.exitCode, 0) << buildSparse.stderrText;
        EXPECT_TRUE(buildSparse.stderrText.empty()) << buildSparse.stderrText;
    }
    const ProcResult runSparse = runCommand({sparseBin.string()});
    EXPECT_NE(runSparse.exitCode, 0);
    EXPECT_NE(runSparse.stderrText.find("index out of bounds"), std::string::npos) << runSparse.stderrText;

    // 3. Verify a wrapper calling u64.checked_add inlines without a function call.
    constexpr std::string_view kChkDisSrc = R"(
module checked_inline_dis

fn add_u64(a: u64, b: u64) -> Option[u64] {
    u64.checked_add(a, b)
}

fn use_checked(x: u64, y: u64) -> u64 {
    match add_u64(x, y) {
        .Some(v) => v,
        .None => 0u64,
    }
}

pub fn main() -> i32 {
    if use_checked(12u64, 30u64) == 42u64 { 0 } else { 1 }
}
)";
    const auto chkDisSrc = guard.path() / "checked_inline_dis.stria";
    const auto chkDisBin = guard.path() / "checked_inline_dis_native";
    ASSERT_TRUE(StriaTest::writeTextFile(chkDisSrc, kChkDisSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildChk =
            runCommand({nativeCompiler.string(), "build-native", chkDisSrc.string(), "-o", chkDisBin.string()});
        ASSERT_EQ(buildChk.exitCode, 0) << buildChk.stderrText;
        EXPECT_TRUE(buildChk.stderrText.empty()) << buildChk.stderrText;
    }
    const ProcResult runChk = runCommand({chkDisBin.string()});
    EXPECT_EQ(runChk.exitCode, 0) << runChk.stderrText;
    EXPECT_TRUE(runChk.stderrText.empty()) << runChk.stderrText;
    if (StriaTest::hasGnuObjdump()) {
        const std::string chkDis = disassembleElfExecSegment(chkDisBin, guard.path(), "checked_inline_dis");
        ASSERT_FALSE(chkDis.empty());
        const size_t mainPush = chkDis.rfind("push   rbp");
        ASSERT_NE(mainPush, std::string::npos);
        ASSERT_GT(mainPush, 0U);
        const size_t fnPush = chkDis.rfind("push   rbp", mainPush - 1U);
        ASSERT_NE(fnPush, std::string::npos);
        const std::string_view fnAsm = std::string_view(chkDis).substr(fnPush, mainPush - fnPush);
        EXPECT_NE(fnAsm.find("\tadd "), std::string_view::npos) << fnAsm;
        EXPECT_NE(fnAsm.find("\tsetae "), std::string_view::npos) << fnAsm;
        EXPECT_NE(fnAsm.find("\tret"), std::string_view::npos) << fnAsm;
        EXPECT_EQ(fnAsm.find("\tcall "), std::string_view::npos)
            << "use_checked must inline add_u64 and u64.checked_add with zero calls:\n"
            << fnAsm;
    }
}

TEST(NativeOptimizerTest, TightIntSliceSibTruncMaskAndBoundedMulOverflowElision)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_int_slice_mul_opt");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    // 1. Verify C11 parity for u32 multiply-accumulate, trunc-mask elision, and Vec[u32] SIB loads.
    constexpr std::string_view kSrc = R"(
module int_slice_mul_opt

import std/io as io

fn u32_mul_acc(in a: Vec[u32], in b: Vec[u32], inout out: Vec[u32]) {
    let an = Vec.len(a)
    let bn = Vec.len(b)
    for i in 0usize..an {
        let av = u64.from(a[i])
        var carry: u64 = 0u64
        for j in 0usize..bn {
            let idx = i + j
            let acc = u64.from(out[idx]) + (av * u64.from(b[j])) + carry
            out[idx] = u32.trunc(acc & 0xFFFFFFFFu64)
            carry = acc >> 32u64
        }
        var k = i + bn
        loop {
            if carry == 0u64 {
                break
            }
            let acc = u64.from(out[k]) + carry
            out[k] = u32.trunc(acc & 0xFFFFFFFFu64)
            carry = acc >> 32u64
            k = k + 1usize
        }
    }
}

fn trunc_masks(x: u64) -> u64 {
    let a = u32.trunc(x & 0xFFFFFFFFu64)
    let b = u16.trunc(x & 0xFFFFu64)
    let c = u8.trunc(x & 0xFFu64)
    u64.from(a) +% (u64.from(b) << 16u64) +% u64.from(c)
}

pub fn main() -> i32 needs Alloc {
    var a = Vec.[u32].new()
    var b = Vec.[u32].new()
    var out = Vec.[u32].new()
    Vec.push(inout a, 0xFFFFFFFFu32)
    Vec.push(inout a, 0xFFFFFFFFu32)
    Vec.push(inout a, 0x12345678u32)
    Vec.push(inout b, 0xFFFFFFFFu32)
    Vec.push(inout b, 0xFFFFFFFFu32)
    Vec.push(inout b, 0x9ABCDEF0u32)
    Vec.resize(inout out, 8usize, 0u32)
    u32_mul_acc(in a, in b, inout out)
    for i in 0usize..Vec.len(out) {
        io.println(out[i])
    }
    io.println(trunc_masks(0x1122334455667788u64))
    0
}
)";

    const auto srcPath = guard.path() / "int_slice_mul_opt.stria";
    const auto cPath = guard.path() / "int_slice_mul_opt.c";
    const auto cBin = guard.path() / "int_slice_mul_opt_c11";
    const auto natBin = guard.path() / "int_slice_mul_opt_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));
    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    // 2. Verify scaled SIB u32 load, trunc-mask elision, and overflow-trap elision in disassembly.
    constexpr std::string_view kDisSrc = R"(
module int_slice_dis

fn mul_u32_sum(in v: Vec[u32], b: u32) -> u32 {
    let bv = u64.from(b)
    var carry: u64 = 0u64
    var acc_lo: u32 = 0u32
    for i in 0usize..Vec.len(v) {
        let p = (u64.from(v[i]) * bv) + carry
        acc_lo = acc_lo ^ u32.trunc(p & 0xFFFFFFFFu64)
        carry = p >> 32u64
    }
    acc_lo
}

pub fn main() -> i32 needs Alloc {
    var v = Vec.[u32].new()
    Vec.push(inout v, 0xFFFFFFFFu32)
    Vec.push(inout v, 0x12345678u32)
    if mul_u32_sum(in v, 0xFFFFFFFFu32) != 0u32 { 0 } else { 1 }
}
)";
    const auto disSrcPath = guard.path() / "int_slice_dis.stria";
    const auto disBin = guard.path() / "int_slice_dis_native";
    ASSERT_TRUE(StriaTest::writeTextFile(disSrcPath, kDisSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildDis =
            runCommand({nativeCompiler.string(), "build-native", disSrcPath.string(), "-o", disBin.string()});
        ASSERT_EQ(buildDis.exitCode, 0) << buildDis.stderrText;
        EXPECT_TRUE(buildDis.stderrText.empty()) << buildDis.stderrText;
    }
    const ProcResult runDis = runCommand({disBin.string()});
    EXPECT_EQ(runDis.exitCode, 0) << runDis.stderrText;
    EXPECT_TRUE(runDis.stderrText.empty()) << runDis.stderrText;
    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleElfExecSegment(disBin, guard.path(), "int_slice_dis");
        ASSERT_FALSE(dis.empty());
        const size_t mainPush = dis.rfind("push   rbp");
        ASSERT_NE(mainPush, std::string::npos);
        ASSERT_GT(mainPush, 0U);
        const size_t fnPush = dis.rfind("push   rbp", mainPush - 1U);
        ASSERT_NE(fnPush, std::string::npos);
        const std::string_view fnAsm = std::string_view(dis).substr(fnPush, mainPush - fnPush);
        EXPECT_NE(fnAsm.find("*4]"), std::string_view::npos) << "mul_u32_sum must emit a scaled SIB u32 load:\n"
                                                             << fnAsm;
        EXPECT_EQ(fnAsm.find("0xffffffff"), std::string_view::npos)
            << "mul_u32_sum must elide redundant & 0xFFFFFFFFu64 before u32.trunc:\n"
            << fnAsm;
        EXPECT_EQ(fnAsm.find("\tjo "), std::string_view::npos)
            << "mul_u32_sum must elide unreachable multiply overflow trap on u64.from(u32) inputs:\n"
            << fnAsm;
    }

    // 3. Verify unbounded u64 * u64 still traps on overflow.
    constexpr std::string_view kTrapSrc = R"(
module unbounded_mul_trap

fn mul_unbounded(a: u64, b: u64) -> u64 {
    a * b
}

pub fn main() -> i32 {
    if mul_unbounded(0x100000000u64, 0x100000000u64) == 0u64 { 0 } else { 1 }
}
)";
    const auto trapSrcPath = guard.path() / "unbounded_mul_trap.stria";
    const auto trapBin = guard.path() / "unbounded_mul_trap_native";
    ASSERT_TRUE(StriaTest::writeTextFile(trapSrcPath, kTrapSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildTrap =
            runCommand({nativeCompiler.string(), "build-native", trapSrcPath.string(), "-o", trapBin.string()});
        ASSERT_EQ(buildTrap.exitCode, 0) << buildTrap.stderrText;
        EXPECT_TRUE(buildTrap.stderrText.empty()) << buildTrap.stderrText;
    }
    const ProcResult runTrap = runCommand({trapBin.string()});
    EXPECT_NE(runTrap.exitCode, 0);
    EXPECT_NE(runTrap.stderrText.find("overflow"), std::string::npos) << runTrap.stderrText;
}

TEST(NativeOptimizerTest, OuterSvdScopeXmm2AndRdxBorrowSoundness)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_opt_soundness_regress");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& nativeCompiler = selfHost->native;

    // 1. Verify XMM2 preservation across auto-vectorized loops, SIMD *%, and inlined float helpers.
    //    Also verify RDX preservation across scalar GP if-cmov and 64-bit indexed stores.
    constexpr std::string_view kParitySrc = R"(
module opt_soundness_parity

import std/io as io

view struct ViewCols {
    next: view [i32],
    px: view [f32],
    py: view [f32],
}

struct RdxSim {
    next: Vec[i32],
    vals: Vec[u64],
    out: Vec[u64],
}

fn tiny_min_fma(a: f32, b: f32, c: f32) -> f32 {
    f32.min(f32.fma(a, b, c), a + b)
}

fn xmm2_across_vec_loop(in a: Vec[f32], in b: Vec[f32], inout dst: Vec[f32]) -> u32 {
    var f0: f32 = 1.25f32
    var f1: f32 = 2.5f32
    var f2: f32 = 3.75f32
    var f3: f32 = 4.125f32
    var f4: f32 = 5.25f32
    var f5: f32 = 6.5f32
    var f6: f32 = 7.75f32
    var f7: f32 = 8.125f32
    var f8: f32 = 9.25f32
    var f9: f32 = 10.5f32
    var f10: f32 = 11.75f32
    var f11: f32 = 12.125f32
    var f12: f32 = 13.25f32
    var f13: f32 = 14.5f32
    let n = Vec.len(a)
    let sa = Vec.as_slice(a)
    let sb = Vec.as_slice(b)
    var sd = Vec.as_mut_slice(inout dst)
    for r in 0usize..2usize {
        for i in 0usize..n {
            sd[i] = sa[i] + sb[i]
        }
        let v0 = u32x4.new(u32.trunc(r) +% 3u32, 5u32, 7u32, 9u32)
        let v1 = u32x4.new(11u32, 13u32, 17u32, 19u32)
        let vp = v0 *% v1
        let m = tiny_min_fma(f0, f1, f2)
        f0 = f0 + 0.125f32 + m
        f1 = f1 + 0.25f32
        f2 = f2 + 0.5f32
        f3 = f3 + 0.125f32
        f4 = f4 + 0.25f32
        f5 = f5 + 0.5f32
        f6 = f6 + 0.125f32
        f7 = f7 + 0.25f32
        f8 = f8 + 0.5f32
        f9 = f9 + 0.125f32
        f10 = f10 + 0.25f32
        f11 = f11 + 0.5f32
        f12 = f12 + 0.125f32
        f13 = f13 + f32.from(vp.x)
    }
    let total = (((f0 + f1) + (f2 + f3)) + ((f4 + f5) + (f6 + f7))) +
        (((f8 + f9) + (f10 + f11)) + (f12 + f13)) + sd[n - 1usize]
    bitcast.[u32](total)
}

fn inner_view_struct_valid(in next_v: Vec[i32], in px_v: Vec[f32], in py_v: Vec[f32]) -> u32 {
    let sn = Vec.as_slice(next_v)
    let sx = Vec.as_slice(px_v)
    let sy = Vec.as_slice(py_v)
    var acc: f32 = 0.0f32
    for outer in 0usize..2usize {
        let lim = if outer == 0usize { 3usize } else { 2usize }
        let cols = ViewCols.{
            next: Slice.sub(sn, 0usize, lim),
            px: Slice.sub(sx, 0usize, lim),
            py: Slice.sub(sy, 0usize, lim),
        }
        var j_i32: i32 = 0
        var steps: u32 = 0u32
        loop {
            if (j_i32 < 0) or (steps >= 4u32) {
                break
            }
            let j = usize.from(j_i32)
            j_i32 = cols.next[j]
            acc = acc + cols.px[j] + cols.py[j]
            steps = steps + 1u32
        }
    }
    bitcast.[u32](acc)
}

fn rdx_leaf_cmov_and_store(inout sim: RdxSim, start: i32) -> u64 {
    var j_i32 = start
    var acc: u64 = 0u64
    var steps: u32 = 0u32
    loop {
        if (j_i32 < 0) or (steps >= 8u32) {
            break
        }
        let j = usize.from(j_i32)
        j_i32 = sim.next[j]
        let v = sim.vals[j]
        let pick: u64 = if (v & 1u64) == 0u64 { v +% 10u64 } else { v ^ 0x55u64 }
        sim.out[j] = 0x1122334455667788u64
        acc = (acc *% 131u64) +% pick +% sim.out[j]
        steps = steps + 1u32
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    var a = Vec.[f32].new()
    var b = Vec.[f32].new()
    var dst = Vec.[f32].new()
    for i in 0usize..32usize {
        Vec.push(inout a, f32.from(i) * 0.5f32)
        Vec.push(inout b, f32.from(i) * 0.25f32 + 1.0f32)
        Vec.push(inout dst, 0.0f32)
    }
    io.println(xmm2_across_vec_loop(in a, in b, inout dst))

    var nv = Vec.[i32].new()
    var px = Vec.[f32].new()
    var py = Vec.[f32].new()
    Vec.push(inout nv, 1)
    Vec.push(inout nv, -1)
    Vec.push(inout nv, -1)
    Vec.push(inout px, 1.5f32)
    Vec.push(inout px, 2.5f32)
    Vec.push(inout px, 3.5f32)
    Vec.push(inout py, 10.0f32)
    Vec.push(inout py, 20.0f32)
    Vec.push(inout py, 30.0f32)
    io.println(inner_view_struct_valid(in nv, in px, in py))

    var sim = RdxSim.{ next: Vec.[i32].new(), vals: Vec.[u64].new(), out: Vec.[u64].new() }
    Vec.push(inout sim.next, 1)
    Vec.push(inout sim.next, 2)
    Vec.push(inout sim.next, -1)
    Vec.push(inout sim.vals, 100u64)
    Vec.push(inout sim.vals, 101u64)
    Vec.push(inout sim.vals, 102u64)
    Vec.push(inout sim.out, 0u64)
    Vec.push(inout sim.out, 0u64)
    Vec.push(inout sim.out, 0u64)
    io.println(rdx_leaf_cmov_and_store(inout sim, 0))
    io.println(sim.out[0usize])
    io.println(sim.out[2usize])
    0
}
)";

    const auto srcPath = guard.path() / "opt_soundness_parity.stria";
    const auto cPath = guard.path() / "opt_soundness_parity.c";
    const auto cBin = guard.path() / "opt_soundness_parity_c11";
    const auto natBin = guard.path() / "opt_soundness_parity_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kParitySrc));
    {
        const ProcResult emitC =
            runCommand({nativeCompiler.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
        EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;
        std::string cErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, cErr)) << cErr;
    }
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNat =
            runCommand({nativeCompiler.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    // 2. Verify a ViewCols struct declared inside an outer loop never hoists past its declaration and traps on OOB.
    constexpr std::string_view kInnerScopeTrapSrc = R"(
module outer_svd_inner_scope_trap

view struct ViewCols {
    next: view [i32],
    px: view [f32],
    py: view [f32],
}

fn walk_inner_declared(in next_v: Vec[i32], in px_v: Vec[f32], in py_v: Vec[f32]) -> f32 {
    let sn = Vec.as_slice(next_v)
    let sx = Vec.as_slice(px_v)
    let sy = Vec.as_slice(py_v)
    var acc: f32 = 0.0f32
    for outer in 0usize..2usize {
        let px_len = if outer == 0usize { 3usize } else { 1usize }
        let cols = ViewCols.{
            next: Slice.sub(sn, 0usize, 3usize),
            px: Slice.sub(sx, 0usize, px_len),
            py: Slice.sub(sy, 0usize, 3usize),
        }
        var j_i32: i32 = 0
        var steps: u32 = 0u32
        loop {
            if (j_i32 < 0) or (steps >= 4u32) {
                break
            }
            let j = usize.from(j_i32)
            j_i32 = cols.next[j]
            acc = acc + cols.px[j] + cols.py[j]
            steps = steps + 1u32
        }
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    var nv = Vec.[i32].new()
    var px = Vec.[f32].new()
    var py = Vec.[f32].new()
    Vec.push(inout nv, 1)
    Vec.push(inout nv, 2)
    Vec.push(inout nv, -1)
    Vec.push(inout px, 1.0f32)
    Vec.push(inout px, 2.0f32)
    Vec.push(inout px, 3.0f32)
    Vec.push(inout py, 4.0f32)
    Vec.push(inout py, 5.0f32)
    Vec.push(inout py, 6.0f32)
    if walk_inner_declared(in nv, in px, in py) == 0.0f32 { 0 } else { 1 }
}
)";
    const auto innerTrapSrc = guard.path() / "outer_svd_inner_scope_trap.stria";
    const auto innerTrapBin = guard.path() / "outer_svd_inner_scope_trap_native";
    ASSERT_TRUE(StriaTest::writeTextFile(innerTrapSrc, kInnerScopeTrapSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildTrap =
            runCommand({nativeCompiler.string(), "build-native", innerTrapSrc.string(), "-o", innerTrapBin.string()});
        ASSERT_EQ(buildTrap.exitCode, 0) << buildTrap.stderrText;
        EXPECT_TRUE(buildTrap.stderrText.empty()) << buildTrap.stderrText;
    }
    const ProcResult runInnerTrap = runCommand({innerTrapBin.string()});
    EXPECT_NE(runInnerTrap.exitCode, 0);
    EXPECT_NE(runInnerTrap.stderrText.find("index out of bounds"), std::string::npos) << runInnerTrap.stderrText;
}

#endif

} // namespace NativeOptimizerDetail
