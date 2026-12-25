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

class ScopedEnvValue
{
public:
    ScopedEnvValue(const char* name, const char* value)
        : m_name(name)
    {
        if (const char* cur = std::getenv(m_name.c_str()); cur != nullptr) {
            m_hadPrev = true;
            m_prevVal = cur;
        }
        ::setenv(m_name.c_str(), value, 1);
    }
    ~ScopedEnvValue()
    {
        if (m_hadPrev) {
            ::setenv(m_name.c_str(), m_prevVal.c_str(), 1);
        } else {
            ::unsetenv(m_name.c_str());
        }
    }
    ScopedEnvValue(const ScopedEnvValue&) = delete;
    ScopedEnvValue& operator=(const ScopedEnvValue&) = delete;

private:
    std::string m_name;
    std::string m_prevVal;
    bool m_hadPrev = false;
};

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
    const auto srcRoot = std::filesystem::path(STRIA_SOURCE_DIR);
    const auto projDir = guard.path() / "compiler";
    const auto stdDir = guard.path() / "std";
    std::string copyErr;
    ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "compiler", projDir, copyErr)) << copyErr;
    ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "std", stdDir, copyErr)) << copyErr;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    std::filesystem::path gen2Bin;
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildSelfHostGen2(guard.path(), projDir, compilers[0], gen2Bin, buildErr)) << buildErr;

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

    const auto srcRoot = std::filesystem::path(STRIA_SOURCE_DIR);
    const auto projDir = guard.path() / "compiler";
    const auto stdDir = guard.path() / "std";
    std::string copyErr;
    ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "compiler", projDir, copyErr)) << copyErr;
    ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "std", stdDir, copyErr)) << copyErr;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    std::filesystem::path gen2Bin;
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildSelfHostGen2(guard.path(), projDir, compilers[0], gen2Bin, buildErr)) << buildErr;

    // Verify that stria_native1, stria_native2, and stria_native3 match byte-for-byte with an empty PATH.
    const auto native1 = guard.path() / "stria_native1";
    const auto native2 = guard.path() / "stria_native2";
    const auto native3 = guard.path() / "stria_native3";
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult r1 = runCommand({gen2Bin.string(), "build-native", projDir.string(), "-o", native1.string()});
        ASSERT_EQ(r1.exitCode, 0) << "stria_native1 failed:\n" << r1.stderrText;
        const ProcResult r2 = runCommand({native1.string(), "build-native", projDir.string(), "-o", native2.string()});
        ASSERT_EQ(r2.exitCode, 0) << "stria_native2 failed:\n" << r2.stderrText;
        const ProcResult r3 = runCommand({native2.string(), "build-native", projDir.string(), "-o", native3.string()});
        ASSERT_EQ(r3.exitCode, 0) << "stria_native3 failed:\n" << r3.stderrText;
    }

    std::string bytes1;
    std::string bytes2;
    std::string bytes3;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(native1, bytes1));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(native2, bytes2));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(native3, bytes3));
    EXPECT_EQ(bytes1, bytes2) << "stria_native1 and stria_native2 differ";
    EXPECT_EQ(bytes2, bytes3) << "stria_native2 and stria_native3 differ";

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

#endif

} // namespace NativeOptimizerDetail
