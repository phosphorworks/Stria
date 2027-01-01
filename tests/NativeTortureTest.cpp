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
#include <vector>

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
#include "SelfHostTestHelpers.h"
#endif

namespace NativeTortureDetail {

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
    const auto fid = u.sources.addFile("<torture_test>", std::string(code));
    const auto tokens = Stria::lexFile(fid, u.sources, u.strings, u.diags);
    u.root = Stria::parseFile(tokens, u.sources, u.strings, u.ast, u.diags);
    if (!u.diags.hasErrors()) {
        u.sema = Stria::checkModule(u.ast, u.root, u.strings, u.diags);
    }
    return u;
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

uint32_t countRegionOp(const Stria::RvsdgGraph& g, Stria::RvsdgRegionId reg, Stria::RvsdgOp targetOp)
{
    uint32_t count = 0U;
    for (Stria::RvsdgNodeId cur = g.regionFirstNode[reg]; cur != Stria::kInvalidRvsdgNode;
         cur = g.nodeNextInRegion[cur]) {
        const Stria::RvsdgOp op = g.nodeOps[cur];
        if (op == targetOp) {
            ++count;
        }
        if (op == Stria::RvsdgOp::Gamma) {
            const Stria::RvsdgRegionId greg = g.nodeAux[cur];
            const uint32_t ss = g.regionSubStart[greg];
            const uint32_t sc = g.regionSubCount[greg];
            for (uint32_t si = 0U; si < sc; ++si) {
                count += countRegionOp(g, g.subregionPool[ss + si], targetOp);
            }
        } else if (op == Stria::RvsdgOp::Theta) {
            count += countRegionOp(g, g.nodeAux[cur], targetOp);
        }
    }
    return count;
}

bool regionHasOp(const Stria::RvsdgGraph& g, Stria::RvsdgRegionId reg, Stria::RvsdgOp targetOp)
{
    return countRegionOp(g, reg, targetOp) > 0U;
}

bool findSingleShiftConst(const Stria::RvsdgGraph& g, Stria::RvsdgRegionId reg, Stria::RvsdgOp shiftOp,
                          uint64_t& shiftAmountOut)
{
    uint32_t found = 0U;
    for (Stria::RvsdgNodeId cur = g.regionFirstNode[reg]; cur != Stria::kInvalidRvsdgNode;
         cur = g.nodeNextInRegion[cur]) {
        if (g.nodeOps[cur] != shiftOp) {
            continue;
        }
        ++found;
        if (g.nodeInputCount[cur] != 2U) {
            return false;
        }
        const Stria::RvsdgNodeId rhsNode = g.inputPool[g.nodeInputStart[cur] + 1U];
        if (rhsNode == Stria::kInvalidRvsdgNode || g.nodeOps[rhsNode] != Stria::RvsdgOp::ConstInt) {
            return false;
        }
        shiftAmountOut = g.nodeImmU64[rhsNode];
    }
    return found == 1U;
}

uint32_t countSpirvOp(const std::vector<uint32_t>& words, uint16_t targetOp)
{
    uint32_t count = 0U;
    size_t i = 5U;
    while (i < words.size()) {
        const uint32_t hdr = words[i];
        const uint16_t wc = static_cast<uint16_t>(hdr >> 16U);
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || i + wc > words.size()) {
            break;
        }
        if (op == targetOp) {
            ++count;
        }
        i += wc;
    }
    return count;
}

void validateSpirvWithVulkan12(const std::vector<uint32_t>& words, const char* label)
{
    ASSERT_GE(words.size(), 5U) << label;
    EXPECT_EQ(words[0], 0x07230203U) << label;
    EXPECT_EQ(words[1], 0x00010500U) << label;

    if (!StriaTest::hasExecutableInPath("spirv-val")) {
        return;
    }
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_torture_spv");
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

constexpr std::string_view kCseKernelSrc = R"(
module spv_cse_dce

@flat @layout(std430)
struct Params {
    scale: f32,
    bias: f32,
    n: u32,
}

@compute(wg = (64, 1, 1), fp = .exact)
fn cse_kernel(gid: u32, p: Params, src: view [f32], dst: view mut [f32]) {
    if gid < u32.trunc(Slice.len(src)) {
        let a = src[gid]
        let b = p.scale * a + p.bias
        let c = a * p.scale + p.bias
        let dead_calc = (b + 3.0f32) * 7.0f32
        var acc: f32 = b + c
        for step in 0u32..4u32 {
            let k1 = p.scale * a + p.bias
            let k2 = a * p.scale + p.bias
            acc = acc + k1 + k2
        }
        dst[gid] = acc
    }
}

fn main() -> i32 {
    let spv = Shader.spirv(cse_kernel)
    if Slice.len(spv) >= 5usize { 0 } else { 1 }
}
)";

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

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

bool extractSpirvWordsFromGeneratedC(std::string_view cSrc, std::vector<uint32_t>& outWords)
{
    outWords.clear();
    const size_t magicPos = cSrc.find("0x07230203");
    if (magicPos == std::string_view::npos) {
        return false;
    }
    const size_t openBrace = cSrc.rfind('{', magicPos);
    const size_t closeBrace = cSrc.find('}', magicPos);
    if (openBrace == std::string_view::npos || closeBrace == std::string_view::npos) {
        return false;
    }
    const std::string_view body = cSrc.substr(openBrace + 1U, closeBrace - openBrace - 1U);
    size_t pos = 0U;
    while (pos < body.size()) {
        const size_t hexPos = body.find("0x", pos);
        if (hexPos == std::string_view::npos) {
            break;
        }
        size_t endPos = hexPos + 2U;
        uint32_t val = 0U;
        while (endPos < body.size()) {
            const char c = body[endPos];
            uint32_t d = 0U;
            if (c >= '0' && c <= '9') {
                d = static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                d = 10U + static_cast<uint32_t>(c - 'a');
            } else if (c >= 'A' && c <= 'F') {
                d = 10U + static_cast<uint32_t>(c - 'A');
            } else {
                break;
            }
            val = (val << 4U) | d;
            ++endPos;
        }
        outWords.push_back(val);
        pos = endPos;
    }
    return !outWords.empty();
}

bool hasBrokenZeroErrorResultType(std::string_view cSrc)
{
    size_t pos = 0U;
    while (pos < cSrc.size()) {
        const size_t hit = cSrc.find("stria_res_", pos);
        if (hit == std::string_view::npos) {
            return false;
        }
        size_t end = hit + 10U;
        while (end < cSrc.size()
               && ((cSrc[end] >= '0' && cSrc[end] <= '9') || (cSrc[end] >= 'a' && cSrc[end] <= 'z')
                   || (cSrc[end] >= 'A' && cSrc[end] <= 'Z') || cSrc[end] == '_')) {
            ++end;
        }
        const std::string_view ident = cSrc.substr(hit, end - hit);
        if (ident.size() >= 2U && ident.ends_with("_0")) {
            return true;
        }
        pos = end;
    }
    return false;
}

void expectNativeTrapProgram(const std::filesystem::path& nativeBin, const std::filesystem::path& workDir,
                             const char* stem, std::string_view source)
{
    const auto srcPath = workDir / (std::string(stem) + ".stria");
    const auto outBin = workDir / (std::string(stem) + "_native");
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, source)) << stem;
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildRes =
            runCommand({nativeBin.string(), "build-native", srcPath.string(), "-o", outBin.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << stem << ":\n" << buildRes.stderrText;
    }
    const ProcResult runRes = runCommand({outBin.string()});
    EXPECT_NE(runRes.exitCode, 0) << stem << " failed to trap";
}

#endif

TEST(NativeTortureTest, RvsdgKnownBitsAlgebraicRewrites)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    constexpr std::string_view kSrc = R"(
module rvsdg_torture

fn redundant_mask(x: u32) -> u32 {
    let lo = x & 0xFFu32
    lo & 0xFFFFu32
}

fn disjoint_and(x: u32, y: u32) -> u32 {
    let a = x & 0x00FFu32
    let b = y & 0xFF00u32
    a & b
}

fn full_or_mask(x: u32) -> u32 {
    let hi = x | 0x00FFu32
    hi | 0x000Fu32
}

fn nested_shl_fold(x: u32) -> u32 {
    (x << 3u32) << 5u32
}

fn nested_shl_zero(x: u32) -> u32 {
    (x << 20u32) << 16u32
}

fn nested_shr_fold(x: u32) -> u32 {
    (x >> 4u32) >> 3u32
}

fn non_sat_add(x: u32, y: u32) -> u32 {
    let a = x & 0xFFu32
    let b = y & 0xFFu32
    a +| b
}

fn non_sat_sub(x: u32, y: u32) -> u32 {
    let a = x | 0xFF00u32
    let b = y & 0x00FFu32
    a -| b
}

fn xor_cancel(x: u32, y: u32) -> u32 {
    (x ^ y) ^ y
}

fn wrap_sub_add_cancel(x: u32, y: u32) -> u32 {
    (x -% y) +% y
}

fn wrap_add_sub_cancel(x: u32, y: u32) -> u32 {
    (x +% y) -% y
}

fn signed_wrap_mul_pow2(x: i32) -> i32 {
    x *% 8i32
}

fn double_bitnot(x: u32) -> u32 {
    ~~x
}

fn double_lognot(b: bool) -> bool {
    !!b
}

fn reflexive_eq(x: u32) -> bool {
    x == x
}

fn known_bits_cmp_true(x: u32) -> bool {
    let lo = x & 0x7Fu32
    lo < 128u32
}

fn known_bits_ne_true(x: u32, y: u32) -> bool {
    let a = x | 1u32
    let b = y & 0xFFFFFFFEu32
    a != b
}
)";

    const CheckedSourceUnit unit = checkSingleSource(kSrc);
    ASSERT_FALSE(unit.diags.hasErrors()) << unit.diags.renderHuman(unit.sources);
    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(unit.ast, unit.strings, unit.sema);

    const auto* fRedMask = findRvsdgFn(mod, unit.strings, "redundant_mask");
    ASSERT_NE(fRedMask, nullptr);
    EXPECT_EQ(countRegionOp(mod.graph, fRedMask->rootRegion, Stria::RvsdgOp::BitAnd), 1U);

    const auto* fDisjoint = findRvsdgFn(mod, unit.strings, "disjoint_and");
    ASSERT_NE(fDisjoint, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fDisjoint->rootRegion, Stria::RvsdgOp::BitAnd));

    const auto* fFullOr = findRvsdgFn(mod, unit.strings, "full_or_mask");
    ASSERT_NE(fFullOr, nullptr);
    EXPECT_EQ(countRegionOp(mod.graph, fFullOr->rootRegion, Stria::RvsdgOp::BitOr), 1U);

    const auto* fShlFold = findRvsdgFn(mod, unit.strings, "nested_shl_fold");
    ASSERT_NE(fShlFold, nullptr);
    uint64_t shlAmt = 0U;
    EXPECT_TRUE(findSingleShiftConst(mod.graph, fShlFold->rootRegion, Stria::RvsdgOp::Shl, shlAmt));
    EXPECT_EQ(shlAmt, 8U);

    const auto* fShlZero = findRvsdgFn(mod, unit.strings, "nested_shl_zero");
    ASSERT_NE(fShlZero, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fShlZero->rootRegion, Stria::RvsdgOp::Shl));

    const auto* fShrFold = findRvsdgFn(mod, unit.strings, "nested_shr_fold");
    ASSERT_NE(fShrFold, nullptr);
    uint64_t shrAmt = 0U;
    EXPECT_TRUE(findSingleShiftConst(mod.graph, fShrFold->rootRegion, Stria::RvsdgOp::Shr, shrAmt));
    EXPECT_EQ(shrAmt, 7U);

    const auto* fNonSatAdd = findRvsdgFn(mod, unit.strings, "non_sat_add");
    ASSERT_NE(fNonSatAdd, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fNonSatAdd->rootRegion, Stria::RvsdgOp::SatAdd));
    EXPECT_TRUE(regionHasOp(mod.graph, fNonSatAdd->rootRegion, Stria::RvsdgOp::WrapAdd));

    const auto* fNonSatSub = findRvsdgFn(mod, unit.strings, "non_sat_sub");
    ASSERT_NE(fNonSatSub, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fNonSatSub->rootRegion, Stria::RvsdgOp::SatSub));
    EXPECT_TRUE(regionHasOp(mod.graph, fNonSatSub->rootRegion, Stria::RvsdgOp::WrapSub));

    const auto* fXorCancel = findRvsdgFn(mod, unit.strings, "xor_cancel");
    ASSERT_NE(fXorCancel, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fXorCancel->rootRegion, Stria::RvsdgOp::BitXor));

    const auto* fWrapSubAdd = findRvsdgFn(mod, unit.strings, "wrap_sub_add_cancel");
    ASSERT_NE(fWrapSubAdd, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fWrapSubAdd->rootRegion, Stria::RvsdgOp::WrapAdd));

    const auto* fWrapAddSub = findRvsdgFn(mod, unit.strings, "wrap_add_sub_cancel");
    ASSERT_NE(fWrapAddSub, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fWrapAddSub->rootRegion, Stria::RvsdgOp::WrapSub));

    const auto* fSignedMul = findRvsdgFn(mod, unit.strings, "signed_wrap_mul_pow2");
    ASSERT_NE(fSignedMul, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fSignedMul->rootRegion, Stria::RvsdgOp::WrapMul));
    uint64_t mulShl = 0U;
    EXPECT_TRUE(findSingleShiftConst(mod.graph, fSignedMul->rootRegion, Stria::RvsdgOp::Shl, mulShl));
    EXPECT_EQ(mulShl, 3U);

    const auto* fBitNot = findRvsdgFn(mod, unit.strings, "double_bitnot");
    ASSERT_NE(fBitNot, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fBitNot->rootRegion, Stria::RvsdgOp::BitNot));

    const auto* fLogNot = findRvsdgFn(mod, unit.strings, "double_lognot");
    ASSERT_NE(fLogNot, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fLogNot->rootRegion, Stria::RvsdgOp::Not));

    const auto* fReflEq = findRvsdgFn(mod, unit.strings, "reflexive_eq");
    ASSERT_NE(fReflEq, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fReflEq->rootRegion, Stria::RvsdgOp::Eq));

    const auto* fCmpTrue = findRvsdgFn(mod, unit.strings, "known_bits_cmp_true");
    ASSERT_NE(fCmpTrue, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fCmpTrue->rootRegion, Stria::RvsdgOp::Lt));

    const auto* fNeTrue = findRvsdgFn(mod, unit.strings, "known_bits_ne_true");
    ASSERT_NE(fNeTrue, nullptr);
    EXPECT_FALSE(regionHasOp(mod.graph, fNeTrue->rootRegion, Stria::RvsdgOp::Ne));
}

TEST(NativeTortureTest, SpirvCseDceValid)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const CheckedSourceUnit unit = checkSingleSource(kCseKernelSrc);
    ASSERT_FALSE(unit.diags.hasErrors()) << unit.diags.renderHuman(unit.sources);
    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(unit.ast, unit.strings, unit.sema);

    uint32_t fnIdx = 0U;
    bool foundKernel = false;
    for (uint32_t i = 0U; i < mod.functions.size(); ++i) {
        if (unit.strings.view(mod.functions[i].name) == "cse_kernel") {
            fnIdx = i;
            foundKernel = true;
            break;
        }
    }
    ASSERT_TRUE(foundKernel);
    const Stria::SpirvEmitResult spv = Stria::emitKernelSpirv(mod, fnIdx, unit.sema, unit.strings);
    ASSERT_TRUE(spv.ok) << spv.error;

    // CSE merges duplicate FMul/FAdd and entry-dominated OpULessThan. DCE removes dead_calc arithmetic.
    constexpr uint16_t kOpArrayLength = 68U;
    constexpr uint16_t kOpFMul = 133U;
    constexpr uint16_t kOpFAdd = 129U;
    constexpr uint16_t kOpULessThan = 176U;
    constexpr uint16_t kOpPhi = 245U;
    EXPECT_EQ(countSpirvOp(spv.words, kOpArrayLength), 2U);
    EXPECT_EQ(countSpirvOp(spv.words, kOpFMul), 1U);
    EXPECT_EQ(countSpirvOp(spv.words, kOpFAdd), 4U);
    EXPECT_EQ(countSpirvOp(spv.words, kOpULessThan), 3U);
    EXPECT_GE(countSpirvOp(spv.words, kOpPhi), 1U);
    ASSERT_NO_FATAL_FAILURE(validateSpirvWithVulkan12(spv.words, "cpp_cse_dce_kernel"));
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

TEST(NativeTortureTest, NativeVsC11TortureSelfHostFixedPointAndEmitCParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler available";
    }

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_torture");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcRoot = std::filesystem::path(STRIA_SOURCE_DIR);
    const auto projDir = guard.path() / "compiler";
    const auto stdDir = guard.path() / "std";
    std::string copyErr;
    ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "compiler", projDir, copyErr)) << copyErr;
    ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "std", stdDir, copyErr)) << copyErr;

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& selfHostBin = selfHost->native;

    // 1. Verify C++ and self-hosted SPIR-V CSE/DCE output match word-for-word.
    {
        const CheckedSourceUnit unit = checkSingleSource(kCseKernelSrc);
        ASSERT_FALSE(unit.diags.hasErrors()) << unit.diags.renderHuman(unit.sources);
        const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(unit.ast, unit.strings, unit.sema);
        uint32_t fnIdx = 0U;
        bool foundKernel = false;
        for (uint32_t i = 0U; i < mod.functions.size(); ++i) {
            if (unit.strings.view(mod.functions[i].name) == "cse_kernel") {
                fnIdx = i;
                foundKernel = true;
                break;
            }
        }
        ASSERT_TRUE(foundKernel);
        const Stria::SpirvEmitResult cppSpv = Stria::emitKernelSpirv(mod, fnIdx, unit.sema, unit.strings);
        ASSERT_TRUE(cppSpv.ok) << cppSpv.error;

        const auto kernelPath = guard.path() / "cse_kernel.stria";
        const auto emittedCPath = guard.path() / "cse_kernel.c";
        ASSERT_TRUE(StriaTest::writeTextFile(kernelPath, kCseKernelSrc));
        const ProcResult emitRes =
            runCommand({selfHostBin.string(), "emit-c", kernelPath.string(), "-o", emittedCPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;

        std::string emittedCSrc;
        ASSERT_TRUE(StriaSelfHost::readFileBytes(emittedCPath, emittedCSrc));
        std::vector<uint32_t> selfHostWords;
        ASSERT_TRUE(extractSpirvWordsFromGeneratedC(emittedCSrc, selfHostWords));
        EXPECT_EQ(selfHostWords, cppSpv.words) << "C++ and self-hosted SPIR-V CSE/DCE output diverged";
        ASSERT_NO_FATAL_FAILURE(validateSpirvWithVulkan12(selfHostWords, "selfhost_cse_dce_kernel"));
    }

    // 2. Verify 3-generation byte-for-byte native self-host fixed point under empty PATH.
    const auto native1 = guard.path() / "stria_native1";
    const auto native2 = guard.path() / "stria_native2";
    const auto native3 = guard.path() / "stria_native3";

    const ProcResult b1 = runCommand({selfHostBin.string(), "build-native", projDir.string(), "-o", native1.string()});
    ASSERT_EQ(b1.exitCode, 0) << b1.stderrText;
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult b2 = runCommand({native1.string(), "build-native", projDir.string(), "-o", native2.string()});
        ASSERT_EQ(b2.exitCode, 0) << b2.stderrText;
        const ProcResult b3 = runCommand({native2.string(), "build-native", projDir.string(), "-o", native3.string()});
        ASSERT_EQ(b3.exitCode, 0) << b3.stderrText;
    }

    std::string bytes1;
    std::string bytes2;
    std::string bytes3;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(native1, bytes1));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(native2, bytes2));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(native3, bytes3));
    EXPECT_EQ(bytes1, bytes2) << "native1 != native2";
    EXPECT_EQ(bytes2, bytes3) << "native2 != native3";

    // 3. Verify compact code size on a fixed probe using shared division, narrowing, and bounds stubs.
    constexpr std::string_view kCompactProbeSrc = R"(
module compact_probe

fn work(a: i64, b: i64, c: i32, d: i32, s: view [i64]) -> i64 {
    var acc: i64 = (a / b) +% (a % b) +% i64.from(c / d) +% i64.from(c % d)
    let x8: u8 = 10u8 + 20u8
    let y16: i16 = 100i16 + 200i16
    for i in 0usize..Slice.len(s) {
        acc = acc +% s[i]
    }
    acc +% i64.from(x8) +% i64.from(y16)
}

fn main() -> i32 {
    let arr: [i64; 4] = [1i64, 2i64, 3i64, 4i64]
    let v = work(100i64, 7i64, 55i32, 6i32, Slice.as_view(arr))
    if v != 0i64 { 0 } else { 1 }
}
)";
    const auto probePath = guard.path() / "compact_probe.stria";
    const auto probeBin = guard.path() / "compact_probe_native";
    ASSERT_TRUE(StriaTest::writeTextFile(probePath, kCompactProbeSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bProbe =
            runCommand({native2.string(), "build-native", probePath.string(), "-o", probeBin.string()});
        ASSERT_EQ(bProbe.exitCode, 0) << bProbe.stderrText;
    }
    std::string probeBytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(probeBin, probeBytes));
    EXPECT_LT(probeBytes.size(), 65536U) << "fixed native probe exceeded 64 KiB code-size budget";
    EXPECT_EQ(runCommand({probeBin.string()}).exitCode, 0);

    // 4. Verify self-host backend/c/emit.stria NODE_TRY_EXPR ('?') forwarding and TGT_ATOMIC_OP parity.
    constexpr std::string_view kEmitCTryAtomicSrc = R"(
module try_atomic_test

struct ErrA { code: i32 }
struct ErrB { code: i32 }

fn fail_a(x: i32) -> i32 fails ErrA {
    if x < 0 { fail ErrA.{ code: 11 } }
    x + 10
}

fn forward_same(x: i32) -> i32 fails ErrA {
    let v = fail_a(x)?
    v * 2
}

fn forward_widen(x: i32) -> i32 fails ErrA | ErrB {
    if x == 99 { fail ErrB.{ code: 22 } }
    let v = forward_same(x)?
    v + 1
}

fn main() -> i32 {
    let ok = forward_widen(5) catch |_| { -1 }
    let ea_same = forward_same(-3) catch |e| { e.code }
    let ea = forward_widen(-3) catch |_| { -2 }
    let eb = forward_widen(99) catch |_| { -3 }

    let atom = Atomic.[u64].new(100u64)
    let p1 = Atomic.fetch_add(atom, 25u64, .acq_rel)
    let p2 = Atomic.fetch_sub(atom, 5u64, .seq_cst)
    let cur1 = Atomic.load(atom, .acquire)
    let sw = Atomic.swap(atom, 200u64, .acq_rel)
    Atomic.store(atom, 300u64, .release)
    let ok_cas = Atomic.compare_exchange(atom, 300u64, 420u64, .acq_rel, .acquire)
    let bad_cas = Atomic.compare_exchange(atom, 111u64, 999u64, .seq_cst, .relaxed)
    let fin = Atomic.load(atom, .relaxed)

    io.println(ok)
    io.println(ea_same)
    io.println(ea)
    io.println(eb)
    io.println(p1)
    io.println(p2)
    io.println(cur1)
    io.println(sw)
    io.println(if ok_cas { 1 } else { 0 })
    io.println(if bad_cas { 1 } else { 0 })
    io.println(fin)
    0
}
)";
    const auto tryAtomicPath = guard.path() / "try_atomic.stria";
    const auto tryAtomicCppC = guard.path() / "try_atomic_cpp.c";
    const auto tryAtomicShC = guard.path() / "try_atomic_sh.c";
    const auto tryAtomicCppBin = guard.path() / "try_atomic_cpp_bin";
    const auto tryAtomicShBin = guard.path() / "try_atomic_sh_bin";
    ASSERT_TRUE(StriaTest::writeTextFile(tryAtomicPath, kEmitCTryAtomicSrc));

    ASSERT_EQ(runCommand({STRIA_BIN_PATH, "emit-c", tryAtomicPath.string(), "-o", tryAtomicCppC.string()}).exitCode, 0);
    const ProcResult shEmit =
        runCommand({selfHostBin.string(), "emit-c", tryAtomicPath.string(), "-o", tryAtomicShC.string()});
    ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;

    std::string tryAtomicShCSrc;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(tryAtomicShC, tryAtomicShCSrc));
    EXPECT_FALSE(hasBrokenZeroErrorResultType(tryAtomicShCSrc)) << "broken stria_res_<ok>_0 emitted";
    EXPECT_NE(tryAtomicShCSrc.find("#include <stdatomic.h>"), std::string::npos);

    std::string cErr1;
    std::string cErr2;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(tryAtomicCppC, compilers[0], tryAtomicCppBin, cErr1)) << cErr1;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(tryAtomicShC, compilers[0], tryAtomicShBin, cErr2)) << cErr2;

    const ProcResult runTryCpp = runCommand({tryAtomicCppBin.string()});
    const ProcResult runTrySh = runCommand({tryAtomicShBin.string()});
    EXPECT_EQ(runTryCpp.exitCode, 0);
    EXPECT_EQ(runTrySh.exitCode, 0);
    EXPECT_EQ(runTrySh.stdoutText, runTryCpp.stdoutText);

    // 5. Compare C11 -O2 and standalone native ELF64 across optimizer and soundness regressions.
    constexpr std::string_view kTortureSrc = R"(
module native_torture

struct Pair[T] {
    first: T,
    second: T,
}

struct BigBlock {
    a: i64,
    b: i64,
    c: i64,
    d: i64,
    e: i64,
}

enum TagVal {
    Empty,
    Num(i64),
    PairNum(i64, i64),
}

enum DropBox {
    Empty,
    Held(String, i64),
}

table Entity {
    hp: i64,
    score: f64,
    bonus: i64,
}

fn rotl64(x: u64, k: u64) -> u64 {
    let s = k & 63u64
    if s == 0u64 { return x }
    (x << s) | (x >> (64u64 - s))
}

fn clamp_i64(v: i64, lo: i64, hi: i64) -> i64 {
    if v < lo { return lo }
    if v > hi { return hi }
    v
}

fn mix64(a: u64, b: u64) -> u64 {
    let t = (a ^ b) *% 0x9E3779B97F4A7C15u64
    t ^ (t >> 30u64)
}

// Leaf helper defined before its callers with block expressions nested inside binary, unary, and call nodes.
fn leaf_nested_blocks(a: i64) -> i64 {
    let p = ({
        let t = a + 1i64
        t
    }) * 2i64
    let q = -({
        let u = a + 3i64
        u
    })
    let r = i64.trunc(u64.from({
        let v = a + 5i64
        v
    }))
    p + q + r
}

fn side_bump(inout counter: i64, delta: i64) -> i64 {
    counter = counter + delta
    counter
}

fn consume_big_and_tag(b: BigBlock, tag: i64) -> i64 {
    b.a + b.b + b.c + b.d + b.e + tag
}

fn test_inlining_and_arg_order() -> i64 {
    let r1 = rotl64(rotl64(0x0123456789ABCDEFu64, 7u64), 13u64)
    let r2 = rotl64(0x0123456789ABCDEFu64, 20u64)
    assert(r1 == r2)
    assert(rotl64(0xDEADBEEFu64, 0u64) == 0xDEADBEEFu64)
    assert(clamp_i64(-10i64, 0i64, 100i64) == 0i64)
    assert(clamp_i64(250i64, 0i64, 100i64) == 100i64)
    assert(clamp_i64(42i64, 0i64, 100i64) == 42i64)
    var c: i64 = 1i64
    // Evaluate arguments strictly left-to-right before the inlined callee body runs.
    let res = clamp_i64(side_bump(inout c, 5i64), side_bump(inout c, 10i64), side_bump(inout c, 20i64))
    // Counter c becomes 6, then 16, then 36, so clamp(6, 16, 36) returns 16 and final c equals 36.
    let n1 = leaf_nested_blocks(10i64)
    let n2 = leaf_nested_blocks(25i64)
    (res * 100i64) + c + n1 + n2 + i64.trunc(mix64(r1, r2) & 0xFFFFu64)
}

fn non_inline_sink(x: u64) -> u64 {
    var acc = x
    for i in 0u64..4u64 {
        acc = (acc *% 3u64) +% (i ^ 5u64)
    }
    acc
}

fn test_gp_high_pressure_callfree(seed: u64) -> u64 {
    var r0: u64 = seed +% 1u64
    var r1: u64 = seed +% 2u64
    var r2: u64 = seed +% 3u64
    var r3: u64 = seed +% 4u64
    var r4: u64 = seed +% 5u64
    var r5: u64 = seed +% 6u64
    var r6: u64 = seed +% 7u64
    var r7: u64 = seed +% 8u64
    var r8: u64 = seed +% 9u64
    var r9: u64 = seed +% 10u64
    var r10: u64 = seed +% 11u64
    var r11: u64 = seed +% 12u64
    var r12: u64 = seed +% 13u64
    var r13: u64 = seed +% 14u64
    for i in 0u64..32u64 {
        r0 = (r0 +% r1) ^ (i << 1u64)
        r1 = (r1 +% r2) ^ r3
        r2 = (r2 +% r4) ^ r5
        r3 = (r3 +% r6) ^ r7
        r4 = (r4 +% r8) ^ r9
        r5 = (r5 +% r10) ^ r11
        r6 = (r6 +% r12) ^ r13
        r7 = (r7 +% r0) ^ (i +% 7u64)
        r8 = (r8 +% r1) ^ r2
        r9 = (r9 +% r3) ^ r4
        r10 = (r10 +% r5) ^ r6
        r11 = (r11 +% r7) ^ r8
        r12 = (r12 +% r9) ^ r10
        r13 = (r13 +% r11) ^ r12
    }
    r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7 ^ r8 ^ r9 ^ r10 ^ r11 ^ r12 ^ r13
}

fn test_gp_high_pressure_with_calls(seed: u64) -> u64 {
    var r0: u64 = seed +% 1u64
    var r1: u64 = seed +% 2u64
    var r2: u64 = seed +% 3u64
    var r3: u64 = seed +% 4u64
    var r4: u64 = seed +% 5u64
    var r5: u64 = seed +% 6u64
    var r6: u64 = seed +% 7u64
    var r7: u64 = seed +% 8u64
    var r8: u64 = seed +% 9u64
    var r9: u64 = seed +% 10u64
    var r10: u64 = seed +% 11u64
    var r11: u64 = seed +% 12u64
    var r12: u64 = seed +% 13u64
    for i in 0u64..8u64 {
        let s = non_inline_sink(r0 +% i)
        r0 = r0 +% s
        r1 = r1 ^ r2
        r2 = r2 +% r3
        r3 = r3 ^ r4
        r4 = r4 +% r5
        r5 = r5 ^ r6
        r6 = r6 +% r7
        r7 = r7 ^ r8
        r8 = r8 +% r9
        r9 = r9 ^ r10
        r10 = r10 +% r11
        r11 = r11 ^ r12
        r12 = r12 +% r0
    }
    r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7 ^ r8 ^ r9 ^ r10 ^ r11 ^ r12
}

fn test_xmm_high_pressure_callfree(xs: view [f64], ys: view [f64]) -> i64 {
    var f0: f64 = 1.0
    var f1: f64 = 2.0
    var f2: f64 = 3.0
    var f3: f64 = 4.0
    var f4: f64 = 5.0
    var f5: f64 = 6.0
    var f6: f64 = 7.0
    var f7: f64 = 8.0
    var f8: f64 = 9.0
    var f9: f64 = 10.0
    var f10: f64 = 11.0
    var f11: f64 = 12.0
    var f12: f64 = 13.0
    var f13: f64 = 14.0
    for i in 0usize..Slice.len(xs) {
        let xv = xs[i]
        let yv = ys[i]
        f0 = f0 + xv
        f1 = f1 + yv
        f2 = f2 + (xv * 0.5)
        f3 = f3 + (yv * 0.25)
        f4 = f4 + (f0 * 0.01)
        f5 = f5 + (f1 * 0.01)
        f6 = f6 + (f2 * 0.01)
        f7 = f7 + (f3 * 0.01)
        f8 = f8 + f64.min(xv, yv)
        f9 = f9 + f64.max(xv, yv)
        f10 = f10 + f64.sqrt(xv + 1.0)
        f11 = f11 + (xv - yv)
        f12 = f12 + (f4 - f5)
        f13 = f13 + (f6 + f7)
    }
    let sum = f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + f8 + f9 + f10 + f11 + f12 + f13
    f64.to_i64_sat(sum * 100.0)
}

fn test_simd_u8x16_pressure() -> u64 {
    var v0 = u8x16.splat(10u8)
    var v1 = u8x16.splat(20u8)
    var v2 = u8x16.splat(30u8)
    var v3 = u8x16.splat(40u8)
    var v4 = u8x16.splat(50u8)
    var v5 = u8x16.splat(60u8)
    var v6 = u8x16.splat(70u8)
    var v7 = u8x16.splat(80u8)
    var v8 = u8x16.splat(200u8)
    var v9 = u8x16.splat(240u8)
    var v10 = u8x16.splat(15u8)
    var v11 = u8x16.splat(25u8)
    var v12 = u8x16.splat(35u8)
    for _ in 0u32..5u32 {
        v0 = v0 +| v10
        v1 = v1 +| v11
        v2 = v2 -| v12
        v3 = v3 +% v0
        v4 = v4 -% v1
        v5 = vec.min(v5 +| v2, v8)
        v6 = vec.max(v6 -| v10, v11)
        v7 = v7 +| v8
        v8 = v8 +| v9
        v9 = v9 -| v7
        v10 = v10 +% v12
        v11 = v11 +% v3
        v12 = v12 -% v4
    }
    let total = u64.from(vec.sum(v0)) +% u64.from(vec.sum(v1)) +% u64.from(vec.sum(v2)) +% u64.from(vec.sum(v3)) +%
        u64.from(vec.sum(v4)) +% u64.from(vec.sum(v5)) +% u64.from(vec.sum(v6)) +% u64.from(vec.sum(v7)) +%
        u64.from(vec.sum(v8)) +% u64.from(vec.sum(v9)) +% u64.from(vec.sum(v10)) +% u64.from(vec.sum(v11)) +% u64.from(vec.sum(v12))
    total
}

fn test_caller_saved_clobber_barriers(seed: i64) -> i64 needs Alloc {
    // Keep 9 GP locals and 6 XMM locals live across bitcast, aggregate literals, match drops, destructuring, defer, and big-arg calls.
    var g0: i64 = seed + 1i64
    var g1: i64 = seed + 2i64
    var g2: i64 = seed + 3i64
    var g3: i64 = seed + 4i64
    var g4: i64 = seed + 5i64
    var g5: i64 = seed + 6i64
    var g6: i64 = seed + 7i64
    var g7: i64 = seed + 8i64
    var g8: i64 = seed + 9i64
    var x0: f64 = 1.5
    var x1: f64 = 2.5
    var x2: f64 = 3.5
    var x3: f64 = 4.5
    var x4: f64 = 5.5
    var x5: f64 = 6.5

    // Bitcast across live caller-saved GP and XMM locals.
    let bits: u64 = bitcast.[u64](x3 + x4)
    let back: f64 = bitcast.[f64](bits)
    x5 = x5 + back

    // Aggregate literal (>32B struct) and call with aggregate argument followed by a live local.
    let blk = BigBlock.{ a: g0, b: g1, c: g2, d: g3, e: g4 }
    let call_val = consume_big_and_tag(blk, g7 + g8)

    // Multi-field tuple destructuring into live locals.
    let tup = (g0 + 10i64, g1 + 20i64, g2 + 30i64, g3 + 40i64, g4 + 50i64, g5 + 60i64, g6 + 70i64, g7 + 80i64)
    let (d0, d1, d2, d3, d4, d5, d6, d7) = tup
    let dsum = d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7

    // Match on droppable Option[String] and enum DropBox while caller-saved locals stay live.
    let opt_s: Option[String] = Option.[String].Some(String.from_str("hello"))
    let m1 = match opt_s {
        .Some(s) => i64.trunc(String.len(s)) + g5 + g6,
        .None => 0i64,
    }
    let db = DropBox.Held(String.from_str("world"), g8)
    let m2 = match db {
        .Empty => 0i64,
        .Held(s, n) => i64.trunc(String.len(s)) + n + g7,
    }

    // Interleaved defer and droppable String inside an inner block.
    var defer_acc: i64 = 0i64
    {
        defer { defer_acc = defer_acc + g6 + g7 + g8 }
        let temp_s = String.from_str("cleanup_before_defer")
        defer_acc = defer_acc + i64.trunc(String.len(temp_s))
    }

    let gsum = g0 + g1 + g2 + g3 + g4 + g5 + g6 + g7 + g8
    let xsum = f64.to_i64_sat((x0 + x1 + x2 + x3 + x4 + x5) * 10.0)
    call_val + dsum + m1 + m2 + defer_acc + gsum + xsum
}

fn test_rotated_loop_edge_cases() -> i64 {
    var acc: i64 = 0i64
    for i in 5i64..5i64 {
        acc = acc + 1000i64 + i
    }
    for i in 10i64..2i64 {
        acc = acc + 2000i64 + i
    }
    for i in -2i64..-5i64 {
        acc = acc + 3000i64 + i
    }
    for i in 5usize..2usize {
        acc = acc + 4000i64 + i64.trunc(i)
    }
    // Test continue and break inside a rotated counted loop.
    for k in 0i64..20i64 {
        if (k % 2i64) == 0i64 { continue }
        if k > 11i64 { break }
        acc = acc + k
    }
    // Odd numbers 1 + 3 + 5 + 7 + 9 + 11 == 36.
    acc
}

fn test_adversarial_arithmetic() -> i64 {
    let su_max: u8 = 250u8 +| 20u8
    let su_min: u8 = 5u8 -| 20u8
    let si_max: i8 = 120i8 +| 50i8
    let si_min: i8 = -120i8 -| 50i8
    let wu: u32 = 0xFFFFFFFFu32 +% 5u32
    let ws: i32 = -2147483648i32 -% 1i32
    let wm: i32 = 0x40000001i32 *% 4i32
    let d1: i64 = -100i64 / 7i64
    let m1: i64 = -100i64 % 7i64
    let d2: i32 = -100i32 / -9i32
    let m2: i32 = -100i32 % -9i32
    let d3: u64 = 1000000u64 / 16u64
    let m3: u64 = 1000003u64 % 16u64
    let d4: u32 = 999u32 / 13u32
    let m4: u32 = 999u32 % 13u32
    let s1: i64 = -64i64 >> 3i64
    let s2: u64 = 0x8000000000000000u64 >> 60u64
    let b8: u8 = 100u8 + 50u8
    let b16: i16 = -20000i16 + 5000i16
    i64.from(su_max) +% i64.from(su_min) +% i64.from(si_max) +% i64.from(si_min) +%
        i64.from(wu) +% i64.from(ws) +% i64.from(wm) +% d1 +% m1 +% i64.from(d2) +% i64.from(m2) +%
        bitcast.[i64](d3) +% bitcast.[i64](m3) +% i64.from(d4) +% i64.from(m4) +%
        s1 +% bitcast.[i64](s2) +% i64.from(b8) +% i64.from(b16)
}

fn test_bce_hot_slice_and_array(s: view [i64]) -> i64 {
    var arr: [i64; 8] = [1i64, 2i64, 3i64, 4i64, 5i64, 6i64, 7i64, 8i64]
    var acc: i64 = 0i64
    for i in 0usize..Slice.len(s) {
        acc = acc +% s[i]
    }
    for j in 0usize..8usize {
        acc = acc +% arr[j]
    }
    acc = acc +% arr[3usize]
    acc
}

fn test_generics_enums_tables() -> i64 needs Alloc {
    let p = Pair.[i64].{ first: 17i64, second: 25i64 }
    let tv = TagVal.PairNum(p.first, p.second)
    var acc: i64 = match tv {
        .Empty => 0i64,
        .Num(v) => v,
        .PairNum(a, b) => (a * 10i64) + b,
    }
    var k0: i64 = 1i64
    var k1: i64 = 2i64
    var k2: i64 = 3i64
    var k3: i64 = 4i64
    var k4: i64 = 5i64
    var k5: i64 = 6i64
    var tbl = Entity.new(4usize)
    let _ = Table.insert(inout tbl, Entity.{ hp: 10i64, score: 1.5, bonus: 3i64 })
    let _ = Table.insert(inout tbl, Entity.{ hp: 20i64, score: 2.5, bonus: 6i64 })
    let _ = Table.insert(inout tbl, Entity.{ hp: 30i64, score: 3.5, bonus: 9i64 })
    Table.each(in tbl.col.hp, in tbl.col.score, in tbl.col.bonus, |_, hp, score, bonus| {
        acc = acc + hp + bonus + f64.to_i64_sat(score * 10.0) + k0 + k1 + k2 + k3 + k4 + k5
    })
    acc
}

fn main() -> i32 needs Alloc {
    var xs = Vec.[f64].with_capacity(16usize)
    var ys = Vec.[f64].with_capacity(16usize)
    var ints = Vec.[i64].with_capacity(16usize)
    for i in 0usize..16usize {
        Vec.push(inout xs, f64.from(i) * 1.25 + 0.5)
        Vec.push(inout ys, f64.from(i) * 0.75 + 1.0)
        Vec.push(inout ints, i64.trunc(i) * 3i64 - 5i64)
    }
    io.println(test_inlining_and_arg_order())
    io.println(test_gp_high_pressure_callfree(42u64))
    io.println(test_gp_high_pressure_with_calls(99u64))
    io.println(test_xmm_high_pressure_callfree(Vec.as_slice(xs), Vec.as_slice(ys)))
    io.println(test_simd_u8x16_pressure())
    io.println(test_caller_saved_clobber_barriers(13i64))
    io.println(test_rotated_loop_edge_cases())
    io.println(test_adversarial_arithmetic())
    io.println(test_bce_hot_slice_and_array(Vec.as_slice(ints)))
    io.println(test_generics_enums_tables())
    0
}
)";

    const auto torturePath = guard.path() / "torture.stria";
    const auto tortureC = guard.path() / "torture.c";
    const auto tortureCBin = guard.path() / "torture_c";
    const auto tortureNativeBin = guard.path() / "torture_native";
    ASSERT_TRUE(StriaTest::writeTextFile(torturePath, kTortureSrc));

    const ProcResult emitC = runCommand({STRIA_BIN_PATH, "emit-c", torturePath.string(), "-o", tortureC.string()});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string cErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(tortureC, compilers[0], tortureCBin, cErr)) << cErr;
    const ProcResult runC = runCommand({tortureCBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;

    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult buildNative =
            runCommand({native2.string(), "build-native", torturePath.string(), "-o", tortureNativeBin.string()});
        ASSERT_EQ(buildNative.exitCode, 0) << buildNative.stderrText;
    }
    const ProcResult runNative = runCommand({tortureNativeBin.string()});
    EXPECT_EQ(runNative.exitCode, runC.exitCode) << "stderr:\n" << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, runC.stdoutText);

    // 5b. Verify XMM 2-address assignment preserves left-to-right evaluation on self-mutating RHS.
    constexpr std::string_view kXmmSelfMutSrc = R"(
module xmm_self_mut

fn main() -> i32 {
    var x: f64 = 3.0
    var y: f64 = 5.0
    var z: f64 = 7.0
    x = x + {
        x = 10.0
        1.0
    }
    y = y - {
        y = 50.0
        2.0
    }
    z = z * {
        z = 100.0
        3.0
    }
    io.println(f64.to_i64_sat((x + y + z) * 100.0))
    0
}
)";
    const auto xmmMutPath = guard.path() / "xmm_self_mut.stria";
    const auto xmmMutBin = guard.path() / "xmm_self_mut_native";
    ASSERT_TRUE(StriaTest::writeTextFile(xmmMutPath, kXmmSelfMutSrc));
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bXmm =
            runCommand({native2.string(), "build-native", xmmMutPath.string(), "-o", xmmMutBin.string()});
        ASSERT_EQ(bXmm.exitCode, 0) << bXmm.stderrText;
    }
    const ProcResult runXmmMut = runCommand({xmmMutBin.string()});
    EXPECT_EQ(runXmmMut.exitCode, 0) << runXmmMut.stderrText;
    EXPECT_EQ(runXmmMut.stdoutText, "2800\n");

    // 6. Verify out-of-bounds indices still trap for offset indexing and mutated Vec lengths.
    expectNativeTrapProgram(native2, guard.path(), "oob_offset", R"(
module oob_offset
fn main() -> i32 {
    let arr: [i64; 4] = [1i64, 2i64, 3i64, 4i64]
    var sum: i64 = 0i64
    for i in 0usize..4usize {
        sum = sum + arr[i + 1usize]
    }
    i32.trunc(sum)
}
)");

    expectNativeTrapProgram(native2, guard.path(), "oob_mut_vec", R"(
module oob_mut_vec
fn main() -> i32 needs Alloc {
    var v = Vec.[i64].with_capacity(4usize)
    Vec.push(inout v, 10i64)
    Vec.push(inout v, 20i64)
    Vec.push(inout v, 30i64)
    var sum: i64 = 0i64
    for i in 0usize..Vec.len(v) {
        let _ = Vec.pop(inout v)
        sum = sum + v[i]
    }
    i32.trunc(sum)
}
)");

    // 7. Verify shared division and narrowing overflow stubs trap cleanly.
    expectNativeTrapProgram(native2, guard.path(), "trap_idiv64_min", R"(
module trap_idiv64_min
fn div64(a: i64, b: i64) -> i64 { a / b }
fn main() -> i32 {
    let min_val: i64 = -9223372036854775807i64 - 1i64
    let r = div64(min_val, -1i64)
    i32.trunc(r)
}
)");

    expectNativeTrapProgram(native2, guard.path(), "trap_idiv64_zero", R"(
module trap_idiv64_zero
fn div64(a: i64, b: i64) -> i64 { a / b }
fn main() -> i32 {
    let r = div64(42i64, 0i64)
    i32.trunc(r)
}
)");

    expectNativeTrapProgram(native2, guard.path(), "trap_idiv32_min", R"(
module trap_idiv32_min
fn div32(a: i32, b: i32) -> i32 { a / b }
fn main() -> i32 {
    let min_val: i32 = -2147483647i32 - 1i32
    div32(min_val, -1i32)
}
)");

    expectNativeTrapProgram(native2, guard.path(), "trap_check_i8", R"(
module trap_check_i8
fn add_i8(a: i8, b: i8) -> i8 { a + b }
fn main() -> i32 { i32.from(add_i8(120i8, 20i8)) }
)");

    expectNativeTrapProgram(native2, guard.path(), "trap_check_u8", R"(
module trap_check_u8
fn add_u8(a: u8, b: u8) -> u8 { a + b }
fn main() -> i32 { i32.from(add_u8(250u8, 20u8)) }
)");

    expectNativeTrapProgram(native2, guard.path(), "trap_check_i16", R"(
module trap_check_i16
fn add_i16(a: i16, b: i16) -> i16 { a + b }
fn main() -> i32 { i32.from(add_i16(30000i16, 10000i16)) }
)");

    expectNativeTrapProgram(native2, guard.path(), "trap_check_u16", R"(
module trap_check_u16
fn add_u16(a: u16, b: u16) -> u16 { a + b }
fn main() -> i32 { i32.from(add_u16(60000u16, 10000u16)) }
)");
}

#endif

} // namespace NativeTortureDetail
