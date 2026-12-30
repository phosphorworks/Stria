// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Lexer.h"
#include "McpServer.h"
#include "ModuleGraph.h"
#include "Parser.h"
#include "Query.h"
#include "Rvsdg.h"
#include "Sema.h"
#include "Source.h"
#include "SpirvEmit.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

struct KernelCheckedUnit
{
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    Stria::NodeId root = Stria::kInvalidNode;
    Stria::SemaResult sema;

    bool hasCode(std::string_view code) const
    {
        for (const auto& d : diags.diagnostics()) {
            if (d.code == code) {
                return true;
            }
        }
        return false;
    }
};

KernelCheckedUnit checkKernelRvsdgSource(std::string_view code)
{
    KernelCheckedUnit u;
    const auto fid = u.sources.addFile("<test>", std::string(code));
    const auto tokens = Stria::lexFile(fid, u.sources, u.strings, u.diags);
    u.root = Stria::parseFile(tokens, u.sources, u.strings, u.ast, u.diags);
    if (!u.diags.hasErrors()) {
        u.sema = Stria::checkModule(u.ast, u.root, u.strings, u.diags);
    }
    return u;
}

std::string compileAndRunKernelC(const KernelCheckedUnit& u, const char* tmpPrefix, bool useAsan,
                                 bool expectNonZeroExit = false, std::string* emittedCOut = nullptr)
{
    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
    if (emittedCOut != nullptr) {
        *emittedCOut = cSrc;
    }
    EXPECT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);
    if (emitDiags.hasErrors()) {
        return {};
    }

    const auto tmpDir = StriaTest::makeUniqueTempDir(tmpPrefix);
    EXPECT_FALSE(tmpDir.empty());
    if (tmpDir.empty()) {
        return {};
    }
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cPath = tmpDir / "prog.c";
    EXPECT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    EXPECT_FALSE(compilers.empty());
    std::string lastStdout;
    size_t ccIdx = 0;
    for (const auto& cc : compilers) {
        const auto binPath =
            tmpDir / ("prog_" + std::filesystem::path(cc).filename().string() + "_" + std::to_string(ccIdx++));
        std::vector<std::string> cmd = {cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"};
        if (useAsan) {
            cmd.emplace_back("-fsanitize=address,undefined");
            cmd.emplace_back("-fno-omit-frame-pointer");
        }
        cmd.push_back(cPath.string());
        cmd.emplace_back("-o");
        cmd.push_back(binPath.string());
        cmd.emplace_back("-lm");

        const auto buildRes = StriaTest::runCommand(cmd);
        EXPECT_EQ(buildRes.exitCode, 0) << "compiler=" << cc << "\nstderr:\n"
                                        << buildRes.stderrText << "\nC source:\n"
                                        << cSrc;
        if (buildRes.exitCode != 0) {
            continue;
        }
        const auto runRes = StriaTest::runCommand({binPath.string()});
        if (expectNonZeroExit) {
            EXPECT_NE(runRes.exitCode, 0) << "compiler=" << cc << "\nstdout:\n"
                                          << runRes.stdoutText << "\nstderr:\n"
                                          << runRes.stderrText;
        } else {
            EXPECT_EQ(runRes.exitCode, 0) << "compiler=" << cc << "\nstdout:\n"
                                          << runRes.stdoutText << "\nstderr:\n"
                                          << runRes.stderrText;
        }
        lastStdout = runRes.stdoutText;
    }
    return lastStdout;
}

void validateKernelSpirvWords(const std::vector<uint32_t>& words, const char* label)
{
    ASSERT_GE(words.size(), 5U) << label;
    EXPECT_EQ(words[0], 0x07230203U) << label; // SPIR-V magic number.
    EXPECT_EQ(words[1], 0x00010500U) << label; // SPIR-V 1.5.
    EXPECT_GT(words[3], 1U) << label; // Valid ID bound.
    EXPECT_EQ(words[4], 0U) << label; // Schema 0.

    if (!StriaTest::hasExecutableInPath("spirv-val")) {
        return;
    }
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_spv_val");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto spvPath = tmpDir / "shader.spv";
    {
        std::ofstream out(spvPath, std::ios::binary);
        out.write(reinterpret_cast<const char*>(words.data()),
                  static_cast<std::streamsize>(words.size() * sizeof(uint32_t)));
        ASSERT_TRUE(out.good());
    }
    const auto valRes = StriaTest::runCommand({"spirv-val", "--target-env", "vulkan1.2", spvPath.string()});
    if (valRes.exitCode != 0 && StriaTest::hasExecutableInPath("spirv-dis")) {
        const auto disRes = StriaTest::runCommand({"spirv-dis", spvPath.string()});
        ADD_FAILURE() << "spirv-val failed for " << label << "\nstderr:\n"
                      << valRes.stderrText << "\ndisassembly:\n"
                      << disRes.stdoutText;
    } else {
        EXPECT_EQ(valRes.exitCode, 0) << label << "\nstderr:\n" << valRes.stderrText;
    }
}

TEST(KernelRvsdgTest, RvsdgGvnCseConstFoldBceAndQueryIr)
{
    constexpr std::string_view kSrc = R"(
module rvsdg_demo

fn compute_cse_and_fold(a: i32, b: i32) -> i32 {
    let k1 = 10 +% 20
    let k2 = k1 *% 3
    let dead_val = a +% 999
    let x = a +% b
    let y = b +% a
    return (x +% y) +% k2
}

fn sum_slice_bce(buf: view [i32]) -> i32 {
    var acc: i32 = 0
    for i in 0..Slice.len(buf) {
        acc = acc +% buf[i]
    }
    return acc
}

fn sum_dominated_n(buf: view [i32], n: usize) -> i32 {
    if n <= Slice.len(buf) {
        var acc: i32 = 0
        for i in 0..n {
            acc = acc +% buf[i]
        }
        return acc
    }
    return 0
}

fn sum_early_exit(buf: view [i32], n: usize) -> i32 {
    if n > Slice.len(buf) {
        return 0
    }
    var acc: i32 = 0
    for i in 0..n {
        acc = acc +% buf[i]
    }
    return acc
}

fn guarded_index(buf: view [i32], idx: usize) -> i32 {
    if idx < Slice.len(buf) {
        return buf[idx]
    }
    return -1
}

fn sum_array_bce(arr: [i32; 4]) -> i32 {
    var acc: i32 = arr[2]
    for i in 0usize..4usize {
        acc = acc +% arr[i]
    }
    return acc
}

fn main() {
    let arr: [i32; 4] = [3, 5, 7, 11]
    let s = Slice.as_view(arr)
    assert(compute_cse_and_fold(4, 6) == 110)
    assert(sum_slice_bce(s) == 26)
    assert(sum_dominated_n(s, 3usize) == 15)
    assert(sum_dominated_n(s, 10usize) == 0)
    assert(sum_early_exit(s, 2usize) == 8)
    assert(sum_early_exit(s, 9usize) == 0)
    assert(guarded_index(s, 1usize) == 5)
    assert(guarded_index(s, 9usize) == -1)
    assert(sum_array_bce(arr) == 33)
}
)";

    const auto u = checkKernelRvsdgSource(kSrc);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    EXPECT_GE(mod.totalConstFolded, 2U);
    EXPECT_GE(mod.totalCseEliminated, 1U);
    EXPECT_GE(mod.totalBceEliminated, 6U);
    EXPECT_GE(mod.totalDceEliminated, 1U);

    // Check per-function optimization counters.
    auto findFn = [&](std::string_view name) -> const Stria::RvsdgFunction* {
        for (const auto& rf : mod.functions) {
            if (u.strings.view(rf.name) == name) {
                return &rf;
            }
        }
        return nullptr;
    };
    const auto* fFold = findFn("compute_cse_and_fold");
    ASSERT_NE(fFold, nullptr);
    EXPECT_GE(fFold->constFolded, 2U);
    EXPECT_GE(fFold->cseEliminated, 1U);
    EXPECT_GE(fFold->dceEliminated, 1U);

    for (const char* bceFn : {"sum_slice_bce", "sum_dominated_n", "sum_early_exit", "guarded_index", "sum_array_bce"}) {
        const auto* rf = findFn(bceFn);
        EXPECT_NE(rf, nullptr) << bceFn;
        if (rf != nullptr) {
            EXPECT_GE(rf->bceEliminated, 1U) << bceFn;
        }
    }

    // Verify emitted C11 omits bounds checks in proven loops and executes cleanly under strict C11 + ASan.
    std::string emittedC;
    (void)compileAndRunKernelC(u, "stria_rvsdg_bce", /*useAsan=*/true, /*expectNonZeroExit=*/false, &emittedC);
    const std::string sumSig = "sum_slice_bce(";
    size_t sumPos = emittedC.find(sumSig);
    while (sumPos != std::string::npos) {
        const size_t lineEnd = emittedC.find('\n', sumPos);
        if (lineEnd != std::string::npos && lineEnd >= 2U && emittedC.substr(lineEnd - 2U, 2U) == " {") {
            break;
        }
        sumPos = emittedC.find(sumSig, sumPos + sumSig.size());
    }
    ASSERT_NE(sumPos, std::string::npos);
    const size_t bodyEnd = emittedC.find("\n}\n", sumPos);
    ASSERT_NE(bodyEnd, std::string::npos);
    const std::string sumBody = emittedC.substr(sumPos, bodyEnd - sumPos);
    EXPECT_NE(sumBody.find(".data["), std::string::npos) << "Missing slice index in sum_slice_bce:\n" << sumBody;
    EXPECT_EQ(sumBody.find("stria_bounds_check"), std::string::npos) << "BCE did not elide bounds check:\n" << sumBody;

    // Verify CLI `stria query ir` and MCP `stria_query_ir`.
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_query_ir");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto srcPath = tmpDir / "rvsdg_demo.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    {
        const auto cliRes =
            StriaTest::runCommand({STRIA_BIN_PATH, "query", "ir", srcPath.string(), "sum_slice_bce", "--json"});
        ASSERT_EQ(cliRes.exitCode, 0) << cliRes.stderrText;

        Stria::JsonValue root;
        std::string parseErr;
        ASSERT_TRUE(Stria::parseJson(cliRes.stdoutText, root, parseErr)) << parseErr << "\n" << cliRes.stdoutText;
        const auto* okVal = root.find("ok");
        ASSERT_NE(okVal, nullptr);
        EXPECT_TRUE(okVal->boolVal);
        const auto* bceVal = root.find("bce_eliminated");
        ASSERT_NE(bceVal, nullptr);
        EXPECT_GE(bceVal->intVal, 1);
        const auto* funcs = root.find("functions");
        ASSERT_NE(funcs, nullptr);
        ASSERT_EQ(funcs->arrVal.size(), 1U);
    }

    // Verify MCP tool `stria_query_ir`.
    std::string req =
        R"({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"stria_query_ir","arguments":{"path":)";
    Stria::appendJsonString(req, srcPath.string());
    req += R"(,"fn_name":"compute_cse_and_fold"}}})";
    const auto mcpResp = Stria::handleMcpRequest(req);
    ASSERT_TRUE(mcpResp.has_value());
    Stria::JsonValue rpc;
    std::string parseErr;
    ASSERT_TRUE(Stria::parseJson(*mcpResp, rpc, parseErr)) << parseErr;
    const auto* resObj = rpc.find("result");
    ASSERT_NE(resObj, nullptr);
    const auto* content = resObj->find("content");
    ASSERT_NE(content, nullptr);
    ASSERT_EQ(content->arrVal.size(), 1U);
    const auto* textVal = content->arrVal[0].find("text");
    ASSERT_NE(textVal, nullptr);
    Stria::JsonValue payload;
    ASSERT_TRUE(Stria::parseJson(textVal->strVal, payload, parseErr)) << parseErr;
    const auto* payloadOk = payload.find("ok");
    ASSERT_NE(payloadOk, nullptr);
    EXPECT_TRUE(payloadOk->boolVal);
    const auto* cseVal = payload.find("cse_eliminated");
    ASSERT_NE(cseVal, nullptr);
    EXPECT_GE(cseVal->intVal, 1);
    const auto* foldVal = payload.find("const_folded");
    ASSERT_NE(foldVal, nullptr);
    EXPECT_GE(foldVal->intVal, 2);
}

TEST(KernelRvsdgTest, UnprovableOutOfBoundsAccessStillTraps)
{
    constexpr std::string_view kSrc = R"(
module oob_trap

fn read_unchecked(buf: view [i32], idx: usize) -> i32 {
    return buf[idx]
}

fn main() {
    let arr: [i32; 3] = [10, 20, 30]
    let s = Slice.as_view(arr)
    let _ = read_unchecked(s, 5usize)
}
)";
    const auto u = checkKernelRvsdgSource(kSrc);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    EXPECT_EQ(mod.totalBceEliminated, 0U);

    (void)compileAndRunKernelC(u, "stria_bce_trap", /*useAsan=*/false, /*expectNonZeroExit=*/true);
}

TEST(KernelRvsdgTest, KernelCpuDispatchExactFpFastGpuOobPushAndSpirvVal)
{
    constexpr std::string_view kSrc = R"(
module kernel_e2e

@flat @layout(std430)
pub struct SaxpyPush {
    alpha: f32,
    beta: f32,
    count: u32,
    pad: u32,
}

@flat @layout(std430)
pub struct Particle {
    pos: vec[f32, 4],
    vel: vec[f32, 4],
}

@compute(wg = (4, 1, 1), fp = .exact)
pub fn saxpy_exact(
    gid: vec[u32, 3],
    push: SaxpyPush,
    xs: view [f32],
    ys: view [f32],
    dst: view mut [f32],
) {
    let i = gid.x
    let x = xs[i]
    let y = ys[i]
    let f = f32.fma(push.alpha, x, y)
    let clamped = f32.min(f32.max(f, 0.0f32), 1000.0f32)
    dst[i] = f32.sqrt(clamped) + push.beta
}

@compute(wg = (8, 1, 1), fp = .fast_gpu)
pub fn int_math_kernel(
    gid: u32,
    lhs: view [i32],
    rhs: view [i32],
    out_q: view mut [i32],
    out_r: view mut [i32],
) {
    let a = lhs[gid]
    let b = rhs[gid]
    let q = div_or(a, b, -999)
    let r = rem_or(a, b, -888)
    out_q[gid] = q +% 1
    out_r[gid] = r +| 2
}

@compute(wg = (4, 1, 1), fp = .exact)
pub fn integrate_particles(
    gid: vec[u32, 3],
    push: SaxpyPush,
    parts: view mut [Particle],
) {
    let i = gid.x
    if i < push.count {
        var p = parts[i]
        var step: u32 = 0u32
        for k in 0u32..2u32 {
            p.pos = p.pos + (p.vel * push.alpha)
            step = step +% k
        }
        parts[i].pos = p.pos
    }
}

fn test_host_div_rem_or() {
    assert(div_or(20, 4, -1) == 5)
    assert(div_or(20, 0, -7) == -7)
    assert(div_or(-2147483648, -1, 42) == 42)
    assert(rem_or(20, 6, -1) == 2)
    assert(rem_or(20, 0, -9) == -9)
    assert(rem_or(-2147483648, -1, 77) == 77)
    assert(div_or(10u32, 0u32, 55u32) == 55u32)
    assert(rem_or(10u32, 3u32, 55u32) == 1u32)
}

fn main() {
    test_host_div_rem_or()

    // Test Shader.Push[k] in type position and struct literal expression position.
    let push: Shader.Push[saxpy_exact] = Shader.Push.[saxpy_exact].{
        alpha: 2.0f32,
        beta: 1.0f32,
        count: 3u32,
        pad: 0u32,
    }
    static_assert(size_of.[Shader.Push[saxpy_exact]]() == 16usize)

    // Dispatch 1 workgroup of 4 threads over 3-element buffers to verify OOB zero-read and no-op write.
    let xs: [f32; 3] = [4.0f32, 12.0f32, 20.0f32]
    let ys: [f32; 3] = [1.0f32, 1.0f32, 9.0f32]
    var dst: [f32; 3] = [0.0f32, 0.0f32, 0.0f32]
    Shader.dispatch_cpu(saxpy_exact, (1u32, 1u32, 1u32), push, Slice.as_view(xs), Slice.as_view(ys), Slice.as_mut(inout dst))

    // Lane 0: sqrt(fma(2, 4, 1)) + 1 = sqrt(9) + 1 = 4.0
    // Lane 1: sqrt(fma(2, 12, 1)) + 1 = sqrt(25) + 1 = 6.0
    // Lane 2: sqrt(fma(2, 20, 9)) + 1 = sqrt(49) + 1 = 8.0
    // Lane 3: OOB read -> 0, OOB write -> no-op (no trap or ASan error).
    assert(dst[0] == 4.0f32)
    assert(dst[1] == 6.0f32)
    assert(dst[2] == 8.0f32)

    // Verify FTZ/DAZ flushes subnormal f32 inputs inside fp = .exact and restores host FP state afterwards.
    let sub_x: [f32; 1] = [1.0e-40f32]
    let sub_y: [f32; 1] = [0.0f32]
    var sub_dst: [f32; 1] = [1.0f32]
    let sub_push = SaxpyPush.{ alpha: 1.0f32, beta: 0.0f32, count: 1u32, pad: 0u32 }
    Shader.dispatch_cpu(saxpy_exact, (1u32, 1u32, 1u32), sub_push, Slice.as_view(sub_x), Slice.as_view(sub_y), Slice.as_mut(inout sub_dst))
    assert(sub_dst[0] == 0.0f32)
    assert((sub_x[0] + 0.0f32) > 0.0f32)

    // Test OOB read returning zero when input slice is shorter than output slice.
    let short_xs: [f32; 1] = [8.0f32]
    var dst2: [f32; 4] = [99.0f32, 99.0f32, 99.0f32, 99.0f32]
    Shader.dispatch_cpu(saxpy_exact, (1u32, 1u32, 1u32), push, Slice.as_view(short_xs), Slice.as_view(ys), Slice.as_mut(inout dst2))
    // Lane 1 reads x = 0 (OOB) and y = 1, producing sqrt(1) + 1 = 2.0.
    // Lane 2 reads x = 0 (OOB) and y = 9, producing sqrt(9) + 1 = 4.0.
    // Lane 3 reads x = 0 and y = 0 (both OOB), producing sqrt(0) + 1 = 1.0.
    assert(dst2[1] == 2.0f32)
    assert(dst2[2] == 4.0f32)
    assert(dst2[3] == 1.0f32)

    // Test integer kernel with div_or / rem_or edge cases (0 divisor and INT_MIN / -1).
    let lhs: [i32; 4] = [20, 15, -2147483648, 7]
    let rhs: [i32; 4] = [4, 0, -1, 2]
    var oq: [i32; 4] = [0, 0, 0, 0]
    var orr: [i32; 4] = [0, 0, 0, 0]
    Shader.dispatch_cpu(int_math_kernel, (1u32, 1u32, 1u32), Slice.as_view(lhs), Slice.as_view(rhs), Slice.as_mut(inout oq), Slice.as_mut(inout orr))
    assert(oq[0] == 6)
    assert(orr[0] == 2)
    assert(oq[1] == -998)
    assert(orr[1] == -886)
    assert(oq[2] == -998)
    assert(orr[2] == -886)
    assert(oq[3] == 4)
    assert(orr[3] == 3)

    // Test std430 struct + vec[f32, 4] SSBO with branch and counted loop.
    var parts: [Particle; 2] = [
        Particle.{ pos: f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32), vel: f32x4.new(0.5f32, 1.0f32, 1.5f32, 2.0f32) },
        Particle.{ pos: f32x4.new(10.0f32, 0.0f32, 0.0f32, 0.0f32), vel: f32x4.new(-1.0f32, 0.0f32, 0.0f32, 0.0f32) },
    ]
    let ppush = SaxpyPush.{ alpha: 0.5f32, beta: 0.0f32, count: 2u32, pad: 0u32 }
    Shader.dispatch_cpu(integrate_particles, (1u32, 1u32, 1u32), ppush, Slice.as_mut(inout parts))
    // 2 steps of vel * 0.5 => +vel
    assert(parts[0].pos.x == 1.5f32)
    assert(parts[0].pos.y == 3.0f32)
    assert(parts[0].pos.z == 4.5f32)
    assert(parts[0].pos.w == 6.0f32)
    assert(parts[1].pos.x == 9.0f32)

    // Test Shader.spirv(k) returns valid SPIR-V 1.5 words.
    let spv1 = Shader.spirv(saxpy_exact)
    assert(Slice.len(spv1) > 10usize)
    assert(spv1[0] == 0x07230203u32)
    assert(spv1[1] == 0x00010500u32)
    let spv2 = Shader.spirv(int_math_kernel)
    assert(Slice.len(spv2) > 10usize)
    assert(spv2[0] == 0x07230203u32)
    let spv3 = Shader.spirv(integrate_particles)
    assert(Slice.len(spv3) > 10usize)
    assert(spv3[0] == 0x07230203u32)
}
)";

    const auto u = checkKernelRvsdgSource(kSrc);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    // Validate every compute shader's SPIR-V binary directly with spirv-val --target-env vulkan1.2.
    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    uint32_t kernelCount = 0;
    for (uint32_t ri = 0; ri < mod.functions.size(); ++ri) {
        if (!mod.functions[ri].isKernel) {
            continue;
        }
        ++kernelCount;
        const auto sr = Stria::emitKernelSpirv(mod, ri, u.sema, u.strings);
        ASSERT_TRUE(sr.ok) << sr.error;
        const std::string kname(u.strings.view(mod.functions[ri].name));
        validateKernelSpirvWords(sr.words, kname.c_str());
    }
    EXPECT_EQ(kernelCount, 3U);

    // Run end-to-end with strict GCC and Clang C11 + ASan/UBSan.
    (void)compileAndRunKernelC(u, "stria_kernel_e2e", /*useAsan=*/true);
}

TEST(KernelRvsdgTest, KernelNegativeDiagnostics)
{
    // 1. Trapping integer operators inside @compute.
    for (const char* expr : {"a + b", "a - b", "a * b", "a / b", "a % b", "-a"}) {
        const std::string src = std::string(R"(
module m
@compute
fn bad_int(gid: u32, src: view [i32], dst: view mut [i32]) {
    let a = src[gid]
    let b = src[gid +% 1u32]
    dst[gid] = )")
            + expr + "\n}\nfn main() {}\n";
        const auto u = checkKernelRvsdgSource(src);
        EXPECT_TRUE(u.hasCode("E_SEMA_KERNEL_TRAPPING_OP")) << "expr=" << expr << "\n"
                                                            << u.diags.renderHuman(u.sources);
    }

    // 2. Illegal storage buffer element types (bool, usize, isize, closed enum, Str, non-std430 struct).
    {
        const auto uBool = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, b: view [bool]) { let _ = b[gid] }
fn main() {}
)");
        EXPECT_TRUE(uBool.hasCode("E_SEMA_KERNEL_BUFFER_TYPE")) << uBool.diags.renderHuman(uBool.sources);

        const auto uUsize = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, b: view [usize]) { let _ = b[gid] }
fn main() {}
)");
        EXPECT_TRUE(uUsize.hasCode("E_SEMA_KERNEL_BUFFER_TYPE")) << uUsize.diags.renderHuman(uUsize.sources);

        const auto uIsize = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, b: view [isize]) { let _ = b[gid] }
fn main() {}
)");
        EXPECT_TRUE(uIsize.hasCode("E_SEMA_KERNEL_BUFFER_TYPE")) << uIsize.diags.renderHuman(uIsize.sources);

        const auto uEnum = checkKernelRvsdgSource(R"(
module m
enum Mode { A, B }
@compute
fn k(gid: u32, b: view [Mode]) { let _ = b[gid] }
fn main() {}
)");
        EXPECT_TRUE(uEnum.hasCode("E_SEMA_KERNEL_BUFFER_TYPE")) << uEnum.diags.renderHuman(uEnum.sources);

        const auto uStr = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, b: view [Str]) { let _ = b[gid] }
fn main() {}
)");
        EXPECT_TRUE(uStr.hasCode("E_SEMA_KERNEL_BUFFER_TYPE")) << uStr.diags.renderHuman(uStr.sources);

        const auto uNonStd430 = checkKernelRvsdgSource(R"(
module m
@flat
struct PlainData { x: f32, y: f32 }
@compute
fn k(gid: u32, b: view [PlainData]) { let _ = b[gid] }
fn main() {}
)");
        EXPECT_TRUE(uNonStd430.hasCode("E_SEMA_KERNEL_BUFFER_TYPE"))
            << uNonStd430.diags.renderHuman(uNonStd430.sources);
    }

    // 3. Push constant rejections (> 128 bytes, non-std430, and Shader.Push on push-less kernel).
    {
        const auto uBigPush = checkKernelRvsdgSource(R"(
module m
@flat @layout(std430)
struct HugePush { data: [u32; 33] }
@compute
fn k(gid: u32, p: HugePush, out: view mut [u32]) { out[gid] = p.data[0] }
fn main() {}
)");
        EXPECT_TRUE(uBigPush.hasCode("E_SEMA_KERNEL_PUSH_SIZE")) << uBigPush.diags.renderHuman(uBigPush.sources);

        const auto uBadPush = checkKernelRvsdgSource(R"(
module m
struct BadPush { x: f32 }
@compute
fn k(gid: u32, p: BadPush, out: view mut [f32]) { out[gid] = p.x }
fn main() {}
)");
        EXPECT_TRUE(uBadPush.hasCode("E_SEMA_KERNEL_PUSH_TYPE")) << uBadPush.diags.renderHuman(uBadPush.sources);

        const auto uNoPush = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, out: view mut [f32]) { out[gid] = 1.0f32 }
fn main() {
    let _sz = size_of.[Shader.Push[k]]()
}
)");
        EXPECT_TRUE(uNoPush.hasCode("E_SEMA_KERNEL_NO_PUSH")) << uNoPush.diags.renderHuman(uNoPush.sources);
    }

    // 4. Capabilities (`needs`), `fails`, invalid `wg`, invalid `fp`, closures, recursion, and direct call.
    {
        const auto uCap = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, out: view mut [u32]) needs Alloc { out[gid] = gid }
fn main() {}
)");
        EXPECT_TRUE(uCap.hasCode("E_SEMA_KERNEL_CAP")) << uCap.diags.renderHuman(uCap.sources);

        const auto uFails = checkKernelRvsdgSource(R"(
module m
struct Err {}
@compute
fn k(gid: u32, out: view mut [u32]) fails Err { out[gid] = gid }
fn main() {}
)");
        EXPECT_TRUE(uFails.hasCode("E_SEMA_KERNEL_FAILS")) << uFails.diags.renderHuman(uFails.sources);

        const auto uWgZero = checkKernelRvsdgSource(R"(
module m
@compute(wg = (0, 1, 1))
fn k(gid: u32, out: view mut [u32]) { out[gid] = gid }
fn main() {}
)");
        EXPECT_TRUE(uWgZero.hasCode("E_SEMA_KERNEL_WORKGROUP")) << uWgZero.diags.renderHuman(uWgZero.sources);

        const auto uWgBig = checkKernelRvsdgSource(R"(
module m
@compute(wg = (32, 32, 2))
fn k(gid: u32, out: view mut [u32]) { out[gid] = gid }
fn main() {}
)");
        EXPECT_TRUE(uWgBig.hasCode("E_SEMA_KERNEL_WORKGROUP")) << uWgBig.diags.renderHuman(uWgBig.sources);

        const auto uFpBad = checkKernelRvsdgSource(R"(
module m
@compute(fp = .bogus)
fn k(gid: u32, out: view mut [u32]) { out[gid] = gid }
fn main() {}
)");
        EXPECT_TRUE(uFpBad.hasCode("E_SEMA_KERNEL_ATTR")) << uFpBad.diags.renderHuman(uFpBad.sources);

        const auto uDirect = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, out: view mut [u32]) { out[gid] = gid }
fn main() {
    var a: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    k(0u32, Slice.as_mut(inout a))
}
)");
        EXPECT_TRUE(uDirect.hasCode("E_SEMA_KERNEL_DIRECT_CALL")) << uDirect.diags.renderHuman(uDirect.sources);

        const auto uClosure = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, out: view mut [u32]) {
    let f = |x: u32| x +% 1u32
    out[gid] = f(gid)
}
fn main() {}
)");
        EXPECT_TRUE(uClosure.hasCode("E_SEMA_KERNEL_CLOSURE")) << uClosure.diags.renderHuman(uClosure.sources);

        const auto uRec = checkKernelRvsdgSource(R"(
module m
fn ping(x: u32) -> u32 {
    if x == 0u32 { return 0u32 }
    return pong(x -% 1u32)
}
fn pong(x: u32) -> u32 {
    return ping(x)
}
@compute
fn k(gid: u32, out: view mut [u32]) {
    out[gid] = ping(gid)
}
fn main() {}
)");
        EXPECT_TRUE(uRec.hasCode("E_SEMA_KERNEL_RECURSION")) << uRec.diags.renderHuman(uRec.sources);

        const auto uNoBuf = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32) { let _ = gid }
fn main() {}
)");
        EXPECT_FALSE(uNoBuf.diags.hasErrors()) << uNoBuf.diags.renderHuman(uNoBuf.sources);

        const auto uNonKernel = checkKernelRvsdgSource(R"(
module m
fn regular(x: u32) -> u32 { return x }
fn main() {
    let _ = Shader.spirv(regular)
}
)");
        EXPECT_TRUE(uNonKernel.hasCode("E_SEMA_KERNEL_EXPECTED")) << uNonKernel.diags.renderHuman(uNonKernel.sources);
    }
}

TEST(KernelRvsdgTest, EmitKernelSpirvRejectsNonKernelWhenKernelsEmpty)
{
    constexpr std::string_view kSrc = R"(
module plain_fn
fn regular(x: i32) -> i32 {
    return x +% 1
}
fn main() {}
)";
    const auto u = checkKernelRvsdgSource(kSrc);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);
    ASSERT_TRUE(u.sema.kernels.empty());

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    ASSERT_FALSE(mod.functions.empty());
    const auto sr = Stria::emitKernelSpirv(mod, 0U, u.sema, u.strings);
    EXPECT_FALSE(sr.ok);
    EXPECT_FALSE(sr.error.empty());
}

TEST(KernelRvsdgTest, RvsdgConstFoldNegI64AndISize)
{
    constexpr std::string_view kSrc = R"(
module neg_fold

fn neg_values() -> i64 {
    let a: i64 = -1i64
    let b: isize = -1isize
    let c: i64 = -(42i64)
    return a +% c +% i64.from(b)
}

fn main() {
    assert(neg_values() == -44i64)
}
)";
    const auto u = checkKernelRvsdgSource(kSrc);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    EXPECT_GE(mod.totalConstFolded, 1U);
    (void)compileAndRunKernelC(u, "stria_neg_fold", /*useAsan=*/true);
}

TEST(KernelRvsdgTest, KernelFixedArrayPushSsboAndOobSemantics)
{
    constexpr std::string_view kSrc = R"(
module kernel_arrays

@flat @layout(std430)
pub struct WeightsPush {
    w: [f32; 4],
}

@flat @layout(std430)
pub struct Bucket {
    vals: [f32; 4],
}

@compute(wg = (4, 1, 1), fp = .exact)
pub fn array_kernel(
    gid: u32,
    push: WeightsPush,
    dst: view mut [Bucket],
) {
    var local_arr: [f32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    local_arr[gid] = local_arr[gid] + push.w[gid]
    local_arr[9u32] = 999.0f32
    let oob_local = local_arr[9u32]
    let oob_push = push.w[7u32]
    dst[gid].vals[0u32] = local_arr[gid] + oob_local + oob_push
    dst[gid].vals[gid] = push.w[gid]
    dst[gid].vals[8u32] = 777.0f32
}

fn main() {
    let push = WeightsPush.{ w: [10.0f32, 20.0f32, 30.0f32, 40.0f32] }
    var out: [Bucket; 4] = [
        Bucket.{ vals: [0.0f32, 0.0f32, 0.0f32, 0.0f32] },
        Bucket.{ vals: [0.0f32, 0.0f32, 0.0f32, 0.0f32] },
        Bucket.{ vals: [0.0f32, 0.0f32, 0.0f32, 0.0f32] },
        Bucket.{ vals: [0.0f32, 0.0f32, 0.0f32, 0.0f32] },
    ]
    Shader.dispatch_cpu(array_kernel, (1u32, 1u32, 1u32), push, Slice.as_mut(inout out))
    assert(out[0].vals[0] == 10.0f32)
    assert(out[1].vals[0] == 22.0f32)
    assert(out[1].vals[1] == 20.0f32)
    assert(out[2].vals[0] == 33.0f32)
    assert(out[2].vals[2] == 30.0f32)
    assert(out[3].vals[0] == 44.0f32)
    assert(out[3].vals[3] == 40.0f32)
}
)";
    const auto u = checkKernelRvsdgSource(kSrc);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    uint32_t validated = 0;
    for (uint32_t ri = 0; ri < mod.functions.size(); ++ri) {
        if (!mod.functions[ri].isKernel) {
            continue;
        }
        ++validated;
        const auto sr = Stria::emitKernelSpirv(mod, ri, u.sema, u.strings);
        ASSERT_TRUE(sr.ok) << sr.error;
        validateKernelSpirvWords(sr.words, "array_kernel");
    }
    EXPECT_EQ(validated, 1U);
    (void)compileAndRunKernelC(u, "stria_kernel_arrays", /*useAsan=*/true);
}

TEST(KernelRvsdgTest, KernelSimdStructEqCastSatShiftInclusiveAndShortCircuit)
{
    constexpr std::string_view kSrc = R"(
module kernel_ops

@flat @zero_pad @layout(std430)
pub struct Pair {
    a: i32,
    b: i32,
}

@compute(wg = (4, 1, 1), fp = .exact)
pub fn ops_kernel(
    gid: u32,
    in_f: view [f32],
    out_i: view mut [i32],
    out_u: view mut [u32],
    out_flags: view mut [u32],
) {
    // Inclusive counted loop including maximum u32 endpoint without wraparound.
    var sum_u: u32 = 0u32
    for i in 0u32..=3u32 {
        sum_u = sum_u +% i
    }
    var max_iters: u32 = 0u32
    for j in 4294967295u32..=4294967295u32 {
        max_iters = max_iters +% 1u32
    }

    // Integer SIMD saturation, min, max, abs, and equality.
    let va = i32x4.new(-2147483648, 2147483640, -10, 5)
    let vb = i32x4.new(-1, 20, 7, 5)
    let vsadd = va +| vb
    let vssub = va -| vb
    let vmin = vec.min(va, vb)
    let vmax = vec.max(va, vb)
    let vabs = vec.abs(va)
    let veq = (va == va) and (va != vb)

    // Zero-pad struct equality.
    let p1 = Pair.{ a: 3, b: 7 }
    let p2 = Pair.{ a: 3, b: 7 }
    let p3 = Pair.{ a: 3, b: 8 }
    let seq = (p1 == p2) and (p1 != p3)

    // Saturating float-to-int cast and masked shift.
    let sat_v = f32.to_i32_sat(in_f[gid])
    let sh_u = (1u32 << 35u32) +% (sum_u +% max_iters)

    // Short-circuit `and` and `or` must not run the right branch when decided on the left.
    var side: u32 = 0u32
    let sc1 = false and {
        side = side +% 1u32
        true
    }
    let sc2 = true or {
        side = side +% 2u32
        false
    }
    var flag: u32 = 0u32
    if veq and seq and (!sc1) and sc2 and (side == 0u32) {
        flag = 1u32
    }

    out_i[gid] = sat_v +% (vsadd.y -% 2147483647) +% (vssub.x -% -2147483647) +% (vmin.z -% -10) +% (vmax.z -% 7) +% (vabs.x -% 2147483647)
    out_u[gid] = sh_u
    out_flags[gid] = flag
}

fn main() {
    let nan_v = 0.0f32 / 0.0f32
    let in_f: [f32; 4] = [nan_v, -3.0e9f32, 3.0e9f32, 42.7f32]
    var out_i: [i32; 4] = [0, 0, 0, 0]
    var out_u: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    var out_flags: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    Shader.dispatch_cpu(
        ops_kernel,
        (1u32, 1u32, 1u32),
        Slice.as_view(in_f),
        Slice.as_mut(inout out_i),
        Slice.as_mut(inout out_u),
        Slice.as_mut(inout out_flags),
    )
    assert(out_i[0] == 0)
    assert(out_i[1] == -2147483648)
    assert(out_i[2] == 2147483647)
    assert(out_i[3] == 42)
    // (1 << 3) + (0+1+2+3) + 1 = 8 + 6 + 1 = 15
    assert(out_u[0] == 15u32)
    assert(out_flags[0] == 1u32)
    assert(out_flags[3] == 1u32)
}
)";
    const auto u = checkKernelRvsdgSource(kSrc);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    uint32_t validated = 0;
    for (uint32_t ri = 0; ri < mod.functions.size(); ++ri) {
        if (!mod.functions[ri].isKernel) {
            continue;
        }
        ++validated;
        const auto sr = Stria::emitKernelSpirv(mod, ri, u.sema, u.strings);
        ASSERT_TRUE(sr.ok) << sr.error;
        validateKernelSpirvWords(sr.words, "ops_kernel");
    }
    EXPECT_EQ(validated, 1U);
    (void)compileAndRunKernelC(u, "stria_kernel_ops", /*useAsan=*/true);
}

TEST(KernelRvsdgTest, KernelExtendedNegativeDiagnostics)
{
    // 1. Non-range `for` loop inside @compute.
    {
        const auto u = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, src: view [u32], dst: view mut [u32]) {
    var acc: u32 = 0u32
    for x in src {
        acc = acc +% x
    }
    dst[gid] = acc
}
fn main() {}
)");
        EXPECT_TRUE(u.hasCode("E_SEMA_KERNEL_UNSUPPORTED")) << u.diags.renderHuman(u.sources);
    }

    // 2. Aliased mutable and read+write buffers in Shader.dispatch_cpu, plus unexpected `inout`.
    {
        const auto uMutAlias = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, a: view mut [u32], b: view mut [u32]) {
    a[gid] = gid
    b[gid] = gid
}
fn main() {
    var buf: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    Shader.dispatch_cpu(k, (1u32, 1u32, 1u32), Slice.as_mut(inout buf), Slice.as_mut(inout buf))
}
)");
        EXPECT_TRUE(uMutAlias.hasCode("E_SEMA_ALIAS_CONFLICT")) << uMutAlias.diags.renderHuman(uMutAlias.sources);

        const auto uReadWriteAlias = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, src: view [u32], dst: view mut [u32]) {
    dst[gid] = src[gid]
}
fn main() {
    var buf: [u32; 4] = [1u32, 2u32, 3u32, 4u32]
    Shader.dispatch_cpu(k, (1u32, 1u32, 1u32), Slice.as_view(buf), Slice.as_mut(inout buf))
}
)");
        EXPECT_TRUE(uReadWriteAlias.hasCode("E_SEMA_ALIAS_CONFLICT"))
            << uReadWriteAlias.diags.renderHuman(uReadWriteAlias.sources);

        const auto uDupSliceVar = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, a: view mut [f32], b: view mut [f32]) {
    a[gid] = 1.0f32
    b[gid] = 2.0f32
}
fn run_dup(s: view mut [f32]) {
    Shader.dispatch_cpu(k, (1u32, 1u32, 1u32), s, s)
}
fn main() {}
)");
        EXPECT_TRUE(uDupSliceVar.hasCode("E_SEMA_ALIAS_CONFLICT"))
            << uDupSliceVar.diags.renderHuman(uDupSliceVar.sources);

        const auto uInoutGrid = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, dst: view mut [u32]) {
    dst[gid] = gid
}
fn main() {
    var g = (1u32, 1u32, 1u32)
    var buf: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    Shader.dispatch_cpu(k, inout g, Slice.as_mut(inout buf))
}
)");
        EXPECT_TRUE(uInoutGrid.hasCode("E_SEMA_INOUT_UNEXPECTED")) << uInoutGrid.diags.renderHuman(uInoutGrid.sources);
    }

    // 3. Self-referential Shader.Push[k] cycle.
    {
        const auto uCycle = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, p: Shader.Push[k], dst: view mut [u32]) {
    let _ = p
    dst[gid] = gid
}
fn main() {}
)");
        EXPECT_TRUE(uCycle.hasCode("E_SEMA_KERNEL_PUSH_TYPE")) << uCycle.diags.renderHuman(uCycle.sources);
    }

    // 4. Private imported kernel referenced through Shader.Push[other.secret_k].
    {
        const auto tmpDir = StriaTest::makeUniqueTempDir("stria_kernel_priv");
        ASSERT_FALSE(tmpDir.empty());
        const StriaTest::TempDirGuard guard(tmpDir);
        const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

        ASSERT_TRUE(StriaTest::writeTextFile(tmpDir / "stria.toml", R"(
[package]
name = "kpriv"
version = "0.1.0"
edition = "2026"
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(tmpDir / "src" / "other.stria", R"(
module other

@flat @layout(std430)
pub struct P {
    x: u32,
}

@compute
fn secret_k(gid: u32, p: P, dst: view mut [u32]) {
    dst[gid] = p.x
}
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(tmpDir / "src" / "main.stria", R"(
module main
import other

fn main() {
    let _sz = size_of.[Shader.Push[other.secret_k]]()
}
)"));

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        Stria::AstPool ast;
        Stria::Program program;
        ASSERT_TRUE(Stria::loadProgram(tmpDir / "src" / "main.stria", sources, strings, ast, diags, program))
            << diags.renderHuman(sources);
        (void)Stria::checkProgram(ast, program, strings, diags);
        bool sawPrivate = false;
        for (const auto& d : diags.diagnostics()) {
            if (d.code == "E_SEMA_PRIVATE_ITEM") {
                sawPrivate = true;
                break;
            }
        }
        EXPECT_TRUE(sawPrivate) << diags.renderHuman(sources);
    }

    // 5. Unsupported extern, container, assert, and indirect calls inside @compute.
    {
        const auto uExtern = checkKernelRvsdgSource(R"(
module m
@extern("C") fn ext_helper(x: u32) -> u32
@compute
fn k(gid: u32, dst: view mut [u32]) {
    dst[gid] = ext_helper(gid)
}
fn main() {}
)");
        EXPECT_TRUE(uExtern.hasCode("E_SEMA_KERNEL_UNSUPPORTED_CALL")) << uExtern.diags.renderHuman(uExtern.sources);

        const auto uAssert = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, dst: view mut [u32]) {
    assert(gid < 4u32)
    dst[gid] = gid
}
fn main() {}
)");
        EXPECT_TRUE(uAssert.hasCode("E_SEMA_KERNEL_UNSUPPORTED_CALL")) << uAssert.diags.renderHuman(uAssert.sources);

        const auto uVec = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, dst: view mut [u32]) {
    let _v = Vec.[u32].new()
    dst[gid] = gid
}
fn main() {}
)");
        EXPECT_TRUE(uVec.hasCode("E_SEMA_KERNEL_UNSUPPORTED_CALL")) << uVec.diags.renderHuman(uVec.sources);

        const auto uIndirect = checkKernelRvsdgSource(R"(
module m
fn inc(x: u32) -> u32 { return x +% 1u32 }
@compute
fn k(gid: u32, dst: view mut [u32]) {
    let cb: fn(u32) -> u32 = inc
    dst[gid] = cb(gid)
}
fn main() {}
)");
        EXPECT_TRUE(uIndirect.hasCode("E_SEMA_KERNEL_UNSUPPORTED_CALL"))
            << uIndirect.diags.renderHuman(uIndirect.sources);

        const auto uAbiHash = checkKernelRvsdgSource(R"(
module m
@flat @layout(std430) @abi_hash
struct S { x: u32 }
@compute
fn k(gid: u32, dst: view mut [u32]) {
    let _h = abi_hash.[S]()
    dst[gid] = gid
}
fn main() {}
)");
        EXPECT_TRUE(uAbiHash.hasCode("E_SEMA_KERNEL_UNSUPPORTED_CALL")) << uAbiHash.diags.renderHuman(uAbiHash.sources);
    }

    // 6. Illegal non-GPU local types inside @compute.
    {
        const auto uF64 = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, dst: view mut [f32]) {
    let x: f64 = 1.0f64
    let _ = x
    dst[gid] = 0.0f32
}
fn main() {}
)");
        EXPECT_TRUE(uF64.hasCode("E_SEMA_KERNEL_ILLEGAL_TYPE")) << uF64.diags.renderHuman(uF64.sources);

        const auto uI64 = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, dst: view mut [u32]) {
    let x: i64 = 1i64
    let _ = x
    dst[gid] = gid
}
fn main() {}
)");
        EXPECT_TRUE(uI64.hasCode("E_SEMA_KERNEL_ILLEGAL_TYPE")) << uI64.diags.renderHuman(uI64.sources);

        const auto uStr = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, dst: view mut [u32]) {
    let s: Str = "hi"
    let _ = s
    dst[gid] = gid
}
fn main() {}
)");
        EXPECT_TRUE(uStr.hasCode("E_SEMA_KERNEL_ILLEGAL_TYPE")) << uStr.diags.renderHuman(uStr.sources);

        const auto uOpt = checkKernelRvsdgSource(R"(
module m
@compute
fn k(gid: u32, dst: view mut [u32]) {
    let o: Option[i32] = Option.Some(1)
    let _ = o
    dst[gid] = gid
}
fn main() {}
)");
        EXPECT_TRUE(uOpt.hasCode("E_SEMA_KERNEL_ILLEGAL_TYPE")) << uOpt.diags.renderHuman(uOpt.sources);

        const auto uEnum = checkKernelRvsdgSource(R"(
module m
enum Tag { A(u32), B }
@compute
fn k(gid: u32, dst: view mut [u32]) {
    let t = Tag.A(1u32)
    let _ = t
    dst[gid] = gid
}
fn main() {}
)");
        EXPECT_TRUE(uEnum.hasCode("E_SEMA_KERNEL_ILLEGAL_TYPE")) << uEnum.diags.renderHuman(uEnum.sources);
    }
}

TEST(KernelRvsdgTest, KernelViewMutSliceParamAndDistinctLayoutBuiltins)
{
    constexpr std::string_view kSrc = R"(
module kernel_distinct_slice

type Gain = distinct f32

@flat @layout(std430)
pub struct GainPair {
    a: f32,
    b: f32,
}

@compute(wg = (4, 1, 1), fp = .exact)
pub fn scale_gain(
    gid: u32,
    dst: view mut [f32],
) {
    static_assert(size_of.[Gain]() == 4usize)
    let g = Gain.new(dst[gid] * 2.0f32)
    let sz_u = u32.from(size_of.[Gain]())
    let al_u = u32.from(align_of.[Gain]())
    let off_u = u32.from(offset_of.[GainPair, b]())
    let bonus = f32.from(sz_u +% al_u +% off_u)
    dst[gid] = Gain.raw(g) + bonus
}

fn dispatch_via_param(buf: view mut [f32]) {
    Shader.dispatch_cpu(scale_gain, (1u32, 1u32, 1u32), buf)
}

fn main() {
    var a: [f32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    let s: view mut [f32] = Slice.as_mut(inout a)
    Shader.dispatch_cpu(scale_gain, (1u32, 1u32, 1u32), s)
    // Each element becomes x * 2 + (4 + 4 + 4) = 2x + 12.
    assert(a[0] == 14.0f32)
    assert(a[1] == 16.0f32)
    assert(a[2] == 18.0f32)
    assert(a[3] == 20.0f32)

    var b: [f32; 4] = [0.0f32, 5.0f32, 10.0f32, 15.0f32]
    dispatch_via_param(Slice.as_mut(inout b))
    assert(b[0] == 12.0f32)
    assert(b[1] == 22.0f32)
    assert(b[2] == 32.0f32)
    assert(b[3] == 42.0f32)
}
)";
    const auto u = checkKernelRvsdgSource(kSrc);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    uint32_t validated = 0;
    for (uint32_t ri = 0; ri < mod.functions.size(); ++ri) {
        if (!mod.functions[ri].isKernel) {
            continue;
        }
        ++validated;
        const auto sr = Stria::emitKernelSpirv(mod, ri, u.sema, u.strings);
        ASSERT_TRUE(sr.ok) << sr.error;
        validateKernelSpirvWords(sr.words, "scale_gain");
    }
    EXPECT_EQ(validated, 1U);
    (void)compileAndRunKernelC(u, "stria_kernel_distinct", /*useAsan=*/true);
}

TEST(KernelRvsdgTest, RvsdgBranchBceSsaTrailAndPerFunctionStateIsolation)
{
    constexpr std::string_view kSrc = R"(
module rvsdg_isolation

fn branch_no_leak(buf: view [i32], idx: usize, do_oob_else: bool) -> i32 {
    var acc: i32 = 0
    if idx < Slice.len(buf) {
        let shadow = buf[idx]
        acc = acc +% shadow
    } else if do_oob_else {
        let shadow = buf[idx]
        acc = acc +% shadow
    }
    for i in 0usize..Slice.len(buf) {
        let cur = buf[i]
        acc = acc +% cur
    }
    if do_oob_else {
        acc = acc +% buf[idx]
    }
    acc
}

fn signed_loop_no_leak(buf: view [i32], sidx: i32) -> i32 {
    var acc: i32 = 0
    for i in 0..4 {
        let _ = i
        acc = acc +% 1
    }
    if sidx < 4 {
        let arr: [i32; 4] = [1, 2, 3, 4]
        acc = acc +% arr[usize.trunc(sidx)]
    }
    let _ = buf
    acc
}

fn second_fn_isolated(a: i32, b: i32, buf: view [i32]) -> i32 {
    let dead = a +% 77
    let x = a +% b
    let y = b +% a
    var acc: i32 = x +% y
    for i in 0usize..Slice.len(buf) {
        acc = acc +% buf[i]
    }
    acc
}

fn main() {
    let data: [i32; 3] = [10, 20, 30]
    let ok = branch_no_leak(Slice.as_view(data), 1usize, false)
    assert(ok == 80)
    let iso = second_fn_isolated(2, 3, Slice.as_view(data))
    assert(iso == 70)
    let _ = signed_loop_no_leak(Slice.as_view(data), -1)
}
)";
    const auto u = checkKernelRvsdgSource(kSrc);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    ASSERT_EQ(mod.functions.size(), 4U);

    // branch_no_leak: then-branch buf[idx] + counted-for buf[i] = 2. Else-branch and post-if buf[idx] stay unproven.
    EXPECT_EQ(mod.functions[0].bceEliminated, 2U);
    // signed_loop_no_leak: for-loop non_neg must not leak to signed sidx < 4 indexing arr[sidx].
    EXPECT_EQ(mod.functions[1].bceEliminated, 0U);
    // second_fn_isolated: per-function relative GVN/BCE/DCE still optimizes CSE, BCE, and DCE cleanly.
    EXPECT_GE(mod.functions[2].cseEliminated, 1U);
    EXPECT_EQ(mod.functions[2].bceEliminated, 1U);
    EXPECT_GE(mod.functions[2].dceEliminated, 1U);

    // Verify the unproven negative index in signed_loop_no_leak still traps at runtime (no leaked non_neg).
    (void)compileAndRunKernelC(u, "stria_rvsdg_iso", /*useAsan=*/false, /*expectNonZeroExit=*/true);
}

} // namespace
