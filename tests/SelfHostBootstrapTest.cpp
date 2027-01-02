// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace SelfHostBootstrapDetail {

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

using StriaSelfHost::buildStandaloneProgram;
using StriaSelfHost::copyDirExcludingCache;
using StriaSelfHost::extractJsonUint;
using StriaSelfHost::readFileBytes;
using StriaTest::ProcResult;
using StriaTest::runCommand;

bool parseSpirvWordsFromStdout(std::string_view text, std::vector<uint32_t>& words, std::string& errOut)
{
    words.clear();
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = text.size();
        }
        const std::string_view line = text.substr(pos, nl - pos);
        pos = nl + 1;
        if (line.empty()) {
            continue;
        }
        uint64_t val = 0;
        for (size_t i = 0; i < line.size(); ++i) {
            const unsigned char ch = static_cast<unsigned char>(line[i]);
            if (!std::isdigit(ch)) {
                errOut = "unexpected non-numeric SPIR-V output line: " + std::string(line);
                return false;
            }
            val = (val * 10ULL) + static_cast<uint64_t>(ch - '0');
            if (val > 0xFFFFFFFFULL) {
                errOut = "SPIR-V word overflows uint32_t: " + std::string(line);
                return false;
            }
        }
        words.push_back(static_cast<uint32_t>(val));
    }
    return true;
}

TEST(SelfHostBootstrapTest, InlineUnitTestsPassCleanly)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv pinStdDir("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_boot_unit");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "compiler";
    std::string copyErr;
    ASSERT_TRUE(copyDirExcludingCache(std::filesystem::path(STRIA_SOURCE_DIR) / "compiler", projDir, copyErr))
        << copyErr;

    const ProcResult res = runCommand({selfHost->native.string(), "test", projDir.string()});
    ASSERT_EQ(res.exitCode, 0) << "stderr:\n" << res.stderrText << "\nstdout:\n" << res.stdoutText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS frontend/intern::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS frontend/source::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS frontend/diag::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS frontend/lexer::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS frontend/parser::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS frontend/ast::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS sys/os::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS cli/manifest::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS frontend/modules::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS frontend/module_cache::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS frontend/types::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS sema/model::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS sema/ownership::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS sema/sema::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS cli/testing::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS ir/rvsdg/rvsdg::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS backend/spirv::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS backend/c/model::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS backend/c/emit::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS backend/native/x86_64::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS ir/lir/lir::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS ir/lir/opt::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS ir/lir/regalloc::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS ir/lir/isel_a64::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS ir/rvsdg/native::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS backend/native/dce::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS backend/native/emit::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS backend/native/obj_formats::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS backend/native/aarch64::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS backend/wasm32::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS main::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
}

TEST(SelfHostBootstrapTest, FixedPointSelfCompilationMatchesByteForByte)
{
    const std::filesystem::path sourceRoot(STRIA_SOURCE_DIR);
    const std::string stdDirStr = (sourceRoot / "std").string();
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_fixedpoint");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "compiler";
    std::string copyErr;
    ASSERT_TRUE(copyDirExcludingCache(sourceRoot / "compiler", projDir, copyErr)) << copyErr;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    struct CompilerRunResult
    {
        std::string cc;
        std::expected<StriaTest::SelfHostBinaries, std::string> selfHost = std::unexpected(std::string{});
        ProcResult gen2Emit;
        bool readOk = false;
        std::string gen1Bytes;
        std::string gen2Bytes;
        ProcResult checkRes;
    };
    std::vector<CompilerRunResult> results(compilers.size());
    const std::vector<StriaTest::EnvOverride> env = {
        {"STRIA_STD_DIR", stdDirStr},
    };

    StriaTest::runInParallel(
        compilers.size(),
        [&](size_t i) {
            auto& out = results[i];
            out.cc = compilers[i];
            out.selfHost = StriaTest::ensureSelfHostGen2(out.cc);
            if (!out.selfHost.has_value()) {
                return;
            }
            const auto gen2C = guard.path() / ("gen2_" + std::to_string(i) + ".c");
            out.gen2Emit = StriaTest::runCommandWithEnv(
                {out.selfHost->gen2.string(), "emit-c", projDir.string(), "-o", gen2C.string()}, env);
            if (out.gen2Emit.exitCode != 0) {
                return;
            }
            out.readOk = readFileBytes(out.selfHost->gen1C, out.gen1Bytes) && readFileBytes(gen2C, out.gen2Bytes);
            out.checkRes =
                StriaTest::runCommandWithEnv({out.selfHost->gen2.string(), "check", "--json", projDir.string()}, env);
        },
        2U);

    std::string refGen1Bytes;
    for (const auto& out : results) {
        if (!out.selfHost.has_value()) {
            ADD_FAILURE() << "self-host bootstrap failed with " << out.cc << ":\n" << out.selfHost.error();
            continue;
        }
        EXPECT_EQ(out.gen2Emit.exitCode, 0) << out.cc << " gen2 emit-c stderr:\n" << out.gen2Emit.stderrText;
        EXPECT_TRUE(out.gen2Emit.stderrText.empty()) << out.cc << " gen2 emit-c stderr:\n" << out.gen2Emit.stderrText;
        if (out.gen2Emit.exitCode != 0) {
            continue;
        }
        if (!out.readOk) {
            ADD_FAILURE() << out.cc << " failed to read gen1.c or gen2.c";
            continue;
        }
        EXPECT_GT(out.gen1Bytes.size(), 10000U);
        EXPECT_EQ(out.gen1Bytes.size(), out.gen2Bytes.size()) << out.cc << " fixed-point size mismatch";
        EXPECT_EQ(out.gen1Bytes, out.gen2Bytes) << out.cc << " fixed-point byte content mismatch";

        if (refGen1Bytes.empty()) {
            refGen1Bytes = out.gen1Bytes;
        } else {
            EXPECT_EQ(refGen1Bytes, out.gen1Bytes) << "compiler output differs across host C compilers for " << out.cc;
        }

        EXPECT_EQ(out.checkRes.exitCode, 0) << out.cc << " gen2 check stderr:\n" << out.checkRes.stderrText;
        EXPECT_TRUE(out.checkRes.stderrText.empty()) << out.cc << " gen2 check stderr:\n" << out.checkRes.stderrText;
        EXPECT_NE(out.checkRes.stdoutText.find("\"ok\":true"), std::string::npos) << out.checkRes.stdoutText;
        EXPECT_NE(out.checkRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << out.checkRes.stdoutText;
    }
}

TEST(SelfHostBootstrapTest, SelfCompiledBinaryBuildsAndRunsExamplesAndKernelSpirv)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_examples");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& selfHostBin = selfHost->native;
    std::string buildErr;

    // Emit and run repository examples with each detected host C compiler.
    const auto root = std::filesystem::path(STRIA_SOURCE_DIR);
    struct ExampleCase
    {
        const char* name;
        std::filesystem::path path;
        const char* expectedStdout;
    };
    const ExampleCase examples[] = {
        {"hello", root / "examples" / "hello.stria", "hello from Stria\n35\n"},
        {"particles", root / "examples" / "particles.stria", "18\n16\n4\n255\n0\n"},
        {"containers_arena", root / "examples" / "containers_arena.stria",
         "cooled=8,23\n[job-default: count=3 total=55]\n"},
    };

    for (const auto& ex : examples) {
        const auto exC = guard.path() / (std::string(ex.name) + ".c");
        const ProcResult emitRes = runCommand({selfHostBin.string(), "emit-c", ex.path.string(), "-o", exC.string()});
        EXPECT_EQ(emitRes.exitCode, 0) << ex.name << " emit-c stderr:\n" << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << ex.name << " emit-c stderr:\n" << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            continue;
        }
        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const auto binPath = guard.path() / (std::string(ex.name) + "_" + std::to_string(ci));
            if (!buildStandaloneProgram(exC, compilers[ci], binPath, buildErr)) {
                ADD_FAILURE() << ex.name << " build failed with " << compilers[ci] << ":\n" << buildErr;
                continue;
            }
            const ProcResult runRes = runCommand({binPath.string()});
            EXPECT_EQ(runRes.exitCode, 0) << ex.name << " (" << compilers[ci] << ") stderr:\n" << runRes.stderrText;
            EXPECT_TRUE(runRes.stderrText.empty()) << ex.name << " (" << compilers[ci] << ") stderr:\n"
                                                   << runRes.stderrText;
            EXPECT_EQ(runRes.stdoutText, ex.expectedStdout) << ex.name << " (" << compilers[ci] << ")";
        }
    }

    // Emit, build, run, and validate a GPU/CPU kernel program with SPIR-V output.
    constexpr std::string_view kKernelSrc = R"(module kernel_boot

type Offset = distinct i32
const BIAS: Offset = Offset.new(-3)

@flat @layout(std430)
struct ComputePush {
    scale: f32,
    denom: i32,
}

@compute(wg = (4, 1, 1), fp = .exact)
fn compute_step(gid: u32, p: ComputePush, src: view [f32], dst: view mut [f32]) {
    let q = div_or(100, p.denom, 7)
    let r = rem_or(100, p.denom, 3)
    let base = f32.sqrt(src[gid])
    let acc = f32.fma(base, p.scale, f32.from(q +% r))
    dst[gid] = acc
    let oob_val = src[gid +% 100u32]
    dst[gid +% 100u32] = oob_val
}

@compute(wg = (4, 1, 1), fp = .exact)
fn distinct_and_neg_zero(gid: u32, out_i: view mut [i32], out_u: view mut [u32]) {
    let d: Offset = BIAS
    out_i[gid] = Offset.raw(d) +% i32.trunc(gid)
    let z: f32 = 0.0f32
    let nz: f32 = -z
    out_u[gid] = bitcast.[u32](nz)
}

fn main() -> i32 {
    let input = [4.0f32, 9.0f32, 16.0f32, 25.0f32]
    var output = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    let push: Shader.Push[compute_step] = Shader.Push.[compute_step].{ scale: 2.0f32, denom: 0 }
    Shader.dispatch_cpu(compute_step, (1u32, 1u32, 1u32), push, Slice.as_view(input), Slice.as_mut(inout output))
    assert(f32.to_i32_sat(output[0usize]) == 14)
    assert(f32.to_i32_sat(output[1usize]) == 16)
    assert(f32.to_i32_sat(output[2usize]) == 18)
    assert(f32.to_i32_sat(output[3usize]) == 20)

    var out_i = [0, 0, 0, 0]
    var out_u = [0u32, 0u32, 0u32, 0u32]
    Shader.dispatch_cpu(distinct_and_neg_zero, (1u32, 1u32, 1u32), Slice.as_mut(inout out_i), Slice.as_mut(inout out_u))
    assert(out_i[0usize] == -3)
    assert(out_i[3usize] == 0)
    assert(out_u[0usize] == 0x80000000u32)

    let spv = Shader.spirv(compute_step)
    assert(Slice.len(spv) >= 5usize)
    assert(spv[0usize] == 0x07230203u32)
    assert(spv[1usize] == 0x00010500u32)
    let spv2 = Shader.spirv(distinct_and_neg_zero)
    assert(Slice.len(spv2) >= 5usize)
    assert(spv2[0usize] == 0x07230203u32)
    assert(spv2[1usize] == 0x00010500u32)
    io.println(Slice.len(spv))
    for i in 0usize..Slice.len(spv) {
        io.println(spv[i])
    }
    for i in 0usize..Slice.len(spv2) {
        io.println(spv2[i])
    }
    0
}
)";
    const auto kernelPath = guard.path() / "kernel_boot.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(kernelPath, kKernelSrc));

    const auto kernelC = guard.path() / "kernel_boot.c";
    const ProcResult kEmit = runCommand({selfHostBin.string(), "emit-c", kernelPath.string(), "-o", kernelC.string()});
    ASSERT_EQ(kEmit.exitCode, 0) << kEmit.stderrText;
    EXPECT_TRUE(kEmit.stderrText.empty()) << kEmit.stderrText;

    std::vector<uint32_t> spvAll;
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto kBin = guard.path() / ("kernel_boot_" + std::to_string(ci));
        if (!buildStandaloneProgram(kernelC, compilers[ci], kBin, buildErr)) {
            ADD_FAILURE() << "kernel_boot build failed with " << compilers[ci] << ":\n" << buildErr;
            continue;
        }
        const ProcResult kRun = runCommand({kBin.string()});
        EXPECT_EQ(kRun.exitCode, 0) << compilers[ci] << " stderr:\n" << kRun.stderrText;
        EXPECT_TRUE(kRun.stderrText.empty()) << compilers[ci] << " stderr:\n" << kRun.stderrText;
        std::vector<uint32_t> words;
        std::string parseErr;
        if (!parseSpirvWordsFromStdout(kRun.stdoutText, words, parseErr)) {
            ADD_FAILURE() << compilers[ci] << " " << parseErr;
            continue;
        }
        EXPECT_GE(words.size(), 11U);
        if (spvAll.empty()) {
            spvAll = words;
        } else {
            EXPECT_EQ(spvAll, words);
        }
    }

    ASSERT_GE(spvAll.size(), 11U);
    const size_t spv1Len = spvAll[0];
    ASSERT_GE(spv1Len, 5U);
    ASSERT_GT(spvAll.size(), 1U + spv1Len + 4U);
    const std::vector<uint32_t> spv1(spvAll.begin() + 1, spvAll.begin() + 1 + static_cast<std::ptrdiff_t>(spv1Len));
    const std::vector<uint32_t> spv2(spvAll.begin() + 1 + static_cast<std::ptrdiff_t>(spv1Len), spvAll.end());
    EXPECT_EQ(spv1[0], 0x07230203U);
    EXPECT_EQ(spv1[1], 0x00010500U);
    EXPECT_EQ(spv2[0], 0x07230203U);
    EXPECT_EQ(spv2[1], 0x00010500U);

    if (StriaTest::hasExecutableInPath("spirv-val")) {
        const std::pair<const char*, const std::vector<uint32_t>*> modulesToValidate[] = {
            {"compute_step.spv", &spv1},
            {"distinct_and_neg_zero.spv", &spv2},
        };
        for (const auto& [name, wordsPtr] : modulesToValidate) {
            const auto spvPath = guard.path() / name;
            {
                std::ofstream out(spvPath, std::ios::binary);
                out.write(reinterpret_cast<const char*>(wordsPtr->data()),
                          static_cast<std::streamsize>(wordsPtr->size() * sizeof(uint32_t)));
                if (!out.good()) {
                    ADD_FAILURE() << "failed to write " << name;
                    continue;
                }
            }
            const ProcResult valRes = runCommand({"spirv-val", "--target-env", "vulkan1.2", spvPath.string()});
            EXPECT_EQ(valRes.exitCode, 0) << name << " spirv-val stderr:\n" << valRes.stderrText;
        }
    }

    // Verify value-bearing loop break, f64.to_i32_sat precision, temporary owning String equality, and enum drop under
    // ASan.
    constexpr std::string_view kRegSrc = R"(module codegen_reg

enum Msg {
    Empty,
    Text(String),
}

fn make_msg(s: Str) -> Msg needs Alloc {
    Msg.Text(String.from_str(s))
}

fn main() -> i32 needs Alloc {
    var i: i32 = 0
    let found_num: i32 = loop {
        i = i + 1
        if i == 7 {
            break i * 6
        }
    }
    assert(found_num == 42)

    let found_str: String = loop {
        let local = String.from_str("loop-owned")
        break move local
    }
    assert(String.as_str(found_str) == "loop-owned")

    assert(f64.to_i32_sat(2147483584.0) == 2147483584)
    assert(f64.to_i32_sat(2147483648.0) == 2147483647)
    assert(f64.to_i32_sat(-2147483649.0) == -2147483648)

    assert(String.from_str("alpha") == String.from_str("alpha"))
    assert(String.from_str("alpha") != String.from_str("beta"))
    match make_msg("alpha") {
        .Text(s) => assert(String.as_str(s) == "alpha"),
        .Empty => assert(false),
    }
    match Msg.Empty {
        .Empty => {}
        .Text(_) => assert(false),
    }
    0
}
)";
    const auto regPath = guard.path() / "codegen_reg.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(regPath, kRegSrc));
    const auto regC = guard.path() / "codegen_reg.c";
    const ProcResult regEmit = runCommand({selfHostBin.string(), "emit-c", regPath.string(), "-o", regC.string()});
    ASSERT_EQ(regEmit.exitCode, 0) << regEmit.stderrText;
    EXPECT_TRUE(regEmit.stderrText.empty()) << regEmit.stderrText;
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto regBin = guard.path() / ("codegen_reg_" + std::to_string(ci));
        if (!buildStandaloneProgram(regC, compilers[ci], regBin, buildErr)) {
            ADD_FAILURE() << "codegen_reg build failed with " << compilers[ci] << ":\n" << buildErr;
            continue;
        }
        const ProcResult regRun = runCommand({regBin.string()});
        EXPECT_EQ(regRun.exitCode, 0) << compilers[ci] << " stderr:\n" << regRun.stderrText;
        EXPECT_TRUE(regRun.stderrText.empty()) << compilers[ci] << " stderr:\n" << regRun.stderrText;
    }

    // Verify self-hosted check rejects non-Plain by-value iteration, trapping kernel ops, and bad kernel attributes.
    struct NegCase
    {
        const char* name;
        const char* source;
        const char* expectedCode;
    };
    const NegCase negCases[] = {
        {
            "for_non_plain.stria",
            "module neg_for\nfn f() needs Alloc {\n    var xs = Vec.[String].new()\n    Vec.push(inout xs, "
            "String.from_str(\"a\"))\n    for s in xs {\n        let _ = String.len(s)\n    }\n}\n",
            "E_SEMA_FOR_NON_PLAIN",
        },
        {
            "table_each_non_plain.stria",
            "module neg_tbl\ntable Rows { name: String }\nfn f() needs Alloc {\n    var t = Rows.new(2usize)\n    let "
            "_ = Table.insert(inout t, Rows.{ name: String.from_str(\"x\") })\n    Table.each(in t.col.name, |_, s| "
            "{\n        let _ = String.len(s)\n    })\n}\n",
            "E_SEMA_FOR_NON_PLAIN",
        },
        {
            "kernel_trap_add.stria",
            "module neg_kadd\n@compute(wg = (4, 1, 1), fp = .exact)\nfn k(gid: u32, dst: view mut [i32]) {\n    "
            "dst[gid] = dst[gid] + 1\n}\n",
            "E_SEMA_KERNEL_TRAPPING_OP",
        },
        {
            "kernel_trap_neg.stria",
            "module neg_kneg\n@compute(wg = (4, 1, 1), fp = .exact)\nfn k(gid: u32, dst: view mut [i32]) {\n    let v "
            "= "
            "dst[gid]\n    dst[gid] = -v\n}\n",
            "E_SEMA_KERNEL_TRAPPING_OP",
        },
        {
            "kernel_wg_overflow.stria",
            "module neg_kwg\n@compute(wg = (4294967296, 1, 1), fp = .exact)\nfn k(gid: u32, dst: view mut [u32]) {\n   "
            " "
            "dst[gid] = gid\n}\n",
            "E_SEMA_KERNEL_ATTR",
        },
        {
            "kernel_dup_gid.stria",
            "module neg_kgid\n@compute(wg = (4, 1, 1), fp = .exact)\nfn k(gid1: u32, gid2: u32, dst: view mut [u32]) "
            "{\n    dst[gid1] = gid2\n}\n",
            "E_SEMA_KERNEL_PARAM",
        },
        {
            "kernel_bad_fp.stria",
            "module neg_kfp\n@compute(wg = (4, 1, 1), fp = .bogus)\nfn k(gid: u32, dst: view mut [u32]) {\n    "
            "dst[gid] "
            "= gid\n}\n",
            "E_SEMA_KERNEL_ATTR",
        },
    };
    for (const auto& nc : negCases) {
        const auto p = guard.path() / nc.name;
        if (!StriaTest::writeTextFile(p, nc.source)) {
            ADD_FAILURE() << "failed to write " << nc.name;
            continue;
        }
        const ProcResult r = runCommand({selfHostBin.string(), "check", "--json", p.string()});
        EXPECT_NE(r.exitCode, 0) << nc.name << " stdout:\n" << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << nc.name << " stderr:\n" << r.stderrText;
        EXPECT_NE(r.stdoutText.find(nc.expectedCode), std::string::npos) << nc.name << " stdout:\n" << r.stdoutText;
    }

    // Verify self-hosted query ir --json reports CSE and BCE eliminations.
    constexpr std::string_view kIrProbe = R"(module ir_probe

fn cse_and_bce(xs: view [i32], a: i32, b: i32) -> i32 {
    let x = a +% b
    let y = b +% a
    var acc = x +% y
    for i in 0usize..Slice.len(xs) {
        acc = acc +% xs[i]
    }
    acc
}
)";
    const auto irPath = guard.path() / "ir_probe.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(irPath, kIrProbe));
    const ProcResult irRes = runCommand({selfHostBin.string(), "query", "ir", irPath.string(), "--json"});
    ASSERT_EQ(irRes.exitCode, 0) << irRes.stderrText;
    EXPECT_TRUE(irRes.stderrText.empty()) << irRes.stderrText;
    EXPECT_NE(irRes.stdoutText.find("\"ok\":true"), std::string::npos) << irRes.stdoutText;
    EXPECT_GE(extractJsonUint(irRes.stdoutText, "cse_eliminated"), 1ULL) << irRes.stdoutText;
    EXPECT_GE(extractJsonUint(irRes.stdoutText, "bce_eliminated"), 1ULL) << irRes.stdoutText;
}

TEST(SelfHostBootstrapTest, SharedSelfHostCacheBuildsAndReusesGen2AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const auto gen2First = StriaTest::ensureSelfHostGen2();
    ASSERT_TRUE(gen2First.has_value()) << gen2First.error();

    struct stat gen1StatFirst{};
    struct stat gen2StatFirst{};
    struct stat gen1CStatFirst{};
    ASSERT_EQ(::stat(gen2First->gen1.c_str(), &gen1StatFirst), 0);
    ASSERT_EQ(::stat(gen2First->gen2.c_str(), &gen2StatFirst), 0);
    ASSERT_EQ(::stat(gen2First->gen1C.c_str(), &gen1CStatFirst), 0);

    const auto gen2Second = StriaTest::ensureSelfHostGen2();
    ASSERT_TRUE(gen2Second.has_value()) << gen2Second.error();

    struct stat gen1StatSecond{};
    struct stat gen2StatSecond{};
    struct stat gen1CStatSecond{};
    ASSERT_EQ(::stat(gen2Second->gen1.c_str(), &gen1StatSecond), 0);
    ASSERT_EQ(::stat(gen2Second->gen2.c_str(), &gen2StatSecond), 0);
    ASSERT_EQ(::stat(gen2Second->gen1C.c_str(), &gen1CStatSecond), 0);

    std::error_code canonEc;
    const auto canonCacheRoot = std::filesystem::weakly_canonical(std::filesystem::path(STRIA_TEST_CACHE_DIR), canonEc);
    const auto expectedCacheRoot =
        (!canonEc && !canonCacheRoot.empty()) ? canonCacheRoot : std::filesystem::path(STRIA_TEST_CACHE_DIR);

    EXPECT_EQ(gen2First->cacheDir, gen2Second->cacheDir);
    EXPECT_EQ(gen2First->stdDir, gen2First->cacheDir / "std");
    EXPECT_EQ(gen2First->gen1, gen2Second->gen1);
    EXPECT_EQ(gen2First->gen2, gen2Second->gen2);
    EXPECT_EQ(gen2First->gen1C, gen2Second->gen1C);
    EXPECT_EQ(gen2First->cacheDir.parent_path(), expectedCacheRoot);
    EXPECT_TRUE(std::filesystem::is_directory(gen2First->stdDir));
    EXPECT_TRUE(std::filesystem::exists(gen2First->gen1));
    EXPECT_TRUE(std::filesystem::exists(gen2First->gen2));
    EXPECT_TRUE(std::filesystem::exists(gen2First->gen1C));
    EXPECT_EQ(gen1StatFirst.st_dev, gen1StatSecond.st_dev);
    EXPECT_EQ(gen1StatFirst.st_ino, gen1StatSecond.st_ino);
    EXPECT_EQ(gen2StatFirst.st_dev, gen2StatSecond.st_dev);
    EXPECT_EQ(gen2StatFirst.st_ino, gen2StatSecond.st_ino);
    EXPECT_EQ(gen1CStatFirst.st_dev, gen1CStatSecond.st_dev);
    EXPECT_EQ(gen1CStatFirst.st_ino, gen1CStatSecond.st_ino);

    const auto nativeFirst = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(nativeFirst.has_value()) << nativeFirst.error();

    struct stat nativeStatFirst{};
    ASSERT_EQ(::stat(nativeFirst->native.c_str(), &nativeStatFirst), 0);

    std::expected<StriaTest::SelfHostBinaries, std::string> nativeSecond;
    {
        // Verify ensureSelfHostNative() never blocks on .build.lock held by a concurrent gen2 build.
        const auto buildLockPath = gen2First->cacheDir / ".build.lock";
        struct BuildLockHolder
        {
            int fd = -1;
            ~BuildLockHolder()
            {
                if (fd >= 0) {
                    ::flock(fd, LOCK_UN);
                    ::close(fd);
                }
            }
        } buildLock;
        buildLock.fd = ::open(buildLockPath.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        ASSERT_GE(buildLock.fd, 0);
        int flockRc = 0;
        do {
            flockRc = ::flock(buildLock.fd, LOCK_EX);
        } while (flockRc != 0 && errno == EINTR);
        ASSERT_EQ(flockRc, 0);

        nativeSecond = StriaTest::ensureSelfHostNative();
    }
    ASSERT_TRUE(nativeSecond.has_value()) << nativeSecond.error();

    struct stat nativeStatSecond{};
    ASSERT_EQ(::stat(nativeSecond->native.c_str(), &nativeStatSecond), 0);

    EXPECT_EQ(nativeFirst->cacheDir, gen2First->cacheDir);
    EXPECT_EQ(nativeFirst->native, nativeSecond->native);
    EXPECT_FALSE(nativeFirst->native.empty());
    EXPECT_TRUE(std::filesystem::exists(nativeFirst->native));
    EXPECT_EQ(nativeStatFirst.st_dev, nativeStatSecond.st_dev);
    EXPECT_EQ(nativeStatFirst.st_ino, nativeStatSecond.st_ino);

    const auto helloSrc = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "hello.stria";
    const ProcResult chk = runCommand({nativeFirst->native.string(), "check", "--json", helloSrc.string()});
    EXPECT_EQ(chk.exitCode, 0) << "stdout:\n" << chk.stdoutText << "\nstderr:\n" << chk.stderrText;
    EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;
    EXPECT_NE(chk.stdoutText.find("\"ok\":true"), std::string::npos) << chk.stdoutText;
}

TEST(SelfHostBootstrapTest, SliceFillCopyAndCopyAtParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_slice_ops");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto selfHostNative = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();

    // Test Slice.fill, Slice.copy, and five-argument Slice.copy_at on u8, i64, and 16-byte struct slices and arrays.
    constexpr std::string_view kSliceOpsSrc = R"(module slice_ops_parity

@flat
struct Pair16 {
    hi: u64,
    lo: u64,
}

fn fill_u8_slice(inout dst: view mut [u8], val: u8) {
    Slice.fill(inout dst, val)
}

fn fill_i64_slice(inout dst: view mut [i64], val: i64) {
    Slice.fill(inout dst, val)
}

fn fill_pair_slice(inout dst: view mut [Pair16], val: Pair16) {
    Slice.fill(inout dst, val)
}

fn diverge_slice_copy(inout dst: view mut [u8], flag: bool) -> usize {
    if flag {
        let _ = Slice.copy(inout dst, { return 7usize })
    }
    0usize
}

fn diverge_slice_copy_at(inout dst: view mut [u8], src: view [u8], flag: bool) {
    if flag {
        Slice.copy_at(inout dst, 0usize, src, 0usize, { return })
    }
}

fn diverge_slice_fill(inout dst: view mut [u8], flag: bool) {
    if flag {
        Slice.fill(inout dst, { return })
    }
}

fn main() -> i32 {
    assert(size_of.[Pair16]() == 16usize)

    // Exercise u8 slices and arrays with fill, copy, and copy_at.
    var b_arr: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    Slice.fill(inout b_arr, 0x5Au8)
    assert(b_arr[0usize] == 0x5Au8)
    assert(b_arr[7usize] == 0x5Au8)

    var b_mut = Slice.as_mut(inout b_arr)
    fill_u8_slice(inout b_mut, 0x2Eu8)
    assert(b_mut[0usize] == 0x2Eu8)
    assert(b_mut[7usize] == 0x2Eu8)

    let b_copied = Slice.copy(inout b_mut, "abcd")
    assert(b_copied == 4usize)
    Slice.copy_at(inout b_mut, 4usize, "WXYZ", 1usize, 3usize)
    assert(b_mut[0usize] == 97u8)
    assert(b_mut[3usize] == 100u8)
    assert(b_mut[4usize] == 88u8)
    assert(b_mut[5usize] == 89u8)
    assert(b_mut[6usize] == 90u8)
    assert(b_mut[7usize] == 0x2Eu8)

    assert(diverge_slice_copy(inout b_mut, true) == 7usize)
    assert(diverge_slice_copy(inout b_mut, false) == 0usize)
    diverge_slice_copy_at(inout b_mut, "xy", true)
    diverge_slice_fill(inout b_mut, true)
    assert(b_mut[6usize] == 90u8)

    // Exercise i64 slices and arrays to confirm eight-byte element sizing.
    var i_dst: [i64; 5] = [0i64, 0i64, 0i64, 0i64, 0i64]
    let i_src: [i64; 5] = [
        0x1122334455667701i64,
        0x2233445566778802i64,
        0x3344556677889903i64,
        0x445566778899AA04i64,
        -0x0102030405060708i64,
    ]
    let i_fill_val: i64 = 0x0F1E2D3C4B5A6978i64
    var i_mut = Slice.as_mut(inout i_dst)
    fill_i64_slice(inout i_mut, i_fill_val)
    assert(i_mut[0usize] == i_fill_val)
    assert(i_mut[4usize] == i_fill_val)

    let i_copied = Slice.copy(inout i_mut, Slice.sub(Slice.as_view(i_src), 0usize, 2usize))
    assert(i_copied == 2usize)
    assert(i_mut[0usize] == i_src[0usize])
    assert(i_mut[1usize] == i_src[1usize])
    assert(i_mut[2usize] == i_fill_val)

    Slice.copy_at(inout i_mut, 2usize, i_src, 2usize, 3usize)
    assert(i_mut[2usize] == i_src[2usize])
    assert(i_mut[3usize] == i_src[3usize])
    assert(i_mut[4usize] == i_src[4usize])

    var i_arr_dst: [i64; 3] = [0i64, 0i64, 0i64]
    Slice.fill(inout i_arr_dst, -987654321012345i64)
    assert(i_arr_dst[0usize] == -987654321012345i64)
    assert(i_arr_dst[2usize] == -987654321012345i64)
    let i_arr_copied = Slice.copy(inout i_arr_dst, [1000000000001i64, 2000000000002i64])
    assert(i_arr_copied == 2usize)
    assert(i_arr_dst[0usize] == 1000000000001i64)
    assert(i_arr_dst[1usize] == 2000000000002i64)
    assert(i_arr_dst[2usize] == -987654321012345i64)

    // Exercise 16-byte struct slices and arrays to confirm full element sizing.
    let sentinel = Pair16.{ hi: 0xDEADBEEFCAFEBABEu64, lo: 0x0123456789ABCDEFu64 }
    let p_src: [Pair16; 4] = [
        Pair16.{ hi: 0x1000000000000001u64, lo: 0xA000000000000001u64 },
        Pair16.{ hi: 0x2000000000000002u64, lo: 0xB000000000000002u64 },
        Pair16.{ hi: 0x3000000000000003u64, lo: 0xC000000000000003u64 },
        Pair16.{ hi: 0x4000000000000004u64, lo: 0xD000000000000004u64 },
    ]
    var p_dst: [Pair16; 4] = [
        Pair16.{ hi: 0u64, lo: 0u64 },
        Pair16.{ hi: 0u64, lo: 0u64 },
        Pair16.{ hi: 0u64, lo: 0u64 },
        Pair16.{ hi: 0u64, lo: 0u64 },
    ]
    var p_mut = Slice.as_mut(inout p_dst)
    fill_pair_slice(inout p_mut, sentinel)
    assert(p_mut[0usize].hi == sentinel.hi)
    assert(p_mut[0usize].lo == sentinel.lo)
    assert(p_mut[3usize].hi == sentinel.hi)
    assert(p_mut[3usize].lo == sentinel.lo)

    let p_copied = Slice.copy(inout p_mut, Slice.sub(Slice.as_view(p_src), 0usize, 2usize))
    assert(p_copied == 2usize)
    assert(p_mut[0usize].hi == p_src[0usize].hi)
    assert(p_mut[0usize].lo == p_src[0usize].lo)
    assert(p_mut[1usize].hi == p_src[1usize].hi)
    assert(p_mut[1usize].lo == p_src[1usize].lo)
    assert(p_mut[2usize].hi == sentinel.hi)
    assert(p_mut[2usize].lo == sentinel.lo)

    Slice.copy_at(inout p_mut, 2usize, p_src, 2usize, 2usize)
    assert(p_mut[2usize].hi == p_src[2usize].hi)
    assert(p_mut[2usize].lo == p_src[2usize].lo)
    assert(p_mut[3usize].hi == p_src[3usize].hi)
    assert(p_mut[3usize].lo == p_src[3usize].lo)

    io.println(b_mut[6usize])
    io.println(i_mut[4usize])
    io.println(p_mut[3usize].hi)
    io.println(p_mut[3usize].lo)
    0
}
)";

    const auto srcPath = guard.path() / "slice_ops_parity.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSliceOpsSrc));

    const std::string expectedStdout = "90\n-72623859790382856\n4611686018427387908\n14987979559889010692\n";

    struct EmitDriver
    {
        const char* label;
        std::string compilerBin;
    };
    const EmitDriver drivers[] = {
        {"bootstrap", STRIA_BIN_PATH},
        {"native_emit_c", selfHostNative->native.string()},
    };

    std::string buildErr;
    for (const auto& drv : drivers) {
        SCOPED_TRACE(drv.label);
        const auto cPath = guard.path() / (std::string("slice_ops_") + drv.label + ".c");
        const ProcResult emitRes = runCommand({drv.compilerBin, "emit-c", srcPath.string(), "-o", cPath.string()});
        EXPECT_EQ(emitRes.exitCode, 0) << drv.label << " emit-c stderr:\n"
                                       << emitRes.stderrText << "\nstdout:\n"
                                       << emitRes.stdoutText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << drv.label << " emit-c stderr:\n" << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            continue;
        }

        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const auto binPath = guard.path() / (std::string("slice_ops_") + drv.label + "_" + std::to_string(ci));
            if (!buildStandaloneProgram(cPath, compilers[ci], binPath, buildErr)) {
                ADD_FAILURE() << drv.label << " (" << compilers[ci] << ") build failed:\n" << buildErr;
                continue;
            }
            const ProcResult runRes = runCommand({binPath.string()});
            EXPECT_EQ(runRes.exitCode, 0) << drv.label << " (" << compilers[ci] << ") stderr:\n" << runRes.stderrText;
            EXPECT_TRUE(runRes.stderrText.empty()) << drv.label << " (" << compilers[ci] << ") stderr:\n"
                                                   << runRes.stderrText;
            EXPECT_EQ(runRes.stdoutText, expectedStdout) << drv.label << " (" << compilers[ci] << ")";
        }
    }

    // Verify native x86_64 execution of Slice.fill, Slice.copy, and Slice.copy_at.
    constexpr std::string_view kNativeSliceFillCopySrc = R"(module slice_fill_copy_native

@flat
struct Pair16 {
    hi: u64,
    lo: u64,
}

fn main() -> i32 {
    var b_arr: [u8; 7] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    var b_mut = Slice.as_mut(inout b_arr)
    Slice.fill(inout b_mut, 0x33u8)
    assert(b_mut[0usize] == 0x33u8)
    assert(b_mut[6usize] == 0x33u8)
    let bc = Slice.copy(inout b_mut, "hi!")
    assert(bc == 3usize)
    assert(b_mut[0usize] == 104u8)
    assert(b_mut[2usize] == 33u8)
    assert(b_mut[3usize] == 0x33u8)
    Slice.copy_at(inout b_mut, 3usize, "WXYZ", 1usize, 3usize)
    Slice.copy_at(inout b_mut, 7usize, "", 0usize, 0usize)
    assert(b_mut[3usize] == 88u8)
    assert(b_mut[4usize] == 89u8)
    assert(b_mut[5usize] == 90u8)
    assert(b_mut[6usize] == 0x33u8)

    var i_arr: [i64; 4] = [0i64, 0i64, 0i64, 0i64]
    let i_src: [i64; 3] = [0x1122334455667701i64, -0x0102030405060708i64, 0x3344556677889903i64]
    var i_mut = Slice.as_mut(inout i_arr)
    Slice.fill(inout i_mut, 0x0F1E2D3C4B5A6978i64)
    assert(i_mut[3usize] == 0x0F1E2D3C4B5A6978i64)
    let ic = Slice.copy(inout i_mut, Slice.sub(Slice.as_view(i_src), 0usize, 2usize))
    assert(ic == 2usize)
    assert(i_mut[0usize] == i_src[0usize])
    assert(i_mut[1usize] == i_src[1usize])
    assert(i_mut[2usize] == 0x0F1E2D3C4B5A6978i64)
    Slice.copy_at(inout i_mut, 2usize, i_src, 1usize, 2usize)
    Slice.copy_at(inout i_mut, 0usize, i_src, 0usize, 0usize)
    assert(i_mut[2usize] == i_src[1usize])
    assert(i_mut[3usize] == i_src[2usize])

    let sentinel = Pair16.{ hi: 0xDEADBEEFCAFEBABEu64, lo: 0x0123456789ABCDEFu64 }
    let p_src: [Pair16; 3] = [
        Pair16.{ hi: 0x1000000000000001u64, lo: 0xA000000000000001u64 },
        Pair16.{ hi: 0x2000000000000002u64, lo: 0xB000000000000002u64 },
        Pair16.{ hi: 0x3000000000000003u64, lo: 0xC000000000000003u64 },
    ]
    var p_arr: [Pair16; 4] = [
        Pair16.{ hi: 0u64, lo: 0u64 },
        Pair16.{ hi: 0u64, lo: 0u64 },
        Pair16.{ hi: 0u64, lo: 0u64 },
        Pair16.{ hi: 0u64, lo: 0u64 },
    ]
    var p_mut = Slice.as_mut(inout p_arr)
    Slice.fill(inout p_mut, sentinel)
    assert(p_mut[3usize].hi == sentinel.hi)
    assert(p_mut[3usize].lo == sentinel.lo)
    let pc = Slice.copy(inout p_mut, Slice.sub(Slice.as_view(p_src), 0usize, 2usize))
    assert(pc == 2usize)
    assert(p_mut[0usize].hi == p_src[0usize].hi)
    assert(p_mut[1usize].lo == p_src[1usize].lo)
    assert(p_mut[2usize].hi == sentinel.hi)
    Slice.copy_at(inout p_mut, 2usize, p_src, 1usize, 2usize)
    Slice.copy_at(inout p_mut, 4usize, p_src, 3usize, 0usize)
    assert(p_mut[2usize].hi == p_src[1usize].hi)
    assert(p_mut[2usize].lo == p_src[1usize].lo)
    assert(p_mut[3usize].hi == p_src[2usize].hi)
    assert(p_mut[3usize].lo == p_src[2usize].lo)

    io.println(b_mut[5usize])
    io.println(i_mut[3usize])
    io.println(p_mut[3usize].hi)
    io.println(p_mut[3usize].lo)
    0
}
)";

    const auto nativeSrcPath = guard.path() / "slice_fill_copy_native.stria";
    if (!StriaTest::writeTextFile(nativeSrcPath, kNativeSliceFillCopySrc)) {
        ADD_FAILURE() << "failed to write " << nativeSrcPath;
    } else {
        const auto nativeBinPath = guard.path() / "slice_fill_copy_native_bin";
        const ProcResult nativeBuild = runCommand(
            {selfHostNative->native.string(), "build-native", nativeSrcPath.string(), "-o", nativeBinPath.string()});
        EXPECT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                           << nativeBuild.stdoutText << "\nstderr:\n"
                                           << nativeBuild.stderrText;
        EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;
        if (nativeBuild.exitCode == 0) {
            const ProcResult nativeRun = runCommand({nativeBinPath.string()});
            EXPECT_EQ(nativeRun.exitCode, 0) << "stdout:\n"
                                             << nativeRun.stdoutText << "\nstderr:\n"
                                             << nativeRun.stderrText;
            EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
            EXPECT_EQ(nativeRun.stdoutText, "90\n3694171492931115267\n3458764513820540931\n13835058055282163715\n");
        }
    }

    // Verify self-hosted compiler rejects invalid Slice.copy, Slice.copy_at, and Slice.fill calls.
    struct SliceNegCase
    {
        const char* name;
        const char* source;
        const char* expectedCode;
    };
    const SliceNegCase negCases[] = {
        {
            "slice_copy_elem_mismatch.stria",
            "module neg_sc\nfn f() {\n    var d: [u8; 4] = [0u8, 0u8, 0u8, 0u8]\n    let s: [i64; 2] = [1i64, 2i64]\n"
            "    let _ = Slice.copy(inout d, s)\n}\n",
            "E_SEMA_TYPE_MISMATCH",
        },
        {
            "slice_copy_at_elem_mismatch.stria",
            "module neg_sca\nfn f() {\n    var d: [i64; 4] = [0i64, 0i64, 0i64, 0i64]\n"
            "    Slice.copy_at(inout d, 0usize, \"ab\", 0usize, 2usize)\n}\n",
            "E_SEMA_TYPE_MISMATCH",
        },
        {
            "slice_copy_at_bad_arity.stria",
            "module neg_sca_arity\nfn f() {\n    var d: [u8; 4] = [0u8, 0u8, 0u8, 0u8]\n"
            "    Slice.copy_at(inout d, 0usize, \"ab\")\n}\n",
            "E_SEMA_CALL_ARITY",
        },
        {
            "slice_fill_immut_slice.stria",
            "module neg_sf_immut\nfn f(s: view [u8]) {\n    var v = s\n    Slice.fill(inout v, 1u8)\n}\n",
            "E_SEMA_TYPE_MISMATCH",
        },
        {
            "slice_fill_non_plain.stria",
            "module neg_sf_plain\nfn f() needs Alloc {\n    var xs = Vec.[String].new()\n"
            "    Vec.push(inout xs, String.from_str(\"a\"))\n    var m = Vec.as_mut_slice(inout xs)\n"
            "    Slice.fill(inout m, String.from_str(\"b\"))\n}\n",
            "E_SEMA_NOT_PLAIN",
        },
        {
            "slice_copy_transitive_alias.stria",
            "module neg_sc_alias2\nfn f() {\n    var arr: [u8; 4] = [1u8, 2u8, 3u8, 4u8]\n"
            "    let v1 = Slice.as_view(arr)\n    let v2 = Slice.sub(v1, 0usize, 2usize)\n"
            "    let _ = Slice.copy(inout arr, v2)\n}\n",
            "E_SEMA_ALIAS_CONFLICT",
        },
        {
            "slice_fill_self_alias.stria",
            "module neg_sf_alias\nfn f() {\n    var arr: [u8; 4] = [1u8, 2u8, 3u8, 4u8]\n"
            "    Slice.fill(inout arr, arr[0usize])\n}\n",
            "E_SEMA_ALIAS_CONFLICT",
        },
        {
            "slice_copy_at_offset_alias.stria",
            "module neg_sca_off_alias\nfn f() {\n    var arr: [usize; 4] = [0usize, 1usize, 2usize, 3usize]\n"
            "    let src: [usize; 2] = [9usize, 8usize]\n"
            "    Slice.copy_at(inout arr, arr[0usize], src, 0usize, 1usize)\n}\n",
            "E_SEMA_ALIAS_CONFLICT",
        },
    };
    for (const auto& nc : negCases) {
        SCOPED_TRACE(nc.name);
        const auto p = guard.path() / nc.name;
        if (!StriaTest::writeTextFile(p, nc.source)) {
            ADD_FAILURE() << "failed to write " << nc.name;
            continue;
        }
        const ProcResult r = runCommand({selfHostNative->native.string(), "check", "--json", p.string()});
        EXPECT_NE(r.exitCode, 0) << nc.name << " stdout:\n" << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << nc.name << " stderr:\n" << r.stderrText;
        EXPECT_NE(r.stdoutText.find(nc.expectedCode), std::string::npos) << nc.name << " stdout:\n" << r.stdoutText;
    }
}

TEST(SelfHostBootstrapTest, IndependentProcessesEmitByteIdenticalCAndNativeOutputs)
{
    const std::filesystem::path sourceRoot(STRIA_SOURCE_DIR);
    const StriaTest::ScopedSetEnv pinStdDir("STRIA_STD_DIR", (sourceRoot / "std").string());
    const StriaTest::ScopedSetEnv noCache("STRIA_NO_CACHE", "1");

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto selfHostNative = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();
    const std::filesystem::path& striaBin = selfHostNative->native;

    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_det_seeds");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Build a multi-module package that exercises StableVec pools, StrMap.with_seed(0) rodata
    // deduplication, generics, fmt calls, and fallible catch.
    const auto pkgDir = guard.path() / "det_pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(
        pkgDir / "stria.toml",
        "[package]\nname = \"det_pkg\"\nversion = \"0.1.0\"\nedition = \"2026\"\nentry = \"src/main.stria\"\n"));

    constexpr std::string_view kHelperSrc = R"(module helper

pub enum HelperErr {
    Zero,
    Negative,
}

pub fn checked_scale[T](x: i64, factor: i64, tag: Str) -> i64 fails HelperErr {
    let _ = tag
    if x == 0i64 {
        fail HelperErr.Zero
    }
    if x < 0i64 {
        fail HelperErr.Negative
    }
    x *% factor
}
)";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "helper.stria", kHelperSrc));

    constexpr std::string_view kMainSrc = R"(module main

import helper
import std/collections/stable_vec as stable_vec

fn pick_label(i: usize) -> Str {
    if (i % 5usize) == 0usize {
        return "alpha_rodata_key"
    }
    if (i % 5usize) == 1usize {
        return "beta_rodata_key"
    }
    if (i % 5usize) == 2usize {
        return "gamma_rodata_key"
    }
    if (i % 5usize) == 3usize {
        return ""
    }
    "delta_rodata_key"
}

fn main() -> i32 needs Alloc {
    var pool = stable_vec.StableVec.[i64].new()
    var sum: i64 = 0i64
    for i in 0usize..40usize {
        let lbl = pick_label(i)
        let raw = i64.from(i) - 2i64
        let v = helper.checked_scale.[u32](raw, 3i64, lbl) catch |_e| { 1i64 }
        let _ = stable_vec.StableVec.push(inout pool, v)
        sum = sum +% v
    }
    let msg = String.fmt("count={} sum={} tag={}", stable_vec.StableVec.len(in pool), sum, pick_label(0usize))
    io.println(String.as_str(msg))
    0
}
)";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "main.stria", kMainSrc));

    // Two independent emit-c processes must produce byte-for-byte identical C11.
    const auto cOutA = guard.path() / "det_a.c";
    const auto cOutB = guard.path() / "det_b.c";
    const ProcResult cResA = runCommand({striaBin.string(), "emit-c", pkgDir.string(), "-o", cOutA.string()});
    const ProcResult cResB = runCommand({striaBin.string(), "emit-c", pkgDir.string(), "-o", cOutB.string()});
    ASSERT_EQ(cResA.exitCode, 0) << cResA.stderrText;
    ASSERT_EQ(cResB.exitCode, 0) << cResB.stderrText;
    EXPECT_TRUE(cResA.stderrText.empty()) << cResA.stderrText;
    EXPECT_TRUE(cResB.stderrText.empty()) << cResB.stderrText;

    std::string cBytesA;
    std::string cBytesB;
    ASSERT_TRUE(readFileBytes(cOutA, cBytesA));
    ASSERT_TRUE(readFileBytes(cOutB, cBytesB));
    EXPECT_GT(cBytesA.size(), 1000U);
    EXPECT_EQ(cBytesA, cBytesB) << "emit-c output varied across independent compiler processes";

    // Two independent build-native processes must produce byte-for-byte identical ELF64 binaries.
    const auto natOutA = guard.path() / "det_nat_a";
    const auto natOutB = guard.path() / "det_nat_b";
    const ProcResult natResA = runCommand({striaBin.string(), "build-native", pkgDir.string(), "-o", natOutA.string()});
    const ProcResult natResB = runCommand({striaBin.string(), "build-native", pkgDir.string(), "-o", natOutB.string()});
    ASSERT_EQ(natResA.exitCode, 0) << natResA.stderrText;
    ASSERT_EQ(natResB.exitCode, 0) << natResB.stderrText;
    EXPECT_TRUE(natResA.stderrText.empty()) << natResA.stderrText;
    EXPECT_TRUE(natResB.stderrText.empty()) << natResB.stderrText;

    std::string natBytesA;
    std::string natBytesB;
    ASSERT_TRUE(readFileBytes(natOutA, natBytesA));
    ASSERT_TRUE(readFileBytes(natOutB, natBytesB));
    EXPECT_GT(natBytesA.size(), 4096U);
    EXPECT_EQ(natBytesA, natBytesB) << "build-native output varied across independent compiler processes";

    // Execute the emitted native binary to confirm runtime correctness.
    const ProcResult runNat = runCommand({natOutA.string()});
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, "count=40 sum=2112 tag=alpha_rodata_key\n");

    // Two independent emit-c processes on a @compute program exercising spirv_emit U64Map.with_seed(0)
    // must produce byte-for-byte identical C11 (including embedded SPIR-V tables).
    constexpr std::string_view kKernelDetSrc = R"(module det_kernel

@flat @layout(std430)
struct KernelParams {
    scale: f32,
    bias: f32,
    count: u32,
}

@compute(wg = (4, 1, 1), fp = .exact)
fn saxpy_det(gid: u32, p: KernelParams, src: view [f32], dst: view mut [f32]) {
    if gid < p.count {
        let base = if gid == 0u32 { 0.0f32 } else { src[gid] }
        dst[gid] = f32.fma(base, p.scale, p.bias)
    }
}

fn main() -> i32 {
    let spv = Shader.spirv(saxpy_det)
    io.println(Slice.len(spv))
    0
}
)";
    const auto kernelPath = guard.path() / "det_kernel.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(kernelPath, kKernelDetSrc));
    const auto kcOutA = guard.path() / "det_kernel_a.c";
    const auto kcOutB = guard.path() / "det_kernel_b.c";
    const ProcResult kcResA = runCommand({striaBin.string(), "emit-c", kernelPath.string(), "-o", kcOutA.string()});
    const ProcResult kcResB = runCommand({striaBin.string(), "emit-c", kernelPath.string(), "-o", kcOutB.string()});
    ASSERT_EQ(kcResA.exitCode, 0) << kcResA.stderrText;
    ASSERT_EQ(kcResB.exitCode, 0) << kcResB.stderrText;
    EXPECT_TRUE(kcResA.stderrText.empty()) << kcResA.stderrText;
    EXPECT_TRUE(kcResB.stderrText.empty()) << kcResB.stderrText;
    std::string kcBytesA;
    std::string kcBytesB;
    ASSERT_TRUE(readFileBytes(kcOutA, kcBytesA));
    ASSERT_TRUE(readFileBytes(kcOutB, kcBytesB));
    EXPECT_GT(kcBytesA.size(), 1000U);
    EXPECT_EQ(kcBytesA, kcBytesB) << "kernel SPIR-V emit-c output varied across independent compiler processes";

    // Two independent check --json processes must produce byte-for-byte identical JSON.
    const ProcResult chkA = runCommand({striaBin.string(), "check", "--json", pkgDir.string()});
    const ProcResult chkB = runCommand({striaBin.string(), "check", "--json", pkgDir.string()});
    ASSERT_EQ(chkA.exitCode, 0) << chkA.stderrText;
    ASSERT_EQ(chkB.exitCode, 0) << chkB.stderrText;
    EXPECT_TRUE(chkA.stderrText.empty()) << chkA.stderrText;
    EXPECT_TRUE(chkB.stderrText.empty()) << chkB.stderrText;
    EXPECT_NE(chkA.stdoutText.find("\"ok\":true"), std::string::npos) << chkA.stdoutText;
    EXPECT_EQ(chkA.stdoutText, chkB.stdoutText);
}

TEST(SelfHostBootstrapTest, ParallelNativeEmissionRuntimeAndC11Parity)
{
    const std::filesystem::path sourceRoot(STRIA_SOURCE_DIR);
    const std::string stdDir = (sourceRoot / "std").string();
    const StriaTest::ScopedSetEnv pinStdDir("STRIA_STD_DIR", stdDir);
    const StriaTest::ScopedSetEnv noCache("STRIA_NO_CACHE", "1");

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto selfHostNative = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();
    const std::filesystem::path& striaBin = selfHostNative->native;

    const auto dir = StriaTest::makeUniqueTempDir("stria_parallel_native_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kHelperSrc = R"(module helper

pub fn scale_inline(v: i32) -> i32 {
    (v *% 3) +% 1
}

pub fn mix_deferred(a: i32, b: i32) -> i32 {
    var acc = a
    for i in 0i32..6i32 {
        acc = (acc *% 5) ^ (b +% i)
    }
    acc
}
)";

    // Build a static multi-module package with 24 worker functions covering 16-byte aligned
    // andps/andpd/f32x4 rodata, rodata strings, owned drops, independent for, Scope.spawn,
    // CFn.from_fn, and deferred imported inlineable helpers.
    const auto staticPkg = guard.path() / "static_par_pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(
        staticPkg / "stria.toml",
        "[package]\nname = \"static_par_pkg\"\nversion = \"0.1.0\"\nedition = \"2026\"\nentry = \"src/main.stria\"\n"
        "ffi_modules = [\"main\"]\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(staticPkg / "src" / "helper.stria", kHelperSrc));

    std::string staticMain =
        "module main\nimport helper\n"
        "struct OwnedBox { s: String, tag: i32 }\n"
        "fn cb_add(a: i32, b: i32) -> i32 { a +% b }\n";
    for (int i = 0; i < 24; ++i) {
        const std::string idx = std::to_string(i);
        staticMain += "fn work_" + idx + "(x: i32) -> i32 needs Alloc {\n"
                      "    let s = String.from_str(\"item_" + idx + "\")\n"
                      "    let ob = OwnedBox.{ s: move s, tag: helper.scale_inline(x +% " + idx + ") }\n"
                      "    let v4 = f32x4.splat(-1.5f32) + f32x4.splat(f32.from(x))\n"
                      "    let raw = -v4.x + 2.25f32\n"
                      "    let abs32 = f32.from_bits(f32.to_bits(raw) & 0x7FFFFFFFu32)\n"
                      "    let abs64 = f64.from_bits(f64.to_bits(f64.from(raw)) & 0x7FFFFFFFFFFFFFFFu64)\n"
                      "    var acc: i32 = ob.tag +% i32.trunc(f32.to_bits(abs32)) +% i32.trunc(f64.to_bits(abs64))\n"
                      "    for k in 0i32..4i32 { acc = acc +% k }\n"
                      "    acc +% helper.mix_deferred(i32.trunc(String.len(ob.s)), x)\n"
                      "}\n";
    }
    staticMain +=
        "fn par_fill(inout row: Vec[i32]) {\n"
        "    var sl = Vec.as_mut_slice(inout row)\n"
        "    independent for inout cell in sl {\n"
        "        cell = cell +% 1\n"
        "    }\n"
        "}\n"
        "fn main() -> i32 needs Alloc, Tasks {\n"
        "    var sum: i32 = 0\n";
    for (int i = 0; i < 24; ++i) {
        const std::string idx = std::to_string(i);
        staticMain += "    sum = sum +% work_" + idx + "(" + idx + ")\n";
    }
    staticMain +=
        "    let cb = CFn.from_fn(cb_add)\n"
        "    assert(!CFn.is_null(cb))\n"
        "    let factor: i32 = 3\n"
        "    let cl = |v: i32| -> i32 { (v *% factor) +% sum }\n"
        "    let cl_val = cl(7)\n"
        "    var v = Vec.[i32].new()\n"
        "    Vec.push(inout v, sum)\n"
        "    Vec.push(inout v, sum +% 7)\n"
        "    par_fill(inout v)\n"
        "    var spawned: i32 = 0\n"
        "    scope |s| {\n"
        "        let t = Scope.spawn(inout s, par || -> i32 needs Alloc { work_0(5) +% work_23(9) })\n"
        "        spawned = Task.join(move t)\n"
        "    }\n"
        "    let out = String.fmt(\"static={} {} {} {}\", v[0usize], v[1usize], spawned, cl_val)\n"
        "    io.println(String.as_str(out))\n"
        "    0\n"
        "}\n";
    ASSERT_TRUE(StriaTest::writeTextFile(staticPkg / "src" / "main.stria", staticMain));

    const std::vector<StriaTest::EnvOverride> emptyPathEnv = {
        {"PATH", std::string("")},
        {"STRIA_STD_DIR", stdDir},
        {"STRIA_NO_CACHE", std::string("1")},
    };

    const auto natA = guard.path() / "static_par_a";
    const auto natB = guard.path() / "static_par_b";
    const auto natDbg = guard.path() / "static_par_dbg";
    const ProcResult buildA = StriaTest::runCommandWithEnv(
        {striaBin.string(), "build-native", "--no-cache", staticPkg.string(), "-o", natA.string()}, emptyPathEnv);
    const ProcResult buildB = StriaTest::runCommandWithEnv(
        {striaBin.string(), "build-native", "--no-cache", staticPkg.string(), "-o", natB.string()}, emptyPathEnv);
    const ProcResult buildDbg = StriaTest::runCommandWithEnv(
        {striaBin.string(), "build-native", "--no-cache", "-g", staticPkg.string(), "-o", natDbg.string()},
        emptyPathEnv);
    ASSERT_EQ(buildA.exitCode, 0) << buildA.stderrText;
    ASSERT_EQ(buildB.exitCode, 0) << buildB.stderrText;
    ASSERT_EQ(buildDbg.exitCode, 0) << buildDbg.stderrText;
    EXPECT_TRUE(buildA.stderrText.empty()) << buildA.stderrText;
    EXPECT_TRUE(buildB.stderrText.empty()) << buildB.stderrText;
    EXPECT_TRUE(buildDbg.stderrText.empty()) << buildDbg.stderrText;

    std::string natBytesA;
    std::string natBytesB;
    std::string natDbgBytes;
    ASSERT_TRUE(readFileBytes(natA, natBytesA));
    ASSERT_TRUE(readFileBytes(natB, natBytesB));
    ASSERT_TRUE(readFileBytes(natDbg, natDbgBytes));
    EXPECT_EQ(natBytesA, natBytesB) << "parallel build-native output varied across runs";
    EXPECT_NE(natDbgBytes.find(".debug_info"), std::string::npos);
    EXPECT_NE(natDbgBytes.find(".debug_line"), std::string::npos);
    EXPECT_NE(natDbgBytes.find("work_0"), std::string::npos);
    EXPECT_NE(natDbgBytes.find("work_23"), std::string::npos);

    const ProcResult runNat = runCommand({natA.string()});
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runNat.stdoutText.empty());

    const ProcResult runDbg = runCommand({natDbg.string()});
    ASSERT_EQ(runDbg.exitCode, 0) << runDbg.stderrText;
    EXPECT_TRUE(runDbg.stderrText.empty()) << runDbg.stderrText;
    EXPECT_EQ(runDbg.stdoutText, runNat.stdoutText);

    const auto staticC = guard.path() / "static_par.c";
    const ProcResult emitStaticC =
        runCommand({striaBin.string(), "emit-c", staticPkg.string(), "-o", staticC.string()});
    ASSERT_EQ(emitStaticC.exitCode, 0) << emitStaticC.stderrText;
    EXPECT_TRUE(emitStaticC.stderrText.empty()) << emitStaticC.stderrText;
    std::string buildErr;
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto cBin = guard.path() / ("static_par_c_" + std::to_string(ci));
        ASSERT_TRUE(
            StriaSelfHost::buildStandaloneProgramWithFlags(staticC, compilers[ci], cBin, {}, buildErr, {"-pthread"}))
            << compilers[ci] << " build failed:\n"
            << buildErr;
        const ProcResult runC = runCommand({cBin.string()});
        EXPECT_EQ(runC.exitCode, runNat.exitCode) << compilers[ci] << " stderr:\n" << runC.stderrText;
        EXPECT_TRUE(runC.stderrText.empty()) << compilers[ci] << " stderr:\n" << runC.stderrText;
        EXPECT_EQ(runC.stdoutText, runNat.stdoutText) << compilers[ci];
    }

#if defined(__linux__)
    // Build a dynamic package exercising --link c, @extern("C"), glibc qsort with CFn.from_fn,
    // 16-byte aligned andps/andpd rodata masks, and deferred imported inlineable helpers.
    const auto dynPkg = guard.path() / "dyn_par_pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(
        dynPkg / "stria.toml",
        "[package]\nname = \"dyn_par_pkg\"\nversion = \"0.1.0\"\nedition = \"2026\"\nentry = \"src/main.stria\"\n"
        "ffi_modules = [\"main\"]\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(dynPkg / "src" / "helper.stria", kHelperSrc));

    std::string dynMain = R"(module main
import helper

@extern("C", symbol = "abs")
fn c_abs(x: i32) -> i32 needs Ffi

@extern("C", symbol = "calloc")
fn c_calloc(n: usize, sz: usize) -> CPtr[mut ()] needs Ffi

@extern("C", symbol = "free")
fn c_free(p: CPtr[mut ()]) needs Ffi

@extern("C", symbol = "qsort")
fn c_qsort(base: CPtr[mut ()], nmemb: usize, size: usize, compar: CFn[fn(CPtr[()], CPtr[()]) -> i32]) needs Ffi

fn cmp_i32(a: CPtr[()], b: CPtr[()]) -> i32 needs Ffi {
    let va = CPtr.read(CPtr.cast.[i32](a))
    let vb = CPtr.read(CPtr.cast.[i32](b))
    if va < vb { return -1 }
    if va > vb { return 1 }
    0
}
)";
    for (int i = 0; i < 24; ++i) {
        const std::string idx = std::to_string(i);
        dynMain += "fn dwork_" + idx + "(x: i32) -> i32 needs Ffi {\n"
                   "    let v = helper.scale_inline(x +% " + idx + ")\n"
                   "    let a = trust(\"c_abs\") { c_abs(-v) }\n"
                   "    let raw32 = -f32.from(a) - 0.5f32\n"
                   "    let abs32 = f32.from_bits(f32.to_bits(raw32) & 0x7FFFFFFFu32)\n"
                   "    let abs64 = f64.from_bits(f64.to_bits(f64.from(raw32)) & 0x7FFFFFFFFFFFFFFFu64)\n"
                   "    a +% i32.trunc(f32.to_bits(abs32)) +% i32.trunc(f64.to_bits(abs64))\n"
                   "}\n";
    }
    dynMain +=
        "fn main() -> i32 needs Alloc, Ffi {\n"
        "    var acc: i32 = 0\n";
    for (int i = 0; i < 24; ++i) {
        const std::string idx = std::to_string(i);
        dynMain += "    acc = acc +% dwork_" + idx + "(" + idx + ")\n";
    }
    dynMain += R"(    let vals = [19, -5, 42, 0, -11, 7]
    let cmp = CFn.from_fn(cmp_i32)
    var first: i32 = 0
    var last: i32 = 0
    trust("glibc qsort with CFn.from_fn") {
        let raw = c_calloc(6usize, size_of.[i32]())
        let ip = CPtr.cast_mut.[i32](raw)
        for i in 0usize..6usize {
            CPtr.write(CPtr.add(ip, i), vals[i])
        }
        c_qsort(raw, 6usize, size_of.[i32](), cmp)
        first = CPtr.read(CPtr.add(ip, 0usize))
        last = CPtr.read(CPtr.add(ip, 5usize))
        c_free(raw)
    }
    let out = String.fmt("dyn={} {} {}", acc, first, last)
    io.println(String.as_str(out))
    0
}
)";
    ASSERT_TRUE(StriaTest::writeTextFile(dynPkg / "src" / "main.stria", dynMain));

    const auto dynA = guard.path() / "dyn_par_a";
    const auto dynB = guard.path() / "dyn_par_b";
    const ProcResult dynBuildA = runCommand(
        {striaBin.string(), "build-native", "--no-cache", "--link", "c", dynPkg.string(), "-o", dynA.string()});
    const ProcResult dynBuildB = runCommand(
        {striaBin.string(), "build-native", "--no-cache", "--link", "c", dynPkg.string(), "-o", dynB.string()});
    ASSERT_EQ(dynBuildA.exitCode, 0) << dynBuildA.stderrText;
    ASSERT_EQ(dynBuildB.exitCode, 0) << dynBuildB.stderrText;
    EXPECT_TRUE(dynBuildA.stderrText.empty()) << dynBuildA.stderrText;
    EXPECT_TRUE(dynBuildB.stderrText.empty()) << dynBuildB.stderrText;

    std::string dynBytesA;
    std::string dynBytesB;
    ASSERT_TRUE(readFileBytes(dynA, dynBytesA));
    ASSERT_TRUE(readFileBytes(dynB, dynBytesB));
    EXPECT_EQ(dynBytesA, dynBytesB) << "parallel dynamic build-native output varied across runs";

    const ProcResult runDyn = runCommand({dynA.string()});
    ASSERT_EQ(runDyn.exitCode, 0) << runDyn.stderrText;
    EXPECT_TRUE(runDyn.stderrText.empty()) << runDyn.stderrText;
    EXPECT_NE(runDyn.stdoutText.find(" -11 42\n"), std::string::npos) << runDyn.stdoutText;

    const auto dynC = guard.path() / "dyn_par.c";
    const ProcResult emitDynC = runCommand({striaBin.string(), "emit-c", dynPkg.string(), "-o", dynC.string()});
    ASSERT_EQ(emitDynC.exitCode, 0) << emitDynC.stderrText;
    EXPECT_TRUE(emitDynC.stderrText.empty()) << emitDynC.stderrText;
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto cBin = guard.path() / ("dyn_par_c_" + std::to_string(ci));
        ASSERT_TRUE(
            StriaSelfHost::buildStandaloneProgramWithFlags(dynC, compilers[ci], cBin, {}, buildErr, {"-pthread"}))
            << compilers[ci] << " build failed:\n"
            << buildErr;
        const ProcResult runC = runCommand({cBin.string()});
        EXPECT_EQ(runC.exitCode, runDyn.exitCode) << compilers[ci] << " stderr:\n" << runC.stderrText;
        EXPECT_TRUE(runC.stderrText.empty()) << compilers[ci] << " stderr:\n" << runC.stderrText;
        EXPECT_EQ(runC.stdoutText, runDyn.stdoutText) << compilers[ci];
    }
#endif
}

TEST(SelfHostBootstrapTest, NativeDispatchCpuPreservesR8R9SliceArgs)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& striaBin = selfHost->native;

    const auto tempDir = StriaTest::makeUniqueTempDir("stria_selfhost_dispatch_r89");
    ASSERT_FALSE(tempDir.empty());
    const StriaTest::TempDirGuard guard(tempDir);
    constexpr std::string_view kSrc = R"(
module dispatch_r89_repro

@flat @layout(std430)
pub struct WavePush {
    count: u32,
    k_spring: f32,
    spread: f32,
    damping: f32,
}

@compute(wg = (4, 1, 1), fp = .exact)
pub fn vel_kernel(gid: u32, p: WavePush, heights: view [f32], vels: view mut [f32]) {
    if gid < p.count {
        let h = heights[gid]
        var acc = (-p.k_spring) * h
        if gid > 0u32 {
            acc = acc + ((heights[gid -% 1u32] - h) * p.spread)
        }
        let nxt = gid +% 1u32
        if nxt < p.count {
            acc = acc + ((heights[nxt] - h) * p.spread)
        }
        vels[gid] = (vels[gid] + acc) * p.damping
    }
}

@compute(wg = (4, 1, 1), fp = .exact)
pub fn height_kernel(gid: u32, p: WavePush, vels: view [f32], heights: view mut [f32]) {
    if gid < p.count {
        heights[gid] = f32.min(40.0f32, f32.max(-40.0f32, heights[gid] + vels[gid]))
    }
}

struct Grid {
    enabled: bool,
    heights: Vec[f32],
    vels: Vec[f32],
    wave_speed: f32,
    damping: f32,
}

fn step_compute(inout g: Grid) -> f32 {
    if !g.enabled {
        return 0.0f32
    }
    let n = Vec.len(g.heights)
    if n == 0usize {
        return 0.0f32
    }
    let nu = u32.trunc(n)
    let wg_x = (nu + 3u32) / 4u32
    var live_acc: f32 = g.wave_speed + g.damping
    let push_vel: Shader.Push[vel_kernel] = Shader.Push.[vel_kernel].{
        count: nu,
        k_spring: 0.06f32,
        spread: g.wave_speed,
        damping: g.damping,
    }
    let hs_v = Vec.as_slice(g.heights)
    let vs_m = Vec.as_mut_slice(inout g.vels)
    Shader.dispatch_cpu(vel_kernel, (wg_x, 1u32, 1u32), push_vel, hs_v, vs_m)
    live_acc = live_acc + g.vels[5usize]

    let push_h: Shader.Push[height_kernel] = Shader.Push.[height_kernel].{
        count: nu,
        k_spring: 0.06f32,
        spread: g.wave_speed,
        damping: g.damping,
    }
    let vs_v = Vec.as_slice(g.vels)
    let hs_m = Vec.as_mut_slice(inout g.heights)
    Shader.dispatch_cpu(height_kernel, (wg_x, 1u32, 1u32), push_h, vs_v, hs_m)
    live_acc + g.heights[5usize]
}

fn main() -> i32 needs Alloc {
    var hs = Vec.[f32].new()
    var vs = Vec.[f32].new()
    Vec.resize(inout hs, 39usize, 0.0f32)
    Vec.resize(inout vs, 39usize, 0.0f32)
    vs[5usize] = -18.0f32
    vs[27usize] = 22.0f32
    var g = Grid.{
        enabled: true,
        heights: move hs,
        vels: move vs,
        wave_speed: 0.22f32,
        damping: 0.96f32,
    }
    var acc: f32 = 0.0f32
    for _ in 0u32..50u32 {
        acc = acc + step_compute(inout g)
    }
    io.println(bitcast.[u32](g.heights[5usize]))
    io.println(bitcast.[u32](g.heights[27usize]))
    io.println(bitcast.[u32](acc))
    0
}
)";
    const auto srcPath = guard.path() / "dispatch_r89.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const auto natBin = guard.path() / "dispatch_r89_nat";
    const ProcResult natBuild =
        runCommand({striaBin.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_FALSE(natRun.stdoutText.empty());
    EXPECT_NE(natRun.stdoutText, "0\n0\n0\n");

    const auto cPath = guard.path() / "dispatch_r89.c";
    const ProcResult emitC = runCommand({striaBin.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    EXPECT_TRUE(emitC.stderrText.empty()) << emitC.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    std::string buildErr;
    const auto cBin = guard.path() / "dispatch_r89_c";
    ASSERT_TRUE(buildStandaloneProgram(cPath, compilers.front(), cBin, buildErr)) << buildErr;
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);
}

#endif

} // namespace SelfHostBootstrapDetail
