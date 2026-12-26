// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#if defined(__linux__) && defined(__x86_64__)
#include <sys/stat.h>
#endif

namespace SelfHostBootstrapDetail {

#if defined(__linux__) && defined(__x86_64__)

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
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_boot_unit");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "compiler";
    std::string copyErr;
    ASSERT_TRUE(copyDirExcludingCache(std::filesystem::path(STRIA_SOURCE_DIR) / "compiler", projDir, copyErr))
        << copyErr;

    const ProcResult res = runCommand({STRIA_BIN_PATH, "test", projDir.string()});
    ASSERT_EQ(res.exitCode, 0) << "stderr:\n" << res.stderrText << "\nstdout:\n" << res.stdoutText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS intern::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS source::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS diag::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS lexer::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS parser::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS ast::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS sys/os::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS manifest::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS modules::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS types::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS sema::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS rvsdg::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS spirv_emit::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS emit_c::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS x86_64::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS elf64::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS rvsdg_native::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS emit_native::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS obj_formats::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS emit_aarch64::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS emit_wasm32::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS main::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
}

TEST(SelfHostBootstrapTest, FixedPointSelfCompilationMatchesByteForByte)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_fixedpoint");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "compiler";
    const auto stdDir = guard.path() / "std";
    std::string copyErr;
    ASSERT_TRUE(copyDirExcludingCache(std::filesystem::path(STRIA_SOURCE_DIR) / "compiler", projDir, copyErr))
        << copyErr;
    ASSERT_TRUE(copyDirExcludingCache(std::filesystem::path(STRIA_SOURCE_DIR) / "std", stdDir, copyErr)) << copyErr;

    const auto bootC = guard.path() / "bootstrap.c";
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", bootC.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    ASSERT_TRUE(std::filesystem::exists(bootC));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    std::string refGen1Bytes;
    for (size_t i = 0; i < compilers.size(); ++i) {
        const std::string& cc = compilers[i];
        const auto gen1Bin = guard.path() / ("stria_gen1_" + std::to_string(i));
        std::string buildErr;
        if (!buildStandaloneProgram(bootC, cc, gen1Bin, buildErr)) {
            ADD_FAILURE() << "gen1 build failed with " << cc << ":\n" << buildErr;
            continue;
        }

        const auto gen1C = guard.path() / ("gen1_" + std::to_string(i) + ".c");
        const ProcResult gen1Emit = runCommand({gen1Bin.string(), "emit-c", projDir.string(), "-o", gen1C.string()});
        EXPECT_EQ(gen1Emit.exitCode, 0) << cc << " gen1 emit-c stderr:\n" << gen1Emit.stderrText;
        EXPECT_TRUE(gen1Emit.stderrText.empty()) << cc << " gen1 emit-c stderr:\n" << gen1Emit.stderrText;
        if (gen1Emit.exitCode != 0) {
            continue;
        }

        const auto gen2Bin = guard.path() / ("stria_gen2_" + std::to_string(i));
        if (!buildStandaloneProgram(gen1C, cc, gen2Bin, buildErr)) {
            ADD_FAILURE() << "gen2 build failed with " << cc << ":\n" << buildErr;
            continue;
        }

        const auto gen2C = guard.path() / ("gen2_" + std::to_string(i) + ".c");
        const ProcResult gen2Emit = runCommand({gen2Bin.string(), "emit-c", projDir.string(), "-o", gen2C.string()});
        EXPECT_EQ(gen2Emit.exitCode, 0) << cc << " gen2 emit-c stderr:\n" << gen2Emit.stderrText;
        EXPECT_TRUE(gen2Emit.stderrText.empty()) << cc << " gen2 emit-c stderr:\n" << gen2Emit.stderrText;
        if (gen2Emit.exitCode != 0) {
            continue;
        }

        std::string gen1Bytes;
        std::string gen2Bytes;
        if (!readFileBytes(gen1C, gen1Bytes) || !readFileBytes(gen2C, gen2Bytes)) {
            ADD_FAILURE() << cc << " failed to read gen1.c or gen2.c";
            continue;
        }
        EXPECT_GT(gen1Bytes.size(), 10000U);
        EXPECT_EQ(gen1Bytes.size(), gen2Bytes.size()) << cc << " fixed-point size mismatch";
        EXPECT_EQ(gen1Bytes, gen2Bytes) << cc << " fixed-point byte content mismatch";

        if (refGen1Bytes.empty()) {
            refGen1Bytes = gen1Bytes;
        } else {
            EXPECT_EQ(refGen1Bytes, gen1Bytes) << "compiler output differs across host C compilers for " << cc;
        }

        const ProcResult checkRes = runCommand({gen2Bin.string(), "check", "--json", projDir.string()});
        EXPECT_EQ(checkRes.exitCode, 0) << cc << " gen2 check stderr:\n" << checkRes.stderrText;
        EXPECT_TRUE(checkRes.stderrText.empty()) << cc << " gen2 check stderr:\n" << checkRes.stderrText;
        EXPECT_NE(checkRes.stdoutText.find("\"ok\":true"), std::string::npos) << checkRes.stdoutText;
        EXPECT_NE(checkRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << checkRes.stdoutText;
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

    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& gen2Bin = selfHost->gen2;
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
        const ProcResult emitRes = runCommand({gen2Bin.string(), "emit-c", ex.path.string(), "-o", exC.string()});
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

@kernel(wg = (4, 1, 1), fp = .exact)
fn compute_step(gid: u32, p: ComputePush, src: view [f32], dst: view mut [f32]) {
    let q = div_or(100, p.denom, 7)
    let r = rem_or(100, p.denom, 3)
    let base = f32.sqrt(src[gid])
    let acc = f32.fma(base, p.scale, f32.from(q +% r))
    dst[gid] = acc
    let oob_val = src[gid +% 100u32]
    dst[gid +% 100u32] = oob_val
}

@kernel(wg = (4, 1, 1), fp = .exact)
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
    let push: Kernel.Push[compute_step] = Kernel.Push.[compute_step].{ scale: 2.0f32, denom: 0 }
    Kernel.dispatch_cpu(compute_step, (1u32, 1u32, 1u32), push, Slice.as_view(input), Slice.as_mut(inout output))
    assert(f32.to_i32_sat(output[0usize]) == 14)
    assert(f32.to_i32_sat(output[1usize]) == 16)
    assert(f32.to_i32_sat(output[2usize]) == 18)
    assert(f32.to_i32_sat(output[3usize]) == 20)

    var out_i = [0, 0, 0, 0]
    var out_u = [0u32, 0u32, 0u32, 0u32]
    Kernel.dispatch_cpu(distinct_and_neg_zero, (1u32, 1u32, 1u32), Slice.as_mut(inout out_i), Slice.as_mut(inout out_u))
    assert(out_i[0usize] == -3)
    assert(out_i[3usize] == 0)
    assert(out_u[0usize] == 0x80000000u32)

    let spv = Kernel.spirv(compute_step)
    assert(Slice.len(spv) >= 5usize)
    assert(spv[0usize] == 0x07230203u32)
    assert(spv[1usize] == 0x00010300u32)
    let spv2 = Kernel.spirv(distinct_and_neg_zero)
    assert(Slice.len(spv2) >= 5usize)
    assert(spv2[0usize] == 0x07230203u32)
    assert(spv2[1usize] == 0x00010300u32)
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
    const ProcResult kEmit = runCommand({gen2Bin.string(), "emit-c", kernelPath.string(), "-o", kernelC.string()});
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
    EXPECT_EQ(spv1[1], 0x00010300U);
    EXPECT_EQ(spv2[0], 0x07230203U);
    EXPECT_EQ(spv2[1], 0x00010300U);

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
            const ProcResult valRes = runCommand({"spirv-val", "--target-env", "vulkan1.1", spvPath.string()});
            EXPECT_EQ(valRes.exitCode, 0) << name << " spirv-val stderr:\n" << valRes.stderrText;
        }
    }

    // Verify value-bearing loop break, f64.to_i32_sat precision, and temporary owning enum equality under ASan.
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

    assert(make_msg("alpha") == make_msg("beta"))
    assert(make_msg("alpha") != Msg.Empty)
    0
}
)";
    const auto regPath = guard.path() / "codegen_reg.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(regPath, kRegSrc));
    const auto regC = guard.path() / "codegen_reg.c";
    const ProcResult regEmit = runCommand({gen2Bin.string(), "emit-c", regPath.string(), "-o", regC.string()});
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
            "module neg_kadd\n@kernel(wg = (4, 1, 1), fp = .exact)\nfn k(gid: u32, dst: view mut [i32]) {\n    "
            "dst[gid] = dst[gid] + 1\n}\n",
            "E_SEMA_KERNEL_TRAPPING_OP",
        },
        {
            "kernel_trap_neg.stria",
            "module neg_kneg\n@kernel(wg = (4, 1, 1), fp = .exact)\nfn k(gid: u32, dst: view mut [i32]) {\n    let v = "
            "dst[gid]\n    dst[gid] = -v\n}\n",
            "E_SEMA_KERNEL_TRAPPING_OP",
        },
        {
            "kernel_wg_overflow.stria",
            "module neg_kwg\n@kernel(wg = (4294967296, 1, 1), fp = .exact)\nfn k(gid: u32, dst: view mut [u32]) {\n    "
            "dst[gid] = gid\n}\n",
            "E_SEMA_KERNEL_ATTR",
        },
        {
            "kernel_dup_gid.stria",
            "module neg_kgid\n@kernel(wg = (4, 1, 1), fp = .exact)\nfn k(gid1: u32, gid2: u32, dst: view mut [u32]) "
            "{\n    dst[gid1] = gid2\n}\n",
            "E_SEMA_KERNEL_SIGNATURE",
        },
        {
            "kernel_bad_fp.stria",
            "module neg_kfp\n@kernel(wg = (4, 1, 1), fp = .bogus)\nfn k(gid: u32, dst: view mut [u32]) {\n    dst[gid] "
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
        const ProcResult r = runCommand({gen2Bin.string(), "check", "--json", p.string()});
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
    const ProcResult irRes = runCommand({gen2Bin.string(), "query", "ir", irPath.string(), "--json"});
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
    ASSERT_EQ(::stat(gen2First->gen1.c_str(), &gen1StatFirst), 0);
    ASSERT_EQ(::stat(gen2First->gen2.c_str(), &gen2StatFirst), 0);

    const auto gen2Second = StriaTest::ensureSelfHostGen2();
    ASSERT_TRUE(gen2Second.has_value()) << gen2Second.error();

    struct stat gen1StatSecond{};
    struct stat gen2StatSecond{};
    ASSERT_EQ(::stat(gen2Second->gen1.c_str(), &gen1StatSecond), 0);
    ASSERT_EQ(::stat(gen2Second->gen2.c_str(), &gen2StatSecond), 0);

    std::error_code canonEc;
    const auto canonCacheRoot = std::filesystem::weakly_canonical(std::filesystem::path(STRIA_TEST_CACHE_DIR), canonEc);
    const auto expectedCacheRoot =
        (!canonEc && !canonCacheRoot.empty()) ? canonCacheRoot : std::filesystem::path(STRIA_TEST_CACHE_DIR);

    EXPECT_EQ(gen2First->cacheDir, gen2Second->cacheDir);
    EXPECT_EQ(gen2First->stdDir, gen2First->cacheDir / "std");
    EXPECT_EQ(gen2First->gen1, gen2Second->gen1);
    EXPECT_EQ(gen2First->gen2, gen2Second->gen2);
    EXPECT_EQ(gen2First->cacheDir.parent_path(), expectedCacheRoot);
    EXPECT_TRUE(std::filesystem::is_directory(gen2First->stdDir));
    EXPECT_TRUE(std::filesystem::exists(gen2First->gen1));
    EXPECT_TRUE(std::filesystem::exists(gen2First->gen2));
    EXPECT_EQ(gen1StatFirst.st_dev, gen1StatSecond.st_dev);
    EXPECT_EQ(gen1StatFirst.st_ino, gen1StatSecond.st_ino);
    EXPECT_EQ(gen2StatFirst.st_dev, gen2StatSecond.st_dev);
    EXPECT_EQ(gen2StatFirst.st_ino, gen2StatSecond.st_ino);

    const auto nativeFirst = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(nativeFirst.has_value()) << nativeFirst.error();

    struct stat nativeStatFirst{};
    ASSERT_EQ(::stat(nativeFirst->native.c_str(), &nativeStatFirst), 0);

    const auto nativeSecond = StriaTest::ensureSelfHostNative();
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

#endif

} // namespace SelfHostBootstrapDetail
