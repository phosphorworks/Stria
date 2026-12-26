// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdCliTestingDetail {

using StriaSelfHost::buildStandaloneProgram;
using StriaTest::ProcResult;
using StriaTest::runCommand;

struct StdSubmoduleCase
{
    const char* relPath;
    const char* testFilter;
};

constexpr StdSubmoduleCase kStdSubmodules[] = {
    {"cli/parser.stria", "std/cli/parser::"},
    {"cli/complete.stria", "std/cli/complete::"},
    {"testing/asserts.stria", "std/testing/asserts::"},
};

constexpr std::string_view kCombinedUserProgram = R"stria(
module main

import std/cli/parser as cli
import std/cli/complete as complete
import std/testing/asserts as asserts

fn main() -> i32 needs Alloc {
    var spec = cli.Spec.new("stria-demo", "Demo tool for CLI and testing modules")
    cli.Spec.set_version(inout spec, "1.0.0")
    cli.Spec.add_flag(inout spec, "verbose", 'v', "Enable verbose output")
    cli.Spec.add_option(inout spec, "output", 'o', "FILE", "out.bin", false, "Output file path")
    cli.Spec.add_option(inout spec, "target", 't', "ARCH", "", true, "Target architecture")
    cli.Spec.add_subcommand(inout spec, "build", "Build project targets")
    assert(cli.Spec.add_subcommand_flag(inout spec, "build", "release", 'r', "Optimize binary"))

    let args: [Str; 7] = ["-v", "build", "--release", "--target=x86_64", "-o", "app.elf", "src/main.stria"]
    let m = cli.Spec.parse(in spec, Slice.as_view(args)) catch |_| {
        return 1
    }

    assert(cli.Matches.has_flag(in m, "verbose"))
    assert(cli.Matches.has_flag(in m, "release"))
    match cli.Matches.subcommand(in m) {
        .Some(sc) => asserts.assert_eq_str("build", sc),
        .None => { return 2 },
    }
    match cli.Matches.get_option(in m, "target") {
        .Some(v) => asserts.assert_eq_str("x86_64", v),
        .None => { return 3 },
    }
    match cli.Matches.get_option(in m, "output") {
        .Some(v) => asserts.assert_eq_str("app.elf", v),
        .None => { return 4 },
    }
    asserts.assert_eq_u64(1u64, u64.from(cli.Matches.positional_len(in m)))
    match cli.Matches.positional_at(in m, 0usize) {
        .Some(p) => asserts.assert_eq_str("src/main.stria", p),
        .None => { return 5 },
    }

    let help = cli.Spec.format_help(in spec)
    asserts.assert_contains_str(String.as_str(help), "stria-demo 1.0.0")
    asserts.assert_contains_str(String.as_str(help), "--target <ARCH>")

    let bash_out = complete.bash(in spec)
    let zsh_out = complete.zsh(in spec)
    let fish_out = complete.fish(in spec)
    asserts.assert_contains_str(String.as_str(bash_out), "complete -F _stria_demo_completions stria-demo")
    asserts.assert_contains_str(String.as_str(zsh_out), "#compdef stria-demo")
    asserts.assert_contains_str(String.as_str(fish_out), "complete -c 'stria-demo'")

    let raw: [u8; 3] = [0x41u8, 0x42u8, 0x43u8]
    asserts.assert_eq_bytes(Slice.as_view(raw), Slice.as_view(raw))
    asserts.assert_eq_i64(-7i64, -7i64)
    asserts.assert_near_f64(1.25, 1.25001, 1.0e-3)
    asserts.assert_eq.[i64](-7i64, -7i64)
    asserts.assert_ne.[i64](-7i64, 7i64)
    asserts.assert_near.[f32](1.25f32, 1.2501f32, 1.0e-2f32)

    io.println("ok")
    0
}
)stria";

TEST(StdCliTestingTest, InlineTestsPassForCliAndAsserts)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    for (const auto& mod : kStdSubmodules) {
        SCOPED_TRACE(mod.relPath);
        const ProcResult res = runCommand(
            {STRIA_BIN_PATH, "test", (stdDir / mod.relPath).string(), "--no-tests=error", "--filter", mod.testFilter});
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        if (res.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find(std::string("PASS ") + mod.testFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
}

TEST(StdCliTestingTest, EndToEndUserProgramImportsCliAndAsserts)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_cli_testing_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedUserProgram));

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", mainPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "ok\n");

    const auto cPath = guard.path() / "combined.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto binPath = guard.path() / ("combined_cc_" + std::to_string(i));
        std::string buildErr;
        const bool built = buildStandaloneProgram(cPath, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "ok\n") << compilers[i];
    }
}

TEST(StdCliTestingTest, AdversarialCompletionsPassBashSyntaxCheck)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_cli_bash_n");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kEmitBashSrc = R"stria(
module main

import std/cli/parser as cli
import std/cli/complete as complete

fn main() -> i32 needs Alloc {
    var spec = cli.Spec.new("evil\n$(echo PWNED) `id` 'q' \"d\" \\", "Adversarial spec")
    cli.Spec.set_version(inout spec, "1.0.0")
    cli.Spec.add_flag(inout spec, "host", 'h', "Shadow -h only")
    cli.Spec.add_option(inout spec, "opt$(echo PWNED)", ')', "VAL", "", false, "Quote ' and \\")
    cli.Spec.add_option(inout spec, "trail\\", '$', "PATH", "", false, "Trailing backslash\\")
    cli.Spec.add_subcommand(inout spec, "sub; $(echo PWNED) 'q' `id`", "Adversarial subcommand")
    assert(cli.Spec.add_subcommand_option(inout spec, "sub; $(echo PWNED) 'q' `id`", "glob*", '*', "F", "", false, "Star"))
    let script = complete.bash(in spec)
    io.print(String.as_str(script))
    0
}
)stria";

    const auto srcPath = guard.path() / "emit_bash.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kEmitBashSrc));

    const ProcResult genRes = runCommand({STRIA_BIN_PATH, "run", srcPath.string()});
    ASSERT_EQ(genRes.exitCode, 0) << "stderr:\n" << genRes.stderrText;
    EXPECT_TRUE(genRes.stderrText.empty()) << genRes.stderrText;
    ASSERT_FALSE(genRes.stdoutText.empty());
    EXPECT_EQ(genRes.stdoutText.find("compgen -W"), std::string::npos) << genRes.stdoutText;

    const auto scriptPath = guard.path() / "completion.bash";
    ASSERT_TRUE(StriaTest::writeTextFile(scriptPath, genRes.stdoutText));

    if (!StriaTest::hasExecutableInPath("bash")) {
        GTEST_SKIP() << "bash not found in PATH";
    }
    const ProcResult bashRes = runCommand({"bash", "-n", scriptPath.string()});
    EXPECT_EQ(bashRes.exitCode, 0) << "bash -n failed:\n" << bashRes.stderrText << "\nscript:\n" << genRes.stdoutText;
    EXPECT_TRUE(bashRes.stderrText.empty()) << bashRes.stderrText;
}

TEST(StdCliTestingTest, FailingAssertWrapperPrintsDiffAndTraps)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_assert_fail");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kFailSrc = R"stria(
module assert_fail_probe

import std/testing/asserts as asserts

test "assert_eq_str prints diff and traps" {
    asserts.assert_eq_str("expected_line", "actual_line")
}
)stria";

    const auto srcPath = guard.path() / "fail_assert.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kFailSrc));

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "test", srcPath.string(), "--no-tests=error"});
    EXPECT_NE(runRes.exitCode, 0);
    EXPECT_NE(runRes.stdoutText.find("string mismatch at line 1, col 1"), std::string::npos) << runRes.stdoutText;
    EXPECT_NE(runRes.stdoutText.find("expected_line"), std::string::npos) << runRes.stdoutText;
    EXPECT_NE(runRes.stdoutText.find("actual_line"), std::string::npos) << runRes.stdoutText;
    EXPECT_NE(runRes.stdoutText.find("FAIL "), std::string::npos) << runRes.stdoutText;
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdCliTestingTest, SelfHostGen2ChecksAndEmitsCliAndAsserts)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_cli_testing_gen2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& gen2Bin = selfHost->gen2;
    const std::filesystem::path& stdDir = selfHost->stdDir;
    std::string buildErr;

    for (const auto& mod : kStdSubmodules) {
        SCOPED_TRACE(mod.relPath);
        const ProcResult checkRes = runCommand({gen2Bin.string(), "check", "--json", (stdDir / mod.relPath).string()});
        EXPECT_EQ(checkRes.exitCode, 0) << "stdout:\n" << checkRes.stdoutText << "\nstderr:\n" << checkRes.stderrText;
        if (checkRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(checkRes.stderrText.empty()) << checkRes.stderrText;
        EXPECT_NE(checkRes.stdoutText.find("\"ok\":true"), std::string::npos) << checkRes.stdoutText;
        EXPECT_NE(checkRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << checkRes.stdoutText;
    }

    const auto mainPath = guard.path() / "combined.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedUserProgram));
    const ProcResult combCheck = runCommand({gen2Bin.string(), "check", "--json", mainPath.string()});
    EXPECT_EQ(combCheck.exitCode, 0) << "stdout:\n" << combCheck.stdoutText << "\nstderr:\n" << combCheck.stderrText;
    EXPECT_TRUE(combCheck.stderrText.empty()) << combCheck.stderrText;
    EXPECT_NE(combCheck.stdoutText.find("\"ok\":true"), std::string::npos) << combCheck.stdoutText;
    EXPECT_NE(combCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << combCheck.stdoutText;

    const auto gen2C = guard.path() / "combined_gen2.c";
    const ProcResult gen2Emit = runCommand({gen2Bin.string(), "emit-c", mainPath.string(), "-o", gen2C.string()});
    EXPECT_EQ(gen2Emit.exitCode, 0) << gen2Emit.stderrText;
    EXPECT_TRUE(gen2Emit.stderrText.empty()) << gen2Emit.stderrText;
    if (gen2Emit.exitCode == 0) {
        for (size_t i = 0; i < compilers.size(); ++i) {
            SCOPED_TRACE(compilers[i]);
            const auto binPath = guard.path() / ("combined_gen2_cc_" + std::to_string(i));
            const bool built = buildStandaloneProgram(gen2C, compilers[i], binPath, buildErr);
            EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
            if (!built) {
                continue;
            }
            const ProcResult execRes = runCommand({binPath.string()});
            EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
            EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
            EXPECT_EQ(execRes.stdoutText, "ok\n") << compilers[i];
        }
    }
}
#endif

} // namespace StdCliTestingDetail
