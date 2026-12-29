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
    asserts.assert_contains_str(String.as_str(bash_out), "complete -F _stria_demo_completions -- stria-demo")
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
#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto& stdDir = selfHost->stdDir;
#else
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
#endif
    for (const auto& mod : kStdSubmodules) {
        SCOPED_TRACE(mod.relPath);
#if defined(__linux__) && defined(__x86_64__)
        const ProcResult res =
            StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / mod.relPath, mod.testFilter);
#else
        const ProcResult res = runCommand(
            {STRIA_BIN_PATH, "test", (stdDir / mod.relPath).string(), "--no-tests=error", "--filter", mod.testFilter});
#endif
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
TEST(StdCliTestingTest, SelfHostNativeChecksAndEmitsCliAndAsserts)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_cli_testing_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& selfHostBin = selfHost->native;
    const std::filesystem::path& stdDir = selfHost->stdDir;
    std::string buildErr;

    for (const auto& mod : kStdSubmodules) {
        SCOPED_TRACE(mod.relPath);
        const ProcResult checkRes =
            runCommand({selfHostBin.string(), "check", "--json", (stdDir / mod.relPath).string()});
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
    const ProcResult combCheck = runCommand({selfHostBin.string(), "check", "--json", mainPath.string()});
    EXPECT_EQ(combCheck.exitCode, 0) << "stdout:\n" << combCheck.stdoutText << "\nstderr:\n" << combCheck.stderrText;
    EXPECT_TRUE(combCheck.stderrText.empty()) << combCheck.stderrText;
    EXPECT_NE(combCheck.stdoutText.find("\"ok\":true"), std::string::npos) << combCheck.stdoutText;
    EXPECT_NE(combCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << combCheck.stdoutText;

    const auto selfHostC = guard.path() / "combined_selfhost.c";
    const ProcResult selfHostEmit =
        runCommand({selfHostBin.string(), "emit-c", mainPath.string(), "-o", selfHostC.string()});
    EXPECT_EQ(selfHostEmit.exitCode, 0) << selfHostEmit.stderrText;
    EXPECT_TRUE(selfHostEmit.stderrText.empty()) << selfHostEmit.stderrText;
    if (selfHostEmit.exitCode == 0) {
        for (size_t i = 0; i < compilers.size(); ++i) {
            SCOPED_TRACE(compilers[i]);
            const auto binPath = guard.path() / ("combined_selfhost_cc_" + std::to_string(i));
            const bool built = buildStandaloneProgram(selfHostC, compilers[i], binPath, buildErr);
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

constexpr std::string_view kCliCompleteParitySrc = R"stria(
module main

import std/cli/complete as complete
import std/cli/parser as cli
import std/text/str as tstr

fn main() -> i32 needs Alloc {
    var add_spec = cli.Spec.new("add", "Add a named remote")
    cli.Spec.add_flag(inout add_spec, "fetch", 'f', "Fetch immediately")
    cli.Spec.add_flag(inout add_spec, "hidden-add", 0u8, "Internal flag")
    assert(cli.Spec.hidden(inout add_spec, "hidden-add"))
    cli.Spec.positional_spec(inout add_spec, "name", "Remote name", true, false)
    cli.Spec.positional_spec(inout add_spec, "urls", "Remote URLs", true, true)

    var rem_spec = cli.Spec.new("remote", "Manage remotes")
    cli.Spec.add_flag(inout rem_spec, "verbose", 'v', "Verbose remote output")
    assert(cli.Spec.subcommand_spec(inout rem_spec, move add_spec))
    assert(cli.Spec.alias(inout rem_spec, "add", "create"))

    var spec = cli.Spec.new("cli-parity", "Full CLI parity app")
    cli.Spec.set_version(inout spec, "2.1.0")
    cli.Spec.add_flag(inout spec, "verbose", 'v', "Verbose root output")
    cli.Spec.multi_option(inout spec, "tag", 't', "TAG", "Tag item")
    cli.Spec.required_option(inout spec, "token", 0u8, "TOK", "API token")
    assert(cli.Spec.option_with_env(inout spec, "token", "PARITY_TOKEN"))
    cli.Spec.option_with_default(inout spec, "mode", 'm', "MODE", "debug", "Build mode")
    let modes: [Str; 2] = ["debug", "release"]
    assert(cli.Spec.option_possible_values(inout spec, "mode", Slice.as_view(modes)))
    assert(cli.Spec.alias(inout spec, "mode", "profile"))
    cli.Spec.add_option(inout spec, "count", 0u8, "N", "-7", false, "Signed count")
    cli.Spec.add_option(inout spec, "port", 'p', "PORT", "8080", false, "Port")
    cli.Spec.add_option(inout spec, "scale", 0u8, "F", "2.5", false, "Scale")
    cli.Spec.add_option(inout spec, "color", 0u8, "BOOL", "true", false, "Color")
    cli.Spec.add_flag(inout spec, "secret", 0u8, "Hidden global flag")
    assert(cli.Spec.hidden(inout spec, "secret"))
    assert(cli.Spec.subcommand_spec(inout spec, move rem_spec))
    assert(cli.Spec.alias(inout spec, "remote", "rem"))

    let argv: [Str; 14] = [
        "-vvv",
        "-t",
        "alpha",
        "--tag=beta",
        "--profile=release",
        "--secret",
        "rem",
        "-vv",
        "create",
        "-f",
        "origin",
        "https://a.example",
        "https://b.example",
        "--",
    ]
    let m = cli.Spec.parse_with_env(in spec, Slice.as_view(argv), |k| {
        if k == "PARITY_TOKEN" {
            Option.[String].Some(String.from_str("tok-99"))
        } else {
            Option.[String].None
        }
    }) catch |_| {
        return 1
    }

    assert(cli.Matches.flag_count(in m, "verbose") == 3usize)
    assert(cli.Matches.has_flag(in m, "secret"))
    let tags = cli.Matches.get_option_all(in m, "tag")
    assert(Vec.len(tags) == 2usize)
    assert(String.as_str(tags[0usize]) == "alpha")
    assert(String.as_str(tags[1usize]) == "beta")
    match cli.Matches.get_option(in m, "token") {
        .Some(v) => assert(v == "tok-99"),
        .None => { return 2 },
    }
    match cli.Matches.get_option(in m, "mode") {
        .Some(v) => assert(v == "release"),
        .None => { return 3 },
    }
    let iv = cli.Matches.get_i64(in m, "count") catch |_| {
        return 4
    }
    match iv {
        .Some(v) => assert(v == -7i64),
        .None => { return 5 },
    }
    let uv = cli.Matches.get_u64(in m, "port") catch |_| {
        return 6
    }
    match uv {
        .Some(v) => assert(v == 8080u64),
        .None => { return 7 },
    }
    let fv = cli.Matches.get_f64(in m, "scale") catch |_| {
        return 8
    }
    match fv {
        .Some(v) => assert((v > 2.49) and (v < 2.51)),
        .None => { return 9 },
    }
    let bv = cli.Matches.get_bool(in m, "color") catch |_| {
        return 10
    }
    match bv {
        .Some(v) => assert(v),
        .None => { return 11 },
    }

    let spath = cli.Matches.subcommand_path(in m)
    assert((Vec.len(spath) == 2usize) and (String.as_str(spath[0usize]) == "remote") and (String.as_str(spath[1usize]) == "add"))
    match cli.Matches.subcommand_matches(in m) {
        .Some(m_rem) => {
            assert(cli.Matches.flag_count(in m_rem, "verbose") == 2usize)
            match cli.Matches.subcommand_matches(in m_rem) {
                .Some(m_add) => {
                    assert(cli.Matches.has_flag(in m_add, "fetch"))
                    match cli.Matches.positional_by_name(in m_add, "name") {
                        .Some(v) => assert(v == "origin"),
                        .None => { return 12 },
                    }
                    let urls = cli.Matches.positional_tail(in m_add, "urls")
                    assert(Vec.len(urls) == 2usize)
                    assert(String.as_str(urls[0usize]) == "https://a.example")
                    assert(String.as_str(urls[1usize]) == "https://b.example")
                },
                .None => { return 13 },
            }
        },
        .None => { return 14 },
    }

    let h = cli.Spec.format_help(in spec)
    assert(!tstr.contains(String.as_str(h), "secret"))
    assert(tstr.contains(String.as_str(h), "[env: PARITY_TOKEN]"))
    assert(tstr.contains(String.as_str(h), "[possible values: debug, release]"))

    let hpath: [Str; 2] = ["remote", "add"]
    match cli.Spec.format_subcommand_help(in spec, Slice.as_view(hpath)) {
        .Some(sh) => assert(tstr.contains(String.as_str(sh), "Usage: cli-parity remote add [OPTIONS] <name> <urls>...")),
        .None => { return 15 },
    }

    let b = complete.bash(in spec)
    let z = complete.zsh(in spec)
    let f = complete.fish(in spec)
    let ps = complete.generate_powershell(in spec)
    assert(tstr.contains(String.as_str(b), "remote/add"))
    assert(!tstr.contains(String.as_str(b), "secret"))
    assert(tstr.contains(String.as_str(z), "_cli_parity_remote_add_1()"))
    assert(tstr.contains(String.as_str(f), "-f -a 'debug release'"))
    assert(tstr.contains(String.as_str(ps), "Register-ArgumentCompleter -Native -CommandName 'cli-parity'"))
    assert(tstr.contains(String.as_str(ps), "'remote/add'"))
    assert(!tstr.contains(String.as_str(ps), "hidden-add"))

    io.println("cli complete parity ok")
    0
}
)stria";

TEST(StdCliTestingTest, StdCliCompleteDualCompilerParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_cli_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCliCompleteParitySrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    std::string buildErr;

    // 1. Bootstrap C11 emission and strict C11 execution.
    const auto bootC = guard.path() / "cli_boot.c";
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", mainPath.string(), "-o", bootC.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto binPath = guard.path() / ("cli_boot_cc_" + std::to_string(i));
        const bool built = buildStandaloneProgram(bootC, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "cli complete parity ok\n") << compilers[i];
    }

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());

    // 2. Self-hosted C11 emission and strict C11 execution.
    const auto selfC = guard.path() / "cli_self.c";
    const ProcResult selfEmit =
        runCommand({selfHost->native.string(), "emit-c", mainPath.string(), "-o", selfC.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stdoutText << "\n" << selfEmit.stderrText;
    EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto binPath = guard.path() / ("cli_self_cc_" + std::to_string(i));
        const bool built = buildStandaloneProgram(selfC, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "cli complete parity ok\n") << compilers[i];
    }

    // 3. Self-hosted standalone native build + inline module tests with empty PATH.
    const auto nativeBin = guard.path() / "cli_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes =
            runCommand({selfHost->native.string(), "build-native", mainPath.string(), "-o", nativeBin.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stdoutText << "\n" << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

        const ProcResult nativeRun = runCommand({nativeBin.string()});
        EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stdoutText << "\n" << nativeRun.stderrText;
        EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
        EXPECT_EQ(nativeRun.stdoutText, "cli complete parity ok\n");

        for (const auto& mod : kStdSubmodules) {
            SCOPED_TRACE(mod.relPath);
            const ProcResult modTest =
                runCommand({selfHost->native.string(), "test", (selfHost->stdDir / mod.relPath).string(),
                            "--no-tests=error", "--filter", mod.testFilter});
            EXPECT_EQ(modTest.exitCode, 0) << modTest.stdoutText << "\n" << modTest.stderrText;
            EXPECT_TRUE(modTest.stderrText.empty()) << modTest.stderrText;
            EXPECT_NE(modTest.stdoutText.find("test result: ok."), std::string::npos) << modTest.stdoutText;
        }
    }
#endif
}

} // namespace StdCliTestingDetail
