// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "ModuleGraph.h"
#include "Parser.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace {

using StriaTest::ProcResult;
using StriaTest::runCommand;

struct ClosureFfiCheckOutput
{
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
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

ClosureFfiCheckOutput checkClosureFfiSource(std::string_view src)
{
    ClosureFfiCheckOutput out;
    const Stria::FileId fid = out.sources.addFile("test.stria", std::string(src));
    const auto toks = Stria::lexFile(fid, out.sources, out.strings, out.diags);
    const Stria::NodeId root = Stria::parseFile(toks, out.sources, out.strings, out.ast, out.diags);
    if (!out.diags.hasErrors()) {
        out.sema = Stria::checkModule(out.ast, root, out.strings, out.diags);
    }
    return out;
}

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1",
        };
#if defined(__SANITIZE_ADDRESS__)
        ccArgs.emplace_back("-fsanitize=address,undefined");
        ccArgs.emplace_back("-fno-sanitize-recover=all");
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
        ccArgs.emplace_back("-fsanitize=address,undefined");
        ccArgs.emplace_back("-fno-sanitize-recover=all");
#endif
#endif
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(outBin.string());
        ccArgs.emplace_back("-lm");

        const ProcResult ccRes = runCommand(ccArgs);
        ASSERT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        const ProcResult ccRun = runCommand({outBin.string()});
        ASSERT_EQ(ccRun.exitCode, 0) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_TRUE(ccRun.stderrText.empty()) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_EQ(ccRun.stdoutText, expectedStdout) << compilers[i];
    }
}

TEST(ClosuresFfiStdTest, RunsExampleEndToEndWithStrictGccAndClangAndAsanUbsan)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto exPath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "closures_ffi_std.stria";

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", exPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "-1234\n");

    const ProcResult testRes = runCommand({STRIA_BIN_PATH, "test", exPath.string()});
    ASSERT_EQ(testRes.exitCode, 0) << "stderr:\n" << testRes.stderrText;
    EXPECT_TRUE(testRes.stderrText.empty()) << testRes.stderrText;
    EXPECT_NE(testRes.stdoutText.find("PASS closures_ffi_std::closures and higher order generics"), std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("PASS closures_ffi_std::ffi and std modules"), std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("test result: ok. 2 passed, 0 failed"), std::string::npos) << testRes.stdoutText;

    const auto dir = StriaTest::makeUniqueTempDir("stria_closures_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "closures_ffi_std.c";

    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", exPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;

    compileAndRunStrictC11(cPath, guard.path(), "-1234\n", "closures_cc");
}

TEST(ClosuresFfiStdTest, EnforcesClosureCaptureCallModeAndEscapeRulesInSema)
{
    // 1. Linear capture forbidden in all closures.
    {
        const auto res = checkClosureFfiSource(R"(
module m
linear struct Tok { id: i32 }
fn consume(move t: Tok) { let _ = Tok.unpack(move t) }
fn main() {
    let t = Tok.{ id: 1 }
    let f: fn() -> i32 = || t.id
    let _ = f()
    consume(move t)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_CLOSURE_LINEAR_CAPTURE")) << res.diags.renderHuman(res.sources);
    }

    // 2. Move capture forbidden in multi-call closures (`fn`, `fn mut`, `par fn`).
    {
        const auto r1 = checkClosureFfiSource(R"(
module m
table Rows { v: i32 }
fn take(move r: Rows) -> usize { Table.len(r) }
fn main() {
    let r = Rows.new(2usize)
    let f: fn() -> usize = || take(move r)
    let _ = f()
}
)");
        EXPECT_TRUE(r1.hasCode("E_SEMA_CLOSURE_MOVE_CAPTURE")) << r1.diags.renderHuman(r1.sources);

        const auto r2 = checkClosureFfiSource(R"(
module m
table Rows { v: i32 }
fn take(move r: Rows) -> usize { Table.len(r) }
fn main() {
    let r = Rows.new(2usize)
    var f: fn mut() -> usize = || take(move r)
    let _ = f()
}
)");
        EXPECT_TRUE(r2.hasCode("E_SEMA_CLOSURE_MOVE_CAPTURE")) << r2.diags.renderHuman(r2.sources);
    }

    // 3. `inout` capture forbidden in `fn` and `par fn`.
    {
        const auto r1 = checkClosureFfiSource(R"(
module m
fn main() {
    var x = 1
    let f: fn() = || { x = x + 1 }
    f()
}
)");
        EXPECT_TRUE(r1.hasCode("E_SEMA_CLOSURE_MUT_CAPTURE")) << r1.diags.renderHuman(r1.sources);

        const auto r2 = checkClosureFfiSource(R"(
module m
fn main() {
    var x = 1
    let f: par fn() = par || { x = x + 1 }
    f()
}
)");
        EXPECT_TRUE(r2.hasCode("E_SEMA_CLOSURE_MUT_CAPTURE")) << r2.diags.renderHuman(r2.sources);
    }

    // 4. `!Share` (`Rng`) or `mut fn` capability capture forbidden in `fn` and `par fn`.
    {
        const auto r1 = checkClosureFfiSource(R"(
module m
fn main() needs Rng {
    let f: fn() -> u64 = || Rng.next_u64()
    let _ = f()
}
)");
        EXPECT_TRUE(r1.hasCode("E_SEMA_CLOSURE_MUT_CAP")) << r1.diags.renderHuman(r1.sources);

        const auto r2 = checkClosureFfiSource(R"(
module m
cap Counter {
    mut fn bump() -> i32
}
fn bump_impl() -> i32 { 1 }
fn main() {
    with Counter = Counter.{ bump: bump_impl } {
        let f: fn() -> i32 = || Counter.bump()
        let _ = f()
    }
}
)");
        EXPECT_TRUE(r2.hasCode("E_SEMA_CLOSURE_MUT_CAP")) << r2.diags.renderHuman(r2.sources);
    }

    // 5. Calling `par fn once` twice fails with `E_SEMA_USE_AFTER_MOVE`.
    {
        const auto res = checkClosureFfiSource(R"(
module m
fn main() {
    let f: par fn once() -> i32 = par || 42
    let _ = f()
    let _ = f()
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_USE_AFTER_MOVE")) << res.diags.renderHuman(res.sources);
    }

    // 6. Calling `fn mut` through immutable `let` fails with `E_SEMA_IMMUTABLE`.
    {
        const auto res = checkClosureFfiSource(R"(
module m
fn main() {
    var x = 0
    let f: fn mut() = || { x = x + 1 }
    f()
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_IMMUTABLE")) << res.diags.renderHuman(res.sources);
    }

    // 7. Non-escaping closures cannot be returned or stored in owning structs/arrays/fails.
    {
        const auto rRet = checkClosureFfiSource(R"(
module m
fn make() -> fn(i32) -> i32 { |x| x + 1 }
fn main() {}
)");
        EXPECT_TRUE(rRet.hasCode("E_SEMA_VIEW_ESCAPE")) << rRet.diags.renderHuman(rRet.sources);

        const auto rStruct = checkClosureFfiSource(R"(
module m
struct Holder { cb: fn(i32) -> i32 }
fn main() {}
)");
        EXPECT_TRUE(rStruct.hasCode("E_SEMA_VIEW_ESCAPE")) << rStruct.diags.renderHuman(rStruct.sources);

        const auto rArr = checkClosureFfiSource(R"(
module m
fn main() {
    let f: fn(i32) -> i32 = |x| x
    let _a = [f]
}
)");
        EXPECT_TRUE(rArr.hasCode("E_SEMA_VIEW_ESCAPE")) << rArr.diags.renderHuman(rArr.sources);

        const auto rFails = checkClosureFfiSource(R"(
module m
fn bad() fails fn() {}
fn main() {}
)");
        EXPECT_TRUE(rFails.hasCode("E_SEMA_VIEW_ESCAPE")) << rFails.diags.renderHuman(rFails.sources);

        const auto rOwn = checkClosureFfiSource(R"(
module m
fn main() {
    let _f: own fn() = own || {}
}
)");
        EXPECT_TRUE(rOwn.hasCode("E_SEMA_UNSUPPORTED")) << rOwn.diags.renderHuman(rOwn.sources);
    }
}

TEST(ClosuresFfiStdTest, EnforcesExternCCStrTrustAndFfiModulesQuarantine)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    // 1. Interior NUL rejected in CStr string literals.
    {
        const auto res = checkClosureFfiSource(R"(
module m
@extern("C")
fn strlen(s: CStr) -> usize needs Ffi
fn main() {
    let _ = trust("test") { strlen("abc\0def") }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_CSTR_INTERIOR_NUL")) << res.diags.renderHuman(res.sources);
    }

    // 2. Calling `@extern("C")` without `needs Ffi` or `trust(...)` fails with `E_SEMA_MISSING_CAP`.
    {
        const auto res = checkClosureFfiSource(R"(
module m
@extern("C")
fn abs(x: i32) -> i32
fn main() {
    let _ = abs(-5)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_MISSING_CAP")) << res.diags.renderHuman(res.sources);
    }

    // 3. `@extern("C")` rejects body, generics, and `fails`.
    {
        const auto rBody = checkClosureFfiSource(R"(
module m
@extern("C")
fn abs(x: i32) -> i32 { x }
fn main() {}
)");
        EXPECT_TRUE(rBody.hasCode("E_SEMA_EXTERN_INVALID")) << rBody.diags.renderHuman(rBody.sources);

        const auto rGen = checkClosureFfiSource(R"(
module m
@extern("C")
fn foo[T](x: T) -> T
fn main() {}
)");
        EXPECT_TRUE(rGen.hasCode("E_SEMA_EXTERN_INVALID")) << rGen.diags.renderHuman(rGen.sources);

        const auto rFails = checkClosureFfiSource(R"(
module m
enum E { X }
@extern("C")
fn abs(x: i32) -> i32 fails E
fn main() {}
)");
        EXPECT_TRUE(rFails.hasCode("E_SEMA_EXTERN_INVALID")) << rFails.diags.renderHuman(rFails.sources);
    }

    // 4. `ffi_modules` quarantine in a manifest project: rejected in non-ffi module, allowed in ffi module.
    const auto dir = StriaTest::makeUniqueTempDir("stria_ffi_quarantine");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "ffiapp"
version = "0.1.0"
ffi_modules = ["sys/*"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/sys/libc.stria", R"(
module sys/libc

@extern("C")
fn strlen(s: CStr) -> usize needs Ffi

@extern("C")
fn abs(x: i32) -> i32 needs Ffi

@extern("C")
fn puts(s: CStr) -> i32 needs Ffi

pub fn safe_len(s: CStr) -> usize {
    trust("CStr is guaranteed NUL-terminated") {
        strlen(s)
    }
}

pub fn safe_abs(x: i32) -> i32 {
    trust("C abs safe for non-INT_MIN") {
        abs(x)
    }
}

pub fn safe_puts(s: CStr) -> i32 {
    trust("CStr is guaranteed NUL-terminated") {
        puts(s)
    }
}
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
import sys/libc

fn main() {
    assert(libc.safe_len("quarantine") == 10usize)
    assert(libc.safe_abs(-42) == 42)
    let rc = libc.safe_puts("ffi ok")
    assert(rc >= 0)
}
)"));

    const ProcResult okRun = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(okRun.exitCode, 0) << okRun.stderrText;
    EXPECT_EQ(okRun.stdoutText, "ffi ok\n");

    // Now place `@extern("C")` alone in a non-ffi module (`src/main.stria`) and verify quarantine error.
    {
        const auto badDir = StriaTest::makeUniqueTempDir("stria_ffi_quarantine_extern");
        ASSERT_FALSE(badDir.empty());
        const StriaTest::TempDirGuard badGuard(badDir);
        ASSERT_TRUE(StriaTest::writeTextFile(badGuard.path() / "stria.toml", R"(
[package]
name = "badffi"
version = "0.1.0"
ffi_modules = ["sys/*"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(badGuard.path() / "src/main.stria", R"(
module main

@extern("C")
fn abs(x: i32) -> i32 needs Ffi

fn main() {}
)"));
        const ProcResult badCheck = runCommand({STRIA_BIN_PATH, "check", badGuard.path().string()});
        EXPECT_NE(badCheck.exitCode, 0);
        EXPECT_NE(badCheck.stderrText.find("E_SEMA_FFI_QUARANTINE"), std::string::npos) << badCheck.stderrText;
    }

    // Now place `trust(...)` alone in a non-ffi module (`src/main.stria`) and verify quarantine error.
    {
        const auto badDir = StriaTest::makeUniqueTempDir("stria_ffi_quarantine_trust");
        ASSERT_FALSE(badDir.empty());
        const StriaTest::TempDirGuard badGuard(badDir);
        ASSERT_TRUE(StriaTest::writeTextFile(badGuard.path() / "stria.toml", R"(
[package]
name = "badtrust"
version = "0.1.0"
ffi_modules = ["sys/*"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(badGuard.path() / "src/main.stria", R"(
module main

fn main() {
    let _ = trust("not allowed here") { 42 }
}
)"));
        const ProcResult badCheck = runCommand({STRIA_BIN_PATH, "check", badGuard.path().string()});
        EXPECT_NE(badCheck.exitCode, 0);
        EXPECT_NE(badCheck.stderrText.find("E_SEMA_FFI_QUARANTINE"), std::string::npos) << badCheck.stderrText;
    }

    // 5. `trust("")` / whitespace reason, invalid `@extern` symbol/link/caps, non-extern bodyless fn, and CStr escape.
    {
        const auto rEmptyTrust = checkClosureFfiSource(R"(
module m
fn main() {
    let _ = trust("") { 1 }
}
)");
        EXPECT_TRUE(rEmptyTrust.hasCode("E_SEMA_TRUST_REASON")) << rEmptyTrust.diags.renderHuman(rEmptyTrust.sources);

        const auto rSpaceTrust = checkClosureFfiSource(R"(
module m
fn main() {
    let _ = trust("   ") { 1 }
}
)");
        EXPECT_TRUE(rSpaceTrust.hasCode("E_SEMA_TRUST_REASON")) << rSpaceTrust.diags.renderHuman(rSpaceTrust.sources);

        const auto rBadSym = checkClosureFfiSource(R"(
module m
@extern("C", symbol = "123;bad")
fn f(x: i32) -> i32
fn main() {}
)");
        EXPECT_TRUE(rBadSym.hasCode("E_SEMA_EXTERN_INVALID")) << rBadSym.diags.renderHuman(rBadSym.sources);

        const auto rBadLink = checkClosureFfiSource(R"(
module m
@extern("C", link = "-Wl,bad")
fn f(x: i32) -> i32
fn main() {}
)");
        EXPECT_TRUE(rBadLink.hasCode("E_SEMA_EXTERN_INVALID")) << rBadLink.diags.renderHuman(rBadLink.sources);

        const auto rBadCap = checkClosureFfiSource(R"(
module m
@extern("C")
fn abs(x: i32) -> i32 needs Clock
fn main() {}
)");
        EXPECT_TRUE(rBadCap.hasCode("E_SEMA_EXTERN_INVALID")) << rBadCap.diags.renderHuman(rBadCap.sources);

        const auto rBodyless = checkClosureFfiSource(R"(
module m
@extern("C")
fn abs(x: i32) -> i32 needs Ffi
cap Math {
    fn abs(x: i32) -> i32
}
fn main() {
    with Math = Math.{ abs: abs } {
        let _ = Math.abs(-1)
    }
}
)");
        EXPECT_TRUE(rBodyless.hasCode("E_SEMA_EXTERN_FN_UNSUPPORTED"))
            << rBodyless.diags.renderHuman(rBodyless.sources);

        const auto rCStrStruct = checkClosureFfiSource(R"(
module m
struct BadCStr { s: CStr }
fn main() {}
)");
        EXPECT_TRUE(rCStrStruct.hasCode("E_SEMA_VIEW_ESCAPE")) << rCStrStruct.diags.renderHuman(rCStrStruct.sources);

        const auto rCStrRet = checkClosureFfiSource(R"(
module m
fn leak_cstr() -> CStr { "hi" }
fn main() {}
)");
        EXPECT_TRUE(rCStrRet.hasCode("E_SEMA_VIEW_ESCAPE")) << rCStrRet.diags.renderHuman(rCStrRet.sources);
    }
}

TEST(ClosuresFfiStdTest, RealStdModulesPassStriaTest)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const char* modules[] = {"core.stria", "mem.stria", "fmt.stria", "io.stria"};
    for (const char* mod : modules) {
        SCOPED_TRACE(mod);
        const ProcResult res = runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--no-tests=error"});
        ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
}

TEST(ClosuresFfiStdTest, StriaTestCliSupportsFilteringFailureIsolationNoTestsAndLibPackages)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_test_cli");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Passing + failing test isolation (assertion + checked integer overflow trap), exit code 1, and `--filter`.
    const auto mixPath = guard.path() / "mix.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mixPath, R"(
module mix

test "alpha passes" {
    assert(1 + 1 == 2)
}

test "beta fails" {
    assert(1 + 1 == 3)
}

test "overflow traps" {
    let hi: i32 = 2147483647
    let _ = hi + 1
}

test "gamma passes" {
    assert(2 * 3 == 6)
}
)"));
    const ProcResult allRes = runCommand({STRIA_BIN_PATH, "test", mixPath.string()});
    EXPECT_EQ(allRes.exitCode, 1);
    EXPECT_NE(allRes.stdoutText.find("PASS mix::alpha passes"), std::string::npos) << allRes.stdoutText;
    EXPECT_NE(allRes.stdoutText.find("FAIL mix::beta fails: assertion failed"), std::string::npos) << allRes.stdoutText;
    EXPECT_NE(allRes.stdoutText.find("FAIL mix::overflow traps: integer addition overflow"), std::string::npos)
        << allRes.stdoutText;
    EXPECT_NE(allRes.stdoutText.find("PASS mix::gamma passes"), std::string::npos) << allRes.stdoutText;
    EXPECT_NE(allRes.stdoutText.find("test result: FAILED. 2 passed, 2 failed"), std::string::npos)
        << allRes.stdoutText;

    const ProcResult filtRes = runCommand({STRIA_BIN_PATH, "test", mixPath.string(), "--filter", "alpha"});
    EXPECT_EQ(filtRes.exitCode, 0) << filtRes.stderrText;
    EXPECT_TRUE(filtRes.stderrText.empty()) << filtRes.stderrText;
    EXPECT_NE(filtRes.stdoutText.find("PASS mix::alpha passes"), std::string::npos) << filtRes.stdoutText;
    EXPECT_NE(filtRes.stdoutText.find("test result: ok. 1 passed, 0 failed"), std::string::npos) << filtRes.stdoutText;

    // 2. `--no-tests=error`, `--no-tests=error --json`, `--no-tests=warn`, and empty `--no-tests=`.
    const ProcResult noMatchErr =
        runCommand({STRIA_BIN_PATH, "test", mixPath.string(), "--filter", "nonexistent", "--no-tests=error"});
    EXPECT_EQ(noMatchErr.exitCode, 1);
    EXPECT_NE(noMatchErr.stderrText.find("E_TEST_NONE"), std::string::npos) << noMatchErr.stderrText;

    const ProcResult noMatchJson =
        runCommand({STRIA_BIN_PATH, "test", mixPath.string(), "--filter", "nonexistent", "--no-tests=error", "--json"});
    EXPECT_EQ(noMatchJson.exitCode, 1);
    EXPECT_NE(noMatchJson.stdoutText.find("\"code\":\"E_TEST_NONE\""), std::string::npos) << noMatchJson.stdoutText;

    const ProcResult noMatchWarn =
        runCommand({STRIA_BIN_PATH, "test", mixPath.string(), "--filter", "nonexistent", "--no-tests=warn"});
    EXPECT_EQ(noMatchWarn.exitCode, 0) << noMatchWarn.stderrText;
    EXPECT_NE(noMatchWarn.stderrText.find("warning: no tests matched"), std::string::npos) << noMatchWarn.stderrText;
    EXPECT_NE(noMatchWarn.stdoutText.find("test result: ok. 0 passed, 0 failed"), std::string::npos)
        << noMatchWarn.stdoutText;

    const ProcResult emptyNoTests = runCommand({STRIA_BIN_PATH, "test", mixPath.string(), "--no-tests="});
    EXPECT_EQ(emptyNoTests.exitCode, 1);
    EXPECT_NE(emptyNoTests.stderrText.find("E_CLI_INVALID_VALUE"), std::string::npos) << emptyNoTests.stderrText;

    // 3. `[test] no_tests = "error"` in `stria.toml` + `src/lib.stria` library package testing.
    const auto libDir = guard.path() / "mylib";
    ASSERT_TRUE(StriaTest::writeTextFile(libDir / "stria.toml", R"(
[package]
name = "mylib"
version = "0.1.0"

[test]
no_tests = "error"
truncate_diff = 1024
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(libDir / "src/lib.stria", R"(
module mylib
import std/core

pub fn double_clamped(x: i32) -> i32 {
    core.clamp_i32(x * 2, 0, 100)
}

test "double clamped works" {
    assert(double_clamped(15) == 30)
    assert(double_clamped(80) == 100)
}
)"));

    const ProcResult libPass = runCommand({STRIA_BIN_PATH, "test", libDir.string()});
    ASSERT_EQ(libPass.exitCode, 0) << libPass.stderrText;
    EXPECT_TRUE(libPass.stderrText.empty()) << libPass.stderrText;
    // Notice imported std/core tests are NOT run when testing user package `mylib`.
    EXPECT_NE(libPass.stdoutText.find("PASS mylib::double clamped works"), std::string::npos) << libPass.stdoutText;
    EXPECT_NE(libPass.stdoutText.find("test result: ok. 1 passed, 0 failed"), std::string::npos) << libPass.stdoutText;

    const ProcResult libNoMatch = runCommand({STRIA_BIN_PATH, "test", libDir.string(), "--filter", "nothing"});
    EXPECT_EQ(libNoMatch.exitCode, 1);
    EXPECT_NE(libNoMatch.stderrText.find("E_TEST_NONE"), std::string::npos) << libNoMatch.stderrText;

    // CLI `--no-tests=ok` overrides manifest `no_tests = "error"`.
    const ProcResult libOverrideOk =
        runCommand({STRIA_BIN_PATH, "test", libDir.string(), "--filter", "nothing", "--no-tests=ok"});
    EXPECT_EQ(libOverrideOk.exitCode, 0) << libOverrideOk.stderrText;
    EXPECT_TRUE(libOverrideOk.stderrText.empty()) << libOverrideOk.stderrText;
    EXPECT_NE(libOverrideOk.stdoutText.find("test result: ok. 0 passed, 0 failed"), std::string::npos)
        << libOverrideOk.stdoutText;
}

TEST(ClosuresFfiStdTest, RegressesClosureScopeEscapeInvarianceReturnAliasingOrderingAndSlices)
{
    // 1. Inner-block, with-block, outer-var assignment, and inout-param closure escape checks.
    {
        const auto rBlk = checkClosureFfiSource(R"(
module m
fn main() {
    let f: fn(i32) -> i32 = {
        let local_x = 10
        |a| a + local_x
    }
    let _ = f(1)
}
)");
        EXPECT_TRUE(rBlk.hasCode("E_SEMA_VIEW_ESCAPE")) << rBlk.diags.renderHuman(rBlk.sources);

        const auto rWith = checkClosureFfiSource(R"(
module m
par cap Tag { fn tag() -> i32 }
fn seven() -> i32 { 7 }
fn main() {
    let f: fn(i32) -> i32 = {
        with Tag = Tag.{ tag: seven } {
            |a| a + Tag.tag()
        }
    }
    let _ = f(1)
}
)");
        EXPECT_TRUE(rWith.hasCode("E_SEMA_VIEW_ESCAPE")) << rWith.diags.renderHuman(rWith.sources);

        const auto rWithAssign = checkClosureFfiSource(R"(
module m
par cap Tag { fn tag() -> i32 }
fn seven() -> i32 { 7 }
fn main() {
    var f: fn(i32) -> i32 = |a| a
    with Tag = Tag.{ tag: seven } {
        f = |a| a + Tag.tag()
    }
    let _ = f(1)
}
)");
        EXPECT_TRUE(rWithAssign.hasCode("E_SEMA_VIEW_ESCAPE")) << rWithAssign.diags.renderHuman(rWithAssign.sources);

        const auto rAssign = checkClosureFfiSource(R"(
module m
fn main() {
    var f: fn(i32) -> i32 = |a| a
    {
        let inner = 5
        let g: fn(i32) -> i32 = |a| a + inner
        f = g
    }
    let _ = f(1)
}
)");
        EXPECT_TRUE(rAssign.hasCode("E_SEMA_VIEW_ESCAPE")) << rAssign.diags.renderHuman(rAssign.sources);

        const auto rInoutParam = checkClosureFfiSource(R"(
module m
fn store_cb(x: i32, inout out_cb: fn(i32) -> i32) {
    out_cb = |a| a + x
}
fn main() {}
)");
        EXPECT_TRUE(rInoutParam.hasCode("E_SEMA_VIEW_ESCAPE")) << rInoutParam.diags.renderHuman(rInoutParam.sources);

        const auto rOptSomeEsc = checkClosureFfiSource(R"(
module m
fn main() {
    let opt: Option[fn() -> i32] = {
        let local_x = 10
        Option.Some(|| local_x)
    }
    let _ = opt
}
)");
        EXPECT_TRUE(rOptSomeEsc.hasCode("E_SEMA_VIEW_ESCAPE")) << rOptSomeEsc.diags.renderHuman(rOptSomeEsc.sources);

        const auto rCoalesceEsc = checkClosureFfiSource(R"(
module m
fn main() {
    let opt_none: Option[fn() -> i32] = Option.[fn() -> i32].None
    let f: fn() -> i32 = {
        let local_x = 10
        opt_none ?? (|| local_x)
    }
    let _ = f()
}
)");
        EXPECT_TRUE(rCoalesceEsc.hasCode("E_SEMA_VIEW_ESCAPE")) << rCoalesceEsc.diags.renderHuman(rCoalesceEsc.sources);

        const auto rMatchEsc = checkClosureFfiSource(R"(
module m
fn main() {
    var outer_cb: fn() -> i32 = || 0
    {
        let local_x = 10
        let opt: Option[fn() -> i32] = Option.Some(|| local_x)
        match opt {
            .Some(cb) => { outer_cb = cb },
            .None => {},
        }
    }
    let _ = outer_cb()
}
)");
        EXPECT_TRUE(rMatchEsc.hasCode("E_SEMA_VIEW_ESCAPE")) << rMatchEsc.diags.renderHuman(rMatchEsc.sources);
    }

    // 2. `inout` parameter exact type invariance (forbids `par fn` -> `fn mut` subtype coercion under `inout`).
    {
        const auto rInout = checkClosureFfiSource(R"(
module m
fn take_mut(inout f: fn mut(i32)) { f(1) }
fn main() {
    var pf: par fn(i32) = par |_| {}
    take_mut(inout pf)
}
)");
        EXPECT_TRUE(rInout.hasCode("E_SEMA_TYPE_MISMATCH")) << rInout.diags.renderHuman(rInout.sources);
    }

    // 3. Closure `ReturnStmt` inference/unification and non-block unit return enforcement.
    {
        const auto rRetOk = checkClosureFfiSource(R"(
module m
fn main() {
    let f = |x: i32| {
        if x > 0 { return 1 } else { return 2 }
    }
    let v: i32 = f(3)
    assert(v == 1)
}
)");
        EXPECT_FALSE(rRetOk.diags.hasErrors()) << rRetOk.diags.renderHuman(rRetOk.sources);

        const auto rRetBad = checkClosureFfiSource(R"(
module m
fn main() {
    let f = |x: i32| {
        if x > 0 { return 1 }
        "oops"
    }
    let _ = f(1)
}
)");
        EXPECT_TRUE(rRetBad.hasCode("E_SEMA_TYPE_MISMATCH")) << rRetBad.diags.renderHuman(rRetBad.sources);

        const auto rUnitNonBlock = checkClosureFfiSource(R"(
module m
fn main() {
    let f: fn(i32) = |x| x + 1
    f(1)
}
)");
        EXPECT_TRUE(rUnitNonBlock.hasCode("E_SEMA_TYPE_MISMATCH"))
            << rUnitNonBlock.diags.renderHuman(rUnitNonBlock.sources);

        const auto rLinearDiscard = checkClosureFfiSource(R"(
module m
linear struct Tok { id: i32 }
fn main() {
    let f: fn(move Tok) = |t| move t
    let t = Tok.{ id: 1 }
    f(move t)
}
)");
        EXPECT_TRUE(rLinearDiscard.hasCode("E_SEMA_LINEAR_DISCARD"))
            << rLinearDiscard.diags.renderHuman(rLinearDiscard.sources);
    }

    // 4. Forward-ordered struct, extern, and capability checks after signature resolution.
    {
        const auto rFwdStruct = checkClosureFfiSource(R"(
module m
struct Outer { inner: Inner }
view struct Inner { cb: fn() }
fn main() {}
)");
        EXPECT_TRUE(rFwdStruct.hasCode("E_SEMA_VIEW_ESCAPE")) << rFwdStruct.diags.renderHuman(rFwdStruct.sources);

        const auto rFwdExtern = checkClosureFfiSource(R"(
module m
@extern("C")
fn bad_c(x: BadArg) -> i32
struct BadArg { s: Str }
fn main() {}
)");
        EXPECT_TRUE(rFwdExtern.hasCode("E_SEMA_EXTERN_INVALID")) << rFwdExtern.diags.renderHuman(rFwdExtern.sources);

        const auto rCapRet = checkClosureFfiSource(R"(
module m
cap BadCap {
    fn get_cb() -> fn()
}
fn main() {}
)");
        EXPECT_TRUE(rCapRet.hasCode("E_SEMA_VIEW_ESCAPE")) << rCapRet.diags.renderHuman(rCapRet.sources);
    }

    // 5. Closure mutable capture aliasing and `ClosureCall` callee/arg aliasing (`E_SEMA_ALIAS_CONFLICT`).
    {
        const auto rAlias = checkClosureFfiSource(R"(
module m
fn take_both(a: i32, f: fn mut()) {
    let _ = a
    var ff = f
    ff()
}
fn main() {
    var x = 1
    take_both(x, || { x = x + 1 })
}
)");
        EXPECT_TRUE(rAlias.hasCode("E_SEMA_ALIAS_CONFLICT")) << rAlias.diags.renderHuman(rAlias.sources);

        const auto rSelfAlias = checkClosureFfiSource(R"(
module m
fn main() {
    var x = 1
    let r = (|a: i32| {
        x = x + a
        x
    })(x)
    assert(r == 2)
}
)");
        EXPECT_TRUE(rSelfAlias.hasCode("E_SEMA_ALIAS_CONFLICT")) << rSelfAlias.diags.renderHuman(rSelfAlias.sources);
    }

    // 6. Affine `Slice.sub` on `view mut [u8]` and `Slice.as_mut` rejecting `view mut [u8]`.
    {
        const auto rSubAffine = checkClosureFfiSource(R"(
module m
struct Buf { data: [u8; 4] }
fn main() {
    var b = Buf.{ ..zeroed }
    let s = Slice.as_mut(inout b.data)
    let _a = Slice.sub(s, 0usize, 2usize)
    let _c = Slice.sub(s, 2usize, 4usize)
}
)");
        EXPECT_TRUE(rSubAffine.hasCode("E_SEMA_USE_AFTER_MOVE")) << rSubAffine.diags.renderHuman(rSubAffine.sources);

        const auto rAsMutSlice = checkClosureFfiSource(R"(
module m
struct Buf { data: [u8; 4] }
fn main() {
    var b = Buf.{ ..zeroed }
    var s = Slice.as_mut(inout b.data)
    let _s2 = Slice.as_mut(inout s)
}
)");
        EXPECT_TRUE(rAsMutSlice.hasCode("E_SEMA_TYPE_MISMATCH")) << rAsMutSlice.diags.renderHuman(rAsMutSlice.sources);
    }

    // 7. Generic fallible closure inference (`FailsItem` unification) and bad generic fn value args (no spurious type
    // error).
    {
        const auto rGenFail = checkClosureFfiSource(R"(
module m
enum ErrA { Bad }
fn run_err[T, E](f: fn() -> T fails E) -> T fails E {
    f()?
}
fn main() {
    let v = run_err(|| fails ErrA {
        if true {
            fail ErrA.Bad
        }
        1
    }) catch |_| 9
    assert(v == 9)
}
)");
        EXPECT_FALSE(rGenFail.diags.hasErrors()) << rGenFail.diags.renderHuman(rGenFail.sources);

        const auto rBadGenFn = checkClosureFfiSource(R"(
module m
fn id[T](x: T) -> T { x }
fn main() {
    let _f: fn(i32) -> i32 = id.[i32, i32]
}
)");
        EXPECT_TRUE(rBadGenFn.hasCode("E_SEMA_GENERIC_ARITY")) << rBadGenFn.diags.renderHuman(rBadGenFn.sources);
        EXPECT_FALSE(rBadGenFn.hasCode("E_SEMA_UNKNOWN_TYPE")) << rBadGenFn.diags.renderHuman(rBadGenFn.sources);
    }

    // 8. Runtime strict C11 + ASan/UBSan verification:
    //    - `const S: CStr = "hello"` (no `const const char*`)
    //    - `Slice.sub` on empty table column (no NULL + 0 UB)
    //    - `par fn once` owning capture in `if`/`else`, `for` loop (uncalled iterations), `defer`, and direct call arg
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_closures_regress_rt");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "regress.stria";
    const auto cPath = guard.path() / "regress.c";

    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"(
module regress
import std/mem

const GREETING: CStr = "hello-cstr"

table Items {
    v: i32,
}

fn take_items(move t: Items) -> i32 {
    if Table.len(t) == 0usize {
        return 0
    }
    t.col.v[0usize]
}

fn call_once(move f: par fn once() -> i32) -> i32 {
    f()
}

fn apply_i32(x: i32, f: fn(i32) -> i32) -> i32 {
    f(x)
}

fn run_once_in_branch(flag: bool) -> i32 {
    var t1 = Items.new(2usize)
    let _ = Table.push(inout t1, Items.{ v: 11 })
    var t2 = Items.new(2usize)
    let _ = Table.push(inout t2, Items.{ v: 22 })
    let f: par fn once() -> i32 = if flag {
        par || take_items(move t1)
    } else {
        par || take_items(move t2)
    }
    call_once(move f)
}

fn run_once_in_loop() {
    for i in 0..4 {
        var t = Items.new(2usize)
        let _ = Table.push(inout t, Items.{ v: i })
        let _unused: par fn once() -> i32 = par || take_items(move t)
    }
}

fn run_once_in_defer() {
    defer {
        var t = Items.new(2usize)
        let _ = Table.push(inout t, Items.{ v: 77 })
        let _unused: par fn once() -> i32 = par || take_items(move t)
    }
}

fn main() {
    assert(mem.c_strlen(GREETING) == 10usize)

    // Empty table column slice subrange [0..0] must not trigger NULL + 0 UB.
    let empty_tbl = Items.new(0usize)
    let empty_sub = Slice.sub(empty_tbl.col.v, 0usize, 0usize)
    assert(Slice.len(empty_sub) == 0usize)

    assert(run_once_in_branch(true) == 11)
    assert(run_once_in_branch(false) == 22)
    run_once_in_loop()
    run_once_in_defer()

    var direct = Items.new(2usize)
    let _ = Table.push(inout direct, Items.{ v: 55 })
    assert(call_once(par || take_items(move direct)) == 55)

    // Inferred return type via `return` inside closure (including nested lambda inside `return`).
    let choose = |x: i32| {
        if x > 0 { return 100 } else { return 200 }
    }
    assert(choose(1) == 100)
    assert(choose(-1) == 200)

    let nested_ret = || {
        return apply_i32(41, |x| x + 1)
    }
    assert(nested_ret() == 42)

    io.println("regress ok")
}
)"));

    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "regress ok\n", "closures_reg");
}

} // namespace
