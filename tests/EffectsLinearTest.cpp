// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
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

struct EffectsCheckOutput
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

EffectsCheckOutput checkEffectsSource(std::string_view src)
{
    EffectsCheckOutput out;
    const Stria::FileId fid = out.sources.addFile("test.stria", std::string(src));
    const auto toks = Stria::lexFile(fid, out.sources, out.strings, out.diags);
    const Stria::NodeId root = Stria::parseFile(toks, out.sources, out.strings, out.ast, out.diags);
    if (!out.diags.hasErrors()) {
        out.sema = Stria::checkModule(out.ast, root, out.strings, out.diags);
    }
    return out;
}

TEST(EffectsLinearTest, RunsExampleEndToEndAndPassesStrictGccAndClangC11)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto exPath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "errors_caps_linear.stria";

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", exPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "submitting\n107\ndiscarded\n3\n");

    const auto dir = StriaTest::makeUniqueTempDir("stria_effects_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "errors_caps_linear.c";

    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", exPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;

    std::vector<std::string> compilers;
    if (StriaTest::hasExecutableInPath("gcc")) {
        compilers.emplace_back("gcc");
    }
    if (StriaTest::hasExecutableInPath("clang")) {
        compilers.emplace_back("clang");
    }
    if (compilers.empty()) {
        if (const char* ccEnv = std::getenv("CC"); ccEnv != nullptr && StriaTest::hasExecutableInPath(ccEnv)) {
            compilers.emplace_back(ccEnv);
        } else if (StriaTest::hasExecutableInPath("cc")) {
            compilers.emplace_back("cc");
        }
    }
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = guard.path() / ("effects_cc_" + std::to_string(i));
        const ProcResult ccRes = runCommand({
            compilers[i],
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-O1",
            cPath.string(),
            "-o",
            outBin.string(),
            "-lm",
        });
        ASSERT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        const ProcResult ccRun = runCommand({outBin.string()});
        ASSERT_EQ(ccRun.exitCode, 0) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_EQ(ccRun.stdoutText, "submitting\n107\ndiscarded\n3\n");
    }
}

TEST(EffectsLinearTest, VerifiesErrorPropagationNestedCatchRefailTracePrintAndMainFails)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_err_trace");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "trace.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"(
module trace_test

enum ErrA { A1 }
enum ErrB { B1 }

table Rows {
    v: i32,
}

struct OwningErr {
    rows: Rows,
}

fn leaf(do_fail: bool) -> i32 fails ErrA {
    if do_fail {
        fail ErrA.A1
    }
    10
}

fn mid(do_fail: bool) -> i32 fails ErrA | ErrB {
    defer io.println("mid-defer")
    errdefer io.println("mid-errdefer")
    let v = leaf(do_fail)?
    v + 5
}

fn refail_from_catch() -> i32 fails ErrA | ErrB {
    mid(true) catch |e, _| {
        fail e
    }
}

fn early_return_from_catch() -> i32 {
    let v = leaf(true) catch |_, _| {
        return 77
    }
    v
}

fn make_owning_err() -> i32 fails OwningErr {
    var r = Rows.new(2usize)
    let _ = Table.push(inout r, Rows.{ v: 88 })
    fail OwningErr.{ rows: move r }
}

fn main() {
    // Success path skips errdefer and runs normal defer only.
    let ok = mid(false) catch |_, _| 0
    assert(ok == 15)

    // Nested catch preserves the outer trace watermark while owning errors drop cleanly under ASan.
    let err_code = mid(true) catch |e, outer_trace| {
        assert(ErrorTrace.len(outer_trace) == 2usize)
        let inner_val = make_owning_err() catch |oe, inner_trace| {
            assert(ErrorTrace.len(inner_trace) == 1usize)
            oe.rows.col.v[0]
        }
        assert(inner_val == 88)
        assert(ErrorTrace.len(outer_trace) == 2usize)
        ErrorTrace.print(outer_trace)
        match e {
            ErrA(_) => 101,
            ErrB(_) => 102,
        }
    }
    assert(err_code == 101)

    // Early return inside a catch handler resets the TLS trace watermark before leaving.
    for _ in 0..80 {
        assert(early_return_from_catch() == 77)
    }

    // Re-failing from inside a catch handler preserves the full error trace for the outer caller.
    let refail_frames = refail_from_catch() catch |_, trace| {
        i32.from(ErrorTrace.len(trace))
    }
    io.println(refail_frames)
}
)"));

    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", srcPath.string()});
    ASSERT_EQ(r.exitCode, 0) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "mid-defer\nmid-errdefer\nmid-defer\nmid-errdefer\nmid-defer\n3\n");
    EXPECT_NE(r.stderrText.find("at leaf ("), std::string::npos) << r.stderrText;
    EXPECT_NE(r.stderrText.find("at mid ("), std::string::npos) << r.stderrText;

    // A failing `main() fails OwningErr` prints the trace, drops the error cleanly, and exits with code 1.
    const auto failMainPath = guard.path() / "fail_main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(failMainPath, R"(
module fail_main

table Rows { v: i32 }
struct OwningErr { rows: Rows }

fn boom() -> i32 fails OwningErr {
    var r = Rows.new(2usize)
    let _ = Table.push(inout r, Rows.{ v: 5 })
    fail OwningErr.{ rows: move r }
}

fn main() fails OwningErr {
    let _ = boom()?
}
)"));
    const ProcResult fm = runCommand({STRIA_BIN_PATH, "run", failMainPath.string()});
    EXPECT_EQ(fm.exitCode, 1);
    EXPECT_NE(fm.stderrText.find("stria error in main:"), std::string::npos) << fm.stderrText;
    EXPECT_NE(fm.stderrText.find("at boom ("), std::string::npos) << fm.stderrText;
    EXPECT_NE(fm.stderrText.find("at main ("), std::string::npos) << fm.stderrText;
}

TEST(EffectsLinearTest, EnforcesErrorTypeAndPropagationRulesInSema)
{
    // Non-Affine error types (`str` view or `linear struct`) are rejected in `fails` and `[err E]`.
    {
        const auto viewErr = checkEffectsSource(R"(
module m
fn bad() fails str { fail "no" }
fn main() {}
)");
        EXPECT_TRUE(viewErr.hasCode("E_SEMA_INVALID_ERROR_TYPE")) << viewErr.diags.renderHuman(viewErr.sources);

        const auto linErr = checkEffectsSource(R"(
module m
linear struct L { x: i32 }
fn bad() fails L { fail L.{ x: 1 } }
fn main() {}
)");
        EXPECT_TRUE(linErr.hasCode("E_SEMA_INVALID_ERROR_TYPE")) << linErr.diags.renderHuman(linErr.sources);

        const auto badGenericErr = checkEffectsSource(R"(
module m
fn tag[err E](x: i32) -> i32 { x }
fn main() { let _ = tag.[str](1) }
)");
        EXPECT_TRUE(badGenericErr.hasCode("E_SEMA_BOUND_VIOLATION"))
            << badGenericErr.diags.renderHuman(badGenericErr.sources);
    }

    // Infallible `fail`, unhandled fallible call, non-fallible `?` and `catch`, and undeclared error propagation.
    {
        const auto failInfallible = checkEffectsSource(R"(
module m
enum E { X }
fn f() { fail E.X }
fn main() {}
)");
        EXPECT_TRUE(failInfallible.hasCode("E_SEMA_FAIL_IN_INFALLIBLE"))
            << failInfallible.diags.renderHuman(failInfallible.sources);

        const auto unhandled = checkEffectsSource(R"(
module m
enum E { X }
fn f() -> i32 fails E { fail E.X }
fn main() { let _ = f() }
)");
        EXPECT_TRUE(unhandled.hasCode("E_SEMA_UNHANDLED_FAIL")) << unhandled.diags.renderHuman(unhandled.sources);

        const auto tryNonFallible = checkEffectsSource(R"(
module m
enum E { X }
fn ok() -> i32 { 1 }
fn f() -> i32 fails E { ok()? }
fn main() {}
)");
        EXPECT_TRUE(tryNonFallible.hasCode("E_SEMA_TRY_NON_FALLIBLE"))
            << tryNonFallible.diags.renderHuman(tryNonFallible.sources);

        const auto catchNonFallible = checkEffectsSource(R"(
module m
fn ok() -> i32 { 1 }
fn main() { let _ = ok() catch |_| 0 }
)");
        EXPECT_TRUE(catchNonFallible.hasCode("E_SEMA_CATCH_NON_FALLIBLE"))
            << catchNonFallible.diags.renderHuman(catchNonFallible.sources);

        const auto undeclared = checkEffectsSource(R"(
module m
enum E1 { X }
enum E2 { Y }
fn f() -> i32 fails E1 { fail E1.X }
fn g() -> i32 fails E2 { f()? }
fn main() {}
)");
        EXPECT_TRUE(undeclared.hasCode("E_SEMA_UNHANDLED_ERROR")) << undeclared.diags.renderHuman(undeclared.sources);
    }

    // Non-exhaustive match on an error union fails with E_SEMA_NON_EXHAUSTIVE_MATCH.
    {
        const auto out = checkEffectsSource(R"(
module m
enum E1 { X }
enum E2 { Y }
fn f() -> i32 fails E1 | E2 { fail E1.X }
fn main() {
    let _ = f() catch |e| match e {
        E1(_) => 1,
    }
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_NON_EXHAUSTIVE_MATCH")) << out.diags.renderHuman(out.sources);
    }

    // `fail` and `?` are forbidden inside `defer` and `errdefer`. Defer use-after-move is rejected.
    {
        const auto out1 = checkEffectsSource(R"(
module m
enum E { X }
fn f() fails E {
    defer { fail E.X }
}
fn main() {}
)");
        EXPECT_TRUE(out1.hasCode("E_SEMA_DEFER_CONTROL_FLOW")) << out1.diags.renderHuman(out1.sources);

        const auto out2 = checkEffectsSource(R"(
module m
enum E { X }
fn g() fails E { fail E.X }
fn f() fails E {
    errdefer { g()? }
}
fn main() {}
)");
        EXPECT_TRUE(out2.hasCode("E_SEMA_DEFER_CONTROL_FLOW")) << out2.diags.renderHuman(out2.sources);

        const auto out3 = checkEffectsSource(R"(
module m
enum E { X }
linear struct Tok { id: i32 }
fn close(move t: Tok) { let _ = Tok.unpack(move t) }
fn step() fails E { fail E.X }
fn bad() fails E {
    let t = Tok.{ id: 1 }
    errdefer close(move t)
    close(move t)
    step()?
}
fn main() {}
)");
        EXPECT_TRUE(out3.hasCode("E_SEMA_DEFER_USE_AFTER_MOVE")) << out3.diags.renderHuman(out3.sources);
    }
}

TEST(EffectsLinearTest, VerifiesCapabilitiesWithShadowingFallibleCapEmptyCapAndLexicalDefer)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_caps");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(
        StriaTest::writeTextFile(guard.path() / "stria.toml", "[package]\nname = \"capsapp\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/log.stria", R"(
module log

pub enum StoreErr {
    Missing,
}

pub cap Sink {
    fn emit(v: i32)
}

pub cap Store {
    fn load(k: i32) -> i32 fails StoreErr
}

pub cap Marker {}

pub capset Sys = Sink, Clock

pub fn emit_plus_time(v: i32) -> u64 needs Sys {
    Sink.emit(v)
    Clock.now_ns()
}

pub fn read_key(k: i32) -> i32 needs Store fails StoreErr {
    Store.load(k)?
}

pub fn needs_marker() needs Marker {}
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
import log

fn sink_a(v: i32) { io.println(v + 1) }
fn sink_b(v: i32) { io.println(v + 100) }
fn fixed_time() -> u64 { 999u64 }
fn load_impl(k: i32) -> i32 fails log.StoreErr {
    if k < 0 {
        fail log.StoreErr.Missing
    }
    k * 10
}

fn check_lexical_defer() needs log.Sink {
    defer log.Sink.emit(50)
    with log.Sink = log.Sink.{ emit: sink_b } {
        log.Sink.emit(5)
        return
    }
}

fn main() needs Clock, Rng {
    let real_t = Clock.now_ns()
    assert(real_t > 0u64)
    let r1 = Rng.next_u64()
    let r2 = Rng.next_u64()
    assert(r1 != r2)

    with log.Sink = log.Sink.{ emit: sink_a }, Clock = Clock.{ now_ns: fixed_time } {
        let t = log.emit_plus_time(10)
        assert(t == 999u64)
        with log.Sink = log.Sink.{ emit: sink_b } {
            let _ = log.emit_plus_time(10)
        }
        let _ = log.emit_plus_time(20)
        check_lexical_defer()
    }

    with log.Store = log.Store.{ load: load_impl }, log.Marker = log.Marker.{} {
        log.needs_marker()
        let ok = log.read_key(4) catch |_| -1
        let miss = log.read_key(-1) catch |_| -2
        io.println(ok)
        io.println(miss)
    }
}
)"));

    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(r.exitCode, 0) << r.stderrText;
    // Note: `check_lexical_defer` emits 5 through `sink_b` (105), then its outer defer emits 50 through `sink_a` (51).
    EXPECT_EQ(r.stdoutText, "11\n110\n21\n105\n51\n40\n-2\n");

    // Verify private cap and private capset access across modules is rejected.
    const auto privDir = StriaTest::makeUniqueTempDir("stria_priv_cap");
    ASSERT_FALSE(privDir.empty());
    const StriaTest::TempDirGuard privGuard(privDir);
    ASSERT_TRUE(StriaTest::writeTextFile(privGuard.path() / "stria.toml",
                                         "[package]\nname = \"privcap\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(privGuard.path() / "src/secret.stria", R"(
module secret
cap Hidden { fn ping() }
capset HiddenSet = Clock
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(privGuard.path() / "src/main.stria", R"(
module main
import secret
fn noop() {}
fn f() needs secret.HiddenSet {}
fn main() {
    with secret.Hidden = secret.Hidden.{ ping: noop } {
        secret.Hidden.ping()
    }
    f()
}
)"));
    const ProcResult privRes = runCommand({STRIA_BIN_PATH, "check", privGuard.path().string()});
    EXPECT_NE(privRes.exitCode, 0);
    EXPECT_NE(privRes.stderrText.find("E_SEMA_PRIVATE_ITEM"), std::string::npos) << privRes.stderrText;
    EXPECT_NE(privRes.stderrText.find("capability 'Hidden'"), std::string::npos) << privRes.stderrText;
    EXPECT_NE(privRes.stderrText.find("capset 'HiddenSet'"), std::string::npos) << privRes.stderrText;

    // Missing capability, cyclic capset, par cap mut fn, user cap in main, handler validation, and duplicate type/cap.
    {
        const auto missingCap = checkEffectsSource(R"(
module m
fn f() -> u64 { Clock.now_ns() }
fn main() {}
)");
        EXPECT_TRUE(missingCap.hasCode("E_SEMA_MISSING_CAP")) << missingCap.diags.renderHuman(missingCap.sources);

        const auto cyclicSet = checkEffectsSource(R"(
module m
capset A = B
capset B = A
fn main() {}
)");
        EXPECT_TRUE(cyclicSet.hasCode("E_SEMA_CYCLIC_CAPSET")) << cyclicSet.diags.renderHuman(cyclicSet.sources);

        const auto parMut = checkEffectsSource(R"(
module m
par cap Bad { mut fn step() }
fn main() {}
)");
        EXPECT_TRUE(parMut.hasCode("E_SEMA_PAR_CAP_MUT")) << parMut.diags.renderHuman(parMut.sources);

        const auto capMethodNeeds = checkEffectsSource(R"(
module m
cap Bad { fn step() needs Clock }
fn main() {}
)");
        EXPECT_TRUE(capMethodNeeds.hasCode("E_SEMA_CAP_METHOD_NEEDS"))
            << capMethodNeeds.diags.renderHuman(capMethodNeeds.sources);

        const auto mainUserCap = checkEffectsSource(R"(
module m
cap MyCap { fn ping() }
fn main() needs MyCap { MyCap.ping() }
)");
        EXPECT_TRUE(mainUserCap.hasCode("E_SEMA_MAIN_USER_CAP")) << mainUserCap.diags.renderHuman(mainUserCap.sources);

        const auto badHandler = checkEffectsSource(R"(
module m
cap C { fn f(x: i32) -> i32 }
fn wrong_sig(x: u32) -> i32 { i32.trunc(x) }
fn needs_clk(x: i32) -> i32 needs Clock { let _ = Clock.now_ns() x }
fn main() {
    with C = C.{ f: 123 } {}
    with C = C.{ f: wrong_sig } {}
    with C = C.{ f: needs_clk } {}
    with C = C.{} {}
}
)");
        EXPECT_TRUE(badHandler.hasCode("E_SEMA_CAP_HANDLER")) << badHandler.diags.renderHuman(badHandler.sources);
        EXPECT_TRUE(badHandler.hasCode("E_SEMA_CAP_HANDLER_SIG")) << badHandler.diags.renderHuman(badHandler.sources);
        EXPECT_TRUE(badHandler.hasCode("E_SEMA_CAP_HANDLER_NEEDS")) << badHandler.diags.renderHuman(badHandler.sources);
        EXPECT_TRUE(badHandler.hasCode("E_SEMA_MISSING_FIELD")) << badHandler.diags.renderHuman(badHandler.sources);

        const auto dupCapStruct = checkEffectsSource(R"(
module m
cap Foo {}
struct Foo { x: i32 }
fn main() {}
)");
        EXPECT_TRUE(dupCapStruct.hasCode("E_SEMA_DUPLICATE_TYPE"))
            << dupCapStruct.diags.renderHuman(dupCapStruct.sources);
    }
}

TEST(EffectsLinearTest, EnforcesLinearMustConsumeCfgUnpackLinearEnumAndRearming)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    // End-to-end runtime test: multi-field unpack, zero-field unpack, linear enum, var re-arming, and defer move.
    const auto runDir = StriaTest::makeUniqueTempDir("stria_lin_run");
    ASSERT_FALSE(runDir.empty());
    const StriaTest::TempDirGuard runGuard(runDir);
    const auto runSrc = runGuard.path() / "linear_e2e.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(runSrc, R"(
module linear_e2e

linear struct UnitTok {}

linear struct PairTok {
    a: i32,
    b: i32,
}

linear enum Job {
    Active(PairTok),
    Idle,
}

fn close_pair(move p: PairTok) -> i32 {
    let (a, b) = PairTok.unpack(move p)
    a + b
}

fn close_unit(move u: UnitTok) {
    UnitTok.unpack(move u)
}

fn main() {
    let u = UnitTok.{}
    close_unit(move u)

    var p = PairTok.{ a: 10, b: 20 }
    let s1 = close_pair(move p)
    p = PairTok.{ a: 3, b: 4 }
    let s2 = close_pair(move p)

    let j = Job.Active(PairTok.{ a: 100, b: 23 })
    let s3 = match move j {
        Job.Active(inner) => close_pair(move inner),
        Job.Idle => 0,
    }

    let d = PairTok.{ a: 1, b: 2 }
    {
        defer { let _ = close_pair(move d) }
    }

    io.println(s1 + s2 + s3)
}
)"));
    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", runSrc.string()});
    ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "160\n");

    // Unconsumed linear local, linear enum, re-armed var, and missing errdefer before `?`.
    {
        const auto unconsumed = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn main() {
    let t = Tok.{ id: 1 }
    let _ = t.id
}
)");
        EXPECT_TRUE(unconsumed.hasCode("E_SEMA_LINEAR_UNCONSUMED")) << unconsumed.diags.renderHuman(unconsumed.sources);

        const auto unconsumedEnum = checkEffectsSource(R"(
module m
linear enum State { Ready, Done }
fn main() {
    let _s = State.Ready
}
)");
        EXPECT_TRUE(unconsumedEnum.hasCode("E_SEMA_LINEAR_UNCONSUMED"))
            << unconsumedEnum.diags.renderHuman(unconsumedEnum.sources);

        const auto rearmedUnconsumed = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn close(move t: Tok) { let _ = Tok.unpack(move t) }
fn main() {
    var t = Tok.{ id: 1 }
    close(move t)
    t = Tok.{ id: 2 }
}
)");
        EXPECT_TRUE(rearmedUnconsumed.hasCode("E_SEMA_LINEAR_UNCONSUMED"))
            << rearmedUnconsumed.diags.renderHuman(rearmedUnconsumed.sources);

        const auto loopRearm = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn close(move t: Tok) { let _ = Tok.unpack(move t) }
fn f(n: i32) {
    var t = Tok.{ id: 1 }
    close(move t)
    for _ in 0..n {
        t = Tok.{ id: 2 }
    }
}
fn main() {}
)");
        EXPECT_TRUE(loopRearm.hasCode("E_SEMA_LINEAR_UNCONSUMED")) << loopRearm.diags.renderHuman(loopRearm.sources);

        const auto missingErrDefer = checkEffectsSource(R"(
module m
enum E { Fail }
linear struct Tok { id: i32 }
fn close(move t: Tok) { let _ = Tok.unpack(move t) }
fn step() fails E { fail E.Fail }
fn bad() fails E {
    let t = Tok.{ id: 1 }
    step()?
    close(move t)
}
fn main() {}
)");
        EXPECT_TRUE(missingErrDefer.hasCode("E_SEMA_LINEAR_UNCONSUMED"))
            << missingErrDefer.diags.renderHuman(missingErrDefer.sources);
    }

    // Discards: wildcard, bare tail statement, branchless if, rvalue/move to `in` param, and temp projection.
    {
        const auto wildDiscard = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn main() { let _ = Tok.{ id: 1 } }
)");
        EXPECT_TRUE(wildDiscard.hasCode("E_SEMA_LINEAR_DISCARD")) << wildDiscard.diags.renderHuman(wildDiscard.sources);

        const auto tailDiscard = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn make() -> Tok { Tok.{ id: 1 } }
fn main() { make() }
)");
        EXPECT_TRUE(tailDiscard.hasCode("E_SEMA_LINEAR_DISCARD")) << tailDiscard.diags.renderHuman(tailDiscard.sources);

        const auto branchlessIfDiscard = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn make() -> Tok { Tok.{ id: 1 } }
fn f(c: bool) {
    if c { make() }
    io.println(1)
}
fn main() {}
)");
        EXPECT_TRUE(branchlessIfDiscard.hasCode("E_SEMA_LINEAR_DISCARD"))
            << branchlessIfDiscard.diags.renderHuman(branchlessIfDiscard.sources);

        const auto tempInBorrow = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn inspect(t: Tok) -> i32 { t.id }
fn main() { let _ = inspect(Tok.{ id: 1 }) }
)");
        EXPECT_TRUE(tempInBorrow.hasCode("E_SEMA_LINEAR_DISCARD"))
            << tempInBorrow.diags.renderHuman(tempInBorrow.sources);

        const auto tempFieldProj = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn main() { let _ = Tok.{ id: 1 }.id }
)");
        EXPECT_TRUE(tempFieldProj.hasCode("E_SEMA_LINEAR_DISCARD"))
            << tempFieldProj.diags.renderHuman(tempFieldProj.sources);
    }

    // Overwrites (var, inout param, projected field), move from `in`, branch mismatches, defer propagation, and sibling
    // leaks.
    {
        const auto varOverwrite = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn close(move t: Tok) { let _ = Tok.unpack(move t) }
fn main() {
    var t = Tok.{ id: 1 }
    t = Tok.{ id: 2 }
    close(move t)
}
)");
        EXPECT_TRUE(varOverwrite.hasCode("E_SEMA_LINEAR_OVERWRITE"))
            << varOverwrite.diags.renderHuman(varOverwrite.sources);

        const auto inoutOverwrite = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn overwrite(inout t: Tok) { t = Tok.{ id: 2 } }
fn main() {}
)");
        EXPECT_TRUE(inoutOverwrite.hasCode("E_SEMA_LINEAR_OVERWRITE"))
            << inoutOverwrite.diags.renderHuman(inoutOverwrite.sources);

        const auto fieldOverwrite = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
linear struct Holder { t: Tok }
fn close(move h: Holder) {
    let t = Holder.unpack(move h)
    let _ = Tok.unpack(move t)
}
fn main() {
    var h = Holder.{ t: Tok.{ id: 1 } }
    h.t = Tok.{ id: 2 }
    close(move h)
}
)");
        EXPECT_TRUE(fieldOverwrite.hasCode("E_SEMA_LINEAR_OVERWRITE"))
            << fieldOverwrite.diags.renderHuman(fieldOverwrite.sources);

        const auto moveFromIn = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn close(move t: Tok) { let _ = Tok.unpack(move t) }
fn bad(t: Tok) { close(move t) }
fn main() {}
)");
        EXPECT_TRUE(moveFromIn.hasCode("E_SEMA_MOVE_FROM_IN")) << moveFromIn.diags.renderHuman(moveFromIn.sources);

        const auto ifMismatch = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn close(move t: Tok) { let _ = Tok.unpack(move t) }
fn f(cond: bool) {
    let t = Tok.{ id: 1 }
    if cond { close(move t) }
}
fn main() {}
)");
        EXPECT_TRUE(ifMismatch.hasCode("E_SEMA_LINEAR_BRANCH_MISMATCH"))
            << ifMismatch.diags.renderHuman(ifMismatch.sources);

        const auto catchMismatch = checkEffectsSource(R"(
module m
enum E { X }
linear struct Tok { id: i32 }
fn close(move t: Tok) { let _ = Tok.unpack(move t) }
fn may_fail() -> i32 fails E { fail E.X }
fn main() {
    let t = Tok.{ id: 1 }
    let _ = may_fail() catch |_| {
        close(move t)
        0
    }
    close(move t)
}
)");
        EXPECT_TRUE(catchMismatch.hasCode("E_SEMA_LINEAR_BRANCH_MISMATCH"))
            << catchMismatch.diags.renderHuman(catchMismatch.sources);

        const auto deferDoubleConsume = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn close(move t: Tok) { let _ = Tok.unpack(move t) }
fn main() {
    let t = Tok.{ id: 1 }
    { defer close(move t) }
    close(move t)
}
)");
        EXPECT_TRUE(deferDoubleConsume.hasCode("E_SEMA_USE_AFTER_MOVE"))
            << deferDoubleConsume.diags.renderHuman(deferDoubleConsume.sources);

        const auto siblingLeak = checkEffectsSource(R"(
module m
enum E { X }
linear struct Tok { id: i32 }
fn close2(move t: Tok, n: i32) { let _ = Tok.unpack(move t) let _ = n }
fn step() -> i32 fails E { fail E.X }
fn bad() fails E {
    let t = Tok.{ id: 1 }
    close2(move t, step()?)
}
fn main() {}
)");
        EXPECT_TRUE(siblingLeak.hasCode("E_SEMA_LINEAR_UNCONSUMED"))
            << siblingLeak.diags.renderHuman(siblingLeak.sources);
    }

    // Field propagation and container bans (struct, enum, table, array).
    {
        const auto badStruct = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
struct Bad { t: Tok }
fn main() {}
)");
        EXPECT_TRUE(badStruct.hasCode("E_SEMA_LINEAR_FIELD")) << badStruct.diags.renderHuman(badStruct.sources);

        const auto badEnum = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
enum Bad { Wrap(Tok), Empty }
fn main() {}
)");
        EXPECT_TRUE(badEnum.hasCode("E_SEMA_LINEAR_FIELD")) << badEnum.diags.renderHuman(badEnum.sources);

        const auto badTable = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
table Bad { t: Tok }
fn main() {}
)");
        EXPECT_TRUE(badTable.hasCode("E_SEMA_LINEAR_IN_CONTAINER")) << badTable.diags.renderHuman(badTable.sources);

        const auto badArray = checkEffectsSource(R"(
module m
linear struct Tok { id: i32 }
fn f(move a: [Tok; 2]) { let _ = a }
fn main() {}
)");
        EXPECT_TRUE(badArray.hasCode("E_SEMA_LINEAR_IN_CONTAINER")) << badArray.diags.renderHuman(badArray.sources);
    }

    // Guard-clause early return and diverging operand inside `return (fail e)` with `errdefer` succeed cleanly.
    {
        const auto ok = checkEffectsSource(R"(
module m
enum E { X }
linear struct Tok { id: i32 }
fn close(move t: Tok) -> i32 { Tok.unpack(move t) }
fn f(early: bool) -> i32 {
    let t = Tok.{ id: 9 }
    if early {
        let _ = close(move t)
        return 0
    }
    close(move t)
}
fn g() -> i32 fails E {
    let t = Tok.{ id: 9 }
    errdefer { let _ = close(move t) }
    return (fail E.X)
}
fn main() {}
)");
        EXPECT_FALSE(ok.diags.hasErrors()) << ok.diags.renderHuman(ok.sources);
    }

    // Unpacking a linear struct outside its defining module is forbidden (E_SEMA_PRIVATE_UNPACK).
    const auto dir = StriaTest::makeUniqueTempDir("stria_lin_encap");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    ASSERT_TRUE(
        StriaTest::writeTextFile(guard.path() / "stria.toml", "[package]\nname = \"linencap\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/tok.stria", R"(
module tok
pub linear struct Handle { fd: i32 }
pub fn open() -> Handle { Handle.{ fd: 3 } }
pub fn close(move h: Handle) -> i32 { Handle.unpack(move h) }
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
import tok
fn main() {
    let h = tok.open()
    let _ = tok.Handle.unpack(move h)
}
)"));
    const ProcResult badUnpack = runCommand({STRIA_BIN_PATH, "check", guard.path().string()});
    EXPECT_NE(badUnpack.exitCode, 0);
    EXPECT_NE(badUnpack.stderrText.find("E_SEMA_PRIVATE_UNPACK"), std::string::npos) << badUnpack.stderrText;
}

TEST(EffectsLinearTest, CapsetAndErrorSetAliasesParityC11NativeAndFmt)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
#endif

    const auto dir = StriaTest::makeUniqueTempDir("stria_aliases_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(
        StriaTest::writeTextFile(guard.path() / "stria.toml", "[package]\nname = \"aliasapp\"\nversion = \"0.1.0\"\n"));

    const std::string defsSrc =
        "module defs\n"
        "\n"
        "pub enum IoErr {\n"
        "    Closed,\n"
        "    Timeout(i32),\n"
        "}\n"
        "\n"
        "pub enum ParseErr {\n"
        "    BadByte,\n"
        "    Detail(String),\n"
        "}\n"
        "\n"
        "pub enum NetErr {\n"
        "    Reset,\n"
        "}\n"
        "\n"
        "// Forward-referenced nested error-set alias.\n"
        "pub type AllErr = CoreErr | NetErr\n"
        "pub type CoreErr = IoErr | ParseErr\n"
        "\n"
        "// Forward-referenced nested capset alias.\n"
        "pub capset FullCaps = BaseCaps, Clock\n"
        "pub capset BaseCaps = Alloc\n"
        "\n"
        "pub trait Loader {\n"
        "    fn load(k: i32) -> i32 needs BaseCaps fails CoreErr\n"
        "    fn check_cb(cb: fn(i32) -> i32 fails IoErr | ParseErr) -> i32 fails AllErr\n"
        "}\n"
        "\n"
        "pub struct MemLoader {\n"
        "    bias: i32,\n"
        "}\n"
        "\n"
        "// Trait impl uses reversed variant order and expanded forms matching the alias declarations.\n"
        "impl Loader for MemLoader {\n"
        "    pub fn load(k: i32) -> i32 needs Alloc fails ParseErr | IoErr {\n"
        "        if k == 0 {\n"
        "            fail IoErr.Timeout(42)\n"
        "        }\n"
        "        if k < 0 {\n"
        "            fail ParseErr.Detail(String.from_str(\"bad\"))\n"
        "        }\n"
        "        let s = String.from_str(\"ok\")\n"
        "        k + i32.trunc(String.len(s))\n"
        "    }\n"
        "    pub fn check_cb(cb: fn(i32) -> i32 fails ParseErr | IoErr) -> i32 fails NetErr | CoreErr {\n"
        "        cb(1)?\n"
        "    }\n"
        "}\n"
        "\n"
        "pub fn fetch(k: i32) -> i32 needs FullCaps fails AllErr {\n"
        "    if k == 99 {\n"
        "        fail NetErr.Reset\n"
        "    }\n"
        "    MemLoader.load(k)?\n"
        "}\n";

    const std::string mainSrc =
        "module main\n"
        "\n"
        "import defs\n"
        "\n"
        "enum LocalErr {\n"
        "    Denied,\n"
        "}\n"
        "\n"
        "type AppErr = defs.AllErr | LocalErr\n"
        "capset AppCaps = defs.FullCaps, Rng\n"
        "\n"
        "struct ErrBox {\n"
        "    tag: i32,\n"
        "    last: AppErr,\n"
        "}\n"
        "\n"
        "static_assert(size_of.[AppErr]() == 40usize)\n"
        "static_assert(align_of.[AppErr]() == 8usize)\n"
        "static_assert(size_of.[ErrBox]() == 48usize)\n"
        "\n"
        "fn run_case(k: i32) -> i32 needs AppCaps fails AppErr {\n"
        "    if k == -99 {\n"
        "        fail LocalErr.Denied\n"
        "    }\n"
        "    defs.fetch(k)?\n"
        "}\n"
        "\n"
        "fn eval_case(k: i32) -> i32 needs AppCaps {\n"
        "    run_case(k) catch |e| {\n"
        "        let boxed = ErrBox.{ tag: 1, last: move e }\n"
        "        let ErrBox { tag: _, last } = move boxed\n"
        "        match last {\n"
        "            defs.IoErr(ie) => match ie {\n"
        "                .Closed => 100,\n"
        "                .Timeout(ms) => 100 + ms,\n"
        "            },\n"
        "            defs.ParseErr(pe) => match pe {\n"
        "                .BadByte => 200,\n"
        "                .Detail(msg) => 200 + i32.trunc(String.len(msg)),\n"
        "            },\n"
        "            defs.NetErr(_) => 300,\n"
        "            LocalErr(_) => 400,\n"
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        "fn main() needs Alloc, Clock, Rng {\n"
        "    io.println(i32.trunc(size_of.[AppErr]()))\n"
        "    io.println(i32.trunc(size_of.[ErrBox]()))\n"
        "    io.println(eval_case(5))\n"
        "    io.println(eval_case(0))\n"
        "    io.println(eval_case(-1))\n"
        "    io.println(eval_case(99))\n"
        "    io.println(eval_case(-99))\n"
        "}\n";

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/defs.stria", defsSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", mainSrc));

    // Formatter round-trip parity across both compilers.
    const ProcResult fmtBoot = runCommand({STRIA_BIN_PATH, "fmt", "--check", guard.path().string()});
    EXPECT_EQ(fmtBoot.exitCode, 0) << fmtBoot.stderrText;
#if defined(__linux__) && defined(__x86_64__)
    const ProcResult fmtSelf = runCommand({selfHost->native.string(), "fmt", "--check", guard.path().string()});
    EXPECT_EQ(fmtSelf.exitCode, 0) << fmtSelf.stderrText;
#endif

    // C11 (bootstrap) and native x86-64 (self-hosted) execution parity.
    const std::string expectedOut = "40\n48\n7\n142\n203\n300\n400\n";
    const ProcResult bootRun = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(bootRun.exitCode, 0) << bootRun.stderrText;
    EXPECT_EQ(bootRun.stdoutText, expectedOut);

#if defined(__linux__) && defined(__x86_64__)
    const ProcResult selfRun = runCommand({selfHost->native.string(), "run", guard.path().string()});
    ASSERT_EQ(selfRun.exitCode, 0) << selfRun.stderrText;
    EXPECT_EQ(selfRun.stdoutText, expectedOut);
#endif

    // Check a nested forward-referenced user capset on both compilers and run it via C11.
    const auto userCapPath = guard.path() / "user_cap_nested.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(userCapPath,
                                         "module ucap\n"
                                         "cap Meter { fn bump(n: i32) }\n"
                                         "capset Outer = Inner, Clock\n"
                                         "capset Inner = Meter, Alloc\n"
                                         "fn sink(n: i32) { io.println(n + 1) }\n"
                                         "fn work(x: i32) needs Outer {\n"
                                         "    let _ = String.from_str(\"ok\")\n"
                                         "    let _ = Clock.now_ns()\n"
                                         "    Meter.bump(x)\n"
                                         "}\n"
                                         "fn main() needs Alloc, Clock {\n"
                                         "    with Meter = Meter.{ bump: sink } { work(41) }\n"
                                         "}\n"));
#if defined(__linux__) && defined(__x86_64__)
    const ProcResult ucapSelfChk = runCommand({selfHost->native.string(), "check", userCapPath.string()});
    EXPECT_EQ(ucapSelfChk.exitCode, 0) << ucapSelfChk.stderrText;
#endif
    const ProcResult ucapBootRun = runCommand({STRIA_BIN_PATH, "run", userCapPath.string()});
    ASSERT_EQ(ucapBootRun.exitCode, 0) << ucapBootRun.stderrText;
    EXPECT_EQ(ucapBootRun.stdoutText, "42\n");

    // Negative Sema parity across both compilers.
    struct NegCase
    {
        const char* name;
        const char* src;
        const char* expectedCode;
    };
    const std::vector<NegCase> negCases = {
        {"cyclic_capset",
         "module m\n"
         "capset A = B\n"
         "capset B = A\n"
         "fn main() {}\n",
         "E_SEMA_CYCLIC_CAPSET"},
        {"cyclic_errset",
         "module m\n"
         "enum E { X }\n"
         "type A = B | E\n"
         "type B = A | E\n"
         "fn main() {}\n",
         "E_SEMA_CYCLIC_TYPE"},
        {"cyclic_generic_errset",
         "module m\n"
         "enum E { X }\n"
         "type Loop[T] = Loop[T] | E\n"
         "fn f() fails Loop[i32] {}\n"
         "fn main() {}\n",
         "E_SEMA_CYCLIC_TYPE"},
        {"view_errset",
         "module m\n"
         "enum E { X }\n"
         "type Bad = Str | E\n"
         "fn main() {}\n",
         "E_SEMA_INVALID_ERROR_TYPE"},
        {"enum_view_payload_errset",
         "module m\n"
         "enum E { X }\n"
         "enum ViewPayload { Msg(Str) }\n"
         "type Bad = ViewPayload | E\n"
         "fn main() {}\n",
         "E_SEMA_INVALID_ERROR_TYPE"},
        {"distinct_view_errset",
         "module m\n"
         "enum E { X }\n"
         "type BadView = distinct Str\n"
         "type Bad = BadView | E\n"
         "fn main() {}\n",
         "E_SEMA_INVALID_ERROR_TYPE"},
        {"linear_errset",
         "module m\n"
         "enum E { X }\n"
         "linear struct Tok { id: i32 }\n"
         "type Bad = Tok | E\n"
         "fn main() {}\n",
         "E_SEMA_INVALID_ERROR_TYPE"},
        {"linear_field_wrap_errset",
         "module m\n"
         "enum E { X }\n"
         "linear struct Tok { id: i32 }\n"
         "linear struct Wrap { t: Tok }\n"
         "type Bad = Wrap | E\n"
         "fn main() {}\n",
         "E_SEMA_INVALID_ERROR_TYPE"},
        {"distinct_errset",
         "module m\n"
         "enum E1 { X }\n"
         "enum E2 { Y }\n"
         "type Bad = distinct E1 | E2\n"
         "fn main() {}\n",
         "E_PARSE_DISTINCT_UNION"},
        {"distinct_over_errset_alias",
         "module m\n"
         "enum E1 { X }\n"
         "enum E2 { Y }\n"
         "type Both = E1 | E2\n"
         "type Bad = distinct Both\n"
         "fn main() {}\n",
         "E_SEMA_INVALID_DISTINCT"},
        {"non_exhaustive_errset",
         "module m\n"
         "enum E1 { X }\n"
         "enum E2 { Y }\n"
         "type Both = E1 | E2\n"
         "fn f() -> i32 fails Both { fail E1.X }\n"
         "fn main() {\n"
         "    let _ = f() catch |e| match e {\n"
         "        E1(_) => 1,\n"
         "    }\n"
         "}\n",
         "E_SEMA_NON_EXHAUSTIVE_MATCH"},
    };

    for (const auto& nc : negCases) {
        const auto casePath = guard.path() / (std::string(nc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(casePath, nc.src));

        const ProcResult bootChk = runCommand({STRIA_BIN_PATH, "check", casePath.string()});
        EXPECT_NE(bootChk.exitCode, 0) << "bootstrap case=" << nc.name;
        EXPECT_NE(bootChk.stderrText.find(nc.expectedCode), std::string::npos) << "bootstrap case=" << nc.name << "\n"
                                                                               << bootChk.stderrText;

#if defined(__linux__) && defined(__x86_64__)
        const ProcResult selfChk = runCommand({selfHost->native.string(), "check", casePath.string()});
        EXPECT_NE(selfChk.exitCode, 0) << "selfhost case=" << nc.name;
        EXPECT_NE(selfChk.stderrText.find(nc.expectedCode), std::string::npos) << "selfhost case=" << nc.name << "\n"
                                                                               << selfChk.stderrText;
#endif
    }

    // Both compilers reject a private error-set alias across modules.
    const auto privDir = StriaTest::makeUniqueTempDir("stria_priv_errset");
    ASSERT_FALSE(privDir.empty());
    const StriaTest::TempDirGuard privGuard(privDir);
    ASSERT_TRUE(StriaTest::writeTextFile(privGuard.path() / "stria.toml",
                                         "[package]\nname = \"priverr\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(privGuard.path() / "src/priv.stria",
                                         "module priv\n"
                                         "pub enum E1 { A }\n"
                                         "pub enum E2 { B }\n"
                                         "type SecretErr = E1 | E2\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(privGuard.path() / "src/main.stria",
                                         "module main\n"
                                         "import priv\n"
                                         "fn f() fails priv.SecretErr { fail priv.E1.A }\n"
                                         "fn main() {}\n"));
    const ProcResult privBoot = runCommand({STRIA_BIN_PATH, "check", privGuard.path().string()});
    EXPECT_NE(privBoot.exitCode, 0);
    EXPECT_NE(privBoot.stderrText.find("E_SEMA_PRIVATE_ITEM"), std::string::npos) << privBoot.stderrText;

#if defined(__linux__) && defined(__x86_64__)
    const ProcResult privSelf = runCommand({selfHost->native.string(), "check", privGuard.path().string()});
    EXPECT_NE(privSelf.exitCode, 0);
    EXPECT_NE(privSelf.stderrText.find("E_SEMA_PRIVATE_ITEM"), std::string::npos) << privSelf.stderrText;
#endif
}

TEST(EffectsLinearTest, ScopedWithAllocEnforcesRegionEscapeExclusivityAndConcurrencyInBothCompilers)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_with_alloc_sema");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
#endif

    struct NegCase
    {
        const char* name;
        const char* src;
        const char* expectedCode;
    };

    const NegCase negCases[] = {
        {"return_vec_tail",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() -> Vec[i64] needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        var v = Vec.[i64].new()\n"
         "        Vec.push(inout v, 1i64)\n"
         "        move v\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"return_string_tail",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() -> String needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        String.from_str(\"escaped\")\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"return_struct_with_vec_tail",
         "module m\n"
         "import std/mem as mem\n"
         "struct Holder { xs: Vec[i64] }\n"
         "fn bad() -> Holder needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        var v = Vec.[i64].new()\n"
         "        Vec.push(inout v, 7i64)\n"
         "        Holder.{ xs: move v }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"early_return_vec",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() -> Vec[i64] needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        var v = Vec.[i64].new()\n"
         "        Vec.push(inout v, 9i64)\n"
         "        return move v\n"
         "    }\n"
         "    Vec.[i64].new()\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"fail_owning_error",
         "module m\n"
         "import std/mem as mem\n"
         "struct HeapErr { msg: String }\n"
         "fn bad() -> i64 needs Alloc fails HeapErr {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        fail HeapErr.{ msg: String.from_str(\"boom\") }\n"
         "    }\n"
         "    0i64\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"try_owning_error",
         "module m\n"
         "import std/mem as mem\n"
         "struct HeapErr { msg: String }\n"
         "fn inner() -> i64 needs Alloc fails HeapErr {\n"
         "    fail HeapErr.{ msg: String.from_str(\"boom\") }\n"
         "}\n"
         "fn bad() -> i64 needs Alloc fails HeapErr {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let _ = inner()?\n"
         "    }\n"
         "    0i64\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"break_vec_out_of_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    let _ = loop {\n"
         "        with Alloc = ta {\n"
         "            var v = Vec.[i64].new()\n"
         "            Vec.push(inout v, 1i64)\n"
         "            break move v\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"assign_inner_vec_to_outer_var",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var outer = Vec.[i64].new()\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        var inner = Vec.[i64].new()\n"
         "        Vec.push(inout inner, 42i64)\n"
         "        outer = move inner\n"
         "    }\n"
         "    assert(Vec.len(outer) == 1usize)\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"push_outer_vec_inside_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var outer = Vec.[i64].new()\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        Vec.push(inout outer, 42i64)\n"
         "    }\n"
         "    assert(Vec.len(outer) == 1usize)\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"assign_inout_param_string",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad(inout out_s: String) needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        out_s = String.from_str(\"escaped\")\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"move_outer_vec_into_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var outer = Vec.[i64].new()\n"
         "    Vec.push(inout outer, 1i64)\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let stolen = move outer\n"
         "        assert(Vec.len(stolen) == 1usize)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"read_borrowed_allocator_inside_body",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let _ = mem.TestingAllocator.live_count(in ta)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALIAS_CONFLICT"},
        {"mutate_borrowed_allocator_inside_body",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        mem.TestingAllocator.reset(inout ta)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALIAS_CONFLICT"},
        {"par_closure_inside_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let _ = par || -> i64 { 1i64 }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_CONCURRENT"},
        {"scope_inside_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc, Tasks {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        scope |s| {\n"
         "            let _ = s\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_CONCURRENT"},
        {"independent_for_inside_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        independent for i in 0..4 {\n"
         "            let _ = i\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_CONCURRENT"},
        {"non_allocator_type",
         "module m\n"
         "import std/mem as mem\n"
         "struct NotAnAlloc { x: i64 }\n"
         "fn bad() {\n"
         "    var na = NotAnAlloc.{ x: 1i64 }\n"
         "    with Alloc = na {\n"
         "        let _ = mem.align_up(8usize, 8usize)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_BOUND_VIOLATION"},
        {"immutable_allocator_binding",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    let ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        var v = Vec.[i64].new()\n"
         "        Vec.push(inout v, 1i64)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_IMMUTABLE_ASSIGN"},
        {"return_mut_view_of_vec_tail",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    let _ = {\n"
         "        with Alloc = ta {\n"
         "            var inner: [Vec[i64]; 1] = [Vec.[i64].new()]\n"
         "            Slice.as_mut(inout inner)\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"mutate_outer_vec_through_mut_view_slice",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var outer: [Vec[i64]; 1] = [Vec.[i64].new()]\n"
         "    let s: view mut [Vec[i64]] = Slice.as_mut(inout outer)\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        Vec.push(inout s[0usize], 1i64)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"pass_outer_mut_view_of_vec_to_call",
         "module m\n"
         "import std/mem as mem\n"
         "fn touch(s: view mut [Vec[i64]]) needs Alloc {\n"
         "    Vec.push(inout s[0usize], 1i64)\n"
         "}\n"
         "fn bad() needs Alloc {\n"
         "    var outer: [Vec[i64]; 1] = [Vec.[i64].new()]\n"
         "    let s: view mut [Vec[i64]] = Slice.as_mut(inout outer)\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        touch(s)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"call_outer_fn_mut_closure",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var outer = Vec.[i64].new()\n"
         "    var f: fn mut(i64) needs Alloc = |x: i64| needs Alloc { Vec.push(inout outer, x) }\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        f(7i64)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"call_outer_mut_user_cap",
         "module m\n"
         "import std/mem as mem\n"
         "cap Sink { mut fn push(x: i64) }\n"
         "fn bad() needs Alloc, Sink {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        Sink.push(1i64)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"call_outer_heap_user_cap",
         "module m\n"
         "import std/mem as mem\n"
         "cap BoxCap { fn take(move v: Vec[i64]) }\n"
         "fn bad() needs Alloc, BoxCap {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        var v = Vec.[i64].new()\n"
         "        Vec.push(inout v, 1i64)\n"
         "        BoxCap.take(move v)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"for_inout_outer_array_of_vec",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var outer: [Vec[i64]; 1] = [Vec.[i64].new()]\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        for inout v in outer {\n"
         "            Vec.push(inout v, 1i64)\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"weak_section_outer_vec",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    let wl = WeakLock.new(Vec.[i64].new())\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        weak_section(wl) {} upgrade |inout v| {\n"
         "            Vec.push(inout v, 1i64)\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"bind_with_alloc_through_view_slice",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var arr: [mem.TestingAllocator; 1] = [mem.TestingAllocator.new()]\n"
         "    let s = Slice.as_mut(inout arr)\n"
         "    with Alloc = s[0usize] {\n"
         "        var v = Vec.[i64].new()\n"
         "        Vec.push(inout v, 1i64)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_INVALID_PLACE"},
        {"bind_inner_heap_allocator_nested",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var outer = mem.TestingAllocator.new()\n"
         "    with Alloc = outer {\n"
         "        var inner = mem.TestingAllocator.with_capacity(4096usize, 64usize)\n"
         "        with Alloc = inner {\n"
         "            var v = Vec.[i64].new()\n"
         "            Vec.push(inout v, 1i64)\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"lambda_needs_tasks_inside_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc, Tasks {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let _ = || needs Tasks { () }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_CONCURRENT"},
        {"non_escaping_closure_returning_vec_escapes_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    let _ = {\n"
         "        with Alloc = ta {\n"
         "            || -> Vec[i64] needs Alloc { Vec.[i64].new() }\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"pass_outer_weaklock_vec_by_in_borrow",
         "module m\n"
         "import std/mem as mem\n"
         "fn touch_wl(in wl: WeakLock[Vec[i64]]) needs Alloc {\n"
         "    weak_section(wl) {} upgrade |inout v| {\n"
         "        Vec.push(inout v, 1i64)\n"
         "    }\n"
         "}\n"
         "fn bad() needs Alloc {\n"
         "    let outer_wl = WeakLock.new(Vec.[i64].new())\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        touch_wl(outer_wl)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"call_outer_fn_capturing_weaklock",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    let outer_wl = WeakLock.new(Vec.[i64].new())\n"
         "    let f: fn() needs Alloc = || needs Alloc {\n"
         "        weak_section(outer_wl) {} upgrade |inout v| {\n"
         "            Vec.push(inout v, 1i64)\n"
         "        }\n"
         "    }\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        f()\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"pass_outer_fn_mut_to_helper",
         "module m\n"
         "import std/mem as mem\n"
         "fn invoke_mut(inout cb: fn mut(i64) needs Alloc) needs Alloc {\n"
         "    cb(1i64)\n"
         "}\n"
         "fn bad() needs Alloc {\n"
         "    var outer = Vec.[i64].new()\n"
         "    var f: fn mut(i64) needs Alloc = |x: i64| needs Alloc { Vec.push(inout outer, x) }\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        invoke_mut(inout f)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"pass_outer_fn_mut_to_table_each",
         "module m\n"
         "import std/mem as mem\n"
         "table Row { x: i64 }\n"
         "fn bad() needs Alloc {\n"
         "    var outer = Vec.[i64].new()\n"
         "    var f: fn mut(Id[Row], inout i64) needs Alloc = |_, inout x: i64| needs Alloc {\n"
         "        Vec.push(inout outer, x)\n"
         "    }\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        var t = Row.new(2usize)\n"
         "        let _ = Table.insert(inout t, Row.{ x: 5i64 })\n"
         "        Table.each(inout t.col.x, f)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"call_outer_non_mut_user_cap",
         "module m\n"
         "import std/mem as mem\n"
         "cap Reader { fn ping() -> i64 }\n"
         "fn bad() needs Alloc, Reader {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let _ = Reader.ping()\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"pass_outer_mut_view_to_generic_fn",
         "module m\n"
         "import std/mem as mem\n"
         "fn escape_gen[T](x: T) {\n"
         "    let _ = x\n"
         "}\n"
         "fn bad() needs Alloc {\n"
         "    var outer: [Vec[i64]; 1] = [Vec.[i64].new()]\n"
         "    let s: view mut [Vec[i64]] = Slice.as_mut(inout outer)\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        escape_gen(s)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"struct_wrapped_non_escaping_closure_escapes_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "view struct WrapFn { f: fn() -> Vec[i64] needs Alloc }\n"
         "fn bad() needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    let _ = {\n"
         "        with Alloc = ta {\n"
         "            WrapFn.{ f: || -> Vec[i64] needs Alloc { Vec.[i64].new() } }\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"rebind_param_fn_inside_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad(param_f: fn() needs Alloc) needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let f2 = param_f\n"
         "        f2()\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"assign_outer_fn_to_var_inside_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad() needs Alloc {\n"
         "    let outer_wl = WeakLock.new(Vec.[i64].new())\n"
         "    let outer_f: fn() needs Alloc = || needs Alloc {\n"
         "        weak_section(outer_wl) {} upgrade |inout v| {\n"
         "            Vec.push(inout v, 1i64)\n"
         "        }\n"
         "    }\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        var cb: fn() needs Alloc = || needs Alloc {}\n"
         "        cb = outer_f\n"
         "        cb()\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"match_option_outer_fn_inside_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad(opt_outer_fn: Option[fn() needs Alloc]) needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        match opt_outer_fn {\n"
         "            .Some(f2) => { f2() }\n"
         "            .None => {}\n"
         "        }\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
        {"struct_wrap_param_fn_inside_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "view struct WrapFn { f: fn() needs Alloc }\n"
         "fn bad(param_f: fn() needs Alloc) needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let w = WrapFn.{ f: param_f }\n"
         "        w.f()\n"
         "    }\n"
         "}\n"
         "fn main() {}\n",
         "E_SEMA_ALLOC_ESCAPE"},
    };

    for (const auto& nc : negCases) {
        const auto casePath = guard.path() / (std::string(nc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(casePath, nc.src));

        const ProcResult bootChk = runCommand({STRIA_BIN_PATH, "check", casePath.string()});
        EXPECT_NE(bootChk.exitCode, 0) << "bootstrap case=" << nc.name;
        EXPECT_NE(bootChk.stderrText.find(nc.expectedCode), std::string::npos) << "bootstrap case=" << nc.name << "\n"
                                                                               << bootChk.stderrText;

#if defined(__linux__) && defined(__x86_64__)
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const ProcResult selfChk = runCommand({selfHost->native.string(), "check", casePath.string()});
        EXPECT_NE(selfChk.exitCode, 0) << "selfhost case=" << nc.name;
        EXPECT_NE(selfChk.stderrText.find(nc.expectedCode), std::string::npos) << "selfhost case=" << nc.name << "\n"
                                                                               << selfChk.stderrText;
#endif
    }
}

TEST(EffectsLinearTest, WithAllocCompoundExprAllocOriginParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_with_alloc_compound");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
#endif

    // Verify fresh inner allocations pass through catch, if, match, block, struct, tuple, and diverging catch.
    const auto posPath = guard.path() / "pos_compound_alloc.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(posPath, R"stria(module pos_compound_alloc

import std/mem as mem
import std/sync/arc as arc

struct Holder {
    tag: i64,
    a: arc.Arc[i64],
}

fn make_arc(should_fail: bool) -> arc.Arc[i64] needs Alloc fails i32 {
    if should_fail {
        fail 1
    }
    arc.Arc.[i64].new(42i64)
}

fn make_arc_ok() -> arc.Arc[i64] needs Alloc {
    arc.Arc.[i64].new(7i64)
}

fn make_opt_arc(some: bool) -> Option[arc.Arc[i64]] needs Alloc {
    if some {
        Option.[arc.Arc[i64]].Some(arc.Arc.[i64].new(9i64))
    } else {
        Option.[arc.Arc[i64]].None
    }
}

fn test_all(cond: bool, k: i32, outer_tag: i64) -> usize needs Alloc {
    let t = arc.Arc.[i64].new(100i64)
    let _outer_check = arc.Arc.strong_count(in t)
    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    var total: usize = 0usize
    with Alloc = ta {
        // 1. Verify catch produces a fresh inner Arc in both branches.
        let a = make_arc(cond) catch |_| { arc.Arc.[i64].new(0i64) }
        total = total + arc.Arc.strong_count(in a)

        // 2. if / else producing fresh inner Arc in both branches.
        let b = if cond { make_arc_ok() } else { arc.Arc.[i64].new(1i64) }
        total = total + arc.Arc.strong_count(in b)

        // 3. match producing fresh inner Arc in all arms.
        let c = match k {
            0 => make_arc_ok(),
            _ => arc.Arc.[i64].new(2i64),
        }
        total = total + arc.Arc.strong_count(in c)

        // 4. match unpacking inner Option[Arc[i64]].
        let d = match make_opt_arc(cond) {
            .Some(inner) => inner,
            .None => arc.Arc.[i64].new(5i64),
        }
        total = total + arc.Arc.strong_count(in d)

        // 5. Block expression and struct/tuple literals with outer scalar fields.
        let e = {
            let t = arc.Arc.[i64].new(3i64)
            t
        }
        total = total + arc.Arc.strong_count(in e)

        let h = Holder.{ tag: outer_tag, a: arc.Arc.[i64].new(4i64) }
        total = total + arc.Arc.strong_count(in h.a)

        let pair = (outer_tag, arc.Arc.[i64].new(6i64))
        total = total + arc.Arc.strong_count(in pair.1)

        // 6. Diverging Never catch handler.
        let f = make_arc(false) catch |_| { return 0usize }
        total = total + arc.Arc.strong_count(in f)

        // 7. Verify a local lambda capturing an outer scalar still runs inside with Alloc.
        let add_tag = |x: i64| -> i64 { x + outer_tag }
        if add_tag(1i64) > 0i64 {
            total = total + 1usize
        }
    }
    total
}

pub fn main() -> i32 needs Alloc {
    let n = test_all(true, 1, 99i64)
    if n == 8usize { 0 } else { 1 }
}
)stria"));

    const ProcResult posBoot = runCommand({STRIA_BIN_PATH, "check", posPath.string()});
    EXPECT_EQ(posBoot.exitCode, 0) << "bootstrap pos:\n" << posBoot.stderrText;
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const ProcResult posSelf = runCommand({selfHost->native.string(), "check", posPath.string()});
        EXPECT_EQ(posSelf.exitCode, 0) << "selfhost pos:\n" << posSelf.stderrText;
    }
#endif

    // Verify sema rejects any outer Arc, outer closure branch, or outer block-created Arc.
    struct NegCase
    {
        const char* name;
        const char* src;
    };
    const NegCase negCases[] = {
        {"catch_clones_outer_arc",
         "module m\n"
         "import std/mem as mem\n"
         "import std/sync/arc as arc\n"
         "fn make_arc() -> arc.Arc[i64] needs Alloc fails i32 { fail 1 }\n"
         "fn bad() needs Alloc {\n"
         "    let outer_arc = arc.Arc.[i64].new(1i64)\n"
         "    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)\n"
         "    with Alloc = ta {\n"
         "        let a = make_arc() catch |_| { arc.Arc.clone(in outer_arc) }\n"
         "        let _ = arc.Arc.strong_count(in a)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n"},
        {"if_mixes_inner_and_outer_closure",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad(cond: bool, outer_f: fn() needs Alloc) needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let cb = if cond { || needs Alloc {} } else { outer_f }\n"
         "        cb()\n"
         "    }\n"
         "}\n"
         "fn main() {}\n"},
        {"match_mixes_inner_and_outer_option_closure",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad(opt_outer: Option[fn() needs Alloc]) needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let cb = match opt_outer {\n"
         "            .Some(f) => f,\n"
         "            .None => || needs Alloc {},\n"
         "        }\n"
         "        cb()\n"
         "    }\n"
         "}\n"
         "fn main() {}\n"},
        {"outer_block_arc_clamped_before_with_alloc",
         "module m\n"
         "import std/mem as mem\n"
         "import std/sync/arc as arc\n"
         "fn bad() needs Alloc {\n"
         "    let outer_a = {\n"
         "        let t = arc.Arc.[i64].new(1i64)\n"
         "        t\n"
         "    }\n"
         "    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)\n"
         "    with Alloc = ta {\n"
         "        let _ = arc.Arc.strong_count(in outer_a)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n"},
        {"struct_wrapping_outer_closure_branch",
         "module m\n"
         "import std/mem as mem\n"
         "view struct WrapFn { f: fn() needs Alloc }\n"
         "fn bad(cond: bool, outer_f: fn() needs Alloc) needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let w = WrapFn.{ f: if cond { outer_f } else { || needs Alloc {} } }\n"
         "        w.f()\n"
         "    }\n"
         "}\n"
         "fn main() {}\n"},
        {"clone_first_from_outer_vec_of_arc",
         "module m\n"
         "import std/mem as mem\n"
         "import std/sync/arc as arc\n"
         "fn clone_first(in xs: Vec[arc.Arc[i64]]) -> arc.Arc[i64] needs Alloc {\n"
         "    arc.Arc.clone(in xs[0usize])\n"
         "}\n"
         "fn bad() needs Alloc {\n"
         "    var outer_xs = Vec.[arc.Arc[i64]].new()\n"
         "    Vec.push(inout outer_xs, arc.Arc.[i64].new(1i64))\n"
         "    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)\n"
         "    with Alloc = ta {\n"
         "        let a = clone_first(in outer_xs)\n"
         "        let _ = arc.Arc.strong_count(in a)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n"},
        {"match_outer_option_view_of_arc",
         "module m\n"
         "import std/mem as mem\n"
         "import std/sync/arc as arc\n"
         "fn bad() needs Alloc {\n"
         "    var outer_xs = Vec.[arc.Arc[i64]].new()\n"
         "    Vec.push(inout outer_xs, arc.Arc.[i64].new(1i64))\n"
         "    let opt_view = Option.[view [arc.Arc[i64]]].Some(Vec.as_slice(outer_xs))\n"
         "    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)\n"
         "    with Alloc = ta {\n"
         "        let a = match opt_view {\n"
         "            .Some(s) => arc.Arc.clone(in s[0usize]),\n"
         "            .None => arc.Arc.[i64].new(0i64),\n"
         "        }\n"
         "        let _ = arc.Arc.strong_count(in a)\n"
         "    }\n"
         "}\n"
         "fn main() {}\n"},
        {"lambda_capturing_local_and_outer_closure",
         "module m\n"
         "import std/mem as mem\n"
         "fn bad(outer_f: fn() needs Alloc) needs Alloc {\n"
         "    var ta = mem.TestingAllocator.new()\n"
         "    with Alloc = ta {\n"
         "        let local_x = 1i64\n"
         "        let cb = || needs Alloc {\n"
         "            let _ = local_x\n"
         "            let _g = outer_f\n"
         "        }\n"
         "        cb()\n"
         "    }\n"
         "}\n"
         "fn main() {}\n"},
    };

    for (const auto& nc : negCases) {
        const auto casePath = guard.path() / (std::string(nc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(casePath, nc.src));

        const ProcResult bootChk = runCommand({STRIA_BIN_PATH, "check", casePath.string()});
        EXPECT_NE(bootChk.exitCode, 0) << "bootstrap case=" << nc.name;
        EXPECT_NE(bootChk.stderrText.find("E_SEMA_ALLOC_ESCAPE"), std::string::npos)
            << "bootstrap case=" << nc.name << "\n"
            << bootChk.stderrText;

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const ProcResult selfChk = runCommand({selfHost->native.string(), "check", casePath.string()});
        EXPECT_NE(selfChk.exitCode, 0) << "selfhost case=" << nc.name;
        EXPECT_NE(selfChk.stderrText.find("E_SEMA_ALLOC_ESCAPE"), std::string::npos)
            << "selfhost case=" << nc.name << "\n"
            << selfChk.stderrText;
#endif
    }
}

} // namespace
