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

} // namespace
