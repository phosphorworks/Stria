// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "SelfHostTestHelpers.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdOsRaceDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

struct CheckOutput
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

CheckOutput checkSource(std::string_view src)
{
    CheckOutput out;
    const Stria::FileId fid = out.sources.addFile("test.stria", std::string(src));
    const auto toks = Stria::lexFile(fid, out.sources, out.strings, out.diags);
    out.root = Stria::parseFile(toks, out.sources, out.strings, out.ast, out.diags);
    if (!out.diags.hasErrors()) {
        out.sema = Stria::checkModule(out.ast, out.root, out.strings, out.diags);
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
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1", "-pthread",
        };
        StriaSelfHost::addActiveSanitizerFlags(ccArgs);
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(outBin.string());
        ccArgs.emplace_back("-lm");

        const ProcResult ccRes = runCommand(ccArgs);
        EXPECT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        if (ccRes.exitCode != 0) {
            continue;
        }
        const ProcResult ccRun = runCommand({outBin.string()});
        EXPECT_EQ(ccRun.exitCode, 0) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_TRUE(ccRun.stderrText.empty()) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_EQ(ccRun.stdoutText, expectedStdout) << compilers[i];
    }
}

void runAndVerifyStrictC11(std::string_view src, std::string_view expectedStdout, const char* prefix)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", srcPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, expectedStdout);

    const auto cPath = guard.path() / "out.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunStrictC11(cPath, guard.path(), expectedStdout, prefix);
}

TEST(StdOsRaceTest, StdOsModulesPassModuleFilteredStriaTest)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "os";

    const char* portableMods[] = {
        "errno",
        "memfs",
    };
    for (const char* mod : portableMods) {
        SCOPED_TRACE(mod);
        const std::string filter = std::string("std/os/") + mod + "::";
        const auto modPath = stdDir / (std::string(mod) + ".stria");
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", modPath.string(), "--filter", filter, "--no-tests=error"});
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + filter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }

#if defined(__linux__) && defined(__x86_64__)
    {
        const auto sigPath = stdDir / "signals.stria";
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", sigPath.string(), "--filter", "std/os/signals::", "--no-tests=error"});
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS std/os/signals::"), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
#endif
}

TEST(StdOsRaceTest, RaceFastWinnerCancelsSlowSiblingAndDropsLosingAffineValues)
{
    runAndVerifyStrictC11(R"(
module race_runtime

fn never_returns_race() -> i64 needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(in s)
        race {
            par |_| { loop {} },
            par |_| { loop {} },
        }
    }
}

fn never_returns_explicit_race() -> i64 needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(in s)
        race {
            par |_| -> Never { loop {} },
            par |_| -> Never { loop {} },
        }
    }
}

fn main() needs Alloc, Tasks {
    // Run an i64 race where the fast branch beats the polling branch and cancels it.
    let slow_started = Atomic.new(0i32)
    let slow_saw_cancel = Atomic.new(0i32)
    let scalar_winner: i64 = {
        scope |s| {
            let _ = Scope.cancelled(in s)
            race {
                par |r| {
                    // Wait until the slow branch starts so cancellation observation is deterministic.
                    loop {
                        if Atomic.load(slow_started, .acquire) != 0 {
                            break
                        }
                        if Scope.cancelled(in r) {
                            break
                        }
                    }
                    100i64
                },
                par |r| {
                    Atomic.store(slow_started, 1, .release)
                    loop {
                        if Scope.cancelled(in r) {
                            Atomic.store(slow_saw_cancel, 1, .release)
                            break
                        }
                    }
                    999i64
                },
            }
        }
    }
    assert(scalar_winner == 100i64)
    assert(Atomic.load(slow_saw_cancel, .acquire) == 1)

    // Run a String race where the losing branch drops its owned String without leaking.
    let str_slow_ready = Atomic.new(0i32)
    let str_loser_cancelled = Atomic.new(0i32)
    let won_str: String = {
        scope |s| {
            let _ = Scope.cancelled(in s)
            race {
                par |_| {
                    loop {
                        if Atomic.load(str_slow_ready, .acquire) != 0 {
                            break
                        }
                    }
                    String.from_str("fast-string-winner")
                },
                par |r| {
                    Atomic.store(str_slow_ready, 1, .release)
                    loop {
                        if Scope.cancelled(in r) {
                            Atomic.store(str_loser_cancelled, 1, .release)
                            break
                        }
                    }
                    String.from_str("slow-string-loser-must-drop-cleanly")
                },
            }
        }
    }
    assert(String.as_str(won_str) == "fast-string-winner")
    assert(Atomic.load(str_loser_cancelled, .acquire) == 1)

    // Run a Vec[u8] race where the losing branch drops its heap Vec[u8] cleanly.
    let vec_slow_ready = Atomic.new(0i32)
    let won_vec: Vec[u8] = {
        scope |s| {
            let _ = Scope.cancelled(in s)
            race {
                par || {
                    loop {
                        if Atomic.load(vec_slow_ready, .acquire) != 0 {
                            break
                        }
                    }
                    var v = Vec.[u8].with_capacity(8usize)
                    Vec.extend_from_slice(inout v, "win")
                    move v
                },
                par |r| {
                    Atomic.store(vec_slow_ready, 1, .release)
                    loop {
                        if Scope.cancelled(in r) {
                            break
                        }
                    }
                    var v = Vec.[u8].with_capacity(64usize)
                    Vec.extend_from_slice(inout v, "losing-vec-allocation-must-drop")
                    move v
                },
            }
        }
    }
    assert(Vec.as_slice(won_vec) == "win")

    // Join all three branches in a unit-returning race.
    let unit_done = Atomic.new(0i32)
    scope |s| {
        let _ = Scope.cancelled(in s)
        race {
            par |_| {
                let _ = Atomic.fetch_add(unit_done, 1, .acq_rel)
            },
            par |r| {
                loop {
                    if Scope.cancelled(in r) {
                        break
                    }
                }
                let _ = Atomic.fetch_add(unit_done, 1, .acq_rel)
            },
            par |r| {
                loop {
                    if Scope.cancelled(in r) {
                        break
                    }
                }
                let _ = Atomic.fetch_add(unit_done, 1, .acq_rel)
            },
        }
    }
    assert(Atomic.load(unit_done, .acquire) == 3)
    if false {
        let _ = never_returns_race()
        let _ = never_returns_explicit_race()
    }

    io.println("race ok")
}
)",
                          "race ok\n", "stria_race_rt");
}

TEST(StdOsRaceTest, OuterScopeCancellationPropagatesIntoNestedRaceBranches)
{
    runAndVerifyStrictC11(R"(
module race_outer_cancel

fn main() needs Tasks {
    // Cancel the outer scope before the race starts.
    let saw_pre_cancel = Atomic.new(0i32)
    scope |outer| {
        Scope.cancel(in outer)
        assert(Scope.cancelled(in outer))
        let res = race {
            par |r| {
                if Scope.cancelled(in r) {
                    let _ = Atomic.fetch_add(saw_pre_cancel, 1, .acq_rel)
                }
                1i64
            },
            par |r| {
                if Scope.cancelled(in r) {
                    let _ = Atomic.fetch_add(saw_pre_cancel, 1, .acq_rel)
                }
                1i64
            },
        }
        assert(res == 1i64)
    }
    assert(Atomic.load(saw_pre_cancel, .acquire) == 2)

    // Cancel the outer scope while a spawned task runs a nested race.
    let waiting = Atomic.new(0i32)
    let cancelled_hits = Atomic.new(0i32)
    scope |outer| {
        let t = Scope.spawn(inout outer, par || {
            race {
                par |r| {
                    let _ = Atomic.fetch_add(waiting, 1, .acq_rel)
                    loop {
                        if Scope.cancelled(in r) {
                            let _ = Atomic.fetch_add(cancelled_hits, 1, .acq_rel)
                            break
                        }
                    }
                    7i64
                },
                par |r| {
                    let _ = Atomic.fetch_add(waiting, 1, .acq_rel)
                    loop {
                        if Scope.cancelled(in r) {
                            let _ = Atomic.fetch_add(cancelled_hits, 1, .acq_rel)
                            break
                        }
                    }
                    7i64
                },
            }
        })
        loop {
            if Atomic.load(waiting, .acquire) == 2 {
                break
            }
        }
        Scope.cancel(in outer)
        let v = Task.join(move t)
        assert(v == 7i64)
    }
    assert(Atomic.load(cancelled_hits, .acquire) == 2)
    io.println("outer cancel ok")
}
)",
                          "outer cancel ok\n", "stria_race_outer_cancel");
}

TEST(StdOsRaceTest, HermeticMemFsWithCapabilityHandlerRunsCleanlyUnderStrictC11)
{
    runAndVerifyStrictC11(R"(
module memfs_with_e2e

import std/os/errno as errno
import std/os/memfs as memfs

cap Val {
    fn get() -> i32
}

fn get() -> i32 {
    1
}

fn read_val() -> i32 needs Val {
    Val.get()
}

fn app_workflow() -> String needs memfs.Fs fails memfs.FsError {
    memfs.Fs.mkdir_all("/etc/app")?
    memfs.Fs.write_file("/etc/app/cfg.txt", "alpha")?
    memfs.Fs.append_file("/etc/app/cfg.txt", "-beta")?
    assert(memfs.Fs.exists("/etc/app/cfg.txt"))
    assert(memfs.Fs.is_file("/etc/app/cfg.txt"))
    assert(memfs.Fs.is_dir("/etc/app"))
    memfs.Fs.read_to_string("/etc/app/cfg.txt")?
}

fn main() needs Alloc {
    assert(errno.is_ok(0))
    assert(errno.from_syscall(-2i64) == errno.ENOENT)
    assert(errno.name(errno.EAGAIN) == "EAGAIN")

    // Verify a local closure variable shadows a same-named top-level function in a capability handler.
    let get: fn() -> i32 = || 42
    with Val = Val.{ get: get } {
        assert(read_val() == 42)
    }

    let shared = WeakLock.new(memfs.MemFs.new())
    let res = memfs.with_fs(in shared, || {
        app_workflow() catch |_| {
            assert(false)
            String.new()
        }
    })
    assert(String.as_str(res) == "alpha-beta")
    io.println(String.as_str(res))
}
)",
                          "alpha-beta\n", "stria_memfs_with");
}

TEST(StdOsRaceTest, RejectsInvalidRaceAndScopeCancelInSema)
{
    // Reject race outside an enclosing scope block.
    {
        const auto res = checkSource(R"(
module m
fn main() needs Tasks {
    let _v = race {
        par |_| 1i64,
        par |_| 2i64,
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_RACE_OUTSIDE_SCOPE")) << res.diags.renderHuman(res.sources);
    }

    // Reject race with fewer than two branches.
    {
        const auto res0 = checkSource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {}
    }
}
)");
        EXPECT_TRUE(res0.hasCode("E_SEMA_RACE_BRANCHES")) << res0.diags.renderHuman(res0.sources);

        const auto res1 = checkSource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {
            par |_| 1i64,
        }
    }
}
)");
        EXPECT_TRUE(res1.hasCode("E_SEMA_RACE_BRANCHES")) << res1.diags.renderHuman(res1.sources);
    }

    // Reject mismatched branch return types, fallible branches, and non-lambda branches.
    {
        const auto resMismatch = checkSource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {
            par |_| 1i64,
            par |_| true,
        }
    }
}
)");
        EXPECT_TRUE(resMismatch.hasCode("E_SEMA_TYPE_MISMATCH")) << resMismatch.diags.renderHuman(resMismatch.sources);

        const auto resFallible = checkSource(R"(
module m
enum E { Fail }
fn main() needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {
            par |_| fails E { fail E.Fail },
            par |_| 1i64,
        }
    }
}
)");
        EXPECT_TRUE(resFallible.hasCode("E_SEMA_RACE_FALLIBLE")) << resFallible.diags.renderHuman(resFallible.sources);

        const auto resNotLam = checkSource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {
            1i64,
            par |_| 2i64,
        }
    }
}
)");
        EXPECT_TRUE(resNotLam.hasCode("E_SEMA_RACE_BRANCH_LAMBDA")) << resNotLam.diags.renderHuman(resNotLam.sources);
    }

    // Reject mutable aliasing across race branches including transitive view-borrow conflicts.
    {
        const auto resWW = checkSource(R"(
module m
fn main() needs Tasks {
    var x: i32 = 0
    scope |s| {
        let _ = Scope.cancelled(in s)
        race {
            par |_| { x = 1 },
            par |_| { x = 2 },
        }
    }
}
)");
        EXPECT_TRUE(resWW.hasCode("E_SEMA_ALIAS_CONFLICT")) << resWW.diags.renderHuman(resWW.sources);

        const auto resWR = checkSource(R"(
module m
fn main() needs Tasks {
    var x: i32 = 0
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {
            par |_| {
                x = 1
                1i32
            },
            par |_| x,
        }
    }
}
)");
        EXPECT_TRUE(resWR.hasCode("E_SEMA_ALIAS_CONFLICT")) << resWR.diags.renderHuman(resWR.sources);

        const auto resRW = checkSource(R"(
module m
fn main() needs Tasks {
    var x: i32 = 0
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {
            par |_| x,
            par |_| {
                x = 2
                2i32
            },
        }
    }
}
)");
        EXPECT_TRUE(resRW.hasCode("E_SEMA_ALIAS_CONFLICT")) << resRW.diags.renderHuman(resRW.sources);

        const auto resViewAlias = checkSource(R"(
module m
fn main() needs Alloc, Tasks {
    var s = String.from_str("hello")
    let sv = String.as_str(s)
    scope |sc| {
        let _ = Scope.cancelled(in sc)
        let _v = race {
            par |_| Slice.len(sv),
            par |_| {
                String.push_str(inout s, "!")
                0usize
            },
        }
    }
}
)");
        EXPECT_TRUE(resViewAlias.hasCode("E_SEMA_ALIAS_CONFLICT"))
            << resViewAlias.diags.renderHuman(resViewAlias.sources);
    }

    // Reject non-Send result types and non-par branches.
    {
        const auto resView = checkSource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {
            par |_| "a",
            par |_| "b",
        }
    }
}
)");
        EXPECT_TRUE(resView.hasCode("E_SEMA_NOT_SEND")) << resView.diags.renderHuman(resView.sources);

        const auto resNoPar = checkSource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {
            |_| 1i64,
            par |_| 2i64,
        }
    }
}
)");
        EXPECT_TRUE(resNoPar.hasCode("E_SEMA_TYPE_MISMATCH")) << resNoPar.diags.renderHuman(resNoPar.sources);
    }

    // Reject forbidden capabilities and non-par user capabilities in race and Scope.spawn.
    {
        const auto resCap = checkSource(R"(
module m
fn main() needs Tasks, Rng {
    scope |s| {
        let _ = Scope.cancelled(in s)
        let _v = race {
            par |_| Rng.next_u64(),
            par |_| 1u64,
        }
    }
}
)");
        EXPECT_TRUE(resCap.hasCode("E_SEMA_TASK_FORBIDDEN_CAP")) << resCap.diags.renderHuman(resCap.sources);

        const auto resRaceNonParCap = checkSource(R"(
module m
cap LocalLog {
    fn log(v: i32)
}
fn noop(_v: i32) {}
fn main() needs Tasks {
    with LocalLog = LocalLog.{ log: noop } {
        scope |s| {
            let _ = Scope.cancelled(in s)
            race {
                par |_| LocalLog.log(1),
                par |_| LocalLog.log(2),
            }
        }
    }
}
)");
        EXPECT_TRUE(resRaceNonParCap.hasCode("E_SEMA_TASK_FORBIDDEN_CAP")
                    || resRaceNonParCap.hasCode("E_SEMA_CLOSURE_MUT_CAP"))
            << resRaceNonParCap.diags.renderHuman(resRaceNonParCap.sources);

        const auto resSpawnNonParCap = checkSource(R"(
module m
cap LocalLog {
    mut fn bump()
}
fn main() needs Tasks {
    var n: i32 = 0
    with LocalLog = LocalLog.{ bump: || { n = n + 1 } } {
        scope |s| {
            let t = Scope.spawn(inout s, par || {
                LocalLog.bump()
            })
            Task.join(move t)
        }
    }
}
)");
        EXPECT_TRUE(resSpawnNonParCap.hasCode("E_SEMA_TASK_FORBIDDEN_CAP")
                    || resSpawnNonParCap.hasCode("E_SEMA_CLOSURE_MUT_CAP"))
            << resSpawnNonParCap.diags.renderHuman(resSpawnNonParCap.sources);
    }

    // Reject escaping CapHandler values, with-pinned mutations, and closures containing race escaping scope.
    {
        const auto resCapEscape = checkSource(R"(
module m
cap C {
    fn get() -> i32
}
fn main() {
    let _h = {
        let x: i32 = 1
        C.{ get: || x }
    }
}
)");
        EXPECT_TRUE(resCapEscape.hasCode("E_SEMA_VIEW_ESCAPE")) << resCapEscape.diags.renderHuman(resCapEscape.sources);

        const auto resWithPinMut = checkSource(R"(
module m
cap C {
    fn get() -> i32
}
fn main() {
    var x: i32 = 1
    with C = C.{ get: || x } {
        x = 2
        let _ = C.get()
    }
}
)");
        EXPECT_TRUE(resWithPinMut.hasCode("E_SEMA_ALIAS_CONFLICT"))
            << resWithPinMut.diags.renderHuman(resWithPinMut.sources);

        const auto resWithPinReadAfterMutCap = checkSource(R"(
module m
cap M {
    mut fn bump()
}
fn main() {
    var x: i32 = 1
    with M = M.{ bump: || { x = x + 1 } } {
        let _ = x
        M.bump()
    }
}
)");
        EXPECT_TRUE(resWithPinReadAfterMutCap.hasCode("E_SEMA_ALIAS_CONFLICT"))
            << resWithPinReadAfterMutCap.diags.renderHuman(resWithPinReadAfterMutCap.sources);

        const auto resRaceClosureEscape = checkSource(R"(
module m
fn main() needs Tasks {
    let _f = {
        scope |s| {
            let _ = Scope.cancelled(in s)
            || race {
                par |_| 1i64,
                par |_| 2i64,
            }
        }
    }
}
)");
        EXPECT_TRUE(resRaceClosureEscape.hasCode("E_SEMA_VIEW_ESCAPE"))
            << resRaceClosureEscape.diags.renderHuman(resRaceClosureEscape.sources);
    }

    // Reject invalid closure-backed capability handlers and invalid Scope.cancel or Scope.cancelled calls.
    {
        const auto resNonParOnParCap = checkSource(R"(
module m
par cap Shared {
    fn get() -> i32
}
fn main() {
    let x: i32 = 5
    with Shared = Shared.{ get: || x } {
        let _ = Shared.get()
    }
}
)");
        EXPECT_TRUE(resNonParOnParCap.hasCode("E_SEMA_CAP_HANDLER_SIG"))
            << resNonParOnParCap.diags.renderHuman(resNonParOnParCap.sources);

        const auto resMutOnImmut = checkSource(R"(
module m
cap ReadOnly {
    fn get() -> i32
}
fn main() {
    var x: i32 = 1
    with ReadOnly = ReadOnly.{ get: || {
        x = x + 1
        x
    } } {
        let _ = ReadOnly.get()
    }
}
)");
        EXPECT_TRUE(resMutOnImmut.hasCode("E_SEMA_CAP_HANDLER_SIG")
                    || resMutOnImmut.hasCode("E_SEMA_CLOSURE_MUT_CAPTURE"))
            << resMutOnImmut.diags.renderHuman(resMutOnImmut.sources);

        const auto resExtraNeeds = checkSource(R"(
module m
cap C {
    fn get() -> u64
}
fn main() needs Clock {
    with C = C.{ get: || -> u64 needs Clock { Clock.now_ns() } } {
        let _ = C.get()
    }
}
)");
        EXPECT_TRUE(resExtraNeeds.hasCode("E_SEMA_CAP_HANDLER_NEEDS"))
            << resExtraNeeds.diags.renderHuman(resExtraNeeds.sources);

        const auto resBadFails = checkSource(R"(
module m
enum E1 { A }
enum E2 { B }
cap C {
    fn step() -> i32 fails E1
}
fn main() {
    with C = C.{ step: || -> i32 fails E2 { fail E2.B } } {
        let _ = C.step() catch |_| 0
    }
}
)");
        EXPECT_TRUE(resBadFails.hasCode("E_SEMA_CAP_HANDLER_SIG"))
            << resBadFails.diags.renderHuman(resBadFails.sources);

        const auto resCancelInout = checkSource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        Scope.cancel(inout s)
    }
}
)");
        EXPECT_TRUE(resCancelInout.hasCode("E_SEMA_INOUT_UNEXPECTED"))
            << resCancelInout.diags.renderHuman(resCancelInout.sources);

        const auto resCancelledMove = checkSource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let _ = Scope.cancelled(move s)
    }
}
)");
        EXPECT_TRUE(resCancelledMove.hasCode("E_SEMA_MOVE_INTO_IN"))
            << resCancelledMove.diags.renderHuman(resCancelledMove.sources);

        const auto resCancelBadType = checkSource(R"(
module m
fn main() {
    Scope.cancel(123)
    let _ = Scope.cancelled(456)
}
)");
        EXPECT_TRUE(resCancelBadType.hasCode("E_SEMA_TYPE_MISMATCH"))
            << resCancelBadType.diags.renderHuman(resCancelBadType.sources);
    }
}

void verifyPlatformOsModule(const std::string& modShortName, std::string_view consumerSource,
                            std::string_view spoofSource, const std::vector<std::string>& expectedPassLines,
                            const std::vector<std::string>& expectedEmittedCSubstrings = {},
                            const std::vector<std::string>& forbiddenEmittedCSubstrings = {})
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const std::string dirPrefix = "stria_std_os_" + modShortName;
    const auto dir = StriaTest::makeUniqueTempDir(dirPrefix.c_str());
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kBadUserSysSource = R"(module bad_user_platform_sys

fn main() -> i32 {
    let _ = Sys.slice_ptr("denied")
    0
}
)";

    const auto usePath = guard.path() / ("use_" + modShortName + ".stria");
    const auto badPath = guard.path() / "bad_user_sys.stria";
    const auto spoofPath = guard.path() / ("spoof_" + modShortName + ".stria");
    ASSERT_TRUE(StriaTest::writeTextFile(usePath, consumerSource));
    ASSERT_TRUE(StriaTest::writeTextFile(badPath, kBadUserSysSource));
    ASSERT_TRUE(StriaTest::writeTextFile(spoofPath, spoofSource));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const std::string modFilter = "std/os/" + modShortName + "::";

    auto verifyWithBinary = [&](const std::string& label, const std::string& binPath,
                                const std::filesystem::path& stdModPath) {
        SCOPED_TRACE(label);
        ASSERT_TRUE(std::filesystem::exists(stdModPath)) << stdModPath;

        // 1. Both the std module itself and a consumer importing it pass `check --json`.
        const ProcResult modCheck = runCommand({binPath, "check", "--json", stdModPath.string()});
        ASSERT_EQ(modCheck.exitCode, 0) << "stdout:\n" << modCheck.stdoutText << "\nstderr:\n" << modCheck.stderrText;
        EXPECT_TRUE(modCheck.stderrText.empty()) << modCheck.stderrText;
        EXPECT_NE(modCheck.stdoutText.find("\"ok\":true"), std::string::npos) << modCheck.stdoutText;
        EXPECT_NE(modCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << modCheck.stdoutText;

        const ProcResult useCheck = runCommand({binPath, "check", "--json", usePath.string()});
        ASSERT_EQ(useCheck.exitCode, 0) << "stdout:\n" << useCheck.stdoutText << "\nstderr:\n" << useCheck.stderrText;
        EXPECT_TRUE(useCheck.stderrText.empty()) << useCheck.stderrText;
        EXPECT_NE(useCheck.stdoutText.find("\"ok\":true"), std::string::npos) << useCheck.stdoutText;
        EXPECT_NE(useCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << useCheck.stdoutText;

        // 2. Inline pure unit tests pass without invoking target-only OS symbols.
        const ProcResult unitRes =
            runCommand({binPath, "test", stdModPath.string(), "--filter", modFilter, "--no-tests=error"});
        ASSERT_EQ(unitRes.exitCode, 0) << "stdout:\n" << unitRes.stdoutText << "\nstderr:\n" << unitRes.stderrText;
        EXPECT_TRUE(unitRes.stderrText.empty()) << unitRes.stderrText;
        for (const auto& passLine : expectedPassLines) {
            EXPECT_NE(unitRes.stdoutText.find(passLine), std::string::npos) << unitRes.stdoutText;
        }
        EXPECT_NE(unitRes.stdoutText.find("test result: ok."), std::string::npos) << unitRes.stdoutText;
        EXPECT_NE(unitRes.stdoutText.find("0 failed"), std::string::npos) << unitRes.stdoutText;

        // 3. Emitted C11 compiles cleanly under strict flags across all detected C compilers.
        const auto emittedC = guard.path() / ("use_" + modShortName + "_" + label + ".c");
        const ProcResult emitRes = runCommand({binPath, "emit-c", usePath.string(), "-o", emittedC.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

        if (!expectedEmittedCSubstrings.empty() || !forbiddenEmittedCSubstrings.empty()) {
            std::string cText;
            ASSERT_TRUE(StriaSelfHost::readFileBytes(emittedC, cText)) << emittedC;
            for (const auto& needle : expectedEmittedCSubstrings) {
                EXPECT_NE(cText.find(needle), std::string::npos)
                    << "missing expected C11 snippet '" << needle << "' in " << emittedC;
            }
            for (const auto& needle : forbiddenEmittedCSubstrings) {
                EXPECT_EQ(cText.find(needle), std::string::npos)
                    << "unexpected forbidden C11 snippet '" << needle << "' in " << emittedC;
            }
        }

        for (size_t i = 0; i < compilers.size(); ++i) {
            const auto outObj = guard.path() / ("use_" + modShortName + "_" + label + "_" + std::to_string(i) + ".o");
            const ProcResult ccRes = runCommand({compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                                 "-c", emittedC.string(), "-o", outObj.string()});
            EXPECT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
            EXPECT_TRUE(ccRes.stderrText.empty()) << compilers[i] << ":\n" << ccRes.stderrText;
        }

        // 4. Non-whitelisted user modules and spoofed std/os/* modules fail Sys.* quarantine.
        const ProcResult badRes = runCommand({binPath, "check", "--json", badPath.string()});
        EXPECT_NE(badRes.exitCode, 0);
        EXPECT_NE(badRes.stdoutText.find("\"code\":\"E_SEMA_FFI_QUARANTINE\""), std::string::npos)
            << "stdout:\n"
            << badRes.stdoutText << "\nstderr:\n"
            << badRes.stderrText;

        const ProcResult spoofRes = runCommand({binPath, "check", "--json", spoofPath.string()});
        EXPECT_NE(spoofRes.exitCode, 0);
        EXPECT_NE(spoofRes.stdoutText.find("\"code\":\"E_SEMA_FFI_QUARANTINE\""), std::string::npos)
            << "stdout:\n"
            << spoofRes.stdoutText << "\nstderr:\n"
            << spoofRes.stderrText;
    };

    const auto srcStdMod = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "os" / (modShortName + ".stria");
    verifyWithBinary("bootstrap", STRIA_BOOTSTRAP_BIN_PATH, srcStdMod);

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto selfStdMod = selfHost->stdDir / "os" / (modShortName + ".stria");
    verifyWithBinary("selfhost", selfHost->native.string(), selfStdMod);
#endif
}

TEST(StdOsRaceTest, StdOsMacOsCheckTestEmitStrictC11AndQuarantine)
{
    constexpr std::string_view kUseMacOsSource = R"(module use_std_macos

import std/os/macos as macos

fn main() -> i32 {
    if (macos.EAGAIN != 35) or (macos.ENOSYS != 78) or (macos.CLOCK_UPTIME_RAW != 8) {
        return 1
    }
    if (size_of.[macos.Kevent]() != 32usize) or (size_of.[macos.SockaddrIn]() != 16usize) {
        return 2
    }
    let sa = macos.sockaddr_in_from_octets(127u8, 0u8, 0u8, 1u8, 8080u16)
    if (sa.sin_len != 16u8) or (sa.sin_family != 2u8) {
        return 3
    }
    if macos.write(1, "") != 0i64 {
        return 4
    }
    if false {
        let _ = macos.open("/dev/null", macos.O_RDONLY, 0u32)
        let _ = macos.fcntl(0, macos.F_GETFL, 0i64)
        let _ = macos.kqueue()
        let _ = macos.mach_absolute_time()
        let _ = macos.mach_timebase_info()
        let _ = macos.clock_gettime(macos.CLOCK_MONOTONIC)
        let _ = macos.socket(macos.AF_INET, macos.SOCK_STREAM, 0)
        let _ = macos.getpid()
        let _ = macos.ioctl_winsize(0)
        let _ = macos.mmap(0u64, 4096usize, macos.PROT_READ, macos.MAP_PRIVATE | macos.MAP_ANON, -1, 0i64)
        let _ = macos.munmap(4096u64, 4096usize)
    }
    0
}
)";
    constexpr std::string_view kSpoofMacOsSource = R"(module std/os/macos

fn main() -> i32 {
    let _ = Sys.slice_ptr("spoof")
    0
}
)";
    verifyPlatformOsModule(
        "macos", kUseMacOsSource, kSpoofMacOsSource,
        {
            "PASS std/os/macos::macos darwin lp64 struct layouts and constants match specification",
            "PASS std/os/macos::macos pure helpers encode sockaddr_in kevent mach timebase and validate guards",
        },
        {
            "extern int32_t open(stria_cstr, int32_t, ...);",
            "extern int32_t fcntl(int32_t, int32_t, ...);",
            "extern int32_t ioctl(int32_t, uint64_t, ...);",
            "extern uint64_t clock_gettime_nsec_np(uint32_t);",
        });
}

TEST(StdOsRaceTest, StdOsWindowsCheckTestEmitStrictC11AndQuarantine)
{
    constexpr std::string_view kUseWindowsSource = R"(module use_std_windows

import std/os/windows as windows

fn main() -> i32 needs Alloc {
    if (windows.ERROR_IO_PENDING != 997u32) or (windows.WSAEWOULDBLOCK != 10035) {
        return 1
    }
    if (size_of.[windows.Overlapped]() != 32usize) or (size_of.[windows.ConsoleScreenBufferInfo]() != 22usize) {
        return 2
    }
    if (size_of.[windows.StartupInfoW]() != 104usize) or (size_of.[windows.StartupInfoExW]() != 112usize) {
        return 2
    }
    let w = windows.utf8_to_wide_nul("hello") catch |_| {
        return 3
    }
    let rt = windows.wide_to_utf8(Vec.as_slice(w)) catch |_| {
        return 4
    }
    if String.as_str(rt) != "hello" {
        return 5
    }
    let (wf_rc, wf_n) = windows.write_file(0x100usize, "")
    if (wf_rc != windows.ERROR_SUCCESS) or (wf_n != 0u32) {
        return 6
    }
    let packed = windows.pack_coord(80u16, 24u16) catch |_| {
        return 7
    }
    if packed != 0x0018_0050u32 {
        return 8
    }
    if false {
        let _ = windows.get_std_handle(windows.STD_OUTPUT_HANDLE)
        let _ = windows.get_current_process_id()
        let _ = windows.query_performance_counter()
        let _ = windows.query_performance_frequency()
        let _ = windows.create_file_w("test.txt", windows.GENERIC_READ, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL)
        let _ = windows.virtual_alloc(0u64, 4096usize, windows.MEM_COMMIT | windows.MEM_RESERVE, windows.PAGE_READWRITE)
        let _ = windows.virtual_free(4096u64, 0usize, windows.MEM_RELEASE)
        let _ = windows.create_io_completion_port(windows.INVALID_HANDLE_VALUE, 0usize, 0usize, 0u32)
        let _ = windows.get_queued_completion_status(0x100usize, 0u32)
        let _ = windows.wsa_startup(windows.WINSOCK_VERSION_2_2)
        let _ = windows.wsa_cleanup()
        let _ = windows.socket(windows.AF_INET, windows.SOCK_STREAM, windows.IPPROTO_TCP)
        var pty = windows.ConPty.open(80u16, 24u16) catch |_| {
            return 9
        }
        let _ = (windows.ConPty.resize(inout pty, 100u16, 30u16) catch |_| {})
        var buf: [u8; 16] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
        var bm = Slice.as_mut(inout buf)
        let _ = (windows.ConPty.read(in pty, inout bm) catch |_| 0usize)
        let _ = (windows.ConPty.write(in pty, "hi") catch |_| 0usize)
        let _ = (windows.ConPty.peek_available(in pty) catch |_| 0u32)
        var opts = windows.ConPtySpawnOptions.new("cmd.exe")
        windows.ConPtySpawnOptions.arg(inout opts, "/C")
        windows.ConPtySpawnOptions.arg(inout opts, "echo ok")
        windows.ConPtySpawnOptions.env(inout opts, "TERM", "xterm-256color")
        windows.ConPtySpawnOptions.work_dir(inout opts, "C:\\Windows")
        var child = windows.ConPty.spawn(move pty, in opts) catch |_| {
            return 10
        }
        let _ = (windows.ConPtyChild.read(in child, inout bm) catch |_| 0usize)
        let _ = (windows.ConPtyChild.write(in child, "x") catch |_| 0usize)
        let _ = (windows.ConPtyChild.write_all(in child, "exit\r\n") catch |_| {})
        let _ = (windows.ConPtyChild.peek_available(in child) catch |_| 0u32)
        let _ = (windows.ConPtyChild.resize(inout child, 120u16, 40u16) catch |_| {})
        let _ = (windows.ConPtyChild.try_wait(inout child) catch |_| Option.[u32].None)
        let _ = (windows.ConPtyChild.send_ctrl_c(in child) catch |_| {})
        let _ = windows.generate_console_ctrl_event(windows.CTRL_BREAK_EVENT, 0u32)
        let _ = (windows.ConPtyChild.terminate(in child, 1u32) catch |_| {})
        let _ = (windows.ConPtyChild.wait(inout child) catch |_| 0u32)
        let _ = windows.ConPtyChild.close(inout child)
        var cleared_opts = windows.ConPtySpawnOptions.new("cmd.exe")
        windows.ConPtySpawnOptions.clear_env(inout cleared_opts)
        var pty2 = windows.ConPty.open_with_flags(80u16, 24u16, windows.PSEUDOCONSOLE_INHERIT_CURSOR) catch |_| {
            return 11
        }
        var child2 = windows.ConPty.spawn(move pty2, in cleared_opts) catch |_| {
            return 12
        }
        let _ = windows.ConPtyChild.close(inout child2)
    }
    0
}
)";
    constexpr std::string_view kSpoofWindowsSource = R"(module std/os/windows

fn main() -> i32 {
    let _ = Sys.slice_ptr("spoof")
    0
}
)";
    verifyPlatformOsModule(
        "windows", kUseWindowsSource, kSpoofWindowsSource,
        {
            "PASS std/os/windows::windows win64 struct layouts and constants match specification",
            "PASS std/os/windows::windows utf16 wide strings sockaddr_in helpers and pure guards "
            "work without win32 calls",
            "PASS std/os/windows::windows conpty coord packing cmdline quoting env blocks and "
            "lifecycle guards",
        },
        {
            "extern int32_t CreatePipe(size_t*, size_t*, void*, uint32_t);",
            "extern int32_t SetHandleInformation(size_t, uint32_t, uint32_t);",
            "extern int32_t PeekNamedPipe(size_t, void*, uint32_t, uint32_t*, uint32_t*, uint32_t*);",
            "extern int32_t CreatePseudoConsole(uint32_t, size_t, size_t, uint32_t, size_t*);",
            "extern int32_t ResizePseudoConsole(size_t, uint32_t);",
            "extern void ClosePseudoConsole(size_t);",
            "extern int32_t InitializeProcThreadAttributeList(void*, uint32_t, uint32_t, size_t*);",
            "extern int32_t UpdateProcThreadAttribute(void*, uint32_t, size_t, void*, size_t, void*, void*);",
            "extern void DeleteProcThreadAttributeList(void*);",
            "extern int32_t CreateProcessW(void const*, void*, void*, void*, int32_t, uint32_t, void const*, "
            "void const*, void*, void*);",
            "extern uint32_t WaitForSingleObject(size_t, uint32_t);",
            "extern int32_t GetExitCodeProcess(size_t, uint32_t*);",
            "extern int32_t TerminateProcess(size_t, uint32_t);",
            "extern int32_t GenerateConsoleCtrlEvent(uint32_t, uint32_t);",
            "extern void* GetEnvironmentStringsW(void);",
            "extern int32_t FreeEnvironmentStringsW(void*);",
            "extern void RtlMoveMemory(void*, void const*, size_t);",
        },
        {
            "#include <windows.h>",
        });
}

TEST(StdOsRaceTest, ExternCSymbolValidationVariadicAndCPtrAddrQuarantine)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_extern_cptr_guard");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto badSymPath = guard.path() / "bad_sym.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(badSymPath, R"stria(module bad_sym

@extern("C", symbol = "foo; evil()")
fn bad_decl() -> i32 needs Ffi

fn main() -> i32 { 0 }
)stria"));

    const auto badVaZeroPath = guard.path() / "bad_va_zero.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(badVaZeroPath, R"(module bad_va_zero

@extern("C", symbol = "open", variadic_after = 0)
fn bad_va0(a: i32, b: i32) -> i32 needs Ffi

fn main() -> i32 { 0 }
)"));

    const auto badVaOobPath = guard.path() / "bad_va_oob.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(badVaOobPath, R"(module bad_va_oob

@extern("C", symbol = "open", variadic_after = 2)
fn bad_va2(a: i32, b: i32) -> i32 needs Ffi

fn main() -> i32 { 0 }
)"));

    const auto badCPtrNoGenericPath = guard.path() / "bad_cptr_nogen.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(badCPtrNoGenericPath, R"(module bad_cptr_nogen

fn main() -> i32 {
    let _ = CPtr.from_addr(0u64)
    0
}
)"));

    const auto badCPtrArityPath = guard.path() / "bad_cptr_arity.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(badCPtrArityPath, R"(module bad_cptr_arity

fn main() -> i32 {
    let _ = CPtr.from_addr.[()]()
    0
}
)"));

    const auto badCPtrBogusPath = guard.path() / "bad_cptr_bogus.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(badCPtrBogusPath, R"(module bad_cptr_bogus

fn main() -> i32 {
    let _ = CPtr.bogus()
    0
}
)"));

    const auto unauthExternDir = guard.path() / "unauth_extern_pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(unauthExternDir / "stria.toml", R"([package]
name = "unauthextern"
version = "0.1.0"
ffi_modules = ["sys/*"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(unauthExternDir / "src/main.stria", R"(module main

@extern("C", symbol = "abs")
fn c_abs(x: i32) -> i32 needs Ffi

fn main() -> i32 { 0 }
)"));

    const auto unauthCPtrDir = guard.path() / "unauth_cptr_pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(unauthCPtrDir / "stria.toml", R"([package]
name = "unauthcptr"
version = "0.1.0"
ffi_modules = ["sys/*"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(unauthCPtrDir / "src/main.stria", R"(module main

fn main() -> i32 {
    let p = CPtr.from_addr.[()](0x1234u64)
    let _ = CPtr.to_addr(p)
    0
}
)"));

    const auto okFfiDir = guard.path() / "ok_cptr_pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(okFfiDir / "stria.toml", R"([package]
name = "okcptr"
version = "0.1.0"
ffi_modules = ["sys/*"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(okFfiDir / "src/sys/ptr_helper.stria", R"(module sys/ptr_helper

pub fn round_trip_const(v: u64) -> u64 {
    let p = CPtr.from_addr.[()](v)
    CPtr.to_addr(p)
}

pub fn round_trip_mut(v: u64) -> u64 {
    let p = CPtr.from_addr_mut.[()](v)
    CPtr.to_addr(p)
}
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(okFfiDir / "src/main.stria", R"(module main

import sys/ptr_helper as ph

fn main() {
    assert(ph.round_trip_const(0x1234u64) == 0x1234u64)
    assert(ph.round_trip_mut(0x5678u64) == 0x5678u64)
    io.println("cptr ok")
}
)"));

    auto verifyWithBinary = [&](const std::string& label, const std::string& binPath) {
        SCOPED_TRACE(label);

        auto expectDiagCode = [&](const std::filesystem::path& target, std::string_view code) {
            const ProcResult res = runCommand({binPath, "check", "--json", target.string()});
            EXPECT_NE(res.exitCode, 0) << target << "\nstdout:\n" << res.stdoutText;
            const std::string needle = "\"code\":\"" + std::string(code) + "\"";
            EXPECT_NE(res.stdoutText.find(needle), std::string::npos) << target << "\nstdout:\n"
                                                                      << res.stdoutText << "\nstderr:\n"
                                                                      << res.stderrText;
        };

        expectDiagCode(badSymPath, "E_SEMA_EXTERN_INVALID");
        expectDiagCode(badVaZeroPath, "E_SEMA_EXTERN_INVALID");
        expectDiagCode(badVaOobPath, "E_SEMA_EXTERN_INVALID");
        expectDiagCode(badCPtrNoGenericPath, "E_SEMA_UNKNOWN_METHOD");
        expectDiagCode(badCPtrArityPath, "E_SEMA_CALL_ARITY");
        expectDiagCode(badCPtrBogusPath, "E_SEMA_UNKNOWN_METHOD");
        expectDiagCode(unauthExternDir, "E_SEMA_FFI_QUARANTINE");
        expectDiagCode(unauthCPtrDir, "E_SEMA_FFI_QUARANTINE");

        const auto emittedC = guard.path() / ("ok_cptr_" + label + ".c");
        const ProcResult emitRes = runCommand({binPath, "emit-c", okFfiDir.string(), "-o", emittedC.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11(emittedC, guard.path(), "cptr ok\n", "ok_cptr_" + label);
    };

    verifyWithBinary("bootstrap", STRIA_BOOTSTRAP_BIN_PATH);

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    verifyWithBinary("selfhost", selfHost->native.string());
#endif
}

} // namespace StdOsRaceDetail
