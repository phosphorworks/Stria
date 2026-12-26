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

} // namespace StdOsRaceDetail
