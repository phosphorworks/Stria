// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Lexer.h"
#include "Parser.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace {

using StriaTest::ProcResult;
using StriaTest::runCommand;

struct ConcurrencyCheckOutput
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

ConcurrencyCheckOutput checkConcurrencySource(std::string_view src)
{
    ConcurrencyCheckOutput out;
    const Stria::FileId fid = out.sources.addFile("test.stria", std::string(src));
    const auto toks = Stria::lexFile(fid, out.sources, out.strings, out.diags);
    out.root = Stria::parseFile(toks, out.sources, out.strings, out.ast, out.diags);
    if (!out.diags.hasErrors()) {
        out.sema = Stria::checkModule(out.ast, out.root, out.strings, out.diags);
    }
    return out;
}

void compileAndRunConcurrencyC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                                 std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1", "-pthread",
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

void emitAndRunConcurrencyC11(std::string_view src, std::string_view expectedStdout, const char* prefix)
{
    const auto res = checkConcurrencySource(src);
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(res.ast, res.root, res.strings, res.sema, emitDiags, &res.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(res.sources);

    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "out.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    compileAndRunConcurrencyC11(cPath, guard.path(), expectedStdout, "conc_cc");
}

TEST(ConcurrencyTest, RunsExampleEndToEndWithStrictGccAndClangAndAsanUbsan)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto exPath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "concurrency.stria";

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", exPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "8\n42\n");

    const ProcResult testRes = runCommand({STRIA_BIN_PATH, "test", exPath.string()});
    ASSERT_EQ(testRes.exitCode, 0) << "stderr:\n" << testRes.stderrText;
    EXPECT_TRUE(testRes.stderrText.empty()) << testRes.stderrText;
    EXPECT_NE(testRes.stdoutText.find("PASS concurrency::parallel table columns and independent for"),
              std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("PASS concurrency::atomics and weak locks across scoped tasks"),
              std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("test result: ok. 2 passed, 0 failed"), std::string::npos) << testRes.stdoutText;

    const auto dir = StriaTest::makeUniqueTempDir("stria_conc_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "concurrency.c";

    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", exPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunConcurrencyC11(cPath, guard.path(), "8\n42\n", "conc_ex");
}

TEST(ConcurrencyTest, CleansUpUnjoinedTasksOnNormalEarlyReturnAndTryExit)
{
    emitAndRunConcurrencyC11(R"(
module conc_cleanup

enum Boom { Fail }

table Item {
    v: i32,
}

fn make_table(n: i32) -> Table[Item] {
    var t = Item.new(4)
    for i in 0..n {
        let _ = Table.push(inout t, Item.{ v: i })
    }
    move t
}

fn may_fail(flag: bool) -> i32 fails Boom {
    if flag {
        fail Boom.Fail
    }
    7
}

fn early_return_scope(done: Atomic[i32]) -> i32 needs Tasks {
    scope |s| {
        let _t1 = Scope.spawn(inout s, par || {
            let _ = Atomic.fetch_add(done, 1, .seq_cst)
            make_table(5)
        })
        let _t2 = Scope.spawn(inout s, par || {
            let _ = Atomic.fetch_add(done, 1, .seq_cst)
            make_table(3)
        })
        return 11
    }
    0
}

fn try_exit_scope(done: Atomic[i32]) -> i32 needs Tasks fails Boom {
    scope |s| {
        let _t1 = Scope.spawn(inout s, par || {
            let _ = Atomic.fetch_add(done, 1, .seq_cst)
            make_table(6)
        })
        let v = may_fail(true)?
        return v
    }
    0
}

fn main() needs Tasks {
    let done = Atomic.new(0i32)

    scope |s| {
        let _unjoined = Scope.spawn(inout s, par || {
            let _ = Atomic.fetch_add(done, 1, .seq_cst)
            make_table(4)
        })
    }
    assert(Atomic.load(done, .seq_cst) == 1)

    let r1 = early_return_scope(done)
    assert(r1 == 11)
    assert(Atomic.load(done, .seq_cst) == 3)

    let r2 = try_exit_scope(done) catch |_| { 99 }
    assert(r2 == 99)
    assert(Atomic.load(done, .seq_cst) == 4)

    io.println(Atomic.load(done, .seq_cst))
}
)",
                             "4\n", "stria_conc_unjoined");
}

TEST(ConcurrencyTest, WeakLockUnlocksOnEarlyReturnAndTryAndDropsInner)
{
    emitAndRunConcurrencyC11(R"(
module conc_wlock

enum Err { Bad }

table Bucket {
    x: i32,
}

fn maybe_err(b: bool) -> i32 fails Err {
    if b {
        fail Err.Bad
    }
    5
}

fn early_return_unlock(wl: WeakLock[i32]) -> i32 {
    weak_section(wl) {
        let _ = 0
    } upgrade |inout v| {
        v = v + 10
        return v
    }
    0
}

fn try_unlock(wl: WeakLock[i32]) -> i32 fails Err {
    weak_section(wl) {
        let _ = 0
    } upgrade |inout v| {
        v = v + 20
        let _ = maybe_err(true)?
        return v
    }
    0
}

struct SharedState {
    hits: Atomic[i32],
    lock: WeakLock[i32],
}

fn touch_shared(st: SharedState) {
    let _ = Atomic.fetch_add(st.hits, 1, .acq_rel)
    weak_section(st.lock) {
    } upgrade |inout v| {
        v = v + 1
    }
}

fn main() needs Tasks {
    let wl = WeakLock.new(0i32)
    assert(early_return_unlock(wl) == 10)
    let c = try_unlock(wl) catch |_| { -1 }
    assert(c == -1)

    // Lock again concurrently to verify early return and `?` unlock the mutex.
    scope |s| {
        let t1 = Scope.spawn(inout s, par || {
            for _ in 0..25 {
                weak_section(wl) {
                } upgrade |inout v| {
                    v = v + 1
                }
            }
        })
        let t2 = Scope.spawn(inout s, par || {
            for _ in 0..25 {
                weak_section(wl) {
                } upgrade |inout v| {
                    v = v + 1
                }
            }
        })
        Task.join(move t1)
        Task.join(move t2)
    }

    var final_v: i32 = 0
    weak_section(wl) {
    } upgrade |inout v| {
        final_v = v
    }
    assert(final_v == 80)

    // Verify WeakLock containing owning Table drops cleanly without leaking.
    let tbl = Bucket.new(4)
    let tbl_lock = WeakLock.new(move tbl)
    weak_section(tbl_lock) {
    } upgrade |inout b| {
        let _ = Table.push(inout b, Bucket.{ x: 7 })
        let _ = Table.push(inout b, Bucket.{ x: 9 })
    }
    var tbl_len: usize = 0
    weak_section(tbl_lock) {
    } upgrade |inout b| {
        tbl_len = Table.len(b)
    }
    assert(tbl_len == 2usize)

    // Verify struct containing InteriorMut fields passes `in` by non-const pointer.
    let st = SharedState.{ hits: Atomic.new(0i32), lock: WeakLock.new(0i32) }
    scope |s| {
        let a = Scope.spawn(inout s, par || { touch_shared(st) })
        let b = Scope.spawn(inout s, par || { touch_shared(st) })
        Task.join(move a)
        Task.join(move b)
    }
    assert(Atomic.load(st.hits, .seq_cst) == 2)
    var st_lock_v: i32 = 0
    weak_section(st.lock) {
    } upgrade |inout v| {
        st_lock_v = v
    }
    assert(st_lock_v == 2)
    io.println(final_v)
}
)",
                             "80\n", "stria_conc_wlock");
}

TEST(ConcurrencyTest, ExercisesAtomicsParEachLargeTableAndGenericSendShareBounds)
{
    emitAndRunConcurrencyC11(R"(
module conc_bounds_pareach

table Row {
    a: i32,
    b: i32,
    out: i32,
}

fn require_send[T: Send](move v: T) -> T {
    move v
}

fn require_share[T: Share](_x: T) -> i32 {
    1
}

fn main() needs Tasks {
    let ok_s = require_send.[i32](7)
    assert(ok_s == 7)
    let ok_a = require_send.[Atomic[u64]](Atomic.new(5u64))
    assert(require_share.[Atomic[u64]](ok_a) == 1)
    assert(Atomic.load(ok_a, .acquire) == 5u64)

    // Wrapping signed atomic fetch_add/fetch_sub + compare_exchange failure path.
    let signed_a = Atomic.[i32].new(2147483647i32)
    let prev = Atomic.fetch_add(signed_a, 1i32, .acq_rel)
    assert(prev == 2147483647i32)
    let wrapped = Atomic.load(signed_a, .seq_cst)
    assert(wrapped == -2147483648i32)
    let prev2 = Atomic.fetch_sub(signed_a, 1i32, .acq_rel)
    assert(prev2 == -2147483648i32)
    assert(Atomic.load(signed_a, .relaxed) == 2147483647i32)
    let cas_fail = Atomic.compare_exchange(signed_a, 0i32, 1i32, .acq_rel, .relaxed)
    assert(!cas_fail)
    let cas_ok = Atomic.compare_exchange(signed_a, 2147483647i32, 42i32, .seq_cst, .seq_cst)
    assert(cas_ok)
    assert(Atomic.load(signed_a, .seq_cst) == 42i32)

    // Large table (128 rows) exercises 4-thread Table.par_each split.
    var rows = Row.new(128)
    for i in 0..128 {
        let _ = Table.push(inout rows, Row.{ a: i, b: i * 2, out: 0 })
    }
    let bias: i32 = 1
    Table.par_each(in rows.col.a, in rows.col.b, inout rows.col.out, par |idx, a, b, inout o| {
        o = a + b + bias + i32.trunc(idx)
    })
    var sum: i32 = 0
    Table.each(in rows.col.out, |_, o| {
        sum = sum + o
    })
    // For each i in 0..128: out[i] = 4*i + 1 -> sum = 4 * (127*128/2) + 128 = 32640.
    assert(sum == 32640)

    // Spawning in a loop with shared atomic exercises heap-copied closure environments.
    let loop_hits = Atomic.new(0i32)
    scope |s| {
        for _ in 0..6 {
            let _ = Scope.spawn(inout s, par || {
                let _ = Atomic.fetch_add(loop_hits, 1, .seq_cst)
            })
        }
    }
    assert(Atomic.load(loop_hits, .seq_cst) == 6)

    io.println(sum)
}
)",
                             "32640\n", "stria_conc_pareach");
}

TEST(ConcurrencyTest, RejectsInvalidAtomicsAndOrderings)
{
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let _a = Atomic.new(1.5f32)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ATOMIC_INVALID")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let _a: Atomic[Str] = Atomic.[Str].new("hi")
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ATOMIC_INVALID")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let a = Atomic.new(true)
    let _ = Atomic.fetch_add(a, true, .seq_cst)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ATOMIC_INVALID")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    var a = Atomic.new(0i32)
    let _ = Atomic.load(inout a, .acquire)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_INOUT_UNEXPECTED")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let a = Atomic.new(0i32)
    let _ = Atomic.load(a, .release)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ATOMIC_ORDERING")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let a = Atomic.new(0i32)
    Atomic.store(a, 1, .acquire)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ATOMIC_ORDERING")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let a = Atomic.new(0i32)
    let _ = Atomic.load(a, .bogus)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ATOMIC_ORDERING")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let a = Atomic.new(0i32)
    let _ = Atomic.compare_exchange(a, 0, 1, .release, .acquire)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ATOMIC_ORDERING")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let a = Atomic.new(0i32)
    let _ = Atomic.compare_exchange(a, 0, 1, .acq_rel, .seq_cst)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ATOMIC_ORDERING")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let a = Atomic.new(0i32)
    let _ = Atomic.compare_exchange(a, 0, 1, .seq_cst, .release)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ATOMIC_ORDERING")) << res.diags.renderHuman(res.sources);
    }
}

TEST(ConcurrencyTest, RejectsInvalidWeakLockAndThreadConfined)
{
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let _w = WeakLock.new("view_str")
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_WEAKLOCK_INVALID")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly {
    x: i32,
}
fn main() {
    let _w = WeakLock.new(LocalOnly.{ x: 1 })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_WEAKLOCK_INVALID")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@flat @thread_confined
struct BadFlat {
    x: i32,
}
fn main() {}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_LAYOUT_INVALID")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly {
    x: i32,
}
fn need_send[T: Send](move v: T) -> T { move v }
fn main() {
    let _ = need_send.[LocalOnly](LocalOnly.{ x: 1 })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly {
    x: i32,
}
fn need_share[T: Share](v: T) -> i32 {
    let _ = v
    0
}
fn main() {
    let _ = need_share.[LocalOnly](LocalOnly.{ x: 1 })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let x = 10
    weak_section(x) {
    } upgrade |inout d| {
        let _ = d
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_WEAKLOCK_INVALID")) << res.diags.renderHuman(res.sources);
    }
}

TEST(ConcurrencyTest, RejectsScopeViolationsMissingCapSendShareAndPinnedAliasing)
{
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    scope |s| {
        let t = Scope.spawn(inout s, par || 1)
        let _ = Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_MISSING_CAP")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let inner = 42
        let t = Scope.spawn(inout s, par || inner)
        let _ = Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_SCOPE_CAPTURE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly { x: i32 }
fn main() needs Tasks {
    let lo = LocalOnly.{ x: 1 }
    scope |s| {
        let t = Scope.spawn(inout s, par || lo.x)
        let _ = Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SHARE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly { x: i32 }
fn main() needs Tasks {
    var lo = LocalOnly.{ x: 1 }
    scope |s| {
        let t = Scope.spawn(inout s, par || {
            lo.x = 2
        })
        Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SEND")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let t = Scope.spawn(inout s, par || "cannot_return_view")
        let _ = Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SEND")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn do_block() needs Blocking {}
fn main() needs Tasks, Blocking {
    scope |s| {
        let t = Scope.spawn(inout s, par || {
            do_block()
        })
        Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_TASK_FORBIDDEN_CAP")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks, Rng {
    scope |s| {
        let t = Scope.spawn(inout s, par || {
            let _ = Rng.next_u64()
        })
        Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_TASK_FORBIDDEN_CAP")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    var x: i32 = 1
    scope |s| {
        let t = Scope.spawn(inout s, par || {
            x = x + 1
        })
        let _y = x
        Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    var x: i32 = 1
    scope |s| {
        let t = Scope.spawn(inout s, par || x)
        x = 5
        let _ = Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let t = Scope.spawn(inout s, par || 1)
        let _ = Task.join(move t)
        let _ = Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_USE_AFTER_MOVE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let _s2 = move s
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }
}

TEST(ConcurrencyTest, RejectsTableEachMismatchAliasingAndIndependentForViolations)
{
    {
        const auto res = checkConcurrencySource(R"(
module m
table P { x: i32, y: i32 }
fn main() {
    var a = P.new(4)
    var b = P.new(4)
    Table.each(inout a.col.x, in b.col.y, |_, inout x, y| {
        x = x + y
    })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_TABLE_MISMATCH")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
table P { x: i32, y: i32 }
fn main() {
    var a = P.new(4)
    Table.each(inout a.col.x, in a.col.x, |_, inout x, x2| {
        x = x + x2
    })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
table P { x: i32, y: i32 }
fn main() {
    var a = P.new(4)
    Table.par_each(inout a.col.x, par |_, inout x| {
        x = x + 1
    })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_MISSING_CAP")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
table P { x: i32, y: i32 }
fn main() needs Tasks {
    var a = P.new(4)
    scope |s| {
        let t1 = Scope.spawn(inout s, par || {
            Table.par_each(inout a.col.x, par |_, inout x| { x = x + 1 })
        })
        let t2 = Scope.spawn(inout s, par || {
            Table.par_each(in a.col.x, par |_, x| { let _ = x })
        })
        Task.join(move t1)
        Task.join(move t2)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    var acc: i32 = 0
    let xs = [1i32, 2, 3]
    independent for x in xs {
        acc = acc + x
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_INDEPENDENT_FOR_CAPTURE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Rng {
    let xs = [1i32, 2, 3]
    independent for x in xs {
        let _ = Rng.next_u64()
        let _ = x
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_INDEPENDENT_FOR_CAP")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let xs = [1i32, 2, 3]
    independent for x in xs {
        if x == 2 {
            break
        }
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let xs = [1i32, 2, 3]
    independent for x in xs {
        if x == 2 {
            return
        }
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
enum E { Err }
fn f() -> i32 fails E { fail E.Err }
fn main() fails E {
    let xs = [1i32, 2, 3]
    independent for _ in xs {
        let _ = f()?
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly { x: i32 }
fn main() {
    var xs = [LocalOnly.{ x: 1 }]
    independent for inout item in xs {
        item.x = 2
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SEND")) << res.diags.renderHuman(res.sources);
    }
}

TEST(ConcurrencyTest, FallibleSpawnedTasksJoinCatchTryAndUnjoinedCleanup)
{
    emitAndRunConcurrencyC11(R"(
module conc_fallible_tasks

enum TaskErr { Failed(i32) }

table Item {
    v: i32,
}

fn make_items(n: i32) -> Table[Item] {
    var t = Item.new(4)
    for i in 0..n {
        let _ = Table.push(inout t, Item.{ v: i })
    }
    move t
}

fn work_item(fail_now: bool, n: i32) -> Table[Item] fails TaskErr {
    if fail_now {
        fail TaskErr.Failed(n)
    }
    make_items(n)
}

fn join_with_try(fail_now: bool) -> usize needs Tasks fails TaskErr {
    scope |s| {
        let t = Scope.spawn(inout s, par || fails TaskErr {
            let tbl = work_item(fail_now, 4)?
            move tbl
        })
        let got = Task.join(move t)?
        return Table.len(got)
    }
    0usize
}

fn main() needs Tasks {
    scope |s| {
        let ok_t = Scope.spawn(inout s, par || fails TaskErr {
            let tbl = work_item(false, 3)?
            move tbl
        })
        let err_t = Scope.spawn(inout s, par || fails TaskErr {
            let tbl = work_item(true, 9)?
            move tbl
        })
        // Leave both a failing task and a succeeding owning-table task unjoined.
        let _unjoined_err = Scope.spawn(inout s, par || fails TaskErr {
            let tbl = work_item(true, 11)?
            move tbl
        })
        let _unjoined_ok = Scope.spawn(inout s, par || fails TaskErr {
            let tbl = work_item(false, 5)?
            move tbl
        })

        let ok_len = (Task.join(move ok_t) catch |_| { make_items(0) })
        assert(Table.len(ok_len) == 3usize)

        var err_code: i32 = 0
        let _fallback = Task.join(move err_t) catch |e| {
            match e {
                .Failed(c) => { err_code = c },
            }
            make_items(0)
        }
        assert(err_code == 9)
    }

    let ok_try = join_with_try(false) catch |_| { 0usize }
    assert(ok_try == 4usize)

    var try_err: i32 = 0
    let _ = join_with_try(true) catch |e| {
        match e {
            .Failed(c) => { try_err = c },
        }
        0usize
    }
    assert(try_err == 4)
    io.println(try_err)
}
)",
                             "4\n", "stria_conc_fallible_tasks");

    {
        const auto res = checkConcurrencySource(R"(
module m
enum E { Bad }
fn boom() -> i32 fails E { fail E.Bad }
fn main() needs Tasks {
    scope |s| {
        let t = Scope.spawn(inout s, par || fails E {
            let v = boom()?
            v
        })
        let _ = Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_UNHANDLED_FAIL")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalErr { code: i32 }
fn boom() -> i32 fails LocalErr { fail LocalErr.{ code: 1 } }
fn main() needs Tasks {
    scope |s| {
        let t = Scope.spawn(inout s, par || fails LocalErr {
            let v = boom()?
            v
        })
        let _ = Task.join(move t) catch |_| { 0 }
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SEND")) << res.diags.renderHuman(res.sources);
    }
}

TEST(ConcurrencyTest, TableParEachEdgeSizesAndMoveOwnedTableIntoSpawn)
{
    emitAndRunConcurrencyC11(R"(
module conc_edges_move

table Row {
    val: i32,
}

fn fill_rows(n: i32) -> Table[Row] {
    var t = Row.new(4)
    for i in 0..n {
        let _ = Table.push(inout t, Row.{ val: i })
    }
    move t
}

fn main() needs Tasks {
    // Exercise Table.par_each on n = 0, n = 1, and n = 67 rows.
    var t0 = fill_rows(0)
    Table.par_each(inout t0.col.val, par |_, inout v| { v = v + 1 })
    assert(Table.len(t0) == 0usize)

    var t1 = fill_rows(1)
    Table.par_each(inout t1.col.val, par |_, inout v| { v = v + 10 })
    assert(t1.col.val[0] == 10)

    var t67 = fill_rows(67)
    Table.par_each(inout t67.col.val, par |idx, inout v| { v = v + i32.trunc(idx) })
    var sum67: i32 = 0
    Table.each(in t67.col.val, |_, v| { sum67 = sum67 + v })
    // Sum of 2*i for i in 0..67 equals 66 * 67 = 4422.
    assert(sum67 == 4422)

    // Move an owning Table into a spawned task so stria_spawn_ctx_drop_* runs under ASan.
    var owned = fill_rows(6)
    var out_sum: i32 = 0
    scope |s| {
        let t = Scope.spawn(inout s, par || {
            let moved_tbl = move owned
            var acc: i32 = 0
            Table.each(in moved_tbl.col.val, |_, v| { acc = acc + v })
            acc
        })
        out_sum = Task.join(move t)
    }
    assert(out_sum == 15)
    io.println(out_sum)
}
)",
                             "15\n", "stria_conc_edges_move");
}

TEST(ConcurrencyTest, ValueReturningScopeWeakLockMovesNestedScopeAndCaps)
{
    emitAndRunConcurrencyC11(R"(
module conc_regressions_rt

table LockRow {
    wl: WeakLock[i32],
}

table AtomicRow {
    hits: Atomic[i32],
}

table ValRow {
    x: i32,
}

struct LockHolder {
    wl: WeakLock[i32],
}

fn make_lock(init: i32) -> WeakLock[i32] {
    WeakLock.new(init)
}

fn fixed_clock() -> u64 {
    7u64
}

fn touch_atomic_table(tbl: Table[AtomicRow]) {
    let f: fn() = || {
        let _ = Atomic.fetch_add(tbl.col.hits[0], 1, .seq_cst)
    }
    f()
}

fn main() needs Tasks, Clock {
    // Value-returning scope and nested scope inside Scope.spawn (targetScopeIdx stability).
    let scope_val: i32 = {
        scope |s| {
            let t = Scope.spawn(inout s, move (par || {
                scope |inner| {
                    let ti = Scope.spawn(inout inner, par || 21i32)
                    Task.join(move ti) * 2
                }
            }))
            Task.join(move t)
        }
    }
    assert(scope_val == 42)

    // Move WeakLock from function return into a struct and into a resizing Table.
    let holder = LockHolder.{ wl: make_lock(5) }
    let wv: i32 = {
        weak_section(holder.wl) {
            let _ = 0
        } upgrade |inout d| {
            d = d + 3
            d
        }
    }
    assert(wv == 8)

    var lock_tbl = LockRow.new(1)
    for i in 0..8 {
        let _ = Table.push(inout lock_tbl, LockRow.{ wl: make_lock(i) })
    }
    let last_wl: i32 = {
        weak_section(lock_tbl.col.wl[7]) {
        } upgrade |inout d| {
            d = d + 10
            d
        }
    }
    assert(last_wl == 17)

    // Capture a Table containing an Atomic column inside a closure.
    var atbl = AtomicRow.new(2)
    let _ = Table.push(inout atbl, AtomicRow.{ hits: Atomic.new(0i32) })
    touch_atomic_table(atbl)
    assert(Atomic.load(atbl.col.hits[0], .seq_cst) == 1)

    // Pass closures that use Clock to Table.each and Table.par_each.
    var vtbl = ValRow.new(4)
    for _ in 0..4 {
        let _ = Table.push(inout vtbl, ValRow.{ x: 0 })
    }
    with Clock = Clock.{ now_ns: fixed_clock } {
        Table.each(inout vtbl.col.x, |_, inout x| {
            x = i32.trunc(Clock.now_ns())
        })
        Table.par_each(inout vtbl.col.x, par |_, inout x| {
            x = x + i32.trunc(Clock.now_ns())
        })
    }
    assert(vtbl.col.x[0] == 14)
    assert(vtbl.col.x[3] == 14)
    io.println(scope_val)
}
)",
                             "42\n", "stria_conc_rt_regressions");
}

TEST(ConcurrencyTest, RejectsParallelClosureAliasingAndScopeEdgeCases)
{
    // Missing `par` on Scope.spawn and Table.par_each.
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    scope |s| {
        let t = Scope.spawn(inout s, || 1)
        let _ = Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_TYPE_MISMATCH")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
table P { x: i32 }
fn main() needs Tasks {
    var p = P.new(2)
    Table.par_each(inout p.col.x, |_, inout x| { x = x + 1 })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_TYPE_MISMATCH")) << res.diags.renderHuman(res.sources);
    }
    // Indirect closure variable in Scope.spawn.
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    let f: par fn once() -> i32 = par || 1
    scope |s| {
        let t = Scope.spawn(inout s, move f)
        let _ = Task.join(move t)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_SCOPE_SPAWN_LAMBDA")) << res.diags.renderHuman(res.sources);
    }
    // Non-Plain owning `in` column in Table.each and Table.par_each.
    {
        const auto res = checkConcurrencySource(R"(
module m
table Inner { a: i32 }
table Outer { child: Table[Inner] }
fn main() {
    var o = Outer.new(1)
    Table.each(in o.col.child, |_, c| { let _ = Table.len(c) })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_FOR_NON_PLAIN")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
table Inner { a: i32 }
table Outer { child: Table[Inner] }
fn main() needs Tasks {
    var o = Outer.new(1)
    Table.par_each(in o.col.child, par |_, c| { let _ = Table.len(c) })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_FOR_NON_PLAIN")) << res.diags.renderHuman(res.sources);
    }
    // Reject `move` into borrowed `in` InteriorMut param, WeakStmt, and Atomic.*.
    {
        const auto res = checkConcurrencySource(R"(
module m
fn read_atomic(a: Atomic[i32]) -> i32 { Atomic.load(a, .seq_cst) }
fn main() {
    let a = Atomic.new(1i32)
    let _ = read_atomic(move a)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_MOVE_INTO_IN")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let wl = WeakLock.new(1i32)
    weak_section(move wl) {
    } upgrade |inout v| {
        v = v + 1
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_MOVE_INTO_IN")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let a = Atomic.new(1i32)
    let _ = Atomic.load(move a, .seq_cst)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_MOVE_INTO_IN")) << res.diags.renderHuman(res.sources);
    }
    // Reject nested weak_section re-locking the same WeakLock.
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let wl = WeakLock.new(1i32)
    weak_section(wl) {
    } upgrade |inout v| {
        weak_section(wl) {
        } upgrade |inout v2| {
            v = v2 + 1
        }
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    // Reject moving or mutating WeakLock inside its own weak_section.
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    var wl = WeakLock.new(1i32)
    weak_section(wl) {
    } upgrade |inout v| {
        wl = WeakLock.new(2i32)
        v = v + 1
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn consume(move _w: WeakLock[i32]) {}
fn main() {
    let wl = WeakLock.new(1i32)
    weak_section(wl) {
    } upgrade |inout v| {
        consume(move wl)
        v = v + 1
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_USE_AFTER_MOVE")) << res.diags.renderHuman(res.sources);
    }
    // Reject scope returning Task or ScopeHandle, and Task/ScopeHandle in inout param or closure.
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    let _bad = {
        scope |s| {
            Scope.spawn(inout s, par || 1)
        }
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    let _bad = {
        scope |s| {
            move s
        }
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn smuggle(inout _slot: Option[Task[i32]]) {}
fn main() {}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn take_cb(_cb: fn(Task[i32])) {}
fn main() {}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }
    // Reject invalid Task[T] element types in annotations.
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly { x: i32 }
fn f(_t: Task[LocalOnly]) {}
fn main() {}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SEND")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn f(_t: Task[Str]) {}
fn main() {}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SEND")) << res.diags.renderHuman(res.sources);
    }
    // Reject loop back-edge mutation and pre-spawn defer accessing pinned borrow inside scope.
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    var x: i32 = 0
    scope |s| {
        for _ in 0..2 {
            x = x + 1
            let _t = Scope.spawn(inout s, par || x)
        }
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() needs Tasks {
    var x: i32 = 0
    scope |s| {
        defer { x = 2 }
        let _t = Scope.spawn(inout s, par || x)
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    // Reject distinct table fields on the same wrapper struct and indirect closure capturing table.
    {
        const auto res = checkConcurrencySource(R"(
module m
table P { x: i32, y: i32 }
struct World { t1: Table[P], t2: Table[P] }
fn main() {
    var w = World.{ t1: P.new(2), t2: P.new(2) }
    Table.each(inout w.t1.col.x, in w.t2.col.y, |_, inout x, y| { x = x + y })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_TABLE_MISMATCH")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
table P { x: i32 }
fn main() {
    var tbl = P.new(2)
    var f: fn mut(usize, inout i32) = |_, inout x| {
        let _ = Table.push(inout tbl, P.{ x: 1 })
        x = 1
    }
    Table.each(inout tbl.col.x, f)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
table P { x: i32 }
fn main() needs Tasks {
    var tbl = P.new(2)
    Table.par_each(inout tbl.col.x, par |_, inout x| {
        x = i32.trunc(Table.len(tbl))
    })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    // Reject Table.par_each over @thread_confined column.
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly { x: i32 }
table P { item: LocalOnly }
fn main() needs Tasks {
    var tbl = P.new(2)
    Table.par_each(inout tbl.col.item, par |_, inout it| { it.x = 2 })
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SEND")) << res.diags.renderHuman(res.sources);
    }
    // Reject independent for with non-Share outer read, non-Share element, fail, or labeled outer continue.
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly { x: i32 }
fn main() {
    let lo = LocalOnly.{ x: 1 }
    var xs = [1i32, 2]
    independent for inout x in xs {
        x = lo.x
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SHARE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@thread_confined
struct LocalOnly { x: i32 }
fn main() {
    let xs = [LocalOnly.{ x: 1 }]
    independent for item in xs {
        let _ = item.x
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_SHARE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
enum E { Bad }
fn main() fails E {
    let xs = [1i32, 2]
    independent for _ in xs {
        fail E.Bad
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    let xs = [1i32, 2]
    loop @outer {
        independent for _ in xs {
            continue @outer
        }
        break
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW")) << res.diags.renderHuman(res.sources);
    }
    // Reject for inout aliasing the iterated array and for inout over a @packed array field.
    {
        const auto res = checkConcurrencySource(R"(
module m
fn main() {
    var xs = [1i32, 2, 3]
    for inout x in xs {
        x = xs[0]
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkConcurrencySource(R"(
module m
@packed
struct PackedArr {
    pad: u8,
    xs: [i32; 2],
}
fn main() {
    var p = PackedArr.{ pad: 0u8, xs: [1i32, 2] }
    for inout x in p.xs {
        x = x + 1
    }
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_PACKED_BORROW")) << res.diags.renderHuman(res.sources);
    }
    // Reject defer mutating a local that is later moved before scope exit.
    {
        const auto res = checkConcurrencySource(R"(
module m
table P { x: i32 }
fn main() {
    var tbl = P.new(2)
    defer {
        let _ = Table.push(inout tbl, P.{ x: 1 })
    }
    let _other = move tbl
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_DEFER_USE_AFTER_MOVE")) << res.diags.renderHuman(res.sources);
    }
}

} // namespace
