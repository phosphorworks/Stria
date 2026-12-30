// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#if defined(__linux__) && defined(__x86_64__)
#include <algorithm>
#include <cctype>
#include <fstream>
#endif

namespace UnifiedWorkstealingPoolDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::ScopedSetEnv;

constexpr const char* kSevenTargets[] = {
    "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
    "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
};

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix,
                            const std::vector<std::string>& compilers)
{
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, workDir, binPrefix, compilers, {"-pthread"});
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, expectedStdout) << r.compiler;
    }
}

void compileAndRunAsanUbsanC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                               std::string_view expectedStdout, const std::string& binPrefix,
                               const std::vector<std::string>& compilers)
{
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    struct SanRun
    {
        ProcResult ccRes;
        ProcResult ccRun;
    };
    std::vector<SanRun> runs(compilers.size());
    StriaTest::runInParallel(
        compilers.size(),
        [&](size_t i) {
            const auto outBin = workDir / (binPrefix + "_asan_" + std::to_string(i));
            runs[i].ccRes = runCommand({
                compilers[i],
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                StriaSelfHost::kSanitizerAwareOptFlag,
                "-g",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-pthread",
                cPath.string(),
                "-o",
                outBin.string(),
                "-lm",
            });
            if (runs[i].ccRes.exitCode == 0) {
                runs[i].ccRun = runCommand({outBin.string()});
            }
        },
        2U);
    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i] + " asan+ubsan");
        EXPECT_EQ(runs[i].ccRes.exitCode, 0) << compilers[i] << ":\n" << runs[i].ccRes.stderrText;
        if (runs[i].ccRes.exitCode != 0) {
            continue;
        }
        EXPECT_EQ(runs[i].ccRun.exitCode, 0) << compilers[i] << ":\n" << runs[i].ccRun.stderrText;
        EXPECT_TRUE(runs[i].ccRun.stderrText.empty()) << compilers[i] << ":\n" << runs[i].ccRun.stderrText;
        EXPECT_EQ(runs[i].ccRun.stdoutText, expectedStdout) << compilers[i];
    }
}

void verifyProgramAcrossAllBackends(std::string_view src, std::string_view expectedStdout, const char* prefix)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    // 1. Bootstrap C11 backend.
    {
        SCOPED_TRACE("bootstrap-c11");
        const auto cPath = guard.path() / "bootstrap.c";
        const ProcResult emitRes =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << "stderr:\n" << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), expectedStdout, "boot_c11", compilers);
    }

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    // 2. Self-hosted C11 backend.
    {
        SCOPED_TRACE("selfhost-c11");
        const auto cPath = guard.path() / "selfhost.c";
        const ProcResult emitRes =
            runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << "stderr:\n" << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), expectedStdout, "sh_c11", compilers);
    }

    // 3. Self-hosted zero-libc native Linux x86-64 ELF64 backend with empty PATH.
    {
        SCOPED_TRACE("selfhost-native-x86_64");
        const auto nativeBin = guard.path() / "prog_native";
        ProcResult buildRes;
        {
            const ScopedSetEnv emptyPath("PATH", "");
            buildRes =
                runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", nativeBin.string()});
        }
        ASSERT_EQ(buildRes.exitCode, 0) << "stderr:\n" << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

        const ProcResult runRes = runCommand({nativeBin.string()});
        EXPECT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, expectedStdout);
    }
#endif
}

constexpr std::string_view kMultiTickReuseSrc = R"(
module unified_pool_multitick

import std/io as io
import std/sync/thread as thread

table Body {
    pos: i64,
    vel: i64,
}

fn record_tid(in slots: view [Atomic[u64]], tid: u64) {
    if tid == 0u64 {
        return
    }
    var i: usize = 0usize
    loop {
        if i >= Slice.len(slots) {
            break
        }
        let cur = Atomic.load(in slots[i], .acquire)
        if cur == tid {
            return
        }
        if cur == 0u64 {
            let swapped = Atomic.compare_exchange(in slots[i], 0u64, tid, .acq_rel, .acquire)
            if swapped {
                return
            }
            if Atomic.load(in slots[i], .acquire) == tid {
                return
            }
        }
        i = i + 1usize
    }
}

fn count_unique_tids(in slots: view [Atomic[u64]]) -> usize {
    var count: usize = 0usize
    for i in 0usize..Slice.len(slots) {
        if Atomic.load(in slots[i], .acquire) != 0u64 {
            count = count + 1usize
        }
    }
    count
}

fn main() needs Alloc, Tasks {
    var tid_slots = Vec.[Atomic[u64]].with_capacity(128usize)
    for _ in 0usize..128usize {
        Vec.push(inout tid_slots, Atomic.[u64].new(0u64))
    }
    let tid_view = Vec.as_slice(in tid_slots)

    var bodies = Table.[Body].new(128usize)
    for i in 0i64..128i64 {
        let _ = Table.insert(inout bodies, Body.{ pos: i * 3i64, vel: (i % 7i64) + 1i64 })
    }

    var buf = Vec.[i64].with_capacity(128usize)
    for i in 0i64..128i64 {
        Vec.push(inout buf, i)
    }

    var total_checksum: i64 = 0i64
    let ticks: i64 = 220i64

    for tick in 0i64..ticks {
        var step_sum: i64 = 0i64
        scope |s| {
            let t0 = Scope.spawn(inout s, par || -> i64 {
                record_tid(in tid_view, thread.current_tid())
                tick * 2i64 + 1i64
            })
            let t1 = Scope.spawn(inout s, par || -> i64 {
                record_tid(in tid_view, thread.current_tid())
                tick * 3i64 + 2i64
            })
            let t2 = Scope.spawn(inout s, par || -> i64 {
                record_tid(in tid_view, thread.current_tid())
                tick * 5i64 + 3i64
            })
            let t3 = Scope.spawn(inout s, par || -> i64 {
                record_tid(in tid_view, thread.current_tid())
                tick * 7i64 + 4i64
            })
            step_sum = Task.join(move t0) + Task.join(move t1) + Task.join(move t2) + Task.join(move t3)
        }
        total_checksum = total_checksum + step_sum

        Table.par_each(inout bodies.col.pos, in bodies.col.vel, par |_, inout p, in v| {
            record_tid(in tid_view, thread.current_tid())
            p = p + v
        })

        let buf_mut = Vec.as_mut_slice(inout buf)
        independent for inout elem in buf_mut {
            record_tid(in tid_view, thread.current_tid())
            elem = elem + 1i64
        }
    }

    var body_sum: i64 = 0i64
    Table.each(in bodies.col.pos, |_, in p| {
        body_sum = body_sum + p
    })

    var buf_sum: i64 = 0i64
    for i in 0usize..Vec.len(buf) {
        buf_sum = buf_sum + buf[i]
    }

    var exp_body: i64 = 0i64
    for i in 0i64..128i64 {
        exp_body = exp_body + (i * 3i64) + ticks * ((i % 7i64) + 1i64)
    }
    let exp_buf: i64 = (127i64 * 128i64 / 2i64) + (128i64 * ticks)

    assert(total_checksum == 411730i64)
    assert(body_sum == exp_body)
    assert(buf_sum == exp_buf)

    let unique_tids = count_unique_tids(in tid_view)
    assert(unique_tids >= 1usize)
    assert(unique_tids <= 64usize)

    io.println("multitick_reuse_ok")
}
)";

constexpr std::string_view kNestedScopesMixedSrc = R"(
module unified_pool_nested

import std/io as io

table Cell {
    v: i64,
}

fn fallible_work(k: i64) -> i64 fails i32 {
    if k == 5i64 {
        fail 77i32
    }
    k * 10i64
}

fn make_owned_vec(n: i64) -> Vec[i64] needs Alloc {
    var v = Vec.[i64].new()
    for i in 0i64..n {
        Vec.push(inout v, i + 1i64)
    }
    v
}

fn fallible_owned(should_fail: bool) -> Vec[i64] needs Alloc fails String {
    if should_fail {
        fail String.from_str("unjoined_err_owned")
    }
    make_owned_vec(8i64)
}

fn run_nested_worker(outer_id: i64) -> i64 needs Alloc, Tasks {
    var cells = Table.[Cell].new(64usize)
    for i in 0i64..64i64 {
        let _ = Table.insert(inout cells, Cell.{ v: outer_id + i })
    }
    Table.par_each(inout cells.col.v, par |_, inout x| {
        x = x * 2i64 + 1i64
    })

    var arr = Vec.[i64].with_capacity(64usize)
    for i in 0i64..64i64 {
        Vec.push(inout arr, i)
    }
    let sl = Vec.as_mut_slice(inout arr)
    independent for inout elem in sl {
        elem = elem + outer_id
    }

    var inner_sum: i64 = 0i64
    scope |inner| {
        let i0 = Scope.spawn(inout inner, par || -> i64 { (outer_id * 100i64) + 0i64 })
        let i1 = Scope.spawn(inout inner, par || -> i64 { (outer_id * 100i64) + 1i64 })
        let i2 = Scope.spawn(inout inner, par || -> i64 { (outer_id * 100i64) + 2i64 })
        let i3 = Scope.spawn(inout inner, par || -> i64 { (outer_id * 100i64) + 3i64 })
        inner_sum = Task.join(move i0) + Task.join(move i1) + Task.join(move i2) + Task.join(move i3)
    }

    var tbl_sum: i64 = 0i64
    Table.each(in cells.col.v, |_, in x| {
        tbl_sum = tbl_sum + x
    })
    var arr_sum: i64 = 0i64
    for i in 0usize..Vec.len(arr) {
        arr_sum = arr_sum + arr[i]
    }
    inner_sum + tbl_sum + arr_sum
}

fn main() needs Alloc, Tasks {
    // 1. Deeply nested scopes combining Scope.spawn + inner Scope.spawn + Table.par_each + independent for.
    var nested_total: i64 = 0i64
    scope |outer| {
        let t0 = Scope.spawn(inout outer, par || -> i64 needs Alloc, Tasks { run_nested_worker(0i64) })
        let t1 = Scope.spawn(inout outer, par || -> i64 needs Alloc, Tasks { run_nested_worker(1i64) })
        let t2 = Scope.spawn(inout outer, par || -> i64 needs Alloc, Tasks { run_nested_worker(2i64) })
        let t3 = Scope.spawn(inout outer, par || -> i64 needs Alloc, Tasks { run_nested_worker(3i64) })
        let t4 = Scope.spawn(inout outer, par || -> i64 needs Alloc, Tasks { run_nested_worker(4i64) })
        let t5 = Scope.spawn(inout outer, par || -> i64 needs Alloc, Tasks { run_nested_worker(5i64) })
        let t6 = Scope.spawn(inout outer, par || -> i64 needs Alloc, Tasks { run_nested_worker(6i64) })
        let t7 = Scope.spawn(inout outer, par || -> i64 needs Alloc, Tasks { run_nested_worker(7i64) })
        nested_total = Task.join(move t0) + Task.join(move t1) + Task.join(move t2) + Task.join(move t3) +
            Task.join(move t4) + Task.join(move t5) + Task.join(move t6) + Task.join(move t7)
    }

    var expected_nested: i64 = 0i64
    for oi in 0i64..8i64 {
        var e_tbl: i64 = 0i64
        var e_arr: i64 = 0i64
        for k in 0i64..64i64 {
            e_tbl = e_tbl + ((oi + k) * 2i64 + 1i64)
            e_arr = e_arr + (k + oi)
        }
        let e_inner = (oi * 400i64) + 6i64
        expected_nested = expected_nested + e_inner + e_tbl + e_arr
    }
    assert(nested_total == expected_nested)

    // 2. Nested Scope.cancel propagation from outer scope to inner spawned task.
    let seen_cancel = Atomic.[i64].new(0i64)
    scope |outer| {
        Scope.cancel(outer)
        let t = Scope.spawn(inout outer, par || -> bool needs Tasks {
            var got_cancel = false
            scope |inner| {
                let t_in = Scope.spawn(inout inner, par || -> bool needs Tasks {
                    var child_cancel = false
                    scope |leaf| {
                        child_cancel = Scope.cancelled(leaf)
                    }
                    child_cancel
                })
                got_cancel = Task.join(move t_in)
                if got_cancel {
                    let _ = Atomic.fetch_add(in seen_cancel, 1i64, .acq_rel)
                }
            }
            got_cancel
        })
        assert(Task.join(move t))
    }
    assert(Atomic.load(in seen_cancel, .acquire) == 1i64)

    // 3. Fallible Scope.spawn error propagation + unjoined task drop cleanup (verified by ASan/LSan and atomic counter).
    let unjoined_ran = Atomic.[i64].new(0i64)
    scope |s| {
        let ok_task = Scope.spawn(inout s, par || -> i64 fails i32 {
            fallible_work(4i64)?
        })
        let err_task = Scope.spawn(inout s, par || -> i64 fails i32 {
            fallible_work(5i64)?
        })
        let _u1 = Scope.spawn(inout s, par || -> Vec[i64] needs Alloc {
            let _ = Atomic.fetch_add(in unjoined_ran, 1i64, .acq_rel)
            make_owned_vec(12i64)
        })
        let _u2 = Scope.spawn(inout s, par || -> Vec[i64] needs Alloc fails String {
            let _ = Atomic.fetch_add(in unjoined_ran, 1i64, .acq_rel)
            fallible_owned(false)?
        })
        let _u3 = Scope.spawn(inout s, par || -> Vec[i64] needs Alloc fails String {
            let _ = Atomic.fetch_add(in unjoined_ran, 1i64, .acq_rel)
            fallible_owned(true)?
        })

        let v_ok = Task.join(move ok_task) catch |e| {
            assert(e == 0i32)
            -1i64
        }
        assert(v_ok == 40i64)

        var caught_code: i32 = 0i32
        let v_err = Task.join(move err_task) catch |e| {
            caught_code = e
            -99i64
        }
        assert(caught_code == 77i32)
        assert(v_err == -99i64)
    }
    assert(Atomic.load(in unjoined_ran, .acquire) == 3i64)

    io.println("nested_mixed_ok")
}
)";

constexpr std::string_view kTlsIsolationSrc = R"(
module unified_pool_tls_isolation

import std/io as io
import std/mem as mem

fn mock_clock_a() -> u64 {
    987654321u64
}

fn mock_clock_b() -> u64 {
    424242u64
}

fn run_per_task_tls_batch(iter_base: u64) -> u64 needs Alloc, Clock {
    var ta = mem.TestingAllocator.with_capacity(32768usize, 256usize)
    var got_clock: u64 = 0u64
    with Alloc = ta, Clock = Clock.{ now_ns: mock_clock_a } {
        var v = Vec.[u64].new()
        for k in 0u64..32u64 {
            Vec.push(inout v, k + iter_base)
        }
        let msg = String.from_str("tls_worker_alloc_check")
        assert(String.len(msg) == 22usize)
        assert(Vec.len(v) == 32usize)
        got_clock = Clock.now_ns()
    }
    assert(!mem.TestingAllocator.has_leaks(in ta))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.alloc_attempts(in ta) > 0usize)
    got_clock
}

fn run_default_tls_check(k: u64) -> u64 needs Alloc, Clock {
    var v = Vec.[u64].new()
    Vec.push(inout v, k)
    Vec.push(inout v, k + 1u64)
    assert(Vec.len(v) == 2usize)
    let now = Clock.now_ns()
    assert(now > 0u64)
    assert(now != 987654321u64)
    assert(now != 424242u64)
    now
}

fn main() needs Alloc, Clock, Tasks {
    // 1. Tasks install per-task with Alloc = TestingAllocator and with Clock = mock_clock_a.
    for round in 0u64..4u64 {
        scope |s| {
            let t0 = Scope.spawn(inout s, par || -> u64 needs Alloc, Clock { run_per_task_tls_batch(round * 4u64 + 0u64) })
            let t1 = Scope.spawn(inout s, par || -> u64 needs Alloc, Clock { run_per_task_tls_batch(round * 4u64 + 1u64) })
            let t2 = Scope.spawn(inout s, par || -> u64 needs Alloc, Clock { run_per_task_tls_batch(round * 4u64 + 2u64) })
            let t3 = Scope.spawn(inout s, par || -> u64 needs Alloc, Clock { run_per_task_tls_batch(round * 4u64 + 3u64) })
            assert(Task.join(move t0) == 987654321u64)
            assert(Task.join(move t1) == 987654321u64)
            assert(Task.join(move t2) == 987654321u64)
            assert(Task.join(move t3) == 987654321u64)
        }
    }

    // 2. Outer with Clock forwards into Scope.spawn tasks and cleans up on exit.
    with Clock = Clock.{ now_ns: mock_clock_b } {
        scope |s| {
            let t0 = Scope.spawn(inout s, par || -> u64 needs Clock { Clock.now_ns() })
            let t1 = Scope.spawn(inout s, par || -> u64 needs Clock { Clock.now_ns() })
            let t2 = Scope.spawn(inout s, par || -> u64 needs Clock { Clock.now_ns() })
            let t3 = Scope.spawn(inout s, par || -> u64 needs Clock { Clock.now_ns() })
            assert(Task.join(move t0) == 424242u64)
            assert(Task.join(move t1) == 424242u64)
            assert(Task.join(move t2) == 424242u64)
            assert(Task.join(move t3) == 424242u64)
        }
    }

    // 3. Main-thread with Alloc after worker tasks verifies zero TLS interference.
    var outer_ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    with Alloc = outer_ta {
        var xs = Vec.[i64].new()
        for k in 0i64..16i64 {
            Vec.push(inout xs, k)
        }
        var acc: i64 = 0i64
        for k in 0usize..Vec.len(xs) {
            acc = acc + xs[k]
        }
        assert(acc == 120i64)
    }
    assert(!mem.TestingAllocator.has_leaks(in outer_ta))
    assert(mem.TestingAllocator.double_free_count(in outer_ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in outer_ta) == 0usize)
    assert(mem.TestingAllocator.alloc_attempts(in outer_ta) > 0usize)

    // 4. Subsequent tasks on the same reused workers must observe default Clock and default Alloc (zero TLS leak).
    for round in 0u64..16u64 {
        scope |s| {
            let t0 = Scope.spawn(inout s, par || -> u64 needs Alloc, Clock { run_default_tls_check(round * 4u64 + 0u64) })
            let t1 = Scope.spawn(inout s, par || -> u64 needs Alloc, Clock { run_default_tls_check(round * 4u64 + 1u64) })
            let t2 = Scope.spawn(inout s, par || -> u64 needs Alloc, Clock { run_default_tls_check(round * 4u64 + 2u64) })
            let t3 = Scope.spawn(inout s, par || -> u64 needs Alloc, Clock { run_default_tls_check(round * 4u64 + 3u64) })
            assert(Task.join(move t0) > 0u64)
            assert(Task.join(move t1) > 0u64)
            assert(Task.join(move t2) > 0u64)
            assert(Task.join(move t3) > 0u64)
        }
    }

    io.println("tls_isolation_ok")
}
)";

constexpr std::string_view kCrossTargetPoolSrc = R"(
module unified_pool_cross_target

import std/io as io

table Item {
    x: i64,
}

fn main() needs Alloc, Tasks {
    var items = Table.[Item].new(64usize)
    for i in 0i64..64i64 {
        let _ = Table.insert(inout items, Item.{ x: i })
    }
    Table.par_each(inout items.col.x, par |_, inout v| {
        v = v * 2i64 + 1i64
    })

    var arr = Vec.[i64].with_capacity(64usize)
    for i in 0i64..64i64 {
        Vec.push(inout arr, i)
    }
    let sl = Vec.as_mut_slice(inout arr)
    independent for inout elem in sl {
        elem = elem + 3i64
    }

    var got: i64 = 0i64
    scope |s| {
        let t0 = Scope.spawn(inout s, par || -> i64 needs Tasks {
            var c = false
            scope |inner| {
                c = Scope.cancelled(inner)
            }
            if c { 0i64 } else { 21i64 }
        })
        let t1 = Scope.spawn(inout s, par || -> i64 {
            21i64
        })
        got = Task.join(move t0) + Task.join(move t1)
    }
    assert(got == 42i64)
    io.println("cross_target_ok")
}
)";

TEST(UnifiedWorkstealingPoolTest, MultiTickSimulationReusesPersistentWorkersAcrossPrimitives)
{
    verifyProgramAcrossAllBackends(kMultiTickReuseSrc, "multitick_reuse_ok\n", "stria_pool_multitick");
}

TEST(UnifiedWorkstealingPoolTest, DeadlockFreeNestedScopesMixedPrimitivesCancelErrorsAndDrops)
{
    verifyProgramAcrossAllBackends(kNestedScopesMixedSrc, "nested_mixed_ok\n", "stria_pool_nested");
}

TEST(UnifiedWorkstealingPoolTest, TlsIsolationWithAllocAndWithClockAcrossReusedWorkers)
{
    verifyProgramAcrossAllBackends(kTlsIsolationSrc, "tls_isolation_ok\n", "stria_pool_tls");
}

TEST(UnifiedWorkstealingPoolTest, EmittedC11PassesAsanAndUbsanCleanlyOnGccAndClang)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto dir = StriaTest::makeUniqueTempDir("stria_pool_asan");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    struct Case
    {
        const char* name;
        std::string_view src;
        std::string_view expectedStdout;
    };
    const Case cases[] = {
        {"multitick", kMultiTickReuseSrc, "multitick_reuse_ok\n"},
        {"nested", kNestedScopesMixedSrc, "nested_mixed_ok\n"},
        {"tls", kTlsIsolationSrc, "tls_isolation_ok\n"},
    };

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
#endif

    for (const Case& c : cases) {
        SCOPED_TRACE(c.name);
        const auto srcPath = guard.path() / (std::string(c.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, c.src));

        const auto bootC = guard.path() / (std::string(c.name) + "_boot.c");
        const ProcResult bootEmit =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", bootC.string()});
        ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
        EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
        compileAndRunAsanUbsanC11(bootC, guard.path(), c.expectedStdout, std::string(c.name) + "_boot", compilers);

#if defined(__linux__) && defined(__x86_64__)
        const auto shC = guard.path() / (std::string(c.name) + "_sh.c");
        const ProcResult shEmit =
            runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", shC.string()});
        ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;
        EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;
        compileAndRunAsanUbsanC11(shC, guard.path(), c.expectedStdout, std::string(c.name) + "_sh", compilers);
#endif
    }
}

#if defined(__linux__) && defined(__x86_64__)
std::string disassembleSectionlessElf64Text(const std::filesystem::path& elfPath, const std::filesystem::path& tmpBin)
{
    std::string bytes;
    if (!StriaSelfHost::readFileBytes(elfPath, bytes) || bytes.size() < 64U + 56U) {
        return {};
    }
    auto readLe16 = [&](size_t off) -> uint16_t {
        return static_cast<uint16_t>(static_cast<uint8_t>(bytes[off])
                                     | (static_cast<uint16_t>(static_cast<uint8_t>(bytes[off + 1U])) << 8U));
    };
    auto readLe32 = [&](size_t off) -> uint32_t {
        return static_cast<uint32_t>(static_cast<uint8_t>(bytes[off]))
            | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 1U])) << 8U)
            | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 2U])) << 16U)
            | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 3U])) << 24U);
    };
    auto readLe64 = [&](size_t off) -> uint64_t {
        return static_cast<uint64_t>(readLe32(off)) | (static_cast<uint64_t>(readLe32(off + 4U)) << 32U);
    };
    const uint64_t phoff = readLe64(32U);
    const uint16_t phentsize = readLe16(54U);
    const uint16_t phnum = readLe16(56U);
    if (phentsize < 40U || phoff > bytes.size() || static_cast<uint64_t>(phnum) * phentsize > bytes.size() - phoff) {
        return {};
    }
    std::string textBytes;
    for (uint16_t pi = 0U; pi < phnum; ++pi) {
        const size_t base = static_cast<size_t>(phoff) + (static_cast<size_t>(pi) * phentsize);
        const uint32_t pType = readLe32(base);
        const uint32_t pFlags = readLe32(base + 4U);
        if (pType == 1U && (pFlags & 1U) != 0U) {
            const uint64_t pOffset = readLe64(base + 8U);
            const uint64_t pFilesz = readLe64(base + 32U);
            if (pOffset > bytes.size() || pFilesz > bytes.size() - pOffset) {
                return {};
            }
            textBytes = bytes.substr(static_cast<size_t>(pOffset), static_cast<size_t>(pFilesz));
            break;
        }
    }
    if (textBytes.empty()) {
        return {};
    }
    {
        std::ofstream out(tmpBin, std::ios::binary);
        out.write(textBytes.data(), static_cast<std::streamsize>(textBytes.size()));
        if (!out.good()) {
            return {};
        }
    }
    const ProcResult dis =
        runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", tmpBin.string()});
    if (dis.exitCode != 0) {
        return {};
    }
    std::string lower = dis.stdoutText;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return lower;
}
#endif

constexpr std::string_view kThreadSpawnTlsReclaimSrc = R"(
module unified_pool_thread_tls_reclaim

import std/io as io

fn main() needs Alloc, Tasks, Threads {
    // Spawn and join 80 sequential dedicated threads (exceeding the 64-slot native TLS table).
    var total: i64 = 0i64
    for i in 0i64..80i64 {
        let h = Thread.spawn(own || -> i64 needs Tasks {
            var res: i64 = 0i64
            scope |s| {
                assert(!Scope.cancelled(s))
                let t = Scope.spawn(inout s, par || -> i64 {
                    i + 1i64
                })
                res = Task.join(move t)
            }
            res
        })
        total = total + JoinHandle.join(move h)
    }
    assert(total == 3240i64)
    io.println("thread_tls_reclaim_ok")
}
)";

TEST(UnifiedWorkstealingPoolTest, SequentialThreadSpawnReclaimsNativeTlsSlots)
{
    verifyProgramAcrossAllBackends(kThreadSpawnTlsReclaimSrc, "thread_tls_reclaim_ok\n", "stria_pool_tls_reclaim");
}

TEST(UnifiedWorkstealingPoolTest, SevenTargetCheckMatrixAndFreeBsdNativeFallback)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    const auto dir = StriaTest::makeUniqueTempDir("stria_pool_targets");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "cross_target.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kCrossTargetPoolSrc));

    // 1. Bootstrap 7-target check matrix.
    for (const char* triple : kSevenTargets) {
        SCOPED_TRACE(std::string("bootstrap-check:") + triple);
        const ProcResult res = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", "--target", triple, srcPath.string()});
        EXPECT_EQ(res.exitCode, 0) << triple << ":\n" << res.stderrText << "\n" << res.stdoutText;
        EXPECT_TRUE(res.stderrText.empty()) << triple << ":\n" << res.stderrText;
    }

#if defined(__linux__) && defined(__x86_64__)
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    // 2. Self-hosted 7-target check matrix.
    for (const char* triple : kSevenTargets) {
        SCOPED_TRACE(std::string("selfhost-check:") + triple);
        const ProcResult res = runCommand({selfHost->native.string(), "check", "--target", triple, srcPath.string()});
        EXPECT_EQ(res.exitCode, 0) << triple << ":\n" << res.stderrText << "\n" << res.stdoutText;
        EXPECT_TRUE(res.stderrText.empty()) << triple << ":\n" << res.stderrText;
    }

    // 3. FreeBSD native fallback: emits valid FreeBSD ELF64 with zero Linux clone (0x50f00 / 0xd0f00) or lock xadd.
    const auto freebsdBin = guard.path() / "cross_freebsd_elf";
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult fbBuild = runCommand({selfHost->native.string(), "build-native", "--target=x86_64-freebsd-elf",
                                               srcPath.string(), "-o", freebsdBin.string()});
        ASSERT_EQ(fbBuild.exitCode, 0) << fbBuild.stderrText;
        EXPECT_TRUE(fbBuild.stderrText.empty()) << fbBuild.stderrText;
    }
    std::string fbBytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(freebsdBin, fbBytes));
    ASSERT_GE(fbBytes.size(), 64U);
    EXPECT_EQ(static_cast<uint8_t>(fbBytes[0]), 0x7FU);
    EXPECT_EQ(static_cast<uint8_t>(fbBytes[1]), 'E');
    EXPECT_EQ(static_cast<uint8_t>(fbBytes[2]), 'L');
    EXPECT_EQ(static_cast<uint8_t>(fbBytes[3]), 'F');
    EXPECT_EQ(static_cast<uint8_t>(fbBytes[7]), 9U); // ELFOSABI_FREEBSD

    // 4. Tiny hello-world native ELF64 stays <= 16384 B and emits zero worker pool code.
    const auto helloSrc = guard.path() / "hello.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(helloSrc,
                                         "module tiny_hello\nimport std/io as io\nfn main() { io.println(\"hi\") }\n"));
    const auto helloBin = guard.path() / "hello_native";
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult helloBuild =
            runCommand({selfHost->native.string(), "build-native", helloSrc.string(), "-o", helloBin.string()});
        ASSERT_EQ(helloBuild.exitCode, 0) << helloBuild.stderrText;
        EXPECT_TRUE(helloBuild.stderrText.empty()) << helloBuild.stderrText;
    }
    const auto helloSize = std::filesystem::file_size(helloBin);
    EXPECT_LE(helloSize, 16384U) << "hello-world native ELF64 exceeded 16 KiB budget: " << helloSize;
    const ProcResult helloRun = runCommand({helloBin.string()});
    EXPECT_EQ(helloRun.exitCode, 0) << helloRun.stderrText;
    EXPECT_TRUE(helloRun.stderrText.empty()) << helloRun.stderrText;
    EXPECT_EQ(helloRun.stdoutText, "hi\n");

    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string fbDis = disassembleSectionlessElf64Text(freebsdBin, guard.path() / "freebsd_text.bin");
        ASSERT_FALSE(fbDis.empty()) << "failed to disassemble FreeBSD PT_LOAD executable segment";
        EXPECT_NE(fbDis.find("syscall"), std::string::npos) << "expected syscall baseline in FreeBSD disassembly";
        EXPECT_EQ(fbDis.find("0x50f00"), std::string::npos)
            << "FreeBSD binary must not contain Linux CLONE_THREAD flags";
        EXPECT_EQ(fbDis.find("0xd0f00"), std::string::npos)
            << "FreeBSD binary must not contain Linux CLONE_THREAD | CLONE_SETTLS flags";
        EXPECT_EQ(fbDis.find("lock xadd"), std::string::npos)
            << "FreeBSD binary must fall back serially without Linux pool";

        const std::string helloDis = disassembleSectionlessElf64Text(helloBin, guard.path() / "hello_text.bin");
        ASSERT_FALSE(helloDis.empty()) << "failed to disassemble hello-world PT_LOAD executable segment";
        EXPECT_NE(helloDis.find("syscall"), std::string::npos) << "expected syscall baseline in hello disassembly";
        EXPECT_EQ(helloDis.find("0x50f00"), std::string::npos)
            << "hello-world binary must not emit Linux worker pool clone";
        EXPECT_EQ(helloDis.find("0xd0f00"), std::string::npos)
            << "hello-world binary must not emit Linux worker pool clone with CLONE_SETTLS";
        EXPECT_EQ(helloDis.find("lock xadd"), std::string::npos)
            << "hello-world binary must not emit parallel work-stealing runtime";
    }
#endif
}

#if defined(__linux__) && defined(__x86_64__)
constexpr std::string_view kPoolSighupSrc = R"(
module unified_pool_sighup_mask

import std/io as io
import std/os/linux as linux
import std/os/signals as signals

table Row {
    v: i64,
}

fn main() needs Alloc, Tasks {
    // Warm up the persistent pool via both Scope.spawn and Table.par_each so worker threads are parked and idle.
    scope |s| {
        let t1 = Scope.spawn(inout s, par || -> i64 { 21i64 })
        let t2 = Scope.spawn(inout s, par || -> i64 { 21i64 })
        assert(Task.join(move t1) + Task.join(move t2) == 42i64)
    }
    var rows = Table.[Row].new(64usize)
    for i in 0i64..64i64 {
        let _ = Table.insert(inout rows, Row.{ v: i })
    }
    Table.par_each(inout rows.col.v, par |_, inout x| {
        x = x + 1i64
    })
    var sum: i64 = 0i64
    Table.each(in rows.col.v, |_, in x| {
        sum = sum + x
    })
    assert(sum == 2080i64)

    // Block SIGHUP on the main thread and verify process-directed SIGHUP reaches signalfd instead of killing an idle worker.
    var watcher = signals.SignalWatcher.watch(signals.bit(signals.SIGHUP)) catch |e| {
        assert(e == 0)
        assert(false)
        signals.SignalWatcher.{ sfd: -1, mask: 0u64 }
    }
    let pid = linux.getpid()
    for _ in 0..8 {
        assert(linux.kill(pid, signals.SIGHUP) == 0)
        match signals.SignalWatcher.poll_signal(inout watcher) {
            .Some(sig) => assert(sig == signals.SIGHUP),
            .None => assert(false),
        }
    }
    signals.SignalWatcher.close(inout watcher)
    io.println("pool_sighup_ok")
}
)";

TEST(UnifiedWorkstealingPoolTest, PersistentPoolWorkersDoNotStealMainThreadSighup)
{
    verifyProgramAcrossAllBackends(kPoolSighupSrc, "pool_sighup_ok\n", "stria_pool_sighup");
}
#endif

constexpr std::string_view kTestOnlyPoolLambdaSrc = R"(
module unified_pool_test_only_lambda

import std/io as io

table Item {
    v: i64,
}

fn main() {
    io.println("no_pool_ok")
}

test "test-only lambdas using pool primitives must not pull pool into non-test C11" {
    let run_spawn = |base: i64| -> i64 needs Alloc, Tasks {
        var total: i64 = 0i64
        scope |s| {
            let t = Scope.spawn(inout s, par || -> i64 { base + 7i64 })
            total = Task.join(move t)
        }
        var items = Table.[Item].new(8usize)
        for i in 0i64..8i64 {
            let _ = Table.insert(inout items, Item.{ v: i })
        }
        Table.par_each(inout items.col.v, par |_, inout x| {
            x = x + 1i64
        })
        total
    }
    assert(run_spawn(5i64) == 12i64)
}
)";

TEST(UnifiedWorkstealingPoolTest, TestOnlyPoolLambdasCompileCleanlyWithoutEmittingPool)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    const auto dir = StriaTest::makeUniqueTempDir("stria_test_only_pool_lam");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kTestOnlyPoolLambdaSrc));

    auto checkEmitAndRun = [&](const std::string& compilerBin, const std::string& tag) {
        SCOPED_TRACE(tag);
        const auto cPath = guard.path() / (tag + ".c");
        const ProcResult emitRes = runCommand({compilerBin, "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

        std::string cCode;
        ASSERT_TRUE(StriaSelfHost::readFileBytes(cPath, cCode));
        EXPECT_EQ(cCode.find("stria_tasks_pool"), std::string::npos) << tag << " must not emit stria_tasks_pool";
        EXPECT_EQ(cCode.find("#include <windows.h>"), std::string::npos) << tag << " must not include <windows.h>";

        compileAndRunStrictC11(cPath, guard.path(), "no_pool_ok\n", tag, compilers);
    };

    checkEmitAndRun(STRIA_BOOTSTRAP_BIN_PATH, "bootstrap");

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    checkEmitAndRun(selfHost->native.string(), "selfhost");
#endif
}

} // namespace UnifiedWorkstealingPoolDetail
