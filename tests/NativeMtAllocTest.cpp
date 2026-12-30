// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include <gtest/gtest.h>

#if defined(__linux__) && defined(__x86_64__)
#include "TestHelpers.h"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace NativeMtAllocDetail {

using StriaTest::EnvOverride;
using StriaTest::ProcResult;
using StriaTest::runCommandWithEnv;

void buildAndRunNativeProgram(std::string_view src, std::string_view expectedStdout, const char* prefix,
                              const std::vector<std::string>& extraBuildArgs = {})
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    const auto binPath = guard.path() / "prog_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    std::vector<std::string> buildArgs = {
        selfHost->native.string(), "build-native", srcPath.string(), "-o", binPath.string(),
    };
    for (const auto& arg : extraBuildArgs) {
        buildArgs.push_back(arg);
    }

    const std::vector<EnvOverride> buildEnv = {
        {"STRIA_STD_DIR", stdDir.string()},
        {"STRIA_NO_CACHE", std::string("1")},
        {"PATH", std::string("")},
    };
    const ProcResult buildRes = runCommandWithEnv(buildArgs, buildEnv);
    ASSERT_EQ(buildRes.exitCode, 0) << "build stderr:\n" << buildRes.stderrText;
    EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

    const std::vector<EnvOverride> runEnv = {
        {"STRIA_STD_DIR", stdDir.string()},
    };
    const ProcResult runRes = runCommandWithEnv({binPath.string()}, runEnv);
    EXPECT_EQ(runRes.exitCode, 0) << "run stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, expectedStdout);
}

constexpr std::string_view kScopeSpawnStressSrc = R"STRIA(
module mt_alloc_scope_stress

import std/io as io

fn worker_alloc_stress(wid: u64) -> Vec[u64] needs Alloc {
    var total_sum: u64 = 0u64
    for round in 0u64..400u64 {
        // Exercise small classes (32..2048 B) with growth and realloc.
        var v_small = Vec.[u64].new()
        let n_small = 1u64 + ((round + wid) % 64u64)
        for k in 0u64..n_small {
            Vec.push(inout v_small, (wid * 1000003u64) +% (round * 97u64) +% k)
        }
        var s = String.new()
        for k in 0u64..12u64 {
            String.push_str(inout s, "stria_tcache_")
        }
        assert(String.len(s) == 156usize)
        for k in 0usize..Vec.len(v_small) {
            total_sum = total_sum +% v_small[k]
        }
        // Exercise medium and large classes (2048..8192 B) periodically.
        if (round % 20u64) == 0u64 {
            var v_big = Vec.[u64].with_capacity(512usize)
            for k in 0u64..512u64 {
                Vec.push(inout v_big, wid +% k)
            }
            total_sum = total_sum +% v_big[0usize] +% v_big[511usize]
        }
    }

    // Return a heap Vec to the parent thread to exercise cross-thread free.
    var out = Vec.[u64].with_capacity(128usize)
    Vec.push(inout out, total_sum)
    for k in 1u64..128u64 {
        Vec.push(inout out, (wid * 65537u64) +% k)
    }
    out
}

fn expected_worker_sum(wid: u64) -> u64 {
    var total_sum: u64 = 0u64
    for round in 0u64..400u64 {
        let n_small = 1u64 + ((round + wid) % 64u64)
        for k in 0u64..n_small {
            total_sum = total_sum +% ((wid * 1000003u64) +% (round * 97u64) +% k)
        }
        if (round % 20u64) == 0u64 {
            total_sum = total_sum +% wid +% (wid +% 511u64)
        }
    }
    total_sum
}

fn verify_and_consume(v: Vec[u64], wid: u64) {
    assert(Vec.len(v) == 128usize)
    assert(v[0usize] == expected_worker_sum(wid))
    for k in 1u64..128u64 {
        assert(v[usize.trunc(k)] == ((wid * 65537u64) +% k))
    }
}

fn main() needs Alloc, Tasks {
    for iter in 0u64..4u64 {
        let base = iter * 8u64
        scope |s| {
            let t0 = Scope.spawn(inout s, par || -> Vec[u64] needs Alloc { worker_alloc_stress(base + 0u64) })
            let t1 = Scope.spawn(inout s, par || -> Vec[u64] needs Alloc { worker_alloc_stress(base + 1u64) })
            let t2 = Scope.spawn(inout s, par || -> Vec[u64] needs Alloc { worker_alloc_stress(base + 2u64) })
            let t3 = Scope.spawn(inout s, par || -> Vec[u64] needs Alloc { worker_alloc_stress(base + 3u64) })
            let t4 = Scope.spawn(inout s, par || -> Vec[u64] needs Alloc { worker_alloc_stress(base + 4u64) })
            let t5 = Scope.spawn(inout s, par || -> Vec[u64] needs Alloc { worker_alloc_stress(base + 5u64) })
            let t6 = Scope.spawn(inout s, par || -> Vec[u64] needs Alloc { worker_alloc_stress(base + 6u64) })
            let t7 = Scope.spawn(inout s, par || -> Vec[u64] needs Alloc { worker_alloc_stress(base + 7u64) })

            verify_and_consume(Task.join(move t0), base + 0u64)
            verify_and_consume(Task.join(move t1), base + 1u64)
            verify_and_consume(Task.join(move t2), base + 2u64)
            verify_and_consume(Task.join(move t3), base + 3u64)
            verify_and_consume(Task.join(move t4), base + 4u64)
            verify_and_consume(Task.join(move t5), base + 5u64)
            verify_and_consume(Task.join(move t6), base + 6u64)
            verify_and_consume(Task.join(move t7), base + 7u64)
        }
    }
    io.println("scope_stress_ok")
}
)STRIA";

constexpr std::string_view kSequentialThreadsSrc = R"STRIA(
module mt_alloc_seq_threads

import std/io as io
import std/sync/arc as arc
import std/sync/thread as thread

fn make_slab_vec(n_cap: usize, val: u64) -> Vec[u64] needs Alloc {
    var v = Vec.[u64].with_capacity(n_cap)
    Vec.push(inout v, val)
    v
}

fn thread_alloc_cycle(tid_num: u64) -> Vec[u64] needs Alloc {
    var acc: u64 = 0u64
    // Exercise all 7 small classes (32, 64, 128, 256, 512, 1024, 2048 B with 16 B header).
    for r in 0u64..24u64 {
        let v0 = make_slab_vec(2usize, tid_num +% r)
        let v1 = make_slab_vec(6usize, tid_num +% r +% 1u64)
        let v2 = make_slab_vec(14usize, tid_num +% r +% 2u64)
        let v3 = make_slab_vec(30usize, tid_num +% r +% 3u64)
        let v4 = make_slab_vec(62usize, tid_num +% r +% 4u64)
        let v5 = make_slab_vec(126usize, tid_num +% r +% 5u64)
        let v6 = make_slab_vec(254usize, tid_num +% r +% 6u64)
        acc = acc +% v0[0usize] +% v1[0usize] +% v2[0usize] +% v3[0usize] +% v4[0usize] +% v5[0usize] +% v6[0usize]
    }
    // Retain 80 class-0 blocks (> cap 64) and 12 class-6 blocks (> cap 8), then drop together
    // so mid-thread per-class half-list flushes run before thread exit.
    {
        var keep0 = Vec.[Vec[u64]].with_capacity(80usize)
        for k in 0u64..80u64 {
            Vec.push(inout keep0, make_slab_vec(2usize, tid_num +% k))
        }
        var keep6 = Vec.[Vec[u64]].with_capacity(12usize)
        for k in 0u64..12u64 {
            Vec.push(inout keep6, make_slab_vec(254usize, tid_num +% (k * 3u64)))
        }
        acc = acc +% keep0[0usize][0usize] +% keep0[79usize][0usize] +% keep6[0usize][0usize] +% keep6[11usize][0usize]
    }
    var ret = Vec.[u64].with_capacity(16usize)
    Vec.push(inout ret, tid_num)
    Vec.push(inout ret, acc)
    ret
}

fn expected_cycle_acc(tid_num: u64) -> u64 {
    var acc: u64 = 0u64
    for r in 0u64..24u64 {
        let base = tid_num +% r
        acc = acc +% base +% (base +% 1u64) +% (base +% 2u64) +% (base +% 3u64) +% (base +% 4u64) +% (base +% 5u64) +%
            (base +% 6u64)
    }
    acc = acc +% tid_num +% (tid_num +% 79u64) +% tid_num +% (tid_num +% 33u64)
    acc
}

fn main() needs Alloc, Threads {
    // 1. Spawn and join 100 sequential threads (> 64 tcache slots) to verify slot reclamation.
    for idx in 0u64..100u64 {
        let id = idx
        let h = Thread.spawn(own || -> Vec[u64] needs Alloc {
            thread_alloc_cycle(id)
        })
        let res = JoinHandle.join(move h)
        assert(Vec.len(res) == 2usize)
        assert(res[0usize] == idx)
        assert(res[1usize] == expected_cycle_acc(idx))
    }

    // 2. Synchronize 72 concurrent threads (> 64 tcache slots) at an arrival barrier so all 64 slots
    // are occupied simultaneously and overflow threads exercise the global lock fallback path.
    let arrived = arc.Arc.[Atomic[u32]].new(Atomic.new(0u32))
    var handles = Vec.[JoinHandle[Vec[u64]]].with_capacity(72usize)
    for idx in 0u64..72u64 {
        let id = 1000u64 + idx
        let b = arc.Arc.clone(in arrived)
        Vec.push(inout handles, Thread.spawn(own || -> Vec[u64] needs Alloc {
            let anchor = make_slab_vec(6usize, id)
            let _ = arc.Arc.with_ref.[u32](in b, |in a| Atomic.fetch_add(in a, 1u32, .acq_rel))
            loop {
                let n = arc.Arc.with_ref.[u32](in b, |in a| Atomic.load(in a, .acquire))
                if n >= 72u32 {
                    break
                }
                thread.yield_now()
            }
            let out = thread_alloc_cycle(id)
            assert(anchor[0usize] == id)
            out
        }))
    }
    var joined: u64 = 0u64
    var idx_rev: u64 = 72u64
    loop {
        match Vec.pop(inout handles) {
            .Some(h) => {
                idx_rev = idx_rev - 1u64
                let expected_id = 1000u64 + idx_rev
                let res = JoinHandle.join(move h)
                assert(Vec.len(res) == 2usize)
                assert(res[0usize] == expected_id)
                assert(res[1usize] == expected_cycle_acc(expected_id))
                joined = joined + 1u64
            }
            .None => {
                break
            }
        }
    }
    assert(joined == 72u64)
    io.println("seq_threads_ok")
}
)STRIA";

constexpr std::string_view kDynamicScopeAndThreadsSrc = R"STRIA(
module mt_alloc_dyn_elf

import std/io as io
import std/sync/arc as arc
import std/sync/thread as thread

fn make_dyn_vec(n_cap: usize, val: u64) -> Vec[u64] needs Alloc {
    var v = Vec.[u64].with_capacity(n_cap)
    Vec.push(inout v, val)
    v
}

fn dyn_work(seed: u64) -> u64 needs Alloc {
    var acc: u64 = 0u64
    for r in 0u64..80u64 {
        var v = Vec.[u64].new()
        let count = 4u64 + ((seed + r) % 48u64)
        for k in 0u64..count {
            Vec.push(inout v, seed +% r +% k)
        }
        acc = acc +% v[0usize] +% v[Vec.len(v) - 1usize]
    }
    acc
}

fn expected_dyn_work(seed: u64) -> u64 {
    var acc: u64 = 0u64
    for r in 0u64..80u64 {
        let count = 4u64 + ((seed + r) % 48u64)
        acc = acc +% (seed +% r) +% (seed +% r +% (count - 1u64))
    }
    acc
}

fn main() needs Alloc, Tasks, Threads {
    // 1. Dynamic ELF64 8-task Scope.spawn stress (NPTL %fs:0 + tcache_get_dyn).
    scope |s| {
        let t0 = Scope.spawn(inout s, par || -> u64 needs Alloc { dyn_work(0u64) })
        let t1 = Scope.spawn(inout s, par || -> u64 needs Alloc { dyn_work(1u64) })
        let t2 = Scope.spawn(inout s, par || -> u64 needs Alloc { dyn_work(2u64) })
        let t3 = Scope.spawn(inout s, par || -> u64 needs Alloc { dyn_work(3u64) })
        let t4 = Scope.spawn(inout s, par || -> u64 needs Alloc { dyn_work(4u64) })
        let t5 = Scope.spawn(inout s, par || -> u64 needs Alloc { dyn_work(5u64) })
        let t6 = Scope.spawn(inout s, par || -> u64 needs Alloc { dyn_work(6u64) })
        let t7 = Scope.spawn(inout s, par || -> u64 needs Alloc { dyn_work(7u64) })
        assert(Task.join(move t0) == expected_dyn_work(0u64))
        assert(Task.join(move t1) == expected_dyn_work(1u64))
        assert(Task.join(move t2) == expected_dyn_work(2u64))
        assert(Task.join(move t3) == expected_dyn_work(3u64))
        assert(Task.join(move t4) == expected_dyn_work(4u64))
        assert(Task.join(move t5) == expected_dyn_work(5u64))
        assert(Task.join(move t6) == expected_dyn_work(6u64))
        assert(Task.join(move t7) == expected_dyn_work(7u64))
    }

    // 2. Dynamic ELF64 100 sequential pthread Thread.spawn rounds (> 64 slots).
    for idx in 0u64..100u64 {
        let seed = 100u64 + idx
        let h = Thread.spawn(own || -> u64 needs Alloc {
            dyn_work(seed)
        })
        assert(JoinHandle.join(move h) == expected_dyn_work(seed))
    }

    // 3. Synchronize 72 dynamic pthreads (> 64 slots) after an initial heap allocation so all 64
    // dynamic tcache slots are claimed simultaneously and overflow threads use the global fallback.
    let arrived = arc.Arc.[Atomic[u32]].new(Atomic.new(0u32))
    var handles = Vec.[JoinHandle[u64]].with_capacity(72usize)
    for idx in 0u64..72u64 {
        let seed = 500u64 + idx
        let b = arc.Arc.clone(in arrived)
        Vec.push(inout handles, Thread.spawn(own || -> u64 needs Alloc {
            let anchor = make_dyn_vec(6usize, seed)
            let _ = arc.Arc.with_ref.[u32](in b, |in a| Atomic.fetch_add(in a, 1u32, .acq_rel))
            loop {
                let n = arc.Arc.with_ref.[u32](in b, |in a| Atomic.load(in a, .acquire))
                if n >= 72u32 {
                    break
                }
                thread.yield_now()
            }
            let out = dyn_work(seed)
            assert(anchor[0usize] == seed)
            out
        }))
    }
    var joined: u64 = 0u64
    var idx_rev: u64 = 72u64
    loop {
        match Vec.pop(inout handles) {
            .Some(h) => {
                idx_rev = idx_rev - 1u64
                assert(JoinHandle.join(move h) == expected_dyn_work(500u64 + idx_rev))
                joined = joined + 1u64
            }
            .None => {
                break
            }
        }
    }
    assert(joined == 72u64)
    io.println("dyn_mt_alloc_ok")
}
)STRIA";

constexpr std::string_view kWithAllocIsolationSrc = R"STRIA(
module mt_alloc_with_alloc_isolation

import std/io as io
import std/mem as mem
import std/sync/arc as arc

fn custom_alloc_task(seed: u64) -> u64 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    var sum: u64 = 0u64
    with Alloc = ta {
        var v = Vec.[u64].new()
        for k in 0u64..64u64 {
            Vec.push(inout v, seed +% k)
        }
        var s = String.from_str("custom_hook_active")
        String.push_str(inout s, "_verified")
        assert(String.len(s) == 27usize)
        for k in 0usize..Vec.len(v) {
            sum = sum +% v[k]
        }
    }
    assert(mem.TestingAllocator.alloc_attempts(in ta) > 0usize)
    assert(!mem.TestingAllocator.has_leaks(in ta))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    sum
}

fn expected_custom_alloc(seed: u64) -> u64 {
    var sum: u64 = 0u64
    for k in 0u64..64u64 {
        sum = sum +% (seed +% k)
    }
    sum
}

fn default_heap_task(seed: u64) -> u64 needs Alloc {
    var acc: u64 = 0u64
    for r in 0u64..200u64 {
        var v = Vec.[u64].new()
        for k in 0u64..24u64 {
            Vec.push(inout v, seed +% r +% k)
        }
        acc = acc +% v[0usize] +% v[23usize]
    }
    acc
}

fn expected_default_heap(seed: u64) -> u64 {
    var acc: u64 = 0u64
    for r in 0u64..200u64 {
        acc = acc +% (seed +% r) +% (seed +% r +% 23u64)
    }
    acc
}

fn main() needs Alloc, Tasks, Threads {
    let stop = arc.Arc.[Atomic[u32]].new(Atomic.new(0u32))
    let stop_bg = arc.Arc.clone(in stop)
    let bg = Thread.spawn(own || -> u64 needs Alloc {
        var n: u64 = 0u64
        loop {
            var v = Vec.[u64].new()
            for k in 0u64..16u64 {
                Vec.push(inout v, k)
            }
            n = n + 1u64
            let done = arc.Arc.with_ref.[u32](in stop_bg, |in a| Atomic.load(in a, .acquire))
            if (done != 0u32) and (n >= 32u64) {
                break
            }
        }
        n
    })

    for round in 0u64..4u64 {
        let base = round * 100u64
        scope |s| {
            let t0 = Scope.spawn(inout s, par || -> u64 needs Alloc { custom_alloc_task(base + 1u64) })
            let t1 = Scope.spawn(inout s, par || -> u64 needs Alloc { default_heap_task(base + 2u64) })
            let t2 = Scope.spawn(inout s, par || -> u64 needs Alloc { custom_alloc_task(base + 3u64) })
            let t3 = Scope.spawn(inout s, par || -> u64 needs Alloc { default_heap_task(base + 4u64) })
            let t4 = Scope.spawn(inout s, par || -> u64 needs Alloc { custom_alloc_task(base + 5u64) })
            let t5 = Scope.spawn(inout s, par || -> u64 needs Alloc { default_heap_task(base + 6u64) })
            let t6 = Scope.spawn(inout s, par || -> u64 needs Alloc { custom_alloc_task(base + 7u64) })
            let t7 = Scope.spawn(inout s, par || -> u64 needs Alloc { default_heap_task(base + 8u64) })
            assert(Task.join(move t0) == expected_custom_alloc(base + 1u64))
            assert(Task.join(move t1) == expected_default_heap(base + 2u64))
            assert(Task.join(move t2) == expected_custom_alloc(base + 3u64))
            assert(Task.join(move t3) == expected_default_heap(base + 4u64))
            assert(Task.join(move t4) == expected_custom_alloc(base + 5u64))
            assert(Task.join(move t5) == expected_default_heap(base + 6u64))
            assert(Task.join(move t6) == expected_custom_alloc(base + 7u64))
            assert(Task.join(move t7) == expected_default_heap(base + 8u64))
        }
    }

    // Main thread with Alloc while background thread runs on tcache.
    var main_ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    with Alloc = main_ta {
        var xs = Vec.[u64].new()
        for k in 0u64..128u64 {
            Vec.push(inout xs, k)
        }
        assert(Vec.len(xs) == 128usize)
    }
    assert(mem.TestingAllocator.alloc_attempts(in main_ta) > 0usize)
    assert(!mem.TestingAllocator.has_leaks(in main_ta))
    assert(mem.TestingAllocator.double_free_count(in main_ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in main_ta) == 0usize)

    let _ = arc.Arc.with_ref.[()](in stop, |in a| Atomic.store(in a, 1u32, .release))
    assert(JoinHandle.join(move bg) >= 32u64)
    io.println("with_alloc_iso_ok")
}
)STRIA";

constexpr std::string_view kTryPushMtSrc = R"STRIA(
module mt_alloc_try_push

import std/io as io
import std/mem as mem

fn try_push_worker(wid: u64) -> u64 needs Alloc {
    var total: u64 = 0u64
    for r in 0u64..200u64 {
        var v = Vec.[u64].new()
        let count = 1u64 + ((wid + r) % 96u64)
        for k in 0u64..count {
            assert(Vec.try_push(inout v, wid +% r +% k))
        }
        assert(Vec.len(v) == usize.trunc(count))
        total = total +% v[0usize] +% v[Vec.len(v) - 1usize]
    }
    total
}

fn expected_try_push(wid: u64) -> u64 {
    var total: u64 = 0u64
    for r in 0u64..200u64 {
        let count = 1u64 + ((wid + r) % 96u64)
        total = total +% (wid +% r) +% (wid +% r +% (count - 1u64))
    }
    total
}

fn try_push_oom_task() -> u64 needs Alloc {
    var oom_rounds: u64 = 0u64
    for _ in 0u64..16u64 {
        var tiny = mem.TestingAllocator.with_capacity(128usize, 8usize)
        var oom_seen = false
        with Alloc = tiny {
            var v = Vec.[u64].new()
            for k in 0u64..128u64 {
                if !Vec.try_push(inout v, k) {
                    oom_seen = true
                    break
                }
            }
        }
        assert(oom_seen)
        assert(!mem.TestingAllocator.has_leaks(in tiny))
        assert(mem.TestingAllocator.double_free_count(in tiny) == 0usize)
        assert(mem.TestingAllocator.invalid_free_count(in tiny) == 0usize)
        oom_rounds = oom_rounds + 1u64
    }
    oom_rounds
}

fn main() needs Alloc, Tasks {
    // Run concurrent default-heap try_push workers alongside bounded with Alloc OOM tasks.
    scope |s| {
        let t0 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_worker(0u64) })
        let t1 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_worker(1u64) })
        let t2 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_worker(2u64) })
        let t3 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_worker(3u64) })
        let t4 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_worker(4u64) })
        let t5 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_worker(5u64) })
        let t6 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_worker(6u64) })
        let t7 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_worker(7u64) })
        let t_oom0 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_oom_task() })
        let t_oom1 = Scope.spawn(inout s, par || -> u64 needs Alloc { try_push_oom_task() })
        assert(Task.join(move t0) == expected_try_push(0u64))
        assert(Task.join(move t1) == expected_try_push(1u64))
        assert(Task.join(move t2) == expected_try_push(2u64))
        assert(Task.join(move t3) == expected_try_push(3u64))
        assert(Task.join(move t4) == expected_try_push(4u64))
        assert(Task.join(move t5) == expected_try_push(5u64))
        assert(Task.join(move t6) == expected_try_push(6u64))
        assert(Task.join(move t7) == expected_try_push(7u64))
        assert(Task.join(move t_oom0) == 16u64)
        assert(Task.join(move t_oom1) == 16u64)
    }
    io.println("try_push_mt_ok")
}
)STRIA";

TEST(NativeMtAllocTest, StaticScopeSpawnStressAndCrossThreadFree)
{
    buildAndRunNativeProgram(kScopeSpawnStressSrc, "scope_stress_ok\n", "stria_mt_alloc_scope");
}

TEST(NativeMtAllocTest, StaticSequentialHundredThreadsSlotReuse)
{
    buildAndRunNativeProgram(kSequentialThreadsSrc, "seq_threads_ok\n", "stria_mt_alloc_threads");
}

TEST(NativeMtAllocTest, DynamicElfScopeAndHundredThreadStress)
{
    buildAndRunNativeProgram(kDynamicScopeAndThreadsSrc, "dyn_mt_alloc_ok\n", "stria_mt_alloc_dyn", {"--link", "c"});
}

TEST(NativeMtAllocTest, MultiThreadedWithAllocIsolation)
{
    buildAndRunNativeProgram(kWithAllocIsolationSrc, "with_alloc_iso_ok\n", "stria_mt_alloc_with_alloc");
}

TEST(NativeMtAllocTest, MultiThreadedTryPushTryAlloc)
{
    buildAndRunNativeProgram(kTryPushMtSrc, "try_push_mt_ok\n", "stria_mt_alloc_try_push");
}

} // namespace NativeMtAllocDetail

#endif // defined(__linux__) && defined(__x86_64__)
