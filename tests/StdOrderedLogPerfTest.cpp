// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>

namespace StdOrderedLogPerfDetail {

using StriaSelfHost::buildStandaloneProgram;
using StriaTest::ProcResult;
using StriaTest::runCommand;

constexpr const char* kStdSubmodules[] = {
    "collections/bit_flags.stria",
    "collections/small_vec.stria",
    "collections/stable_vec.stria",
    "collections/binary_heap.stria",
    "collections/btree_map.stria",
    "collections/btree_set.stria",
    "log.stria",
    "perf.stria",
};

constexpr std::string_view kCombinedUserProgram = R"stria(
module main

import std/collections/bit_flags as bit_flags
import std/collections/small_vec as small_vec
import std/collections/binary_heap as binary_heap
import std/collections/btree_map as btree_map
import std/collections/btree_set as btree_set
import std/log as log
import std/perf as perf

fn main() -> i32 needs Alloc, Clock {
    // BitFlags operations.
    let f_read = bit_flags.BitFlags.from_bits(1u64 << 0u32)
    let f_write = bit_flags.BitFlags.from_bits(1u64 << 1u32)
    let f_exec = bit_flags.BitFlags.from_bits(1u64 << 2u32)
    var perms = bit_flags.BitFlags.empty()
    bit_flags.BitFlags.insert(inout perms, f_read)
    bit_flags.BitFlags.insert(inout perms, f_write)
    assert(bit_flags.BitFlags.has(perms, f_read))
    assert(bit_flags.BitFlags.contains(perms, f_write))
    assert(!bit_flags.BitFlags.has(perms, f_exec))
    assert(bit_flags.BitFlags.count_ones(perms) == 2u32)

    // SmallVec inline storage and spill transition.
    var sv = small_vec.SmallVec.[u64, 4].new()
    for i in 0u64..4u64 {
        small_vec.SmallVec.push(inout sv, i * 10u64)
    }
    assert(!small_vec.SmallVec.is_spilled(in sv))
    small_vec.SmallVec.push(inout sv, 40u64)
    assert(small_vec.SmallVec.is_spilled(in sv))
    assert(small_vec.SmallVec.len(in sv) == 5usize)

    // BinaryHeap priority queue and Floyd heapify.
    var heap = binary_heap.BinaryHeap.[u64].from_slice(small_vec.SmallVec.as_slice(in sv))
    match binary_heap.BinaryHeap.replace_top(inout heap, 25u64) {
        .Some(top) => assert(top == 40u64),
        .None => assert(false),
    }
    match binary_heap.BinaryHeap.pop(inout heap) {
        .Some(top) => assert(top == 30u64),
        .None => assert(false),
    }

    // BTreeMap and BTreeSet ordered operations across splits and merges.
    var map: btree_map.U64BTreeMap[u64] = btree_map.BTreeMap.[u64, u64].new()
    var set = btree_set.BTreeSet.[u64].new()
    for i in 0u64..64u64 {
        let k = (i * 19u64) % 64u64
        let _ = btree_map.BTreeMap.insert(inout map, k, k * 2u64)
        assert(btree_set.BTreeSet.insert(inout set, k))
    }
    assert(btree_map.BTreeMap.len(in map) == 64usize)
    assert(btree_set.BTreeSet.len(in set) == 64usize)

    var range_sum: u64 = 0u64
    btree_map.BTreeMap.range_each(in map, 10u64, 15u64, |k, v| {
        assert(v == (k * 2u64))
        range_sum = range_sum + k
    })
    assert(range_sum == 75u64)

    for i in 0u64..32u64 {
        let key = i * 2u64
        match btree_map.BTreeMap.remove(inout map, key) {
            .Some(v) => assert(v == (key * 2u64)),
            .None => assert(false),
        }
        assert(btree_set.BTreeSet.remove(inout set, key))
    }
    assert(btree_map.BTreeMap.len(in map) == 32usize)
    assert(btree_set.BTreeSet.len(in set) == 32usize)

    // Structured logger with hermetic in-memory capture.
    var logger = log.Logger.with_capture(log.Level.Info)
    log.Logger.debug(inout logger, "bench", "filtered out")
    log.Logger.info(inout logger, "bench", "starting run")
    assert(log.Logger.captured_len(in logger) == 1usize)
    match log.Logger.captured_at(in logger, 0usize) {
        .Some(rec) => assert(rec == "[INFO] bench: starting run"),
        .None => assert(false),
    }

    // Micro-benchmark harness with portable Clock and deterministic summary formatting.
    var work_acc: u64 = 0u64
    let stats = perf.run(1u32, 4u32, 4u64, || {
        work_acc = work_acc +% 1u64
        let _ = perf.black_box_u64(work_acc)
    })
    assert(work_acc == 20u64)
    assert(stats.iters == 16u64)
    let summary = perf.format_summary("ordered_ops", stats)
    assert(String.len(summary) > 20usize)

    io.println("ok")
    0
}
)stria";

TEST(StdOrderedLogPerfTest, InlineTestsPassForOrderedLogAndPerf)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    for (const char* mod : kStdSubmodules) {
        SCOPED_TRACE(mod);
        std::string modRel(mod);
        if (modRel.ends_with(".stria")) {
            modRel.resize(modRel.size() - 6U);
        }
        const std::string modFilter = "std/" + modRel + "::";
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        if (res.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
}

TEST(StdOrderedLogPerfTest, EndToEndUserProgramImportsOrderedLogAndPerf)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_ordered_log_perf_e2e");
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

#if defined(__linux__) && defined(__x86_64__)
TEST(StdOrderedLogPerfTest, LogStderrSinkAndMonotonicClockWorkOnLinux)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_log_perf_linux");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kLinuxProgram = R"stria(
module main

import std/log as log
import std/perf as perf

fn main() -> i32 needs Alloc {
    var logger = log.Logger.new(log.Level.Warn)
    log.Logger.info(inout logger, "boot", "hidden")
    log.Logger.warn(inout logger, "boot", "stderr ok")
    let t0 = perf.monotonic_clock_ns()
    assert(t0 > 0u64)
    let st = perf.run_samples(1u32, 3u32, 2u64, perf.monotonic_clock_ns, || {
        let _ = perf.black_box_u64(42u64)
    })
    assert(st.iters == 6u64)
    0
}
)stria";
    const auto srcPath = guard.path() / "linux_smoke.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kLinuxProgram));
    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", srcPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_EQ(runRes.stderrText, "[WARN] boot: stderr ok\n");
}

TEST(StdOrderedLogPerfTest, SelfHostGen2ChecksOrderedLogAndPerf)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_ordered_log_perf_gen2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    for (const char* mod : kStdSubmodules) {
        SCOPED_TRACE(mod);
        const ProcResult checkRes =
            runCommand({selfHost->gen2.string(), "check", "--json", (selfHost->stdDir / mod).string()});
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
    const ProcResult combCheck = runCommand({selfHost->gen2.string(), "check", "--json", mainPath.string()});
    EXPECT_EQ(combCheck.exitCode, 0) << "stdout:\n" << combCheck.stdoutText << "\nstderr:\n" << combCheck.stderrText;
    EXPECT_TRUE(combCheck.stderrText.empty()) << combCheck.stderrText;
    EXPECT_NE(combCheck.stdoutText.find("\"ok\":true"), std::string::npos) << combCheck.stdoutText;
    EXPECT_NE(combCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << combCheck.stdoutText;
}
#endif

constexpr std::string_view kStableVecManifest = R"toml(
[package]
name = "stable_vec_e2e"
entry = "src/main.stria"
ffi_modules = ["main"]
)toml";

constexpr std::string_view kStableVecPointerProgram = R"stria(
module main

import std/collections/stable_vec as stable_vec

fn fallible_raii_probe(should_fail: bool) -> usize needs Alloc fails i32 {
    var owned = stable_vec.StableVec.[String].new()
    for i in 0usize..130usize {
        let _ = stable_vec.StableVec.push(inout owned, String.fmt("early-{}", i))
    }
    if should_fail {
        fail 7
    }
    stable_vec.StableVec.len(in owned)
}

fn main() -> i32 needs Alloc {
    // 1. Verify raw element and chunk pointer stability across 8 chunks (0..2050 elements).
    var bytes = stable_vec.StableVec.[u8].new()
    assert(stable_vec.StableVec.is_empty(in bytes))
    assert(stable_vec.StableVec.chunk_count(in bytes) == 0usize)

    let watch: [usize; 13] = [
        0usize, 15usize, 16usize, 47usize, 48usize, 111usize, 112usize,
        239usize, 240usize, 495usize, 496usize, 1007usize, 1008usize,
    ]
    var elem_addrs: [i64; 13] = [0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64]
    var chunk_addrs: [i64; 7] = [0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64]

    for i in 0usize..2050usize {
        let b = u8.trunc(((i * 13usize) + 7usize) & 0xFFusize)
        let idx = stable_vec.StableVec.push(inout bytes, b)
        assert(idx == i)
        for wi in 0usize..13usize {
            if watch[wi] == i {
                let es = stable_vec.StableVec.elem_slice(in bytes, i)
                let p = Sys.slice_ptr(es)
                assert(p != 0i64)
                elem_addrs[wi] = p
            }
        }
        let coords = stable_vec.locate(i)
        if (coords.1 == 0usize) and (coords.0 < 7usize) {
            let cs = stable_vec.StableVec.chunk_slice(in bytes, coords.0)
            let cp = Sys.slice_ptr(cs)
            assert(cp != 0i64)
            chunk_addrs[coords.0] = cp
        }
    }

    assert(stable_vec.StableVec.len(in bytes) == 2050usize)
    assert(stable_vec.StableVec.chunk_count(in bytes) == 8usize)
    assert(stable_vec.StableVec.capacity(in bytes) == 4080usize)

    // Every watched element and chunk base address must remain identical after 8 chunk doublings.
    for wi in 0usize..13usize {
        let idx = watch[wi]
        let es = stable_vec.StableVec.elem_slice(in bytes, idx)
        let now = Sys.slice_ptr(es)
        assert(now == elem_addrs[wi])
    }
    for ci in 0usize..7usize {
        let cs = stable_vec.StableVec.chunk_slice(in bytes, ci)
        let now = Sys.slice_ptr(cs)
        assert(now == chunk_addrs[ci])
        assert(stable_vec.StableVec.chunk_capacity(in bytes, ci) == stable_vec.chunk_capacity_for(ci))
    }

    // Elements within each chunk must occupy contiguous addresses.
    assert((elem_addrs[1usize] - elem_addrs[0usize]) == 15i64)
    assert((elem_addrs[3usize] - elem_addrs[2usize]) == 31i64)
    assert((elem_addrs[5usize] - elem_addrs[4usize]) == 63i64)
    assert((elem_addrs[7usize] - elem_addrs[6usize]) == 127i64)
    assert((elem_addrs[9usize] - elem_addrs[8usize]) == 255i64)
    assert((elem_addrs[11usize] - elem_addrs[10usize]) == 511i64)

    for i in 0usize..2050usize {
        let expected = u8.trunc(((i * 13usize) + 7usize) & 0xFFusize)
        match stable_vec.StableVec.get(in bytes, i) {
            .Some(v) => assert(v == expected),
            .None => assert(false),
        }
    }
    match stable_vec.StableVec.get(in bytes, 2050usize) {
        .Some(_) => assert(false),
        .None => {},
    }
    assert(!stable_vec.StableVec.set(inout bytes, 2050usize, 0u8))

    // Clear retains allocated chunks. Repushing reuses the exact same heap addresses.
    stable_vec.StableVec.clear(inout bytes)
    assert(stable_vec.StableVec.is_empty(in bytes))
    assert(stable_vec.StableVec.chunk_count(in bytes) == 8usize)
    for i in 0usize..1020usize {
        let _ = stable_vec.StableVec.push(inout bytes, u8.trunc(i & 0xFFusize))
    }
    for wi in 0usize..13usize {
        let idx = watch[wi]
        let es = stable_vec.StableVec.elem_slice(in bytes, idx)
        let now = Sys.slice_ptr(es)
        assert(now == elem_addrs[wi])
    }

    // shrink_to_fit releases only trailing empty chunk 7 without moving live chunks 0..6.
    stable_vec.StableVec.shrink_to_fit(inout bytes)
    assert(stable_vec.StableVec.chunk_count(in bytes) == 7usize)
    assert(stable_vec.StableVec.capacity(in bytes) == 2032usize)
    for wi in 0usize..13usize {
        let idx = watch[wi]
        let es = stable_vec.StableVec.elem_slice(in bytes, idx)
        let now = Sys.slice_ptr(es)
        assert(now == elem_addrs[wi])
    }

    // 2. Verify owned String heap buffers stay untouched across growth, set, with_mut_alloc, and clear_and_free.
    var strs = stable_vec.StableVec.[String].with_capacity(20usize)
    var str_ptrs: [i64; 9] = [0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64]
    for i in 0usize..300usize {
        let _ = stable_vec.StableVec.push(inout strs, String.fmt("item-payload-{}", i))
        for wi in 0usize..9usize {
            if watch[wi] == i {
                match stable_vec.StableVec.with_ref.[i64](in strs, i, |in s| Sys.slice_ptr(String.as_bytes(s))) {
                    .Some(p) => {
                        assert(p != 0i64)
                        str_ptrs[wi] = p
                    }
                    .None => assert(false),
                }
            }
        }
    }
    assert(stable_vec.StableVec.len(in strs) == 300usize)
    assert(stable_vec.StableVec.chunk_count(in strs) == 5usize)
    for wi in 0usize..9usize {
        let idx = watch[wi]
        match stable_vec.StableVec.with_ref.[i64](in strs, idx, |in s| Sys.slice_ptr(String.as_bytes(s))) {
            .Some(p) => assert(p == str_ptrs[wi]),
            .None => assert(false),
        }
    }
    assert(stable_vec.StableVec.set(inout strs, 48usize, String.from_str("replaced-48")))
    assert(!stable_vec.StableVec.set(inout strs, 300usize, String.from_str("oob-dropped")))
    match stable_vec.StableVec.with_mut_alloc.[usize](inout strs, 48usize, |inout s| {
        String.push_str(inout s, "-ok")
        String.len(s)
    }) {
        .Some(n) => assert(n == 14usize),
        .None => assert(false),
    }
    match stable_vec.StableVec.with_ref.[bool](in strs, 48usize, |in s| String.as_str(s) == "replaced-48-ok") {
        .Some(ok) => assert(ok),
        .None => assert(false),
    }
    stable_vec.StableVec.clear_and_free(inout strs)
    assert(stable_vec.StableVec.is_empty(in strs))
    assert(stable_vec.StableVec.chunk_count(in strs) == 0usize)

    // 3. Nested Vec[i32] owning elements and early-return RAII cleanup.
    var rows = stable_vec.StableVec.[Vec[i32]].new()
    for i in 0usize..80usize {
        var r = Vec.[i32].with_capacity(2usize)
        Vec.push(inout r, i32.trunc(i))
        Vec.push(inout r, i32.trunc(i + 100usize))
        let _ = stable_vec.StableVec.push(inout rows, move r)
    }
    assert(stable_vec.StableVec.len(in rows) == 80usize)
    assert(stable_vec.StableVec.chunk_count(in rows) == 3usize)
    match stable_vec.StableVec.with_ref.[i32](in rows, 79usize, |in r| r[0usize] + r[1usize]) {
        .Some(sum) => assert(sum == 258),
        .None => assert(false),
    }

    var err_code: i32 = 0
    let early = fallible_raii_probe(true) catch |e| {
        err_code = e
        0usize
    }
    assert((err_code == 7) and (early == 0usize))
    let ok_count = fallible_raii_probe(false) catch |_e| { 0usize }
    assert(ok_count == 130usize)

    io.println("stable_vec ok")
    0
}
)stria";

TEST(StdOrderedLogPerfTest, StableVecInlineTestsPass)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto modPath = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "collections" / "stable_vec.stria";
    const std::string modFilter = "std/collections/stable_vec::";
    const ProcResult res =
        runCommand({STRIA_BIN_PATH, "test", modPath.string(), "--filter", modFilter, "--no-tests=error"});
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
}

TEST(StdOrderedLogPerfTest, StableVecEndToEndC11PointerStability)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_stable_vec_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "proj";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", kStableVecManifest));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria", kStableVecPointerProgram));

    const auto cPath = guard.path() / "stable_vec_e2e.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto binPath = guard.path() / ("stable_vec_cc_" + std::to_string(i));
        std::string buildErr;
        const bool built = buildStandaloneProgram(cPath, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "stable_vec ok\n") << compilers[i];
    }
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdOrderedLogPerfTest, StableVecNativeX86PointerStability)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_stable_vec_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto modPath = selfHost->stdDir / "collections" / "stable_vec.stria";
    const ProcResult checkRes = runCommand({selfHost->native.string(), "check", "--json", modPath.string()});
    ASSERT_EQ(checkRes.exitCode, 0) << "stdout:\n" << checkRes.stdoutText << "\nstderr:\n" << checkRes.stderrText;
    EXPECT_TRUE(checkRes.stderrText.empty()) << checkRes.stderrText;
    EXPECT_NE(checkRes.stdoutText.find("\"ok\":true"), std::string::npos) << checkRes.stdoutText;
    EXPECT_NE(checkRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << checkRes.stdoutText;

    const auto projDir = guard.path() / "proj";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", kStableVecManifest));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria", kStableVecPointerProgram));

    const auto binPath = guard.path() / "stable_vec_native";
    const ProcResult buildRes =
        runCommand({selfHost->native.string(), "build-native", projDir.string(), "-o", binPath.string()});
    ASSERT_EQ(buildRes.exitCode, 0) << "stdout:\n" << buildRes.stdoutText << "\nstderr:\n" << buildRes.stderrText;
    EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "stable_vec ok\n");
}
#endif

} // namespace StdOrderedLogPerfDetail
