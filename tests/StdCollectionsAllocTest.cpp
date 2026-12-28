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

namespace StdCollectionsAllocTestDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

constexpr const char* kTestedStdModules[] = {
    "collections/fixed_vec.stria",
    "collections/slot_map.stria",
    "collections/index_map.stria",
    "collections.stria",
    "slice.stria",
    "algo.stria",
    "mem.stria",
};

constexpr std::string_view kEndToEndProgram = R"stria(
module main

import std/algo as algo
import std/collections as collections
import std/collections/fixed_vec as fixed_vec
import std/collections/index_map as index_map
import std/collections/slot_map as slot_map
import std/mem as mem
import std/slice as slice

@flat
struct ScoreEntry {
    score: i32,
    id: u32,
}

fn verify_collections_and_algo() needs Alloc {
    // 1. IndexMap and IndexSet with Affine String keys and Vec values plus randomized vs deterministic seeds.
    let rand_a = index_map.IndexMap.[i32, i32].new()
    let rand_b = index_map.IndexMap.[i32, i32].new()
    assert(index_map.IndexMap.seed(in rand_a) != index_map.IndexMap.seed(in rand_b))

    var imap = index_map.IndexMap.[String, Vec[i32]].with_capacity_and_seed(8usize, 777u64)
    assert(index_map.IndexMap.seed(in imap) == 777u64)

    var v0 = Vec.[i32].new()
    Vec.push(inout v0, 10)
    let _ = index_map.IndexMap.insert(inout imap, String.from_str("delta"), move v0)

    var v1 = Vec.[i32].new()
    Vec.push(inout v1, 20)
    let _ = index_map.IndexMap.insert(inout imap, String.from_str("alpha"), move v1)

    var v2 = Vec.[i32].new()
    Vec.push(inout v2, 30)
    let _ = index_map.IndexMap.insert(inout imap, String.from_str("gamma"), move v2)

    var v3 = Vec.[i32].new()
    Vec.push(inout v3, 40)
    let _ = index_map.IndexMap.insert(inout imap, String.from_str("beta"), move v3)

    // In-place update preserves insertion index 1 for "alpha".
    var v1_rep = Vec.[i32].new()
    Vec.push(inout v1_rep, 200)
    match index_map.IndexMap.insert(inout imap, String.from_str("alpha"), move v1_rep) {
        .Some(old_v) => assert((Vec.len(old_v) == 1usize) and (old_v[0usize] == 20)),
        .None => assert(false),
    }
    let k_alpha = String.from_str("alpha")
    match index_map.IndexMap.get_index_of(in imap, in k_alpha) {
        .Some(idx) => assert(idx == 1usize),
        .None => assert(false),
    }
    let _ = index_map.IndexMap.with_mut.[usize](inout imap, in k_alpha, |inout vv| {
        Vec.push(inout vv, 201)
        Vec.len(vv)
    })

    index_map.IndexMap.sort_keys(inout imap)
    assert(String.as_str(index_map.IndexMap.keys(in imap)[0usize]) == "alpha")
    assert(String.as_str(index_map.IndexMap.keys(in imap)[3usize]) == "gamma")

    let k_beta = String.from_str("beta")
    match index_map.IndexMap.shift_remove(inout imap, in k_beta) {
        .Some(rem) => assert(rem[0usize] == 40),
        .None => assert(false),
    }
    assert(index_map.IndexMap.len(in imap) == 3usize)
    let k_delta = String.from_str("delta")
    match index_map.IndexMap.swap_remove(inout imap, in k_delta) {
        .Some(rem) => assert(rem[0usize] == 10),
        .None => assert(false),
    }
    index_map.IndexMap.retain(inout imap, |in k, inout _v| String.as_str(k) != "missing")
    match index_map.IndexMap.pop(inout imap) {
        .Some((k, _v)) => assert(String.as_str(k) == "gamma"),
        .None => assert(false),
    }
    index_map.IndexMap.shrink_to_fit(inout imap)
    assert(index_map.IndexMap.len(in imap) == 1usize)

    var iset = collections.IndexSet.[String].with_seed(55u64)
    assert(collections.IndexSet.[String].insert(inout iset, String.from_str("b")))
    assert(collections.IndexSet.[String].insert(inout iset, String.from_str("a")))
    collections.IndexSet.[String].sort(inout iset)
    assert(String.as_str(collections.IndexSet.[String].as_slice(in iset)[0usize]) == "a")

    // 2. SlotMap with Affine String values, stale key rejection, retain, and drain.
    var sm = slot_map.SlotMap.[String].with_capacity(8usize)
    let sk0 = slot_map.SlotMap.insert(inout sm, String.from_str("zero"))
    let sk1 = slot_map.SlotMap.insert(inout sm, String.from_str("one"))
    let sk2 = slot_map.SlotMap.insert(inout sm, String.from_str("two"))
    assert(slot_map.SlotMap.len(in sm) == 3usize)

    match slot_map.SlotMap.remove(inout sm, sk1) {
        .Some(s) => assert(String.as_str(s) == "one"),
        .None => assert(false),
    }
    assert(!slot_map.SlotMap.contains_key(in sm, sk1))
    let sk1_reused = slot_map.SlotMap.insert(inout sm, String.from_str("one-v2"))
    assert(slot_map.SlotKey.index(sk1_reused) == slot_map.SlotKey.index(sk1))
    assert(slot_map.SlotKey.gen(sk1_reused) == 2u32)
    assert(!slot_map.SlotMap.contains_key(in sm, sk1))

    slot_map.SlotMap.retain(inout sm, |_k, inout s| String.len(s) >= 4usize)
    assert(slot_map.SlotMap.len(in sm) == 2usize)
    assert(!slot_map.SlotMap.contains_key(in sm, sk2))
    assert(slot_map.SlotMap.contains_key(in sm, sk0))

    var drained: usize = 0usize
    slot_map.SlotMap.drain(inout sm, |_k, move _s| {
        drained = drained + 1usize
    })
    assert((drained == 2usize) and slot_map.SlotMap.is_empty(in sm))

    // 3. FixedVec[T, N] stack-bounded zero-Alloc operations via both direct module and facade.
    var fv = fixed_vec.FixedVec.[i32, 6].new()
    assert(fixed_vec.FixedVec.try_push(inout fv, 10))
    fixed_vec.FixedVec.push(inout fv, 30)
    assert(fixed_vec.FixedVec.try_insert(inout fv, 1usize, 20))
    let tail_arr: [i32; 3] = [40, 50, 60]
    assert(fixed_vec.FixedVec.try_extend_from_slice(inout fv, Slice.as_view(tail_arr)))
    assert(fixed_vec.FixedVec.is_full(in fv))
    assert(!fixed_vec.FixedVec.try_push(inout fv, 70))
    assert(fixed_vec.FixedVec.remove(inout fv, 2usize) == 30)
    assert(fixed_vec.FixedVec.swap_remove(inout fv, 0usize) == 10)
    fixed_vec.FixedVec.retain(inout fv, |inout x| x >= 40)
    assert(fixed_vec.FixedVec.len(in fv) == 3usize)
    {
        let s = fixed_vec.FixedVec.as_slice(inout fv)
        assert((s[0usize] == 60) and (s[1usize] == 40) and (s[2usize] == 50))
    }

    var fv_facade = collections.FixedVec.[i32, 6].new()
    let expected_fv: [i32; 3] = [60, 40, 50]
    collections.FixedVec.[i32, 6].extend_from_slice(inout fv_facade, Slice.as_view(expected_fv))
    assert(fixed_vec.FixedVec.[i32, 6].eq(in fv, in fv_facade))

    // 4. Algorithm and slice extensions.
    var scores: [ScoreEntry; 4] = [
        ScoreEntry.{ score: 30, id: 1u32 },
        ScoreEntry.{ score: 10, id: 2u32 },
        ScoreEntry.{ score: 20, id: 3u32 },
        ScoreEntry.{ score: 10, id: 4u32 },
    ]
    var sc_s = Slice.as_mut(inout scores)
    algo.sort_stable_by_key.[ScoreEntry, i32](inout sc_s, |in e| e.score)
    assert((scores[0usize].id == 2u32) and (scores[1usize].id == 4u32) and (scores[3usize].id == 1u32))

    var nums: [i32; 9] = [9, 1, 7, 3, 5, 2, 8, 4, 6]
    {
        var ns = Slice.as_mut(inout nums)
        algo.select_nth_unstable(inout ns, 4usize)
        assert(ns[4usize] == 5)
        algo.partial_sort(inout ns, 4usize)
    }
    assert((nums[0usize] == 1) and (nums[1usize] == 2) and (nums[2usize] == 3) and (nums[3usize] == 4))

    let sorted_dup: [i32; 6] = [1, 3, 3, 3, 5, 8]
    let (er_lo, er_hi) = algo.equal_range(Slice.as_view(sorted_dup), 3)
    assert((er_lo == 1usize) and (er_hi == 4usize))
    assert(algo.is_partitioned(Slice.as_view(sorted_dup), |in x| x < 5))
    assert(algo.partition_point(Slice.as_view(sorted_dup), |in x| x < 5) == 4usize)
    match algo.min_element(Slice.as_view(sorted_dup)) {
        .Some(idx) => assert(idx == 0usize),
        .None => assert(false),
    }
    match algo.max_element(Slice.as_view(sorted_dup)) {
        .Some(idx) => assert(idx == 5usize),
        .None => assert(false),
    }

    let ma: [i32; 3] = [1, 4, 6]
    let mb: [i32; 3] = [2, 3, 5]
    var merged: [i32; 6] = [0, 0, 0, 0, 0, 0]
    {
        var ms = Slice.as_mut(inout merged)
        assert(algo.merge(Slice.as_view(ma), Slice.as_view(mb), inout ms) == 6usize)
        assert(slice.is_sorted(Slice.as_view(ms)))
        slice.rotate_left(inout ms, 2usize)
        assert((ms[0usize] == 3) and (ms[5usize] == 2))
        slice.rotate_right(inout ms, 2usize)
        assert((ms[0usize] == 1) and (ms[5usize] == 6))
    }

    var perm: [i32; 3] = [1, 2, 3]
    var ps = Slice.as_mut(inout perm)
    assert(algo.next_permutation(inout ps))
    assert((perm[0usize] == 1) and (perm[1usize] == 3) and (perm[2usize] == 2))

    let pre2: [i32; 2] = [1, 2]
    let suf2: [i32; 2] = [5, 6]
    match slice.strip_prefix(Slice.as_view(merged), Slice.as_view(pre2)) {
        .Some(rest) => assert((Slice.len(rest) == 4usize) and (rest[0usize] == 3)),
        .None => assert(false),
    }
    match slice.strip_suffix(Slice.as_view(merged), Slice.as_view(suf2)) {
        .Some(rest) => assert((Slice.len(rest) == 4usize) and (rest[3usize] == 4)),
        .None => assert(false),
    }
    assert(slice.cmp(Slice.as_view(pre2), Slice.as_view(suf2)) < 0)

    var chunk_hits: usize = 0usize
    slice.chunks_each(Slice.as_view(merged), 2usize, |_c| {
        chunk_hits = chunk_hits + 1usize
    })
    assert(chunk_hits == 3usize)
    var win_hits: usize = 0usize
    slice.windows_each(Slice.as_view(merged), 4usize, |_w| {
        win_hits = win_hits + 1usize
    })
    assert(win_hits == 3usize)

    // 5. Byte helpers in std/mem.
    var bbuf: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    var bs = Slice.as_mut(inout bbuf)
    let _ = mem.copy_bytes(inout bs, "abcdefgh")
    mem.copy_overlapping(inout bs, 0usize, 5usize, 2usize)
    assert(mem.eq_bytes(Slice.as_view(bs), "ababcdeh"))
    assert(mem.compare_bytes("abc", "abd") < 0)
    match mem.find_byte("banana", 'a') {
        .Some(idx) => assert(idx == 1usize),
        .None => assert(false),
    }
    match mem.rfind_byte("banana", 'a') {
        .Some(idx) => assert(idx == 5usize),
        .None => assert(false),
    }
}

fn verify_allocators() needs Alloc {
    // StackFallbackAllocator with Alloc hook spilling from inline stack buffer to TestingAllocator.
    var sfa = mem.StackFallbackAllocator.[mem.TestingAllocator, 96].new(
        mem.TestingAllocator.with_capacity(16384usize, 256usize),
    )
    with Alloc = sfa {
        var v = Vec.[u64].new()
        for i in 0u64..32u64 {
            Vec.push(inout v, i)
        }
        assert((Vec.len(v) == 32usize) and (v[31usize] == 31u64))
    }
    assert(mem.StackFallbackAllocator.inline_alloc_count(in sfa) > 0usize)
    assert(mem.StackFallbackAllocator.fallback_alloc_count(in sfa) > 0usize)
    let sfa_ta = mem.StackFallbackAllocator.into_fallback(move sfa)
    let _ = (mem.TestingAllocator.check_leaks(in sfa_ta) catch |_| {
        assert(false)
    })

    // ArenaAllocator chaining chunks, resetting cleanly, and freeing all chunks on into_backing.
    var arena = mem.ArenaAllocator.[mem.TestingAllocator].new(
        mem.TestingAllocator.with_capacity(16384usize, 256usize),
        96usize,
    )
    with Alloc = arena {
        var xs = Vec.[i32].new()
        for i in 0..64 {
            Vec.push(inout xs, i * 2)
        }
        assert((Vec.len(xs) == 64usize) and (xs[63usize] == 126))
    }
    let chunks_before = mem.ArenaAllocator.chunk_count(in arena)
    assert(chunks_before >= 2usize)
    mem.ArenaAllocator.reset(inout arena)
    with Alloc = arena {
        var ys = Vec.[i32].new()
        for i in 0..16 {
            Vec.push(inout ys, i)
        }
        assert(Vec.len(ys) == 16usize)
    }
    assert(mem.ArenaAllocator.chunk_count(in arena) == chunks_before)
    let arena_ta = mem.ArenaAllocator.into_backing(move arena) catch |_| {
        assert(false)
        mem.TestingAllocator.with_capacity(64usize, 4usize)
    }
    let _ = (mem.TestingAllocator.check_leaks(in arena_ta) catch |_| {
        assert(false)
    })

    // LoggingAllocator recording events and high-water mark over TestingAllocator.
    var logger = mem.LoggingAllocator.[mem.TestingAllocator].new(
        mem.TestingAllocator.with_capacity(16384usize, 256usize),
    )
    with Alloc = logger {
        var s = String.from_str("stria")
        String.push_str(inout s, "-collections-alloc-algo")
        assert(String.len(s) == 28usize)
    }
    assert(mem.LoggingAllocator.high_water_mark(in logger) > 0usize)
    assert(mem.LoggingAllocator.event_count(in logger) >= 2usize)
    assert(mem.LoggingAllocator.stats(in logger).live_bytes == 0usize)
    let log_ta = mem.LoggingAllocator.into_backing(move logger)
    let _ = (mem.TestingAllocator.check_leaks(in log_ta) catch |_| {
        assert(false)
    })
}

fn main() needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(524288usize, 8192usize)
    with Alloc = ta {
        verify_collections_and_algo()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })

    verify_allocators()
    io.println("collections-alloc-algo-ok")
}
)stria";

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

TEST(StdCollectionsAllocTest, InlineTestsPassOnBootstrap)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    for (const char* mod : kTestedStdModules) {
        SCOPED_TRACE(mod);
        std::string stem(mod);
        if (stem.size() > 6 && stem.compare(stem.size() - 6, 6, ".stria") == 0) {
            stem.resize(stem.size() - 6);
        }
        const std::string modFilter = "std/" + stem + "::";
        const ProcResult res = runCommand(
            {STRIA_BOOTSTRAP_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
}

TEST(StdCollectionsAllocTest, BootstrapC11EndToEndZeroLeaks)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_coll_alloc_boot");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    const auto cPath = guard.path() / "main_boot.c";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kEndToEndProgram));

    const ProcResult emitRes = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunStrictC11(cPath, guard.path(), "collections-alloc-algo-ok\n", "coll_alloc_boot");
}

#if defined(__linux__) && defined(__x86_64__)

TEST(StdCollectionsAllocTest, SelfHostC11AndInlineTestsParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_coll_alloc_selfhost_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const char* mod : kTestedStdModules) {
        SCOPED_TRACE(mod);
        std::string stem(mod);
        if (stem.size() > 6 && stem.compare(stem.size() - 6, 6, ".stria") == 0) {
            stem.resize(stem.size() - 6);
        }
        const std::string modFilter = "std/" + stem + "::";
        const ProcResult testRes = runCommand(
            {selfHost->native.string(), "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
        EXPECT_EQ(testRes.exitCode, 0) << "stdout:\n" << testRes.stdoutText << "\nstderr:\n" << testRes.stderrText;
        EXPECT_TRUE(testRes.stderrText.empty()) << testRes.stderrText;
        EXPECT_NE(testRes.stdoutText.find("PASS " + modFilter), std::string::npos) << testRes.stdoutText;
        EXPECT_NE(testRes.stdoutText.find("test result: ok."), std::string::npos) << testRes.stdoutText;
        EXPECT_NE(testRes.stdoutText.find("0 failed"), std::string::npos) << testRes.stdoutText;
    }

    const auto srcPath = guard.path() / "main.stria";
    const auto cPath = guard.path() / "main_selfhost.c";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kEndToEndProgram));

    const ProcResult emitRes =
        runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunStrictC11(cPath, guard.path(), "collections-alloc-algo-ok\n", "coll_alloc_selfhost");
}

TEST(StdCollectionsAllocTest, SelfHostNativeX86_64EndToEndZeroLeaks)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_coll_alloc_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    const auto binPath = guard.path() / "main_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kEndToEndProgram));

    ProcResult buildRes;
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        buildRes = runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", binPath.string()});
    }
    ASSERT_EQ(buildRes.exitCode, 0) << "stdout:\n" << buildRes.stdoutText << "\nstderr:\n" << buildRes.stderrText;
    EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "collections-alloc-algo-ok\n");
}

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace StdCollectionsAllocTestDetail
