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

namespace StdPathPerfUuidDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

constexpr const char* kPortableModules[] = {
    "fs/path.stria", "perf.stria", "testing/asserts.stria", "testing/prop.stria", "sys/timer_heap.stria",
};

constexpr const char* kCrossTargetTriples[] = {
    "x86_64-windows-gnu",
    "aarch64-macos",
    "x86_64-freebsd",
    "wasm32-wasi",
};

constexpr std::string_view kCombinedPortableProgram = R"stria(
module main

import std/fs/path as path
import std/math as math
import std/mem as mem
import std/perf as perf
import std/sys/timer_heap as timer_heap
import std/testing/asserts as asserts
import std/testing/prop as prop
import std/text/utf8 as utf8
import std/uuid as uuid

fn verify_all_with_alloc() needs Alloc {
    // 1. std/fs/path: drives, UNC, components, ancestors, prefixes, relative_to, path lists.
    assert(path.is_relative("rel/sub"))
    assert(!path.is_relative("/abs"))
    assert(path.has_windows_drive("C:\\Users\\alice"))
    assert(path.has_windows_drive("d:/work"))
    assert(!path.has_windows_drive("/usr/bin"))
    assert(path.volume_prefix("C:\\Users\\alice") == "C:")
    assert(path.volume_prefix("\\\\srv\\share\\dir\\file.txt") == "\\\\srv\\share")

    var comp_count: usize = 0usize
    path.each_component("C:\\Users//alice\\docs\\", |_| {
        comp_count = comp_count + 1usize
    })
    assert(comp_count == 5usize)
    let comps = path.components("\\\\srv\\share\\dir\\file.txt")
    assert(Vec.len(comps) == 3usize)
    assert(String.as_str(comps[0usize]) == "\\\\srv\\share")
    assert(String.as_str(comps[1usize]) == "dir")
    assert(String.as_str(comps[2usize]) == "file.txt")

    let ancs = path.ancestors("/a/b/c")
    assert(Vec.len(ancs) == 4usize)
    assert(String.as_str(ancs[0usize]) == "/a/b/c")
    assert(String.as_str(ancs[3usize]) == "/")

    assert(path.starts_with_path("/foo/bar", "/foo"))
    assert(!path.starts_with_path("/foo/bar", "/fo"))
    assert(path.ends_with_path("/foo/bar/baz.txt", "bar/baz.txt"))
    match path.strip_prefix("/foo/bar/baz", "/foo") {
        .Some(rest) => assert(rest == "bar/baz"),
        .None => assert(false),
    }
    match path.relative_to("C:\\a\\b\\c", "c:\\a\\d") {
        .Some(rel) => assert(String.as_str(rel) == "../b/c"),
        .None => assert(false),
    }
    match path.relative_to("C:\\a\\b", "D:\\a\\b") {
        .Some(_) => assert(false),
        .None => {},
    }
    let wf = path.with_file_name("/a/b/old.txt", "new.txt")
    assert(String.as_str(wf) == "/a/b/new.txt")
    let wn = path.normalize("C:\\a\\..\\b")
    assert(String.as_str(wn) == "C:/b")
    let wdr = path.normalize("C:a/../b")
    assert(String.as_str(wdr) == "C:b")
    let wunc = path.normalize("\\\\srv\\share\\a\\..\\b")
    assert(String.as_str(wunc) == "\\\\srv\\share/b")
    let wj = path.join("C:\\", "b")
    assert(String.as_str(wj) == "C:\\b")
    let wext = path.with_extension("C:\\dir.v1\\file", "log")
    assert(String.as_str(wext) == "C:\\dir.v1\\file.log")
    match path.relative_to("\\a", "a") {
        .Some(_) => assert(false),
        .None => {},
    }
    match path.relative_to("\\..\\a", "\\b") {
        .Some(rel) => assert(String.as_str(rel) == "../a"),
        .None => assert(false),
    }

    let win_list: [Str; 2] = ["C:\\Windows", "D:\\Tools"]
    let joined_win = path.join_paths_sep(Slice.as_view(win_list), ';')
    assert(String.as_str(joined_win) == "C:\\Windows;D:\\Tools")
    let split_win = path.split_paths_sep(String.as_str(joined_win), ';')
    assert((Vec.len(split_win) == 2usize) and (String.as_str(split_win[1usize]) == "D:\\Tools"))
    let unix_list: [Str; 2] = ["/usr/bin", "/bin"]
    let plat_joined = path.join_paths(Slice.as_view(unix_list))
    let plat_split = path.split_paths(String.as_str(plat_joined))
    assert(Vec.len(plat_split) == 2usize)

    // 2. std/perf: percentiles, paired comparison, throughput, and cross-OS monotonic clock.
    var samples = Vec.[u64].with_capacity(100usize)
    for i in 0u64..100u64 {
        Vec.push(inout samples, 100u64 - i)
    }
    let st = perf.compute_stats(Vec.as_slice(samples))
    assert((st.p50_ns == 50u64) and (st.p95_ns == 95u64) and (st.p99_ns == 99u64))
    assert(st.stddev_ns > 28.0)

    let base_s: [u64; 4] = [200u64, 220u64, 240u64, 200u64]
    let cand_s: [u64; 4] = [150u64, 180u64, 240u64, 210u64]
    let cmp = perf.compare_paired(Slice.as_view(base_s), Slice.as_view(cand_s))
    assert((cmp.pairs == 4usize) and (cmp.wins == 2usize) and (cmp.losses == 1usize) and (cmp.ties == 1usize))
    let paired_str = perf.format_paired("codec", cmp)
    asserts.assert_starts_with(String.as_str(paired_str), "codec: pairs=4")
    assert(math.approx_eq(perf.throughput_bytes_per_sec(1048576u64, 1000000000u64), 1048576.0, 1.0e-6))
    let tp_str = perf.format_throughput(2097152u64, 1000000000u64)
    asserts.assert_ends_with(String.as_str(tp_str), "MiB/s")

    // 3. std/uuid: RFC 9562 namespaces, v5 SHA-1 vectors, v8 custom, formatting, timestamp_ms.
    let v5_ex = uuid.Uuid.new_v5(uuid.NAMESPACE_DNS, "www.example.com")
    let f_v5_ex = uuid.Uuid.format(v5_ex)
    let fu_v5_ex = uuid.Uuid.format_upper(v5_ex)
    let fs_v5_ex = uuid.Uuid.format_simple(v5_ex)
    let furn_v5_ex = uuid.Uuid.format_urn(v5_ex)
    asserts.assert_eq_str("2ed6657d-e927-568b-95e1-2665a8aea6a2", String.as_str(f_v5_ex))
    asserts.assert_eq_str("2ED6657D-E927-568B-95E1-2665A8AEA6A2", String.as_str(fu_v5_ex))
    asserts.assert_eq_str("2ed6657de927568b95e12665a8aea6a2", String.as_str(fs_v5_ex))
    asserts.assert_eq_str("urn:uuid:2ed6657d-e927-568b-95e1-2665a8aea6a2", String.as_str(furn_v5_ex))

    let v5_py = uuid.Uuid.new_v5(uuid.NAMESPACE_DNS, "python.org")
    let f_v5_py = uuid.Uuid.format(v5_py)
    asserts.assert_eq_str("886313e1-3b8a-5372-9b90-0c9aee199e5d", String.as_str(f_v5_py))

    let custom_raw: [u8; 16] = [
        0x10u8, 0x20u8, 0x30u8, 0x40u8, 0x50u8, 0x60u8, 0xFFu8, 0x70u8,
        0xFFu8, 0x80u8, 0x90u8, 0xA0u8, 0xB0u8, 0xC0u8, 0xD0u8, 0xE0u8,
    ]
    let u8_val = uuid.Uuid.new_v8(custom_raw)
    assert((uuid.Uuid.version(u8_val) == 8u8) and (uuid.Uuid.variant(u8_val) == 2u8))
    assert(uuid.Uuid.is_nil(uuid.Uuid.nil()) and uuid.Uuid.is_max(uuid.Uuid.max()))
    asserts.assert_none.[u64](uuid.Uuid.timestamp_ms(u8_val))
    let r10: [u8; 10] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8, 9u8, 10u8]
    let u7_val = uuid.Uuid.from_v7_parts(1700000000123u64, r10)
    asserts.assert_some.[u64](uuid.Uuid.timestamp_ms(u7_val))

    // 4. std/testing/asserts and std/testing/prop.
    asserts.assert_contains("phosphor-works stria", "stria")
    asserts.assert_matches_regex("2ed6657d-e927-568b-95e1-2665a8aea6a2", "^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

    let utf8_s = "caf\xC3\xA9\xF0\x9F\x9A\x80"
    let shrunk_strs = prop.shrink_string(utf8_s)
    assert(Vec.len(shrunk_strs) >= 4usize)
    for i in 0usize..Vec.len(shrunk_strs) {
        assert(utf8.is_valid_utf8(String.as_str(shrunk_strs[i])))
    }
    let xs: [i64; 3] = [-20i64, 5i64, 42i64]
    let shrunk_xs = prop.shrink_vec_i64(Slice.as_view(xs))
    assert((Vec.len(shrunk_xs) >= 6usize) and (Vec.len(shrunk_xs[0usize]) == 0usize))
    let pr = prop.check_with_seed(9001u64, 24usize, |inout rng| {
        let s = prop.PropRng.gen_ascii_string(inout rng, 10usize)
        String.len(s) <= 10usize
    })
    assert(pr.passed and (pr.cases_run == 24u32))

    // 5. std/sys/timer_heap: peek, clear, O(log n) reschedule.
    var th = timer_heap.TimerHeap.new()
    let id1 = timer_heap.TimerHeap.schedule(inout th, 500u64, 1u64)
    let id2 = timer_heap.TimerHeap.schedule(inout th, 300u64, 2u64)
    let id3 = timer_heap.TimerHeap.schedule(inout th, 700u64, 3u64)
    assert(timer_heap.TimerHeap.reschedule(inout th, id3, 100u64))
    match timer_heap.TimerHeap.peek(in th) {
        .Some(e) => assert((e.id == id3) and (e.deadline_ns == 100u64) and (e.tag == 3u64)),
        .None => assert(false),
    }
    assert(timer_heap.TimerHeap.reschedule(inout th, id3, 900u64))
    match timer_heap.TimerHeap.peek(in th) {
        .Some(e) => assert((e.id == id2) and (e.deadline_ns == 300u64)),
        .None => assert(false),
    }
    assert(!timer_heap.TimerHeap.reschedule(inout th, 99999u64, 10u64))
    assert(timer_heap.TimerHeap.cancel(inout th, id1))
    timer_heap.TimerHeap.clear(inout th)
    assert(timer_heap.TimerHeap.is_empty(in th))
    asserts.assert_none.[timer_heap.TimerEntry](timer_heap.TimerHeap.peek(in th))
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(524288usize, 8192usize)
    with Alloc = ta {
        verify_all_with_alloc()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })

    let t0 = perf.monotonic_clock_ns()
    if target.os != .Wasi {
        assert(t0 > 0u64)
    }
    io.println("ok")
    0
}
)stria";

TEST(StdPathPerfUuidTest, PerfHasNoDirectLinuxImport)
{
    const auto perfPath = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "perf.stria";
    std::string src;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(perfPath, src));
    EXPECT_EQ(src.find("std/os/linux"), std::string::npos);
    EXPECT_NE(src.find("std/time/instant"), std::string::npos);
}

TEST(StdPathPerfUuidTest, InlineTestsPassUnderBootstrap)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    std::vector<std::string> mods(std::begin(kPortableModules), std::end(kPortableModules));
#if defined(__linux__) && defined(__x86_64__)
    mods.emplace_back("uuid.stria");
#endif
    const ProcResult res = StriaSelfHost::runStdModuleBatchInlineTests(STRIA_BIN_PATH, stdDir, mods);
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    for (const auto& mod : mods) {
        const std::string modFilter = StriaSelfHost::stdModuleFilter(mod);
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << mod << "\n" << res.stdoutText;
    }
}

TEST(StdPathPerfUuidTest, CrossTargetChecksSucceedUnderBootstrap)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const std::vector<std::string> mods(std::begin(kPortableModules), std::end(kPortableModules));
    const std::vector<std::string> targets(std::begin(kCrossTargetTriples), std::end(kCrossTargetTriples));

    const auto outcome = StriaSelfHost::checkStdModuleMatrix(STRIA_BIN_PATH, stdDir, mods, targets);
    ASSERT_TRUE(outcome.missingModules.empty()) << outcome.missingModules.front();
    ASSERT_EQ(outcome.targets.size(), targets.size());
    for (const auto& t : outcome.targets) {
        SCOPED_TRACE(t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }
}

TEST(StdPathPerfUuidTest, CombinedProgramRunsCleanlyUnderBootstrapC11)
{
    const std::string stdDir = stdDirStr();
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_path_perf_uuid_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedPortableProgram));
    const auto cPath = guard.path() / "combined.c";

    ProcResult runRes;
    ProcResult emitRes;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                runRes = StriaTest::runCommandWithEnv({STRIA_BIN_PATH, "run", mainPath.string()},
                                                      {{"STRIA_STD_DIR", stdDir}});
            } else {
                emitRes = StriaTest::runCommandWithEnv(
                    {STRIA_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()}, {{"STRIA_STD_DIR", stdDir}});
            }
        },
        2U);

    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "ok\n");

    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "combined_cc", compilers);
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "ok\n") << r.compiler;
    }
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdPathPerfUuidTest, SelfHostC11AndNativeVerifyAllModulesAndCrossTargets)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDirStrVal = stdDirStr();
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_path_perf_uuid_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const std::vector<std::string> allMods = {
        "fs/path.stria",         "perf.stria",         "uuid.stria",
        "testing/asserts.stria", "testing/prop.stria", "sys/timer_heap.stria",
    };
    const std::vector<std::string> portableMods(std::begin(kPortableModules), std::end(kPortableModules));
    const std::vector<std::string> targets(std::begin(kCrossTargetTriples), std::end(kCrossTargetTriples));

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedPortableProgram));
    const auto shCPath = guard.path() / "selfhost_combined.c";
    const auto shCBin = guard.path() / "selfhost_combined_c11";
    const auto nativeBin = guard.path() / "selfhost_combined_native";

    ProcResult hostCheckRes;
    StriaSelfHost::MatrixCheckOutcome matrixOutcome;
    ProcResult shEmit;
    bool shBuilt = false;
    std::string buildErr;
    ProcResult shCRun;
    ProcResult buildNative;
    ProcResult runNative;

    StriaTest::runInParallel(
        4U,
        [&](size_t lane) {
            if (lane == 0U) {
                hostCheckRes = StriaSelfHost::checkStdModuleBatchHost(selfHost->native.string(), stdDir, allMods);
            } else if (lane == 1U) {
                matrixOutcome = StriaSelfHost::checkStdModuleMatrix(selfHost->native.string(), stdDir, portableMods,
                                                                    targets, {}, 2U);
            } else if (lane == 2U) {
                shEmit = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", mainPath.string(), "-o", shCPath.string()},
                    {{"STRIA_STD_DIR", stdDirStrVal}});
                if (shEmit.exitCode == 0) {
                    shBuilt = StriaSelfHost::buildStandaloneProgram(shCPath, compilers[0], shCBin, buildErr);
                    if (shBuilt) {
                        shCRun = runCommand({shCBin.string()});
                    }
                }
            } else {
                buildNative = StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                            mainPath.string(), "-o", nativeBin.string()},
                                                           {{"STRIA_STD_DIR", stdDirStrVal}, {"PATH", ""}});
                if (buildNative.exitCode == 0) {
                    runNative = runCommand({nativeBin.string()});
                }
            }
        },
        4U);

    EXPECT_EQ(hostCheckRes.exitCode, 0) << "stdout:\n"
                                        << hostCheckRes.stdoutText << "\nstderr:\n"
                                        << hostCheckRes.stderrText;
    EXPECT_TRUE(hostCheckRes.stderrText.empty()) << hostCheckRes.stderrText;
    EXPECT_NE(hostCheckRes.stdoutText.find("\"ok\":true"), std::string::npos) << hostCheckRes.stdoutText;
    EXPECT_NE(hostCheckRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << hostCheckRes.stdoutText;

    ASSERT_TRUE(matrixOutcome.missingModules.empty()) << matrixOutcome.missingModules.front();
    ASSERT_EQ(matrixOutcome.targets.size(), targets.size());
    for (const auto& t : matrixOutcome.targets) {
        SCOPED_TRACE("native check @ " + t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }

    ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;
    ASSERT_TRUE(shBuilt) << buildErr;
    ASSERT_EQ(shCRun.exitCode, 0) << shCRun.stderrText;
    EXPECT_TRUE(shCRun.stderrText.empty()) << shCRun.stderrText;
    EXPECT_EQ(shCRun.stdoutText, "ok\n");

    ASSERT_EQ(buildNative.exitCode, 0) << "stdout:\n"
                                       << buildNative.stdoutText << "\nstderr:\n"
                                       << buildNative.stderrText;
    EXPECT_TRUE(buildNative.stderrText.empty()) << buildNative.stderrText;
    ASSERT_EQ(runNative.exitCode, 0) << runNative.stderrText;
    EXPECT_TRUE(runNative.stderrText.empty()) << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, "ok\n");
}
#endif

} // namespace StdPathPerfUuidDetail
