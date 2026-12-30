// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdSyncTestDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::ScopedSetEnv;

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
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

struct SemaRejectionCase
{
    std::string_view src;
    std::string_view expectedCode;
    const char* label;
};

void expectSemaRejectionsBothCompilers(const std::vector<SemaRejectionCase>& cases)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir("stria_sync_neg_batch");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    std::vector<std::filesystem::path> srcPaths(cases.size());
    for (size_t i = 0; i < cases.size(); ++i) {
        srcPaths[i] = guard.path() / ("neg_" + std::to_string(i) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPaths[i], cases[i].src)) << cases[i].label;
    }

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
#endif

    const std::vector<StriaTest::EnvOverride> env = {
        {"STRIA_STD_DIR", stdDir.string()},
    };
    struct CaseOutcome
    {
        ProcResult bootRes;
        ProcResult shRes;
    };
    std::vector<CaseOutcome> outcomes(cases.size());
    StriaTest::runInParallel(
        cases.size(),
        [&](size_t i) {
            outcomes[i].bootRes =
                StriaTest::runCommandWithEnv({STRIA_BOOTSTRAP_BIN_PATH, "check", "--json", srcPaths[i].string()}, env);
#if defined(__linux__) && defined(__x86_64__)
            outcomes[i].shRes =
                StriaTest::runCommandWithEnv({selfHost->native.string(), "check", "--json", srcPaths[i].string()}, env);
#endif
        },
        4U);

    for (size_t i = 0; i < cases.size(); ++i) {
        SCOPED_TRACE(cases[i].label);
        const std::string needle = "\"code\":\"" + std::string(cases[i].expectedCode) + "\"";
        {
            SCOPED_TRACE("bootstrap-check");
            const auto& bootRes = outcomes[i].bootRes;
            EXPECT_NE(bootRes.exitCode, 0) << "expected failure for " << cases[i].label << "\nstdout:\n"
                                           << bootRes.stdoutText << "\nstderr:\n"
                                           << bootRes.stderrText;
            EXPECT_NE(bootRes.stdoutText.find(needle), std::string::npos)
                << "missing " << cases[i].expectedCode << " in bootstrap JSON:\n"
                << bootRes.stdoutText << "\nstderr:\n"
                << bootRes.stderrText;
        }
#if defined(__linux__) && defined(__x86_64__)
        {
            SCOPED_TRACE("selfhost-check");
            const auto& shRes = outcomes[i].shRes;
            EXPECT_NE(shRes.exitCode, 0) << "expected failure for " << cases[i].label << "\nstdout:\n"
                                         << shRes.stdoutText << "\nstderr:\n"
                                         << shRes.stderrText;
            EXPECT_NE(shRes.stdoutText.find(needle), std::string::npos)
                << "missing " << cases[i].expectedCode << " in self-hosted JSON:\n"
                << shRes.stdoutText << "\nstderr:\n"
                << shRes.stderrText;
        }
#endif
    }
}

void verifyProgramAcrossC11Backends(std::string_view src, std::string_view expectedStdout, const char* prefix)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const std::vector<StriaTest::EnvOverride> env = {
        {"STRIA_STD_DIR", stdDir.string()},
    };

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    ProcResult bootEmit;
    std::vector<StriaSelfHost::MultiCompilerC11Result> bootRuns;
    ProcResult shEmit;
    std::vector<StriaSelfHost::MultiCompilerC11Result> shRuns;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                const auto cPath = guard.path() / "bootstrap.c";
                bootEmit = StriaTest::runCommandWithEnv(
                    {STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()}, env);
                if (bootEmit.exitCode == 0) {
                    bootRuns = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "boot_c11", compilers,
                                                                           {"-pthread"});
                }
            } else {
                const auto cPath = guard.path() / "selfhost.c";
                shEmit = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()}, env);
                if (shEmit.exitCode == 0) {
                    shRuns = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "sh_c11", compilers,
                                                                         {"-pthread"});
                }
            }
        },
        2U);

    ASSERT_EQ(bootEmit.exitCode, 0) << "stderr:\n" << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    for (const auto& r : bootRuns) {
        SCOPED_TRACE("bootstrap-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, expectedStdout) << r.compiler;
    }

    ASSERT_EQ(shEmit.exitCode, 0) << "stderr:\n" << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;
    for (const auto& r : shRuns) {
        SCOPED_TRACE("selfhost-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, expectedStdout) << r.compiler;
    }
#else
    const auto cPath = guard.path() / "bootstrap.c";
    const ProcResult emitRes =
        StriaTest::runCommandWithEnv({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()}, env);
    ASSERT_EQ(emitRes.exitCode, 0) << "stderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), expectedStdout, "boot_c11");
#endif
}

void verifyProgramAcrossBackends(std::string_view src, std::string_view expectedStdout, const char* prefix)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const std::vector<StriaTest::EnvOverride> env = {
        {"STRIA_STD_DIR", stdDir.string()},
    };

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::vector<StriaTest::EnvOverride> nativeEnv = {
        {"STRIA_STD_DIR", stdDir.string()},
        {"PATH", std::string{}},
        {"STRIA_NO_CACHE", "1"},
    };

    ProcResult bootEmit;
    std::vector<StriaSelfHost::MultiCompilerC11Result> bootRuns;
    ProcResult shEmit;
    std::vector<StriaSelfHost::MultiCompilerC11Result> shRuns;
    ProcResult buildRes;
    ProcResult runRes;

    StriaTest::runInParallel(
        3U,
        [&](size_t lane) {
            if (lane == 0U) {
                const auto cPath = guard.path() / "bootstrap.c";
                bootEmit = StriaTest::runCommandWithEnv(
                    {STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()}, env);
                if (bootEmit.exitCode == 0) {
                    bootRuns = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "boot_c11", compilers,
                                                                           {"-pthread"});
                }
            } else if (lane == 1U) {
                const auto cPath = guard.path() / "selfhost.c";
                shEmit = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()}, env);
                if (shEmit.exitCode == 0) {
                    shRuns = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "sh_c11", compilers,
                                                                         {"-pthread"});
                }
            } else {
                const auto nativeBin = guard.path() / "prog_native";
                buildRes = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "build-native", srcPath.string(), "-o", nativeBin.string()}, nativeEnv);
                if (buildRes.exitCode == 0) {
                    runRes = runCommand({nativeBin.string()});
                }
            }
        },
        3U);

    ASSERT_EQ(bootEmit.exitCode, 0) << "stderr:\n" << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    for (const auto& r : bootRuns) {
        SCOPED_TRACE("bootstrap-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, expectedStdout) << r.compiler;
    }

    ASSERT_EQ(shEmit.exitCode, 0) << "stderr:\n" << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;
    for (const auto& r : shRuns) {
        SCOPED_TRACE("selfhost-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, expectedStdout) << r.compiler;
    }

    ASSERT_EQ(buildRes.exitCode, 0) << "stdout:\n" << buildRes.stdoutText << "\nstderr:\n" << buildRes.stderrText;
    EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, expectedStdout);
#else
    const auto cPath = guard.path() / "bootstrap.c";
    const ProcResult emitRes =
        StriaTest::runCommandWithEnv({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()}, env);
    ASSERT_EQ(emitRes.exitCode, 0) << "stderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), expectedStdout, "boot_c11");
#endif
}

TEST(StdSyncTest, AtomicBitwiseMinMaxWeakCasFencesAndSpinHintAllBackends)
{
    verifyProgramAcrossBackends(R"(
module atomic_all_ops

import std/sync/atomic as atomic

fn main() {
    // 8-bit unsigned and signed min/max/bitwise/weak-CAS.
    let au8 = atomic.AtomicU8.new(0x0Fu8)
    assert(atomic.AtomicU8.fetch_or(in au8, 0xF0u8) == 0x0Fu8)
    assert(atomic.AtomicU8.load(in au8) == 0xFFu8)
    assert(atomic.AtomicU8.fetch_and(in au8, 0x3Cu8) == 0xFFu8)
    assert(atomic.AtomicU8.load(in au8) == 0x3Cu8)
    assert(atomic.AtomicU8.fetch_xor(in au8, 0x0Fu8) == 0x3Cu8)
    assert(atomic.AtomicU8.load(in au8) == 0x33u8)
    assert(atomic.AtomicU8.fetch_min(in au8, 0x10u8) == 0x33u8)
    assert(atomic.AtomicU8.load(in au8) == 0x10u8)
    assert(atomic.AtomicU8.fetch_max(in au8, 0xF0u8) == 0x10u8)
    assert(atomic.AtomicU8.load(in au8) == 0xF0u8)

    let ai8 = atomic.AtomicI8.new(-20i8)
    assert(atomic.AtomicI8.fetch_max(in ai8, 5i8) == -20i8)
    assert(atomic.AtomicI8.load(in ai8) == 5i8)
    assert(atomic.AtomicI8.fetch_min(in ai8, -100i8) == 5i8)
    assert(atomic.AtomicI8.load(in ai8) == -100i8)

    // 16-bit signed and unsigned.
    let au16 = atomic.AtomicU16.new(0xFF00u16)
    assert(atomic.AtomicU16.fetch_min(in au16, 0x00FFu16) == 0xFF00u16)
    assert(atomic.AtomicU16.load(in au16) == 0x00FFu16)
    assert(atomic.AtomicU16.fetch_max(in au16, 0x8000u16) == 0x00FFu16)
    assert(atomic.AtomicU16.load(in au16) == 0x8000u16)

    let ai16 = atomic.AtomicI16.new(-1000i16)
    assert(atomic.AtomicI16.fetch_min(in ai16, -2000i16) == -1000i16)
    assert(atomic.AtomicI16.load(in ai16) == -2000i16)
    assert(atomic.AtomicI16.fetch_max(in ai16, 500i16) == -2000i16)
    assert(atomic.AtomicI16.load(in ai16) == 500i16)

    // 32-bit and 64-bit bitwise, min/max, fetch_update, compare_exchange_weak.
    let au32 = atomic.AtomicU32.new(0xF000_0001u32)
    assert(atomic.AtomicU32.fetch_max(in au32, 0x1000_0000u32) == 0xF000_0001u32)
    assert(atomic.AtomicU32.load(in au32) == 0xF000_0001u32)
    assert(atomic.AtomicU32.fetch_min(in au32, 0x1000_0000u32) == 0xF000_0001u32)
    assert(atomic.AtomicU32.load(in au32) == 0x1000_0000u32)

    let ai32 = atomic.AtomicI32.new(-10)
    assert(atomic.AtomicI32.fetch_max(in ai32, 42) == -10)
    assert(atomic.AtomicI32.load(in ai32) == 42)

    let au64 = atomic.AtomicU64.new(0xFFFF_0000u64)
    assert(atomic.AtomicU64.fetch_and(in au64, 0x00FF_00FFu64) == 0xFFFF_0000u64)
    assert(atomic.AtomicU64.load(in au64) == 0x00FF_0000u64)
    assert(atomic.AtomicU64.fetch_or(in au64, 0x0000_00F0u64) == 0x00FF_0000u64)
    assert(atomic.AtomicU64.fetch_xor(in au64, 0x0000_000Fu64) == 0x00FF_00F0u64)
    assert(atomic.AtomicU64.load(in au64) == 0x00FF_00FFu64)

    let upd = atomic.AtomicU64.fetch_update(in au64, |v| {
        if v == 0x00FF_00FFu64 {
            Option.[u64].Some(777u64)
        } else {
            Option.[u64].None
        }
    })
    match upd {
        .Some(prev) => assert(prev == 0x00FF_00FFu64),
        .None => assert(false),
    }
    assert(atomic.AtomicU64.load(in au64) == 777u64)

    // compare_exchange_weak retry loop.
    loop {
        if atomic.AtomicU64.compare_exchange_weak(in au64, 777u64, 888u64) {
            break
        }
        atomic.spin_loop_hint()
    }
    assert(atomic.AtomicU64.load(in au64) == 888u64)

    let ai64 = atomic.AtomicI64.new(-5000000000i64)
    assert(atomic.AtomicI64.fetch_min(in ai64, -9000000000i64) == -5000000000i64)
    assert(atomic.AtomicI64.fetch_max(in ai64, 9000000000i64) == -9000000000i64)
    assert(atomic.AtomicI64.load(in ai64) == 9000000000i64)

    let ausz = atomic.AtomicUsize.new(100usize)
    assert(atomic.AtomicUsize.fetch_sub(in ausz, 25usize) == 100usize)
    assert(atomic.AtomicUsize.load(in ausz) == 75usize)

    let aisz = atomic.AtomicIsize.new(-10isize)
    assert(atomic.AtomicIsize.fetch_max(in aisz, 20isize) == -10isize)
    assert(atomic.AtomicIsize.load(in aisz) == 20isize)

    let ab = atomic.AtomicBool.new(false)
    loop {
        if atomic.AtomicBool.compare_exchange_weak(in ab, false, true) {
            break
        }
    }
    assert(atomic.AtomicBool.load(in ab))

    // Hardware and compiler fences plus spin_loop_hint.
    atomic.fence(atomic.Ordering.Acquire)
    atomic.fence(atomic.Ordering.Release)
    atomic.fence(atomic.Ordering.AcqRel)
    atomic.fence(atomic.Ordering.SeqCst)
    atomic.compiler_fence(atomic.Ordering.Acquire)
    atomic.compiler_fence(atomic.Ordering.Release)
    atomic.compiler_fence(atomic.Ordering.AcqRel)
    atomic.compiler_fence(atomic.Ordering.SeqCst)
    atomic.spin_loop_hint()

    io.println("atomic_all_ok")
}
)",
                                "atomic_all_ok\n", "stria_sync_atomic");
}

TEST(StdSyncTest, AtomicFenceAndBitwiseSemaRejections)
{
    expectSemaRejectionsBothCompilers({
        {R"(
module bad_fence
fn main() {
    Atomic.fence(.relaxed)
}
)",
         "E_SEMA_ATOMIC_ORDERING", "bad_fence"},
        {R"(
module bad_cfence
fn main() {
    Atomic.compiler_fence(.relaxed)
}
)",
         "E_SEMA_ATOMIC_ORDERING", "bad_cfence"},
        {R"(
module bad_bool_and
fn main() {
    let b = Atomic.new(false)
    let _ = Atomic.fetch_and(in b, true, .seq_cst)
}
)",
         "E_SEMA_ATOMIC_INVALID", "bad_bool_and"},
        {R"(
module bad_weak_cas_ord
fn main() {
    let a = Atomic.new(0u32)
    let _ = Atomic.compare_exchange_weak(in a, 0u32, 1u32, .relaxed, .seq_cst)
}
)",
         "E_SEMA_ATOMIC_ORDERING", "bad_weak_cas_ord"},
    });
}

TEST(StdSyncTest, ThreadSpawnAndArcSemaRejectionsBothCompilers)
{
    expectSemaRejectionsBothCompilers({
        {R"(
module missing_threads_cap
fn main() {
    let h = Thread.spawn(own || -> i32 { 1 })
    let _ = JoinHandle.join(move h)
}
)",
         "E_SEMA_MISSING_CAP", "missing_threads_cap"},
        {R"(
module non_own_closure
fn main() needs Threads {
    let h = Thread.spawn(|| -> i32 { 1 })
    let _ = JoinHandle.join(move h)
}
)",
         "E_SEMA_TYPE_MISMATCH", "non_own_closure"},
        {R"(
module view_capture_rejected
fn run(xs: view [i32]) needs Threads {
    let h = Thread.spawn(own || -> usize { Slice.len(xs) })
    let _ = JoinHandle.join(move h)
}
fn main() needs Threads {
    let a = [1, 2, 3]
    run(Slice.as_view(a))
}
)",
         "E_SEMA_VIEW_ESCAPE", "view_capture_rejected"},
        {R"(
module move_borrow_param_rejected
fn bad(in s: String) needs Threads {
    let h = Thread.spawn(own || -> usize { String.len(s) })
    let _ = JoinHandle.join(move h)
}
fn main() needs Alloc, Threads {
    let s = String.from_str("hi")
    bad(in s)
}
)",
         "E_SEMA_MOVE_FROM_BORROW", "move_borrow_param_rejected"},
        {R"(
module non_send_capture_rejected
@thread_confined
struct LocalOnly { x: i32 }
fn main() needs Threads {
    let v = LocalOnly.{ x: 1 }
    let h = Thread.spawn(own || -> i32 { v.x })
    let _ = JoinHandle.join(move h)
}
)",
         "E_SEMA_NOT_SEND", "non_send_capture_rejected"},
        {R"(
module linear_capture_rejected
linear struct Token { id: i32 }
fn consume(move t: Token) -> i32 {
    let Token { id } = move t
    id
}
fn main() needs Threads {
    let tok = Token.{ id: 7 }
    let h = Thread.spawn(own || -> i32 { consume(move tok) })
    let _ = JoinHandle.join(move h)
}
)",
         "E_SEMA_CLOSURE_LINEAR_CAPTURE", "linear_capture_rejected"},
        {R"(
module pinned_borrow_capture_rejected
fn main() needs Alloc, Threads {
    var xs = Vec.[i32].new()
    Vec.push(inout xs, 1)
    let v = Vec.as_slice(xs)
    let h = Thread.spawn(own || -> usize { Vec.len(xs) })
    let _ = Slice.len(v)
    let _ = JoinHandle.join(move h)
}
)",
         "E_SEMA_ALIAS_CONFLICT", "pinned_borrow_capture_rejected"},
        {R"(
module forbidden_cap_in_thread
fn main() needs Threads, Scratch {
    let h = Thread.spawn(own || -> usize needs Scratch {
        let s = TempStr.from_str("nope")
        TempStr.len(s)
    })
    let _ = JoinHandle.join(move h)
}
)",
         "E_SEMA_THREAD_FORBIDDEN_CAP", "forbidden_cap_in_thread"},
        {R"(
module fallible_thread_rejected
enum Boom { Failed }
fn main() needs Threads {
    let h = Thread.spawn(own || -> i32 fails Boom { fail Boom.Failed })
    let _ = JoinHandle.join(move h)
}
)",
         "E_SEMA_UNSUPPORTED", "fallible_thread_rejected"},
        {R"(
module arc_rejects_not_share
@thread_confined
struct NotShare { x: i32 }
fn main() needs Alloc {
    let _ = ArcBox.[NotShare].new(NotShare.{ x: 1 })
}
)",
         "E_SEMA_NOT_SEND", "arc_rejects_not_share"},
        {R"(
module arc_with_ref_rejects_inout_cb
fn main() needs Alloc {
    let a = ArcBox.[i64].new(1i64)
    let _ = ArcBox.with_ref(in a, |inout v| {
        v = v + 1i64
        v
    })
}
)",
         "E_SEMA_TYPE_MISMATCH", "arc_with_ref_rejects_inout_cb"},
        {R"(
module arc_with_mut_rejects_immutable_let
fn main() needs Alloc {
    let a = ArcBox.[i64].new(1i64)
    let _ = ArcBox.with_mut(inout a, |inout v| {
        v = v + 1i64
        v
    })
}
)",
         "E_SEMA_IMMUTABLE_ASSIGN", "arc_with_mut_rejects_immutable_let"},
        {R"(
module outer_arc_in_with_alloc_rejected
import std/mem as mem
fn main() needs Alloc {
    let outer = ArcBox.[i64].new(7i64)
    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    with Alloc = ta {
        let _c = ArcBox.clone(in outer)
    }
}
)",
         "E_SEMA_ALLOC_ESCAPE", "outer_arc_in_with_alloc_rejected"},
    });
}

TEST(StdSyncTest, PortableThreadSpawnJoinAndDropCleanupAllBackends)
{
    verifyProgramAcrossBackends(R"(
module thread_portable_e2e

import std/sync/arc as arc

fn spawn_unjoined_vec(move flag: arc.Arc[Atomic[u32]]) needs Alloc, Threads {
    let _unjoined = Thread.spawn(own || -> Vec[i64] needs Alloc {
        var v = Vec.[i64].new()
        for i in 0i64..32i64 {
            Vec.push(inout v, i * 2i64)
        }
        arc.Arc.with_ref.[()](in flag, |in a| Atomic.store(in a, 1u32, .release))
        move v
    })
}

fn main() needs Alloc, Threads {
    let msg = String.from_str("hello-thread")
    let h1 = Thread.spawn(own || -> (usize, usize) needs Alloc {
        let n = String.len(msg)
        var s = String.from_str(String.as_str(msg))
        String.push_str(inout s, "!")
        (n, String.len(s))
    })
    loop {
        if JoinHandle.is_finished(in h1) {
            break
        }
        Atomic.spin_loop_hint()
    }
    assert(JoinHandle.is_finished(in h1))
    let (msg_len, grown_len) = JoinHandle.join(move h1)
    assert(msg_len == 12usize)
    assert(grown_len == 13usize)

    // Verify unjoined JoinHandle joins and drops its Vec result cleanly on scope exit.
    let done_flag = arc.Arc.[Atomic[u32]].new(Atomic.new(0u32))
    spawn_unjoined_vec(arc.Arc.clone(in done_flag))
    let saw_done = arc.Arc.with_ref.[u32](in done_flag, |in a| Atomic.load(in a, .acquire))
    assert(saw_done == 1u32)

    io.println("thread_portable_ok")
}
)",
                                "thread_portable_ok\n", "stria_sync_thread_portable");
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdSyncTest, LinuxThreadHelpersAndBuilderAllBackends)
{
    verifyProgramAcrossBackends(R"(
module thread_linux_e2e

import std/sync/thread as thread
import std/time/duration as duration

fn main() needs Alloc, Threads {
    let cpus = thread.available_parallelism()
    assert(cpus >= 1usize)
    let main_tid = thread.current_tid()
    assert(main_tid > 0u64)

    thread.yield_now()
    thread.sleep_ns(0u64)
    thread.sleep(duration.Duration.from_micros(100u64))

    let b = thread.Builder.stack_size(thread.Builder.name(thread.Builder.new(), "t1"), 131072usize)
    assert(thread.Builder.get_name(in b) == "t1")
    assert(thread.Builder.get_stack_size(in b) == 131072usize)

    let h = Thread.spawn(own || -> u64 { thread.current_tid() })
    let child_tid = JoinHandle.join(move h)
    assert(child_tid > 0u64)
    assert(child_tid != main_tid)

    io.println("thread_linux_ok")
}
)",
                                "thread_linux_ok\n", "stria_sync_thread_linux");
}
#endif

TEST(StdSyncTest, ArcAndWeakLifecycleZeroLeakAndConcurrencyAllBackends)
{
    verifyProgramAcrossBackends(R"(
module arc_e2e

import std/mem as mem
import std/sync/arc as arc

fn run_arc_vec_lifecycle() needs Alloc {
    var a = arc.Arc.[Vec[i64]].new(Vec.[i64].new())
    assert(arc.Arc.strong_count(in a) == 1usize)
    assert(arc.Arc.weak_count(in a) == 0usize)

    let pushed = arc.Arc.get_mut_alloc.[usize](inout a, |inout xs| -> usize needs Alloc {
        Vec.push(inout xs, 10i64)
        Vec.push(inout xs, 20i64)
        Vec.push(inout xs, 12i64)
        Vec.len(xs)
    })
    match pushed {
        .Some(n) => assert(n == 3usize),
        .None => assert(false),
    }

    let w = arc.Arc.downgrade(in a)
    assert(arc.Arc.weak_count(in a) == 1usize)
    assert(arc.Weak.strong_count(in w) == 1usize)
    assert(arc.Weak.weak_count(in w) == 1usize)

    // Live weak reference prevents get_mut.
    let blocked = arc.Arc.get_mut.[usize](inout a, |inout xs| Vec.len(xs))
    match blocked {
        .Some(_) => assert(false),
        .None => {},
    }

    let a2 = arc.Arc.clone_ref(in a)
    assert(arc.Arc.ptr_eq(in a, in a2))
    assert(arc.Arc.strong_count(in a) == 2usize)

    // try_unwrap fails when strong_count > 1 and drops the consumed handle.
    match arc.Arc.try_unwrap(move a2) {
        .Some(_) => assert(false),
        .None => {},
    }
    assert(arc.Arc.strong_count(in a) == 1usize)

    // Upgrade succeeds while strong_count > 0.
    match arc.Weak.upgrade(in w) {
        .Some(up) => {
            let s = arc.Arc.with_ref.[i64](in up, |in xs| xs[0usize] + xs[1usize] + xs[2usize])
            assert(s == 42i64)
            arc.Arc.release(move up)
        }
        .None => assert(false),
    }

    // Sole strong Arc succeeds on try_unwrap, returning the owned Vec.
    match arc.Arc.try_unwrap(move a) {
        .Some(xs) => {
            assert(Vec.len(xs) == 3usize)
            assert(xs[0usize] + xs[1usize] + xs[2usize] == 42i64)
        }
        .None => assert(false),
    }

    // Weak cannot upgrade after last strong dropped.
    assert(arc.Weak.strong_count(in w) == 0usize)
    match arc.Weak.upgrade(in w) {
        .Some(_) => assert(false),
        .None => {},
    }
    arc.Weak.release(move w)
}

fn main() needs Alloc, Threads {
    // 1. Single-threaded lifecycle under TestingAllocator to prove zero leaks.
    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    with Alloc = ta {
        run_arc_vec_lifecycle()
    }
    assert(!mem.TestingAllocator.has_leaks(in ta))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)

    // 2. Multi-threaded concurrent clone, downgrade, upgrade, and release stress.
    let shared = arc.Arc.[Atomic[u64]].new(Atomic.new(0u64))
    let weak_root = arc.Arc.downgrade(in shared)
    var handles = Vec.[JoinHandle[u64]].new()
    for _ in 0..4 {
        let sc = arc.Arc.clone(in shared)
        let wc = arc.Weak.clone(in weak_root)
        let h = Thread.spawn(own || -> u64 {
            var ok_upgrades: u64 = 0u64
            for _ in 0..250 {
                let c2 = arc.Arc.clone_ref(in sc)
                let _ = arc.Arc.with_ref.[u64](in c2, |in a| Atomic.fetch_add(in a, 1u64, .relaxed))
                let w2 = arc.Arc.downgrade(in c2)
                match arc.Weak.upgrade(in wc) {
                    .Some(up) => {
                        ok_upgrades = ok_upgrades + 1u64
                        arc.Arc.release(move up)
                    }
                    .None => assert(false),
                }
                arc.Weak.release(move w2)
                arc.Arc.release(move c2)
            }
            ok_upgrades
        })
        Vec.push(inout handles, move h)
    }
    var total_up: u64 = 0u64
    loop {
        match Vec.pop(inout handles) {
            .Some(h) => {
                total_up = total_up + JoinHandle.join(move h)
            }
            .None => {
                break
            }
        }
    }
    assert(total_up == 1000u64)
    assert(arc.Arc.strong_count(in shared) == 1usize)
    assert(arc.Arc.weak_count(in shared) == 1usize)
    let sum = arc.Arc.with_ref.[u64](in shared, |in a| Atomic.load(in a, .acquire))
    assert(sum == 1000u64)
    arc.Arc.release(move shared)
    assert(arc.Weak.strong_count(in weak_root) == 0usize)

    io.println("arc_e2e_ok")
}
)",
                                "arc_e2e_ok\n", "stria_sync_arc");
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdSyncTest, CrossThreadChannelCondvarRwLockAndArcStressAllBackends)
{
    verifyProgramAcrossBackends(R"(
module sync_cross_thread_stress

import std/sync/arc as arc
import std/sync/channel as channel
import std/sync/condvar as condvar
import std/sync/mutex as mutex
import std/sync/rwlock as rwlock
import std/sync/thread as thread

fn main() needs Alloc, Threads {
    // 1. Cross-thread Channel via Arc[Channel[i64]] with 2 producers + 2 consumers.
    let ch = arc.Arc.[channel.Channel[i64]].new(channel.Channel.[i64].bounded(8usize))
    let total_recv = arc.Arc.[Atomic[i64]].new(Atomic.new(0i64))
    let prod_done = arc.Arc.[Atomic[u32]].new(Atomic.new(0u32))

    var handles = Vec.[JoinHandle[i64]].new()
    for p in 0i64..2i64 {
        let ch_p = arc.Arc.clone(in ch)
        let pd_p = arc.Arc.clone(in prod_done)
        let base = p * 100i64
        let h = Thread.spawn(own || -> i64 needs Alloc {
            for i in 1i64..101i64 {
                let val = base + i
                arc.Arc.with_ref_alloc.[()](in ch_p, |in c| needs Alloc {
                    channel.Channel.[i64].send(in c, val) catch |_| {
                        assert(false)
                    }
                })
            }
            let finished = arc.Arc.with_ref.[u32](in pd_p, |in a| Atomic.fetch_add(in a, 1u32, .acq_rel) + 1u32)
            if finished == 2u32 {
                arc.Arc.with_ref.[()](in ch_p, |in c| {
                    channel.Channel.[i64].close(in c)
                })
            }
            1i64
        })
        Vec.push(inout handles, move h)
    }

    for _ in 0..2 {
        let ch_c = arc.Arc.clone(in ch)
        let tr_c = arc.Arc.clone(in total_recv)
        let h = Thread.spawn(own || -> i64 {
            var local: i64 = 0i64
            loop {
                let got = arc.Arc.with_ref.[Option[i64]](in ch_c, |in c| {
                    channel.Channel.[i64].recv(in c)
                })
                match got {
                    .Some(v) => {
                        local = local + v
                    }
                    .None => {
                break
            }
                }
            }
            let _ = arc.Arc.with_ref.[i64](in tr_c, |in a| Atomic.fetch_add(in a, local, .acq_rel))
            local
        })
        Vec.push(inout handles, move h)
    }

    loop {
        match Vec.pop(inout handles) {
            .Some(h) => {
                let _ = JoinHandle.join(move h)
            }
            .None => {
                break
            }
        }
    }
    // Sum of 1..=200 = 20100.
    let ch_sum = arc.Arc.with_ref.[i64](in total_recv, |in a| Atomic.load(in a, .acquire))
    assert(ch_sum == 20100i64)

    // 2. Cross-thread RwLock + Mutex + Condvar coordination via Arc.
    let rw = arc.Arc.[rwlock.RwLock[i64]].new(rwlock.RwLock.[i64].new(0i64))
    let mu = arc.Arc.[mutex.Mutex[i64]].new(mutex.Mutex.[i64].new(0i64))
    let cv = arc.Arc.[condvar.Condvar].new(condvar.Condvar.new())
    let ready = arc.Arc.[Atomic[u32]].new(Atomic.new(0u32))

    let rw_w = arc.Arc.clone(in rw)
    let mu_w = arc.Arc.clone(in mu)
    let cv_w = arc.Arc.clone(in cv)
    let rd_w = arc.Arc.clone(in ready)
    let waiter = Thread.spawn(own || -> i64 {
        arc.Arc.with_ref.[()](in cv_w, |in c| {
            loop {
                let ep = condvar.Condvar.epoch(in c)
                let r = arc.Arc.with_ref.[u32](in rd_w, |in a| Atomic.load(in a, .acquire))
                if r != 0u32 {
                    break
                }
                condvar.Condvar.wait(in c, ep)
            }
        })
        let r_val = arc.Arc.with_ref.[i64](in rw_w, |in lock| rwlock.RwLock.[i64].get(in lock))
        let m_val = arc.Arc.with_ref.[i64](in mu_w, |in lock| mutex.Mutex.[i64].get(in lock))
        r_val + m_val
    })

    for _ in 0..50 {
        arc.Arc.with_ref.[()](in rw, |in lock| {
            let _ = rwlock.RwLock.[i64].write.[i64](in lock, |inout v| {
                v = v + 2i64
                v
            })
        })
        arc.Arc.with_ref.[()](in mu, |in lock| {
            let _ = mutex.Mutex.[i64].with_lock.[i64](in lock, |inout v| {
                v = v + 1i64
                v
            })
        })
        thread.yield_now()
    }
    let _ = arc.Arc.with_ref.[()](in ready, |in a| Atomic.store(in a, 1u32, .release))
    arc.Arc.with_ref.[()](in cv, |in c| condvar.Condvar.notify_all(in c))
    let observed = JoinHandle.join(move waiter)
    assert(observed == 150i64)

    io.println("cross_thread_stress_ok")
}
)",
                                "cross_thread_stress_ok\n", "stria_sync_stress");
}

TEST(StdSyncTest, ExternalStdSyncFacadeInstantiationAllBackends)
{
    verifyProgramAcrossBackends(R"(
module sync_facade_e2e

import std/sync as sync
import std/time/duration as duration

fn main() needs Alloc, Threads {
    let a8 = sync.AtomicU8.new(1u8)
    assert(sync.AtomicU8.fetch_or(in a8, 2u8) == 1u8)
    assert(sync.AtomicU8.load(in a8) == 3u8)

    let a16 = sync.AtomicU16.new(10u16)
    assert(sync.AtomicU16.fetch_max(in a16, 20u16) == 10u16)
    assert(sync.AtomicU16.load(in a16) == 20u16)

    let ai8 = sync.AtomicI8.new(-2i8)
    assert(sync.AtomicI8.fetch_min(in ai8, -9i8) == -2i8)
    let ai16 = sync.AtomicI16.new(4i16)
    assert(sync.AtomicI16.fetch_xor(in ai16, 6i16) == 4i16)
    let ai32 = sync.AtomicI32.new(7)
    assert(sync.AtomicI32.fetch_and(in ai32, 3) == 7)
    let ausz = sync.AtomicUsize.new(2usize)
    assert(sync.AtomicUsize.fetch_add(in ausz, 3usize) == 2usize)
    let aisz = sync.AtomicIsize.new(-1isize)
    assert(sync.AtomicIsize.fetch_max(in aisz, 4isize) == -1isize)
    let ab = sync.AtomicBool.new(false)
    assert(!sync.AtomicBool.fetch_or(in ab, true))

    sync.fence(sync.Ordering.SeqCst)
    sync.compiler_fence(sync.Ordering.AcqRel)
    sync.spin_loop_hint()

    assert(sync.available_parallelism() >= 1usize)
    assert(sync.current_tid() > 0u64)
    sync.yield_now()
    sync.sleep_ns(0u64)
    sync.sleep(duration.ZERO)
    let b = sync.ThreadBuilder.stack_size(sync.ThreadBuilder.new(), 65536usize)
    assert(sync.ThreadBuilder.get_stack_size(in b) == 65536usize)

    let arc_v: sync.Arc[i64] = sync.Arc.[i64].new(55i64)
    let weak_v: sync.Weak[i64] = sync.Arc.[i64].downgrade(in arc_v)
    assert(sync.Arc.[i64].get(in arc_v) == 55i64)
    sync.Arc.[i64].release(move arc_v)
    assert(sync.Weak.[i64].strong_count(in weak_v) == 0usize)

    io.println("sync_facade_ok")
}
)",
                                "sync_facade_ok\n", "stria_sync_facade");
}
#endif

TEST(StdSyncTest, WeakSectionUnlockedFastPathEarlyExitAndRvalueDropAllBackends)
{
    verifyProgramAcrossBackends(R"(
module weak_section_e2e

fn bump_or_return(in wl: WeakLock[i64], skip: bool, early_ret: bool) -> i64 {
    var fast_ran = false
    weak_section(wl) {
        fast_ran = true
        if skip {
            return -1i64
        }
    } upgrade |inout v| {
        assert(fast_ran)
        v = v + 10i64
        if early_ret {
            return v
        }
        v = v + 5i64
    }
    var out = 0i64
    weak_section(wl) {} upgrade |inout v| {
        out = v
    }
    out
}

fn main() needs Alloc {
    let wl = WeakLock.[i64].new(1i64)
    assert(bump_or_return(in wl, true, false) == -1i64)
    assert(bump_or_return(in wl, false, true) == 11i64)
    assert(bump_or_return(in wl, false, false) == 26i64)

    // Break inside upgrade unlocks cleanly and allows subsequent locks.
    var sum = 0i64
    for _ in 0..4 {
        weak_section(wl) {} upgrade |inout v| {
            v = v + 1i64
            sum = v
            break
        }
    }
    assert(sum == 27i64)
    weak_section(wl) {} upgrade |inout v| {
        assert(v == 27i64)
    }

    // Temporary rvalue WeakLock drops cleanly on exit.
    var seen = 0i64
    weak_section(WeakLock.[Vec[i64]].new(Vec.[i64].new())) {} upgrade |inout xs| {
        Vec.push(inout xs, 99i64)
        seen = xs[0usize]
    }
    assert(seen == 99i64)

    io.println("weak_section_ok")
}
)",
                                "weak_section_ok\n", "stria_sync_weak_section");
}

TEST(StdSyncTest, ThreadSpawnForwardsScopedParCapAndClockHandlersC11Backends)
{
    verifyProgramAcrossC11Backends(R"(
module thread_cap_forward_e2e

par cap Tag {
    fn tag() -> u64
}

fn forty_two() -> u64 {
    42u64
}

fn fixed_clock() -> u64 {
    777u64
}

fn read_tag() -> u64 needs Tag {
    Tag.tag()
}

fn main() needs Threads {
    with Tag = Tag.{ tag: forty_two } {
        with Clock = Clock.{ now_ns: fixed_clock } {
            let h = Thread.spawn(own || -> u64 needs Tag, Clock {
                let now = Clock.now_ns()
                assert(now == 777u64)
                now + read_tag()
            })
            let got = JoinHandle.join(move h)
            assert(got == 819u64)
        }
    }
    io.println("thread_cap_ok")
}
)",
                                   "thread_cap_ok\n", "stria_sync_thread_cap");
}

TEST(StdSyncTest, PerThreadWithAllocAndParHeapLockSafetyAllBackends)
{
    verifyProgramAcrossBackends(R"(
module per_thread_alloc_and_par_e2e

import std/mem as mem
import std/sync/arc as arc

fn run_isolated_alloc_work() needs Alloc {
    var xs = Vec.[i64].new()
    for i in 0i64..64i64 {
        Vec.push(inout xs, i * 3i64)
    }
    assert(Vec.len(xs) == 64usize)
    let a = arc.Arc.[Vec[i64]].new(move xs)
    let s = arc.Arc.with_ref.[i64](in a, |in v| v[0usize] + v[63usize])
    assert(s == 189i64)
}

fn main() needs Alloc, Tasks, Threads {
    // 1. Concurrent heap allocations inside independent for BEFORE any Thread.spawn
    // verify the work-stealing pool enables the native heap spinlock.
    var slots = Vec.[i64].new()
    for _ in 0..128 {
        Vec.push(inout slots, 0i64)
    }
    let counter = Atomic.[i64].new(0i64)
    independent for i in 0usize..128usize {
        var tmp = Vec.[i64].new()
        for j in 0i64..8i64 {
            Vec.push(inout tmp, i64.trunc(i) + j)
        }
        let _ = Atomic.fetch_add(in counter, tmp[7usize], .relaxed)
    }
    assert(Atomic.load(in counter, .acquire) > 0i64)

    // 2. Background thread allocates on the global heap while main thread runs inside with Alloc = ta.
    let stop = arc.Arc.[Atomic[u32]].new(Atomic.new(0u32))
    let bg_iters = arc.Arc.[Atomic[u64]].new(Atomic.new(0u64))
    let stop_bg = arc.Arc.clone(in stop)
    let iters_bg = arc.Arc.clone(in bg_iters)
    let bg = Thread.spawn(own || -> u64 needs Alloc {
        var count: u64 = 0u64
        loop {
            var v = Vec.[i64].new()
            Vec.push(inout v, 1i64)
            Vec.push(inout v, 2i64)
            count = count + u64.trunc(Vec.len(v))
            let _ = arc.Arc.with_ref.[u64](in iters_bg, |in a| Atomic.fetch_add(in a, 1u64, .relaxed))
            let done = arc.Arc.with_ref.[u32](in stop_bg, |in a| Atomic.load(in a, .acquire))
            if (done != 0u32) and (count >= 20u64) {
                break
            }
        }
        count
    })

    for _ in 0..10 {
        var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
        with Alloc = ta {
            run_isolated_alloc_work()
        }
        assert(!mem.TestingAllocator.has_leaks(in ta))
        assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
        assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    }

    let _ = arc.Arc.with_ref.[()](in stop, |in a| Atomic.store(in a, 1u32, .release))
    let bg_total = JoinHandle.join(move bg)
    assert(bg_total >= 20u64)

    io.println("per_thread_alloc_par_ok")
}
)",
                                "per_thread_alloc_par_ok\n", "stria_sync_per_thread_alloc");
}

TEST(StdSyncTest, ArcCallbackXmmBceGvnAndNestedCustomAllocAllBackends)
{
    verifyProgramAcrossBackends(R"(
module arc_native_regressions_e2e

import std/mem as mem

struct NestingAlloc {
    outer: mem.TestingAllocator,
    inner: mem.TestingAllocator,
    nested_runs: usize,
}

impl NestingAlloc {
    pub fn new() -> NestingAlloc needs Alloc {
        NestingAlloc.{
            outer: mem.TestingAllocator.with_capacity(65536usize, 512usize),
            inner: mem.TestingAllocator.with_capacity(16384usize, 128usize),
            nested_runs: 0usize,
        }
    }
}

impl mem.Allocator for NestingAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        with Alloc = self.inner {
            var tmp = Vec.[u8].with_capacity(16usize)
            Vec.push(inout tmp, 42u8)
            assert(Vec.len(tmp) == 1usize)
        }
        self.nested_runs = self.nested_runs + 1usize
        mem.TestingAllocator.alloc(inout self.outer, size, align)?
    }

    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        mem.TestingAllocator.realloc(inout self.outer, block, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        mem.TestingAllocator.free(inout self.outer, block)?
    }

    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        mem.TestingAllocator.read_bytes(in self.outer, block, offset, inout dst)?
    }

    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        mem.TestingAllocator.write_bytes(inout self.outer, block, offset, src)?
    }
}

fn churn_fp(seed: f64) -> f64 {
    var a = seed * 1.125
    var b = seed + 2.5
    var c = seed - 0.75
    var d = seed * 0.5 + 3.25
    for _ in 0..8 {
        a = a * 1.01 + b * 0.25
        b = b * 0.99 + c * 0.5
        c = c + d * 0.125
        d = d * 0.75 + a * 0.125
    }
    a + b + c + d
}

fn check_xmm_preserved_across_arc_callbacks() -> f64 needs Alloc {
    let x0 = 1.25
    let x1 = 2.5
    let x2 = 3.75
    let x3 = 5.0
    let x4 = 6.25
    let x5 = 7.5
    var box_v = ArcBox.[f64].new(10.0)
    let r1 = ArcBox.with_mut(inout box_v, |inout v| {
        let m = churn_fp(v)
        v = v + 1.5
        m
    })
    match r1 {
        .Some(mv) => {
            assert(mv > 0.0)
        }
        .None => {
            assert(false)
        }
    }
    let r2 = ArcBox.with_ref(in box_v, |in v| churn_fp(v))
    assert(r2 > 0.0)
    x0 + x1 + x2 + x3 + x4 + x5
}

fn check_bce_gvn_invalidated_across_arc_callbacks() -> i64 needs Alloc {
    var xs = Vec.[i64].new()
    Vec.push(inout xs, 10i64)
    Vec.push(inout xs, 20i64)
    Vec.push(inout xs, 30i64)
    var box_v = ArcBox.[i64].new(5i64)
    let first = xs[0usize]
    assert(first == 10i64)
    let _ = ArcBox.with_mut(inout box_v, |inout v| {
        Vec.clear(inout xs)
        Vec.push(inout xs, 77i64)
        v = v + xs[0usize]
        v
    })
    assert(Vec.len(xs) == 1usize)
    let second = xs[0usize]
    assert(second == 77i64)
    let third = ArcBox.with_ref(in box_v, |in v| {
        Vec.clear(inout xs)
        Vec.push(inout xs, 99i64)
        v + xs[0usize]
    })
    assert(Vec.len(xs) == 1usize)
    assert(xs[0usize] == 99i64)
    first + second + third
}

fn main() needs Alloc {
    // 1. Live f64 values survive ArcBox.with_mut and ArcBox.with_ref callbacks that clobber XMM regs.
    let fp_sum = check_xmm_preserved_across_arc_callbacks()
    assert(fp_sum == 26.25)

    // 2. Captured Vec mutations inside ArcBox.with_mut/with_ref invalidate native BCE and GVN state.
    let vec_sum = check_bce_gvn_invalidated_across_arc_callbacks()
    assert(vec_sum == 10i64 + 77i64 + (82i64 + 99i64))

    // 3. Nested with Alloc inside a custom Allocator.alloc method preserves the outer thread slot.
    var na = NestingAlloc.new()
    with Alloc = na {
        var ys = Vec.[i64].new()
        for i in 0i64..32i64 {
            Vec.push(inout ys, i * 2i64)
        }
        assert(Vec.len(ys) == 32usize)
        let a = ArcBox.[Vec[i64]].new(move ys)
        let got = ArcBox.with_ref(in a, |in v| v[0usize] + v[31usize])
        assert(got == 62i64)
    }
    assert(na.nested_runs >= 2usize)
    assert(!mem.TestingAllocator.has_leaks(in na.outer))
    assert(mem.TestingAllocator.double_free_count(in na.outer) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in na.outer) == 0usize)
    assert(!mem.TestingAllocator.has_leaks(in na.inner))
    assert(mem.TestingAllocator.double_free_count(in na.inner) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in na.inner) == 0usize)

    io.println("arc_native_regressions_ok")
}
)",
                                "arc_native_regressions_ok\n", "stria_sync_arc_native_reg");
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdSyncTest, StdSyncModulesPassInlineTests)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const std::vector<std::string> modules = {
        "sync/atomic.stria",    "sync/futex.stria",   "sync/thread.stria",     "sync/arc.stria",
        "sync/mutex.stria",     "sync/rwlock.stria",  "sync/condvar.stria",    "sync/semaphore.stria",
        "sync/once_lock.stria", "sync/barrier.stria", "sync/wait_group.stria", "sync/channel.stria",
        "sync.stria",
    };
    const ProcResult res = StriaSelfHost::runStdModuleBatchInlineTests(STRIA_BOOTSTRAP_BIN_PATH, stdDir, modules);
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    for (const auto& mod : modules) {
        SCOPED_TRACE(mod);
        const std::string filter = StriaSelfHost::stdModuleFilter(mod);
        EXPECT_NE(res.stdoutText.find("PASS " + filter), std::string::npos) << mod << ":\n" << res.stdoutText;
    }
}
#endif

} // namespace StdSyncTestDetail
