// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdCrossOsSysLogTestDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

const std::vector<std::string>& crossOsModules()
{
    static const std::vector<std::string> kModules = {
        "os.stria",         "sys/poller.stria", "log.stria",      "os/posix.stria",
        "os/signals.stria", "sys/flock.stria",  "sys/mmap.stria", "sys/slab.stria",
    };
    return kModules;
}

const std::vector<std::string>& crossOsTargets()
{
    static const std::vector<std::string> kTargets = {
        "x86_64-linux-gnu", "x86_64-freebsd", "aarch64-macos", "x86_64-windows-gnu", "wasm32-wasi",
    };
    return kTargets;
}

void verifyCheckMatrix(const std::string& compilerBin)
{
    const std::filesystem::path stdRoot = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto outcome = StriaSelfHost::checkStdModuleMatrix(compilerBin, stdRoot, crossOsModules(), crossOsTargets());
    ASSERT_TRUE(outcome.missingModules.empty()) << outcome.missingModules.front();
    ASSERT_EQ(outcome.targets.size(), crossOsTargets().size());
    for (const auto& t : outcome.targets) {
        SCOPED_TRACE(t.target + " via " + compilerBin);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
    }
}

TEST(StdCrossOsSysLogTest, BootstrapCheckPassesAcrossAllTargets)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    verifyCheckMatrix(std::string(STRIA_BOOTSTRAP_BIN_PATH));
}

TEST(StdCrossOsSysLogTest, PollerPortableInlineTestsPass)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto pollerPath = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "sys" / "poller.stria";
    const ProcResult res = runCommand({
        STRIA_BOOTSTRAP_BIN_PATH,
        "test",
        pollerPath.string(),
        "--filter",
        "std/sys/poller::poller interest flags and portable helpers",
        "--no-tests=error",
    });
    EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
}

#if defined(__linux__) && defined(__x86_64__)

void runAcrossC11Backends(const std::filesystem::path& workDir, const std::string& stem, std::string_view src,
                          std::string_view expectedStdout, std::string_view expectedStderrSubstr)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDir = stdDirStr();
    const auto srcPath = workDir / (stem + ".stria");
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const std::string& cc = compilers[0];

    struct LaneRes
    {
        ProcResult emitRes;
        bool built = false;
        std::string ccErr;
        ProcResult runRes;
    };
    LaneRes lanes[2];
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            const bool isBoot = (lane == 0U);
            const std::string bin = isBoot ? std::string(STRIA_BOOTSTRAP_BIN_PATH) : selfHost->native.string();
            const auto cPath = workDir / (stem + (isBoot ? "_boot.c" : "_sh.c"));
            const auto binPath = workDir / (stem + (isBoot ? "_boot_bin" : "_sh_c_bin"));
            lanes[lane].emitRes = StriaTest::runCommandWithEnv({bin, "emit-c", srcPath.string(), "-o", cPath.string()},
                                                               {{"STRIA_STD_DIR", stdDir}});
            if (lanes[lane].emitRes.exitCode == 0) {
                lanes[lane].built = StriaSelfHost::buildStandaloneProgram(cPath, cc, binPath, lanes[lane].ccErr);
                if (lanes[lane].built) {
                    lanes[lane].runRes = runCommand({binPath.string()});
                }
            }
        },
        2U);

    for (size_t lane = 0U; lane < 2U; ++lane) {
        SCOPED_TRACE(stem + (lane == 0U ? " [bootstrap C11]" : " [self-hosted C11]"));
        ASSERT_EQ(lanes[lane].emitRes.exitCode, 0) << "stdout:\n"
                                                   << lanes[lane].emitRes.stdoutText << "\nstderr:\n"
                                                   << lanes[lane].emitRes.stderrText;
        ASSERT_TRUE(lanes[lane].built) << lanes[lane].ccErr;
        EXPECT_EQ(lanes[lane].runRes.exitCode, 0) << "stdout:\n"
                                                  << lanes[lane].runRes.stdoutText << "\nstderr:\n"
                                                  << lanes[lane].runRes.stderrText;
        EXPECT_EQ(lanes[lane].runRes.stdoutText, expectedStdout);
        if (!expectedStderrSubstr.empty()) {
            EXPECT_NE(lanes[lane].runRes.stderrText.find(expectedStderrSubstr), std::string::npos)
                << lanes[lane].runRes.stderrText;
        }
    }
}

void runAcrossAllBackends(const std::filesystem::path& workDir, const std::string& stem, std::string_view src,
                          std::string_view expectedStdout, std::string_view expectedStderrSubstr)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDir = stdDirStr();
    const auto srcPath = workDir / (stem + ".stria");
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const std::string& cc = compilers[0];

    struct LaneRes
    {
        ProcResult emitOrBuildRes;
        bool built = false;
        std::string ccErr;
        ProcResult runRes;
    };
    LaneRes lanes[3];
    StriaTest::runInParallel(
        3U,
        [&](size_t lane) {
            if (lane < 2U) {
                const bool isBoot = (lane == 0U);
                const std::string bin = isBoot ? std::string(STRIA_BOOTSTRAP_BIN_PATH) : selfHost->native.string();
                const auto cPath = workDir / (stem + (isBoot ? "_boot.c" : "_sh.c"));
                const auto binPath = workDir / (stem + (isBoot ? "_boot_bin" : "_sh_c_bin"));
                lanes[lane].emitOrBuildRes = StriaTest::runCommandWithEnv(
                    {bin, "emit-c", srcPath.string(), "-o", cPath.string()}, {{"STRIA_STD_DIR", stdDir}});
                if (lanes[lane].emitOrBuildRes.exitCode == 0) {
                    lanes[lane].built = StriaSelfHost::buildStandaloneProgram(cPath, cc, binPath, lanes[lane].ccErr);
                    if (lanes[lane].built) {
                        lanes[lane].runRes = runCommand({binPath.string()});
                    }
                }
            } else {
                const auto binPath = workDir / (stem + "_native_bin");
                lanes[lane].emitOrBuildRes = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", binPath.string()},
                    {{"STRIA_STD_DIR", stdDir}, {"PATH", ""}});
                lanes[lane].built = (lanes[lane].emitOrBuildRes.exitCode == 0);
                if (lanes[lane].built) {
                    lanes[lane].runRes = runCommand({binPath.string()});
                }
            }
        },
        3U);

    static constexpr const char* kLabels[3] = {
        " [bootstrap C11]",
        " [self-hosted C11]",
        " [self-hosted native ELF64]",
    };
    for (size_t lane = 0U; lane < 3U; ++lane) {
        SCOPED_TRACE(stem + kLabels[lane]);
        ASSERT_EQ(lanes[lane].emitOrBuildRes.exitCode, 0) << "stdout:\n"
                                                          << lanes[lane].emitOrBuildRes.stdoutText << "\nstderr:\n"
                                                          << lanes[lane].emitOrBuildRes.stderrText;
        ASSERT_TRUE(lanes[lane].built) << lanes[lane].ccErr;
        EXPECT_EQ(lanes[lane].runRes.exitCode, 0) << "stdout:\n"
                                                  << lanes[lane].runRes.stdoutText << "\nstderr:\n"
                                                  << lanes[lane].runRes.stderrText;
        EXPECT_EQ(lanes[lane].runRes.stdoutText, expectedStdout);
        if (!expectedStderrSubstr.empty()) {
            EXPECT_NE(lanes[lane].runRes.stderrText.find(expectedStderrSubstr), std::string::npos)
                << lanes[lane].runRes.stderrText;
        }
    }
}

TEST(StdCrossOsSysLogTest, SelfHostNativeCheckPassesAcrossAllTargets)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    verifyCheckMatrix(selfHost->native.string());
}

TEST(StdCrossOsSysLogTest, PollerFullInlineTestsPassInBootstrapAndSelfHost)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto pollerPath = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "sys" / "poller.stria";

    {
        SCOPED_TRACE("bootstrap stria test std/sys/poller.stria");
        const ProcResult bootRes = runCommand({
            STRIA_BOOTSTRAP_BIN_PATH,
            "test",
            pollerPath.string(),
            "--filter",
            "std/sys/poller::",
            "--no-tests=error",
        });
        EXPECT_EQ(bootRes.exitCode, 0) << "stdout:\n" << bootRes.stdoutText << "\nstderr:\n" << bootRes.stderrText;
    }

    {
        SCOPED_TRACE("self-hosted stria test std/sys/poller.stria");
        const ProcResult shRes = runCommand({
            selfHost->native.string(),
            "test",
            pollerPath.string(),
            "--filter",
            "std/sys/poller::",
            "--no-tests=error",
        });
        EXPECT_EQ(shRes.exitCode, 0) << "stdout:\n" << shRes.stdoutText << "\nstderr:\n" << shRes.stderrText;
    }
}

TEST(StdCrossOsSysLogTest, PollerPipesReadWriteOneshotHupAndDropAcrossAllBackends)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_poller_rt");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const char* src = R"(
module poller_rt_test

import std/os/errno as errno
import std/os/linux as linux
import std/sys/poller as poller

@flat
struct DrainBuf {
    bytes: [u8; 16],
}

fn main() -> i32 needs Alloc {
    let (rc, rfd, wfd) = linux.pipe2(linux.O_CLOEXEC | linux.O_NONBLOCK)
    if rc != 0 {
        return 1
    }

    var p = poller.Poller.new() catch |_| {
        return 2
    }
    var evs = Vec.[poller.PollEvent].new()

    // Empty poller with timeout 0 returns immediately with 0 events.
    let n0 = poller.Poller.wait(inout p, inout evs, 0) catch |_| {
        return 3
    }
    if (n0 != 0usize) or (!Vec.is_empty(evs)) {
        return 4
    }

    // Register read and write ends.
    let _ = (poller.Poller.register(inout p, rfd, 11u64, poller.READABLE) catch |_| {
        return 5
    })
    let _ = (poller.Poller.register(inout p, wfd, 22u64, poller.WRITABLE) catch |_| {
        return 6
    })
    if poller.Poller.len(in p) != 2usize {
        return 7
    }

    // Duplicate registration fails with EEXIST.
    var saw_dup = false
    let _ = (poller.Poller.register(inout p, rfd, 99u64, poller.READABLE) catch |e| {
        saw_dup = (e == errno.EEXIST)
    })
    if !saw_dup {
        return 8
    }

    // Pipe write end is immediately writable.
    let nw = poller.Poller.wait(inout p, inout evs, 100) catch |_| {
        return 9
    }
    if (nw != 1usize) or (evs[0usize].fd != wfd) or (evs[0usize].token != 22u64) or (!evs[0usize].writable) {
        return 10
    }

    // Deregister write end, write bytes, verify readable event with exact token.
    let _ = (poller.Poller.deregister(inout p, wfd) catch |_| {
        return 11
    })
    if linux.write(wfd, "ping") != 4i64 {
        return 12
    }
    let nr = poller.Poller.wait(inout p, inout evs, 100) catch |_| {
        return 13
    }
    if (nr != 1usize) or (evs[0usize].fd != rfd) or (evs[0usize].token != 11u64) or (!evs[0usize].readable) {
        return 14
    }

    // Modify to ONESHOT with new token, verify single firing until re-armed.
    let _ = (poller.Poller.modify(inout p, rfd, 33u64, poller.Interest.with_oneshot(poller.READABLE)) catch |_| {
        return 15
    })
    let n1 = poller.Poller.wait(inout p, inout evs, 100) catch |_| {
        return 16
    }
    if (n1 != 1usize) or (evs[0usize].token != 33u64) or (!evs[0usize].readable) {
        return 17
    }
    let n2 = poller.Poller.wait(inout p, inout evs, 0) catch |_| {
        return 18
    }
    if n2 != 0usize {
        return 19
    }

    // Drain bytes, re-arm READABLE, close write end, and verify HUP fires.
    var dbuf = DrainBuf.{ ..zeroed }
    var dslice = Slice.as_mut(inout dbuf.bytes)
    if linux.read_mut(rfd, inout dslice) != 4i64 {
        return 20
    }
    let _ = (poller.Poller.modify(inout p, rfd, 44u64, poller.READABLE) catch |_| {
        return 21
    })
    if linux.close(wfd) != 0 {
        return 22
    }
    let nh = poller.Poller.wait(inout p, inout evs, 100) catch |_| {
        return 23
    }
    if (nh != 1usize) or (evs[0usize].fd != rfd) or (evs[0usize].token != 44u64) or (!evs[0usize].hup) {
        return 24
    }

    // Close and drop safely, verifying closed poller rejects subsequent wait.
    if poller.Poller.close(inout p) != 0 {
        return 25
    }
    if !poller.Poller.is_closed(in p) {
        return 26
    }
    var closed_bad = false
    let _ = (poller.Poller.wait(inout p, inout evs, 0) catch |e| {
        closed_bad = (e == errno.EBADF)
        0usize
    })
    if !closed_bad {
        return 27
    }
    let _ = linux.close(rfd)
    poller.Poller.drop(move p)
    io.println("poller-ok")
    0
}
)";

    runAcrossAllBackends(guard.path(), "poller_rt", src, "poller-ok\n", "");
}

TEST(StdCrossOsSysLogTest, LogStructuredJsonRfc3339FilterStreamAndCapLogAcrossAllBackends)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_log_rt");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const char* src = R"(
module log_rt_test

import std/io/stream as stream
import std/log as log
import std/time/civil as civil

fn main() -> i32 needs Alloc {
    // 1. Structured fields, RFC 3339 timestamp, and JSON record formatting.
    var fields = Vec.[log.Field].new()
    Vec.push(inout fields, log.Field.str("env", "prod"))
    Vec.push(inout fields, log.Field.uint("port", 443u64))
    let fview = Vec.as_slice(fields)

    let dt = civil.DateTime.from_unix_secs(1700000000i64)
    let timed = log.format_record_with_time(dt, log.Level.Info, "svc", "up", fview)
    if String.as_str(timed) != "2023-11-14T22:13:20Z [INFO] svc: up env=prod port=443" {
        return 1
    }
    let js = log.format_json_record(Option.[civil.DateTime].Some(dt), log.Level.Error, "svc", "oops", fview)
    if String.as_str(js) != "{\"ts\":\"2023-11-14T22:13:20Z\",\"level\":\"ERROR\",\"target\":\"svc\",\"msg\":\"oops\",\"fields\":{\"env\":\"prod\",\"port\":\"443\"}}" {
        return 2
    }

    // 2. Live RFC 3339 timestamp via std/time/instant + std/time/civil.
    var live_ts_log = log.Logger.with_timestamps(log.Logger.with_capture(log.Level.Info), true)
    log.Logger.info_kv(inout live_ts_log, "clock", "tick", fview)
    if log.Logger.captured_len(in live_ts_log) != 1usize {
        return 3
    }
    match log.Logger.captured_at(in live_ts_log, 0usize) {
        .Some(rec) => {
            if (Slice.len(rec) < 25usize) or (rec[4usize] != '-') or (rec[10usize] != 'T') {
                return 4
            }
        }
        .None => {
            return 5
        }
    }

    // 3. RUST_LOG-style LevelFilter with longest-prefix precedence.
    let flt = log.parse_filter("warn,net=info,net.http=debug,db=off")
    if !log.LevelFilter.is_enabled(in flt, log.Level.Debug, "net.http") {
        return 6
    }
    if log.LevelFilter.is_enabled(in flt, log.Level.Debug, "net.tcp") {
        return 7
    }
    if !log.LevelFilter.is_enabled(in flt, log.Level.Info, "net.tcp") {
        return 8
    }
    if log.LevelFilter.is_enabled(in flt, log.Level.Error, "db.query") {
        return 9
    }

    // 4. Filtered Logger + pluggable stream.Write sink.
    var filtered_logger = log.Logger.with_filter(log.Logger.with_capture(log.Level.Off), move flt)
    var sink = stream.Cursor.new()
    let _ = (log.write_to_stream(in filtered_logger, inout sink, log.Level.Debug, "net.tcp", "drop", fview) catch |_| {
        return 10
    })
    if Slice.len(stream.Cursor.as_slice(in sink)) != 0usize {
        return 11
    }
    let _ = (log.write_to_stream(in filtered_logger, inout sink, log.Level.Debug, "net.http", "keep", fview) catch |_| {
        return 12
    })
    if stream.Cursor.as_str(in sink) != "[DEBUG] net.http: keep env=prod port=443\n" {
        return 13
    }

    // 5. Cross-OS stderr emission via std/os.write_stderr.
    var stderr_log = log.Logger.new(log.Level.Info)
    log.Logger.info(inout stderr_log, "cross", "stderr-cross-ok")
    io.println("log-ok")
    0
}
)";

    runAcrossAllBackends(guard.path(), "log_rt", src, "log-ok\n", "[INFO] cross: stderr-cross-ok\n");

    const char* capSrc = R"(
module log_cap_test

import std/log as log

fn emit_via_cap() needs log.Log, Alloc {
    log.emit_debug("net.tcp", "suppressed-debug")
    log.emit_info("net.http", "request-start")
    var kvs = Vec.[log.Field].new()
    Vec.push(inout kvs, log.Field.int("status", 200i64))
    Vec.push(inout kvs, log.Field.flag("cached", true))
    log.emit(log.Level.Warn, "net.http", "slow-path", Vec.as_slice(kvs))
}

fn main() -> i32 needs Alloc {
    let flt = log.parse_filter("warn,net=info,net.http=debug,db=off")
    var filtered_logger = log.Logger.with_filter(log.Logger.with_capture(log.Level.Off), move flt)

    let ans_with = log.with_logger.[i32](inout filtered_logger, || {
        emit_via_cap()
        19
    })
    if (ans_with != 19) or (log.Logger.captured_len(in filtered_logger) != 2usize) {
        return 1
    }
    match log.Logger.captured_at(in filtered_logger, 0usize) {
        .Some(s) => {
            if s != "[INFO] net.http: request-start" {
                return 2
            }
        }
        .None => {
            return 3
        }
    }
    match log.Logger.captured_at(in filtered_logger, 1usize) {
        .Some(s) => {
            if s != "[WARN] net.http: slow-path status=200 cached=true" {
                return 4
            }
        }
        .None => {
            return 5
        }
    }

    let (cap_val, cap_lines) = log.with_capture_log.[i32](log.Level.Warn, || {
        emit_via_cap()
        55
    })
    if (cap_val != 55) or (Vec.len(cap_lines) != 1usize) {
        return 6
    }
    if String.as_str(cap_lines[0usize]) != "[WARN] net.http: slow-path status=200 cached=true" {
        return 7
    }

    io.println("log-cap-ok")
    0
}
)";

    runAcrossAllBackends(guard.path(), "log_cap_rt", capSrc, "log-cap-ok\n", "");
}

TEST(StdCrossOsSysLogTest, MemFdSealingAndSysRegressionsAcrossAllBackends)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_sys_regress");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const char* src = R"(
module sys_regress_test

import std/os/errno as errno
import std/os/linux as linux
import std/os/posix as posix
import std/os/signals as signals
import std/sys/flock as flock
import std/sys/mmap as mmap
import std/sys/slab as slab

@flat
struct ReadBuf16 {
    bytes: [u8; 16],
}

fn main() -> i32 needs Alloc {
    // 1. Test MemFd sealing with shrink, grow, write, and lock seals.
    var mfd = mmap.MemFd.create_with_flags("stria_seal_rt", 4096usize, mmap.MFD_ALLOW_SEALING) catch |_| {
        return 1
    }
    let s0 = mmap.MemFd.get_seals(in mfd) catch |_| {
        return 2
    }
    if s0 != 0u32 {
        return 3
    }
    let nw = mmap.MemFd.write_at(in mfd, 0i64, "sealed-data") catch |_| {
        return 4
    }
    if nw != 11usize {
        return 5
    }
    let _ = (mmap.MemFd.add_seals(in mfd, mmap.F_SEAL_SHRINK | mmap.F_SEAL_GROW | mmap.F_SEAL_WRITE) catch |_| {
        return 6
    })
    let s1 = mmap.MemFd.get_seals(in mfd) catch |_| {
        return 7
    }
    let want_seals = mmap.F_SEAL_SHRINK | mmap.F_SEAL_GROW | mmap.F_SEAL_WRITE
    if (s1 & want_seals) != want_seals {
        return 8
    }

    var write_failed = false
    let _ = (mmap.MemFd.write_at(in mfd, 0i64, "nope") catch |e| {
        write_failed = (e == errno.EPERM)
        0usize
    })
    if !write_failed {
        return 9
    }

    var shrink_failed = false
    let _ = (mmap.MemFd.truncate(inout mfd, 128usize) catch |e| {
        shrink_failed = (e == errno.EPERM)
    })
    if !shrink_failed {
        return 10
    }

    var grow_failed = false
    let _ = (mmap.MemFd.truncate(inout mfd, 8192usize) catch |e| {
        grow_failed = (e == errno.EPERM)
    })
    if !grow_failed {
        return 11
    }

    // Lock seals permanently with F_SEAL_SEAL.
    let _ = (mmap.MemFd.add_seals(in mfd, mmap.F_SEAL_SEAL) catch |_| {
        return 12
    })
    let s2 = mmap.MemFd.get_seals(in mfd) catch |_| {
        return 13
    }
    if (s2 & mmap.F_SEAL_SEAL) == 0u32 {
        return 14
    }
    var reseal_failed = false
    let _ = (mmap.MemFd.add_seals(in mfd, mmap.F_SEAL_FUTURE_WRITE) catch |e| {
        reseal_failed = (e == errno.EPERM)
    })
    if !reseal_failed {
        return 15
    }

    // Reading sealed memfd still succeeds and returns original bytes.
    var rb = ReadBuf16.{ ..zeroed }
    var rs = Slice.sub(Slice.as_mut(inout rb.bytes), 0usize, 11usize)
    let nr = mmap.MemFd.read_at(in mfd, 0i64, inout rs) catch |_| {
        return 16
    }
    if (nr != 11usize) or (Slice.sub(Slice.as_view(rb.bytes), 0usize, 11usize) != "sealed-data") {
        return 17
    }
    if mmap.MemFd.close(inout mfd) != 0 {
        return 18
    }

    // 2. mmap + slab regression.
    var sa = slab.SlabAllocator.new()
    let p = slab.SlabAllocator.alloc(inout sa, 64usize) catch |_| {
        return 19
    }
    if !slab.SlabAllocator.write_u64(inout sa, p, 0usize, 0xCAFE_BABE_1234_5678u64) {
        return 20
    }
    match slab.SlabAllocator.read_u64(in sa, p, 0usize) {
        .Some(v) => {
            if v != 0xCAFE_BABE_1234_5678u64 {
                return 21
            }
        }
        .None => {
            return 22
        }
    }
    if !slab.SlabAllocator.free(inout sa, p, 64usize) {
        return 23
    }
    slab.SlabAllocator.destroy(inout sa)

    // 3. Acquire and release an exclusive flock on a memfd descriptor.
    var lock_mfd = mmap.MemFd.create("stria_flock_rt", 64usize) catch |_| {
        return 24
    }
    var lk = flock.FileLock.acquire_exclusive(lock_mfd.fd) catch |_| {
        return 25
    }
    let _ = (flock.FileLock.release(inout lk) catch |_| {
        return 26
    })
    let _ = mmap.MemFd.close(inout lock_mfd)

    // 4. posix + signals regression.
    let pid = posix.getpid()
    if pid <= 0 {
        return 27
    }
    let _ = (posix.send_signal(pid, 0) catch |_| {
        return 28
    })
    var sw = signals.SignalWatcher.watch(signals.bit(signals.SIGHUP)) catch |_| {
        return 29
    }
    if linux.kill(pid, signals.SIGHUP) != 0 {
        signals.SignalWatcher.close(inout sw)
        return 30
    }
    match signals.SignalWatcher.poll_signal(inout sw) {
        .Some(sig) => {
            if sig != signals.SIGHUP {
                signals.SignalWatcher.close(inout sw)
                return 31
            }
        }
        .None => {
            signals.SignalWatcher.close(inout sw)
            return 32
        }
    }
    signals.SignalWatcher.close(inout sw)

    io.println("sys-regress-ok")
    0
}
)";

    runAcrossAllBackends(guard.path(), "sys_regress", src, "sys-regress-ok\n", "");
}

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace StdCrossOsSysLogTestDetail
