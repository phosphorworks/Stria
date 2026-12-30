// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdCrossOsFsIoSyncTestDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

const std::vector<const char*>& crossOsTargets()
{
    static const std::vector<const char*> kTargets = {
        "x86_64-linux-gnu", "x86_64-freebsd", "aarch64-macos", "x86_64-macos", "x86_64-windows-gnu", "wasm32-wasi",
    };
    return kTargets;
}

const std::vector<const char*>& allVerifiedStdModules()
{
    static const std::vector<const char*> kModules = {
        "time/system.stria",    "io/fd.stria",        "io/buf_reader.stria",    "io/buf_writer.stria",
        "fs/ops.stria",         "fs.stria",           "testing/temp_dir.stria", "sync/atomic.stria",
        "sync/arc.stria",       "sync/barrier.stria", "sync/channel.stria",     "sync/condvar.stria",
        "sync/futex.stria",     "sync/mutex.stria",   "sync/once_lock.stria",   "sync/rwlock.stria",
        "sync/semaphore.stria", "sync/thread.stria",  "sync/wait_group.stria",  "sync.stria",
    };
    return kModules;
}

const char* combinedCrossOsProbeSource()
{
    return R"(
module cross_os_fs_io_sync_probe

import std/fs as fs
import std/io/buf_reader as buf_reader
import std/io/buf_writer as buf_writer
import std/io/fd as fd
import std/sync as sync
import std/sync/futex as futex
import std/sync/thread as thread
import std/testing/temp_dir as temp_dir
import std/time/duration as duration
import std/time/system as system_time

fn main() -> i32 needs Alloc {
    let now = system_time.SystemTime.now()
    let _ = system_time.SystemTime.unix_secs(now)
    let _ = fd.stdin()
    let _ = fd.stdout()
    let _ = fd.stderr()
    var br = buf_reader.BufReader.with_capacity(0, 16usize)
    var bw = buf_writer.BufWriter.with_capacity(1, 16usize)
    let _ = buf_reader.BufReader.capacity(in br)
    let _ = buf_writer.BufWriter.capacity(in bw)
    let _ = fs.exists("probe")
    let _ = (fs.read_dir(".") catch |_| Vec.[String].new())
    let td = temp_dir.TempDir.new("probe") catch |_| temp_dir.TempDir.{ dir_path: String.new() }
    if String.len(td.dir_path) > 0usize {
        temp_dir.TempDir.cleanup(move td)
    }
    let fx = futex.Futex.new(1u32)
    let _ = futex.wait_timeout_ns(in fx, 2u32, 0i64)
    let _ = futex.wake_one(in fx)
    let _ = thread.available_parallelism()
    let _ = thread.current_tid()
    thread.yield_now()
    thread.sleep(duration.Duration.from_nanos(0u64))
    let m = sync.Mutex.[i32].new(7)
    let _ = sync.Mutex.[i32].get(in m)
    0
}
)";
}

const char* futexOnlyProbeSource()
{
    return R"(
module cross_os_futex_only_probe

import std/sync/futex as futex

fn main() -> i32 {
    let fx = futex.Futex.new(3u32)
    let _ = futex.wait_timeout_ns(in fx, 4u32, 0i64)
    let _ = futex.wake_one(in fx)
    let _ = futex.wake_all(in fx)
    0
}
)";
}

void verifyCheckMatrix(const std::string& compilerBin)
{
    const std::filesystem::path stdRoot = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    std::vector<std::string> mods;
    for (const char* relMod : allVerifiedStdModules()) {
        mods.emplace_back(relMod);
    }
    std::vector<std::string> tgts;
    for (const char* target : crossOsTargets()) {
        tgts.emplace_back(target);
    }
    const auto outcome = StriaSelfHost::checkStdModuleMatrix(compilerBin, stdRoot, mods, tgts);
    for (const auto& missing : outcome.missingModules) {
        ADD_FAILURE() << "missing std module: " << missing;
    }
    ASSERT_EQ(outcome.targets.size(), tgts.size());
    for (const auto& tc : outcome.targets) {
        SCOPED_TRACE(tc.target);
        EXPECT_EQ(tc.result.exitCode, 0) << "stdout:\n"
                                         << tc.result.stdoutText << "\nstderr:\n"
                                         << tc.result.stderrText;
        EXPECT_TRUE(tc.result.stderrText.empty()) << tc.result.stderrText;
        EXPECT_NE(tc.result.stdoutText.find("\"ok\":true"), std::string::npos) << tc.result.stdoutText;
        EXPECT_NE(tc.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << tc.result.stdoutText;
    }
}

void verifyCombinedEmitCMatrix(const std::string& compilerBin, const std::filesystem::path& workDir,
                               const std::filesystem::path& srcPath)
{
    struct TargetEmitExpectation
    {
        const char* target;
        const char* expectedToken1;
        const char* expectedToken2;
        const char* forbiddenToken1;
        const char* forbiddenToken2;
    };
    const TargetEmitExpectation checks[] = {
        {"x86_64-linux-elf", "futex_wait_addr_timeout", "getdents64", "WaitOnAddress", nullptr},
        {"x86_64-freebsd-elf", "umtx_wait_addr_timeout", "getdirentries", "WaitOnAddress", nullptr},
        {"aarch64-macos-macho", "__ulock_wait", "pthread_threadid_np", "getdents64", nullptr},
        {"x86_64-macos-macho", "stat64", "__ulock_wait", "getdents64", nullptr},
        {"x86_64-windows-pe", "WaitOnAddress", "FindFirstFileW", "getdents64", nullptr},
        {"wasm32-wasi", "stria_", nullptr, "getdents64", "WaitOnAddress"},
    };

    for (const auto& tc : checks) {
        SCOPED_TRACE(tc.target);
        const auto cPath = workDir / (std::string(tc.target) + ".c");
        const ProcResult emitRes = runCommand({
            compilerBin,
            "emit-c",
            "--target",
            tc.target,
            srcPath.string(),
            "-o",
            cPath.string(),
        });
        EXPECT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            continue;
        }
        std::string cCode;
        const bool readOk = StriaSelfHost::readFileBytes(cPath, cCode);
        EXPECT_TRUE(readOk) << cPath.string();
        if (!readOk) {
            continue;
        }
        if (tc.expectedToken1 != nullptr) {
            EXPECT_NE(cCode.find(tc.expectedToken1), std::string::npos) << tc.target;
        }
        if (tc.expectedToken2 != nullptr) {
            EXPECT_NE(cCode.find(tc.expectedToken2), std::string::npos) << tc.target;
        }
        if (tc.forbiddenToken1 != nullptr) {
            EXPECT_EQ(cCode.find(tc.forbiddenToken1), std::string::npos) << tc.target;
        }
        if (tc.forbiddenToken2 != nullptr) {
            EXPECT_EQ(cCode.find(tc.forbiddenToken2), std::string::npos) << tc.target;
        }
    }
}

void verifyFutexOnlyAtomicsWithoutSyscall(const std::string& compilerBin, const std::filesystem::path& workDir,
                                          const std::filesystem::path& srcPath)
{
    const char* targets[] = {"x86_64-windows-pe", "aarch64-macos-macho"};
    for (const char* target : targets) {
        SCOPED_TRACE(target);
        const auto cPath = workDir / (std::string("futex_only_") + target + ".c");
        const ProcResult emitRes = runCommand({
            compilerBin,
            "emit-c",
            "--target",
            target,
            srcPath.string(),
            "-o",
            cPath.string(),
        });
        EXPECT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            continue;
        }
        std::string cCode;
        const bool readOk = StriaSelfHost::readFileBytes(cPath, cCode);
        EXPECT_TRUE(readOk) << cPath.string();
        if (!readOk) {
            continue;
        }
        EXPECT_NE(cCode.find("stria_sys_atomic_load_u32_acq"), std::string::npos) << target;
        EXPECT_EQ(cCode.find("#include <sys/syscall.h>"), std::string::npos) << target;
        EXPECT_EQ(cCode.find("#include <windows.h>"), std::string::npos) << target;
    }
}

TEST(StdCrossOsFsIoSyncTest, BootstrapChecksAllFsIoTimeTempDirAndSyncModulesAcrossAllTargets)
{
    verifyCheckMatrix(STRIA_BOOTSTRAP_BIN_PATH);
}

TEST(StdCrossOsFsIoSyncTest, CombinedCrossOsProgramEmitsTargetSpecificC11AcrossAllTargets)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_cross_os_fs_io_sync_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, combinedCrossOsProbeSource()));
    verifyCombinedEmitCMatrix(STRIA_BOOTSTRAP_BIN_PATH, guard.path(), srcPath);
}

TEST(StdCrossOsFsIoSyncTest, BootstrapFutexOnlyEmitsAtomicsWithoutSyscallHeaders)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_cross_os_futex_only_boot");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "futex_only.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, futexOnlyProbeSource()));
    verifyFutexOnlyAtomicsWithoutSyscall(STRIA_BOOTSTRAP_BIN_PATH, guard.path(), srcPath);
}

#if defined(__linux__) && defined(__x86_64__)

TEST(StdCrossOsFsIoSyncTest, SelfHostChecksAllFsIoTimeTempDirAndSyncModulesAcrossAllTargets)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifyCheckMatrix(selfHost->native.string());
}

TEST(StdCrossOsFsIoSyncTest, SelfHostEmitsTargetSpecificC11AndRunsHostC11Binary)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_cross_os_fs_io_sync_sh_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, combinedCrossOsProbeSource()));
    verifyCombinedEmitCMatrix(selfHost->native.string(), guard.path(), srcPath);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto linuxCPath = guard.path() / "x86_64-linux-elf.c";
    const auto hostCBin = guard.path() / "host_c11_bin";
    std::string ccErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(linuxCPath, compilers[0], hostCBin, ccErr)) << ccErr;

    const StriaTest::ScopedSetEnv setTmp("TMPDIR", guard.path().string());
    const ProcResult runRes = runCommand({hostCBin.string()});
    EXPECT_EQ(runRes.exitCode, 0) << runRes.stderrText;
}

TEST(StdCrossOsFsIoSyncTest, SelfHostFutexOnlyEmitsAtomicsWithoutSyscallHeaders)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_cross_os_futex_only_sh");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "futex_only.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, futexOnlyProbeSource()));
    verifyFutexOnlyAtomicsWithoutSyscall(selfHost->native.string(), guard.path(), srcPath);
}

TEST(StdCrossOsFsIoSyncTest, NativeLinuxEndToEndFsIoTimeTempDirAndSyncSmoke)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_cross_os_fs_io_sync_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const char* src = R"(
module cross_os_e2e

import std/fs as fs
import std/io/buf_reader as buf_reader
import std/io/buf_writer as buf_writer
import std/io/fd as fd
import std/io/stream as stream
import std/sync as sync
import std/sync/futex as futex
import std/sync/thread as thread
import std/testing/temp_dir as temp_dir
import std/time/duration as duration
import std/time/system as system_time

fn main() -> i32 needs Alloc {
    let now = system_time.SystemTime.now()
    if system_time.SystemTime.unix_secs(now) < 1577836800i64 {
        return 1
    }

    let td = temp_dir.TempDir.new("stria_e2e_xplat") catch |_| {
        return 2
    }
    let fpath = temp_dir.TempDir.join(in td, "sample.txt")
    let fpath_s = String.as_str(fpath)
    let _ = (fs.write_file(fpath_s, "hello\nworld\n") catch |_| {
        temp_dir.TempDir.cleanup(move td)
        return 3
    })

    let rf = fs.File.open(fpath_s) catch |_| {
        temp_dir.TempDir.cleanup(move td)
        return 4
    }
    var br = buf_reader.BufReader.with_capacity(fs.File.raw_fd(in rf), 4usize)
    let l1 = buf_reader.BufReader.read_line(inout br) catch |_| Option.[String].None
    match move l1 {
        .Some(s) => {
            if String.as_str(s) != "hello\n" {
                let _ = (fs.File.close(move rf) catch |_| {})
                temp_dir.TempDir.cleanup(move td)
                return 5
            }
        }
        .None => {
            let _ = (fs.File.close(move rf) catch |_| {})
            temp_dir.TempDir.cleanup(move td)
            return 6
        }
    }
    let _ = (fs.File.close(move rf) catch |_| {})

    let wpath = temp_dir.TempDir.join(in td, "out.txt")
    let wf = fs.File.create(String.as_str(wpath)) catch |_| {
        temp_dir.TempDir.cleanup(move td)
        return 7
    }
    var bw = buf_writer.BufWriter.with_capacity(fs.File.raw_fd(in wf), 4usize)
    let _ = (buf_writer.BufWriter.write_line(inout bw, "buffered-ok") catch |_| {
        let _ = (fs.File.close(move wf) catch |_| {})
        temp_dir.TempDir.cleanup(move td)
        return 8
    })
    let _ = (buf_writer.BufWriter.flush(inout bw) catch |_| {
        let _ = (fs.File.close(move wf) catch |_| {})
        temp_dir.TempDir.cleanup(move td)
        return 9
    })
    let _ = (fs.File.close(move wf) catch |_| {})

    let out_txt = fs.read_to_string(String.as_str(wpath)) catch |_| {
        temp_dir.TempDir.cleanup(move td)
        return 10
    }
    if String.as_str(out_txt) != "buffered-ok\n" {
        temp_dir.TempDir.cleanup(move td)
        return 11
    }

    let rf2 = fs.File.open(String.as_str(wpath)) catch |_| {
        temp_dir.TempDir.cleanup(move td)
        return 12
    }
    var fdr = fd.FdReader.from_fd(fs.File.raw_fd(in rf2))
    var cur = stream.Cursor.new()
    let copied = stream.copy(inout fdr, inout cur) catch |_| 0u64
    let _ = (fs.File.close(move rf2) catch |_| {})
    temp_dir.TempDir.cleanup(move td)
    if (copied != 12u64) or (stream.Cursor.as_str(in cur) != "buffered-ok\n") {
        return 13
    }

    let fx = futex.Futex.new(10u32)
    if !futex.WaitOutcome.is_mismatch(futex.wait(in fx, 11u32)) {
        return 14
    }
    if futex.Futex.bump(in fx) != 11u32 {
        return 15
    }
    if (thread.available_parallelism() < 1usize) or (thread.current_tid() == 0u64) {
        return 16
    }
    thread.yield_now()
    thread.sleep(duration.Duration.from_micros(50u64))
    let m = sync.Mutex.[i32].new(42)
    if sync.Mutex.[i32].get(in m) != 42 {
        return 17
    }
    0
}
)";

    const auto srcPath = guard.path() / "e2e.stria";
    const auto binPath = guard.path() / "e2e_bin";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes = runCommand({
            selfHost->native.string(),
            "build-native",
            "--no-cache",
            srcPath.string(),
            "-o",
            binPath.string(),
        });
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
    }

    const StriaTest::ScopedSetEnv setTmp("TMPDIR", guard.path().string());
    const ProcResult runRes = runCommand({binPath.string()});
    EXPECT_EQ(runRes.exitCode, 0) << runRes.stderrText;
}

#endif

} // namespace StdCrossOsFsIoSyncTestDetail
