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
    let _ = (fs.write_file_atomic("", "x") catch |_| {})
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

TEST(StdCrossOsFsIoSyncTest, WriteFileAtomicRuntimeEndToEndBootstrapC11AndSelfHost)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_write_file_atomic_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    static constexpr std::string_view kAtomicSrc = R"(
module write_file_atomic_e2e

import std/fs as fs
import std/testing/temp_dir as temp_dir

fn run_atomic_checks(root: Str) -> i32 needs Alloc {
    // Create a new file atomically and verify zero leftover sibling temp files.
    let f1 = fs.join(root, "state.toml")
    let f1_s = String.as_str(f1)
    let _ = (fs.write_file_atomic(f1_s, "v=1\n") catch |_| {
        return 2
    })
    let r1 = fs.read_to_string(f1_s) catch |_| {
        return 3
    }
    if String.as_str(r1) != "v=1\n" {
        return 4
    }
    let e1 = fs.read_dir(root) catch |_| {
        return 5
    }
    if Vec.len(e1) != 1usize {
        return 6
    }

    // Overwrite an existing file and verify POSIX 0600 permission preservation.
    if target.os != .Windows {
        let _ = (fs.chmod(f1_s, 384u32) catch |_| {
            return 7
        })
    }
    let _ = (fs.write_file_atomic(f1_s, "v=2\natomic=true\n") catch |_| {
        return 8
    })
    let r2 = fs.read_to_string(f1_s) catch |_| {
        return 9
    }
    if String.as_str(r2) != "v=2\natomic=true\n" {
        return 10
    }
    if target.os != .Windows {
        let m2 = fs.stat(f1_s) catch |_| {
            return 11
        }
        if fs.Metadata.permissions(in m2) != 384u32 {
            return 12
        }
    }

    // Write empty bytes atomically onto an existing file and a brand-new file.
    let _ = (fs.write_file_atomic(f1_s, "") catch |_| {
        return 13
    })
    let empty_b = fs.read_file(f1_s) catch |_| {
        return 14
    }
    if Vec.len(empty_b) != 0usize {
        return 15
    }
    let f_empty = fs.join(root, "empty.bin")
    let _ = (fs.write_file_atomic(String.as_str(f_empty), "") catch |_| {
        return 16
    })

    // Write a 201-byte multi-byte UTF-8 filename straddling byte 180.
    var long_utf8 = String.with_capacity(204usize)
    String.push_str(inout long_utf8, "x")
    for _ in 0usize..100usize {
        String.push_str(inout long_utf8, "\xC3\xA9")
    }
    let long_p = fs.join(root, String.as_str(long_utf8))
    let _ = (fs.write_file_atomic(String.as_str(long_p), "utf8-ok") catch |_| {
        return 17
    })
    let long_r = fs.read_to_string(String.as_str(long_p)) catch |_| {
        return 18
    }
    if String.as_str(long_r) != "utf8-ok" {
        return 19
    }
    let _ = (fs.remove_file(String.as_str(long_p)) catch |_| {
        return 20
    })

    // Replace a symlink atomically without mutating its original target file.
    if target.os != .Windows {
        let orig_tgt = fs.join(root, "orig_target.txt")
        let _ = (fs.write_file(String.as_str(orig_tgt), "untouched") catch |_| {
            return 21
        })
        let sym_p = fs.join(root, "sym.txt")
        let _ = (fs.symlink(String.as_str(orig_tgt), String.as_str(sym_p)) catch |_| {
            return 22
        })
        let _ = (fs.write_file_atomic(String.as_str(sym_p), "replaced") catch |_| {
            return 23
        })
        let sym_m = fs.lstat(String.as_str(sym_p)) catch |_| {
            return 24
        }
        match sym_m.kind {
            .Regular => {},
            _ => {
                return 25
            }
        }
        let orig_after = fs.read_to_string(String.as_str(orig_tgt)) catch |_| {
            return 26
        }
        if String.as_str(orig_after) != "untouched" {
            return 27
        }
    }

    // Verify failure paths leave existing entries intact and emit no leftover temp files.
    let sub_dir = fs.join(root, "sub_dir")
    let _ = (fs.mkdir(String.as_str(sub_dir)) catch |_| {
        return 28
    })
    let keep = fs.join(String.as_str(sub_dir), "keep.txt")
    let _ = (fs.write_file(String.as_str(keep), "keep") catch |_| {
        return 29
    })
    var saw_is_dir = false
    let _ = (fs.write_file_atomic(String.as_str(sub_dir), "bad") catch |e| {
        match e {
            .IsADirectory => {
                saw_is_dir = true
            }
            _ => {},
        }
    })
    if !saw_is_dir {
        return 30
    }
    let keep_after = fs.read_to_string(String.as_str(keep)) catch |_| {
        return 31
    }
    if String.as_str(keep_after) != "keep" {
        return 32
    }

    let missing_parent = fs.join(root, "missing_parent/file.txt")
    var saw_not_found = false
    let _ = (fs.write_file_atomic(String.as_str(missing_parent), "bad") catch |e| {
        match e {
            .NotFound => {
                saw_not_found = true
            }
            _ => {},
        }
    })
    if !saw_not_found {
        return 33
    }

    let dir_slash = String.fmt("{}/", String.as_str(sub_dir))
    var saw_slash_dir = false
    let _ = (fs.write_file_atomic(String.as_str(dir_slash), "bad") catch |e| {
        match e {
            .IsADirectory => {
                saw_slash_dir = true
            }
            _ => {},
        }
    })
    if !saw_slash_dir {
        return 34
    }

    let missing_slash = fs.join(root, "no_such_dir/")
    var saw_missing_slash = false
    let _ = (fs.write_file_atomic(String.as_str(missing_slash), "bad") catch |e| {
        match e {
            .InvalidInput => {
                saw_missing_slash = true
            }
            _ => {},
        }
    })
    if !saw_missing_slash {
        return 35
    }

    var saw_empty = false
    let _ = (fs.write_file_atomic("", "bad") catch |e| {
        match e {
            .InvalidInput => {
                saw_empty = true
            }
            _ => {},
        }
    })
    if !saw_empty {
        return 36
    }

    let final_entries = fs.read_dir(root) catch |_| {
        return 37
    }
    let expected_entries: usize = if target.os != .Windows { 5usize } else { 3usize }
    if Vec.len(final_entries) != expected_entries {
        return 38
    }
    0
}

fn main() -> i32 needs Alloc {
    let td = temp_dir.TempDir.new("stria_atomic_rt") catch |_| {
        return 1
    }
    let rc = run_atomic_checks(String.as_str(td.dir_path))
    temp_dir.TempDir.cleanup(move td)
    rc
}
)";

    const auto srcPath = guard.path() / "write_file_atomic_e2e.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kAtomicSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const StriaTest::ScopedSetEnv setTmp("TMPDIR", guard.path().string());

    // Verify bootstrap C11 runtime execution portably across host OSes.
    const auto bootCPath = guard.path() / "boot_atomic.c";
    const auto bootBin = guard.path() / "boot_atomic_bin";
    const ProcResult bootEmit =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", bootCPath.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    std::string ccErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(bootCPath, compilers[0], bootBin, ccErr)) << ccErr;
    const ProcResult bootRun = runCommand({bootBin.string()});
    EXPECT_EQ(bootRun.exitCode, 0) << bootRun.stderrText;
    EXPECT_TRUE(bootRun.stderrText.empty()) << bootRun.stderrText;

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    // Verify self-hosted C11 runtime execution.
    const auto selfCPath = guard.path() / "self_atomic.c";
    const auto selfCBin = guard.path() / "self_atomic_c11_bin";
    const ProcResult selfEmit =
        runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", selfCPath.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(selfCPath, compilers[0], selfCBin, ccErr)) << ccErr;
    const ProcResult selfCRun = runCommand({selfCBin.string()});
    EXPECT_EQ(selfCRun.exitCode, 0) << selfCRun.stderrText;
    EXPECT_TRUE(selfCRun.stderrText.empty()) << selfCRun.stderrText;

    // Verify self-hosted native x86-64 runtime execution with empty PATH.
    const auto natBin = guard.path() / "self_atomic_native_bin";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild = runCommand({
            selfHost->native.string(),
            "build-native",
            "--no-cache",
            srcPath.string(),
            "-o",
            natBin.string(),
        });
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    }
    const ProcResult natRun = runCommand({natBin.string()});
    EXPECT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
#endif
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
