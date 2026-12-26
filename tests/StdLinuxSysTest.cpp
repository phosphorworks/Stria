// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdLinuxSysDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string moduleFilterForRelPath(std::string_view relPath)
{
    constexpr std::string_view kSuffix = ".stria";
    if (relPath.size() > kSuffix.size() && relPath.ends_with(kSuffix)) {
        relPath.remove_suffix(kSuffix.size());
    }
    return "std/" + std::string(relPath) + "::";
}

#if defined(__linux__) && defined(__x86_64__)
void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1", "-pthread",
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
#endif

TEST(StdLinuxSysTest, NewStdLinuxSysModulesPassStriaTest)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_lsys_td");
    ASSERT_FALSE(tmpRoot.empty());
    const StriaTest::TempDirGuard tmpGuard(tmpRoot);
    const StriaTest::ScopedSetEnv setTmp("TMPDIR", tmpGuard.path().string());
    const StriaTest::ScopedSetEnv setHome("HOME", (tmpGuard.path() / "home").string());
    const StriaTest::ScopedUnsetEnv unsetXdgConfig("XDG_CONFIG_HOME");
    const StriaTest::ScopedUnsetEnv unsetXdgData("XDG_DATA_HOME");
    const StriaTest::ScopedUnsetEnv unsetXdgCache("XDG_CACHE_HOME");
    const StriaTest::ScopedUnsetEnv unsetXdgState("XDG_STATE_HOME");
    const StriaTest::ScopedSetEnv setXdgRuntime("XDG_RUNTIME_DIR", (tmpGuard.path() / "run").string());
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    struct PortableCase
    {
        const char* relPath;
        const char* filterSuffix;
    };
    const PortableCase portableCases[] = {
        {"sys/timer_heap.stria", ""},
        {"sys/dirs.stria", "portable"},
        {"sys/cpu.stria", "portable"},
        {"sys/term.stria", "portable"},
    };
    for (const auto& tc : portableCases) {
        SCOPED_TRACE(tc.relPath);
        const std::string modFilter = moduleFilterForRelPath(tc.relPath) + tc.filterSuffix;
        const ProcResult res = runCommand(
            {STRIA_BIN_PATH, "test", (stdDir / tc.relPath).string(), "--filter", modFilter, "--no-tests=error"});
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }

#if defined(__linux__) && defined(__x86_64__)
    const char* linuxModules[] = {
        "os/linux.stria", "os/posix.stria",  "sys/epoll.stria", "sys/io_uring.stria", "sys/watch.stria",
        "sys/mmap.stria", "sys/flock.stria", "sys/dirs.stria",  "sys/cpu.stria",      "sys/term.stria",
    };
    for (const char* mod : linuxModules) {
        SCOPED_TRACE(mod);
        const std::string modFilter = moduleFilterForRelPath(mod);
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
#endif
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdLinuxSysTest, DirsHonorsIsolatedXdgAndRuntimeEnv)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_dirs_env");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stria_dirs_env"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/sys/dirs as dirs

fn print_opt(label: Str, val: Option[String]) {
    io.print(label)
    io.print("=")
    match val {
        .Some(s) => io.println(String.as_str(s)),
        .None => io.println("NONE"),
    }
}

fn main() needs Alloc {
    print_opt("HOME", dirs.home_dir())
    print_opt("CFG", dirs.config_home())
    print_opt("DATA", dirs.data_home())
    print_opt("CACHE", dirs.cache_home())
    print_opt("STATE", dirs.state_home())
    print_opt("RUN", dirs.runtime_dir())
}
)"));

    const auto binPath = guard.path() / "dirs_probe";
    const ProcResult buildRes = runCommand({STRIA_BIN_PATH, "build", guard.path().string(), "-o", binPath.string()});
    ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
    EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

    const std::string isoHome = (guard.path() / "iso_home").string();
    const std::string isoRun = (guard.path() / "iso_run").string();
    const std::string isoCfg = (guard.path() / "custom_cfg").string();

    // Case 1: absolute HOME, unset XDG_* fallbacks, absolute XDG_RUNTIME_DIR.
    {
        const StriaTest::ScopedSetEnv setHome("HOME", isoHome);
        const StriaTest::ScopedUnsetEnv unsetCfg("XDG_CONFIG_HOME");
        const StriaTest::ScopedUnsetEnv unsetData("XDG_DATA_HOME");
        const StriaTest::ScopedUnsetEnv unsetCache("XDG_CACHE_HOME");
        const StriaTest::ScopedUnsetEnv unsetState("XDG_STATE_HOME");
        const StriaTest::ScopedSetEnv setRun("XDG_RUNTIME_DIR", isoRun);

        const ProcResult r = runCommand({binPath.string()});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        const std::string expected = "HOME=" + isoHome + "\nCFG=" + isoHome + "/.config\nDATA=" + isoHome
            + "/.local/share\nCACHE=" + isoHome + "/.cache\nSTATE=" + isoHome + "/.local/state\nRUN=" + isoRun + "\n";
        EXPECT_EQ(r.stdoutText, expected);
    }

    // Case 2: absolute XDG_CONFIG_HOME override, relative XDG_DATA_HOME ignored, relative XDG_RUNTIME_DIR rejected.
    {
        const StriaTest::ScopedSetEnv setHome("HOME", isoHome);
        const StriaTest::ScopedSetEnv setCfg("XDG_CONFIG_HOME", isoCfg);
        const StriaTest::ScopedSetEnv setData("XDG_DATA_HOME", "relative/data");
        const StriaTest::ScopedUnsetEnv unsetCache("XDG_CACHE_HOME");
        const StriaTest::ScopedUnsetEnv unsetState("XDG_STATE_HOME");
        const StriaTest::ScopedSetEnv setRun("XDG_RUNTIME_DIR", "relative/run");

        const ProcResult r = runCommand({binPath.string()});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        const std::string expected = "HOME=" + isoHome + "\nCFG=" + isoCfg + "\nDATA=" + isoHome
            + "/.local/share\nCACHE=" + isoHome + "/.cache\nSTATE=" + isoHome + "/.local/state\nRUN=NONE\n";
        EXPECT_EQ(r.stdoutText, expected);
    }

    // Case 3: relative HOME rejected and empty XDG_RUNTIME_DIR rejected.
    {
        const StriaTest::ScopedSetEnv setHome("HOME", "relative/home");
        const StriaTest::ScopedUnsetEnv unsetCfg("XDG_CONFIG_HOME");
        const StriaTest::ScopedUnsetEnv unsetData("XDG_DATA_HOME");
        const StriaTest::ScopedUnsetEnv unsetCache("XDG_CACHE_HOME");
        const StriaTest::ScopedUnsetEnv unsetState("XDG_STATE_HOME");
        const StriaTest::ScopedSetEnv setRun("XDG_RUNTIME_DIR", "");

        const ProcResult r = runCommand({binPath.string()});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        EXPECT_EQ(r.stdoutText, "HOME=NONE\nCFG=NONE\nDATA=NONE\nCACHE=NONE\nSTATE=NONE\nRUN=NONE\n");
    }
}

TEST(StdLinuxSysTest, EndToEndLinuxSysCompositionRunsCleanlyUnderStrictC11AndSanitizers)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_lsys_td");
    ASSERT_FALSE(tmpRoot.empty());
    const StriaTest::TempDirGuard tmpGuard(tmpRoot);
    const StriaTest::ScopedSetEnv setTmp("TMPDIR", tmpGuard.path().string());
    const StriaTest::ScopedSetEnv setHome("HOME", (tmpGuard.path() / "home").string());
    const StriaTest::ScopedUnsetEnv unsetXdgConfig("XDG_CONFIG_HOME");
    const StriaTest::ScopedUnsetEnv unsetXdgData("XDG_DATA_HOME");
    const StriaTest::ScopedUnsetEnv unsetXdgCache("XDG_CACHE_HOME");
    const StriaTest::ScopedUnsetEnv unsetXdgState("XDG_STATE_HOME");
    const StriaTest::ScopedSetEnv setXdgRuntime("XDG_RUNTIME_DIR", (tmpGuard.path() / "run").string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_lsys_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdlinuxsyse2e"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/fs/ops as fs
import std/os/linux as linux
import std/os/posix as posix
import std/sys/cpu as cpu
import std/sys/dirs as dirs
import std/sys/epoll as epoll
import std/sys/flock as flock
import std/sys/io_uring as uring
import std/sys/mmap as mmap
import std/sys/term as term
import std/sys/timer_heap as timer_heap
import std/sys/watch as watch
import std/testing/temp_dir as temp_dir

@flat
struct SmallBuf {
    bytes: [u8; 32],
}

fn main() needs Alloc {
    // POSIX facade + term diagnostics on a pipe.
    assert(posix.getpid() > 0)
    let t0 = posix.monotonic_ns()
    assert(t0 > 0i64)
    let _ = (posix.sleep_ns(1000i64) catch |_| {
        assert(false)
    })
    assert(posix.monotonic_ns() >= t0)

    let (p_rc, rfd, wfd) = linux.pipe2(posix.O_CLOEXEC | posix.O_NONBLOCK)
    assert(p_rc == 0)
    assert(!posix.is_tty(rfd))
    assert(!term.is_tty(rfd))

    var cooked = term.Termios.{ ..zeroed }
    cooked.c_lflag = term.ICANON | term.ECHO | term.ISIG
    cooked.c_oflag = term.OPOST
    let raw = term.Termios.make_raw(cooked)
    assert((raw.c_lflag & (term.ICANON | term.ECHO | term.ISIG)) == 0u32)
    assert((raw.c_oflag & term.OPOST) == 0u32)

    var ws_failed = false
    let _ = (term.window_size(rfd) catch |e| {
        assert(e == linux.ENOTTY)
        ws_failed = true
        term.WindowSize.{ rows: 0u16, cols: 0u16, xpixel: 0u16, ypixel: 0u16 }
    })
    assert(ws_failed)

    // Epoll readiness over the pipe.
    var ep = epoll.Epoll.new() catch |_| {
        assert(false)
        epoll.Epoll.{ fd: -1 }
    }
    let _ = (epoll.Epoll.add(in ep, rfd, epoll.EPOLLIN, 42u64) catch |_| {
        assert(false)
    })
    let _ = (posix.write_all(wfd, "wake") catch |_| {
        assert(false)
    })
    let evs = epoll.Epoll.wait(in ep, 4usize, 1000) catch |_| {
        assert(false)
        Vec.[epoll.Event].new()
    }
    assert((Vec.len(evs) == 1usize) and (evs[0usize].data == 42u64))
    var pb = SmallBuf.{ ..zeroed }
    var pbs = Slice.sub(Slice.as_mut(inout pb.bytes), 0usize, 4usize)
    let pr = posix.read_retry(rfd, inout pbs) catch |_| {
        assert(false)
        0usize
    }
    assert(pr == 4usize)
    assert(Slice.sub(Slice.as_view(pb.bytes), 0usize, 4usize) == "wake")
    assert(epoll.Epoll.close(inout ep) == 0)
    assert(posix.close_fd(rfd) == 0)
    assert(posix.close_fd(wfd) == 0)

    // io_uring NOP submission (cleanly tolerant of restricted seccomp kernels).
    var ring_restricted = false
    var ring = uring.IoUring.new(8u32) catch |e| {
        if (e == linux.ENOSYS) or (e == linux.EPERM) {
            ring_restricted = true
        } else {
            assert(false)
        }
        uring.IoUring.{
            fd: -1,
            sq_ring_ptr: 0u64,
            sq_ring_size: 0usize,
            cq_ring_ptr: 0u64,
            cq_ring_size: 0usize,
            single_mmap: false,
            sqes_ptr: 0u64,
            sqes_size: 0usize,
            sq_entries: 0u32,
            cq_entries: 0u32,
            sq_head_off: 0u32,
            sq_tail_off: 0u32,
            sq_mask: 0u32,
            sq_array_off: 0u32,
            cq_head_off: 0u32,
            cq_tail_off: 0u32,
            cq_mask: 0u32,
            cq_cqes_off: 0u32,
            sq_pending: 0u32,
        }
    }
    if !ring_restricted {
        let _ = (uring.IoUring.submit_nop(inout ring, 777u64) catch |_| {
            assert(false)
        })
        let sub = uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
            assert(false)
            0u32
        }
        assert(sub == 1u32)
        match uring.IoUring.pop_cqe(inout ring) {
            .Some(cqe) => assert((cqe.user_data == 777u64) and (cqe.res == 0)),
            .None => assert(false),
        }
    }
    assert(uring.IoUring.close(inout ring) == 0)

    // TimerHeap scheduling and lazy cancellation.
    var th = timer_heap.TimerHeap.new()
    let tid1 = timer_heap.TimerHeap.schedule(inout th, 200u64, 1u64)
    let tid2 = timer_heap.TimerHeap.schedule(inout th, 100u64, 2u64)
    assert(timer_heap.TimerHeap.cancel(inout th, tid2))
    match timer_heap.TimerHeap.time_until_next_ns(in th, 150u64) {
        .Some(rem) => assert(rem == 50u64),
        .None => assert(false),
    }
    match timer_heap.TimerHeap.poll_expired(inout th, 200u64) {
        .Some(entry) => assert((entry.id == tid1) and (entry.tag == 1u64)),
        .None => assert(false),
    }
    assert(timer_heap.TimerHeap.is_empty(in th))

    // Watch + flock inside isolated TempDir.
    let td = temp_dir.TempDir.new("stria_lsys_e2e") catch |_| {
        assert(false)
        return
    }
    var w = watch.Watcher.new() catch |_| {
        assert(false)
        watch.Watcher.{ fd: -1 }
    }
    let wd = watch.Watcher.add(in w, temp_dir.TempDir.path(in td), watch.IN_CREATE) catch |_| {
        assert(false)
        -1
    }
    let fpath = temp_dir.TempDir.join(in td, "item.dat")
    let _ = (fs.write_file(String.as_str(fpath), "lock") catch |_| {
        assert(false)
    })
    let wevs = watch.Watcher.poll_events(in w) catch |_| {
        assert(false)
        Vec.[watch.Event].new()
    }
    assert(Vec.len(wevs) >= 1usize)
    assert(watch.Watcher.remove(in w, wd) == 0)
    assert(watch.Watcher.close(inout w) == 0)

    let lfd1 = posix.open_file(String.as_str(fpath), posix.O_RDWR | posix.O_CLOEXEC, 0u32) catch |_| {
        assert(false)
        -1
    }
    let lfd2 = posix.open_file(String.as_str(fpath), posix.O_RDWR | posix.O_CLOEXEC, 0u32) catch |_| {
        assert(false)
        -1
    }
    let _ = (flock.lock_exclusive(lfd1) catch |_| {
        assert(false)
    })
    let blocked = flock.try_lock_exclusive(lfd2) catch |_| {
        assert(false)
        true
    }
    assert(!blocked)
    let _ = (flock.unlock(lfd1) catch |_| {
        assert(false)
    })
    assert(posix.close_fd(lfd2) == 0)
    assert(posix.close_fd(lfd1) == 0)
    temp_dir.TempDir.cleanup(move td)

    // MemFd + shared mapping.
    var mfd = mmap.MemFd.create("e2e_memfd", 4096usize) catch |_| {
        assert(false)
        mmap.MemFd.{ fd: -1, size: 0usize }
    }
    var mp = mmap.Mapping.map_file(mfd.fd, 4096usize, mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_SHARED, 0i64) catch |_| {
        assert(false)
        mmap.Mapping.{ addr: 0u64, len: 0usize, prot: mmap.PROT_NONE }
    }
    mmap.Mapping.copy_in(inout mp, 0usize, "mapped!")
    var mb = SmallBuf.{ ..zeroed }
    var mbs = Slice.sub(Slice.as_mut(inout mb.bytes), 0usize, 7usize)
    let mr = mmap.MemFd.read_at(in mfd, 0i64, inout mbs) catch |_| {
        assert(false)
        0usize
    }
    assert(mr == 7usize)
    assert(Slice.sub(Slice.as_view(mb.bytes), 0usize, 7usize) == "mapped!")
    assert(mmap.Mapping.unmap(inout mp) == 0)
    assert(mmap.MemFd.close(inout mfd) == 0)

    // XDG dirs + CPU detection.
    match dirs.resolve_xdg(Option.[Str].Some("rel/ignore"), Option.[Str].Some("/home/u"), ".config") {
        .Some(p) => assert(String.as_str(p) == "/home/u/.config"),
        .None => assert(false),
    }
    let feats: cpu.Features = cpu.detect()
    assert((feats.logical_cores >= 1u32) and feats.sse2)

    io.println("linux sys compose ok")
}
)"));

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "linux sys compose ok\n");

    const auto cPath = guard.path() / "stdlinuxsyse2e.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "linux sys compose ok\n", "stdlinuxsyse2e_cc");
}

TEST(StdLinuxSysTest, SelfHostGen2TypechecksAllNewStdLinuxSysModules)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const char* modules[] = {
        "os/linux.stria",     "os/posix.stria",       "os/signals.stria", "sys/epoll.stria",
        "sys/io_uring.stria", "sys/timer_heap.stria", "sys/watch.stria",  "sys/mmap.stria",
        "sys/flock.stria",    "sys/dirs.stria",       "sys/cpu.stria",    "sys/term.stria",
    };
    for (const char* mod : modules) {
        SCOPED_TRACE(mod);
        const auto modPath = selfHost->stdDir / mod;
        const ProcResult res = runCommand({selfHost->gen2.string(), "check", "--json", modPath.string()});
        EXPECT_EQ(res.exitCode, 0) << mod << " stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << mod << " stderr:\n" << res.stderrText;
        EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << mod << ":\n" << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << mod << ":\n" << res.stdoutText;
    }
}

size_t countOccurrences(std::string_view haystack, std::string_view needle)
{
    if (needle.empty()) {
        return 0U;
    }
    size_t count = 0U;
    size_t pos = 0U;
    while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
        ++count;
        pos += needle.size();
    }
    return count;
}

TEST(StdLinuxSysTest, IoUringAndMmapZeroProcessVmSyscallsC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_userspace_uring_mmap");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "uring_mmap_userspace"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/os/linux as linux
import std/sys/io_uring as uring
import std/sys/mmap as mmap

@flat
struct CopyBuf {
    bytes: [u8; 32],
}

fn main() {
    // 1. std/sys/mmap userspace copy_in, copy_out, read_byte, write_byte, protect.
    var mfd = mmap.MemFd.create("userspace_mmap", 4096usize) catch |_| {
        assert(false)
        mmap.MemFd.{ fd: -1, size: 0usize }
    }
    var fm = mmap.Mapping.map_file(mfd.fd, 4096usize, mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_SHARED, 0i64) catch |_| {
        assert(false)
        mmap.Mapping.{ addr: 0u64, len: 0usize, prot: mmap.PROT_NONE }
    }
    mmap.Mapping.write_byte(inout fm, 0usize, 0xA5u8)
    assert(mmap.Mapping.read_byte(in fm, 0usize) == 0xA5u8)
    mmap.Mapping.copy_in(inout fm, 16usize, "userspace-copy-ok")
    var out = CopyBuf.{ ..zeroed }
    var out_s = Slice.sub(Slice.as_mut(inout out.bytes), 0usize, 17usize)
    mmap.Mapping.copy_out(in fm, 16usize, inout out_s)
    assert(Slice.sub(Slice.as_view(out.bytes), 0usize, 17usize) == "userspace-copy-ok")
    let _ = (mmap.Mapping.protect(inout fm, mmap.PROT_READ) catch |_| {
        assert(false)
    })
    assert(mmap.Mapping.read_byte(in fm, 0usize) == 0xA5u8)
    assert(mmap.Mapping.unmap(inout fm) == 0)
    assert(mmap.MemFd.close(inout mfd) == 0)

    var am = mmap.Mapping.map_anonymous(4096usize, mmap.PROT_READ | mmap.PROT_WRITE) catch |_| {
        assert(false)
        mmap.Mapping.{ addr: 0u64, len: 0usize, prot: mmap.PROT_NONE }
    }
    mmap.Mapping.copy_in(inout am, 64usize, "anon-zero-vm-rw")
    var aout = CopyBuf.{ ..zeroed }
    var aout_s = Slice.sub(Slice.as_mut(inout aout.bytes), 0usize, 15usize)
    mmap.Mapping.copy_out(in am, 64usize, inout aout_s)
    assert(Slice.sub(Slice.as_view(aout.bytes), 0usize, 15usize) == "anon-zero-vm-rw")
    assert(mmap.Mapping.unmap(inout am) == 0)

    // 2. std/sys/io_uring userspace ring head/tail atomics and SQE/CQE copies.
    var restricted = false
    var ring = uring.IoUring.new(8u32) catch |e| {
        if (e == linux.ENOSYS) or (e == linux.EPERM) {
            restricted = true
        } else {
            assert(false)
        }
        uring.IoUring.{
            fd: -1,
            sq_ring_ptr: 0u64,
            sq_ring_size: 0usize,
            cq_ring_ptr: 0u64,
            cq_ring_size: 0usize,
            single_mmap: false,
            sqes_ptr: 0u64,
            sqes_size: 0usize,
            sq_entries: 0u32,
            cq_entries: 0u32,
            sq_head_off: 0u32,
            sq_tail_off: 0u32,
            sq_mask: 0u32,
            sq_array_off: 0u32,
            cq_head_off: 0u32,
            cq_tail_off: 0u32,
            cq_mask: 0u32,
            cq_cqes_off: 0u32,
            sq_pending: 0u32,
        }
    }
    if !restricted {
        let _ = (uring.IoUring.submit_nop(inout ring, 0x101u64) catch |_| { assert(false) })
        let _ = (uring.IoUring.submit_nop(inout ring, 0x202u64) catch |_| { assert(false) })
        let _ = (uring.IoUring.submit_nop(inout ring, 0x303u64) catch |_| { assert(false) })
        let sub = uring.IoUring.submit_and_wait(inout ring, 3u32) catch |_| {
            assert(false)
            0u32
        }
        assert(sub == 3u32)
        var sum: u64 = 0u64
        for _ in 0..3 {
            match uring.IoUring.pop_cqe(inout ring) {
                .Some(c) => {
                    assert(c.res == 0)
                    sum = sum +% c.user_data
                }
                .None => assert(false),
            }
        }
        assert(sum == (0x101u64 +% 0x202u64 +% 0x303u64))
    }
    assert(uring.IoUring.close(inout ring) == 0)
    io.println("uring-mmap-userspace-ok")
}
)"));

    const auto c11Bin = guard.path() / "uring_mmap_c11";
    const ProcResult bC11 = runCommand({STRIA_BIN_PATH, "build", guard.path().string(), "-o", c11Bin.string()});
    ASSERT_EQ(bC11.exitCode, 0) << bC11.stderrText;
    EXPECT_TRUE(bC11.stderrText.empty()) << bC11.stderrText;

    const ProcResult rC11 = runCommand({c11Bin.string()});
    ASSERT_EQ(rC11.exitCode, 0) << rC11.stderrText;
    EXPECT_TRUE(rC11.stderrText.empty()) << rC11.stderrText;
    EXPECT_EQ(rC11.stdoutText, "uring-mmap-userspace-ok\n");

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto nativeBin = guard.path() / "uring_mmap_native";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bNat =
            runCommand({selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()});
        ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
        EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;
    }

    const ProcResult rNat = runCommand({nativeBin.string()});
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, "uring-mmap-userspace-ok\n");

    if (StriaTest::hasExecutableInPath("strace")) {
        for (const auto& bin : {c11Bin, nativeBin}) {
            SCOPED_TRACE(bin.filename().string());
            const ProcResult tr =
                runCommand({"strace", "-e", "trace=process_vm_readv,process_vm_writev", "-f", bin.string()});
            EXPECT_EQ(tr.exitCode, 0) << "stdout:\n" << tr.stdoutText << "\nstderr:\n" << tr.stderrText;
            if (tr.exitCode == 0) {
                EXPECT_EQ(tr.stdoutText, "uring-mmap-userspace-ok\n");
                EXPECT_EQ(tr.stderrText.find("process_vm_readv"), std::string::npos) << tr.stderrText;
                EXPECT_EQ(tr.stderrText.find("process_vm_writev"), std::string::npos) << tr.stderrText;
            }
        }
    }
}

TEST(StdLinuxSysTest, SignalFlagZeroPollingSyscallsC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_userspace_sigflag");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "sigflag_userspace"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/os/errno as errno
import std/os/linux as linux
import std/os/signals as signals

fn main() {
    var bad_zero = false
    let _ = (signals.SignalFlag.install(0) catch |e| {
        assert(e == errno.EINVAL)
        bad_zero = true
        signals.SignalFlag.new()
    })
    assert(bad_zero)

    var bad_kill = false
    let _ = (signals.SignalFlag.install(signals.SIGKILL) catch |e| {
        assert(e == errno.EINVAL)
        bad_kill = true
        signals.SignalFlag.new()
    })
    assert(bad_kill)

    var bad_stop = false
    let _ = (signals.SignalFlag.install(signals.SIGSTOP) catch |e| {
        assert(e == errno.EINVAL)
        bad_stop = true
        signals.SignalFlag.new()
    })
    assert(bad_stop)

    var bad_high = false
    let _ = (signals.SignalFlag.install(64) catch |e| {
        assert(e == errno.EINVAL)
        bad_high = true
        signals.SignalFlag.new()
    })
    assert(bad_high)

    var usr1 = signals.SignalFlag.install(signals.SIGUSR1) catch |_| {
        assert(false)
        signals.SignalFlag.new()
    }
    var dup_busy = false
    let _ = (signals.SignalFlag.install(signals.SIGUSR1) catch |e| {
        assert(e == errno.EBUSY)
        dup_busy = true
        signals.SignalFlag.new()
    })
    assert(dup_busy)

    signals.SignalFlag.set(in usr1)
    assert(signals.SignalFlag.is_set(in usr1))
    assert(signals.SignalFlag.take(in usr1))
    assert(!signals.SignalFlag.is_set(in usr1))

    var winch = signals.SignalFlag.install(signals.SIGWINCH) catch |_| {
        assert(false)
        signals.SignalFlag.new()
    }

    // Hot-loop polling must remain pure userspace with zero syscalls.
    for _ in 0..2000 {
        assert(!signals.SignalFlag.is_set(in usr1))
        assert(!signals.SignalFlag.take(in usr1))
        assert(!signals.SignalFlag.is_set(in winch))
    }

    let pid = linux.getpid()
    assert(linux.kill(pid, signals.SIGUSR1) == 0)
    assert(signals.SignalFlag.is_set(in usr1))
    assert(signals.SignalFlag.take(in usr1))
    assert(!signals.SignalFlag.is_set(in usr1))
    assert(!signals.SignalFlag.take(in usr1))

    assert(linux.kill(pid, signals.SIGWINCH) == 0)
    assert(signals.SignalFlag.is_set(in winch))
    assert(signals.SignalFlag.take(in winch))
    assert(!signals.SignalFlag.is_set(in winch))

    for _ in 0..2000 {
        assert(!signals.SignalFlag.is_set(in usr1))
        assert(!signals.SignalFlag.is_set(in winch))
    }

    assert(signals.SignalFlag.restore(inout usr1) == 0)
    assert(signals.SignalFlag.restore(inout usr1) == 0)
    var usr1_re = signals.SignalFlag.install(signals.SIGUSR1) catch |_| {
        assert(false)
        signals.SignalFlag.new()
    }
    assert(signals.SignalFlag.restore(inout usr1_re) == 0)
    assert(signals.SignalFlag.restore(inout winch) == 0)
    io.println("sigflag-userspace-ok")
}
)"));

    const auto c11Bin = guard.path() / "sigflag_c11";
    const ProcResult bC11 = runCommand({STRIA_BIN_PATH, "build", guard.path().string(), "-o", c11Bin.string()});
    ASSERT_EQ(bC11.exitCode, 0) << bC11.stderrText;
    EXPECT_TRUE(bC11.stderrText.empty()) << bC11.stderrText;

    const ProcResult rC11 = runCommand({c11Bin.string()});
    ASSERT_EQ(rC11.exitCode, 0) << rC11.stderrText;
    EXPECT_TRUE(rC11.stderrText.empty()) << rC11.stderrText;
    EXPECT_EQ(rC11.stdoutText, "sigflag-userspace-ok\n");

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto nativeBin = guard.path() / "sigflag_native";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bNat =
            runCommand({selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()});
        ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
        EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;
    }

    const ProcResult rNat = runCommand({nativeBin.string()});
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, "sigflag-userspace-ok\n");

    if (StriaTest::hasExecutableInPath("strace")) {
        const ProcResult trC11 =
            runCommand({"strace", "-e", "trace=signalfd,signalfd4,rt_sigaction,read", c11Bin.string()});
        ASSERT_EQ(trC11.exitCode, 0) << "stdout:\n" << trC11.stdoutText << "\nstderr:\n" << trC11.stderrText;
        EXPECT_EQ(trC11.stdoutText, "sigflag-userspace-ok\n");
        EXPECT_EQ(trC11.stderrText.find("signalfd"), std::string::npos) << trC11.stderrText;
        EXPECT_NE(trC11.stderrText.find("rt_sigaction(SIGUSR1"), std::string::npos) << trC11.stderrText;
        EXPECT_NE(trC11.stderrText.find("rt_sigaction(SIGWINCH"), std::string::npos) << trC11.stderrText;
        EXPECT_LT(countOccurrences(trC11.stderrText, "read("), 50U) << trC11.stderrText;

        const ProcResult trNat =
            runCommand({"strace", "-e", "trace=signalfd,signalfd4,rt_sigaction,read", nativeBin.string()});
        ASSERT_EQ(trNat.exitCode, 0) << "stdout:\n" << trNat.stdoutText << "\nstderr:\n" << trNat.stderrText;
        EXPECT_EQ(trNat.stdoutText, "sigflag-userspace-ok\n");
        EXPECT_EQ(trNat.stderrText.find("signalfd"), std::string::npos) << trNat.stderrText;
        EXPECT_EQ(trNat.stderrText.find("read("), std::string::npos) << trNat.stderrText;
        EXPECT_NE(trNat.stderrText.find("rt_sigaction(SIGUSR1"), std::string::npos) << trNat.stderrText;
        EXPECT_NE(trNat.stderrText.find("rt_sigaction(SIGWINCH"), std::string::npos) << trNat.stderrText;
    }
}
#endif

} // namespace StdLinuxSysDetail
