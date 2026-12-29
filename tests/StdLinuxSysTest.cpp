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
            compilers[i],
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            StriaSelfHost::kSanitizerAwareOptFlag,
            "-pthread",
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
#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto& stdDir = selfHost->stdDir;
#else
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
#endif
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

    struct PortableCase
    {
        const char* relPath;
        const char* filterSuffix;
    };
    const PortableCase portableCases[] = {
        {"hash/xxhash.stria", ""},     {"sys/timer_heap.stria", ""},   {"sys/dirs.stria", "portable"},
        {"sys/cpu.stria", "portable"}, {"sys/term.stria", "portable"},
    };
    for (const auto& tc : portableCases) {
        SCOPED_TRACE(tc.relPath);
        const std::string modFilter = moduleFilterForRelPath(tc.relPath) + tc.filterSuffix;
#if defined(__linux__) && defined(__x86_64__)
        const ProcResult res = StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / tc.relPath, modFilter);
#else
        const ProcResult res = runCommand(
            {STRIA_BIN_PATH, "test", (stdDir / tc.relPath).string(), "--filter", modFilter, "--no-tests=error"});
#endif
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
        const ProcResult res = StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / mod, modFilter);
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
    let wd = watch.Watcher.add(inout w, temp_dir.TempDir.path(in td), watch.IN_CREATE) catch |_| {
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
    assert(watch.Watcher.remove(inout w, wd) == 0)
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

    const auto cPath = guard.path() / "stdlinuxsyse2e.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "linux sys compose ok\n", "stdlinuxsyse2e_cc");
}

TEST(StdLinuxSysTest, SelfHostNativeTypechecksAllNewStdLinuxSysModules)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const char* modules[] = {
        "hash/xxhash.stria", "net/unix.stria",     "os/linux.stria",       "os/posix.stria",  "os/signals.stria",
        "sys/epoll.stria",   "sys/io_uring.stria", "sys/timer_heap.stria", "sys/watch.stria", "sys/mmap.stria",
        "sys/flock.stria",   "sys/dirs.stria",     "sys/cpu.stria",        "sys/term.stria",
    };
    for (const char* mod : modules) {
        SCOPED_TRACE(mod);
        const auto modPath = selfHost->stdDir / mod;
        const ProcResult res = runCommand({selfHost->native.string(), "check", "--json", modPath.string()});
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

TEST(StdLinuxSysTest, PosixPtyScmRightsCloseRangeAndXxHashC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_pty_scm_xxhash");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "pty_scm_xxhash"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/hash/xxhash as xxhash
import std/net/unix as unix
import std/os/linux as linux
import std/sys/term as term

@flat
struct IoBuf {
    bytes: [u8; 32],
}

@flat
struct ChunkBuf {
    bytes: [u8; 256],
}

fn contains_bytes(haystack: view [u8], needle: view [u8]) -> bool {
    let hn = Slice.len(haystack)
    let nn = Slice.len(needle)
    if nn == 0usize {
        return true
    }
    if nn > hn {
        return false
    }
    let limit = (hn - nn) + 1usize
    for i in 0usize..limit {
        if Slice.sub(haystack, i, i + nn) == needle {
            return true
        }
    }
    false
}

fn make_sanity(n: usize) -> Vec[u8] needs Alloc {
    var out = Vec.[u8].with_capacity(n)
    for i in 0usize..n {
        let v = (u64.from(i) *% 0x9E3779B1u64) >> 24u64
        Vec.push(inout out, u8.trunc(v & 0xFFu64))
    }
    move out
}

fn main() needs Alloc {
    // UnixStream.pair() + SCM_RIGHTS descriptor passing with FD_CLOEXEC check.
    let (a0, b0) = unix.UnixStream.pair() catch |_| {
        assert(false)
        (unix.UnixStream.{ fd: -1 }, unix.UnixStream.{ fd: -1 })
    }
    var sa = a0
    var sb = b0

    let (p_rc, pr, pw) = linux.pipe2(linux.O_CLOEXEC)
    assert(p_rc == 0)
    let send_arr: [i32; 1] = [pw]
    let sent = unix.UnixStream.send_fds(in sa, "pass", Slice.as_view(send_arr)) catch |_| {
        assert(false)
        0usize
    }
    assert(sent == 4usize)

    var pbuf = IoBuf.{ ..zeroed }
    var psub = Slice.sub(Slice.as_mut(inout pbuf.bytes), 0usize, 4usize)
    var recv_fds = Vec.[i32].new()
    let got = unix.UnixStream.recv_fds(in sb, inout psub, inout recv_fds) catch |_| {
        assert(false)
        0usize
    }
    assert(got == 4usize)
    assert(Slice.sub(Slice.as_view(pbuf.bytes), 0usize, 4usize) == "pass")
    assert(Vec.len(recv_fds) == 1usize)

    let dup_pw = recv_fds[0usize]
    assert((dup_pw >= 0) and (dup_pw != pw))
    let fl = linux.fcntl_getfd(dup_pw)
    assert((fl >= 0) and ((fl & linux.FD_CLOEXEC) != 0))
    assert(linux.write(dup_pw, "pipe-fd") == 7i64)

    var rbuf = IoBuf.{ ..zeroed }
    let rn = linux.read(pr, Slice.sub(Slice.as_mut(inout rbuf.bytes), 0usize, 7usize))
    assert(rn == 7i64)
    assert(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, 7usize) == "pipe-fd")

    assert(linux.close(dup_pw) == 0)
    assert(unix.UnixStream.close(inout sa) == 0)
    assert(unix.UnixStream.close(inout sb) == 0)

    // close_fds_from closes high duplicated descriptors while keeping low descriptors open.
    let hi0 = linux.fcntl_dupfd_cloexec(pr, 230)
    let hi1 = linux.fcntl_dupfd_cloexec(pw, 231)
    assert((hi0 >= 230) and (hi1 >= 231))
    let _ = (term.close_fds_from(230) catch |_| {
        assert(false)
    })
    assert(linux.fcntl_getfd(hi0) == -linux.EBADF)
    assert(linux.fcntl_getfd(hi1) == -linux.EBADF)
    assert(linux.fcntl_getfd(pr) >= 0)
    assert(linux.fcntl_getfd(pw) >= 0)
    assert(linux.close(pr) == 0)
    assert(linux.close(pw) == 0)

    // Pty.open() + pixel WindowSize round-trip + IUTF8 + tcflush + packet mode + Pty.spawn lifecycle.
    var pty_restricted = false
    var pty = term.Pty.open() catch |e| {
        if (e == linux.EPERM) or (e == linux.ENOENT) {
            pty_restricted = true
        } else {
            assert(false)
        }
        term.Pty.{ master: -1, slave: -1 }
    }
    if !pty_restricted {
        let want_ws = term.WindowSize.{ rows: 40u16, cols: 120u16, xpixel: 960u16, ypixel: 640u16 }
        let _ = (term.set_window_size(pty.master, want_ws) catch |_| {
            assert(false)
        })
        let got_ws = term.window_size(pty.master) catch |_| {
            assert(false)
            term.WindowSize.{ rows: 0u16, cols: 0u16, xpixel: 0u16, ypixel: 0u16 }
        }
        assert(
            (got_ws.rows == 40u16) and
            (got_ws.cols == 120u16) and
            (got_ws.xpixel == 960u16) and
            (got_ws.ypixel == 640u16),
        )

        let orig = term.Termios.get(pty.slave) catch |_| {
            assert(false)
            term.Termios.{ ..zeroed }
        }
        var raw = term.Termios.make_raw(orig)
        raw.c_iflag = raw.c_iflag | term.IUTF8
        let _ = (term.Termios.set(pty.slave, in raw) catch |_| {
            assert(false)
        })
        let got_t = term.Termios.get(pty.slave) catch |_| {
            assert(false)
            term.Termios.{ ..zeroed }
        }
        assert((got_t.c_iflag & term.IUTF8) != 0u32)

        assert(linux.write(pty.master, "m2s") == 3i64)
        var sbuf = IoBuf.{ ..zeroed }
        let sn = linux.read(pty.slave, Slice.sub(Slice.as_mut(inout sbuf.bytes), 0usize, 3usize))
        assert(sn == 3i64)
        assert(Slice.sub(Slice.as_view(sbuf.bytes), 0usize, 3usize) == "m2s")

        assert(linux.write(pty.slave, "s2m") == 3i64)
        var mbuf = IoBuf.{ ..zeroed }
        let mn = linux.read(pty.master, Slice.sub(Slice.as_mut(inout mbuf.bytes), 0usize, 3usize))
        assert(mn == 3i64)
        assert(Slice.sub(Slice.as_view(mbuf.bytes), 0usize, 3usize) == "s2m")

        let _ = (term.tcflush(pty.master, term.TCIOFLUSH) catch |_| {
            assert(false)
        })
        let _ = (term.tcdrain(pty.master) catch |_| {
            assert(false)
        })
        let _ = (term.set_packet_mode(pty.master, true) catch |_| {
            assert(false)
        })
        assert(linux.write(pty.slave, "pk") == 2i64)
        var pkbuf = IoBuf.{ ..zeroed }
        var pks = Slice.sub(Slice.as_mut(inout pkbuf.bytes), 0usize, 3usize)
        let pkn = term.Pty.read(in pty, inout pks) catch |_| {
            assert(false)
            0usize
        }
        assert((pkn == 3usize) and (pkbuf.bytes[0usize] == term.TIOCPKT_DATA))
        assert(Slice.sub(Slice.as_view(pkbuf.bytes), 1usize, 3usize) == "pk")
        let _ = (term.set_packet_mode(pty.master, false) catch |_| {
            assert(false)
        })

        assert(term.Pty.close(inout pty) == 0)

        // Verify O_CLOEXEC error pipe returns exact ENOENT for missing binary.
        let missing_opts = term.PtySpawnOptions.new("/nonexistent_stria_e2e_pty_bin_000")
        var got_enoent = false
        let _ = (term.Pty.spawn(in missing_opts) catch |e| {
            assert(e == linux.ENOENT)
            got_enoent = true
            term.PtyChild.{
                pty: term.Pty.{ master: -1, slave: -1 },
                pid: -1,
                reaped: true,
                status: term.PtyExitStatus.{ ..zeroed },
            }
        })
        assert(got_enoent)

        // Verify killpg rejects pgid <= 1.
        assert(linux.killpg(1, 0) == -linux.EINVAL)

        // Verify Pty.spawn executes /bin/sh with work_dir, clear_env, env, umask, nofile_limit, nonblock_master, and signal_group lifecycle.
        var sh_opts = term.PtySpawnOptions.new("/bin/sh")
        term.PtySpawnOptions.arg(inout sh_opts, "-c")
        term.PtySpawnOptions.arg(
            inout sh_opts,
            "stty size; echo \"UMASK=$(umask) NOFILE=$(ulimit -n) PWD=$(pwd) TAG=$STRIA_E2E_TAG HOME=[$HOME]\"; echo hello; read _done",
        )
        term.PtySpawnOptions.clear_env(inout sh_opts)
        term.PtySpawnOptions.env(inout sh_opts, "PATH", "/usr/bin:/bin")
        term.PtySpawnOptions.env(inout sh_opts, "STRIA_E2E_TAG", "v99")
        term.PtySpawnOptions.work_dir(inout sh_opts, "/tmp")
        term.PtySpawnOptions.window_size(
            inout sh_opts,
            term.WindowSize.{ rows: 35u16, cols: 100u16, xpixel: 700u16, ypixel: 500u16 },
        )
        term.PtySpawnOptions.umask(inout sh_opts, 63u32)
        term.PtySpawnOptions.nofile_limit(inout sh_opts, 512u64)
        term.PtySpawnOptions.nonblock_master(inout sh_opts, true)
        var child = term.Pty.spawn(in sh_opts) catch |_| {
            assert(false)
            term.PtyChild.{
                pty: term.Pty.{ master: -1, slave: -1 },
                pid: -1,
                reaped: true,
                status: term.PtyExitStatus.{ ..zeroed },
            }
        }
        assert((linux.fcntl_getfl(child.pty.master) & linux.O_NONBLOCK) != 0)
        var out = Vec.[u8].new()
        var chunk = ChunkBuf.{ ..zeroed }
        var saw_hello = false
        loop {
            var cm = Slice.as_mut(inout chunk.bytes)
            var got_eagain = false
            let nr = term.PtyChild.read(in child, inout cm) catch |e| {
                if e == linux.EAGAIN {
                    got_eagain = true
                } else {
                    assert(false)
                }
                0usize
            }
            if got_eagain {
                let _ = linux.poll2(child.pty.master, linux.POLLIN, -1, 0, 1000)
                continue
            }
            if nr == 0usize {
                break
            }
            Vec.extend_from_slice(inout out, Slice.sub(Slice.as_view(chunk.bytes), 0usize, nr))
            if !saw_hello and contains_bytes(Vec.as_slice(out), "hello") {
                saw_hello = true
                let fg = term.tcgetpgrp(child.pty.master) catch |_| {
                    assert(false)
                    -1
                }
                assert(fg == child.pid)
                let _ = (term.PtyChild.signal_group(in child, 0) catch |_| {
                    assert(false)
                })
                let tw = term.PtyChild.try_wait(inout child) catch |_| {
                    assert(false)
                    Option.[term.PtyExitStatus].None
                }
                match tw {
                    .Some(_) => assert(false),
                    .None => {},
                }
                let _ = (term.PtyChild.write_all(in child, "\n") catch |_| {
                    assert(false)
                })
            }
        }
        assert(saw_hello)
        let out_v = Vec.as_slice(out)
        assert(contains_bytes(out_v, "35 100"))
        assert(contains_bytes(out_v, "UMASK=0077 NOFILE=512 PWD=/tmp TAG=v99 HOME=[]"))
        let st = term.PtyChild.wait(inout child) catch |_| {
            assert(false)
            term.PtyExitStatus.{ ..zeroed }
        }
        assert(st.exited and (st.code == 0))
        var reaped_esrch = false
        let _ = (term.PtyChild.signal_group(in child, 0) catch |e| {
            assert(e == linux.ESRCH)
            reaped_esrch = true
        })
        assert(reaped_esrch)
        assert(term.PtyChild.close(inout child) == 0)
    }

    // std/hash/xxhash exact reference vectors across XXH32, XXH64, XXH3_64bits, XXH3_128bits, and canonical bytes.
    let seed32: u32 = 0x9E3779B1u32
    let seed: u64 = 0x9E3779B185EBCA8Du64
    let full = make_sanity(2240usize)
    let fv = Vec.as_slice(full)

    assert(xxhash.xxh32("", 0u32) == 0x02CC5D05u32)
    assert(xxhash.xxh32(Slice.sub(fv, 0usize, 15usize), 0u32) == 0xAA5D3FEAu32)
    assert(xxhash.xxh32(Slice.sub(fv, 0usize, 16usize), seed32) == 0x517A1E8Eu32)
    assert(xxhash.xxh32(fv, 0u32) == 0xFDA52208u32)
    assert(xxhash.xxh32(fv, seed32) == 0xBA55B83Bu32)

    var h32 = xxhash.Xxh32.new(seed32)
    xxhash.Xxh32.update(inout h32, Slice.sub(fv, 0usize, 15usize))
    assert(xxhash.Xxh32.finish(in h32) == 0x03FE0191u32)
    xxhash.Xxh32.update(inout h32, Slice.sub(fv, 15usize, 101usize))
    assert(xxhash.Xxh32.finish(in h32) == 0xF7B295FFu32)
    xxhash.Xxh32.update(inout h32, Slice.sub(fv, 101usize, 2240usize))
    let d32 = xxhash.Xxh32.finish(in h32)
    assert(d32 == 0xBA55B83Bu32)
    let c32 = xxhash.xxh32_canonical(d32)
    assert((c32[0usize] == 0xBAu8) and (c32[1usize] == 0x55u8) and (c32[2usize] == 0xB8u8) and (c32[3usize] == 0x3Bu8))
    assert(xxhash.xxh32_from_canonical(Slice.as_view(c32)) == d32)
    assert(xxhash.xxh32_from_canonical(Slice.sub(Slice.as_view(c32), 0usize, 3usize)) == 0u32)

    assert(xxhash.xxh64("", 0u64) == 0xEF46DB3751D8E999u64)
    assert(xxhash.xxh64(fv, 0u64) == 0x6B4AA7E90F1D0FD3u64)
    assert(xxhash.xxh64(fv, seed) == 0x84D86FC80C7A5E0Cu64)

    var h64 = xxhash.Xxh64.new(seed)
    xxhash.Xxh64.update(inout h64, Slice.sub(fv, 0usize, 17usize))
    xxhash.Xxh64.update(inout h64, Slice.sub(fv, 17usize, 512usize))
    xxhash.Xxh64.update(inout h64, Slice.sub(fv, 512usize, 2240usize))
    let d64 = xxhash.Xxh64.finish(in h64)
    assert(d64 == 0x84D86FC80C7A5E0Cu64)
    let c64 = xxhash.xxh64_canonical(d64)
    assert((c64[0usize] == 0x84u8) and (c64[7usize] == 0x0Cu8))
    assert(xxhash.xxh64_from_canonical(Slice.as_view(c64)) == d64)
    assert(xxhash.xxh64_from_canonical(Slice.sub(Slice.as_view(c64), 0usize, 7usize)) == 0u64)

    assert(xxhash.xxh3_64("") == 0x2D06800538D394C2u64)
    assert(xxhash.xxh3_64(Slice.sub(fv, 0usize, 14usize)) == 0x5B4842739AE45963u64)
    assert(xxhash.xxh3_64(Slice.sub(fv, 0usize, 240usize)) == 0x5EB2467C8C9E3969u64)
    assert(xxhash.xxh3_64(Slice.sub(fv, 0usize, 256usize)) == 0x1369AAF85F8B805Au64)
    assert(xxhash.xxh3_64(fv) == 0x5900F228C434C07Cu64)
    assert(xxhash.xxh3_64_with_seed(fv, seed) == 0x09ECF29E8997F80Cu64)

    var h3 = xxhash.Xxh3.with_seed(seed)
    xxhash.Xxh3.update(inout h3, Slice.sub(fv, 0usize, 13usize))
    xxhash.Xxh3.update(inout h3, Slice.sub(fv, 13usize, 257usize))
    xxhash.Xxh3.update(inout h3, Slice.sub(fv, 257usize, 1025usize))
    xxhash.Xxh3.update(inout h3, Slice.sub(fv, 1025usize, 2240usize))
    assert(xxhash.Xxh3.finish(in h3) == 0x09ECF29E8997F80Cu64)

    assert(xxhash.Xxh128.eq(xxhash.xxh3_128(""), xxhash.Xxh128.{ lo: 0x6001C324468D497Fu64, hi: 0x99AA06D3014798D8u64 }))
    assert(xxhash.Xxh128.eq(xxhash.xxh3_128(Slice.sub(fv, 0usize, 3usize)), xxhash.Xxh128.{ lo: 0xE14090F554A5EA90u64, hi: 0x977FCBC0448B49F6u64 }))
    assert(xxhash.Xxh128.eq(xxhash.xxh3_128(Slice.sub(fv, 0usize, 8usize)), xxhash.Xxh128.{ lo: 0x79D85ADAEEFD615Eu64, hi: 0x7B4966A681F18D57u64 }))
    assert(xxhash.Xxh128.eq(xxhash.xxh3_128(Slice.sub(fv, 0usize, 16usize)), xxhash.Xxh128.{ lo: 0x37286A19CF622308u64, hi: 0x78E8AB538D3ACAABu64 }))
    assert(xxhash.Xxh128.eq(xxhash.xxh3_128(Slice.sub(fv, 0usize, 97usize)), xxhash.Xxh128.{ lo: 0xFB99B300B0C8DC93u64, hi: 0xFDFCCA3A469C918Au64 }))
    assert(xxhash.Xxh128.eq(xxhash.xxh3_128(Slice.sub(fv, 0usize, 240usize)), xxhash.Xxh128.{ lo: 0xB2E6947C477A4AB0u64, hi: 0x640A6149838A7599u64 }))
    assert(xxhash.Xxh128.eq(xxhash.xxh3_128(fv), xxhash.Xxh128.{ lo: 0x5900F228C434C07Cu64, hi: 0x8630CDC703601135u64 }))
    let want128 = xxhash.Xxh128.{ lo: 0x09ECF29E8997F80Cu64, hi: 0x201614E0F9727690u64 }
    assert(xxhash.Xxh128.eq(xxhash.xxh3_128_with_seed(fv, seed), want128))

    var h128 = xxhash.Xxh3_128.with_seed(seed)
    xxhash.Xxh3_128.update(inout h128, Slice.sub(fv, 0usize, 13usize))
    xxhash.Xxh3_128.update(inout h128, Slice.sub(fv, 13usize, 257usize))
    xxhash.Xxh3_128.update(inout h128, Slice.sub(fv, 257usize, 1025usize))
    assert(xxhash.Xxh128.eq(xxhash.Xxh3_128.finish(in h128), xxhash.Xxh128.{ lo: 0xA9876E3FB1823C61u64, hi: 0xD31BC3202B983658u64 }))
    xxhash.Xxh3_128.update(inout h128, Slice.sub(fv, 1025usize, 2240usize))
    let d128 = xxhash.Xxh3_128.finish(in h128)
    assert(xxhash.Xxh128.eq(d128, want128))
    let c128 = xxhash.Xxh128.to_canonical(d128)
    assert((c128[0usize] == 0x20u8) and (c128[7usize] == 0x90u8) and (c128[8usize] == 0x09u8) and (c128[15usize] == 0x0Cu8))
    assert(xxhash.Xxh128.eq(xxhash.Xxh128.from_canonical(Slice.as_view(c128)), want128))
    assert(
        xxhash.Xxh128.eq(
            xxhash.Xxh128.from_canonical(Slice.sub(Slice.as_view(c128), 0usize, 15usize)),
            xxhash.Xxh128.{ lo: 0u64, hi: 0u64 },
        ),
    )

    io.println("pty-scm-xxhash-ok")
}
)"));

    const auto cPath = guard.path() / "pty_scm_xxhash.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "pty-scm-xxhash-ok\n", "pty_scm_xxhash_cc");

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto nativeBin = guard.path() / "pty_scm_xxhash_native";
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
    EXPECT_EQ(rNat.stdoutText, "pty-scm-xxhash-ok\n");
}
#endif

} // namespace StdLinuxSysDetail
