// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace StdSysFoundationsDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

class ScopedSetEnv
{
public:
    ScopedSetEnv(const char* name, const std::string& value)
        : m_name(name)
    {
        if (const char* cur = std::getenv(m_name.c_str()); cur != nullptr) {
            m_hadPrev = true;
            m_prevVal = cur;
        }
        ::setenv(m_name.c_str(), value.c_str(), 1);
    }
    ~ScopedSetEnv()
    {
        if (m_hadPrev) {
            ::setenv(m_name.c_str(), m_prevVal.c_str(), 1);
        } else {
            ::unsetenv(m_name.c_str());
        }
    }
    ScopedSetEnv(const ScopedSetEnv&) = delete;
    ScopedSetEnv& operator=(const ScopedSetEnv&) = delete;

private:
    std::string m_name;
    std::string m_prevVal;
    bool m_hadPrev = false;
};

std::string moduleFilterForRelPath(std::string_view relPath)
{
    constexpr std::string_view kSuffix = ".stria";
    if (relPath.size() > kSuffix.size() && relPath.ends_with(kSuffix)) {
        relPath.remove_suffix(kSuffix.size());
    }
    return "std/" + std::string(relPath) + "::";
}

void compileAndRunStrictC11WithOomModes(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                                        std::string_view expectedStdout, const std::vector<std::string>& oomModes,
                                        const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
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

        for (const auto& mode : oomModes) {
            SCOPED_TRACE(mode);
            const ProcResult oomRun = runCommand({outBin.string(), mode});
            EXPECT_NE(oomRun.exitCode, 0) << compilers[i] << " mode=" << mode << " must trap on OOM";
            EXPECT_TRUE(oomRun.stdoutText.empty()) << compilers[i] << " mode=" << mode << " stdout:\n"
                                                   << oomRun.stdoutText;
            EXPECT_NE(oomRun.stderrText.find("stria trap: out of memory"), std::string::npos)
                << compilers[i] << " mode=" << mode << " stderr:\n"
                << oomRun.stderrText;
            EXPECT_EQ(oomRun.stderrText.find("AddressSanitizer"), std::string::npos)
                << compilers[i] << " mode=" << mode << " stderr:\n"
                << oomRun.stderrText;
            EXPECT_EQ(oomRun.stderrText.find("runtime error:"), std::string::npos)
                << compilers[i] << " mode=" << mode << " stderr:\n"
                << oomRun.stderrText;
        }
    }
}

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix)
{
    compileAndRunStrictC11WithOomModes(cPath, workDir, expectedStdout, {}, binPrefix);
}

TEST(StdSysFoundationsTest, NewStdSysModulesPassStriaTest)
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
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_td");
    ASSERT_FALSE(tmpRoot.empty());
    const StriaTest::TempDirGuard tmpGuard(tmpRoot);
    const ScopedSetEnv setTmp("TMPDIR", tmpGuard.path().string());

    const char* portableModules[] = {
        "mem.stria",           "fs/path.stria",  "fs/vfs.stria",      "os/memfs.stria",   "testing/layers.stria",
        "time/duration.stria", "net/addr.stria", "sync/atomic.stria", "sync/mutex.stria",
    };
    for (const char* mod : portableModules) {
        SCOPED_TRACE(mod);
        const std::string modFilter = moduleFilterForRelPath(mod);
#if defined(__linux__) && defined(__x86_64__)
        const ProcResult res = StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / mod, modFilter);
#else
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
#endif
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }

#if defined(__linux__) && defined(__x86_64__)
    const char* linuxModules[] = {
        "os/linux.stria",
        "fs/ops.stria",
        "fs.stria",
        "io/buf_reader.stria",
        "io/buf_writer.stria",
        "time/instant.stria",
        "env/vars.stria",
        "env.stria",
        "process/command.stria",
        "sync/futex.stria",
        "sync/thread.stria",
        "sync/arc.stria",
        "sync/barrier.stria",
        "sync/rwlock.stria",
        "sync/condvar.stria",
        "sync/semaphore.stria",
        "sync/once_lock.stria",
        "sync/channel.stria",
        "sync/wait_group.stria",
        "sync.stria",
        "net/tcp.stria",
        "net/udp.stria",
        "net/unix.stria",
        "sys/slab.stria",
        "testing/temp_dir.stria",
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
TEST(StdSysFoundationsTest, EndToEndSysCompositionRunsCleanlyUnderStrictC11AndSanitizers)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_td");
    ASSERT_FALSE(tmpRoot.empty());
    const StriaTest::TempDirGuard tmpGuard(tmpRoot);
    const ScopedSetEnv setTmp("TMPDIR", tmpGuard.path().string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_sys_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdsyse2e"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/env/vars as env
import std/fs/ops as fs
import std/fs/path as path
import std/io/buf_reader as breader
import std/io/buf_writer as bwriter
import std/net/addr as addr
import std/net/tcp as tcp
import std/net/udp as udp
import std/net/unix as unix
import std/os/linux as linux
import std/process/command as cmd
import std/sync/atomic as atomic
import std/sync/channel as chan
import std/sync/mutex as mutex
import std/sync/wait_group as wg
import std/testing/temp_dir as temp_dir
import std/time/duration as duration
import std/time/instant as instant

@flat
struct SmallBuf {
    bytes: [u8; 32],
}

fn main() needs Alloc, Tasks {
    let t0 = instant.Instant.now()

    // TempDir + Path + FsOps + Buffered I/O.
    let td = temp_dir.TempDir.new("stria_sys_e2e") catch |_| {
        assert(false)
        return
    }
    let sub_dir = temp_dir.TempDir.join(in td, "sub")
    let _ = (fs.mkdir_all(String.as_str(sub_dir)) catch |_| {
        assert(false)
    })
    let data_file = path.join(String.as_str(sub_dir), "notes.txt")
    let norm_file = path.normalize(String.as_str(data_file))
    match path.extension(String.as_str(norm_file)) {
        .Some(ext) => assert(ext == "txt"),
        .None => assert(false),
    }

    let wfd = linux.openat(
        linux.AT_FDCWD,
        String.as_str(norm_file),
        linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC | linux.O_CLOEXEC,
        420u32,
    )
    assert(wfd >= 0)
    var bw = bwriter.BufWriter.with_capacity(wfd, 16usize)
    let _ = (bwriter.BufWriter.write_str(inout bw, "line1\nline2\n") catch |_| {
        assert(false)
        0usize
    })
    let _ = (bwriter.BufWriter.flush(inout bw) catch |_| {
        assert(false)
    })
    assert(linux.close(wfd) == 0)

    let rfd = linux.openat(linux.AT_FDCWD, String.as_str(norm_file), linux.O_RDONLY | linux.O_CLOEXEC, 0u32)
    assert(rfd >= 0)
    var br = breader.BufReader.with_capacity(rfd, 8usize)
    let first_line = breader.BufReader.read_line(inout br) catch |_| {
        assert(false)
        Option.[String].None
    }
    match move first_line {
        .Some(s) => assert(String.as_str(s) == "line1\n"),
        .None => assert(false),
    }
    let rest = breader.BufReader.read_to_end(inout br) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.as_slice(rest) == "line2\n")
    assert(linux.close(rfd) == 0)

    // Env + Process Command.
    let cur = env.cwd() catch |_| {
        assert(false)
        String.new()
    }
    assert(String.len(cur) > 0usize)
    var c = cmd.Command.new("/bin/sh")
    cmd.Command.arg(inout c, "-c")
    cmd.Command.arg(inout c, "printf 'stria-sys\\n'")
    let out = cmd.Command.output(in c) catch |_| {
        assert(false)
        cmd.Output.empty()
    }
    assert(out.exit_code == 0)
    assert(Vec.as_slice(out.stdout) == "stria-sys\n")

    // Sync primitives across scoped tasks.
    let hits = atomic.AtomicU64.new(0u64)
    let acc = mutex.Mutex.[i64].new(0i64)
    let ch = chan.Channel.[i64].bounded(4usize)
    let group = wg.WaitGroup.new()
    wg.WaitGroup.add(in group, 2i64)

    scope |s| {
        let _ = Scope.spawn(inout s, par || {
            let _ = atomic.AtomicU64.fetch_add(in hits, 1u64)
            let _ = mutex.Mutex.with_lock(in acc, |inout v| {
                v = v + 10i64
                v
            })
            let _ = (chan.Channel.send(in ch, 21i64) catch |_| {
                assert(false)
            })
            wg.WaitGroup.done(in group)
        })
        let _ = Scope.spawn(inout s, par || {
            let _ = atomic.AtomicU64.fetch_add(in hits, 1u64)
            let _ = mutex.Mutex.with_lock(in acc, |inout v| {
                v = v + 12i64
                v
            })
            let _ = (chan.Channel.send(in ch, 21i64) catch |_| {
                assert(false)
            })
            wg.WaitGroup.done(in group)
        })
        wg.WaitGroup.wait(in group)
        chan.Channel.close(in ch)
    }
    assert(atomic.AtomicU64.load(in hits) == 2u64)
    assert(mutex.Mutex.get(in acc) == 22i64)
    var ch_sum: i64 = 0i64
    loop {
        match chan.Channel.recv(in ch) {
            .Some(v) => {
                ch_sum = ch_sum + v
            }
            .None => {
                break
            }
        }
    }
    assert(ch_sum == 42i64)

    // Loopback TCP + UDP + Unix domain sockets.
    var u1 = udp.UdpSocket.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        assert(false)
        udp.UdpSocket.{ fd: -1 }
    }
    let u1_port = udp.UdpSocket.local_port(in u1) catch |_| {
        assert(false)
        0u16
    }
    let _ = (udp.UdpSocket.send_to(in u1, "hi", addr.SocketAddrV4.localhost(u1_port)) catch |_| {
        assert(false)
        0usize
    })
    var ubuf = SmallBuf.{ ..zeroed }
    var us = Slice.as_mut(inout ubuf.bytes)
    let (unr, _) = udp.UdpSocket.recv_from(in u1, inout us) catch |_| {
        assert(false)
        (0usize, addr.SocketAddrV4.localhost(0u16))
    }
    assert(unr == 2usize)
    assert(udp.UdpSocket.close(inout u1) == 0)

    var tlis = tcp.TcpListener.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        assert(false)
        tcp.TcpListener.{ fd: -1 }
    }
    let tport = tcp.TcpListener.local_port(in tlis) catch |_| {
        assert(false)
        0u16
    }
    let sock_p = temp_dir.TempDir.join(in td, "e2e.sock")
    var ulis = unix.UnixListener.bind(String.as_str(sock_p)) catch |_| {
        assert(false)
        unix.UnixListener.{ fd: -1 }
    }

    scope |s| {
        let _ = Scope.spawn(inout s, par || {
            let (conn0, _) = tcp.TcpListener.accept(in tlis) catch |_| {
                assert(false)
                (tcp.TcpStream.{ fd: -1 }, addr.SocketAddrV4.localhost(0u16))
            }
            var conn = conn0
            let _ = (tcp.TcpStream.write_all(in conn, "ok") catch |_| {
                assert(false)
            })
            assert(tcp.TcpStream.close(inout conn) == 0)
        })
        let _ = Scope.spawn(inout s, par || {
            var cli = tcp.TcpStream.connect(addr.SocketAddrV4.localhost(tport)) catch |_| {
                assert(false)
                tcp.TcpStream.{ fd: -1 }
            }
            var tb = SmallBuf.{ ..zeroed }
            var got: usize = 0usize
            loop {
                if got >= 2usize {
                    break
                }
                var ts = Slice.sub(Slice.as_mut(inout tb.bytes), got, 2usize)
                let nr = tcp.TcpStream.read(in cli, inout ts) catch |_| {
                    assert(false)
                    0usize
                }
                if nr == 0usize {
                    break
                }
                got = got + nr
            }
            assert(got == 2usize)
            assert(Slice.sub(Slice.as_view(tb.bytes), 0usize, 2usize) == "ok")
            assert(tcp.TcpStream.close(inout cli) == 0)
        })
        let _ = Scope.spawn(inout s, par || {
            var conn = unix.UnixListener.accept(in ulis) catch |_| {
                assert(false)
                unix.UnixStream.{ fd: -1 }
            }
            let _ = (unix.UnixStream.write_all(in conn, "ux") catch |_| {
                assert(false)
            })
            assert(unix.UnixStream.close(inout conn) == 0)
        })
        let _ = Scope.spawn(inout s, par || {
            var cli = unix.UnixStream.connect(String.as_str(sock_p)) catch |_| {
                assert(false)
                unix.UnixStream.{ fd: -1 }
            }
            var ub = SmallBuf.{ ..zeroed }
            var got: usize = 0usize
            loop {
                if got >= 2usize {
                    break
                }
                var uxs = Slice.sub(Slice.as_mut(inout ub.bytes), got, 2usize)
                let nr = unix.UnixStream.read(in cli, inout uxs) catch |_| {
                    assert(false)
                    0usize
                }
                if nr == 0usize {
                    break
                }
                got = got + nr
            }
            assert(got == 2usize)
            assert(Slice.sub(Slice.as_view(ub.bytes), 0usize, 2usize) == "ux")
            assert(unix.UnixStream.close(inout cli) == 0)
        })
    }
    assert(tcp.TcpListener.close(inout tlis) == 0)
    assert(unix.UnixListener.close(inout ulis) == 0)

    temp_dir.TempDir.cleanup(move td)
    let el = instant.Instant.elapsed(t0)
    assert(duration.Duration.as_nanos(el) < 60000000000u64)
    io.println("sys compose ok")
}
)"));

    const auto cPath = guard.path() / "stdsyse2e.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "sys compose ok\n", "stdsyse2e_cc");
}

TEST(StdSysFoundationsTest, SelfHostNativeTypechecksAllNewStdSysModules)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const char* modules[] = {
        "mem.stria",
        "os/linux.stria",
        "os/memfs.stria",
        "fs/path.stria",
        "fs/vfs.stria",
        "fs/ops.stria",
        "fs.stria",
        "io/buf_reader.stria",
        "io/buf_writer.stria",
        "time/duration.stria",
        "time/instant.stria",
        "env/vars.stria",
        "env.stria",
        "process/command.stria",
        "sync/atomic.stria",
        "sync/futex.stria",
        "sync/thread.stria",
        "sync/arc.stria",
        "sync/barrier.stria",
        "sync/mutex.stria",
        "sync/rwlock.stria",
        "sync/condvar.stria",
        "sync/semaphore.stria",
        "sync/once_lock.stria",
        "sync/channel.stria",
        "sync/wait_group.stria",
        "sync.stria",
        "net/addr.stria",
        "net/tcp.stria",
        "net/udp.stria",
        "net/unix.stria",
        "sys/slab.stria",
        "testing/layers.stria",
        "testing/temp_dir.stria",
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

TEST(StdSysFoundationsTest, PageArenaSlabAllocatorAndMadviseTrimC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_slab_arena_trim");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "slab_arena_trim"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/os/linux as linux
import std/sys/mmap as mmap
import std/sys/slab as slab

@flat
struct SmapsBuf {
    bytes: [u8; 1024],
}

@flat
struct StatmBuf {
    bytes: [u8; 256],
}

@flat
struct CopyBuf32 {
    bytes: [u8; 32],
}

// Reads exact synchronous Rss in KiB from /proc/self/smaps_rollup, or returns 0 if unavailable.
fn read_smaps_rollup_rss_kib() -> u64 {
    let fd = linux.openat(linux.AT_FDCWD, "/proc/self/smaps_rollup", linux.O_RDONLY | linux.O_CLOEXEC, 0u32)
    if fd < 0 {
        return 0u64
    }
    var buf = SmapsBuf.{ ..zeroed }
    let nr = linux.read(fd, Slice.as_mut(inout buf.bytes))
    let _ = linux.close(fd)
    if nr <= 0i64 {
        return 0u64
    }
    let n = usize.trunc(nr)
    var i: usize = 0usize
    loop {
        if (i + 4usize) > n {
            break
        }
        let at_line_start = (i == 0usize) or (buf.bytes[i - 1usize] == '\n')
        if at_line_start and (buf.bytes[i] == 'R') and (buf.bytes[i + 1usize] == 's') and
            (buf.bytes[i + 2usize] == 's') and (buf.bytes[i + 3usize] == ':') {
            var j = i + 4usize
            loop {
                if (j >= n) or ((buf.bytes[j] != ' ') and (buf.bytes[j] != '\t')) {
                    break
                }
                j = j + 1usize
            }
            var kib: u64 = 0u64
            loop {
                if j >= n {
                    break
                }
                let ch = buf.bytes[j]
                if (ch < '0') or (ch > '9') {
                    break
                }
                kib = (kib * 10u64) + u64.from(ch - '0')
                j = j + 1usize
            }
            return kib
        }
        i = i + 1usize
    }
    0u64
}

// Reads resident page count (column 2) from /proc/self/statm, or returns 0 if unavailable.
fn read_self_statm_rss_pages() -> u64 {
    let fd = linux.openat(linux.AT_FDCWD, "/proc/self/statm", linux.O_RDONLY | linux.O_CLOEXEC, 0u32)
    if fd < 0 {
        return 0u64
    }
    var buf = StatmBuf.{ ..zeroed }
    let nr = linux.read(fd, Slice.as_mut(inout buf.bytes))
    let _ = linux.close(fd)
    if nr <= 0i64 {
        return 0u64
    }
    let n = usize.trunc(nr)
    var i: usize = 0usize
    // Skip column 1 (total virtual size).
    loop {
        if (i >= n) or (buf.bytes[i] == ' ') {
            break
        }
        i = i + 1usize
    }
    loop {
        if (i >= n) or (buf.bytes[i] != ' ') {
            break
        }
        i = i + 1usize
    }
    // Parse column 2 (resident set pages).
    var rss: u64 = 0u64
    loop {
        if i >= n {
            break
        }
        let ch = buf.bytes[i]
        if (ch < '0') or (ch > '9') {
            break
        }
        rss = (rss * 10u64) + u64.from(ch - '0')
        i = i + 1usize
    }
    rss
}

// Reads resident set size in KiB from /proc/self/smaps_rollup, falling back to /proc/self/statm.
fn read_self_rss_kib() -> u64 {
    let exact = read_smaps_rollup_rss_kib()
    if exact > 0u64 {
        return exact
    }
    read_self_statm_rss_pages() * 4u64
}

fn verify_madvise_and_trim_tail() {
    // Direct linux.madvise boundary checks.
    assert(linux.madvise(0usize, 4096usize, linux.MADV_DONTNEED) == -i64.from(linux.EINVAL))
    assert(linux.madvise(4096usize, 0usize, linux.MADV_DONTNEED) == -i64.from(linux.EINVAL))
    assert(linux.madvise(0xFFFF_FFFF_FFFF_F000usize, 8192usize, linux.MADV_DONTNEED) == -i64.from(linux.EINVAL))

    // Touch 2 MiB anonymous private pages, verify trim_tail keeps [0, keep_bytes) and zeroes tail.
    let two_mib: usize = 2usize * 1024usize * 1024usize
    var m = mmap.Mapping.map_anonymous(two_mib, mmap.PROT_READ | mmap.PROT_WRITE) catch |_| {
        assert(false)
        mmap.Mapping.empty()
    }
    var off: usize = 0usize
    loop {
        if off >= two_mib {
            break
        }
        mmap.Mapping.write_byte(inout m, off, 0x5Au8)
        mmap.Mapping.write_u64(inout m, off + 16usize, 0xAA00_0000_0000_0000u64 | u64.from(off))
        off = off + mmap.PAGE_SIZE
    }

    // Bounds and overflow rejection on advise and trim_tail.
    assert(mmap.Mapping.advise(in m, two_mib + 1usize, 0usize, mmap.MADV_DONTNEED) == -i64.from(linux.EINVAL))
    assert(mmap.Mapping.advise(in m, 4096usize, two_mib, mmap.MADV_DONTNEED) == -i64.from(linux.EINVAL))
    assert(mmap.Mapping.advise(in m, 0xFFFF_FFFF_FFFF_FFFFusize, 8usize, mmap.MADV_DONTNEED) == -i64.from(linux.EINVAL))
    assert(mmap.Mapping.trim_tail(in m, two_mib) == 0i64)
    assert(mmap.Mapping.trim_tail(in m, two_mib + 4096usize) == 0i64)

    // Keep 5000 bytes -> rounds up to 8192 bytes (pages 0 and 1 stay intact, pages 2..511 zeroed).
    assert(mmap.Mapping.trim_tail(in m, 5000usize) == 0i64)
    assert(mmap.Mapping.read_byte(in m, 0usize) == 0x5Au8)
    assert(mmap.Mapping.read_u64(in m, 16usize) == 0xAA00_0000_0000_0000u64)
    assert(mmap.Mapping.read_byte(in m, 4096usize) == 0x5Au8)
    assert(mmap.Mapping.read_u64(in m, 4096usize + 16usize) == (0xAA00_0000_0000_0000u64 | 4096u64))

    var tail_off: usize = 8192usize
    loop {
        if tail_off >= two_mib {
            break
        }
        assert(mmap.Mapping.read_byte(in m, tail_off) == 0u8)
        assert(mmap.Mapping.read_u64(in m, tail_off + 16usize) == 0u64)
        tail_off = tail_off + mmap.PAGE_SIZE
    }
    assert(mmap.Mapping.unmap(inout m) == 0)

    // Verify RSS drop on a 16 MiB mapping when /proc/self/smaps_rollup or /proc/self/statm is readable.
    let sixteen_mib: usize = 16usize * 1024usize * 1024usize
    var rss_m = mmap.Mapping.map_anonymous(sixteen_mib, mmap.PROT_READ | mmap.PROT_WRITE) catch |_| {
        assert(false)
        mmap.Mapping.empty()
    }
    var roff: usize = 0usize
    loop {
        if roff >= sixteen_mib {
            break
        }
        mmap.Mapping.write_byte(inout rss_m, roff, 0x7Eu8)
        roff = roff + mmap.PAGE_SIZE
    }
    let rss_before = read_self_rss_kib()
    assert(mmap.Mapping.trim_tail(in rss_m, 4096usize) == 0i64)
    let rss_after = read_self_rss_kib()
    if (rss_before > 0u64) and (rss_after > 0u64) {
        assert(rss_after < rss_before)
    }
    assert(mmap.Mapping.read_byte(in rss_m, 0usize) == 0x7Eu8)
    assert(mmap.Mapping.read_byte(in rss_m, 4096usize) == 0u8)
    assert(mmap.Mapping.unmap(inout rss_m) == 0)
}

fn verify_page_arena() {
    var arena = slab.PageArena.new(65536usize) catch |_| {
        assert(false)
        slab.PageArena.empty()
    }
    assert(slab.PageArena.capacity(in arena) == 65536usize)
    assert(slab.PageArena.used(in arena) == 0usize)

    // Reject zero size and zero alignment with EINVAL.
    var bad_zero_sz = false
    let _ = (slab.PageArena.alloc(inout arena, 0usize, 8usize) catch |e| {
        assert(e == linux.EINVAL)
        bad_zero_sz = true
        0usize
    })
    assert(bad_zero_sz)
    var bad_zero_align = false
    let _ = (slab.PageArena.alloc(inout arena, 16usize, 0usize) catch |e| {
        assert(e == linux.EINVAL)
        bad_zero_align = true
        0usize
    })
    assert(bad_zero_align)

    // Verify 1, 8, 16, and 64 byte alignments.
    let p1 = slab.PageArena.alloc(inout arena, 3usize, 1usize) catch |_| {
        assert(false)
        0usize
    }
    let p8 = slab.PageArena.alloc(inout arena, 8usize, 8usize) catch |_| {
        assert(false)
        0usize
    }
    let p16 = slab.PageArena.alloc(inout arena, 16usize, 16usize) catch |_| {
        assert(false)
        0usize
    }
    let p64 = slab.PageArena.alloc(inout arena, 64usize, 64usize) catch |_| {
        assert(false)
        0usize
    }
    assert((p8 & 7usize) == 0usize)
    assert((p16 & 15usize) == 0usize)
    assert((p64 & 63usize) == 0usize)
    assert(slab.PageArena.write_byte(inout arena, p1, 0x42u8))
    assert(slab.PageArena.write_u64(inout arena, p8, 0x1111_2222_3333_4444u64))
    assert(slab.PageArena.write_bytes(inout arena, p64, "page-arena-hot"))

    // Touch upper pages beyond 4096 bytes.
    let big_p = slab.PageArena.alloc(inout arena, 32768usize, 4096usize) catch |_| {
        assert(false)
        0usize
    }
    assert((big_p & 4095usize) == 0usize)
    assert(slab.PageArena.write_u64(inout arena, big_p, 0xFACE_B00Cu64))
    assert(slab.PageArena.write_u64(inout arena, big_p + 16384usize, 0xDEAD_C0DEu64))

    // OOM on reserve overflow leaves cursor unchanged.
    let saved_used = slab.PageArena.used(in arena)
    var oom = false
    let _ = (slab.PageArena.alloc(inout arena, 65536usize, 16usize) catch |e| {
        assert(e == linux.ENOMEM)
        oom = true
        0usize
    })
    assert(oom)
    assert(slab.PageArena.used(in arena) == saved_used)

    // Plain reset keeps pages resident.
    slab.PageArena.reset(inout arena)
    assert(slab.PageArena.used(in arena) == 0usize)
    match slab.PageArena.read_u64(in arena, big_p) {
        .Some(v) => assert(v == 0xFACE_B00Cu64),
        .None => assert(false),
    }

    // reset_and_trim(4096) preserves page 0 and discards upper pages.
    let base_before = slab.PageArena.base(in arena)
    assert(slab.PageArena.reset_and_trim(inout arena, 4096usize) == 0i64)
    assert(slab.PageArena.base(in arena) == base_before)
    assert(slab.PageArena.capacity(in arena) == 65536usize)
    assert(slab.PageArena.used(in arena) == 0usize)

    match slab.PageArena.read_byte(in arena, p1) {
        .Some(v) => assert(v == 0x42u8),
        .None => assert(false),
    }
    match slab.PageArena.read_u64(in arena, p8) {
        .Some(v) => assert(v == 0x1111_2222_3333_4444u64),
        .None => assert(false),
    }
    var cbuf = CopyBuf32.{ ..zeroed }
    var cs = Slice.sub(Slice.as_mut(inout cbuf.bytes), 0usize, 14usize)
    assert(slab.PageArena.read_bytes(in arena, p64, inout cs))
    assert(Slice.sub(Slice.as_view(cbuf.bytes), 0usize, 14usize) == "page-arena-hot")
    match slab.PageArena.read_u64(in arena, big_p) {
        .Some(v) => assert(v == 0u64),
        .None => assert(false),
    }
    match slab.PageArena.read_u64(in arena, big_p + 16384usize) {
        .Some(v) => assert(v == 0u64),
        .None => assert(false),
    }

    assert(slab.PageArena.destroy(inout arena) == 0)
    assert(slab.PageArena.destroy(inout arena) == 0)
    assert(slab.PageArena.capacity(in arena) == 0usize)
}

fn verify_slab_allocator() {
    // Store pointer arrays in a PageArena so the entire test stays zero-libc and zero-Alloc.
    var ptr_store = slab.PageArena.new(65536usize) catch |_| {
        assert(false)
        slab.PageArena.empty()
    }
    let class_arr = slab.PageArena.alloc(inout ptr_store, 8usize * 8usize, 8usize) catch |_| {
        assert(false)
        0usize
    }
    let bulk_count: usize = 1200usize
    let bulk_arr = slab.PageArena.alloc(inout ptr_store, bulk_count * 8usize, 8usize) catch |_| {
        assert(false)
        0usize
    }

    var sa = slab.SlabAllocator.new()

    // Reject invalid/oversize/zero allocations and invalid/null frees.
    var zero_bad = false
    let _ = (slab.SlabAllocator.alloc(inout sa, 0usize) catch |e| {
        assert(e == linux.EINVAL)
        zero_bad = true
        0usize
    })
    assert(zero_bad)
    var over_bad = false
    let _ = (slab.SlabAllocator.alloc(inout sa, 2049usize) catch |e| {
        assert(e == linux.EINVAL)
        over_bad = true
        0usize
    })
    assert(over_bad)
    assert(!slab.SlabAllocator.free(inout sa, 0usize, 16usize))
    assert(!slab.SlabAllocator.free(inout sa, 0x2000usize, 64usize))
    assert(!slab.SlabAllocator.free(inout sa, 0x2000usize, 4096usize))

    // Allocate across all 8 size classes (1..2048 bytes), write distinct patterns, verify zero corruption.
    for cls in 0usize..slab.NUM_SIZE_CLASSES {
        let req_sz = if cls == 0usize { 1usize } else { (16usize << cls) - 1usize }
        let p = slab.SlabAllocator.alloc(inout sa, req_sz) catch |_| {
            assert(false)
            0usize
        }
        assert(p != 0usize)
        assert(slab.PageArena.write_u64(inout ptr_store, class_arr + (cls * 8usize), u64.from(p)))
        let slot_sz = slab.class_size(cls)
        let head_pat = 0x5100_0000_0000_0000u64 | u64.from(cls)
        let tail_pat = 0xA200_0000_0000_0000u64 | u64.from(slot_sz)
        assert(slab.SlabAllocator.write_u64(inout sa, p, 0usize, head_pat))
        assert(slab.SlabAllocator.write_u64(inout sa, p, slot_sz - 8usize, tail_pat))
    }

    for cls in 0usize..slab.NUM_SIZE_CLASSES {
        let p_u64 = match slab.PageArena.read_u64(in ptr_store, class_arr + (cls * 8usize)) {
            .Some(v) => v,
            .None => {
                assert(false)
                0u64
            }
        }
        let p = usize.trunc(p_u64)
        let slot_sz = slab.class_size(cls)
        let head_pat = 0x5100_0000_0000_0000u64 | u64.from(cls)
        let tail_pat = 0xA200_0000_0000_0000u64 | u64.from(slot_sz)
        match slab.SlabAllocator.read_u64(in sa, p, 0usize) {
            .Some(v) => assert(v == head_pat),
            .None => assert(false),
        }
        match slab.SlabAllocator.read_u64(in sa, p, slot_sz - 8usize) {
            .Some(v) => assert(v == tail_pat),
            .None => assert(false),
        }
    }

    // Low-page sentinel addresses (1..4095) fail cleanly on free and read.
    assert(!slab.SlabAllocator.free(inout sa, 16usize, 16usize))
    assert(!slab.SlabAllocator.free(inout sa, 4095usize, 16usize))
    match slab.SlabAllocator.read_u64(in sa, 16usize, 0usize) {
        .Some(_) => assert(false),
        .None => {},
    }

    // Wrong-class, misaligned, and double-free rejection + LIFO O(1) reuse.
    let p0 = match slab.PageArena.read_u64(in ptr_store, class_arr) {
        .Some(v) => usize.trunc(v),
        .None => {
            assert(false)
            0usize
        }
    }
    assert(!slab.SlabAllocator.free_class(inout sa, p0, 2usize))
    assert(!slab.SlabAllocator.free_class(inout sa, p0 + 1usize, 0usize))
    assert(slab.SlabAllocator.free(inout sa, p0, 1usize))
    assert(!slab.SlabAllocator.free(inout sa, p0, 1usize))
    let p0_reused = slab.SlabAllocator.alloc_class(inout sa, 0usize) catch |_| {
        assert(false)
        0usize
    }
    assert(p0_reused == p0)

    // Multi-page growth (> 1000 allocations across 32-byte class: 1200 slots = 10 slabs).
    for i in 0usize..bulk_count {
        let p = slab.SlabAllocator.alloc(inout sa, 32usize) catch |_| {
            assert(false)
            0usize
        }
        assert(slab.PageArena.write_u64(inout ptr_store, bulk_arr + (i * 8usize), u64.from(p)))
        assert(slab.SlabAllocator.write_u64(inout sa, p, 0usize, 0xE000_0000u64 +% u64.from(i)))
        assert(slab.SlabAllocator.write_u64(inout sa, p, 24usize, 0xF000_0000u64 +% u64.from(i)))
    }
    for i in 0usize..bulk_count {
        let p = match slab.PageArena.read_u64(in ptr_store, bulk_arr + (i * 8usize)) {
            .Some(v) => usize.trunc(v),
            .None => {
                assert(false)
                0usize
            }
        }
        match slab.SlabAllocator.read_u64(in sa, p, 0usize) {
            .Some(v) => assert(v == (0xE000_0000u64 +% u64.from(i))),
            .None => assert(false),
        }
        match slab.SlabAllocator.read_u64(in sa, p, 24usize) {
            .Some(v) => assert(v == (0xF000_0000u64 +% u64.from(i))),
            .None => assert(false),
        }
    }

    let peak_slabs = slab.SlabAllocator.slab_count(in sa)
    assert(peak_slabs >= 17usize)

    // Interleaved free and reallocation of odd indices, then free all bulk slots.
    for i in 0usize..600usize {
        let idx = (i * 2usize) + 1usize
        let p = match slab.PageArena.read_u64(in ptr_store, bulk_arr + (idx * 8usize)) {
            .Some(v) => usize.trunc(v),
            .None => {
                assert(false)
                0usize
            }
        }
        assert(slab.SlabAllocator.free(inout sa, p, 32usize))
    }
    for i in 0usize..600usize {
        let idx = (i * 2usize) + 1usize
        let p = slab.SlabAllocator.alloc(inout sa, 32usize) catch |_| {
            assert(false)
            0usize
        }
        assert(slab.PageArena.write_u64(inout ptr_store, bulk_arr + (idx * 8usize), u64.from(p)))
        assert(slab.SlabAllocator.write_u64(inout sa, p, 0usize, 0x9900_0000u64 +% u64.from(idx)))
    }
    for i in 0usize..bulk_count {
        let p = match slab.PageArena.read_u64(in ptr_store, bulk_arr + (i * 8usize)) {
            .Some(v) => usize.trunc(v),
            .None => {
                assert(false)
                0usize
            }
        }
        assert(slab.SlabAllocator.free(inout sa, p, 32usize))
    }

    // Free the initial class-1 pointer so all 32-byte slabs are empty while other classes stay live.
    let p1 = match slab.PageArena.read_u64(in ptr_store, class_arr + 8usize) {
        .Some(v) => usize.trunc(v),
        .None => {
            assert(false)
            0usize
        }
    }
    assert(slab.SlabAllocator.free_class(inout sa, p1, 1usize))

    // trim() releases all empty 32-byte slabs (1 MADV_DONTNEED hot + remaining unmapped).
    let trimmed = slab.SlabAllocator.trim(inout sa)
    assert(trimmed >= 9usize)
    assert(slab.SlabAllocator.slab_count(in sa) < peak_slabs)

    // Verify surviving live allocations in classes 2..7 remain intact.
    for cls in 2usize..slab.NUM_SIZE_CLASSES {
        let p = match slab.PageArena.read_u64(in ptr_store, class_arr + (cls * 8usize)) {
            .Some(v) => usize.trunc(v),
            .None => {
                assert(false)
                0usize
            }
        }
        let head_pat = 0x5100_0000_0000_0000u64 | u64.from(cls)
        match slab.SlabAllocator.read_u64(in sa, p, 0usize) {
            .Some(v) => assert(v == head_pat),
            .None => assert(false),
        }
    }

    // Clean destroy with live allocations still present must unmap everything cleanly.
    slab.SlabAllocator.destroy(inout sa)
    slab.SlabAllocator.destroy(inout sa)
    assert(slab.SlabAllocator.slab_count(in sa) == 0usize)
    assert(slab.SlabAllocator.live_allocations(in sa) == 0usize)
    assert(slab.PageArena.destroy(inout ptr_store) == 0)
}

fn main() {
    verify_madvise_and_trim_tail()
    verify_page_arena()
    verify_slab_allocator()
    io.println("slab-arena-trim-ok")
}
)"));

    // 1. C11 backend (stria build + stria emit-c + strict C11 GCC/Clang + sanitizers).
    const auto c11Bin = guard.path() / "slab_arena_c11";
    const ProcResult bC11 = runCommand({STRIA_BIN_PATH, "build", guard.path().string(), "-o", c11Bin.string()});
    ASSERT_EQ(bC11.exitCode, 0) << bC11.stderrText;
    EXPECT_TRUE(bC11.stderrText.empty()) << bC11.stderrText;

    const ProcResult rC11 = runCommand({c11Bin.string()});
    ASSERT_EQ(rC11.exitCode, 0) << rC11.stderrText;
    EXPECT_TRUE(rC11.stderrText.empty()) << rC11.stderrText;
    EXPECT_EQ(rC11.stdoutText, "slab-arena-trim-ok\n");

    const auto cPath = guard.path() / "slab_arena_trim.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "slab-arena-trim-ok\n", "slab_arena_cc");

    // 2. Self-hosted native x86-64 backend (zero-libc ELF64 executable with empty PATH).
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto nativeBin = guard.path() / "slab_arena_native";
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
    EXPECT_EQ(rNat.stdoutText, "slab-arena-trim-ok\n");
}

TEST(StdSysFoundationsTest, AllocatorTraitAndStandardAllocatorsC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_allocator_trait");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "allocator_trait_test"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/mem as mem
import std/sys/slab as slab

@flat
struct ReadBuf64 {
    bytes: [u8; 64],
}

fn use_allocator[A: mem.Allocator](inout a: A) fails mem.AllocError {
    let b1 = A.alloc(inout a, 16usize, 8usize)?
    assert(b1.ptr != 0usize)
    assert(b1.size == 16usize)
    assert(b1.align == 8usize)
    assert((b1.ptr & 7usize) == 0usize)
    A.write_bytes(inout a, b1, 0usize, "0123456789ABCDEF")?

    let b2 = A.realloc(inout a, b1, 48usize, 32usize)?
    assert(b2.size == 48usize)
    assert(b2.align == 32usize)
    assert((b2.ptr & 31usize) == 0usize)
    var rbuf = ReadBuf64.{ ..zeroed }
    var rs = Slice.sub(Slice.as_mut(inout rbuf.bytes), 0usize, 16usize)
    A.read_bytes(in a, b2, 0usize, inout rs)?
    assert(mem.eq_bytes(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, 16usize), "0123456789ABCDEF"))

    let z = mem.alloc_zeroed.[A](inout a, 40usize, 16usize)?
    assert((z.ptr & 15usize) == 0usize)
    var zbuf = ReadBuf64.{ ..zeroed }
    var zs = Slice.sub(Slice.as_mut(inout zbuf.bytes), 0usize, 40usize)
    mem.fill_bytes(inout zs, 0xEEu8)
    A.read_bytes(in a, z, 0usize, inout zs)?
    for i in 0usize..40usize {
        assert(zbuf.bytes[i] == 0u8)
    }

    let c = mem.alloc_copy.[A](inout a, "stria-trait-copy", 16usize)?
    assert((c.ptr & 15usize) == 0usize)
    var cbuf = ReadBuf64.{ ..zeroed }
    var cs = Slice.sub(Slice.as_mut(inout cbuf.bytes), 0usize, 16usize)
    A.read_bytes(in a, c, 0usize, inout cs)?
    assert(mem.eq_bytes(Slice.sub(Slice.as_view(cbuf.bytes), 0usize, 16usize), "stria-trait-copy"))

    A.free(inout a, c)?
    A.free(inout a, z)?
    A.free(inout a, b2)?
}

fn verify_page_arena_allocator() {
    var arena = slab.PageArena.new(8192usize) catch |_| {
        assert(false)
        slab.PageArena.empty()
    }
    let b1 = mem.alloc_aligned.[slab.PageArena](inout arena, 12usize, 8usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    let _ = (mem.write_block.[slab.PageArena](inout arena, b1, 0usize, "page-realloc") catch |_| {
        assert(false)
    })
    let b2 = mem.alloc_aligned.[slab.PageArena](inout arena, 16usize, 16usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert(b2.ptr > b1.ptr)
    let b1_moved = mem.realloc_block.[slab.PageArena](inout arena, b1, 96usize, 64usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert(b1_moved.ptr != b1.ptr)
    assert((b1_moved.ptr & 63usize) == 0usize)
    var rbuf = ReadBuf64.{ ..zeroed }
    var rs = Slice.sub(Slice.as_mut(inout rbuf.bytes), 0usize, 12usize)
    let _ = (mem.read_block.[slab.PageArena](in arena, b1_moved, 0usize, inout rs) catch |_| {
        assert(false)
    })
    assert(mem.eq_bytes(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, 12usize), "page-realloc"))

    let _ = (mem.free_block.[slab.PageArena](inout arena, b1_moved) catch |_| {
        assert(false)
    })
    slab.PageArena.reset(inout arena)
    assert(slab.PageArena.used(in arena) == 0usize)
    let _ = (use_allocator.[slab.PageArena](inout arena) catch |_| {
        assert(false)
    })
    assert(slab.PageArena.destroy(inout arena) == 0)
}

fn verify_fixed_buffer_allocator() needs Alloc {
    var fba = mem.FixedBufferAllocator.new(256usize)
    assert(mem.FixedBufferAllocator.capacity(in fba) == 256usize)
    assert(mem.FixedBufferAllocator.used_bytes(in fba) == 0usize)
    assert(mem.FixedBufferAllocator.remaining_bytes(in fba) == 256usize)

    let a = mem.FixedBufferAllocator.alloc(inout fba, 5usize, 1usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    let b = mem.FixedBufferAllocator.alloc(inout fba, 16usize, 16usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert((b.ptr & 15usize) == 0usize)
    let _ = (mem.FixedBufferAllocator.write_bytes(inout fba, b, 0usize, "lifo-block-bytes") catch |_| {
        assert(false)
    })

    // LIFO in-place grow preserves ptr and bytes.
    let b_grown = mem.FixedBufferAllocator.realloc(inout fba, b, 48usize, 16usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert(b_grown.ptr == b.ptr)
    var rbuf = ReadBuf64.{ ..zeroed }
    var rs = Slice.sub(Slice.as_mut(inout rbuf.bytes), 0usize, 16usize)
    let _ = (mem.FixedBufferAllocator.read_bytes(in fba, b_grown, 0usize, inout rs) catch |_| {
        assert(false)
    })
    assert(mem.eq_bytes(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, 16usize), "lifo-block-bytes"))

    // LIFO free rewinds offset back to end of a (5 bytes).
    let _ = (mem.FixedBufferAllocator.free(inout fba, b_grown) catch |_| {
        assert(false)
    })
    assert(mem.FixedBufferAllocator.used_bytes(in fba) == 5usize)
    assert(mem.FixedBufferAllocator.remaining_bytes(in fba) == 251usize)

    // Exhaust exact remaining capacity, then observe OutOfMemory.
    let fill = mem.FixedBufferAllocator.alloc(inout fba, 251usize, 1usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert(fill.size == 251usize)
    assert(mem.FixedBufferAllocator.remaining_bytes(in fba) == 0usize)
    var oom = false
    let _ = (mem.FixedBufferAllocator.alloc(inout fba, 1usize, 1usize) catch |e| {
        assert(e == mem.AllocError.OutOfMemory)
        oom = true
        mem.AllocBlock.empty()
    })
    assert(oom)

    // Reset and run generic trait workload.
    mem.FixedBufferAllocator.reset(inout fba)
    assert(mem.FixedBufferAllocator.used_bytes(in fba) == 0usize)
    let _ = (use_allocator.[mem.FixedBufferAllocator](inout fba) catch |_| {
        assert(false)
    })
    assert(a.size == 5usize)
}

fn verify_testing_allocator() needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(512usize, 64usize)
    let _ = (use_allocator.[mem.TestingAllocator](inout ta) catch |_| {
        assert(false)
    })
    assert(!mem.TestingAllocator.has_leaks(in ta))
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })

    // Peak bytes, leak detection, size-mismatch, double-free, and deterministic OOM at step N.
    let p = mem.TestingAllocator.alloc(inout ta, 64usize, 16usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert(mem.TestingAllocator.has_leaks(in ta))
    var leaked = false
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |e| {
        assert(e == mem.AllocError.LeakedMemory)
        leaked = true
    })
    assert(leaked)

    var bad_sz = false
    let _ = (mem.TestingAllocator.free(inout ta, mem.AllocBlock.{ ptr: p.ptr, size: 32usize, align: p.align }) catch |e| {
        assert(e == mem.AllocError.SizeMismatch)
        bad_sz = true
    })
    assert(bad_sz)

    let _ = (mem.TestingAllocator.free(inout ta, p) catch |_| {
        assert(false)
    })
    var dbl = false
    let _ = (mem.TestingAllocator.free(inout ta, p) catch |e| {
        assert(e == mem.AllocError.DoubleFree)
        dbl = true
    })
    assert(dbl)

    // Deterministic OOM injection via set_fail_at and fail_after.
    let base_attempts = mem.TestingAllocator.alloc_attempts(in ta)
    mem.TestingAllocator.set_fail_at(inout ta, base_attempts + 1usize)
    let ok_blk = mem.TestingAllocator.alloc(inout ta, 16usize, 8usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    var injected_oom = false
    let _ = (mem.TestingAllocator.alloc(inout ta, 16usize, 8usize) catch |e| {
        assert(e == mem.AllocError.OutOfMemory)
        injected_oom = true
        mem.AllocBlock.empty()
    })
    assert(injected_oom)
    mem.TestingAllocator.clear_fail(inout ta)
    let _ = (mem.TestingAllocator.free(inout ta, ok_blk) catch |_| {
        assert(false)
    })

    // Repeated alloc+free cycles past initial 512-byte bump cursor verify gap reclamation.
    for _ in 0usize..24usize {
        let blk = mem.TestingAllocator.alloc(inout ta, 48usize, 16usize) catch |_| {
            assert(false)
            mem.AllocBlock.empty()
        }
        assert((blk.ptr & 15usize) == 0usize)
        let _ = (mem.TestingAllocator.free(inout ta, blk) catch |_| {
            assert(false)
        })
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.peak_bytes >= 64usize)
    assert(st.failed_allocs >= 1usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
}

fn verify_slab_allocator_trait() {
    var sa = slab.SlabAllocator.new()
    let _ = (use_allocator.[slab.SlabAllocator](inout sa) catch |_| {
        assert(false)
    })
    assert(slab.SlabAllocator.live_allocations(in sa) == 0usize)

    // Oversized request rejected cleanly with TooLarge.
    var too_big = false
    let _ = (mem.alloc_aligned.[slab.SlabAllocator](inout sa, 4096usize, 8usize) catch |e| {
        assert(e == mem.AllocError.TooLarge)
        too_big = true
        mem.AllocBlock.empty()
    })
    assert(too_big)

    // Strict alignment class selection + same-class and cross-class realloc + LIFO reuse.
    let s1 = mem.alloc_aligned.[slab.SlabAllocator](inout sa, 10usize, 64usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert((s1.ptr & 63usize) == 0usize)
    let _ = (mem.write_block.[slab.SlabAllocator](inout sa, s1, 0usize, "slab-trait") catch |_| {
        assert(false)
    })
    let s2 = mem.realloc_block.[slab.SlabAllocator](inout sa, s1, 32usize, 64usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert(s2.ptr == s1.ptr)
    let s3 = mem.realloc_block.[slab.SlabAllocator](inout sa, s2, 512usize, 256usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert(s3.ptr != s2.ptr)
    assert((s3.ptr & 255usize) == 0usize)
    var rbuf = ReadBuf64.{ ..zeroed }
    var rs = Slice.sub(Slice.as_mut(inout rbuf.bytes), 0usize, 10usize)
    let _ = (mem.read_block.[slab.SlabAllocator](in sa, s3, 0usize, inout rs) catch |_| {
        assert(false)
    })
    assert(mem.eq_bytes(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, 10usize), "slab-trait"))

    let _ = (mem.free_block.[slab.SlabAllocator](inout sa, s3) catch |_| {
        assert(false)
    })
    let s4 = mem.alloc_aligned.[slab.SlabAllocator](inout sa, 512usize, 256usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    assert(s4.ptr == s3.ptr)
    let _ = (mem.free_block.[slab.SlabAllocator](inout sa, s4) catch |_| {
        assert(false)
    })
    assert(slab.SlabAllocator.live_allocations(in sa) == 0usize)
    slab.SlabAllocator.destroy(inout sa)
}

fn main() needs Alloc {
    verify_page_arena_allocator()
    verify_fixed_buffer_allocator()
    verify_testing_allocator()
    verify_slab_allocator_trait()
    io.println("allocator-trait-ok")
}
)"));

    // 1. C11 backend (stria build + stria emit-c + strict C11 GCC/Clang + sanitizers).
    const auto c11Bin = guard.path() / "allocator_trait_c11";
    const ProcResult bC11 = runCommand({STRIA_BIN_PATH, "build", guard.path().string(), "-o", c11Bin.string()});
    ASSERT_EQ(bC11.exitCode, 0) << bC11.stderrText;
    EXPECT_TRUE(bC11.stderrText.empty()) << bC11.stderrText;

    const ProcResult rC11 = runCommand({c11Bin.string()});
    ASSERT_EQ(rC11.exitCode, 0) << rC11.stderrText;
    EXPECT_TRUE(rC11.stderrText.empty()) << rC11.stderrText;
    EXPECT_EQ(rC11.stdoutText, "allocator-trait-ok\n");

    const auto cPath = guard.path() / "allocator_trait.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "allocator-trait-ok\n", "allocator_trait_cc");

    // 2. Self-hosted native x86-64 backend (zero-libc ELF64 executable with empty PATH).
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto nativeBin = guard.path() / "allocator_trait_native";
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
    EXPECT_EQ(rNat.stdoutText, "allocator-trait-ok\n");
}

TEST(StdSysFoundationsTest, ScopedWithAllocRunsAllStandardAllocatorsNestedExitsAndOomAcrossC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_scoped_with_alloc");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "scopedalloc"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/mem as mem
import std/sys/slab as slab

enum PlainErr {
    Stop,
}

fn alloc_workload(n: i64) -> i64 needs Alloc {
    var xs = Vec.[i64].new()
    for i in 0i64..n {
        Vec.push(inout xs, (i * 3i64) + 1i64)
    }
    var s = String.from_str("hello")
    String.push_str(inout s, "-scoped-alloc")
    var sum: i64 = i64.trunc(String.len(s))
    for i in 0usize..Vec.len(xs) {
        sum = sum + xs[i]
    }
    sum
}

fn no_alloc_signature_uses_page_arena() -> i64 {
    var arena = slab.PageArena.new(65536usize) catch |_| {
        assert(false)
        slab.PageArena.empty()
    }
    let total: i64 = {
        with Alloc = arena {
            var v = Vec.[i64].new()
            for i in 1i64..=10i64 {
                Vec.push(inout v, i)
            }
            var s = String.from_str("page-arena-ok")
            String.push_str(inout s, "!")
            var acc: i64 = i64.trunc(String.len(s))
            for i in 0usize..Vec.len(v) {
                acc = acc + v[i]
            }
            acc + alloc_workload(6i64)
        }
    }
    assert(slab.PageArena.used(in arena) > 0usize)
    assert(slab.PageArena.destroy(inout arena) == 0)
    total
}

fn verify_fixed_buffer_scoped() needs Alloc {
    var fba = mem.FixedBufferAllocator.new(16384usize)
    let res: i64 = {
        with Alloc = fba {
            var v = Vec.[i64].new()
            for i in 0i64..20i64 {
                Vec.push(inout v, i * 2i64)
            }
            var s = String.from_str("fixed-buf")
            String.push_str(inout s, "-works")
            var acc: i64 = i64.trunc(String.len(s))
            for i in 0usize..Vec.len(v) {
                acc = acc + v[i]
            }
            acc
        }
    }
    assert(res == 395i64)
    let st = mem.FixedBufferAllocator.stats(in fba)
    assert(st.alloc_count >= 2usize)
    assert(st.free_count == st.alloc_count)
    assert(st.live_allocs == 0usize)
    assert(st.live_bytes == 0usize)
}

fn verify_testing_allocator_scoped() needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(32768usize, 256usize)
    let res: i64 = {
        with Alloc = ta {
            var v = Vec.[i64].new()
            for i in 0i64..30i64 {
                Vec.push(inout v, i)
            }
            var s = String.from_str("testing")
            String.push_str(inout s, "-zero-leaks")
            var sum: i64 = i64.trunc(String.len(s))
            for i in 0usize..Vec.len(v) {
                sum = sum + v[i]
            }
            sum
        }
    }
    assert(res == 453i64)
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count >= 2usize)
    assert(st.free_count == st.alloc_count)
    assert(st.live_allocs == 0usize)
    assert(st.live_bytes == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
}

fn verify_slab_allocator_scoped() {
    var sa = slab.SlabAllocator.new()
    let res: i64 = {
        with Alloc = sa {
            var v = Vec.[i64].new()
            for i in 1i64..=16i64 {
                Vec.push(inout v, i * 10i64)
            }
            var s = String.from_str("slab")
            String.push_str(inout s, "-scoped")
            var acc: i64 = i64.trunc(String.len(s))
            for i in 0usize..Vec.len(v) {
                acc = acc + v[i]
            }
            acc
        }
    }
    assert(res == 1371i64)
    assert(slab.SlabAllocator.live_allocations(in sa) == 0usize)
    slab.SlabAllocator.destroy(inout sa)
}

fn nested_early_return(inout outer: mem.TestingAllocator, inout inner: mem.TestingAllocator) -> i64 {
    with Alloc = outer {
        var ov = Vec.[i64].new()
        Vec.push(inout ov, 100i64)
        with Alloc = inner {
            var iv = Vec.[i64].new()
            Vec.push(inout iv, 23i64)
            return ov[0usize] + iv[0usize]
        }
    }
    0i64
}

fn nested_try_exit(inout outer: mem.TestingAllocator, inout inner: mem.TestingAllocator) -> i64 fails PlainErr {
    with Alloc = outer {
        var ov = Vec.[i64].new()
        Vec.push(inout ov, 5i64)
        with Alloc = inner {
            var iv = Vec.[i64].new()
            Vec.push(inout iv, 6i64)
            let _ = (if Vec.len(iv) == 1usize { fail PlainErr.Stop } else { 0i64 })
        }
    }
    0i64
}

fn fail_plain() -> i64 fails PlainErr {
    fail PlainErr.Stop
}

fn nested_qmark_exit(inout outer: mem.TestingAllocator, inout inner: mem.TestingAllocator) -> i64 fails PlainErr {
    with Alloc = outer {
        var ov = Vec.[i64].new()
        Vec.push(inout ov, 7i64)
        with Alloc = inner {
            var iv = Vec.[i64].new()
            Vec.push(inout iv, 8i64)
            let x = fail_plain()?
            return x + ov[0usize] + iv[0usize]
        }
    }
    0i64
}

fn verify_nested_and_all_exits() needs Alloc {
    var outer = mem.TestingAllocator.with_capacity(32768usize, 256usize)
    var inner = mem.TestingAllocator.with_capacity(32768usize, 256usize)

    // 1. Normal nested exit restores outer allocator before post-inner allocations.
    let normal_sum: i64 = {
        with Alloc = outer {
            var before_v = Vec.[i64].new()
            Vec.push(inout before_v, 10i64)
            let inner_val: i64 = {
                with Alloc = inner {
                    var iv = Vec.[i64].new()
                    for i in 0i64..12i64 {
                        Vec.push(inout iv, i)
                    }
                    iv[11usize]
                }
            }
            var after_v = Vec.[i64].new()
            Vec.push(inout after_v, 20i64)
            before_v[0usize] + inner_val + after_v[0usize]
        }
    }
    assert(normal_sum == 41i64)
    assert(mem.TestingAllocator.stats(in outer).alloc_count >= 2usize)
    assert(mem.TestingAllocator.stats(in inner).alloc_count >= 1usize)
    let _ = (mem.TestingAllocator.check_leaks(in outer) catch |_| { assert(false) })
    let _ = (mem.TestingAllocator.check_leaks(in inner) catch |_| { assert(false) })

    // 2. Early return from nested with Alloc drops inner under inner, outer under outer.
    let early = nested_early_return(inout outer, inout inner)
    assert(early == 123i64)
    let _ = (mem.TestingAllocator.check_leaks(in outer) catch |_| { assert(false) })
    let _ = (mem.TestingAllocator.check_leaks(in inner) catch |_| { assert(false) })

    // 3. Break out of loop inside nested with Alloc restores both hooks cleanly.
    var broke_val: i64 = 0i64
    loop {
        with Alloc = outer {
            var ov = Vec.[i64].new()
            Vec.push(inout ov, 30i64)
            with Alloc = inner {
                var iv = Vec.[i64].new()
                Vec.push(inout iv, 12i64)
                broke_val = ov[0usize] + iv[0usize]
                break
            }
        }
    }
    assert(broke_val == 42i64)
    let _ = (mem.TestingAllocator.check_leaks(in outer) catch |_| { assert(false) })
    let _ = (mem.TestingAllocator.check_leaks(in inner) catch |_| { assert(false) })

    // 4. fail and '?' propagation out of nested with Alloc restore hooks and free cleanly.
    var saw_fail = false
    let _ = (nested_try_exit(inout outer, inout inner) catch |_| {
        saw_fail = true
        0i64
    })
    assert(saw_fail)
    let _ = (mem.TestingAllocator.check_leaks(in outer) catch |_| { assert(false) })
    let _ = (mem.TestingAllocator.check_leaks(in inner) catch |_| { assert(false) })

    var saw_qmark = false
    let _ = (nested_qmark_exit(inout outer, inout inner) catch |_| {
        saw_qmark = true
        0i64
    })
    assert(saw_qmark)
    let _ = (mem.TestingAllocator.check_leaks(in outer) catch |_| { assert(false) })
    let _ = (mem.TestingAllocator.check_leaks(in inner) catch |_| { assert(false) })
}

fn main() needs Alloc {
    let page_sum = no_alloc_signature_uses_page_arena()
    assert(page_sum == 138i64)
    verify_fixed_buffer_scoped()
    verify_testing_allocator_scoped()
    verify_slab_allocator_scoped()
    verify_nested_and_all_exits()
    io.println("scoped-with-alloc-ok")
}
)"));

    // 1. C11 backend (stria build + stria emit-c + strict C11 GCC/Clang + sanitizers).
    const auto c11Bin = guard.path() / "scoped_alloc_c11";
    const ProcResult bC11 = runCommand({STRIA_BIN_PATH, "build", guard.path().string(), "-o", c11Bin.string()});
    ASSERT_EQ(bC11.exitCode, 0) << bC11.stderrText;
    EXPECT_TRUE(bC11.stderrText.empty()) << bC11.stderrText;

    const ProcResult rC11 = runCommand({c11Bin.string()});
    ASSERT_EQ(rC11.exitCode, 0) << rC11.stderrText;
    EXPECT_TRUE(rC11.stderrText.empty()) << rC11.stderrText;
    EXPECT_EQ(rC11.stdoutText, "scoped-with-alloc-ok\n");

    const auto cPath = guard.path() / "scoped_alloc.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "scoped-with-alloc-ok\n", "scoped_alloc_cc");

    // 2. Self-hosted C11 emitter + native x86-64 backend (zero-libc ELF64 executable with empty PATH).
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto selfCPath = guard.path() / "scoped_alloc_self.c";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const ProcResult selfEmit =
            runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
        ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
        EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    }
    compileAndRunStrictC11(selfCPath, guard.path(), "scoped-with-alloc-ok\n", "scoped_alloc_self_cc");

    const auto nativeBin = guard.path() / "scoped_alloc_native";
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
    EXPECT_EQ(rNat.stdoutText, "scoped-with-alloc-ok\n");

    // 3. Deterministic OOM injection (`fail_after(1)`) traps cleanly on the second allocation on C11 and native x86-64.
    const auto oomDir = StriaTest::makeUniqueTempDir("stria_scoped_alloc_oom");
    ASSERT_FALSE(oomDir.empty());
    const StriaTest::TempDirGuard oomGuard(oomDir);
    ASSERT_TRUE(StriaTest::writeTextFile(oomGuard.path() / "stria.toml", R"(
[package]
name = "scopedoom"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(oomGuard.path() / "src/main.stria", R"(
module main

import std/mem as mem

fn main() needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(4096usize, 64usize)
    mem.TestingAllocator.fail_after(inout ta, 1usize)
    with Alloc = ta {
        var v1 = Vec.[i64].new()
        Vec.push(inout v1, 11i64)
        var v2 = Vec.[i64].new()
        Vec.push(inout v2, 22i64)
        io.println(v1[0usize] + v2[0usize])
    }
}
)"));

    const auto oomC11Bin = oomGuard.path() / "oom_c11";
    const ProcResult bOomC11 =
        runCommand({STRIA_BIN_PATH, "build", oomGuard.path().string(), "-o", oomC11Bin.string()});
    ASSERT_EQ(bOomC11.exitCode, 0) << bOomC11.stderrText;
    const ProcResult rOomC11 = runCommand({oomC11Bin.string()});
    EXPECT_NE(rOomC11.exitCode, 0) << "C11 OOM must trap cleanly";
    EXPECT_NE(rOomC11.stderrText.find("out of memory"), std::string::npos) << rOomC11.stderrText;

    const auto oomNatBin = oomGuard.path() / "oom_native";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bOomNat =
            runCommand({selfHost->native.string(), "build-native", oomGuard.path().string(), "-o", oomNatBin.string()});
        ASSERT_EQ(bOomNat.exitCode, 0) << bOomNat.stderrText;
    }
    const ProcResult rOomNat = runCommand({oomNatBin.string()});
    EXPECT_NE(rOomNat.exitCode, 0) << "native x86-64 OOM must trap cleanly";
    EXPECT_NE(rOomNat.stderrText.find("allocation failed"), std::string::npos) << rOomNat.stderrText;
}
#endif

TEST(StdSysFoundationsTest, ScopedWithAllocPortableUserAllocatorTableClosureAndEdgeCases)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_scoped_alloc_portable");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "scopedportable"
version = "0.1.0"
)"));

    // Portable program: user-defined impl Allocator, holder-field SROA disqualification, 64-byte aligned Table &
    // BumpArena, inner `for inout`, direct recursion, unreachable fn + `test` block `with Alloc`.
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/io as io
import std/mem as mem

table Point {
    x: i64,
    y: i64,
}

struct UserWrapAlloc {
    inner: mem.FixedBufferAllocator,
    calls: usize,
}

impl UserWrapAlloc {
    pub fn new(byte_cap: usize) -> UserWrapAlloc needs Alloc {
        UserWrapAlloc.{ inner: mem.FixedBufferAllocator.new(byte_cap), calls: 0usize }
    }
}

impl mem.Allocator for UserWrapAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.calls = self.calls + 1usize
        mem.FixedBufferAllocator.alloc(inout self.inner, size, align)?
    }

    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        self.calls = self.calls + 1usize
        mem.FixedBufferAllocator.realloc(inout self.inner, block, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        mem.FixedBufferAllocator.free(inout self.inner, block)?
    }

    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.read_bytes(in self.inner, block, offset, inout dst)?
    }

    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.write_bytes(inout self.inner, block, offset, src)?
    }
}

struct SmallAllocHolder {
    a: mem.FixedBufferAllocator,
    tag: i64,
}

fn unreachable_with_alloc() needs Alloc {
    var unused_ta = mem.TestingAllocator.with_capacity(1024usize, 16usize)
    with Alloc = unused_ta {
        var v = Vec.[i64].new()
        Vec.push(inout v, 99i64)
    }
}

fn recursive_with_alloc(n: i64, inout ta: mem.TestingAllocator) -> i64 {
    if n <= 0i64 {
        return 0i64
    }
    let step: i64 = {
        with Alloc = ta {
            var v = Vec.[i64].new()
            Vec.push(inout v, n)
            v[0usize]
        }
    }
    step + recursive_with_alloc(n - 1i64, inout ta)
}

test "scoped with Alloc inside test block compiles cleanly in non-test builds" {
    var ta = mem.TestingAllocator.with_capacity(4096usize, 32usize)
    with Alloc = ta {
        var v = Vec.[i64].new()
        Vec.push(inout v, 1i64)
        assert(v[0usize] == 1i64)
    }
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| { assert(false) })
}

fn main() needs Alloc {
    // 1. User-defined impl mem.Allocator.
    var uwa = UserWrapAlloc.new(16384usize)
    let usum: i64 = {
        with Alloc = uwa {
            var v = Vec.[i64].new()
            for i in 1i64..6i64 {
                Vec.push(inout v, i * 2i64)
            }
            var acc: i64 = 0i64
            for i in 0usize..Vec.len(v) {
                acc = acc + v[i]
            }
            acc
        }
    }
    assert(usum == 30i64)
    assert(uwa.calls >= 1usize)

    // 2. Field place on struct local (`with Alloc = holder.a`) exercises SROA disqualification + BCE/GVN invalidation.
    var holder = SmallAllocHolder.{ a: mem.FixedBufferAllocator.new(8192usize), tag: 7i64 }
    let hlen: i64 = {
        with Alloc = holder.a {
            var s = String.from_str("holder-ok")
            i64.from(String.len(s))
        }
    }
    let hval = hlen + holder.tag
    assert(hval == 16i64)
    assert(mem.FixedBufferAllocator.stats(in holder.a).alloc_count >= 1usize)
    assert(mem.FixedBufferAllocator.used_bytes(in holder.a) == 0usize)

    // 3. 64-byte aligned Table & BumpArena + inner `for inout` + multi-binding `with Alloc, Scratch`.
    var ta = mem.TestingAllocator.with_capacity(131072usize, 256usize)
    var outer_arena = BumpArena.new(4096usize)
    let tbl_sum: i64 = {
        with Alloc = ta, Scratch = inout outer_arena {
            var pts = Point.new(4usize)
            let p0 = Table.insert(inout pts, Point.{ x: 10i64, y: 20i64 })
            let p1 = Table.insert(inout pts, Point.{ x: 30i64, y: 40i64 })
            assert(Table.is_alive(pts, p0))
            assert(Table.is_alive(pts, p1))
            var inner_arena = BumpArena.new(512usize)
            var inner_vecs: [Vec[i64]; 2] = [Vec.[i64].new(), Vec.[i64].new()]
            for inout iv in inner_vecs {
                Vec.push(inout iv, 5i64)
            }
            let _ = inner_arena
            i64.from(Table.len(pts)) + inner_vecs[0usize][0usize] + inner_vecs[1usize][0usize]
        }
    }
    assert(tbl_sum == 12i64)
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count >= 5usize)
    assert(st.live_bytes == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| { assert(false) })

    // 4. Direct recursive function containing `with Alloc` and zero-libc c_strlen.
    let rsum = recursive_with_alloc(4i64, inout ta)
    assert(rsum == 10i64)
    assert(mem.c_strlen("stria") == 5usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| { assert(false) })

    io.println("portable-scoped-alloc-ok")
}
)"));

    const auto readFile = [](const std::filesystem::path& p) -> std::string {
        std::ifstream ifs(p, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    };

    const auto c11Path = guard.path() / "portable.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", c11Path.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    const std::string bootC = readFile(c11Path);
    EXPECT_EQ(bootC.find("#include <windows.h>"), std::string::npos) << "std/mem must not pull OS syscall headers";
    EXPECT_EQ(bootC.find("<sys/syscall.h>"), std::string::npos) << "std/mem must not pull OS syscall headers";
    compileAndRunStrictC11(c11Path, guard.path(), "portable-scoped-alloc-ok\n", "portable_scoped_cc");

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto selfCPath = guard.path() / "portable_self.c";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const ProcResult selfEmit =
            runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
        ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
        EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    }
    const std::string selfC = readFile(selfCPath);
    EXPECT_EQ(selfC.find("#include <windows.h>"), std::string::npos) << "std/mem must not pull OS syscall headers";
    EXPECT_EQ(selfC.find("<sys/syscall.h>"), std::string::npos) << "std/mem must not pull OS syscall headers";
    compileAndRunStrictC11(selfCPath, guard.path(), "portable-scoped-alloc-ok\n", "portable_scoped_self_cc");

    const auto natBin = guard.path() / "portable_native";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bNat =
            runCommand({selfHost->native.string(), "build-native", guard.path().string(), "-o", natBin.string()});
        ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
        EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;
    }
    const ProcResult rNat = runCommand({natBin.string()});
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, "portable-scoped-alloc-ok\n");
#endif

    // C11-specific runtime checks: inner `fn mut` closure capturing a scoped `Vec`, WeakLock allocation/free under
    // `TestingAllocator`, and multi-binding `with Alloc = ta, UserCap = ...` staging order.
    // Note: `own fn` / `own fn once` heap closures are currently rejected by Sema with `E_SEMA_UNSUPPORTED` and
    // `par fn once` is rejected inside `with Alloc` with `E_SEMA_ALLOC_CONCURRENT`. Both C11 emitters already wire
    // `m_envDropFloor` / `env_drop_floor` to drop move-captured closure envs before hook restoration once enabled.
    const auto c11ExtraDir = StriaTest::makeUniqueTempDir("stria_scoped_alloc_c11_extra");
    ASSERT_FALSE(c11ExtraDir.empty());
    const StriaTest::TempDirGuard extraGuard(c11ExtraDir);
    ASSERT_TRUE(StriaTest::writeTextFile(extraGuard.path() / "stria.toml", R"(
[package]
name = "scopedc11extra"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(extraGuard.path() / "src/main.stria", R"(
module main

import std/io as io
import std/mem as mem

cap TagCap {
    fn tag() -> i64
}

fn tag_seven() -> i64 {
    7i64
}

fn alloc_outer_tag() -> i64 needs Alloc {
    // Runs under the outer allocator, NOT under `ta`, because all `with` bindings are staged before installing `ta`.
    var tmp = Vec.[i64].new()
    Vec.push(inout tmp, 7i64)
    tmp[0usize]
}

fn main() needs Alloc {
    let outer_offset: i64 = 10i64
    var ta = mem.TestingAllocator.with_capacity(65536usize, 128usize)
    let out: i64 = {
        with Alloc = ta, TagCap = {
            assert(alloc_outer_tag() == 7i64)
            TagCap.{ tag: tag_seven }
        } {
            let local_cb = |x: i64| -> i64 { x + outer_offset }
            let top_cb: fn() -> i64 = tag_seven
            assert(local_cb(5i64) + top_cb() == 22i64)
            var v = Vec.[i64].new()
            Vec.push(inout v, 35i64)
            var bump: fn mut(i64) needs Alloc = |delta: i64| needs Alloc {
                Vec.push(inout v, delta)
            }
            bump(5i64)
            let wl = WeakLock.new(10i64)
            var wl_val: i64 = 0i64
            weak_section(wl) {} upgrade |inout d| {
                d = d + 1i64
                wl_val = d
            }
            TagCap.tag() + wl_val + v[0usize] + v[1usize]
        }
    }
    assert(out == 58i64)
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count == 2usize)
    assert(st.live_bytes == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| { assert(false) })
    io.println("c11-extra-scoped-alloc-ok")
}
)"));

    const auto extraCPath = extraGuard.path() / "extra.c";
    const ProcResult extraEmit =
        runCommand({STRIA_BIN_PATH, "emit-c", extraGuard.path().string(), "-o", extraCPath.string()});
    ASSERT_EQ(extraEmit.exitCode, 0) << extraEmit.stderrText;
    EXPECT_TRUE(extraEmit.stderrText.empty()) << extraEmit.stderrText;
    compileAndRunStrictC11(extraCPath, extraGuard.path(), "c11-extra-scoped-alloc-ok\n", "extra_scoped_cc");
}

const char* stdModulesScopedAllocProgramSource()
{
    return R"STRIA(
module main

import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/http as http
import std/io as io
import std/json/doc as jdoc
import std/json/format as jfmt
import std/json/parse as jparse
import std/mem as mem
import std/regex as regex
import std/toml as toml

fn assert_clean_ta(in ta: mem.TestingAllocator) {
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count > 0usize)
    assert(st.free_count == st.alloc_count)
    assert(st.live_allocs == 0usize)
    assert(st.live_bytes == 0usize)
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
}

fn json_valid_roundtrip() -> bool needs Alloc {
    let src = "{\"name\":\"stria\",\"version\":3,\"active\":true,\"empty\":null,\"tags\":[\"fast\",\"safe\"],\"nested\":{\"count\":42}}"
    let doc = jparse.parse(src) catch |_| {
        return false
    }
    let root = jdoc.JsonDoc.root(in doc)
    match jdoc.JsonDoc.object_get(in doc, root, "version") {
        .Some(vid) => {
            match jdoc.JsonDoc.as_i64(in doc, vid) {
                .Some(v) => {
                    if v != 3i64 {
                        return false
                    }
                }
                .None => {
                    return false
                }
            }
        }
        .None => {
            return false
        }
    }
    let compact = jfmt.to_string(in doc)
    let pretty = jfmt.to_pretty_string(in doc, 2usize)
    if (String.len(compact) == 0usize) or (String.len(pretty) <= String.len(compact)) {
        return false
    }
    let doc2 = jparse.parse(String.as_str(pretty)) catch |_| {
        return false
    }
    jdoc.JsonDoc.root(in doc2) != jdoc.JSON_NONE
}

fn json_malformed_fails() -> bool needs Alloc {
    let bad = "{\"name\":\"stria\",\"items\":[1,2,{\"broken\":\"unterminated"
    let _ = jparse.parse(bad) catch |_| {
        return true
    }
    false
}

fn toml_valid_roundtrip() -> bool needs Alloc {
    let src = "title = \"Stria\"\n[package]\nname = \"demo\"\nversion = 3\nenabled = true\ntags = [\"a\", \"b\", \"c\"]\n[[targets]]\nname = \"native\"\n[[targets]]\nname = \"c11\"\n"
    let doc = toml.TomlDoc.parse(src) catch |_| {
        return false
    }
    match toml.TomlDoc.get_path(in doc, "package.version") {
        .Some(vid) => {
            match toml.TomlDoc.as_i64(in doc, vid) {
                .Some(v) => {
                    if v != 3i64 {
                        return false
                    }
                }
                .None => {
                    return false
                }
            }
        }
        .None => {
            return false
        }
    }
    match toml.TomlDoc.get_path(in doc, "package.name") {
        .Some(nid) => {
            match toml.TomlDoc.as_str(in doc, nid) {
                .Some(s) => {
                    if s != "demo" {
                        return false
                    }
                }
                .None => {
                    return false
                }
            }
        }
        .None => {
            return false
        }
    }
    let formatted = toml.TomlDoc.format(in doc)
    String.len(formatted) > 0usize
}

fn toml_malformed_fails() -> bool needs Alloc {
    let dup = "[package]\nname = \"a\"\nname = \"b\"\n"
    let dup_ok = {
        var saw_dup = false
        let _ = (toml.TomlDoc.parse(dup) catch |e| {
            saw_dup = e == toml.TomlError.DuplicateKey
            toml.TomlDoc.parse("ok = 1\n") catch |_| {
                return false
            }
        })
        saw_dup
    }
    if !dup_ok {
        return false
    }
    let redef = "[pkg]\na = 1\n[pkg]\nb = 2\n"
    let _ = toml.TomlDoc.parse(redef) catch |e| {
        return e == toml.TomlError.TableRedefinition
    }
    false
}

fn http_valid_parse_and_route() -> bool needs Alloc {
    let raw_post = "POST /items/42/details?fmt=json HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\nX-Trace: abc\r\n\r\nhello-world"
    let req = http.Request.parse(raw_post) catch |_| {
        return false
    }
    if (String.as_str(req.method) != "POST") or (Vec.as_slice(req.body) != "hello-world") {
        return false
    }
    var router = http.Router.new()
    http.Router.add_literal(inout router, "GET", "/health", 1u32)
    let _ = (http.Router.add_regex(inout router, "POST", "/items/([0-9]+)/([a-z]+)", 2u32) catch |_| {
        return false
    })
    match http.Router.match_request(in router, in req) {
        .Some(m) => {
            if http.RouteMatch.route_id(in m) != 2u32 {
                return false
            }
            match http.RouteMatch.param(in m, 1usize, String.as_str(req.target)) {
                .Some(id_s) => {
                    if id_s != "42" {
                        return false
                    }
                }
                .None => {
                    return false
                }
            }
            match http.RouteMatch.param(in m, 2usize, String.as_str(req.target)) {
                .Some(sec_s) => {
                    if sec_s != "details" {
                        return false
                    }
                }
                .None => {
                    return false
                }
            }
        }
        .None => {
            return false
        }
    }
    let raw_get = "GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n"
    let req2 = http.Request.parse(raw_get) catch |_| {
        return false
    }
    match http.Router.match_request(in router, in req2) {
        .Some(m2) => http.RouteMatch.route_id(in m2) == 1u32,
        .None => false,
    }
}

fn http_malformed_fails() -> bool needs Alloc {
    let bad_req = "GET /bad HTTP/1.1\r\nHost: ok\r\nBrokenHeaderWithoutColon\r\n\r\n"
    var saw_http_err = false
    let _ = (http.Request.parse(bad_req) catch |_| {
        saw_http_err = true
        http.Request.parse("GET / HTTP/1.1\r\nHost: ok\r\n\r\n") catch |_| {
            return false
        }
    })
    if !saw_http_err {
        return false
    }
    var router = http.Router.new()
    let _ = (http.Router.add_regex(inout router, "GET", "/bad/(unclosed", 9u32) catch |_| {
        return true
    })
    false
}

fn compress_valid_roundtrip() -> bool needs Alloc {
    let payload = "stria-compress-payload-0123456789-stria-compress-payload-0123456789-stria-compress-payload-0123456789"
    let raw_comp = deflate.deflate(payload)
    let raw_back = deflate.inflate(Vec.as_slice(raw_comp)) catch |_| {
        return false
    }
    if Vec.as_slice(raw_back) != payload {
        return false
    }
    let z_comp = deflate.zlib_compress(payload)
    let z_back = deflate.zlib_decompress(Vec.as_slice(z_comp)) catch |_| {
        return false
    }
    if Vec.as_slice(z_back) != payload {
        return false
    }
    let gz_comp = gzip.compress(payload)
    let gz_back = gzip.decompress(Vec.as_slice(gz_comp)) catch |_| {
        return false
    }
    Vec.as_slice(gz_back) == payload
}

fn compress_malformed_fails() -> bool needs Alloc {
    let payload = "stria-compress-payload-0123456789-stria-compress-payload-0123456789"
    let raw_comp = deflate.deflate(payload)
    let trunc_len = if Vec.len(raw_comp) > 3usize { 3usize } else { 1usize }
    var saw_deflate_err = false
    let _ = (deflate.inflate(Slice.sub(Vec.as_slice(raw_comp), 0usize, trunc_len)) catch |_| {
        saw_deflate_err = true
        Vec.[u8].new()
    })
    if !saw_deflate_err {
        return false
    }
    let gz_comp = gzip.compress(payload)
    let gz_trunc = if Vec.len(gz_comp) > 12usize { 12usize } else { 4usize }
    let _ = (gzip.decompress(Slice.sub(Vec.as_slice(gz_comp), 0usize, gz_trunc)) catch |_| {
        return true
    })
    false
}

fn regex_valid_match() -> bool needs Alloc {
    let re = regex.Regex.compile("([a-z]+)=([0-9]+)") catch |_| {
        return false
    }
    let text = "id=42, port=8080, retries=3"
    match regex.Regex.captures(in re, text) {
        .Some(caps) => {
            match regex.Captures.get_str(in caps, 1usize, text) {
                .Some(k) => {
                    if k != "id" {
                        return false
                    }
                }
                .None => {
                    return false
                }
            }
            match regex.Captures.get_str(in caps, 2usize, text) {
                .Some(v) => {
                    if v != "42" {
                        return false
                    }
                }
                .None => {
                    return false
                }
            }
        }
        .None => {
            return false
        }
    }
    let all = regex.Regex.find_all(in re, text)
    if Vec.len(all) != 3usize {
        return false
    }
    regex.Match.as_str(all[1usize], text) == "port=8080"
}

fn regex_malformed_fails() -> bool needs Alloc {
    var saw_unclosed = false
    let _ = (regex.Regex.compile("([a-z]+([0-9]+") catch |e| {
        saw_unclosed = e == regex.RegexError.UnclosedGroup
        regex.Regex.compile("ok") catch |_| {
            return false
        }
    })
    if !saw_unclosed {
        return false
    }
    let _ = regex.Regex.compile("[z-a]+") catch |e| {
        return e == regex.RegexError.InvalidRange
    }
    false
}

fn verify_all_modules() needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(524288usize, 1024usize)

    // 1. std/json (valid + malformed + FixedBufferAllocator)
    let j_ok: bool = {
        with Alloc = ta {
            json_valid_roundtrip()
        }
    }
    assert(j_ok)
    assert_clean_ta(in ta)

    mem.TestingAllocator.reset(inout ta)
    let j_bad: bool = {
        with Alloc = ta {
            json_malformed_fails()
        }
    }
    assert(j_bad)
    assert_clean_ta(in ta)

    var fba = mem.FixedBufferAllocator.new(131072usize)
    let j_fba: bool = {
        with Alloc = fba {
            json_valid_roundtrip()
        }
    }
    assert(j_fba)
    let fba_st = mem.FixedBufferAllocator.stats(in fba)
    assert(fba_st.alloc_count > 0usize)
    assert(fba_st.live_allocs == 0usize)
    assert(fba_st.live_bytes == 0usize)

    // 2. std/toml (valid + malformed)
    mem.TestingAllocator.reset(inout ta)
    let t_ok: bool = {
        with Alloc = ta {
            toml_valid_roundtrip()
        }
    }
    assert(t_ok)
    assert_clean_ta(in ta)

    mem.TestingAllocator.reset(inout ta)
    let t_bad: bool = {
        with Alloc = ta {
            toml_malformed_fails()
        }
    }
    assert(t_bad)
    assert_clean_ta(in ta)

    // 3. std/http (valid Request.parse + Router + malformed)
    mem.TestingAllocator.reset(inout ta)
    let h_ok: bool = {
        with Alloc = ta {
            http_valid_parse_and_route()
        }
    }
    assert(h_ok)
    assert_clean_ta(in ta)

    mem.TestingAllocator.reset(inout ta)
    let h_bad: bool = {
        with Alloc = ta {
            http_malformed_fails()
        }
    }
    assert(h_bad)
    assert_clean_ta(in ta)

    // 4. std/compress/deflate & std/compress/gzip (valid + malformed)
    mem.TestingAllocator.reset(inout ta)
    let c_ok: bool = {
        with Alloc = ta {
            compress_valid_roundtrip()
        }
    }
    assert(c_ok)
    assert_clean_ta(in ta)

    mem.TestingAllocator.reset(inout ta)
    let c_bad: bool = {
        with Alloc = ta {
            compress_malformed_fails()
        }
    }
    assert(c_bad)
    assert_clean_ta(in ta)

    // 5. std/regex (valid compile + captures + find_all + malformed)
    mem.TestingAllocator.reset(inout ta)
    let r_ok: bool = {
        with Alloc = ta {
            regex_valid_match()
        }
    }
    assert(r_ok)
    assert_clean_ta(in ta)

    mem.TestingAllocator.reset(inout ta)
    let r_bad: bool = {
        with Alloc = ta {
            regex_malformed_fails()
        }
    }
    assert(r_bad)
    assert_clean_ta(in ta)
}

fn main(args: view [Str]) -> i32 needs Alloc {
    if Slice.len(args) >= 2usize {
        let mode = args[1usize]
        var ta = mem.TestingAllocator.with_capacity(524288usize, 1024usize)
        if mode == "oom-json" {
            mem.TestingAllocator.fail_after(inout ta, 2usize)
            let _: bool = {
                with Alloc = ta {
                    json_valid_roundtrip()
                }
            }
            assert(false)
            return 1
        }
        if mode == "oom-toml" {
            mem.TestingAllocator.fail_after(inout ta, 2usize)
            let _: bool = {
                with Alloc = ta {
                    toml_valid_roundtrip()
                }
            }
            assert(false)
            return 1
        }
        if mode == "oom-http" {
            mem.TestingAllocator.fail_after(inout ta, 2usize)
            let _: bool = {
                with Alloc = ta {
                    http_valid_parse_and_route()
                }
            }
            assert(false)
            return 1
        }
        if mode == "oom-deflate" {
            mem.TestingAllocator.fail_after(inout ta, 1usize)
            let _: bool = {
                with Alloc = ta {
                    let _ = deflate.deflate("stria-oom-deflate-payload-stria-oom-deflate-payload")
                    true
                }
            }
            assert(false)
            return 1
        }
        if mode == "oom-gzip" {
            // Allow deflate.deflate's 3 internal allocations so gzip.compress's own buffer triggers OOM.
            mem.TestingAllocator.fail_after(inout ta, 3usize)
            let _: bool = {
                with Alloc = ta {
                    let _ = gzip.compress("stria-oom-gzip-payload-stria-oom-gzip-payload")
                    true
                }
            }
            assert(false)
            return 1
        }
        if mode == "oom-gzip-decompress" {
            let compressed = gzip.compress("stria-oom-gzip-decompress-payload-stria-oom-gzip-decompress-payload")
            let comp_slice = Vec.as_slice(compressed)
            mem.TestingAllocator.fail_after(inout ta, 1usize)
            let _: bool = {
                with Alloc = ta {
                    let _ = (gzip.decompress(comp_slice) catch |_| {
                        Vec.[u8].new()
                    })
                    true
                }
            }
            assert(false)
            return 1
        }
        if mode == "oom-regex" {
            mem.TestingAllocator.fail_after(inout ta, 2usize)
            let _: bool = {
                with Alloc = ta {
                    regex_valid_match()
                }
            }
            assert(false)
            return 1
        }
        assert(false)
        return 1
    }

    verify_all_modules()
    io.println("std-modules-scoped-alloc-ok")
    0
}
)STRIA";
}

TEST(StdSysFoundationsTest, ScopedWithAllocStdModulesLeakAndOomPortableC11)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_mod_alloc_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdmodalloc"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", stdModulesScopedAllocProgramSource()));

    const auto cPath = guard.path() / "std_mod_alloc.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const std::vector<std::string> oomModes = {
        "oom-json", "oom-toml", "oom-http", "oom-deflate", "oom-gzip", "oom-gzip-decompress", "oom-regex",
    };
    compileAndRunStrictC11WithOomModes(cPath, guard.path(), "std-modules-scoped-alloc-ok\n", oomModes,
                                       "std_mod_alloc_cc");
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdSysFoundationsTest, ScopedWithAllocStdModulesLeakAndOomSelfHostC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_mod_alloc_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdmodallocnat"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", stdModulesScopedAllocProgramSource()));

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::vector<std::string> oomModes = {
        "oom-json", "oom-toml", "oom-http", "oom-deflate", "oom-gzip", "oom-gzip-decompress", "oom-regex",
    };

    // 1. Self-hosted C11 emitter compiled with strict C11 GCC/Clang and active sanitizers.
    const auto selfCPath = guard.path() / "std_mod_alloc_self.c";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const ProcResult selfEmit =
            runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
        ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
        EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    }
    compileAndRunStrictC11WithOomModes(selfCPath, guard.path(), "std-modules-scoped-alloc-ok\n", oomModes,
                                       "std_mod_alloc_self_cc");

    // 2. Standalone native x86-64 ELF64 binary with empty PATH.
    const auto nativeBin = guard.path() / "std_mod_alloc_native";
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
    EXPECT_EQ(rNat.stdoutText, "std-modules-scoped-alloc-ok\n");

    for (const auto& mode : oomModes) {
        SCOPED_TRACE(mode);
        const ProcResult oomRun = runCommand({nativeBin.string(), mode});
        EXPECT_NE(oomRun.exitCode, 0) << "native x86-64 mode=" << mode << " must trap on OOM";
        EXPECT_TRUE(oomRun.stdoutText.empty()) << "native x86-64 mode=" << mode << " stdout:\n" << oomRun.stdoutText;
        EXPECT_NE(oomRun.stderrText.find("stria trap: allocation failed"), std::string::npos)
            << "native x86-64 mode=" << mode << " stderr:\n"
            << oomRun.stderrText;
    }
}

TEST(StdSysFoundationsTest, SelfHostPageArenaOversizedFallbackAndCheckSyntaxMixedBatch)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_page_arena_edge");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());

    // 1. Oversized valid file (> 1 MiB arena cap) falls back cleanly to ambient Alloc across fmt, lex, parse, and
    // check-syntax without hitting fixed-capacity arena OOM.
    std::string bigSrc = "module big\n\n";
    bigSrc.reserve(1300000);
    const std::string padLine = "// 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    while (bigSrc.size() < 1200000) {
        bigSrc += padLine;
    }
    bigSrc += "\nfn answer() -> i32 {\n    42\n}\n";
    const auto bigFile = guard.path() / "big.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(bigFile, bigSrc));

    const ProcResult fmtBig = runCommand({selfHost->native.string(), "fmt", "--check", bigFile.string()});
    EXPECT_EQ(fmtBig.exitCode, 0) << "stdout:\n" << fmtBig.stdoutText << "\nstderr:\n" << fmtBig.stderrText;
    EXPECT_TRUE(fmtBig.stdoutText.empty()) << fmtBig.stdoutText;
    EXPECT_TRUE(fmtBig.stderrText.empty()) << fmtBig.stderrText;

    const ProcResult lexBig = runCommand({selfHost->native.string(), "lex", bigFile.string()});
    EXPECT_EQ(lexBig.exitCode, 0) << lexBig.stderrText;
    EXPECT_NE(lexBig.stdoutText.find("lex ok:"), std::string::npos) << lexBig.stdoutText;

    const ProcResult parseBig = runCommand({selfHost->native.string(), "parse", bigFile.string()});
    EXPECT_EQ(parseBig.exitCode, 0) << parseBig.stderrText;
    EXPECT_NE(parseBig.stdoutText.find("parse ok:"), std::string::npos) << parseBig.stdoutText;

    const ProcResult synBig = runCommand({selfHost->native.string(), "check-syntax", bigFile.string()});
    EXPECT_EQ(synBig.exitCode, 0) << synBig.stderrText;
    EXPECT_NE(synBig.stdoutText.find("check-syntax ok: 1 files,"), std::string::npos) << synBig.stdoutText;

    // 2. Empty directory passed to fmt returns 0 cleanly without needing an arena mapping.
    const auto emptyDir = guard.path() / "empty_dir";
    ASSERT_TRUE(std::filesystem::create_directories(emptyDir));
    const ProcResult fmtEmpty = runCommand({selfHost->native.string(), "fmt", "--check", emptyDir.string()});
    EXPECT_EQ(fmtEmpty.exitCode, 0) << fmtEmpty.stderrText;
    EXPECT_TRUE(fmtEmpty.stdoutText.empty()) << fmtEmpty.stdoutText;
    EXPECT_TRUE(fmtEmpty.stderrText.empty()) << fmtEmpty.stderrText;

    // 3. check-syntax over a mixed batch of clean + syntax-error + empty + missing files preserves exact counts and
    // diagnostics in both human and JSON modes.
    const auto cleanFile = guard.path() / "clean.stria";
    const auto brokenFile = guard.path() / "broken.stria";
    const auto emptyFile = guard.path() / "empty.stria";
    const auto missingFile = guard.path() / "missing.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(cleanFile, "module clean\nfn ok() -> i32 {\n    1\n}\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(brokenFile, "module broken\nfn bad(x: 'a) {}\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(emptyFile, ""));

    const ProcResult mixedHuman = runCommand({selfHost->native.string(), "check-syntax", cleanFile.string(),
                                              brokenFile.string(), emptyFile.string(), missingFile.string()});
    EXPECT_NE(mixedHuman.exitCode, 0);
    EXPECT_TRUE(mixedHuman.stdoutText.empty()) << mixedHuman.stdoutText;
    EXPECT_NE(mixedHuman.stderrText.find("E_PRIOR_RUST_LIFETIME"), std::string::npos) << mixedHuman.stderrText;
    EXPECT_NE(mixedHuman.stderrText.find("E_IO_READ"), std::string::npos) << mixedHuman.stderrText;

    const ProcResult mixedJson = runCommand({selfHost->native.string(), "check-syntax", "--json", cleanFile.string(),
                                             brokenFile.string(), emptyFile.string(), missingFile.string()});
    EXPECT_NE(mixedJson.exitCode, 0);
    EXPECT_TRUE(mixedJson.stderrText.empty()) << mixedJson.stderrText;
    EXPECT_NE(mixedJson.stdoutText.find("\"ok\":false"), std::string::npos) << mixedJson.stdoutText;
    EXPECT_NE(mixedJson.stdoutText.find("\"files\":4,"), std::string::npos) << mixedJson.stdoutText;
    EXPECT_NE(mixedJson.stdoutText.find("\"E_PRIOR_RUST_LIFETIME\""), std::string::npos) << mixedJson.stdoutText;
    EXPECT_NE(mixedJson.stdoutText.find("\"E_PARSE_EXPECTED_MODULE\""), std::string::npos) << mixedJson.stdoutText;
    EXPECT_NE(mixedJson.stdoutText.find("\"E_IO_READ\""), std::string::npos) << mixedJson.stdoutText;

    // Cross-check aggregate JSON counts against individual single-file parse runs on the same files.
    const auto extractJsonU64 = [](const std::string& json, std::string_view key) -> uint64_t {
        const std::string needle = "\"" + std::string(key) + "\":";
        const size_t pos = json.find(needle);
        if (pos == std::string::npos) {
            return UINT64_MAX;
        }
        size_t i = pos + needle.size();
        uint64_t val = 0;
        while (i < json.size() && json[i] >= '0' && json[i] <= '9') {
            val = (val * 10) + static_cast<uint64_t>(json[i] - '0');
            ++i;
        }
        return val;
    };
    uint64_t sumTokens = 0;
    uint64_t sumNodes = 0;
    uint64_t sumDecls = 0;
    for (const auto& f : {cleanFile, brokenFile, emptyFile}) {
        const ProcResult pJson = runCommand({selfHost->native.string(), "parse", "--json", f.string()});
        sumTokens += extractJsonU64(pJson.stdoutText, "tokens");
        sumNodes += extractJsonU64(pJson.stdoutText, "nodes");
        sumDecls += extractJsonU64(pJson.stdoutText, "decls");
    }
    EXPECT_EQ(extractJsonU64(mixedJson.stdoutText, "tokens"), sumTokens) << mixedJson.stdoutText;
    EXPECT_EQ(extractJsonU64(mixedJson.stdoutText, "nodes"), sumNodes) << mixedJson.stdoutText;
    EXPECT_EQ(extractJsonU64(mixedJson.stdoutText, "decls"), sumDecls) << mixedJson.stdoutText;
}
#endif

std::string stdCollectionsAffineProgramSource()
{
    return R"(module main

import std/algo as algo
import std/collections/binary_heap as bheap
import std/collections/btree_map as btree_map
import std/collections/btree_set as btree_set
import std/collections/hash_map as hash_map
import std/collections/hash_set as hash_set
import std/collections/ring_buf as ring_buf
import std/collections/small_vec as small_vec
import std/collections/sparse_set as sparse_set
import std/collections/str_map as str_map
import std/collections/str_set as str_set
import std/collections/u64_map as u64_map
import std/collections/u64_set as u64_set
import std/core as core
import std/mem as mem
import std/slice as slice
import std/traits as traits

struct OwnedRecord {
    rank: i32,
    label: String,
}

fn verify_std_collections_affine() needs Alloc {
    // 1. std/core Affine and Plain helpers.
    let lo_str = core.min(String.from_str("zebra"), String.from_str("apple"))
    assert(String.as_str(lo_str) == "apple")
    let (a_s, b_s) = core.minmax(String.from_str("pear"), String.from_str("fig"))
    assert((String.as_str(a_s) == "fig") and (String.as_str(b_s) == "pear"))
    var slot_v: i32 = 12
    assert((core.replace.[i32](inout slot_v, 34) == 12) and (slot_v == 34))
    assert((core.take.[i32](inout slot_v) == 34) and (slot_v == 0))
    let opt_res = core.unwrap_or_else(
        core.and_then_option(Option.[String].Some(String.from_str("core")), |move s| {
            var out = move s
            String.push_str(inout out, "-ok")
            Option.[String].Some(move out)
        }),
        || String.from_str("bad"),
    )
    assert(String.as_str(opt_res) == "core-ok")

    // 2. std/slice & std/algo Affine Vec sort, dedup, rotate, search.
    var words = Vec.[String].new()
    Vec.push(inout words, String.from_str("delta"))
    Vec.push(inout words, String.from_str("alpha"))
    Vec.push(inout words, String.from_str("delta"))
    Vec.push(inout words, String.from_str("beta"))
    algo.sort_vec_stable.[String](inout words)
    assert(slice.is_sorted(Vec.as_slice(words)))
    slice.dedup_vec.[String](inout words)
    assert(Vec.len(words) == 3usize)
    let needle = String.from_str("beta")
    let sr = slice.binary_search(Vec.as_slice(words), in needle)
    assert(sr.found and (sr.index == 1usize))
    slice.rotate_left_vec.[String](inout words, 1usize)
    assert(String.as_str(words[0usize]) == "beta")
    slice.rotate_right_vec.[String](inout words, 1usize)
    assert(String.as_str(words[0usize]) == "alpha")

    // 3. HashMap[String, Vec[i32]], StrMap[String], U64Map[OwnedRecord].
    var hm = hash_map.HashMap.[String, Vec[i32]].new()
    var row0 = Vec.[i32].new()
    Vec.push(inout row0, 10)
    let _ = hash_map.HashMap.insert(inout hm, String.from_str("k0"), move row0)
    let rlen = hash_map.HashMap.with_or_insert_with.[usize](
        inout hm,
        String.from_str("k1"),
        || Vec.[i32].new(),
        |inout v| {
            Vec.push(inout v, 20)
            Vec.push(inout v, 30)
            Vec.len(v)
        },
    )
    assert(rlen == 2usize)
    hash_map.HashMap.retain(inout hm, |in k, inout _v| String.as_str(k) == "k1")
    assert(hash_map.HashMap.len(in hm) == 1usize)
    let probe_k1 = String.from_str("k1")
    match hash_map.HashMap.remove_entry(inout hm, in probe_k1) {
        .Some((k, v)) => assert((String.as_str(k) == "k1") and (Vec.len(v) == 2usize)),
        .None => assert(false),
    }
    hash_map.HashMap.shrink_to_fit(inout hm)

    var sm = str_map.StrMap.[String].new()
    let _ = str_map.StrMap.insert(inout sm, "host", String.from_str("localhost"))
    let _ = str_map.StrMap.with_mut.[usize](inout sm, "host", |inout v| {
        String.push_str(inout v, ":8080")
        String.len(v)
    })
    match str_map.StrMap.with_ref.[bool](in sm, "host", |in v| String.as_str(v) == "localhost:8080") {
        .Some(ok) => assert(ok),
        .None => assert(false),
    }

    var um = u64_map.U64Map.[OwnedRecord].new()
    let _ = u64_map.U64Map.insert(inout um, 7u64, OwnedRecord.{ rank: 1, label: String.from_str("seven") })
    match u64_map.U64Map.remove(inout um, 7u64) {
        .Some(rec) => assert((rec.rank == 1) and (String.as_str(rec.label) == "seven")),
        .None => assert(false),
    }

    // 4. HashSet[String], StrSet, U64Set set algebra.
    var hs = hash_set.HashSet.[String].new()
    assert(hash_set.HashSet.insert(inout hs, String.from_str("one")))
    assert(hash_set.HashSet.insert(inout hs, String.from_str("two")))
    hash_set.HashSet.retain(inout hs, |in s| String.as_str(s) == "two")
    assert(hash_set.HashSet.len(in hs) == 1usize)

    var ss_a = str_set.StrSet.new()
    var ss_b = str_set.StrSet.new()
    let _ = str_set.StrSet.insert(inout ss_a, "x")
    let _ = str_set.StrSet.insert(inout ss_a, "y")
    let _ = str_set.StrSet.insert(inout ss_b, "y")
    let _ = str_set.StrSet.insert(inout ss_b, "z")
    let ss_u = str_set.StrSet.union(in ss_a, in ss_b)
    assert(str_set.StrSet.len(in ss_u) == 3usize)
    let ss_i = str_set.StrSet.intersection(in ss_a, in ss_b)
    assert((str_set.StrSet.len(in ss_i) == 1usize) and str_set.StrSet.is_subset(in ss_i, in ss_a))

    var us_a = u64_set.U64Set.new()
    var us_b = u64_set.U64Set.new()
    let _ = u64_set.U64Set.insert(inout us_a, 1u64)
    let _ = u64_set.U64Set.insert(inout us_b, 2u64)
    assert(u64_set.U64Set.is_disjoint(in us_a, in us_b))

    // 5. BTreeMap[String, String] and BTreeSet[String].
    var bm = btree_map.BTreeMap.[String, String].new()
    let _ = btree_map.BTreeMap.insert(inout bm, String.from_str("c"), String.from_str("three"))
    let _ = btree_map.BTreeMap.insert(inout bm, String.from_str("a"), String.from_str("one"))
    let _ = btree_map.BTreeMap.insert(inout bm, String.from_str("b"), String.from_str("two"))
    match btree_map.BTreeMap.pop_first(inout bm) {
        .Some((k, v)) => assert((String.as_str(k) == "a") and (String.as_str(v) == "one")),
        .None => assert(false),
    }
    match btree_map.BTreeMap.pop_last(inout bm) {
        .Some((k, v)) => assert((String.as_str(k) == "c") and (String.as_str(v) == "three")),
        .None => assert(false),
    }
    assert(btree_map.BTreeMap.len(in bm) == 1usize)

    var bs = btree_set.BTreeSet.[String].new()
    let _ = btree_set.BTreeSet.insert(inout bs, String.from_str("z"))
    let _ = btree_set.BTreeSet.insert(inout bs, String.from_str("a"))
    match btree_set.BTreeSet.pop_first(inout bs) {
        .Some(k) => assert(String.as_str(k) == "a"),
        .None => assert(false),
    }

    // 6. RingBuf[String], BinaryHeap[String], SmallVec[i32, 4], SparseSet[String].
    var rb = ring_buf.RingBuf.[String].with_capacity(4usize)
    for i in 0..10 {
        ring_buf.RingBuf.push_back(inout rb, String.fmt("r{}", i))
    }
    ring_buf.RingBuf.rotate_left(inout rb, 3usize)
    match ring_buf.RingBuf.pop_front(inout rb) {
        .Some(s) => assert(String.as_str(s) == "r3"),
        .None => assert(false),
    }
    let drained = ring_buf.RingBuf.drain_to_vec(inout rb)
    assert(Vec.len(drained) == 9usize)

    var bh = bheap.BinaryHeap.[String].new()
    bheap.BinaryHeap.push(inout bh, String.from_str("beta"))
    bheap.BinaryHeap.push(inout bh, String.from_str("omega"))
    bheap.BinaryHeap.push(inout bh, String.from_str("alpha"))
    let sorted_bh = bheap.BinaryHeap.into_sorted_vec(move bh)
    assert((Vec.len(sorted_bh) == 3usize) and (String.as_str(sorted_bh[0usize]) == "alpha") and (String.as_str(sorted_bh[2usize]) == "omega"))

    var sv = small_vec.SmallVec.[i32, 4].new()
    for i in 0..6 {
        small_vec.SmallVec.push(inout sv, i)
    }
    assert(small_vec.SmallVec.is_spilled(in sv))
    small_vec.SmallVec.truncate(inout sv, 3usize)
    small_vec.SmallVec.shrink_to_fit(inout sv)
    assert(!small_vec.SmallVec.is_spilled(in sv))

    var sp = sparse_set.SparseSet.[String].new()
    assert(sparse_set.SparseSet.put(inout sp, 4u32, String.from_str("four")))
    assert(sparse_set.SparseSet.put(inout sp, 9u32, String.from_str("nine")))
    match sparse_set.SparseSet.remove_alloc(inout sp, 4u32) {
        .Some(s) => assert(String.as_str(s) == "four"),
        .None => assert(false),
    }
    assert(sparse_set.SparseSet.len(in sp) == 1usize)
}

fn main() needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(524288usize, 8192usize)
    with Alloc = ta {
        verify_std_collections_affine()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
    io.println("std-collections-affine-ok")
}
)";
}

TEST(StdSysFoundationsTest, AffineCollectionsAndAlgosPortableC11)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_collections_affine_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdcollaffine"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", stdCollectionsAffineProgramSource()));

    const auto cPath = guard.path() / "std_collections_affine.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunStrictC11(cPath, guard.path(), "std-collections-affine-ok\n", "std_collections_affine_cc");
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdSysFoundationsTest, AffineCollectionsAndAlgosSelfHostC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_collections_affine_self");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdcollaffineself"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", stdCollectionsAffineProgramSource()));

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto selfCPath = guard.path() / "std_collections_affine_self.c";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const ProcResult selfEmit =
            runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
        ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
        EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    }
    compileAndRunStrictC11(selfCPath, guard.path(), "std-collections-affine-ok\n", "std_collections_affine_self_cc");

    const auto nativeBin = guard.path() / "std_collections_affine_native";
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
    EXPECT_EQ(rNat.stdoutText, "std-collections-affine-ok\n");
}

TEST(StdSysFoundationsTest, SyncFutexPrimitivesContentionC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_sync_futex_mt");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "syncfutexmt"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/io as io
import std/sync as sync
import std/sync/barrier as barrier
import std/sync/channel as channel
import std/sync/condvar as condvar
import std/sync/futex as futex
import std/sync/mutex as mutex
import std/sync/once_lock as once_lock
import std/sync/rwlock as rwlock
import std/sync/semaphore as semaphore
import std/sync/wait_group as wg

fn main() needs Alloc, Tasks {
    // 1. RwLock concurrent readers overlapping on a Barrier inside read locks.
    let rw = sync.RwLock.[i64].new(100i64)
    let read_sync = barrier.Barrier.new(2u32)
    let read_exit = barrier.Barrier.new(3u32)
    let both_in = barrier.Latch.new(2u32)

    scope |sc| {
        for _ in 0..2 {
            let _ = Scope.spawn(inout sc, par || {
                let got = rwlock.RwLock.read.[i64](in rw, |v| {
                    let _ = barrier.Barrier.wait(in read_sync)
                    assert(rwlock.RwLock.reader_count(in rw) >= 2u32)
                    barrier.Latch.count_down(in both_in)
                    let _ = barrier.Barrier.wait(in read_exit)
                    v
                })
                assert(got == 100i64)
            })
        }
        let _ = Scope.spawn(inout sc, par || {
            barrier.Latch.wait(in both_in)
            match rwlock.RwLock.try_write.[i64](in rw, |inout v| {
                v = 1i64
                v
            }) {
                .Some(_) => assert(false),
                .None => {},
            }
            let _ = barrier.Barrier.wait(in read_exit)
        })
    }
    let updated = rwlock.RwLock.write.[i64](in rw, |inout v| {
        v = v + 23i64
        v
    })
    assert(updated == 123i64)

    // 2. Semaphore bounding max concurrency to 2 across 6 tasks.
    let sem = semaphore.Semaphore.new(2u32)
    let in_flight = Atomic.[u32].new(0u32)
    let work_done = Atomic.[u32].new(0u32)
    scope |sc| {
        for _ in 0..6 {
            let _ = Scope.spawn(inout sc, par || {
                for _ in 0..10 {
                    semaphore.Semaphore.acquire(in sem)
                    let cur = Atomic.fetch_add(in_flight, 1u32, .seq_cst) + 1u32
                    assert(cur <= 2u32)
                    futex.yield_now()
                    let _ = Atomic.fetch_sub(in_flight, 1u32, .seq_cst)
                    let _ = Atomic.fetch_add(work_done, 1u32, .acq_rel)
                    semaphore.Semaphore.release(in sem, 1u32)
                }
            })
        }
    }
    assert(Atomic.load(work_done, .seq_cst) == 60u32)

    // 3. Once and OnceLock racing 8 tasks.
    let cell = once_lock.OnceLock.[i64].new()
    let init_count = Atomic.[u32].new(0u32)
    scope |sc| {
        for _ in 0..8 {
            let _ = Scope.spawn(inout sc, par || {
                let val = once_lock.OnceLock.get_or_init(in cell, || {
                    let _ = Atomic.fetch_add(init_count, 1u32, .acq_rel)
                    futex.yield_now()
                    777i64
                })
                assert(val == 777i64)
            })
        }
    }
    assert(Atomic.load(init_count, .seq_cst) == 1u32)

    // 4. Condvar + WaitGroup + Bounded Channel handoff.
    let ch = channel.Channel.[i64].bounded(2usize)
    let group = wg.WaitGroup.new()
    wg.WaitGroup.add(in group, 2i64)
    let sum = Atomic.[i64].new(0i64)
    let ready_m = mutex.Mutex.[bool].new(false)
    let ready_cv = condvar.Condvar.new()

    scope |sc| {
        let _ = Scope.spawn(inout sc, par || {
            condvar.Condvar.wait_while.[bool](in ready_cv, in ready_m, |ok| !ok)
            for i in 1i64..11i64 {
                let _ = (channel.Channel.send(in ch, i) catch |_| {
                    assert(false)
                })
            }
            channel.Channel.close(in ch)
            wg.WaitGroup.done(in group)
        })
        let _ = Scope.spawn(inout sc, par || {
            loop {
                match channel.Channel.recv(in ch) {
                    .Some(v) => {
                        let _ = Atomic.fetch_add(sum, v, .acq_rel)
                    }
                    .None => {
                        break
                    }
                }
            }
            wg.WaitGroup.done(in group)
        })
        mutex.Mutex.set(in ready_m, true)
        condvar.Condvar.notify_all(in ready_cv)
        wg.WaitGroup.wait(in group)
    }
    assert(Atomic.load(sum, .seq_cst) == 55i64)

    io.println("sync-futex-mt-ok")
}
)"));

    const auto cPath = guard.path() / "sync_futex_mt.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "sync-futex-mt-ok\n", "sync_futex_mt_cc");

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    // Standalone zero-libc native x86-64 and self-hosted C11 test for futex sync primitives.
    const auto natDir = StriaTest::makeUniqueTempDir("stria_sync_futex_native");
    ASSERT_FALSE(natDir.empty());
    const StriaTest::TempDirGuard natGuard(natDir);

    ASSERT_TRUE(StriaTest::writeTextFile(natGuard.path() / "stria.toml", R"(
[package]
name = "syncfutexnat"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(natGuard.path() / "src/main.stria", R"(
module main

import std/io as io
import std/os/linux as linux
import std/sync/futex as futex

@flat @align(4)
struct WordBuf {
    bytes: [u8; 4],
}

fn main() {
    var wb = WordBuf.{ ..zeroed }
    let wv = Slice.as_view(wb.bytes)
    linux.futex_word_store(wv, 31u32)
    assert(linux.futex_word_load(wv) == 31u32)
    assert(linux.futex_wait_word(wv, 99u32) == -linux.EAGAIN)
    assert(linux.futex_wait_timeout(wv, 31u32, 0i64) == -linux.ETIMEDOUT)
    assert(linux.futex_wait_timeout(wv, 31u32, 200000i64) == -linux.ETIMEDOUT)
    assert(linux.futex_wake_one(wv) == 0)
    assert(linux.futex_wake_all(wv) == 0)
    assert(linux.futex_wake_n(wv, 0) == 0)

    let f = futex.Futex.new(5u32)
    assert(futex.Futex.load(in f) == 5u32)
    assert(futex.WaitOutcome.is_mismatch(futex.wait(in f, 6u32)))
    assert(futex.WaitOutcome.is_mismatch(futex.wait_timeout_ns(in f, 6u32, -1i64)))
    assert(futex.WaitOutcome.is_timed_out(futex.wait_timeout_ns(in f, 5u32, 0i64)))
    assert(futex.WaitOutcome.is_timed_out(futex.wait_timeout_ns(in f, 5u32, -1i64)))
    assert(futex.WaitOutcome.is_timed_out(futex.wait_timeout_ns(in f, 5u32, 200000i64)))
    let now = futex.monotonic_now_ns()
    assert(now > 0i64)
    assert(futex.WaitOutcome.is_timed_out(futex.wait_deadline_ns(in f, 5u32, now + 200000i64)))
    futex.Futex.store(in f, 17u32)
    assert(futex.Futex.load(in f) == 17u32)
    assert(futex.Futex.bump(in f) == 18u32)
    assert(futex.Futex.notify_all(in f) == 0)
    assert(futex.Futex.load(in f) == 19u32)
    assert(futex.wake_one(in f) == 0)
    assert(futex.wake_all(in f) == 0)
    futex.yield_now()

    io.println("sync-futex-native-ok")
}
)"));

    const auto selfNatCPath = natGuard.path() / "sync_futex_native_self.c";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const ProcResult selfEmit =
            runCommand({selfHost->native.string(), "emit-c", natGuard.path().string(), "-o", selfNatCPath.string()});
        ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
        EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    }
    compileAndRunStrictC11(selfNatCPath, natGuard.path(), "sync-futex-native-ok\n", "sync_futex_native_self_cc");

    const auto nativeBin = natGuard.path() / "sync_futex_native";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bNat =
            runCommand({selfHost->native.string(), "build-native", natGuard.path().string(), "-o", nativeBin.string()});
        ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
        EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;
    }

    const ProcResult rNat = runCommand({nativeBin.string()});
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, "sync-futex-native-ok\n");
}

TEST(StdSysFoundationsTest, FsAndEnvFacadesStreamAndZeroLibcNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_fs_env_td");
    ASSERT_FALSE(tmpRoot.empty());
    const StriaTest::TempDirGuard tmpGuard(tmpRoot);
    const ScopedSetEnv setTmp("TMPDIR", tmpGuard.path().string());
    const ScopedSetEnv setCustom("STRIA_FS_ENV_MARKER", "present=yes");
    const StriaTest::ScopedUnsetEnv unsetProbe("STRIA_EXPECT_PROBE_ARGS");

    const auto dir = StriaTest::makeUniqueTempDir("stria_fs_env_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "fsenve2e"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/env as env
import std/fs as fs
import std/io as io
import std/io/stream as stream
import std/testing/temp_dir as temp_dir

fn main() needs Alloc {
    // Full std/env facade coverage: types, queries, parsers, paths, and EnvMap.
    let argv = env.args() catch |_| {
        assert(false)
        Vec.[String].new()
    }
    assert(Vec.len(argv) >= 1usize)
    if env.exists("STRIA_EXPECT_PROBE_ARGS") {
        assert(Vec.len(argv) == 3usize)
        assert(String.as_str(argv[1usize]) == "--probe-arg")
        assert(String.as_str(argv[2usize]) == "123")
    }
    assert(env.exists("STRIA_FS_ENV_MARKER"))
    match env.get("STRIA_FS_ENV_MARKER") {
        .Some(v) => assert(String.as_str(v) == "present=yes"),
        .None => assert(false),
    }

    let exe1 = env.exe_path() catch |_| {
        assert(false)
        String.new()
    }
    let exe2 = env.current_exe() catch |_| {
        assert(false)
        String.new()
    }
    assert(fs.is_absolute(String.as_str(exe1)))
    assert(String.as_str(exe1) == String.as_str(exe2))

    let cur1 = env.cwd() catch |_| {
        assert(false)
        String.new()
    }
    let cur2 = env.current_dir() catch |_| {
        assert(false)
        String.new()
    }
    assert(fs.is_absolute(String.as_str(cur1)))
    assert(String.as_str(cur1) == String.as_str(cur2))
    assert(env.chdir(String.as_str(cur1)) == 0)
    let _ = (env.set_current_dir(String.as_str(cur1)) catch |_| assert(false))

    let all_vars: Vec[env.EnvVar] = env.vars() catch |_| {
        assert(false)
        Vec.[env.EnvVar].new()
    }
    assert(Vec.len(all_vars) >= 1usize)

    let tmp_d = env.temp_dir()
    assert(String.len(tmp_d) > 0usize)
    let maybe_home = env.home_dir()
    let _ = maybe_home

    var raw_cmd = Vec.[u8].new()
    Vec.extend_from_slice(inout raw_cmd, "app")
    Vec.push(inout raw_cmd, 0u8)
    let p_cmd = env.parse_cmdline_bytes(Vec.as_slice(raw_cmd))
    assert((Vec.len(p_cmd) == 1usize) and (String.as_str(p_cmd[0usize]) == "app"))

    var raw_env = Vec.[u8].new()
    Vec.extend_from_slice(inout raw_env, "KEY=VAL")
    Vec.push(inout raw_env, 0u8)
    let p_env: Vec[env.EnvVar] = env.parse_environ_bytes(Vec.as_slice(raw_env))
    assert((Vec.len(p_env) == 1usize) and (String.as_str(p_env[0usize].key) == "KEY"))

    var em = env.EnvMap.from_current() catch |_| {
        assert(false)
        env.EnvMap.new()
    }
    match env.EnvMap.get(in em, "STRIA_FS_ENV_MARKER") {
        .Some(v) => assert(String.as_str(v) == "present=yes"),
        .None => assert(false),
    }
    let _ = (env.EnvMap.set(inout em, "STRIA_EXTRA", "ok") catch |_| assert(false))
    assert(env.EnvMap.contains_key(in em, "STRIA_EXTRA"))
    let envp = env.EnvMap.to_envp_entries(in em)
    assert(Vec.len(envp) >= 2usize)

    var saw_env_err = false
    let _ = (env.EnvMap.set(inout em, "", "bad") catch |e| {
        let env_err: env.EnvError = e
        match env_err {
            .InvalidKey => {
                saw_env_err = true
            }
            _ => assert(false),
        }
    })
    assert(saw_env_err)

    let sp = env.split_paths("/usr/bin:/bin")
    assert(Vec.len(sp) == 2usize)
    let join_in: [Str; 2] = ["/usr/bin", "/bin"]
    let jp = env.join_paths(Slice.as_view(join_in)) catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(jp) == "/usr/bin:/bin")

    // Full std/fs path facade coverage.
    assert(fs.is_absolute("/a/b") and fs.is_relative("a/b"))
    let parts: [Str; 3] = ["/a", "b", "c.tar.gz"]
    let jm = fs.join_many(Slice.as_view(parts))
    assert(String.as_str(jm) == "/a/b/c.tar.gz")
    let nm = fs.normalize("/a/./b/../c")
    assert(String.as_str(nm) == "/a/c")
    assert(fs.starts_with_path("/a/b/c.tar.gz", "/a/b"))
    assert(fs.ends_with_path("/a/b/c.tar.gz", "b/c.tar.gz"))
    match fs.strip_prefix("/a/b/c.tar.gz", "/a") {
        .Some(s) => assert(s == "b/c.tar.gz"),
        .None => assert(false),
    }
    match fs.parent("/a/b/c.tar.gz") {
        .Some(p) => assert(p == "/a/b"),
        .None => assert(false),
    }
    match fs.file_name("/a/b/c.tar.gz") {
        .Some(fnm) => assert(fnm == "c.tar.gz"),
        .None => assert(false),
    }
    match fs.file_stem("/a/b/c.tar.gz") {
        .Some(fst) => assert(fst == "c.tar"),
        .None => assert(false),
    }
    match fs.extension("/a/b/c.tar.gz") {
        .Some(ext) => assert(ext == "gz"),
        .None => assert(false),
    }
    let wfn = fs.with_file_name("/a/b/c.tar.gz", "d.txt")
    assert(String.as_str(wfn) == "/a/b/d.txt")
    let wex = fs.with_extension("/a/b/c.tar.gz", ".xz")
    assert(String.as_str(wex) == "/a/b/c.tar.xz")
    match fs.relative_to("/a/b/c", "/a/d") {
        .Some(rel) => assert(String.as_str(rel) == "../b/c"),
        .None => assert(false),
    }
    let comps = fs.split_components("/a/b")
    assert(Vec.len(comps) == 3usize)
    var comp_cnt: usize = 0usize
    fs.components_each("/a/b", |_| {
        comp_cnt = comp_cnt + 1usize
    })
    assert(comp_cnt == 3usize)

    // Full std/fs ops + streaming File + OpenOptions + BufStreamWriter/BufStreamReader coverage.
    let td = temp_dir.TempDir.new("stria_fs_env_work") catch |_| {
        assert(false)
        return
    }
    let td_root = temp_dir.TempDir.path(in td)
    let sub_dir = fs.join(td_root, "nested/sub")
    let _ = (fs.mkdir_all(String.as_str(sub_dir)) catch |_| assert(false))
    assert(fs.exists(String.as_str(sub_dir)) and fs.is_dir(String.as_str(sub_dir)))

    let plain_f = fs.join(String.as_str(sub_dir), "plain.txt")
    let _ = (fs.write_file(String.as_str(plain_f), "abc") catch |_| assert(false))
    let _ = (fs.append_file(String.as_str(plain_f), "def") catch |_| assert(false))
    assert(fs.is_file(String.as_str(plain_f)))
    let raw_bytes = fs.read_file(String.as_str(plain_f)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.as_slice(raw_bytes) == "abcdef")
    let bounded_bytes = fs.read_file_bounded(String.as_str(plain_f), 6usize) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.as_slice(bounded_bytes) == "abcdef")
    let plain_str = fs.read_to_string(String.as_str(plain_f)) catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(plain_str) == "abcdef")

    let hl_p = fs.join(String.as_str(sub_dir), "hard.txt")
    let _ = (fs.hard_link(String.as_str(plain_f), String.as_str(hl_p)) catch |_| assert(false))
    let _ = (fs.set_permissions(String.as_str(hl_p), 420u32) catch |_| assert(false))

    let fpath = fs.join(td_root, "data.txt")
    let opts = fs.OpenOptions.create_new(
        fs.OpenOptions.write(fs.OpenOptions.read(fs.OpenOptions.new(), true), true),
        true,
    )
    let fh = fs.OpenOptions.open(in opts, String.as_str(fpath)) catch |_| {
        assert(false)
        fs.File.from_raw_fd(-1)
    }
    var bw = stream.BufStreamWriter.[fs.File].with_capacity(move fh, 8usize)
    let _ = (stream.write_str(inout bw, "hello\nworld\n") catch |_| assert(false))
    var fh2 = stream.BufStreamWriter.[fs.File].into_inner(move bw) catch |_| {
        assert(false)
        fs.File.from_raw_fd(-1)
    }
    let _ = (fs.File.sync_data(in fh2) catch |_| assert(false))
    let wrote_at = fs.File.write_at(in fh2, 6u64, "STRIA") catch |_| {
        assert(false)
        0usize
    }
    assert(wrote_at == 5usize)
    let _ = (stream.rewind(inout fh2) catch |_| assert(false))
    var br = stream.BufStreamReader.[fs.File].with_capacity(move fh2, 4usize)
    var l1 = String.new()
    let l1_n = stream.read_line(inout br, inout l1) catch |_| {
        assert(false)
        0usize
    }
    assert((l1_n == 6usize) and (String.as_str(l1) == "hello\n"))
    var l2 = String.new()
    let l2_n = stream.read_line(inout br, inout l2) catch |_| {
        assert(false)
        0usize
    }
    assert((l2_n == 6usize) and (String.as_str(l2) == "STRIA\n"))
    let fh3 = stream.BufStreamReader.[fs.File].into_inner(move br)
    let _ = (fs.File.close(move fh3) catch |_| assert(false))

    let copy_p = fs.join(td_root, "copy.txt")
    let copied_n = fs.copy_file(String.as_str(fpath), String.as_str(copy_p)) catch |_| {
        assert(false)
        0u64
    }
    assert(copied_n == 12u64)

    let link_p = fs.join(td_root, "sym.txt")
    let _ = (fs.symlink(String.as_str(copy_p), String.as_str(link_p)) catch |_| assert(false))
    let link_target = fs.read_link(String.as_str(link_p)) catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(link_target) == String.as_str(copy_p))

    let m_stat: fs.Metadata = fs.stat(String.as_str(link_p)) catch |_| {
        assert(false)
        fs.Metadata.{ kind: fs.FileKind.Other, size: 0u64, mode: 0u32, mtime_ns: 0i64 }
    }
    let m_lstat: fs.Metadata = fs.lstat(String.as_str(link_p)) catch |_| {
        assert(false)
        fs.Metadata.{ kind: fs.FileKind.Other, size: 0u64, mode: 0u32, mtime_ns: 0i64 }
    }
    let m_smeta: fs.Metadata = fs.symlink_metadata(String.as_str(link_p)) catch |_| {
        assert(false)
        fs.Metadata.{ kind: fs.FileKind.Other, size: 0u64, mode: 0u32, mtime_ns: 0i64 }
    }
    let k_sym: fs.FileKind = m_smeta.kind
    assert(fs.Metadata.is_file(in m_stat) and fs.Metadata.is_symlink(in m_lstat) and fs.FileKind.eq(k_sym, fs.FileKind.Symlink))

    let canon_link = fs.canonicalize(String.as_str(link_p)) catch |_| {
        assert(false)
        String.new()
    }
    let canon_copy = fs.canonicalize(String.as_str(copy_p)) catch |_| {
        assert(false)
        String.new()
    }
    assert(fs.is_absolute(String.as_str(canon_link)))
    assert(String.as_str(canon_link) == String.as_str(canon_copy))

    let missing_x = fs.join(td_root, "missing_x")
    var saw_fs_err = false
    let _ = (fs.stat(String.as_str(missing_x)) catch |e| {
        let fs_err: fs.FsError = e
        match fs_err {
            .NotFound => {
                saw_fs_err = true
            }
            _ => assert(false),
        }
        fs.Metadata.{ kind: fs.FileKind.Other, size: 0u64, mode: 0u32, mtime_ns: 0i64 }
    })
    assert(saw_fs_err)

    let renamed_p = fs.join(String.as_str(sub_dir), "hard_moved.txt")
    let _ = (fs.rename(String.as_str(hl_p), String.as_str(renamed_p)) catch |_| assert(false))
    let dir_list = fs.read_dir(String.as_str(sub_dir)) catch |_| {
        assert(false)
        Vec.[String].new()
    }
    assert(Vec.len(dir_list) == 2usize)

    var walked = Vec.[fs.WalkEntry].new()
    let _ = (fs.walk_dir(td_root, inout walked) catch |_| assert(false))
    assert(Vec.len(walked) == 7usize)

    var walked_d1 = Vec.[fs.WalkEntry].new()
    let _ = (fs.walk_dir_with_max_depth(td_root, 1usize, inout walked_d1) catch |_| assert(false))
    assert(Vec.len(walked_d1) == 4usize)

    var seen_walk: usize = 0usize
    let _ = (fs.walk_dir_each(td_root, Option.[usize].Some(1usize), |in _e| {
        seen_walk = seen_walk + 1usize
        true
    }) catch |_| assert(false))
    assert(seen_walk == 4usize)

    let extra_dir = fs.join(td_root, "empty_sub")
    let _ = (fs.mkdir(String.as_str(extra_dir)) catch |_| assert(false))
    let _ = (fs.remove_dir(String.as_str(extra_dir)) catch |_| assert(false))
    let _ = (fs.remove_file(String.as_str(renamed_p)) catch |_| assert(false))
    let nested_root = fs.join(td_root, "nested")
    let _ = (fs.remove_dir_all(String.as_str(nested_root)) catch |_| assert(false))
    assert(!fs.exists(String.as_str(nested_root)))

    temp_dir.TempDir.cleanup(move td)
    io.println("fs-env-native-ok")
}
)"));

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto selfCPath = guard.path() / "fs_env_self.c";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const ProcResult selfEmit =
            runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
        ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
        EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    }
    compileAndRunStrictC11(selfCPath, guard.path(), "fs-env-native-ok\n", "fs_env_self_cc");

    const auto nativeBin = guard.path() / "fs_env_native";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bNat =
            runCommand({selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()});
        ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
        EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;
    }

    {
        const ScopedSetEnv expectProbe("STRIA_EXPECT_PROBE_ARGS", "1");
        const ProcResult rNat = runCommand({nativeBin.string(), "--probe-arg", "123"});
        ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
        EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
        EXPECT_EQ(rNat.stdoutText, "fs-env-native-ok\n");
    }
}

TEST(StdSysFoundationsTest, UnifiedFsCapabilityContractBootstrapSelfHostAndNative)
{
    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_fs_cap_td");
    ASSERT_FALSE(tmpRoot.empty());
    const StriaTest::TempDirGuard tmpGuard(tmpRoot);
    const ScopedSetEnv setTmp("TMPDIR", tmpGuard.path().string());

    const auto dir = StriaTest::makeUniqueTempDir("stria_fs_cap_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "fscape2e"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/fs as fs
import std/fs/vfs as fsvfs
import std/fs/ops as ops
import std/io as io
import std/mem as mem
import std/os/memfs as memfs
import std/testing/layers as layers
import std/testing/temp_dir as temp_dir

// Shared capability-polymorphic workflow calling unified Fs across re-exported aliases.
fn shared_workflow(root: Str) -> String needs fs.Fs, Alloc fails fsvfs.FsError {
    let dir_p = fs.join(root, "shared_wf")
    let dir_s = String.as_str(dir_p)
    fsvfs.mkdir_all(dir_s)?
    let f1 = fs.join(dir_s, "msg.txt")
    let f1_s = String.as_str(f1)
    memfs.Fs.write_file(f1_s, "unified")?
    ops.Fs.append_file(f1_s, "-fs")?
    fs.Fs.set_permissions(f1_s, 384u32)?
    let m: memfs.Metadata = ops.Fs.stat(f1_s)?
    let k: fs.FileKind = m.kind
    assert(fsvfs.FileKind.eq(in k, in fsvfs.FileKind.Regular))
    assert(fsvfs.Metadata.permissions(in m) == 384u32)
    let out = fs.Fs.read_to_string(f1_s)?
    fsvfs.remove_dir_all(dir_s)?
    move out
}

fn check_type_identity(e: ops.FsError) -> memfs.FsError {
    let as_fs: fs.FsError = e
    let as_cap: fsvfs.FsError = as_fs
    as_cap
}

@flat
struct SmallBox {
    x: i32,
    y: i32,
}

cap CalcCap {
    fn mix(in a: i32, in b: SmallBox) -> i32
}

fn call_calc_cap(v: i32, box_v: SmallBox) -> i32 needs CalcCap {
    CalcCap.mix(in v, in box_v)
}

fn nested_fs_early_return(in inner: WeakLock[memfs.MemFs]) -> String needs fs.Fs, Alloc {
    memfs.with_fs(in inner, || -> String {
        let _ = (fs.Fs.write_file("/inner_only.txt", "inner") catch |_| assert(false))
        return fs.Fs.read_to_string("/inner_only.txt") catch |_| String.new()
    })
}

fn nested_fs_try_unwind(in inner: WeakLock[memfs.MemFs]) -> String needs fs.Fs, Alloc fails fsvfs.FsError {
    memfs.with_fs(in inner, || -> String {
        let _ = (fs.Fs.write_file("/inner_fail.txt", "before") catch |_| assert(false))
        fs.Fs.read_to_string("/missing_inside_inner.txt") catch |e| {
            return String.from_str(if fsvfs.FsError.eq(in e, in fsvfs.FsError.NotFound) { "caught-inner" } else { "bad" })
        }
    })
}

fn nested_direct_with_early_return(flag: bool) -> i32 needs CalcCap {
    with CalcCap = CalcCap.{
        mix: |in a, in b| (a * 100) + b.x + b.y,
    } {
        let sb = SmallBox.{ x: 1, y: 2 }
        if flag {
            return CalcCap.mix(in 2, in sb)
        }
    }
    0
}

fn nested_fs_try_propagate(in inner: WeakLock[memfs.MemFs]) -> String needs fs.Fs, Alloc fails fsvfs.FsError {
    with fs.Fs = fsvfs.Fs.{
        read_file: |p| fails fsvfs.FsError {
            var out = Vec.[u8].new()
            var fail_opt = Option.[fsvfs.FsError].None
            weak_section(inner) {
            } upgrade |inout m| {
                out = memfs.MemFs.read_file(in m, p) catch |e| {
                    fail_opt = Option.[fsvfs.FsError].Some(e)
                    Vec.[u8].new()
                }
            }
            match fail_opt {
                .Some(e) => fail e,
                .None => move out,
            }
        },
        read_file_bounded: |p, mb| fails fsvfs.FsError {
            let _ = p
            let _ = mb
            fail fsvfs.FsError.NotFound
        },
        read_to_string: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        write_file: |p, d| fails fsvfs.FsError {
            let _ = p
            let _ = d
            fail fsvfs.FsError.NotFound
        },
        append_file: |p, d| fails fsvfs.FsError {
            let _ = p
            let _ = d
            fail fsvfs.FsError.NotFound
        },
        exists: |p| {
            let _ = p
            false
        },
        is_file: |p| {
            let _ = p
            false
        },
        is_dir: |p| {
            let _ = p
            false
        },
        stat: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        lstat: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        mkdir: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        mkdir_all: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        read_dir: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        remove_file: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        remove_dir: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        remove_dir_all: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        rename: |a, b| fails fsvfs.FsError {
            let _ = a
            let _ = b
            fail fsvfs.FsError.NotFound
        },
        copy_file: |a, b| fails fsvfs.FsError {
            let _ = a
            let _ = b
            fail fsvfs.FsError.NotFound
        },
        symlink: |a, b| fails fsvfs.FsError {
            let _ = a
            let _ = b
            fail fsvfs.FsError.NotFound
        },
        read_link: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        hard_link: |a, b| fails fsvfs.FsError {
            let _ = a
            let _ = b
            fail fsvfs.FsError.NotFound
        },
        canonicalize: |p| fails fsvfs.FsError {
            let _ = p
            fail fsvfs.FsError.NotFound
        },
        set_permissions: |p, m| fails fsvfs.FsError {
            let _ = p
            let _ = m
            fail fsvfs.FsError.NotFound
        },
    } {
        fs.Fs.read_to_string("/force_unwind")?
    }
}

fn run_nested_fs_and_weaklock_suite() needs Alloc {
    let outer = WeakLock.new(memfs.MemFs.new())
    let inner = WeakLock.new(memfs.MemFs.new())
    memfs.with_fs(in outer, || {
        let _ = (fs.Fs.write_file("/outer.txt", "outer-val") catch |_| assert(false))
        // Normal nested save/restore.
        memfs.with_fs(in inner, || {
            assert(!fs.Fs.exists("/outer.txt"))
            let _ = (fs.Fs.write_file("/inner_norm.txt", "norm") catch |_| assert(false))
        })
        assert(fs.Fs.is_file("/outer.txt") and !fs.Fs.exists("/inner_norm.txt"))

        // Early return unwind inside nested with Fs.
        let r1 = nested_fs_early_return(in inner)
        assert(String.as_str(r1) == "inner")
        assert(fs.Fs.is_file("/outer.txt") and !fs.Fs.exists("/inner_only.txt"))

        // Catch + ? error unwind inside nested with Fs restores outer Fs.
        let r2 = nested_fs_try_unwind(in inner) catch |_| String.new()
        assert(String.as_str(r2) == "caught-inner")
        assert(fs.Fs.is_file("/outer.txt"))

        var unwound_not_found = false
        let _ = (nested_fs_try_propagate(in inner) catch |e| {
            unwound_not_found = fsvfs.FsError.eq(in e, in fsvfs.FsError.NotFound)
            String.new()
        })
        assert(unwound_not_found)
        let outer_after = fs.Fs.read_to_string("/outer.txt") catch |_| String.new()
        assert(String.as_str(outer_after) == "outer-val")
    })

    // WeakLock rvalue temporary drop (zero leaks) and fast_blk unlocked execution before upgrade.
    var trace: i32 = 0
    weak_section(WeakLock.new(String.from_str("rvalue-temp"))) {
        trace = 10
    } upgrade |inout s| {
        assert((trace == 10) and (String.as_str(s) == "rvalue-temp"))
        String.push_str(inout s, "-done")
        trace = 20
    }
    assert(trace == 20)

    // User-cap method taking in scalar + in small struct (tests regalloc/SROA by-ptr arg handling)
    // and direct nested `with` early-return unwinding (`CLEANUP_USER_CAP`).
    let sb = SmallBox.{ x: 3, y: 7 }
    let mixed = {
        with CalcCap = CalcCap.{
            mix: |in a, in b| (a * 10) + b.x + b.y,
        } {
            let early = nested_direct_with_early_return(true)
            assert(early == 203)
            call_calc_cap(4, sb)
        }
    }
    assert(mixed == 50)
}

fn run_memfs_contract_suite() needs Alloc {
    let shared = WeakLock.new(memfs.MemFs.new())
    let mem_res = memfs.with_fs(in shared, || {
        layers.fs_contract("/")
        shared_workflow("/") catch |_| {
            assert(false)
            String.new()
        }
    })
    assert(String.as_str(mem_res) == "unified-fs")
    weak_section(shared) {
    } upgrade |inout m| {
        assert(memfs.MemFs.entry_count(in m) == 0usize)
    }
    run_nested_fs_and_weaklock_suite()
}

fn main() needs Alloc {
    let id_err = check_type_identity(fs.FsError.Loop)
    assert(fsvfs.FsError.eq(in id_err, in memfs.FsError.Loop))

    // 1. Run shared workflow + full fs_contract against MemFs with strict leak verification.
    var ta = mem.TestingAllocator.with_capacity(524288usize, 8192usize)
    with Alloc = ta {
        run_memfs_contract_suite()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| assert(false))

    // 2. Run the exact same shared workflow + full fs_contract against real OS TempDir via with_os_fs.
    let td = temp_dir.TempDir.new("stria_fs_cap_os") catch |_| {
        assert(false)
        return
    }
    let td_root = temp_dir.TempDir.path(in td)
    let os_res = fs.with_os_fs(|| {
        layers.fs_contract(td_root)
        shared_workflow(td_root) catch |_| {
            assert(false)
            String.new()
        }
    })
    assert(String.as_str(os_res) == "unified-fs")
    temp_dir.TempDir.cleanup(move td)

    io.println("fs-cap-unify-ok")
}
)"));

    // 1. Bootstrap C11 compiler with STRIA_STD_DIR pinned directly to source std/.
    const auto bootCPath = guard.path() / "fscap_boot.c";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir);
        const ProcResult bootEmit =
            runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", bootCPath.string()});
        ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
        EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    }
    compileAndRunStrictC11(bootCPath, guard.path(), "fs-cap-unify-ok\n", "fscap_boot_cc");

    // 2. Self-hosted C11 emitter via selfHost->native with STRIA_STD_DIR pinned to source std/.
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto selfCPath = guard.path() / "fscap_self.c";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir);
        const ProcResult selfEmit =
            runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
        ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
        EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    }
    compileAndRunStrictC11(selfCPath, guard.path(), "fs-cap-unify-ok\n", "fscap_self_cc");

    // 3. Self-hosted zero-libc native Linux x86-64 ELF64 binary with PATH="" and STRIA_STD_DIR pinned to source std/.
    const auto nativeBin = guard.path() / "fscap_native";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir);
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bNat =
            runCommand({selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()});
        ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
        EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;
    }
    {
        const ProcResult rNat = runCommand({nativeBin.string()});
        ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
        EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
        EXPECT_EQ(rNat.stdoutText, "fs-cap-unify-ok\n");
    }
}

TEST(StdSysFoundationsTest, UnifiedFsCapSemaRejectionsDualCompiler)
{
    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_fs_cap_neg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    struct NegCase
    {
        const char* name;
        const char* code;
        const char* expectedBootDiag;
        const char* expectedSelfDiag;
    };

    const NegCase cases[] = {
        {
            "multi_capset_with",
            R"(module neg
cap A { fn a() -> i32 }
cap B { fn b() -> i32 }
capset AB = A, B
fn f() {
    with AB = 1 {}
}
)",
            "E_SEMA_UNKNOWN_CAP",
            "E_SEMA_UNKNOWN_CAP",
        },
        {
            "multi_capset_handler_lit",
            R"(module neg
cap A { fn a() -> i32 }
cap B { fn b() -> i32 }
capset AB = A, B
fn f() {
    let _ = AB.{ a: || 1 }
}
)",
            "E_SEMA_UNKNOWN_STRUCT",
            "E_SEMA_UNKNOWN_STRUCT",
        },
        {
            "multi_capset_method_call",
            R"(module neg
cap A { fn a() -> i32 }
cap B { fn b() -> i32 }
capset AB = A, B
fn f() -> i32 needs AB {
    AB.a()
}
)",
            "E_SEMA_NOT_A_VALUE",
            "E_SEMA_UNKNOWN_",
        },
        {
            "cap_handler_zeroed",
            R"(module neg
cap C { fn get() -> i32 }
fn f() {
    with C = C.{ ..zeroed } {}
}
)",
            "E_SEMA_CAP_HANDLER",
            "E_SEMA_CAP_HANDLER",
        },
        {
            "cap_handler_missing_method",
            R"(module neg
cap C {
    fn a() -> i32
    fn b() -> i32
}
fn f() {
    with C = C.{ a: || 1 } {}
}
)",
            "E_SEMA_MISSING_FIELD",
            "E_SEMA_MISSING_FIELD",
        },
        {
            "cap_handler_duplicate_method",
            R"(module neg
cap C { fn a() -> i32 }
fn f() {
    with C = C.{ a: || 1, a: || 2 } {}
}
)",
            "E_SEMA_DUPLICATE_FIELD_INIT",
            "E_SEMA_DUPLICATE_FIELD_INIT",
        },
        {
            "cap_handler_unknown_method",
            R"(module neg
cap C { fn a() -> i32 }
fn f() {
    with C = C.{ a: || 1, bogus: || 2 } {}
}
)",
            "E_SEMA_UNKNOWN_FIELD",
            "E_SEMA_UNKNOWN_FIELD",
        },
        {
            "cap_handler_non_fn_value",
            R"(module neg
cap C { fn a() -> i32 }
fn f() {
    with C = C.{ a: 42 } {}
}
)",
            "E_SEMA_CAP_HANDLER",
            "E_SEMA_CAP_HANDLER",
        },
        {
            "cap_handler_extra_needs",
            R"(module neg
cap C { fn a() -> i32 }
cap D { fn d() -> i32 }
fn helper() -> i32 needs D { D.d() }
fn f() needs D {
    with C = C.{ a: helper } {}
}
)",
            "E_SEMA_CAP_HANDLER_NEEDS",
            "E_SEMA_CAP_HANDLER_NEEDS",
        },
        {
            "cap_handler_sig_mismatch_param",
            R"(module neg
cap C { fn a(x: i32) -> i32 }
fn f() {
    with C = C.{ a: |x: i64| i32.trunc(x) } {}
}
)",
            "E_SEMA_CAP_HANDLER_SIG",
            "E_SEMA_CAP_HANDLER_SIG",
        },
        {
            "cap_handler_sig_mismatch_fails",
            R"(module neg
enum E1 { A }
enum E2 { B }
cap C { fn a() -> i32 fails E1 }
fn bad() -> i32 fails E2 {
    fail E2.B
}
fn f() {
    with C = C.{ a: bad } {}
}
)",
            "E_SEMA_CAP_HANDLER_SIG",
            "E_SEMA_CAP_HANDLER_SIG",
        },
        {
            "cap_handler_immut_mut_closure",
            R"(module neg
cap C { fn a() -> i32 }
fn f() {
    var x: i32 = 0
    with C = C.{
        a: || {
            x = x + 1
            x
        },
    } {}
}
)",
            "E_SEMA_CLOSURE_MUT_CAPTURE",
            "E_SEMA_CAP_HANDLER_SIG",
        },
        {
            "cap_handler_immut_fn_mut_var",
            R"(module neg
cap C { fn a() -> i32 }
fn f() {
    var x: i32 = 0
    let m: fn mut() -> i32 = || {
        x = x + 1
        x
    }
    with C = C.{ a: m } {}
}
)",
            "E_SEMA_CAP_HANDLER_SIG",
            "E_SEMA_CAP_HANDLER_SIG",
        },
        {
            "cap_handler_par_cap_non_par_closure",
            R"(module neg
par cap C { fn a() -> i32 }
fn f() {
    with C = C.{ a: || 1 } {}
}
)",
            "E_SEMA_CAP_HANDLER_SIG",
            "E_SEMA_CAP_HANDLER_SIG",
        },
        {
            "cap_handler_escape_with_alloc",
            R"(module neg
import std/mem as mem
cap C { fn a() -> i32 }
fn f() {
    var ta = mem.TestingAllocator.with_capacity(4096usize, 64usize)
    let _ = {
        with Alloc = ta {
            let local_x: i32 = 7
            C.{ a: || local_x }
        }
    }
}
)",
            "E_SEMA_ALLOC_ESCAPE",
            "E_SEMA_ALLOC_ESCAPE",
        },
        {
            "cap_handler_escape_block",
            R"(module neg
cap C { fn a() -> i32 }
fn f() {
    let _ = {
        let local_x: i32 = 7
        C.{ a: || local_x }
    }
}
)",
            "E_SEMA_VIEW_ESCAPE",
            "E_SEMA_VIEW_ESCAPE",
        },
        {
            "cap_handler_pin_conflict",
            R"(module neg
cap C { mut fn bump() -> i32 }
fn f() {
    var x: i32 = 0
    with C = C.{
        bump: || {
            x = x + 1
            x
        },
    } {
        x = 99
    }
}
)",
            "E_SEMA_ALIAS_CONFLICT",
            "E_SEMA_ALIAS_CONFLICT",
        },
    };

    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.name);
        const auto filePath = guard.path() / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(filePath, tc.code));

        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir);
        const ProcResult bootRes = runCommand({STRIA_BIN_PATH, "check", "--json", filePath.string()});
        EXPECT_NE(bootRes.exitCode, 0) << "bootstrap unexpectedly accepted " << tc.name << "\n" << bootRes.stdoutText;
        EXPECT_NE(bootRes.stdoutText.find(tc.expectedBootDiag), std::string::npos)
            << "bootstrap missing " << tc.expectedBootDiag << " for " << tc.name << "\nstdout:\n"
            << bootRes.stdoutText << "\nstderr:\n"
            << bootRes.stderrText;

        const ProcResult selfRes = runCommand({selfHost->native.string(), "check", "--json", filePath.string()});
        EXPECT_NE(selfRes.exitCode, 0) << "self-hosted unexpectedly accepted " << tc.name << "\n" << selfRes.stdoutText;
        EXPECT_NE(selfRes.stdoutText.find(tc.expectedSelfDiag), std::string::npos)
            << "self-hosted missing " << tc.expectedSelfDiag << " for " << tc.name << "\nstdout:\n"
            << selfRes.stdoutText << "\nstderr:\n"
            << selfRes.stderrText;

        if (std::string_view(tc.name) == "multi_capset_with") {
            EXPECT_NE(bootRes.stdoutText.find("Use a single capability."), std::string::npos) << bootRes.stdoutText;
            EXPECT_NE(selfRes.stdoutText.find("Use a single capability."), std::string::npos) << selfRes.stdoutText;
            EXPECT_EQ(bootRes.stdoutText.find(';'), std::string::npos) << bootRes.stdoutText;
            EXPECT_EQ(selfRes.stdoutText.find(';'), std::string::npos) << selfRes.stdoutText;
        }
    }

    // Native backend rejects recursive decorator handlers calling the same bound capability.
    const auto recDir = guard.path() / "rec_cap_decorator";
    ASSERT_TRUE(StriaTest::writeTextFile(recDir / "stria.toml", R"(
[package]
name = "reccapdec"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(recDir / "src/main.stria", R"(
module main

cap C {
    fn f() -> i32
}

fn wrap() -> i32 needs C {
    with C = C.{
        f: || {
            let v = C.f()
            v + 1
        },
    } {
        C.f()
    }
}

fn main() {
    with C = C.{
        f: || 1,
    } {
        let _ = wrap()
    }
}
)"));
    const auto recOut = guard.path() / "rec_cap_native";
    {
        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir);
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bNat =
            runCommand({selfHost->native.string(), "build-native", recDir.string(), "-o", recOut.string()});
        EXPECT_NE(bNat.exitCode, 0) << "native backend unexpectedly accepted recursive same-cap decorator\nstdout:\n"
                                    << bNat.stdoutText << "\nstderr:\n"
                                    << bNat.stderrText;
        const std::string combined = bNat.stdoutText + "\n" + bNat.stderrText;
        EXPECT_NE(combined.find("E_EMIT_NATIVE"), std::string::npos) << combined;
    }
}
#endif

} // namespace StdSysFoundationsDetail
