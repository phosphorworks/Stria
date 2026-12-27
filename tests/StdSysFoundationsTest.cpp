// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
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

TEST(StdSysFoundationsTest, NewStdSysModulesPassStriaTest)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_td");
    ASSERT_FALSE(tmpRoot.empty());
    const StriaTest::TempDirGuard tmpGuard(tmpRoot);
    const ScopedSetEnv setTmp("TMPDIR", tmpGuard.path().string());
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    const char* portableModules[] = {
        "fs/path.stria", "time/duration.stria", "net/addr.stria", "sync/atomic.stria", "sync/mutex.stria",
    };
    for (const char* mod : portableModules) {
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

#if defined(__linux__) && defined(__x86_64__)
    const char* linuxModules[] = {
        "os/linux.stria",        "fs/ops.stria",           "io/buf_reader.stria",   "io/buf_writer.stria",
        "time/instant.stria",    "env/vars.stria",         "process/command.stria", "sync/channel.stria",
        "sync/wait_group.stria", "net/tcp.stria",          "net/udp.stria",         "net/unix.stria",
        "sys/slab.stria",        "testing/temp_dir.stria",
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
        cmd.Output.{ exit_code: -1, stdout: Vec.[u8].new(), stderr: Vec.[u8].new() }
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

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "sys compose ok\n");

    const auto cPath = guard.path() / "stdsyse2e.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "sys compose ok\n", "stdsyse2e_cc");
}

TEST(StdSysFoundationsTest, SelfHostGen2TypechecksAllNewStdSysModules)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const char* modules[] = {
        "os/linux.stria",        "fs/path.stria",       "fs/ops.stria",           "io/buf_reader.stria",
        "io/buf_writer.stria",   "time/duration.stria", "time/instant.stria",     "env/vars.stria",
        "process/command.stria", "sync/atomic.stria",   "sync/mutex.stria",       "sync/channel.stria",
        "sync/wait_group.stria", "net/addr.stria",      "net/tcp.stria",          "net/udp.stria",
        "net/unix.stria",        "sys/slab.stria",      "testing/temp_dir.stria",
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
#endif

} // namespace StdSysFoundationsDetail
