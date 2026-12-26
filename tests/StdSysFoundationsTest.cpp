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
        "os/linux.stria",         "fs/ops.stria",   "io/buf_reader.stria",   "io/buf_writer.stria",
        "time/instant.stria",     "env/vars.stria", "process/command.stria", "sync/channel.stria",
        "sync/wait_group.stria",  "net/tcp.stria",  "net/udp.stria",         "net/unix.stria",
        "testing/temp_dir.stria",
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
        "os/linux.stria",        "fs/path.stria",          "fs/ops.stria",       "io/buf_reader.stria",
        "io/buf_writer.stria",   "time/duration.stria",    "time/instant.stria", "env/vars.stria",
        "process/command.stria", "sync/atomic.stria",      "sync/mutex.stria",   "sync/channel.stria",
        "sync/wait_group.stria", "net/addr.stria",         "net/tcp.stria",      "net/udp.stria",
        "net/unix.stria",        "testing/temp_dir.stria",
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
#endif

} // namespace StdSysFoundationsDetail
