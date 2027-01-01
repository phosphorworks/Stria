// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdCrossOsNetProcSysDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

constexpr const char* kCrossOsModules[] = {
    "net/tcp.stria",  "net/udp.stria",     "net/unix.stria",        "net/resolve.stria",
    "net.stria",      "http/client.stria", "process/command.stria", "os/dl.stria",
    "sys/caps.stria", "sys/term.stria",    "sys/watch.stria",
};

constexpr const char* kAllTargets[] = {
    "x86_64-linux-gnu", "x86_64-freebsd", "aarch64-macos", "x86_64-macos", "x86_64-windows-gnu", "wasm32-wasi",
};

constexpr std::string_view kCrossOsEmitProbeSrc = R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module cross_os_net_proc_sys_probe

import std/http/client as http_client
import std/net as net
import std/net/addr as addr
import std/net/resolve as resolve
import std/net/tcp as tcp
import std/net/udp as udp
import std/net/unix as unix_sock
import std/os/dl as dl
import std/process/command as command
import std/sys/caps as caps
import std/sys/term as term
import std/sys/watch as watch

@target(os = .Linux | .FreeBSD | .Windows | .Wasi)
static_assert((dl.RTLD_LAZY == 1) and (dl.RTLD_NOW == 2) and (dl.RTLD_LOCAL == 0) and (dl.RTLD_GLOBAL == 256))

@target(os = .MacOS)
static_assert((dl.RTLD_LAZY == 1) and (dl.RTLD_NOW == 2) and (dl.RTLD_LOCAL == 4) and (dl.RTLD_GLOBAL == 8))

fn touch_net() -> i32 needs Alloc {
    let ep = addr.SocketAddrV4.localhost(0u16)
    var listener = tcp.TcpListener.bind(ep) catch |e| {
        let _ = e
        tcp.TcpListener.empty()
    }
    let _ = tcp.TcpListener.close(inout listener)
    var stream = tcp.TcpStream.connect_addr_timeout_ms(addr.SocketAddr.V4(ep), 50u64) catch |e| {
        let _ = e
        tcp.TcpStream.empty()
    }
    let _ = tcp.TcpStream.close(inout stream)
    var sock = udp.UdpSocket.bind(ep) catch |e| {
        let _ = e
        udp.UdpSocket.empty()
    }
    let _ = udp.UdpSocket.close(inout sock)
    var ul = unix_sock.UnixListener.bind("/tmp/stria_probe.sock") catch |e| {
        let _ = e
        unix_sock.UnixListener.empty()
    }
    let _ = unix_sock.UnixListener.close(inout ul)
    var raw_us = unix_sock.UnixStream.from_raw_fd(-1) catch |e| {
        let _ = e
        unix_sock.UnixStream.empty()
    }
    let _ = unix_sock.UnixStream.into_raw_fd(inout raw_us)
    let _ = unix_sock.UnixStream.close(inout raw_us)
    let _ = resolve.lookup_host("localhost") catch |_| {
        Vec.[addr.IpAddr].new()
    }
    let _ = net.lookup_host("localhost") catch |_| {
        Vec.[addr.IpAddr].new()
    }
    let _ = http_client.ClientConfig.default()
    0
}

fn touch_proc_dl_sys() -> i32 needs Alloc {
    var cmd = command.Command.new("true")
    let _ = command.Command.status(in cmd) catch |e| {
        let _ = e
        0
    }
    var self_lib = dl.Library.open_self() catch |_| {
        dl.Library.empty()
    }
    let _ = (dl.Library.close(inout self_lib) catch |_| {})
    var named_lib = dl.Library.open("example.so") catch |_| {
        dl.Library.empty()
    }
    let _ = (dl.Library.close(inout named_lib) catch |_| {})
    let _ = caps.OsCaps.probe()
    let _ = term.is_tty(1)
    let _ = term.supports_color(1)
    let _ = term.Termios.get(0) catch |e| {
        let _ = e
        term.Termios.{ ..zeroed }
    }
    var w = watch.Watcher.new() catch |e| {
        let _ = e
        watch.Watcher.empty()
    }
    let wd = watch.Watcher.add(inout w, "/tmp", watch.IN_CREATE) catch |e| {
        let _ = e
        -1
    }
    let _ = watch.Watcher.remove(inout w, wd)
    let _ = watch.Watcher.close(inout w)
    0
}

fn main() -> i32 needs Alloc {
    touch_net() + touch_proc_dl_sys()
}
)";

TEST(StdCrossOsNetProcSysTest, AllElevenModulesCheckAcrossSixTargetsWithBootstrapAndSelfHost)
{
    const std::string stdDir = stdDirStr();

    struct CompilerEntry
    {
        const char* label;
        std::string bin;
    };
    std::vector<CompilerEntry> compilers = {
        {"bootstrap", std::string(STRIA_BOOTSTRAP_BIN_PATH)},
    };
#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    compilers.push_back({"selfhost-native", selfHost->native.string()});
#endif

    std::vector<std::string> mods;
    for (const char* relPath : kCrossOsModules) {
        mods.emplace_back(relPath);
    }
    std::vector<std::string> targets;
    for (const char* triple : kAllTargets) {
        targets.emplace_back(triple);
    }

    std::vector<StriaSelfHost::MatrixCheckOutcome> outcomes(compilers.size());
    StriaTest::runInParallel(
        compilers.size(),
        [&](size_t ci) {
            outcomes[ci] = StriaSelfHost::checkStdModuleMatrix(compilers[ci].bin, stdDir, mods, targets, {}, 3U);
        },
        2U);

    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        SCOPED_TRACE(compilers[ci].label);
        for (const auto& missing : outcomes[ci].missingModules) {
            ADD_FAILURE() << "missing std module: " << missing;
        }
        ASSERT_EQ(outcomes[ci].targets.size(), targets.size());
        for (const auto& tc : outcomes[ci].targets) {
            SCOPED_TRACE(tc.target);
            EXPECT_EQ(tc.result.exitCode, 0) << tc.result.stdoutText << "\n" << tc.result.stderrText;
            EXPECT_NE(tc.result.stdoutText.find("\"ok\":true"), std::string::npos) << tc.result.stdoutText;
            EXPECT_NE(tc.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << tc.result.stdoutText;
        }
    }
}

TEST(StdCrossOsNetProcSysTest, TargetSpecificC11SymbolEmissionAcrossAllTargets)
{
    const std::string stdDir = stdDirStr();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir);

    const auto dir = StriaTest::makeUniqueTempDir("stria_cross_os_emit_c");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto probePath = guard.path() / "probe.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(probePath, kCrossOsEmitProbeSrc));

    struct TargetExpectation
    {
        const char* triple;
        std::vector<const char*> requiredSymbols;
        std::vector<const char*> forbiddenSymbols;
    };

    const TargetExpectation cases[] = {
        {
            "x86_64-linux-gnu",
            {"dlopen(", "inotify_init1", "pidfd_open"},
            {"WSAStartup", "WSAPoll", "CreateProcessW", "LoadLibraryW", "GetConsoleMode", "kevent(", "tcgetattr("},
        },
        {
            "x86_64-freebsd",
            {"dlopen(", "kqueue", "kevent"},
            {"WSAStartup", "WSAPoll", "CreateProcessW", "LoadLibraryW", "GetConsoleMode", "inotify_init1",
             "pidfd_open"},
        },
        {
            "aarch64-macos",
            {"dlopen(", "kqueue", "kevent", "tcgetattr"},
            {"WSAStartup", "WSAPoll", "CreateProcessW", "LoadLibraryW", "GetConsoleMode", "inotify_init1",
             "pidfd_open"},
        },
        {
            "x86_64-macos",
            {"dlopen(", "kqueue", "kevent", "tcgetattr"},
            {"WSAStartup", "WSAPoll", "CreateProcessW", "LoadLibraryW", "GetConsoleMode", "inotify_init1",
             "pidfd_open"},
        },
        {
            "x86_64-windows-gnu",
            {"WSAStartup", "WSAPoll", "getaddrinfo", "CreateProcessW", "LoadLibraryW", "GetModuleHandleW",
             "GetConsoleMode"},
            {"dlopen(", "inotify_init1", "pidfd_open", "kqueue", "kevent", "tcgetattr"},
        },
        {
            "wasm32-wasi",
            {},
            {"WSAStartup", "WSAPoll", "CreateProcessW", "LoadLibraryW", "GetConsoleMode", "dlopen(", "inotify_init1",
             "pidfd_open", "kqueue", "kevent", "tcgetattr"},
        },
    };

    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.triple);
        const auto cOut = guard.path() / (std::string("out_") + tc.triple + ".c");
        const ProcResult emitRes = runCommand({
            std::string(STRIA_BOOTSTRAP_BIN_PATH),
            "emit-c",
            "--target",
            tc.triple,
            probePath.string(),
            "-o",
            cOut.string(),
        });
        EXPECT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            continue;
        }

        std::string cCode;
        const bool readOk = StriaSelfHost::readFileBytes(cOut, cCode);
        EXPECT_TRUE(readOk);
        EXPECT_FALSE(cCode.empty());
        if (!readOk || cCode.empty()) {
            continue;
        }

        for (const char* sym : tc.requiredSymbols) {
            EXPECT_NE(cCode.find(sym), std::string::npos)
                << "missing expected symbol '" << sym << "' for target " << tc.triple;
        }
        for (const char* sym : tc.forbiddenSymbols) {
            EXPECT_EQ(cCode.find(sym), std::string::npos)
                << "unexpected foreign symbol '" << sym << "' for target " << tc.triple;
        }
    }
}

#if defined(__linux__) && defined(__x86_64__)

constexpr std::string_view kLinuxNativeSmokeSrc = R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module cross_os_linux_native_smoke

import std/http/client as http_client
import std/net as net
import std/net/addr as addr
import std/net/resolve as resolve
import std/net/tcp as tcp
import std/net/udp as udp
import std/process/command as command
import std/sys/caps as caps
import std/sys/term as term
import std/sys/watch as watch

@flat
struct SmallBuf {
    bytes: [u8; 32],
}

fn main() -> i32 needs Alloc {
    // Verify TCP loopback bind, connect, accept, write, and read.
    var listener = tcp.TcpListener.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        return 10
    }
    let bound = tcp.TcpListener.local_addr(in listener) catch |_| {
        let _ = tcp.TcpListener.close(inout listener)
        return 11
    }
    var client = tcp.TcpStream.connect(bound) catch |_| {
        let _ = tcp.TcpListener.close(inout listener)
        return 12
    }
    let (server_raw, _) = tcp.TcpListener.accept(in listener) catch |_| {
        let _ = tcp.TcpStream.close(inout client)
        let _ = tcp.TcpListener.close(inout listener)
        return 13
    }
    var server = move server_raw
    let _ = tcp.TcpStream.write_all(in client, "ping") catch |_| {
        let _ = tcp.TcpStream.close(inout server)
        let _ = tcp.TcpStream.close(inout client)
        let _ = tcp.TcpListener.close(inout listener)
        return 14
    }
    var rbuf = SmallBuf.{ ..zeroed }
    var rm = Slice.as_mut(inout rbuf.bytes)
    let got = tcp.TcpStream.read(in server, inout rm) catch |_| {
        let _ = tcp.TcpStream.close(inout server)
        let _ = tcp.TcpStream.close(inout client)
        let _ = tcp.TcpListener.close(inout listener)
        return 15
    }
    let _ = tcp.TcpStream.close(inout server)
    let _ = tcp.TcpStream.close(inout client)
    let _ = tcp.TcpListener.close(inout listener)
    if (got != 4usize) or (Slice.sub(Slice.as_view(rbuf.bytes), 0usize, 4usize) != "ping") {
        return 16
    }

    // Verify UDP bind and loopback round-trip.
    var u1 = udp.UdpSocket.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        return 20
    }
    let u1_addr = udp.UdpSocket.local_addr(in u1) catch |_| {
        let _ = udp.UdpSocket.close(inout u1)
        return 21
    }
    var u2 = udp.UdpSocket.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        let _ = udp.UdpSocket.close(inout u1)
        return 22
    }
    let _ = udp.UdpSocket.send_to(in u2, "udp!", u1_addr) catch |_| {
        let _ = udp.UdpSocket.close(inout u2)
        let _ = udp.UdpSocket.close(inout u1)
        return 23
    }
    var ubuf = SmallBuf.{ ..zeroed }
    var um = Slice.as_mut(inout ubuf.bytes)
    let (ugot, _) = udp.UdpSocket.recv_from(in u1, inout um) catch |_| {
        let _ = udp.UdpSocket.close(inout u2)
        let _ = udp.UdpSocket.close(inout u1)
        return 24
    }
    let _ = udp.UdpSocket.close(inout u2)
    let _ = udp.UdpSocket.close(inout u1)
    if (ugot != 4usize) or (Slice.sub(Slice.as_view(ubuf.bytes), 0usize, 4usize) != "udp!") {
        return 25
    }

    // Verify resolver and HTTP client config construction.
    let addrs = resolve.lookup_host("127.0.0.1") catch |_| {
        return 30
    }
    if Vec.len(addrs) != 1usize {
        return 31
    }
    let net_addrs = net.lookup_host("127.0.0.1") catch |_| {
        return 32
    }
    if Vec.len(net_addrs) != 1usize {
        return 33
    }
    let cfg = http_client.ClientConfig.default()
    if cfg.max_redirects == 0u32 {
        return 34
    }

    // Verify process execution and output capture.
    var cmd = command.Command.new("/bin/sh")
    command.Command.arg(inout cmd, "-c")
    command.Command.arg(inout cmd, "printf 'hello-cross-os\n'")
    let out = command.Command.output(in cmd) catch |_| {
        return 40
    }
    if (out.exit_code != 0) or (Vec.as_slice(out.stdout) != "hello-cross-os\n") {
        return 41
    }

    // Verify kernel capabilities, terminal probes, and watcher open/close.
    let c = caps.OsCaps.probe()
    if c.getrandom != caps.CapSupport.Yes {
        return 50
    }
    if term.is_tty(-1) or term.supports_color(-1) {
        return 51
    }
    var w = watch.Watcher.new() catch |_| {
        return 52
    }
    if watch.Watcher.close(inout w) != 0 {
        return 53
    }

    io.println("ok")
    0
}
)";

TEST(StdCrossOsNetProcSysTest, SelfHostNativeLinuxRuntimeSmokeTest)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDir = stdDirStr();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir);

    const auto dir = StriaTest::makeUniqueTempDir("stria_cross_os_linux_smoke");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "smoke.stria";
    const auto binPath = guard.path() / "smoke_bin";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kLinuxNativeSmokeSrc));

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

    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "ok\n");
}

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace StdCrossOsNetProcSysDetail
