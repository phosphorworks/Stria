// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdNetProtocolsDetail {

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

constexpr const char* kPortableModules[] = {
    "url.stria",
    "ws.stria",
};

#if defined(__linux__) && defined(__x86_64__)
constexpr const char* kLinuxModules[] = {
    "dns.stria",
    "http.stria",
};

constexpr const char* kAllModules[] = {
    "url.stria",
    "dns.stria",
    "http.stria",
    "ws.stria",
};

constexpr std::string_view kCombinedMainSrc = R"(
module main

import std/dns as dns
import std/http as http
import std/net/addr as addr
import std/net/tcp as tcp
import std/net/udp as udp
import std/url as url
import std/ws as ws

@flat
struct DnsBuf {
    bytes: [u8; 2048],
}

fn empty_url() -> url.Url {
    url.Url.{
        scheme: String.new(),
        has_authority: false,
        username: String.new(),
        password: String.new(),
        host: String.new(),
        has_port: false,
        port: 0u16,
        path: String.new(),
        has_query: false,
        query: String.new(),
        has_fragment: false,
        fragment: String.new(),
    }
}

fn empty_dns() -> dns.Message {
    dns.Message.{
        header: dns.Header.{
            id: 0u16,
            is_response: false,
            opcode: 0u8,
            authoritative: false,
            truncated: false,
            recursion_desired: false,
            recursion_available: false,
            rcode: dns.RCode.NoError,
            qd_count: 0u16,
            an_count: 0u16,
            ns_count: 0u16,
            ar_count: 0u16,
        },
        questions: Vec.[dns.Question].new(),
        answers: Vec.[dns.Record].new(),
        authorities: Vec.[dns.Record].new(),
        additionals: Vec.[dns.Record].new(),
    }
}

fn empty_req() -> http.Request {
    http.Request.{
        method: String.new(),
        target: String.new(),
        version: String.new(),
        headers: Vec.[http.Header].new(),
        body: Vec.[u8].new(),
    }
}

fn empty_resp() -> http.Response {
    http.Response.{
        version: String.new(),
        status: 0u16,
        reason: String.new(),
        headers: Vec.[http.Header].new(),
        body: Vec.[u8].new(),
    }
}

fn main() needs Alloc, Tasks {
    // URL parsing + IDNA punycode conversion + relative resolution.
    let muenchen_de: [u8; 11] = [0x6Du8, 0xC3u8, 0xBCu8, 0x6Eu8, 0x63u8, 0x68u8, 0x65u8, 0x6Eu8, 0x2Eu8, 0x64u8, 0x65u8]
    var raw_url = String.from_str("https://")
    String.push_str(inout raw_url, Slice.as_view(muenchen_de))
    String.push_str(inout raw_url, "/v1/./docs/../chat?room=core+net")

    let base_u = url.Url.parse(String.as_str(raw_url)) catch |_| {
        assert(false)
        empty_url()
    }
    assert(String.as_str(base_u.host) == "xn--mnchen-3ya.de")
    assert(String.as_str(base_u.path) == "/v1/chat")
    assert(url.Url.effective_port(in base_u) == 443u16)

    let rel_u = url.Url.resolve(in base_u, "../ws/stream") catch |_| {
        assert(false)
        empty_url()
    }
    assert(String.as_str(rel_u.path) == "/ws/stream")
    let qparams = url.parse_query(String.as_str(base_u.query)) catch |_| {
        assert(false)
        Vec.[url.QueryParam].new()
    }
    assert(Vec.len(qparams) == 1usize)
    assert((String.as_str(qparams[0usize].key) == "room") and (String.as_str(qparams[0usize].value) == "core net"))

    // Loopback DNS mock server resolving the IDNA A-label host to 127.0.0.1.
    var dns_srv = udp.UdpSocket.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        assert(false)
        udp.UdpSocket.{ fd: -1 }
    }
    let dns_port = udp.UdpSocket.local_port(in dns_srv) catch |_| {
        assert(false)
        0u16
    }

    var resolved_ip = addr.IpV4.unspecified()
    scope |sc| {
        let dns_task = Scope.spawn(inout sc, par || {
            var dbuf = DnsBuf.{ ..zeroed }
            var dslice = Slice.as_mut(inout dbuf.bytes)
            let (nr, peer) = udp.UdpSocket.recv_from(in dns_srv, inout dslice) catch |_| {
                assert(false)
                (0usize, addr.SocketAddrV4.localhost(0u16))
            }
            let q = dns.Message.decode(Slice.sub(Slice.as_view(dbuf.bytes), 0usize, nr)) catch |_| {
                assert(false)
                empty_dns()
            }
            assert(Vec.len(q.questions) == 1usize)
            assert(String.as_str(q.questions[0usize].name) == "xn--mnchen-3ya.de")

            var r_qs = Vec.[dns.Question].new()
            Vec.push(inout r_qs, dns.Question.{
                name: String.from_str("xn--mnchen-3ya.de"),
                qtype: dns.TYPE_A,
                qclass: dns.CLASS_IN,
            })
            var ans = Vec.[dns.Record].new()
            var ip_raw = Vec.[u8].new()
            Vec.push(inout ip_raw, 127u8)
            Vec.push(inout ip_raw, 0u8)
            Vec.push(inout ip_raw, 0u8)
            Vec.push(inout ip_raw, 1u8)
            Vec.push(inout ans, dns.Record.{
                name: String.from_str("xn--mnchen-3ya.de"),
                rtype: dns.TYPE_A,
                rclass: dns.CLASS_IN,
                ttl: 60u32,
                rdata: move ip_raw,
            })
            let reply = dns.Message.{
                header: dns.Header.{
                    id: q.header.id,
                    is_response: true,
                    opcode: 0u8,
                    authoritative: true,
                    truncated: false,
                    recursion_desired: true,
                    recursion_available: true,
                    rcode: dns.RCode.NoError,
                    qd_count: 1u16,
                    an_count: 1u16,
                    ns_count: 0u16,
                    ar_count: 0u16,
                },
                questions: move r_qs,
                answers: move ans,
                authorities: Vec.[dns.Record].new(),
                additionals: Vec.[dns.Record].new(),
            }
            let wire = dns.Message.encode(in reply) catch |_| {
                assert(false)
                Vec.[u8].new()
            }
            let _ = udp.UdpSocket.send_to(in dns_srv, Vec.as_slice(wire), peer) catch |_| {
                assert(false)
                0usize
            }
        })

        let resp = dns.Message.query_udp(addr.SocketAddrV4.localhost(dns_port), 0x7788u16, String.as_str(base_u.host), dns.TYPE_A) catch |_| {
            assert(false)
            empty_dns()
        }
        assert(Vec.len(resp.answers) == 1usize)
        match dns.Record.as_ipv4(in resp.answers[0usize]) {
            .Some(ip) => { resolved_ip = ip },
            .None => assert(false),
        }
        Task.join(move dns_task)
    }
    assert(udp.UdpSocket.close(inout dns_srv) == 0)
    assert(addr.IpV4.to_u32_be(resolved_ip) == 0x7F000001u32)

    // Loopback HTTP/1.1 server exchanging a WebSocket upgrade handshake.
    var http_lis = tcp.TcpListener.bind(addr.SocketAddrV4.new(resolved_ip, 0u16)) catch |_| {
        assert(false)
        tcp.TcpListener.{ fd: -1 }
    }
    let http_port = tcp.TcpListener.local_port(in http_lis) catch |_| {
        assert(false)
        0u16
    }

    let ws_key: Str = "dGhlIHNhbXBsZSBub25jZQ=="
    scope |sc| {
        let srv_task = Scope.spawn(inout sc, par || {
            let (conn0, _) = tcp.TcpListener.accept(in http_lis) catch |_| {
                assert(false)
                (tcp.TcpStream.{ fd: -1 }, addr.SocketAddrV4.localhost(0u16))
            }
            var conn = conn0
            let req = http.Request.read(in conn, 4096usize) catch |_| {
                assert(false)
                empty_req()
            }
            assert(String.as_str(req.target) == "/ws/stream")
            let client_k = match http.get_header(in req.headers, "sec-websocket-key") {
                .Some(v) => v,
                .None => {
                    assert(false)
                    ""
                }
            }
            let accept_v = ws.compute_accept_key(client_k)
            var rh = Vec.[http.Header].new()
            http.set_header(inout rh, "Upgrade", "websocket") catch |_| { assert(false) }
            http.set_header(inout rh, "Connection", "Upgrade") catch |_| { assert(false) }
            http.set_header(inout rh, "Sec-WebSocket-Accept", String.as_str(accept_v)) catch |_| { assert(false) }
            let resp = http.Response.{
                version: String.from_str("HTTP/1.1"),
                status: 101u16,
                reason: String.from_str("Switching Protocols"),
                headers: move rh,
                body: Vec.[u8].new(),
            }
            http.Response.write(in conn, in resp) catch |_| { assert(false) }
            assert(tcp.TcpStream.close(inout conn) == 0)
        })

        var ch = Vec.[http.Header].new()
        http.set_header(inout ch, "Host", String.as_str(base_u.host)) catch |_| { assert(false) }
        http.set_header(inout ch, "Upgrade", "websocket") catch |_| { assert(false) }
        http.set_header(inout ch, "Connection", "Upgrade") catch |_| { assert(false) }
        http.set_header(inout ch, "Sec-WebSocket-Key", ws_key) catch |_| { assert(false) }
        http.set_header(inout ch, "Sec-WebSocket-Version", "13") catch |_| { assert(false) }
        let creq = http.Request.{
            method: String.from_str("GET"),
            target: String.from_str(String.as_str(rel_u.path)),
            version: String.from_str("HTTP/1.1"),
            headers: move ch,
            body: Vec.[u8].new(),
        }
        let cresp = http.Request.send(addr.SocketAddrV4.new(resolved_ip, http_port), in creq, 4096usize) catch |_| {
            assert(false)
            empty_resp()
        }
        assert(cresp.status == 101u16)
        let raw_resp_wire = http.Response.format(in cresp) catch |_| {
            assert(false)
            Vec.[u8].new()
        }
        assert(ws.verify_handshake_response(Vec.as_slice(raw_resp_wire), ws_key))
        Task.join(move srv_task)
    }
    assert(tcp.TcpListener.close(inout http_lis) == 0)

    // WebSocket masked text frame round-trip.
    let mask_k: [u8; 4] = [0x37u8, 0xFAu8, 0x21u8, 0x3Du8]
    let f = ws.Frame.text("net-protocols-ok", true, mask_k)
    let wire_f = ws.Frame.encode(in f) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let dec_f = ws.Frame.decode_client(Vec.as_slice(wire_f), 1024usize) catch |_| {
        assert(false)
        ws.DecodedFrame.{
            frame: ws.Frame.{
                fin: false,
                opcode: 0u8,
                masked: false,
                mask_key: [0u8, 0u8, 0u8, 0u8],
                payload: Vec.[u8].new(),
            },
            consumed: 0usize,
        }
    }
    let dec_text = ws.Frame.payload_as_str(in dec_f.frame) catch |_| {
        assert(false)
        ""
    }
    assert(dec_text == "net-protocols-ok")

    io.println("net protocols ok")
}
)";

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

TEST(StdNetProtocolsTest, NetProtocolModulesPassFilteredStriaTest)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    for (const char* mod : kPortableModules) {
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
    for (const char* mod : kLinuxModules) {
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
TEST(StdNetProtocolsTest, CombinedProgramRunsUnderStriaRunAndStrictC11)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_net_proto_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdnetprotoe2e"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kCombinedMainSrc));

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "net protocols ok\n");

    const auto cPath = guard.path() / "stdnetprotoe2e.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "net protocols ok\n", "stdnetprotoe2e_cc");
}

TEST(StdNetProtocolsTest, SelfHostGen2TypechecksAllModulesAndCombinedProgram)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    for (const char* mod : kAllModules) {
        SCOPED_TRACE(mod);
        const auto modPath = selfHost->stdDir / mod;
        const ProcResult res = runCommand({selfHost->gen2.string(), "check", "--json", modPath.string()});
        EXPECT_EQ(res.exitCode, 0) << mod << " stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << mod << " stderr:\n" << res.stderrText;
        EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << mod << ":\n" << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << mod << ":\n" << res.stdoutText;
    }

    const auto dir = StriaTest::makeUniqueTempDir("stria_std_net_proto_gen2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdnetprotogen2"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kCombinedMainSrc));

    const ProcResult progRes = runCommand({selfHost->gen2.string(), "check", "--json", guard.path().string()});
    EXPECT_EQ(progRes.exitCode, 0) << progRes.stdoutText << "\n" << progRes.stderrText;
    EXPECT_TRUE(progRes.stderrText.empty()) << progRes.stderrText;
    EXPECT_NE(progRes.stdoutText.find("\"ok\":true"), std::string::npos) << progRes.stdoutText;
    EXPECT_NE(progRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << progRes.stdoutText;
}
#endif

} // namespace StdNetProtocolsDetail
