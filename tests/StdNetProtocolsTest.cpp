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
    "net/addr.stria",
    "http/mime.stria",
    "http/url.stria",
    "net/ws.stria",
};

#if defined(__linux__) && defined(__x86_64__)
constexpr const char* kLinuxModules[] = {
    "net/dns.stria", "http.stria",     "http/client.stria", "net/tcp.stria",
    "net/udp.stria", "net/unix.stria", "net/resolve.stria", "net.stria",
};

constexpr const char* kAllModules[] = {
    "net/addr.stria",  "net/tcp.stria",  "net/udp.stria", "net/unix.stria", "net/resolve.stria", "net.stria",
    "http/mime.stria", "http/url.stria", "net/dns.stria", "http.stria",     "http/client.stria", "net/ws.stria",
};

constexpr std::string_view kCombinedMainSrc = R"(
module main

import std/http as http
import std/http/url as url
import std/net/addr as addr
import std/net/dns as dns
import std/net/tcp as tcp
import std/net/udp as udp
import std/net/ws as ws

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
            authentic_data: false,
            checking_disabled: false,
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
        trailers: Vec.[http.Header].new(),
    }
}

fn empty_resp() -> http.Response {
    http.Response.{
        version: String.new(),
        status: 0u16,
        reason: String.new(),
        headers: Vec.[http.Header].new(),
        body: Vec.[u8].new(),
        trailers: Vec.[http.Header].new(),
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
                    authentic_data: false,
                    checking_disabled: false,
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
                trailers: Vec.[http.Header].new(),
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
            trailers: Vec.[http.Header].new(),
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

constexpr std::string_view kHttpRegexAndStableDomMainSrc = R"stria(
module main

import std/collections/stable_vec as svec
import std/encoding/toml as toml
import std/http as http
import std/json/doc as jdoc
import std/json/format as jfmt
import std/json/parse as jparse
import std/regex as regex

fn main() needs Alloc {
    // 1. std/http literal and linear-time std/regex routing with full-path anchoring and RFC 9112 targets.
    var router = http.Router.new()
    http.Router.add_literal(inout router, "GET", "/users/me", 1u32)
    http.Router.add_regex(inout router, "GET", "^/users/([0-9]+)/posts/([a-z0-9-]+)$", 2u32) catch |_| {
        assert(false)
        return
    }
    http.Router.add_regex(inout router, "POST", "^/users/([0-9]+)/posts/([a-z0-9-]+)$", 3u32) catch |_| {
        assert(false)
        return
    }
    http.Router.add_regex(inout router, "GET", "/users/([0-9]+)", 5u32) catch |_| {
        assert(false)
        return
    }
    http.Router.add_regex(inout router, "*", "^/files/(a+)+b$", 4u32) catch |_| {
        assert(false)
        return
    }

    var saw_bad_re = false
    http.Router.add_regex(inout router, "GET", "^/bad/([0-9+", 99u32) catch |e| {
        saw_bad_re = (e == regex.RegexError.UnclosedClass) or (e == regex.RegexError.UnclosedGroup)
    }
    assert(saw_bad_re)
    assert(http.Router.len(in router) == 5usize)

    let raw_req: Str = "GET /users/42/posts/stable-dom?fmt=json#top HTTP/1.1\r\nHost: localhost\r\n\r\n"
    let req = http.Request.parse(raw_req) catch |_| {
        assert(false)
        return
    }
    match http.Router.match_request(in router, in req) {
        .Some(m) => {
            assert(http.RouteMatch.route_id(in m) == 2u32)
            assert(http.RouteMatch.is_regex(in m))
            assert(http.RouteMatch.param_count(in m) == 2usize)
            match http.RouteMatch.param(in m, 1usize, String.as_str(req.target)) {
                .Some(uid) => assert(uid == "42"),
                .None => assert(false),
            }
            match http.RouteMatch.param(in m, 2usize, String.as_str(req.target)) {
                .Some(slug) => assert(slug == "stable-dom"),
                .None => assert(false),
            }
        }
        .None => assert(false),
    }

    // Unanchored regex patterns reject prefix/suffix smuggling and match RFC 9112 absolute-form targets.
    let abs_target: Str = "http://example.com/users/77?expand=1#sec"
    match http.Router.match_route(in router, "GET", abs_target) {
        .Some(m) => {
            assert(http.RouteMatch.route_id(in m) == 5u32)
            match http.RouteMatch.param(in m, 1usize, abs_target) {
                .Some(uid) => assert(uid == "77"),
                .None => assert(false),
            }
        }
        .None => assert(false),
    }
    match http.Router.match_route(in router, "GET", "/evil/users/77/admin") {
        .Some(_) => assert(false),
        .None => {},
    }

    match http.Router.match_route(in router, "GET", "/users/me") {
        .Some(m) => assert((http.RouteMatch.route_id(in m) == 1u32) and (!http.RouteMatch.is_regex(in m))),
        .None => assert(false),
    }
    match http.Router.match_route(in router, "DELETE", "/users/42/posts/stable-dom") {
        .Some(_) => assert(false),
        .None => {},
    }

    var redos_target = String.with_capacity(100usize)
    String.push_str(inout redos_target, "/files/")
    for _ in 0usize..80usize {
        String.push_str(inout redos_target, "a")
    }
    match http.Router.match_route(in router, "GET", String.as_str(redos_target)) {
        .Some(_) => assert(false),
        .None => {},
    }
    String.push_str(inout redos_target, "b")
    match http.Router.match_route(in router, "PUT", String.as_str(redos_target)) {
        .Some(m) => assert(http.RouteMatch.route_id(in m) == 4u32),
        .None => assert(false),
    }

    // 2. std/json StableVec-backed multi-chunk DOM parse and format round-trip across nodes, object_entries, and array_items.
    var json_src = String.with_capacity(4096usize)
    String.push_str(inout json_src, "{\"arr\":[")
    for i in 0usize..80usize {
        if i > 0usize {
            String.push_str(inout json_src, ",")
        }
        let elem = String.fmt("{}", i * 2usize)
        String.push_str(inout json_src, String.as_str(elem))
    }
    String.push_str(inout json_src, "]")
    for i in 0usize..80usize {
        let kv = String.fmt(",\"item_{}\":{}", i, i * 5usize)
        String.push_str(inout json_src, String.as_str(kv))
    }
    String.push_str(inout json_src, "}")
    let jparsed = jparse.parse(String.as_str(json_src)) catch |_| {
        assert(false)
        return
    }
    assert(svec.StableVec.chunk_count(in jparsed.nodes) >= 4usize)
    assert(svec.StableVec.chunk_capacity(in jparsed.nodes, 0usize) == 16usize)
    assert(svec.StableVec.chunk_count(in jparsed.array_items) >= 3usize)
    assert(svec.StableVec.chunk_capacity(in jparsed.array_items, 0usize) == 16usize)
    assert(svec.StableVec.chunk_count(in jparsed.object_entries) >= 3usize)
    assert(svec.StableVec.chunk_capacity(in jparsed.object_entries, 0usize) == 16usize)
    let jformatted = jfmt.to_string(in jparsed)
    let jreparsed = jparse.parse(String.as_str(jformatted)) catch |_| {
        assert(false)
        return
    }
    let jroot = jdoc.JsonDoc.root(in jreparsed)
    assert(jdoc.JsonDoc.object_len(in jreparsed, jroot) == 81usize)
    match jdoc.JsonDoc.get_i64(in jreparsed, jroot, "item_79") {
        .Some(v) => assert(v == 395i64),
        .None => assert(false),
    }
    match jdoc.JsonDoc.object_get(in jreparsed, jroot, "arr") {
        .Some(arr_id) => {
            assert(jdoc.JsonDoc.array_len(in jreparsed, arr_id) == 80usize)
            match jdoc.JsonDoc.array_get(in jreparsed, arr_id, 79usize) {
                .Some(eid) => match jdoc.JsonDoc.as_i64(in jreparsed, eid) {
                    .Some(v) => assert(v == 158i64),
                    .None => assert(false),
                },
                .None => assert(false),
            }
        }
        .None => assert(false),
    }

    // 3. std/encoding/toml StableVec-backed multi-chunk DOM parse and format round-trip.
    var toml_src = String.with_capacity(2048usize)
    String.push_str(inout toml_src, "[routes]\n")
    for i in 0usize..80usize {
        let line = String.fmt("r{} = {}\n", i, i + 100usize)
        String.push_str(inout toml_src, String.as_str(line))
    }
    let tparsed = toml.TomlDoc.parse(String.as_str(toml_src)) catch |_| {
        assert(false)
        return
    }
    assert(svec.StableVec.chunk_count(in tparsed.nodes) >= 3usize)
    assert(svec.StableVec.chunk_capacity(in tparsed.nodes, 0usize) == 16usize)
    assert(svec.StableVec.chunk_count(in tparsed.table_entries) >= 3usize)
    assert(svec.StableVec.chunk_capacity(in tparsed.table_entries, 0usize) == 16usize)
    let tformatted = toml.TomlDoc.format(in tparsed)
    let treparsed = toml.TomlDoc.parse(String.as_str(tformatted)) catch |_| {
        assert(false)
        return
    }
    match toml.TomlDoc.get_path(in treparsed, "routes.r79") {
        .Some(id) => match toml.TomlDoc.as_i64(in treparsed, id) {
            .Some(v) => assert(v == 179i64),
            .None => assert(false),
        },
        .None => assert(false),
    }

    io.println("http regex and stable dom ok")
}
)stria";

constexpr std::string_view kIpv6DnsHttpMimeMainSrc = R"stria(
module main

import std/http as http
import std/http/mime as mime
import std/io/stream as stream
import std/net/addr as addr
import std/net/dns as dns
import std/traits as traits

fn assert_str_eq(s: String, expected: Str) {
    assert(String.as_str(s) == expected)
}

fn main() needs Alloc {
    // 1. IPv6 RFC 4291 parsing, RFC 5952 canonical formatting, and dual-stack SocketAddr.
    let v6 = addr.Ipv6Addr.parse("2001:0DB8:0:0:1:0:0:1") catch |_| {
        assert(false)
        return
    }
    assert_str_eq(addr.Ipv6Addr.format(in v6), "2001:db8::1:0:0:1")
    let mapped = addr.Ipv6Addr.parse("::FFFF:192.0.2.128") catch |_| {
        assert(false)
        return
    }
    assert(addr.Ipv6Addr.is_ipv4_mapped(in mapped))
    assert_str_eq(addr.Ipv6Addr.format(in mapped), "::ffff:192.0.2.128")
    let sa = addr.SocketAddr.parse("[2001:0db8::42]:8443") catch |_| {
        assert(false)
        return
    }
    assert(addr.SocketAddr.port(in sa) == 8443u16)
    assert_str_eq(traits.to_display_string(in sa), "[2001:db8::42]:8443")

    // 2. DNS extended record codecs and pure hosts/resolv.conf parsers.
    let aaaa_wire = dns.encode_aaaa(in v6)
    let aaaa_back = dns.parse_aaaa(Vec.as_slice(aaaa_wire)) catch |_| {
        assert(false)
        return
    }
    assert(addr.Ipv6Addr.eq(in v6, in aaaa_back))

    let mx_wire = dns.encode_mx(10u16, "mx.example.com") catch |_| {
        assert(false)
        return
    }
    let mx = dns.parse_mx(Vec.as_slice(mx_wire), 0usize, Vec.len(mx_wire)) catch |_| {
        assert(false)
        return
    }
    assert((mx.preference == 10u16) and (String.as_str(mx.exchange) == "mx.example.com"))

    let srv_wire = dns.encode_srv(5u16, 10u16, 443u16, "api.example.com") catch |_| {
        assert(false)
        return
    }
    let srv = dns.parse_srv(Vec.as_slice(srv_wire), 0usize, Vec.len(srv_wire)) catch |_| {
        assert(false)
        return
    }
    assert((srv.priority == 5u16) and (srv.weight == 10u16) and (srv.port == 443u16))
    assert(String.as_str(srv.target) == "api.example.com")

    let hosts = dns.parse_hosts_file("# comment\n127.0.0.1 localhost\n::1 localhost\n")
    let lo_ips = dns.lookup_hosts(Vec.as_slice(hosts), "LOCALHOST")
    assert(Vec.len(lo_ips) == 2usize)

    let rcfg = dns.parse_resolv_conf("nameserver 9.9.9.9\nnameserver 2620:fe::fe\nsearch svc.local\noptions ndots:2 timeout:3 attempts:4\n")
    assert((Vec.len(rcfg.nameservers) == 2usize) and (Vec.len(rcfg.search) == 1usize))
    assert((rcfg.ndots == 2u32) and (rcfg.timeout_secs == 3u32) and (rcfg.attempts == 4u32))

    // 3. std/http/mime MediaType and RFC 7578 multipart/form-data streaming round-trip.
    var mt = mime.MediaType.parse("Text/Plain; Charset=\"utf-8\"") catch |_| {
        assert(false)
        return
    }
    assert_str_eq(mime.MediaType.essence(in mt), mime.TEXT_PLAIN)
    mime.MediaType.add_param(inout mt, "Format", "flowed") catch |_| { assert(false) }
    let mt_fmt = mime.MediaType.format(in mt) catch |_| {
        assert(false)
        return
    }
    assert(String.as_str(mt_fmt) == "text/plain; charset=utf-8; format=flowed")
    assert(mime.from_extension(".json") == mime.APPLICATION_JSON)

    var mw = mime.MultipartWriter.[stream.Cursor].new(stream.Cursor.new(), "e2e-boundary-1") catch |_| {
        assert(false)
        return
    }
    mime.MultipartWriter.[stream.Cursor].write_field(inout mw, "title", "stria-net") catch |_| { assert(false) }
    mime.MultipartWriter.[stream.Cursor].write_file(inout mw, "file", "a.txt", mime.TEXT_PLAIN, "hello multipart") catch |_| {
        assert(false)
    }
    let mp_cur = mime.MultipartWriter.[stream.Cursor].finish(move mw) catch |_| {
        assert(false)
        return
    }
    let parts = mime.parse_multipart(stream.Cursor.as_slice(in mp_cur), "e2e-boundary-1", 8usize) catch |_| {
        assert(false)
        return
    }
    assert(Vec.len(parts) == 2usize)
    assert(Vec.as_slice(parts[1usize].body) == "hello multipart")

    // 4. std/http IMF-fixdate, cookies, Range headers, and streaming write parity.
    let dt = http.parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT") catch |_| {
        assert(false)
        return
    }
    assert_str_eq(http.format_http_date(in dt), "Sun, 06 Nov 1994 08:49:37 GMT")

    let pairs = http.parse_cookie_header("a=1; b=two")
    assert((Vec.len(pairs) == 2usize) and (String.as_str(pairs[1usize].value) == "two"))
    var ck = http.Cookie.new("sid", "xyz")
    ck.secure = true
    ck.http_only = true
    ck.same_site = Option.[http.SameSite].Some(http.SameSite.Lax)
    let sc = http.format_set_cookie(in ck) catch |_| {
        assert(false)
        return
    }
    assert(String.as_str(sc) == "sid=xyz; Secure; HttpOnly; SameSite=Lax")

    let rngs = http.parse_range_header("bytes=0-99, -50") catch |_| {
        assert(false)
        return
    }
    assert(Vec.len(rngs) == 2usize)
    match http.resolve_byte_range(rngs[1usize], 200u64) {
        .Some((s, e)) => assert((s == 150u64) and (e == 199u64)),
        .None => assert(false),
    }

    var req_hdrs = Vec.[http.Header].new()
    http.set_header(inout req_hdrs, "Host", "example.com") catch |_| { assert(false) }
    var req_body = Vec.[u8].new()
    Vec.extend_from_slice(inout req_body, "stream-body")
    let req = http.Request.{
        method: String.from_str("POST"),
        target: String.from_str("/items"),
        version: String.from_str("HTTP/1.1"),
        headers: move req_hdrs,
        body: move req_body,
        trailers: Vec.[http.Header].new(),
    }
    let fmt_req = http.Request.format(in req) catch |_| {
        assert(false)
        return
    }
    var req_cur = stream.Cursor.new()
    http.write_request(inout req_cur, in req) catch |_| { assert(false) }
    assert(stream.Cursor.as_slice(in req_cur) == Vec.as_slice(fmt_req))

    io.println("ipv6 dns http mime ok")
}
)stria";

constexpr std::string_view kDualStackSocketsAndResolveMainSrc = R"stria(
module main

import std/http as http
import std/io/stream as stream
import std/net as net
import std/os/linux as linux
import std/rand/entropy as entropy

@flat
struct SmallNetBuf {
    bytes: [u8; 64],
}

@flat
struct E2eRandBuf {
    bytes: [u8; 8],
}

fn make_e2e_sock_dir() -> String needs Alloc {
    let base = match linux.read_env("TMPDIR") {
        .Some(v) => if String.len(v) > 0usize { move v } else { String.from_str("/tmp") },
        .None => String.from_str("/tmp"),
    }
    var rb = E2eRandBuf.{ ..zeroed }
    var rm = Slice.as_mut(inout rb.bytes)
    let ok = entropy.fill(inout rm)
    var r: u64 = 0u64
    for i in 0usize..8usize {
        r = (r << 8u64) | u64.from(rb.bytes[i])
    }
    if !ok {
        r = r ^ bitcast.[u64](linux.clock_monotonic_ns())
    }
    let dir = String.fmt("{}/stria_net_e2e_{}_{}", String.as_str(base), i64.from(linux.getpid()), r)
    assert(linux.mkdirat(linux.AT_FDCWD, String.as_str(dir), 448u32) == 0)
    move dir
}

fn main() needs Alloc {
    // 1. Unified std/net facade addressing, constants, aliases, and resolver offline/hosts checks.
    let lo4: net.Ipv4Addr = net.IPV4_LOCALHOST
    let un4: net.IpV4 = net.IPV4_UNSPECIFIED
    let lo6: net.IpV6 = net.IPV6_LOCALHOST
    let un6: net.Ipv6Addr = net.IPV6_UNSPECIFIED
    assert(net.IpV4.is_loopback(lo4) and net.IpV4.is_unspecified(un4))
    assert(net.Ipv6Addr.is_loopback(in lo6) and net.Ipv6Addr.is_unspecified(in un6))
    assert(net.MAX_SCM_FDS == 64usize)

    var saw_addr_err = false
    let _ = net.IpAddr.parse("") catch |e| {
        let ae: net.AddrParseError = e
        saw_addr_err = net.AddrParseError.eq(in ae, in net.AddrParseError.Empty)
        net.IpAddr.V4(net.IPV4_UNSPECIFIED)
    }
    assert(saw_addr_err)

    let (sh, sp) = net.split_host_port("[::1]:8443") catch |_| {
        assert(false)
        ("", 0u16)
    }
    assert((sh == "::1") and (sp == 8443u16))

    let lit4 = net.lookup_host("127.0.0.1") catch |_| {
        assert(false)
        return
    }
    assert((Vec.len(lit4) == 1usize) and net.IpAddr.is_ipv4(in lit4[0usize]))

    let lit4_p = net.lookup_host_port("127.0.0.1", 8081u16) catch |_| {
        assert(false)
        return
    }
    assert((Vec.len(lit4_p) == 1usize) and (net.SocketAddr.port(in lit4_p[0usize]) == 8081u16))

    let lit6 = net.resolve_socket_addrs("[::1]:8443") catch |_| {
        assert(false)
        return
    }
    assert((Vec.len(lit6) == 1usize) and (net.SocketAddr.port(in lit6[0usize]) == 8443u16))
    assert(net.IpAddr.is_ipv6(in net.SocketAddr.ip(in lit6[0usize])))

    let hosts_cfg: Str = "127.0.0.1 backend.local\n::1 backend.local\n"
    let resolved_ips = net.resolve_host_with_config("backend.local", hosts_cfg, "", 53u16) catch |_| {
        assert(false)
        return
    }
    assert(Vec.len(resolved_ips) == 2usize)
    let resolved_hp = net.resolve_host_port_with_config("backend.local", 8082u16, hosts_cfg, "", 53u16) catch |_| {
        assert(false)
        return
    }
    assert((Vec.len(resolved_hp) == 2usize) and (net.SocketAddr.port(in resolved_hp[0usize]) == 8082u16))
    let resolved = net.resolve_socket_addrs_with_config("backend.local:8080", hosts_cfg, "", 53u16) catch |_| {
        assert(false)
        return
    }
    assert(Vec.len(resolved) == 2usize)

    // 2. TcpStream composing directly with http.write_request, http.write_response, BufStreamReader, and timeouts.
    var lis = net.TcpListener.bind_addr(net.SocketAddr.V4(net.SocketAddrV4.localhost(0u16))) catch |_| {
        assert(false)
        return
    }
    let laddr = net.TcpListener.local_addr_any(in lis) catch |_| {
        assert(false)
        let _ = net.TcpListener.close(inout lis)
        return
    }
    var cli = net.TcpStream.connect_addr(laddr) catch |_| {
        assert(false)
        let _ = net.TcpListener.close(inout lis)
        return
    }
    let (srv0, peer) = net.TcpListener.accept_addr(in lis) catch |_| {
        assert(false)
        let _ = net.TcpStream.close(inout cli)
        let _ = net.TcpListener.close(inout lis)
        return
    }
    var srv = srv0
    assert(net.SocketAddr.port(in peer) > 0u16)
    net.TcpStream.set_nodelay(in cli, true) catch |_| { assert(false) }
    net.TcpStream.set_keepalive(in cli, true) catch |_| { assert(false) }
    assert(net.TcpStream.nodelay(in cli) catch |_| {
        assert(false)
        false
    })

    // Verify read timeout returns IoError.WouldBlock before sending data.
    net.TcpStream.set_read_timeout_ms(in srv, 30u64) catch |_| { assert(false) }
    var probe = SmallNetBuf.{ ..zeroed }
    var psub = Slice.sub(Slice.as_mut(inout probe.bytes), 0usize, 4usize)
    var saw_tcp_to = false
    let _ = (stream.read_exact(inout srv, inout psub) catch |e| {
        saw_tcp_to = stream.IoError.eq(in e, in stream.IoError.WouldBlock)
    })
    assert(saw_tcp_to)
    net.TcpStream.set_read_timeout_ms(in srv, 0u64) catch |_| { assert(false) }

    // Write an HTTP/1.1 request directly into TcpStream via http.write_request and read it via BufStreamReader.
    var hdrs = Vec.[http.Header].new()
    http.set_header(inout hdrs, "Host", "backend.local") catch |_| { assert(false) }
    var body = Vec.[u8].new()
    Vec.extend_from_slice(inout body, "hello-tcp-http")
    let req = http.Request.{
        method: String.from_str("POST"),
        target: String.from_str("/submit"),
        version: String.from_str("HTTP/1.1"),
        headers: move hdrs,
        body: move body,
        trailers: Vec.[http.Header].new(),
    }
    http.write_request(inout cli, in req) catch |_| { assert(false) }
    net.TcpStream.shutdown(in cli, net.Shutdown.Write) catch |_| { assert(false) }

    var req_raw = Vec.[u8].new()
    var br = stream.BufStreamReader.[net.TcpStream].with_capacity(move srv, 32usize)
    let got_req = stream.read_to_end(inout br, inout req_raw) catch |_| {
        assert(false)
        0usize
    }
    assert(got_req > 0usize)
    let parsed_req = http.Request.parse(Vec.as_slice(req_raw)) catch |_| {
        assert(false)
        var srv_err = stream.BufStreamReader.[net.TcpStream].into_inner(move br)
        let _ = net.TcpStream.close(inout srv_err)
        let _ = net.TcpStream.close(inout cli)
        let _ = net.TcpListener.close(inout lis)
        return
    }
    assert(String.as_str(parsed_req.target) == "/submit")
    assert(Vec.as_slice(parsed_req.body) == "hello-tcp-http")

    // Write an HTTP/1.1 response back via BufStreamWriter[TcpStream] and http.write_response.
    var srv_back = stream.BufStreamReader.[net.TcpStream].into_inner(move br)
    var bw = stream.BufStreamWriter.[net.TcpStream].with_capacity(move srv_back, 32usize)
    var resp_body = Vec.[u8].new()
    Vec.extend_from_slice(inout resp_body, "ok")
    let resp = http.Response.{
        version: String.from_str("HTTP/1.1"),
        status: 200u16,
        reason: String.from_str("OK"),
        headers: Vec.[http.Header].new(),
        body: move resp_body,
        trailers: Vec.[http.Header].new(),
    }
    http.write_response(inout bw, in resp) catch |_| { assert(false) }
    var srv_done = stream.BufStreamWriter.[net.TcpStream].into_inner(move bw) catch |_| {
        assert(false)
        net.TcpStream.{ fd: -1 }
    }
    net.TcpStream.shutdown(in srv_done, net.Shutdown.Write) catch |_| { assert(false) }

    var resp_cur = stream.Cursor.new()
    let copied = stream.copy(inout cli, inout resp_cur) catch |_| {
        assert(false)
        0u64
    }
    assert(copied > 0u64)
    let parsed_resp = http.Response.parse(stream.Cursor.as_slice(in resp_cur)) catch |_| {
        assert(false)
        let _ = net.TcpStream.close(inout srv_done)
        let _ = net.TcpStream.close(inout cli)
        let _ = net.TcpListener.close(inout lis)
        return
    }
    assert((parsed_resp.status == 200u16) and (Vec.as_slice(parsed_resp.body) == "ok"))
    assert(net.TcpStream.close(inout srv_done) == 0)
    assert(net.TcpStream.close(inout cli) == 0)
    assert(net.TcpListener.close(inout lis) == 0)

    // 3. UnixListener and UnixStream pair with stream traits, timeout, and shutdown.
    let (ua0, ub0) = net.UnixStream.pair() catch |_| {
        assert(false)
        return
    }
    var ua = ua0
    var ub = ub0
    net.UnixStream.set_read_timeout_ms(in ub, 30u64) catch |_| { assert(false) }
    var ux_probe = SmallNetBuf.{ ..zeroed }
    var ux_psub = Slice.sub(Slice.as_mut(inout ux_probe.bytes), 0usize, 4usize)
    var saw_ux_to = false
    let _ = (stream.read_exact(inout ub, inout ux_psub) catch |e| {
        saw_ux_to = stream.IoError.eq(in e, in stream.IoError.WouldBlock)
    })
    assert(saw_ux_to)
    net.UnixStream.set_read_timeout_ms(in ub, 0u64) catch |_| { assert(false) }

    stream.write_str(inout ua, "unix-stream-ok") catch |_| { assert(false) }
    net.UnixStream.shutdown(in ua, net.Shutdown.Write) catch |_| { assert(false) }
    var ux_out = String.new()
    let ux_n = stream.read_to_string(inout ub, inout ux_out) catch |_| {
        assert(false)
        0usize
    }
    assert((ux_n == 14usize) and (String.as_str(ux_out) == "unix-stream-ok"))
    assert(net.UnixStream.close(inout ua) == 0)
    assert(net.UnixStream.close(inout ub) == 0)

    let ux_dir = make_e2e_sock_dir()
    let ux_path = String.fmt("{}/e2e.sock", String.as_str(ux_dir))
    var ulis = net.UnixListener.bind(String.as_str(ux_path)) catch |_| {
        assert(false)
        net.UnixListener.{ fd: -1 }
    }
    var ucli = net.UnixStream.connect(String.as_str(ux_path)) catch |_| {
        assert(false)
        net.UnixStream.{ fd: -1 }
    }
    var usrv = net.UnixListener.accept(in ulis) catch |_| {
        assert(false)
        net.UnixStream.{ fd: -1 }
    }
    stream.write_str(inout ucli, "ul-e2e") catch |_| { assert(false) }
    net.UnixStream.shutdown(in ucli, net.Shutdown.Write) catch |_| { assert(false) }
    var ul_out = String.new()
    let ul_n = stream.read_to_string(inout usrv, inout ul_out) catch |_| {
        assert(false)
        0usize
    }
    assert((ul_n == 6usize) and (String.as_str(ul_out) == "ul-e2e"))
    assert(net.UnixStream.close(inout ucli) == 0)
    assert(net.UnixStream.close(inout usrv) == 0)
    assert(net.UnixListener.close(inout ulis) == 0)
    assert(linux.unlinkat(linux.AT_FDCWD, String.as_str(ux_path), 0) == 0)
    assert(linux.unlinkat(linux.AT_FDCWD, String.as_str(ux_dir), linux.AT_REMOVEDIR) == 0)

    // 4. Connected UDP and silent-UDP resolver timeout check.
    var u1 = net.UdpSocket.bind_addr(net.SocketAddr.V4(net.SocketAddrV4.localhost(0u16))) catch |_| {
        assert(false)
        return
    }
    var u2 = net.UdpSocket.bind_addr(net.SocketAddr.V4(net.SocketAddrV4.localhost(0u16))) catch |_| {
        assert(false)
        let _ = net.UdpSocket.close(inout u1)
        return
    }
    let u2_addr = net.UdpSocket.local_addr_any(in u2) catch |_| {
        assert(false)
        net.SocketAddr.V4(net.SocketAddrV4.localhost(0u16))
    }
    net.UdpSocket.connect_addr(in u1, u2_addr) catch |_| { assert(false) }
    assert((net.UdpSocket.send(in u1, "ping-u") catch |_| {
        assert(false)
        0usize
    }) == 6usize)
    var ub2 = SmallNetBuf.{ ..zeroed }
    var us2 = Slice.as_mut(inout ub2.bytes)
    let (un, _) = net.UdpSocket.recv_from_addr(in u2, inout us2) catch |_| {
        assert(false)
        (0usize, u2_addr)
    }
    assert((un == 6usize) and (Slice.sub(Slice.as_view(ub2.bytes), 0usize, 6usize) == "ping-u"))

    let silent_port = net.SocketAddr.port(in u2_addr)
    var saw_dns_to = false
    let _ = net.resolve_host_with_timeout_ms("no-reply.invalid", "", "nameserver 127.0.0.1\noptions attempts:1\n", silent_port, 35u64) catch |e| {
        saw_dns_to = net.ResolveError.eq(in e, in net.ResolveError.Timeout)
        Vec.[net.IpAddr].new()
    }
    assert(saw_dns_to)
    assert(net.UdpSocket.close(inout u1) == 0)
    assert(net.UdpSocket.close(inout u2) == 0)

    // 5. Optional IPv6 loopback live TCP + UDP check (skips only if kernel disables IPv6).
    var v6_off = false
    var lis6 = net.TcpListener.bind_addr(net.SocketAddr.V6(net.SocketAddrV6.localhost(0u16))) catch |e| {
        if (e == linux.EAFNOSUPPORT) or (e == linux.EADDRNOTAVAIL) {
            v6_off = true
        } else {
            assert(false)
        }
        net.TcpListener.{ fd: -1 }
    }
    if !v6_off {
        let la6 = net.TcpListener.local_addr_any(in lis6) catch |_| {
            assert(false)
            net.SocketAddr.V6(net.SocketAddrV6.localhost(0u16))
        }
        var c6 = net.TcpStream.connect_addr(la6) catch |_| {
            assert(false)
            net.TcpStream.{ fd: -1 }
        }
        let (s6_0, p6) = net.TcpListener.accept_addr(in lis6) catch |_| {
            assert(false)
            (net.TcpStream.{ fd: -1 }, la6)
        }
        var s6 = s6_0
        assert(net.IpAddr.is_ipv6(in net.SocketAddr.ip(in p6)))
        stream.write_str(inout c6, "v6-stream") catch |_| { assert(false) }
        net.TcpStream.shutdown(in c6, net.Shutdown.Write) catch |_| { assert(false) }
        var v6_out = String.new()
        let v6_n = stream.read_to_string(inout s6, inout v6_out) catch |_| {
            assert(false)
            0usize
        }
        assert((v6_n == 9usize) and (String.as_str(v6_out) == "v6-stream"))
        assert(net.TcpStream.close(inout c6) == 0)
        assert(net.TcpStream.close(inout s6) == 0)
        assert(net.TcpListener.close(inout lis6) == 0)

        var u6a = net.UdpSocket.bind_addr(net.SocketAddr.V6(net.SocketAddrV6.localhost(0u16))) catch |_| {
            assert(false)
            net.UdpSocket.{ fd: -1 }
        }
        var u6b = net.UdpSocket.bind_addr(net.SocketAddr.V6(net.SocketAddrV6.localhost(0u16))) catch |_| {
            assert(false)
            net.UdpSocket.{ fd: -1 }
        }
        let u6b_addr = net.UdpSocket.local_addr_any(in u6b) catch |_| {
            assert(false)
            net.SocketAddr.V6(net.SocketAddrV6.localhost(0u16))
        }
        assert((net.UdpSocket.send_to_addr(in u6a, "v6-udp", u6b_addr) catch |_| {
            assert(false)
            0usize
        }) == 6usize)
        var u6buf = SmallNetBuf.{ ..zeroed }
        var u6s = Slice.as_mut(inout u6buf.bytes)
        let (u6n, u6src) = net.UdpSocket.recv_from_addr(in u6b, inout u6s) catch |_| {
            assert(false)
            (0usize, u6b_addr)
        }
        assert((u6n == 6usize) and net.IpAddr.is_ipv6(in net.SocketAddr.ip(in u6src)))
        assert(Slice.sub(Slice.as_view(u6buf.bytes), 0usize, 6usize) == "v6-udp")
        assert(net.UdpSocket.close(inout u6a) == 0)
        assert(net.UdpSocket.close(inout u6b) == 0)
    }

    io.println("dual stack sockets streams resolve ok")
}
)stria";

constexpr std::string_view kHttpWsUrlClientMainSrc = R"stria(
module main

import std/compress/gzip as gzip
import std/compress/zstd as zstd
import std/crypto/ed25519 as ed25519
import std/crypto/tls13 as tls13
import std/crypto/x509 as x509
import std/http as http
import std/http/client as http_client
import std/http/url as url
import std/io/stream as stream
import std/net/addr as addr
import std/net/tcp as tcp
import std/net/ws as ws
import std/os/linux as linux
import std/rand/csprng as csprng
import std/time/civil as civil

struct E2eWsMemStream {
    rx: Vec[u8],
    rx_pos: usize,
    tx: Vec[u8],
}

impl E2eWsMemStream {
    fn from_rx(data: view [u8]) -> Self needs Alloc {
        var rx = Vec.[u8].with_capacity(Slice.len(data))
        if Slice.len(data) > 0usize {
            Vec.extend_from_slice(inout rx, data)
        }
        Self.{
            rx: move rx,
            rx_pos: 0usize,
            tx: Vec.[u8].new(),
        }
    }

    fn take_tx(inout self: Self) -> Vec[u8] needs Alloc {
        var out = Vec.[u8].with_capacity(Vec.len(self.tx))
        if !Vec.is_empty(self.tx) {
            Vec.extend_from_slice(inout out, Vec.as_slice(self.tx))
            Vec.clear(inout self.tx)
        }
        move out
    }
}

impl stream.Read for E2eWsMemStream {
    fn read(inout self: Self, inout dst: view mut [u8]) -> usize fails stream.IoError {
        let avail = Vec.len(self.rx) - self.rx_pos
        if avail == 0usize {
            return 0usize
        }
        let want = Slice.len(dst)
        let take = if avail < want { avail } else { want }
        for i in 0usize..take {
            dst[i] = self.rx[self.rx_pos + i]
        }
        self.rx_pos = self.rx_pos + take
        take
    }
}

impl stream.Write for E2eWsMemStream {
    fn write(inout self: Self, src: view [u8]) -> usize needs Alloc fails stream.IoError {
        Vec.extend_from_slice(inout self.tx, src)
        Slice.len(src)
    }

    fn flush(inout self: Self) needs Alloc fails stream.IoError {}
}

fn fill_seed(tag: u8) -> [u8; 32] {
    var out: [u8; 32] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    for i in 0usize..32usize {
        out[i] = tag +% u8.trunc((i * 5usize) + 11usize)
    }
    out
}

fn empty_http_req() -> http.Request {
    http.Request.{
        method: String.new(),
        target: String.new(),
        version: String.new(),
        headers: Vec.[http.Header].new(),
        body: Vec.[u8].new(),
        trailers: Vec.[http.Header].new(),
    }
}

fn empty_http_resp() -> http.Response {
    http.Response.{
        version: String.new(),
        status: 0u16,
        reason: String.new(),
        headers: Vec.[http.Header].new(),
        body: Vec.[u8].new(),
        trailers: Vec.[http.Header].new(),
    }
}

fn test_url_builder_and_helpers() needs Alloc {
    var b = url.UrlBuilder.new("https")
    url.UrlBuilder.set_host(inout b, "2001:db8::1")
    url.UrlBuilder.set_port(inout b, 8443u16)
    url.UrlBuilder.push_path_segment(inout b, "api")
    url.UrlBuilder.push_path_segment(inout b, "v1")
    url.UrlBuilder.append_query_param(inout b, "tag", "alpha")
    url.UrlBuilder.append_query_param(inout b, "tag", "beta one")
    url.UrlBuilder.set_fragment(inout b, "top")
    let u = url.UrlBuilder.build(in b) catch |_| {
        assert(false)
        return
    }
    assert(url.Url.is_special_scheme(in u))
    assert(url.Url.host_unbracketed(in u) == "2001:db8::1")
    let o1 = url.Url.origin(in u)
    assert(String.as_str(o1) == "https://[2001:db8::1]:8443")
    match url.Url.query_get(in u, "tag") {
        .Some(v) => assert(v == "alpha"),
        .None => assert(false),
    }
    let all_tags = url.Url.query_get_all(in u, "tag") catch |_| {
        assert(false)
        Vec.[String].new()
    }
    assert(Vec.len(all_tags) == 2usize)
    assert(String.as_str(all_tags[0usize]) == "alpha")
    assert(String.as_str(all_tags[1usize]) == "beta one")

    var b2 = url.UrlBuilder.from_url(in u)
    url.UrlBuilder.set_host(inout b2, "example.com")
    url.UrlBuilder.clear_port(inout b2)
    url.UrlBuilder.clear_query(inout b2)
    url.UrlBuilder.clear_fragment(inout b2)
    let u2 = url.UrlBuilder.build(in b2) catch |_| {
        assert(false)
        return
    }
    let o2 = url.Url.origin(in u2)
    assert(String.as_str(o2) == "https://example.com")

    let opaque = url.Url.parse("data:text/plain,hello") catch |_| {
        assert(false)
        return
    }
    assert(!url.Url.is_special_scheme(in opaque))
    let o3 = url.Url.origin(in opaque)
    assert(String.as_str(o3) == "null")

    let fu = url.Url.from_file_path("/tmp/a b/c.txt") catch |_| {
        assert(false)
        return
    }
    let fp = url.Url.to_file_path(in fu) catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(fp) == "/tmp/a b/c.txt")

    var saw_rel_err = false
    let _ = url.Url.from_file_path("rel/file.txt") catch |e| {
        saw_rel_err = url.UrlError.eq(in e, in url.UrlError.InvalidPath)
        url.UrlBuilder.build(in b2) catch |_| {
            assert(false)
            return
        }
    }
    assert(saw_rel_err)

    // Regression: push_path_segment encodes "..", username rejects ":", and to_file_path rejects %2F/query/fragment.
    var seg_b = url.UrlBuilder.new("https")
    url.UrlBuilder.set_host(inout seg_b, "example.com")
    url.UrlBuilder.push_path_segment(inout seg_b, "files")
    url.UrlBuilder.push_path_segment(inout seg_b, "..")
    let seg_u = url.UrlBuilder.build(in seg_b) catch |_| {
        assert(false)
        return
    }
    assert(String.as_str(seg_u.path) == "/files/%2E%2E")

    var bad_u = url.UrlBuilder.new("https")
    url.UrlBuilder.set_host(inout bad_u, "example.com")
    url.UrlBuilder.set_username(inout bad_u, "a:b")
    var saw_colon_user = false
    let _ = url.UrlBuilder.build(in bad_u) catch |e| {
        saw_colon_user = url.UrlError.eq(in e, in url.UrlError.InvalidInput)
        url.UrlBuilder.build(in b2) catch |_| {
            assert(false)
            return
        }
    }
    assert(saw_colon_user)

    let fp_enc = url.Url.parse("file:///tmp/a%2Fb") catch |_| {
        assert(false)
        return
    }
    var saw_enc_slash = false
    let _ = url.Url.to_file_path(in fp_enc) catch |e| {
        saw_enc_slash = url.UrlError.eq(in e, in url.UrlError.InvalidPath)
        String.new()
    }
    assert(saw_enc_slash)
}

fn test_ws_in_memory_and_protocol_rejections() needs Alloc {
    let cli_protos: [Str; 2] = ["chat", "json"]
    let srv_protos: [Str; 1] = ["json"]
    let key: Str = "dGhlIHNhbXBsZSBub25jZQ=="
    let req_wire = ws.build_handshake_request_with_protocols("echo.test", "/ws", key, Slice.as_view(cli_protos)) catch |_| {
        assert(false)
        return
    }
    var srv_conn = ws.WsConn.[E2eWsMemStream].server_handshake_with_rng(
        E2eWsMemStream.from_rx(String.as_str(req_wire)),
        Slice.as_view(srv_protos),
        ws.WsConfig.default(),
        csprng.Csprng.from_seed(fill_seed(0x11u8)),
    ) catch |_| {
        assert(false)
        return
    }
    assert(ws.WsConn.[E2eWsMemStream].negotiated_protocol(in srv_conn) == "json")
    var srv_io = ws.WsConn.[E2eWsMemStream].into_inner(move srv_conn)
    let resp_wire = E2eWsMemStream.take_tx(inout srv_io)
    assert(ws.verify_handshake_response(Vec.as_slice(resp_wire), key))

    // Unmasked client frame rejected by server with InvalidMask.
    let unmasked_cli = ws.Frame.text("bad-client", false, [0u8, 0u8, 0u8, 0u8])
    let wire_unmasked = ws.Frame.encode(in unmasked_cli) catch |_| {
        assert(false)
        return
    }
    var srv_strict = ws.WsConn.[E2eWsMemStream].from_stream(
        E2eWsMemStream.from_rx(Vec.as_slice(wire_unmasked)),
        false,
        csprng.Csprng.from_seed(fill_seed(0x12u8)),
        ws.WsConfig.default(),
    )
    var saw_unmasked = false
    let _ = ws.WsConn.[E2eWsMemStream].recv_message(inout srv_strict) catch |e| {
        saw_unmasked = ws.WsError.eq(in e, in ws.WsError.InvalidMask)
        ws.Message.Ping(Vec.[u8].new())
    }
    assert(saw_unmasked and ws.WsConn.[E2eWsMemStream].is_failed(in srv_strict))

    // Masked server frame rejected by client with InvalidMask.
    let masked_srv = ws.Frame.text("bad-server", true, [1u8, 2u8, 3u8, 4u8])
    let wire_masked = ws.Frame.encode(in masked_srv) catch |_| {
        assert(false)
        return
    }
    var cli_strict = ws.WsConn.[E2eWsMemStream].from_stream(
        E2eWsMemStream.from_rx(Vec.as_slice(wire_masked)),
        true,
        csprng.Csprng.from_seed(fill_seed(0x13u8)),
        ws.WsConfig.default(),
    )
    var saw_masked = false
    let _ = ws.WsConn.[E2eWsMemStream].recv_message(inout cli_strict) catch |e| {
        saw_masked = ws.WsError.eq(in e, in ws.WsError.InvalidMask)
        ws.Message.Ping(Vec.[u8].new())
    }
    assert(saw_masked and ws.WsConn.[E2eWsMemStream].is_failed(in cli_strict))

    // Interleaved data frame inside fragmentation rejected with ProtocolError.
    var inter = Vec.[u8].new()
    var p1 = Vec.[u8].new()
    Vec.extend_from_slice(inout p1, "one")
    let f1 = ws.Frame.{ fin: false, opcode: ws.OP_TEXT, masked: false, mask_key: [0u8, 0u8, 0u8, 0u8], payload: move p1 }
    let w1 = ws.Frame.encode(in f1) catch |_| Vec.[u8].new()
    var p2 = Vec.[u8].new()
    Vec.extend_from_slice(inout p2, "two")
    let f2 = ws.Frame.{ fin: true, opcode: ws.OP_TEXT, masked: false, mask_key: [0u8, 0u8, 0u8, 0u8], payload: move p2 }
    let w2 = ws.Frame.encode(in f2) catch |_| Vec.[u8].new()
    Vec.extend_from_slice(inout inter, Vec.as_slice(w1))
    Vec.extend_from_slice(inout inter, Vec.as_slice(w2))
    var cli_inter = ws.WsConn.[E2eWsMemStream].from_stream(
        E2eWsMemStream.from_rx(Vec.as_slice(inter)),
        true,
        csprng.Csprng.from_seed(fill_seed(0x14u8)),
        ws.WsConfig.default(),
    )
    var saw_inter = false
    let _ = ws.WsConn.[E2eWsMemStream].recv_message(inout cli_inter) catch |e| {
        saw_inter = ws.WsError.eq(in e, in ws.WsError.ProtocolError)
        ws.Message.Ping(Vec.[u8].new())
    }
    assert(saw_inter)

    // Unsolicited Sec-WebSocket-Extensions rejected.
    let ext_resp: Str = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
    assert(!ws.verify_handshake_response(ext_resp, key))

    // max_message_size < max_frame_size rejects oversized header before buffering payload.
    var cap_cfg = ws.WsConfig.default()
    cap_cfg.max_frame_size = 65536usize
    cap_cfg.max_message_size = 8usize
    let huge_hdr: [u8; 4] = [0x82u8, 126u8, 0x27u8, 0x10u8]
    var cli_cap = ws.WsConn.[E2eWsMemStream].from_stream(
        E2eWsMemStream.from_rx(Slice.as_view(huge_hdr)),
        true,
        csprng.Csprng.from_seed(fill_seed(0x15u8)),
        cap_cfg,
    )
    var saw_cap = false
    let _ = ws.WsConn.[E2eWsMemStream].recv_message(inout cli_cap) catch |e| {
        saw_cap = ws.WsError.eq(in e, in ws.WsError.MessageTooLarge)
        ws.Message.Ping(Vec.[u8].new())
    }
    assert(saw_cap)
}

fn set_child_stream_timeouts(in s: tcp.TcpStream) {
    tcp.TcpStream.set_read_timeout_ms(in s, 5000u64) catch |_| { assert(false) }
    tcp.TcpStream.set_write_timeout_ms(in s, 5000u64) catch |_| { assert(false) }
}

fn run_child_servers(
    in leaf_der: Vec[u8],
    srv_seed: [u8; 32],
    port2: u16,
    wss_lis_in: tcp.TcpListener,
    http_lis1_in: tcp.TcpListener,
    http_lis2_in: tcp.TcpListener,
    https_lis_in: tcp.TcpListener,
) -> i32 needs Alloc {
    var wss_lis = wss_lis_in
    var http_lis1 = http_lis1_in
    var http_lis2 = http_lis2_in
    var https_lis = https_lis_in
    // Bound every child listener so a parent failure cannot leave an orphaned child hanging test pipes.
    tcp.TcpListener.set_read_timeout_ms(in wss_lis, 5000u64) catch |_| { assert(false) }
    tcp.TcpListener.set_read_timeout_ms(in http_lis1, 5000u64) catch |_| { assert(false) }
    tcp.TcpListener.set_read_timeout_ms(in http_lis2, 5000u64) catch |_| { assert(false) }
    tcp.TcpListener.set_read_timeout_ms(in https_lis, 5000u64) catch |_| { assert(false) }
    var leaf_copy = Vec.[u8].with_capacity(Vec.len(leaf_der))
    Vec.extend_from_slice(inout leaf_copy, Vec.as_slice(leaf_der))
    var tls_srv_cfg = tls13.ServerConfig.new(move leaf_copy, tls13.ServerPrivateKey.Ed25519(srv_seed))
    var srv_rng = csprng.Csprng.from_seed(fill_seed(0xC3u8))

    // A. Real loopback wss:// server over tls13.TlsStream[tcp.TcpStream] using leak-free handshakes.
    let (wss_raw0, _) = tcp.TcpListener.accept(in wss_lis) catch |_| {
        assert(false)
        return 1
    }
    var wss_raw = wss_raw0
    set_child_stream_timeouts(in wss_raw)
    let wss_sess = tls13.perform_server_handshake(inout wss_raw, in tls_srv_cfg, inout srv_rng) catch |_| {
        let _ = tcp.TcpStream.close(inout wss_raw)
        assert(false)
        return 2
    }
    var wss_tls = tls13.TlsStream.[tcp.TcpStream].from_session(move wss_raw, move wss_sess)
    let wss_protos: [Str; 1] = ["proto-v1"]
    let wss_hs = ws.perform_server_handshake(inout wss_tls, Slice.as_view(wss_protos)) catch |_| {
        var tcp_err = tls13.TlsStream.[tcp.TcpStream].into_inner(move wss_tls)
        let _ = tcp.TcpStream.close(inout tcp_err)
        assert(false)
        return 3
    }
    var wss_srv = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].from_handshaked_stream_os(
        move wss_tls,
        move wss_hs,
        ws.WsConfig.default(),
    ) catch |_| {
        assert(false)
        return 3
    }
    assert(ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].negotiated_protocol(in wss_srv) == "proto-v1")

    let wm1 = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].recv_message(inout wss_srv) catch |_| {
        assert(false)
        return 4
    }
    match wm1 {
        .Text(s) => assert(String.as_str(s) == "fragmented-wss-payload"),
        _ => assert(false),
    }
    let wm2 = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].recv_message(inout wss_srv) catch |_| {
        assert(false)
        return 5
    }
    match wm2 {
        .Binary(b) => assert(Vec.as_slice(b) == "bin-wss"),
        _ => assert(false),
    }
    // Client sends Ping then Close. recv_message echoes Pong automatically and returns Close.
    ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].send_fragmented_text(inout wss_srv, "wss-server-reply", 5usize) catch |_| {
        assert(false)
        return 6
    }
    let wm3 = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].recv_message(inout wss_srv) catch |_| {
        assert(false)
        return 7
    }
    match wm3 {
        .Close(code, reason) => assert((code == ws.CLOSE_NORMAL) and (String.as_str(reason) == "done")),
        _ => assert(false),
    }
    var wss_tls_back = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].into_inner(move wss_srv)
    let _ = (tls13.TlsStream.[tcp.TcpStream].close_notify(inout wss_tls_back) catch |_| {})
    var wss_tcp_back = tls13.TlsStream.[tcp.TcpStream].into_inner(move wss_tls_back)
    let _ = tcp.TcpStream.close(inout wss_tcp_back)
    let _ = tcp.TcpListener.close(inout wss_lis)

    // B. Loopback HTTP/1.1 server 1: keep-alive CookieJar + gzip + zstd.
    let (hc1_0, _) = tcp.TcpListener.accept(in http_lis1) catch |_| {
        assert(false)
        return 10
    }
    var hc1 = hc1_0
    set_child_stream_timeouts(in hc1)
    var hbuf1 = Vec.[u8].new()
    let hr1 = http.read_request_buffered(inout hc1, inout hbuf1, 4096usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    assert((String.as_str(hr1.method) == "GET") and (String.as_str(hr1.target) == "/cookie-gzip"))
    var hh1 = Vec.[http.Header].new()
    http.add_header(inout hh1, "Set-Cookie", "sid=e2e42; Path=/") catch |_| { assert(false) }
    http.set_header(inout hh1, "Content-Encoding", "gzip") catch |_| { assert(false) }
    let gz1 = gzip.compress("hello-gzip-cookie")
    http.write_response(inout hc1, in http.Response.{
        version: String.from_str("HTTP/1.1"),
        status: http.STATUS_OK,
        reason: String.from_str("OK"),
        headers: move hh1,
        body: move gz1,
        trailers: Vec.[http.Header].new(),
    }) catch |_| { assert(false) }

    let hr2 = http.read_request_buffered(inout hc1, inout hbuf1, 4096usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    assert((String.as_str(hr2.method) == "POST") and (String.as_str(hr2.target) == "/zstd-echo"))
    assert(Vec.as_slice(hr2.body) == "post-payload")
    match http.get_header(in hr2.headers, "Cookie") {
        .Some(cv) => assert(cv == "sid=e2e42"),
        .None => assert(false),
    }
    var hh2 = Vec.[http.Header].new()
    http.set_header(inout hh2, "Content-Encoding", "zstd") catch |_| { assert(false) }
    http.set_header(inout hh2, "Connection", "close") catch |_| { assert(false) }
    let zs2 = zstd.compress_with_checksum("zstd-echo-ok")
    http.write_response(inout hc1, in http.Response.{
        version: String.from_str("HTTP/1.1"),
        status: http.STATUS_OK,
        reason: String.from_str("OK"),
        headers: move hh2,
        body: move zs2,
        trailers: Vec.[http.Header].new(),
    }) catch |_| { assert(false) }
    let _ = tcp.TcpStream.close(inout hc1)

    // C. Cross-origin 302 redirect from port1 -> port2 stripping Authorization and Cookie.
    let (hc2_0, _) = tcp.TcpListener.accept(in http_lis1) catch |_| {
        assert(false)
        return 11
    }
    var hc2 = hc2_0
    set_child_stream_timeouts(in hc2)
    let hr3 = http.read_request(inout hc2, 4096usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    assert((String.as_str(hr3.method) == "POST") and (Vec.as_slice(hr3.body) == "secret-body"))
    match http.get_header(in hr3.headers, "Authorization") {
        .Some(av) => assert(av == "Bearer secret-tok"),
        .None => assert(false),
    }
    match http.get_header(in hr3.headers, "Cookie") {
        .Some(cv) => assert(cv == "manual=1"),
        .None => assert(false),
    }
    var hh3 = Vec.[http.Header].new()
    let loc_s = String.fmt("http://127.0.0.1:{}/landed", u64.from(port2))
    http.set_header(inout hh3, "Location", String.as_str(loc_s)) catch |_| { assert(false) }
    http.set_header(inout hh3, "Connection", "close") catch |_| { assert(false) }
    http.write_response(inout hc2, in http.Response.{
        version: String.from_str("HTTP/1.1"),
        status: http.STATUS_FOUND,
        reason: String.from_str("Found"),
        headers: move hh3,
        body: Vec.[u8].new(),
        trailers: Vec.[http.Header].new(),
    }) catch |_| { assert(false) }
    let _ = tcp.TcpStream.close(inout hc2)

    let (hc_dest_0, _) = tcp.TcpListener.accept(in http_lis2) catch |_| {
        assert(false)
        return 12
    }
    var hc_dest = hc_dest_0
    set_child_stream_timeouts(in hc_dest)
    let hr_dest = http.read_request(inout hc_dest, 4096usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    assert((String.as_str(hr_dest.method) == "GET") and (String.as_str(hr_dest.target) == "/landed") and Vec.is_empty(hr_dest.body))
    match http.get_header(in hr_dest.headers, "Authorization") {
        .Some(_) => assert(false),
        .None => {},
    }
    match http.get_header(in hr_dest.headers, "Cookie") {
        .Some(_) => assert(false),
        .None => {},
    }
    var hh_dest = Vec.[http.Header].new()
    http.set_header(inout hh_dest, "Connection", "close") catch |_| { assert(false) }
    var hb_dest = Vec.[u8].new()
    Vec.extend_from_slice(inout hb_dest, "redirect-clean")
    http.write_response(inout hc_dest, in http.Response.{
        version: String.from_str("HTTP/1.1"),
        status: http.STATUS_OK,
        reason: String.from_str("OK"),
        headers: move hh_dest,
        body: move hb_dest,
        trailers: Vec.[http.Header].new(),
    }) catch |_| { assert(false) }
    let _ = tcp.TcpStream.close(inout hc_dest)
    let _ = tcp.TcpListener.close(inout http_lis2)

    // D. Gzip decompression-bomb response (4096 bytes compressed to tiny body).
    let (hc_bomb_0, _) = tcp.TcpListener.accept(in http_lis1) catch |_| {
        assert(false)
        return 13
    }
    var hc_bomb = hc_bomb_0
    set_child_stream_timeouts(in hc_bomb)
    let hr_bomb = http.read_request(inout hc_bomb, 4096usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    assert(String.as_str(hr_bomb.target) == "/bomb")
    var big_plain = Vec.[u8].with_capacity(4096usize)
    for _ in 0usize..4096usize {
        Vec.push(inout big_plain, 'Z')
    }
    let bomb_gz = gzip.compress(Vec.as_slice(big_plain))
    var hh_bomb = Vec.[http.Header].new()
    http.set_header(inout hh_bomb, "Content-Encoding", "gzip") catch |_| { assert(false) }
    http.set_header(inout hh_bomb, "Connection", "close") catch |_| { assert(false) }
    http.write_response(inout hc_bomb, in http.Response.{
        version: String.from_str("HTTP/1.1"),
        status: http.STATUS_OK,
        reason: String.from_str("OK"),
        headers: move hh_bomb,
        body: move bomb_gz,
        trailers: Vec.[http.Header].new(),
    }) catch |_| { assert(false) }
    let _ = tcp.TcpStream.close(inout hc_bomb)
    let _ = tcp.TcpListener.close(inout http_lis1)

    // E. Real loopback HTTPS/TLS 1.3 server: relative same-origin redirect over keep-alive TLS + gzip, then untrusted rejection.
    let (tls_raw1_0, _) = tcp.TcpListener.accept(in https_lis) catch |_| {
        assert(false)
        return 14
    }
    var tls_raw1 = tls_raw1_0
    set_child_stream_timeouts(in tls_raw1)
    let ts1_sess = tls13.perform_server_handshake(inout tls_raw1, in tls_srv_cfg, inout srv_rng) catch |_| {
        let _ = tcp.TcpStream.close(inout tls_raw1)
        assert(false)
        return 15
    }
    var ts1 = tls13.TlsStream.[tcp.TcpStream].from_session(move tls_raw1, move ts1_sess)
    var tbuf1 = Vec.[u8].new()
    let tr1 = http.read_request_buffered(inout ts1, inout tbuf1, 4096usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    assert((String.as_str(tr1.method) == "GET") and (String.as_str(tr1.target) == "/tls-home"))
    var th1 = Vec.[http.Header].new()
    http.set_header(inout th1, "Location", "/tls-final") catch |_| { assert(false) }
    http.write_response(inout ts1, in http.Response.{
        version: String.from_str("HTTP/1.1"),
        status: http.STATUS_FOUND,
        reason: String.from_str("Found"),
        headers: move th1,
        body: Vec.[u8].new(),
        trailers: Vec.[http.Header].new(),
    }) catch |_| { assert(false) }

    let tr2 = http.read_request_buffered(inout ts1, inout tbuf1, 4096usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    assert((String.as_str(tr2.method) == "GET") and (String.as_str(tr2.target) == "/tls-final"))
    match http.get_header(in tr2.headers, "Authorization") {
        .Some(av) => assert(av == "Bearer keep-same-origin"),
        .None => assert(false),
    }
    var th2 = Vec.[http.Header].new()
    http.set_header(inout th2, "Content-Encoding", "gzip") catch |_| { assert(false) }
    http.set_header(inout th2, "Connection", "close") catch |_| { assert(false) }
    let tgz2 = gzip.compress("https-e2e-ok")
    http.write_response(inout ts1, in http.Response.{
        version: String.from_str("HTTP/1.1"),
        status: http.STATUS_OK,
        reason: String.from_str("OK"),
        headers: move th2,
        body: move tgz2,
        trailers: Vec.[http.Header].new(),
    }) catch |_| { assert(false) }
    let _ = (tls13.TlsStream.[tcp.TcpStream].close_notify(inout ts1) catch |_| {})
    var ts1_tcp = tls13.TlsStream.[tcp.TcpStream].into_inner(move ts1)
    let _ = tcp.TcpStream.close(inout ts1_tcp)

    // Untrusted client rejects cert during handshake.
    let (tls_raw2, _) = tcp.TcpListener.accept(in https_lis) catch |_| {
        assert(false)
        return 16
    }
    var raw2_m = tls_raw2
    set_child_stream_timeouts(in raw2_m)
    let _ = (tls13.perform_server_handshake(inout raw2_m, in tls_srv_cfg, inout srv_rng) catch |_| {
        let _ = tcp.TcpStream.close(inout raw2_m)
        let _ = tcp.TcpListener.close(inout https_lis)
        tls13.ServerConfig.zeroize_key(inout tls_srv_cfg)
        csprng.Csprng.zeroize(inout srv_rng)
        return 0
    })
    let _ = tcp.TcpStream.close(inout raw2_m)
    let _ = tcp.TcpListener.close(inout https_lis)
    tls13.ServerConfig.zeroize_key(inout tls_srv_cfg)
    csprng.Csprng.zeroize(inout srv_rng)
    0
}

fn test_loopback_wss_and_http_https() needs Alloc {
    let t_start = civil.DateTime.utc(
        civil.Date.new(2025, 1u8, 1u8) catch |_| civil.Date.default(),
        civil.Time.hms(0u8, 0u8, 0u8) catch |_| civil.Time.midnight(),
    ) catch |_| civil.DateTime.default()
    let t_end = civil.DateTime.utc(
        civil.Date.new(2030, 1u8, 1u8) catch |_| civil.Date.default(),
        civil.Time.hms(0u8, 0u8, 0u8) catch |_| civil.Time.midnight(),
    ) catch |_| civil.DateTime.default()
    let now_valid = civil.DateTime.to_unix_secs(
        civil.DateTime.utc(
            civil.Date.new(2026, 6u8, 15u8) catch |_| civil.Date.default(),
            civil.Time.hms(12u8, 0u8, 0u8) catch |_| civil.Time.midnight(),
        ) catch |_| civil.DateTime.default(),
    )

    let ca_seed = fill_seed(0xA1u8)
    let ca_pub = x509.PublicKey.Ed25519(ed25519.public_key(ca_seed))
    let ca_params = x509.CertParams.ca(1u64, "Stria E2E CA", "Stria E2E CA", t_start, t_end, true, 0u32)
    let ca_der = x509.build_certificate_ed25519(in ca_params, ca_pub, ca_seed) catch |_| {
        assert(false)
        return
    }

    let srv_seed = fill_seed(0xB2u8)
    let srv_pub = x509.PublicKey.Ed25519(ed25519.public_key(srv_seed))
    var leaf_params = x509.CertParams.leaf(2u64, "127.0.0.1", "Stria E2E CA", t_start, t_end)
    x509.CertParams.add_ip(inout leaf_params, addr.IpAddr.V4(addr.IPV4_LOCALHOST))
    let leaf_der = x509.build_certificate_ed25519(in leaf_params, srv_pub, ca_seed) catch |_| {
        assert(false)
        return
    }

    var wss_lis = tcp.TcpListener.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        assert(false)
        return
    }
    let wss_port = tcp.TcpListener.local_port(in wss_lis) catch |_| {
        assert(false)
        0u16
    }

    var http_lis1 = tcp.TcpListener.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        assert(false)
        return
    }
    let port1 = tcp.TcpListener.local_port(in http_lis1) catch |_| {
        assert(false)
        0u16
    }

    var http_lis2 = tcp.TcpListener.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        assert(false)
        return
    }
    let port2 = tcp.TcpListener.local_port(in http_lis2) catch |_| {
        assert(false)
        0u16
    }

    var https_lis = tcp.TcpListener.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
        assert(false)
        return
    }
    let tls_port = tcp.TcpListener.local_port(in https_lis) catch |_| {
        assert(false)
        0u16
    }

    let pid = linux.fork()
    assert(pid >= 0)
    if pid == 0 {
        let rc = run_child_servers(in leaf_der, srv_seed, port2, wss_lis, http_lis1, http_lis2, https_lis)
        linux.exit_group(rc)
    }

    // Parent process closes server listening FDs and runs wss:// and HttpClient checks.
    assert(tcp.TcpListener.close(inout wss_lis) == 0)
    assert(tcp.TcpListener.close(inout http_lis1) == 0)
    assert(tcp.TcpListener.close(inout http_lis2) == 0)
    assert(tcp.TcpListener.close(inout https_lis) == 0)

    // A. Client wss:// over tls13.TlsStream[tcp.TcpStream] using leak-free handshakes.
    var wss_tcp = tcp.TcpStream.connect_addr_timeout_ms(
        addr.SocketAddr.V4(addr.SocketAddrV4.localhost(wss_port)),
        5000u64,
    ) catch |_| {
        assert(false)
        return
    }
    set_child_stream_timeouts(in wss_tcp)
    var tls_cli_cfg = tls13.ClientConfig.new("127.0.0.1", now_valid) catch |_| {
        let _ = tcp.TcpStream.close(inout wss_tcp)
        assert(false)
        return
    }
    let wss_anchor = x509.parse_der(Vec.as_slice(ca_der)) catch |_| {
        let _ = tcp.TcpStream.close(inout wss_tcp)
        assert(false)
        return
    }
    tls13.ClientConfig.add_trust_anchor(inout tls_cli_cfg, move wss_anchor)
    var cli_rng = csprng.Csprng.from_seed(fill_seed(0xD4u8))
    let wss_cli_sess = tls13.perform_client_handshake(inout wss_tcp, in tls_cli_cfg, inout cli_rng) catch |_| {
        csprng.Csprng.zeroize(inout cli_rng)
        let _ = tcp.TcpStream.close(inout wss_tcp)
        assert(false)
        return
    }
    csprng.Csprng.zeroize(inout cli_rng)
    var wss_cli_tls = tls13.TlsStream.[tcp.TcpStream].from_session(move wss_tcp, move wss_cli_sess)
    let req_protos: [Str; 2] = ["proto-v2", "proto-v1"]
    let wss_cli_hs = ws.perform_client_handshake(inout wss_cli_tls, "127.0.0.1", "/wss", Slice.as_view(req_protos)) catch |_| {
        var tcp_err = tls13.TlsStream.[tcp.TcpStream].into_inner(move wss_cli_tls)
        let _ = tcp.TcpStream.close(inout tcp_err)
        assert(false)
        return
    }
    var wss_cli = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].from_handshaked_stream_os(
        move wss_cli_tls,
        move wss_cli_hs,
        ws.WsConfig.default(),
    ) catch |_| {
        assert(false)
        return
    }
    assert(ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].negotiated_protocol(in wss_cli) == "proto-v1")
    ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].send_fragmented_text(inout wss_cli, "fragmented-wss-payload", 6usize) catch |_| {
        assert(false)
    }
    ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].send_binary(inout wss_cli, "bin-wss") catch |_| {
        assert(false)
    }
    ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].send_ping(inout wss_cli, "hi-wss") catch |_| {
        assert(false)
    }
    let cm1 = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].recv_message(inout wss_cli) catch |_| {
        assert(false)
        ws.Message.Ping(Vec.[u8].new())
    }
    match cm1 {
        .Text(s) => assert(String.as_str(s) == "wss-server-reply"),
        _ => assert(false),
    }
    let cm2 = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].recv_message(inout wss_cli) catch |_| {
        assert(false)
        ws.Message.Ping(Vec.[u8].new())
    }
    match cm2 {
        .Pong(p) => assert(Vec.as_slice(p) == "hi-wss"),
        _ => assert(false),
    }
    ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].send_close(inout wss_cli, ws.CLOSE_NORMAL, "done") catch |_| {
        assert(false)
    }
    let cm3 = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].recv_message(inout wss_cli) catch |_| {
        assert(false)
        ws.Message.Ping(Vec.[u8].new())
    }
    match cm3 {
        .Close(code, _) => assert(code == ws.CLOSE_NORMAL),
        _ => assert(false),
    }
    var wss_cli_tls_back = ws.WsConn.[tls13.TlsStream[tcp.TcpStream]].into_inner(move wss_cli)
    let _ = (tls13.TlsStream.[tcp.TcpStream].close_notify(inout wss_cli_tls_back) catch |_| {})
    var wss_cli_tcp_back = tls13.TlsStream.[tcp.TcpStream].into_inner(move wss_cli_tls_back)
    let _ = tcp.TcpStream.close(inout wss_cli_tcp_back)

    // B & C. HttpClient over loopback HTTP: CookieJar, gzip, zstd, keep-alive, cross-origin 302 redirect.
    var cli = http_client.HttpClient.new()
    let u1 = String.fmt("http://127.0.0.1:{}/cookie-gzip", u64.from(port1))
    let r1 = http_client.HttpClient.get(inout cli, String.as_str(u1)) catch |_| {
        assert(false)
        empty_http_resp()
    }
    assert((r1.status == http.STATUS_OK) and (Vec.as_slice(r1.body) == "hello-gzip-cookie"))
    assert(http_client.HttpClient.cookie_count(in cli) == 1usize)

    let u2 = String.fmt("http://127.0.0.1:{}/zstd-echo", u64.from(port1))
    let r2 = http_client.HttpClient.post(inout cli, String.as_str(u2), "text/plain", "post-payload") catch |_| {
        assert(false)
        empty_http_resp()
    }
    assert((r2.status == http.STATUS_OK) and (Vec.as_slice(r2.body) == "zstd-echo-ok"))
    assert(http_client.HttpClient.connections_reused(in cli) == 1u64)

    http_client.HttpClient.clear_cookies(inout cli)
    var redir_hdrs = Vec.[http.Header].new()
    http.set_header(inout redir_hdrs, "Authorization", "Bearer secret-tok") catch |_| { assert(false) }
    http.set_header(inout redir_hdrs, "Cookie", "manual=1") catch |_| { assert(false) }
    let u3 = String.fmt("http://127.0.0.1:{}/redir", u64.from(port1))
    let r3 = http_client.HttpClient.request(inout cli, "POST", String.as_str(u3), in redir_hdrs, "secret-body") catch |_| {
        assert(false)
        empty_http_resp()
    }
    assert((r3.status == http.STATUS_OK) and (Vec.as_slice(r3.body) == "redirect-clean"))
    http_client.HttpClient.close(inout cli)

    // D. Decompression-bomb cap rejection.
    var bomb_cfg = http_client.ClientConfig.default()
    http_client.ClientConfig.set_max_body_size(inout bomb_cfg, 512usize)
    var bomb_cli = http_client.HttpClient.with_config(move bomb_cfg)
    let u_bomb = String.fmt("http://127.0.0.1:{}/bomb", u64.from(port1))
    var saw_bomb = false
    let _ = http_client.HttpClient.get(inout bomb_cli, String.as_str(u_bomb)) catch |e| {
        saw_bomb = http_client.ClientError.eq(in e, in http_client.ClientError.BodyTooLarge)
        empty_http_resp()
    }
    assert(saw_bomb)
    http_client.HttpClient.close(inout bomb_cli)

    // E. Real loopback HTTPS/TLS 1.3 trusted relative redirect (reusing TLS conn) + untrusted rejection.
    var https_cfg = http_client.ClientConfig.default()
    http_client.ClientConfig.set_now_unix_secs(inout https_cfg, now_valid)
    let https_anchor = x509.parse_der(Vec.as_slice(ca_der)) catch |_| {
        assert(false)
        return
    }
    http_client.ClientConfig.add_trust_anchor(inout https_cfg, move https_anchor)
    var https_cli = http_client.HttpClient.with_config(move https_cfg)
    var same_hdrs = Vec.[http.Header].new()
    http.set_header(inout same_hdrs, "Authorization", "Bearer keep-same-origin") catch |_| { assert(false) }
    let u_tls = String.fmt("https://127.0.0.1:{}/tls-home", u64.from(tls_port))
    let r_tls = http_client.HttpClient.request(inout https_cli, "GET", String.as_str(u_tls), in same_hdrs, "") catch |_| {
        assert(false)
        empty_http_resp()
    }
    assert((r_tls.status == http.STATUS_OK) and (Vec.as_slice(r_tls.body) == "https-e2e-ok"))
    assert(http_client.HttpClient.connections_reused(in https_cli) == 1u64)
    http_client.HttpClient.close(inout https_cli)

    var untrusted_cfg = http_client.ClientConfig.default()
    http_client.ClientConfig.set_now_unix_secs(inout untrusted_cfg, now_valid)
    var untrusted_cli = http_client.HttpClient.with_config(move untrusted_cfg)
    var saw_untrusted = false
    let _ = http_client.HttpClient.get(inout untrusted_cli, String.as_str(u_tls)) catch |e| {
        saw_untrusted = http_client.ClientError.eq(
            in e,
            in http_client.ClientError.TlsFailed(tls13.TlsError.BadCertificate(x509.X509Error.UntrustedRoot)),
        )
        empty_http_resp()
    }
    assert(saw_untrusted)
    http_client.HttpClient.close(inout untrusted_cli)

    let (wpid, wstatus) = linux.wait4(pid, 0)
    assert((wpid == pid) and (wstatus == 0))
}

fn main() needs Alloc {
    test_url_builder_and_helpers()
    test_ws_in_memory_and_protocol_rejections()
    test_loopback_wss_and_http_https()
    io.println("http ws url client ok")
}
)stria";

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, workDir, binPrefix, compilers, {"-pthread"});
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, expectedStdout) << r.compiler;
    }
}

void runProjectAllThreeBackends(const std::filesystem::path& projDir, const std::filesystem::path& workDir,
                                const std::filesystem::path& stdDir, std::string_view expectedStdout,
                                const std::string& prefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::vector<StriaTest::EnvOverride> bootEnv = {
        {"STRIA_STD_DIR", stdDir.string()},
    };
    const std::vector<StriaTest::EnvOverride> selfEnv = {
        {"STRIA_STD_DIR", selfHost->stdDir.string()},
    };
    const std::vector<StriaTest::EnvOverride> nativeEnv = {
        {"STRIA_STD_DIR", selfHost->stdDir.string()},
        {"PATH", std::string{}},
    };

    ProcResult bootEmit;
    std::vector<StriaSelfHost::MultiCompilerC11Result> bootRuns;
    ProcResult selfEmit;
    std::vector<StriaSelfHost::MultiCompilerC11Result> selfRuns;
    ProcResult nativeBuild;
    ProcResult nativeRun;

    StriaTest::runInParallel(
        3U,
        [&](size_t lane) {
            if (lane == 0U) {
                const auto cPath = workDir / (prefix + "_boot.c");
                bootEmit = StriaTest::runCommandWithEnv(
                    {STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", cPath.string()}, bootEnv);
                if (bootEmit.exitCode == 0) {
                    bootRuns = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, workDir, prefix + "_boot_cc",
                                                                           compilers, {"-pthread"});
                }
            } else if (lane == 1U) {
                const auto selfCPath = workDir / (prefix + "_self.c");
                selfEmit = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", projDir.string(), "-o", selfCPath.string()}, selfEnv);
                if (selfEmit.exitCode == 0) {
                    selfRuns = StriaSelfHost::buildAndRunStrictC11Parallel(selfCPath, workDir, prefix + "_self_cc",
                                                                           compilers, {"-pthread"});
                }
            } else {
                const auto nativeBin = workDir / (prefix + "_native");
                nativeBuild = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "build-native", projDir.string(), "-o", nativeBin.string()}, nativeEnv);
                if (nativeBuild.exitCode == 0) {
                    nativeRun = runCommand({nativeBin.string()});
                }
            }
        },
        3U);

    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    for (const auto& r : bootRuns) {
        SCOPED_TRACE("boot-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, expectedStdout) << r.compiler;
    }

    ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stdoutText << "\n" << selfEmit.stderrText;
    EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    for (const auto& r : selfRuns) {
        SCOPED_TRACE("selfhost-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, expectedStdout) << r.compiler;
    }

    ASSERT_EQ(nativeBuild.exitCode, 0) << nativeBuild.stdoutText << "\n" << nativeBuild.stderrText;
    EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stdoutText << "\n" << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, expectedStdout);
}
#endif

TEST(StdNetProtocolsTest, NetProtocolModulesPassFilteredStriaTest)
{
    std::vector<std::string> modules;
    for (const char* mod : kPortableModules) {
        modules.emplace_back(mod);
    }
#if defined(__linux__) && defined(__x86_64__)
    for (const char* mod : kLinuxModules) {
        modules.emplace_back(mod);
    }
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const ProcResult res = StriaSelfHost::runStdModuleBatchInlineTests(selfHost->native.string(), selfHost->stdDir,
                                                                       modules, {"--backend=native"}, {}, true);
#else
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const ProcResult res = StriaSelfHost::runStdModuleBatchInlineTests(STRIA_BIN_PATH, stdDir, modules);
#endif
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    for (const auto& mod : modules) {
        SCOPED_TRACE(mod);
        const std::string modFilter = moduleFilterForRelPath(mod);
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
    }
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdNetProtocolsTest, CombinedProgramRunsUnderStriaRunAndStrictC11)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_net_proto_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdnetprotoe2e"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kCombinedMainSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const std::vector<StriaTest::EnvOverride> env = {
        {"STRIA_STD_DIR", std::nullopt},
    };

    ProcResult runRes;
    ProcResult emitRes;
    std::vector<StriaSelfHost::MultiCompilerC11Result> ccRuns;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                runRes = StriaTest::runCommandWithEnv({STRIA_BIN_PATH, "run", guard.path().string()}, env);
            } else {
                const auto cPath = guard.path() / "stdnetprotoe2e.c";
                emitRes = StriaTest::runCommandWithEnv(
                    {STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()}, env);
                if (emitRes.exitCode == 0) {
                    ccRuns = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "stdnetprotoe2e_cc",
                                                                         compilers, {"-pthread"});
                }
            }
        },
        2U);

    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "net protocols ok\n");

    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    for (const auto& r : ccRuns) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "net protocols ok\n") << r.compiler;
    }
}

TEST(StdNetProtocolsTest, SelfHostNativeTypechecksAllModulesAndCombinedProgram)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    std::vector<std::string> modules;
    for (const char* mod : kAllModules) {
        modules.emplace_back(mod);
    }

    const auto dir = StriaTest::makeUniqueTempDir("stria_std_net_proto_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdnetprotonative"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kCombinedMainSrc));

    ProcResult batchRes;
    ProcResult progRes;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                batchRes = StriaSelfHost::checkStdModuleBatchHost(selfHost->native.string(), selfHost->stdDir, modules);
            } else {
                progRes =
                    StriaTest::runCommandWithEnv({selfHost->native.string(), "check", "--json", guard.path().string()},
                                                 {{"STRIA_STD_DIR", std::nullopt}});
            }
        },
        2U);

    EXPECT_EQ(batchRes.exitCode, 0) << "stdout:\n" << batchRes.stdoutText << "\nstderr:\n" << batchRes.stderrText;
    EXPECT_TRUE(batchRes.stderrText.empty()) << batchRes.stderrText;
    EXPECT_NE(batchRes.stdoutText.find("\"ok\":true"), std::string::npos) << batchRes.stdoutText;
    EXPECT_NE(batchRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << batchRes.stdoutText;

    EXPECT_EQ(progRes.exitCode, 0) << progRes.stdoutText << "\n" << progRes.stderrText;
    EXPECT_TRUE(progRes.stderrText.empty()) << progRes.stderrText;
    EXPECT_NE(progRes.stdoutText.find("\"ok\":true"), std::string::npos) << progRes.stdoutText;
    EXPECT_NE(progRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << progRes.stdoutText;
}

TEST(StdNetProtocolsTest, HttpRegexRoutingAndStableDomEndToEndC11AndNative)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_http_regex_stable_dom");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "httproutedom"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kHttpRegexAndStableDomMainSrc));

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    ProcResult emitRes;
    std::vector<StriaSelfHost::MultiCompilerC11Result> ccRuns;
    ProcResult buildRes;
    ProcResult nativeRun;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                const auto cPath = guard.path() / "httproutedom.c";
                emitRes = StriaTest::runCommandWithEnv(
                    {STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()},
                    {{"STRIA_STD_DIR", std::nullopt}});
                if (emitRes.exitCode == 0) {
                    ccRuns = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "httproutedom_cc",
                                                                         compilers, {"-pthread"});
                }
            } else {
                const auto nativeBin = guard.path() / "httproutedom_native";
                buildRes = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()},
                    {{"STRIA_STD_DIR", selfHost->stdDir.string()}, {"PATH", std::string{}}});
                if (buildRes.exitCode == 0) {
                    nativeRun = runCommand({nativeBin.string()});
                }
            }
        },
        2U);

    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    for (const auto& r : ccRuns) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "http regex and stable dom ok\n") << r.compiler;
    }

    ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stdoutText << "\n" << buildRes.stderrText;
    EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stdoutText << "\n" << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "http regex and stable dom ok\n");
}

TEST(StdNetProtocolsTest, Ipv6DnsHttpMimeEndToEndAllThreeBackends)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_ipv6_dns_http_mime");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "ipv6dnshttpmime"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kIpv6DnsHttpMimeMainSrc));

    runProjectAllThreeBackends(guard.path(), guard.path(), std::filesystem::path(STRIA_SOURCE_DIR) / "std",
                               "ipv6 dns http mime ok\n", "ipv6dnshttpmime");
}

TEST(StdNetProtocolsTest, DualStackSocketsStreamsAndResolveEndToEndAllThreeBackends)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_dualstack_net_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "dualstacknete2e"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kDualStackSocketsAndResolveMainSrc));

    runProjectAllThreeBackends(guard.path(), guard.path(), std::filesystem::path(STRIA_SOURCE_DIR) / "std",
                               "dual stack sockets streams resolve ok\n", "dualstacknete2e");
}

TEST(StdNetProtocolsTest, HttpWsUrlClientEndToEndAllThreeBackends)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_http_ws_url_client_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "httpwsurlcliente2e"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kHttpWsUrlClientMainSrc));

    runProjectAllThreeBackends(guard.path(), guard.path(), std::filesystem::path(STRIA_SOURCE_DIR) / "std",
                               "http ws url client ok\n", "httpwsurlcliente2e");
}
#endif

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdNetProtocolsTest, UnixStreamFromRawFdAndScmRightsParity)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_unix_from_raw_fd");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const std::string stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    constexpr std::string_view kSrc = R"stria(module unix_from_raw_fd_test

import std/net/unix as unix
import std/os/errno as errno

@target(os = .Linux)
import std/os/linux as linux

@target(os = .FreeBSD)
import std/os/freebsd as freebsd

@flat
struct SmallBuf {
    bytes: [u8; 32],
}

fn make_raw_socketpair() -> (i32, i32, i32) {
    match target.os {
        .Linux => linux.socketpair(linux.AF_UNIX, linux.SOCK_STREAM | linux.SOCK_CLOEXEC, 0),
        .FreeBSD => freebsd.socketpair(freebsd.AF_UNIX, freebsd.SOCK_STREAM | freebsd.SOCK_CLOEXEC, 0),
        _ => (-1, -1, -1),
    }
}

fn make_raw_pipe() -> (i32, i32, i32) {
    match target.os {
        .Linux => linux.pipe2(linux.O_CLOEXEC),
        .FreeBSD => freebsd.pipe2(freebsd.O_CLOEXEC),
        _ => (-1, -1, -1),
    }
}

fn check_fd_cloexec(fd: i32) -> bool {
    match target.os {
        .Linux => {
            let fl = linux.fcntl_getfd(fd)
            (fl >= 0) and ((fl & linux.FD_CLOEXEC) != 0)
        }
        .FreeBSD => {
            let fl = freebsd.fcntl_getfd(fd)
            (fl >= 0) and ((fl & freebsd.FD_CLOEXEC) != 0)
        }
        _ => false,
    }
}

fn raw_write_str(fd: i32, s: Str) -> i64 {
    match target.os {
        .Linux => linux.write(fd, s),
        .FreeBSD => freebsd.write(fd, s),
        _ => -1i64,
    }
}

fn raw_read_buf(fd: i32, inout buf: view mut [u8]) -> i64 {
    match target.os {
        .Linux => linux.read_mut(fd, inout buf),
        .FreeBSD => freebsd.read_mut(fd, inout buf),
        _ => -1i64,
    }
}

fn raw_close(fd: i32) -> i32 {
    match target.os {
        .Linux => linux.close(fd),
        .FreeBSD => freebsd.close(fd),
        _ => -1,
    }
}

fn main() -> i32 needs Alloc {
    var rej1 = false
    let _ = (unix.UnixStream.from_raw_fd(-1) catch |e| {
        rej1 = (e == errno.EINVAL)
        unix.UnixStream.empty()
    })
    if !rej1 {
        return 1
    }
    var rej2 = false
    let _ = (unix.UnixStream.from_raw_fd(-42) catch |e| {
        rej2 = (e == errno.EINVAL)
        unix.UnixStream.empty()
    })
    if !rej2 {
        return 2
    }

    let (src, fd0, fd1) = make_raw_socketpair()
    if (src != 0) or (fd0 < 0) or (fd1 < 0) {
        return 3
    }
    var a = unix.UnixStream.from_raw_fd(fd0) catch |_| {
        return 4
    }
    var b = unix.UnixStream.from_raw_fd(fd1) catch |_| {
        return 5
    }
    if (unix.UnixStream.raw_fd(in a) != fd0) or (unix.UnixStream.raw_fd(in b) != fd1) {
        return 6
    }

    let _ = (unix.UnixStream.write_all(in a, "hello-raw") catch |_| {
        return 7
    })
    var rbuf = SmallBuf.{ ..zeroed }
    var rsub = Slice.sub(Slice.as_mut(inout rbuf.bytes), 0usize, 9usize)
    let nr = unix.UnixStream.read(in b, inout rsub) catch |_| {
        return 8
    }
    if (nr != 9usize) or (Slice.sub(Slice.as_view(rbuf.bytes), 0usize, 9usize) != "hello-raw") {
        return 9
    }

    let (prc, pr, pw) = make_raw_pipe()
    if prc != 0 {
        return 10
    }
    let send_arr: [i32; 1] = [pw]
    let sent = unix.UnixStream.send_fds(in a, "wl!", Slice.as_view(send_arr)) catch |_| {
        return 11
    }
    if sent != 3usize {
        return 12
    }
    var pbuf = SmallBuf.{ ..zeroed }
    var psub = Slice.sub(Slice.as_mut(inout pbuf.bytes), 0usize, 3usize)
    var recv_fds = Vec.[i32].new()
    let got = unix.UnixStream.recv_fds(in b, inout psub, inout recv_fds) catch |_| {
        return 13
    }
    if (got != 3usize) or (Slice.sub(Slice.as_view(pbuf.bytes), 0usize, 3usize) != "wl!") {
        return 14
    }
    if Vec.len(recv_fds) != 1usize {
        return 15
    }
    let dup_pw = recv_fds[0usize]
    if (dup_pw < 0) or (dup_pw == pw) or (!check_fd_cloexec(dup_pw)) {
        return 16
    }
    if raw_write_str(dup_pw, "scm-raw-fd") != 10i64 {
        return 17
    }
    var pipe_in = SmallBuf.{ ..zeroed }
    var pipe_sub = Slice.sub(Slice.as_mut(inout pipe_in.bytes), 0usize, 10usize)
    if raw_read_buf(pr, inout pipe_sub) != 10i64 {
        return 18
    }
    if Slice.sub(Slice.as_view(pipe_in.bytes), 0usize, 10usize) != "scm-raw-fd" {
        return 19
    }
    if (raw_close(dup_pw) != 0) or (raw_close(pr) != 0) or (raw_close(pw) != 0) {
        return 20
    }

    let detached = unix.UnixStream.into_raw_fd(inout b)
    if (detached != fd1) or (unix.UnixStream.raw_fd(in b) != -1) or (unix.UnixStream.close(inout b) != 0) {
        return 21
    }
    var b2 = unix.UnixStream.from_raw_fd(detached) catch |_| {
        return 22
    }
    if (unix.UnixStream.close(inout a) != 0) or (unix.UnixStream.close(inout b2) != 0) {
        return 23
    }
    io.println("unix from_raw_fd ok")
    0
}
)stria";

    const auto srcPath = guard.path() / "unix_from_raw_fd.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    // Verify FreeBSD typechecking and native ELF64 emission on every host OS.
    const ProcResult chkFreeBsd = StriaTest::runCommandWithEnv(
        {STRIA_SELFHOST_BIN_PATH, "check", "--target", "x86_64-unknown-freebsd", srcPath.string()},
        {{"STRIA_STD_DIR", stdDir}});
    EXPECT_EQ(chkFreeBsd.exitCode, 0) << chkFreeBsd.stderrText;
    EXPECT_TRUE(chkFreeBsd.stderrText.empty()) << chkFreeBsd.stderrText;

    const auto fbsdNatBin = guard.path() / "unix_from_raw_fd_freebsd";
    const ProcResult buildFreeBsdNat =
        StriaTest::runCommandWithEnv({STRIA_SELFHOST_BIN_PATH, "build-native", "--no-cache", "--target",
                                      "x86_64-freebsd-elf", srcPath.string(), "-o", fbsdNatBin.string()},
                                     {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string{}}});
    EXPECT_EQ(buildFreeBsdNat.exitCode, 0) << buildFreeBsdNat.stdoutText << "\n" << buildFreeBsdNat.stderrText;
    EXPECT_TRUE(buildFreeBsdNat.stderrText.empty()) << buildFreeBsdNat.stderrText;

    const auto bootC = guard.path() / "boot.c";
    const auto shC = guard.path() / "selfhost.c";
    const auto natBin = guard.path() / "native_bin";

    const ProcResult emitBoot = StriaTest::runCommandWithEnv(
        {STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", bootC.string()}, {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(emitBoot.exitCode, 0) << emitBoot.stderrText;
    EXPECT_TRUE(emitBoot.stderrText.empty()) << emitBoot.stderrText;

    const ProcResult emitSh = StriaTest::runCommandWithEnv(
        {STRIA_SELFHOST_BIN_PATH, "emit-c", srcPath.string(), "-o", shC.string()}, {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(emitSh.exitCode, 0) << emitSh.stderrText;
    EXPECT_TRUE(emitSh.stderrText.empty()) << emitSh.stderrText;

    std::string buildErr;
    const auto bootBin = guard.path() / "boot_bin";
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(bootC, compilers[0], bootBin, buildErr)) << buildErr;
    const ProcResult runBoot = runCommand({bootBin.string()});
    ASSERT_EQ(runBoot.exitCode, 0) << runBoot.stderrText;
    EXPECT_EQ(runBoot.stdoutText, "unix from_raw_fd ok\n");

    const auto shBin = guard.path() / "sh_bin";
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(shC, compilers[0], shBin, buildErr)) << buildErr;
    const ProcResult runSh = runCommand({shBin.string()});
    ASSERT_EQ(runSh.exitCode, 0) << runSh.stderrText;
    EXPECT_EQ(runSh.stdoutText, "unix from_raw_fd ok\n");

#if defined(__FreeBSD__)
    constexpr const char* kHostNatTarget = "x86_64-freebsd-elf";
#else
    constexpr const char* kHostNatTarget = "x86_64-linux-elf";
#endif
    const ProcResult buildNat =
        StriaTest::runCommandWithEnv({STRIA_SELFHOST_BIN_PATH, "build-native", "--no-cache", "--target", kHostNatTarget,
                                      srcPath.string(), "-o", natBin.string()},
                                     {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string{}}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stdoutText << "\n" << buildNat.stderrText;
    EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, "unix from_raw_fd ok\n");
}
#endif

} // namespace StdNetProtocolsDetail
