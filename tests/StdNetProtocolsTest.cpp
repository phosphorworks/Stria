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
    "mime.stria",
    "url.stria",
    "ws.stria",
};

#if defined(__linux__) && defined(__x86_64__)
constexpr const char* kLinuxModules[] = {
    "dns.stria", "http.stria", "net/tcp.stria", "net/udp.stria", "net/unix.stria", "net/resolve.stria", "net.stria",
};

constexpr const char* kAllModules[] = {
    "net/addr.stria", "net/tcp.stria", "net/udp.stria", "net/unix.stria", "net/resolve.stria", "net.stria",
    "mime.stria",     "url.stria",     "dns.stria",     "http.stria",     "ws.stria",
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

constexpr std::string_view kHttpRegexAndStableDomMainSrc = R"stria(
module main

import std/collections/stable_vec as svec
import std/http as http
import std/json/doc as jdoc
import std/json/format as jfmt
import std/json/parse as jparse
import std/regex as regex
import std/toml as toml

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

    // 3. std/toml StableVec-backed multi-chunk DOM parse and format round-trip.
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

import std/dns as dns
import std/http as http
import std/io/stream as stream
import std/mime as mime
import std/net/addr as addr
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

    // 3. std/mime MediaType and RFC 7578 multipart/form-data streaming round-trip.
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

TEST(StdNetProtocolsTest, HttpRegexRoutingAndStableDomEndToEndC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_http_regex_stable_dom");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "httproutedom"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kHttpRegexAndStableDomMainSrc));

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "http regex and stable dom ok\n");

    const auto cPath = guard.path() / "httproutedom.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "http regex and stable dom ok\n", "httproutedom_cc");

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto nativeBin = guard.path() / "httproutedom_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes =
            runCommand({selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stdoutText << "\n" << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }

    const ProcResult nativeRun = runCommand({nativeBin.string()});
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stdoutText << "\n" << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "http regex and stable dom ok\n");
}

TEST(StdNetProtocolsTest, Ipv6DnsHttpMimeEndToEndAllThreeBackends)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_ipv6_dns_http_mime");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "ipv6dnshttpmime"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kIpv6DnsHttpMimeMainSrc));

    // 1. Bootstrap compiler (C11).
    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "ipv6 dns http mime ok\n");

    const auto cPath = guard.path() / "ipv6dnshttpmime_boot.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "ipv6 dns http mime ok\n", "ipv6dnshttpmime_boot_cc");

    // 2. Self-hosted compiler C11 backend (stria emit-c).
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto selfCPath = guard.path() / "ipv6dnshttpmime_self.c";
    const ProcResult selfEmitRes =
        runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
    ASSERT_EQ(selfEmitRes.exitCode, 0) << selfEmitRes.stdoutText << "\n" << selfEmitRes.stderrText;
    EXPECT_TRUE(selfEmitRes.stderrText.empty()) << selfEmitRes.stderrText;
    compileAndRunStrictC11(selfCPath, guard.path(), "ipv6 dns http mime ok\n", "ipv6dnshttpmime_self_cc");

    // 3. Self-hosted native x86-64 backend under empty PATH.
    const auto nativeBin = guard.path() / "ipv6dnshttpmime_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes =
            runCommand({selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stdoutText << "\n" << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }

    const ProcResult nativeRun = runCommand({nativeBin.string()});
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stdoutText << "\n" << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "ipv6 dns http mime ok\n");
}

TEST(StdNetProtocolsTest, DualStackSocketsStreamsAndResolveEndToEndAllThreeBackends)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_dualstack_net_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "dualstacknete2e"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kDualStackSocketsAndResolveMainSrc));

    constexpr std::string_view kExpected = "dual stack sockets streams resolve ok\n";

    // 1. Bootstrap compiler (C11).
    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, kExpected);

    const auto cPath = guard.path() / "dualstacknete2e_boot.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), kExpected, "dualstacknete2e_boot_cc");

    // 2. Self-hosted compiler C11 backend (stria emit-c).
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto selfCPath = guard.path() / "dualstacknete2e_self.c";
    const ProcResult selfEmitRes =
        runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
    ASSERT_EQ(selfEmitRes.exitCode, 0) << selfEmitRes.stdoutText << "\n" << selfEmitRes.stderrText;
    EXPECT_TRUE(selfEmitRes.stderrText.empty()) << selfEmitRes.stderrText;
    compileAndRunStrictC11(selfCPath, guard.path(), kExpected, "dualstacknete2e_self_cc");

    // 3. Self-hosted native x86-64 backend under empty PATH.
    const auto nativeBin = guard.path() / "dualstacknete2e_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes =
            runCommand({selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stdoutText << "\n" << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }

    const ProcResult nativeRun = runCommand({nativeBin.string()});
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stdoutText << "\n" << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, kExpected);
}
#endif

} // namespace StdNetProtocolsDetail
