// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdProtocolsFormatsConformanceDetail {

using StriaSelfHost::buildStandaloneProgram;
using StriaTest::ProcResult;
using StriaTest::runCommand;

bool buildThreadedProgram(const std::filesystem::path& cPath, const std::string& compiler,
                          const std::filesystem::path& outBin, std::string& errOut)
{
    std::vector<std::string> ccArgs = {
        compiler,   "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", StriaSelfHost::kSanitizerAwareOptFlag,
#if !defined(_WIN32)
        "-pthread",
#endif
    };
    StriaSelfHost::addActiveSanitizerFlags(ccArgs);
    ccArgs.push_back(cPath.string());
    ccArgs.emplace_back("-o");
    ccArgs.push_back(outBin.string());
    ccArgs.emplace_back("-lm");

    const ProcResult ccRes = runCommand(ccArgs);
    if (ccRes.exitCode != 0 || !ccRes.stderrText.empty()) {
        errOut = ccRes.stderrText.empty() ? ccRes.stdoutText : ccRes.stderrText;
        return false;
    }
    return true;
}

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

constexpr const char* kConformanceModules[] = {
    "dns.stria",  "net/resolve.stria", "http.stria",         "http/client.stria",
    "uuid.stria", "time/civil.stria",  "encoding/pem.stria", "compress/lz4.stria",
    "mime.stria", "sync/thread.stria", "sync/channel.stria", "bigint.stria",
};

constexpr const char* kAllSevenTargetTriples[] = {
    "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
    "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
};

struct OsTargetCheck
{
    const char* modulePath;
    const char* triple;
};

constexpr OsTargetCheck kOsModuleChecks[] = {
    {"os/macos.stria", "aarch64-macos"},
    {"os/macos.stria", "x86_64-macos"},
    {"os/freebsd.stria", "x86_64-freebsd"},
    {"os/windows.stria", "x86_64-windows-gnu"},
};

constexpr std::string_view kCombinedConformanceProgram = R"stria(
module main

import std/bigint as bigint
import std/compress/lz4 as lz4
import std/dns as dns
import std/encoding/pem as pem
import std/http as http
import std/io as io
import std/io/stream as stream
import std/mime as mime
import std/sync/arc as arc
import std/sync/channel as channel
import std/sync/thread as thread
import std/time/civil as civil
import std/uuid as uuid

fn bytes_eq(a: view [u8], b: view [u8]) -> bool {
    let n = Slice.len(a)
    if n != Slice.len(b) {
        return false
    }
    for i in 0usize..n {
        if a[i] != b[i] {
            return false
        }
    }
    true
}

fn empty_dns_msg() -> dns.Message {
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

fn verify_dns_conformance() needs Alloc {
    // Verify RFC 2181 binary-clean labels with spaces, UTF-8, dots, backslashes, and control bytes.
    var raw_wire = Vec.[u8].new()
    // Build label 1 with space and UTF-8 bytes.
    Vec.push(inout raw_wire, 8u8)
    Vec.extend_from_slice(inout raw_wire, "My Caf")
    Vec.push(inout raw_wire, 0xC3u8)
    Vec.push(inout raw_wire, 0xA9u8)
    // Build label 2 with dot, backslash, and control bytes.
    Vec.push(inout raw_wire, 7u8)
    Vec.extend_from_slice(inout raw_wire, "a.b\\c")
    Vec.push(inout raw_wire, 0x00u8)
    Vec.push(inout raw_wire, 0xFFu8)
    // Build label 3 with plain ASCII bytes.
    Vec.push(inout raw_wire, 5u8)
    Vec.extend_from_slice(inout raw_wire, "local")
    Vec.push(inout raw_wire, 0u8)

    let (pres, end_off) = dns.decode_name(Vec.as_slice(raw_wire), 0usize) catch |_| {
        assert(false)
        (String.new(), 0usize)
    }
    assert(end_off == Vec.len(raw_wire))
    assert(String.as_str(pres) == "My\\032Caf\\195\\169.a\\.b\\\\c\\000\\255.local")

    let re_wire = dns.encode_name(String.as_str(pres)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(re_wire), Vec.as_slice(raw_wire)))

    // Verify SOA RNAME values with escaped dots roundtrip cleanly.
    let soa_rname_wire = dns.encode_name("host\\.master.example.com.") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let (soa_rname_dec, _) = dns.decode_name(Vec.as_slice(soa_rname_wire), 0usize) catch |_| {
        assert(false)
        (String.new(), 0usize)
    }
    assert(String.as_str(soa_rname_dec) == "host\\.master.example.com")

    // Verify escaped trailing dots and decimal escapes encode identically.
    let esc_dot_wire = dns.encode_name("a\\..") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let esc_dot_nosuffix = dns.encode_name("a\\.") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(esc_dot_wire), Vec.as_slice(esc_dot_nosuffix)))
    let (esc_dot_dec, _) = dns.decode_name(Vec.as_slice(esc_dot_wire), 0usize) catch |_| {
        assert(false)
        (String.new(), 0usize)
    }
    assert(String.as_str(esc_dot_dec) == "a\\.")

    let dec_esc_wire = dns.encode_name("a\\046b") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let bs_esc_wire = dns.encode_name("a\\.b") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(dec_esc_wire), Vec.as_slice(bs_esc_wire)))

    // Verify invalid escape sequences fail with InvalidName.
    var saw_bad_esc = false
    let _ = dns.encode_name("bad\\256.example") catch |e| {
        match e {
            .InvalidName => { saw_bad_esc = true },
            _ => assert(false),
        }
        Vec.[u8].new()
    }
    assert(saw_bad_esc)

    var saw_trail_bs = false
    let _ = dns.encode_name("trail\\") catch |e| {
        match e {
            .InvalidName => { saw_trail_bs = true },
            _ => assert(false),
        }
        Vec.[u8].new()
    }
    assert(saw_trail_bs)

    // Verify RFC 4035 AD and CD header flags roundtrip across all four states.
    for combo in 0u8..4u8 {
        let ad = (combo & 1u8) != 0u8
        let cd = (combo & 2u8) != 0u8
        var msg = dns.Message.new_query(0x1337u16, "dnssec.example", dns.TYPE_A)
        msg.header.authentic_data = ad
        msg.header.checking_disabled = cd
        let wire = dns.Message.encode(in msg) catch |_| {
            assert(false)
            Vec.[u8].new()
        }
        let wire_flags = (u16.from(wire[2usize]) << 8u16) | u16.from(wire[3usize])
        assert(((wire_flags & 0x0020u16) != 0u16) == ad)
        assert(((wire_flags & 0x0010u16) != 0u16) == cd)
        let dec = dns.Message.decode(Vec.as_slice(wire)) catch |_| {
            assert(false)
            empty_dns_msg()
        }
        assert((dec.header.authentic_data == ad) and (dec.header.checking_disabled == cd))
    }
}

fn verify_http_conformance() needs Alloc {
    // 1. Chunked request and response preserve wire trailers.
    let raw_req: Str = "POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc123\r\nX-Sig: sig99\r\n\r\n"
    let req = http.Request.parse_limited(raw_req, 1024usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    assert(bytes_eq(Vec.as_slice(req.body), "hello"))
    assert(Vec.len(req.trailers) == 2usize)
    match http.get_header(in req.trailers, "x-checksum") {
        .Some(v) => assert(v == "abc123"),
        .None => assert(false),
    }
    match http.get_header(in req.trailers, "X-Sig") {
        .Some(v) => assert(v == "sig99"),
        .None => assert(false),
    }

    // Format and streaming read_request preserve trailers too.
    let req_wire = http.Request.format(in req) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var req_cur = stream.Cursor.from_bytes(Vec.as_slice(req_wire))
    let req_s = http.read_request(inout req_cur, 1024usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    assert(bytes_eq(Vec.as_slice(req_s.body), "hello"))
    assert(Vec.len(req_s.trailers) == 2usize)

    // 2. Multi-coding Transfer-Encoding ending in chunked succeeds, while smuggled variants fail.
    let multi_te_resp: Str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n4\r\ndata\r\n0\r\nX-End: ok\r\n\r\n"
    let mresp = http.Response.parse_limited(multi_te_resp, 1024usize) catch |_| {
        assert(false)
        empty_http_resp()
    }
    assert((mresp.status == 200u16) and bytes_eq(Vec.as_slice(mresp.body), "data"))
    assert(Vec.len(mresp.trailers) == 1usize)
    match http.get_header(in mresp.trailers, "x-end") {
        .Some(v) => assert(v == "ok"),
        .None => assert(false),
    }

    let split_te_resp: Str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: deflate\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
    let sresp = http.Response.parse_limited(split_te_resp, 1024usize) catch |_| {
        assert(false)
        empty_http_resp()
    }
    assert(bytes_eq(Vec.as_slice(sresp.body), "ok"))

    // Reject Transfer-Encoding when chunked is not the final coding.
    var saw_non_final = false
    let _ = http.Response.parse_limited("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n", 1024usize) catch |e| {
        saw_non_final = http.HttpError.eq(in e, in http.HttpError.InvalidChunked)
        empty_http_resp()
    }
    assert(saw_non_final)

    // Reject Transfer-Encoding when chunked appears more than once.
    var saw_dup_chunked = false
    let _ = http.Request.parse_limited("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n", 1024usize) catch |e| {
        saw_dup_chunked = http.HttpError.eq(in e, in http.HttpError.InvalidChunked)
        empty_http_req()
    }
    assert(saw_dup_chunked)

    // Reject Transfer-Encoding without a chunked coding.
    var saw_no_chunked = false
    let _ = http.Request.parse_limited("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n", 1024usize) catch |e| {
        saw_no_chunked = http.HttpError.eq(in e, in http.HttpError.InvalidChunked)
        empty_http_req()
    }
    assert(saw_no_chunked)

    // Reject trailers on non-chunked messages and reject hop-by-hop trailer names before writing.
    var non_chunked_req = http.Request.parse_limited("POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi", 1024usize) catch |_| {
        assert(false)
        empty_http_req()
    }
    Vec.push(inout non_chunked_req.trailers, http.Header.{
        name: String.from_str("X-Check"),
        value: String.from_str("1"),
    })
    var saw_nc_req_fmt = false
    let _ = http.Request.format(in non_chunked_req) catch |e| {
        saw_nc_req_fmt = http.HttpError.eq(in e, in http.HttpError.InvalidHeader)
        Vec.[u8].new()
    }
    assert(saw_nc_req_fmt)
    var nc_req_sink = stream.Cursor.new()
    var saw_nc_req_wr = false
    http.write_request(inout nc_req_sink, in non_chunked_req) catch |e| {
        saw_nc_req_wr = http.HttpError.eq(in e, in http.HttpError.InvalidHeader)
    }
    assert(saw_nc_req_wr and (Slice.len(stream.Cursor.as_slice(in nc_req_sink)) == 0usize))

    var non_chunked_resp = http.Response.parse_limited("HTTP/1.1 204 No Content\r\n\r\n", 1024usize) catch |_| {
        assert(false)
        empty_http_resp()
    }
    Vec.push(inout non_chunked_resp.trailers, http.Header.{
        name: String.from_str("X-Check"),
        value: String.from_str("1"),
    })
    var saw_nc_resp_fmt = false
    let _ = http.Response.format(in non_chunked_resp) catch |e| {
        saw_nc_resp_fmt = http.HttpError.eq(in e, in http.HttpError.InvalidHeader)
        Vec.[u8].new()
    }
    assert(saw_nc_resp_fmt)
    var nc_resp_sink = stream.Cursor.new()
    var saw_nc_resp_wr = false
    http.write_response(inout nc_resp_sink, in non_chunked_resp) catch |e| {
        saw_nc_resp_wr = http.HttpError.eq(in e, in http.HttpError.InvalidHeader)
    }
    assert(saw_nc_resp_wr and (Slice.len(stream.Cursor.as_slice(in nc_resp_sink)) == 0usize))

    let forbidden_names: [Str; 4] = ["Connection", "Keep-Alive", "Proxy-Connection", "Upgrade"]
    for i in 0usize..4usize {
        var bad_req = http.Request.parse_limited("POST /t HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 1024usize) catch |_| {
            assert(false)
            empty_http_req()
        }
        Vec.push(inout bad_req.trailers, http.Header.{
            name: String.from_str(forbidden_names[i]),
            value: String.from_str("close"),
        })
        var bad_sink = stream.Cursor.new()
        var saw_forb = false
        http.write_request(inout bad_sink, in bad_req) catch |e| {
            saw_forb = http.HttpError.eq(in e, in http.HttpError.InvalidHeader)
        }
        assert(saw_forb and (Slice.len(stream.Cursor.as_slice(in bad_sink)) == 0usize))
    }

    // Parse RFC 9112 HEAD responses with Content-Length and an empty body.
    let head_wire: Str = "HTTP/1.1 200 OK\r\nContent-Length: 999999\r\nContent-Type: application/octet-stream\r\n\r\n"
    let head_resp = http.Response.parse_for_method_limited(head_wire, true, 64usize) catch |_| {
        assert(false)
        empty_http_resp()
    }
    assert((head_resp.status == 200u16) and Vec.is_empty(head_resp.body))
    match http.get_header(in head_resp.headers, "content-length") {
        .Some(v) => assert(v == "999999"),
        .None => assert(false),
    }

    var saw_get_fail = false
    let _ = http.Response.parse_for_method_limited(head_wire, false, 64usize) catch |e| {
        saw_get_fail = http.HttpError.eq(in e, in http.HttpError.BodyTooLarge)
        empty_http_resp()
    }
    assert(saw_get_fail)
}

fn verify_uuid_conformance() needs Alloc {
    // 1. Parse all four standard UUID representations and roundtrip format_braced.
    let canon: Str = "017f22e2-79b0-7a11-bb22-334455667788"
    let u_canon = uuid.Uuid.parse(canon) catch |_| {
        assert(false)
        uuid.Uuid.nil()
    }
    let u_simple = uuid.Uuid.parse("017f22e279b07a11bb22334455667788") catch |_| {
        assert(false)
        uuid.Uuid.nil()
    }
    let u_braced = uuid.Uuid.parse("{017F22E2-79B0-7A11-BB22-334455667788}") catch |_| {
        assert(false)
        uuid.Uuid.nil()
    }
    let u_urn = uuid.Uuid.parse("URN:UUID:017f22e2-79b0-7a11-bb22-334455667788") catch |_| {
        assert(false)
        uuid.Uuid.nil()
    }
    assert(uuid.Uuid.eq(in u_canon, in u_simple))
    assert(uuid.Uuid.eq(in u_canon, in u_braced))
    assert(uuid.Uuid.eq(in u_canon, in u_urn))
    let braced_s = uuid.Uuid.format_braced(u_canon)
    assert(String.as_str(braced_s) == "{017f22e2-79b0-7a11-bb22-334455667788}")

    // parse_hyphenated rejects non-36-char representations.
    var saw_strict_len = false
    let _ = uuid.Uuid.parse_hyphenated("017f22e279b07a11bb22334455667788") catch |e| {
        match e {
            .InvalidLength => { saw_strict_len = true },
            _ => assert(false),
        }
        uuid.Uuid.nil()
    }
    assert(saw_strict_len)

    // 2. RFC 9562 Appendix A.1 v1 vector and Appendix A.5 v6 vector.
    let ts = uuid.unix_to_gregorian_100ns(1645557742i64, 0u32)
    assert(ts == 0x01EC9414C232AB00u64)
    let node: [u8; 6] = [0x9Fu8, 0x6Bu8, 0xDEu8, 0xCEu8, 0xD8u8, 0x46u8]
    let v1 = uuid.Uuid.new_v1(ts, 0x33C8u16, node)
    assert((uuid.Uuid.version(v1) == 1u8) and (uuid.Uuid.variant(v1) == 2u8))
    let v1_s = uuid.Uuid.format(v1)
    assert(String.as_str(v1_s) == "c232ab00-9414-11ec-b3c8-9f6bdeced846")

    let v6 = uuid.Uuid.new_v6(ts, 0x33C8u16, node)
    assert((uuid.Uuid.version(v6) == 6u8) and (uuid.Uuid.variant(v6) == 2u8))
    let v6_s = uuid.Uuid.format(v6)
    assert(String.as_str(v6_s) == "1ec9414c-232a-6b00-b3c8-9f6bdeced846")
    let v6_later = uuid.Uuid.new_v6(ts + 1000u64, 0x33C8u16, node)
    assert(uuid.Uuid.cmp(in v6, in v6_later) < 0)

    // Verify RFC 9562 Appendix A.2 v3 MD5 vector and Gregorian 60-bit saturation.
    let v3 = uuid.Uuid.new_v3(uuid.NAMESPACE_DNS, "www.example.com")
    assert((uuid.Uuid.version(v3) == 3u8) and (uuid.Uuid.variant(v3) == 2u8))
    let v3_s = uuid.Uuid.format(v3)
    assert(String.as_str(v3_s) == "5df41881-3aed-3515-88a7-2f4a814cf09e")
    assert(uuid.unix_to_gregorian_100ns(9223372036854775807i64, 999999999u32) == 0x0FFF_FFFF_FFFF_FFFFu64)
    assert(uuid.unix_to_gregorian_100ns(200000000000i64, 0u32) == 0x0FFF_FFFF_FFFF_FFFFu64)
    assert(uuid.unix_to_gregorian_100ns(-9223372036854775807i64, 0u32) == 0u64)
}

fn push_u32_be(inout out: Vec[u8], v: u32) needs Alloc {
    Vec.push(inout out, u8.trunc((v >> 24u32) & 0xFFu32))
    Vec.push(inout out, u8.trunc((v >> 16u32) & 0xFFu32))
    Vec.push(inout out, u8.trunc((v >> 8u32) & 0xFFu32))
    Vec.push(inout out, u8.trunc(v & 0xFFu32))
}

fn build_tzif3_with_posix(posix_tz: Str) -> Vec[u8] needs Alloc {
    var out = Vec.[u8].new()
    // v1 header (44 bytes) + 1 dummy local time type (6 bytes) + 4-byte abbr "UTC\0".
    Vec.extend_from_slice(inout out, "TZif3")
    for _ in 0usize..15usize {
        Vec.push(inout out, 0u8)
    }
    push_u32_be(inout out, 0u32)
    push_u32_be(inout out, 0u32)
    push_u32_be(inout out, 0u32)
    push_u32_be(inout out, 0u32)
    push_u32_be(inout out, 1u32)
    push_u32_be(inout out, 4u32)
    push_u32_be(inout out, 0u32)
    Vec.push(inout out, 0u8)
    Vec.push(inout out, 0u8)
    Vec.extend_from_slice(inout out, "UTC")
    Vec.push(inout out, 0u8)
    // v3 header + 1 dummy local time type + 4-byte abbr + POSIX footer.
    Vec.extend_from_slice(inout out, "TZif3")
    for _ in 0usize..15usize {
        Vec.push(inout out, 0u8)
    }
    push_u32_be(inout out, 0u32)
    push_u32_be(inout out, 0u32)
    push_u32_be(inout out, 0u32)
    push_u32_be(inout out, 0u32)
    push_u32_be(inout out, 1u32)
    push_u32_be(inout out, 4u32)
    push_u32_be(inout out, 0u32)
    Vec.push(inout out, 0u8)
    Vec.push(inout out, 0u8)
    Vec.extend_from_slice(inout out, "UTC")
    Vec.push(inout out, 0u8)
    Vec.push(inout out, '\n')
    Vec.extend_from_slice(inout out, posix_tz)
    Vec.push(inout out, '\n')
    move out
}

fn make_date_ok(year: i32, month: u8, day: u8) -> civil.Date {
    civil.Date.new(year, month, day) catch |_| {
        assert(false)
        civil.Date.default()
    }
}

fn make_time_ok(h: u8, m: u8, s: u8, ns: u32) -> civil.Time {
    civil.Time.new(h, m, s, ns) catch |_| {
        assert(false)
        civil.Time.midnight()
    }
}

fn make_dt_ok(d: civil.Date, t: civil.Time, off: i32) -> civil.DateTime {
    civil.DateTime.new(d, t, off) catch |_| {
        assert(false)
        civil.DateTime.default()
    }
}

fn verify_civil_conformance() needs Alloc {
    // 1. RFC 8536 Section 3.3.1 TZif v3 accepts +/-24:59:59 (+/-89999 seconds) and rejects 25:00:00.
    let tz24_raw = build_tzif3_with_posix("<+24>-24:59:59")
    let tz24 = civil.TzifZone.parse(Vec.as_slice(tz24_raw)) catch |_| {
        assert(false)
        return
    }
    assert(civil.TzifZone.offset_at(in tz24, 1700000000i64).offset_secs == 89999)

    let tz_neg24_raw = build_tzif3_with_posix("<-24>24:59:59")
    let tz_neg24 = civil.TzifZone.parse(Vec.as_slice(tz_neg24_raw)) catch |_| {
        assert(false)
        return
    }
    assert(civil.TzifZone.offset_at(in tz_neg24, 1700000000i64).offset_secs == -89999)

    let tz25_raw = build_tzif3_with_posix("<+25>-25:00:00")
    var saw_tz25 = false
    let _ = civil.TzifZone.parse(Vec.as_slice(tz25_raw)) catch |e| {
        saw_tz25 = civil.TzifError.eq(in e, in civil.TzifError.InvalidPosixTz)
        civil.TzifZone.parse(Vec.as_slice(tz24_raw)) catch |_| {
            assert(false)
            return
        }
    }
    assert(saw_tz25)

    // 2. Reverse resolve_local against America/New_York spring-forward and fall-back transitions.
    let ny_raw = build_tzif3_with_posix("EST5EDT,M3.2.0,M11.1.0")
    let ny = civil.TzifZone.parse(Vec.as_slice(ny_raw)) catch |_| {
        assert(false)
        return
    }
    let dt_win = make_dt_ok(make_date_ok(2024, 1u8, 15u8), make_time_ok(12u8, 0u8, 0u8, 0u32), 0)
    assert(civil.LocalResolution.eq(
        in civil.TzifZone.resolve_local(in ny, dt_win),
        in civil.LocalResolution.Unique(1705338000i64),
    ))

    let dt_sum = make_dt_ok(make_date_ok(2024, 7u8, 15u8), make_time_ok(12u8, 0u8, 0u8, 0u32), 0)
    assert(civil.LocalResolution.eq(
        in civil.TzifZone.resolve_local(in ny, dt_sum),
        in civil.LocalResolution.Unique(1721059200i64),
    ))

    // Verify the spring-forward gap on 2024-03-10 returns NonExistent.
    let dt_gap = make_dt_ok(make_date_ok(2024, 3u8, 10u8), make_time_ok(2u8, 30u8, 0u8, 0u32), 0)
    assert(civil.LocalResolution.eq(
        in civil.TzifZone.resolve_local(in ny, dt_gap),
        in civil.LocalResolution.NonExistent(1710052200i64, 1710055800i64),
    ))

    // Verify the fall-back overlap on 2024-11-03 returns Ambiguous.
    let dt_amb = make_dt_ok(make_date_ok(2024, 11u8, 3u8), make_time_ok(1u8, 30u8, 0u8, 0u32), 0)
    assert(civil.LocalResolution.eq(
        in civil.TzifZone.resolve_local(in ny, dt_amb),
        in civil.LocalResolution.Ambiguous(1730611800i64, 1730615400i64),
    ))

    // Verify POSIX strptime leap seconds and expanded strftime specifiers.
    match civil.parse_strptime("2016-12-31 23:59:60", "%Y-%m-%d %H:%M:%S") {
        .Some(lp) => assert((lp.date.year == 2016) and (lp.time.hour == 23u8) and (lp.time.minute == 59u8) and (lp.time.second == 59u8)),
        .None => assert(false),
    }
    match civil.parse_strptime("2016-12-31 23:59:61", "%Y-%m-%d %H:%M:%S") {
        .Some(_) => assert(false),
        .None => {},
    }
    match civil.parse_strptime("9223372036854775807", "%s") {
        .Some(_) => assert(false),
        .None => {},
    }
    match civil.parse_strptime("1709669049 2020-W01", "%s %G-W%V") {
        .Some(_) => assert(false),
        .None => {},
    }
    match civil.parse_strptime("1709669049 2024-W10", "%s %G-W%V") {
        .Some(_) => {},
        .None => assert(false),
    }

    let sample_dt = make_dt_ok(make_date_ok(2024, 3u8, 5u8), make_time_ok(15u8, 4u8, 9u8, 123456000u32), -18000)

    let fmt1 = civil.format_strftime(sample_dt, "%C%y-%h-%e %I:%M:%S %p %R %r %D %:z %f%n%t%s")
    assert(String.as_str(fmt1) == "2024-Mar- 5 03:04:09 PM 15:04 03:04:09 PM 03/05/24 -05:00 123456000\n\t1709669049")
    match civil.parse_strptime(String.as_str(fmt1), "%C%y-%h-%e %I:%M:%S %p %R %r %D %:z %f%n%t%s") {
        .Some(p) => assert(civil.DateTime.eq(in p, in sample_dt)),
        .None => assert(false),
    }
}

fn verify_pem_conformance() needs Alloc {
    let empty_pem: Str = "-----BEGIN TEST-----\n-----END TEST-----\n"
    var saw_empty_strict = false
    let _ = pem.decode_strict(empty_pem) catch |e| {
        saw_empty_strict = pem.PemError.eq(in e, in pem.PemError.InvalidBase64)
        pem.PemBlock.from_bytes("ERR", "")
    }
    assert(saw_empty_strict)

    let lax_blk = pem.decode(empty_pem) catch |_| {
        assert(false)
        pem.PemBlock.from_bytes("ERR", "")
    }
    assert((String.as_str(lax_blk.label) == "TEST") and Vec.is_empty(lax_blk.der))
}

fn verify_lz4_conformance() needs Alloc {
    var dict = Vec.[u8].with_capacity(4096usize)
    for i in 0usize..64usize {
        let line = String.fmt("PHOSPHOR_WORKS_COMMON_DICT_ENTRY_{}_HEADER_PAYLOAD_SEQUENCE__", u64.from(i))
        Vec.extend_from_slice(inout dict, String.as_str(line))
    }
    var src = Vec.[u8].with_capacity(72000usize)
    for _ in 0usize..18usize {
        Vec.extend_from_slice(inout src, Vec.as_slice(dict))
    }

    // Independent blocks with dict and dict_id.
    var opts_bi = lz4.Lz4FrameOptions.new()
    opts_bi.block_max_size = lz4.Lz4BlockSize.Max64KB
    opts_bi.block_independence = true
    opts_bi.content_checksum = true
    opts_bi.dict_id = Option.[u32].Some(0x42421337u32)
    let comp_bi = lz4.compress_frame_with_dict(Vec.as_slice(src), Vec.as_slice(dict), opts_bi) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let dec_bi = lz4.decompress_frame_with_dict_and_limit(
        Vec.as_slice(comp_bi),
        Vec.as_slice(dict),
        Option.[u32].Some(0x42421337u32),
        1048576usize,
    ) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(dec_bi), Vec.as_slice(src)))

    // Wrong dict_id fails with DictIdMismatch.
    var saw_dict_mismatch = false
    let _ = lz4.decompress_frame_with_dict_and_limit(
        Vec.as_slice(comp_bi),
        Vec.as_slice(dict),
        Option.[u32].Some(0xDEADBEEFu32),
        1048576usize,
    ) catch |e| {
        saw_dict_mismatch = lz4.Lz4Error.eq(in e, in lz4.Lz4Error.DictIdMismatch)
        Vec.[u8].new()
    }
    assert(saw_dict_mismatch)

    // Dependent (linked) blocks with dict.
    var opts_bd = lz4.Lz4FrameOptions.new()
    opts_bd.block_max_size = lz4.Lz4BlockSize.Max64KB
    opts_bd.block_independence = false
    opts_bd.content_checksum = true
    let comp_bd = lz4.compress_frame_with_dict(Vec.as_slice(src), Vec.as_slice(dict), opts_bd) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let dec_bd = lz4.decompress_frame_with_dict(Vec.as_slice(comp_bd), Vec.as_slice(dict)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(dec_bd), Vec.as_slice(src)))

    // Streaming encoder and decoder with preset dict.
    var enc = lz4.Lz4FrameEncoder.[stream.Cursor].with_dict(stream.Cursor.new(), Vec.as_slice(dict), opts_bi) catch |_| {
        assert(false)
        return
    }
    stream.write_all(inout enc, Vec.as_slice(src)) catch |_| { assert(false) }
    let cur = lz4.Lz4FrameEncoder.[stream.Cursor].finish(move enc) catch |_| {
        assert(false)
        stream.Cursor.new()
    }
    var dec_s = lz4.Lz4FrameDecoder.[stream.Cursor].with_dict(
        stream.Cursor.from_bytes(stream.Cursor.as_slice(in cur)),
        Vec.as_slice(dict),
        Option.[u32].Some(0x42421337u32),
        1048576usize,
    )
    var out_s = Vec.[u8].new()
    let _ = stream.read_to_end(inout dec_s, inout out_s) catch |_| {
        assert(false)
        0usize
    }
    assert(bytes_eq(Vec.as_slice(out_s), Vec.as_slice(src)))
}

fn verify_mime_conformance() needs Alloc {
    // 1. RFC 2045 Quoted-Printable encode and decode with soft breaks and trailing whitespace.
    let qp_in: Str = "Subject=Test with trailing space \r\nAnd a very long line exceeding seventy-six characters to force a soft line break cleanly in UTF-8: caf\xC3\xA9\t"
    let qp_enc = mime.encode_quoted_printable(qp_in)
    let qp_s = String.as_str(qp_enc)
    // Verify no line exceeds 76 chars.
    var line_len: usize = 0usize
    var p: usize = 0usize
    let qn = Slice.len(qp_s)
    loop {
        if p >= qn {
            break
        }
        if (qp_s[p] == '\r') and ((p + 1usize) < qn) and (qp_s[p + 1usize] == '\n') {
            assert(line_len <= 76usize)
            line_len = 0usize
            p = p + 2usize
            continue
        }
        line_len = line_len + 1usize
        p = p + 1usize
    }
    assert(line_len <= 76usize)
    let qp_dec = mime.decode_quoted_printable(qp_s) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(qp_dec), qp_in))

    var saw_bad_qp = false
    let _ = mime.decode_quoted_printable("bad=ZZ") catch |e| {
        saw_bad_qp = mime.MimeError.eq(in e, in mime.MimeError.InvalidParameter)
        Vec.[u8].new()
    }
    assert(saw_bad_qp)

    // Verify RFC 5987 UTF-8 and ISO-8859-1 encoding and decoding.
    let r5987 = mime.encode_rfc5987("UTF-8", "en", "r\xC3\xA9sum\xC3\xA9 2026.pdf") catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(r5987) == "UTF-8'en'r%C3%A9sum%C3%A9%202026.pdf")
    let r5987_dec = mime.decode_rfc5987(String.as_str(r5987)) catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(r5987_dec) == "r\xC3\xA9sum\xC3\xA9 2026.pdf")

    let r5987_l1 = mime.encode_rfc5987("ISO-8859-1", "", "caf\xC3\xA9") catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(r5987_l1) == "ISO-8859-1''caf%E9")
    let r5987_l1_dec = mime.decode_rfc5987(String.as_str(r5987_l1)) catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(r5987_l1_dec) == "caf\xC3\xA9")

    var saw_l1_range = false
    let _ = mime.encode_rfc5987("ISO-8859-1", "", "\xE2\x82\xAC") catch |e| {
        saw_l1_range = mime.MimeError.eq(in e, in mime.MimeError.InvalidParameter)
        String.new()
    }
    assert(saw_l1_range)

    var saw_bad_utf8 = false
    let _ = mime.encode_rfc5987("UTF-8", "", "\xFF\xFE") catch |e| {
        saw_bad_utf8 = mime.MimeError.eq(in e, in mime.MimeError.InvalidParameter)
        String.new()
    }
    assert(saw_bad_utf8)

    // Verify RFC 2047 encoded-words and literal fallback for malformed words.
    let ew1 = mime.decode_encoded_words("=?UTF-8?B?SGVsbG8=?= =?UTF-8?B?V29ybGQ=?=") catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(ew1) == "HelloWorld")

    let ew2 = mime.decode_encoded_words("=?UTF-8?Q?a?=   =?UTF-8?Q?b?= _ =?UTF-8*en?Q?Caf=C3=A9_au_lait?=") catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(ew2) == "ab _ Caf\xC3\xA9 au lait")

    let ew3 = mime.decode_encoded_words("=?ISO-8859-1?Q?Keld_J=F8rn_Simonsen?=") catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(ew3) == "Keld J\xC3\xB8rn Simonsen")

    let ew4 = mime.decode_encoded_words("Hi =?UNKNOWN?B?SGk=?= =?UTF-8?B?SGVsbG8=?= =?UTF-8?Q?bad=ZZ?= =?UTF-8?B?IQ==?=") catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(ew4) == "Hi =?UNKNOWN?B?SGk=?= Hello =?UTF-8?Q?bad=ZZ?= !")
}

fn verify_sync_conformance() needs Alloc, Threads {
    // 1. Thread naming on host OS.
    thread.set_current_name("stria-conf")
    match target.os {
        .Linux => {
            let tn = thread.get_current_name()
            assert(String.as_str(tn) == "stria-conf")
        }
        _ => {},
    }

    // 2. Channel.rendezvous() true synchronous zero-capacity handoff.
    let rch = arc.Arc.[channel.Channel[i64]].new(channel.Channel.[i64].rendezvous())
    let rcap = arc.Arc.with_ref.[usize](in rch, |in c| channel.Channel.[i64].capacity(in c))
    let rlen = arc.Arc.with_ref.[usize](in rch, |in c| channel.Channel.[i64].len(in c))
    let is_rv = arc.Arc.with_ref.[bool](in rch, |in c| channel.Channel.[i64].is_rendezvous(in c))
    assert((rcap == 0usize) and (rlen == 0usize) and is_rv)

    // Verify try_send and send_timeout_ns fail with Full without a waiting receiver.
    let saw_full = arc.Arc.with_ref_alloc.[bool](in rch, |in c| needs Alloc {
        var hit = false
        channel.Channel.[i64].try_send(in c, 1i64) catch |e| {
            match e {
                .Full => { hit = true },
                .Closed => assert(false),
            }
        }
        hit
    })
    assert(saw_full)

    let saw_to = arc.Arc.with_ref_alloc.[bool](in rch, |in c| needs Alloc {
        var hit = false
        channel.Channel.[i64].send_timeout_ns(in c, 2i64, 5000000i64) catch |e| {
            match e {
                .Full => { hit = true },
                .Closed => assert(false),
            }
        }
        hit
    })
    assert(saw_to)
    let is_emp = arc.Arc.with_ref.[bool](in rch, |in c| channel.Channel.[i64].is_empty(in c))
    assert(is_emp)

    // Verify the sender blocks until the receiver takes each rendezvous value.
    let sender_done = arc.Arc.[Atomic[i64]].new(Atomic.new(0i64))
    let rch_s = arc.Arc.clone(in rch)
    let done_s = arc.Arc.clone(in sender_done)
    let h = Thread.spawn(own || -> i64 needs Alloc {
        for v in 1i64..6i64 {
            let val = v * 10i64
            arc.Arc.with_ref_alloc.[()](in rch_s, |in c| needs Alloc {
                channel.Channel.[i64].send(in c, val) catch |_| { assert(false) }
            })
            let _ = arc.Arc.with_ref.[i64](in done_s, |in a| {
                Atomic.store(in a, v, .seq_cst)
                v
            })
        }
        arc.Arc.with_ref.[()](in rch_s, |in c| {
            channel.Channel.[i64].close(in c)
        })
        1i64
    })

    var sum: i64 = 0i64
    loop {
        let got = arc.Arc.with_ref_alloc.[Option[i64]](in rch, |in c| needs Alloc {
            channel.Channel.[i64].recv(in c)
        })
        match got {
            .Some(v) => { sum = sum + v }
            .None => { break }
        }
    }
    assert(sum == 150i64)
    assert(JoinHandle.join(move h) == 1i64)
    let done_v = arc.Arc.with_ref.[i64](in sender_done, |in a| Atomic.load(in a, .seq_cst))
    assert(done_v == 5i64)
}

fn verify_bigint_conformance() needs Alloc {
    // 1. Checked to_u64 and to_i64 conversions.
    let umax = bigint.BigUint.from_u64(0xFFFF_FFFF_FFFF_FFFFu64)
    match bigint.BigUint.to_u64(in umax) {
        .Some(v) => assert(v == 0xFFFF_FFFF_FFFF_FFFFu64),
        .None => assert(false),
    }
    let u_over = bigint.BigUint.add(in umax, in bigint.BigUint.one())
    match bigint.BigUint.to_u64(in u_over) {
        .Some(_) => assert(false),
        .None => {},
    }

    let imin_val: i64 = (-9223372036854775807i64) - 1i64
    let bi_min = bigint.BigInt.from_i64(imin_val)
    let bi_max = bigint.BigInt.from_i64(9223372036854775807i64)
    match bigint.BigInt.to_i64(in bi_min) {
        .Some(v) => assert(v == imin_val),
        .None => assert(false),
    }
    match bigint.BigInt.to_i64(in bi_max) {
        .Some(v) => assert(v == 9223372036854775807i64),
        .None => assert(false),
    }
    let bi_under = bigint.BigInt.sub(in bi_min, in bigint.BigInt.one())
    match bigint.BigInt.to_i64(in bi_under) {
        .Some(_) => assert(false),
        .None => {},
    }
    match bigint.BigInt.to_u64(in bi_min) {
        .Some(_) => assert(false),
        .None => {},
    }

    // 2. Euclidean div_euclid / rem_euclid across all four sign combinations.
    let p7 = bigint.BigInt.from_i64(7i64)
    let m7 = bigint.BigInt.from_i64(-7i64)
    let p3 = bigint.BigInt.from_i64(3i64)
    let m3 = bigint.BigInt.from_i64(-3i64)
    let q_pp = bigint.BigInt.div_euclid(in p7, in p3) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let r_pp = bigint.BigInt.rem_euclid(in p7, in p3) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    assert(bigint.BigInt.eq(in q_pp, in bigint.BigInt.from_i64(2i64)) and bigint.BigInt.eq(in r_pp, in bigint.BigInt.from_i64(1i64)))

    let q_np = bigint.BigInt.div_euclid(in m7, in p3) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let r_np = bigint.BigInt.rem_euclid(in m7, in p3) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    assert(bigint.BigInt.eq(in q_np, in bigint.BigInt.from_i64(-3i64)) and bigint.BigInt.eq(in r_np, in bigint.BigInt.from_i64(2i64)))

    let q_pn = bigint.BigInt.div_euclid(in p7, in m3) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let r_pn = bigint.BigInt.rem_euclid(in p7, in m3) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    assert(bigint.BigInt.eq(in q_pn, in bigint.BigInt.from_i64(-2i64)) and bigint.BigInt.eq(in r_pn, in bigint.BigInt.from_i64(1i64)))

    let q_nn = bigint.BigInt.div_euclid(in m7, in m3) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let r_nn = bigint.BigInt.rem_euclid(in m7, in m3) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    assert(bigint.BigInt.eq(in q_nn, in bigint.BigInt.from_i64(3i64)) and bigint.BigInt.eq(in r_nn, in bigint.BigInt.from_i64(2i64)))

    // 3. LCM and extended_gcd Bezout identity.
    let ul = bigint.BigUint.lcm(in bigint.BigUint.from_u64(12u64), in bigint.BigUint.from_u64(18u64))
    assert(bigint.BigUint.eq(in ul, in bigint.BigUint.from_u64(36u64)))
    let il = bigint.BigInt.lcm(in bigint.BigInt.from_i64(-21i64), in bigint.BigInt.from_i64(6i64))
    assert(bigint.BigInt.eq(in il, in bigint.BigInt.from_i64(42i64)))

    let eg_a = bigint.BigInt.from_str("-123456789012345678901234567890") catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let eg_b = bigint.BigInt.from_str("98765432109876543210987654321") catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let (g, x, y) = bigint.BigInt.extended_gcd(in eg_a, in eg_b)
    let ax = bigint.BigInt.mul(in eg_a, in x)
    let by = bigint.BigInt.mul(in eg_b, in y)
    let bezout = bigint.BigInt.add(in ax, in by)
    assert(bigint.BigInt.eq(in bezout, in g))
    assert(bigint.BigInt.eq(in g, in bigint.BigInt.gcd(in eg_a, in eg_b)))

    // 4. Multi-limb signed two's-complement bitwise ops and shifts.
    let a = bigint.BigInt.from_str("-1180591620722298021769") catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let b = bigint.BigInt.from_str("-73786976297720606465") catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let c = bigint.BigInt.from_str("295147905180784481621") catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let s_not = bigint.BigInt.to_str(in bigint.BigInt.bit_not(in a))
    let s_and = bigint.BigInt.to_str(in bigint.BigInt.bit_and(in a, in b))
    let s_or = bigint.BigInt.to_str(in bigint.BigInt.bit_or(in a, in c))
    let s_xor_ab = bigint.BigInt.to_str(in bigint.BigInt.bit_xor(in a, in b))
    let s_xor_ac = bigint.BigInt.to_str(in bigint.BigInt.bit_xor(in a, in c))
    assert(String.as_str(s_not) == "1180591620722298021768")
    assert(String.as_str(s_and) == "-1254378597019426877321")
    assert(String.as_str(s_or) == "-1180591620722276704905")
    assert(String.as_str(s_xor_ab) == "1254378597018835126408")
    assert(String.as_str(s_xor_ac) == "-1475739525903039869662")
    let a_shr = bigint.BigInt.shr(in a, 5) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let a_shl = bigint.BigInt.shl(in a, 3) catch |_| {
        assert(false)
        bigint.BigInt.zero()
    }
    let s_shr = bigint.BigInt.to_str(in a_shr)
    let s_shl = bigint.BigInt.to_str(in a_shl)
    assert(String.as_str(s_shr) == "-36893488147571813181")
    assert(String.as_str(s_shl) == "-9444732965778384174152")

    // 5. Signed little-endian two's-complement byte serialization roundtrips.
    let vals: [i64; 8] = [0i64, 127i64, 128i64, -1i64, -128i64, -129i64, 32768i64, -32769i64]
    for i in 0usize..8usize {
        let bv = bigint.BigInt.from_i64(vals[i])
        let le = bigint.BigInt.to_le_bytes_signed(in bv)
        let back = bigint.BigInt.from_le_bytes_signed(Vec.as_slice(le))
        assert(bigint.BigInt.eq(in bv, in back))
    }
    let le_a = bigint.BigInt.to_le_bytes_signed(in a)
    let back_a = bigint.BigInt.from_le_bytes_signed(Vec.as_slice(le_a))
    assert(bigint.BigInt.eq(in a, in back_a))
}

fn main() needs Alloc, Threads {
    verify_dns_conformance()
    verify_http_conformance()
    verify_uuid_conformance()
    verify_civil_conformance()
    verify_pem_conformance()
    verify_lz4_conformance()
    verify_mime_conformance()
    verify_sync_conformance()
    verify_bigint_conformance()
    io.println("protocols-formats-conformance-ok")
}
)stria";

constexpr std::string_view kLz4DictInteropProgram = R"stria(
module main

import std/compress/lz4 as lz4
import std/env as env
import std/fs as fs
import std/io as io
import std/io/stream as stream

fn main() needs Alloc {
    let argv = env.args() catch |_| {
        assert(false)
        Vec.[String].new()
    }
    assert(Vec.len(argv) >= 5usize)
    let mode = String.as_str(argv[1usize])
    let dict_path = String.as_str(argv[2usize])
    let in_path = String.as_str(argv[3usize])
    let out_path = String.as_str(argv[4usize])
    let dict = fs.read_file(dict_path) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let src = fs.read_file(in_path) catch |_| {
        assert(false)
        Vec.[u8].new()
    }

    if mode == "enc-bi" {
        var opts = lz4.Lz4FrameOptions.new()
        opts.block_max_size = lz4.Lz4BlockSize.Max64KB
        opts.block_independence = true
        opts.content_checksum = true
        let comp = lz4.compress_frame_with_dict(Vec.as_slice(src), Vec.as_slice(dict), opts) catch |_| {
            assert(false)
            Vec.[u8].new()
        }
        fs.write_file(out_path, Vec.as_slice(comp)) catch |_| { assert(false) }
    } else if mode == "enc-bd" {
        var opts = lz4.Lz4FrameOptions.new()
        opts.block_max_size = lz4.Lz4BlockSize.Max64KB
        opts.block_independence = false
        opts.content_checksum = true
        let comp = lz4.compress_frame_with_dict(Vec.as_slice(src), Vec.as_slice(dict), opts) catch |_| {
            assert(false)
            Vec.[u8].new()
        }
        fs.write_file(out_path, Vec.as_slice(comp)) catch |_| { assert(false) }
    } else if mode == "dec" {
        let dec = lz4.decompress_frame_with_dict(Vec.as_slice(src), Vec.as_slice(dict)) catch |_| {
            assert(false)
            Vec.[u8].new()
        }
        fs.write_file(out_path, Vec.as_slice(dec)) catch |_| { assert(false) }
    } else if mode == "dec-stream" {
        var d = lz4.Lz4FrameDecoder.[stream.Cursor].with_dict(
            stream.Cursor.from_bytes(Vec.as_slice(src)),
            Vec.as_slice(dict),
            Option.[u32].None,
            1048576usize,
        )
        var out = Vec.[u8].new()
        let _ = stream.read_to_end(inout d, inout out) catch |_| {
            assert(false)
            0usize
        }
        fs.write_file(out_path, Vec.as_slice(out)) catch |_| { assert(false) }
    } else {
        assert(false)
    }
    io.println("lz4-dict-interop-ok")
}
)stria";

void checkSevenTargetMatrix(const std::string& compilerBin, const std::string& stdDir)
{
    for (const char* mod : kConformanceModules) {
        const std::string fullPath = (std::filesystem::path(stdDir) / mod).string();
        for (const char* triple : kAllSevenTargetTriples) {
            SCOPED_TRACE(compilerBin + " check " + mod + " @ " + triple);
            const ProcResult res = runCommand({
                compilerBin,
                "check",
                "--no-cache",
                "--json",
                "--target",
                triple,
                fullPath,
            });
            EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
            EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
            EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << res.stdoutText;
            EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << res.stdoutText;
        }
    }
    for (const OsTargetCheck& check : kOsModuleChecks) {
        const std::string fullPath = (std::filesystem::path(stdDir) / check.modulePath).string();
        SCOPED_TRACE(compilerBin + " check " + check.modulePath + " @ " + check.triple);
        const ProcResult res = runCommand({
            compilerBin,
            "check",
            "--no-cache",
            "--json",
            "--target",
            check.triple,
            fullPath,
        });
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << res.stdoutText;
    }
}

TEST(StdProtocolsFormatsConformanceTest, BootstrapSevenTargetsAndEndToEnd)
{
    const std::string stdDir = stdDirStr();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir);

    // Check all modified std modules across all 7 target triples with bootstrap.
    checkSevenTargetMatrix(std::string(STRIA_BOOTSTRAP_BIN_PATH), stdDir);

    // Emit C11 with bootstrap, compile with every C compiler, and run the program.
    const auto dir = StriaTest::makeUniqueTempDir("stria_protocols_formats_conf_boot");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedConformanceProgram));

    const auto cPath = guard.path() / "conf_boot.c";
    const ProcResult emitRes = runCommand({
        std::string(STRIA_BOOTSTRAP_BIN_PATH),
        "emit-c",
        mainPath.string(),
        "-o",
        cPath.string(),
    });
    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    for (size_t i = 0; i < compilers.size(); ++i) {
        const std::string ccTag = std::filesystem::path(compilers[i]).filename().string();
        SCOPED_TRACE(ccTag);
        const auto binPath = guard.path() / ("conf_boot_" + ccTag + "_" + std::to_string(i));
        std::string buildErr;
        const bool built = buildThreadedProgram(cPath, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << ccTag << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << ccTag << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << ccTag << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "protocols-formats-conformance-ok\n") << ccTag;
    }

    // Verify live lz4 preset-dictionary interoperability when lz4 is on PATH.
    if (StriaTest::hasExecutableInPath("lz4")) {
        const auto lz4SrcPath = guard.path() / "lz4_interop.stria";
        const auto lz4CPath = guard.path() / "lz4_interop.c";
        const auto lz4BinPath = guard.path() / "lz4_interop";
        ASSERT_TRUE(StriaTest::writeTextFile(lz4SrcPath, kLz4DictInteropProgram));
        const ProcResult emitLz4 = runCommand({
            std::string(STRIA_BOOTSTRAP_BIN_PATH),
            "emit-c",
            lz4SrcPath.string(),
            "-o",
            lz4CPath.string(),
        });
        ASSERT_EQ(emitLz4.exitCode, 0) << emitLz4.stderrText;
        EXPECT_TRUE(emitLz4.stderrText.empty()) << emitLz4.stderrText;
        std::string buildErr;
        ASSERT_TRUE(buildStandaloneProgram(lz4CPath, compilers[0], lz4BinPath, buildErr)) << buildErr;

        std::string dictData;
        for (int i = 0; i < 64; ++i) {
            dictData += "PHOSPHOR_LZ4_LIVE_CLI_INTEROP_DICT_BLOCK_" + std::to_string(i) + "_DATA__";
        }
        std::string payloadData;
        for (int i = 0; i < 20; ++i) {
            payloadData += dictData;
        }
        const auto dictFile = guard.path() / "dict.bin";
        const auto rawFile = guard.path() / "payload.bin";
        ASSERT_TRUE(StriaTest::writeTextFile(dictFile, dictData));
        ASSERT_TRUE(StriaTest::writeTextFile(rawFile, payloadData));

        // Compress with Stria and decompress with the lz4 CLI.
        for (const char* mode : {"enc-bi", "enc-bd"}) {
            SCOPED_TRACE(mode);
            const auto striaComp = guard.path() / (std::string("stria_") + mode + ".lz4");
            const auto cliDec = guard.path() / (std::string("cli_dec_") + mode + ".bin");
            const ProcResult encRes = runCommand({
                lz4BinPath.string(),
                mode,
                dictFile.string(),
                rawFile.string(),
                striaComp.string(),
            });
            EXPECT_EQ(encRes.exitCode, 0) << encRes.stderrText;
            EXPECT_TRUE(encRes.stderrText.empty()) << encRes.stderrText;
            EXPECT_EQ(encRes.stdoutText, "lz4-dict-interop-ok\n");
            if (encRes.exitCode != 0) {
                continue;
            }
            const ProcResult cliDecRes = runCommand({
                "lz4",
                "-d",
                "-f",
                "-q",
                "-D",
                dictFile.string(),
                striaComp.string(),
                cliDec.string(),
            });
            EXPECT_EQ(cliDecRes.exitCode, 0) << cliDecRes.stderrText;
            if (cliDecRes.exitCode != 0) {
                continue;
            }
            std::string cliDecBytes;
            EXPECT_TRUE(StriaSelfHost::readFileBytes(cliDec, cliDecBytes));
            EXPECT_EQ(cliDecBytes, payloadData);
        }

        // Compress with the lz4 CLI and decompress with Stria.
        for (const char* flag : {"-BI", "-BD"}) {
            SCOPED_TRACE(flag);
            const auto cliComp = guard.path() / (std::string("cli_") + flag + ".lz4");
            const ProcResult cliEncRes = runCommand({
                "lz4",
                "-f",
                "-q",
                "-B4",
                flag,
                "-D",
                dictFile.string(),
                rawFile.string(),
                cliComp.string(),
            });
            EXPECT_EQ(cliEncRes.exitCode, 0) << cliEncRes.stderrText;
            if (cliEncRes.exitCode != 0) {
                continue;
            }

            for (const char* decMode : {"dec", "dec-stream"}) {
                SCOPED_TRACE(decMode);
                const auto striaDec = guard.path() / (std::string("stria_") + decMode + "_" + flag + ".bin");
                const ProcResult decRes = runCommand({
                    lz4BinPath.string(),
                    decMode,
                    dictFile.string(),
                    cliComp.string(),
                    striaDec.string(),
                });
                EXPECT_EQ(decRes.exitCode, 0) << decRes.stderrText;
                EXPECT_TRUE(decRes.stderrText.empty()) << decRes.stderrText;
                EXPECT_EQ(decRes.stdoutText, "lz4-dict-interop-ok\n");
                if (decRes.exitCode != 0) {
                    continue;
                }
                std::string striaDecBytes;
                EXPECT_TRUE(StriaSelfHost::readFileBytes(striaDec, striaDecBytes));
                EXPECT_EQ(striaDecBytes, payloadData);
            }
        }
    }
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdProtocolsFormatsConformanceTest, SelfHostNativeSevenTargetsC11AndElf64)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDir = stdDirStr();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir);

    // Check all modified std modules across all 7 target triples with self-hosted native.
    checkSevenTargetMatrix(selfHost->native.string(), stdDir);

    const auto dir = StriaTest::makeUniqueTempDir("stria_protocols_formats_conf_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedConformanceProgram));

    // Emit C11 with the self-hosted compiler, compile it, and run the binary.
    const auto selfCPath = guard.path() / "conf_selfhost.c";
    const ProcResult emitSelfC = runCommand({
        selfHost->native.string(),
        "emit-c",
        mainPath.string(),
        "-o",
        selfCPath.string(),
    });
    ASSERT_EQ(emitSelfC.exitCode, 0) << "stdout:\n" << emitSelfC.stdoutText << "\nstderr:\n" << emitSelfC.stderrText;
    EXPECT_TRUE(emitSelfC.stderrText.empty()) << emitSelfC.stderrText;

    const auto selfCBin = guard.path() / "conf_selfhost_c11";
    std::string buildErr;
    ASSERT_TRUE(buildThreadedProgram(selfCPath, compilers[0], selfCBin, buildErr)) << buildErr;
    const ProcResult runSelfC = runCommand({selfCBin.string()});
    ASSERT_EQ(runSelfC.exitCode, 0) << runSelfC.stderrText;
    EXPECT_TRUE(runSelfC.stderrText.empty()) << runSelfC.stderrText;
    EXPECT_EQ(runSelfC.stdoutText, "protocols-formats-conformance-ok\n");

    // Build and execute the native ELF64 binary with an empty PATH.
    const auto nativeBin = guard.path() / "conf_selfhost_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildNative = runCommand({
            selfHost->native.string(),
            "build-native",
            "--no-cache",
            mainPath.string(),
            "-o",
            nativeBin.string(),
        });
        ASSERT_EQ(buildNative.exitCode, 0) << "stdout:\n"
                                           << buildNative.stdoutText << "\nstderr:\n"
                                           << buildNative.stderrText;
        EXPECT_TRUE(buildNative.stderrText.empty()) << buildNative.stderrText;
    }
    const ProcResult runNative = runCommand({nativeBin.string()});
    ASSERT_EQ(runNative.exitCode, 0) << runNative.stderrText;
    EXPECT_TRUE(runNative.stderrText.empty()) << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, "protocols-formats-conformance-ok\n");
}
#endif

} // namespace StdProtocolsFormatsConformanceDetail
