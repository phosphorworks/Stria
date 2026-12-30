// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#if defined(__linux__) && defined(__x86_64__)
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#endif

namespace StdTls13X509FullSpecTestDetail {

using StriaSelfHost::buildStandaloneProgram;
using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

const std::vector<const char*>& crossOsTargets()
{
    static const std::vector<const char*> kTargets = {
        "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
        "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
    };
    return kTargets;
}

const std::vector<const char*>& checkMatrixModules()
{
    static const std::vector<const char*> kModules = {
        "crypto/x509.stria",
        "crypto/tls13.stria",
        "http/client.stria",
    };
    return kModules;
}

void verifyCheckMatrix(const std::string& compilerBin)
{
    const std::filesystem::path stdRoot = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    std::vector<std::string> mods;
    for (const char* relMod : checkMatrixModules()) {
        mods.emplace_back(relMod);
    }
    std::vector<std::string> tgts;
    for (const char* target : crossOsTargets()) {
        tgts.emplace_back(target);
    }
    const auto outcome = StriaSelfHost::checkStdModuleMatrix(compilerBin, stdRoot, mods, tgts);
    for (const auto& missing : outcome.missingModules) {
        ADD_FAILURE() << "missing std module: " << missing;
    }
    ASSERT_EQ(outcome.targets.size(), tgts.size());
    for (const auto& tc : outcome.targets) {
        SCOPED_TRACE(tc.target);
        EXPECT_EQ(tc.result.exitCode, 0) << "stdout:\n"
                                         << tc.result.stdoutText << "\nstderr:\n"
                                         << tc.result.stderrText;
        EXPECT_TRUE(tc.result.stderrText.empty()) << tc.result.stderrText;
        EXPECT_NE(tc.result.stdoutText.find("\"ok\":true"), std::string::npos) << tc.result.stdoutText;
        EXPECT_NE(tc.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << tc.result.stdoutText;
    }
}

void runOpenSslChecked(const std::vector<std::string>& args)
{
    const ProcResult res = runCommand(args);
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
}

std::string toHex(std::string_view raw)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(raw.size() * 2U);
    for (unsigned char ch : raw) {
        out.push_back(kHex[(ch >> 4U) & 0x0FU]);
        out.push_back(kHex[ch & 0x0FU]);
    }
    return out;
}

constexpr std::string_view kFullSpecE2EProgram = R"stria(
module main

import std/crypto/p384 as p384
import std/crypto/sha512 as sha512
import std/crypto/tls13 as tls13
import std/crypto/x509 as x509
import std/encoding/asn1 as asn1
import std/encoding/bin as bin
import std/fs/ops as fs_ops
import std/io/stream as stream
import std/mem as mem
import std/net/addr as addr
import std/rand/csprng as csprng
import std/time/civil as civil

@flat
struct Buf32 {
    bytes: [u8; 32],
}

@flat
struct Buf48 {
    bytes: [u8; 48],
}

@flat
struct Buf64 {
    bytes: [u8; 64],
}

@flat
struct Buf97 {
    bytes: [u8; 97],
}

struct MemPipe {
    buf: Vec[u8],
    pos: usize,
}

impl MemPipe {
    fn new() -> Self {
        Self.{
            buf: Vec.[u8].new(),
            pos: 0usize,
        }
    }
}

impl stream.Read for MemPipe {
    fn read(inout self: Self, inout dst: view mut [u8]) -> usize fails stream.IoError {
        let avail = Vec.len(self.buf) - self.pos
        if avail == 0usize {
            return 0usize
        }
        let want = Slice.len(dst)
        let take = if avail < want { avail } else { want }
        for i in 0usize..take {
            dst[i] = self.buf[self.pos + i]
        }
        self.pos = self.pos + take
        if self.pos == Vec.len(self.buf) {
            Vec.clear(inout self.buf)
            self.pos = 0usize
        }
        take
    }
}

impl stream.Write for MemPipe {
    fn write(inout self: Self, src: view [u8]) -> usize needs Alloc fails stream.IoError {
        Vec.extend_from_slice(inout self.buf, src)
        Slice.len(src)
    }

    fn flush(inout self: Self) needs Alloc fails stream.IoError {}
}

fn fill_seed_32(base: u8) -> [u8; 32] {
    var out = Buf32.{ ..zeroed }
    for i in 0usize..32usize {
        out.bytes[i] = base +% u8.trunc((i * 7usize) + 3usize)
    }
    out.bytes
}

fn fill_scalar_48(base: u8) -> [u8; 48] {
    var out = Buf48.{ ..zeroed }
    for i in 0usize..48usize {
        out.bytes[i] = base +% u8.trunc((i * 5usize) + 11usize)
    }
    out.bytes[0usize] = 0x10u8 +% (base & 0x3Fu8)
    out.bytes
}

fn push_u16_be(inout buf: Vec[u8], v: u16) needs Alloc {
    Vec.push(inout buf, u8.trunc((v >> 8u16) & 0xFFu16))
    Vec.push(inout buf, u8.trunc(v & 0xFFu16))
}

fn push_u24_be(inout buf: Vec[u8], v: usize) needs Alloc {
    Vec.push(inout buf, u8.trunc((v >> 16usize) & 0xFFusize))
    Vec.push(inout buf, u8.trunc((v >> 8usize) & 0xFFusize))
    Vec.push(inout buf, u8.trunc(v & 0xFFusize))
}

fn wrap_hs(msg_type: u8, body: view [u8]) -> Vec[u8] needs Alloc {
    var out = Vec.[u8].with_capacity(4usize + Slice.len(body))
    Vec.push(inout out, msg_type)
    push_u24_be(inout out, Slice.len(body))
    Vec.extend_from_slice(inout out, body)
    move out
}

fn write_plain_hs(inout pipe: MemPipe, hs_msg: view [u8]) needs Alloc {
    let n = Slice.len(hs_msg)
    let hdr: [u8; 5] = [
        tls13.CT_HANDSHAKE,
        0x03u8,
        0x03u8,
        u8.trunc((n >> 8usize) & 0xFFusize),
        u8.trunc(n & 0xFFusize),
    ]
    Vec.extend_from_slice(inout pipe.buf, Slice.as_view(hdr))
    Vec.extend_from_slice(inout pipe.buf, hs_msg)
}

fn build_hrr_msg(session_id: view [u8], cipher_id: u16, selected_group: u16, cookie: view [u8]) -> Vec[u8] needs Alloc {
    let hrr_rand: [u8; 32] = [
        0xCFu8, 0x21u8, 0xADu8, 0x74u8, 0xE5u8, 0x9Au8, 0x61u8, 0x11u8,
        0xBEu8, 0x1Du8, 0x8Cu8, 0x02u8, 0x1Eu8, 0x65u8, 0xB8u8, 0x91u8,
        0xC2u8, 0xA2u8, 0x11u8, 0x16u8, 0x7Au8, 0xBBu8, 0x8Cu8, 0x5Eu8,
        0x07u8, 0x9Eu8, 0x09u8, 0xE2u8, 0xC8u8, 0xA8u8, 0x33u8, 0x9Cu8,
    ]
    var body = Vec.[u8].with_capacity(128usize)
    push_u16_be(inout body, tls13.TLS_VERSION_1_2)
    Vec.extend_from_slice(inout body, Slice.as_view(hrr_rand))
    Vec.push(inout body, u8.trunc(Slice.len(session_id)))
    Vec.extend_from_slice(inout body, session_id)
    push_u16_be(inout body, cipher_id)
    Vec.push(inout body, 0u8)

    var exts = Vec.[u8].new()
    push_u16_be(inout exts, tls13.EXT_SUPPORTED_VERSIONS)
    push_u16_be(inout exts, 2u16)
    push_u16_be(inout exts, tls13.TLS_VERSION_1_3)
    push_u16_be(inout exts, tls13.EXT_KEY_SHARE)
    push_u16_be(inout exts, 2u16)
    push_u16_be(inout exts, selected_group)
    if Slice.len(cookie) > 0usize {
        push_u16_be(inout exts, tls13.EXT_COOKIE)
        push_u16_be(inout exts, u16.trunc(2usize + Slice.len(cookie)))
        push_u16_be(inout exts, u16.trunc(Slice.len(cookie)))
        Vec.extend_from_slice(inout exts, cookie)
    }
    push_u16_be(inout body, u16.trunc(Vec.len(exts)))
    Vec.extend_from_slice(inout body, Vec.as_slice(exts))
    wrap_hs(tls13.HS_SERVER_HELLO, Vec.as_slice(body))
}

fn extract_single_plain_hs(inout pipe: MemPipe) -> Vec[u8] needs Alloc {
    let avail = Vec.len(pipe.buf) - pipe.pos
    assert(avail >= 9usize)
    assert(pipe.buf[pipe.pos] == tls13.CT_HANDSHAKE)
    let rlen = usize.from(bin.read_u16_be(Vec.as_slice(pipe.buf), pipe.pos + 3usize))
    assert(avail == (5usize + rlen))
    var out = Vec.[u8].with_capacity(rlen)
    Vec.extend_from_slice(inout out, Slice.sub(Vec.as_slice(pipe.buf), pipe.pos + 5usize, pipe.pos + 5usize + rlen))
    Vec.clear(inout pipe.buf)
    pipe.pos = 0usize
    move out
}

fn find_ch_session_id(ch_raw: view [u8]) -> Vec[u8] needs Alloc {
    let sid_len = usize.from(ch_raw[38usize])
    var sid = Vec.[u8].with_capacity(sid_len)
    Vec.extend_from_slice(inout sid, Slice.sub(ch_raw, 39usize, 39usize + sid_len))
    move sid
}

fn find_ch_key_share_and_cookie(ch_raw: view [u8], want_group: u16) -> (Vec[u8], Vec[u8]) needs Alloc {
    let body = Slice.sub(ch_raw, 4usize, Slice.len(ch_raw))
    let sid_len = usize.from(body[34usize])
    var pos = 35usize + sid_len
    let cs_len = usize.from(bin.read_u16_be(body, pos))
    pos = pos + 2usize + cs_len
    let comp_len = usize.from(body[pos])
    pos = pos + 1usize + comp_len
    let exts_len = usize.from(bin.read_u16_be(body, pos))
    pos = pos + 2usize
    let end = pos + exts_len

    var share = Vec.[u8].new()
    var cookie = Vec.[u8].new()
    loop {
        if pos >= end {
            break
        }
        let etype = bin.read_u16_be(body, pos)
        let elen = usize.from(bin.read_u16_be(body, pos + 2usize))
        pos = pos + 4usize
        let edata = Slice.sub(body, pos, pos + elen)
        pos = pos + elen
        if etype == tls13.EXT_KEY_SHARE {
            let grp = bin.read_u16_be(edata, 2usize)
            let klen = usize.from(bin.read_u16_be(edata, 4usize))
            if grp == want_group {
                Vec.extend_from_slice(inout share, Slice.sub(edata, 6usize, 6usize + klen))
            }
        } else if etype == tls13.EXT_COOKIE {
            let ck_len = usize.from(bin.read_u16_be(edata, 0usize))
            Vec.extend_from_slice(inout cookie, Slice.sub(edata, 2usize, 2usize + ck_len))
        }
    }
    (move share, move cookie)
}

fn test_x509_p384_and_name_constraints() needs Alloc {
    let t_start = civil.DateTime.utc(
        civil.Date.new(2025, 1u8, 1u8) catch |_| {
            assert(false)
            civil.Date.default() },
        civil.Time.hms(0u8, 0u8, 0u8) catch |_| {
            assert(false)
            civil.Time.midnight() },
    ) catch |_| {
            assert(false)
            civil.DateTime.default() }
    let t_end = civil.DateTime.utc(
        civil.Date.new(2030, 1u8, 1u8) catch |_| {
            assert(false)
            civil.Date.default() },
        civil.Time.hms(0u8, 0u8, 0u8) catch |_| {
            assert(false)
            civil.Time.midnight() },
    ) catch |_| {
            assert(false)
            civil.DateTime.default() }
    let now_valid = civil.DateTime.to_unix_secs(
        civil.DateTime.utc(
            civil.Date.new(2026, 6u8, 15u8) catch |_| {
            assert(false)
            civil.Date.default() },
            civil.Time.hms(12u8, 0u8, 0u8) catch |_| {
            assert(false)
            civil.Time.midnight() },
        ) catch |_| {
            assert(false)
            civil.DateTime.default() },
    )

    // 1. P-384 Root -> P-384 Intermediate (with DNS + IPv4 + IPv6 NameConstraints) -> P-384 Leaf.
    let root_sk = fill_scalar_48(0x11u8)
    let root_pk = p384.public_key_from_scalar(Slice.as_view(root_sk)) catch |_| {
        assert(false)
        (Buf97.{ ..zeroed }).bytes
    }
    let root_params = x509.CertParams.ca(1u64, "P384 Root CA", "P384 Root CA", t_start, t_end, true, 1u32)
    let root_der = x509.build_certificate_p384(in root_params, x509.PublicKey.P384(root_pk), Slice.as_view(root_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let root_cert = x509.parse_der(Vec.as_slice(root_der)) catch |_| {
        assert(false)
        return
    }
    var anchors = Vec.[x509.Certificate].new()
    Vec.push(inout anchors, move root_cert)

    let inter_sk = fill_scalar_48(0x22u8)
    let inter_pk = p384.public_key_from_scalar(Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        (Buf97.{ ..zeroed }).bytes
    }
    var inter_params = x509.CertParams.ca(2u64, "Constrained P384 CA", "P384 Root CA", t_start, t_end, true, 0u32)
    x509.CertParams.add_permitted_dns(inout inter_params, "example.com")
    x509.CertParams.add_permitted_dns(inout inter_params, ".corp.test")
    x509.CertParams.add_excluded_dns(inout inter_params, "secret.example.com")
    let v4_perm = x509.IpSubtree.v4_cidr(addr.IpV4.new(10u8, 0u8, 0u8, 0u8), 8u8) catch |_| {
        assert(false)
        x509.IpSubtree.v4(addr.IPV4_UNSPECIFIED, addr.IPV4_UNSPECIFIED)
    }
    let v4_excl = x509.IpSubtree.v4_cidr(addr.IpV4.new(10u8, 99u8, 0u8, 0u8), 16u8) catch |_| {
        assert(false)
        x509.IpSubtree.v4(addr.IPV4_UNSPECIFIED, addr.IPV4_UNSPECIFIED)
    }
    let v6_base = addr.Ipv6Addr.parse("2001:db8::") catch |_| {
        assert(false)
        addr.IPV6_UNSPECIFIED
    }
    let v6_bad = addr.Ipv6Addr.parse("2001:db8:bad::") catch |_| {
        assert(false)
        addr.IPV6_UNSPECIFIED
    }
    let v6_perm = x509.IpSubtree.v6_cidr(v6_base, 32u8) catch |_| {
        assert(false)
        x509.IpSubtree.v6(addr.IPV6_UNSPECIFIED, addr.IPV6_UNSPECIFIED)
    }
    let v6_excl = x509.IpSubtree.v6_cidr(v6_bad, 48u8) catch |_| {
        assert(false)
        x509.IpSubtree.v6(addr.IPV6_UNSPECIFIED, addr.IPV6_UNSPECIFIED)
    }
    x509.CertParams.add_permitted_ip(inout inter_params, v4_perm)
    x509.CertParams.add_excluded_ip(inout inter_params, v4_excl)
    x509.CertParams.add_permitted_ip(inout inter_params, v6_perm)
    x509.CertParams.add_excluded_ip(inout inter_params, v6_excl)

    let inter_der = x509.build_certificate_p384(in inter_params, x509.PublicKey.P384(inter_pk), Slice.as_view(root_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }

    let leaf_sk = fill_scalar_48(0x33u8)
    let leaf_pk = p384.public_key_from_scalar(Slice.as_view(leaf_sk)) catch |_| {
        assert(false)
        (Buf97.{ ..zeroed }).bytes
    }

    // Valid leaf inside all permitted DNS, IPv4, and IPv6 subtrees and outside all excluded subtrees.
    var good_p = x509.CertParams.leaf(3u64, "api.example.com", "Constrained P384 CA", t_start, t_end)
    x509.CertParams.add_dns(inout good_p, "api.example.com")
    x509.CertParams.add_dns(inout good_p, "sub.corp.test")
    x509.CertParams.add_ip(inout good_p, addr.IpAddr.V4(addr.IpV4.new(10u8, 1u8, 2u8, 3u8)))
    let v6_ok = addr.Ipv6Addr.parse("2001:db8::1") catch |_| {
            assert(false)
            addr.IPV6_UNSPECIFIED }
    x509.CertParams.add_ip(inout good_p, addr.IpAddr.V6(v6_ok))
    let good_der = x509.build_certificate_p384(in good_p, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var good_chain = Vec.[x509.Certificate].new()
    Vec.push(inout good_chain, x509.parse_der(Vec.as_slice(good_der)) catch |_| {
            assert(false)
            return })
    Vec.push(inout good_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
            assert(false)
            return })

    x509.verify_chain(Vec.as_slice(good_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("API.EXAMPLE.COM"), true) catch |_| {
        assert(false)
    }
    x509.verify_chain(Vec.as_slice(good_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("sub.corp.test"), true) catch |_| {
        assert(false)
    }
    x509.verify_chain(Vec.as_slice(good_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("10.1.2.3"), true) catch |_| {
        assert(false)
    }
    x509.verify_chain(Vec.as_slice(good_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("2001:db8::1"), true) catch |_| {
        assert(false)
    }

    // Negative DNS NameConstraints cases cover outside permitted, excluded, wildcard, and CN fallback.
    var bad_dns1 = x509.CertParams.leaf(4u64, "notexample.com", "Constrained P384 CA", t_start, t_end)
    x509.CertParams.add_dns(inout bad_dns1, "notexample.com")
    let bd1_der = x509.build_certificate_p384(in bad_dns1, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var bd1_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bd1_chain, x509.parse_der(Vec.as_slice(bd1_der)) catch |_| {
            assert(false)
            return })
    Vec.push(inout bd1_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
            assert(false)
            return })
    var saw_nc1 = false
    x509.verify_chain(Vec.as_slice(bd1_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("notexample.com"), true) catch |e| {
        saw_nc1 = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc1)

    var bad_dns2 = x509.CertParams.leaf(5u64, "secret.example.com", "Constrained P384 CA", t_start, t_end)
    x509.CertParams.add_dns(inout bad_dns2, "secret.example.com")
    let bd2_der = x509.build_certificate_p384(in bad_dns2, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var bd2_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bd2_chain, x509.parse_der(Vec.as_slice(bd2_der)) catch |_| {
            assert(false)
            return })
    Vec.push(inout bd2_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
            assert(false)
            return })
    var saw_nc2 = false
    x509.verify_chain(Vec.as_slice(bd2_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("secret.example.com"), true) catch |e| {
        saw_nc2 = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc2)

    var bad_wild = x509.CertParams.leaf(6u64, "*.example.com", "Constrained P384 CA", t_start, t_end)
    x509.CertParams.add_dns(inout bad_wild, "*.example.com")
    let bw_der = x509.build_certificate_p384(in bad_wild, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var bw_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bw_chain, x509.parse_der(Vec.as_slice(bw_der)) catch |_| {
            assert(false)
            return })
    Vec.push(inout bw_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
            assert(false)
            return })
    var saw_nc_wild = false
    x509.verify_chain(Vec.as_slice(bw_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("app.example.com"), true) catch |e| {
        saw_nc_wild = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc_wild)

    // CN fallback when leaf has no DNS SAN.
    let cn_bad_p = x509.CertParams.leaf(7u64, "bad.org", "Constrained P384 CA", t_start, t_end)
    let cn_bad_der = x509.build_certificate_p384(in cn_bad_p, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var cn_chain = Vec.[x509.Certificate].new()
    Vec.push(inout cn_chain, x509.parse_der(Vec.as_slice(cn_bad_der)) catch |_| {
            assert(false)
            return })
    Vec.push(inout cn_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
            assert(false)
            return })
    var saw_nc_cn = false
    x509.verify_chain(Vec.as_slice(cn_chain), Vec.as_slice(anchors), now_valid, Option.[Str].None, true) catch |e| {
        saw_nc_cn = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc_cn)

    // Negative IPv4 (excluded 10.99.5.6 and outside permitted 192.168.1.1) and IPv6 (excluded 2001:db8:bad::1 and fe80::1).
    var bad_v4_excl = x509.CertParams.leaf(8u64, "10.99.5.6", "Constrained P384 CA", t_start, t_end)
    x509.CertParams.add_ip(inout bad_v4_excl, addr.IpAddr.V4(addr.IpV4.new(10u8, 99u8, 5u8, 6u8)))
    let bv4e_der = x509.build_certificate_p384(in bad_v4_excl, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var bv4e_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bv4e_chain, x509.parse_der(Vec.as_slice(bv4e_der)) catch |_| {
            assert(false)
            return })
    Vec.push(inout bv4e_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
            assert(false)
            return })
    var saw_nc_v4e = false
    x509.verify_chain(Vec.as_slice(bv4e_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("10.99.5.6"), true) catch |e| {
        saw_nc_v4e = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc_v4e)

    var bad_v4_out = x509.CertParams.leaf(9u64, "192.168.1.1", "Constrained P384 CA", t_start, t_end)
    x509.CertParams.add_ip(inout bad_v4_out, addr.IpAddr.V4(addr.IpV4.new(192u8, 168u8, 1u8, 1u8)))
    let bv4o_der = x509.build_certificate_p384(in bad_v4_out, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var bv4o_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bv4o_chain, x509.parse_der(Vec.as_slice(bv4o_der)) catch |_| {
            assert(false)
            return })
    Vec.push(inout bv4o_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
            assert(false)
            return })
    var saw_nc_v4o = false
    x509.verify_chain(Vec.as_slice(bv4o_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("192.168.1.1"), true) catch |e| {
        saw_nc_v4o = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc_v4o)

    var bad_v6_excl = x509.CertParams.leaf(10u64, "2001:db8:bad::1", "Constrained P384 CA", t_start, t_end)
    let v6_eb = addr.Ipv6Addr.parse("2001:db8:bad::1") catch |_| {
            assert(false)
            addr.IPV6_UNSPECIFIED }
    x509.CertParams.add_ip(inout bad_v6_excl, addr.IpAddr.V6(v6_eb))
    let bv6e_der = x509.build_certificate_p384(in bad_v6_excl, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var bv6e_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bv6e_chain, x509.parse_der(Vec.as_slice(bv6e_der)) catch |_| {
            assert(false)
            return })
    Vec.push(inout bv6e_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
            assert(false)
            return })
    var saw_nc_v6e = false
    x509.verify_chain(Vec.as_slice(bv6e_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("2001:db8:bad::1"), true) catch |e| {
        saw_nc_v6e = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc_v6e)

    var bad_v6_out = x509.CertParams.leaf(11u64, "fe80::1", "Constrained P384 CA", t_start, t_end)
    let v6_ob = addr.Ipv6Addr.parse("fe80::1") catch |_| {
        assert(false)
        addr.IPV6_UNSPECIFIED
    }
    x509.CertParams.add_ip(inout bad_v6_out, addr.IpAddr.V6(v6_ob))
    let bv6o_der = x509.build_certificate_p384(in bad_v6_out, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var bv6o_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bv6o_chain, x509.parse_der(Vec.as_slice(bv6o_der)) catch |_| {
        assert(false)
        return
    })
    Vec.push(inout bv6o_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
        assert(false)
        return
    })
    var saw_nc_v6o = false
    x509.verify_chain(Vec.as_slice(bv6o_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("fe80::1"), true) catch |e| {
        saw_nc_v6o = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc_v6o)

    // Leading-dot permitted ".corp.test" must reject apex "corp.test".
    var apex_bad_p = x509.CertParams.leaf(12u64, "corp.test", "Constrained P384 CA", t_start, t_end)
    x509.CertParams.add_dns(inout apex_bad_p, "corp.test")
    let apex_bad_der = x509.build_certificate_p384(in apex_bad_p, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var apex_bad_chain = Vec.[x509.Certificate].new()
    Vec.push(inout apex_bad_chain, x509.parse_der(Vec.as_slice(apex_bad_der)) catch |_| {
        assert(false)
        return
    })
    Vec.push(inout apex_bad_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
        assert(false)
        return
    })
    var saw_nc_apex = false
    x509.verify_chain(Vec.as_slice(apex_bad_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("corp.test"), true) catch |e| {
        saw_nc_apex = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc_apex)

    // IP-only leaf with a non-DNS Subject CN must pass because SAN is present.
    var ip_only_p = x509.CertParams.leaf(13u64, "Internal Load Balancer", "Constrained P384 CA", t_start, t_end)
    x509.CertParams.add_ip(inout ip_only_p, addr.IpAddr.V4(addr.IpV4.new(10u8, 2u8, 3u8, 4u8)))
    let ip_only_der = x509.build_certificate_p384(in ip_only_p, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var ip_only_chain = Vec.[x509.Certificate].new()
    Vec.push(inout ip_only_chain, x509.parse_der(Vec.as_slice(ip_only_der)) catch |_| {
        assert(false)
        return
    })
    Vec.push(inout ip_only_chain, x509.parse_der(Vec.as_slice(inter_der)) catch |_| {
        assert(false)
        return
    })
    x509.verify_chain(Vec.as_slice(ip_only_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("10.2.3.4"), true) catch |_| {
        assert(false)
    }

    // Malformed permitted DNS constraints "." and ".." must not match any hostname.
    var dot_ca_p = x509.CertParams.ca(14u64, "Dot Constrained CA", "P384 Root CA", t_start, t_end, true, 0u32)
    x509.CertParams.add_permitted_dns(inout dot_ca_p, ".")
    x509.CertParams.add_permitted_dns(inout dot_ca_p, "..")
    let dot_ca_der = x509.build_certificate_p384(in dot_ca_p, x509.PublicKey.P384(inter_pk), Slice.as_view(root_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var dot_leaf_p = x509.CertParams.leaf(15u64, "any.example.com", "Dot Constrained CA", t_start, t_end)
    x509.CertParams.add_dns(inout dot_leaf_p, "any.example.com")
    let dot_leaf_der = x509.build_certificate_p384(in dot_leaf_p, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var dot_chain = Vec.[x509.Certificate].new()
    Vec.push(inout dot_chain, x509.parse_der(Vec.as_slice(dot_leaf_der)) catch |_| {
        assert(false)
        return
    })
    Vec.push(inout dot_chain, x509.parse_der(Vec.as_slice(dot_ca_der)) catch |_| {
        assert(false)
        return
    })
    var saw_nc_dot = false
    x509.verify_chain(Vec.as_slice(dot_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("any.example.com"), true) catch |e| {
        saw_nc_dot = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc_dot)

    // Excluded ".corp.test" must allow apex "corp.test" while excluding "sub.corp.test".
    var excl_dot_ca_p = x509.CertParams.ca(16u64, "Excl Dot CA", "P384 Root CA", t_start, t_end, true, 0u32)
    x509.CertParams.add_excluded_dns(inout excl_dot_ca_p, ".corp.test")
    let excl_dot_ca_der = x509.build_certificate_p384(in excl_dot_ca_p, x509.PublicKey.P384(inter_pk), Slice.as_view(root_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var apex_ok_p = x509.CertParams.leaf(17u64, "corp.test", "Excl Dot CA", t_start, t_end)
    x509.CertParams.add_dns(inout apex_ok_p, "corp.test")
    let apex_ok_der = x509.build_certificate_p384(in apex_ok_p, x509.PublicKey.P384(leaf_pk), Slice.as_view(inter_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var apex_ok_chain = Vec.[x509.Certificate].new()
    Vec.push(inout apex_ok_chain, x509.parse_der(Vec.as_slice(apex_ok_der)) catch |_| {
        assert(false)
        return
    })
    Vec.push(inout apex_ok_chain, x509.parse_der(Vec.as_slice(excl_dot_ca_der)) catch |_| {
        assert(false)
        return
    })
    x509.verify_chain(Vec.as_slice(apex_ok_chain), Vec.as_slice(anchors), now_valid, Option.[Str].Some("corp.test"), true) catch |_| {
        assert(false)
    }

    // Unrecognized critical NameConstraints subtree type ([3] x400Address) must fail UnsupportedCriticalExtension.
    var st_x400 = asn1.DerWriter.new()
    asn1.DerWriter.write_context_implicit(inout st_x400, 3u32, true, "")
    var gs_x400 = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout gs_x400, asn1.DerWriter.as_slice(in st_x400))
    var nc_body = asn1.DerWriter.new()
    asn1.DerWriter.write_context_implicit(inout nc_body, 0u32, true, asn1.DerWriter.as_slice(in gs_x400))
    var nc_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout nc_seq, asn1.DerWriter.as_slice(in nc_body))
    // Build a minimal v3 certificate with a critical unsupported NameConstraints subtree.
    var crit_tbs = asn1.DerWriter.new()
    var ver_w = asn1.DerWriter.new()
    asn1.DerWriter.write_integer_u64(inout ver_w, 2u64)
    asn1.DerWriter.write_context_explicit(inout crit_tbs, 0u32, asn1.DerWriter.as_slice(in ver_w))
    asn1.DerWriter.write_integer_u64(inout crit_tbs, 99u64)
    // ecdsa-with-SHA384
    var alg_b = asn1.DerWriter.new()
    let oid_ec384_arcs: [u64; 7] = [1u64, 2u64, 840u64, 10045u64, 4u64, 3u64, 3u64]
    let oid_ec384 = asn1.Oid.from_slice(Slice.as_view(oid_ec384_arcs)) catch |_| {
        assert(false)
        return
    }
    asn1.DerWriter.write_oid(inout alg_b, in oid_ec384) catch |_| { assert(false) }
    var alg_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout alg_seq, asn1.DerWriter.as_slice(in alg_b))
    asn1.DerWriter.write_raw(inout crit_tbs, asn1.DerWriter.as_slice(in alg_seq))
    // Empty issuer & subject sequences, validity, SPKI from root_cert, critical NameConstraints extension.
    asn1.DerWriter.write_sequence(inout crit_tbs, "")
    var val_w = asn1.DerWriter.new()
    asn1.DerWriter.write_utc_time(inout val_w, t_start) catch |_| { assert(false) }
    asn1.DerWriter.write_utc_time(inout val_w, t_end) catch |_| { assert(false) }
    asn1.DerWriter.write_sequence(inout crit_tbs, asn1.DerWriter.as_slice(in val_w))
    asn1.DerWriter.write_sequence(inout crit_tbs, "")
    asn1.DerWriter.write_raw(inout crit_tbs, x509.Certificate.spki_der(in anchors[0usize]))
    var ext_inner = asn1.DerWriter.new()
    let oid_nc_arcs: [u64; 4] = [2u64, 5u64, 29u64, 30u64]
    let oid_nc = asn1.Oid.from_slice(Slice.as_view(oid_nc_arcs)) catch |_| {
        assert(false)
        return
    }
    asn1.DerWriter.write_oid(inout ext_inner, in oid_nc) catch |_| { assert(false) }
    asn1.DerWriter.write_boolean(inout ext_inner, true)
    asn1.DerWriter.write_octet_string(inout ext_inner, asn1.DerWriter.as_slice(in nc_seq))
    var ext_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout ext_seq, asn1.DerWriter.as_slice(in ext_inner))
    var exts_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout exts_seq, asn1.DerWriter.as_slice(in ext_seq))
    asn1.DerWriter.write_context_explicit(inout crit_tbs, 3u32, asn1.DerWriter.as_slice(in exts_seq))
    var tbs_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout tbs_seq, asn1.DerWriter.as_slice(in crit_tbs))
    var cert_b = asn1.DerWriter.new()
    asn1.DerWriter.write_raw(inout cert_b, asn1.DerWriter.as_slice(in tbs_seq))
    asn1.DerWriter.write_raw(inout cert_b, asn1.DerWriter.as_slice(in alg_seq))
    asn1.DerWriter.write_bit_string(inout cert_b, "sig", 0u8) catch |_| { assert(false) }
    var cert_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout cert_seq, asn1.DerWriter.as_slice(in cert_b))
    var saw_unsup_crit_nc = false
    let _ = x509.parse_der(asn1.DerWriter.as_slice(in cert_seq)) catch |e| {
        saw_unsup_crit_nc = x509.X509Error.eq(in e, in x509.X509Error.UnsupportedCriticalExtension)
        x509.parse_der(Vec.as_slice(root_der)) catch |_| {
            assert(false)
            return }
    }
    assert(saw_unsup_crit_nc)

    // Non-contiguous IPv4 CIDR mask 0xFF 0x00 0xFF 0x00 in NameConstraints must fail InvalidExtension.
    let bad_mask_bytes: [u8; 8] = [10u8, 0u8, 0u8, 0u8, 0xFFu8, 0x00u8, 0xFFu8, 0x00u8]
    var st_bad_ip = asn1.DerWriter.new()
    asn1.DerWriter.write_context_implicit(inout st_bad_ip, 7u32, false, Slice.as_view(bad_mask_bytes))
    var gs_bad_ip = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout gs_bad_ip, asn1.DerWriter.as_slice(in st_bad_ip))
    var nc_bad_ip_body = asn1.DerWriter.new()
    asn1.DerWriter.write_context_implicit(inout nc_bad_ip_body, 0u32, true, asn1.DerWriter.as_slice(in gs_bad_ip))
    var nc_bad_ip_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout nc_bad_ip_seq, asn1.DerWriter.as_slice(in nc_bad_ip_body))
    var bad_ip_tbs = asn1.DerWriter.new()
    asn1.DerWriter.write_context_explicit(inout bad_ip_tbs, 0u32, asn1.DerWriter.as_slice(in ver_w))
    asn1.DerWriter.write_integer_u64(inout bad_ip_tbs, 100u64)
    asn1.DerWriter.write_raw(inout bad_ip_tbs, asn1.DerWriter.as_slice(in alg_seq))
    asn1.DerWriter.write_sequence(inout bad_ip_tbs, "")
    asn1.DerWriter.write_sequence(inout bad_ip_tbs, asn1.DerWriter.as_slice(in val_w))
    asn1.DerWriter.write_sequence(inout bad_ip_tbs, "")
    asn1.DerWriter.write_raw(inout bad_ip_tbs, x509.Certificate.spki_der(in anchors[0usize]))
    var bad_ip_ext_in = asn1.DerWriter.new()
    asn1.DerWriter.write_oid(inout bad_ip_ext_in, in oid_nc) catch |_| { assert(false) }
    asn1.DerWriter.write_octet_string(inout bad_ip_ext_in, asn1.DerWriter.as_slice(in nc_bad_ip_seq))
    var bad_ip_ext_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout bad_ip_ext_seq, asn1.DerWriter.as_slice(in bad_ip_ext_in))
    var bad_ip_exts_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout bad_ip_exts_seq, asn1.DerWriter.as_slice(in bad_ip_ext_seq))
    asn1.DerWriter.write_context_explicit(inout bad_ip_tbs, 3u32, asn1.DerWriter.as_slice(in bad_ip_exts_seq))
    var bad_ip_tbs_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout bad_ip_tbs_seq, asn1.DerWriter.as_slice(in bad_ip_tbs))
    var bad_ip_cert_b = asn1.DerWriter.new()
    asn1.DerWriter.write_raw(inout bad_ip_cert_b, asn1.DerWriter.as_slice(in bad_ip_tbs_seq))
    asn1.DerWriter.write_raw(inout bad_ip_cert_b, asn1.DerWriter.as_slice(in alg_seq))
    asn1.DerWriter.write_bit_string(inout bad_ip_cert_b, "sig", 0u8) catch |_| { assert(false) }
    var bad_ip_cert_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout bad_ip_cert_seq, asn1.DerWriter.as_slice(in bad_ip_cert_b))
    var saw_bad_cidr = false
    let _ = x509.parse_der(asn1.DerWriter.as_slice(in bad_ip_cert_seq)) catch |e| {
        saw_bad_cidr = x509.X509Error.eq(in e, in x509.X509Error.InvalidExtension)
        x509.parse_der(Vec.as_slice(root_der)) catch |_| {
            assert(false)
            return
        }
    }
    assert(saw_bad_cidr)

    // Non-critical NameConstraints carrying ediPartyName ([5]) must reject leaf verification.
    var st_dir = asn1.DerWriter.new()
    asn1.DerWriter.write_context_implicit(inout st_dir, 5u32, true, "")
    var gs_dir = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout gs_dir, asn1.DerWriter.as_slice(in st_dir))
    var nc_dir_body = asn1.DerWriter.new()
    asn1.DerWriter.write_context_implicit(inout nc_dir_body, 0u32, true, asn1.DerWriter.as_slice(in gs_dir))
    var nc_dir_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout nc_dir_seq, asn1.DerWriter.as_slice(in nc_dir_body))

    var nc_ca_tbs = asn1.DerWriter.new()
    asn1.DerWriter.write_context_explicit(inout nc_ca_tbs, 0u32, asn1.DerWriter.as_slice(in ver_w))
    asn1.DerWriter.write_integer_u64(inout nc_ca_tbs, 101u64)
    asn1.DerWriter.write_raw(inout nc_ca_tbs, asn1.DerWriter.as_slice(in alg_seq))
    asn1.DerWriter.write_raw(inout nc_ca_tbs, x509.DistinguishedName.raw_der(in anchors[0usize].subject))
    asn1.DerWriter.write_sequence(inout nc_ca_tbs, asn1.DerWriter.as_slice(in val_w))
    asn1.DerWriter.write_raw(inout nc_ca_tbs, x509.DistinguishedName.raw_der(in anchors[0usize].subject))
    asn1.DerWriter.write_raw(inout nc_ca_tbs, x509.Certificate.spki_der(in anchors[0usize]))

    var bc_val = asn1.DerWriter.new()
    asn1.DerWriter.write_boolean(inout bc_val, true)
    var bc_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout bc_seq, asn1.DerWriter.as_slice(in bc_val))
    var ext_bc_in = asn1.DerWriter.new()
    let oid_bc_arcs: [u64; 4] = [2u64, 5u64, 29u64, 19u64]
    let oid_bc = asn1.Oid.from_slice(Slice.as_view(oid_bc_arcs)) catch |_| {
        assert(false)
        return
    }
    asn1.DerWriter.write_oid(inout ext_bc_in, in oid_bc) catch |_| { assert(false) }
    asn1.DerWriter.write_boolean(inout ext_bc_in, true)
    asn1.DerWriter.write_octet_string(inout ext_bc_in, asn1.DerWriter.as_slice(in bc_seq))
    var ext_bc_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout ext_bc_seq, asn1.DerWriter.as_slice(in ext_bc_in))

    var ext_nc_dir_in = asn1.DerWriter.new()
    asn1.DerWriter.write_oid(inout ext_nc_dir_in, in oid_nc) catch |_| { assert(false) }
    asn1.DerWriter.write_octet_string(inout ext_nc_dir_in, asn1.DerWriter.as_slice(in nc_dir_seq))
    var ext_nc_dir_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout ext_nc_dir_seq, asn1.DerWriter.as_slice(in ext_nc_dir_in))

    var dir_ca_exts_body = asn1.DerWriter.new()
    asn1.DerWriter.write_raw(inout dir_ca_exts_body, asn1.DerWriter.as_slice(in ext_bc_seq))
    asn1.DerWriter.write_raw(inout dir_ca_exts_body, asn1.DerWriter.as_slice(in ext_nc_dir_seq))
    var dir_ca_exts_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout dir_ca_exts_seq, asn1.DerWriter.as_slice(in dir_ca_exts_body))
    asn1.DerWriter.write_context_explicit(inout nc_ca_tbs, 3u32, asn1.DerWriter.as_slice(in dir_ca_exts_seq))
    var dir_ca_tbs_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout dir_ca_tbs_seq, asn1.DerWriter.as_slice(in nc_ca_tbs))
    let dir_ca_sig = p384.sign_der(Slice.as_view(root_sk), asn1.DerWriter.as_slice(in dir_ca_tbs_seq)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var dir_ca_cert_b = asn1.DerWriter.new()
    asn1.DerWriter.write_raw(inout dir_ca_cert_b, asn1.DerWriter.as_slice(in dir_ca_tbs_seq))
    asn1.DerWriter.write_raw(inout dir_ca_cert_b, asn1.DerWriter.as_slice(in alg_seq))
    asn1.DerWriter.write_bit_string(inout dir_ca_cert_b, Vec.as_slice(dir_ca_sig), 0u8) catch |_| { assert(false) }
    var dir_ca_cert_seq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout dir_ca_cert_seq, asn1.DerWriter.as_slice(in dir_ca_cert_b))
    var dir_anchors = Vec.[x509.Certificate].new()
    Vec.push(inout dir_anchors, x509.parse_der(asn1.DerWriter.as_slice(in dir_ca_cert_seq)) catch |_| {
        assert(false)
        return
    })
    var dir_leaf_p = x509.CertParams.leaf(102u64, "dir.example.com", "P384 Root CA", t_start, t_end)
    x509.CertParams.add_dns(inout dir_leaf_p, "dir.example.com")
    let dir_leaf_der = x509.build_certificate_p384(in dir_leaf_p, x509.PublicKey.P384(leaf_pk), Slice.as_view(root_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var dir_chain = Vec.[x509.Certificate].new()
    Vec.push(inout dir_chain, x509.parse_der(Vec.as_slice(dir_leaf_der)) catch |_| {
        assert(false)
        return
    })
    var saw_nc_dir = false
    x509.verify_chain(Vec.as_slice(dir_chain), Vec.as_slice(dir_anchors), now_valid, Option.[Str].Some("dir.example.com"), true) catch |e| {
        saw_nc_dir = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_nc_dir)
}

fn test_tls13_aes256_sha384_p384_alpn_and_hrr() needs Alloc {
    let t_start = civil.DateTime.utc(
        civil.Date.new(2025, 1u8, 1u8) catch |_| {
            assert(false)
            civil.Date.default() },
        civil.Time.hms(0u8, 0u8, 0u8) catch |_| {
            assert(false)
            civil.Time.midnight() },
    ) catch |_| {
            assert(false)
            civil.DateTime.default() }
    let t_end = civil.DateTime.utc(
        civil.Date.new(2030, 1u8, 1u8) catch |_| {
            assert(false)
            civil.Date.default() },
        civil.Time.hms(0u8, 0u8, 0u8) catch |_| {
            assert(false)
            civil.Time.midnight() },
    ) catch |_| {
            assert(false)
            civil.DateTime.default() }
    let now_valid = civil.DateTime.to_unix_secs(
        civil.DateTime.utc(
            civil.Date.new(2026, 6u8, 15u8) catch |_| {
            assert(false)
            civil.Date.default() },
            civil.Time.hms(12u8, 0u8, 0u8) catch |_| {
            assert(false)
            civil.Time.midnight() },
        ) catch |_| {
            assert(false)
            civil.DateTime.default() },
    )

    let ca_sk = fill_scalar_48(0x41u8)
    let ca_pk = p384.public_key_from_scalar(Slice.as_view(ca_sk)) catch |_| {
        assert(false)
        (Buf97.{ ..zeroed }).bytes
    }
    let ca_params = x509.CertParams.ca(1u64, "TLS P384 CA", "TLS P384 CA", t_start, t_end, true, 0u32)
    let ca_der = x509.build_certificate_p384(in ca_params, x509.PublicKey.P384(ca_pk), Slice.as_view(ca_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }

    let srv_sk = fill_scalar_48(0x52u8)
    let srv_pk = p384.public_key_from_scalar(Slice.as_view(srv_sk)) catch |_| {
        assert(false)
        (Buf97.{ ..zeroed }).bytes
    }
    var srv_params = x509.CertParams.leaf(2u64, "p384.tls.test", "TLS P384 CA", t_start, t_end)
    x509.CertParams.add_dns(inout srv_params, "p384.tls.test")
    let srv_der = x509.build_certificate_p384(in srv_params, x509.PublicKey.P384(srv_pk), Slice.as_view(ca_sk)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }

    // 1. Direct P-384 + TLS_AES_256_GCM_SHA384 + ALPN + KeyUpdate handshake between Client and Server.
    {
        var c_rng = csprng.Csprng.from_seed(fill_seed_32(0x61u8))
        var s_rng = csprng.Csprng.from_seed(fill_seed_32(0x62u8))
        var c2s = MemPipe.new()
        var s2c = MemPipe.new()

        var c_cfg = tls13.ClientConfig.new("p384.tls.test", now_valid) catch |_| {
            assert(false)
            return }
        tls13.ClientConfig.add_trust_anchor(inout c_cfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| {
            assert(false)
            return })
        tls13.ClientConfig.set_preferred_group(inout c_cfg, tls13.NamedGroup.Secp384r1)
        tls13.ClientConfig.set_preferred_cipher(inout c_cfg, tls13.CipherSuite.Aes256GcmSha384)
        tls13.ClientConfig.add_alpn_protocol(inout c_cfg, "h2") catch |_| { assert(false) }
        tls13.ClientConfig.add_alpn_protocol(inout c_cfg, "http/1.1") catch |_| { assert(false) }

        var srv_der_copy = Vec.[u8].with_capacity(Vec.len(srv_der))
        Vec.extend_from_slice(inout srv_der_copy, Vec.as_slice(srv_der))
        var s_cfg = tls13.ServerConfig.new(move srv_der_copy, tls13.ServerPrivateKey.P384(srv_sk))
        tls13.ServerConfig.set_preferred_cipher(inout s_cfg, tls13.CipherSuite.Aes256GcmSha384)
        tls13.ServerConfig.add_alpn_protocol(inout s_cfg, "http/1.1") catch |_| { assert(false) }

        var c_hs = tls13.ClientHandshake.new(in c_cfg, inout c_rng)
        var s_hs = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout c_hs, inout c2s, inout c_rng) catch |_| { assert(false) }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout s_hs, inout c2s, inout s2c, in s_cfg, inout s_rng) catch |_| { assert(false) }
        var c_sess = tls13.ClientHandshake.read_server_flight_and_finish(
            inout c_hs,
            inout s2c,
            inout c2s,
            Vec.as_slice(c_cfg.trust_anchors),
        ) catch |_| {
            assert(false)
            tls13.TlsSession.closed()
        }
        var s_sess = tls13.ServerHandshake.read_client_finish(inout s_hs, inout c2s) catch |_| {
            assert(false)
            tls13.TlsSession.closed()
        }

        assert(tls13.CipherSuite.eq(in tls13.TlsSession.cipher_suite(in c_sess), in tls13.CipherSuite.Aes256GcmSha384))
        assert(tls13.NamedGroup.eq(in tls13.TlsSession.negotiated_group(in c_sess), in tls13.NamedGroup.Secp384r1))
        match tls13.negotiated_alpn(in c_sess) {
            .Some(p) => assert(p == "http/1.1"),
            .None => assert(false),
        }
        match tls13.negotiated_alpn(in s_sess) {
            .Some(p) => assert(p == "http/1.1"),
            .None => assert(false),
        }

        let _ = tls13.TlsSession.write_app(inout c_sess, inout c2s, "aes256-gcm-sha384-p384") catch |_| {
            assert(false)
            0usize }
        var rbuf = Buf64.{ ..zeroed }
        var nr: usize = 0usize
        {
            var rm = Slice.as_mut(inout rbuf.bytes)
            nr = tls13.TlsSession.read_app(inout s_sess, inout c2s, inout s2c, inout rm) catch |_| {
            assert(false)
            0usize }
        }
        assert(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, nr) == "aes256-gcm-sha384-p384")

        // KeyUpdate rotation under SHA-384.
        tls13.TlsSession.send_key_update(inout s_sess, inout s2c, true) catch |_| { assert(false) }
        let _ = tls13.TlsSession.write_app(inout s_sess, inout s2c, "sha384-key-updated") catch |_| {
            assert(false)
            0usize }
        {
            var rm = Slice.as_mut(inout rbuf.bytes)
            nr = tls13.TlsSession.read_app(inout c_sess, inout s2c, inout c2s, inout rm) catch |_| {
            assert(false)
            0usize }
        }
        assert(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, nr) == "sha384-key-updated")
        let _ = tls13.TlsSession.write_app(inout c_sess, inout c2s, "client-sha384-rotated") catch |_| {
            assert(false)
            0usize }
        {
            var rm = Slice.as_mut(inout rbuf.bytes)
            nr = tls13.TlsSession.read_app(inout s_sess, inout c2s, inout s2c, inout rm) catch |_| {
            assert(false)
            0usize }
        }
        assert(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, nr) == "client-sha384-rotated")

        tls13.TlsSession.zeroize(inout c_sess)
        tls13.TlsSession.zeroize(inout s_sess)
        tls13.ServerConfig.zeroize_key(inout s_cfg)
        csprng.Csprng.zeroize(inout c_rng)
        csprng.Csprng.zeroize(inout s_rng)
    }

    // 2. Verify HelloRetryRequest group change, cookie echo, and double HRR rejection.
    {
        var c_rng = csprng.Csprng.from_seed(fill_seed_32(0x71u8))
        var c2s = MemPipe.new()
        var s2c = MemPipe.new()

        var c_cfg = tls13.ClientConfig.new("p384.tls.test", now_valid) catch |_| {
            assert(false)
            return }
        tls13.ClientConfig.add_trust_anchor(inout c_cfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| {
            assert(false)
            return })
        tls13.ClientConfig.set_preferred_group(inout c_cfg, tls13.NamedGroup.X25519)
        tls13.ClientConfig.set_preferred_cipher(inout c_cfg, tls13.CipherSuite.Aes256GcmSha384)
        tls13.ClientConfig.add_alpn_protocol(inout c_cfg, "http/1.1") catch |_| { assert(false) }

        var c_hs_dup = tls13.ClientHandshake.new(in c_cfg, inout c_rng)
        tls13.ClientHandshake.write_client_hello(inout c_hs_dup, inout c2s, inout c_rng) catch |_| { assert(false) }
        let ch1_dup = extract_single_plain_hs(inout c2s)
        let sid_dup = find_ch_session_id(Vec.as_slice(ch1_dup))
        let hrr1 = build_hrr_msg(Vec.as_slice(sid_dup), tls13.CIPHER_AES_256_GCM_SHA384, tls13.GROUP_SECP384R1, "ck1")
        let hrr2 = build_hrr_msg(Vec.as_slice(sid_dup), tls13.CIPHER_AES_256_GCM_SHA384, tls13.GROUP_SECP256R1, "ck2")
        write_plain_hs(inout s2c, Vec.as_slice(hrr1))
        write_plain_hs(inout s2c, Vec.as_slice(hrr2))
        var saw_double_hrr = false
        let _ = tls13.ClientHandshake.read_server_flight_and_finish(
            inout c_hs_dup,
            inout s2c,
            inout c2s,
            Vec.as_slice(c_cfg.trust_anchors),
        ) catch |e| {
            saw_double_hrr = tls13.TlsError.eq(in e, in tls13.TlsError.UnexpectedMessage)
            tls13.TlsSession.closed()
        }
        assert(saw_double_hrr)
        // Verify ClientHello2 echoed cookie "ck1" and offered a 97-byte secp384r1 key share.
        let ch2_dup = extract_single_plain_hs(inout c2s)
        let (ks2, ck2) = find_ch_key_share_and_cookie(Vec.as_slice(ch2_dup), tls13.GROUP_SECP384R1)
        assert((Vec.len(ks2) == 97usize) and (Vec.as_slice(ck2) == "ck1"))

        csprng.Csprng.zeroize(inout c_rng)
    }

    // 3. Reject server picking an ALPN protocol not offered by the client.
    {
        var c_rng = csprng.Csprng.from_seed(fill_seed_32(0x83u8))
        var s_rng = csprng.Csprng.from_seed(fill_seed_32(0x84u8))
        var c2s = MemPipe.new()
        var s2c = MemPipe.new()

        var c_cfg = tls13.ClientConfig.new("p384.tls.test", now_valid) catch |_| {
            assert(false)
            return }
        tls13.ClientConfig.add_trust_anchor(inout c_cfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| {
            assert(false)
            return })
        tls13.ClientConfig.set_preferred_group(inout c_cfg, tls13.NamedGroup.Secp384r1)
        tls13.ClientConfig.set_preferred_cipher(inout c_cfg, tls13.CipherSuite.Aes256GcmSha384)
        tls13.ClientConfig.add_alpn_protocol(inout c_cfg, "http/1.1") catch |_| { assert(false) }

        var c_hs = tls13.ClientHandshake.new(in c_cfg, inout c_rng)
        tls13.ClientHandshake.write_client_hello(inout c_hs, inout c2s, inout c_rng) catch |_| { assert(false) }
        let ch1 = extract_single_plain_hs(inout c2s)
        let sid = find_ch_session_id(Vec.as_slice(ch1))
        let (cli_p384, _) = find_ch_key_share_and_cookie(Vec.as_slice(ch1), tls13.GROUP_SECP384R1)
        assert(Vec.len(cli_p384) == 97usize)

        var srv_kp = p384.generate_keypair(inout s_rng)
        let shared48 = p384.ecdh(Slice.as_view(srv_kp.secret), Vec.as_slice(cli_p384)) catch |_| {
            assert(false)
            (Buf48.{ ..zeroed }).bytes
        }
        p384.KeyPair.zeroize_secret(inout srv_kp)

        var sh_body = Vec.[u8].new()
        push_u16_be(inout sh_body, tls13.TLS_VERSION_1_2)
        for i in 0usize..32usize {
            Vec.push(inout sh_body, u8.trunc(0x30usize + i))
        }
        Vec.push(inout sh_body, u8.trunc(Vec.len(sid)))
        Vec.extend_from_slice(inout sh_body, Vec.as_slice(sid))
        push_u16_be(inout sh_body, tls13.CIPHER_AES_256_GCM_SHA384)
        Vec.push(inout sh_body, 0u8)
        var sh_exts = Vec.[u8].new()
        push_u16_be(inout sh_exts, tls13.EXT_SUPPORTED_VERSIONS)
        push_u16_be(inout sh_exts, 2u16)
        push_u16_be(inout sh_exts, tls13.TLS_VERSION_1_3)
        push_u16_be(inout sh_exts, tls13.EXT_KEY_SHARE)
        push_u16_be(inout sh_exts, 101u16)
        push_u16_be(inout sh_exts, tls13.GROUP_SECP384R1)
        push_u16_be(inout sh_exts, 97u16)
        Vec.extend_from_slice(inout sh_exts, Slice.as_view(srv_kp.public_key))
        push_u16_be(inout sh_body, u16.trunc(Vec.len(sh_exts)))
        Vec.extend_from_slice(inout sh_body, Vec.as_slice(sh_exts))
        let sh_msg = wrap_hs(tls13.HS_SERVER_HELLO, Vec.as_slice(sh_body))
        write_plain_hs(inout s2c, Vec.as_slice(sh_msg))

        var tr = Vec.[u8].new()
        Vec.extend_from_slice(inout tr, Vec.as_slice(ch1))
        Vec.extend_from_slice(inout tr, Vec.as_slice(sh_msg))
        let ch_sh_h = sha512.hash_384(Vec.as_slice(tr))
        let early48 = tls13.early_secret_no_psk_384()
        let hs48 = tls13.handshake_secret_384(early48, Slice.as_view(shared48)) catch |_| {
            assert(false)
            (Buf48.{ ..zeroed }).bytes
        }
        let s_hs48 = tls13.derive_secret_384(hs48, "s hs traffic", ch_sh_h) catch |_| {
            assert(false)
            (Buf48.{ ..zeroed }).bytes
        }
        var wc = tls13.RecordCipher.inactive()
        tls13.RecordCipher.install_secret_384(inout wc, tls13.CipherSuite.Aes256GcmSha384, s_hs48) catch |_| { assert(false) }

        // Forge EncryptedExtensions advertising unoffered ALPN "h2".
        let bad_ee: [u8; 11] = [0x00u8, 0x09u8, 0x00u8, 0x10u8, 0x00u8, 0x05u8, 0x00u8, 0x03u8, 0x02u8, 'h', '2']
        let ee_msg = wrap_hs(tls13.HS_ENCRYPTED_EXTENSIONS, Slice.as_view(bad_ee))
        let ee_rec = tls13.RecordCipher.encrypt_record(inout wc, tls13.CT_HANDSHAKE, Vec.as_slice(ee_msg)) catch |_| {
            assert(false)
            Vec.[u8].new()
        }
        Vec.extend_from_slice(inout s2c.buf, Vec.as_slice(ee_rec))
        tls13.RecordCipher.zeroize(inout wc)

        var saw_bad_alpn = false
        let _ = tls13.ClientHandshake.read_server_flight_and_finish(
            inout c_hs,
            inout s2c,
            inout c2s,
            Vec.as_slice(c_cfg.trust_anchors),
        ) catch |e| {
            saw_bad_alpn = tls13.TlsError.eq(in e, in tls13.TlsError.UnexpectedMessage)
            tls13.TlsSession.closed()
        }
        assert(saw_bad_alpn)
        csprng.Csprng.zeroize(inout c_rng)
        csprng.Csprng.zeroize(inout s_rng)
    }

    // 4. Reject server ALPN mismatch per RFC 7301 Section 3.2 with NoApplicationProtocol and fatal alert 120.
    {
        var c_rng = csprng.Csprng.from_seed(fill_seed_32(0x85u8))
        var s_rng = csprng.Csprng.from_seed(fill_seed_32(0x86u8))
        var c2s = MemPipe.new()
        var s2c = MemPipe.new()

        var c_cfg = tls13.ClientConfig.new("p384.tls.test", now_valid) catch |_| {
            assert(false)
            return
        }
        tls13.ClientConfig.add_trust_anchor(inout c_cfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| {
            assert(false)
            return
        })
        tls13.ClientConfig.add_alpn_protocol(inout c_cfg, "h2") catch |_| { assert(false) }

        var srv_der_copy = Vec.[u8].with_capacity(Vec.len(srv_der))
        Vec.extend_from_slice(inout srv_der_copy, Vec.as_slice(srv_der))
        var s_cfg = tls13.ServerConfig.new(move srv_der_copy, tls13.ServerPrivateKey.P384(srv_sk))
        tls13.ServerConfig.add_alpn_protocol(inout s_cfg, "http/1.1") catch |_| { assert(false) }

        var c_hs = tls13.ClientHandshake.new(in c_cfg, inout c_rng)
        var s_hs = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout c_hs, inout c2s, inout c_rng) catch |_| { assert(false) }
        var saw_no_alpn = false
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout s_hs, inout c2s, inout s2c, in s_cfg, inout s_rng) catch |e| {
            saw_no_alpn = tls13.TlsError.eq(in e, in tls13.TlsError.NoApplicationProtocol)
        }
        assert(saw_no_alpn)
        var saw_alpn_alert = false
        let _ = tls13.ClientHandshake.read_server_flight_and_finish(
            inout c_hs,
            inout s2c,
            inout c2s,
            Vec.as_slice(c_cfg.trust_anchors),
        ) catch |e| {
            saw_alpn_alert = tls13.TlsError.eq(in e, in tls13.TlsError.AlertReceived(tls13.ALERT_NO_APPLICATION_PROTOCOL))
            tls13.TlsSession.closed()
        }
        assert(saw_alpn_alert)
        tls13.ServerConfig.zeroize_key(inout s_cfg)
        csprng.Csprng.zeroize(inout c_rng)
        csprng.Csprng.zeroize(inout s_rng)
    }
}

fn test_system_roots_bundle_if_present() needs Alloc {
    if fs_ops.exists("/etc/ssl/certs/ca-certificates.crt") {
        let store = x509.TrustStore.load_system_roots() catch |_| {
            assert(false)
            x509.TrustStore.new()
        }
        assert(x509.TrustStore.len(in store) >= 50usize)
        let roots = x509.load_system_roots() catch |_| {
            assert(false)
            Vec.[x509.Certificate].new()
        }
        assert(Vec.len(roots) >= 50usize)
    }
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(4194304usize, 65536usize)
    with Alloc = ta {
        test_x509_p384_and_name_constraints()
        test_tls13_aes256_sha384_p384_alpn_and_hrr()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })

    var ta_roots = mem.TestingAllocator.with_capacity(16777216usize, 131072usize)
    with Alloc = ta_roots {
        test_system_roots_bundle_if_present()
    }
    let st_r = mem.TestingAllocator.stats(in ta_roots)
    assert((st_r.live_allocs == 0usize) and (st_r.live_bytes == 0usize))
    let _ = (mem.TestingAllocator.check_leaks(in ta_roots) catch |_| {
        assert(false)
    })

    io.println("tls13 x509 full spec ok")
    0
}
)stria";

TEST(StdTls13X509FullSpecTest, BootstrapCrossTargetChecksTls13X509HttpClient)
{
    verifyCheckMatrix(STRIA_BOOTSTRAP_BIN_PATH);
}

TEST(StdTls13X509FullSpecTest, BootstrapC11EndToEndX509AndTls13FullSpec)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const StriaTest::ScopedUnsetEnv unsetSslFile("SSL_CERT_FILE");
    const StriaTest::ScopedUnsetEnv unsetSslDir("SSL_CERT_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_tls13_x509_boot");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kFullSpecE2EProgram));

    const auto cPath = guard.path() / "tls13_x509_boot.c";
    const ProcResult emitRes =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "tls13_x509_boot_cc", compilers);
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "tls13 x509 full spec ok\n") << r.compiler;
    }
}

TEST(StdTls13X509FullSpecTest, OpenSslCertChainsRsaPkcs1PssP384AndWeakKey)
{
    if (!StriaTest::hasExecutableInPath("openssl")) {
        GTEST_SKIP() << "openssl executable not found in PATH";
    }

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_openssl_x509_chains");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Write minimal OpenSSL extension configs for CA and leaf certs.
    const auto caExtPath = guard.path() / "ca.ext";
    const auto leafExtPath = guard.path() / "leaf.ext";
    ASSERT_TRUE(StriaTest::writeTextFile(caExtPath,
                                         "basicConstraints=critical,CA:TRUE\n"
                                         "keyUsage=critical,keyCertSign,cRLSign\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(leafExtPath,
                                         "basicConstraints=CA:FALSE\n"
                                         "keyUsage=critical,digitalSignature\n"
                                         "extendedKeyUsage=serverAuth\n"
                                         "subjectAltName=DNS:localhost,IP:127.0.0.1\n"));

    // 1. RSA-2048 Root CA (PKCS1-v1_5 SHA-256) -> RSA-2048 Inter CA (RSA-PSS SHA-384) -> RSA-2048 Leaf (RSA-PSS
    // SHA-256).
    const auto rsaRootKey = guard.path() / "rsa_root.key";
    const auto rsaRootCert = guard.path() / "rsa_root.pem";
    const auto rsaInterKey = guard.path() / "rsa_inter.key";
    const auto rsaInterCsr = guard.path() / "rsa_inter.csr";
    const auto rsaInterCert = guard.path() / "rsa_inter.pem";
    const auto rsaLeafKey = guard.path() / "rsa_leaf.key";
    const auto rsaLeafCsr = guard.path() / "rsa_leaf.csr";
    const auto rsaLeafCert = guard.path() / "rsa_leaf.pem";

    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsaRootKey.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "req", "-x509", "-new", "-key", rsaRootKey.string(), "-sha256", "-days", "365",
                           "-subj", "/CN=OpenSSL RSA Root CA", "-addext", "basicConstraints=critical,CA:TRUE",
                           "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", rsaRootCert.string()}));

    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsaInterKey.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "req", "-new", "-key", rsaInterKey.string(), "-subj",
                                               "/CN=OpenSSL RSA PSS Inter CA", "-out", rsaInterCsr.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl",
                                               "x509",
                                               "-req",
                                               "-in",
                                               rsaInterCsr.string(),
                                               "-CA",
                                               rsaRootCert.string(),
                                               "-CAkey",
                                               rsaRootKey.string(),
                                               "-CAcreateserial",
                                               "-sha384",
                                               "-sigopt",
                                               "rsa_padding_mode:pss",
                                               "-sigopt",
                                               "rsa_pss_saltlen:digest",
                                               "-sigopt",
                                               "rsa_mgf1_md:sha384",
                                               "-days",
                                               "365",
                                               "-extfile",
                                               caExtPath.string(),
                                               "-out",
                                               rsaInterCert.string()}));

    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsaLeafKey.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "req", "-new", "-key", rsaLeafKey.string(), "-subj",
                                               "/CN=localhost", "-out", rsaLeafCsr.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl",
                                               "x509",
                                               "-req",
                                               "-in",
                                               rsaLeafCsr.string(),
                                               "-CA",
                                               rsaInterCert.string(),
                                               "-CAkey",
                                               rsaInterKey.string(),
                                               "-CAcreateserial",
                                               "-sha256",
                                               "-sigopt",
                                               "rsa_padding_mode:pss",
                                               "-sigopt",
                                               "rsa_pss_saltlen:digest",
                                               "-sigopt",
                                               "rsa_mgf1_md:sha256",
                                               "-days",
                                               "365",
                                               "-extfile",
                                               leafExtPath.string(),
                                               "-out",
                                               rsaLeafCert.string()}));

    // 2. RSA-2048 Leaf signed with PKCS1-v1_5 SHA-512 by RSA Root.
    const auto rsaV15LeafCert = guard.path() / "rsa_v15_leaf.pem";
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "x509", "-req", "-in", rsaLeafCsr.string(), "-CA", rsaRootCert.string(), "-CAkey",
                           rsaRootKey.string(), "-CAcreateserial", "-sha512", "-days", "365", "-extfile",
                           leafExtPath.string(), "-out", rsaV15LeafCert.string()}));

    // 3. RSA-1024 self-signed cert for WeakKey default rejection and VerifyOptions override.
    const auto rsa1024Key = guard.path() / "rsa1024.key";
    const auto rsa1024Cert = guard.path() / "rsa1024.pem";
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", rsa1024Key.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl",
                                               "req",
                                               "-x509",
                                               "-new",
                                               "-key",
                                               rsa1024Key.string(),
                                               "-sha256",
                                               "-days",
                                               "365",
                                               "-subj",
                                               "/CN=weak1024.test",
                                               "-addext",
                                               "basicConstraints=critical,CA:TRUE",
                                               "-addext",
                                               "keyUsage=critical,digitalSignature,keyCertSign",
                                               "-addext",
                                               "extendedKeyUsage=serverAuth",
                                               "-addext",
                                               "subjectAltName=DNS:weak1024.test",
                                               "-out",
                                               rsa1024Cert.string()}));

    // 4. P-384 Root CA + P-384 Leaf (ecdsa-with-SHA384).
    const auto p384RootKey = guard.path() / "p384_root.key";
    const auto p384RootCert = guard.path() / "p384_root.pem";
    const auto p384LeafKey = guard.path() / "p384_leaf.key";
    const auto p384LeafCsr = guard.path() / "p384_leaf.csr";
    const auto p384LeafCert = guard.path() / "p384_leaf.pem";
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                                               "ec_paramgen_curve:secp384r1", "-out", p384RootKey.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "req", "-x509", "-new", "-key", p384RootKey.string(), "-sha384", "-days", "365",
                           "-subj", "/CN=OpenSSL P384 Root CA", "-addext", "basicConstraints=critical,CA:TRUE",
                           "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", p384RootCert.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                                               "ec_paramgen_curve:secp384r1", "-out", p384LeafKey.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "req", "-new", "-key", p384LeafKey.string(), "-subj",
                                               "/CN=localhost", "-out", p384LeafCsr.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "x509", "-req", "-in", p384LeafCsr.string(), "-CA", p384RootCert.string(),
                           "-CAkey", p384RootKey.string(), "-CAcreateserial", "-sha384", "-days", "365", "-extfile",
                           leafExtPath.string(), "-out", p384LeafCert.string()}));

    std::string rsaRootPem;
    std::string rsaInterPem;
    std::string rsaLeafPem;
    std::string rsaV15LeafPem;
    std::string rsa1024Pem;
    std::string p384RootPem;
    std::string p384LeafPem;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(rsaRootCert, rsaRootPem));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(rsaInterCert, rsaInterPem));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(rsaLeafCert, rsaLeafPem));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(rsaV15LeafCert, rsaV15LeafPem));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(rsa1024Cert, rsa1024Pem));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(p384RootCert, p384RootPem));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(p384LeafCert, p384LeafPem));

    const auto nowSecs =
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    std::string prog;
    prog += "module main\n";
    prog += "import std/crypto/x509 as x509\n";
    prog += "import std/encoding/hex as hex\n";
    prog += "import std/mem as mem\n";
    prog += "fn verify_chains() needs Alloc {\n";
    prog += "    let now_s: i64 = " + std::to_string(nowSecs) + "i64\n";
    prog += "    let rsa_root_pem = hex.decode(\"" + toHex(rsaRootPem) + "\") catch |_| { assert(false)\nreturn }\n";
    prog += "    let rsa_inter_pem = hex.decode(\"" + toHex(rsaInterPem) + "\") catch |_| { assert(false)\nreturn }\n";
    prog += "    let rsa_leaf_pem = hex.decode(\"" + toHex(rsaLeafPem) + "\") catch |_| { assert(false)\nreturn }\n";
    prog += "    let rsa_v15_pem = hex.decode(\"" + toHex(rsaV15LeafPem) + "\") catch |_| { assert(false)\nreturn }\n";
    prog += "    let rsa_1024_pem = hex.decode(\"" + toHex(rsa1024Pem) + "\") catch |_| { assert(false)\nreturn }\n";
    prog += "    let p384_root_pem = hex.decode(\"" + toHex(p384RootPem) + "\") catch |_| { assert(false)\nreturn }\n";
    prog += "    let p384_leaf_pem = hex.decode(\"" + toHex(p384LeafPem) + "\") catch |_| { assert(false)\nreturn }\n";
    prog += "    var rsa_anchors = Vec.[x509.Certificate].new()\n";
    prog +=
        "    Vec.push(inout rsa_anchors, x509.parse_pem(Vec.as_slice(rsa_root_pem)) catch |_| { assert(false)\nreturn "
        "})\n";
    prog += "    var pss_chain = Vec.[x509.Certificate].new()\n";
    prog +=
        "    Vec.push(inout pss_chain, x509.parse_pem(Vec.as_slice(rsa_leaf_pem)) catch |_| { assert(false)\nreturn "
        "})\n";
    prog +=
        "    Vec.push(inout pss_chain, x509.parse_pem(Vec.as_slice(rsa_inter_pem)) catch |_| { assert(false)\nreturn "
        "})\n";
    prog +=
        "    x509.verify_chain(Vec.as_slice(pss_chain), Vec.as_slice(rsa_anchors), now_s, "
        "Option.[Str].Some(\"localhost\"), true) catch |_| { assert(false) }\n";
    prog += "    var v15_chain = Vec.[x509.Certificate].new()\n";
    prog +=
        "    Vec.push(inout v15_chain, x509.parse_pem(Vec.as_slice(rsa_v15_pem)) catch |_| { assert(false)\nreturn "
        "})\n";
    prog +=
        "    x509.verify_chain(Vec.as_slice(v15_chain), Vec.as_slice(rsa_anchors), now_s, "
        "Option.[Str].Some(\"127.0.0.1\"), true) catch |_| { assert(false) }\n";
    prog += "    var weak_anchors = Vec.[x509.Certificate].new()\n";
    prog +=
        "    Vec.push(inout weak_anchors, x509.parse_pem(Vec.as_slice(rsa_1024_pem)) catch |_| { assert(false)\nreturn "
        "})\n";
    prog += "    var weak_chain = Vec.[x509.Certificate].new()\n";
    prog +=
        "    Vec.push(inout weak_chain, x509.parse_pem(Vec.as_slice(rsa_1024_pem)) catch |_| { assert(false)\nreturn "
        "})\n";
    prog += "    var saw_weak = false\n";
    prog +=
        "    x509.verify_chain(Vec.as_slice(weak_chain), Vec.as_slice(weak_anchors), now_s, "
        "Option.[Str].Some(\"weak1024.test\"), true) catch |e| {\n";
    prog += "        saw_weak = x509.X509Error.eq(in e, in x509.X509Error.WeakKey)\n";
    prog += "    }\n";
    prog += "    assert(saw_weak)\n";
    prog += "    let legacy_opts = x509.VerifyOptions.with_min_rsa_bits(x509.VerifyOptions.default(), 1024usize)\n";
    prog +=
        "    x509.verify_chain_with_options(Vec.as_slice(weak_chain), Vec.as_slice(weak_anchors), now_s, "
        "Option.[Str].Some(\"weak1024.test\"), legacy_opts) catch |_| { assert(false) }\n";
    prog += "    var p384_anchors = Vec.[x509.Certificate].new()\n";
    prog +=
        "    Vec.push(inout p384_anchors, x509.parse_pem(Vec.as_slice(p384_root_pem)) catch |_| { "
        "assert(false)\nreturn })\n";
    prog += "    var p384_chain = Vec.[x509.Certificate].new()\n";
    prog +=
        "    Vec.push(inout p384_chain, x509.parse_pem(Vec.as_slice(p384_leaf_pem)) catch |_| { assert(false)\nreturn "
        "})\n";
    prog +=
        "    x509.verify_chain(Vec.as_slice(p384_chain), Vec.as_slice(p384_anchors), now_s, "
        "Option.[Str].Some(\"localhost\"), true) catch |_| { assert(false) }\n";
    prog +=
        "    let env_store = x509.TrustStore.load_system_roots() catch |_| { assert(false)\nx509.TrustStore.new() }\n";
    prog += "    assert(x509.TrustStore.len(in env_store) == 1usize)\n";
    prog +=
        "    x509.verify_chain(Vec.as_slice(pss_chain), x509.TrustStore.as_slice(in env_store), now_s, "
        "Option.[Str].Some(\"localhost\"), true) catch |_| { assert(false) }\n";
    prog += "}\n";
    prog += "fn main() -> i32 needs Alloc {\n";
    prog += "    var ta = mem.TestingAllocator.with_capacity(4194304usize, 65536usize)\n";
    prog += "    with Alloc = ta { verify_chains() }\n";
    prog += "    let st = mem.TestingAllocator.stats(in ta)\n";
    prog += "    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))\n";
    prog += "    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))\n";
    prog += "    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| { assert(false) })\n";
    prog += "    io.println(\"openssl x509 chains ok\")\n";
    prog += "    0\n";
    prog += "}\n";

    const auto srcPath = guard.path() / "x509_openssl.stria";
    const auto cPath = guard.path() / "x509_openssl.c";
    const auto binPath = guard.path() / "x509_openssl_bin";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, prog));

    const ProcResult emitRes = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    std::string buildErr;
    ASSERT_TRUE(buildStandaloneProgram(cPath, compilers[0], binPath, buildErr)) << buildErr;

    const StriaTest::ScopedSetEnv setSslFile("SSL_CERT_FILE", rsaRootCert.string());
    const StriaTest::ScopedUnsetEnv unsetSslDir("SSL_CERT_DIR");
    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "openssl x509 chains ok\n");
}

#if defined(__linux__) && defined(__x86_64__)

uint16_t pickEphemeralLoopbackPort()
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0U;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    uint16_t port = 0U;
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) {
        sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0) {
            port = ::ntohs(bound.sin_port);
        }
    }
    ::close(fd);
    return port;
}

class ScopedChildProcess
{
public:
    ScopedChildProcess() = default;
    ~ScopedChildProcess()
    {
        stop();
    }

    ScopedChildProcess(const ScopedChildProcess&) = delete;
    ScopedChildProcess& operator=(const ScopedChildProcess&) = delete;

    bool start(const std::vector<std::string>& args, const std::filesystem::path& logPath)
    {
        stop();
        if (args.empty()) {
            return false;
        }
        std::vector<char*> argv;
        argv.reserve(args.size() + 1U);
        for (const auto& a : args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);
        const std::string logPathStr = logPath.string();

        const pid_t pid = ::fork();
        if (pid < 0) {
            return false;
        }
        if (pid == 0) {
            const int nullFd = ::open("/dev/null", O_RDWR);
            if (nullFd >= 0) {
                ::dup2(nullFd, STDIN_FILENO);
            }
            const int logFd = ::open(logPathStr.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (logFd >= 0) {
                ::dup2(logFd, STDOUT_FILENO);
                ::dup2(logFd, STDERR_FILENO);
                ::close(logFd);
            } else if (nullFd >= 0) {
                ::dup2(nullFd, STDOUT_FILENO);
                ::dup2(nullFd, STDERR_FILENO);
            } else {
                ::_exit(127);
            }
            if (nullFd >= 0) {
                ::close(nullFd);
            }
            ::execvp(argv[0], argv.data());
            ::_exit(127);
        }
        m_pid = pid;
        return true;
    }

    bool hasExited()
    {
        if (m_pid <= 0) {
            return true;
        }
        int status = 0;
        pid_t res = 0;
        do {
            res = ::waitpid(m_pid, &status, WNOHANG);
        } while (res < 0 && errno == EINTR);
        if (res == m_pid || (res < 0 && errno == ECHILD)) {
            m_pid = -1;
            return true;
        }
        return false;
    }

    void stop()
    {
        if (m_pid <= 0) {
            return;
        }
        int status = 0;
        pid_t res = 0;
        do {
            res = ::waitpid(m_pid, &status, WNOHANG);
        } while (res < 0 && errno == EINTR);
        if (res == 0) {
            ::kill(m_pid, SIGTERM);
            for (int i = 0; i < 50; ++i) {
                do {
                    res = ::waitpid(m_pid, &status, WNOHANG);
                } while (res < 0 && errno == EINTR);
                if (res == m_pid || (res < 0 && errno == ECHILD)) {
                    m_pid = -1;
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            ::kill(m_pid, SIGKILL);
            do {
                res = ::waitpid(m_pid, &status, 0);
            } while (res < 0 && errno == EINTR);
        }
        m_pid = -1;
    }

private:
    pid_t m_pid = -1;
};

bool waitForLoopbackPortReady(uint16_t port, ScopedChildProcess& child, int timeoutMs)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        if (child.hasExited()) {
            return false;
        }
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
            addr.sin_port = ::htons(port);
            if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) {
                ::close(fd);
                return true;
            }
            ::close(fd);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

bool startOpenSslServerWithRetry(const std::vector<std::string>& extraArgs, const std::filesystem::path& logPath,
                                 ScopedChildProcess& server, uint16_t& outPort, std::string& outLog)
{
    outPort = 0U;
    outLog.clear();
    for (int attempt = 0; attempt < 5; ++attempt) {
        server.stop();
        const uint16_t port = pickEphemeralLoopbackPort();
        if (port == 0U) {
            continue;
        }
        std::vector<std::string> args = {
            "openssl",
            "s_server",
            "-accept",
            "127.0.0.1:" + std::to_string(port),
        };
        args.insert(args.end(), extraArgs.begin(), extraArgs.end());
        if (!server.start(args, logPath)) {
            continue;
        }
        if (waitForLoopbackPortReady(port, server, 5000)) {
            outPort = port;
            return true;
        }
        (void)StriaSelfHost::readFileBytes(logPath, outLog);
    }
    server.stop();
    (void)StriaSelfHost::readFileBytes(logPath, outLog);
    return false;
}

TEST(StdTls13X509FullSpecTest, SelfHostNativeCrossTargetChecksTls13X509HttpClient)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifyCheckMatrix(selfHost->native.string());
}

TEST(StdTls13X509FullSpecTest, SelfHostC11AndNativeElf64EndToEndX509AndTls13FullSpec)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const StriaTest::ScopedUnsetEnv unsetSslFile("SSL_CERT_FILE");
    const StriaTest::ScopedUnsetEnv unsetSslDir("SSL_CERT_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_tls13_x509_sh");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    const auto cPath = guard.path() / "tls13_x509_sh.c";
    const auto nativeBin = guard.path() / "tls13_x509_native";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kFullSpecE2EProgram));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const std::vector<StriaTest::EnvOverride> stdEnv = {
        {"STRIA_STD_DIR", stdDirStr()},
        {"SSL_CERT_FILE", std::nullopt},
        {"SSL_CERT_DIR", std::nullopt},
    };
    const std::vector<StriaTest::EnvOverride> nativeBuildEnv = {
        {"STRIA_STD_DIR", stdDirStr()},
        {"SSL_CERT_FILE", std::nullopt},
        {"SSL_CERT_DIR", std::nullopt},
        {"PATH", std::string{}},
    };

    ProcResult emitRes;
    std::vector<StriaSelfHost::MultiCompilerC11Result> ccRuns;
    ProcResult nativeBuild;
    ProcResult nativeRun;

    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                emitRes = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", mainPath.string(), "-o", cPath.string()}, stdEnv);
                if (emitRes.exitCode == 0) {
                    ccRuns = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "tls13_x509_sh_cc",
                                                                         compilers, {}, stdEnv);
                }
            } else {
                nativeBuild = StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                            mainPath.string(), "-o", nativeBin.string()},
                                                           nativeBuildEnv);
                if (nativeBuild.exitCode == 0) {
                    nativeRun = StriaTest::runCommandWithEnv({nativeBin.string()}, stdEnv);
                }
            }
        },
        2U);

    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    for (const auto& r : ccRuns) {
        SCOPED_TRACE("selfhost-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "tls13 x509 full spec ok\n") << r.compiler;
    }

    ASSERT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                       << nativeBuild.stdoutText << "\nstderr:\n"
                                       << nativeBuild.stderrText;
    EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "tls13 x509 full spec ok\n");
}

TEST(StdTls13X509FullSpecTest, LiveOpenSslServerInteropRsaHrrP384AlpnAndStriaLoopback)
{
    if (!StriaTest::hasExecutableInPath("openssl")) {
        GTEST_SKIP() << "openssl executable not found in PATH";
    }

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_openssl_tls13_interop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto leafExtPath = guard.path() / "leaf.ext";
    ASSERT_TRUE(StriaTest::writeTextFile(leafExtPath,
                                         "basicConstraints=CA:FALSE\n"
                                         "keyUsage=critical,digitalSignature\n"
                                         "extendedKeyUsage=serverAuth\n"
                                         "subjectAltName=DNS:localhost,IP:127.0.0.1\n"));

    // Generate RSA-2048 CA + RSA-2048 server cert.
    const auto rsaCaKey = guard.path() / "rsa_ca.key";
    const auto rsaCaCert = guard.path() / "rsa_ca.pem";
    const auto rsaSrvKey = guard.path() / "rsa_srv.key";
    const auto rsaSrvCsr = guard.path() / "rsa_srv.csr";
    const auto rsaSrvCert = guard.path() / "rsa_srv.pem";

    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsaCaKey.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "req", "-x509", "-new", "-key", rsaCaKey.string(), "-sha256", "-days", "365",
                           "-subj", "/CN=OpenSSL TLS RSA CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext",
                           "keyUsage=critical,keyCertSign,cRLSign", "-out", rsaCaCert.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsaSrvKey.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "req", "-new", "-key", rsaSrvKey.string(), "-subj", "/CN=localhost", "-out", rsaSrvCsr.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "x509", "-req", "-in", rsaSrvCsr.string(), "-CA", rsaCaCert.string(), "-CAkey", rsaCaKey.string(),
         "-CAcreateserial", "-sha256", "-days", "365", "-extfile", leafExtPath.string(), "-out", rsaSrvCert.string()}));

    // Generate P-384 CA + P-384 server cert.
    const auto p384CaKey = guard.path() / "p384_ca.key";
    const auto p384CaCert = guard.path() / "p384_ca.pem";
    const auto p384SrvKey = guard.path() / "p384_srv.key";
    const auto p384SrvCsr = guard.path() / "p384_srv.csr";
    const auto p384SrvCert = guard.path() / "p384_srv.pem";

    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                                               "ec_paramgen_curve:secp384r1", "-out", p384CaKey.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "req", "-x509", "-new", "-key", p384CaKey.string(), "-sha384", "-days", "365",
                           "-subj", "/CN=OpenSSL TLS P384 CA", "-addext", "basicConstraints=critical,CA:TRUE",
                           "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", p384CaCert.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                                               "ec_paramgen_curve:secp384r1", "-out", p384SrvKey.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "req", "-new", "-key", p384SrvKey.string(), "-subj",
                                               "/CN=localhost", "-out", p384SrvCsr.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "x509", "-req", "-in", p384SrvCsr.string(), "-CA", p384CaCert.string(), "-CAkey",
                           p384CaKey.string(), "-CAcreateserial", "-sha384", "-days", "365", "-extfile",
                           leafExtPath.string(), "-out", p384SrvCert.string()}));

    // Start OpenSSL server with RSA-2048, AES-256-GCM-SHA384, P-384 HRR, and ALPN.
    uint16_t rsaPort = 0U;
    std::string rsaStartLog;
    const auto rsaLogPath = guard.path() / "openssl_rsa_server.log";
    ScopedChildProcess rsaServer;
    ASSERT_TRUE(startOpenSslServerWithRetry(
        {
            "-cert",
            rsaSrvCert.string(),
            "-key",
            rsaSrvKey.string(),
            "-tls1_3",
            "-ciphersuites",
            "TLS_AES_256_GCM_SHA384",
            "-groups",
            "P-384",
            "-alpn",
            "h2,http/1.1",
            "-www",
        },
        rsaLogPath, rsaServer, rsaPort, rsaStartLog))
        << "OpenSSL RSA s_server failed to start:\n"
        << rsaStartLog;

    // Start OpenSSL echo server with P-384 ECDSA and AES-256-GCM-SHA384.
    uint16_t p384Port = 0U;
    std::string p384StartLog;
    const auto p384LogPath = guard.path() / "openssl_p384_server.log";
    ScopedChildProcess p384Server;
    ASSERT_TRUE(startOpenSslServerWithRetry(
        {
            "-cert",
            p384SrvCert.string(),
            "-key",
            p384SrvKey.string(),
            "-tls1_3",
            "-ciphersuites",
            "TLS_AES_256_GCM_SHA384",
            "-groups",
            "P-384",
            "-rev",
        },
        p384LogPath, p384Server, p384Port, p384StartLog))
        << "OpenSSL P-384 s_server failed to start:\n"
        << p384StartLog;

    const auto nowSecs =
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    std::string prog;
    prog += "module main\n";
    prog += "import std/crypto/p384 as p384\n";
    prog += "import std/crypto/tls13 as tls13\n";
    prog += "import std/crypto/x509 as x509\n";
    prog += "import std/http/client as http_client\n";
    prog += "import std/io/stream as stream\n";
    prog += "import std/net/addr as addr\n";
    prog += "import std/net/tcp as tcp\n";
    prog += "import std/rand/csprng as csprng\n";
    prog += "import std/os/linux as linux\n";
    prog += "import std/text/str as str\n";
    prog += "import std/time/civil as civil\n";
    prog += "@flat struct Buf32 { bytes: [u8; 32] }\n";
    prog += "@flat struct Buf48 { bytes: [u8; 48] }\n";
    prog += "@flat struct Buf97 { bytes: [u8; 97] }\n";
    prog += "@flat struct Buf128 { bytes: [u8; 128] }\n";
    prog += "fn fill_seed(b: u8) -> [u8; 32] {\n";
    prog += "    var out = Buf32.{ ..zeroed }\n";
    prog += "    for i in 0usize..32usize { out.bytes[i] = b +% u8.trunc((i * 5usize) + 1usize) }\n";
    prog += "    out.bytes\n";
    prog += "}\n";
    prog += "fn fill_p384_sk(b: u8) -> [u8; 48] {\n";
    prog += "    var out = Buf48.{ ..zeroed }\n";
    prog += "    for i in 0usize..48usize { out.bytes[i] = b +% u8.trunc((i * 3usize) + 7usize) }\n";
    prog += "    out.bytes[0usize] = 0x20u8\n";
    prog += "    out.bytes\n";
    prog += "}\n";
    prog += "fn test_openssl_rsa_hrr_and_http(rsa_port: u16, now_s: i64) needs Alloc {\n";
    prog += "    let roots = x509.load_roots_from_pem_file(\"" + rsaCaCert.string()
        + "\") catch |_| { assert(false)\nreturn }\n";
    prog += "    assert(Vec.len(roots) == 1usize)\n";
    prog +=
        "    var sock = "
        "tcp.TcpStream.connect_addr_timeout_ms(addr.SocketAddr.V4(addr.SocketAddrV4.localhost(rsa_port)), 5000u64) "
        "catch |_| { assert(false)\nreturn }\n";
    prog += "    tcp.TcpStream.set_read_timeout_ms(in sock, 5000u64) catch |_| { assert(false) }\n";
    prog += "    tcp.TcpStream.set_write_timeout_ms(in sock, 5000u64) catch |_| { assert(false) }\n";
    prog += "    var cfg = tls13.ClientConfig.new(\"localhost\", now_s) catch |_| { assert(false)\nreturn }\n";
    prog +=
        "    tls13.ClientConfig.add_trust_anchor(inout cfg, x509.parse_der(x509.Certificate.der_bytes(in "
        "roots[0usize])) catch |_| { assert(false)\nreturn })\n";
    prog += "    // Offer X25519 first so OpenSSL -groups P-384 sends HelloRetryRequest to secp384r1.\n";
    prog += "    tls13.ClientConfig.set_preferred_group(inout cfg, tls13.NamedGroup.X25519)\n";
    prog += "    tls13.ClientConfig.set_preferred_cipher(inout cfg, tls13.CipherSuite.Aes256GcmSha384)\n";
    prog += "    tls13.ClientConfig.add_alpn_protocol(inout cfg, \"http/1.1\") catch |_| { assert(false) }\n";
    prog += "    var rng = csprng.Csprng.from_os_entropy() catch |_| { assert(false)\nreturn }\n";
    prog +=
        "    let sess = tls13.perform_client_handshake(inout sock, in cfg, inout rng) catch |_| { "
        "assert(false)\nreturn }\n";
    prog += "    csprng.Csprng.zeroize(inout rng)\n";
    prog +=
        "    assert(tls13.CipherSuite.eq(in tls13.TlsSession.cipher_suite(in sess), in "
        "tls13.CipherSuite.Aes256GcmSha384))\n";
    prog +=
        "    assert(tls13.NamedGroup.eq(in tls13.TlsSession.negotiated_group(in sess), in "
        "tls13.NamedGroup.Secp384r1))\n";
    prog += "    match tls13.negotiated_alpn(in sess) {\n";
    prog += "        .Some(proto) => assert(proto == \"http/1.1\"),\n";
    prog += "        .None => assert(false),\n";
    prog += "    }\n";
    prog += "    var ts = tls13.TlsStream.[tcp.TcpStream].from_session(move sock, move sess)\n";
    prog +=
        "    stream.write_str(inout ts, \"GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n\") "
        "catch |_| { assert(false) }\n";
    prog += "    tls13.TlsStream.[tcp.TcpStream].flush(inout ts) catch |_| { assert(false) }\n";
    prog += "    var resp_text = String.new()\n";
    prog += "    let got_n = stream.read_to_string(inout ts, inout resp_text) catch |_| { assert(false)\n0usize }\n";
    prog += "    assert(got_n > 0usize)\n";
    prog += "    assert(str.contains(String.as_str(resp_text), \"TLS_AES_256_GCM_SHA384\"))\n";
    prog += "    var raw_s = tls13.TlsStream.[tcp.TcpStream].into_inner(move ts)\n";
    prog += "    let _ = tcp.TcpStream.close(inout raw_s)\n";
    prog += "    // Exercise HttpClient automatic system-root loading (via SSL_CERT_FILE) + ALPN http/1.1.\n";
    prog += "    var hcfg = http_client.ClientConfig.default()\n";
    prog += "    http_client.ClientConfig.set_now_unix_secs(inout hcfg, now_s)\n";
    prog += "    var hcli = http_client.HttpClient.with_config(move hcfg)\n";
    prog += "    let hurl = String.fmt(\"https://127.0.0.1:{}/\", u64.from(rsa_port))\n";
    prog += "    let hresp = http_client.HttpClient.get(inout hcli, String.as_str(hurl)) catch |_| {\n";
    prog += "        assert(false)\n";
    prog += "        http_client.HttpClient.close(inout hcli)\n";
    prog += "        return\n";
    prog += "    }\n";
    prog += "    assert(hresp.status == 200u16)\n";
    prog += "    assert(str.contains(Vec.as_slice(hresp.body), \"TLS_AES_256_GCM_SHA384\"))\n";
    prog += "    http_client.HttpClient.close(inout hcli)\n";
    prog += "}\n";
    prog += "fn test_openssl_p384_echo(p384_port: u16, now_s: i64) needs Alloc {\n";
    prog += "    let roots = x509.load_roots_from_pem_file(\"" + p384CaCert.string()
        + "\") catch |_| { assert(false)\nreturn }\n";
    prog +=
        "    var sock = "
        "tcp.TcpStream.connect_addr_timeout_ms(addr.SocketAddr.V4(addr.SocketAddrV4.localhost(p384_port)), 5000u64) "
        "catch |_| { assert(false)\nreturn }\n";
    prog += "    tcp.TcpStream.set_read_timeout_ms(in sock, 5000u64) catch |_| { assert(false) }\n";
    prog += "    tcp.TcpStream.set_write_timeout_ms(in sock, 5000u64) catch |_| { assert(false) }\n";
    prog += "    var cfg = tls13.ClientConfig.new(\"localhost\", now_s) catch |_| { assert(false)\nreturn }\n";
    prog +=
        "    tls13.ClientConfig.add_trust_anchor(inout cfg, x509.parse_der(x509.Certificate.der_bytes(in "
        "roots[0usize])) catch |_| { assert(false)\nreturn })\n";
    prog += "    tls13.ClientConfig.set_preferred_group(inout cfg, tls13.NamedGroup.Secp384r1)\n";
    prog += "    tls13.ClientConfig.set_preferred_cipher(inout cfg, tls13.CipherSuite.Aes256GcmSha384)\n";
    prog += "    var rng = csprng.Csprng.from_os_entropy() catch |_| { assert(false)\nreturn }\n";
    prog +=
        "    let sess = tls13.perform_client_handshake(inout sock, in cfg, inout rng) catch |_| { "
        "assert(false)\nreturn }\n";
    prog += "    csprng.Csprng.zeroize(inout rng)\n";
    prog +=
        "    assert(tls13.CipherSuite.eq(in tls13.TlsSession.cipher_suite(in sess), in "
        "tls13.CipherSuite.Aes256GcmSha384))\n";
    prog +=
        "    assert(tls13.NamedGroup.eq(in tls13.TlsSession.negotiated_group(in sess), in "
        "tls13.NamedGroup.Secp384r1))\n";
    prog += "    var ts = tls13.TlsStream.[tcp.TcpStream].from_session(move sock, move sess)\n";
    prog += "    stream.write_str(inout ts, \"stria-p384-echo\\n\") catch |_| { assert(false) }\n";
    prog += "    tls13.TlsStream.[tcp.TcpStream].flush(inout ts) catch |_| { assert(false) }\n";
    prog += "    var buf = Buf128.{ ..zeroed }\n";
    prog += "    var got_line = String.new()\n";
    prog += "    loop {\n";
    prog += "        var bm = Slice.as_mut(inout buf.bytes)\n";
    prog +=
        "        let nr = tls13.TlsStream.[tcp.TcpStream].read_app(inout ts, inout bm) catch |_| { "
        "assert(false)\n0usize }\n";
    prog += "        if nr == 0usize { break }\n";
    prog += "        String.push_str(inout got_line, Slice.sub(Slice.as_view(buf.bytes), 0usize, nr))\n";
    prog += "        if str.contains(String.as_str(got_line), \"\\n\") { break }\n";
    prog += "    }\n";
    prog += "    assert(str.contains(String.as_str(got_line), \"ohce-483p-airts\"))\n";
    prog += "    tls13.TlsStream.[tcp.TcpStream].close_notify(inout ts) catch |_| { assert(false) }\n";
    prog += "    var raw_s = tls13.TlsStream.[tcp.TcpStream].into_inner(move ts)\n";
    prog += "    let _ = tcp.TcpStream.close(inout raw_s)\n";
    prog += "}\n";
    prog += "fn test_stria_server_p384_loopback(now_s: i64) needs Alloc {\n";
    prog +=
        "    let t_start = civil.DateTime.utc(civil.Date.new(2025, 1u8, 1u8) catch |_| { "
        "assert(false)\ncivil.Date.default() }, civil.Time.midnight()) catch |_| { "
        "assert(false)\ncivil.DateTime.default() }\n";
    prog +=
        "    let t_end = civil.DateTime.utc(civil.Date.new(2030, 1u8, 1u8) catch |_| { "
        "assert(false)\ncivil.Date.default() }, civil.Time.midnight()) catch |_| { "
        "assert(false)\ncivil.DateTime.default() }\n";
    prog += "    let ca_sk = fill_p384_sk(0x11u8)\n";
    prog +=
        "    let ca_pk = p384.public_key_from_scalar(Slice.as_view(ca_sk)) catch |_| { assert(false)\n(Buf97.{ "
        "..zeroed }).bytes }\n";
    prog +=
        "    let ca_p = x509.CertParams.ca(1u64, \"Stria Loop P384 CA\", \"Stria Loop P384 CA\", t_start, t_end, true, "
        "0u32)\n";
    prog +=
        "    let ca_der = x509.build_certificate_p384(in ca_p, x509.PublicKey.P384(ca_pk), Slice.as_view(ca_sk)) catch "
        "|_| { assert(false)\nreturn }\n";
    prog += "    let srv_sk = fill_p384_sk(0x22u8)\n";
    prog +=
        "    let srv_pk = p384.public_key_from_scalar(Slice.as_view(srv_sk)) catch |_| { assert(false)\n(Buf97.{ "
        "..zeroed }).bytes }\n";
    prog += "    var srv_p = x509.CertParams.leaf(2u64, \"127.0.0.1\", \"Stria Loop P384 CA\", t_start, t_end)\n";
    prog += "    x509.CertParams.add_ip(inout srv_p, addr.IpAddr.V4(addr.IPV4_LOCALHOST))\n";
    prog +=
        "    let srv_der = x509.build_certificate_p384(in srv_p, x509.PublicKey.P384(srv_pk), Slice.as_view(ca_sk)) "
        "catch |_| { assert(false)\nreturn }\n";
    prog +=
        "    var lis = tcp.TcpListener.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| { assert(false)\nreturn }\n";
    prog += "    tcp.TcpListener.set_read_timeout_ms(in lis, 5000u64) catch |_| { assert(false) }\n";
    prog += "    let port = tcp.TcpListener.local_port(in lis) catch |_| { assert(false)\n0u16 }\n";
    prog += "    let pid = linux.fork()\n";
    prog += "    assert(pid >= 0)\n";
    prog += "    if pid == 0 {\n";
    prog += "        var sder = Vec.[u8].with_capacity(Vec.len(srv_der))\n";
    prog += "        Vec.extend_from_slice(inout sder, Vec.as_slice(srv_der))\n";
    prog += "        var scfg = tls13.ServerConfig.new(move sder, tls13.ServerPrivateKey.P384(srv_sk))\n";
    prog += "        tls13.ServerConfig.set_preferred_cipher(inout scfg, tls13.CipherSuite.Aes256GcmSha384)\n";
    prog += "        tls13.ServerConfig.add_alpn_protocol(inout scfg, \"http/1.1\") catch |_| { assert(false) }\n";
    prog += "        var srng = csprng.Csprng.from_seed(fill_seed(0x91u8))\n";
    prog +=
        "        let (raw_c, _) = tcp.TcpListener.accept(in lis) catch |_| { "
        "linux.exit_group(11)\n(tcp.TcpStream.empty(), addr.SocketAddrV4.localhost(0u16)) }\n";
    prog += "        var raw_m = raw_c\n";
    prog += "        tcp.TcpStream.set_read_timeout_ms(in raw_m, 5000u64) catch |_| { linux.exit_group(12) }\n";
    prog += "        tcp.TcpStream.set_write_timeout_ms(in raw_m, 5000u64) catch |_| { linux.exit_group(13) }\n";
    prog +=
        "        let ss = tls13.perform_server_handshake(inout raw_m, in scfg, inout srng) catch |_| { let _ = "
        "tcp.TcpStream.close(inout raw_m)\nlinux.exit_group(14)\ntls13.TlsSession.closed() }\n";
    prog +=
        "        assert(tls13.CipherSuite.eq(in tls13.TlsSession.cipher_suite(in ss), in "
        "tls13.CipherSuite.Aes256GcmSha384))\n";
    prog +=
        "        match tls13.negotiated_alpn(in ss) { .Some(p) => assert(p == \"http/1.1\"), .None => assert(false) "
        "}\n";
    prog += "        var ts = tls13.TlsStream.[tcp.TcpStream].from_session(move raw_m, move ss)\n";
    prog += "        var b = Buf128.{ ..zeroed }\n";
    prog += "        var bm = Slice.as_mut(inout b.bytes)\n";
    prog +=
        "        let nr = tls13.TlsStream.[tcp.TcpStream].read_app(inout ts, inout bm) catch |_| { "
        "linux.exit_group(15)\n0usize }\n";
    prog += "        assert(Slice.sub(Slice.as_view(b.bytes), 0usize, nr) == \"ping-p384-loop\")\n";
    prog += "        stream.write_str(inout ts, \"pong-p384-loop\") catch |_| { linux.exit_group(16) }\n";
    prog += "        tls13.TlsStream.[tcp.TcpStream].close_notify(inout ts) catch |_| { linux.exit_group(17) }\n";
    prog += "        var fin_s = tls13.TlsStream.[tcp.TcpStream].into_inner(move ts)\n";
    prog += "        let _ = tcp.TcpStream.close(inout fin_s)\n";
    prog += "        let _ = tcp.TcpListener.close(inout lis)\n";
    prog += "        tls13.ServerConfig.zeroize_key(inout scfg)\n";
    prog += "        csprng.Csprng.zeroize(inout srng)\n";
    prog += "        linux.exit_group(0)\n";
    prog += "    }\n";
    prog += "    assert(tcp.TcpListener.close(inout lis) == 0)\n";
    prog +=
        "    var csock = tcp.TcpStream.connect_addr_timeout_ms(addr.SocketAddr.V4(addr.SocketAddrV4.localhost(port)), "
        "5000u64) catch |_| { assert(false)\nreturn }\n";
    prog += "    tcp.TcpStream.set_read_timeout_ms(in csock, 5000u64) catch |_| { assert(false) }\n";
    prog += "    tcp.TcpStream.set_write_timeout_ms(in csock, 5000u64) catch |_| { assert(false) }\n";
    prog += "    var ccfg = tls13.ClientConfig.new(\"127.0.0.1\", now_s) catch |_| { assert(false)\nreturn }\n";
    prog +=
        "    tls13.ClientConfig.add_trust_anchor(inout ccfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| { "
        "assert(false)\nreturn })\n";
    prog += "    tls13.ClientConfig.set_preferred_group(inout ccfg, tls13.NamedGroup.Secp384r1)\n";
    prog += "    tls13.ClientConfig.set_preferred_cipher(inout ccfg, tls13.CipherSuite.Aes256GcmSha384)\n";
    prog += "    tls13.ClientConfig.add_alpn_protocol(inout ccfg, \"http/1.1\") catch |_| { assert(false) }\n";
    prog += "    var crng = csprng.Csprng.from_seed(fill_seed(0x92u8))\n";
    prog +=
        "    let cs = tls13.perform_client_handshake(inout csock, in ccfg, inout crng) catch |_| { "
        "assert(false)\nreturn }\n";
    prog += "    csprng.Csprng.zeroize(inout crng)\n";
    prog +=
        "    assert(tls13.CipherSuite.eq(in tls13.TlsSession.cipher_suite(in cs), in "
        "tls13.CipherSuite.Aes256GcmSha384))\n";
    prog +=
        "    assert(tls13.NamedGroup.eq(in tls13.TlsSession.negotiated_group(in cs), in tls13.NamedGroup.Secp384r1))\n";
    prog +=
        "    match tls13.negotiated_alpn(in cs) { .Some(p) => assert(p == \"http/1.1\"), .None => assert(false) }\n";
    prog += "    var cts = tls13.TlsStream.[tcp.TcpStream].from_session(move csock, move cs)\n";
    prog += "    stream.write_str(inout cts, \"ping-p384-loop\") catch |_| { assert(false) }\n";
    prog += "    tls13.TlsStream.[tcp.TcpStream].flush(inout cts) catch |_| { assert(false) }\n";
    prog += "    var resp = String.new()\n";
    prog += "    let gn = stream.read_to_string(inout cts, inout resp) catch |_| { assert(false)\n0usize }\n";
    prog += "    assert((gn == 14usize) and (String.as_str(resp) == \"pong-p384-loop\"))\n";
    prog += "    var cfin = tls13.TlsStream.[tcp.TcpStream].into_inner(move cts)\n";
    prog += "    let _ = tcp.TcpStream.close(inout cfin)\n";
    prog += "    let (wpid, wstatus) = linux.wait4(pid, 0)\n";
    prog += "    assert((wpid == pid) and (wstatus == 0))\n";
    prog += "}\n";
    prog += "fn main() -> i32 needs Alloc {\n";
    prog += "    let now_s: i64 = " + std::to_string(nowSecs) + "i64\n";
    prog += "    test_openssl_rsa_hrr_and_http(" + std::to_string(rsaPort) + "u16, now_s)\n";
    prog += "    test_openssl_p384_echo(" + std::to_string(p384Port) + "u16, now_s)\n";
    prog += "    test_stria_server_p384_loopback(now_s)\n";
    prog += "    io.println(\"live openssl tls13 interop ok\")\n";
    prog += "    0\n";
    prog += "}\n";

    const auto srcPath = guard.path() / "live_interop.stria";
    const auto nativeBin = guard.path() / "live_interop_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, prog));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult nativeBuild = runCommand({
            selfHost->native.string(),
            "build-native",
            "--no-cache",
            srcPath.string(),
            "-o",
            nativeBin.string(),
        });
        ASSERT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                           << nativeBuild.stdoutText << "\nstderr:\n"
                                           << nativeBuild.stderrText;
        EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;
    }

    const StriaTest::ScopedSetEnv setSslFile("SSL_CERT_FILE", rsaCaCert.string());
    const StriaTest::ScopedUnsetEnv unsetSslDir("SSL_CERT_DIR");
    const ProcResult runRes = runCommand({nativeBin.string()});
    std::string rsaLog;
    std::string p384Log;
    (void)StriaSelfHost::readFileBytes(rsaLogPath, rsaLog);
    (void)StriaSelfHost::readFileBytes(p384LogPath, p384Log);
    EXPECT_EQ(runRes.exitCode, 0) << "stdout:\n"
                                  << runRes.stdoutText << "\nstderr:\n"
                                  << runRes.stderrText << "\nrsa_server.log:\n"
                                  << rsaLog << "\np384_server.log:\n"
                                  << p384Log;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "live openssl tls13 interop ok\n");

    rsaServer.stop();
    p384Server.stop();
}

#endif

} // namespace StdTls13X509FullSpecTestDetail
