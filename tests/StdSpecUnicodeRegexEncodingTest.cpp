// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdSpecUnicodeRegexEncodingDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

constexpr const char* kSpecModules[] = {
    "unicode/case.stria",    "unicode/norm.stria", "regex.stria",         "encoding/bin.stria",
    "encoding/base32.stria", "encoding/pem.stria", "encoding/asn1.stria",
};

constexpr const char* kSixTargets[] = {
    "x86_64-linux-gnu", "x86_64-freebsd", "aarch64-macos", "x86_64-macos", "x86_64-windows-gnu", "wasm32-wasi",
};

constexpr std::string_view kCombinedSpecProgram = R"stria(
module main

import std/encoding/asn1 as asn1
import std/encoding/base32 as base32
import std/encoding/bin as bin
import std/encoding/pem as pem
import std/mem as mem
import std/regex as regex
import std/traits as traits
import std/unicode/case as ucase
import std/unicode/norm as unorm

@flat
struct Buf32 {
    bytes: [u8; 32],
}

fn verify_unicode_case_and_norm() needs Alloc {
    // 1. Simple case mappings across BMP and supplementary planes.
    assert(ucase.to_lower_char(0x1E00u32) == 0x1E01u32)
    assert(ucase.to_upper_char(0x1E01u32) == 0x1E00u32)
    assert(ucase.to_lower_char(0x1C90u32) == 0x10D0u32)
    assert(ucase.to_upper_char(0x10D0u32) == 0x1C90u32)
    assert(ucase.to_title_char(0x10D0u32) == 0x10D0u32)
    assert(ucase.to_title_char(0x01C4u32) == 0x01C5u32)
    assert(ucase.to_lower_char(0xFF21u32) == 0xFF41u32)
    assert(ucase.to_upper_char(0xFF41u32) == 0xFF21u32)
    assert(ucase.to_lower_char(0x10400u32) == 0x10428u32)
    assert(ucase.to_upper_char(0x10428u32) == 0x10400u32)
    assert(ucase.to_lower_char(0x104B0u32) == 0x104D8u32)
    assert(ucase.to_lower_char(0x118A0u32) == 0x118C0u32)
    assert(ucase.to_lower_char(0x16E40u32) == 0x16E60u32)
    assert(ucase.to_lower_char(0x1E900u32) == 0x1E922u32)

    // 2. Full SpecialCasing and C+F case folding.
    let up_ss = ucase.to_uppercase("straße ﬀ ﬁ")
    assert(String.as_str(up_ss) == "STRASSE FF FI")
    let lo_gr = ucase.to_lowercase("ΌΣΟΣ ΣΑ Σ")
    assert(String.as_str(lo_gr) == "όσος σα σ")
    let ti = ucase.to_titlecase("ﬁle ß ǆEM ΌΣΟΣ")
    assert(String.as_str(ti) == "File Ss ǅem Όσος")
    let cf = ucase.case_fold("Straße")
    assert(String.as_str(cf) == "strasse")
    assert(ucase.eq_case_insensitive("straße", "STRASSE"))
    assert(ucase.eq_case_insensitive("STRAẞE", "strasse"))
    assert(ucase.eq_case_insensitive("ﬁle", "FILE"))
    assert(ucase.eq_case_insensitive("𐐀𐐁", "𐐨𐐩"))
    assert(!ucase.eq_case_insensitive("straße", "strase"))

    // 3. UAX #15 normalization (NFD, NFC, NFKD, NFKC, Hangul, exclusions, quick checks).
    assert(unorm.canonical_combining_class(0x0301u32) == 230u8)
    assert(unorm.canonical_combining_class(0x0323u32) == 220u8)
    let raw_v: [u8; 5] = [0x61u8, 0xCCu8, 0x82u8, 0xCCu8, 0xA3u8]
    let exp_nfd: [u8; 5] = [0x61u8, 0xCCu8, 0xA3u8, 0xCCu8, 0x82u8]
    let exp_nfc: [u8; 3] = [0xE1u8, 0xBAu8, 0xADu8]
    let vd = unorm.nfd(Slice.as_view(raw_v))
    let vc = unorm.nfc(Slice.as_view(raw_v))
    assert(String.as_str(vd) == Slice.as_view(exp_nfd))
    assert(String.as_str(vc) == Slice.as_view(exp_nfc))
    assert(unorm.is_nfd(Slice.as_view(exp_nfd)) and (!unorm.is_nfc(Slice.as_view(exp_nfd))))
    assert(unorm.is_nfc(Slice.as_view(exp_nfc)) and (!unorm.is_nfd(Slice.as_view(exp_nfc))))

    let han_d = unorm.nfd("한글")
    let han_c = unorm.nfc(String.as_str(han_d))
    assert(String.as_str(han_c) == "한글")
    assert(unorm.is_nfd(String.as_str(han_d)) and unorm.is_nfc(String.as_str(han_c)))

    let qa_pre: [u8; 3] = [0xE0u8, 0xA5u8, 0x98u8]
    let qa_dec: [u8; 6] = [0xE0u8, 0xA4u8, 0x95u8, 0xE0u8, 0xA4u8, 0xBCu8]
    let qa_c = unorm.nfc(Slice.as_view(qa_pre))
    assert(String.as_str(qa_c) == Slice.as_view(qa_dec))
    assert(!unorm.is_nfc(Slice.as_view(qa_pre)))

    let kc = unorm.nfkc("ﬁ²Ａ")
    assert(String.as_str(kc) == "fi2A")
    assert(unorm.is_nfkc("fi2A") and unorm.is_nfkd("fi2A"))
    assert(!unorm.is_nfkc("ﬁ²Ａ"))
}

fn verify_regex_spec() needs Alloc {
    // Lazy vs greedy spans and captures.
    let re_lazy = regex.compile("<(.*?)>") catch |_| {
        assert(false)
        return
    }
    let re_greedy = regex.compile("<(.*)>") catch |_| {
        assert(false)
        return
    }
    let src: Str = "<a><b>"
    match regex.captures(in re_lazy, src) {
        .Some(c) => {
            assert(regex.Match.as_str(regex.Captures.full(in c), src) == "<a>")
            match regex.Captures.get_str(in c, 1usize, src) {
                .Some(s) => assert(s == "a"),
                .None => assert(false),
            }
        }
        .None => assert(false),
    }
    match regex.captures(in re_greedy, src) {
        .Some(c) => assert(regex.Match.as_str(regex.Captures.full(in c), src) == "<a><b>"),
        .None => assert(false),
    }

    // \u{XXXX} escapes outside and inside character classes.
    let re_u = regex.compile("^[\\u{03B1}-\\u{03C9}]+\\u{1F600}$") catch |_| {
        assert(false)
        return
    }
    assert(regex.is_match(in re_u, "αβγ😀"))
    assert(!regex.is_match(in re_u, "abc😀"))

    // Linear-time immunity for lazy nested quantifiers.
    let re_redos = regex.compile("(a+?)+b") catch |_| {
        assert(false)
        return
    }
    var many_a = String.with_capacity(81usize)
    for _ in 0usize..80usize {
        String.push_str(inout many_a, "a")
    }
    assert(!regex.is_match(in re_redos, String.as_str(many_a)))
    String.push_str(inout many_a, "b")
    assert(regex.is_match(in re_redos, String.as_str(many_a)))
}

fn verify_encoding_spec() needs Alloc {
    // 1. std/encoding/bin: signed ints, BE floats, u128/i128, push_*, skip/seek/read_slice, into_vec.
    let u128_v: u128 = (u128.from(0x0102030405060708u64) << 64u128) | u128.from(0xA1B2C3D4E5F60718u64)
    let i128_v: i128 = -12345678901234567890123456789i128
    var bw = bin.BinWriter.with_capacity(64usize)
    bin.BinWriter.write_i16_be(inout bw, -321i16)
    bin.BinWriter.write_i32_le(inout bw, -654321i32)
    bin.BinWriter.write_i64_be(inout bw, -9876543210i64)
    bin.BinWriter.write_f32_be(inout bw, -2.25f32)
    bin.BinWriter.write_f64_be(inout bw, 6.25)
    bin.BinWriter.write_u128_be(inout bw, u128_v)
    bin.BinWriter.write_i128_le(inout bw, i128_v)
    bin.BinWriter.write_bytes(inout bw, "ABCD")
    let raw_bin = bin.BinWriter.into_vec(move bw)
    var br = bin.BinReader.new(Vec.as_slice(raw_bin))
    assert((bin.BinReader.read_i16_be(inout br) catch |_| 0i16) == -321i16)
    assert((bin.BinReader.read_i32_le(inout br) catch |_| 0i32) == -654321i32)
    assert((bin.BinReader.read_i64_be(inout br) catch |_| 0i64) == -9876543210i64)
    assert((bin.BinReader.read_f32_be(inout br) catch |_| 0.0f32) == -2.25f32)
    assert((bin.BinReader.read_f64_be(inout br) catch |_| 0.0) == 6.25)
    assert((bin.BinReader.read_u128_be(inout br) catch |_| 0u128) == u128_v)
    assert((bin.BinReader.read_i128_le(inout br) catch |_| 0i128) == i128_v)
    let mark = bin.BinReader.pos(inout br)
    bin.BinReader.skip(inout br, 2usize) catch |_| { assert(false) }
    assert((bin.BinReader.read_slice(inout br, 2usize) catch |_| "") == "CD")
    bin.BinReader.seek(inout br, mark) catch |_| { assert(false) }
    assert((bin.BinReader.read_slice(inout br, 2usize) catch |_| "") == "AB")
    assert(bin.BinError.eq(in bin.BinError.UnexpectedEof, in bin.BinError.UnexpectedEof))
    let bin_err_s = traits.to_display_string(in bin.BinError.UnexpectedEof)
    assert(String.len(bin_err_s) > 0usize)

    // 2. std/encoding/base32: hex_no_pad, ignore_case, zero-alloc encode_into/decode_into.
    let hnp = base32.encode_hex_no_pad("foobar")
    assert(String.as_str(hnp) == "CPNMUOJ1E8")
    let hnp_dec = base32.decode_hex_no_pad("CPNMUOJ1E8") catch |_| Vec.[u8].new()
    assert(Vec.as_slice(hnp_dec) == "foobar")
    let ci = base32.decode_ignore_case("mzxw6ytboi======") catch |_| Vec.[u8].new()
    assert(Vec.as_slice(ci) == "foobar")
    let ci_h = base32.decode_hex_ignore_case("cpnmuoj1e8======") catch |_| Vec.[u8].new()
    assert(Vec.as_slice(ci_h) == "foobar")
    var b32_enc = Buf32.{ ..zeroed }
    var b32_enc_m = Slice.as_mut(inout b32_enc.bytes)
    let en = base32.encode_into("foobar", inout b32_enc_m) catch |_| 0usize
    let b32_enc_v = Slice.sub(Slice.as_view(b32_enc_m), 0usize, en)
    assert(b32_enc_v == "MZXW6YTBOI======")
    var b32_dec = Buf32.{ ..zeroed }
    var b32_dec_m = Slice.as_mut(inout b32_dec.bytes)
    let dn = base32.decode_into(b32_enc_v, inout b32_dec_m) catch |_| 0usize
    assert(Slice.sub(Slice.as_view(b32_dec_m), 0usize, dn) == "foobar")

    // 3. std/encoding/pem: strict RFC 7468, RFC 1421 headers, CRLF option.
    var pblk = pem.PemBlock.from_bytes("RSA PRIVATE KEY", "der-payload-bytes")
    pem.PemBlock.add_header(inout pblk, "Proc-Type", "4,ENCRYPTED")
    pem.PemBlock.add_header(inout pblk, "DEK-Info", "AES-128-CBC,00112233445566778899AABBCCDDEEFF")
    let ptxt = pem.encode_crlf(in pblk) catch |_| String.new()
    let pdec = pem.decode(String.as_str(ptxt)) catch |_| pem.PemBlock.from_bytes("ERR", "")
    assert(pem.PemBlock.eq(in pblk, in pdec))
    let plain_blk = pem.PemBlock.from_bytes("CERTIFICATE", "strict-cert-payload")
    let plain_crlf = pem.encode_crlf(in plain_blk) catch |_| String.new()
    let strict_blk = pem.decode_strict(String.as_str(plain_crlf)) catch |_| pem.PemBlock.from_bytes("ERR", "")
    assert(pem.PemBlock.eq(in plain_blk, in strict_blk))

    // 4. std/encoding/asn1: ENUMERATED, RELATIVE-OID, DER sorted SET, BER indefinite + constructed strings.
    var aw = asn1.DerWriter.new()
    asn1.DerWriter.write_enumerated(inout aw, 2i64)
    let roid = asn1.RelativeOid.parse("8571.3.2") catch |_| asn1.RelativeOid.{ arcs: Vec.[u64].new() }
    asn1.DerWriter.write_relative_oid(inout aw, in roid) catch |_| { assert(false) }
    var e1 = asn1.DerWriter.new()
    asn1.DerWriter.write_utf8_string(inout e1, "zebra")
    var e2 = asn1.DerWriter.new()
    asn1.DerWriter.write_utf8_string(inout e2, "apple")
    var set_elems = Vec.[Vec[u8]].new()
    Vec.push(inout set_elems, asn1.DerWriter.into_vec(move e1))
    Vec.push(inout set_elems, asn1.DerWriter.into_vec(move e2))
    asn1.DerWriter.write_set_sorted(inout aw, Vec.as_slice(set_elems))
    var aseq = asn1.DerWriter.new()
    asn1.DerWriter.write_sequence(inout aseq, asn1.DerWriter.as_slice(in aw))
    let ader = asn1.DerWriter.into_vec(move aseq)
    asn1.validate_der(Vec.as_slice(ader)) catch |_| { assert(false) }

    var ar = asn1.DerReader.new(Vec.as_slice(ader))
    let asp = asn1.DerReader.read_sequence(inout ar) catch |_| asn1.TlvSpan.{ tag: asn1.Tag.universal(16u32, true), start: 0usize, value_start: 0usize, value_end: 0usize }
    var asub = asn1.DerReader.sub_reader(in ar, asp) catch |_| asn1.DerReader.new("")
    assert((asn1.DerReader.read_enumerated(inout asub) catch |_| -1i64) == 2i64)
    let roid2 = asn1.DerReader.read_relative_oid(inout asub) catch |_| asn1.RelativeOid.{ arcs: Vec.[u64].new() }
    assert(asn1.RelativeOid.eq(in roid, in roid2))
    let set_sp = asn1.DerReader.read_set(inout asub) catch |_| asn1.TlvSpan.{ tag: asn1.Tag.universal(17u32, true), start: 0usize, value_start: 0usize, value_end: 0usize }
    var set_sub = asn1.DerReader.sub_reader(in asub, set_sp) catch |_| asn1.DerReader.new("")
    let s_first = asn1.DerReader.read_string(inout set_sub) catch |_| String.new()
    let s_second = asn1.DerReader.read_string(inout set_sub) catch |_| String.new()
    assert((String.as_str(s_first) == "apple") and (String.as_str(s_second) == "zebra"))

    // BER indefinite-length constructed OCTET STRING and BIT STRING.
    let ber_bytes: [u8; 25] = [
        0x30u8, 0x80u8,
        0x24u8, 0x80u8, 0x04u8, 0x03u8, 'f', 'o', 'o', 0x04u8, 0x03u8, 'b', 'a', 'r', 0x00u8, 0x00u8,
        0x23u8, 0x05u8, 0x03u8, 0x03u8, 0x04u8, 0xAAu8, 0xF0u8,
        0x00u8, 0x00u8,
    ]
    let bdoc = asn1.decode_ber(Slice.as_view(ber_bytes)) catch |_| asn1.BerDoc.{ nodes: Vec.[asn1.BerNode].new(), data: Vec.[u8].new() }
    let bkids = asn1.BerDoc.children(in bdoc, asn1.BerDoc.root(in bdoc))
    assert(Vec.len(bkids) == 2usize)
    let boct = asn1.BerDoc.read_octet_string(in bdoc, bkids[0usize]) catch |_| Vec.[u8].new()
    assert(Vec.as_slice(boct) == "foobar")
    let bbit = asn1.BerDoc.read_bit_string(in bdoc, bkids[1usize]) catch |_| asn1.BitString.{ unused_bits: 0u8, bytes: Vec.[u8].new() }
    assert(asn1.BitString.bit_len(in bbit) == 12usize)
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(1048576usize, 8192usize)
    with Alloc = ta {
        verify_unicode_case_and_norm()
        verify_regex_spec()
        verify_encoding_spec()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
    io.println("spec ok")
    0
}
)stria";

constexpr std::string_view kUnicodeCrossValProgram = R"stria(
module main

import std/encoding/hex as hex
import std/unicode/case as ucase
import std/unicode/norm as unorm

fn emit_line(label: Str, val: Str) needs Alloc {
    let h = hex.encode(val)
    let line = String.fmt("{}:{}", label, String.as_str(h))
    io.println(String.as_str(line))
}

fn main() -> i32 needs Alloc {
    let samples: [Str; 14] = [
        "Café",
        "e\xCC\x81",
        "a\xCC\x82\xCC\xA3",
        "\xE1\xBA\xA1\xCC\x82",
        "한글",
        "\xE1\x84\x92\xE1\x85\xA1\xE1\x86\xAB\xE1\x84\x80\xE1\x85\xB3\xE1\x86\xAF",
        "\xE0\xA5\x98",
        "\xE2\x84\xAB",
        "ﬁ²Ａ",
        "\xE1\xBA\x9B",
        "Straße",
        "ΌΣΟΣ ΣΑ Σ",
        "ﬀ ﬁ ﬂ ﬃ ﬄ",
        "𐐀𐐁 𐐨𐐩",
    ]
    for i in 0usize..14usize {
        let s = samples[i]
        let fd = unorm.nfd(s)
        let fc = unorm.nfc(s)
        let fkd = unorm.nfkd(s)
        let fkc = unorm.nfkc(s)
        let up = ucase.to_uppercase(s)
        let lo = ucase.to_lowercase(s)
        let cf = ucase.case_fold(s)
        emit_line("NFD", String.as_str(fd))
        emit_line("NFC", String.as_str(fc))
        emit_line("NFKD", String.as_str(fkd))
        emit_line("NFKC", String.as_str(fkc))
        emit_line("UP", String.as_str(up))
        emit_line("LO", String.as_str(lo))
        emit_line("CF", String.as_str(cf))
        let f_nfd: Str = if unorm.is_nfd(s) { "1" } else { "0" }
        let f_nfc: Str = if unorm.is_nfc(s) { "1" } else { "0" }
        let f_nfkd: Str = if unorm.is_nfkd(s) { "1" } else { "0" }
        let f_nfkc: Str = if unorm.is_nfkc(s) { "1" } else { "0" }
        let fline = String.fmt("FLAGS:{}{}{}{}", f_nfd, f_nfc, f_nfkd, f_nfkc)
        io.println(String.as_str(fline))
    }
    0
}
)stria";

constexpr std::string_view kPythonOracleScript = R"py(
import unicodedata

samples = [
    "Café",
    "e\u0301",
    "a\u0302\u0323",
    "\u1EA1\u0302",
    "한글",
    "\u1112\u1161\u11AB\u1100\u1173\u11AF",
    "\u0958",
    "\u212B",
    "ﬁ²Ａ",
    "\u1E9B",
    "Straße",
    "ΌΣΟΣ ΣΑ Σ",
    "ﬀ ﬁ ﬂ ﬃ ﬄ",
    "\U00010400\U00010401 \U00010428\U00010429",
]

for s in samples:
    for name in ("NFD", "NFC", "NFKD", "NFKC"):
        print(f"{name}:{unicodedata.normalize(name, s).encode('utf-8').hex()}")
    print(f"UP:{s.upper().encode('utf-8').hex()}")
    print(f"LO:{s.lower().encode('utf-8').hex()}")
    print(f"CF:{s.casefold().encode('utf-8').hex()}")
    fl = "".join("1" if unicodedata.is_normalized(f, s) else "0" for f in ("NFD", "NFC", "NFKD", "NFKC"))
    print(f"FLAGS:{fl}")
)py";

TEST(StdSpecUnicodeRegexEncodingTest, InlineTestsPassForUnicodeNorm)
{
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto& stdDir = selfHost->stdDir;
#else
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
#endif

    const std::string modFilter = "std/unicode/norm::";
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const ProcResult res =
        StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / "unicode/norm.stria", modFilter);
#else
    const ProcResult res = runCommand({
        STRIA_BOOTSTRAP_BIN_PATH,
        "test",
        (stdDir / "unicode/norm.stria").string(),
        "--filter",
        modFilter,
        "--no-tests=error",
    });
#endif
    EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
}

TEST(StdSpecUnicodeRegexEncodingTest, BootstrapChecksAllSevenModulesAcrossSixTargets)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const std::vector<std::string> mods(std::begin(kSpecModules), std::end(kSpecModules));
    const std::vector<std::string> targets(std::begin(kSixTargets), std::end(kSixTargets));

    const auto outcome = StriaSelfHost::checkStdModuleMatrix(STRIA_BOOTSTRAP_BIN_PATH, stdDir, mods, targets);
    ASSERT_TRUE(outcome.missingModules.empty()) << outcome.missingModules.front();
    ASSERT_EQ(outcome.targets.size(), targets.size());
    for (const auto& t : outcome.targets) {
        SCOPED_TRACE(t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }
}

TEST(StdSpecUnicodeRegexEncodingTest, CombinedProgramRunsCleanlyUnderBootstrapC11)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_ure_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedSpecProgram));

    const auto cPath = guard.path() / "combined.c";
    const ProcResult emitRes =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "combined_cc", compilers);
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "spec ok\n") << r.compiler;
    }
}

TEST(StdSpecUnicodeRegexEncodingTest, UnicodeCrossValidationMatchesPythonOracle)
{
    if (!StriaTest::hasExecutableInPath("python3")) {
        GTEST_SKIP() << "python3 not available in PATH";
    }
    const ProcResult pyProbe =
        runCommand({"python3", "-I", "-c", "import unicodedata; print(unicodedata.unidata_version)"});
    if (pyProbe.exitCode != 0) {
        GTEST_SKIP() << "python3 unicodedata not available for Unicode oracle cross-validation";
    }

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_ure_pyoracle");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto striaPath = guard.path() / "oracle.stria";
    const auto pyPath = guard.path() / "oracle.py";
    ASSERT_TRUE(StriaTest::writeTextFile(striaPath, kUnicodeCrossValProgram));
    ASSERT_TRUE(StriaTest::writeTextFile(pyPath, kPythonOracleScript));

    const ProcResult striaRes = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "run", striaPath.string()});
    ASSERT_EQ(striaRes.exitCode, 0) << "stderr:\n" << striaRes.stderrText;
    EXPECT_TRUE(striaRes.stderrText.empty()) << striaRes.stderrText;

    const ProcResult pyRes = runCommand({"python3", "-I", pyPath.string()});
    ASSERT_EQ(pyRes.exitCode, 0) << "stderr:\n" << pyRes.stderrText;
    EXPECT_TRUE(pyRes.stderrText.empty()) << pyRes.stderrText;
    EXPECT_EQ(striaRes.stdoutText, pyRes.stdoutText);
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdSpecUnicodeRegexEncodingTest, SelfHostChecksSixTargetsAndRunsC11AndNativeElf64)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDirStrVal = stdDirStr();
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_ure_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Self-hosted native check across all seven modules and all six targets.
    const std::vector<std::string> mods(std::begin(kSpecModules), std::end(kSpecModules));
    const std::vector<std::string> targets(std::begin(kSixTargets), std::end(kSixTargets));
    const auto outcome = StriaSelfHost::checkStdModuleMatrix(selfHost->native.string(), stdDir, mods, targets);
    ASSERT_TRUE(outcome.missingModules.empty()) << outcome.missingModules.front();
    ASSERT_EQ(outcome.targets.size(), targets.size());
    for (const auto& t : outcome.targets) {
        SCOPED_TRACE("selfhost @ " + t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }

    // 2-3. Self-hosted C11 and native Linux x86-64 ELF64 build + live execution in parallel.
    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedSpecProgram));
    const auto shCPath = guard.path() / "selfhost_spec.c";
    const auto shCBin = guard.path() / "selfhost_spec_c11";
    const auto nativeBin = guard.path() / "selfhost_spec_native";

    ProcResult shEmit;
    bool shBuilt = false;
    std::string buildErr;
    ProcResult shCRun;
    ProcResult buildNative;
    ProcResult runNative;

    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                shEmit = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", mainPath.string(), "-o", shCPath.string()},
                    {{"STRIA_STD_DIR", stdDirStrVal}});
                if (shEmit.exitCode == 0) {
                    shBuilt = StriaSelfHost::buildStandaloneProgram(shCPath, compilers[0], shCBin, buildErr);
                    if (shBuilt) {
                        shCRun = runCommand({shCBin.string()});
                    }
                }
            } else {
                buildNative = StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                            mainPath.string(), "-o", nativeBin.string()},
                                                           {{"STRIA_STD_DIR", stdDirStrVal}, {"PATH", ""}});
                if (buildNative.exitCode == 0) {
                    runNative = runCommand({nativeBin.string()});
                }
            }
        },
        2U);

    ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;
    ASSERT_TRUE(shBuilt) << buildErr;
    ASSERT_EQ(shCRun.exitCode, 0) << shCRun.stderrText;
    EXPECT_TRUE(shCRun.stderrText.empty()) << shCRun.stderrText;
    EXPECT_EQ(shCRun.stdoutText, "spec ok\n");

    ASSERT_EQ(buildNative.exitCode, 0) << "stdout:\n"
                                       << buildNative.stdoutText << "\nstderr:\n"
                                       << buildNative.stderrText;
    EXPECT_TRUE(buildNative.stderrText.empty()) << buildNative.stderrText;
    ASSERT_EQ(runNative.exitCode, 0) << runNative.stderrText;
    EXPECT_TRUE(runNative.stderrText.empty()) << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, "spec ok\n");
}
#endif

} // namespace StdSpecUnicodeRegexEncodingDetail
