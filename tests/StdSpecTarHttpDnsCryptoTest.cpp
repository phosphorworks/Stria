// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdSpecTarHttpDnsCryptoDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

constexpr const char* kSpecModules[] = {
    "crypto/sha3.stria", "crypto/blake2.stria", "crypto/hmac.stria", "crypto/hkdf.stria",
    "hash/crc32.stria",  "archive/tar.stria",   "http.stria",        "net/dns.stria",
};

constexpr const char* kAllSixTargetTriples[] = {
    "x86_64-linux-gnu", "x86_64-freebsd", "aarch64-macos", "x86_64-macos", "x86_64-windows-gnu", "wasm32-wasi",
};

constexpr std::string_view kCombinedSpecProgram = R"stria(
module main

import std/archive/tar as tar
import std/crypto/blake2 as blake2
import std/crypto/hkdf as hkdf
import std/crypto/hmac as hmac
import std/crypto/sha3 as sha3
import std/crypto/sha512 as sha512
import std/hash/crc32 as crc32
import std/http as http
import std/io/stream as stream
import std/mem as mem
import std/net/dns as dns
import std/time/civil as civil

@flat
struct Buf200 {
    bytes: [u8; 200],
}

@flat
struct Buf64 {
    bytes: [u8; 64],
}

@flat
struct Buf48 {
    bytes: [u8; 48],
}

@flat
struct Buf32 {
    bytes: [u8; 32],
}

@flat
struct Buf20 {
    bytes: [u8; 20],
}

@flat
struct Buf25 {
    bytes: [u8; 25],
}

@flat
struct Buf50 {
    bytes: [u8; 50],
}

@flat
struct Buf131 {
    bytes: [u8; 131],
}

@flat
struct Buf22 {
    bytes: [u8; 22],
}

@flat
struct TarBlock512 {
    bytes: [u8; 512],
}

fn hex_nibble(ch: u8) -> u8 {
    if (ch >= '0') and (ch <= '9') {
        return ch - '0'
    }
    if (ch >= 'a') and (ch <= 'f') {
        return (ch - 'a') + 10u8
    }
    (ch - 'A') + 10u8
}

fn assert_hex_eq(actual: view [u8], expected_hex: Str) {
    let n = Slice.len(actual)
    assert(Slice.len(expected_hex) == (n * 2usize))
    for i in 0usize..n {
        let hi = hex_nibble(expected_hex[i * 2usize])
        let lo = hex_nibble(expected_hex[(i * 2usize) + 1usize])
        let expected = u8.trunc((u32.from(hi) << 4u32) | u32.from(lo))
        assert(actual[i] == expected)
    }
}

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

fn write_tar_octal(inout blk: TarBlock512, off: usize, len: usize, val: u64) {
    blk.bytes[(off + len) - 1usize] = 0u8
    var v = val
    var idx = len - 1usize
    loop {
        if idx == 0usize {
            break
        }
        idx = idx - 1usize
        blk.bytes[off + idx] = '0' + u8.trunc(v & 7u64)
        v = v >> 3u64
    }
}

fn write_tar_checksum(inout blk: TarBlock512, signed_mode: bool) {
    for i in 148usize..156usize {
        blk.bytes[i] = ' '
    }
    var sum: i64 = 0i64
    for i in 0usize..512usize {
        let b = blk.bytes[i]
        if signed_mode and (b >= 128u8) {
            sum = sum + (i64.from(b) - 256i64)
        } else {
            sum = sum + i64.from(b)
        }
    }
    var v = u32.trunc(sum)
    var idx: usize = 6usize
    loop {
        if idx == 0usize {
            break
        }
        idx = idx - 1usize
        blk.bytes[148usize + idx] = '0' + u8.trunc(v & 7u32)
        v = v >> 3u32
    }
    blk.bytes[154usize] = 0u8
    blk.bytes[155usize] = ' '
}

fn append_tar_pax_kv(inout out: Vec[u8], key: Str, val: Str) needs Alloc {
    let base = 1usize + Slice.len(key) + 1usize + Slice.len(val) + 1usize
    var digits: usize = 1usize
    var total = digits + base
    loop {
        var v = total
        var need: usize = 1usize
        loop {
            if v < 10usize {
                break
            }
            v = v / 10usize
            need = need + 1usize
        }
        if need == digits {
            break
        }
        digits = need
        total = digits + base
    }
    let s = String.fmt("{} {}={}\n", u64.from(total), key, val)
    Vec.extend_from_slice(inout out, String.as_str(s))
}

fn push_tar_raw_block(inout out: Vec[u8], in blk: TarBlock512) needs Alloc {
    Vec.extend_from_slice(inout out, Slice.as_view(blk.bytes))
}

fn push_tar_padded_data(inout out: Vec[u8], data: view [u8]) needs Alloc {
    Vec.extend_from_slice(inout out, data)
    let rem = Slice.len(data) % 512usize
    if rem != 0usize {
        for _ in 0usize..(512usize - rem) {
            Vec.push(inout out, 0u8)
        }
    }
}

fn make_ustar_raw_hdr(name: Str, size: u64, tf: u8) -> TarBlock512 {
    var blk = TarBlock512.{ ..zeroed }
    let n = Slice.len(name)
    let take = if n < 100usize { n } else { 100usize }
    for i in 0usize..take {
        blk.bytes[i] = name[i]
    }
    write_tar_octal(inout blk, 100usize, 8usize, 420u64)
    write_tar_octal(inout blk, 108usize, 8usize, 0u64)
    write_tar_octal(inout blk, 116usize, 8usize, 0u64)
    write_tar_octal(inout blk, 124usize, 12usize, size)
    write_tar_octal(inout blk, 136usize, 12usize, 0u64)
    blk.bytes[156usize] = tf
    blk.bytes[257usize] = 'u'
    blk.bytes[258usize] = 's'
    blk.bytes[259usize] = 't'
    blk.bytes[260usize] = 'a'
    blk.bytes[261usize] = 'r'
    blk.bytes[262usize] = 0u8
    blk.bytes[263usize] = '0'
    blk.bytes[264usize] = '0'
    write_tar_checksum(inout blk, false)
    blk
}

fn verify_crypto_and_crc32() needs Alloc {
    // 1. SHA-3 (224, 256, 384, 512) one-shot and streaming plus SHAKE128 and SHAKE256 multi-squeeze.
    var m200 = Buf200.{ ..zeroed }
    for i in 0usize..200usize {
        m200.bytes[i] = 0xA3u8
    }

    let h224_e = sha3.hash_224("")
    assert_hex_eq(Slice.as_view(h224_e), "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7")
    let h224_a = sha3.hash_224("abc")
    assert_hex_eq(Slice.as_view(h224_a), "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf")
    let h224_m = sha3.hash_224(Slice.as_view(m200.bytes))
    assert_hex_eq(
        Slice.as_view(h224_m),
        "9376816aba503f72f96ce7eb65ac095deee3be4bf9bbc2a1cb7e11e0",
    )
    let h384_e = sha3.hash_384("")
    assert_hex_eq(
        Slice.as_view(h384_e),
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
    )
    let h384_a = sha3.hash_384("abc")
    assert_hex_eq(
        Slice.as_view(h384_a),
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
    )

    var s224 = sha3.Sha3_224.new()
    sha3.Sha3_224.update(inout s224, Slice.sub(Slice.as_view(m200.bytes), 0usize, 143usize))
    sha3.Sha3_224.update(inout s224, Slice.sub(Slice.as_view(m200.bytes), 143usize, 200usize))
    let s224_fin = sha3.Sha3_224.finish(inout s224)
    assert_hex_eq(
        Slice.as_view(s224_fin),
        "9376816aba503f72f96ce7eb65ac095deee3be4bf9bbc2a1cb7e11e0",
    )
    sha3.Sha3_224.zeroize(inout s224)

    var s256 = sha3.Sha3_256.new()
    sha3.Sha3_256.update(inout s256, Slice.sub(Slice.as_view(m200.bytes), 0usize, 136usize))
    sha3.Sha3_256.update(inout s256, Slice.sub(Slice.as_view(m200.bytes), 136usize, 200usize))
    let s256_fin = sha3.Sha3_256.finish(inout s256)
    assert_hex_eq(
        Slice.as_view(s256_fin),
        "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787",
    )
    sha3.Sha3_256.zeroize(inout s256)

    var s384 = sha3.Sha3_384.new()
    sha3.Sha3_384.update(inout s384, Slice.sub(Slice.as_view(m200.bytes), 0usize, 104usize))
    sha3.Sha3_384.update(inout s384, Slice.sub(Slice.as_view(m200.bytes), 104usize, 200usize))
    let s384_fin = sha3.Sha3_384.finish(inout s384)
    assert_hex_eq(
        Slice.as_view(s384_fin),
        "1881de2ca7e41ef95dc4732b8f5f002b189cc1e42b74168ed1732649ce1dbcdd76197a31fd55ee989f2d7050dd473e8f",
    )
    sha3.Sha3_384.zeroize(inout s384)

    var s512 = sha3.Sha3_512.new()
    sha3.Sha3_512.update(inout s512, Slice.sub(Slice.as_view(m200.bytes), 0usize, 72usize))
    sha3.Sha3_512.update(inout s512, Slice.sub(Slice.as_view(m200.bytes), 72usize, 144usize))
    sha3.Sha3_512.update(inout s512, Slice.sub(Slice.as_view(m200.bytes), 144usize, 200usize))
    let s512_fin = sha3.Sha3_512.finish(inout s512)
    assert_hex_eq(
        Slice.as_view(s512_fin),
        "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00",
    )
    sha3.Sha3_512.zeroize(inout s512)

    let sk128_ref = sha3.shake128("abc", 200usize)
    var x128 = sha3.Shake128.new()
    sha3.Shake128.update(inout x128, "a")
    sha3.Shake128.update(inout x128, "bc")
    var sq128 = Buf200.{ ..zeroed }
    {
        var a = Slice.sub(Slice.as_mut(inout sq128.bytes), 0usize, 167usize)
        sha3.Shake128.squeeze(inout x128, inout a)
    }
    {
        var b = Slice.sub(Slice.as_mut(inout sq128.bytes), 167usize, 200usize)
        sha3.Shake128.squeeze(inout x128, inout b)
    }
    sha3.Shake128.zeroize(inout x128)
    assert(bytes_eq(Slice.as_view(sq128.bytes), Vec.as_slice(sk128_ref)))

    let sk256_ref = sha3.shake256(Slice.as_view(m200.bytes), 200usize)
    var x256 = sha3.Shake256.new()
    sha3.Shake256.update(inout x256, Slice.sub(Slice.as_view(m200.bytes), 0usize, 137usize))
    sha3.Shake256.update(inout x256, Slice.sub(Slice.as_view(m200.bytes), 137usize, 200usize))
    let p1 = sha3.Shake256.squeeze_vec(inout x256, 100usize)
    let p2 = sha3.Shake256.squeeze_vec(inout x256, 100usize)
    sha3.Shake256.zeroize(inout x256)
    assert(bytes_eq(Vec.as_slice(p1), Slice.sub(Vec.as_slice(sk256_ref), 0usize, 100usize)))
    assert(bytes_eq(Vec.as_slice(p2), Slice.sub(Vec.as_slice(sk256_ref), 100usize, 200usize)))

    // 2. BLAKE2b and BLAKE2s streaming with key, salt, and personalization.
    var k16: [u8; 16] = [
        0u8, 1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8,
        8u8, 9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8,
    ]
    var b2b = blake2.Blake2b.new_with_params(Slice.as_view(k16), "0123456789abcdef", "stria-blake2b-01", 64usize) catch |_| {
        assert(false)
        return
    }
    blake2.Blake2b.update(inout b2b, "a")
    blake2.Blake2b.update(inout b2b, "bc")
    let b2b_v = blake2.Blake2b.finish(inout b2b)
    assert_hex_eq(
        Vec.as_slice(b2b_v),
        "d575eb4d6744b2b576c39dd9846602f542e0ac9d816e8fccfe62db0379d45470e12e23d4f2f6a8be963b26de22a04c379ac5b5f77bd29e10334df024a03cfdef",
    )
    var b2b_arr = Buf64.{ ..zeroed }
    var b2b_arr_m = Slice.as_mut(inout b2b_arr.bytes)
    assert(blake2.Blake2b.finish_into(inout b2b, inout b2b_arr_m) == 64usize)
    assert(bytes_eq(Slice.as_view(b2b_arr.bytes), Vec.as_slice(b2b_v)))
    blake2.Blake2b.zeroize(inout b2b)

    var b2b_short = blake2.Blake2b.new_with_params("", "salt1", "pers", 32usize) catch |_| {
        assert(false)
        return
    }
    blake2.Blake2b.update(inout b2b_short, "hello ")
    blake2.Blake2b.update(inout b2b_short, "world")
    let b2b_short_v = blake2.Blake2b.finish(inout b2b_short)
    assert_hex_eq(
        Vec.as_slice(b2b_short_v),
        "bf8a3de0923069db10720156ec9749bf01bed99632765bc93332042ea1b3cfc2",
    )
    blake2.Blake2b.zeroize(inout b2b_short)

    var b2s = blake2.Blake2s.new_with_params(Slice.as_view(k16), "01234567", "stria-2s", 32usize) catch |_| {
        assert(false)
        return
    }
    blake2.Blake2s.update(inout b2s, "ab")
    blake2.Blake2s.update(inout b2s, "c")
    let b2s_v = blake2.Blake2s.finish(inout b2s)
    assert_hex_eq(
        Vec.as_slice(b2s_v),
        "da687a6a2ddaddcec13bcac0ea5cf2332c90c54cb593c42289701473a50e817e",
    )
    blake2.Blake2s.zeroize(inout b2s)

    var b2s_short = blake2.Blake2s.new_with_params("", "s1", "p1", 16usize) catch |_| {
        assert(false)
        return
    }
    blake2.Blake2s.update(inout b2s_short, "hello world")
    let b2s_short_v = blake2.Blake2s.finish(inout b2s_short)
    assert_hex_eq(Vec.as_slice(b2s_short_v), "d75d5afa652e9e69abb2c1f7792831c3")
    blake2.Blake2s.zeroize(inout b2s_short)

    // 3. HMAC-SHA384 RFC 4231 test cases and streaming HMAC parity.
    var k1 = Buf20.{ ..zeroed }
    var k3 = Buf20.{ ..zeroed }
    var k4 = Buf25.{ ..zeroed }
    var d3 = Buf50.{ ..zeroed }
    var d4 = Buf50.{ ..zeroed }
    var k6 = Buf131.{ ..zeroed }
    for i in 0usize..20usize {
        k1.bytes[i] = 0x0Bu8
        k3.bytes[i] = 0xAAu8
    }
    for i in 0usize..25usize {
        k4.bytes[i] = u8.trunc(i + 1usize)
    }
    for i in 0usize..50usize {
        d3.bytes[i] = 0xDDu8
        d4.bytes[i] = 0xCDu8
    }
    for i in 0usize..131usize {
        k6.bytes[i] = 0xAAu8
    }
    let tc1 = hmac.sha384(Slice.as_view(k1.bytes), "Hi There")
    assert_hex_eq(
        Slice.as_view(tc1),
        "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
    )
    let tc2 = hmac.sha384("Jefe", "what do ya want for nothing?")
    assert_hex_eq(
        Slice.as_view(tc2),
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
    )
    let tc3 = hmac.sha384(Slice.as_view(k3.bytes), Slice.as_view(d3.bytes))
    assert_hex_eq(
        Slice.as_view(tc3),
        "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
    )
    let tc4 = hmac.sha384(Slice.as_view(k4.bytes), Slice.as_view(d4.bytes))
    assert_hex_eq(
        Slice.as_view(tc4),
        "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
    )
    let d6: Str = "Test Using Larger Than Block-Size Key - Hash Key First"
    let tc6 = hmac.sha384(Slice.as_view(k6.bytes), d6)
    assert_hex_eq(
        Slice.as_view(tc6),
        "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
    )
    var hm384 = hmac.HmacSha384.new(Slice.as_view(k6.bytes))
    hmac.HmacSha384.update(inout hm384, Slice.sub(d6, 0usize, 19usize))
    hmac.HmacSha384.update(inout hm384, Slice.sub(d6, 19usize, Slice.len(d6)))
    let hm384_tag = hmac.HmacSha384.finish(inout hm384)
    assert(hmac.verify_sha384(Slice.as_view(k6.bytes), d6, Slice.as_view(hm384_tag)))
    hmac.HmacSha384.zeroize(inout hm384)

    // 4. HKDF-SHA384 (RFC 5869 + TLS 1.3 Early Secret & Derived) and zero-alloc expand_into.
    var ikm1 = Buf22.{ ..zeroed }
    for i in 0usize..22usize {
        ikm1.bytes[i] = 0x0Bu8
    }
    let salt1: [u8; 13] = [
        0x00u8, 0x01u8, 0x02u8, 0x03u8, 0x04u8, 0x05u8, 0x06u8,
        0x07u8, 0x08u8, 0x09u8, 0x0Au8, 0x0Bu8, 0x0Cu8,
    ]
    let info1: [u8; 10] = [0xF0u8, 0xF1u8, 0xF2u8, 0xF3u8, 0xF4u8, 0xF5u8, 0xF6u8, 0xF7u8, 0xF8u8, 0xF9u8]
    let prk384 = hkdf.extract_384(Slice.as_view(salt1), Slice.as_view(ikm1.bytes))
    assert_hex_eq(
        Slice.as_view(prk384),
        "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade",
    )
    let okm384 = hkdf.derive_384(Slice.as_view(salt1), Slice.as_view(ikm1.bytes), Slice.as_view(info1), 64usize) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert_hex_eq(
        Vec.as_slice(okm384),
        "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5d95d1da3e62587b22eb8943d0fab6bb631a2fe9df1a6",
    )

    // TLS 1.3 SHA-384 Early Secret -> HKDF-Expand-Label("derived", SHA384(""), 48).
    let zero48 = Buf48.{ ..zeroed }
    let tls_es = hkdf.extract_384("", Slice.as_view(zero48.bytes))
    assert_hex_eq(
        Slice.as_view(tls_es),
        "7ee8206f5570023e6dc7519eb1073bc4e791ad37b5c382aa10ba18e2357e716971f9362f2c2fe2a76bfd78dfec4ea9b5",
    )
    let h_empty384 = sha512.hash_384("")
    var tls_info = Vec.[u8].new()
    Vec.push(inout tls_info, 0x00u8)
    Vec.push(inout tls_info, 0x30u8)
    Vec.push(inout tls_info, 0x0Du8)
    Vec.extend_from_slice(inout tls_info, "tls13 derived")
    Vec.push(inout tls_info, 0x30u8)
    Vec.extend_from_slice(inout tls_info, Slice.as_view(h_empty384))
    var tls_derived = Buf48.{ ..zeroed }
    {
        var dm = Slice.as_mut(inout tls_derived.bytes)
        hkdf.expand_384_into(Slice.as_view(tls_es), Vec.as_slice(tls_info), inout dm) catch |_| assert(false)
    }
    assert_hex_eq(
        Slice.as_view(tls_derived.bytes),
        "1591dac5cbbf0330a4a84de9c753330e92d01f0a88214b4464972fd668049e93e52f2b16fad922fdc0584478428f282b",
    )

    // Zero-alloc expand_256_into and expand_512_into parity.
    let prk256 = hkdf.extract(Slice.as_view(salt1), Slice.as_view(ikm1.bytes))
    let ref256 = hkdf.expand(Slice.as_view(prk256), Slice.as_view(info1), 32usize) catch |_| Vec.[u8].new()
    var into256 = Buf32.{ ..zeroed }
    {
        var m2 = Slice.as_mut(inout into256.bytes)
        hkdf.expand_256_into(Slice.as_view(prk256), Slice.as_view(info1), inout m2) catch |_| assert(false)
    }
    assert(bytes_eq(Slice.as_view(into256.bytes), Vec.as_slice(ref256)))

    let prk512 = hkdf.extract_512(Slice.as_view(salt1), Slice.as_view(ikm1.bytes))
    let ref512 = hkdf.expand_512(Slice.as_view(prk512), Slice.as_view(info1), 64usize) catch |_| Vec.[u8].new()
    var into512 = Buf64.{ ..zeroed }
    {
        var m5 = Slice.as_mut(inout into512.bytes)
        hkdf.expand_512_into(Slice.as_view(prk512), Slice.as_view(info1), inout m5) catch |_| assert(false)
    }
    assert(bytes_eq(Slice.as_view(into512.bytes), Vec.as_slice(ref512)))

    // 5. CRC-32 IEEE and CRC-32C Castagnoli streaming and GF(2) combine.
    assert(crc32.castagnoli("123456789") == 0xE3069283u32)
    assert(crc32.castagnoli("") == 0x00000000u32)
    assert(crc32.castagnoli("a") == 0xC1D04330u32)
    let split_part1: Str = "phosphor-works-stria-streaming-crc32-"
    let split_part2: Str = "castagnoli-combine-vector-2026"
    var joined = Vec.[u8].new()
    Vec.extend_from_slice(inout joined, split_part1)
    Vec.extend_from_slice(inout joined, split_part2)
    let full_ieee = crc32.ieee(Vec.as_slice(joined))
    let full_c = crc32.castagnoli(Vec.as_slice(joined))
    assert(
        crc32.Crc32.combine(crc32.ieee(split_part1), crc32.ieee(split_part2), u64.from(Slice.len(split_part2))) ==
            full_ieee,
    )
    assert(
        crc32.Crc32c.combine(
            crc32.castagnoli(split_part1),
            crc32.castagnoli(split_part2),
            u64.from(Slice.len(split_part2)),
        ) == full_c,
    )
    var sc = crc32.Crc32c.new()
    crc32.Crc32c.update(inout sc, split_part1)
    crc32.Crc32c.update(inout sc, split_part2)
    assert(crc32.Crc32c.finish(in sc) == full_c)

    // Verify slice-by-8 CRC-32 IEEE and Castagnoli bit-for-bit across lengths, unaligned offsets, and chunks.
    let crc_buf_len: usize = 65544usize
    var crc_buf = Vec.[u8].with_capacity(crc_buf_len)
    Vec.resize(inout crc_buf, crc_buf_len, 0u8)
    for ci in 0usize..crc_buf_len {
        crc_buf[ci] = u8.trunc(((ci *% 131usize) +% (ci >> 7usize)) ^ 0x5Ausize)
    }
    let crc_sl = Vec.as_slice(crc_buf)
    let crc_lens: [usize; 16] = [
        0usize, 1usize, 2usize, 3usize, 7usize, 8usize, 9usize, 15usize,
        16usize, 17usize, 31usize, 32usize, 63usize, 64usize, 1024usize, 65536usize,
    ]
    for li in 0usize..16usize {
        let l = crc_lens[li]
        let sub = Slice.sub(crc_sl, 0usize, l)
        var ref_i: u32 = 0xFFFFFFFFu32
        var ref_c: u32 = 0xFFFFFFFFu32
        for bi in 0usize..l {
            ref_i = ref_i ^ u32.from(sub[bi])
            ref_c = ref_c ^ u32.from(sub[bi])
            for _ in 0u32..8u32 {
                ref_i = (ref_i >> 1u32) ^ (0xEDB88320u32 & (0u32 -% (ref_i & 1u32)))
                ref_c = (ref_c >> 1u32) ^ (0x82F63B78u32 & (0u32 -% (ref_c & 1u32)))
            }
        }
        assert(crc32.ieee(sub) == (ref_i ^ 0xFFFFFFFFu32))
        assert(crc32.castagnoli(sub) == (ref_c ^ 0xFFFFFFFFu32))
    }
    for off in 1usize..8usize {
        let sub = Slice.sub(crc_sl, off, off + 257usize)
        var ref_i: u32 = 0xFFFFFFFFu32
        var ref_c: u32 = 0xFFFFFFFFu32
        for bi in 0usize..257usize {
            ref_i = ref_i ^ u32.from(sub[bi])
            ref_c = ref_c ^ u32.from(sub[bi])
            for _ in 0u32..8u32 {
                ref_i = (ref_i >> 1u32) ^ (0xEDB88320u32 & (0u32 -% (ref_i & 1u32)))
                ref_c = (ref_c >> 1u32) ^ (0x82F63B78u32 & (0u32 -% (ref_c & 1u32)))
            }
        }
        assert(crc32.ieee(sub) == (ref_i ^ 0xFFFFFFFFu32))
        assert(crc32.castagnoli(sub) == (ref_c ^ 0xFFFFFFFFu32))
    }
    let chunk_src = Slice.sub(crc_sl, 5usize, 5usize + 1021usize)
    let want_chunk_i = crc32.ieee(chunk_src)
    let want_chunk_c = crc32.castagnoli(chunk_src)
    let chunk_sizes: [usize; 4] = [1usize, 3usize, 7usize, 13usize]
    for ki in 0usize..4usize {
        let step = chunk_sizes[ki]
        var hi = crc32.Crc32.new()
        var hc = crc32.Crc32c.new()
        var pos: usize = 0usize
        loop {
            if pos >= 1021usize {
                break
            }
            let end = if (pos + step) > 1021usize { 1021usize } else { pos + step }
            let piece = Slice.sub(chunk_src, pos, end)
            crc32.Crc32.update(inout hi, piece)
            crc32.Crc32c.update(inout hc, piece)
            pos = end
        }
        assert(crc32.Crc32.finish(in hi) == want_chunk_i)
        assert(crc32.Crc32c.finish(in hc) == want_chunk_c)
    }
}

fn verify_http_spec() needs Alloc {
    // All three RFC 9110 Section 5.6.7 date formats plus 2-digit year pivot boundaries.
    let d1 = http.parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT") catch |_| {
        assert(false)
        civil.DateTime.default()
    }
    let d2 = http.parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT") catch |_| {
        assert(false)
        civil.DateTime.default()
    }
    let d3 = http.parse_http_date("Sun Nov  6 08:49:37 1994") catch |_| {
        assert(false)
        civil.DateTime.default()
    }
    assert((d1.date.year == 1994) and (d2.date.year == 1994) and (d3.date.year == 1994))
    assert((d2.date.month == 11u8) and (d2.date.day == 6u8) and (d3.date.day == 6u8))

    let d_1950 = http.parse_http_date("Sunday, 01-Jan-50 00:00:00 GMT") catch |_| {
        assert(false)
        civil.DateTime.default()
    }
    assert((d_1950.date.year == 1950) and (d_1950.date.month == 1u8) and (d_1950.date.day == 1u8))
    let d_2049 = http.parse_http_date("Friday, 31-Dec-49 23:59:59 GMT") catch |_| {
        assert(false)
        civil.DateTime.default()
    }
    assert((d_2049.date.year == 2049) and (d_2049.date.month == 12u8) and (d_2049.date.day == 31u8))
    let d_asc16 = http.parse_http_date("Wed Nov 16 08:49:37 1994") catch |_| {
        assert(false)
        civil.DateTime.default()
    }
    assert((d_asc16.date.year == 1994) and (d_asc16.date.day == 16u8))

    let bad_obs: [Str; 5] = [
        "Monday, 06-Nov-94 08:49:37 GMT",
        "Wednesday, 29-Feb-23 12:00:00 GMT",
        "Mon Nov  6 08:49:37 1994",
        "Sun Nov  0 08:49:37 1994",
        "Wed Feb 29 12:00:00 2023",
    ]
    for i in 0usize..5usize {
        var failed = false
        let _ = http.parse_http_date(bad_obs[i]) catch |e| {
            failed = http.HttpError.eq(in e, in http.HttpError.InvalidDate)
            civil.DateTime.default()
        }
        assert(failed)
    }

    // RFC 9112 Section 7.1.2 chunked transfer encoding with trailers round-trip.
    var trs = Vec.[http.Header].new()
    http.set_header(inout trs, "X-Digest", "sha256=deadbeef") catch |_| assert(false)
    http.set_header(inout trs, "X-Status", "verified") catch |_| assert(false)
    let wire = http.encode_chunked_with_trailers("chunked-body", in trs) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let (dec_body, dec_trs) = http.decode_chunked_with_trailers(Vec.as_slice(wire), 4096usize) catch |_| {
        assert(false)
        (Vec.[u8].new(), Vec.[http.Header].new())
    }
    assert(bytes_eq(Vec.as_slice(dec_body), "chunked-body"))
    assert(Vec.len(dec_trs) == 2usize)
    match http.get_header(in dec_trs, "x-digest") {
        .Some(v) => assert(v == "sha256=deadbeef"),
        .None => assert(false),
    }
    match http.get_header(in dec_trs, "x-status") {
        .Some(v) => assert(v == "verified"),
        .None => assert(false),
    }

    // Forbidden trailer fields fail with HttpError.InvalidHeader on both decode and encode paths.
    let bad_trailer_wires: [Str; 4] = [
        "0\r\nContent-Length: 5\r\n\r\n",
        "0\r\nTransfer-Encoding: chunked\r\n\r\n",
        "0\r\nSet-Cookie: a=b\r\n\r\n",
        "0\r\nhost: evil.example\r\n\r\n",
    ]
    for i in 0usize..4usize {
        var dec_rej = false
        let _ = http.decode_chunked_with_trailers(bad_trailer_wires[i], 1024usize) catch |e| {
            dec_rej = http.HttpError.eq(in e, in http.HttpError.InvalidHeader)
            (Vec.[u8].new(), Vec.[http.Header].new())
        }
        assert(dec_rej)

        var dec2_rej = false
        let _ = http.decode_chunked(bad_trailer_wires[i], 1024usize) catch |e| {
            dec2_rej = http.HttpError.eq(in e, in http.HttpError.InvalidHeader)
            Vec.[u8].new()
        }
        assert(dec2_rej)
    }

    var bad_enc_trs = Vec.[http.Header].new()
    http.set_header(inout bad_enc_trs, "Content-Type", "text/plain") catch |_| assert(false)
    var enc_rej = false
    let _ = http.encode_chunked_with_trailers("hi", in bad_enc_trs) catch |e| {
        enc_rej = http.HttpError.eq(in e, in http.HttpError.InvalidHeader)
        Vec.[u8].new()
    }
    assert(enc_rej)

    // Trailing bytes after the final chunk CRLF fail with HttpError.InvalidChunked.
    var saw_garb1 = false
    let _ = http.decode_chunked("0\r\n\r\nEXTRA", 1024usize) catch |e| {
        saw_garb1 = http.HttpError.eq(in e, in http.HttpError.InvalidChunked)
        Vec.[u8].new()
    }
    assert(saw_garb1)
    var saw_garb2 = false
    let _ = http.decode_chunked_with_trailers("0\r\n\r\nEXTRA", 1024usize) catch |e| {
        saw_garb2 = http.HttpError.eq(in e, in http.HttpError.InvalidChunked)
        (Vec.[u8].new(), Vec.[http.Header].new())
    }
    assert(saw_garb2)
}

fn verify_dns_wire_spec() needs Alloc {
    // 1. EDNS0 OPT pseudo-RR round-trip in Additional section.
    var edns = dns.EdnsOpt.new(4096u16, true)
    edns.ext_rcode = 0x01u8
    dns.EdnsOpt.add_option(inout edns, 10u16, "cookie01")
    let q0 = dns.Message.new_query(0x1337u16, "dnssec.example.com", dns.TYPE_HTTPS)
    let q_edns = dns.Message.with_edns0(move q0, in edns) catch |_| {
        assert(false)
        return
    }
    let wire = dns.Message.encode(in q_edns) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let dec = dns.Message.decode(Vec.as_slice(wire)) catch |_| {
        assert(false)
        return
    }
    match dns.Message.edns0(in dec) catch |_| Option.[dns.EdnsOpt].None {
        .Some(opt) => {
            assert((opt.udp_payload_size == 4096u16) and opt.dnssec_ok and (opt.version == 0u8))
            assert(dns.EdnsOpt.extended_rcode(in opt, dns.RCode.NoError) == 16u16)
            assert(dns.EdnsOpt.extended_rcode_raw(in opt, 9u8) == 25u16)
            assert(Vec.len(opt.options) == 1usize)
            assert((opt.options[0usize].code == 10u16) and bytes_eq(Vec.as_slice(opt.options[0usize].data), "cookie01"))
        }
        .None => assert(false),
    }

    // Misplaced OPT records in answers or authorities fail with DnsError.InvalidHeader.
    var bad_opt_ans = dns.Message.new_query(0x1338u16, "opt.example.com", dns.TYPE_A)
    let raw_opt_rr = dns.EdnsOpt.to_record(in edns) catch |_| {
        assert(false)
        return
    }
    Vec.push(inout bad_opt_ans.answers, move raw_opt_rr)
    var saw_opt_ans = false
    let _ = dns.Message.edns0(in bad_opt_ans) catch |e| {
        saw_opt_ans = match e {
            .InvalidHeader => true,
            _ => false,
        }
        Option.[dns.EdnsOpt].None
    }
    assert(saw_opt_ans)

    var bad_opt_auth = dns.Message.new_query(0x1339u16, "opt.example.com", dns.TYPE_A)
    let raw_opt_rr2 = dns.EdnsOpt.to_record(in edns) catch |_| {
        assert(false)
        return
    }
    Vec.push(inout bad_opt_auth.authorities, move raw_opt_rr2)
    var saw_opt_auth = false
    let _ = dns.Message.edns0(in bad_opt_auth) catch |e| {
        saw_opt_auth = match e {
            .InvalidHeader => true,
            _ => false,
        }
        Option.[dns.EdnsOpt].None
    }
    assert(saw_opt_auth)

    // 2. RFC 7766 DNS-over-TCP 2-byte length framing round-trip.
    let framed = dns.encode_tcp_frame(Vec.as_slice(wire)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.len(framed) == (Vec.len(wire) + 2usize))
    let (tcp_msg, consumed) = dns.decode_tcp_frame(Vec.as_slice(framed)) catch |_| {
        assert(false)
        return
    }
    assert((consumed == Vec.len(framed)) and (tcp_msg.header.id == 0x1337u16))

    // 3. SOA RDATA round-trip.
    let soa_in = dns.SoaRecord.{
        mname: String.from_str("ns1.example.com"),
        rname: String.from_str("hostmaster.example.com"),
        serial: 2026122901u32,
        refresh: 7200u32,
        retry: 900u32,
        expire: 1209600u32,
        minimum: 300u32,
    }
    let soa_wire = dns.encode_soa(in soa_in) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let soa_out = dns.parse_soa(Vec.as_slice(soa_wire), 0usize, Vec.len(soa_wire)) catch |_| {
        assert(false)
        return
    }
    assert((String.as_str(soa_out.mname) == "ns1.example.com") and (String.as_str(soa_out.rname) == "hostmaster.example.com"))
    assert((soa_out.serial == 2026122901u32) and (soa_out.minimum == 300u32))

    // 4. CAA RDATA round-trip and invalid tag rejection.
    let caa_wire = dns.encode_caa(128u8, "issue", "letsencrypt.org") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let caa_out = dns.parse_caa(Vec.as_slice(caa_wire)) catch |_| {
        assert(false)
        return
    }
    assert((caa_out.flags == 128u8) and (String.as_str(caa_out.tag) == "issue"))
    assert(bytes_eq(Vec.as_slice(caa_out.value), "letsencrypt.org"))
    var saw_bad_caa = false
    let _ = dns.encode_caa(0u8, "bad-tag!", "val") catch |_| {
        saw_bad_caa = true
        Vec.[u8].new()
    }
    assert(saw_bad_caa)

    // 5. NAPTR RDATA round-trip.
    let naptr_in = dns.NaptrRecord.{
        order: 100u16,
        preference: 10u16,
        flags: String.from_str("S"),
        services: String.from_str("SIP+D2T"),
        regexp: String.from_str(""),
        replacement: String.from_str("_sip._tcp.example.com"),
    }
    let naptr_wire = dns.encode_naptr(in naptr_in) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let naptr_out = dns.parse_naptr(Vec.as_slice(naptr_wire), 0usize, Vec.len(naptr_wire)) catch |_| {
        assert(false)
        return
    }
    assert((naptr_out.order == 100u16) and (naptr_out.preference == 10u16))
    assert((String.as_str(naptr_out.flags) == "S") and (String.as_str(naptr_out.services) == "SIP+D2T"))
    assert(String.as_str(naptr_out.replacement) == "_sip._tcp.example.com")

    // 6. SVCB and HTTPS RDATA round-trip and strict key ordering check.
    var svcb_params = Vec.[dns.SvcParam].new()
    var alpn_val = Vec.[u8].new()
    Vec.push(inout alpn_val, 2u8)
    Vec.extend_from_slice(inout alpn_val, "h2")
    Vec.push(inout svcb_params, dns.SvcParam.{ key: dns.SVCPARAM_ALPN, value: move alpn_val })
    var port_val = Vec.[u8].new()
    Vec.push(inout port_val, 0x01u8)
    Vec.push(inout port_val, 0xBBu8)
    Vec.push(inout svcb_params, dns.SvcParam.{ key: dns.SVCPARAM_PORT, value: move port_val })
    let https_in = dns.SvcbRecord.{
        priority: 1u16,
        target: String.from_str("svc.example.com"),
        params: move svcb_params,
    }
    let https_wire = dns.encode_https(in https_in) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let https_out = dns.parse_https(Vec.as_slice(https_wire)) catch |_| {
        assert(false)
        return
    }
    assert((https_out.priority == 1u16) and (String.as_str(https_out.target) == "svc.example.com"))
    assert(Vec.len(https_out.params) == 2usize)
    match dns.SvcbRecord.get_param(in https_out, dns.SVCPARAM_PORT) {
        .Some(pv) => assert((Slice.len(pv) == 2usize) and (pv[0usize] == 0x01u8) and (pv[1usize] == 0xBBu8)),
        .None => assert(false),
    }

    // Reject duplicate or out-of-order SvcParamKey wire bytes.
    var bad_svcb = Vec.[u8].new()
    Vec.push(inout bad_svcb, 0u8)
    Vec.push(inout bad_svcb, 1u8)
    Vec.push(inout bad_svcb, 0u8)
    Vec.push(inout bad_svcb, 0u8)
    Vec.push(inout bad_svcb, 3u8)
    Vec.push(inout bad_svcb, 0u8)
    Vec.push(inout bad_svcb, 0u8)
    Vec.push(inout bad_svcb, 0u8)
    Vec.push(inout bad_svcb, 1u8)
    Vec.push(inout bad_svcb, 0u8)
    Vec.push(inout bad_svcb, 0u8)
    var saw_bad_svcb = false
    let _ = dns.parse_svcb(Vec.as_slice(bad_svcb)) catch |_| {
        saw_bad_svcb = true
        dns.SvcbRecord.{ priority: 0u16, target: String.new(), params: Vec.[dns.SvcParam].new() }
    }
    assert(saw_bad_svcb)

    // RFC 9460 AliasMode rejects params on encode, ignores well-formed params on decode, and forbids key 65535.
    var alias_params = Vec.[dns.SvcParam].new()
    Vec.push(inout alias_params, dns.SvcParam.{ key: dns.SVCPARAM_PORT, value: Vec.[u8].new() })
    let bad_alias = dns.SvcbRecord.{
        priority: 0u16,
        target: String.from_str("alias.example.com"),
        params: move alias_params,
    }
    var saw_alias_enc = false
    let _ = dns.encode_svcb(in bad_alias) catch |e| {
        saw_alias_enc = match e {
            .InvalidRdata => true,
            _ => false,
        }
        Vec.[u8].new()
    }
    assert(saw_alias_enc)

    // Wire AliasMode with well-formed SvcParam TLV decodes with empty params per RFC 9460 Section 2.4.2.
    let alias_wire: [u8; 9] = [0u8, 0u8, 0u8, 0u8, 3u8, 0u8, 2u8, 0x01u8, 0xBBu8]
    let alias_dec = dns.parse_svcb(Slice.as_view(alias_wire)) catch |_| {
        assert(false)
        return
    }
    assert((alias_dec.priority == 0u16) and (Vec.len(alias_dec.params) == 0usize))

    // Reserved key 65535 fails with DnsError.InvalidRdata on both encode and decode.
    var res_params = Vec.[dns.SvcParam].new()
    Vec.push(inout res_params, dns.SvcParam.{ key: 65535u16, value: Vec.[u8].new() })
    let bad_res = dns.SvcbRecord.{
        priority: 1u16,
        target: String.from_str("svc.example.com"),
        params: move res_params,
    }
    var saw_res_enc = false
    let _ = dns.encode_svcb(in bad_res) catch |e| {
        saw_res_enc = match e {
            .InvalidRdata => true,
            _ => false,
        }
        Vec.[u8].new()
    }
    assert(saw_res_enc)

    let res_wire: [u8; 7] = [0u8, 1u8, 0u8, 0xFFu8, 0xFFu8, 0u8, 0u8]
    var saw_res_dec = false
    let _ = dns.parse_svcb(Slice.as_view(res_wire)) catch |e| {
        saw_res_dec = match e {
            .InvalidRdata => true,
            _ => false,
        }
        dns.SvcbRecord.{ priority: 0u16, target: String.new(), params: Vec.[dns.SvcParam].new() }
    }
    assert(saw_res_dec)
}

fn verify_tar_spec() needs Alloc {
    // 1. Device nodes, FIFO, Contiguous, UTF-8 PAX auto-emission, PAX global ('g'), sub-second/negative mtime, xattrs.
    var tw = tar.TarWriter.[stream.Cursor].new(stream.Cursor.new())
    tar.TarWriter.[stream.Cursor].append_global_pax_kv(inout tw, "comment", "global-stria-tar") catch |_| assert(false)

    let utf8_name_bytes: [u8; 9] = ['c', 'a', 'f', 0xC3u8, 0xA9u8, '.', 't', 'x', 't']
    var utf8_hdr = tar.TarHeader.new_file(Slice.as_view(utf8_name_bytes), 5u64)
    utf8_hdr.uname = String.from_str("stria")
    tar.TarHeader.set_mtime(inout utf8_hdr, -12345i64, 678900000u32)
    tar.TarHeader.set_atime(inout utf8_hdr, 1700000000i64, 125000000u32)
    tar.TarHeader.set_ctime(inout utf8_hdr, 1700000001i64, 500000000u32)
    tar.TarHeader.set_xattr(inout utf8_hdr, "user.role", "spec-test")
    tar.TarWriter.[stream.Cursor].append_entry(inout tw, in utf8_hdr, "hello") catch |_| assert(false)

    var subsec_neg_hdr = tar.TarHeader.new_file("pre1970.bin", 2u64)
    tar.TarHeader.set_mtime_parts(inout subsec_neg_hdr, true, 0u64, 500000000u32)
    tar.TarHeader.set_atime_parts(inout subsec_neg_hdr, true, 9223372036854775808u64, 0u32)
    tar.TarHeader.set_ctime_parts(inout subsec_neg_hdr, true, 0u64, 250000000u32)
    tar.TarWriter.[stream.Cursor].append_entry(inout tw, in subsec_neg_hdr, "ok") catch |_| assert(false)

    let i64_min: i64 = (-9223372036854775807i64) - 1i64
    var min_time_hdr = tar.TarHeader.new_file("i64min.bin", 1u64)
    tar.TarHeader.set_mtime(inout min_time_hdr, i64_min, 123456789u32)
    tar.TarWriter.[stream.Cursor].append_entry(inout tw, in min_time_hdr, "m") catch |_| assert(false)

    let cdev = tar.TarHeader.new_char_device("dev/null", 1u32, 3u32)
    let bdev = tar.TarHeader.new_block_device("dev/sda1", 8u32, 1u32)
    let fifo = tar.TarHeader.new_fifo("run/pipe")
    let contig = tar.TarHeader.new_contiguous("fast.dat", 4u64)
    tar.TarWriter.[stream.Cursor].append_header(inout tw, in cdev) catch |_| assert(false)
    tar.TarWriter.[stream.Cursor].append_header(inout tw, in bdev) catch |_| assert(false)
    tar.TarWriter.[stream.Cursor].append_header(inout tw, in fifo) catch |_| assert(false)
    tar.TarWriter.[stream.Cursor].append_entry(inout tw, in contig, "ABCD") catch |_| assert(false)

    let cur = tar.TarWriter.[stream.Cursor].finish(move tw) catch |_| {
        assert(false)
        stream.Cursor.new()
    }
    let raw_tar = stream.Cursor.as_slice(in cur)
    // Verify global 'g' header at block 0 and automatic PAX 'x' header for short UTF-8 path at block 2.
    assert(raw_tar[156usize] == 'g')
    assert(raw_tar[1024usize + 156usize] == 'x')

    var tr = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(raw_tar))
    match tar.TarReader.[stream.Cursor].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert(bytes_eq(String.as_str(h.path), Slice.as_view(utf8_name_bytes)))
            assert(h.mtime_neg and (h.mtime_sec == -12345i64) and (h.mtime_nsec == 678900000u32) and (h.mtime == 0u64))
            assert(h.has_atime and (h.atime_sec == 1700000000i64) and (h.atime_nsec == 125000000u32))
            assert(h.has_ctime and (h.ctime_sec == 1700000001i64) and (h.ctime_nsec == 500000000u32))
            match tar.TarHeader.get_xattr(in h, "user.role") {
                .Some(v) => assert(v == "spec-test"),
                .None => assert(false),
            }
            match tar.TarHeader.get_pax_record(in h, "comment") {
                .Some(v) => assert(v == "global-stria-tar"),
                .None => assert(false),
            }
            let d = tar.TarReader.[stream.Cursor].read_entry_to_vec(inout tr) catch |_| Vec.[u8].new()
            assert(bytes_eq(Vec.as_slice(d), "hello"))
        }
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert(String.as_str(h.path) == "pre1970.bin")
            assert(h.mtime_neg and (h.mtime_sec == 0i64) and (h.mtime_nsec == 500000000u32))
            assert(h.has_atime and h.atime_neg and (h.atime_sec == i64_min) and (h.atime_nsec == 0u32))
            assert(h.has_ctime and h.ctime_neg and (h.ctime_sec == 0i64) and (h.ctime_nsec == 250000000u32))
        }
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert(String.as_str(h.path) == "i64min.bin")
            assert(h.mtime_neg and (h.mtime_sec == i64_min) and (h.mtime_nsec == 123456789u32) and (h.mtime == 0u64))
        }
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert(tar.TarEntryKind.eq(in h.kind, in tar.TarEntryKind.CharDevice))
            assert((h.devmajor == 1u32) and (h.devminor == 3u32))
        }
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert(tar.TarEntryKind.eq(in h.kind, in tar.TarEntryKind.BlockDevice))
            assert((h.devmajor == 8u32) and (h.devminor == 1u32))
        }
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => assert(tar.TarEntryKind.eq(in h.kind, in tar.TarEntryKind.Fifo)),
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert(tar.TarEntryKind.eq(in h.kind, in tar.TarEntryKind.Contiguous))
            let d = tar.TarReader.[stream.Cursor].read_entry_to_vec(inout tr) catch |_| Vec.[u8].new()
            assert(bytes_eq(Vec.as_slice(d), "ABCD"))
        }
        .None => assert(false),
    }

    // 2. Legacy Sun/V7 signed-byte checksum fallback acceptance and bad checksum rejection.
    var v7_blk = TarBlock512.{ ..zeroed }
    v7_blk.bytes[0usize] = 'v'
    v7_blk.bytes[1usize] = '7'
    v7_blk.bytes[2usize] = '_'
    v7_blk.bytes[3usize] = 0xE9u8
    write_tar_octal(inout v7_blk, 100usize, 8usize, 420u64)
    write_tar_octal(inout v7_blk, 108usize, 8usize, 0u64)
    write_tar_octal(inout v7_blk, 116usize, 8usize, 0u64)
    write_tar_octal(inout v7_blk, 124usize, 12usize, 0u64)
    write_tar_octal(inout v7_blk, 136usize, 12usize, 0u64)
    v7_blk.bytes[156usize] = 0u8
    write_tar_checksum(inout v7_blk, true)
    var v7_arch = Vec.[u8].new()
    push_tar_raw_block(inout v7_arch, in v7_blk)
    let zblk = TarBlock512.{ ..zeroed }
    push_tar_raw_block(inout v7_arch, in zblk)
    push_tar_raw_block(inout v7_arch, in zblk)
    var tr_v7 = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(v7_arch)))
    match tar.TarReader.[stream.Cursor].next_entry(inout tr_v7) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => assert(tar.TarEntryKind.eq(in h.kind, in tar.TarEntryKind.RegularFile)),
        .None => assert(false),
    }

    // Flip a byte in a copy of v7_blk and assert TarError.ChecksumMismatch.
    var bad_v7_blk = v7_blk
    bad_v7_blk.bytes[0usize] = 'X'
    var bad_v7_arch = Vec.[u8].with_capacity(1536usize)
    push_tar_raw_block(inout bad_v7_arch, in bad_v7_blk)
    push_tar_raw_block(inout bad_v7_arch, in zblk)
    push_tar_raw_block(inout bad_v7_arch, in zblk)
    var tr_bad_v7 = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(bad_v7_arch)))
    var saw_v7_bad = false
    let _ = tar.TarReader.[stream.Cursor].next_entry(inout tr_bad_v7) catch |e| {
        saw_v7_bad = tar.TarError.eq(in e, in tar.TarError.ChecksumMismatch)
        Option.[tar.TarHeader].None
    }
    assert(saw_v7_bad)

    // Strict octal checksum rejects all-NUL and base-256 checksum fields with TarError.ChecksumMismatch.
    var nul_chk_blk = TarBlock512.{ ..zeroed }
    nul_chk_blk.bytes[0usize] = 'a'
    for bi in 1usize..5usize {
        nul_chk_blk.bytes[bi] = 0x80u8
    }
    var nul_chk_arch = Vec.[u8].with_capacity(1536usize)
    push_tar_raw_block(inout nul_chk_arch, in nul_chk_blk)
    push_tar_raw_block(inout nul_chk_arch, in zblk)
    push_tar_raw_block(inout nul_chk_arch, in zblk)
    var tr_nul_chk = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(nul_chk_arch)))
    var saw_nul_chk = false
    let _ = tar.TarReader.[stream.Cursor].next_entry(inout tr_nul_chk) catch |e| {
        saw_nul_chk = tar.TarError.eq(in e, in tar.TarError.ChecksumMismatch)
        Option.[tar.TarHeader].None
    }
    assert(saw_nul_chk)

    var b256_chk_blk = v7_blk
    b256_chk_blk.bytes[148usize] = 0x80u8
    var b256_chk_arch = Vec.[u8].with_capacity(1536usize)
    push_tar_raw_block(inout b256_chk_arch, in b256_chk_blk)
    push_tar_raw_block(inout b256_chk_arch, in zblk)
    push_tar_raw_block(inout b256_chk_arch, in zblk)
    var tr_b256_chk = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(b256_chk_arch)))
    var saw_b256_chk = false
    let _ = tar.TarReader.[stream.Cursor].next_entry(inout tr_b256_chk) catch |e| {
        saw_b256_chk = tar.TarError.eq(in e, in tar.TarError.ChecksumMismatch)
        Option.[tar.TarHeader].None
    }
    assert(saw_b256_chk)

    // 3. GNU sparse files covering oldgnu 'S' with extension block, PAX 0.0, PAX 0.1, and PAX 1.0.
    // Old-GNU 'S' uses 5 extents across 4 inline slots and 1 extension block with real_size 4096.
    var sp_s_hdr = TarBlock512.{ ..zeroed }
    let sname: Str = "sparse_oldgnu.bin"
    for i in 0usize..Slice.len(sname) {
        sp_s_hdr.bytes[i] = sname[i]
    }
    write_tar_octal(inout sp_s_hdr, 100usize, 8usize, 420u64)
    write_tar_octal(inout sp_s_hdr, 124usize, 12usize, 10u64)
    sp_s_hdr.bytes[156usize] = 'S'
    write_tar_octal(inout sp_s_hdr, 386usize, 12usize, 0u64)
    write_tar_octal(inout sp_s_hdr, 398usize, 12usize, 2u64)
    write_tar_octal(inout sp_s_hdr, 410usize, 12usize, 100u64)
    write_tar_octal(inout sp_s_hdr, 422usize, 12usize, 2u64)
    write_tar_octal(inout sp_s_hdr, 434usize, 12usize, 500u64)
    write_tar_octal(inout sp_s_hdr, 446usize, 12usize, 2u64)
    write_tar_octal(inout sp_s_hdr, 458usize, 12usize, 1000u64)
    write_tar_octal(inout sp_s_hdr, 470usize, 12usize, 2u64)
    sp_s_hdr.bytes[482usize] = 1u8
    write_tar_octal(inout sp_s_hdr, 483usize, 12usize, 4096u64)
    write_tar_checksum(inout sp_s_hdr, false)

    var sp_s_ext = TarBlock512.{ ..zeroed }
    write_tar_octal(inout sp_s_ext, 0usize, 12usize, 2048u64)
    write_tar_octal(inout sp_s_ext, 12usize, 12usize, 2u64)
    sp_s_ext.bytes[504usize] = 0u8

    var sp_arch = Vec.[u8].new()
    push_tar_raw_block(inout sp_arch, in sp_s_hdr)
    push_tar_raw_block(inout sp_arch, in sp_s_ext)
    push_tar_padded_data(inout sp_arch, "AABBCCDDEE")

    // PAX 0.0 sparse entry.
    var pax00 = Vec.[u8].new()
    append_tar_pax_kv(inout pax00, "GNU.sparse.name", "sparse_00.bin")
    append_tar_pax_kv(inout pax00, "GNU.sparse.size", "64")
    append_tar_pax_kv(inout pax00, "GNU.sparse.offset", "4")
    append_tar_pax_kv(inout pax00, "GNU.sparse.numbytes", "3")
    append_tar_pax_kv(inout pax00, "GNU.sparse.offset", "32")
    append_tar_pax_kv(inout pax00, "GNU.sparse.numbytes", "2")
    push_tar_raw_block(inout sp_arch, in make_ustar_raw_hdr("PaxHeaders.0/s00", u64.from(Vec.len(pax00)), 'x'))
    push_tar_padded_data(inout sp_arch, Vec.as_slice(pax00))
    push_tar_raw_block(inout sp_arch, in make_ustar_raw_hdr("GNUSparseFile.0/s00", 5u64, '0'))
    push_tar_padded_data(inout sp_arch, "XYZ12")

    // PAX 0.1 sparse entry.
    var pax01 = Vec.[u8].new()
    append_tar_pax_kv(inout pax01, "GNU.sparse.name", "sparse_01.bin")
    append_tar_pax_kv(inout pax01, "GNU.sparse.size", "32")
    append_tar_pax_kv(inout pax01, "GNU.sparse.map", "2,3,16,4")
    push_tar_raw_block(inout sp_arch, in make_ustar_raw_hdr("PaxHeaders.0/s01", u64.from(Vec.len(pax01)), 'x'))
    push_tar_padded_data(inout sp_arch, Vec.as_slice(pax01))
    push_tar_raw_block(inout sp_arch, in make_ustar_raw_hdr("GNUSparseFile.0/s01", 7u64, '0'))
    push_tar_padded_data(inout sp_arch, "abcDEFG")

    // PAX 1.0 sparse entry (512-byte padded leading ASCII map + 6 bytes payload).
    var pax10 = Vec.[u8].new()
    append_tar_pax_kv(inout pax10, "GNU.sparse.major", "1")
    append_tar_pax_kv(inout pax10, "GNU.sparse.minor", "0")
    append_tar_pax_kv(inout pax10, "GNU.sparse.name", "sparse_10.bin")
    append_tar_pax_kv(inout pax10, "GNU.sparse.realsize", "128")
    var map10 = TarBlock512.{ ..zeroed }
    let map10_txt: Str = "2\n8\n3\n64\n3\n"
    for i in 0usize..Slice.len(map10_txt) {
        map10.bytes[i] = map10_txt[i]
    }
    push_tar_raw_block(inout sp_arch, in make_ustar_raw_hdr("PaxHeaders.0/s10", u64.from(Vec.len(pax10)), 'x'))
    push_tar_padded_data(inout sp_arch, Vec.as_slice(pax10))
    push_tar_raw_block(inout sp_arch, in make_ustar_raw_hdr("GNUSparseFile.0/s10", 518u64, '0'))
    push_tar_raw_block(inout sp_arch, in map10)
    push_tar_padded_data(inout sp_arch, "123789")

    push_tar_raw_block(inout sp_arch, in zblk)
    push_tar_raw_block(inout sp_arch, in zblk)

    var tr_sp = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(sp_arch)))
    match tar.TarReader.[stream.Cursor].next_entry(inout tr_sp) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert((String.as_str(h.path) == "sparse_oldgnu.bin") and h.is_sparse and (h.real_size == 4096u64))
            assert(Vec.len(h.sparse_segments) == 5usize)
            let full = tar.TarReader.[stream.Cursor].read_sparse_to_vec(inout tr_sp, in h) catch |_| Vec.[u8].new()
            assert((Vec.len(full) == 4096usize) and (full[0usize] == 'A') and (full[100usize] == 'B') and (full[2048usize] == 'E') and (full[50usize] == 0u8))
        }
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr_sp) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert((String.as_str(h.path) == "sparse_00.bin") and h.is_sparse and (h.real_size == 64u64))
            let full = tar.TarReader.[stream.Cursor].read_sparse_to_vec(inout tr_sp, in h) catch |_| Vec.[u8].new()
            assert((Vec.len(full) == 64usize) and (full[4usize] == 'X') and (full[32usize] == '1') and (full[0usize] == 0u8))
        }
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr_sp) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert((String.as_str(h.path) == "sparse_01.bin") and h.is_sparse and (h.real_size == 32u64))
            let full = tar.TarReader.[stream.Cursor].read_sparse_to_vec(inout tr_sp, in h) catch |_| Vec.[u8].new()
            assert((Vec.len(full) == 32usize) and (full[2usize] == 'a') and (full[16usize] == 'D') and (full[10usize] == 0u8))
        }
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr_sp) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert((String.as_str(h.path) == "sparse_10.bin") and h.is_sparse and (h.real_size == 128u64))
            assert(Vec.len(h.sparse_segments) == 2usize)
            let full = tar.TarReader.[stream.Cursor].read_sparse_to_vec(inout tr_sp, in h) catch |_| Vec.[u8].new()
            assert((Vec.len(full) == 128usize) and (full[8usize] == '1') and (full[64usize] == '7') and (full[0usize] == 0u8))
        }
        .None => assert(false),
    }

    // Reject overlapping GNU sparse segments with TarError.InvalidHeader.
    var bad_pax = Vec.[u8].new()
    append_tar_pax_kv(inout bad_pax, "GNU.sparse.name", "bad.bin")
    append_tar_pax_kv(inout bad_pax, "GNU.sparse.size", "32")
    append_tar_pax_kv(inout bad_pax, "GNU.sparse.map", "4,6,8,4")
    var bad_sp = Vec.[u8].new()
    push_tar_raw_block(inout bad_sp, in make_ustar_raw_hdr("PaxHeaders.0/bad", u64.from(Vec.len(bad_pax)), 'x'))
    push_tar_padded_data(inout bad_sp, Vec.as_slice(bad_pax))
    push_tar_raw_block(inout bad_sp, in make_ustar_raw_hdr("bad.bin", 10u64, '0'))
    push_tar_padded_data(inout bad_sp, "0123456789")
    var tr_bad = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(bad_sp)))
    var saw_overlap = false
    let _ = tar.TarReader.[stream.Cursor].next_entry(inout tr_bad) catch |e| {
        saw_overlap = tar.TarError.eq(in e, in tar.TarError.InvalidHeader)
        Option.[tar.TarHeader].None
    }
    assert(saw_overlap)

    // Unsupported GNU.sparse versions (2.0 and 1.1) fail with TarError.InvalidPaxHeader.
    var bad_ver_pax = Vec.[u8].new()
    append_tar_pax_kv(inout bad_ver_pax, "GNU.sparse.major", "2")
    append_tar_pax_kv(inout bad_ver_pax, "GNU.sparse.minor", "0")
    append_tar_pax_kv(inout bad_ver_pax, "GNU.sparse.realsize", "64")
    var bad_ver_arch = Vec.[u8].with_capacity(2048usize)
    push_tar_raw_block(inout bad_ver_arch, in make_ustar_raw_hdr("PaxHeaders.0/v2", u64.from(Vec.len(bad_ver_pax)), 'x'))
    push_tar_padded_data(inout bad_ver_arch, Vec.as_slice(bad_ver_pax))
    push_tar_raw_block(inout bad_ver_arch, in make_ustar_raw_hdr("v2.bin", 0u64, '0'))
    var tr_v2 = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(bad_ver_arch)))
    var saw_v2_err = false
    let _ = tar.TarReader.[stream.Cursor].next_entry(inout tr_v2) catch |e| {
        saw_v2_err = tar.TarError.eq(in e, in tar.TarError.InvalidPaxHeader)
        Option.[tar.TarHeader].None
    }
    assert(saw_v2_err)

    var bad_ver11_pax = Vec.[u8].new()
    append_tar_pax_kv(inout bad_ver11_pax, "GNU.sparse.major", "1")
    append_tar_pax_kv(inout bad_ver11_pax, "GNU.sparse.minor", "1")
    append_tar_pax_kv(inout bad_ver11_pax, "GNU.sparse.realsize", "64")
    var bad_ver11_arch = Vec.[u8].with_capacity(2048usize)
    push_tar_raw_block(inout bad_ver11_arch, in make_ustar_raw_hdr("PaxHeaders.0/v11", u64.from(Vec.len(bad_ver11_pax)), 'x'))
    push_tar_padded_data(inout bad_ver11_arch, Vec.as_slice(bad_ver11_pax))
    push_tar_raw_block(inout bad_ver11_arch, in make_ustar_raw_hdr("v11.bin", 0u64, '0'))
    var tr_v11 = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(bad_ver11_arch)))
    var saw_v11_err = false
    let _ = tar.TarReader.[stream.Cursor].next_entry(inout tr_v11) catch |e| {
        saw_v11_err = tar.TarError.eq(in e, in tar.TarError.InvalidPaxHeader)
        Option.[tar.TarHeader].None
    }
    assert(saw_v11_err)

    // Explicit GNU.sparse.major=0 with minor=0 and minor=1 decode as PAX 0.0 and PAX 0.1.
    var exp00_pax = Vec.[u8].new()
    append_tar_pax_kv(inout exp00_pax, "GNU.sparse.major", "0")
    append_tar_pax_kv(inout exp00_pax, "GNU.sparse.minor", "0")
    append_tar_pax_kv(inout exp00_pax, "GNU.sparse.name", "explicit_00.bin")
    append_tar_pax_kv(inout exp00_pax, "GNU.sparse.size", "64")
    append_tar_pax_kv(inout exp00_pax, "GNU.sparse.offset", "8")
    append_tar_pax_kv(inout exp00_pax, "GNU.sparse.numbytes", "3")
    var exp01_pax = Vec.[u8].new()
    append_tar_pax_kv(inout exp01_pax, "GNU.sparse.major", "0")
    append_tar_pax_kv(inout exp01_pax, "GNU.sparse.minor", "1")
    append_tar_pax_kv(inout exp01_pax, "GNU.sparse.name", "explicit_01.bin")
    append_tar_pax_kv(inout exp01_pax, "GNU.sparse.size", "48")
    append_tar_pax_kv(inout exp01_pax, "GNU.sparse.map", "4,4")
    var exp_sp_arch = Vec.[u8].with_capacity(6144usize)
    push_tar_raw_block(inout exp_sp_arch, in make_ustar_raw_hdr("PaxHeaders.0/e00", u64.from(Vec.len(exp00_pax)), 'x'))
    push_tar_padded_data(inout exp_sp_arch, Vec.as_slice(exp00_pax))
    push_tar_raw_block(inout exp_sp_arch, in make_ustar_raw_hdr("GNUSparseFile.0/e00", 3u64, '0'))
    push_tar_padded_data(inout exp_sp_arch, "P00")
    push_tar_raw_block(inout exp_sp_arch, in make_ustar_raw_hdr("PaxHeaders.0/e01", u64.from(Vec.len(exp01_pax)), 'x'))
    push_tar_padded_data(inout exp_sp_arch, Vec.as_slice(exp01_pax))
    push_tar_raw_block(inout exp_sp_arch, in make_ustar_raw_hdr("GNUSparseFile.0/e01", 4u64, '0'))
    push_tar_padded_data(inout exp_sp_arch, "P01!")
    push_tar_raw_block(inout exp_sp_arch, in zblk)
    push_tar_raw_block(inout exp_sp_arch, in zblk)
    var tr_exp_sp = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(exp_sp_arch)))
    match tar.TarReader.[stream.Cursor].next_entry(inout tr_exp_sp) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert((String.as_str(h.path) == "explicit_00.bin") and h.is_sparse and (h.real_size == 64u64))
            let full = tar.TarReader.[stream.Cursor].read_sparse_to_vec(inout tr_exp_sp, in h) catch |_| Vec.[u8].new()
            assert((Vec.len(full) == 64usize) and (full[8usize] == 'P') and (full[10usize] == '0') and (full[0usize] == 0u8))
        }
        .None => assert(false),
    }
    match tar.TarReader.[stream.Cursor].next_entry(inout tr_exp_sp) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert((String.as_str(h.path) == "explicit_01.bin") and h.is_sparse and (h.real_size == 48u64))
            let full = tar.TarReader.[stream.Cursor].read_sparse_to_vec(inout tr_exp_sp, in h) catch |_| Vec.[u8].new()
            assert((Vec.len(full) == 48usize) and (full[4usize] == 'P') and (full[7usize] == '!') and (full[0usize] == 0u8))
        }
        .None => assert(false),
    }

    // Zero-extent PAX 0.0 all-holes sparse file decodes to real_size zero bytes.
    var hole_pax = Vec.[u8].new()
    append_tar_pax_kv(inout hole_pax, "GNU.sparse.name", "all_holes.bin")
    append_tar_pax_kv(inout hole_pax, "GNU.sparse.size", "256")
    var hole_arch = Vec.[u8].with_capacity(2560usize)
    push_tar_raw_block(inout hole_arch, in make_ustar_raw_hdr("PaxHeaders.0/hole", u64.from(Vec.len(hole_pax)), 'x'))
    push_tar_padded_data(inout hole_arch, Vec.as_slice(hole_pax))
    push_tar_raw_block(inout hole_arch, in make_ustar_raw_hdr("GNUSparseFile.0/hole", 0u64, '0'))
    push_tar_raw_block(inout hole_arch, in zblk)
    push_tar_raw_block(inout hole_arch, in zblk)
    var tr_hole = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(hole_arch)))
    match tar.TarReader.[stream.Cursor].next_entry(inout tr_hole) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert((String.as_str(h.path) == "all_holes.bin") and h.is_sparse and (h.real_size == 256u64))
            assert(Vec.len(h.sparse_segments) == 0usize)
            let full = tar.TarReader.[stream.Cursor].read_sparse_to_vec(inout tr_hole, in h) catch |_| Vec.[u8].new()
            assert((Vec.len(full) == 256usize) and (full[0usize] == 0u8) and (full[255usize] == 0u8))
        }
        .None => assert(false),
    }

    // Custom PAX records exceeding MAX_PAX_RECORDS (1024) fail with TarError.InvalidPaxHeader.
    var many_pax = Vec.[u8].with_capacity(20480usize)
    for k in 0usize..1025usize {
        var kbuf: [u8; 7] = ['X', '.', 'k', '0', '0', '0', '0']
        var rem = k
        for d_idx in 0usize..4usize {
            let d = u8.trunc(rem % 10usize)
            kbuf[6usize - d_idx] = '0' + d
            rem = rem / 10usize
        }
        append_tar_pax_kv(inout many_pax, Slice.as_view(kbuf), "1")
    }
    var many_arch = Vec.[u8].with_capacity(24576usize)
    push_tar_raw_block(inout many_arch, in make_ustar_raw_hdr("PaxHeaders.0/many", u64.from(Vec.len(many_pax)), 'x'))
    push_tar_padded_data(inout many_arch, Vec.as_slice(many_pax))
    push_tar_raw_block(inout many_arch, in make_ustar_raw_hdr("many.txt", 0u64, '0'))
    var tr_many = tar.TarReader.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(many_arch)))
    var saw_many_err = false
    let _ = tar.TarReader.[stream.Cursor].next_entry(inout tr_many) catch |e| {
        saw_many_err = tar.TarError.eq(in e, in tar.TarError.InvalidPaxHeader)
        Option.[tar.TarHeader].None
    }
    assert(saw_many_err)
}

fn main() needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(16777216usize, 16384usize)
    with Alloc = ta {
        verify_crypto_and_crc32()
        verify_http_spec()
        verify_dns_wire_spec()
        verify_tar_spec()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count > 0usize)
    assert(st.free_count == st.alloc_count)
    assert(st.live_allocs == 0usize)
    assert(st.live_bytes == 0usize)
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| assert(false))
    io.println("spec-tar-http-dns-crypto-ok")
}
)stria";

#if defined(__linux__) && defined(__x86_64__)
constexpr std::string_view kLinuxDnsTcpFallbackProgram = R"stria(
module main

import std/net/addr as addr
import std/net/dns as dns
import std/net/tcp as tcp
import std/net/udp as udp
import std/os/linux as linux

@flat
struct DnsBuf {
    bytes: [u8; 2048],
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

fn make_reply(id: u16, qname: Str, truncated: bool, ip_last: u8) -> dns.Message needs Alloc {
    var qs = Vec.[dns.Question].new()
    Vec.push(inout qs, dns.Question.{
        name: String.from_str(qname),
        qtype: dns.TYPE_A,
        qclass: dns.CLASS_IN,
    })
    var ans = Vec.[dns.Record].new()
    if !truncated {
        var ip_bytes = Vec.[u8].new()
        Vec.push(inout ip_bytes, 127u8)
        Vec.push(inout ip_bytes, 0u8)
        Vec.push(inout ip_bytes, 0u8)
        Vec.push(inout ip_bytes, ip_last)
        Vec.push(inout ans, dns.Record.{
            name: String.from_str(qname),
            rtype: dns.TYPE_A,
            rclass: dns.CLASS_IN,
            ttl: 60u32,
            rdata: move ip_bytes,
        })
    }
    dns.Message.{
        header: dns.Header.{
            id: id,
            is_response: true,
            opcode: 0u8,
            authoritative: true,
            truncated: truncated,
            recursion_desired: true,
            recursion_available: true,
            authentic_data: false,
            checking_disabled: false,
            rcode: dns.RCode.NoError,
            qd_count: 1u16,
            an_count: u16.trunc(Vec.len(ans)),
            ns_count: 0u16,
            ar_count: 0u16,
        },
        questions: move qs,
        answers: move ans,
        authorities: Vec.[dns.Record].new(),
        additionals: Vec.[dns.Record].new(),
    }
}

fn handle_one_tcp_dns(in lis: tcp.TcpListener, ip_last: u8) needs Alloc {
    let (conn0, _) = tcp.TcpListener.accept_addr(in lis) catch |_| {
        assert(false)
        (tcp.TcpStream.empty(), addr.SocketAddr.V4(addr.SocketAddrV4.localhost(0u16)))
    }
    var conn = conn0
    var buf = DnsBuf.{ ..zeroed }
    var filled: usize = 0usize
    var need: usize = 2usize
    loop {
        if filled >= need {
            if need == 2usize {
                need = 2usize + ((usize.from(buf.bytes[0usize]) << 8usize) | usize.from(buf.bytes[1usize]))
                if filled >= need {
                    break
                }
            } else {
                break
            }
        }
        var sub = Slice.sub(Slice.as_mut(inout buf.bytes), filled, need)
        let nr = tcp.TcpStream.read(in conn, inout sub) catch |_| {
            assert(false)
            0usize
        }
        assert(nr > 0usize)
        filled = filled + nr
    }
    let (req, _) = dns.decode_tcp_frame(Slice.sub(Slice.as_view(buf.bytes), 0usize, filled)) catch |_| {
        assert(false)
        (empty_dns(), 0usize)
    }
    let reply = make_reply(req.header.id, String.as_str(req.questions[0usize].name), false, ip_last)
    let wire = dns.Message.encode(in reply) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let framed = dns.encode_tcp_frame(Vec.as_slice(wire)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    tcp.TcpStream.write_all(in conn, Vec.as_slice(framed)) catch |_| assert(false)
    assert(tcp.TcpStream.close(inout conn) == 0)
}

fn handle_one_udp_tc(in sock: udp.UdpSocket) needs Alloc {
    var dbuf = DnsBuf.{ ..zeroed }
    var ds = Slice.as_mut(inout dbuf.bytes)
    let (nr, peer) = udp.UdpSocket.recv_from_addr(in sock, inout ds) catch |_| {
        assert(false)
        (0usize, addr.SocketAddr.V4(addr.SocketAddrV4.localhost(0u16)))
    }
    let req = dns.Message.decode(Slice.sub(Slice.as_view(dbuf.bytes), 0usize, nr)) catch |_| {
        assert(false)
        empty_dns()
    }
    let tc_reply = make_reply(req.header.id, String.as_str(req.questions[0usize].name), true, 0u8)
    let tc_wire = dns.Message.encode(in tc_reply) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let _ = udp.UdpSocket.send_to_addr(in sock, Vec.as_slice(tc_wire), peer) catch |_| {
        assert(false)
        0usize
    }
}

fn main() needs Alloc {
    // Bind a TCP listener and matching UDP socket on 127.0.0.1, retrying up to 16 times on port collision.
    var tcp_lis = tcp.TcpListener.empty()
    var udp_srv = udp.UdpSocket.empty()
    var port: u16 = 0u16
    var v4_ok = false
    for _ in 0usize..16usize {
        var cand_tcp = tcp.TcpListener.bind(addr.SocketAddrV4.localhost(0u16)) catch |_| {
            continue
        }
        let cand_port = tcp.TcpListener.local_port(in cand_tcp) catch |_| {
            let _ = tcp.TcpListener.close(inout cand_tcp)
            continue
        }
        var udp_bound = true
        let cand_udp = udp.UdpSocket.bind(addr.SocketAddrV4.localhost(cand_port)) catch |_| {
            udp_bound = false
            udp.UdpSocket.empty()
        }
        if udp_bound {
            tcp_lis = move cand_tcp
            udp_srv = move cand_udp
            port = cand_port
            v4_ok = true
            break
        }
        let _ = tcp.TcpListener.close(inout cand_tcp)
    }
    assert(v4_ok)

    // Bind IPv6 ::1 TCP and UDP sockets when IPv6 loopback is available on the host.
    var v6_ok = false
    var v6_port: u16 = 0u16
    var v6_lis = tcp.TcpListener.empty()
    var v6_udp = udp.UdpSocket.empty()
    for _ in 0usize..8usize {
        var cand_v6_tcp = tcp.TcpListener.bind_addr(addr.SocketAddr.V6(addr.SocketAddrV6.localhost(0u16))) catch |_| {
            break
        }
        let cand_v6_port = tcp.TcpListener.local_port(in cand_v6_tcp) catch |_| {
            let _ = tcp.TcpListener.close(inout cand_v6_tcp)
            break
        }
        var v6_udp_bound = true
        let cand_v6_udp = udp.UdpSocket.bind_addr(addr.SocketAddr.V6(addr.SocketAddrV6.localhost(cand_v6_port))) catch |_| {
            v6_udp_bound = false
            udp.UdpSocket.empty()
        }
        if v6_udp_bound {
            v6_lis = move cand_v6_tcp
            v6_udp = move cand_v6_udp
            v6_port = cand_v6_port
            v6_ok = true
            break
        }
        let _ = tcp.TcpListener.close(inout cand_v6_tcp)
    }

    let pid = linux.fork()
    assert(pid >= 0)
    if pid == 0 {
        handle_one_udp_tc(in udp_srv)
        handle_one_tcp_dns(in tcp_lis, 77u8)
        handle_one_tcp_dns(in tcp_lis, 88u8)
        if v6_ok {
            handle_one_udp_tc(in v6_udp)
            handle_one_tcp_dns(in v6_lis, 99u8)
            let _ = udp.UdpSocket.close(inout v6_udp)
            let _ = tcp.TcpListener.close(inout v6_lis)
        }
        let _ = udp.UdpSocket.close(inout udp_srv)
        let _ = tcp.TcpListener.close(inout tcp_lis)
        linux.exit_group(0)
    }

    // Close server-side descriptors in the parent immediately after fork so a failed child cannot hang ctest.
    assert(udp.UdpSocket.close(inout udp_srv) == 0)
    assert(tcp.TcpListener.close(inout tcp_lis) == 0)
    if v6_ok {
        assert(udp.UdpSocket.close(inout v6_udp) == 0)
        assert(tcp.TcpListener.close(inout v6_lis) == 0)
    }

    let ep = addr.SocketAddr.V4(addr.SocketAddrV4.localhost(port))
    let resp = dns.Message.query_with_tcp_fallback(ep, 0xCAFEu16, "fallback.local", dns.TYPE_A) catch |_| {
        assert(false)
        empty_dns()
    }
    assert(!resp.header.truncated)
    assert(Vec.len(resp.answers) == 1usize)
    match dns.Record.as_ipv4(in resp.answers[0usize]) {
        .Some(ip) => assert((ip.a == 127u8) and (ip.d == 77u8)),
        .None => assert(false),
    }

    let resp_tcp = dns.Message.query_tcp(addr.SocketAddrV4.localhost(port), 0xBEEFu16, "direct-tcp.local", dns.TYPE_A) catch |_| {
        assert(false)
        empty_dns()
    }
    match dns.Record.as_ipv4(in resp_tcp.answers[0usize]) {
        .Some(ip) => assert((ip.a == 127u8) and (ip.d == 88u8)),
        .None => assert(false),
    }

    if v6_ok {
        let ep6 = addr.SocketAddr.V6(addr.SocketAddrV6.localhost(v6_port))
        let r6 = dns.Message.query_with_tcp_fallback(ep6, 0xFACEu16, "ipv6-ns.local", dns.TYPE_A) catch |_| {
            assert(false)
            empty_dns()
        }
        match dns.Record.as_ipv4(in r6.answers[0usize]) {
            .Some(ip) => assert((ip.a == 127u8) and (ip.d == 99u8)),
            .None => assert(false),
        }
    }

    let (wpid, wstatus) = linux.wait4(pid, 0)
    assert((wpid == pid) and (wstatus == 0))

    io.println("dns-tcp-fallback-ok")
}
)stria";
#endif

TEST(StdSpecTarHttpDnsCryptoTest, AllEightModulesCheckAcrossSixTargetsWithBootstrap)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const std::vector<std::string> mods(std::begin(kSpecModules), std::end(kSpecModules));
    const std::vector<std::string> targets(std::begin(kAllSixTargetTriples), std::end(kAllSixTargetTriples));

    const auto outcome = StriaSelfHost::checkStdModuleMatrix(STRIA_BOOTSTRAP_BIN_PATH, stdDir, mods, targets);
    ASSERT_TRUE(outcome.missingModules.empty()) << outcome.missingModules.front();
    ASSERT_EQ(outcome.targets.size(), targets.size());
    for (const auto& t : outcome.targets) {
        SCOPED_TRACE("bootstrap check @ " + t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }
}

TEST(StdSpecTarHttpDnsCryptoTest, CombinedSpecProgramBootstrapStrictC11)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_tar_http_dns_crypto_boot");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedSpecProgram));

    const auto cPath = guard.path() / "spec_boot.c";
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
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "spec_boot_cc", compilers);
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "spec-tar-http-dns-crypto-ok\n") << r.compiler;
    }
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdSpecTarHttpDnsCryptoTest, SelfHostNativeCrossTargetsDnsTcpFallbackAndElf64)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDir = stdDirStr();
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_tar_http_dns_crypto_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Self-hosted native checks all 8 modules across all 6 target triples.
    const std::vector<std::string> mods(std::begin(kSpecModules), std::end(kSpecModules));
    const std::vector<std::string> targets(std::begin(kAllSixTargetTriples), std::end(kAllSixTargetTriples));
    const auto outcome =
        StriaSelfHost::checkStdModuleMatrix(selfHost->native.string(), std::filesystem::path(stdDir), mods, targets);
    ASSERT_TRUE(outcome.missingModules.empty()) << outcome.missingModules.front();
    ASSERT_EQ(outcome.targets.size(), targets.size());
    for (const auto& t : outcome.targets) {
        SCOPED_TRACE("selfhost check @ " + t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }

    // 2-4. Run combined spec (C11 + native) and loopback DNS fallback (C11 + native) in parallel.
    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedSpecProgram));
    const auto dnsPath = guard.path() / "dns_fallback.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(dnsPath, kLinuxDnsTcpFallbackProgram));

    const auto selfCPath = guard.path() / "spec_selfhost.c";
    const auto selfCBin = guard.path() / "spec_selfhost_c11";
    const auto nativeBin = guard.path() / "spec_selfhost_native";
    const auto dnsCPath = guard.path() / "dns_fallback.c";
    const auto dnsCBin = guard.path() / "dns_fallback_c11";
    const auto dnsNativeBin = guard.path() / "dns_fallback_native";

    ProcResult emitSelfC;
    bool selfCBuilt = false;
    std::string selfBuildErr;
    ProcResult runSelfC;

    ProcResult buildNative;
    ProcResult runNative;

    ProcResult emitDnsC;
    bool dnsCBuilt = false;
    std::string dnsBuildErr;
    ProcResult runDnsC;

    ProcResult buildDnsNative;
    ProcResult runDnsNative;

    StriaTest::runInParallel(
        4U,
        [&](size_t lane) {
            if (lane == 0U) {
                emitSelfC = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", mainPath.string(), "-o", selfCPath.string()},
                    {{"STRIA_STD_DIR", stdDir}});
                if (emitSelfC.exitCode == 0) {
                    selfCBuilt = StriaSelfHost::buildStandaloneProgram(selfCPath, compilers[0], selfCBin, selfBuildErr);
                    if (selfCBuilt) {
                        runSelfC = runCommand({selfCBin.string()});
                    }
                }
            } else if (lane == 1U) {
                buildNative = StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                            mainPath.string(), "-o", nativeBin.string()},
                                                           {{"STRIA_STD_DIR", stdDir}, {"PATH", ""}});
                if (buildNative.exitCode == 0) {
                    runNative = runCommand({nativeBin.string()});
                }
            } else if (lane == 2U) {
                emitDnsC = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", dnsPath.string(), "-o", dnsCPath.string()},
                    {{"STRIA_STD_DIR", stdDir}});
                if (emitDnsC.exitCode == 0) {
                    dnsCBuilt = StriaSelfHost::buildStandaloneProgram(dnsCPath, compilers[0], dnsCBin, dnsBuildErr);
                    if (dnsCBuilt) {
                        runDnsC = runCommand({dnsCBin.string()});
                    }
                }
            } else {
                buildDnsNative = StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                               dnsPath.string(), "-o", dnsNativeBin.string()},
                                                              {{"STRIA_STD_DIR", stdDir}, {"PATH", ""}});
                if (buildDnsNative.exitCode == 0) {
                    runDnsNative = runCommand({dnsNativeBin.string()});
                }
            }
        },
        4U);

    ASSERT_EQ(emitSelfC.exitCode, 0) << "stdout:\n" << emitSelfC.stdoutText << "\nstderr:\n" << emitSelfC.stderrText;
    EXPECT_TRUE(emitSelfC.stderrText.empty()) << emitSelfC.stderrText;
    ASSERT_TRUE(selfCBuilt) << selfBuildErr;
    ASSERT_EQ(runSelfC.exitCode, 0) << runSelfC.stderrText;
    EXPECT_TRUE(runSelfC.stderrText.empty()) << runSelfC.stderrText;
    EXPECT_EQ(runSelfC.stdoutText, "spec-tar-http-dns-crypto-ok\n");

    ASSERT_EQ(buildNative.exitCode, 0) << "stdout:\n"
                                       << buildNative.stdoutText << "\nstderr:\n"
                                       << buildNative.stderrText;
    EXPECT_TRUE(buildNative.stderrText.empty()) << buildNative.stderrText;
    ASSERT_EQ(runNative.exitCode, 0) << runNative.stderrText;
    EXPECT_TRUE(runNative.stderrText.empty()) << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, "spec-tar-http-dns-crypto-ok\n");

    ASSERT_EQ(emitDnsC.exitCode, 0) << "stdout:\n" << emitDnsC.stdoutText << "\nstderr:\n" << emitDnsC.stderrText;
    EXPECT_TRUE(emitDnsC.stderrText.empty()) << emitDnsC.stderrText;
    ASSERT_TRUE(dnsCBuilt) << dnsBuildErr;
    ASSERT_EQ(runDnsC.exitCode, 0) << runDnsC.stderrText;
    EXPECT_TRUE(runDnsC.stderrText.empty()) << runDnsC.stderrText;
    EXPECT_EQ(runDnsC.stdoutText, "dns-tcp-fallback-ok\n");

    ASSERT_EQ(buildDnsNative.exitCode, 0) << "stdout:\n"
                                          << buildDnsNative.stdoutText << "\nstderr:\n"
                                          << buildDnsNative.stderrText;
    EXPECT_TRUE(buildDnsNative.stderrText.empty()) << buildDnsNative.stderrText;
    ASSERT_EQ(runDnsNative.exitCode, 0) << runDnsNative.stderrText;
    EXPECT_TRUE(runDnsNative.stderrText.empty()) << runDnsNative.stderrText;
    EXPECT_EQ(runDnsNative.stdoutText, "dns-tcp-fallback-ok\n");
}
#endif

} // namespace StdSpecTarHttpDnsCryptoDetail
