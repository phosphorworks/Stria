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

namespace StdSpecSyncCollectionsCliAeadDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

constexpr const char* kSpecModules[] = {
    "sync/channel.stria",
    "collections/binary_heap.stria",
    "collections/ring_buf.stria",
    "collections/btree_map.stria",
    "cli/parser.stria",
    "cli/complete.stria",
    "uuid.stria",
    "crypto/aes_gcm.stria",
    "crypto/chacha20.stria",
};

constexpr const char* kSevenTargets[] = {
    "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
    "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
};

void compileAndRunStrictC11Threaded(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                                    const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i],
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            StriaSelfHost::kSanitizerAwareOptFlag,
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
        EXPECT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        EXPECT_TRUE(ccRes.stderrText.empty()) << compilers[i] << ":\n" << ccRes.stderrText;
        if (ccRes.exitCode != 0) {
            continue;
        }
        const ProcResult runRes = runCommand({outBin.string()});
        EXPECT_EQ(runRes.exitCode, 0) << compilers[i] << ":\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << compilers[i] << ":\n" << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "spec sync collections cli aead ok\n") << compilers[i];
    }
}

constexpr std::string_view kCombinedProgram = R"stria(
module main

import std/cli/complete as complete
import std/cli/parser as parser
import std/collections/binary_heap as binary_heap
import std/collections/btree_map as btree_map
import std/collections/ring_buf as ring_buf
import std/crypto/aes_gcm as aes_gcm
import std/crypto/chacha20 as chacha20
import std/crypto/ct as ct
import std/mem as mem
import std/rand/xoshiro256 as xoshiro256
import std/sync/arc as arc
import std/sync/channel as channel
import std/sync/futex as futex
import std/text/str as tstr
import std/uuid as uuid

@flat
struct Key16 {
    bytes: [u8; 16],
}

@flat
struct Key24 {
    bytes: [u8; 24],
}

@flat
struct Key32 {
    bytes: [u8; 32],
}

@flat
struct Nonce12 {
    bytes: [u8; 12],
}

@flat
struct Nonce24 {
    bytes: [u8; 24],
}

@flat
struct Tag16 {
    bytes: [u8; 16],
}

@flat
struct Buf20 {
    bytes: [u8; 20],
}

@flat
struct Buf60 {
    bytes: [u8; 60],
}

@flat
struct Buf64 {
    bytes: [u8; 64],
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

fn fill_hex(inout dst: view mut [u8], src_hex: Str) {
    let n = Slice.len(dst)
    assert(Slice.len(src_hex) == (n * 2usize))
    for i in 0usize..n {
        let hi = hex_nibble(src_hex[i * 2usize])
        let lo = hex_nibble(src_hex[(i * 2usize) + 1usize])
        dst[i] = u8.trunc((u32.from(hi) << 4u32) | u32.from(lo))
    }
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

fn verify_sync_single_thread_allocs() needs Alloc {
    let uch = channel.unbounded.[String]()
    assert(channel.Channel.is_unbounded(in uch))
    assert(!channel.Channel.is_full(in uch))
    for i in 0..24 {
        let _ = (channel.Channel.send(in uch, String.fmt("u-{}", i)) catch |e| {
            match e {
                .Full => assert(false),
                .Closed => assert(false),
            }
        })
    }
    assert(channel.Channel.len(in uch) == 24usize)
    let first = channel.Channel.try_recv(in uch) catch |e| {
        match e {
            .Empty => assert(false),
            .Closed => assert(false),
        }
        String.new()
    }
    assert(String.as_str(first) == "u-0")
    channel.Channel.close(in uch)
    // Remaining 23 affine Strings drop cleanly when uch leaves scope.

    let o = channel.oneshot.[String]()
    var saw_empty = false
    let _ = channel.Oneshot.try_recv(in o) catch |e| {
        match e {
            .Empty => { saw_empty = true },
            .Closed => assert(false),
            .AlreadySent => assert(false),
        }
        String.new()
    }
    assert(saw_empty)

    let _ = (channel.Oneshot.send(in o, String.from_str("single-value")) catch |e| {
        match e {
            .Closed => assert(false),
            .Empty => assert(false),
            .AlreadySent => assert(false),
        }
    })
    var saw_dup = false
    let _ = (channel.Oneshot.send(in o, String.from_str("rejected-second")) catch |e| {
        match e {
            .AlreadySent => { saw_dup = true },
            .Closed => assert(false),
            .Empty => assert(false),
        }
    })
    assert(saw_dup)

    let got = channel.Oneshot.try_recv(in o) catch |e| {
        match e {
            .Closed => assert(false),
            .Empty => assert(false),
            .AlreadySent => assert(false),
        }
        String.new()
    }
    assert(String.as_str(got) == "single-value")

    var saw_closed = false
    let _ = channel.Oneshot.try_recv(in o) catch |e| {
        match e {
            .Closed => { saw_closed = true },
            .Empty => assert(false),
            .AlreadySent => assert(false),
        }
        String.new()
    }
    assert(saw_closed)

    // Unread oneshot releases its stored String cleanly on drop.
    let o_unread = channel.oneshot.[String]()
    let _ = (channel.Oneshot.send(in o_unread, String.from_str("drop-unread")) catch |e| {
        match e {
            .Closed => assert(false),
            .Empty => assert(false),
            .AlreadySent => assert(false),
        }
    })
}

fn verify_collections_spec() needs Alloc {
    // 1. BinaryHeap.from_vec, replace_top, push_pop, and with_top_mut.
    var raw = Vec.[i32].with_capacity(6usize)
    Vec.push(inout raw, 14)
    Vec.push(inout raw, 3)
    Vec.push(inout raw, 29)
    Vec.push(inout raw, 8)
    Vec.push(inout raw, 42)
    Vec.push(inout raw, 19)
    var h = binary_heap.BinaryHeap.[i32].from_vec(move raw)
    assert(binary_heap.BinaryHeap.len(in h) == 6usize)
    match binary_heap.BinaryHeap.peek(in h) {
        .Some(v) => assert(v == 42),
        .None => assert(false),
    }
    match binary_heap.BinaryHeap.replace_top(inout h, 10) {
        .Some(old) => assert(old == 42),
        .None => assert(false),
    }
    match binary_heap.BinaryHeap.with_top_mut.[i32](inout h, |inout top| {
        let prev = top
        top = 5
        prev
    }) {
        .Some(prev) => assert(prev == 29),
        .None => assert(false),
    }
    match binary_heap.BinaryHeap.peek(in h) {
        .Some(v) => assert(v == 19),
        .None => assert(false),
    }
    assert(binary_heap.BinaryHeap.push_pop(inout h, 100) == 100)
    assert(binary_heap.BinaryHeap.push_pop(inout h, 1) == 19)

    var svec = Vec.[String].with_capacity(3usize)
    Vec.push(inout svec, String.from_str("beta"))
    Vec.push(inout svec, String.from_str("omega"))
    Vec.push(inout svec, String.from_str("alpha"))
    var sh = binary_heap.BinaryHeap.[String].from_vec(move svec)
    let _ = binary_heap.BinaryHeap.with_top_mut_alloc.[usize](inout sh, |inout top| {
        top = String.from_str("aaa")
        String.len(top)
    })
    match binary_heap.BinaryHeap.peek_with.[bool](in sh, |in s| String.as_str(s) == "beta") {
        .Some(ok) => assert(ok),
        .None => assert(false),
    }

    // 2. RingBuf.retain, retain_ref, and drain with owning String elements across wrap-around.
    var rb = ring_buf.RingBuf.[String].with_capacity(8usize)
    for i in 0..8 {
        ring_buf.RingBuf.push_back(inout rb, String.fmt("e{}", i))
    }
    for _ in 0..5 {
        let _ = ring_buf.RingBuf.pop_front(inout rb)
    }
    ring_buf.RingBuf.push_back(inout rb, String.from_str("keep-1"))
    ring_buf.RingBuf.push_back(inout rb, String.from_str("drop-long"))
    ring_buf.RingBuf.push_back(inout rb, String.from_str("keep-2"))
    ring_buf.RingBuf.retain(inout rb, |inout s| String.len(s) != 9usize)
    ring_buf.RingBuf.retain_ref(inout rb, |in s| String.as_str(s) != "e6")
    let drained = ring_buf.RingBuf.drain(inout rb)
    assert(ring_buf.RingBuf.is_empty(in rb))
    assert(Vec.len(drained) == 4usize)
    assert(String.as_str(drained[0usize]) == "e5")
    assert(String.as_str(drained[1usize]) == "e7")
    assert(String.as_str(drained[2usize]) == "keep-1")
    assert(String.as_str(drained[3usize]) == "keep-2")

    // 3. BTreeMap.range, lower_bound, upper_bound, first_key_value, and last_key_value.
    var bm = btree_map.BTreeMap.[i64, i64].new()
    for i in 0i64..60i64 {
        let k = ((i * 23i64) % 60i64) * 2i64
        let _ = btree_map.BTreeMap.insert(inout bm, k, k * 10i64)
    }
    let slice_pairs = btree_map.BTreeMap.range(in bm, 20i64, 30i64)
    assert(Vec.len(slice_pairs) == 6usize)
    for j in 0usize..6usize {
        let (rk, rv) = slice_pairs[j]
        let exp_k = 20i64 + (i64.from(j) * 2i64)
        assert((rk == exp_k) and (rv == (exp_k * 10i64)))
    }
    match btree_map.BTreeMap.lower_bound(in bm, 21i64) {
        .Some((k, v)) => assert((k == 22i64) and (v == 220i64)),
        .None => assert(false),
    }
    match btree_map.BTreeMap.upper_bound(in bm, 22i64) {
        .Some((k, v)) => assert((k == 24i64) and (v == 240i64)),
        .None => assert(false),
    }
    match btree_map.BTreeMap.first_key_value(in bm) {
        .Some((k, v)) => assert((k == 0i64) and (v == 0i64)),
        .None => assert(false),
    }
    match btree_map.BTreeMap.last_key_value(in bm) {
        .Some((k, v)) => assert((k == 118i64) and (v == 1180i64)),
        .None => assert(false),
    }
}

fn verify_cli_spec() needs Alloc {
    var spec = parser.Spec.new("toolx", "CLI completeness test")
    parser.Spec.add_negatable_flag(inout spec, "color", 'c', "Color output")
    parser.Spec.add_flag(inout spec, "json", 0u8, "JSON output")
    parser.Spec.add_flag(inout spec, "toml", 0u8, "TOML output")
    parser.Spec.multi_option(inout spec, "items", 'i', "ITEM", "Delimited items")
    assert(parser.Spec.option_value_delimiter(inout spec, "items", ','))
    let conflict_pair: [Str; 2] = ["json", "toml"]
    assert(parser.Spec.add_conflict_group(inout spec, Slice.as_view(conflict_pair)))

    let argv: [Str; 5] = ["--color", "--no-color", "--json", "--items", "a,b,c"]
    let m = parser.Spec.parse(in spec, Slice.as_view(argv)) catch |e| {
        assert(String.len(e.message) == 0usize)
        assert(false)
        return
    }
    assert(!parser.Matches.has_flag(in m, "color"))
    match parser.Matches.flag_value(in m, "color") {
        .Some(v) => assert(!v),
        .None => assert(false),
    }
    assert(parser.Matches.has_flag(in m, "json"))
    assert(parser.Matches.flag_count(in m, "items") == 1usize)
    let items = parser.Matches.get_option_all(in m, "items")
    assert(Vec.len(items) == 3usize)
    assert(String.as_str(items[0usize]) == "a")
    assert(String.as_str(items[1usize]) == "b")
    assert(String.as_str(items[2usize]) == "c")

    var fallback = move m
    let bad_conflict: [Str; 2] = ["--json", "--toml"]
    var saw_conflict = false
    fallback = parser.Spec.parse(in spec, Slice.as_view(bad_conflict)) catch |e| {
        assert(e.kind == parser.CliError.Conflict)
        saw_conflict = true
        move fallback
    }
    assert(saw_conflict)

    // Subcommand shadowing blocks global negation fallthrough, and nested cross-scope conflicts fail cleanly.
    var nsub = parser.Spec.new("push", "Push release")
    parser.Spec.add_flag(inout nsub, "color", 0u8, "Subcommand non-negatable color")
    assert(parser.Spec.conflicts_with(inout nsub, "json", "color"))
    assert(parser.Spec.subcommand_spec(inout spec, move nsub))

    let shadow_argv: [Str; 2] = ["push", "--no-color"]
    var saw_shadow_unknown = false
    fallback = parser.Spec.parse(in spec, Slice.as_view(shadow_argv)) catch |e| {
        assert(e.kind == parser.CliError.UnknownFlag)
        saw_shadow_unknown = true
        move fallback
    }
    assert(saw_shadow_unknown)

    let xscope_argv: [Str; 3] = ["--json", "push", "--color"]
    var saw_xscope_conflict = false
    fallback = parser.Spec.parse(in spec, Slice.as_view(xscope_argv)) catch |e| {
        assert(e.kind == parser.CliError.Conflict)
        saw_xscope_conflict = true
        move fallback
    }
    assert(saw_xscope_conflict)

    let bash_s = complete.bash(in spec)
    let zsh_s = complete.zsh(in spec)
    let fish_s = complete.fish(in spec)
    let ps1 = complete.powershell(in spec)
    let ps2 = complete.generate_powershell(in spec)
    assert(String.as_str(ps1) == String.as_str(ps2))
    assert(tstr.contains(String.as_str(bash_s), "--no-color"))
    assert(tstr.contains(String.as_str(zsh_s), "'--no-color[Disable color]'"))
    assert(tstr.contains(String.as_str(fish_s), "-l 'no-color' -d 'Disable color'"))
    assert(tstr.contains(String.as_str(ps1), "Register-ArgumentCompleter -Native -CommandName 'toolx'"))
    assert(tstr.contains(String.as_str(ps1), "CompletionResult]::new('--no-color'"))
}

fn verify_uuid_spec() {
    var gen = uuid.V7Generator.new()
    var rng = xoshiro256.Xoshiro256.from_seed(0xABCDEF9876543210u64)
    let ms: u64 = 1735460000000u64
    var prev = uuid.V7Generator.generate(inout gen, ms, inout rng)
    for step in 1usize..4100usize {
        let cur = uuid.V7Generator.generate(inout gen, ms, inout rng)
        assert((uuid.Uuid.version(cur) == 7u8) and (uuid.Uuid.variant(cur) == 2u8))
        assert(uuid.Uuid.cmp(in prev, in cur) < 0)
        if step == 4096usize {
            assert((uuid.V7Generator.last_ms(in gen) == (ms + 1u64)) and (uuid.V7Generator.counter(in gen) == 0u16))
        }
        prev = cur
    }
    let back = uuid.V7Generator.generate(inout gen, ms - 10u64, inout rng)
    assert(uuid.Uuid.cmp(in prev, in back) < 0)
    assert(uuid.V7Generator.last_ms(in gen) == (ms + 1u64))

    // Timestamps beyond 48 bits clamp to V7_MAX_MS instead of wrapping to epoch zero.
    var gen_sat = uuid.V7Generator.new()
    let sat_id = uuid.V7Generator.generate(inout gen_sat, 1u64 << 48u64, inout rng)
    assert((uuid.Uuid.version(sat_id) == 7u8) and (uuid.Uuid.variant(sat_id) == 2u8))
    assert(uuid.V7Generator.last_ms(in gen_sat) == 0x0000FFFFFFFFFFFFu64)
}

fn verify_aead_and_poly1305_spec() needs Alloc {
    let k_z24 = Key24.{ ..zeroed }
    let iv_z12 = Nonce12.{ ..zeroed }
    var k_fe16 = Key16.{ ..zeroed }
    {
        var km = Slice.as_mut(inout k_fe16.bytes)
        fill_hex(inout km, "feffe9928665731c6d6a8f9467308308")
    }
    var k_fe24 = Key24.{ ..zeroed }
    {
        var km = Slice.as_mut(inout k_fe24.bytes)
        fill_hex(inout km, "feffe9928665731c6d6a8f9467308308feffe9928665731c")
    }
    var k_fe32 = Key32.{ ..zeroed }
    {
        var km = Slice.as_mut(inout k_fe32.bytes)
        fill_hex(inout km, "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    }
    var iv_ca12 = Nonce12.{ ..zeroed }
    {
        var nm = Slice.as_mut(inout iv_ca12.bytes)
        fill_hex(inout nm, "cafebabefacedbaddecaf888")
    }
    var pt64 = Buf64.{ ..zeroed }
    {
        var pm = Slice.as_mut(inout pt64.bytes)
        fill_hex(
            inout pm,
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        )
    }
    var pt60 = Buf60.{ ..zeroed }
    {
        var pm = Slice.as_mut(inout pt60.bytes)
        fill_hex(
            inout pm,
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        )
    }
    var aad20 = Buf20.{ ..zeroed }
    {
        var am = Slice.as_mut(inout aad20.bytes)
        fill_hex(inout am, "feedfacedeadbeeffeedfacedeadbeefabaddad2")
    }

    // AES-192-GCM NIST SP 800-38D Test Cases 7, 9, and 10.
    let (c7, t7) = aes_gcm.seal_192(k_z24.bytes, iv_z12.bytes, "", "") catch |e| {
        match e {
            .AuthFailed => assert(false),
            .InputTooLong => assert(false),
            .InvalidIv => assert(false),
        }
        (Vec.[u8].new(), (Tag16.{ ..zeroed }).bytes)
    }
    assert(Vec.is_empty(c7))
    assert_hex_eq(Slice.as_view(t7), "cd33b28ac773f74ba00ed1f312572435")

    let (c9, t9) = aes_gcm.seal_192(k_fe24.bytes, iv_ca12.bytes, "", Slice.as_view(pt64.bytes)) catch |e| {
        match e {
            .AuthFailed => assert(false),
            .InputTooLong => assert(false),
            .InvalidIv => assert(false),
        }
        (Vec.[u8].new(), (Tag16.{ ..zeroed }).bytes)
    }
    assert_hex_eq(
        Vec.as_slice(c9),
        "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710acade256",
    )
    assert_hex_eq(Slice.as_view(t9), "9924a7c8587336bfb118024db8674a14")

    // In-place seal and open for AES-128, AES-192, and AES-256.
    var b128 = pt60
    {
        var m128 = Slice.as_mut(inout b128.bytes)
        let tag128 = aes_gcm.seal_128_in_place(k_fe16.bytes, iv_ca12.bytes, Slice.as_view(aad20.bytes), inout m128) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
                .InvalidIv => assert(false),
            }
            (Tag16.{ ..zeroed }).bytes
        }
        assert_hex_eq(Slice.as_view(tag128), "5bc94fbc3221a5db94fae95ae7121a47")
        aes_gcm.open_128_in_place(k_fe16.bytes, iv_ca12.bytes, Slice.as_view(aad20.bytes), inout m128, tag128) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
                .InvalidIv => assert(false),
            }
        }
    }
    assert(ct.eq_bytes(Slice.as_view(b128.bytes), Slice.as_view(pt60.bytes)))

    var b192 = pt60
    {
        var m192 = Slice.as_mut(inout b192.bytes)
        let tag192 = aes_gcm.seal_192_in_place(k_fe24.bytes, iv_ca12.bytes, Slice.as_view(aad20.bytes), inout m192) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
                .InvalidIv => assert(false),
            }
            (Tag16.{ ..zeroed }).bytes
        }
        assert_hex_eq(Slice.as_view(tag192), "2519498e80f1478f37ba55bd6d27618c")
        aes_gcm.open_192_in_place(k_fe24.bytes, iv_ca12.bytes, Slice.as_view(aad20.bytes), inout m192, tag192) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
                .InvalidIv => assert(false),
            }
        }
    }
    assert(ct.eq_bytes(Slice.as_view(b192.bytes), Slice.as_view(pt60.bytes)))

    var b256 = pt60
    {
        var m256 = Slice.as_mut(inout b256.bytes)
        let tag256 = aes_gcm.seal_256_in_place(k_fe32.bytes, iv_ca12.bytes, Slice.as_view(aad20.bytes), inout m256) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
                .InvalidIv => assert(false),
            }
            (Tag16.{ ..zeroed }).bytes
        }
        assert_hex_eq(Slice.as_view(tag256), "76fc6ece0f4e1768cddf8853bb2d551b")
        aes_gcm.open_256_in_place(k_fe32.bytes, iv_ca12.bytes, Slice.as_view(aad20.bytes), inout m256, tag256) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
                .InvalidIv => assert(false),
            }
        }
    }
    assert(ct.eq_bytes(Slice.as_view(b256.bytes), Slice.as_view(pt60.bytes)))

    // ChaCha20-Poly1305 seal_in_place and XChaCha20-Poly1305 in-place round-trips.
    var ck = Key32.{ ..zeroed }
    {
        var ckm = Slice.as_mut(inout ck.bytes)
        fill_hex(inout ckm, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    }
    var cn = Nonce12.{ ..zeroed }
    {
        var cnm = Slice.as_mut(inout cn.bytes)
        fill_hex(inout cnm, "070000004041424344454647")
    }
    var caad = Nonce12.{ ..zeroed }
    {
        var cam = Slice.as_mut(inout caad.bytes)
        fill_hex(inout cam, "50515253c0c1c2c3c4c5c6c7")
    }
    let pt: Str = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    var cbuf = Vec.[u8].with_capacity(Slice.len(pt))
    Vec.extend_from_slice(inout cbuf, pt)
    {
        var cm = Vec.as_mut_slice(inout cbuf)
        let ctag = chacha20.seal_in_place(ck.bytes, cn.bytes, Slice.as_view(caad.bytes), inout cm) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
            }
            (Tag16.{ ..zeroed }).bytes
        }
        assert_hex_eq(Slice.as_view(ctag), "1ae10b594f09e26a7e902ecbd0600691")
        chacha20.open_in_place(ck.bytes, cn.bytes, Slice.as_view(caad.bytes), inout cm, ctag) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
            }
        }
    }
    assert(Vec.as_slice(cbuf) == pt)

    var xn = Nonce24.{ ..zeroed }
    {
        var xnm = Slice.as_mut(inout xn.bytes)
        fill_hex(inout xnm, "404142434445464748494a4b4c4d4e4f5051525354555657")
    }
    var xbuf = Vec.[u8].with_capacity(Slice.len(pt))
    Vec.extend_from_slice(inout xbuf, pt)
    {
        var xm = Vec.as_mut_slice(inout xbuf)
        let xtag = chacha20.xchacha20_seal_in_place(ck.bytes, xn.bytes, Slice.as_view(caad.bytes), inout xm) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
            }
            (Tag16.{ ..zeroed }).bytes
        }
        assert_hex_eq(Slice.as_view(xtag), "c0875924c1c7987947deafd8780acf49")
        chacha20.xchacha20_open_in_place(ck.bytes, xn.bytes, Slice.as_view(caad.bytes), inout xm, xtag) catch |e| {
            match e {
                .AuthFailed => assert(false),
                .InputTooLong => assert(false),
            }
        }
    }
    assert(Vec.as_slice(xbuf) == pt)

    // Streaming Poly1305 RFC 8439 Section 2.5.2 across 1-byte, 7-byte, and 16-byte chunks.
    var pk = Key32.{ ..zeroed }
    {
        var pkm = Slice.as_mut(inout pk.bytes)
        fill_hex(inout pkm, "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    }
    let pmsg: Str = "Cryptographic Forum Research Group"
    let plen = Slice.len(pmsg)
    let chunks: [usize; 3] = [1usize, 7usize, 16usize]
    for ci in 0usize..3usize {
        let step = chunks[ci]
        var pst = chacha20.Poly1305.new(pk.bytes)
        var off: usize = 0usize
        loop {
            if off >= plen {
                break
            }
            let end = if (off + step) < plen { off + step } else { plen }
            chacha20.Poly1305.update(inout pst, Slice.sub(pmsg, off, end))
            off = end
        }
        let ptag = chacha20.Poly1305.finish(inout pst)
        assert_hex_eq(Slice.as_view(ptag), "a8061dc1305136c6c22b8baf0c0127a9")
        let zero_tag = (Tag16.{ ..zeroed }).bytes
        assert(!chacha20.Poly1305.verify(inout pst, Slice.as_view(zero_tag)))
    }
    var pz = chacha20.Poly1305.new(pk.bytes)
    chacha20.Poly1305.zeroize(inout pz)
    let zero_tag_z = (Tag16.{ ..zeroed }).bytes
    assert(!chacha20.Poly1305.verify(inout pz, Slice.as_view(zero_tag_z)))
}

fn verify_cross_thread_channels() needs Alloc, Threads {
    // Unbounded MPMC across OS threads using Arc and Thread.spawn.
    let uch = arc.Arc.[channel.Channel[i64]].new(channel.unbounded.[i64]())
    let sum = arc.Arc.[Atomic[i64]].new(Atomic.[i64].new(0i64))
    let uch_p = arc.Arc.clone(in uch)
    let prod = Thread.spawn(own || -> i64 needs Alloc {
        for i in 1i64..61i64 {
            arc.Arc.with_ref_alloc.[()](in uch_p, |in c| needs Alloc {
                channel.Channel.[i64].send(in c, i) catch |e| {
                    match e {
                        .Full => assert(false),
                        .Closed => assert(false),
                    }
                }
            })
        }
        arc.Arc.with_ref.[()](in uch_p, |in c| {
            channel.Channel.[i64].close(in c)
        })
        1i64
    })
    let uch_c1 = arc.Arc.clone(in uch)
    let sum_c1 = arc.Arc.clone(in sum)
    let c1 = Thread.spawn(own || -> i64 needs Alloc {
        loop {
            let item = arc.Arc.with_ref_alloc.[Option[i64]](in uch_c1, |in c| needs Alloc {
                channel.Channel.[i64].recv(in c)
            })
            match item {
                .Some(v) => {
                    let _ = arc.Arc.with_ref.[i64](in sum_c1, |in a| Atomic.fetch_add(in a, v, .acq_rel))
                }
                .None => {
                    break
                }
            }
        }
        1i64
    })
    let uch_c2 = arc.Arc.clone(in uch)
    let sum_c2 = arc.Arc.clone(in sum)
    let c2 = Thread.spawn(own || -> i64 needs Alloc {
        loop {
            let item = arc.Arc.with_ref_alloc.[Option[i64]](in uch_c2, |in c| needs Alloc {
                channel.Channel.[i64].recv(in c)
            })
            match item {
                .Some(v) => {
                    let _ = arc.Arc.with_ref.[i64](in sum_c2, |in a| Atomic.fetch_add(in a, v, .acq_rel))
                }
                .None => {
                    break
                }
            }
        }
        1i64
    })
    let _ = JoinHandle.join(move prod)
    let _ = JoinHandle.join(move c1)
    let _ = JoinHandle.join(move c2)
    let total = arc.Arc.with_ref.[i64](in sum, |in a| Atomic.load(in a, .seq_cst))
    assert(total == 1830i64)

    // Blocking futex Oneshot across OS threads.
    let os = arc.Arc.[channel.Oneshot[String]].new(channel.oneshot.[String]())
    let waiter_started = arc.Arc.[Atomic[u32]].new(Atomic.[u32].new(0u32))
    let os_w = arc.Arc.clone(in os)
    let ws_w = arc.Arc.clone(in waiter_started)
    let waiter = Thread.spawn(own || -> i64 needs Alloc {
        arc.Arc.with_ref.[()](in ws_w, |in a| {
            Atomic.store(in a, 1u32, .seq_cst)
        })
        let ok = arc.Arc.with_ref_alloc.[i64](in os_w, |in o| needs Alloc {
            let val = channel.Oneshot.[String].recv(in o) catch |e| {
                match e {
                    .Closed => assert(false),
                    .Empty => assert(false),
                    .AlreadySent => assert(false),
                }
                String.new()
            }
            if String.as_str(val) == "cross-thread-oneshot" { 1i64 } else { 0i64 }
        })
        ok
    })
    loop {
        if arc.Arc.with_ref.[u32](in waiter_started, |in a| Atomic.load(in a, .seq_cst)) != 0u32 {
            break
        }
        futex.yield_now()
    }
    arc.Arc.with_ref_alloc.[()](in os, |in o| needs Alloc {
        channel.Oneshot.[String].send(in o, String.from_str("cross-thread-oneshot")) catch |e| {
            match e {
                .Closed => assert(false),
                .Empty => assert(false),
                .AlreadySent => assert(false),
            }
        }
    })
    assert(JoinHandle.join(move waiter) == 1i64)
}

fn main() -> i32 needs Alloc, Threads {
    var ta = mem.TestingAllocator.with_capacity(1048576usize, 8192usize)
    with Alloc = ta {
        verify_sync_single_thread_allocs()
        verify_collections_spec()
        verify_cli_spec()
        verify_uuid_spec()
        verify_aead_and_poly1305_spec()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |e| {
        match e {
            .OutOfMemory => assert(false),
            .InvalidSize => assert(false),
            .InvalidAlign => assert(false),
            .InvalidPointer => assert(false),
            .DoubleFree => assert(false),
            .SizeMismatch => assert(false),
            .AlignMismatch => assert(false),
            .TooLarge => assert(false),
            .OutOfBounds => assert(false),
            .LeakedMemory => assert(false),
        }
    })

    verify_cross_thread_channels()
    io.println("spec sync collections cli aead ok")
    0
}
)stria";

TEST(StdSpecSyncCollectionsCliAeadTest, BootstrapChecksAllNineModulesAcrossSevenTargets)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    for (const char* mod : kSpecModules) {
        for (const char* triple : kSevenTargets) {
            SCOPED_TRACE(std::string(mod) + " @ " + triple);
            const ProcResult res = runCommand({
                STRIA_BOOTSTRAP_BIN_PATH,
                "check",
                "--no-cache",
                "--json",
                "--target",
                triple,
                (stdDir / mod).string(),
            });
            EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
            EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
            EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << res.stdoutText;
            EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << res.stdoutText;
        }
    }
}

TEST(StdSpecSyncCollectionsCliAeadTest, CombinedProgramRunsCleanlyUnderBootstrapC11)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_scca_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedProgram));

    const auto cPath = guard.path() / "combined.c";
    const ProcResult emitRes =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunStrictC11Threaded(cPath, guard.path(), "boot_scca");
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdSpecSyncCollectionsCliAeadTest, SelfHostChecksSevenTargetsAndRunsC11AndNativeElf64)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_scca_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const char* mod : kSpecModules) {
        for (const char* triple : kSevenTargets) {
            SCOPED_TRACE(std::string("selfhost ") + mod + " @ " + triple);
            const ProcResult res = runCommand({
                selfHost->native.string(),
                "check",
                "--no-cache",
                "--json",
                "--target",
                triple,
                (stdDir / mod).string(),
            });
            EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
            EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
            EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << res.stdoutText;
            EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << res.stdoutText;
        }
    }

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedProgram));
    const auto shCPath = guard.path() / "selfhost_scca.c";
    const ProcResult shEmit =
        runCommand({selfHost->native.string(), "emit-c", mainPath.string(), "-o", shCPath.string()});
    ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;

    compileAndRunStrictC11Threaded(shCPath, guard.path(), "sh_scca");

    const auto nativeBin = guard.path() / "selfhost_scca_native";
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
    EXPECT_EQ(runNative.stdoutText, "spec sync collections cli aead ok\n");
}
#endif

} // namespace StdSpecSyncCollectionsCliAeadDetail
