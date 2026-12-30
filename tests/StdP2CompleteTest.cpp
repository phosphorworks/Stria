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

namespace StdP2CompleteDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

constexpr const char* kP2Modules[] = {
    "mem.stria",
    "core.stria",
    "sync/cache_padded.stria",
    "sync/spsc.stria",
    "sync/channel.stria",
    "sync.stria",
    "collections/lru.stria",
    "collections.stria",
    "text/tabwriter.stria",
    "cli/parser.stria",
    "fs/glob.stria",
    "fs.stria",
    "time/timer.stria",
    "encoding/cbor.stria",
    "encoding/msgpack.stria",
    "testing/sim_net.stria",
};

constexpr const char* kSevenTargets[] = {
    "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
    "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
};

struct InlineModSpec
{
    const char* relPath;
    const char* filterPrefix;
};

constexpr InlineModSpec kNewP2InlineModules[] = {
    {"sync/cache_padded.stria", "std/sync/cache_padded::"},
    {"collections/lru.stria", "std/collections/lru::"},
    {"text/tabwriter.stria", "std/text/tabwriter::"},
    {"fs/glob.stria", "std/fs/glob::"},
    {"time/timer.stria", "std/time/timer::"},
    {"encoding/cbor.stria", "std/encoding/cbor::"},
    {"encoding/msgpack.stria", "std/encoding/msgpack::"},
    {"testing/sim_net.stria", "std/testing/sim_net::"},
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
            compilers[i], "-std=c11", "-Wall",      "-Wextra",
            "-Wpedantic", "-Werror",  "-Wno-psabi", StriaSelfHost::kSanitizerAwareOptFlag,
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
        EXPECT_EQ(runRes.stdoutText, "std p2 complete ok\n") << compilers[i];
    }
}

constexpr std::string_view kCombinedProgram = R"stria(
module main

import std/cli/parser as parser
import std/collections/lru as lru
import std/core as core
import std/encoding/cbor as cbor
import std/encoding/msgpack as msgpack
import std/fs/glob as glob
import std/fs/vfs as fsvfs
import std/io/stream as stream
import std/mem as mem
import std/sync as sync
import std/sync/arc as arc
import std/sync/cache_padded as cache_padded
import std/sync/channel as channel
import std/sync/spsc as spsc
import std/testing/layers as layers
import std/testing/sim_net as sim_net
import std/text/str as tstr
import std/text/tabwriter as tabwriter
import std/time/duration as duration
import std/time/timer as timer

@flat
struct PairU32 {
    lo: u32,
    hi: u32,
}

@flat
struct ScratchBytes8 {
    data: [u8; 8],
}

struct TwoPaddedAtomics {
    prod: cache_padded.CachePadded[Atomic[u64]],
    cons: cache_padded.CachePadded[Atomic[u64]],
}

static_assert(align_of.[cache_padded.CachePadded[u64]]() == 128usize)
static_assert(size_of.[cache_padded.CachePadded[u64]]() == 128usize)
static_assert(offset_of.[TwoPaddedAtomics, cons]() >= 128usize)

fn hex_nibble(ch: u8) -> u8 {
    if (ch >= '0') and (ch <= '9') {
        return ch - '0'
    }
    if (ch >= 'a') and (ch <= 'f') {
        return (ch - 'a') + 10u8
    }
    (ch - 'A') + 10u8
}

fn decode_hex_vec(src_hex: Str) -> Vec[u8] needs Alloc {
    let n = Slice.len(src_hex) / 2usize
    var out = Vec.[u8].with_capacity(n)
    for i in 0usize..n {
        let hi = hex_nibble(src_hex[i * 2usize])
        let lo = hex_nibble(src_hex[(i * 2usize) + 1usize])
        Vec.push(inout out, u8.trunc((u32.from(hi) << 4u32) | u32.from(lo)))
    }
    move out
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

fn verify_mem_and_result() needs Alloc {
    // 1. mem.as_bytes / from_bytes / write_as_bytes / read_from_bytes / endian helpers.
    let p = PairU32.{ lo: 0x12345678u32, hi: 0x9ABCDEF0u32 }
    let raw = mem.as_bytes.[PairU32, 8](p)
    let p2 = mem.from_bytes.[PairU32, 8](raw)
    assert((p2.lo == p.lo) and (p2.hi == p.hi))
    var scratch = ScratchBytes8.{ ..zeroed }
    var sm = Slice.as_mut(inout scratch.data)
    assert(mem.write_as_bytes.[PairU32, 8](inout sm, p))
    match mem.read_from_bytes.[PairU32, 8](Slice.as_view(scratch.data)) {
        .Some(v) => assert((v.lo == p.lo) and (v.hi == p.hi)),
        .None => assert(false),
    }
    assert(mem.from_bytes_u64_be(mem.to_bytes_u64_be(0x0102030405060708u64)) == 0x0102030405060708u64)
    assert(mem.from_bytes_i64_le(mem.to_bytes_i64_le(-9876543210i64)) == -9876543210i64)
    assert(bitcast.[u64](mem.from_bytes_f64_be(mem.to_bytes_f64_be(2.718281828))) == bitcast.[u64](2.718281828))

    // 2. core.Result[T, E] combinators, affine storage in Vec & Channel, and into_fails.
    assert(core.Result.is_ok(core.Result.[i32, i32].ok(7)))
    assert(core.Result.is_err(core.Result.[i32, i32].from_err(-3)))
    assert(core.Result.equals(core.Result.[String, i32].ok(String.from_str("abc")), core.Result.[String, i32].Ok(String.from_str("abc"))))
    let mapped = core.Result.map.[String](core.Result.[String, i32].ok(String.from_str("hi")), |move s| {
        var o = move s
        String.push_str(inout o, "!")
        move o
    })
    let chained = core.Result.and_then.[String](move mapped, |move s| {
        var o = move s
        String.push_str(inout o, "ok")
        core.Result.[String, i32].ok(move o)
    })
    let fin = core.Result.expect(move chained, "must be ok")
    assert(String.as_str(fin) == "hi!ok")

    let ch = channel.unbounded.[core.Result[String, i32]]()
    let _ = (channel.Channel.send(in ch, core.Result.[String, i32].ok(String.from_str("chan-ok"))) catch |_| assert(false))
    let _ = (channel.Channel.send(in ch, core.Result.[String, i32].Err(503)) catch |_| assert(false))
    let r1 = channel.Channel.try_recv(in ch) catch |_| {
        assert(false)
        core.Result.[String, i32].Err(0)
    }
    let s1 = core.Result.into_fails(move r1) catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(s1) == "chan-ok")
    let r2 = channel.Channel.try_recv(in ch) catch |_| {
        assert(false)
        core.Result.[String, i32].Err(0)
    }
    var got_err = 0
    let _ = (core.Result.into_fails(move r2) catch |code| {
        got_err = code
        String.new()
    })
    assert(got_err == 503)
    channel.Channel.close(in ch)
}

fn verify_cache_padded_spsc_and_lru() needs Alloc {
    // CachePadded + SpscRing dogfood.
    var cp = cache_padded.CachePadded.[String].new(String.from_str("cache"))
    cache_padded.CachePadded.get_mut.[()](inout cp, |inout s| {
        String.push_str(inout s, "-line")
    })
    let prev = cache_padded.CachePadded.replace(inout cp, String.from_str("replaced"))
    assert(String.as_str(prev) == "cache-line")
    let inner = cache_padded.CachePadded.into_inner(move cp)
    assert(String.as_str(inner) == "replaced")

    let (prod_init, cons_init) = spsc.channel.[u64](8usize)
    var prod = move prod_init
    var cons = move cons_init
    for i in 1u64..9u64 {
        assert(spsc.SpscProducer.try_push(inout prod, i * 10u64))
    }
    assert(spsc.SpscProducer.is_full(in prod))
    for i in 1u64..9u64 {
        match spsc.SpscConsumer.try_pop(inout cons) {
            .Some(v) => assert(v == (i * 10u64)),
            .None => assert(false),
        }
    }
    spsc.SpscProducer.close(move prod)
    assert(spsc.SpscConsumer.is_abandoned(in cons))

    // LruCache[String, String] affine O(1) operations.
    var lc = lru.LruCache.[String, String].with_seed(3usize, 777u64)
    match lru.LruCache.put(inout lc, String.from_str("k1"), String.from_str("v1")) { .Inserted => {}, _ => assert(false) }
    match lru.LruCache.put(inout lc, String.from_str("k2"), String.from_str("v2")) { .Inserted => {}, _ => assert(false) }
    match lru.LruCache.put(inout lc, String.from_str("k3"), String.from_str("v3")) { .Inserted => {}, _ => assert(false) }
    // Peek k1 does NOT promote. Calling get_with on k1 promotes k1 so k2 becomes LRU.
    match lru.LruCache.peek_with.[bool](in lc, in String.from_str("k1"), |in v| String.as_str(v) == "v1") {
        .Some(ok) => assert(ok),
        .None => assert(false),
    }
    match lru.LruCache.get_with.[bool](inout lc, in String.from_str("k1"), |in v| String.as_str(v) == "v1") {
        .Some(ok) => assert(ok),
        .None => assert(false),
    }
    match lru.LruCache.put(inout lc, String.from_str("k4"), String.from_str("v4")) {
        .Evicted(ek, ev) => assert((String.as_str(ek) == "k2") and (String.as_str(ev) == "v2")),
        _ => assert(false),
    }
    let shrunk = lru.LruCache.resize(inout lc, 1usize)
    assert(Vec.len(shrunk) == 2usize)
    assert(lru.LruCache.len(in lc) == 1usize)
    lru.LruCache.clear(inout lc)
    assert(lru.LruCache.is_empty(in lc))
}

fn verify_tabwriter_cli_and_glob() needs Alloc {
    // 1. TabWriter full flags + Unicode width + flush_to_writer.
    var tw = tabwriter.TabWriter.new(0usize, 4usize, 2usize, ' ', tabwriter.ALIGN_RIGHT | tabwriter.DEBUG)
    tabwriter.TabWriter.write_str(inout tw, "1\t20\n300\t4\n")
    let out = tabwriter.TabWriter.flush_to_string(inout tw)
    assert(String.as_str(out) == "    1|20\n  300|4\n")

    var tw_html = tabwriter.TabWriter.new(0usize, 0usize, 1usize, ' ', tabwriter.FILTER_HTML)
    tabwriter.TabWriter.write_str(inout tw_html, "<em>a&lt;b</em>\t1\n1234\t2\n")
    var cur = stream.Cursor.new()
    let _ = (tabwriter.TabWriter.flush_to_writer.[stream.Cursor](inout tw_html, inout cur) catch |_| {
        assert(false)
    })
    assert(stream.Cursor.as_str(in cur) == "<em>a&lt;b</em>  1\n1234 2\n")

    // CLI parser dogfooding TabWriter in format_help.
    var spec = parser.Spec.new("demo", "TabWriter-aligned CLI")
    parser.Spec.add_flag(inout spec, "verbose", 'v', "Verbose output")
    parser.Spec.add_option(inout spec, "output-path", 'o', "FILE", "", false, "Output file")
    parser.Spec.add_subcommand(inout spec, "build", "Build target")
    parser.Spec.add_subcommand(inout spec, "check", "Check types")
    let help = parser.Spec.format_help(in spec)
    assert(tstr.contains(String.as_str(help), "-v, --verbose"))
    assert(tstr.contains(String.as_str(help), "-o, --output-path <FILE>"))
    assert(tstr.contains(String.as_str(help), "  build  Build target"))

    // 2. Glob patterns + MemFs directory globbing via Fs capability.
    assert(glob.matches("src/{foo,{bar,baz}}/[[:alpha:]][0-9].{stria,cpp}", "src/bar/x7.stria") catch |_| false)
    assert(!(glob.matches_with("**/*.stria", "src/.hidden/a.stria", glob.MatchOptions.unix()) catch |_| true))
    assert(glob.matches_with("**/*.stria", "src/sub/a.stria", glob.MatchOptions.unix()) catch |_| false)

    let mfs = WeakLock.[layers.MemFs].new(layers.MemFs.new())
    let found = layers.with_mem_fs(in mfs, || {
        let _ = (fsvfs.Fs.mkdir_all("/proj/src/sub") catch |_| assert(false))
        let _ = (fsvfs.Fs.mkdir_all("/proj/.git") catch |_| assert(false))
        let _ = (fsvfs.Fs.write_file("/proj/src/main.stria", "a") catch |_| assert(false))
        let _ = (fsvfs.Fs.write_file("/proj/src/sub/lib.stria", "b") catch |_| assert(false))
        let _ = (fsvfs.Fs.write_file("/proj/src/sub/notes.txt", "c") catch |_| assert(false))
        let _ = (fsvfs.Fs.write_file("/proj/.git/ignore.stria", "d") catch |_| assert(false))
        let r_unix = glob.glob_in_with("/proj", "**/*.stria", glob.MatchOptions.unix()) catch |_| {
            assert(false)
            Vec.[String].new()
        }
        assert(Vec.len(r_unix) == 2usize)
        assert(String.as_str(r_unix[0usize]) == "src/main.stria")
        assert(String.as_str(r_unix[1usize]) == "src/sub/lib.stria")

        let r_abs = glob.glob("/proj/src/**/*.{stria,txt}") catch |_| {
            assert(false)
            Vec.[String].new()
        }
        move r_abs
    })
    assert(Vec.len(found) == 3usize)
    assert(String.as_str(found[0usize]) == "/proj/src/main.stria")
    assert(String.as_str(found[1usize]) == "/proj/src/sub/lib.stria")
    assert(String.as_str(found[2usize]) == "/proj/src/sub/notes.txt")
}

fn verify_timer_and_ticker() needs Alloc {
    var clk = layers.FakeClock.new(10000i64)
    var t = timer.Timer.from_now(u64.trunc(layers.FakeClock.now_ns(in clk)), duration.Duration.from_nanos(500u64))
    assert(!timer.Timer.is_expired_at(in t, u64.trunc(layers.FakeClock.now_ns(in clk))))
    layers.FakeClock.advance_ns(inout clk, 500i64)
    assert(timer.Timer.is_expired_at(in t, u64.trunc(layers.FakeClock.now_ns(in clk))))

    // Burst, Delay, and Skip under FakeClock.
    var tb = timer.Ticker.with_behavior_at(1000u64, duration.Duration.from_nanos(100u64), timer.MissedTickBehavior.Burst)
    match timer.Ticker.try_tick_at(inout tb, 1350u64) { .Some(v) => assert(v == 1100u64), .None => assert(false) }
    match timer.Ticker.try_tick_at(inout tb, 1350u64) { .Some(v) => assert(v == 1200u64), .None => assert(false) }
    assert(timer.Ticker.next_tick_at(in tb) == 1300u64)

    var td = timer.Ticker.with_behavior_at(1000u64, duration.Duration.from_nanos(100u64), timer.MissedTickBehavior.Delay)
    match timer.Ticker.try_tick_at(inout td, 1350u64) { .Some(v) => assert(v == 1100u64), .None => assert(false) }
    assert(timer.Ticker.next_tick_at(in td) == 1450u64)

    var ts = timer.Ticker.with_behavior_at(1000u64, duration.Duration.from_nanos(100u64), timer.MissedTickBehavior.Skip)
    match timer.Ticker.try_tick_at(inout ts, 1350u64) { .Some(v) => assert(v == 1100u64), .None => assert(false) }
    assert(timer.Ticker.next_tick_at(in ts) == 1400u64)

    with Clock = Clock.{ now_ns: par || 9000u64 } {
        let ct = timer.Timer.new(duration.Duration.from_nanos(250u64))
        assert(timer.Timer.deadline_ns(in ct) == 9250u64)
        assert(duration.Duration.as_nanos(timer.Timer.remaining(in ct)) == 250u64)
    }
}

fn verify_cbor_appendix_a_and_msgpack() needs Alloc {
    // RFC 8949 Appendix A golden byte vectors.
    // 1. Floats: 0.0 -> f90000, -0.0 -> f98000, 1.0 -> f93c00, 1.1 -> fb3ff199999999999a,
    //    1.5 -> f93e00, 65504.0 -> f97bff, 100000.0 -> fa47c35000, 5.960464477539063e-8 -> f90001,
    //    -4.0 -> f9c400, Infinity -> f97c00, NaN -> f97e00, -Infinity -> f9fc00.
    let f_vecs: [(f64, Str); 11] = [
        (0.0, "f90000"),
        (bitcast.[f64](0x8000000000000000u64), "f98000"),
        (1.0, "f93c00"),
        (1.1, "fb3ff199999999999a"),
        (1.5, "f93e00"),
        (65504.0, "f97bff"),
        (100000.0, "fa47c35000"),
        (5.9604644775390625e-8, "f90001"),
        (-4.0, "f9c400"),
        (bitcast.[f64](0x7FF0000000000000u64), "f97c00"),
        (bitcast.[f64](0xFFF0000000000000u64), "f9fc00"),
    ]
    for i in 0usize..11usize {
        let (fv, hex) = f_vecs[i]
        var e = cbor.Encoder.canonical()
        cbor.Encoder.write_f64(inout e, fv)
        assert_hex_eq(cbor.Encoder.as_slice(in e), hex)
        let raw = decode_hex_vec(hex)
        let dv = cbor.decode_with_options(Vec.as_slice(raw), cbor.DecodeOptions.canonical()) catch |_| {
            assert(false)
            cbor.CborValue.new()
        }
        match cbor.CborValue.as_f64(in dv, cbor.CborValue.root(in dv)) {
            .Some(got_f) => assert(bitcast.[u64](got_f) == bitcast.[u64](fv)),
            .None => assert(false),
        }
    }
    // Canonical NaN encodes to f97e00.
    var e_nan = cbor.Encoder.canonical()
    cbor.Encoder.write_f64(inout e_nan, bitcast.[f64](0x7FF8000000000001u64))
    assert_hex_eq(cbor.Encoder.as_slice(in e_nan), "f97e00")

    // Tag 0 RFC 3339 string + indefinite array + indefinite map.
    let tag_vec = decode_hex_vec("c074323031332d30332d32315432303a30343a30305a")
    let tag_doc = cbor.decode(Vec.as_slice(tag_vec)) catch |_| {
        assert(false)
        return
    }
    match cbor.CborValue.as_tag(in tag_doc, cbor.CborValue.root(in tag_doc)) {
        .Some((tnum, child)) => {
            assert(tnum == 0u64)
            match cbor.CborValue.as_text(in tag_doc, child) {
                .Some(s) => assert(s == "2013-03-21T20:04:00Z"),
                .None => assert(false),
            }
        }
        .None => assert(false),
    }

    // Indefinite map `bf61610161629f0203ffff` -> {"a": 1, "b": [2, 3]}.
    let imap_vec = decode_hex_vec("bf61610161629f0203ffff")
    let imap_doc = cbor.decode(Vec.as_slice(imap_vec)) catch |_| {
        assert(false)
        return
    }
    let mr = cbor.CborValue.root(in imap_doc)
    assert(cbor.CborValue.map_len(in imap_doc, mr) == 2usize)
    match cbor.CborValue.map_get_text(in imap_doc, mr, "b") {
        .Some(arr_id) => assert(cbor.CborValue.array_len(in imap_doc, arr_id) == 2usize),
        .None => assert(false),
    }

    // Canonical map key ordering: keys [100, 10, -1, "aa", "z"] -> deterministic order [10, 100, -1, "z", "aa"].
    var cdoc = cbor.CborValue.new()
    let k100 = cbor.CborValue.add_uint(inout cdoc, 100u64)
    let k10 = cbor.CborValue.add_uint(inout cdoc, 10u64)
    let km1 = cbor.CborValue.add_i64(inout cdoc, -1i64)
    let kaa = cbor.CborValue.add_text(inout cdoc, "aa")
    let kz = cbor.CborValue.add_text(inout cdoc, "z")
    let vn = cbor.CborValue.add_null(inout cdoc)
    let ckeys: [cbor.NodeId; 5] = [k100, k10, km1, kaa, kz]
    let cvals: [cbor.NodeId; 5] = [vn, vn, vn, vn, vn]
    let cm = cbor.CborValue.add_map(inout cdoc, Slice.as_view(ckeys), Slice.as_view(cvals))
    cbor.CborValue.set_root(inout cdoc, cm)
    let cbytes = cbor.encode_canonical(in cdoc) catch |_| {
        assert(false)
        return
    }
    assert_hex_eq(Vec.as_slice(cbytes), "a50af61864f620f6617af6626161f6")

    // MessagePack spec test vectors: {"compact": true, "schema": 0} = 82 a7 636f6d70616374 c3 a6 736368656d61 00.
    var mdoc = msgpack.MsgPackValue.new()
    let mk1 = msgpack.MsgPackValue.add_str(inout mdoc, "compact")
    let mv1 = msgpack.MsgPackValue.add_bool(inout mdoc, true)
    let mk2 = msgpack.MsgPackValue.add_str(inout mdoc, "schema")
    let mv2 = msgpack.MsgPackValue.add_uint(inout mdoc, 0u64)
    let mkeys: [msgpack.NodeId; 2] = [mk1, mk2]
    let mvals: [msgpack.NodeId; 2] = [mv1, mv2]
    let mroot = msgpack.MsgPackValue.add_map(inout mdoc, Slice.as_view(mkeys), Slice.as_view(mvals))
    msgpack.MsgPackValue.set_root(inout mdoc, mroot)
    let mp_bytes = msgpack.encode(in mdoc) catch |_| {
        assert(false)
        return
    }
    assert_hex_eq(Vec.as_slice(mp_bytes), "82a7636f6d70616374c3a6736368656d6100")

    // MessagePack Timestamp 32/64/96 exact wire format verification.
    var ts_enc = msgpack.Encoder.new()
    let _ = (msgpack.Encoder.write_timestamp(inout ts_enc, msgpack.Timestamp.{ secs: 0i64, nanos: 0u32 }) catch |_| assert(false))
    assert_hex_eq(msgpack.Encoder.as_slice(in ts_enc), "d6ff00000000")

    var ts_enc64 = msgpack.Encoder.new()
    let _ = (msgpack.Encoder.write_timestamp(inout ts_enc64, msgpack.Timestamp.{ secs: 1i64, nanos: 500u32 }) catch |_| assert(false))
    let ts_dec64 = msgpack.decode(msgpack.Encoder.as_slice(in ts_enc64)) catch |_| {
        assert(false)
        return
    }
    match msgpack.MsgPackValue.as_timestamp(in ts_dec64, msgpack.MsgPackValue.root(in ts_dec64)) {
        .Some(ts) => assert((ts.secs == 1i64) and (ts.nanos == 500u32)),
        .None => assert(false),
    }

    var ts_enc96 = msgpack.Encoder.new()
    let _ = (msgpack.Encoder.write_timestamp(inout ts_enc96, msgpack.Timestamp.{ secs: -1i64, nanos: 999999999u32 }) catch |_| assert(false))
    assert(Slice.len(msgpack.Encoder.as_slice(in ts_enc96)) == 15usize)
    let ts_dec96 = msgpack.decode(msgpack.Encoder.as_slice(in ts_enc96)) catch |_| {
        assert(false)
        return
    }
    match msgpack.MsgPackValue.as_timestamp(in ts_dec96, msgpack.MsgPackValue.root(in ts_dec96)) {
        .Some(ts) => assert((ts.secs == -1i64) and (ts.nanos == 999999999u32)),
        .None => assert(false),
    }
}

fn verify_sim_net() needs Alloc {
    var net = sim_net.SimNet.new(1337u64)
    let n1 = sim_net.SimNet.add_node(inout net, "client") catch |_| {
        assert(false)
        0u32
    }
    let n2 = sim_net.SimNet.add_node(inout net, "server") catch |_| {
        assert(false)
        0u32
    }
    let cfg = sim_net.LinkConfig.new(3000000u64, 500000u64, 300000u32, 200000u32, 6000000u64, 500000u64) catch |_| {
        assert(false)
        sim_net.LinkConfig.ideal()
    }
    let _ = (sim_net.SimNet.set_link(inout net, n1, n2, cfg) catch |_| assert(false))
    let (c, s) = sim_net.SimNet.connect(inout net, sim_net.SimAddr.new(n1, 100u16), sim_net.SimAddr.new(n2, 200u16)) catch |_| {
        assert(false)
        (0u32, 0u32)
    }
    let _ = (sim_net.SimNet.conn_send(inout net, c, "alpha-") catch |_| assert(false))
    let _ = (sim_net.SimNet.partition(inout net, n1, n2) catch |_| assert(false))
    let _ = (sim_net.SimNet.conn_send(inout net, c, "beta-") catch |_| assert(false))
    let _ = sim_net.SimNet.advance(inout net, 15000000u64)
    let _ = (sim_net.SimNet.heal(inout net, n1, n2) catch |_| assert(false))
    let _ = (sim_net.SimNet.conn_send(inout net, c, "gamma") catch |_| assert(false))
    let _ = sim_net.SimNet.advance_until_idle(inout net, 4000usize)
    let got = sim_net.SimNet.conn_recv(inout net, s) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(mem.eq_bytes(Vec.as_slice(got), "alpha-beta-gamma"))
    let st = sim_net.SimNet.stats(in net)
    assert((st.conn_messages_sent == 3u64) and (st.conn_messages_delivered == 3u64) and (st.packets_dropped >= 1u64))
}

fn verify_threaded_p2() needs Alloc, Threads {
    // 1. ThreadSafeAllocator across 2 OS threads.
    let shared_alloc = arc.Arc.[mem.ThreadSafeAllocator[mem.TestingAllocator]].new(
        mem.ThreadSafeAllocator.[mem.TestingAllocator].new(mem.TestingAllocator.with_capacity(131072usize, 2048usize)),
    )
    let a1 = arc.Arc.clone(in shared_alloc)
    let a2 = arc.Arc.clone(in shared_alloc)
    let t1 = Thread.spawn(own || -> i64 {
        arc.Arc.with_ref.[i64](in a1, |in tsa| {
            for _ in 0..25 {
                let b = mem.ThreadSafeAllocator.alloc_shared(in tsa, 64usize, 16usize) catch |_| {
                    assert(false)
                    mem.AllocBlock.empty()
                }
                let _ = (mem.ThreadSafeAllocator.write_bytes_shared(in tsa, b, 0usize, "t1-data") catch |_| assert(false))
                let _ = (mem.ThreadSafeAllocator.free_shared(in tsa, b) catch |_| assert(false))
            }
            1i64
        })
    })
    let t2 = Thread.spawn(own || -> i64 {
        arc.Arc.with_ref.[i64](in a2, |in tsa| {
            for _ in 0..25 {
                let b = mem.ThreadSafeAllocator.alloc_shared(in tsa, 48usize, 8usize) catch |_| {
                    assert(false)
                    mem.AllocBlock.empty()
                }
                let _ = (mem.ThreadSafeAllocator.write_bytes_shared(in tsa, b, 0usize, "t2-data") catch |_| assert(false))
                let _ = (mem.ThreadSafeAllocator.free_shared(in tsa, b) catch |_| assert(false))
            }
            1i64
        })
    })
    assert((JoinHandle.join(move t1) == 1i64) and (JoinHandle.join(move t2) == 1i64))
    let clean = arc.Arc.with_ref.[bool](in shared_alloc, |in tsa| {
        mem.ThreadSafeAllocator.with_backing.[bool](in tsa, |inout ta| !mem.TestingAllocator.has_leaks(in ta))
    })
    assert(clean)

    // 2. BroadcastChannel fan-out across OS threads + fair multi-channel Select.
    let (btx, brx1_init) = channel.broadcast.[i64](4usize)
    let brx2_init = channel.BroadcastSender.subscribe(in btx)
    let btx_prod = channel.BroadcastSender.clone_sender(in btx)
    assert(channel.BroadcastSender.receiver_count(in btx) == 2usize)

    var brx1 = move brx1_init
    var brx2 = move brx2_init
    let c1 = Thread.spawn(own || -> i64 {
        var sum: i64 = 0i64
        for _ in 0..4 {
            let v = channel.BroadcastReceiver.recv(inout brx1) catch |_| {
                assert(false)
                0i64
            }
            sum = sum + v
        }
        sum
    })
    let c2 = Thread.spawn(own || -> i64 {
        var sum: i64 = 0i64
        for _ in 0..4 {
            let v = channel.BroadcastReceiver.recv(inout brx2) catch |_| {
                assert(false)
                0i64
            }
            sum = sum + v
        }
        sum
    })
    for i in 1i64..5i64 {
        let _ = (channel.BroadcastSender.send(in btx_prod, i * 10i64) catch |_| {
            assert(false)
            0usize
        })
    }
    assert((JoinHandle.join(move c1) == 100i64) and (JoinHandle.join(move c2) == 100i64))

    // Fair round-robin Selector across bounded Channel and Oneshot.
    let ch1 = channel.Channel.[i64].bounded(2usize)
    let o1 = channel.oneshot.[i64]()
    let _ = (channel.Channel.try_send(in ch1, 11i64) catch |_| assert(false))
    let _ = (channel.Oneshot.send(in o1, 22i64) catch |_| assert(false))
    var sel = sync.Selector.new()
    var picked0: i64 = 0i64
    var picked1: i64 = 0i64
    let r0 = sync.Selector.select_try(inout sel, 2usize, |arm| {
        if arm == 0usize {
            var ok = true
            let v = channel.Channel.try_recv(in ch1) catch |_| {
                ok = false
                0i64
            }
            if ok {
                picked0 = v
                return sync.SelectStatus.Ready
            }
            return sync.SelectStatus.Pending
        }
        var ok = true
        let v = channel.Oneshot.try_recv(in o1) catch |_| {
            ok = false
            0i64
        }
        if ok {
            picked0 = v
            return sync.SelectStatus.Ready
        }
        sync.SelectStatus.Pending
    })
    let r1 = sync.Selector.select_try(inout sel, 2usize, |arm| {
        if arm == 0usize {
            var ok = true
            let v = channel.Channel.try_recv(in ch1) catch |_| {
                ok = false
                0i64
            }
            if ok {
                picked1 = v
                return sync.SelectStatus.Ready
            }
            return sync.SelectStatus.Pending
        }
        var ok = true
        let v = channel.Oneshot.try_recv(in o1) catch |_| {
            ok = false
            0i64
        }
        if ok {
            picked1 = v
            return sync.SelectStatus.Ready
        }
        sync.SelectStatus.Pending
    })
    assert(sync.SelectResult.eq(in r0, in sync.SelectResult.Ready(0usize)))
    assert(sync.SelectResult.eq(in r1, in sync.SelectResult.Ready(1usize)))
    assert((picked0 == 11i64) and (picked1 == 22i64))
}

fn main() -> i32 needs Alloc, Threads {
    var ta = mem.TestingAllocator.with_capacity(2097152usize, 16384usize)
    with Alloc = ta {
        verify_mem_and_result()
        verify_cache_padded_spsc_and_lru()
        verify_tabwriter_cli_and_glob()
        verify_timer_and_ticker()
        verify_cbor_appendix_a_and_msgpack()
        verify_sim_net()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| assert(false))

    verify_threaded_p2()
    io.println("std p2 complete ok")
    0
}
)stria";

TEST(StdP2CompleteTest, BootstrapChecksAllP2ModulesAcrossSevenTargets)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    for (const char* mod : kP2Modules) {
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

TEST(StdP2CompleteTest, BootstrapInlineTestsPassForAllNewP2Modules)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    for (const auto& mod : kNewP2InlineModules) {
        SCOPED_TRACE(std::string("bootstrap inline ") + mod.relPath);
        const ProcResult res = runCommand({
            STRIA_BOOTSTRAP_BIN_PATH,
            "test",
            (stdDir / mod.relPath).string(),
            "--filter",
            mod.filterPrefix,
            "--no-tests=error",
        });
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    }
}

TEST(StdP2CompleteTest, CombinedProgramRunsCleanlyUnderBootstrapC11)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_p2_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedProgram));

    const auto cPath = guard.path() / "combined_p2.c";
    const ProcResult emitRes =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunStrictC11Threaded(cPath, guard.path(), "boot_p2");
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdP2CompleteTest, SelfHostChecksSevenTargetsAndRunsC11AndNativeElf64)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_p2_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const StriaTest::ScopedSetEnv setCache("XDG_CACHE_HOME", (guard.path() / "cache").string());
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    for (const char* mod : kP2Modules) {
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
    const auto shCPath = guard.path() / "selfhost_p2.c";
    const ProcResult shEmit =
        runCommand({selfHost->native.string(), "emit-c", mainPath.string(), "-o", shCPath.string()});
    ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;

    compileAndRunStrictC11Threaded(shCPath, guard.path(), "sh_p2");

    const auto nativeBin = guard.path() / "selfhost_p2_native";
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
    EXPECT_EQ(runNative.stdoutText, "std p2 complete ok\n");

    for (const auto& mod : kNewP2InlineModules) {
        SCOPED_TRACE(std::string("selfhost inline ") + mod.relPath);
        const ProcResult modRes =
            StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / mod.relPath, mod.filterPrefix);
        EXPECT_EQ(modRes.exitCode, 0) << "stdout:\n" << modRes.stdoutText << "\nstderr:\n" << modRes.stderrText;
        EXPECT_TRUE(modRes.stderrText.empty()) << modRes.stderrText;
        EXPECT_NE(modRes.stdoutText.find("test result: ok."), std::string::npos) << modRes.stdoutText;
    }
}
#endif

} // namespace StdP2CompleteDetail
