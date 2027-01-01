// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace StdLz4CsvMimeCivilDetail {

using StriaSelfHost::buildStandaloneProgram;
using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

std::vector<std::string> splitLines(std::string_view text)
{
    std::vector<std::string> lines;
    size_t start = 0;
    while (start < text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string_view::npos) {
            end = text.size();
        }
        std::string line(text.substr(start, end - start));
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        lines.push_back(std::move(line));
        start = end + 1;
    }
    return lines;
}

std::string bytesToHex(std::string_view bytes)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (unsigned char b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

void emitChunkedHexDecode(std::ostringstream& out, std::string_view varName, std::string_view hexStr)
{
    constexpr size_t kChunk = 2048;
    out << "    var " << varName << "_hex = String.with_capacity(" << hexStr.size() << "usize)\n";
    for (size_t off = 0; off < hexStr.size(); off += kChunk) {
        const size_t len = std::min(kChunk, hexStr.size() - off);
        out << "    String.push_str(inout " << varName << "_hex, \"" << hexStr.substr(off, len) << "\")\n";
    }
    out << "    let " << varName << " = hex.decode(String.as_str(" << varName << "_hex)) catch |_| Vec.[u8].new()\n";
}

constexpr const char* kTargetModules[] = {
    "compress/lz4.stria",
    "encoding/csv.stria",
    "http/mime.stria",
    "time/civil.stria",
};

constexpr const char* kAllSixTargetTriples[] = {
    "x86_64-linux-gnu", "x86_64-freebsd", "aarch64-macos", "x86_64-macos", "x86_64-windows-gnu", "wasm32-wasi",
};

constexpr std::string_view kCombinedProgram = R"stria(
module main

import std/compress as compress
import std/compress/lz4 as lz4
import std/encoding/bin as bin
import std/encoding/csv as csv
import std/http/mime as mime
import std/io/stream as stream
import std/mem as mem
import std/time/civil as civil
import std/time/duration as duration
import std/traits as traits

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

@flat
struct OutChunk29 {
    bytes: [u8; 29],
}

fn verify_lz4() needs Alloc {
    var corpus = Vec.[u8].with_capacity(8192usize)
    for i in 0usize..96usize {
        Vec.extend_from_slice(inout corpus, "{\"chunk\":\"terrain_mesh_42\",\"idx\":")
        Vec.push(inout corpus, u8.trunc(48usize + ((i / 10usize) % 10usize)))
        Vec.push(inout corpus, u8.trunc(48usize + (i % 10usize)))
        Vec.extend_from_slice(inout corpus, ",\"verts\":\"vvvvvvvvvvvvvvvv_alpha_beta_gamma\"}\n")
    }
    let cv = Vec.as_slice(corpus)

    // Raw block levels 0, 1, 2, 6, 9, 12.
    let b0 = lz4.compress_block_level(cv, 0u8)
    let b1 = lz4.compress_block_level(cv, 1u8)
    let b2 = lz4.compress_block_level(cv, 2u8)
    let b6 = lz4.compress_block_level(cv, 6u8)
    let b9 = lz4.compress_block_level(cv, 9u8)
    let b12 = lz4.compress_block_level(cv, 12u8)
    assert((Vec.len(b12) <= Vec.len(b1)) and (Vec.len(b1) < Vec.len(b0)))

    let d0 = lz4.decompress_block(Vec.as_slice(b0), 16384usize) catch |_| Vec.[u8].new()
    let d1 = lz4.decompress_block(Vec.as_slice(b1), 16384usize) catch |_| Vec.[u8].new()
    let d2 = lz4.decompress_block(Vec.as_slice(b2), 16384usize) catch |_| Vec.[u8].new()
    let d6 = lz4.decompress_block(Vec.as_slice(b6), 16384usize) catch |_| Vec.[u8].new()
    let d9 = lz4.decompress_block(Vec.as_slice(b9), 16384usize) catch |_| Vec.[u8].new()
    let d12 = lz4.decompress_block(Vec.as_slice(b12), 16384usize) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(d0), cv) and bytes_eq(Vec.as_slice(d1), cv))
    assert(bytes_eq(Vec.as_slice(d2), cv) and bytes_eq(Vec.as_slice(d6), cv))
    assert(bytes_eq(Vec.as_slice(d9), cv) and bytes_eq(Vec.as_slice(d12), cv))

    // Zero-alloc compress_block_into and decompress_block_into.
    var raw_dst = Vec.[u8].with_capacity(lz4.compress_block_bound(Slice.len(cv)))
    Vec.resize(inout raw_dst, lz4.compress_block_bound(Slice.len(cv)), 0u8)
    let clen = {
        var dm = Vec.as_mut_slice(inout raw_dst)
        lz4.compress_block_into(cv, inout dm) catch |_| {
            assert(false)
            0usize
        }
    }
    var dec_dst = Vec.[u8].with_capacity(Slice.len(cv))
    Vec.resize(inout dec_dst, Slice.len(cv), 0u8)
    let dlen = {
        var dm = Vec.as_mut_slice(inout dec_dst)
        lz4.decompress_block_into(Slice.sub(Vec.as_slice(raw_dst), 0usize, clen), inout dm) catch |_| {
            assert(false)
            0usize
        }
    }
    assert((dlen == Slice.len(cv)) and bytes_eq(Vec.as_slice(dec_dst), cv))

    // Prefix dictionary block compression and decompression.
    let dict = "{\"chunk\":\"terrain_mesh_42\",\"verts\":\"vvvvvvvvvvvvvvvv_alpha_beta_gamma\"}"
    let small_asset = "{\"chunk\":\"terrain_mesh_42\",\"idx\":77,\"verts\":\"vvvvvvvvvvvvvvvv_alpha_beta_gamma\"}\n"
    let c_nodict = lz4.compress_block_level(small_asset, 9u8)
    let c_dict = lz4.compress_block_with_dict(small_asset, dict, 9u8)
    assert(Vec.len(c_dict) < Vec.len(c_nodict))
    let d_dict = lz4.decompress_block_with_dict(Vec.as_slice(c_dict), dict, 1024usize) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(d_dict), small_asset))

    // Multi-block linked frame (> 64 KiB) with block checksum, content checksum, content size, and dict_id.
    var big = Vec.[u8].with_capacity(140000usize)
    for _ in 0usize..16usize {
        Vec.extend_from_slice(inout big, cv)
    }
    let bv = Vec.as_slice(big)
    let opts = lz4.Lz4FrameOptions.{
        level: 6u8,
        block_max_size: lz4.Lz4BlockSize.Max64KB,
        block_independence: false,
        block_checksum: true,
        content_checksum: true,
        content_size: Option.[u64].Some(u64.from(Slice.len(bv))),
        dict_id: Option.[u32].Some(0xCAFEBABEu32),
    }
    let frame = lz4.compress_frame_with_options(bv, opts) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let sk = lz4.encode_skippable_frame(3u8, "ASSET-META") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.len(sk) == 18usize)
    let f2 = compress.lz4_compress_frame("tail-frame")
    var stream_bytes = Vec.[u8].with_capacity(Vec.len(sk) + Vec.len(frame) + Vec.len(f2))
    Vec.extend_from_slice(inout stream_bytes, Vec.as_slice(sk))
    Vec.extend_from_slice(inout stream_bytes, Vec.as_slice(frame))
    Vec.extend_from_slice(inout stream_bytes, Vec.as_slice(f2))
    let dec_multi = compress.lz4_decompress_frame(Vec.as_slice(stream_bytes)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.len(dec_multi) == (Slice.len(bv) + 10usize))
    assert(bytes_eq(Slice.sub(Vec.as_slice(dec_multi), 0usize, Slice.len(bv)), bv))
    assert(bytes_eq(Slice.sub(Vec.as_slice(dec_multi), Slice.len(bv), Vec.len(dec_multi)), "tail-frame"))

    // Streaming Lz4FrameEncoder and Lz4FrameDecoder round-trip.
    var enc = lz4.Lz4FrameEncoder.[stream.Cursor].with_options(stream.Cursor.new(), opts) catch |_| {
        assert(false)
        lz4.Lz4FrameEncoder.[stream.Cursor].new(stream.Cursor.new())
    }
    let _ = (stream.write_all(inout enc, bv) catch |_| assert(false))
    let enc_cur = lz4.Lz4FrameEncoder.[stream.Cursor].finish(move enc) catch |_| stream.Cursor.new()
    var dec = lz4.Lz4FrameDecoder.[stream.Cursor].new(stream.Cursor.from_bytes(stream.Cursor.as_slice(in enc_cur)))
    var s_out = Vec.[u8].new()
    var ch = OutChunk29.{ ..zeroed }
    loop {
        var cm = Slice.as_mut(inout ch.bytes)
        let nr = lz4.Lz4FrameDecoder.[stream.Cursor].read(inout dec, inout cm) catch |_| {
            assert(false)
            0usize
        }
        if nr == 0usize {
            break
        }
        Vec.extend_from_slice(inout s_out, Slice.sub(Slice.as_view(ch.bytes), 0usize, nr))
    }
    assert(bytes_eq(Vec.as_slice(s_out), bv))
}

fn verify_csv() needs Alloc {
    let opts = csv.CsvOptions.with_strict_columns(
        csv.CsvOptions.with_trim_whitespace(
            csv.CsvOptions.with_comment(
                csv.CsvOptions.with_quote_style(csv.CsvOptions.unix(), csv.QuoteStyle.NonNumeric),
                Option.[u8].Some('#'),
            ),
            true,
        ),
        true,
    )
    let raw = "# sample table\n id , name , score \n 1 , \"Ada\nLovelace\" , 99.5 \n# skip me\n 2 , \"Bob \"\"B\"\"\" , -4 \n"
    let tbl = csv.parse_table_with(raw, opts) catch |_| {
        assert(false)
        csv.CsvTable.{ headers: Vec.[String].new(), rows: Vec.[Vec[String]].new() }
    }
    assert((csv.CsvTable.column_count(in tbl) == 3usize) and (csv.CsvTable.row_count(in tbl) == 2usize))
    match csv.CsvTable.get(in tbl, 0usize, "name") {
        .Some(v) => assert(v == "Ada\nLovelace"),
        .None => assert(false),
    }
    match csv.CsvTable.get(in tbl, 1usize, "score") {
        .Some(v) => assert(v == "-4"),
        .None => assert(false),
    }

    let always_opts = csv.CsvOptions.with_quote_style(csv.CsvOptions.unix(), csv.QuoteStyle.Always)
    let row_vals: [Str; 2] = ["42", "ok"]
    let always_line = csv.format_row_strs(Slice.as_view(row_vals), always_opts) catch |_| String.new()
    assert(String.as_str(always_line) == "\"42\",\"ok\"")

    var cw = csv.CsvWriter.[stream.Cursor].with_options(stream.Cursor.new(), opts) catch |_| {
        assert(false)
        csv.CsvWriter.[stream.Cursor].new(stream.Cursor.new())
    }
    let h_row: [Str; 3] = ["id", "note", "val"]
    let d_row: [Str; 3] = ["10", "multi\nline", "3.25"]
    csv.CsvWriter.[stream.Cursor].write_record(inout cw, Slice.as_view(h_row)) catch |_| assert(false)
    csv.CsvWriter.[stream.Cursor].write_record(inout cw, Slice.as_view(d_row)) catch |_| assert(false)
    let cur = csv.CsvWriter.[stream.Cursor].finish(move cw) catch |_| stream.Cursor.new()
    assert(stream.Cursor.as_str(in cur) == "\"id\",\"note\",\"val\"\n10,\"multi\nline\",3.25\n")

    var cr = csv.CsvReader.[stream.Cursor].with_options(
        stream.Cursor.from_bytes(stream.Cursor.as_slice(in cur)),
        csv.CsvOptions.with_strict_columns(csv.CsvOptions.unix(), true),
    ) catch |_| {
        assert(false)
        csv.CsvReader.[stream.Cursor].new(stream.Cursor.new())
    }
    var count: usize = 0usize
    loop {
        let rec_opt = csv.CsvReader.[stream.Cursor].read_record(inout cr) catch |_| {
            assert(false)
            Option.[Vec[String]].None
        }
        match rec_opt {
            .Some(r) => {
                assert(Vec.len(r) == 3usize)
                if count == 1usize {
                    assert((String.as_str(r[1usize]) == "multi\nline") and (String.as_str(r[2usize]) == "3.25"))
                }
                count = count + 1usize
            }
            .None => { break }
        }
    }
    assert(count == 2usize)
}

fn verify_mime() needs Alloc {
    let mp: Str = "preamble text\r\n--b77\r\nContent-Disposition: form-data; name=\"file1\"; filename=\"ascii.txt\"; filename*=UTF-8'en'%E2%9C%93%20spec.txt\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b772\r\nworld\r\n--b77\r\nContent-Disposition: form-data; name=\"file2\"; filename*=ISO-8859-1''%A3%20price.csv\r\n\r\n1,2\r\n--b77--\r\nepilogue"
    let want_utf8: [u8; 12] = [0xE2u8, 0x9Cu8, 0x93u8, ' ', 's', 'p', 'e', 'c', '.', 't', 'x', 't']
    let want_latin: [u8; 12] = [0xC2u8, 0xA3u8, ' ', 'p', 'r', 'i', 'c', 'e', '.', 'c', 's', 'v']

    var mr = mime.MultipartReader.[stream.Cursor].new(stream.Cursor.from_str(mp), "b77") catch |_| {
        assert(false)
        return
    }
    let p0_opt = mime.MultipartReader.[stream.Cursor].next_part(inout mr) catch |_| {
        assert(false)
        Option.[mime.MultipartPartHeader].None
    }
    match p0_opt {
        .Some(p0) => {
            assert(String.as_str(p0.name) == "file1")
            match mime.MultipartPartHeader.filename_str(in p0) {
                .Some(fnm) => assert(fnm == Slice.as_view(want_utf8)),
                .None => assert(false),
            }
            var b0 = Vec.[u8].new()
            let _ = (stream.read_to_end(inout mr, inout b0) catch |_| {
                assert(false)
                0usize
            })
            assert(Vec.as_slice(b0) == "hello\r\n--b772\r\nworld")
        }
        .None => assert(false),
    }
    let p1_opt = mime.MultipartReader.[stream.Cursor].next_part(inout mr) catch |_| {
        assert(false)
        Option.[mime.MultipartPartHeader].None
    }
    match p1_opt {
        .Some(p1) => {
            assert(String.as_str(p1.name) == "file2")
            match mime.MultipartPartHeader.filename_str(in p1) {
                .Some(fnm) => assert(fnm == Slice.as_view(want_latin)),
                .None => assert(false),
            }
            var b1 = Vec.[u8].new()
            let _ = (stream.read_to_end(inout mr, inout b1) catch |_| {
                assert(false)
                0usize
            })
            assert(Vec.as_slice(b1) == "1,2")
        }
        .None => assert(false),
    }
    let p2_opt = mime.MultipartReader.[stream.Cursor].next_part(inout mr) catch |_| {
        assert(false)
        Option.[mime.MultipartPartHeader].None
    }
    match p2_opt {
        .Some(_) => assert(false),
        .None => {},
    }
}

fn verify_civil() needs Alloc {
    // Date arithmetic, Duration arithmetic, and ISO week.
    let d1 = civil.Date.new(2024, 2u8, 28u8) catch |_| civil.Date.default()
    let d2 = match civil.add_days(d1, 2i64) {
        .Some(v) => v,
        .None => {
            assert(false)
            civil.Date.default()
        }
    }
    assert((d2.year == 2024) and (d2.month == 3u8) and (d2.day == 1u8))
    assert(civil.days_between(d1, d2) == 2i64)

    let dt = civil.DateTime.new(
        d1,
        civil.Time.new(23u8, 59u8, 59u8, 800000000u32) catch |_| civil.Time.midnight(),
        -18000,
    ) catch |_| civil.DateTime.default()
    let dt_plus = match civil.checked_add_duration(dt, duration.Duration.from_millis(400u64)) {
        .Some(v) => v,
        .None => {
            assert(false)
            civil.DateTime.default()
        }
    }
    assert((dt_plus.date.day == 29u8) and (dt_plus.time.nanosecond == 200000000u32) and (dt_plus.offset_secs == -18000))
    let dt_back = match civil.checked_sub_duration(dt_plus, duration.Duration.from_millis(400u64)) {
        .Some(v) => v,
        .None => {
            assert(false)
            civil.DateTime.default()
        }
    }
    assert(civil.DateTime.eq(in dt_back, in dt))

    let iw = civil.iso_week(civil.Date.new(2021, 1u8, 3u8) catch |_| civil.Date.default())
    assert((iw.year == 2020) and (iw.week == 53u8))
    match civil.from_iso_week(2020, 53u8, 7u8) {
        .Some(d) => assert((d.year == 2021) and (d.month == 1u8) and (d.day == 3u8)),
        .None => assert(false),
    }

    // RFC 8536 TZif v3 binary with Southern Hemisphere POSIX TZ footer (AEST-10AEDT,M10.1.0,M4.1.0/3).
    var tz = bin.BinWriter.with_capacity(192usize)
    bin.BinWriter.write_bytes(inout tz, "TZif3")
    for _ in 0usize..15usize { bin.BinWriter.write_u8(inout tz, 0u8) }
    bin.BinWriter.write_u32_be(inout tz, 0u32)
    bin.BinWriter.write_u32_be(inout tz, 0u32)
    bin.BinWriter.write_u32_be(inout tz, 0u32)
    bin.BinWriter.write_u32_be(inout tz, 0u32)
    bin.BinWriter.write_u32_be(inout tz, 1u32)
    bin.BinWriter.write_u32_be(inout tz, 5u32)
    bin.BinWriter.write_u32_be(inout tz, 36000u32)
    bin.BinWriter.write_u8(inout tz, 0u8)
    bin.BinWriter.write_u8(inout tz, 0u8)
    bin.BinWriter.write_bytes(inout tz, "AEST")
    bin.BinWriter.write_u8(inout tz, 0u8)
    // v3 second header + data + Southern Hemisphere POSIX TZ footer.
    bin.BinWriter.write_bytes(inout tz, "TZif3")
    for _ in 0usize..15usize { bin.BinWriter.write_u8(inout tz, 0u8) }
    bin.BinWriter.write_u32_be(inout tz, 0u32)
    bin.BinWriter.write_u32_be(inout tz, 0u32)
    bin.BinWriter.write_u32_be(inout tz, 0u32)
    bin.BinWriter.write_u32_be(inout tz, 0u32)
    bin.BinWriter.write_u32_be(inout tz, 1u32)
    bin.BinWriter.write_u32_be(inout tz, 5u32)
    bin.BinWriter.write_u32_be(inout tz, 36000u32)
    bin.BinWriter.write_u8(inout tz, 0u8)
    bin.BinWriter.write_u8(inout tz, 0u8)
    bin.BinWriter.write_bytes(inout tz, "AEST")
    bin.BinWriter.write_u8(inout tz, 0u8)
    bin.BinWriter.write_bytes(inout tz, "\nAEST-10AEDT,M10.1.0,M4.1.0/3\n")

    let syd = civil.TzifZone.parse(bin.BinWriter.as_slice(in tz)) catch |_| {
        assert(false)
        return
    }
    assert(civil.TzifZone.version(in syd) == 3u8)
    // January in Sydney is summer DST (+11:00 AEDT).
    let jan_ts = civil.DateTime.to_unix_secs(civil.parse_rfc3339("2026-01-15T00:00:00Z") catch |_| civil.DateTime.default())
    let off_jan = civil.offset_at(in syd, jan_ts)
    assert((off_jan.offset_secs == 39600) and off_jan.is_dst and civil.TzOffset.abbreviation_eq(off_jan, "AEDT"))
    let loc_jan = civil.to_local(in syd, jan_ts)
    assert((loc_jan.date.day == 15u8) and (loc_jan.time.hour == 11u8))
    // July in Sydney is winter standard (+10:00 AEST).
    let jul_ts = civil.DateTime.to_unix_secs(civil.parse_rfc3339("2026-07-15T00:00:00Z") catch |_| civil.DateTime.default())
    let off_jul = civil.offset_at(in syd, jul_ts)
    assert((off_jul.offset_secs == 36000) and (!off_jul.is_dst) and civil.TzOffset.abbreviation_eq(off_jul, "AEST"))

    // strftime and strptime covering all specifiers plus ordinal and ISO week parsing.
    let s_dt = civil.parse_rfc3339("2026-12-29T09:08:07+05:30") catch |_| civil.DateTime.default()
    let s_fmt = civil.format_strftime(s_dt, "%Y-%m-%d %H:%M:%S %a %A %b %B %j %u %w %G-W%V %F %T %z %%")
    match civil.parse_strptime(String.as_str(s_fmt), "%Y-%m-%d %H:%M:%S %a %A %b %B %j %u %w %G-W%V %F %T %z %%") {
        .Some(p) => assert(civil.DateTime.eq(in p, in s_dt) and (p.offset_secs == 19800)),
        .None => assert(false),
    }
    match civil.parse_strptime("2024-060 12:30:00 +0000", "%Y-%j %T %z") {
        .Some(p) => assert((p.date.year == 2024) and (p.date.month == 2u8) and (p.date.day == 29u8)),
        .None => assert(false),
    }
    match civil.parse_strptime("2020-W53-7 00:00:00 +0000", "%G-W%V-%u %T %z") {
        .Some(p) => assert((p.date.year == 2021) and (p.date.month == 1u8) and (p.date.day == 3u8)),
        .None => assert(false),
    }
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(16777216usize, 16384usize)
    with Alloc = ta {
        verify_lz4()
        verify_csv()
        verify_mime()
        verify_civil()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| assert(false))
    io.println("lz4-csv-mime-civil-ok")
    0
}
)stria";

TEST(StdLz4CsvMimeCivilTest, ModulesArePurePortableWithZeroExternAndZeroOsImports)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    for (const char* mod : kTargetModules) {
        SCOPED_TRACE(mod);
        std::string src;
        ASSERT_TRUE(StriaSelfHost::readFileBytes(stdDir / mod, src));
        EXPECT_EQ(src.find("@extern"), std::string::npos) << mod << " contains @extern";
        EXPECT_EQ(src.find("std/os/"), std::string::npos) << mod << " imports std/os/";
        EXPECT_EQ(src.find("std/sys/"), std::string::npos) << mod << " imports std/sys/";
    }
}

TEST(StdLz4CsvMimeCivilTest, Lz4InlineTestsAndAllSixTargetsPassUnderBootstrap)
{
    const std::string stdDirStrVal = stdDirStr();
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const std::vector<std::string> mods(std::begin(kTargetModules), std::end(kTargetModules));
    const std::vector<std::string> targets(std::begin(kAllSixTargetTriples), std::end(kAllSixTargetTriples));

    ProcResult testRes;
    StriaSelfHost::MatrixCheckOutcome matrixOutcome;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                testRes = StriaTest::runCommandWithEnv({STRIA_BOOTSTRAP_BIN_PATH, "test",
                                                        (stdDir / "compress/lz4.stria").string(), "--filter",
                                                        "std/compress/lz4::", "--no-tests=error"},
                                                       {{"STRIA_STD_DIR", stdDirStrVal}});
            } else {
                matrixOutcome =
                    StriaSelfHost::checkStdModuleMatrix(STRIA_BOOTSTRAP_BIN_PATH, stdDir, mods, targets, {}, 3U);
            }
        },
        2U);

    EXPECT_EQ(testRes.exitCode, 0) << "stdout:\n" << testRes.stdoutText << "\nstderr:\n" << testRes.stderrText;
    EXPECT_TRUE(testRes.stderrText.empty()) << testRes.stderrText;
    EXPECT_NE(testRes.stdoutText.find("PASS std/compress/lz4::"), std::string::npos) << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("test result: ok."), std::string::npos) << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("0 failed"), std::string::npos) << testRes.stdoutText;

    ASSERT_TRUE(matrixOutcome.missingModules.empty()) << matrixOutcome.missingModules.front();
    ASSERT_EQ(matrixOutcome.targets.size(), targets.size());
    for (const auto& t : matrixOutcome.targets) {
        SCOPED_TRACE(t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }
}

TEST(StdLz4CsvMimeCivilTest, CombinedProgramRunsUnderBootstrapC11)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_lz4_csv_mime_civil_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedProgram));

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
        EXPECT_EQ(r.runRes.stdoutText, "lz4-csv-mime-civil-ok\n") << r.compiler;
    }
}

TEST(StdLz4CsvMimeCivilTest, BidirectionalLz4CliInterop)
{
    if (!StriaTest::hasExecutableInPath("lz4")) {
        GTEST_SKIP() << "lz4 CLI not found in PATH";
    }
    if (!StriaTest::hasExecutableInPath("python3")) {
        GTEST_SKIP() << "python3 not found in PATH";
    }

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_lz4_cli_interop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Stria emits default, linked-HC-64KB-checksum, and skippable+frame streams. The lz4 CLI decodes all three.
    const auto encFile = guard.path() / "stria_lz4_enc.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(encFile, R"stria(
module stria_lz4_enc

import std/compress/lz4 as lz4
import std/encoding/hex as hex

fn main() needs Alloc {
    var payload = Vec.[u8].with_capacity(80000usize)
    for i in 0usize..1200usize {
        Vec.extend_from_slice(inout payload, "{\"asset\":\"mesh_tile\",\"id\":")
        Vec.push(inout payload, u8.trunc(48usize + ((i / 100usize) % 10usize)))
        Vec.push(inout payload, u8.trunc(48usize + ((i / 10usize) % 10usize)))
        Vec.push(inout payload, u8.trunc(48usize + (i % 10usize)))
        Vec.extend_from_slice(inout payload, ",\"data\":\"aaaaaaaaaaaaaaaa_shared_block\"}\n")
    }
    let pv = Vec.as_slice(payload)
    let f_def = lz4.compress_frame(pv)
    let linked_opts = lz4.Lz4FrameOptions.{
        level: 9u8,
        block_max_size: lz4.Lz4BlockSize.Max64KB,
        block_independence: false,
        block_checksum: true,
        content_checksum: true,
        content_size: Option.[u64].Some(u64.from(Slice.len(pv))),
        dict_id: Option.[u32].None,
    }
    let f_linked = lz4.compress_frame_with_options(pv, linked_opts) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let sk = lz4.encode_skippable_frame(5u8, "SKIP-INTEROP") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.len(sk) == 20usize)
    var f_cat = Vec.[u8].with_capacity(Vec.len(sk) + Vec.len(f_def))
    Vec.extend_from_slice(inout f_cat, Vec.as_slice(sk))
    Vec.extend_from_slice(inout f_cat, Vec.as_slice(f_def))

    let h0 = hex.encode(pv)
    let h1 = hex.encode(Vec.as_slice(f_def))
    let h2 = hex.encode(Vec.as_slice(f_linked))
    let h3 = hex.encode(Vec.as_slice(f_cat))
    io.println(String.as_str(h0))
    io.println(String.as_str(h1))
    io.println(String.as_str(h2))
    io.println(String.as_str(h3))
}
)stria"));

    const auto encC = guard.path() / "stria_lz4_enc.c";
    const ProcResult encEmit = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", encFile.string(), "-o", encC.string()});
    ASSERT_EQ(encEmit.exitCode, 0) << encEmit.stderrText;
    EXPECT_TRUE(encEmit.stderrText.empty()) << encEmit.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto encBin = guard.path() / "stria_lz4_enc";
    std::string buildErr;
    ASSERT_TRUE(buildStandaloneProgram(encC, compilers[0], encBin, buildErr)) << buildErr;

    const ProcResult encRun = runCommand({encBin.string()});
    ASSERT_EQ(encRun.exitCode, 0) << encRun.stderrText;
    EXPECT_TRUE(encRun.stderrText.empty()) << encRun.stderrText;
    const auto encLines = splitLines(encRun.stdoutText);
    ASSERT_EQ(encLines.size(), 4u) << encRun.stdoutText;

    const auto hexPath = guard.path() / "enc_lines.txt";
    ASSERT_TRUE(StriaTest::writeTextFile(hexPath, encRun.stdoutText));

    // Python drives lz4 CLI to verify Stria frames and generate reference lz4 CLI frames.
    const auto refPath = guard.path() / "lz4_ref_lines.txt";
    const std::string pyScript = R"py(
import os, subprocess, sys, tempfile

with open(sys.argv[1], "r", encoding="utf-8") as hf:
    lines = [l.strip() for l in hf.read().splitlines() if l.strip()]
orig = bytes.fromhex(lines[0])
f_def = bytes.fromhex(lines[1])
f_linked = bytes.fromhex(lines[2])
f_cat = bytes.fromhex(lines[3])

for name, blob in [("default", f_def), ("linked_hc", f_linked), ("skip_cat", f_cat)]:
    p = subprocess.run(["lz4", "-q", "-d", "-c"], input=blob, capture_output=True, timeout=30)
    if p.returncode != 0 or p.stdout != orig:
        raise SystemExit(f"lz4 CLI failed on {name}: rc={p.returncode} err={p.stderr!r}")

with tempfile.TemporaryDirectory() as td:
    inp = os.path.join(td, "in.bin")
    with open(inp, "wb") as f_in:
        f_in.write(orig)
    out1 = os.path.join(td, "fast_linked.lz4")
    out2 = os.path.join(td, "hc_indep_bchk.lz4")
    p1 = subprocess.run(["lz4", "-q", "-1", "-B4", "-BD", "--content-size", inp, out1], capture_output=True, timeout=30)
    p2 = subprocess.run(["lz4", "-q", "-9", "-B5", "-BI", "-BX", "--content-size", inp, out2], capture_output=True, timeout=30)
    if p1.returncode != 0 or p2.returncode != 0:
        raise SystemExit(f"lz4 encode failed: {p1.stderr!r} {p2.stderr!r}")
    with open(out1, "rb") as f_o1:
        b1 = f_o1.read()
    with open(out2, "rb") as f_o2:
        b2 = f_o2.read()

with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write(orig.hex() + "\n")
    f.write(b1.hex() + "\n")
    f.write(b2.hex() + "\n")
print("lz4-cli-ok")
)py";

    const ProcResult pyRes = runCommand({"python3", "-I", "-c", pyScript, hexPath.string(), refPath.string()});
    ASSERT_EQ(pyRes.exitCode, 0) << pyRes.stderrText;
    EXPECT_TRUE(pyRes.stderrText.empty()) << pyRes.stderrText;
    EXPECT_EQ(pyRes.stdoutText, "lz4-cli-ok\n");

    std::string refText;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(refPath, refText));
    const auto refLines = splitLines(refText);
    ASSERT_EQ(refLines.size(), 3u);

    // 2. Stria decodes both lz4 CLI frames via decompress_frame and streaming Lz4FrameDecoder.
    std::ostringstream decSrc;
    decSrc << R"stria(
module stria_lz4_dec

import std/compress/lz4 as lz4
import std/encoding/hex as hex
import std/io/stream as stream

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

fn main() needs Alloc {
)stria";
    emitChunkedHexDecode(decSrc, "orig", refLines[0]);
    emitChunkedHexDecode(decSrc, "f1", refLines[1]);
    emitChunkedHexDecode(decSrc, "f2", refLines[2]);
    decSrc << R"stria(    let ov = Vec.as_slice(orig)

    let d1 = lz4.decompress_frame(Vec.as_slice(f1)) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(d1), ov))
    let d2 = lz4.decompress_frame(Vec.as_slice(f2)) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(d2), ov))

    var sdec1 = lz4.Lz4FrameDecoder.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(f1)))
    var sout1 = Vec.[u8].new()
    let _ = (stream.read_to_end(inout sdec1, inout sout1) catch |_| 0usize)
    assert(bytes_eq(Vec.as_slice(sout1), ov))

    var sdec2 = lz4.Lz4FrameDecoder.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(f2)))
    var sout2 = Vec.[u8].new()
    let _ = (stream.read_to_end(inout sdec2, inout sout2) catch |_| 0usize)
    assert(bytes_eq(Vec.as_slice(sout2), ov))

    io.println("stria-lz4-interop-ok")
}
)stria";

    const auto decFile = guard.path() / "stria_lz4_dec.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(decFile, decSrc.str()));
    const auto decC = guard.path() / "stria_lz4_dec.c";
    const ProcResult decEmit = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", decFile.string(), "-o", decC.string()});
    ASSERT_EQ(decEmit.exitCode, 0) << decEmit.stderrText;
    EXPECT_TRUE(decEmit.stderrText.empty()) << decEmit.stderrText;

    const auto decBin = guard.path() / "stria_lz4_dec";
    ASSERT_TRUE(buildStandaloneProgram(decC, compilers[0], decBin, buildErr)) << buildErr;
    const ProcResult decRun = runCommand({decBin.string()});
    EXPECT_EQ(decRun.exitCode, 0) << decRun.stderrText;
    EXPECT_TRUE(decRun.stderrText.empty()) << decRun.stderrText;
    EXPECT_EQ(decRun.stdoutText, "stria-lz4-interop-ok\n");
}

TEST(StdLz4CsvMimeCivilTest, SystemZoneinfoTzifInterop)
{
    const std::filesystem::path nyPath("/usr/share/zoneinfo/America/New_York");
    const std::filesystem::path utcPath("/usr/share/zoneinfo/UTC");
    std::error_code nyEc;
    std::error_code utcEc;
    if (!std::filesystem::exists(nyPath, nyEc) || nyEc || !std::filesystem::exists(utcPath, utcEc) || utcEc) {
        GTEST_SKIP() << "system zoneinfo TZif files not found";
    }

    std::string nyBytes;
    std::string utcBytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(nyPath, nyBytes));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(utcPath, utcBytes));

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_tzif_interop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    std::ostringstream src;
    src << R"stria(
module tzif_check

import std/encoding/hex as hex
import std/time/civil as civil

fn main() needs Alloc {
)stria";
    emitChunkedHexDecode(src, "ny_raw", bytesToHex(nyBytes));
    emitChunkedHexDecode(src, "utc_raw", bytesToHex(utcBytes));
    src << R"stria(
    let ny = civil.TzifZone.parse(Vec.as_slice(ny_raw)) catch |_| {
        assert(false)
        return
    }
    let utc = civil.TzifZone.parse(Vec.as_slice(utc_raw)) catch |_| {
        assert(false)
        return
    }

    let u0 = civil.offset_at(in utc, 1710054000i64)
    assert((u0.offset_secs == 0) and (!u0.is_dst))

    // 2024-03-10T06:59:59Z is EST (-05:00). One second later is EDT (-04:00).
    let before_spring = civil.offset_at(in ny, 1710053999i64)
    assert((before_spring.offset_secs == -18000) and (!before_spring.is_dst) and civil.TzOffset.abbreviation_eq(before_spring, "EST"))
    let at_spring = civil.offset_at(in ny, 1710054000i64)
    assert((at_spring.offset_secs == -14400) and at_spring.is_dst and civil.TzOffset.abbreviation_eq(at_spring, "EDT"))

    // 2024-11-03T05:59:59Z is EDT (-04:00). One second later is EST (-05:00).
    let before_fall = civil.offset_at(in ny, 1730613599i64)
    assert((before_fall.offset_secs == -14400) and before_fall.is_dst and civil.TzOffset.abbreviation_eq(before_fall, "EDT"))
    let at_fall = civil.offset_at(in ny, 1730613600i64)
    assert((at_fall.offset_secs == -18000) and (!at_fall.is_dst) and civil.TzOffset.abbreviation_eq(at_fall, "EST"))

    // Far future timestamp 2050-07-04T12:00:00Z exercises the POSIX TZ footer.
    let fut_ts = civil.DateTime.to_unix_secs(civil.parse_rfc3339("2050-07-04T12:00:00Z") catch |_| civil.DateTime.default())
    let fut_off = civil.offset_at(in ny, fut_ts)
    assert((fut_off.offset_secs == -14400) and fut_off.is_dst and civil.TzOffset.abbreviation_eq(fut_off, "EDT"))
    let fut_loc = civil.to_local(in ny, fut_ts)
    assert((fut_loc.date.year == 2050) and (fut_loc.date.month == 7u8) and (fut_loc.date.day == 4u8) and (fut_loc.time.hour == 8u8))

    io.println("tzif-interop-ok")
}
)stria";

    const auto tzFile = guard.path() / "tzif_check.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(tzFile, src.str()));
    const auto tzC = guard.path() / "tzif_check.c";
    const ProcResult emitRes = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", tzFile.string(), "-o", tzC.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto tzBin = guard.path() / "tzif_check";
    std::string buildErr;
    ASSERT_TRUE(buildStandaloneProgram(tzC, compilers[0], tzBin, buildErr)) << buildErr;
    const ProcResult runRes = runCommand({tzBin.string()});
    EXPECT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "tzif-interop-ok\n");
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdLz4CsvMimeCivilTest, SelfHostNativeCrossTargetsAndNativeElf64)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDirStrVal = stdDirStr();
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir("stria_lz4_csv_mime_civil_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const std::vector<std::string> mods(std::begin(kTargetModules), std::end(kTargetModules));
    const std::vector<std::string> targets(std::begin(kAllSixTargetTriples), std::end(kAllSixTargetTriples));
    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedProgram));
    const auto selfCPath = guard.path() / "selfhost_combined.c";
    const auto selfCBin = guard.path() / "selfhost_combined_c11";
    const auto nativeBin = guard.path() / "selfhost_combined_native";

    StriaSelfHost::MatrixCheckOutcome matrixOutcome;
    ProcResult emitSelfC;
    bool selfBuilt = false;
    std::string buildErr;
    ProcResult runSelfC;
    ProcResult buildNative;
    ProcResult runNative;

    StriaTest::runInParallel(
        3U,
        [&](size_t lane) {
            if (lane == 0U) {
                matrixOutcome =
                    StriaSelfHost::checkStdModuleMatrix(selfHost->native.string(), stdDir, mods, targets, {}, 2U);
            } else if (lane == 1U) {
                emitSelfC = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", mainPath.string(), "-o", selfCPath.string()},
                    {{"STRIA_STD_DIR", stdDirStrVal}});
                if (emitSelfC.exitCode == 0) {
                    selfBuilt = buildStandaloneProgram(selfCPath, compilers[0], selfCBin, buildErr);
                    if (selfBuilt) {
                        runSelfC = runCommand({selfCBin.string()});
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
        3U);

    ASSERT_TRUE(matrixOutcome.missingModules.empty()) << matrixOutcome.missingModules.front();
    ASSERT_EQ(matrixOutcome.targets.size(), targets.size());
    for (const auto& t : matrixOutcome.targets) {
        SCOPED_TRACE("selfhost check @ " + t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }

    ASSERT_EQ(emitSelfC.exitCode, 0) << "stdout:\n" << emitSelfC.stdoutText << "\nstderr:\n" << emitSelfC.stderrText;
    EXPECT_TRUE(emitSelfC.stderrText.empty()) << emitSelfC.stderrText;
    ASSERT_TRUE(selfBuilt) << buildErr;
    ASSERT_EQ(runSelfC.exitCode, 0) << runSelfC.stderrText;
    EXPECT_TRUE(runSelfC.stderrText.empty()) << runSelfC.stderrText;
    EXPECT_EQ(runSelfC.stdoutText, "lz4-csv-mime-civil-ok\n");

    ASSERT_EQ(buildNative.exitCode, 0) << "stdout:\n"
                                       << buildNative.stdoutText << "\nstderr:\n"
                                       << buildNative.stderrText;
    EXPECT_TRUE(buildNative.stderrText.empty()) << buildNative.stderrText;
    ASSERT_EQ(runNative.exitCode, 0) << runNative.stderrText;
    EXPECT_TRUE(runNative.stderrText.empty()) << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, "lz4-csv-mime-civil-ok\n");
}
#endif

} // namespace StdLz4CsvMimeCivilDetail
