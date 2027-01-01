// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace StdCompressArchiveFullSpecDetail {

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

constexpr const char* kFullSpecModules[] = {
    "compress/deflate.stria",
    "compress/gzip.stria",
    "compress/zstd.stria",
    "archive/zip.stria",
};

constexpr const char* kAllSixTargetTriples[] = {
    "x86_64-linux-gnu", "x86_64-freebsd", "aarch64-macos", "x86_64-macos", "x86_64-windows-gnu", "wasm32-wasi",
};

constexpr std::string_view kCombinedFullSpecProgram = R"stria(
module main

import std/archive/zip as zip
import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/compress/zstd as zstd
import std/io/stream as stream
import std/mem as mem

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

fn verify_all() needs Alloc {
    // Build a structured payload with collisions and skewed byte frequencies.
    var corpus = Vec.[u8].with_capacity(8192usize)
    for i in 0usize..96usize {
        Vec.extend_from_slice(inout corpus, "{\"service\":\"stria-codec\",\"seq\":")
        Vec.push(inout corpus, u8.trunc(48usize + ((i / 10usize) % 10usize)))
        Vec.push(inout corpus, u8.trunc(48usize + (i % 10usize)))
        Vec.extend_from_slice(inout corpus, ",\"level\":\"info\",\"tag\":\"alpha_beta_gamma\",\"body\":\"")
        if (i % 3usize) == 0usize {
            Vec.extend_from_slice(inout corpus, "aaaaabbbbbcccccdddddeeeee_record_zero")
        } else if (i % 3usize) == 1usize {
            Vec.extend_from_slice(inout corpus, "aaaaabbbbbcccccdddddeeeee_record_one!")
        } else {
            Vec.extend_from_slice(inout corpus, "aaaaabbbbbcccccdddddeeeee_record_two?")
        }
        Vec.extend_from_slice(inout corpus, "\"}\n")
    }
    let cv = Vec.as_slice(corpus)

    // 1. DEFLATE and zlib levels 0, 1, 3, 6, 9, dynamic Huffman, FLEVEL, FDICT, and DeflateEncoder.
    let d0 = deflate.deflate_level(cv, 0u8) catch |_| Vec.[u8].new()
    let d1 = deflate.deflate_level(cv, 1u8) catch |_| Vec.[u8].new()
    let d3 = deflate.deflate_level(cv, 3u8) catch |_| Vec.[u8].new()
    let d6 = deflate.deflate_level(cv, 6u8) catch |_| Vec.[u8].new()
    let d9 = deflate.deflate_level(cv, 9u8) catch |_| Vec.[u8].new()
    assert(((d0[0usize] >> 1u8) & 3u8) == 0u8)
    assert(((d6[0usize] >> 1u8) & 3u8) == 2u8)
    assert((Vec.len(d9) <= Vec.len(d1)) and (Vec.len(d1) < Vec.len(d0)))

    let df_levels: [u8; 5] = [0u8, 1u8, 3u8, 6u8, 9u8]
    let df_flevels: [u8; 5] = [0u8, 0u8, 1u8, 2u8, 3u8]
    for li in 0usize..5usize {
        let lv = df_levels[li]
        let raw = deflate.deflate_level(cv, lv) catch |_| Vec.[u8].new()
        let out = deflate.inflate(Vec.as_slice(raw)) catch |_| Vec.[u8].new()
        assert(bytes_eq(Vec.as_slice(out), cv))

        let z = deflate.zlib_compress_level(cv, lv) catch |_| Vec.[u8].new()
        assert(((z[1usize] >> 6u8) & 3u8) == df_flevels[li])
        let zout = deflate.zlib_decompress(Vec.as_slice(z)) catch |_| Vec.[u8].new()
        assert(bytes_eq(Vec.as_slice(zout), cv))
    }

    var saw_df_bad_lv = false
    let _ = deflate.deflate_level(cv, 10u8) catch |e| {
        match e {
            .InvalidLevel => { saw_df_bad_lv = true },
            _ => assert(false),
        }
        Vec.[u8].new()
    }
    assert(saw_df_bad_lv)

    let zdict = "{\"service\":\"stria-codec\",\"level\":\"info\",\"tag\":\"alpha_beta_gamma\",\"body\":\"aaaaabbbbbcccccdddddeeeee_record_"
    let small_json = "{\"service\":\"stria-codec\",\"seq\":42,\"level\":\"info\",\"tag\":\"alpha_beta_gamma\",\"body\":\"aaaaabbbbbcccccdddddeeeee_record_zero\"}\n"
    let z_nodict = deflate.zlib_compress_level(small_json, 6u8) catch |_| Vec.[u8].new()
    let z_dict = deflate.zlib_compress_with_dict(small_json, zdict, 6u8) catch |_| Vec.[u8].new()
    assert((z_dict[1usize] & 0x20u8) != 0u8)
    assert(Vec.len(z_dict) < Vec.len(z_nodict))
    let z_dict_dec = deflate.zlib_decompress_with_dict(Vec.as_slice(z_dict), zdict) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(z_dict_dec), small_json))

    var saw_zdict_err = false
    let _ = deflate.zlib_decompress_with_dict(Vec.as_slice(z_dict), "mismatch") catch |e| {
        match e {
            .DictMismatch => { saw_zdict_err = true },
            _ => assert(false),
        }
        Vec.[u8].new()
    }
    assert(saw_zdict_err)

    var denc = deflate.DeflateEncoder.[stream.Cursor].with_level(
        deflate.DeflateEncoder.[stream.Cursor].new(stream.Cursor.new()),
        9u8,
    ) catch |_| deflate.DeflateEncoder.[stream.Cursor].new(stream.Cursor.new())
    let _ = (stream.write_all(inout denc, cv) catch |_| assert(false))
    let dcur = deflate.DeflateEncoder.[stream.Cursor].finish(move denc) catch |_| stream.Cursor.new()
    let dcur_out = deflate.inflate(stream.Cursor.as_slice(in dcur)) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(dcur_out), cv))

    // 2. GZIP levels, XFL, custom header metadata, read_header, multi-member, and GzipEncoder/GzipDecoder.
    let g0 = gzip.compress_level(cv, 0u8) catch |_| Vec.[u8].new()
    let g1 = gzip.compress_level(cv, 1u8) catch |_| Vec.[u8].new()
    let g3 = gzip.compress_level(cv, 3u8) catch |_| Vec.[u8].new()
    let g6 = gzip.compress_level(cv, 6u8) catch |_| Vec.[u8].new()
    let g9 = gzip.compress_level(cv, 9u8) catch |_| Vec.[u8].new()
    assert((g0[8usize] == 0u8) and (g1[8usize] == 4u8) and (g3[8usize] == 4u8))
    assert((g6[8usize] == 0u8) and (g9[8usize] == 2u8))
    assert((Vec.len(g9) <= Vec.len(g1)) and (Vec.len(g1) < Vec.len(g0)))

    var saw_gz_bad_lv = false
    let _ = gzip.compress_level(cv, 10u8) catch |e| {
        match e {
            .InvalidLevel => { saw_gz_bad_lv = true },
            _ => assert(false),
        }
        Vec.[u8].new()
    }
    assert(saw_gz_bad_lv)

    var ghdr = gzip.GzipHeader.new()
    ghdr.mtime = 1710000000u32
    ghdr.os = 3u8
    ghdr.has_header_crc = true
    ghdr.is_text = true
    ghdr = gzip.GzipHeader.with_filename(move ghdr, "events.json")
    ghdr = gzip.GzipHeader.with_comment(move ghdr, "full-spec")
    ghdr = gzip.GzipHeader.with_extra(move ghdr, "EX42")
    let g_meta = gzip.compress_with_header(cv, in ghdr, 9u8) catch |_| Vec.[u8].new()
    let g_parsed = gzip.read_header(Vec.as_slice(g_meta)) catch |_| gzip.GzipHeader.new()
    assert((g_parsed.mtime == 1710000000u32) and (g_parsed.xfl == 2u8) and (g_parsed.os == 3u8))
    assert(g_parsed.has_header_crc and g_parsed.is_text)
    assert(bytes_eq(Vec.as_slice(g_parsed.extra), "EX42"))
    assert(g_parsed.has_filename and (String.as_str(g_parsed.filename) == "events.json"))
    assert(g_parsed.has_comment and (String.as_str(g_parsed.comment) == "full-spec"))

    let g_m2 = gzip.compress_level("second-member", 1u8) catch |_| Vec.[u8].new()
    var g_cat = Vec.[u8].with_capacity(Vec.len(g_meta) + Vec.len(g_m2))
    Vec.extend_from_slice(inout g_cat, Vec.as_slice(g_meta))
    Vec.extend_from_slice(inout g_cat, Vec.as_slice(g_m2))
    let g_cat_dec = gzip.decompress(Vec.as_slice(g_cat)) catch |_| Vec.[u8].new()
    assert(Vec.len(g_cat_dec) == (Slice.len(cv) + 13usize))
    assert(bytes_eq(Slice.sub(Vec.as_slice(g_cat_dec), 0usize, Slice.len(cv)), cv))
    assert(bytes_eq(Slice.sub(Vec.as_slice(g_cat_dec), Slice.len(cv), Vec.len(g_cat_dec)), "second-member"))

    // Streaming GzipEncoder with_header + with_level and GzipDecoder.header().
    let ghdr2 = gzip.GzipHeader.clone(in ghdr)
    let genc0 = gzip.GzipEncoder.[stream.Cursor].new(stream.Cursor.new())
    let genc1 = gzip.GzipEncoder.[stream.Cursor].with_level(move genc0, 9u8) catch |_| gzip.GzipEncoder.[stream.Cursor].new(stream.Cursor.new())
    var genc = gzip.GzipEncoder.[stream.Cursor].with_header(move genc1, move ghdr2) catch |_| gzip.GzipEncoder.[stream.Cursor].new(stream.Cursor.new())
    let _ = (stream.write_all(inout genc, small_json) catch |_| assert(false))
    let gcur = gzip.GzipEncoder.[stream.Cursor].finish(move genc) catch |_| stream.Cursor.new()
    var gdec = gzip.GzipDecoder.[stream.Cursor].new(stream.Cursor.from_bytes(stream.Cursor.as_slice(in gcur)))
    var gout = Vec.[u8].new()
    let _ = (stream.read_to_end(inout gdec, inout gout) catch |_| 0usize)
    assert(bytes_eq(Vec.as_slice(gout), small_json))
    match gzip.GzipDecoder.[stream.Cursor].header(in gdec) {
        .Some(sh) => assert(sh.has_filename and (String.as_str(sh.filename) == "events.json") and sh.has_header_crc),
        .None => assert(false),
    }

    // 3. ZSTD levels 1, 3, 9, 19, CompressOptions, skippable frames, decompressed_size_hint, and ZstdDict.
    let zs1 = zstd.compress_level(cv, 1u8) catch |_| Vec.[u8].new()
    let zs3 = zstd.compress_level(cv, 3u8) catch |_| Vec.[u8].new()
    let zs9 = zstd.compress_level(cv, 9u8) catch |_| Vec.[u8].new()
    let zs19 = zstd.compress_level(cv, 19u8) catch |_| Vec.[u8].new()
    assert((Vec.len(zs19) <= Vec.len(zs1)) and (Vec.len(zs19) < Slice.len(cv)))

    let zs_levels: [u8; 4] = [1u8, 3u8, 9u8, 19u8]
    for li in 0usize..4usize {
        let lv = zs_levels[li]
        let opts = zstd.CompressOptions.{ level: lv, checksum: true, window_log: 0u8, dict_id: 0u32 }
        let fr = zstd.compress_with_options(cv, in opts) catch |_| Vec.[u8].new()
        match zstd.decompressed_size_hint(Vec.as_slice(fr)) {
            .Some(sz) => assert(sz == u64.from(Slice.len(cv))),
            .None => assert(false),
        }
        let dec = zstd.decompress(Vec.as_slice(fr)) catch |_| Vec.[u8].new()
        assert(bytes_eq(Vec.as_slice(dec), cv))
    }

    var saw_zs_bad_lv = false
    let _ = zstd.compress_level(cv, 20u8) catch |e| {
        match e {
            .InvalidLevel => { saw_zs_bad_lv = true },
            _ => assert(false),
        }
        Vec.[u8].new()
    }
    assert(saw_zs_bad_lv)

    let sk = zstd.encode_skippable_frame(5u8, "SKIPDATA") catch |_| Vec.[u8].new()
    var zmulti = Vec.[u8].new()
    Vec.extend_from_slice(inout zmulti, Vec.as_slice(sk))
    Vec.extend_from_slice(inout zmulti, Vec.as_slice(zs3))
    Vec.extend_from_slice(inout zmulti, Vec.as_slice(zs9))
    match zstd.decompressed_size_hint(Vec.as_slice(zmulti)) {
        .Some(sz) => assert(sz == (u64.from(Slice.len(cv)) * 2u64)),
        .None => assert(false),
    }
    let zmulti_dec = zstd.decompress(Vec.as_slice(zmulti)) catch |_| Vec.[u8].new()
    assert(Vec.len(zmulti_dec) == (Slice.len(cv) * 2usize))

    let raw_zdict = zstd.ZstdDict.from_bytes(zdict) catch |_| zstd.ZstdDict.empty()
    let zsd_plain = zstd.compress_level(small_json, 6u8) catch |_| Vec.[u8].new()
    let zsd_comp = zstd.compress_with_dict(small_json, in raw_zdict, 6u8) catch |_| Vec.[u8].new()
    assert(Vec.len(zsd_comp) < Vec.len(zsd_plain))
    let zsd_dec = zstd.decompress_with_dict(Vec.as_slice(zsd_comp), in raw_zdict) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(zsd_dec), small_json))

    let zd_c1 = zstd.ZstdDict.clone(in raw_zdict)
    let zd_c2 = zstd.ZstdDict.clone(in raw_zdict)
    let zenc0 = zstd.ZstdEncoder.[stream.Cursor].new(stream.Cursor.new())
    let zenc1 = zstd.ZstdEncoder.[stream.Cursor].with_level(move zenc0, 9u8) catch |_| zstd.ZstdEncoder.[stream.Cursor].new(stream.Cursor.new())
    var zenc = zstd.ZstdEncoder.[stream.Cursor].with_dict(move zenc1, move zd_c1)
    let _ = (stream.write_all(inout zenc, small_json) catch |_| assert(false))
    let zscur = zstd.ZstdEncoder.[stream.Cursor].finish(move zenc) catch |_| stream.Cursor.new()
    var zdec = zstd.ZstdDecoder.[stream.Cursor].with_dict(
        zstd.ZstdDecoder.[stream.Cursor].new(stream.Cursor.from_bytes(stream.Cursor.as_slice(in zscur))),
        move zd_c2,
    )
    var zs_stream_out = Vec.[u8].new()
    let _ = (stream.read_to_end(inout zdec, inout zs_stream_out) catch |_| 0usize)
    assert(bytes_eq(Vec.as_slice(zs_stream_out), small_json))

    // 4. ZIP per-entry levels, ZipFileOptions, Extended Timestamp, Unix mode, and forced ZIP64.
    var zw = zip.ZipWriter.[stream.Cursor].new(stream.Cursor.new())
    let _ = (zip.ZipWriter.[stream.Cursor].add_file_with_level(inout zw, "c0.json", cv, zip.CompressionMethod.Deflated, 0u8) catch |_| assert(false))
    let _ = (zip.ZipWriter.[stream.Cursor].add_file_with_level(inout zw, "c1.json", cv, zip.CompressionMethod.Deflated, 1u8) catch |_| assert(false))
    let _ = (zip.ZipWriter.[stream.Cursor].add_file_with_level(inout zw, "c9.json", cv, zip.CompressionMethod.Deflated, 9u8) catch |_| assert(false))
    let fopts = zip.ZipFileOptions.{
        method: zip.CompressionMethod.Deflated,
        level: 9u8,
        mtime_unix: Option.[i64].Some(1710000000i64),
        unix_mode: 0x01EDu32,
        comment: "meta-entry",
    }
    let _ = (zip.ZipWriter.[stream.Cursor].add_file_opts(inout zw, "meta.json", small_json, in fopts) catch |_| assert(false))
    let zvec = zip.finish_to_vec(move zw) catch |_| Vec.[u8].new()
    let za = zip.ZipArchive.from_vec(move zvec) catch |_| zip.ZipArchive.empty()
    assert(!zip.ZipArchive.is_zip64(in za))
    let zi0 = zip.ZipArchive.entry_at(in za, 0usize) catch |_| {
        assert(false)
        zip.ZipEntryInfo.{
            name: String.new(),
            method: zip.CompressionMethod.Stored,
            crc32: 0u32,
            compressed_size: 0u64,
            uncompressed_size: 0u64,
            dos_time: 0u16,
            dos_date: 0u16,
            external_attrs: 0u32,
            local_header_offset: 0u64,
            comment: String.new(),
        }
    }
    let zi1 = zip.ZipArchive.entry_at(in za, 1usize) catch |_| zip.ZipEntryInfo.clone(in zi0)
    let zi2 = zip.ZipArchive.entry_at(in za, 2usize) catch |_| zip.ZipEntryInfo.clone(in zi0)
    let zi3 = zip.ZipArchive.entry_at(in za, 3usize) catch |_| zip.ZipEntryInfo.clone(in zi0)
    assert((zi2.compressed_size <= zi1.compressed_size) and (zi1.compressed_size < zi0.compressed_size))
    assert(zip.ZipEntryInfo.unix_mode(in zi3) == 0x81EDu32)
    assert(String.as_str(zi3.comment) == "meta-entry")
    match zip.ZipArchive.entry_mtime_unix(in za, 3usize) catch |_| Option.[i64].None {
        .Some(ts) => assert(ts == 1710000000i64),
        .None => assert(false),
    }

    var zw64 = zip.ZipWriter.[stream.Cursor].with_force_zip64(
        zip.ZipWriter.[stream.Cursor].new(stream.Cursor.new()),
        true,
    )
    let _ = (zip.ZipWriter.[stream.Cursor].add_file_opts(inout zw64, "big.json", cv, in fopts) catch |_| assert(false))
    let z64_vec = zip.finish_to_vec(move zw64) catch |_| Vec.[u8].new()
    let za64 = zip.ZipArchive.from_vec(move z64_vec) catch |_| zip.ZipArchive.empty()
    assert(zip.ZipArchive.is_zip64(in za64))
    let z64_out = zip.ZipArchive.read_entry_by_name(in za64, "big.json") catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(z64_out), cv))
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(16777216usize, 16384usize)
    with Alloc = ta {
        verify_all()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| assert(false))
    io.println("full-spec-ok")
    0
}
)stria";

TEST(StdCompressArchiveFullSpecTest, ModulesArePurePortableWithZeroExternAndZeroOsImports)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    for (const char* mod : kFullSpecModules) {
        SCOPED_TRACE(mod);
        std::string src;
        ASSERT_TRUE(StriaSelfHost::readFileBytes(stdDir / mod, src));
        EXPECT_EQ(src.find("@extern"), std::string::npos) << mod << " contains @extern";
        EXPECT_EQ(src.find("std/os/"), std::string::npos) << mod << " imports std/os/";
        EXPECT_EQ(src.find("std/sys/"), std::string::npos) << mod << " imports std/sys/";
    }
}

TEST(StdCompressArchiveFullSpecTest, InlineTestsAndAllSixTargetsPassUnderBootstrap)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const std::vector<std::string> mods(std::begin(kFullSpecModules), std::end(kFullSpecModules));
    const std::vector<std::string> targets(std::begin(kAllSixTargetTriples), std::end(kAllSixTargetTriples));

    ProcResult testRes;
    StriaSelfHost::MatrixCheckOutcome matrixOutcome;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                testRes = StriaSelfHost::runStdModuleBatchInlineTests(STRIA_BIN_PATH, stdDir, mods);
            } else {
                matrixOutcome = StriaSelfHost::checkStdModuleMatrix(STRIA_BIN_PATH, stdDir, mods, targets, {}, 3U);
            }
        },
        2U);

    ASSERT_EQ(testRes.exitCode, 0) << "stdout:\n" << testRes.stdoutText << "\nstderr:\n" << testRes.stderrText;
    EXPECT_TRUE(testRes.stderrText.empty()) << testRes.stderrText;
    EXPECT_NE(testRes.stdoutText.find("test result: ok."), std::string::npos) << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("0 failed"), std::string::npos) << testRes.stdoutText;
    for (const auto& mod : mods) {
        const std::string modFilter = StriaSelfHost::stdModuleFilter(mod);
        EXPECT_NE(testRes.stdoutText.find("PASS " + modFilter), std::string::npos) << mod << "\n" << testRes.stdoutText;
    }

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

TEST(StdCompressArchiveFullSpecTest, CombinedFullSpecRunsUnderBootstrapC11)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_compress_full_spec_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedFullSpecProgram));

    const auto cPath = guard.path() / "full_spec.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "full_spec_cc", compilers);
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "full-spec-ok\n") << r.compiler;
    }
}

TEST(StdCompressArchiveFullSpecTest, CrossToolInteropWithPythonAndZstdCli)
{
    if (!StriaTest::hasExecutableInPath("python3")) {
        GTEST_SKIP() << "python3 not found in PATH";
    }
    const bool hasZstd = StriaTest::hasExecutableInPath("zstd");

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_compress_full_spec_interop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Stria encodes dynamic Huffman zlib, FDICT zlib, full-header gzip, ZIP64, and zstd (levels + dict + skip).
    const auto encFile = guard.path() / "stria_enc.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(encFile, R"stria(
module stria_enc

import std/archive/zip as zip
import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/compress/zstd as zstd
import std/encoding/hex as hex
import std/io/stream as stream

fn main() needs Alloc {
    var payload = Vec.[u8].with_capacity(4096usize)
    for i in 0usize..48usize {
        Vec.extend_from_slice(inout payload, "{\"interop\":\"full-spec\",\"idx\":")
        Vec.push(inout payload, u8.trunc(48usize + (i % 10usize)))
        Vec.extend_from_slice(inout payload, ",\"msg\":\"aaaaabbbbbcccccdddddeeeee_shared_phrase\"}\n")
    }
    let pv = Vec.as_slice(payload)
    let dict = "{\"interop\":\"full-spec\",\"msg\":\"aaaaabbbbbcccccdddddeeeee_shared_phrase\"}"

    let z9 = deflate.zlib_compress_level(pv, 9u8) catch |_| Vec.[u8].new()
    let z_fdict = deflate.zlib_compress_with_dict(pv, dict, 6u8) catch |_| Vec.[u8].new()

    var ghdr = gzip.GzipHeader.new()
    ghdr.mtime = 1710000000u32
    ghdr.os = 3u8
    ghdr.has_header_crc = true
    ghdr.is_text = true
    ghdr = gzip.GzipHeader.with_filename(move ghdr, "interop.json")
    ghdr = gzip.GzipHeader.with_comment(move ghdr, "stria-gzip-comment")
    ghdr = gzip.GzipHeader.with_extra(move ghdr, "EX01")
    let g_hdr = gzip.compress_with_header(pv, in ghdr, 9u8) catch |_| Vec.[u8].new()

    var zw64 = zip.ZipWriter.[stream.Cursor].with_force_zip64(
        zip.ZipWriter.[stream.Cursor].new(stream.Cursor.new()),
        true,
    )
    let _ = (zip.ZipWriter.[stream.Cursor].set_comment(inout zw64, "stria-zip64") catch |_| assert(false))
    let fopts = zip.ZipFileOptions.{
        method: zip.CompressionMethod.Deflated,
        level: 9u8,
        mtime_unix: Option.[i64].Some(1710000000i64),
        unix_mode: 0x01EDu32,
        comment: "z64-entry",
    }
    let _ = (zip.ZipWriter.[stream.Cursor].add_file_opts(inout zw64, "data/payload.json", pv, in fopts) catch |_| assert(false))
    let _ = (zip.ZipWriter.[stream.Cursor].add_file_with_level(inout zw64, "data/stored.txt", "raw-item", zip.CompressionMethod.Stored, 0u8) catch |_| assert(false))
    let zip64 = zip.finish_to_vec(move zw64) catch |_| Vec.[u8].new()

    let zs19 = zstd.compress_level(pv, 19u8) catch |_| Vec.[u8].new()
    let zskip = zstd.encode_skippable_frame(3u8, "HDRMETA") catch |_| Vec.[u8].new()
    var zcat = Vec.[u8].new()
    Vec.extend_from_slice(inout zcat, Vec.as_slice(zskip))
    Vec.extend_from_slice(inout zcat, Vec.as_slice(zs19))
    let zdict_obj = zstd.ZstdDict.from_bytes(dict) catch |_| zstd.ZstdDict.empty()
    let zs_dict = zstd.compress_with_dict(pv, in zdict_obj, 9u8) catch |_| Vec.[u8].new()

    let h0 = hex.encode(pv)
    let h1 = hex.encode(dict)
    let h2 = hex.encode(Vec.as_slice(z9))
    let h3 = hex.encode(Vec.as_slice(z_fdict))
    let h4 = hex.encode(Vec.as_slice(g_hdr))
    let h5 = hex.encode(Vec.as_slice(zip64))
    let h6 = hex.encode(Vec.as_slice(zcat))
    let h7 = hex.encode(Vec.as_slice(zs_dict))
    io.println(String.as_str(h0))
    io.println(String.as_str(h1))
    io.println(String.as_str(h2))
    io.println(String.as_str(h3))
    io.println(String.as_str(h4))
    io.println(String.as_str(h5))
    io.println(String.as_str(h6))
    io.println(String.as_str(h7))
}
)stria"));

    const ProcResult encRun = runCommand({STRIA_BIN_PATH, "run", encFile.string()});
    ASSERT_EQ(encRun.exitCode, 0) << encRun.stderrText;
    EXPECT_TRUE(encRun.stderrText.empty()) << encRun.stderrText;
    const auto encLines = splitLines(encRun.stdoutText);
    ASSERT_EQ(encLines.size(), 8u) << encRun.stdoutText;

    const std::string pyVerifyStria = R"py(
import gzip, io, os, subprocess, sys, tempfile, zipfile, zlib

orig = bytes.fromhex(sys.argv[1])
zdict = bytes.fromhex(sys.argv[2])
z9 = bytes.fromhex(sys.argv[3])
z_fdict = bytes.fromhex(sys.argv[4])
g_hdr = bytes.fromhex(sys.argv[5])
zip64 = bytes.fromhex(sys.argv[6])
zcat = bytes.fromhex(sys.argv[7])
zs_dict = bytes.fromhex(sys.argv[8])
has_zstd = (sys.argv[9] == "1")

if zlib.decompress(z9) != orig:
    raise SystemExit("zlib level 9 mismatch")
do = zlib.decompressobj(zdict=zdict)
if do.decompress(z_fdict) + do.flush() != orig:
    raise SystemExit("zlib FDICT mismatch")
if gzip.decompress(g_hdr) != orig:
    raise SystemExit("gzip with header mismatch")

with zipfile.ZipFile(io.BytesIO(zip64), "r") as zf:
    if zf.comment != b"stria-zip64":
        raise SystemExit(f"zip64 comment mismatch: {zf.comment!r}")
    if zf.testzip() is not None:
        raise SystemExit("zip64 testzip failed")
    if zf.read("data/payload.json") != orig:
        raise SystemExit("zip64 payload mismatch")
    if zf.read("data/stored.txt") != b"raw-item":
        raise SystemExit("zip64 stored mismatch")
    info = zf.getinfo("data/payload.json")
    if (info.external_attr >> 16) != 0o100755:
        raise SystemExit(f"zip64 unix mode mismatch: {info.external_attr >> 16:#o}")
    if info.comment != b"z64-entry":
        raise SystemExit(f"zip64 entry comment mismatch: {info.comment!r}")

if has_zstd:
    p1 = subprocess.run(["zstd", "-d", "--stdout"], input=zcat, capture_output=True, check=True, timeout=30)
    if p1.stdout != orig:
        raise SystemExit("zstd skippable+level19 mismatch")
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(zdict)
        dict_path = tf.name
    try:
        p2 = subprocess.run(["zstd", "-d", "-D", dict_path, "--stdout"], input=zs_dict, capture_output=True, check=True, timeout=30)
        if p2.stdout != orig:
            raise SystemExit("zstd raw dict mismatch")
    finally:
        os.unlink(dict_path)

print("py-verified-stria")
)py";

    const ProcResult pyCheck = runCommand({
        "python3",
        "-I",
        "-c",
        pyVerifyStria,
        encLines[0],
        encLines[1],
        encLines[2],
        encLines[3],
        encLines[4],
        encLines[5],
        encLines[6],
        encLines[7],
        hasZstd ? "1" : "0",
    });
    ASSERT_EQ(pyCheck.exitCode, 0) << pyCheck.stderrText;
    EXPECT_TRUE(pyCheck.stderrText.empty()) << pyCheck.stderrText;
    EXPECT_EQ(pyCheck.stdoutText, "py-verified-stria\n");

    // 2. Python and zstd CLI produce FDICT zlib, multi-member gzip, data-descriptor ZIP, ZIP64 ZIP,
    //    and a trained formatted zstd dictionary (0xEC30A437) + multi-frame zstd stream for Stria to decode.
    const std::string pyGenRef = R"py(
import gzip, io, os, subprocess, sys, tempfile, zipfile, zlib

has_zstd = (sys.argv[1] == "1")
orig = (
    b'{"service":"interop","msg":"dynamic huffman and dictionary payload!","seq":1}\n' * 12
    + b'{"service":"interop","msg":"second pattern for compression ratio test","seq":2}\n' * 10
)
zdict = b'{"service":"interop","msg":"dynamic huffman and dictionary payload!","seq":'

co = zlib.compressobj(level=9, zdict=zdict)
z_fdict = co.compress(orig) + co.flush()

gbuf1 = io.BytesIO()
with gzip.GzipFile(filename="member1.txt", mode="wb", fileobj=gbuf1, compresslevel=9, mtime=1710000000) as gf:
    gf.write(orig[:len(orig)//2])
gbuf2 = io.BytesIO()
with gzip.GzipFile(filename="member2.txt", mode="wb", fileobj=gbuf2, compresslevel=1, mtime=1710000001) as gf:
    gf.write(orig[len(orig)//2:])
g_multi = gbuf1.getvalue() + gbuf2.getvalue()

class NonSeekableSink:
    def __init__(self, buf):
        self.buf = buf
    def seekable(self):
        return False
    def writable(self):
        return True
    def write(self, data):
        return self.buf.write(data)
    def flush(self):
        pass

zdd_buf = io.BytesIO()
with zipfile.ZipFile(NonSeekableSink(zdd_buf), "w", compression=zipfile.ZIP_DEFLATED) as zf:
    with zf.open("dd.txt", "w") as sf:
        sf.write(orig)

z64_buf = io.BytesIO()
old_limit = zipfile.ZIP64_LIMIT
zipfile.ZIP64_LIMIT = 1
try:
    with zipfile.ZipFile(z64_buf, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
        with zf.open("z64.txt", "w", force_zip64=True) as sf:
            sf.write(orig)
finally:
    zipfile.ZIP64_LIMIT = old_limit

zs_dict_hex = ""
zs_frame_hex = ""
if has_zstd:
    with tempfile.TemporaryDirectory() as td:
        samples = []
        for idx in range(16):
            sp = os.path.join(td, f"s{idx}.json")
            with open(sp, "wb") as f:
                f.write((f'{{"service":"interop","msg":"sample_{idx}_shared_prefix_text","seq":{idx}}}\n'.encode() * 4))
            samples.append(sp)
        dp = os.path.join(td, "trained.dict")
        subprocess.run(["zstd", "--train", "--maxdict=4096", "-o", dp] + samples, capture_output=True, check=True, timeout=30)
        with open(dp, "rb") as f:
            zs_dict_hex = f.read().hex()
        p1 = subprocess.run(["zstd", "-c", "--check", "-D", dp, "-5"], input=orig[:len(orig)//2], capture_output=True, check=True, timeout=30)
        p2 = subprocess.run(["zstd", "-c", "--check", "-D", dp, "-9"], input=orig[len(orig)//2:], capture_output=True, check=True, timeout=30)
        zs_frame_hex = (p1.stdout + p2.stdout).hex()

print(orig.hex())
print(zdict.hex())
print(z_fdict.hex())
print(g_multi.hex())
print(zdd_buf.getvalue().hex())
print(z64_buf.getvalue().hex())
print(zs_dict_hex)
print(zs_frame_hex)
)py";

    const ProcResult genRef = runCommand({"python3", "-I", "-c", pyGenRef, hasZstd ? "1" : "0"});
    ASSERT_EQ(genRef.exitCode, 0) << genRef.stderrText;
    const auto refLines = splitLines(genRef.stdoutText);
    ASSERT_GE(refLines.size(), 6u) << genRef.stdoutText;

    std::ostringstream decSrc;
    decSrc << R"stria(
module stria_dec

import std/archive/zip as zip
import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/compress/zstd as zstd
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
    let orig = hex.decode(")stria"
           << refLines[0] << R"stria(") catch |_| Vec.[u8].new()
    let zdict = hex.decode(")stria"
           << refLines[1] << R"stria(") catch |_| Vec.[u8].new()
    let z_fdict = hex.decode(")stria"
           << refLines[2] << R"stria(") catch |_| Vec.[u8].new()
    let g_multi = hex.decode(")stria"
           << refLines[3] << R"stria(") catch |_| Vec.[u8].new()
    let zdd = hex.decode(")stria"
           << refLines[4] << R"stria(") catch |_| Vec.[u8].new()
    let z64 = hex.decode(")stria"
           << refLines[5] << R"stria(") catch |_| Vec.[u8].new()

    let ov = Vec.as_slice(orig)

    // Stria decodes Python FDICT zlib output.
    let zd_out = deflate.zlib_decompress_with_dict(Vec.as_slice(z_fdict), Vec.as_slice(zdict)) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(zd_out), ov))

    // Python multi-member gzip header + one-shot + streaming decode.
    let gh = gzip.read_header(Vec.as_slice(g_multi)) catch |_| gzip.GzipHeader.new()
    assert(gh.has_filename and (String.as_str(gh.filename) == "member1.txt") and (gh.mtime == 1710000000u32))
    let gm_out = gzip.decompress(Vec.as_slice(g_multi)) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(gm_out), ov))
    var gdec = gzip.GzipDecoder.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(g_multi)))
    var gs_out = Vec.[u8].new()
    let _ = (stream.read_to_end(inout gdec, inout gs_out) catch |_| 0usize)
    assert(bytes_eq(Vec.as_slice(gs_out), ov))

    // Stria decodes Python data-descriptor ZIP and ZIP64 ZIP archives.
    let za_dd = zip.ZipArchive.from_vec(move zdd) catch |_| zip.ZipArchive.empty()
    assert(zip.ZipArchive.entry_has_data_descriptor(in za_dd, 0usize) catch |_| false)
    let dd_out = zip.ZipArchive.read_entry_by_name(in za_dd, "dd.txt") catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(dd_out), ov))

    let za_64 = zip.ZipArchive.from_vec(move z64) catch |_| zip.ZipArchive.empty()
    assert(zip.ZipArchive.is_zip64(in za_64))
    let z64_out = zip.ZipArchive.read_entry_by_name(in za_64, "z64.txt") catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(z64_out), ov))
)stria";

    if (hasZstd) {
        ASSERT_GE(refLines.size(), 8u);
        ASSERT_FALSE(refLines[6].empty());
        ASSERT_FALSE(refLines[7].empty());
        decSrc << R"stria(
    // Real zstd --train formatted dictionary (0xEC30A437) + multi-frame dictionary stream.
    let zsd_raw = hex.decode(")stria"
               << refLines[6] << R"stria(") catch |_| Vec.[u8].new()
    let zsf_raw = hex.decode(")stria"
               << refLines[7] << R"stria(") catch |_| Vec.[u8].new()
    let zsd = zstd.ZstdDict.from_bytes(Vec.as_slice(zsd_raw)) catch |_| zstd.ZstdDict.empty()
    assert(zstd.ZstdDict.is_formatted(in zsd))
    assert(zstd.ZstdDict.dict_id(in zsd) != 0u32)
    let zsf_out = zstd.decompress_with_dict(Vec.as_slice(zsf_raw), in zsd) catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(zsf_out), ov))

    let zsd_clone = zstd.ZstdDict.clone(in zsd)
    var zs_dec = zstd.ZstdDecoder.[stream.Cursor].with_dict(
        zstd.ZstdDecoder.[stream.Cursor].new(stream.Cursor.from_bytes(Vec.as_slice(zsf_raw))),
        move zsd_clone,
    )
    var zs_sout = Vec.[u8].new()
    let _ = (stream.read_to_end(inout zs_dec, inout zs_sout) catch |_| 0usize)
    assert(bytes_eq(Vec.as_slice(zs_sout), ov))
)stria";
    }

    decSrc << R"stria(
    io.println("stria-verified-ref")
}
)stria";

    const auto decFile = guard.path() / "stria_dec.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(decFile, decSrc.str()));
    const ProcResult decRun = runCommand({STRIA_BIN_PATH, "run", decFile.string()});
    EXPECT_EQ(decRun.exitCode, 0) << decRun.stderrText;
    EXPECT_TRUE(decRun.stderrText.empty()) << decRun.stderrText;
    EXPECT_EQ(decRun.stdoutText, "stria-verified-ref\n");
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdCompressArchiveFullSpecTest, SelfHostNativeCrossTargetsAndNativeElf64)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDirStrVal = stdDirStr();
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir("stria_compress_full_spec_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const std::vector<std::string> mods(std::begin(kFullSpecModules), std::end(kFullSpecModules));
    const std::vector<std::string> targets(std::begin(kAllSixTargetTriples), std::end(kAllSixTargetTriples));
    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedFullSpecProgram));
    const auto selfCPath = guard.path() / "selfhost_full_spec.c";
    const auto selfCBin = guard.path() / "selfhost_full_spec_c11";
    const auto nativeBin = guard.path() / "selfhost_full_spec_native";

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
                    selfBuilt = StriaSelfHost::buildStandaloneProgram(selfCPath, compilers[0], selfCBin, buildErr);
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
    EXPECT_EQ(runSelfC.stdoutText, "full-spec-ok\n");

    ASSERT_EQ(buildNative.exitCode, 0) << "stdout:\n"
                                       << buildNative.stdoutText << "\nstderr:\n"
                                       << buildNative.stderrText;
    EXPECT_TRUE(buildNative.stderrText.empty()) << buildNative.stderrText;
    ASSERT_EQ(runNative.exitCode, 0) << runNative.stderrText;
    EXPECT_TRUE(runNative.stderrText.empty()) << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, "full-spec-ok\n");
}
#endif

} // namespace StdCompressArchiveFullSpecDetail
