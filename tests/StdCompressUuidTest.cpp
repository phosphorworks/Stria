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

namespace StdCompressUuidDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, workDir, binPrefix, compilers);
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

TEST(StdCompressUuidTest, NewModulesPassFilteredStriaTest)
{
    std::vector<std::string> mods = {
        "compress/deflate.stria", "compress/gzip.stria", "compress/zstd.stria", "compress.stria",
        "encoding/leb128.stria",  "archive/tar.stria",   "archive/zip.stria",   "archive.stria",
    };
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    mods.emplace_back("uuid.stria");
    const ProcResult res = StriaSelfHost::runStdModuleBatchInlineTests(selfHost->native.string(), selfHost->stdDir,
                                                                       mods, {"--backend=native"}, {}, true);
#else
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const ProcResult res = StriaSelfHost::runStdModuleBatchInlineTests(STRIA_BIN_PATH, stdDir, mods);
#endif
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    for (const auto& mod : mods) {
        const std::string modFilter = StriaSelfHost::stdModuleFilter(mod);
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << mod << "\n" << res.stdoutText;
    }
}

TEST(StdCompressUuidTest, CombinedCompositionRunsCleanlyUnderStrictC11)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_comp_uuid_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "compuuid"
version = "0.1.0"
)"));

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    constexpr std::string_view kMainSrc = R"(
module main

import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/compress/zstd as zstd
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

fn main() needs Alloc {
    let id4 = uuid.Uuid.new_v4() catch |_| {
        assert(false)
        uuid.Uuid.nil()
    }
    let id7 = uuid.Uuid.new_v7() catch |_| {
        assert(false)
        uuid.Uuid.nil()
    }
    assert((uuid.Uuid.version(id4) == 4u8) and (uuid.Uuid.variant(id4) == 2u8))
    assert((uuid.Uuid.version(id7) == 7u8) and (uuid.Uuid.variant(id7) == 2u8))
    let s4 = uuid.Uuid.format(id4)
    let s7 = uuid.Uuid.format(id7)
    let p4 = uuid.Uuid.parse(String.as_str(s4)) catch |_| {
        assert(false)
        uuid.Uuid.nil()
    }
    let p7 = uuid.Uuid.parse(String.as_str(s7)) catch |_| {
        assert(false)
        uuid.Uuid.nil()
    }
    assert(uuid.Uuid.eq(in id4, in p4) and uuid.Uuid.eq(in id7, in p7))

    var payload = Vec.[u8].with_capacity(4096usize)
    for _ in 0usize..32usize {
        Vec.extend_from_slice(inout payload, String.as_bytes(s4))
        Vec.push(inout payload, ':')
        Vec.extend_from_slice(inout payload, String.as_bytes(s7))
        Vec.push(inout payload, '\n')
    }
    let pview = Vec.as_slice(payload)

    let z_raw = deflate.zlib_compress(pview)
    assert(Vec.len(z_raw) < (Slice.len(pview) / 4usize))
    let z_dec = deflate.zlib_decompress(Vec.as_slice(z_raw)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(z_dec), pview))

    let g_raw = gzip.compress(pview)
    assert(Vec.len(g_raw) < (Slice.len(pview) / 4usize))
    let g_dec = gzip.decompress(Vec.as_slice(g_raw)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(g_dec), pview))

    let zs_raw = zstd.compress_with_checksum(pview)
    assert(Vec.len(zs_raw) < (Slice.len(pview) / 4usize))
    let zs_dec = zstd.decompress(Vec.as_slice(zs_raw)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(zs_dec), pview))

    io.println("compress-uuid ok")
}
)";
#else
    constexpr std::string_view kMainSrc = R"(
module main

import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/compress/zstd as zstd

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
    var payload = Vec.[u8].with_capacity(2048usize)
    for _ in 0usize..64usize {
        Vec.extend_from_slice(inout payload, "017f22e2-79b0-7a11-bb22-334455667788\n")
    }
    let pview = Vec.as_slice(payload)

    let z_raw = deflate.zlib_compress(pview)
    let z_dec = deflate.zlib_decompress(Vec.as_slice(z_raw)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(z_dec), pview))

    let g_raw = gzip.compress(pview)
    let g_dec = gzip.decompress(Vec.as_slice(g_raw)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(g_dec), pview))

    let zs_raw = zstd.compress_with_checksum(pview)
    let zs_dec = zstd.decompress(Vec.as_slice(zs_raw)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(zs_dec), pview))

    io.println("compress-uuid ok")
}
)";
#endif

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kMainSrc));

    const auto cPath = guard.path() / "compuuid.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "compress-uuid ok\n", "compuuid_cc");
}

TEST(StdCompressUuidTest, CrossInteropWithSystemPythonZlibGzipAndZstd)
{
    const bool hasPython = StriaTest::hasExecutableInPath("python3");
    const bool hasZstd = StriaTest::hasExecutableInPath("zstd");
    if (!hasPython) {
        GTEST_SKIP() << "python3 not found in PATH";
    }

    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_comp_interop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Encode with Stria and verify with python3 (zlib/gzip) and the zstd CLI.
    const auto encFile = guard.path() / "encode.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(encFile, R"(
module enc_interop

import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/compress/zstd as zstd
import std/encoding/hex as hex

fn main() needs Alloc {
    var payload = Vec.[u8].with_capacity(2048usize)
    for _ in 0usize..24usize {
        Vec.extend_from_slice(inout payload, "Cross-interop verification payload for zlib, gzip, and zstd! ")
    }
    let pv = Vec.as_slice(payload)
    let z_buf = deflate.zlib_compress(pv)
    let g_buf = gzip.compress(pv)
    let zs_buf = zstd.compress_with_checksum(pv)
    let p_hex = hex.encode(pv)
    let z_hex = hex.encode(Vec.as_slice(z_buf))
    let g_hex = hex.encode(Vec.as_slice(g_buf))
    let zs_hex = hex.encode(Vec.as_slice(zs_buf))
    io.println(String.as_str(p_hex))
    io.println(String.as_str(z_hex))
    io.println(String.as_str(g_hex))
    io.println(String.as_str(zs_hex))
}
)"));

    const ProcResult encRun = runCommand({STRIA_BIN_PATH, "run", encFile.string()});
    ASSERT_EQ(encRun.exitCode, 0) << encRun.stderrText;
    EXPECT_TRUE(encRun.stderrText.empty()) << encRun.stderrText;
    const auto lines = splitLines(encRun.stdoutText);
    ASSERT_EQ(lines.size(), 4u) << encRun.stdoutText;

    {
        const std::string pyVerify = R"(
import sys, zlib, gzip
orig = bytes.fromhex(sys.argv[1])
z_out = zlib.decompress(bytes.fromhex(sys.argv[2]))
g_out = gzip.decompress(bytes.fromhex(sys.argv[3]))
if z_out != orig:
    raise SystemExit(f"zlib mismatch: {len(z_out)} vs {len(orig)}")
if g_out != orig:
    raise SystemExit(f"gzip mismatch: {len(g_out)} vs {len(orig)}")
print("py-ok")
)";
        const ProcResult pyRes = runCommand({"python3", "-I", "-c", pyVerify, lines[0], lines[1], lines[2]});
        EXPECT_EQ(pyRes.exitCode, 0) << pyRes.stderrText;
        EXPECT_EQ(pyRes.stdoutText, "py-ok\n");
    }

    if (hasZstd) {
        const std::string pyZstdVerify = R"(
import sys, subprocess
orig = bytes.fromhex(sys.argv[1])
frame = bytes.fromhex(sys.argv[2])
p = subprocess.run(["zstd", "-d", "--stdout"], input=frame, capture_output=True, check=True, timeout=30)
if p.stdout != orig:
    raise SystemExit(f"zstd mismatch: {len(p.stdout)} vs {len(orig)}")
print("zstd-ok")
)";
        const ProcResult zsRes = runCommand({"python3", "-I", "-c", pyZstdVerify, lines[0], lines[3]});
        EXPECT_EQ(zsRes.exitCode, 0) << zsRes.stderrText;
        EXPECT_EQ(zsRes.stdoutText, "zstd-ok\n");

        // Test a multi-block (>128 KiB) zstd frame produced by zstd -3 to exercise treeless
        // literals, repeat-mode FSE tables, and cross-block LZ77 offsets.
        const std::string pyMultiBlock = R"(
import hashlib, subprocess
chunk = (
    b"Multi-block Zstandard verification payload exercising treeless Huffman literals, "
    b"repeat-mode FSE sequence tables, and cross-block back-reference offsets! 0123456789 "
)
orig = (chunk * 900) + bytes(range(256)) * 16
p = subprocess.run(["zstd", "-c", "--check", "-3"], input=orig, capture_output=True, check=True, timeout=30)
print(len(orig))
print(hashlib.sha256(orig).hexdigest())
print(p.stdout.hex())
)";
        const ProcResult mbGen = runCommand({"python3", "-I", "-c", pyMultiBlock});
        ASSERT_EQ(mbGen.exitCode, 0) << mbGen.stderrText;
        const auto mbLines = splitLines(mbGen.stdoutText);
        ASSERT_EQ(mbLines.size(), 3u);

        std::ostringstream mbSrc;
        mbSrc << R"(
module mb_interop

import std/compress/zstd as zstd
import std/encoding/hex as hex
import std/hash/sha256 as sha256

fn main() needs Alloc {
    let frame = hex.decode(")"
              << mbLines[2] << R"(") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let dec = zstd.decompress(Vec.as_slice(frame)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.len(dec) == )"
              << mbLines[0] << R"(usize)
    let digest = sha256.hash_bytes(Vec.as_slice(dec))
    let digest_hex = hex.encode(Slice.as_view(digest))
    assert(String.as_str(digest_hex) == ")"
              << mbLines[1] << R"(")
    io.println("multiblock-ok")
}
)";
        const auto mbFile = guard.path() / "multiblock.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(mbFile, mbSrc.str()));
        const ProcResult mbRun = runCommand({STRIA_BIN_PATH, "run", mbFile.string()});
        EXPECT_EQ(mbRun.exitCode, 0) << mbRun.stderrText;
        EXPECT_TRUE(mbRun.stderrText.empty()) << mbRun.stderrText;
        EXPECT_EQ(mbRun.stdoutText, "multiblock-ok\n");
    }

    // Encode with python3 (zlib/gzip) and the zstd CLI and verify with Stria.
    {
        const std::string pyGen = R"(
import sys, zlib, gzip, subprocess
has_zstd = (sys.argv[1] == "1")
orig = (
    b"Stria stdlib interop corpus with mixed ASCII, symbols, and repetition: "
    b"alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau! "
) * 14 + bytes(range(0, 256)) * 2
z_hex = zlib.compress(orig, level=9).hex()
g_hex = gzip.compress(orig, compresslevel=9).hex()
zs_hex = ""
if has_zstd:
    p = subprocess.run(["zstd", "-c", "--check", "-5"], input=orig, capture_output=True, check=True, timeout=30)
    zs_hex = p.stdout.hex()
print(orig.hex())
print(z_hex)
print(g_hex)
print(zs_hex)
)";
        const ProcResult genRes = runCommand({"python3", "-I", "-c", pyGen, hasZstd ? "1" : "0"});
        ASSERT_EQ(genRes.exitCode, 0) << genRes.stderrText;
        const auto glines = splitLines(genRes.stdoutText);
        ASSERT_GE(glines.size(), 3u) << genRes.stdoutText;
        if (hasZstd) {
            ASSERT_GE(glines.size(), 4u) << genRes.stdoutText;
            ASSERT_FALSE(glines[3].empty()) << genRes.stdoutText;
        }

        std::ostringstream decSrc;
        decSrc << R"(
module dec_interop

import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/compress/zstd as zstd
import std/encoding/hex as hex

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
    let orig = hex.decode(")"
               << glines[0] << R"(") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let z_in = hex.decode(")"
               << glines[1] << R"(") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let g_in = hex.decode(")"
               << glines[2] << R"(") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let z_dec = deflate.zlib_decompress(Vec.as_slice(z_in)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let g_dec = gzip.decompress(Vec.as_slice(g_in)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(z_dec), Vec.as_slice(orig)))
    assert(bytes_eq(Vec.as_slice(g_dec), Vec.as_slice(orig)))
)";
        if (hasZstd) {
            decSrc << R"(    let zs_in = hex.decode(")" << glines[3] << R"(") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let zs_dec = zstd.decompress(Vec.as_slice(zs_in)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(zs_dec), Vec.as_slice(orig)))
)";
        }
        decSrc << R"(    io.println("decode-interop ok")
}
)";

        const auto decFile = guard.path() / "decode.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(decFile, decSrc.str()));
        const ProcResult decRun = runCommand({STRIA_BIN_PATH, "run", decFile.string()});
        EXPECT_EQ(decRun.exitCode, 0) << decRun.stderrText;
        EXPECT_TRUE(decRun.stderrText.empty()) << decRun.stderrText;
        EXPECT_EQ(decRun.stdoutText, "decode-interop ok\n");
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdCompressUuidTest, SelfHostNativeTypechecksAllFourModulesAndCombinedProgram)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_comp_uuid_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& selfHostBin = selfHost->native;
    const std::filesystem::path& stdDir = selfHost->stdDir;

    const char* modules[] = {
        "compress/deflate.stria",
        "compress/gzip.stria",
        "compress/zstd.stria",
        "uuid.stria",
    };
    for (const char* mod : modules) {
        SCOPED_TRACE(mod);
        const auto modPath = stdDir / mod;
        const ProcResult res = runCommand({selfHostBin.string(), "check", "--json", modPath.string()});
        EXPECT_EQ(res.exitCode, 0) << mod << " stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << mod << " stderr:\n" << res.stderrText;
        EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << mod << ":\n" << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << mod << ":\n" << res.stdoutText;
    }

    const auto combinedFile = guard.path() / "combined_gen2.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(combinedFile, R"(
module combined_gen2

import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/compress/zstd as zstd
import std/uuid as uuid

fn main() needs Alloc {
    let u = uuid.Uuid.new_v7() catch |_| {
        assert(false)
        uuid.Uuid.nil()
    }
    let s = uuid.Uuid.format(u)
    let raw = String.as_bytes(s)
    let z = deflate.zlib_compress(raw)
    let g = gzip.compress(raw)
    let zs = zstd.compress_with_checksum(raw)
    let _ = deflate.zlib_decompress(Vec.as_slice(z)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let _ = gzip.decompress(Vec.as_slice(g)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    let _ = zstd.decompress(Vec.as_slice(zs)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
}
)"));

    const ProcResult combRes = runCommand({selfHostBin.string(), "check", "--json", combinedFile.string()});
    EXPECT_EQ(combRes.exitCode, 0) << combRes.stdoutText << "\n" << combRes.stderrText;
    EXPECT_TRUE(combRes.stderrText.empty()) << combRes.stderrText;
    EXPECT_NE(combRes.stdoutText.find("\"ok\":true"), std::string::npos) << combRes.stdoutText;
    EXPECT_NE(combRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << combRes.stdoutText;
}

TEST(StdCompressUuidTest, SelfHostNativeChecksCompressArchiveAndLeb128Modules)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    const char* modules[] = {
        "compress/deflate.stria", "compress/gzip.stria", "compress/zstd.stria", "compress.stria",
        "encoding/leb128.stria",  "archive/tar.stria",   "archive/zip.stria",   "archive.stria",
    };
    for (const char* mod : modules) {
        SCOPED_TRACE(mod);
        const auto modPath = stdDir / mod;
        const ProcResult res = runCommand({selfHost->native.string(), "check", "--json", modPath.string()});
        EXPECT_EQ(res.exitCode, 0) << mod << " stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << mod << " stderr:\n" << res.stderrText;
        EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << mod << ":\n" << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << mod << ":\n" << res.stdoutText;
    }
}
#endif

TEST(StdCompressUuidTest, StreamingCompressArchiveAndLeb128ThreeBackendParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_comp_arch_leb_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "comparchleb"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/archive as archive
import std/archive/tar as tar
import std/archive/zip as zip
import std/compress as compress
import std/compress/deflate as deflate
import std/compress/gzip as gzip
import std/compress/zstd as zstd
import std/encoding/leb128 as leb128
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

fn exercise_all() needs Alloc {
    // 1. LEB128 slice and stream round-trip.
    var lcur = stream.Cursor.new()
    let i64_min = bitcast.[i64](0x8000000000000000u64)
    let _ = (leb128.write_u64(inout lcur, 18446744073709551615u64) catch |_| 0usize)
    let _ = (leb128.write_i64(inout lcur, i64_min) catch |_| 0usize)
    let _ = (leb128.write_u32(inout lcur, 624485u32) catch |_| 0usize)
    let _ = (leb128.write_i32(inout lcur, -123456) catch |_| 0usize)
    let _ = (stream.rewind(inout lcur) catch |_| assert(false))
    assert((leb128.read_u64(inout lcur) catch |_| 0u64) == 18446744073709551615u64)
    assert((leb128.read_i64(inout lcur) catch |_| 0i64) == i64_min)
    assert((leb128.read_u32(inout lcur) catch |_| 0u32) == 624485u32)
    assert((leb128.read_i32(inout lcur) catch |_| 0) == -123456)

    // 2. Streaming DEFLATE, GZIP, and ZSTD adapters.
    var sample = Vec.[u8].with_capacity(2048usize)
    for _ in 0usize..48usize {
        Vec.extend_from_slice(inout sample, "three-backend streaming parity check! 0123456789\n")
    }
    let sv = Vec.as_slice(sample)

    var dw = deflate.DeflateWriter.[stream.Cursor].new(stream.Cursor.new())
    let _ = (stream.write_all(inout dw, Slice.sub(sv, 0usize, 500usize)) catch |_| assert(false))
    let _ = (deflate.DeflateWriter.[stream.Cursor].flush(inout dw) catch |_| assert(false))
    let _ = (stream.write_all(inout dw, Slice.sub(sv, 500usize, Slice.len(sv))) catch |_| assert(false))
    let dcur = deflate.DeflateWriter.[stream.Cursor].finish(move dw) catch |_| stream.Cursor.new()
    var dr = deflate.DeflateReader.[stream.Cursor].new(stream.Cursor.from_bytes(stream.Cursor.as_slice(in dcur)))
    var dout = stream.Cursor.new()
    let _ = (stream.copy(inout dr, inout dout) catch |_| 0u64)
    assert(bytes_eq(stream.Cursor.as_slice(in dout), sv))

    var zw = zstd.ZstdWriter.[stream.Cursor].new(stream.Cursor.new())
    let _ = (stream.write_all(inout zw, Slice.sub(sv, 0usize, 700usize)) catch |_| assert(false))
    let _ = (zstd.ZstdWriter.[stream.Cursor].flush(inout zw) catch |_| assert(false))
    let _ = (stream.write_all(inout zw, Slice.sub(sv, 700usize, Slice.len(sv))) catch |_| assert(false))
    let zcur = zstd.ZstdWriter.[stream.Cursor].finish(move zw) catch |_| stream.Cursor.new()
    var zr = zstd.ZstdReader.[stream.Cursor].new(stream.Cursor.from_bytes(stream.Cursor.as_slice(in zcur)))
    var zout = stream.Cursor.new()
    let _ = (stream.copy(inout zr, inout zout) catch |_| 0u64)
    assert(bytes_eq(stream.Cursor.as_slice(in zout), sv))

    // 3. Streaming .tar.gz with PAX long path over GzipWriter and GzipReader.
    var long_name = String.from_str("bundle/")
    for _ in 0usize..10usize {
        String.push_str(inout long_name, "nested_archive_segment/")
    }
    String.push_str(inout long_name, "payload.txt")
    assert(archive.is_safe_archive_path(String.as_str(long_name)))
    assert(!archive.is_safe_archive_path("../traversal.txt"))

    let gzw = gzip.GzipWriter.[stream.Cursor].new(stream.Cursor.new())
    var tw = tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].new(move gzw)
    let _ = (tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].append_dir(inout tw, "bundle/") catch |_| assert(false))
    let _ = (tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].append_file(inout tw, String.as_str(long_name), sv) catch |_| assert(false))
    let gzw2 = tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].finish(move tw) catch |_| {
        assert(false)
        gzip.GzipWriter.[stream.Cursor].new(stream.Cursor.new())
    }
    let tgz = gzip.GzipWriter.[stream.Cursor].finish(move gzw2) catch |_| stream.Cursor.new()

    let gzr = gzip.GzipReader.[stream.Cursor].new(stream.Cursor.from_bytes(stream.Cursor.as_slice(in tgz)))
    var tr = tar.TarReader.[gzip.GzipReader[stream.Cursor]].with_require_safe_paths(
        tar.TarReader.[gzip.GzipReader[stream.Cursor]].new(move gzr),
        true,
    )
    match tar.TarReader.[gzip.GzipReader[stream.Cursor]].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => assert(String.as_str(h.path) == "bundle/"),
        .None => assert(false),
    }
    match tar.TarReader.[gzip.GzipReader[stream.Cursor]].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert(String.as_str(h.path) == String.as_str(long_name))
            let got = tar.TarReader.[gzip.GzipReader[stream.Cursor]].read_entry_to_vec(inout tr) catch |_| Vec.[u8].new()
            assert(bytes_eq(Vec.as_slice(got), sv))
        }
        .None => assert(false),
    }

    // 4. ZIP Stored and Deflated round-trip through std/archive and std/compress facades.
    assert(compress.DEFAULT_MAX_OUTPUT == deflate.DEFAULT_MAX_OUTPUT)
    assert(archive.DEFAULT_MAX_ENTRY_BYTES == tar.DEFAULT_MAX_ENTRY_BYTES)
    let f_gz = compress.gzip_compress("facade-one-shot")
    let f_gz_dec = compress.gzip_decompress(Vec.as_slice(f_gz)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(f_gz_dec), "facade-one-shot"))
    let f_zs = compress.zstd_compress_with_checksum("facade-zstd")
    let f_zs_dec = compress.zstd_decompress(Vec.as_slice(f_zs)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(f_zs_dec), "facade-zstd"))
    let f_df = compress.deflate_compress("facade-deflate")
    let f_df_dec = compress.deflate_decompress(Vec.as_slice(f_df)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(f_df_dec), "facade-deflate"))
    let f_zl = compress.zlib_compress("facade-zlib")
    let f_zl_dec = compress.zlib_decompress(Vec.as_slice(f_zl)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(bytes_eq(Vec.as_slice(f_zl_dec), "facade-zlib"))

    var f_dw: compress.DeflateWriter[stream.Cursor] = deflate.DeflateWriter.[stream.Cursor].new(stream.Cursor.new())
    let _ = (stream.write_str(inout f_dw, "alias-df") catch |_| assert(false))
    let f_dc = deflate.DeflateWriter.[stream.Cursor].finish(move f_dw) catch |_| stream.Cursor.new()
    var f_dr: compress.DeflateReader[stream.Cursor] = deflate.DeflateReader.[stream.Cursor].new(
        stream.Cursor.from_bytes(stream.Cursor.as_slice(in f_dc)),
    )
    var f_ds = String.new()
    let _ = (stream.read_to_string(inout f_dr, inout f_ds) catch |_| 0usize)
    assert(String.as_str(f_ds) == "alias-df")

    let zip_method: archive.CompressionMethod = zip.CompressionMethod.Deflated
    var zipw: archive.ZipWriter[stream.Cursor] = zip.ZipWriter.[stream.Cursor].new(stream.Cursor.new())
    let _ = (zip.ZipWriter.[stream.Cursor].set_comment(inout zipw, "parity-zip") catch |_| assert(false))
    let _ = (zip.ZipWriter.[stream.Cursor].add_file(inout zipw, "a.txt", "stored-data", zip.CompressionMethod.Stored) catch |_| assert(false))
    let _ = (zip.ZipWriter.[stream.Cursor].add_file(inout zipw, "b.txt", sv, zip_method) catch |_| assert(false))
    let zip_bytes = archive.finish_zip_to_vec(move zipw) catch |_| Vec.[u8].new()
    let zipr: archive.ZipReader = zip.ZipReader.from_vec(move zip_bytes) catch |_| zip.ZipReader.empty()
    assert(zip.ZipReader.len(in zipr) == 2usize)
    assert(zip.ZipReader.comment(in zipr) == "parity-zip")
    let zinfo: archive.ZipEntryInfo = zip.ZipReader.entry_at(in zipr, 1usize) catch |_| {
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
    assert(String.as_str(zinfo.name) == "b.txt")
    let zb = zip.ZipReader.read_entry_by_name(in zipr, "b.txt") catch |_| Vec.[u8].new()
    assert(bytes_eq(Vec.as_slice(zb), sv))
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(4194304usize, 4096usize)
    with Alloc = ta {
        exercise_all()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count > 0usize)
    assert(st.free_count == st.alloc_count)
    assert(st.live_allocs == 0usize)
    assert(st.live_bytes == 0usize)
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| assert(false))
    io.println("compress-archive-leb128-ok")
    0
}
)"));

    const auto bootCPath = guard.path() / "comparchleb_boot.c";
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto selfCPath = guard.path() / "comparchleb_self.c";
    const auto nativeBin = guard.path() / "comparchleb_native";

    ProcResult bootEmit;
    ProcResult selfEmit;
    ProcResult nativeBuild;
    ProcResult nativeRun;

    StriaTest::runInParallel(
        3U,
        [&](size_t lane) {
            if (lane == 0U) {
                bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", bootCPath.string()});
            } else if (lane == 1U) {
                selfEmit =
                    runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
            } else {
                nativeBuild = StriaTest::runCommandWithEnv({selfHost->native.string(), "build", guard.path().string(),
                                                            "--backend=native", "-o", nativeBin.string()},
                                                           {{"PATH", ""}});
                if (nativeBuild.exitCode == 0) {
                    nativeRun = runCommand({nativeBin.string()});
                }
            }
        },
        3U);

    ASSERT_EQ(bootEmit.exitCode, 0) << "stdout:\n" << bootEmit.stdoutText << "\nstderr:\n" << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    ASSERT_EQ(selfEmit.exitCode, 0) << "stdout:\n" << selfEmit.stdoutText << "\nstderr:\n" << selfEmit.stderrText;
    EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    std::vector<StriaSelfHost::MultiCompilerC11Result> bootRuns;
    std::vector<StriaSelfHost::MultiCompilerC11Result> selfRuns;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                bootRuns =
                    StriaSelfHost::buildAndRunStrictC11Parallel(bootCPath, guard.path(), "comparchleb_boot", compilers);
            } else {
                selfRuns =
                    StriaSelfHost::buildAndRunStrictC11Parallel(selfCPath, guard.path(), "comparchleb_self", compilers);
            }
        },
        2U);
    for (const auto& r : bootRuns) {
        SCOPED_TRACE("boot " + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "compress-archive-leb128-ok\n") << r.compiler;
    }
    for (const auto& r : selfRuns) {
        SCOPED_TRACE("self " + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "compress-archive-leb128-ok\n") << r.compiler;
    }

    ASSERT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                       << nativeBuild.stdoutText << "\nstderr:\n"
                                       << nativeBuild.stderrText;
    EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "compress-archive-leb128-ok\n");
#else
    // 1. Bootstrap C11 backend under strict -Wall -Wextra -Wpedantic -Werror.
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", bootCPath.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << "stdout:\n" << bootEmit.stdoutText << "\nstderr:\n" << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    compileAndRunStrictC11(bootCPath, guard.path(), "compress-archive-leb128-ok\n", "comparchleb_boot");
#endif
}

TEST(StdCompressUuidTest, CrossInteropTarAndZipWithSystemPython)
{
    if (!StriaTest::hasExecutableInPath("python3")) {
        GTEST_SKIP() << "python3 not found in PATH";
    }

    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_archive_py_interop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Stria creates a .tar.gz (with PAX long path + symlink) and a .zip (Stored + Deflated + comment),
    //    and Python tarfile + zipfile validate every entry and byte.
    const auto encFile = guard.path() / "arch_enc.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(encFile, R"(
module arch_enc

import std/archive/tar as tar
import std/archive/zip as zip
import std/compress/gzip as gzip
import std/encoding/hex as hex
import std/io/stream as stream

fn main() needs Alloc {
    var long_path = String.from_str("root/")
    for _ in 0usize..10usize {
        String.push_str(inout long_path, "pax_directory_segment/")
    }
    String.push_str(inout long_path, "deep.txt")

    let gzw = gzip.GzipWriter.[stream.Cursor].new(stream.Cursor.new())
    var tw = tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].new(move gzw)
    let _ = (tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].append_dir(inout tw, "root/") catch |_| assert(false))
    let _ = (tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].append_file(inout tw, "root/hello.txt", "Hello Python tarfile!") catch |_| assert(false))
    let _ = (tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].append_file(inout tw, String.as_str(long_path), "PAX deep content") catch |_| assert(false))
    let sym = tar.TarHeader.new_symlink("root/link", "hello.txt")
    let _ = (tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].append_header(inout tw, in sym) catch |_| assert(false))
    let gzw2 = tar.TarWriter.[gzip.GzipWriter[stream.Cursor]].finish(move tw) catch |_| {
        assert(false)
        gzip.GzipWriter.[stream.Cursor].new(stream.Cursor.new())
    }
    let tgz = gzip.GzipWriter.[stream.Cursor].finish(move gzw2) catch |_| stream.Cursor.new()

    var zw = zip.ZipWriter.[stream.Cursor].new(stream.Cursor.new())
    let _ = (zip.ZipWriter.[stream.Cursor].set_comment(inout zw, "hello-from-stria") catch |_| assert(false))
    let _ = (zip.ZipWriter.[stream.Cursor].add_directory(inout zw, "sub") catch |_| assert(false))
    let _ = (zip.ZipWriter.[stream.Cursor].add_file(inout zw, "sub/raw.txt", "stored-ok", zip.CompressionMethod.Stored) catch |_| assert(false))
    let _ = (zip.ZipWriter.[stream.Cursor].add_file(inout zw, "sub/comp.txt", "deflated-ok deflated-ok deflated-ok deflated-ok", zip.CompressionMethod.Deflated) catch |_| assert(false))
    let zvec = zip.finish_to_vec(move zw) catch |_| Vec.[u8].new()

    let tgz_hex = hex.encode(stream.Cursor.as_slice(in tgz))
    let zip_hex = hex.encode(Vec.as_slice(zvec))
    io.println(String.as_str(tgz_hex))
    io.println(String.as_str(zip_hex))
}
)"));

    const ProcResult encRun = runCommand({STRIA_BIN_PATH, "run", encFile.string()});
    ASSERT_EQ(encRun.exitCode, 0) << encRun.stderrText;
    EXPECT_TRUE(encRun.stderrText.empty()) << encRun.stderrText;
    const auto lines = splitLines(encRun.stdoutText);
    ASSERT_EQ(lines.size(), 2u) << encRun.stdoutText;

    const std::string pyVerify = R"(
import io, sys, tarfile, zipfile
tgz = bytes.fromhex(sys.argv[1])
zdata = bytes.fromhex(sys.argv[2])

long_path = "root/" + ("pax_directory_segment/" * 10) + "deep.txt"
with tarfile.open(fileobj=io.BytesIO(tgz), mode="r:gz") as tf:
    names = tf.getnames()
    if "root" not in names and "root/" not in names:
        raise SystemExit(f"missing root dir in tar: {names}")
    if tf.extractfile("root/hello.txt").read() != b"Hello Python tarfile!":
        raise SystemExit("tar root/hello.txt mismatch")
    if tf.extractfile(long_path).read() != b"PAX deep content":
        raise SystemExit("tar PAX long_path mismatch")
    li = tf.getmember("root/link")
    if not li.issym() or li.linkname != "hello.txt":
        raise SystemExit(f"tar symlink mismatch: {li.type} {li.linkname}")

with zipfile.ZipFile(io.BytesIO(zdata), "r") as zf:
    if zf.comment != b"hello-from-stria":
        raise SystemExit(f"zip comment mismatch: {zf.comment!r}")
    if zf.testzip() is not None:
        raise SystemExit("zip testzip failed")
    if zf.read("sub/raw.txt") != b"stored-ok":
        raise SystemExit("zip sub/raw.txt mismatch")
    if zf.read("sub/comp.txt") != b"deflated-ok deflated-ok deflated-ok deflated-ok":
        raise SystemExit("zip sub/comp.txt mismatch")

print("py-archive-ok")
)";
    const ProcResult pyRes = runCommand({"python3", "-I", "-c", pyVerify, lines[0], lines[1]});
    EXPECT_EQ(pyRes.exitCode, 0) << pyRes.stderrText;
    EXPECT_TRUE(pyRes.stderrText.empty()) << pyRes.stderrText;
    EXPECT_EQ(pyRes.stdoutText, "py-archive-ok\n");

    // 2. Python creates a PAX .tar.gz and a Deflated/Stored/data-descriptor .zip, and Stria verifies both.
    const std::string pyGen = R"(
import io, struct, tarfile, zipfile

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

tbuf = io.BytesIO()
long_path = "from_py/" + ("long_pax_folder/" * 8) + "note.txt"
with tarfile.open(fileobj=tbuf, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
    ti = tarfile.TarInfo(name=long_path)
    payload = b"Python PAX tar.gz payload!"
    ti.size = len(payload)
    tf.addfile(ti, io.BytesIO(payload))

zbuf = io.BytesIO()
with zipfile.ZipFile(NonSeekableSink(zbuf), "w") as zf:
    zf.comment = b"from-python-zip"
    zf.writestr("py/a.txt", b"stored-from-py", compress_type=zipfile.ZIP_STORED)
    zf.writestr("py/b.txt", b"compressed-from-py " * 20, compress_type=zipfile.ZIP_DEFLATED)
    with zf.open("py/streamed.txt", "w") as sf:
        sf.write(b"data-descriptor-entry-payload")

zraw = zbuf.getvalue()
# Verify the streamed entry actually carries general-purpose bit 3 (data descriptor) in its local header.
with zipfile.ZipFile(io.BytesIO(zraw), "r") as zchk:
    info = zchk.getinfo("py/streamed.txt")
    lflags = struct.unpack_from("<H", zraw, info.header_offset + 6)[0]
    if (lflags & 0x0008) == 0:
        raise SystemExit(f"expected data-descriptor bit 3 set, got flags={lflags:#x}")

print(tbuf.getvalue().hex())
print(zraw.hex())
)";
    const ProcResult genRes = runCommand({"python3", "-I", "-c", pyGen});
    ASSERT_EQ(genRes.exitCode, 0) << genRes.stderrText;
    EXPECT_TRUE(genRes.stderrText.empty()) << genRes.stderrText;
    const auto glines = splitLines(genRes.stdoutText);
    ASSERT_EQ(glines.size(), 2u);

    std::ostringstream decSrc;
    decSrc << R"(
module arch_dec

import std/archive/tar as tar
import std/archive/zip as zip
import std/compress/gzip as gzip
import std/encoding/hex as hex
import std/io/stream as stream

fn main() needs Alloc {
    let tgz = hex.decode(")"
           << glines[0] << R"(") catch |_| Vec.[u8].new()
    let zraw = hex.decode(")"
           << glines[1] << R"(") catch |_| Vec.[u8].new()

    var expected_long = String.with_capacity(200usize)
    String.push_str(inout expected_long, "from_py/")
    for _ in 0usize..8usize {
        String.push_str(inout expected_long, "long_pax_folder/")
    }
    String.push_str(inout expected_long, "note.txt")

    let gzr = gzip.GzipReader.[stream.Cursor].new(stream.Cursor.from_vec(move tgz))
    var tr = tar.TarReader.[gzip.GzipReader[stream.Cursor]].new(move gzr)
    match tar.TarReader.[gzip.GzipReader[stream.Cursor]].next_entry(inout tr) catch |_| Option.[tar.TarHeader].None {
        .Some(h) => {
            assert(String.as_str(h.path) == String.as_str(expected_long))
            let data = tar.TarReader.[gzip.GzipReader[stream.Cursor]].read_entry_to_vec(inout tr) catch |_| Vec.[u8].new()
            assert(Vec.as_slice(data) == "Python PAX tar.gz payload!")
        }
        .None => assert(false),
    }

    let zr = zip.ZipReader.from_vec(move zraw) catch |_| zip.ZipReader.empty()
    assert(zip.ZipReader.comment(in zr) == "from-python-zip")
    let za = zip.ZipReader.read_entry_by_name(in zr, "py/a.txt") catch |_| Vec.[u8].new()
    assert(Vec.as_slice(za) == "stored-from-py")
    let zb = zip.ZipReader.read_entry_by_name(in zr, "py/b.txt") catch |_| Vec.[u8].new()
    var exp_b = Vec.[u8].with_capacity(380usize)
    for _ in 0usize..20usize {
        Vec.extend_from_slice(inout exp_b, "compressed-from-py ")
    }
    assert(Vec.as_slice(zb) == Vec.as_slice(exp_b))
    let zs = zip.ZipReader.read_entry_by_name(in zr, "py/streamed.txt") catch |_| Vec.[u8].new()
    assert(Vec.as_slice(zs) == "data-descriptor-entry-payload")
    io.println("stria-archive-dec-ok")
}
)";
    const auto decFile = guard.path() / "arch_dec.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(decFile, decSrc.str()));
    const ProcResult decRun = runCommand({STRIA_BIN_PATH, "run", decFile.string()});
    EXPECT_EQ(decRun.exitCode, 0) << decRun.stderrText;
    EXPECT_TRUE(decRun.stderrText.empty()) << decRun.stderrText;
    EXPECT_EQ(decRun.stdoutText, "stria-archive-dec-ok\n");
}

} // namespace StdCompressUuidDetail
