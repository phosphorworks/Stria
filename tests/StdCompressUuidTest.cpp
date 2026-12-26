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

std::string moduleFilterForRelPath(std::string_view relPath)
{
    constexpr std::string_view kSuffix = ".stria";
    if (relPath.size() > kSuffix.size() && relPath.ends_with(kSuffix)) {
        relPath.remove_suffix(kSuffix.size());
    }
    return "std/" + std::string(relPath) + "::";
}

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1",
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
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    const char* portableModules[] = {
        "compress/deflate.stria",
        "compress/gzip.stria",
        "compress/zstd.stria",
    };
    for (const char* mod : portableModules) {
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
    const char* linuxModules[] = {
        "uuid.stria",
    };
    for (const char* mod : linuxModules) {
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

#if defined(__linux__) && defined(__x86_64__)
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

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "compress-uuid ok\n");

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

#if defined(__linux__) && defined(__x86_64__)
TEST(StdCompressUuidTest, SelfHostGen2TypechecksAllFourModulesAndCombinedProgram)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_comp_uuid_gen2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& gen2Bin = selfHost->gen2;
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
        const ProcResult res = runCommand({gen2Bin.string(), "check", "--json", modPath.string()});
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

    const ProcResult combRes = runCommand({gen2Bin.string(), "check", "--json", combinedFile.string()});
    EXPECT_EQ(combRes.exitCode, 0) << combRes.stdoutText << "\n" << combRes.stderrText;
    EXPECT_TRUE(combRes.stderrText.empty()) << combRes.stderrText;
    EXPECT_NE(combRes.stdoutText.find("\"ok\":true"), std::string::npos) << combRes.stdoutText;
    EXPECT_NE(combRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << combRes.stdoutText;
}
#endif

} // namespace StdCompressUuidDetail
