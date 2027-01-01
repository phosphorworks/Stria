// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "BuildCache.h"
#include "Diag.h"
#include "EmitC.h"
#include "Formatter.h"
#include "Lexer.h"
#include "Linter.h"
#include "ModuleGraph.h"
#include "Parser.h"
#include "SelfHostTestHelpers.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/stat.h>
#endif

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace EmbedBytesTestDetail {

using StriaTest::makeUniqueTempDir;
using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::ScopedSetEnv;
using StriaTest::TempDirGuard;
using StriaTest::writeTextFile;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

bool writeBinaryFile(const std::filesystem::path& filePath, const std::vector<uint8_t>& data)
{
    std::error_code ec;
    std::filesystem::create_directories(filePath.parent_path(), ec);
    if (ec) {
        return false;
    }
    std::ofstream out(filePath, std::ios::binary);
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    return out.good();
}

size_t countOccurrences(std::string_view haystack, std::string_view needle)
{
    if (needle.empty()) {
        return 0;
    }
    size_t count = 0;
    size_t pos = 0;
    while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
        ++count;
        pos += needle.size();
    }
    return count;
}

bool compileStrictC11(const std::filesystem::path& cPath, const std::string& cc, const std::filesystem::path& outBin,
                      std::string& errOut)
{
    std::vector<std::string> args = {
        cc,
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Woverlength-strings",
        "-Werror",
        StriaSelfHost::kSanitizerAwareOptFlag,
        cPath.string(),
        "-o",
        outBin.string(),
        "-lm",
        "-pthread",
    };
    StriaSelfHost::addActiveSanitizerFlags(args);
    const ProcResult r = runCommand(args);
    if (r.exitCode != 0 || !r.stderrText.empty()) {
        errOut = "cc=" + cc + " exit=" + std::to_string(r.exitCode) + " stderr=" + r.stderrText;
        return false;
    }
    return true;
}

bool checkHasDiagCode(const Stria::DiagSink& diags, std::string_view code)
{
    for (const auto& d : diags.diagnostics()) {
        if (d.code == code) {
            return true;
        }
    }
    return false;
}

struct EmbedFixture
{
    std::filesystem::path root;
    std::filesystem::path entryMain;
    std::vector<uint8_t> allBytes;
    std::vector<uint8_t> largeBlob;
    std::string utf8Msg;
};

void buildPositiveFixture(EmbedFixture& fx)
{
    fx.allBytes.resize(256U);
    for (size_t i = 0; i < 256U; ++i) {
        fx.allBytes[i] = static_cast<uint8_t>(i);
    }

    // Build a 10 KiB payload to verify zero -Woverlength-strings warnings under strict C11.
    fx.largeBlob.resize(10240U);
    for (size_t i = 0; i < fx.largeBlob.size(); ++i) {
        fx.largeBlob[i] = static_cast<uint8_t>((i * 37U + 13U) & 0xFFU);
    }

    fx.utf8Msg = "hello stria \xCE\xBB \xF0\x9F\x9A\x80\n";

    ASSERT_TRUE(writeTextFile(fx.root / "stria.toml",
                              "[package]\nname = \"embed_demo\"\nversion = \"0.1.0\"\nedition = \"2026\"\n"));
    ASSERT_TRUE(writeBinaryFile(fx.root / "assets" / "all256.bin", fx.allBytes));
    ASSERT_TRUE(writeBinaryFile(fx.root / "assets" / "all256_copy.bin", fx.allBytes));
    ASSERT_TRUE(writeBinaryFile(fx.root / "assets" / "large.bin", fx.largeBlob));
    ASSERT_TRUE(writeBinaryFile(fx.root / "assets" / "empty.bin", {}));
    ASSERT_TRUE(writeTextFile(fx.root / "assets" / "msg.txt", fx.utf8Msg));
    ASSERT_TRUE(writeTextFile(fx.root / "assets" / "hello.txt", "hello"));
    ASSERT_TRUE(writeTextFile(fx.root / "assets" / "empty.txt", ""));

    // Submodule resolves paths relative to the stria.toml package root.
    ASSERT_TRUE(writeTextFile(fx.root / "src" / "sub.stria", R"(module sub

pub const SUB_DATA: view [u8] = @embed_bytes("assets/all256.bin")
pub const SUB_TEXT: Str = @embed_str("assets/msg.txt")
pub const SUB_HELLO: Str = @embed_str("assets/hello.txt")
pub const SUB_DATA_ALIAS: view [u8] = SUB_DATA

pub fn get_sub_bytes() -> view [u8] {
    @embed_bytes("assets/all256_copy.bin")
}

pub fn get_empty_bytes() -> view [u8] {
    @embed_bytes("assets/empty.bin")
}

pub fn get_empty_str() -> Str {
    @embed_str("assets/empty.txt")
}
)"));

    fx.entryMain = fx.root / "src" / "main.stria";
    ASSERT_TRUE(writeTextFile(fx.entryMain, R"(module main

import std/compress/gzip as gzip
import std/hash/sha256 as sha256
import sub

view struct EmbedBundle {
    tag: u32,
    data: view [u8],
}

const LARGE_DATA: view [u8] = @embed_bytes("assets/large.bin")
const INLINE_MSG: Str = @embed_str("assets/msg.txt")
const HELLO_STR: Str = @embed_str("assets/hello.txt")
const BUNDLE: EmbedBundle = EmbedBundle.{ tag: 7u32, data: @embed_bytes("assets/all256.bin") }
const PAIR_ARR: [view [u8]; 2] = [@embed_bytes("assets/all256.bin"), sub.SUB_DATA]

static_assert(HELLO_STR == "hello")
static_assert(HELLO_STR == sub.SUB_HELLO)
static_assert(HELLO_STR != "world")

fn return_static_bytes() -> view [u8] {
    @embed_bytes("assets/all256.bin")
}

fn loop_break_embed() {
    loop {
        break @embed_bytes("assets/all256.bin")
    }
}

fn generic_embed[T](x: T) -> (T, view [u8]) {
    (x, @embed_bytes("assets/all256.bin"))
}

fn check_slice(b: view [u8]) -> bool {
    if Slice.len(b) != 256usize {
        return false
    }
    for i in 0usize..256usize {
        if b[i] != u8.trunc(i) {
            return false
        }
    }
    true
}

fn main() -> i32 needs Alloc {
    let direct = @embed_bytes("assets/all256.bin")
    let returned = return_static_bytes()
    let sub_copy = sub.get_sub_bytes()
    loop_break_embed()
    let (gval, gbytes) = generic_embed.[i32](42)

    if (!check_slice(direct)) or (!check_slice(returned)) or (!check_slice(sub.SUB_DATA)) or
        (!check_slice(sub.SUB_DATA_ALIAS)) or (!check_slice(sub_copy)) or
        (!check_slice(gbytes)) or (gval != 42) or (BUNDLE.tag != 7u32) or (!check_slice(BUNDLE.data)) or
        (!check_slice(PAIR_ARR[0usize])) or (!check_slice(PAIR_ARR[1usize])) {
        return 1
    }

    let empty_b = sub.get_empty_bytes()
    let empty_s = sub.get_empty_str()
    if (Slice.len(empty_b) != 0usize) or (Slice.len(empty_s) != 0usize) {
        return 2
    }

    if (INLINE_MSG != sub.SUB_TEXT) or (Slice.len(INLINE_MSG) != 20usize) {
        return 3
    }

    if Slice.len(LARGE_DATA) != 10240usize {
        return 4
    }
    for i in 0usize..10240usize {
        let expect = u8.trunc(((i * 37usize) + 13usize) & 255usize)
        if LARGE_DATA[i] != expect {
            return 5
        }
    }

    let h1 = sha256.hash_bytes(direct)
    let h2 = sha256.hash_bytes(sub_copy)
    for i in 0usize..32usize {
        if h1[i] != h2[i] {
            return 6
        }
    }

    let comp = gzip.compress(LARGE_DATA)
    let decomp = gzip.decompress(Vec.as_slice(comp)) catch |_| {
        return 8
    }
    if Vec.len(decomp) != 10240usize {
        return 9
    }
    for i in 0usize..10240usize {
        if decomp[i] != LARGE_DATA[i] {
            return 10
        }
    }

    io.println("embed_ok")
    0
}
)"));
}

TEST(EmbedBytesTest, BootstrapC11EndToEndDedupAndStrictCompile)
{
    const auto tmpDir = makeUniqueTempDir("stria_embed_boot");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    EmbedFixture fx;
    fx.root = tmpDir / "pkg";
    buildPositiveFixture(fx);

    ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDirStr());

    const auto cOut = tmpDir / "bootstrap_out.c";
    const ProcResult emitRes = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", fx.root.string(), "-o", cOut.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    std::string cSource;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(cOut, cSource));

    // Distinct payloads are all256, large, empty, msg, and hello (5 total after deduplication).
    EXPECT_EQ(countOccurrences(cSource, "static const uint8_t stria_embed_"), 5U);
    EXPECT_NE(cSource.find("stria_embed_"), std::string::npos);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    for (const auto& cc : compilers) {
        SCOPED_TRACE(cc);
        const auto exePath = tmpDir / ("boot_bin_" + cc);
        std::string ccErr;
        ASSERT_TRUE(compileStrictC11(cOut, cc, exePath, ccErr)) << ccErr;

        const ProcResult runRes = runCommand({exePath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "embed_ok\n");
    }
}

TEST(EmbedBytesTest, BootstrapNegativeSandboxUtf8AndArity)
{
    const auto tmpDir = makeUniqueTempDir("stria_embed_neg");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    const auto outsideSecret = tmpDir / "secret.bin";
    ASSERT_TRUE(writeTextFile(outsideSecret, "topsecret"));

    const auto pkgRoot = tmpDir / "pkg";
    const auto siblingEvil = tmpDir / "pkg-evil" / "secret.bin";
    ASSERT_TRUE(writeTextFile(siblingEvil, "siblingsecret"));

    ASSERT_TRUE(writeTextFile(pkgRoot / "stria.toml",
                              "[package]\nname = \"neg_demo\"\nversion = \"0.1.0\"\nedition = \"2026\"\n"));
    ASSERT_TRUE(writeBinaryFile(pkgRoot / "assets" / "bad_utf8.bin", {0x61U, 0xFFU, 0x80U, 0x62U}));
    ASSERT_TRUE(writeBinaryFile(pkgRoot / "assets" / "overlong.bin", {0xC0U, 0xAFU}));
    ASSERT_TRUE(writeBinaryFile(pkgRoot / "assets" / "surrogate.bin", {0xEDU, 0xA0U, 0x80U}));
    const auto sparseHuge = pkgRoot / "assets" / "huge_sparse.bin";
    ASSERT_TRUE(writeBinaryFile(sparseHuge, {}));
    std::error_code ec;
    std::filesystem::resize_file(sparseHuge, 64ULL * 1024ULL * 1024ULL + 1ULL, ec);
    ASSERT_FALSE(ec) << ec.message();
    std::filesystem::create_directories(pkgRoot / "assets" / "subdir", ec);
    ASSERT_FALSE(ec);

    std::filesystem::create_symlink(outsideSecret, pkgRoot / "assets" / "escape_link.bin", ec);
#if !defined(_WIN32)
    ASSERT_FALSE(ec) << ec.message();
    const bool createdSymlink = true;
#else
    const bool createdSymlink = !ec;
#endif
    std::filesystem::create_symlink(siblingEvil, pkgRoot / "assets" / "sibling_escape.bin", ec);
#if !defined(_WIN32)
    ASSERT_FALSE(ec) << ec.message();
    const bool createdSiblingLink = true;
#else
    const bool createdSiblingLink = !ec;
#endif

#if defined(__unix__) || defined(__APPLE__)
    const auto fifoPath = pkgRoot / "assets" / "pipe.fifo";
    ASSERT_EQ(::mkfifo(fifoPath.c_str(), 0600), 0);
#endif

    ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDirStr());

    auto checkProgramCode = [&](std::string_view src, std::string_view expectedCode) {
        const auto mainPath = pkgRoot / "src" / "main.stria";
        ASSERT_TRUE(writeTextFile(mainPath, src));

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::AstPool ast;
        Stria::DiagSink diags;
        Stria::Program prog;
        if (Stria::loadProgram(pkgRoot, sources, strings, ast, diags, prog)) {
            (void)Stria::checkProgram(ast, prog, strings, diags);
        }
        EXPECT_TRUE(diags.hasErrors()) << "expected error " << expectedCode << " for:\n" << src;
        EXPECT_TRUE(checkHasDiagCode(diags, expectedCode)) << "expected " << expectedCode << " got:\n"
                                                           << diags.renderHuman(sources);
    };

    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"../secret.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"a/../../secret.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"..\\\\secret.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"/etc/passwd\")\n 0 }\n",
                     "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"C:secret.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"\")\n 0 }\n", "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"a\\0b.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/missing.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/subdir\")\n 0 }\n",
                     "E_SEMA_EMBED_PATH");
    if (createdSymlink) {
        checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/escape_link.bin\")\n 0 }\n",
                         "E_SEMA_EMBED_PATH");
    }
    if (createdSiblingLink) {
        checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/sibling_escape.bin\")\n 0 }\n",
                         "E_SEMA_EMBED_PATH");
    }
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/huge_sparse.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_SIZE");
#if defined(__unix__) || defined(__APPLE__)
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/pipe.fifo\")\n 0 }\n",
                     "E_SEMA_EMBED_PATH");
#endif
    checkProgramCode("module main\nfn main() -> i32 { let _ = @foo(\"assets/bad_utf8.bin\")\n 0 }\n",
                     "E_PARSE_UNKNOWN_BUILTIN");

    // Verify BuildCache fails closed quickly on > 64 MiB sparse files and FIFOs without hanging.
    auto checkCacheBypasses = [&](std::string_view src) {
        const auto mainPath = pkgRoot / "src" / "main.stria";
        ASSERT_TRUE(writeTextFile(mainPath, src));
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::AstPool ast;
        Stria::DiagSink diags;
        Stria::Program prog;
        ASSERT_TRUE(Stria::loadProgram(pkgRoot, sources, strings, ast, diags, prog));
        Stria::BuildCacheRequest req;
        req.command = "check";
        req.backend = "native";
        const auto key = Stria::computeBuildCacheKey(prog, ast, sources, strings, req, false, tmpDir / "neg_cache");
        EXPECT_FALSE(key.has_value());
    };
    checkCacheBypasses("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/huge_sparse.bin\")\n 0 }\n");
#if defined(__unix__) || defined(__APPLE__)
    checkCacheBypasses("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/pipe.fifo\")\n 0 }\n");
#endif

    // Invalid UTF-8 fails in @embed_str while @embed_bytes accepts the same file.
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_str(\"assets/bad_utf8.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_UTF8");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_str(\"assets/overlong.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_UTF8");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_str(\"assets/surrogate.bin\")\n 0 }\n",
                     "E_SEMA_EMBED_UTF8");

    {
        const auto mainPath = pkgRoot / "src" / "main.stria";
        ASSERT_TRUE(writeTextFile(mainPath,
                                  "module main\nfn main() -> i32 {\n    let b = @embed_bytes(\"assets/bad_utf8.bin\")\n"
                                  "    if Slice.len(b) == 4usize { 0 } else { 1 }\n}\n"));
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::AstPool ast;
        Stria::DiagSink diags;
        Stria::Program prog;
        ASSERT_TRUE(Stria::loadProgram(pkgRoot, sources, strings, ast, diags, prog));
        (void)Stria::checkProgram(ast, prog, strings, diags);
        EXPECT_FALSE(diags.hasErrors()) << diags.renderHuman(sources);
    }

    // Wrong arity and non-string-literal arguments.
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes()\n 0 }\n", "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(\"a\", \"b\")\n 0 }\n", "E_SEMA_EMBED_PATH");
    checkProgramCode("module main\nfn main() -> i32 { let _ = @embed_bytes(123)\n 0 }\n", "E_SEMA_EMBED_PATH");
    checkProgramCode(
        "module main\nfn main() -> i32 { let x = \"assets/bad_utf8.bin\"\n let _ = @embed_bytes(x)\n 0 }\n",
        "E_SEMA_EMBED_PATH");
}

TEST(EmbedBytesTest, FormatAndBuildCacheInvalidation)
{
    const auto tmpDir = makeUniqueTempDir("stria_embed_fmt_cache");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    const std::string src = R"(module fmt_embed

const DATA: view [u8] = @embed_bytes("assets/blob.bin")
const TEXT: Str = @embed_str("assets/msg.txt")

fn main() -> i32 {
    let b = @embed_bytes("assets/blob.bin")
    if (Slice.len(b) == Slice.len(DATA)) and (Slice.len(TEXT) > 0usize) {
        0
    } else {
        1
    }
}
)";
    std::string formatted;
    std::string fmtErr;
    ASSERT_TRUE(Stria::formatStriaSource(src, formatted, fmtErr)) << fmtErr;
    EXPECT_EQ(formatted, src);

    const auto pkgRoot = tmpDir / "pkg";
    ASSERT_TRUE(writeTextFile(pkgRoot / "stria.toml",
                              "[package]\nname = \"cache_demo\"\nversion = \"0.1.0\"\nedition = \"2026\"\n"));
    ASSERT_TRUE(writeTextFile(pkgRoot / "assets" / "blob.bin", "v1"));
    ASSERT_TRUE(writeTextFile(pkgRoot / "assets" / "msg.txt", "hello"));
    ASSERT_TRUE(writeTextFile(pkgRoot / "src" / "main.stria", src));

    ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDirStr());

    auto computeKey = [&]() -> std::optional<std::string> {
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::AstPool ast;
        Stria::DiagSink diags;
        Stria::Program prog;
        if (!Stria::loadProgram(pkgRoot, sources, strings, ast, diags, prog)) {
            return std::nullopt;
        }
        Stria::BuildCacheRequest req;
        req.command = "check";
        req.backend = "native";
        return Stria::computeBuildCacheKey(prog, ast, sources, strings, req, false, tmpDir / "cache");
    };

    const auto key1 = computeKey();
    ASSERT_TRUE(key1.has_value());

    ASSERT_TRUE(writeTextFile(pkgRoot / "assets" / "blob.bin", "v2_changed"));
    const auto key2 = computeKey();
    ASSERT_TRUE(key2.has_value());
    EXPECT_NE(*key1, *key2);
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(EmbedBytesTest, SelfHostC11NativeElf64AndFmtParity)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = makeUniqueTempDir("stria_embed_selfhost");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    EmbedFixture fx;
    fx.root = tmpDir / "pkg";
    buildPositiveFixture(fx);

    ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    ScopedSetEnv noCacheEnv("STRIA_NO_CACHE", "1");

    // Verify stria fmt --check round-trip with the self-hosted compiler.
    const ProcResult fmtRes = runCommand({selfHost->native.string(), "fmt", "--check", fx.entryMain.string()});
    ASSERT_EQ(fmtRes.exitCode, 0) << fmtRes.stderrText;
    EXPECT_TRUE(fmtRes.stderrText.empty()) << fmtRes.stderrText;

    // Verify self-hosted emit-c with strict C11 compilation and deduplication.
    const auto shCOut = tmpDir / "selfhost_out.c";
    const ProcResult emitRes =
        runCommand({selfHost->native.string(), "emit-c", fx.root.string(), "-o", shCOut.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    std::string shCSource;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(shCOut, shCSource));
    EXPECT_EQ(countOccurrences(shCSource, "static const uint8_t stria_embed_"), 5U);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto shExe = tmpDir / "sh_c11_bin";
    std::string ccErr;
    ASSERT_TRUE(compileStrictC11(shCOut, compilers.front(), shExe, ccErr)) << ccErr;

    const ProcResult shRun = runCommand({shExe.string()});
    ASSERT_EQ(shRun.exitCode, 0) << shRun.stderrText;
    EXPECT_TRUE(shRun.stderrText.empty()) << shRun.stderrText;
    EXPECT_EQ(shRun.stdoutText, "embed_ok\n");

    // Verify self-hosted native x86-64 ELF64 build with PATH="".
    const auto nativeExe = tmpDir / "embed_native_bin";
    {
        ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", fx.root.string(), "-o", nativeExe.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;
    }

    const ProcResult natRun = runCommand({nativeExe.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, "embed_ok\n");

    // Verify cross-module pub const lowering on AArch64 and Win64 x86-64 container emitters.
    {
        const auto crossPkg = tmpDir / "cross_pkg";
        ASSERT_TRUE(writeTextFile(crossPkg / "stria.toml",
                                  "[package]\nname = \"cross_embed\"\nversion = \"0.1.0\"\nedition = \"2026\"\n"));
        ASSERT_TRUE(writeBinaryFile(crossPkg / "assets" / "tbl.bin", {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U}));
        ASSERT_TRUE(writeTextFile(crossPkg / "src" / "sub.stria",
                                  "module sub\npub const SUB_DATA: view [u8] = @embed_bytes(\"assets/tbl.bin\")\n"));
        ASSERT_TRUE(writeTextFile(crossPkg / "src" / "main.stria",
                                  "module main\nimport sub\n"
                                  "fn consume_pair(x: view [u8], y: view [u8]) -> i32 { 0 }\n"
                                  "fn main() -> i32 {\n"
                                  "    let a = sub.SUB_DATA\n"
                                  "    let b = @embed_bytes(\"assets/tbl.bin\")\n"
                                  "    consume_pair(a, b)\n}\n"));
        const auto armOut = tmpDir / "cross_arm64_elf";
        const auto winOut = tmpDir / "cross_win64.exe";
        ScopedSetEnv emptyPath("PATH", "");
        const ProcResult armRes = runCommand({selfHost->native.string(), "build-native", crossPkg.string(), "--target",
                                              "aarch64-linux-elf", "-o", armOut.string()});
        ASSERT_EQ(armRes.exitCode, 0) << armRes.stderrText;
        EXPECT_TRUE(armRes.stderrText.empty()) << armRes.stderrText;
        EXPECT_TRUE(std::filesystem::is_regular_file(armOut));

        const ProcResult winRes = runCommand({selfHost->native.string(), "build-native", crossPkg.string(), "--target",
                                              "x86_64-windows-pe", "-o", winOut.string()});
        ASSERT_EQ(winRes.exitCode, 0) << winRes.stderrText;
        EXPECT_TRUE(winRes.stderrText.empty()) << winRes.stderrText;
        EXPECT_TRUE(std::filesystem::is_regular_file(winOut));
    }

    // Verify incremental build cache hits on unchanged asset and invalidates when edited.
    {
        ScopedSetEnv cacheEnabled("STRIA_NO_CACHE", "0");
        const auto cacheRoot = tmpDir / "sh_cache";
        ScopedSetEnv cacheDir("STRIA_CACHE_DIR", cacheRoot.string());
        const auto cachePkg = tmpDir / "cache_pkg";
        ASSERT_TRUE(writeTextFile(cachePkg / "stria.toml",
                                  "[package]\nname = \"sh_cache_embed\"\nversion = \"0.1.0\"\nedition = \"2026\"\n"));
        ASSERT_TRUE(writeTextFile(cachePkg / "assets" / "ver.txt", "alpha"));
        ASSERT_TRUE(writeTextFile(cachePkg / "src" / "main.stria",
                                  "module main\nconst MSG: Str = @embed_str(\"assets/ver.txt\")\n"
                                  "fn main() -> i32 { io.println(MSG)\n 0 }\n"));
        const auto binOut = tmpDir / "cache_bin";
        {
            ScopedSetEnv emptyPath("PATH", "");
            const ProcResult b1 =
                runCommand({selfHost->native.string(), "build-native", cachePkg.string(), "-o", binOut.string()});
            ASSERT_EQ(b1.exitCode, 0) << b1.stderrText;
            EXPECT_TRUE(b1.stderrText.empty()) << b1.stderrText;
        }
        struct stat st1{};
        ASSERT_EQ(::stat(binOut.c_str(), &st1), 0);
        EXPECT_TRUE(std::filesystem::is_directory(cacheRoot / "build"));

        {
            ScopedSetEnv emptyPath("PATH", "");
            const ProcResult b1Hit =
                runCommand({selfHost->native.string(), "build-native", cachePkg.string(), "-o", binOut.string()});
            ASSERT_EQ(b1Hit.exitCode, 0) << b1Hit.stderrText;
            EXPECT_TRUE(b1Hit.stderrText.empty()) << b1Hit.stderrText;
        }
        struct stat stHit{};
        ASSERT_EQ(::stat(binOut.c_str(), &stHit), 0);
        EXPECT_EQ(st1.st_ino, stHit.st_ino);

        const ProcResult r1 = runCommand({binOut.string()});
        ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
        EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;
        EXPECT_EQ(r1.stdoutText, "alpha\n");

        ASSERT_TRUE(writeTextFile(cachePkg / "assets" / "ver.txt", "beta"));
        {
            ScopedSetEnv emptyPath("PATH", "");
            const ProcResult b2 =
                runCommand({selfHost->native.string(), "build-native", cachePkg.string(), "-o", binOut.string()});
            ASSERT_EQ(b2.exitCode, 0) << b2.stderrText;
            EXPECT_TRUE(b2.stderrText.empty()) << b2.stderrText;
        }
        const ProcResult r2 = runCommand({binOut.string()});
        ASSERT_EQ(r2.exitCode, 0) << r2.stderrText;
        EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
        EXPECT_EQ(r2.stdoutText, "beta\n");
    }
}

TEST(EmbedBytesTest, SelfHostNegativeSandboxUtf8AndArity)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = makeUniqueTempDir("stria_embed_sh_neg");
    ASSERT_FALSE(tmpDir.empty());
    TempDirGuard guard(tmpDir);

    const auto outsideSecret = tmpDir / "secret.bin";
    ASSERT_TRUE(writeTextFile(outsideSecret, "topsecret"));

    const auto pkgRoot = tmpDir / "pkg";
    const auto siblingEvil = tmpDir / "pkg-evil" / "secret.bin";
    ASSERT_TRUE(writeTextFile(siblingEvil, "siblingsecret"));

    ASSERT_TRUE(writeTextFile(pkgRoot / "stria.toml",
                              "[package]\nname = \"sh_neg\"\nversion = \"0.1.0\"\nedition = \"2026\"\n"));
    ASSERT_TRUE(writeBinaryFile(pkgRoot / "assets" / "bad_utf8.bin", {0x61U, 0xFFU, 0x80U, 0x62U}));
    const auto sparseHuge = pkgRoot / "assets" / "huge_sparse.bin";
    ASSERT_TRUE(writeBinaryFile(sparseHuge, {}));
    std::error_code ec;
    std::filesystem::resize_file(sparseHuge, 64ULL * 1024ULL * 1024ULL + 1ULL, ec);
    ASSERT_FALSE(ec) << ec.message();
    std::filesystem::create_directories(pkgRoot / "assets" / "subdir", ec);
    ASSERT_FALSE(ec);
    std::filesystem::create_symlink(outsideSecret, pkgRoot / "assets" / "escape_link.bin", ec);
    ASSERT_FALSE(ec) << ec.message();
    std::filesystem::create_symlink(siblingEvil, pkgRoot / "assets" / "sibling_escape.bin", ec);
    ASSERT_FALSE(ec) << ec.message();
    const auto fifoPath = pkgRoot / "assets" / "pipe.fifo";
    ASSERT_EQ(::mkfifo(fifoPath.c_str(), 0600), 0);

    ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    ScopedSetEnv noCacheEnv("STRIA_NO_CACHE", "1");

    auto checkSelfHostFail = [&](std::string_view src, std::string_view expectedCode) {
        const auto mainPath = pkgRoot / "src" / "main.stria";
        ASSERT_TRUE(writeTextFile(mainPath, src));
        const ProcResult r = runCommand({selfHost->native.string(), "check", pkgRoot.string()});
        EXPECT_NE(r.exitCode, 0) << "expected failure " << expectedCode << " for:\n" << src;
        EXPECT_NE(r.stderrText.find(expectedCode), std::string::npos) << "expected " << expectedCode << " got:\n"
                                                                      << r.stderrText;
    };

    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"../secret.bin\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"a/../../secret.bin\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"..\\\\secret.bin\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"/etc/passwd\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"C:secret.bin\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"\")\n 0 }\n", "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/missing.bin\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/subdir\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/escape_link.bin\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/sibling_escape.bin\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/huge_sparse.bin\")\n 0 }\n",
                      "E_SEMA_EMBED_SIZE");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/pipe.fifo\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @foo(\"assets/bad_utf8.bin\")\n 0 }\n",
                      "E_PARSE_UNKNOWN_BUILTIN");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_str(\"assets/bad_utf8.bin\")\n 0 }\n",
                      "E_SEMA_EMBED_UTF8");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes()\n 0 }\n", "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"a\", \"b\")\n 0 }\n",
                      "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(123)\n 0 }\n", "E_SEMA_EMBED_PATH");
    checkSelfHostFail("module main\nfn main() -> i32 { let x = \"a\"\n let _ = @embed_bytes(x)\n 0 }\n",
                      "E_SEMA_EMBED_PATH");

    // Verify self-hosted check with build cache enabled rejects sparse >64 MiB and FIFO cleanly.
    {
        ScopedSetEnv cacheEnabled("STRIA_NO_CACHE", "0");
        ScopedSetEnv cacheDir("STRIA_CACHE_DIR", (tmpDir / "sh_neg_cache").string());
        checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/huge_sparse.bin\")\n 0 }\n",
                          "E_SEMA_EMBED_SIZE");
        checkSelfHostFail("module main\nfn main() -> i32 { let _ = @embed_bytes(\"assets/pipe.fifo\")\n 0 }\n",
                          "E_SEMA_EMBED_PATH");
    }

    // Confirm @embed_bytes accepts the exact same invalid-UTF-8 file that @embed_str rejected.
    ASSERT_TRUE(writeTextFile(pkgRoot / "src" / "main.stria",
                              "module main\nfn main() -> i32 {\n    let b = @embed_bytes(\"assets/bad_utf8.bin\")\n"
                              "    if Slice.len(b) == 4usize { 0 } else { 1 }\n}\n"));
    const ProcResult okRes = runCommand({selfHost->native.string(), "check", pkgRoot.string()});
    ASSERT_EQ(okRes.exitCode, 0) << okRes.stderrText;
    EXPECT_TRUE(okRes.stderrText.empty()) << okRes.stderrText;
}
#endif

} // namespace EmbedBytesTestDetail
