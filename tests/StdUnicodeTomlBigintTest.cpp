// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdUnicodeTomlBigintDetail {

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

constexpr const char* kPortableModules[] = {
    "unicode/width.stria",    "unicode/case.stria", "unicode/grapheme.stria", "utf16.stria", "encoding/base32.stria",
    "encoding/percent.stria", "toml.stria",         "bigint.stria",
};

constexpr std::string_view kCombinedMainSrc = R"(
module main

import std/bigint as bigint
import std/encoding/base32 as base32
import std/encoding/percent as percent
import std/toml as toml
import std/unicode/case as ucase
import std/unicode/grapheme as grapheme
import std/unicode/width as width
import std/utf16 as utf16

fn main() needs Alloc {
    // Parse a TOML configuration containing Unicode, encoded fields, and a 128-bit modulus.
    var cfg = String.new()
    String.push_str(inout cfg, "[service]\n")
    String.push_str(inout cfg, "label = \"CAF\\u00C9\"\n")
    String.push_str(inout cfg, "tag = \"A\\u4E2D\\U0001F600\"\n")
    String.push_str(inout cfg, "query = \"hello world+stria\"\n")
    String.push_str(inout cfg, "token = \"foobar\"\n")
    String.push_str(inout cfg, "modulus = \"340282366920938460843936948965011886881\"\n")
    String.push_str(inout cfg, "exponent = 65537\n")

    let doc = toml.TomlDoc.parse(String.as_str(cfg)) catch |_| {
        assert(false)
        return
    }
    let formatted = toml.TomlDoc.format(in doc)
    let doc2 = toml.TomlDoc.parse(String.as_str(formatted)) catch |_| {
        assert(false)
        return
    }

    // Unicode case, width, grapheme, and UTF-16 round-trip on values from TOML.
    match toml.TomlDoc.get_path(in doc2, "service.label") {
        .Some(id) => match toml.TomlDoc.as_str(in doc2, id) {
            .Some(lbl) => {
                let lo = ucase.to_lower(lbl)
                assert(ucase.eq_ignore_case(lbl, String.as_str(lo)))
                assert(width.str_width(lbl) == 4usize)
                assert(grapheme.count_graphemes(lbl) == 4usize)
            }
            .None => assert(false),
        },
        .None => assert(false),
    }

    match toml.TomlDoc.get_path(in doc2, "service.tag") {
        .Some(id) => match toml.TomlDoc.as_str(in doc2, id) {
            .Some(tag) => {
                assert(width.str_width(tag) == 5usize)
                assert(grapheme.count_graphemes(tag) == 3usize)
                assert(utf16.encoded_len(tag) == 4usize)
                let u16_units = utf16.encode(tag)
                let rt = utf16.decode(Vec.as_slice(u16_units)) catch |_| {
                    assert(false)
                    String.new()
                }
                assert(String.as_str(rt) == tag)
            }
            .None => assert(false),
        },
        .None => assert(false),
    }

    // Base32 and Percent round-trips.
    match toml.TomlDoc.get_path(in doc2, "service.token") {
        .Some(id) => match toml.TomlDoc.as_str(in doc2, id) {
            .Some(tok) => {
                let b32 = base32.encode(tok)
                assert(String.as_str(b32) == "MZXW6YTBOI======")
                let dec = base32.decode(String.as_str(b32)) catch |_| {
                    assert(false)
                    Vec.[u8].new()
                }
                assert(Vec.as_slice(dec) == tok)
            }
            .None => assert(false),
        },
        .None => assert(false),
    }

    match toml.TomlDoc.get_path(in doc2, "service.query") {
        .Some(id) => match toml.TomlDoc.as_str(in doc2, id) {
            .Some(q) => {
                let qenc = percent.encode_query(q)
                assert(String.as_str(qenc) == "hello+world%2Bstria")
                let qdec = percent.decode_query(String.as_str(qenc)) catch |_| {
                    assert(false)
                    String.new()
                }
                assert(String.as_str(qdec) == q)
            }
            .None => assert(false),
        },
        .None => assert(false),
    }

    // BigInt 128-bit modular exponentiation and signed arithmetic.
    match toml.TomlDoc.get_path(in doc2, "service.modulus") {
        .Some(id) => match toml.TomlDoc.as_str(in doc2, id) {
            .Some(mod_s) => {
                let n = bigint.BigUint.from_str(mod_s) catch |_| {
                    assert(false)
                    bigint.BigUint.zero()
                }
                let e = bigint.BigUint.from_u64(65537u64)
                let d = bigint.BigUint.from_str("196442361873243903843228745541797845217") catch |_| {
                    assert(false)
                    bigint.BigUint.zero()
                }
                let msg = bigint.BigUint.from_hex("0x123456789abcdef0fedcba9876543210") catch |_| {
                    assert(false)
                    bigint.BigUint.zero()
                }
                let ct = bigint.BigUint.mod_pow(in msg, in e, in n) catch |_| {
                    assert(false)
                    bigint.BigUint.zero()
                }
                let pt = bigint.BigUint.mod_pow(in ct, in d, in n) catch |_| {
                    assert(false)
                    bigint.BigUint.zero()
                }
                assert(!bigint.BigUint.is_zero(in msg))
                assert(!bigint.BigUint.eq(in ct, in msg))
                assert(bigint.BigUint.eq(in pt, in msg))
            }
            .None => assert(false),
        },
        .None => assert(false),
    }

    let neg = bigint.BigInt.from_i64(-42i64)
    let pos = bigint.BigInt.from_i64(100i64)
    let sum = bigint.BigInt.add(in neg, in pos)
    let sum_s = bigint.BigInt.to_str(in sum)
    assert(String.as_str(sum_s) == "58")

    io.println("unicode toml bigint ok")
}
)";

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

TEST(StdUnicodeTomlBigintTest, AllEightPortableModulesPassFilteredStriaTest)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    for (const char* mod : kPortableModules) {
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
}

TEST(StdUnicodeTomlBigintTest, CombinedProgramRunsUnderStriaRunAndStrictC11)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_utb_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdutbe2e"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kCombinedMainSrc));

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "unicode toml bigint ok\n");

    const auto cPath = guard.path() / "stdutbe2e.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "unicode toml bigint ok\n", "stdutbe2e_cc");
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdUnicodeTomlBigintTest, SelfHostGen2TypechecksAllModulesAndCombinedProgram)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    for (const char* mod : kPortableModules) {
        SCOPED_TRACE(mod);
        const auto modPath = selfHost->stdDir / mod;
        const ProcResult res = runCommand({selfHost->gen2.string(), "check", "--json", modPath.string()});
        EXPECT_EQ(res.exitCode, 0) << mod << " stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << mod << " stderr:\n" << res.stderrText;
        EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << mod << ":\n" << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << mod << ":\n" << res.stdoutText;
    }

    const auto dir = StriaTest::makeUniqueTempDir("stria_std_utb_gen2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdutbgen2"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kCombinedMainSrc));

    const ProcResult progRes = runCommand({selfHost->gen2.string(), "check", "--json", guard.path().string()});
    EXPECT_EQ(progRes.exitCode, 0) << progRes.stdoutText << "\n" << progRes.stderrText;
    EXPECT_TRUE(progRes.stderrText.empty()) << progRes.stderrText;
    EXPECT_NE(progRes.stdoutText.find("\"ok\":true"), std::string::npos) << progRes.stdoutText;
    EXPECT_NE(progRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << progRes.stdoutText;
}
#endif

} // namespace StdUnicodeTomlBigintDetail
