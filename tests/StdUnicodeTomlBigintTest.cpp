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
    "unicode/width.stria",   "unicode/case.stria",     "unicode/grapheme.stria", "text/utf16.stria",
    "encoding/base32.stria", "encoding/percent.stria", "encoding/toml.stria",    "math/bigint.stria",
};

constexpr std::string_view kCombinedMainSrc = R"(
module main

import std/encoding/base32 as base32
import std/encoding/percent as percent
import std/encoding/toml as toml
import std/math/bigint as bigint
import std/text/utf16 as utf16
import std/unicode/case as ucase
import std/unicode/grapheme as grapheme
import std/unicode/width as width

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

TEST(StdUnicodeTomlBigintTest, AllEightPortableModulesPassFilteredStriaTest)
{
    std::vector<std::string> modules;
    for (const char* mod : kPortableModules) {
        modules.emplace_back(mod);
    }
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const ProcResult res = StriaSelfHost::runStdModuleBatchInlineTests(selfHost->native.string(), selfHost->stdDir,
                                                                       modules, {"--backend=native"}, {}, true);
#else
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const ProcResult res = StriaSelfHost::runStdModuleBatchInlineTests(STRIA_BIN_PATH, stdDir, modules);
#endif
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    for (const char* mod : kPortableModules) {
        SCOPED_TRACE(mod);
        const std::string modFilter = moduleFilterForRelPath(mod);
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
    }
}

TEST(StdUnicodeTomlBigintTest, CombinedProgramRunsUnderStriaRunAndStrictC11)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_utb_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdutbe2e"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kCombinedMainSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const std::vector<StriaTest::EnvOverride> env = {
        {"STRIA_STD_DIR", std::nullopt},
    };

    ProcResult runRes;
    ProcResult emitRes;
    std::vector<StriaSelfHost::MultiCompilerC11Result> ccRuns;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                runRes = StriaTest::runCommandWithEnv({STRIA_BIN_PATH, "run", guard.path().string()}, env);
            } else {
                const auto cPath = guard.path() / "stdutbe2e.c";
                emitRes = StriaTest::runCommandWithEnv(
                    {STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()}, env);
                if (emitRes.exitCode == 0) {
                    ccRuns =
                        StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "stdutbe2e_cc", compilers);
                }
            }
        },
        2U);

    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "unicode toml bigint ok\n");

    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    for (const auto& r : ccRuns) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "unicode toml bigint ok\n") << r.compiler;
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdUnicodeTomlBigintTest, SelfHostNativeTypechecksAllModulesAndCombinedProgram)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    std::vector<std::string> modules;
    for (const char* mod : kPortableModules) {
        modules.emplace_back(mod);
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

    ProcResult batchRes;
    ProcResult progRes;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                batchRes = StriaSelfHost::checkStdModuleBatchHost(selfHost->native.string(), selfHost->stdDir, modules);
            } else {
                progRes =
                    StriaTest::runCommandWithEnv({selfHost->native.string(), "check", "--json", guard.path().string()},
                                                 {{"STRIA_STD_DIR", std::nullopt}});
            }
        },
        2U);

    EXPECT_EQ(batchRes.exitCode, 0) << "stdout:\n" << batchRes.stdoutText << "\nstderr:\n" << batchRes.stderrText;
    EXPECT_TRUE(batchRes.stderrText.empty()) << batchRes.stderrText;
    EXPECT_NE(batchRes.stdoutText.find("\"ok\":true"), std::string::npos) << batchRes.stdoutText;
    EXPECT_NE(batchRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << batchRes.stdoutText;

    EXPECT_EQ(progRes.exitCode, 0) << progRes.stdoutText << "\n" << progRes.stderrText;
    EXPECT_TRUE(progRes.stderrText.empty()) << progRes.stderrText;
    EXPECT_NE(progRes.stdoutText.find("\"ok\":true"), std::string::npos) << progRes.stdoutText;
    EXPECT_NE(progRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << progRes.stdoutText;
}
#endif

constexpr std::string_view kRegexMainSrc = R"stria(
module main

import std/regex as regex

fn main() needs Alloc {
    // Literals, escapes, wildcard, classes, shorthands, and anchors.
    let re_id = regex.compile("^[a-z_][a-z0-9_]{2,15}$") catch |_| {
        assert(false)
        return
    }
    assert(regex.is_match(re_id, "stria_regex_01"))
    assert(!regex.is_match(re_id, "9bad"))
    assert(!regex.is_match(re_id, "ab"))

    // Greedy vs lazy quantifiers.
    let re_greedy = regex.compile("<.+>") catch |_| {
        assert(false)
        return
    }
    let html: Str = "<a><b>"
    match regex.find(re_greedy, html) {
        .Some(m) => assert(regex.match_slice(html, m) == "<a><b>"),
        .None => assert(false),
    }

    let re_lazy = regex.compile("<.+?>") catch |_| {
        assert(false)
        return
    }
    match regex.find(re_lazy, html) {
        .Some(m) => assert(regex.match_slice(html, m) == "<a>"),
        .None => assert(false),
    }

    // Capturing vs non-capturing groups and alternation.
    let re_kv = regex.compile("\\b([a-z]+)\\s*=\\s*(?:(\\d+)|\"([^\"]*)\")") catch |_| {
        assert(false)
        return
    }
    let cfg: Str = "port = 8080, host = \"localhost\""
    match regex.captures(re_kv, cfg) {
        .Some(c) => {
            assert(regex.Captures.len(c) == 4usize)
            match regex.Captures.get_str(c, 1usize, cfg) {
                .Some(k) => assert(k == "port"),
                .None => assert(false),
            }
            match regex.Captures.get_str(c, 2usize, cfg) {
                .Some(v) => assert(v == "8080"),
                .None => assert(false),
            }
            match regex.Captures.get(c, 3usize) {
                .Some(_) => assert(false),
                .None => {}
            }
        }
        .None => assert(false),
    }

    // find_all, split, replace, replace_all, and UTF-8 multibyte text.
    let re_tok = regex.compile("[α-ω]+|\\d+") catch |_| {
        assert(false)
        return
    }
    let mixed: Str = "αβ:12 γδ:345"
    let found = regex.find_all(re_tok, mixed)
    assert(Vec.len(found) == 4usize)
    assert(regex.match_slice(mixed, found[0usize]) == "αβ")
    assert(regex.match_slice(mixed, found[1usize]) == "12")
    assert(regex.match_slice(mixed, found[2usize]) == "γδ")
    assert(regex.match_slice(mixed, found[3usize]) == "345")

    let re_sep = regex.compile("[:,\\s]+") catch |_| {
        assert(false)
        return
    }
    let parts = regex.split(re_sep, mixed)
    assert(Vec.len(parts) == 4usize)
    assert(regex.span_slice(mixed, parts[0usize]) == "αβ")
    assert(regex.span_slice(mixed, parts[3usize]) == "345")

    let r1 = regex.replace(re_tok, mixed, "X")
    assert(String.as_str(r1) == "X:12 γδ:345")
    let ra = regex.replace_all(re_tok, mixed, "X")
    assert(String.as_str(ra) == "X:X X:X")

    // Zero-length match progression on multibyte UTF-8.
    let re_empty = regex.compile("") catch |_| {
        assert(false)
        return
    }
    let em = regex.find_all(re_empty, "é😀")
    assert(Vec.len(em) == 3usize)
    assert(em[1usize].start == 2usize)
    assert(em[2usize].start == 6usize)

    // Verify that pathological compile errors fail cleanly.
    var rejected = false
    let _ = regex.compile("a{999999999}") catch |e| {
        rejected = e == regex.RegexError.InvalidQuantifier
        regex.compile("") catch |_| {
            assert(false)
            return
        }
    }
    assert(rejected)

    var rejected_zero = false
    let _ = regex.compile("((((((?:){1000}){1000}){1000}){1000}){1000}){1000}") catch |e| {
        rejected_zero = e == regex.RegexError.ProgramTooLarge
        regex.compile("") catch |_| {
            assert(false)
            return
        }
    }
    assert(rejected_zero)

    // Run (a+)+b against 100 'a' bytes to verify linear-time matching.
    let re_evil = regex.compile("(a+)+b") catch |_| {
        assert(false)
        return
    }
    var hundred_a = String.with_capacity(101usize)
    for _ in 0usize..100usize {
        String.push_str(inout hundred_a, "a")
    }
    assert(!regex.is_match(re_evil, String.as_str(hundred_a)))
    String.push_str(inout hundred_a, "b")
    assert(regex.is_match(re_evil, String.as_str(hundred_a)))

    // Run a?^40 a^40 against 40 'a' bytes to verify linear-time matching.
    var pat_cox = String.with_capacity(120usize)
    for _ in 0usize..40usize {
        String.push_str(inout pat_cox, "a?")
    }
    for _ in 0usize..40usize {
        String.push_str(inout pat_cox, "a")
    }
    let re_cox = regex.compile(String.as_str(pat_cox)) catch |_| {
        assert(false)
        return
    }
    var forty_a = String.with_capacity(40usize)
    for _ in 0usize..40usize {
        String.push_str(inout forty_a, "a")
    }
    assert(regex.is_match(re_cox, String.as_str(forty_a)))
    match regex.captures(re_cox, String.as_str(forty_a)) {
        .Some(c) => {
            let full = regex.Captures.full(c)
            assert((full.start == 0usize) and (full.end == 40usize))
        }
        .None => assert(false),
    }

    io.println("std regex ok")
}
)stria";

TEST(StdUnicodeTomlBigintTest, StdRegexInlineTestsPass)
{
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const ProcResult res =
        StriaSelfHost::runStdModuleInlineTests(selfHost->native, selfHost->stdDir / "regex.stria", "std/regex::");
#else
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const ProcResult res = runCommand(
        {STRIA_BIN_PATH, "test", (stdDir / "regex.stria").string(), "--filter", "std/regex::", "--no-tests=error"});
#endif
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS std/regex::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
}

TEST(StdUnicodeTomlBigintTest, StdRegexEndToEndC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_regex_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdregexe2e"
version = "0.1.0"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", kRegexMainSrc));

    const auto cPath = guard.path() / "stdregexe2e.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "std regex ok\n", "stdregexe2e_cc");

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());

    const auto modPath = selfHost->stdDir / "regex.stria";
    const ProcResult modCheck = runCommand({selfHost->native.string(), "check", "--json", modPath.string()});
    EXPECT_EQ(modCheck.exitCode, 0) << modCheck.stdoutText << "\n" << modCheck.stderrText;
    EXPECT_TRUE(modCheck.stderrText.empty()) << modCheck.stderrText;
    EXPECT_NE(modCheck.stdoutText.find("\"ok\":true"), std::string::npos) << modCheck.stdoutText;
    EXPECT_NE(modCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << modCheck.stdoutText;

    const ProcResult nativeModTest = runCommand(
        {selfHost->native.string(), "test", modPath.string(), "--filter", "std/regex::", "--no-tests=error"});
    EXPECT_EQ(nativeModTest.exitCode, 0) << nativeModTest.stdoutText << "\n" << nativeModTest.stderrText;
    EXPECT_TRUE(nativeModTest.stderrText.empty()) << nativeModTest.stderrText;
    EXPECT_NE(nativeModTest.stdoutText.find("PASS std/regex::"), std::string::npos) << nativeModTest.stdoutText;
    EXPECT_NE(nativeModTest.stdoutText.find("test result: ok."), std::string::npos) << nativeModTest.stdoutText;
    EXPECT_NE(nativeModTest.stdoutText.find("0 failed"), std::string::npos) << nativeModTest.stdoutText;

    const auto nativeBin = guard.path() / "stdregexe2e_native";
    const ProcResult buildRes =
        runCommand({selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()});
    ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stdoutText << "\n" << buildRes.stderrText;
    EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

    const ProcResult nativeRun = runCommand({nativeBin.string()});
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stdoutText << "\n" << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "std regex ok\n");
#endif
}

constexpr std::string_view kRegexCompleteParitySrc = R"stria(
module main

import std/regex as regex

fn main() needs Alloc {
    let opts = regex.CompileOptions.{
        case_insensitive: true,
        multi_line: true,
        dot_matches_new_line: false,
        ignore_whitespace: true,
    }
    let re = regex.compile_with(
        "^(?P<key>\\p{L}+) \\ =\\  (?<val>\\p{Nd}+)$ # kv entry",
        in opts,
    ) catch |_| {
        assert(false)
        return
    }
    let names = regex.Regex.capture_names(in re)
    assert(Slice.len(names) == 3usize)
    assert(String.as_str(names[1usize]) == "key")
    assert(String.as_str(names[2usize]) == "val")
    match regex.Regex.group_index(in re, "val") {
        .Some(idx) => assert(idx == 2usize),
        .None => assert(false),
    }

    let doc: Str = "Alpha = 10\nCafé = 20\n"
    assert(regex.is_match_at(in re, doc, 0usize))
    assert(!regex.is_match_at(in re, doc, 2usize))
    let caps = regex.captures_all(in re, doc)
    assert(Vec.len(caps) == 2usize)
    match regex.Captures.name_str(in caps[1usize], in re, doc, "key") {
        .Some(s) => assert(s == "Café"),
        .None => assert(false),
    }
    let exp = regex.replace_all_expand(in re, doc, "${val}:${key}:$$")
    assert(String.as_str(exp) == "10:Alpha:$\n20:Café:$\n")

    var count: usize = 0usize
    let cb_out = regex.replace_all_with(in re, doc, |in c| {
        count = count + 1usize
        let k = match regex.Captures.name_str(in c, in re, doc, "key") {
            .Some(s) => s,
            .None => "",
        }
        String.fmt("{}:{}", count, k)
    })
    assert(count == 2usize)
    assert(String.as_str(cb_out) == "1:Alpha\n2:Café\n")

    var each_cnt: usize = 0usize
    regex.find_each(in re, doc, |in m| {
        assert(m.end > m.start)
        each_cnt = each_cnt + 1usize
    })
    assert(each_cnt == 2usize)

    let re_scoped = regex.compile("(?s:a.b)(?i:xy)z") catch |_| {
        assert(false)
        return
    }
    assert(regex.is_match(in re_scoped, "a\nbXYz"))
    assert(!regex.is_match(in re_scoped, "a\nbXYZ"))

    let lit = regex.escape("a[0]+b(c)*$# ")
    let re_lit = regex.compile(String.as_str(lit)) catch |_| {
        assert(false)
        return
    }
    assert(regex.is_match(in re_lit, "a[0]+b(c)*$# "))
    assert(!regex.is_match(in re_lit, "a0b(c)$# "))

    let re_uni = regex.compile("^\\p{Lu}\\p{Ll}+\\p{P}\\P{ASCII}+$") catch |_| {
        assert(false)
        return
    }
    assert(regex.is_match(in re_uni, "Über,Ω中"))
    assert(!regex.is_match(in re_uni, "über,Ω中"))

    io.println("regex complete parity ok")
}
)stria";

TEST(StdUnicodeTomlBigintTest, StdRegexCompleteDualCompilerParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_regex_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kRegexCompleteParitySrc));

    // 1. Bootstrap C11 emission and strict C11 execution.
    const auto bootC = guard.path() / "regex_boot.c";
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", mainPath.string(), "-o", bootC.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    compileAndRunStrictC11(bootC, guard.path(), "regex complete parity ok\n", "regex_boot_cc");

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());

    // 2. Self-hosted C11 emission and strict C11 execution.
    const auto selfC = guard.path() / "regex_self.c";
    const ProcResult selfEmit =
        runCommand({selfHost->native.string(), "emit-c", mainPath.string(), "-o", selfC.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stdoutText << "\n" << selfEmit.stderrText;
    EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    compileAndRunStrictC11(selfC, guard.path(), "regex complete parity ok\n", "regex_self_cc");

    // 3. Self-hosted standalone native build and execution with empty PATH.
    const auto nativeBin = guard.path() / "regex_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes =
            runCommand({selfHost->native.string(), "build-native", mainPath.string(), "-o", nativeBin.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stdoutText << "\n" << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

        const ProcResult nativeRun = runCommand({nativeBin.string()});
        EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stdoutText << "\n" << nativeRun.stderrText;
        EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
        EXPECT_EQ(nativeRun.stdoutText, "regex complete parity ok\n");
    }
#endif
}

constexpr const char* kJsonTomlModules[] = {
    "json/doc.stria", "json/parse.stria", "json/format.stria", "json.stria", "encoding/toml.stria",
};

constexpr std::string_view kJsonTomlCompleteParitySrc = R"stria(
module main

import std/encoding/toml as toml
import std/io/stream as stream
import std/json as json
import std/mem as mem

fn main() needs Alloc {
    var ta = mem.TestingAllocator.new()
    with Alloc = ta {
        // Exercise every std/json facade export across module boundaries.
        let src_json: Str = "{\"a\":{\"b\":\"c\",\"~1\":\"tilde_one\"},\"arr\":[10,20]}"
        var jcur = stream.Cursor.from_str(src_json)
        var jdoc_val: json.Doc = json.parse_reader(inout jcur, 256usize) catch |_| {
            assert(false)
            json.new_doc()
        }
        var jcur_d = stream.Cursor.from_str(src_json)
        let jdoc_rd: json.JsonDoc = json.parse_reader_with_max_depth(inout jcur_d, 256usize, 8usize) catch |_| {
            assert(false)
            json.new_doc()
        }
        let jdoc_pd = json.parse_with_max_depth(src_json, 8usize) catch |_| {
            assert(false)
            json.new_doc()
        }
        let jroot: json.NodeId = json.JsonDoc.root(in jdoc_val)
        assert(jroot != json.JSON_NONE)
        assert(json.doc_equals(in jdoc_val, jroot, in jdoc_rd, json.JsonDoc.root(in jdoc_rd)))
        assert(json.doc_equals(in jdoc_val, jroot, in jdoc_pd, json.JsonDoc.root(in jdoc_pd)))

        let jroot_kind: json.NodeKind = json.JsonDoc.node_kind(in jdoc_val, jroot)
        let jkind_alias: json.JsonKind = jroot_kind
        assert(jkind_alias == json.JsonKind.Object)
        match json.JsonDoc.node_at(in jdoc_val, jroot) {
            .Some(n) => {
                let node_copy: json.JsonNode = n
                let num_k: json.JsonNumKind = node_copy.num_kind
                assert(num_k == json.JsonNumKind.Float)
            }
            .None => assert(false),
        }

        let p_tilde01 = json.pointer_get(in jdoc_val, jroot, "/a/~01") catch |_| {
            assert(false)
            Option.[json.NodeId].None
        }
        assert(match p_tilde01 {
            .Some(id) => match json.JsonDoc.as_str(in jdoc_val, id) {
                .Some(s) => s == "tilde_one",
                .None => false,
            },
            .None => false,
        })
        let p_arr1 = json.pointer_get(in jdoc_val, jroot, "/arr/1") catch |_| {
            assert(false)
            Option.[json.NodeId].None
        }
        assert(match p_arr1 {
            .Some(id) => match json.JsonDoc.as_i64(in jdoc_val, id) {
                .Some(v) => v == 20i64,
                .None => false,
            },
            .None => false,
        })
        let tok_esc = json.escape_pointer_token("a/b~1")
        assert(String.as_str(tok_esc) == "a~1b~01")
        let tok_unesc = json.unescape_pointer_token(String.as_str(tok_esc)) catch |_| {
            assert(false)
            String.new()
        }
        assert(String.as_str(tok_unesc) == "a/b~1")

        let pe: json.ParseError = json.ParseError.UnexpectedEof
        let je: json.JsonError = pe
        let re: json.ReadError = json.ReadError.InputTooLarge
        let jre: json.JsonReadError = json.ReadError.Parse(je)
        let pte: json.PointerError = json.PointerError.PastEndIndex
        assert(json.error_message(pe) == json.error_message(je))
        assert(json.read_error_message(jre) == json.error_message(je))
        assert(Slice.len(json.read_error_message(re)) > 0usize)
        assert(Slice.len(json.pointer_error_message(pte)) > 0usize)

        var cloned_doc = json.new_doc()
        let cloned_root = json.clone_subtree(inout cloned_doc, in jdoc_val, jroot)
        json.JsonDoc.set_root(inout cloned_doc, cloned_root)
        assert(json.doc_equals(in jdoc_val, jroot, in cloned_doc, cloned_root))

        let patch_doc = json.parse("{\"a\":{\"b\":\"d\",\"~1\":null},\"added\":true}") catch |_| {
            assert(false)
            json.new_doc()
        }
        let expected_doc = json.parse("{\"a\":{\"b\":\"d\"},\"arr\":[10,20],\"added\":true}") catch |_| {
            assert(false)
            json.new_doc()
        }
        let merged = json.merge_patch(inout jdoc_val, jroot, in patch_doc, json.JsonDoc.root(in patch_doc))
        json.JsonDoc.set_root(inout jdoc_val, merged)
        assert(json.doc_equals(in jdoc_val, merged, in expected_doc, json.JsonDoc.root(in expected_doc)))

        var out_c = stream.Cursor.new()
        let _ = (json.write_compact(inout out_c, in jdoc_val, merged) catch |_| assert(false))
        let fmt_c = json.format_compact(in jdoc_val)
        let to_s = json.to_string(in jdoc_val)
        let node_s = json.node_to_string(in jdoc_val, merged)
        assert(stream.Cursor.as_str(in out_c) == String.as_str(fmt_c))
        assert(String.as_str(to_s) == String.as_str(fmt_c))
        assert(String.as_str(node_s) == String.as_str(fmt_c))

        var out_p = stream.Cursor.new()
        let _ = (json.write_pretty(inout out_p, in jdoc_val, merged, 2usize) catch |_| assert(false))
        let fmt_p = json.format_pretty(in jdoc_val, 2usize)
        let to_ps = json.to_pretty_string(in jdoc_val, 2usize)
        assert(stream.Cursor.as_str(in out_p) == String.as_str(fmt_p))
        assert(String.as_str(to_ps) == String.as_str(fmt_p))

        // Exercise TOML builder, quoted dotted paths, streaming write_doc, parse_reader, and doc_equals round-trip.
        var tdoc = toml.TomlDoc.new()
        let troot = toml.TomlDoc.root(in tdoc)
        let tbl = toml.TomlDoc.add_table(inout tdoc) catch |_| {
            assert(false)
            toml.TOML_NONE
        }
        let sv = toml.TomlDoc.add_string(inout tdoc, "hello\n\"toml\"") catch |_| {
            assert(false)
            toml.TOML_NONE
        }
        let iv = toml.TomlDoc.add_i64(inout tdoc, 8080i64) catch |_| {
            assert(false)
            toml.TOML_NONE
        }
        let fv = toml.TomlDoc.add_f64(inout tdoc, 12.0) catch |_| {
            assert(false)
            toml.TOML_NONE
        }
        let bv = toml.TomlDoc.add_bool(inout tdoc, true) catch |_| {
            assert(false)
            toml.TOML_NONE
        }
        let _ = (toml.TomlDoc.table_set(inout tdoc, tbl, "host name", sv) catch |_| assert(false))
        let _ = (toml.TomlDoc.table_set(inout tdoc, tbl, "port", iv) catch |_| assert(false))
        let _ = (toml.TomlDoc.table_set(inout tdoc, tbl, "rate", fv) catch |_| assert(false))
        let _ = (toml.TomlDoc.table_set(inout tdoc, tbl, "tls", bv) catch |_| assert(false))
        let _ = (toml.TomlDoc.table_set(inout tdoc, troot, "srv", tbl) catch |_| assert(false))

        var tcur_out = stream.Cursor.new()
        let _ = (toml.write_doc(inout tcur_out, in tdoc) catch |_| assert(false))
        let tfmt = toml.format_doc(in tdoc)
        assert(stream.Cursor.as_str(in tcur_out) == String.as_str(tfmt))

        var tcur_in = stream.Cursor.from_str(String.as_str(tfmt))
        let treparsed = toml.parse_reader(inout tcur_in, 1024usize) catch |_| {
            assert(false)
            toml.TomlDoc.new()
        }
        assert(toml.doc_equals(in tdoc, in treparsed))
        assert(match toml.get_str_path(in treparsed, "srv.\"host name\"") { .Some(s) => s == "hello\n\"toml\"", .None => false })
        assert(match toml.get_i64_path(in treparsed, "srv.port") { .Some(v) => v == 8080i64, .None => false })
        assert(match toml.get_f64_path(in treparsed, "srv.rate") { .Some(v) => v == 12.0, .None => false })
        assert(match toml.get_bool_path(in treparsed, "srv.tls") { .Some(v) => v, .None => false })
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count > 0usize)
    assert(st.free_count == st.alloc_count)
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })

    io.println("json toml complete parity ok")
}
)stria";

TEST(StdUnicodeTomlBigintTest, StdJsonAndTomlInlineTestsPassAllBackends)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    std::vector<std::string> modules;
    for (const char* mod : kJsonTomlModules) {
        modules.emplace_back(mod);
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    ProcResult bootRes;
    ProcResult nativeRes;
    ProcResult cRes;
    StriaTest::runInParallel(
        3U,
        [&](size_t lane) {
            if (lane == 0U) {
                bootRes = StriaSelfHost::runStdModuleBatchInlineTests(STRIA_BIN_PATH, stdDir, modules);
            } else if (lane == 1U) {
                nativeRes =
                    StriaSelfHost::runStdModuleBatchInlineTests(selfHost->native.string(), selfHost->stdDir, modules,
                                                                {"--backend=native"}, {{"PATH", std::string{}}});
            } else {
                cRes = StriaSelfHost::runStdModuleBatchInlineTests(selfHost->native.string(), selfHost->stdDir, modules,
                                                                   {"--backend=c"});
            }
        },
        3U);

    auto verifyBatch = [&](const char* label, const ProcResult& res) {
        SCOPED_TRACE(label);
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
        for (const char* mod : kJsonTomlModules) {
            const std::string modFilter = moduleFilterForRelPath(mod);
            EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << mod << ":\n" << res.stdoutText;
        }
    };
    verifyBatch("bootstrap", bootRes);
    verifyBatch("selfhost-native", nativeRes);
    verifyBatch("selfhost-c", cRes);
#else
    const ProcResult bootRes = StriaSelfHost::runStdModuleBatchInlineTests(STRIA_BIN_PATH, stdDir, modules);
    EXPECT_EQ(bootRes.exitCode, 0) << "stdout:\n" << bootRes.stdoutText << "\nstderr:\n" << bootRes.stderrText;
    EXPECT_TRUE(bootRes.stderrText.empty()) << bootRes.stderrText;
    EXPECT_NE(bootRes.stdoutText.find("0 failed"), std::string::npos) << bootRes.stdoutText;
    for (const char* mod : kJsonTomlModules) {
        const std::string modFilter = moduleFilterForRelPath(mod);
        EXPECT_NE(bootRes.stdoutText.find("PASS " + modFilter), std::string::npos) << mod << ":\n"
                                                                                   << bootRes.stdoutText;
    }
#endif
}

TEST(StdUnicodeTomlBigintTest, StdJsonAndTomlCompleteThreeBackendParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_json_toml_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kJsonTomlCompleteParitySrc));

    // 1. Bootstrap C11 emission and strict C11 execution.
    const auto bootC = guard.path() / "json_toml_boot.c";
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", mainPath.string(), "-o", bootC.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    compileAndRunStrictC11(bootC, guard.path(), "json toml complete parity ok\n", "json_toml_boot_cc");

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());

    // 2. Self-hosted C11 emission and strict C11 execution.
    const auto selfC = guard.path() / "json_toml_self.c";
    const ProcResult selfEmit =
        runCommand({selfHost->native.string(), "emit-c", mainPath.string(), "-o", selfC.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stdoutText << "\n" << selfEmit.stderrText;
    EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
    compileAndRunStrictC11(selfC, guard.path(), "json toml complete parity ok\n", "json_toml_self_cc");

    // 3. Self-hosted standalone native build and execution with empty PATH.
    const auto nativeBin = guard.path() / "json_toml_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes =
            runCommand({selfHost->native.string(), "build-native", mainPath.string(), "-o", nativeBin.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stdoutText << "\n" << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

        const ProcResult nativeRun = runCommand({nativeBin.string()});
        EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stdoutText << "\n" << nativeRun.stderrText;
        EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
        EXPECT_EQ(nativeRun.stdoutText, "json toml complete parity ok\n");
    }
#endif
}

} // namespace StdUnicodeTomlBigintDetail
