// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Lexer.h"
#include "McpServer.h"
#include "Parser.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace {

using StriaTest::ProcResult;
using StriaTest::runCommand;

struct ContainersBorrowsCheckOutput
{
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    Stria::NodeId root = Stria::kInvalidNode;
    Stria::SemaResult sema;

    bool hasCode(std::string_view code) const
    {
        for (const auto& d : diags.diagnostics()) {
            if (d.code == code) {
                return true;
            }
        }
        return false;
    }
};

ContainersBorrowsCheckOutput checkContainersBorrowsSource(std::string_view src)
{
    ContainersBorrowsCheckOutput out;
    const Stria::FileId fid = out.sources.addFile("containers_borrows_test.stria", std::string(src));
    const auto toks = Stria::lexFile(fid, out.sources, out.strings, out.diags);
    out.root = Stria::parseFile(toks, out.sources, out.strings, out.ast, out.diags);
    if (!out.diags.hasErrors()) {
        out.sema = Stria::checkModule(out.ast, out.root, out.strings, out.diags);
    }
    return out;
}

void appendContainersBorrowsSanitizerFlags(std::vector<std::string>& ccArgs)
{
    (void)ccArgs;
#if defined(__SANITIZE_ADDRESS__)
    ccArgs.emplace_back("-fsanitize=address,undefined");
    ccArgs.emplace_back("-fno-sanitize-recover=all");
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
    ccArgs.emplace_back("-fsanitize=address,undefined");
    ccArgs.emplace_back("-fno-sanitize-recover=all");
#endif
#endif
}

void emitAndRunContainersBorrowsC11(std::string_view src, const std::vector<std::string>& progArgs,
                                    int expectedExitCode, std::string_view expectedStdout, const char* prefix,
                                    bool needPthread = false, std::string* cOut = nullptr, bool checkEmptyStderr = true)
{
    const auto res = checkContainersBorrowsSource(src);
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(res.ast, res.root, res.strings, res.sema, emitDiags, &res.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(res.sources);
    if (cOut != nullptr) {
        *cOut = cSrc;
    }

    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "out.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = guard.path() / ("cb_cc_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
        };
        appendContainersBorrowsSanitizerFlags(ccArgs);
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(outBin.string());
        ccArgs.emplace_back("-lm");
        if (needPthread) {
            ccArgs.emplace_back("-pthread");
        }

        const ProcResult ccRes = runCommand(ccArgs);
        ASSERT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText << "\n--- C ---\n" << cSrc;

        std::vector<std::string> runArgs;
        runArgs.push_back(outBin.string());
        for (const auto& a : progArgs) {
            runArgs.push_back(a);
        }
        const ProcResult ccRun = runCommand(runArgs);
        ASSERT_EQ(ccRun.exitCode, expectedExitCode) << compilers[i] << ":\n" << ccRun.stderrText;
        if (checkEmptyStderr) {
            EXPECT_TRUE(ccRun.stderrText.empty()) << compilers[i] << ":\n" << ccRun.stderrText;
        }
        EXPECT_EQ(ccRun.stdoutText, expectedStdout) << compilers[i];
    }
}

void emitAndExpectContainersBorrowsTrap(std::string_view src, std::string_view expectedTrapSubstr, const char* prefix)
{
    const auto res = checkContainersBorrowsSource(src);
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(res.ast, res.root, res.strings, res.sema, emitDiags, &res.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(res.sources);

    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "out.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = guard.path() / ("cb_trap_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
        };
        appendContainersBorrowsSanitizerFlags(ccArgs);
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(outBin.string());
        ccArgs.emplace_back("-lm");

        const ProcResult ccRes = runCommand(ccArgs);
        ASSERT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        const ProcResult ccRun = runCommand({outBin.string()});
        EXPECT_NE(ccRun.exitCode, 0) << compilers[i] << " should have trapped";
        EXPECT_NE(ccRun.stderrText.find(expectedTrapSubstr), std::string::npos) << compilers[i] << " stderr:\n"
                                                                                << ccRun.stderrText;
    }
}

// ============================================================================
// 1. fn main(args: view [Str])
// ============================================================================

TEST(ContainersBorrowsTest, MainArgsZeroSmallLargeErrorAndCliRun)
{
    constexpr std::string_view kSrc = R"stria(
module main

fn main(args: view [Str]) -> i32 {
    let n = Slice.len(args)
    io.println(n)
    if n > 1usize {
        io.println(args[1usize])
    }
    if n > 2usize {
        io.println(args[n - 1usize])
    }
    return 0
}
)stria";

    // 0 extra args (only argv[0]).
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, "1\n", "stria_cb_main0_");

    // 3 extra args (stack buffer path).
    emitAndRunContainersBorrowsC11(kSrc, {"alpha", "beta", "gamma"}, 0, "4\nalpha\ngamma\n", "stria_cb_main3_");

    // 80 extra args (heap fallback path > 64, must free cleanly under ASan).
    std::vector<std::string> manyArgs;
    manyArgs.reserve(80);
    for (int i = 0; i < 80; ++i) {
        manyArgs.push_back("arg_" + std::to_string(i));
    }
    emitAndRunContainersBorrowsC11(kSrc, manyArgs, 0, "81\narg_0\narg_79\n", "stria_cb_main80_");

    // Error exit path with > 64 args must also free heap argv buffer cleanly under ASan.
    constexpr std::string_view kFallibleSrc = R"stria(
module main

enum CliErr { BadCount }

fn main(args: view [Str]) -> i32 needs Alloc fails CliErr {
    if Slice.len(args) > 50usize {
        io.println(args[50usize])
        fail CliErr.BadCount
    }
    return 0
}
)stria";
    emitAndRunContainersBorrowsC11(kFallibleSrc, manyArgs, 1, "arg_49\n", "stria_cb_mainerr_", false, nullptr, false);

    // Verify `stria run <file> -- arg1 arg2` forwards CLI args.
    const auto dir = StriaTest::makeUniqueTempDir("stria_cb_cli_run_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "cli.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", srcPath.string(), "--", "hello", "world"});
    ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "3\nhello\nworld\n");
}

TEST(ContainersBorrowsTest, MainSignatureNegativeDiagnostics)
{
    {
        const auto res = checkContainersBorrowsSource("module main\nfn main(x: i32) { }\n");
        EXPECT_TRUE(res.hasCode("E_SEMA_MAIN_SIGNATURE"));
    }
    {
        const auto res = checkContainersBorrowsSource("module main\nfn main(a: view [Str], b: i32) { }\n");
        EXPECT_TRUE(res.hasCode("E_SEMA_MAIN_SIGNATURE"));
    }
    {
        const auto res = checkContainersBorrowsSource("module main\nfn main(args: view mut [Str]) { }\n");
        EXPECT_TRUE(res.hasCode("E_SEMA_MAIN_SIGNATURE"));
    }
    {
        const auto res = checkContainersBorrowsSource("module main\nfn main(inout args: view [Str]) { }\n");
        EXPECT_TRUE(res.hasCode("E_SEMA_MAIN_SIGNATURE"));
    }
    {
        const auto res = checkContainersBorrowsSource("module main\nfn main() needs Scratch { }\n");
        EXPECT_TRUE(res.hasCode("E_SEMA_MAIN_USER_CAP"));
    }
}

// ============================================================================
// 2. Branchless saturating arithmetic (-| / +|) for scalar & SIMD
// ============================================================================

TEST(ContainersBorrowsTest, BranchlessUnsignedSaturatingMathAndSimdVectorization)
{
    constexpr std::string_view kSrc = R"stria(
module main

fn sub_u8x16(a: vec[u8, 16], b: vec[u8, 16]) -> vec[u8, 16] {
    return a -| b
}

fn add_u8x16(a: vec[u8, 16], b: vec[u8, 16]) -> vec[u8, 16] {
    return a +| b
}

fn main() {
    let a8: u8 = 5u8
    let b8: u8 = 10u8
    let c8: u8 = 250u8
    let d8: u8 = 20u8
    io.println(a8 -| b8)
    io.println(b8 -| a8)
    io.println(c8 +| d8)

    let a16: u16 = 65530u16
    let b16: u16 = 20u16
    io.println(a16 +| b16)
    io.println(b16 -| a16)

    let a32: u32 = 4294967290u32
    let b32: u32 = 100u32
    io.println(a32 +| b32)
    io.println(b32 -| a32)

    let va: vec[u8, 16] = vec.[u8, 16].splat(10u8)
    let vb: vec[u8, 16] = vec.[u8, 16].splat(25u8)
    let vc: vec[u8, 16] = vec.[u8, 16].splat(250u8)
    let vd = sub_u8x16(va, vb)
    let ve = add_u8x16(vc, vb)
    io.println(vd[0usize])
    io.println(vd[15usize])
    io.println(ve[0usize])
    io.println(ve[15usize])
}
)stria";

    std::string cSrc;
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, "0\n5\n255\n65535\n0\n4294967295\n0\n0\n0\n255\n255\n", "stria_cb_sat_",
                                   false, &cSrc);

    // Unsigned saturating helpers must use branchless expressions (no __builtin_*_overflow).
    const auto saddU8Pos = cSrc.find("stria_sadd_u8(");
    const auto ssubU8Pos = cSrc.find("stria_ssub_u8(");
    ASSERT_NE(saddU8Pos, std::string::npos);
    ASSERT_NE(ssubU8Pos, std::string::npos);
    const auto saddU8Line = cSrc.substr(saddU8Pos, cSrc.find('\n', saddU8Pos) - saddU8Pos);
    const auto ssubU8Line = cSrc.substr(ssubU8Pos, cSrc.find('\n', ssubU8Pos) - ssubU8Pos);
    EXPECT_EQ(saddU8Line.find("__builtin_add_overflow"), std::string::npos) << saddU8Line;
    EXPECT_EQ(ssubU8Line.find("__builtin_sub_overflow"), std::string::npos) << ssubU8Line;
    EXPECT_NE(saddU8Line.find("(r < a)"), std::string::npos) << saddU8Line;
    EXPECT_NE(ssubU8Line.find("(a > b)"), std::string::npos) << ssubU8Line;

#if defined(__x86_64__)
    // Verify GCC and Clang -O2 vectorize vec[u8, 16] -| and +| to SSE2 psubusb / paddusb.
    const auto dir = StriaTest::makeUniqueTempDir("stria_cb_asm_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "sat.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    for (const auto& cc : compilers) {
        const auto asmPath = guard.path() / "sat.s";
        const ProcResult asmRes = runCommand({cc, "-std=c11", "-O2", "-S", cPath.string(), "-o", asmPath.string()});
        ASSERT_EQ(asmRes.exitCode, 0) << cc << ":\n" << asmRes.stderrText;
        std::ifstream ifs(asmPath);
        ASSERT_TRUE(ifs.is_open()) << asmPath;
        const std::string asmText((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        EXPECT_NE(asmText.find("psubusb"), std::string::npos) << cc << " did not emit psubusb";
        EXPECT_NE(asmText.find("paddusb"), std::string::npos) << cc << " did not emit paddusb";
    }
#endif
}

// ============================================================================
// 3. Aggregate const arrays, structs, tuples, nested & stria query
// ============================================================================

TEST(ContainersBorrowsTest, AggregateConstArraysStructsTuplesStaticAssertRodataAndQuery)
{
    constexpr std::string_view kSrc = R"stria(
module main

struct Point {
    x: i32,
    y: i32,
}

struct Theme {
    origin: Point,
    pts: [Point; 2],
    pair: (i32, bool),
}

const PALETTE: [u8; 6] = [10u8, 20u8, 30u8, 40u8, 50u8, 60u8]
const ORIGIN: Point = Point.{ x: 3, y: 7 }
const ZERO_PT: Point = Point.{ ..zeroed }
const PAIR: (i32, bool) = (42, true)
const THEME: Theme = Theme.{
    origin: ORIGIN,
    pts: [Point.{ x: 1, y: 2 }, Point.{ x: 8, y: 9 }],
    pair: PAIR,
}

static_assert(PALETTE[0usize] == 10u8)
static_assert(PALETTE[5usize] == 60u8)
static_assert(ORIGIN.x + ORIGIN.y == 10)
static_assert(ZERO_PT.x == 0 and ZERO_PT.y == 0)
static_assert(PAIR.0 == 42 and PAIR.1)
static_assert(THEME.origin.y == 7)
static_assert(THEME.pts[1usize].y == 9)
static_assert(THEME.pair.0 == 42)

fn lookup(idx: usize) -> u8 {
    return PALETTE[idx]
}

fn sum_palette() -> i32 {
    let sv = Slice.as_view(PALETTE)
    var total: i32 = 0
    for i in 0usize..Slice.len(sv) {
        total = total + i32.from(sv[i])
    }
    return total
}

fn main() {
    io.println(lookup(2usize))
    io.println(sum_palette())
    io.println(THEME.pts[1usize].x)
    io.println(ZERO_PT.x)
    io.println(PAIR.0)
}
)stria";

    std::string cSrc;
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, "30\n210\n8\n0\n42\n", "stria_cb_const_", false, &cSrc);

    // Aggregate constants must be emitted as static const globals and read directly without stack copy.
    EXPECT_NE(cSrc.find("static const "), std::string::npos);
    size_t lookupPos = std::string::npos;
    for (size_t search = 0;;) {
        const size_t p = cSrc.find("stria_m0_fn_lookup(", search);
        if (p == std::string::npos) {
            break;
        }
        const size_t eol = cSrc.find('\n', p);
        const std::string line = cSrc.substr(p, eol - p);
        if (line.find('{') != std::string::npos) {
            lookupPos = p;
            break;
        }
        search = p + 1;
    }
    ASSERT_NE(lookupPos, std::string::npos);
    const auto lookupEnd = cSrc.find("\n}\n", lookupPos);
    ASSERT_NE(lookupEnd, std::string::npos);
    const std::string lookupBody = cSrc.substr(lookupPos, lookupEnd - lookupPos);
    EXPECT_NE(lookupBody.find("&(stria_m0_const_PALETTE)"), std::string::npos) << lookupBody;
    EXPECT_NE(lookupBody.find("->data["), std::string::npos) << lookupBody;

    // Verify `stria query symbols` handles aggregate const cleanly.
    const auto dir = StriaTest::makeUniqueTempDir("stria_cb_query_const_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "consts.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const ProcResult qRes = runCommand({STRIA_BIN_PATH, "query", "symbols", srcPath.string(), "--json"});
    ASSERT_EQ(qRes.exitCode, 0) << qRes.stderrText;
    Stria::JsonValue parsed;
    std::string parseErr;
    ASSERT_TRUE(Stria::parseJson(qRes.stdoutText, parsed, parseErr)) << parseErr << "\n" << qRes.stdoutText;
    EXPECT_NE(qRes.stdoutText.find("PALETTE"), std::string::npos);
    EXPECT_NE(qRes.stdoutText.find("[10, 20, 30, 40, 50, 60]"), std::string::npos);
    EXPECT_NE(qRes.stdoutText.find("Point.{ x: 3, y: 7 }"), std::string::npos);
}

TEST(ContainersBorrowsTest, AggregateConstNegativeDiagnostics)
{
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
const A: [u8; 2] = [1u8, 2u8]
static_assert(A[5usize] == 0u8)
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_NOT_CONST")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn runtime_val() -> i32 { return 7 }
const A: [i32; 2] = [runtime_val(), 2]
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_CONST_EXPR")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
const S: String = String.new()
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_CONST_TYPE")) << res.diags.renderHuman(res.sources);
    }
}

// ============================================================================
// 4. Standard Containers (Vec, String, BumpArena, TempVec, TempStr) & Format
// ============================================================================

TEST(ContainersBorrowsTest, VecAndStringEndToEndStrictC11AndAsan)
{
    constexpr std::string_view kSrc = R"stria(
module main

fn main() needs Alloc {
    var v = Vec.[i32].with_capacity(2usize)
    io.println(Vec.is_empty(v))
    for i in 0i32..10i32 {
        Vec.push(inout v, i * 10)
    }
    io.println(Vec.len(v))
    io.println(v[0usize])
    io.println(v[9usize])

    v[3usize] = 333
    io.println(v[3usize])

    let popped = Vec.pop(inout v)
    match popped {
        .Some(x) => io.println(x),
        .None => io.println(-1),
    }
    io.println(Vec.len(v))

    Vec.reserve(inout v, 32usize)
    let cap_ok = Vec.capacity(v) >= 41usize
    io.println(cap_ok)

    Vec.resize(inout v, 12usize, 7)
    io.println(Vec.len(v))
    io.println(v[11usize])

    let extra: [i32; 2] = [88, 99]
    Vec.extend_from_slice(inout v, Slice.as_view(extra))
    io.println(Vec.len(v))
    io.println(v[13usize])

    var ms = Vec.as_mut_slice(inout v)
    ms[0usize] = 555
    let vs = Vec.as_slice(v)
    io.println(vs[0usize])

    Vec.clear(inout v)
    io.println(Vec.is_empty(v))
    match Vec.pop(inout v) {
        .Some(x) => io.println(x),
        .None => io.println("empty"),
    }

    // Vec[String] exercises NeedsDrop element lifecycle (pop, clear, drop).
    var names = Vec.[String].new()
    Vec.push(inout names, String.from_str("first"))
    Vec.push(inout names, String.from_str("second"))
    Vec.push(inout names, String.from_str("third"))
    match Vec.pop(inout names) {
        .Some(s) => io.println(String.as_str(s)),
        .None => io.println("none"),
    }
    io.println(Vec.len(names))
    Vec.clear(inout names)
    Vec.push(inout names, String.from_str("rebuilt"))
    io.println(String.as_str(names[0usize]))

    // Owned String operations.
    var s = String.with_capacity(8usize)
    io.println(String.is_empty(s))
    String.push_str(inout s, "hello")
    String.push_str(inout s, ", stria")
    io.println(String.as_str(s))
    io.println(String.len(s))
    let bytes = String.as_bytes(s)
    io.println(bytes[0usize])
    String.clear(inout s)
    io.println(String.is_empty(s))
}
)stria";

    const std::string expected =
        "true\n10\n0\n90\n333\n90\n9\ntrue\n12\n7\n14\n99\n555\ntrue\nempty\n"
        "third\n2\nrebuilt\ntrue\nhello, stria\n12\n104\ntrue\n";
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, expected, "stria_cb_vec_str_");
}

TEST(ContainersBorrowsTest, VecOutOfBoundsTraps)
{
    constexpr std::string_view kSrc = R"stria(
module main

fn main() needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 42)
    let x = v[5usize]
    io.println(x)
}
)stria";
    emitAndExpectContainersBorrowsTrap(kSrc, "bounds", "stria_cb_vec_oob_");
}

TEST(ContainersBorrowsTest, BumpArenaTempVecTempStrAndNestedScratchScopes)
{
    constexpr std::string_view kSrc = R"stria(
module main

fn helper_early_return(inout a: BumpArena) -> i32 {
    with Scratch = inout a {
        var tv = TempVec.[i32].with_capacity(4usize)
        TempVec.push(inout tv, 11)
        TempVec.push(inout tv, 22)
        return tv[0usize] + tv[1usize]
    }
}

fn main() needs Alloc {
    // Small 2 KiB arena reused 100 times via nested with Scratch scope restore.
    var arena = BumpArena.new(2048usize)
    var acc: i32 = 0
    for iter in 0u64..100u64 {
        with Scratch = inout arena {
            var tv = TempVec.[u64].with_capacity(32usize)
            for j in 0u64..32u64 {
                TempVec.push(inout tv, iter + j)
            }
            var ms = TempVec.as_mut_slice(inout tv)
            ms[0usize] = ms[0usize] + 1u64
            let vs = TempVec.as_slice(tv)
            acc = acc + i32.trunc(vs[0usize])

            var ts = TempStr.from_str("iter=")
            TempStr.push_str(inout ts, "ok")
            if iter == 99u64 {
                io.println(TempStr.as_str(ts))
                io.println(TempStr.len(ts))
            }
        }
    }
    io.println(acc)
    io.println(helper_early_return(inout arena))

    BumpArena.reset(inout arena)
    with Scratch = inout arena {
        var outer_v = TempVec.[i32].new()
        TempVec.push(inout outer_v, 7)
        with Scratch = inout arena {
            var inner_v = TempVec.[i32].new()
            TempVec.push(inout inner_v, 9)
            io.println(outer_v[0usize] + inner_v[0usize])
        }
        TempVec.push(inout outer_v, 8)
        io.println(TempVec.len(outer_v))
    }
}
)stria";

    // acc = sum_{iter=0..99} (iter + 1) = 5050.
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, "iter=ok\n7\n5050\n33\n16\n2\n", "stria_cb_arena_");
}

TEST(ContainersBorrowsTest, FormatInterpolationStringTempStrAndFmtTo)
{
    constexpr std::string_view kSrc = R"stria(
module main

fn main() needs Alloc {
    let owned = String.from_str("world")
    let s0 = String.fmt("plain literal {{braces}}")
    io.println(String.as_str(s0))

    let s1 = String.fmt("hi {} n={} u={} b={}", owned, -42, 7u8, true)
    io.println(String.as_str(s1))

    var arena = BumpArena.new(4096usize)
    with Scratch = inout arena {
        let ts = TempStr.from_str("temp")
        let t1 = TempStr.fmt("[{}:{}]", ts, 123usize)
        io.println(TempStr.as_str(t1))

        let s2 = String.fmt("from={} f={}", t1, 2.5)
        io.println(String.as_str(s2))
    }

    var buf = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    var bs = Slice.as_mut(inout buf)
    let res_ok = fmt.to(inout bs, "k={} v={}", "abc", 99)
    match res_ok {
        .Some(n) => {
            io.println(n)
            io.println(Slice.sub(Slice.as_view(buf), 0usize, n))
        },
        .None => io.println("overflow"),
    }

    var tiny = [0u8, 0u8, 0u8, 0u8]
    var ts_mut = Slice.as_mut(inout tiny)
    let res_small = fmt.to(inout ts_mut, "too long {}", 12345)
    match res_small {
        .Some(n) => io.println(n),
        .None => io.println("none"),
    }
}
)stria";

    const std::string expected =
        "plain literal {braces}\n"
        "hi world n=-42 u=7 b=true\n"
        "[temp:123]\n"
        "from=[temp:123] f=2.5\n"
        "10\n"
        "k=abc v=99\n"
        "none\n";
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, expected, "stria_cb_fmt_");
}

TEST(ContainersBorrowsTest, ContainersArenaAndFmtNegativeDiagnostics)
{
    // Missing Alloc on Vec.push / String.from_str.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_MISSING_CAP"));
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() {
    let s = String.from_str("x")
    let _ = s
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_MISSING_CAP"));
    }
    // Missing Scratch on TempVec.new.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() {
    let v = TempVec.[i32].new()
    let _ = v
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_MISSING_CAP"));
    }
    // Non-ArenaSafe element in TempVec.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() needs Scratch {
    let v = TempVec.[String].new()
    let _ = v
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
    }
    // Non-Affine element in Vec.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() {
    let v = Vec.[view [i32]].new()
    let _ = v
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
    }
    // TempStr / TempVec escaping with Scratch block.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(inout a: BumpArena) -> Str {
    with Scratch = inout a {
        let ts = TempStr.from_str("oops")
        return TempStr.as_str(ts)
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(inout a: BumpArena) -> TempStr {
    with Scratch = inout a {
        return TempStr.from_str("oops")
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }
    // Mutating an outer-region TempVec inside an inner with Scratch block.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(inout a: BumpArena) {
    with Scratch = inout a {
        var outer_v = TempVec.[i32].new()
        with Scratch = inout a {
            TempVec.push(inout outer_v, 1)
        }
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_SCRATCH_REGION")) << res.diags.renderHuman(res.sources);
    }
    // Resetting a pinned BumpArena inside with Scratch.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(inout a: BumpArena) {
    with Scratch = inout a {
        BumpArena.reset(inout a)
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    // Bad format strings, arity mismatches, and unformattable types.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(f: Str) needs Alloc {
    let _ = String.fmt(f)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_FMT_LITERAL")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() needs Alloc {
    let _ = String.fmt("unclosed {")
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_FMT_SYNTAX")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() needs Alloc {
    let _ = String.fmt("{} {}", 1)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_FMT_ARITY")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
struct S { x: i32 }
fn bad() needs Alloc {
    let _ = String.fmt("{}", S.{ x: 1 })
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_FMT_TYPE")) << res.diags.renderHuman(res.sources);
    }
}

// ============================================================================
// 5. Generational Id[T] and Table CRUD
// ============================================================================

TEST(ContainersBorrowsTest, GenerationalIdAndTableCrudEndToEnd)
{
    constexpr std::string_view kSrc = R"stria(
module main

table Entity {
    id_val: i32,
    hp: i32,
}

table NamedRow {
    tag: i32,
    label: String,
}

fn main() needs Alloc, Tasks {
    var t = Entity.new(4usize)
    let null_id = Id.[Entity].NULL
    io.println(Table.is_alive(t, null_id))
    io.println(Table.remove(inout t, null_id))
    match Table.get(t, null_id) {
        .Some(_) => io.println("bad"),
        .None => io.println("null_none"),
    }

    let id1 = Table.insert(inout t, Entity.{ id_val: 10, hp: 100 })
    let id2 = Table.insert(inout t, Entity.{ id_val: 20, hp: 200 })
    let id3 = Table.insert(inout t, Entity.{ id_val: 30, hp: 300 })
    io.println(Table.len(t))
    io.println(id1 != null_id)
    io.println(id1 == id1)
    io.println(Table.is_alive(t, id2))

    match Table.get(t, id2) {
        .Some(row) => io.println(row.id_val + row.hp),
        .None => io.println(-1),
    }

    // Remove id2 to free the slot, reject stale handles, and skip tombstones in Table.each.
    io.println(Table.remove(inout t, id2))
    io.println(Table.remove(inout t, id2))
    io.println(Table.is_alive(t, id2))
    io.println(Table.len(t))
    match Table.get(t, id2) {
        .Some(_) => io.println("stale_bad"),
        .None => io.println("stale_none"),
    }

    var each_sum: i32 = 0
    Table.each(in t.col.id_val, |_, val| {
        each_sum = each_sum + val
    })
    io.println(each_sum)

    // par_each must also skip removed tombstone slots.
    Table.par_each(inout t.col.hp, par |_, inout h| {
        h = h + 1
    })
    match Table.get(t, id1) {
        .Some(row) => io.println(row.hp),
        .None => io.println(-1),
    }
    match Table.get(t, id3) {
        .Some(row) => io.println(row.hp),
        .None => io.println(-1),
    }

    // Re-insert reuses the freed slot with a higher generation. The old id2 handle stays stale.
    let id4 = Table.insert(inout t, Entity.{ id_val: 40, hp: 400 })
    io.println(id4 != id2)
    io.println(Table.is_alive(t, id2))
    io.println(Table.is_alive(t, id4))
    io.println(Table.len(t))
    match Table.get(t, id4) {
        .Some(row) => io.println(row.id_val),
        .None => io.println(-1),
    }

    // Remove drops the NeedsDrop String column. Slot reuse and table drop leave no ASan leaks.
    var nt = NamedRow.new(4usize)
    let n1 = Table.insert(inout nt, NamedRow.{ tag: 1, label: String.from_str("alpha") })
    let n2 = Table.insert(inout nt, NamedRow.{ tag: 2, label: String.from_str("beta") })
    io.println(Table.remove(inout nt, n1))
    let n3 = Table.insert(inout nt, NamedRow.{ tag: 3, label: String.from_str("gamma") })
    io.println(Table.is_alive(nt, n1))
    io.println(Table.is_alive(nt, n2))
    io.println(Table.is_alive(nt, n3))
    io.println(Table.len(nt))
}
)stria";

    const std::string expected =
        "false\nfalse\nnull_none\n"
        "3\ntrue\ntrue\ntrue\n220\n"
        "true\nfalse\nfalse\n2\nstale_none\n"
        "40\n101\n301\n"
        "true\nfalse\ntrue\n3\n40\n"
        "true\nfalse\ntrue\ntrue\n2\n";
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, expected, "stria_cb_table_", true);
}

TEST(ContainersBorrowsTest, GenerationalIdAndTableCrudNegativeDiagnostics)
{
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(x: Id[i32]) { let _ = x }
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ID_ARG")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
table A { x: i32 }
table B { y: i32 }
fn bad(inout a: Table[A], id_b: Id[B]) {
    let _ = Table.remove(inout a, id_b)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_TYPE_MISMATCH")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
table Named { s: String }
fn bad(t: Table[Named], id: Id[Named]) {
    let _ = Table.get(t, id)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
table A { x: i32 }
fn bad(inout a: Table[A]) {
    let _ = Table.insert(inout a, A.{ x: 1 })
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_MISSING_CAP")) << res.diags.renderHuman(res.sources);
    }
}

// ============================================================================
// 6. Lexical Borrow-Freezing + Aliasing Checks + Sound C11 restrict
// ============================================================================

TEST(ContainersBorrowsTest, LexicalBorrowFreezingPositiveAndRestrictEmission)
{
    constexpr std::string_view kSrc = R"stria(
module main

struct SharedCounter {
    count: Atomic[u32],
}

fn mutate_plain(inout x: i32) {
    x = x + 1
}

fn mutate_vec(inout v: Vec[i32]) needs Alloc {
    Vec.push(inout v, 99)
}

fn touch_atomic(inout a: Atomic[u32]) {
    let _ = Atomic.fetch_add(a, 1u32, .relaxed)
}

fn touch_shared(inout sc: SharedCounter) {
    let _ = Atomic.fetch_add(sc.count, 1u32, .relaxed)
}

fn touch_lock(inout lk: WeakLock[i32]) {
    weak_section(lk) {
        let _ = 0
    } upgrade |inout x| {
        x = x + 1
    }
}

fn main() needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 10)
    Vec.push(inout v, 20)

    // Multiple simultaneous immutable views of the same owner are allowed.
    let s1 = Vec.as_slice(v)
    let s2 = Vec.as_slice(v)
    io.println(s1[0usize] + s2[1usize])

    // Mutate v after the last use of s1 and s2.
    mutate_vec(inout v)
    io.println(Vec.len(v))

    var n: i32 = 41
    mutate_plain(inout n)
    io.println(n)

    var a = Atomic.[u32].new(0u32)
    touch_atomic(inout a)
    io.println(Atomic.load(a, .relaxed))

    var sc = SharedCounter.{ count: Atomic.[u32].new(5u32) }
    touch_shared(inout sc)
    io.println(Atomic.load(sc.count, .relaxed))

    var lk = WeakLock.new(7i32)
    touch_lock(inout lk)
    var out_lk: i32 = 0
    weak_section(lk) {
        let _ = 0
    } upgrade |inout x| {
        out_lk = x
    }
    io.println(out_lk)
}
)stria";

    std::string cSrc;
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, "30\n3\n42\n1\n6\n8\n", "stria_cb_restrict_", true, &cSrc);

    auto sigLine = [&](std::string_view fnName) -> std::string {
        const auto pos = cSrc.find(fnName);
        if (pos == std::string::npos) {
            return {};
        }
        return cSrc.substr(pos, cSrc.find('\n', pos) - pos);
    };

    const std::string plainSig = sigLine("stria_m0_fn_mutate_plain(");
    const std::string vecSig = sigLine("stria_m0_fn_mutate_vec(");
    const std::string atomicSig = sigLine("stria_m0_fn_touch_atomic(");
    const std::string sharedSig = sigLine("stria_m0_fn_touch_shared(");
    const std::string lockSig = sigLine("stria_m0_fn_touch_lock(");

    ASSERT_FALSE(plainSig.empty());
    ASSERT_FALSE(vecSig.empty());
    ASSERT_FALSE(atomicSig.empty());
    ASSERT_FALSE(sharedSig.empty());
    ASSERT_FALSE(lockSig.empty());

    EXPECT_NE(plainSig.find("* restrict "), std::string::npos) << plainSig;
    EXPECT_NE(vecSig.find("* restrict "), std::string::npos) << vecSig;
    EXPECT_EQ(atomicSig.find("restrict"), std::string::npos) << atomicSig;
    EXPECT_EQ(sharedSig.find("restrict"), std::string::npos) << sharedSig;
    EXPECT_EQ(lockSig.find("restrict"), std::string::npos) << lockSig;
}

TEST(ContainersBorrowsTest, LexicalBorrowFreezingAndAliasingNegativeDiagnostics)
{
    // Mutating Vec while immutable slice view is still live.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    Vec.push(inout v, 2)
    return s[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Moving Vec while immutable slice view is still live.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn consume(v: Vec[i32]) { let _ = Vec.len(v) }
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    consume(move v)
    return s[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Mutating String while String.as_str view is still live.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> usize needs Alloc {
    var s = String.from_str("hi")
    let v = String.as_str(s)
    String.push_str(inout s, "!")
    return Slice.len(v)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Reading Vec while view mut slice is still live.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    var m = Vec.as_mut_slice(inout v)
    let _ = Vec.len(v)
    m[0usize] = 5
    return m[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Mutating array while Slice.as_view is still live.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> i32 {
    var arr: [i32; 2] = [1, 2]
    let sl = Slice.as_view(arr)
    arr[0usize] = 9
    return sl[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Loop back-edge invalidation of a view created before the loop.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    var sum: i32 = 0
    for _ in 0..2 {
        sum = sum + s[0usize]
        Vec.push(inout v, 2)
    }
    return sum
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Reject passing a view of v alongside inout v.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn alias_fn(s: view [i32], inout v: Vec[i32]) needs Alloc {
    if Slice.len(s) > 0usize {
        Vec.push(inout v, s[0usize])
    }
}
fn bad() needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    alias_fn(s, inout v)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Reject passing two view mut slices derived from the same array.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn two_mut(a: view mut [i32], b: view mut [i32]) {
    let _ = a[0usize] + b[0usize]
}
fn bad() {
    var arr: [i32; 4] = [1, 2, 3, 4]
    two_mut(Slice.as_mut(inout arr), Slice.as_mut(inout arr))
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Reject passing inout x alongside an inline closure capturing x.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn apply_and_bump(inout x: i32, f: fn(i32) -> i32) -> i32 {
    x = x + 1
    return f(x)
}
fn bad() -> i32 {
    var x: i32 = 10
    return apply_and_bump(inout x, |n| x + n)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Closure-capture aliasing when passing inout x alongside a stored closure capturing x.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn apply_and_bump(inout x: i32, f: fn(i32) -> i32) -> i32 {
    x = x + 1
    return f(x)
}
fn bad() -> i32 {
    var x: i32 = 10
    let f: fn(i32) -> i32 = |n| x + n
    return apply_and_bump(inout x, f)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
}

// ============================================================================
// 7. Borrow Escape, Defer, Tombstone, and Layout Edge Cases
// ============================================================================

TEST(ContainersBorrowsTest, ViewReturnCallPropagationAndExpressionChains)
{
    // Returning a view that borrows a local array must fail.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> view [i32] {
    let arr: [i32; 2] = [1, 2]
    return Slice.as_view(arr)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }

    // Returning a Str that borrows a local String via tail expression must fail.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> Str needs Alloc {
    let s = String.from_str("local")
    String.as_str(s)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }

    // Call returning a view propagates argument borrow origins.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn id_view(s: view [i32]) -> view [i32] {
    return s
}
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let r = id_view(Vec.as_slice(v))
    Vec.push(inout v, 2)
    return r[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Call returning a Str propagates argument scratch region.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn id_str(s: Str) -> Str {
    return s
}
fn bad(inout a: BumpArena) -> Str {
    with Scratch = inout a {
        let ts = TempStr.from_str("temp")
        return id_str(TempStr.as_str(ts))
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }

    // Borrow origins propagate through MoveExpr, FieldExpr, TupleIndexExpr, Distinct, Option, and CoalesceExpr.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
view struct Wrap { s: view [i32] }
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let w = Wrap.{ s: Vec.as_slice(v) }
    let t = (w, 0)
    let s2 = t.0.s
    let opt = Option.[view [i32]].Some(s2)
    let fallback: [i32; 1] = [0]
    let out = opt ?? Slice.as_view(fallback)
    Vec.push(inout v, 2)
    return out[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Enum variant payload propagates borrow origins.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
enum MaybeStr {
    Has(Str),
    Empty,
}
fn bad(inout a: BumpArena) -> MaybeStr {
    with Scratch = inout a {
        let ts = TempStr.from_str("x")
        return MaybeStr.Has(TempStr.as_str(ts))
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }

    // Distinct wrapper preserves borrow origins.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
type MyStr = distinct Str
fn bad() -> usize needs Alloc {
    var s = String.from_str("abc")
    let d = MyStr.new(String.as_str(s))
    let raw = MyStr.raw(d)
    String.push_str(inout s, "z")
    return Slice.len(raw)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Array and IndexExpr propagate scratch regions.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(inout a: BumpArena) -> Str {
    with Scratch = inout a {
        let ts = TempStr.from_str("hi")
        let arr = [TempStr.as_str(ts)]
        return arr[0usize]
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }
}

TEST(ContainersBorrowsTest, BranchAssignLoopBreakContinueAndForInoutBorrows)
{
    // Conditional reassignment in if must preserve prior borrow origins.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(cond: bool) -> i32 needs Alloc {
    var v1 = Vec.[i32].new()
    var v2 = Vec.[i32].new()
    Vec.push(inout v1, 1)
    Vec.push(inout v2, 2)
    var s = Vec.as_slice(v1)
    if cond {
        s = Vec.as_slice(v2)
    }
    Vec.push(inout v1, 3)
    return s[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Field assignment must union rhs borrow origins onto the root local.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
view struct Holder { s: view [i32] }
fn bad() -> i32 needs Alloc {
    var v1 = Vec.[i32].new()
    var v2 = Vec.[i32].new()
    Vec.push(inout v1, 1)
    Vec.push(inout v2, 2)
    var h = Holder.{ s: Vec.as_slice(v1) }
    h.s = Vec.as_slice(v2)
    Vec.push(inout v2, 3)
    return h.s[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Invalidating a view before break must reject using that view after the loop.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(cond: bool) -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    loop {
        if cond {
            Vec.push(inout v, 2)
            break
        }
        break
    }
    return s[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Invalidating an outer view before continue must reject the loop back-edge.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(cond: bool) -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    var total: i32 = 0
    for _ in 0..2 {
        total = total + s[0usize]
        if cond {
            Vec.push(inout v, 2)
            continue
        }
    }
    return total
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Mutating owner inside for loop over derived slice must fail.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    for x in Vec.as_slice(v) {
        Vec.push(inout v, x)
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Reading owner inside for inout over derived mutable slice must fail.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    for inout x in Vec.as_mut_slice(inout v) {
        let _ = Vec.len(v)
        x = x + 1
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Mutating the loop binding inside for inout over a derived mutable slice is valid.
    constexpr std::string_view kForInoutOk = R"stria(
module main
fn main() needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 10)
    Vec.push(inout v, 20)
    for inout x in Vec.as_mut_slice(inout v) {
        x = x + 5
    }
    io.println(v[0usize] + v[1usize])
}
)stria";
    emitAndRunContainersBorrowsC11(kForInoutOk, {}, 0, "40\n", "stria_cb_forinout_");
}

TEST(ContainersBorrowsTest, ClosuresCompositesGenericAliasingAndOuterScratchCallee)
{
    // Closure stored inside a struct capturing x conflicts with inout x in a call.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
view struct BoxFn { f: fn(i32) -> i32 }
fn run_box(inout x: i32, b: BoxFn) -> i32 {
    x = x + 1
    return b.f(x)
}
fn bad() -> i32 {
    var x: i32 = 10
    let b = BoxFn.{ f: |n| x + n }
    return run_box(inout x, b)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Closure capturing a borrowed view conflicts with inout of the view owner.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn run_vec(inout v: Vec[i32], f: fn() -> i32) -> i32 needs Alloc {
    Vec.push(inout v, 5)
    return f()
}
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    return run_vec(inout v, || s[0usize])
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Passing outer-region TempVec inout to a callee needing Scratch inside inner with Scratch fails.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn grow(inout tv: TempVec[i32]) needs Scratch {
    TempVec.push(inout tv, 1)
}
fn bad(inout a: BumpArena) {
    with Scratch = inout a {
        var outer_tv = TempVec.[i32].new()
        with Scratch = inout a {
            grow(inout outer_tv)
        }
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_SCRATCH_REGION")) << res.diags.renderHuman(res.sources);
    }

    // Implicit generic function call enforces call-argument aliasing.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn alias_gen[T: Plain](s: view [T], inout v: Vec[T]) needs Alloc {
    if Slice.len(s) > 0usize {
        Vec.push(inout v, s[0usize])
    }
}
fn bad() needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    alias_gen(s, inout v)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Max-depth scratch region merge across if catches inner scratch escape.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(inout a: BumpArena, cond: bool) -> Str {
    with Scratch = inout a {
        let outer_ts = TempStr.from_str("outer")
        var out: Str = "init"
        with Scratch = inout a {
            let inner_ts = TempStr.from_str("inner")
            out = if cond { TempStr.as_str(outer_ts) } else { TempStr.as_str(inner_ts) }
        }
        return out
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }

    // LIFO defer mutation invalidates an earlier-registered defer reading a borrowed view.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    defer {
        io.println(s[0usize])
    }
    defer {
        Vec.push(inout v, 2)
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Active pin blocks BumpArena.reset inside defer within with Scratch.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(inout a: BumpArena) {
    with Scratch = inout a {
        defer {
            BumpArena.reset(inout a)
        }
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Table.get rejects second argument mutating the table and Vec.len rejects unexpected inout.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
table Row { x: i32 }
fn make_id(inout t: Table[Row]) -> Id[Row] needs Alloc {
    return Table.insert(inout t, Row.{ x: 1 })
}
fn bad() needs Alloc {
    var t = Row.new(2usize)
    let _ = Table.get(t, make_id(inout t))
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() {
    var v = Vec.[i32].new()
    let _ = Vec.len(inout v)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_INOUT_UNEXPECTED")) << res.diags.renderHuman(res.sources);
    }
}

TEST(ContainersBorrowsTest, TableTombstoneColSliceForLoopAndStringEqAsan)
{
    // for and for inout over t.col.<f> skip removed slots. Temporary String equality leaks zero bytes.
    // Empty fmt.to and TableColField fmt.to compile cleanly with -Werror.
    constexpr std::string_view kSrc = R"stria(
module main

table Unit {
    hp: i32,
}

table BufRow {
    b: u8,
}

fn main() needs Alloc {
    var t = Unit.new(4usize)
    let id1 = Table.insert(inout t, Unit.{ hp: 10 })
    let id2 = Table.insert(inout t, Unit.{ hp: 20 })
    let id3 = Table.insert(inout t, Unit.{ hp: 30 })
    let _ = Table.remove(inout t, id2)

    var sum1: i32 = 0
    for h in t.col.hp {
        sum1 = sum1 + h
    }
    io.println(sum1)

    for inout h in t.col.hp {
        h = h + 1
    }
    match Table.get(t, id1) {
        .Some(r) => io.println(r.hp),
        .None => io.println(-1),
    }
    match Table.get(t, id3) {
        .Some(r) => io.println(r.hp),
        .None => io.println(-1),
    }

    // Temporary String operands in == and != must drop cleanly under ASan.
    io.println(String.from_str("abc") == String.from_str("abc"))
    io.println(String.from_str("abc") != String.from_str("xyz"))

    // Empty fmt.to and TableColField fmt.to target.
    var arr = [0u8, 0u8, 0u8, 0u8]
    var sl = Slice.as_mut(inout arr)
    match fmt.to(inout sl, "") {
        .Some(n) => io.println(n),
        .None => io.println(999usize),
    }

    var bt = BufRow.new(8usize)
    for _ in 0..8 {
        let _ = Table.push(inout bt, BufRow.{ b: 0u8 })
    }
    match fmt.to(inout bt.col.b, "ok={}", 7) {
        .Some(n) => {
            io.println(n)
            io.println(Slice.sub(Slice.as_view(bt.col.b), 0usize, n))
        },
        .None => io.println("none"),
    }
}
)stria";

    emitAndRunContainersBorrowsC11(kSrc, {}, 0, "40\n11\n31\ntrue\ntrue\n0\n4\nok=7\n", "stria_cb_tomb_str_");

    // Indexing a removed tombstone slot via t.col.<f>[idx] traps cleanly.
    constexpr std::string_view kTrapIdx = R"stria(
module main
table Unit { hp: i32 }
fn main() needs Alloc {
    var t = Unit.new(4usize)
    let id1 = Table.insert(inout t, Unit.{ hp: 10 })
    let _ = Table.insert(inout t, Unit.{ hp: 20 })
    let _ = Table.remove(inout t, id1)
    io.println(t.col.hp[0usize])
}
)stria";
    emitAndExpectContainersBorrowsTrap(kTrapIdx, "not alive", "stria_cb_tomb_idx_");

    // Raw column slice projection on a non-dense table traps cleanly.
    constexpr std::string_view kTrapSlice = R"stria(
module main
table Unit { hp: i32 }
fn main() needs Alloc {
    var t = Unit.new(4usize)
    let id1 = Table.insert(inout t, Unit.{ hp: 10 })
    let _ = Table.insert(inout t, Unit.{ hp: 20 })
    let _ = Table.remove(inout t, id1)
    let sv = Slice.as_view(t.col.hp)
    io.println(Slice.len(sv))
}
)stria";
    emitAndExpectContainersBorrowsTrap(kTrapSlice, "dense table", "stria_cb_tomb_slice_");

    // fmt.to rejects aliasing between destination slice and format argument.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() {
    var buf = [65u8, 66u8, 67u8, 68u8]
    var sl = Slice.as_mut(inout buf)
    let _ = fmt.to(inout sl, "{}", Slice.as_view(buf))
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }
}

TEST(ContainersBorrowsTest, ConstZeroedArenaAlignTempVecAtomicAndQueryFormatting)
{
    constexpr std::string_view kSrc = R"stria(
module main

struct BigBuf {
    data: [u8; 4096],
}

@align(128)
struct Aligned128 {
    x: u64,
}

const UNIT_C: () = ()
const BIG: BigBuf = BigBuf.{ ..zeroed }
const PI64: f64 = 3.141592653589793
const ESC: Str = "a\"b\\c\nd"

static_assert(BIG.data[0usize] == 0u8)
static_assert(BIG.data[4095usize] == 0u8)

fn bump_atomic_tv(inout tv: TempVec[Atomic[u32]]) {
    let _ = Atomic.fetch_add(tv[0usize], 2u32, .relaxed)
}

fn main() needs Alloc {
    let _ = UNIT_C
    io.println(BIG.data[4095usize])

    // Zero-capacity arena with empty TempVec must not trigger NULL+0 UB.
    var empty_arena = BumpArena.new(0usize)
    with Scratch = inout empty_arena {
        let ev = TempVec.[i32].new()
        io.println(TempVec.len(ev))
    }

    // Over-aligned 128-byte struct and Atomic[u32] inside TempVec.
    var arena = BumpArena.new(4096usize)
    with Scratch = inout arena {
        var av = TempVec.[Aligned128].with_capacity(2usize)
        TempVec.push(inout av, Aligned128.{ x: 77u64 })
        io.println(av[0usize].x)

        var atv = TempVec.[Atomic[u32]].with_capacity(2usize)
        TempVec.push(inout atv, Atomic.[u32].new(5u32))
        bump_atomic_tv(inout atv)
        io.println(Atomic.load(atv[0usize], .relaxed))
    }
}
)stria";

    std::string cSrc;
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, "0\n0\n77\n7\n", "stria_cb_align_const_", true, &cSrc);

    // TempVec[Atomic[u32]] is InteriorMut and must omit restrict on inout parameters.
    const size_t pos = cSrc.find("stria_m0_fn_bump_atomic_tv(");
    ASSERT_NE(pos, std::string::npos);
    const std::string sig = cSrc.substr(pos, cSrc.find('\n', pos) - pos);
    EXPECT_EQ(sig.find("restrict"), std::string::npos) << sig;

    // Verify stria query formats full f64 precision, escaped strings, and ..zeroed cleanly.
    const auto dir = StriaTest::makeUniqueTempDir("stria_cb_query_esc_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "q.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const ProcResult qRes = runCommand({STRIA_BIN_PATH, "query", "symbols", srcPath.string(), "--json"});
    ASSERT_EQ(qRes.exitCode, 0) << qRes.stderrText;
    Stria::JsonValue parsed;
    std::string parseErr;
    ASSERT_TRUE(Stria::parseJson(qRes.stdoutText, parsed, parseErr)) << parseErr << "\n" << qRes.stdoutText;
    EXPECT_NE(qRes.stdoutText.find("3.141592653589793"), std::string::npos) << qRes.stdoutText;
    EXPECT_NE(qRes.stdoutText.find("BigBuf.{ ..zeroed }"), std::string::npos) << qRes.stdoutText;
    EXPECT_NE(qRes.stdoutText.find("a\\\\\\\"b\\\\\\\\c\\\\nd"), std::string::npos) << qRes.stdoutText;
}

TEST(ContainersBorrowsTest, ParamEscapeDeferPropagationStoredClosureScratchAndStd140Distinct)
{
    // Returning a view borrowing a by-value array parameter must fail.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(arr: [i32; 4]) -> view [i32] {
    return Slice.as_view(arr)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }

    // Returning a Str borrowing a by-value owned String parameter must fail.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(s: String) -> Str {
    return String.as_str(s)
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }

    // A mutating defer inside an inner block invalidates outer borrows after block exit.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    {
        defer {
            Vec.push(inout v, 2)
        }
    }
    return s[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // A mutating defer executed by break invalidates outer borrows after the loop.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    loop {
        {
            defer {
                Vec.push(inout v, 2)
            }
            break
        }
    }
    return s[0usize]
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // A mutating defer executed by continue invalidates outer borrows on the loop back-edge.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let s = Vec.as_slice(v)
    var sum: i32 = 0
    for _ in 0..2 {
        sum = sum + s[0usize]
        {
            defer {
                Vec.push(inout v, 2)
            }
            continue
        }
    }
    return sum
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_ALIAS_CONFLICT")) << res.diags.renderHuman(res.sources);
    }

    // Stored closure capturing Scratch cannot mutate an outer TempVec inside an inner with Scratch.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(inout a: BumpArena) {
    with Scratch = inout a {
        var outer_tv = TempVec.[i32].new()
        with Scratch = inout a {
            let pusher: fn(inout TempVec[i32]) = |inout tv| {
                TempVec.push(inout tv, 1)
            }
            pusher(inout outer_tv)
        }
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_SCRATCH_REGION")) << res.diags.renderHuman(res.sources);
    }

    // Stored closure returning TempStr.as_str cannot escape its with Scratch block.
    {
        const auto res = checkContainersBorrowsSource(R"stria(
module main
fn bad(inout a: BumpArena) -> Str {
    with Scratch = inout a {
        let ts = TempStr.from_str("inner")
        let get_s: fn() -> Str = || TempStr.as_str(ts)
        return get_s()
    }
}
)stria");
        EXPECT_TRUE(res.hasCode("E_SEMA_VIEW_ESCAPE")) << res.diags.renderHuman(res.sources);
    }

    // Const @layout(std140) struct with a distinct strided array field compiles and runs cleanly.
    constexpr std::string_view kStd140Distinct = R"stria(
module main

type Weights = distinct [f32; 4]

@layout(std140)
struct FilterBlock {
    weights: Weights,
    gain: f32,
}

const FILTER: FilterBlock = FilterBlock.{
    weights: Weights.new([1.0f32, 2.0f32, 3.0f32, 4.0f32]),
    gain: 0.5f32,
}
const ZERO_FILTER: FilterBlock = FilterBlock.{ ..zeroed }

fn main() {
    let w = Weights.raw(FILTER.weights)
    let zw = Weights.raw(ZERO_FILTER.weights)
    io.println(w[0usize] + w[3usize])
    io.println(zw[2usize])
    io.println(FILTER.gain)
}
)stria";
    emitAndRunContainersBorrowsC11(kStd140Distinct, {}, 0, "5\n0\n0.5\n", "stria_cb_std140_dist_");
}

TEST(ContainersBorrowsTest, RunsContainersArenaAndModernizedExamplesWithStrictC11AndAsan)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto exDir = std::filesystem::path(STRIA_SOURCE_DIR) / "examples";
    const auto containersEx = exDir / "containers_arena.stria";

    const ProcResult runDefault = runCommand({STRIA_BIN_PATH, "run", containersEx.string()});
    ASSERT_EQ(runDefault.exitCode, 0) << "stderr:\n" << runDefault.stderrText;
    EXPECT_TRUE(runDefault.stderrText.empty()) << runDefault.stderrText;
    EXPECT_EQ(runDefault.stdoutText, "cooled=8,23\n[job-default: count=3 total=55]\n");

    const ProcResult runArg = runCommand({STRIA_BIN_PATH, "run", containersEx.string(), "--", "nightly"});
    ASSERT_EQ(runArg.exitCode, 0) << "stderr:\n" << runArg.stderrText;
    EXPECT_TRUE(runArg.stderrText.empty()) << runArg.stderrText;
    EXPECT_EQ(runArg.stdoutText, "cooled=8,23\n[job-nightly: count=3 total=55]\n");

    const ProcResult testRes = runCommand({STRIA_BIN_PATH, "test", containersEx.string()});
    ASSERT_EQ(testRes.exitCode, 0) << "stderr:\n" << testRes.stderrText;
    EXPECT_TRUE(testRes.stderrText.empty()) << testRes.stderrText;
    EXPECT_NE(testRes.stdoutText.find("PASS containers_arena::vec string and scratch formatting"), std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("PASS containers_arena::generational handles and saturating sub"),
              std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("test result: ok. 2 passed, 0 failed"), std::string::npos) << testRes.stdoutText;

    // Compile and run hello, particles, and containers_arena under strict C11 with sanitizers when enabled.
    struct ExampleExpectation
    {
        const char* file;
        std::vector<std::string> args;
        const char* expectedStdout;
    };
    const std::vector<ExampleExpectation> examples = {
        {"hello.stria", {"hi"}, "hi\n35\n"},
        {"particles.stria", {}, "18\n16\n4\n255\n0\n"},
        {"containers_arena.stria", {"bench"}, "cooled=8,23\n[job-bench: count=3 total=55]\n"},
    };

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (const auto& ex : examples) {
        const auto dir = StriaTest::makeUniqueTempDir("stria_cb_ex_c11_");
        ASSERT_FALSE(dir.empty());
        const StriaTest::TempDirGuard guard(dir);
        const auto cPath = guard.path() / "ex.c";

        const ProcResult emitRes =
            runCommand({STRIA_BIN_PATH, "emit-c", (exDir / ex.file).string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << ex.file << ":\n" << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << ex.file << ":\n" << emitRes.stderrText;

        for (size_t i = 0; i < compilers.size(); ++i) {
            const auto outBin = guard.path() / ("ex_cc_" + std::to_string(i));
            std::vector<std::string> ccArgs = {
                compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
            };
            appendContainersBorrowsSanitizerFlags(ccArgs);
            ccArgs.push_back(cPath.string());
            ccArgs.emplace_back("-o");
            ccArgs.push_back(outBin.string());
            ccArgs.emplace_back("-lm");

            const ProcResult ccRes = runCommand(ccArgs);
            ASSERT_EQ(ccRes.exitCode, 0) << ex.file << " (" << compilers[i] << "):\n" << ccRes.stderrText;

            std::vector<std::string> runArgs;
            runArgs.push_back(outBin.string());
            for (const auto& a : ex.args) {
                runArgs.push_back(a);
            }
            const ProcResult ccRun = runCommand(runArgs);
            ASSERT_EQ(ccRun.exitCode, 0) << ex.file << " (" << compilers[i] << "):\n" << ccRun.stderrText;
            EXPECT_TRUE(ccRun.stderrText.empty()) << ex.file << " (" << compilers[i] << "):\n" << ccRun.stderrText;
            EXPECT_EQ(ccRun.stdoutText, ex.expectedStdout) << ex.file << " (" << compilers[i] << ")";
        }
    }
}

TEST(ContainersBorrowsTest, LoopEmbeddedSimdSaturatingVectorizationO2AndO3)
{
    constexpr std::string_view kSrc = R"stria(
module main

fn spread_fire_simd(inout dst: view mut [u8], src: view [u8], decay: view [u8], count: usize) {
    var i: usize = 0usize
    loop {
        if i + 16usize > count {
            break
        }
        let a = vec.[u8, 16].load(src, i)
        let d = vec.[u8, 16].load(decay, i)
        let cooled = a -| d
        vec.[u8, 16].store(inout dst, i, cooled)
        i = i + 16usize
    }
}

fn boost_fire_simd(inout dst: view mut [u8], src: view [u8], addv: view [u8], count: usize) {
    var i: usize = 0usize
    loop {
        if i + 16usize > count {
            break
        }
        let a = vec.[u8, 16].load(src, i)
        let b = vec.[u8, 16].load(addv, i)
        let heated = a +| b
        vec.[u8, 16].store(inout dst, i, heated)
        i = i + 16usize
    }
}

fn sat_i8x16_loop(inout dst: view mut [i8], src: view [i8], rhs: view [i8], count: usize) {
    var i: usize = 0usize
    loop {
        if i + 16usize > count {
            break
        }
        let a = vec.[i8, 16].load(src, i)
        let b = vec.[i8, 16].load(rhs, i)
        let s = (a +| b) -| b
        vec.[i8, 16].store(inout dst, i, s)
        i = i + 16usize
    }
}

fn sat_u16x8_loop(inout dst: view mut [u16], src: view [u16], rhs: view [u16], count: usize) {
    var i: usize = 0usize
    loop {
        if i + 8usize > count {
            break
        }
        let a = vec.[u16, 8].load(src, i)
        let b = vec.[u16, 8].load(rhs, i)
        let s = (a -| b) +| b
        vec.[u16, 8].store(inout dst, i, s)
        i = i + 8usize
    }
}

fn sat_i16x8_loop(inout dst: view mut [i16], src: view [i16], rhs: view [i16], count: usize) {
    var i: usize = 0usize
    loop {
        if i + 8usize > count {
            break
        }
        let a = vec.[i16, 8].load(src, i)
        let b = vec.[i16, 8].load(rhs, i)
        let s = (a +| b) -| b
        vec.[i16, 8].store(inout dst, i, s)
        i = i + 8usize
    }
}

fn main() {
    var src: [u8; 32] = [
        0u8, 0u8, 1u8, 1u8, 254u8, 254u8, 255u8, 255u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        254u8, 3u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    var dec: [u8; 32] = [
        0u8, 1u8, 1u8, 2u8, 1u8, 2u8, 1u8, 255u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        5u8, 10u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    var dst_sub: [u8; 32] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    var dst_add: [u8; 32] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]

    {
        var dm = Slice.as_mut(inout dst_sub)
        spread_fire_simd(inout dm, Slice.as_view(src), Slice.as_view(dec), 32usize)
    }
    assert(dst_sub[0usize] == 0u8)
    assert(dst_sub[1usize] == 0u8)
    assert(dst_sub[2usize] == 0u8)
    assert(dst_sub[3usize] == 0u8)
    assert(dst_sub[4usize] == 253u8)
    assert(dst_sub[5usize] == 252u8)
    assert(dst_sub[6usize] == 254u8)
    assert(dst_sub[7usize] == 0u8)
    assert(dst_sub[16usize] == 249u8)
    assert(dst_sub[17usize] == 0u8)

    {
        var dm = Slice.as_mut(inout dst_add)
        boost_fire_simd(inout dm, Slice.as_view(src), Slice.as_view(dec), 32usize)
    }
    assert(dst_add[0usize] == 0u8)
    assert(dst_add[1usize] == 1u8)
    assert(dst_add[2usize] == 2u8)
    assert(dst_add[3usize] == 3u8)
    assert(dst_add[4usize] == 255u8)
    assert(dst_add[5usize] == 255u8)
    assert(dst_add[6usize] == 255u8)
    assert(dst_add[7usize] == 255u8)
    assert(dst_add[16usize] == 255u8)
    assert(dst_add[17usize] == 13u8)

    // Verify signed i8x16, u16x8, i16x8, u32x4, and i32x4 edge saturation.
    var s8_a: [i8; 16] = [127i8, -128i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8]
    var s8_b: [i8; 16] = [10i8, -10i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8]
    var s8_d: [i8; 16] = [0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8, 0i8]
    {
        var dm = Slice.as_mut(inout s8_d)
        sat_i8x16_loop(inout dm, Slice.as_view(s8_a), Slice.as_view(s8_b), 16usize)
    }
    assert(s8_d[0usize] == 117i8)
    assert(s8_d[1usize] == -118i8)

    var u16_a: [u16; 8] = [65535u16, 10u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16]
    var u16_b: [u16; 8] = [100u16, 20u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16]
    var u16_d: [u16; 8] = [0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16]
    {
        var dm = Slice.as_mut(inout u16_d)
        sat_u16x8_loop(inout dm, Slice.as_view(u16_a), Slice.as_view(u16_b), 8usize)
    }
    assert(u16_d[0usize] == 65535u16)
    assert(u16_d[1usize] == 20u16)

    var i16_a: [i16; 8] = [32767i16, -32768i16, 0i16, 0i16, 0i16, 0i16, 0i16, 0i16]
    var i16_b: [i16; 8] = [5i16, -5i16, 0i16, 0i16, 0i16, 0i16, 0i16, 0i16]
    var i16_d: [i16; 8] = [0i16, 0i16, 0i16, 0i16, 0i16, 0i16, 0i16, 0i16]
    {
        var dm = Slice.as_mut(inout i16_d)
        sat_i16x8_loop(inout dm, Slice.as_view(i16_a), Slice.as_view(i16_b), 8usize)
    }
    assert(i16_d[0usize] == 32762i16)
    assert(i16_d[1usize] == -32763i16)

    let v32a = vec.[i32, 4].new(2147483647, -2147483648, 10, -10)
    let v32b = vec.[i32, 4].new(5, -5, 20, -20)
    let v32s = v32a +| v32b
    let v32d = v32a -| v32b
    assert(v32s[0usize] == 2147483647)
    assert(v32s[1usize] == -2147483648)
    assert(v32s[2usize] == 30)
    assert(v32s[3usize] == -30)
    assert(v32d[0usize] == 2147483642)
    assert(v32d[1usize] == -2147483643)
    assert(v32d[2usize] == -10)
    assert(v32d[3usize] == 10)

    let vu32a = vec.[u32, 4].new(4294967295u32, 0u32, 100u32, 1u32)
    let vu32b = vec.[u32, 4].new(10u32, 10u32, 200u32, 1u32)
    let vu32s = vu32a +| vu32b
    let vu32d = vu32a -| vu32b
    assert(vu32s[0usize] == 4294967295u32)
    assert(vu32s[1usize] == 10u32)
    assert(vu32d[1usize] == 0u32)
    assert(vu32d[2usize] == 0u32)
    assert(vu32d[3usize] == 0u32)

    io.println("simd-sat-ok")
}
)stria";

    std::string cSrc;
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, "simd-sat-ok\n", "stria_cb_simd_sat_o3_", false, &cSrc);

#if defined(__x86_64__)
    const auto dir = StriaTest::makeUniqueTempDir("stria_cb_simd_o3_asm_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "simd_loop.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const char* optLevels[] = {"-O2", "-O3"};
    for (const auto& cc : compilers) {
        for (const char* opt : optLevels) {
            SCOPED_TRACE(cc + " " + opt);
            const auto asmPath = guard.path() / "simd_loop.s";
            const ProcResult asmRes = runCommand({cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", opt,
                                                  "-S", cPath.string(), "-o", asmPath.string()});
            ASSERT_EQ(asmRes.exitCode, 0) << cc << " " << opt << ":\n" << asmRes.stderrText;
            std::ifstream ifs(asmPath);
            ASSERT_TRUE(ifs.is_open()) << asmPath;
            const std::string asmText((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            EXPECT_NE(asmText.find("psubusb"), std::string::npos) << cc << " " << opt << " missing psubusb";
            EXPECT_NE(asmText.find("paddusb"), std::string::npos) << cc << " " << opt << " missing paddusb";
            EXPECT_NE(asmText.find("psubsb"), std::string::npos) << cc << " " << opt << " missing psubsb";
            EXPECT_NE(asmText.find("paddsb"), std::string::npos) << cc << " " << opt << " missing paddsb";
            EXPECT_NE(asmText.find("psubusw"), std::string::npos) << cc << " " << opt << " missing psubusw";
            EXPECT_NE(asmText.find("paddusw"), std::string::npos) << cc << " " << opt << " missing paddusw";
            EXPECT_NE(asmText.find("psubsw"), std::string::npos) << cc << " " << opt << " missing psubsw";
            EXPECT_NE(asmText.find("paddsw"), std::string::npos) << cc << " " << opt << " missing paddsw";
        }
    }
#endif
}

TEST(ContainersBorrowsTest, HexEscapesInByteStringConstFmtAndQuery)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    constexpr std::string_view kSrc = R"stria(
module main

const ESC_BYTE: u8 = '\x1b'
const ZERO_BYTE: u8 = '\x00'
const MAX_BYTE: u8 = '\xff'

const SGR_FG: [Str; 2] = ["\x1b[38;5;0m", "\x1b[38;5;52m"]
const ESC_HEX_FOLLOW: Str = "\x1babc"
const ESC_CSTR: CStr = "\x1babc"

static_assert(ESC_BYTE == 27u8)
static_assert(ZERO_BYTE == 0u8)
static_assert(MAX_BYTE == 255u8)

fn match_esc(b: u8) -> i32 {
    match b {
        '\x1b' => 27,
        '\xff' => 255,
        _ => 0,
    }
}

fn main() needs Alloc {
    let rt_esc: u8 = '\x1b'
    let rt_max: u8 = '\xff'
    assert(rt_esc == ESC_BYTE)
    assert(rt_max == MAX_BYTE)
    assert(match_esc(rt_esc) == 27)
    assert(match_esc(rt_max) == 255)

    // Verify exact decoded byte lengths and values for runtime and const strings.
    let sgr0 = "\x1b[38;5;0m"
    assert(Slice.len(sgr0) == 9usize)
    assert(sgr0[0usize] == 27u8)
    assert(sgr0[1usize] == '[')
    assert(sgr0[8usize] == 'm')

    assert(Slice.len(SGR_FG[0usize]) == 9usize)
    assert(SGR_FG[0usize][0usize] == 27u8)
    assert(Slice.len(SGR_FG[1usize]) == 10usize)
    assert(SGR_FG[1usize][0usize] == 27u8)

    // Hex digits immediately following \x1b remain literal ASCII bytes.
    let hex_follow = "\x1babc"
    assert(Slice.len(hex_follow) == 4usize)
    assert(hex_follow[0usize] == 27u8)
    assert(hex_follow[1usize] == 'a')
    assert(hex_follow[2usize] == 'b')
    assert(hex_follow[3usize] == 'c')
    assert(hex_follow == ESC_HEX_FOLLOW)

    // Verify fmt.to, String.fmt, and TempStr.fmt decode \xHH in format templates.
    var buf = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    let n = {
        var bm = Slice.as_mut(inout buf)
        match fmt.to(inout bm, "\x1b[{};5;{}m", 38u8, 52u8) {
            .Some(len) => len,
            .None => 0usize,
        }
    }
    assert(n == 10usize)
    assert(buf[0usize] == 27u8)
    assert(buf[1usize] == '[')
    assert(buf[9usize] == 'm')

    let fstr = String.fmt("\x1b[{};5;{}m", 38u8, 52u8)
    assert(String.as_str(fstr) == SGR_FG[1usize])

    var arena = BumpArena.new(256usize)
    with Scratch = inout arena {
        let ts = TempStr.fmt("\x1babc={}", ESC_CSTR)
        assert(TempStr.len(ts) == 9usize)
        assert(TempStr.as_str(ts)[0usize] == 27u8)
        assert(TempStr.as_str(ts)[1usize] == 'a')
        assert(TempStr.as_str(ts)[5usize] == 27u8)
        assert(TempStr.as_str(ts)[6usize] == 'a')
    }

    io.println("hex-escapes-ok")
}
)stria";

    std::string cSrc;
    emitAndRunContainersBorrowsC11(kSrc, {}, 0, "hex-escapes-ok\n", "stria_cb_hex_esc_", false, &cSrc);

    // Emitted C11 uses 3-digit octal escapes so following hex digits never merge into the escape.
    EXPECT_NE(cSrc.find("\"\\033abc\""), std::string::npos) << cSrc;
    EXPECT_EQ(cSrc.find("\\x1babc"), std::string::npos) << cSrc;

    // Verify stria query escapes non-printable bytes cleanly as \x1b.
    const auto dir = StriaTest::makeUniqueTempDir("stria_cb_hex_query_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto striaPath = guard.path() / "hex_query.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(striaPath, kSrc));
    const ProcResult qRes = runCommand({STRIA_BIN_PATH, "query", "symbols", striaPath.string(), "--json"});
    ASSERT_EQ(qRes.exitCode, 0) << qRes.stderrText;
    EXPECT_NE(qRes.stdoutText.find("\\\\x1babc"), std::string::npos) << qRes.stdoutText;

    // Verify \x00 followed by a hex digit still fails with interior NUL in CStr.
    const auto badNul = checkContainersBorrowsSource(R"stria(
module main
const BAD: CStr = "\x00a"
fn main() {}
)stria");
    EXPECT_TRUE(badNul.hasCode("E_SEMA_CSTR_INTERIOR_NUL")) << badNul.diags.renderHuman(badNul.sources);
}

TEST(ContainersBorrowsTest, RebindingBorrowedViewLocalDoesNotInvalidateSiblingViews)
{
    // Rebinding a local Str variable derived from an owning String must not invalidate sibling Str views of the same
    // owner.
    {
        const auto ok = checkContainersBorrowsSource(R"stria(
module main
fn f() -> usize needs Alloc {
    let owned = String.from_str("alpha.path = beta")
    let line = String.as_str(owned)
    let key = Slice.sub(line, 0usize, 10usize)
    let val = Slice.sub(line, 13usize, 17usize)
    var alias = key
    alias = Slice.sub(key, 0usize, 5usize)
    Slice.len(alias) + Slice.len(val)
}
)stria");
        EXPECT_FALSE(ok.diags.hasErrors()) << ok.diags.renderHuman(ok.sources);
    }

    // Rebinding the owning String itself must still invalidate views borrowed from it.
    {
        const auto badOwner = checkContainersBorrowsSource(R"stria(
module main
fn f() -> usize needs Alloc {
    var owned = String.from_str("alpha")
    let v = String.as_str(owned)
    owned = String.from_str("beta")
    Slice.len(v)
}
)stria");
        EXPECT_TRUE(badOwner.hasCode("E_SEMA_ALIAS_CONFLICT")) << badOwner.diags.renderHuman(badOwner.sources);
    }

    // Mutating through an indexed slice element must still invalidate sibling views of the underlying owner.
    {
        const auto badMutElem = checkContainersBorrowsSource(R"stria(
module main
struct Buf { data: [u8; 4] }
fn f() -> u8 {
    var b = Buf.{ ..zeroed }
    let r = Slice.as_view(b.data)
    var w = Slice.as_mut(inout b.data)
    w[0usize] = 1u8
    r[0usize]
}
)stria");
        EXPECT_TRUE(badMutElem.hasCode("E_SEMA_ALIAS_CONFLICT")) << badMutElem.diags.renderHuman(badMutElem.sources);
    }

    // Mutating through a mutable slice derived before an immutable view must still invalidate the view.
    {
        const auto badMutAfter = checkContainersBorrowsSource(R"stria(
module main
struct Buf { data: [u8; 4] }
fn f() -> u8 {
    var b = Buf.{ ..zeroed }
    var w = Slice.as_mut(inout b.data)
    let r = Slice.as_view(b.data)
    w[0usize] = 1u8
    r[0usize]
}
)stria");
        EXPECT_TRUE(badMutAfter.hasCode("E_SEMA_ALIAS_CONFLICT")) << badMutAfter.diags.renderHuman(badMutAfter.sources);
    }

    // Mutating through a conditional mutable slice in `for inout` must invalidate sibling views of the owner.
    {
        const auto badForInout = checkContainersBorrowsSource(R"stria(
module main
struct Buf { data: [u8; 4] }
fn f() -> u8 {
    var b = Buf.{ ..zeroed }
    var w = Slice.as_mut(inout b.data)
    let r = Slice.as_view(b.data)
    for inout elem in (if true { w } else { w }) {
        elem = 99u8
    }
    r[0usize]
}
)stria");
        EXPECT_TRUE(badForInout.hasCode("E_SEMA_ALIAS_CONFLICT")) << badForInout.diags.renderHuman(badForInout.sources);
    }

    // Rebinding a view local inside `defer` must not corrupt outer borrow origins or invalidate sibling views.
    {
        const auto okDeferRebind = checkContainersBorrowsSource(R"stria(
module main
fn f() -> usize needs Alloc {
    let owned = String.from_str("alpha.beta")
    let a = Slice.sub(String.as_str(owned), 0usize, 5usize)
    let b = Slice.sub(String.as_str(owned), 6usize, 10usize)
    var alias = a
    defer {
        let _ = Slice.len(b)
    }
    defer {
        alias = Slice.sub(a, 0usize, 2usize)
    }
    Slice.len(alias) + Slice.len(b)
}
)stria");
        EXPECT_FALSE(okDeferRebind.diags.hasErrors()) << okDeferRebind.diags.renderHuman(okDeferRebind.sources);
    }

    // Rebinding a view local inside `defer` must not hide a later mutation of its real outer owner.
    {
        const auto badDeferOrigin = checkContainersBorrowsSource(R"stria(
module main
fn f() -> usize needs Alloc {
    var owned = String.from_str("alpha")
    var alias = String.as_str(owned)
    defer {
        alias = "static"
    }
    owned = String.from_str("beta")
    Slice.len(alias)
}
)stria");
        EXPECT_TRUE(badDeferOrigin.hasCode("E_SEMA_ALIAS_CONFLICT"))
            << badDeferOrigin.diags.renderHuman(badDeferOrigin.sources);
    }

    // A self-reading bare rebind inside `defer` must still detect use-after-move at scope exit.
    {
        const auto badDeferSelfMove = checkContainersBorrowsSource(R"stria(
module main
fn eat(move s: String) {}
fn f() needs Alloc {
    var s = String.from_str("a")
    defer {
        s = String.from_str(String.as_str(s))
    }
    eat(move s)
}
)stria");
        EXPECT_TRUE(badDeferSelfMove.hasCode("E_SEMA_DEFER_USE_AFTER_MOVE"))
            << badDeferSelfMove.diags.renderHuman(badDeferSelfMove.sources);
    }

    // A self-reading view rebind inside `defer` must still detect owner invalidation at scope exit.
    {
        const auto badDeferSelfView = checkContainersBorrowsSource(R"stria(
module main
fn f() needs Alloc {
    var owned = String.from_str("alpha")
    var alias = String.as_str(owned)
    defer {
        alias = Slice.sub(alias, 0usize, 2usize)
    }
    owned = String.from_str("beta")
}
)stria");
        EXPECT_TRUE(badDeferSelfView.hasCode("E_SEMA_ALIAS_CONFLICT"))
            << badDeferSelfView.diags.renderHuman(badDeferSelfView.sources);
    }

    // Rebinding an inout-borrowed local inside a sibling call argument must still trigger an alias conflict.
    {
        const auto badCallArgRebind = checkContainersBorrowsSource(R"stria(
module main
fn take_pair(inout s: String, n: i32) {
    let _ = String.len(s)
    let _ = n
}
fn f() needs Alloc {
    var s = String.from_str("a")
    take_pair(inout s, {
        s = String.from_str("b")
        0
    })
}
)stria");
        EXPECT_TRUE(badCallArgRebind.hasCode("E_SEMA_ALIAS_CONFLICT"))
            << badCallArgRebind.diags.renderHuman(badCallArgRebind.sources);
    }
}

TEST(ContainersBorrowsTest, InoutVecIndexAndRvalueProjectionDropSafetyParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    constexpr std::string_view kSource = R"stria(
module main

import std/mem as mem

struct AtlasUploadItem {
    width: u32,
    height: u32,
    name: String,
    pixels: Vec[u8],
    nearest: bool,
}

struct CachedGpuTexture {
    texture_id: u32,
    width: u32,
    height: u32,
}

struct AtlasQueue {
    items: Vec[AtlasUploadItem],
    names: Vec[String],
}

struct Renderer {
    total: u32,
}

struct Device {
    scale: u32,
}

struct ItemWithDims {
    name: String,
    dims: (u32, u32),
}

struct CountingAlloc {
    inner: mem.FixedBufferAllocator,
    alloc_calls: usize,
    free_calls: usize,
    cur_live: usize,
}

impl CountingAlloc {
    pub fn new(byte_cap: usize) -> CountingAlloc needs Alloc {
        CountingAlloc.{
            inner: mem.FixedBufferAllocator.new(byte_cap),
            alloc_calls: 0usize,
            free_calls: 0usize,
            cur_live: 0usize,
        }
    }
}

impl mem.Allocator for CountingAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.alloc_calls = self.alloc_calls + 1usize
        self.cur_live = self.cur_live + 1usize
        mem.FixedBufferAllocator.alloc(inout self.inner, size, align)?
    }

    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        mem.FixedBufferAllocator.realloc(inout self.inner, block, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        self.free_calls = self.free_calls + 1usize
        self.cur_live = self.cur_live - 1usize
        mem.FixedBufferAllocator.free(inout self.inner, block)?
    }

    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.read_bytes(in self.inner, block, offset, inout dst)?
    }

    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.write_bytes(inout self.inner, block, offset, src)?
    }
}

fn make_item(w: u32, h: u32, label: Str) -> AtlasUploadItem needs Alloc {
    var px = Vec.[u8].new()
    Vec.push(inout px, 7u8)
    Vec.push(inout px, 9u8)
    AtlasUploadItem.{
        width: w,
        height: h,
        name: String.from_str(label),
        pixels: move px,
        nearest: true,
    }
}

fn make_vec() -> Vec[AtlasUploadItem] needs Alloc {
    var out = Vec.[AtlasUploadItem].new()
    Vec.push(inout out, make_item(16u32, 32u32, "alpha"))
    out
}

fn make_item_dims(w: u32, h: u32, label: Str) -> ItemWithDims needs Alloc {
    ItemWithDims.{
        name: String.from_str(label),
        dims: (w, h),
    }
}

fn make_tuple_pair(tag: u32, label: Str) -> (AtlasUploadItem, u32) needs Alloc {
    (make_item(tag, tag + 1u32, label), tag * 3u32)
}

fn upload_atlas_page(inout r: Renderer, in dev: Device, w: u32, h: u32, px: Str) -> u32 {
    let contrib = (w + h) * dev.scale + u32.trunc(Slice.len(px))
    r.total = r.total + contrib
    contrib
}

fn take_in_str(in s: String) -> usize {
    String.len(s)
}

fn flush_inout_vecs(
    inout renderer: Renderer,
    in dev: Device,
    inout queue_items: Vec[AtlasUploadItem],
    inout queue_names: Vec[String],
) -> u32 needs Alloc {
    var sum: u32 = 0u32
    let n = Vec.len(queue_items)
    for bi in 0usize..n {
        let ps = String.as_str(queue_names[bi])
        let tex = CachedGpuTexture.{
            texture_id: u32.trunc(Slice.len(ps)),
            width: queue_items[bi].width,
            height: queue_items[bi].height,
        }
        sum = sum + tex.texture_id + tex.width + tex.height
        let up = upload_atlas_page(
            inout renderer,
            in dev,
            queue_items[bi].width,
            queue_items[bi].height,
            Vec.as_slice(queue_items[bi].pixels),
        )
        sum = sum + up + u32.trunc(take_in_str(in queue_items[bi].name))
    }
    let name_view = Vec.as_slice(queue_names)
    for bi in 0usize..Vec.len(queue_names) {
        sum = sum + u32.trunc(Slice.len(String.as_str(name_view[bi])))
    }
    Vec.clear(inout queue_items)
    Vec.clear(inout queue_names)
    sum
}

fn sum_in_vec(in items: Vec[AtlasUploadItem]) -> u32 {
    var total: u32 = 0u32
    for i in 0usize..Vec.len(items) {
        let tex = CachedGpuTexture.{
            texture_id: u32.trunc(String.len(items[i].name)),
            width: items[i].width,
            height: items[i].height,
        }
        total = total + tex.texture_id + tex.width + tex.height + u32.trunc(Slice.len(Vec.as_slice(items[i].pixels)))
    }
    total
}

fn sum_inout_slice(inout items: view mut [AtlasUploadItem]) -> u32 {
    var total: u32 = 0u32
    for i in 0usize..Slice.len(items) {
        total = total + items[i].width + u32.trunc(String.len(items[i].name))
    }
    total
}

fn sum_inout_array(inout arr: [AtlasUploadItem; 2]) -> u32 {
    arr[0usize].width + arr[1usize].height + u32.trunc(String.len(arr[0usize].name))
}

fn flush_queue_struct(inout r: Renderer, in dev: Device, inout q: AtlasQueue) -> u32 needs Alloc {
    var sum: u32 = 0u32
    for bi in 0usize..Vec.len(q.items) {
        let ps = String.as_str(q.names[bi])
        let tex = CachedGpuTexture.{
            texture_id: u32.trunc(Slice.len(ps)),
            width: q.items[bi].width,
            height: q.items[bi].height,
        }
        sum = sum + tex.texture_id + tex.width + tex.height
        sum = sum + upload_atlas_page(
            inout r,
            in dev,
            q.items[bi].width,
            q.items[bi].height,
            Vec.as_slice(q.items[bi].pixels),
        )
    }
    Vec.clear(inout q.items)
    Vec.clear(inout q.names)
    sum
}

fn run_places_lir() -> u32 needs Alloc {
    var r = Renderer.{ total: 0u32 }
    let dev = Device.{ scale: 2u32 }
    var items = Vec.[AtlasUploadItem].new()
    var names = Vec.[String].new()
    var acc: u32 = 0u32
    for cycle in 0u32..2u32 {
        Vec.push(inout items, make_item(10u32 + cycle, 20u32, "tex_a"))
        Vec.push(inout items, make_item(30u32, 40u32 + cycle, "tex_bb"))
        Vec.push(inout names, String.from_str("page_one"))
        Vec.push(inout names, String.from_str("page_two"))
        acc = acc + sum_in_vec(in items)
        var ms = Vec.as_mut_slice(inout items)
        acc = acc + sum_inout_slice(inout ms)
        acc = acc + flush_inout_vecs(inout r, in dev, inout items, inout names)
    }
    var arr: [AtlasUploadItem; 2] = [make_item(3u32, 4u32, "one"), make_item(5u32, 6u32, "two")]
    acc = acc + sum_inout_array(inout arr)
    var q = AtlasQueue.{ items: Vec.[AtlasUploadItem].new(), names: Vec.[String].new() }
    Vec.push(inout q.items, make_item(7u32, 8u32, "q0"))
    Vec.push(inout q.names, String.from_str("qn0"))
    acc = acc + flush_queue_struct(inout r, in dev, inout q)
    acc + r.total
}

fn run_places_ast(bias: u32) -> u32 needs Alloc {
    let bump = |x: u32| -> u32 { x + bias }
    var r = Renderer.{ total: 0u32 }
    let dev = Device.{ scale: 2u32 }
    var items = Vec.[AtlasUploadItem].new()
    var names = Vec.[String].new()
    var acc: u32 = 0u32
    for cycle in 0u32..2u32 {
        Vec.push(inout items, make_item(10u32 + cycle, 20u32, "tex_a"))
        Vec.push(inout items, make_item(30u32, 40u32 + cycle, "tex_bb"))
        Vec.push(inout names, String.from_str("page_one"))
        Vec.push(inout names, String.from_str("page_two"))
        acc = acc + sum_in_vec(in items)
        var ms = Vec.as_mut_slice(inout items)
        acc = acc + sum_inout_slice(inout ms)
        acc = acc + flush_inout_vecs(inout r, in dev, inout items, inout names)
    }
    var arr: [AtlasUploadItem; 2] = [make_item(3u32, 4u32, "one"), make_item(5u32, 6u32, "two")]
    acc = acc + sum_inout_array(inout arr)
    var q = AtlasQueue.{ items: Vec.[AtlasUploadItem].new(), names: Vec.[String].new() }
    Vec.push(inout q.items, make_item(7u32, 8u32, "q0"))
    Vec.push(inout q.names, String.from_str("qn0"))
    acc = acc + flush_queue_struct(inout r, in dev, inout q)
    bump(acc + r.total)
}

fn run_rval_lir() -> u32 needs Alloc {
    var acc: u32 = 0u32
    acc = acc + make_vec()[0usize].width
    acc = acc + u32.trunc(String.len(make_item(1u32, 2u32, "hello").name))
    if !String.is_empty(make_item(1u32, 2u32, "nonempty").name) {
        acc = acc + 1u32
    }
    if String.capacity(make_item(1u32, 2u32, "capcheck").name) >= 8usize {
        acc = acc + 2u32
    }
    acc = acc + u32.trunc(Vec.len(make_item(1u32, 2u32, "px").pixels))
    if !Vec.is_empty(make_item(1u32, 2u32, "px2").pixels) {
        acc = acc + 3u32
    }
    let formatted = String.fmt("[{}]", make_item(1u32, 2u32, "fmt_me").name)
    acc = acc + u32.trunc(String.len(formatted))
    if make_item(1u32, 2u32, "same").name == make_item(3u32, 4u32, "same").name {
        acc = acc + 5u32
    }
    if make_item(1u32, 2u32, "left").name != make_item(3u32, 4u32, "right").name {
        acc = acc + 7u32
    }
    let copy_dims = make_item_dims(13u32, 17u32, "drop_owner").dims
    acc = acc + copy_dims.0 + copy_dims.1
    acc = acc + make_tuple_pair(14u32, "drop_tuple").1
    let _ = make_item(1u32, 2u32, "discarded")
    acc = acc + u32.trunc(take_in_str(in make_item(1u32, 2u32, "in_arg").name))
    acc
}

fn run_rval_ast(bias: u32) -> u32 needs Alloc {
    let bump = |x: u32| -> u32 { x + bias }
    var acc: u32 = 0u32
    acc = acc + make_vec()[0usize].width
    acc = acc + u32.trunc(String.len(make_item(1u32, 2u32, "hello").name))
    if !String.is_empty(make_item(1u32, 2u32, "nonempty").name) {
        acc = acc + 1u32
    }
    if String.capacity(make_item(1u32, 2u32, "capcheck").name) >= 8usize {
        acc = acc + 2u32
    }
    acc = acc + u32.trunc(Vec.len(make_item(1u32, 2u32, "px").pixels))
    if !Vec.is_empty(make_item(1u32, 2u32, "px2").pixels) {
        acc = acc + 3u32
    }
    let formatted = String.fmt("[{}]", make_item(1u32, 2u32, "fmt_me").name)
    acc = acc + u32.trunc(String.len(formatted))
    if make_item(1u32, 2u32, "same").name == make_item(3u32, 4u32, "same").name {
        acc = acc + 5u32
    }
    if make_item(1u32, 2u32, "left").name != make_item(3u32, 4u32, "right").name {
        acc = acc + 7u32
    }
    let copy_dims = make_item_dims(13u32, 17u32, "drop_owner").dims
    acc = acc + copy_dims.0 + copy_dims.1
    acc = acc + make_tuple_pair(14u32, "drop_tuple").1
    let _ = make_item(1u32, 2u32, "discarded")
    acc = acc + u32.trunc(take_in_str(in make_item(1u32, 2u32, "in_arg").name))
    bump(acc)
}

fn measure_run(mode: u32) -> (u32, usize, usize, usize) needs Alloc {
    var ca = CountingAlloc.new(131072usize)
    var val: u32 = 0u32
    with Alloc = ca {
        if mode == 0u32 {
            val = run_places_lir()
        } else if mode == 1u32 {
            val = run_places_ast(0u32)
        } else if mode == 2u32 {
            val = run_rval_lir()
        } else {
            val = run_rval_ast(0u32)
        }
    }
    (val, ca.alloc_calls, ca.free_calls, ca.cur_live)
}

fn main() -> i32 needs Alloc {
    let (v0, a0, f0, l0) = measure_run(0u32)
    let (v1, a1, f1, l1) = measure_run(1u32)
    let (v2, a2, f2, l2) = measure_run(2u32)
    let (v3, a3, f3, l3) = measure_run(3u32)
    if (v0 != v1) or (v2 != v3) { return 1 }
    if (a0 == 0usize) or (a0 != f0) or (l0 != 0usize) { return 2 }
    if (a1 == 0usize) or (a1 != f1) or (l1 != 0usize) { return 3 }
    if (a2 == 0usize) or (a2 != f2) or (l2 != 0usize) { return 4 }
    if (a3 == 0usize) or (a3 != f3) or (l3 != 0usize) { return 5 }
    io.println(v0)
    io.println(v2)
    0
}
)stria";

    const auto dir = StriaTest::makeUniqueTempDir("stria_inout_vec_drop_parity_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSource));

    // Verify C++ bootstrap C11 emission, strict compilation, and zero leaks under CountingAlloc + ASan.
    const std::string bootBin = STRIA_BOOTSTRAP_BIN_PATH;
    const auto bootCPath = guard.path() / "boot.c";
    const ProcResult bootEmit = runCommand({bootBin, "emit-c", srcPath.string(), "-o", bootCPath.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto bootExe = guard.path() / "boot_exe";
    std::vector<std::string> ccArgs = {
        compilers[0], "-std=c11",         "-Wall", "-Wextra",        "-Wpedantic", "-Werror",
        "-O2",        bootCPath.string(), "-o",    bootExe.string(), "-lm",        "-pthread",
    };
    appendContainersBorrowsSanitizerFlags(ccArgs);
    const ProcResult bootCc = runCommand(ccArgs);
    ASSERT_EQ(bootCc.exitCode, 0) << bootCc.stderrText;

    const ProcResult bootRun = runCommand({bootExe.string()});
    ASSERT_EQ(bootRun.exitCode, 0) << bootRun.stderrText;
    ASSERT_FALSE(bootRun.stdoutText.empty());
    const std::string expectedStdout = bootRun.stdoutText;

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    // Verify self-hosted C11 matches C++ bootstrap output with zero leaks.
    const auto selfCPath = guard.path() / "self.c";
    const ProcResult selfEmit =
        runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", selfCPath.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;

    const auto selfCExe = guard.path() / "self_c_exe";
    std::vector<std::string> selfCcArgs = {
        compilers[0], "-std=c11",         "-Wall", "-Wextra",         "-Wpedantic", "-Werror",
        "-O2",        selfCPath.string(), "-o",    selfCExe.string(), "-lm",        "-pthread",
    };
    appendContainersBorrowsSanitizerFlags(selfCcArgs);
    const ProcResult selfCc = runCommand(selfCcArgs);
    ASSERT_EQ(selfCc.exitCode, 0) << selfCc.stderrText;

    const ProcResult selfCRun = runCommand({selfCExe.string()});
    ASSERT_EQ(selfCRun.exitCode, 0) << selfCRun.stderrText;
    EXPECT_EQ(selfCRun.stdoutText, expectedStdout);

    // Verify self-hosted native x86-64 (both LIR and AST capturing-closure paths) matches C11 with zero leaks.
    const auto natBin = guard.path() / "self_nat_exe";
    const ProcResult natBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()}, {{"PATH", ""}});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, expectedStdout);

    // Verify RVSDG query ir parity between C++ bootstrap and self-hosted compiler.
    const ProcResult bootIr = runCommand({bootBin, "query", "ir", srcPath.string(), "--json"});
    const ProcResult selfIr = runCommand({selfHost->native.string(), "query", "ir", srcPath.string(), "--json"});
    ASSERT_EQ(bootIr.exitCode, 0) << bootIr.stderrText;
    ASSERT_EQ(selfIr.exitCode, 0) << selfIr.stderrText;
    ASSERT_FALSE(bootIr.stdoutText.empty());
    EXPECT_NE(bootIr.stdoutText.find("\"functions\""), std::string::npos);
    std::string bootIrNorm = bootIr.stdoutText;
    for (size_t pos = 0; (pos = bootIrNorm.find("\"type\":\"str\"", pos)) != std::string::npos; pos += 12U) {
        bootIrNorm.replace(pos, 12U, "\"type\":\"Str\"");
    }
    for (size_t pos = 0; (pos = bootIrNorm.find("\"type\":\"!\"", pos)) != std::string::npos; pos += 14U) {
        bootIrNorm.replace(pos, 10U, "\"type\":\"Never\"");
    }
    EXPECT_EQ(selfIr.stdoutText, bootIrNorm);

    // Verify C++ and self-hosted RVSDG parity on a non-direct-place inout droppable call arg (zero copy-back drop).
    constexpr std::string_view kInoutDropPlaceSource = R"stria(
module inout_drop_place

struct Item {
    pixels: Vec[u8],
}

fn push_byte(inout b: Vec[u8], v: u8) needs Alloc {
    Vec.push(inout b, v)
}

fn mutate_vec_elem_field(inout items: Vec[Item], idx: usize) needs Alloc {
    push_byte(inout items[idx].pixels, 7u8)
}

fn main() -> i32 needs Alloc {
    var items = Vec.[Item].new()
    Vec.push(inout items, Item.{ pixels: Vec.[u8].new() })
    mutate_vec_elem_field(inout items, 0usize)
    if Vec.len(items[0usize].pixels) == 1usize { 0 } else { 1 }
}
)stria";
    const auto inoutPlaceSrcPath = guard.path() / "inout_drop_place.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(inoutPlaceSrcPath, kInoutDropPlaceSource));
    const ProcResult bootInoutIr =
        runCommand({bootBin, "query", "ir", inoutPlaceSrcPath.string(), "mutate_vec_elem_field", "--json"});
    const ProcResult selfInoutIr = runCommand(
        {selfHost->native.string(), "query", "ir", inoutPlaceSrcPath.string(), "mutate_vec_elem_field", "--json"});
    ASSERT_EQ(bootInoutIr.exitCode, 0) << bootInoutIr.stderrText;
    ASSERT_EQ(selfInoutIr.exitCode, 0) << selfInoutIr.stderrText;
    ASSERT_FALSE(bootInoutIr.stdoutText.empty());
    EXPECT_NE(bootInoutIr.stdoutText.find("\"op\":\"IndexRef\""), std::string::npos) << bootInoutIr.stdoutText;
    EXPECT_NE(bootInoutIr.stdoutText.find("\"op\":\"FieldRef\""), std::string::npos) << bootInoutIr.stdoutText;
    EXPECT_EQ(bootInoutIr.stdoutText.find("\"op\":\"DropValue\""), std::string::npos) << bootInoutIr.stdoutText;
    EXPECT_EQ(selfInoutIr.stdoutText, bootInoutIr.stdoutText);
#endif
}

} // namespace
