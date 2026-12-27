// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Lexer.h"
#include "Parser.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace {

using StriaTest::ProcResult;
using StriaTest::runCommand;

struct PerfCheckOutput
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

PerfCheckOutput checkPerfSource(std::string_view src)
{
    PerfCheckOutput out;
    const Stria::FileId fid = out.sources.addFile("perf_test.stria", std::string(src));
    const auto toks = Stria::lexFile(fid, out.sources, out.strings, out.diags);
    out.root = Stria::parseFile(toks, out.sources, out.strings, out.ast, out.diags);
    if (!out.diags.hasErrors()) {
        out.sema = Stria::checkModule(out.ast, out.root, out.strings, out.diags);
    }
    return out;
}

void appendSanitizerFlagsPerf(std::vector<std::string>& ccArgs)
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

void compileAndRunStrictC11Perf(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                                std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
        };
        appendSanitizerFlagsPerf(ccArgs);
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(outBin.string());
        ccArgs.emplace_back("-lm");

        const ProcResult ccRes = runCommand(ccArgs);
        ASSERT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        const ProcResult ccRun = runCommand({outBin.string()});
        ASSERT_EQ(ccRun.exitCode, 0) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_TRUE(ccRun.stderrText.empty()) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_EQ(ccRun.stdoutText, expectedStdout) << compilers[i];
    }
}

void emitAndRunStrictC11Perf(std::string_view src, std::string_view expectedStdout, const char* prefix,
                             std::string* cOut = nullptr)
{
    const auto res = checkPerfSource(src);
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

    compileAndRunStrictC11Perf(cPath, guard.path(), expectedStdout, "perf_cc");
}

void emitAndExpectTrapPerf(std::string_view src, std::string_view expectedTrapSubstr, const char* prefix)
{
    const auto res = checkPerfSource(src);
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(res.ast, res.root, res.strings, res.sema, emitDiags, &res.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(res.sources);

    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "trap.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = guard.path() / ("trap_bin_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
        };
        appendSanitizerFlagsPerf(ccArgs);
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

TEST(PerfIntrinsicsTest, EmitsStaticConstUnlikelyColdAndNoRestrictCorrectly)
{
    const char* src = R"(
module perf_codegen

const LIMIT: usize = 16usize
const FACTOR: i32 = 3

@extern("C")
fn modf(x: f64, inout iptr: f64) -> f64 needs Ffi

fn scale_and_sum(inout buf: [i32; 4], in ro: view [i32]) -> i32 {
    var acc: i32 = 0
    for i in 0usize..4usize {
        buf[i] = buf[i] * FACTOR
        acc = acc + buf[i]
    }
    let n = Slice.len(ro)
    for j in 0usize..n {
        acc = acc + ro[j]
    }
    acc
}

fn bump_atomic(inout a: Atomic[u32], in b: Atomic[u32]) -> u32 {
    let prev = Atomic.fetch_add(a, 1u32, .seq_cst)
    prev + Atomic.load(b, .seq_cst)
}

fn main() {
    var data = [1, 2, 3, 4]
    let other = [10, 20]
    let total = scale_and_sum(inout data, Slice.as_view(other))
    assert(total == 60)
    assert(LIMIT == 16usize)

    var a1 = Atomic.[u32].new(5u32)
    let a2 = Atomic.[u32].new(7u32)
    assert(bump_atomic(inout a1, a2) == 12u32)

    var ip: f64 = 0.0
    let frac = trust("C modf") { modf(3.25, inout ip) }
    assert(ip == 3.0)
    assert(frac == 0.25)
    io.println(total)
}
)";

    std::string cSrc;
    emitAndRunStrictC11Perf(src, "60\n", "stria_perf_codegen", &cSrc);

    // Prelude macros and cold trap annotation.
    EXPECT_NE(cSrc.find("#define STRIA_COLD __attribute__((cold))"), std::string::npos);
    EXPECT_NE(cSrc.find("#define STRIA_UNLIKELY(x) __builtin_expect(!!(x), 0)"), std::string::npos);
    EXPECT_NE(cSrc.find("STRIA_MAYBE_UNUSED STRIA_COLD static inline _Noreturn void stria_trap"), std::string::npos);
    EXPECT_NE(cSrc.find("if (STRIA_UNLIKELY(idx >= len))"), std::string::npos);
    EXPECT_NE(cSrc.find("if (STRIA_UNLIKELY(!cond))"), std::string::npos);
    EXPECT_NE(cSrc.find("if (STRIA_UNLIKELY(__builtin_add_overflow(a, b, &r)))"), std::string::npos);

    // Module constants emitted as static const (never extern const).
    EXPECT_NE(cSrc.find("STRIA_MAYBE_UNUSED static const size_t stria_m0_const_LIMIT ="), std::string::npos);
    EXPECT_NE(cSrc.find("STRIA_MAYBE_UNUSED static const int32_t stria_m0_const_FACTOR ="), std::string::npos);
    EXPECT_EQ(cSrc.find("extern const "), std::string::npos);

    // Non-InteriorMut inout parameters emit restrict. InteriorMut and @extern("C") parameters omit it.
    const size_t scalePos = cSrc.find("stria_m0_fn_scale_and_sum(");
    ASSERT_NE(scalePos, std::string::npos);
    const size_t scaleEnd = cSrc.find(')', scalePos);
    ASSERT_NE(scaleEnd, std::string::npos);
    const std::string scaleSig = cSrc.substr(scalePos, scaleEnd - scalePos + 1);
    EXPECT_NE(scaleSig.find("* restrict "), std::string::npos) << scaleSig;

    const size_t atomicPos = cSrc.find("stria_m0_fn_bump_atomic(");
    ASSERT_NE(atomicPos, std::string::npos);
    const size_t atomicEnd = cSrc.find(')', atomicPos);
    ASSERT_NE(atomicEnd, std::string::npos);
    const std::string atomicSig = cSrc.substr(atomicPos, atomicEnd - atomicPos + 1);
    EXPECT_EQ(atomicSig.find("restrict"), std::string::npos) << atomicSig;

    const size_t modfPos = cSrc.find("extern double modf(");
    ASSERT_NE(modfPos, std::string::npos);
    const size_t modfEnd = cSrc.find(')', modfPos);
    ASSERT_NE(modfEnd, std::string::npos);
    const std::string modfSig = cSrc.substr(modfPos, modfEnd - modfPos + 1);
    EXPECT_EQ(modfSig.find("restrict"), std::string::npos) << modfSig;

    // Test runner mode also compiles cleanly with strict GCC & Clang -O2 (STRIA_COLD + _Noreturn + longjmp).
    const auto testCheck = checkPerfSource(R"(
module perf_test_runner

test "cold trap in test runner" {
    assert(1 + 2 == 3)
}
)");
    ASSERT_FALSE(testCheck.diags.hasErrors()) << testCheck.diags.renderHuman(testCheck.sources);
    Stria::DiagSink emitDiags;
    Stria::EmitOptions opts;
    opts.testRunner = true;
    opts.selectedTestIndices = {0};
    const std::string testCSrc =
        Stria::emitProgramC11(testCheck.ast, testCheck.strings, testCheck.sema, emitDiags, &testCheck.sources, opts);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(testCheck.sources);
    EXPECT_NE(testCSrc.find("STRIA_MAYBE_UNUSED STRIA_COLD static inline _Noreturn void stria_trap"),
              std::string::npos);

    const auto dir = StriaTest::makeUniqueTempDir("stria_perf_testrunner");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "runner.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, testCSrc));
    compileAndRunStrictC11Perf(cPath, guard.path(),
                               "PASS perf_test_runner::cold trap in test runner\ntest result: ok. 1 passed, 0 failed\n",
                               "perf_tr");
}

TEST(PerfIntrinsicsTest, VerifiesBulkSliceIntrinsicsAndStdMem)
{
    const char* src = R"(
module perf_slice

table ByteTbl {
    b: u8,
}

@flat
struct PlainPair {
    x: i32,
    y: i32,
}

fn main() {
    // 1. Slice.fill on u8 (memset) and i32 (tight loop), both slice and array destinations.
    var bytes = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    Slice.fill(inout bytes, 65u8)
    assert(bytes[0] == 65u8)
    assert(bytes[7] == 65u8)

    var dst = Slice.as_mut(inout bytes)
    Slice.fill(inout dst, 66u8)
    assert(dst[0] == 66u8)
    assert(dst[7] == 66u8)

    var ints = [0, 0, 0, 0]
    Slice.fill(inout ints, 42)
    assert(ints[0] == 42)
    assert(ints[3] == 42)

    // 2. Slice.copy from Str, [T; N], and view mut [T], with min(dst, src) truncation.
    let n1 = Slice.copy(inout dst, "hello")
    assert(n1 == 5usize)
    assert(dst[0] == 104u8)
    assert(dst[4] == 111u8)
    assert(dst[5] == 66u8)

    let src_arr = [10u8, 20u8, 30u8]
    let n2 = Slice.copy(inout dst, src_arr)
    assert(n2 == 3usize)
    assert(dst[0] == 10u8)
    assert(dst[2] == 30u8)

    var other_bytes = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8, 9u8, 10u8]
    var other_mut = Slice.as_mut(inout other_bytes)
    let n3 = Slice.copy(inout dst, other_mut)
    assert(n3 == 8usize)
    assert(dst[0] == 1u8)
    assert(dst[7] == 8u8)
    // Verify other_mut was borrowed (not consumed) and remains usable.
    Slice.fill(inout other_mut, 99u8)
    assert(other_mut[9] == 99u8)

    // 3. Slice.copy_at with offsets, Str source, non-overlapping copy via view and mut handles, and count == 0 on empty table.
    var work = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8]
    Slice.copy_at(inout work, 4usize, "WXYZ", 1usize, 3usize)
    assert(work[4] == 88u8)
    assert(work[5] == 89u8)
    assert(work[6] == 90u8)
    assert(work[7] == 8u8)

    var ov_buf = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8]
    let ov_src = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8]
    var ov_dst = Slice.as_mut(inout ov_buf)
    Slice.copy_at(inout ov_dst, 2usize, Slice.as_view(ov_src), 0usize, 4usize)
    assert(ov_dst[0] == 1u8)
    assert(ov_dst[1] == 2u8)
    assert(ov_dst[2] == 1u8)
    assert(ov_dst[3] == 2u8)
    assert(ov_dst[4] == 3u8)
    assert(ov_dst[5] == 4u8)

    // Empty / zero-length table column: count == 0 must not trigger NULL+0 or memmove(NULL, ...) UB.
    var empty_tbl = ByteTbl.new(0usize)
    var empty_tbl2 = ByteTbl.new(0usize)
    var empty_col = empty_tbl.col.b
    assert(Slice.copy(inout empty_col, "") == 0usize)
    Slice.copy_at(inout empty_col, 0usize, empty_tbl2.col.b, 0usize, 0usize)
    Slice.fill(inout empty_col, 7u8)
    // Direct table column projection as inout dst (empty and non-empty).
    Slice.copy_at(inout empty_tbl.col.b, 0usize, "", 0usize, 0usize)

    var tbl = ByteTbl.new(4usize)
    let _ = Table.push(inout tbl, ByteTbl.{ b: 1u8 })
    let _ = Table.push(inout tbl, ByteTbl.{ b: 2u8 })
    let _ = Table.push(inout tbl, ByteTbl.{ b: 3u8 })
    let _ = Table.push(inout tbl, ByteTbl.{ b: 4u8 })
    Slice.fill(inout tbl.col.b, 55u8)
    assert(tbl.col.b[0] == 55u8)
    assert(tbl.col.b[3] == 55u8)
    Slice.copy_at(inout tbl.col.b, 1usize, "AB", 0usize, 2usize)
    assert(tbl.col.b[0] == 55u8)
    assert(tbl.col.b[1] == 65u8)
    assert(tbl.col.b[2] == 66u8)
    assert(tbl.col.b[3] == 55u8)

    // Copy and fill on non-u8 Plain integers and Plain structs.
    var dst_i = [0, 0, 0, 0]
    let src_i = [10, 20, 30, 40, 50]
    Slice.copy_at(inout dst_i, 1usize, src_i, 2usize, 3usize)
    assert(dst_i[0] == 0)
    assert(dst_i[1] == 30)
    assert(dst_i[2] == 40)
    assert(dst_i[3] == 50)

    var dst_p = [PlainPair.{ x: 0, y: 0 }, PlainPair.{ x: 0, y: 0 }, PlainPair.{ x: 0, y: 0 }]
    Slice.fill(inout dst_p, PlainPair.{ x: 1, y: 2 })
    assert(dst_p[2].x == 1)
    assert(dst_p[2].y == 2)
    let src_p = [PlainPair.{ x: 7, y: 8 }, PlainPair.{ x: 9, y: 10 }]
    Slice.copy_at(inout dst_p, 1usize, src_p, 0usize, 2usize)
    assert(dst_p[0].x == 1)
    assert(dst_p[1].x == 7)
    assert(dst_p[2].y == 10)

    io.println(dst_i[1] + dst_i[2] + dst_i[3])
}
)";

    std::string cSrc;
    emitAndRunStrictC11Perf(src, "120\n", "stria_perf_slice", &cSrc);

    EXPECT_NE(cSrc.find("memmove("), std::string::npos);
    EXPECT_NE(cSrc.find("memset("), std::string::npos);
    EXPECT_NE(cSrc.find("slice copy_at out of bounds"), std::string::npos);

    // Run `stria test std/mem.stria` to verify std/mem uses Slice.copy & Slice.fill cleanly.
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto memPath = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "mem.stria";
    const ProcResult testRes =
        runCommand({STRIA_BIN_PATH, "test", memPath.string(), "--filter", "std/mem::", "--no-tests=error"});
    ASSERT_EQ(testRes.exitCode, 0) << "stderr:\n" << testRes.stderrText;
    EXPECT_TRUE(testRes.stderrText.empty()) << testRes.stderrText;
    EXPECT_NE(testRes.stdoutText.find("PASS std/mem::byte slice operations and c_strlen"), std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("test result: ok."), std::string::npos) << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("0 failed"), std::string::npos) << testRes.stdoutText;
}

TEST(PerfIntrinsicsTest, VerifiesSimdLoadStoreAllSpellingsAndImportedAlias)
{
    const char* src = R"(
module perf_simd_ls

type F4 = vec[f32, 4]

fn load_and_double[const N: usize](src: view [f32], off: usize) -> vec[f32, N] {
    let v = vec.load.[f32, N](src, off)
    v * 2.0
}

fn store_generic[const N: usize](inout dst: view mut [f32], off: usize, v: vec[f32, N]) {
    vec.store.[f32, N](inout dst, off, v)
}

fn early_store_diverge(inout dst: [f32; 4]) -> i32 {
    vec.store(inout dst, 0usize, { return 7 })
    0
}

fn bump_off(inout off: usize) -> usize {
    let cur = off
    off = off + 1usize
    cur
}

fn main() {
    var floats = [1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32]
    let fview = Slice.as_view(floats)

    // 1. All 3 load spellings on view [f32], [f32; 6], and unaligned offset = 1.
    let v1 = vec.load.[f32, 4](fview, 0usize)
    let v2 = vec.[f32, 4].load(floats, 1usize)
    let v3 = f32x4.load(fview, 2usize)
    let v4 = F4.load(floats, 0usize)
    assert(v1 == f32x4.new(1.0, 2.0, 3.0, 4.0))
    assert(v2 == f32x4.new(2.0, 3.0, 4.0, 5.0))
    assert(v3 == f32x4.new(3.0, 4.0, 5.0, 6.0))
    assert(v4 == v1)

    // Generic const N load.
    let doubled = load_and_double.[4](fview, 1usize)
    assert(doubled == f32x4.new(4.0, 6.0, 8.0, 10.0))

    // 2. All 3 store spellings on [f32; 6] and view mut [f32].
    var out = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    vec.store(inout out, 1usize, doubled)
    assert(out[0] == 0.0f32)
    assert(out[1] == 4.0f32)
    assert(out[4] == 10.0f32)
    assert(out[5] == 0.0f32)

    var out_mut = Slice.as_mut(inout out)
    vec.[f32, 4].store(inout out_mut, 0usize, v1)
    assert(out_mut[0] == 1.0f32)
    assert(out_mut[3] == 4.0f32)

    f32x4.store(inout out_mut, 2usize, v3)
    assert(out_mut[2] == 3.0f32)
    assert(out_mut[5] == 6.0f32)

    F4.store(inout out_mut, 0usize, v2)
    assert(out_mut[0] == 2.0f32)
    assert(out_mut[3] == 5.0f32)

    // Turbofish / generic vec.store.[T, N] spelling.
    store_generic.[4](inout out_mut, 2usize, v1)
    assert(out_mut[2] == 1.0f32)
    assert(out_mut[5] == 4.0f32)
    vec.store.[f32, 4](inout out_mut, 0usize, v2)
    assert(out_mut[0] == 2.0f32)
    assert(out_mut[3] == 5.0f32)

    // Non-conflicting mutation of an unrelated local inside an argument expression.
    var dyn_off: usize = 1usize
    let loaded_dyn = f32x4.load(floats, bump_off(inout dyn_off))
    assert(dyn_off == 2usize)
    assert(loaded_dyn == v2)

    // Diverging value argument in inferred vec.store must not crash emitter.
    var div_arr = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    assert(early_store_diverge(inout div_arr) == 7)

    // Load from view mut [f32] (borrowed, not consumed).
    let reloaded = f32x4.load(out_mut, 0usize)
    assert(reloaded == v2)

    // 3. u8x16.load from Str and u8x16.store into byte array/slice.
    let msg: Str = "0123456789abcdefXYZ"
    let bvec = u8x16.load(msg, 1usize)
    assert(bvec[0] == 49u8)
    assert(bvec[15] == 88u8)

    var bbuf = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    u8x16.store(inout bbuf, 2usize, bvec)
    assert(bbuf[0] == 0u8)
    assert(bbuf[2] == 49u8)
    assert(bbuf[17] == 88u8)

    io.println(vec.sum(reloaded))
}
)";

    std::string cSrc;
    emitAndRunStrictC11Perf(src, "14\n", "stria_perf_simd_ls", &cSrc);

    EXPECT_NE(cSrc.find("memcpy(&"), std::string::npos);
    EXPECT_NE(cSrc.find("vec.load out of bounds"), std::string::npos);
    EXPECT_NE(cSrc.find("vec.store out of bounds"), std::string::npos);

    // Imported SIMD type alias (`m.V4.load` / `m.V4.store`) in a multi-module project.
    {
        const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
        const auto dir = StriaTest::makeUniqueTempDir("stria_perf_imp_simd");
        ASSERT_FALSE(dir.empty());
        const StriaTest::TempDirGuard guard(dir);

        ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "perf_imp_simd"
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src" / "vecs.stria", R"(
module vecs

pub type V4 = vec[f32, 4]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src" / "main.stria", R"(
module main

import vecs as m

fn main() {
    let src = [10.0f32, 20.0f32, 30.0f32, 40.0f32, 50.0f32]
    let v = m.V4.load(src, 1usize)
    var dst = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    m.V4.store(inout dst, 0usize, v)
    assert(dst[0] == 20.0f32)
    assert(dst[3] == 50.0f32)
    io.println(vec.sum(v))
}
)"));

        const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
        ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "140\n");

        const auto cPath = guard.path() / "perf_imp_simd.c";
        const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11Perf(cPath, guard.path(), "140\n", "perf_imp_simd");
    }
}

TEST(PerfIntrinsicsTest, TrapsOnOutOfBoundsAndWraparound)
{
    // 1. Slice.copy_at past end of dst.
    emitAndExpectTrapPerf(R"(
module m
fn main() {
    var dst = [0u8, 0u8, 0u8, 0u8]
    Slice.copy_at(inout dst, 2usize, "abc", 0usize, 3usize)
}
)",
                          "slice copy_at out of bounds", "stria_trap_copy_at_dst");

    // 2. Slice.copy_at with count > dst.len at dst_off = 0.
    emitAndExpectTrapPerf(R"(
module m
fn main() {
    var dst = [0u8, 0u8, 0u8, 0u8]
    Slice.copy_at(inout dst, 0usize, "abcdef", 0usize, 5usize)
}
)",
                          "slice copy_at out of bounds", "stria_trap_copy_at_dst_cnt");

    // 3. Slice.copy_at past end of src (src_off + count > src.len).
    emitAndExpectTrapPerf(R"(
module m
fn main() {
    var dst = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    Slice.copy_at(inout dst, 0usize, "abcd", 2usize, 3usize)
}
)",
                          "slice copy_at out of bounds", "stria_trap_copy_at_src");

    // 4. Slice.copy_at with count > src.len at src_off = 0.
    emitAndExpectTrapPerf(R"(
module m
fn main() {
    var dst = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    Slice.copy_at(inout dst, 0usize, "ab", 0usize, 3usize)
}
)",
                          "slice copy_at out of bounds", "stria_trap_copy_at_src_cnt");

    // 5. Slice.copy_at wraparound with usize max dst_off and src_off.
    emitAndExpectTrapPerf(R"(
module m
fn main() {
    var dst = [0u8, 0u8, 0u8, 0u8]
    let max_u: usize = ~0usize
    Slice.copy_at(inout dst, max_u, "a", 0usize, 1usize)
}
)",
                          "slice copy_at out of bounds", "stria_trap_copy_at_wrap");

    emitAndExpectTrapPerf(R"(
module m
fn main() {
    var dst = [0u8, 0u8, 0u8, 0u8]
    let max_u: usize = ~0usize
    Slice.copy_at(inout dst, 0usize, "abcd", max_u, 1usize)
}
)",
                          "slice copy_at out of bounds", "stria_trap_copy_at_src_wrap");

    // 6. vec.load past end and on shorter array at offset 0.
    emitAndExpectTrapPerf(R"(
module m
fn main() {
    let arr = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    let _v = f32x4.load(arr, 1usize)
}
)",
                          "vec.load out of bounds", "stria_trap_vload_oob");

    emitAndExpectTrapPerf(R"(
module m
fn main() {
    let arr = [1.0f32, 2.0f32, 3.0f32]
    let _v = f32x4.load(arr, 0usize)
}
)",
                          "vec.load out of bounds", "stria_trap_vload_short");

    // 7. vec.load wraparound with usize max offset.
    emitAndExpectTrapPerf(R"(
module m
fn main() {
    let arr = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    let max_u: usize = ~0usize
    let _v = vec.load.[f32, 4](arr, max_u)
}
)",
                          "vec.load out of bounds", "stria_trap_vload_wrap");

    // 5. vec.store past end.
    emitAndExpectTrapPerf(R"(
module m
fn main() {
    var arr = [0.0f32, 0.0f32, 0.0f32]
    vec.store(inout arr, 0usize, f32x4.splat(1.0))
}
)",
                          "vec.store out of bounds", "stria_trap_vstore_oob");

    // 6. vec.store wraparound with usize max offset.
    emitAndExpectTrapPerf(R"(
module m
fn main() {
    var arr = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    let max_u: usize = ~0usize
    f32x4.store(inout arr, max_u, f32x4.splat(1.0))
}
)",
                          "vec.store out of bounds", "stria_trap_vstore_wrap");
}

TEST(PerfIntrinsicsTest, RejectsInvalidBulkSliceAndSimdLoadStoreInSema)
{
    // 1. Non-Plain element type (`E_SEMA_NOT_PLAIN`).
    {
        const auto rCopy = checkPerfSource(R"(
module m
table Inner { x: i32 }
fn bad(inout dst: view mut [Inner], src: view [Inner]) {
    let _ = Slice.copy(inout dst, src)
}
fn main() {}
)");
        EXPECT_TRUE(rCopy.hasCode("E_SEMA_NOT_PLAIN")) << rCopy.diags.renderHuman(rCopy.sources);

        const auto rCopyAt = checkPerfSource(R"(
module m
linear struct Token { id: i32 }
fn bad(inout dst: view mut [Token], src: view [Token]) {
    Slice.copy_at(inout dst, 0usize, src, 0usize, 1usize)
}
fn main() {}
)");
        EXPECT_TRUE(rCopyAt.hasCode("E_SEMA_NOT_PLAIN")) << rCopyAt.diags.renderHuman(rCopyAt.sources);

        const auto rFill = checkPerfSource(R"(
module m
struct Boxed { a: Atomic[u32] }
fn bad(inout dst: view mut [Boxed], v: Boxed) {
    Slice.fill(inout dst, v)
}
fn main() {}
)");
        EXPECT_TRUE(rFill.hasCode("E_SEMA_NOT_PLAIN")) << rFill.diags.renderHuman(rFill.sources);
    }

    // 2. Type mismatches (element mismatch, immutable view as dst, non-SIMD val for vec.store).
    {
        const auto rElem = checkPerfSource(R"(
module m
fn main() {
    var dst = [0u8, 0u8, 0u8, 0u8]
    let src = [1i32, 2i32]
    let _ = Slice.copy(inout dst, src)
}
)");
        EXPECT_TRUE(rElem.hasCode("E_SEMA_TYPE_MISMATCH")) << rElem.diags.renderHuman(rElem.sources);

        const auto rReadonlyDst = checkPerfSource(R"(
module m
fn main() {
    var s: Str = "abcd"
    Slice.fill(inout s, 65u8)
}
)");
        EXPECT_TRUE(rReadonlyDst.hasCode("E_SEMA_TYPE_MISMATCH"))
            << rReadonlyDst.diags.renderHuman(rReadonlyDst.sources);

        const auto rLoadElem = checkPerfSource(R"(
module m
fn main() {
    let arr = [1i32, 2i32, 3i32, 4i32]
    let _ = f32x4.load(arr, 0usize)
}
)");
        EXPECT_TRUE(rLoadElem.hasCode("E_SEMA_TYPE_MISMATCH")) << rLoadElem.diags.renderHuman(rLoadElem.sources);

        const auto rStoreNonSimd = checkPerfSource(R"(
module m
fn main() {
    var arr = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    vec.store(inout arr, 0usize, 1.0f32)
}
)");
        EXPECT_TRUE(rStoreNonSimd.hasCode("E_SEMA_SIMD_INVALID"))
            << rStoreNonSimd.diags.renderHuman(rStoreNonSimd.sources);

        const auto rStoreElem = checkPerfSource(R"(
module m
fn main() {
    var arr = [0i32, 0i32, 0i32, 0i32]
    vec.store(inout arr, 0usize, f32x4.splat(1.0))
}
)");
        EXPECT_TRUE(rStoreElem.hasCode("E_SEMA_TYPE_MISMATCH")) << rStoreElem.diags.renderHuman(rStoreElem.sources);
    }

    // 3. Immutable `let` dst (`E_SEMA_IMMUTABLE_ASSIGN`).
    {
        const auto rLetCopy = checkPerfSource(R"(
module m
fn main() {
    let dst = [0u8, 0u8, 0u8, 0u8]
    let _ = Slice.copy(inout dst, "hi")
}
)");
        EXPECT_TRUE(rLetCopy.hasCode("E_SEMA_IMMUTABLE_ASSIGN")) << rLetCopy.diags.renderHuman(rLetCopy.sources);

        const auto rLetStore = checkPerfSource(R"(
module m
fn main() {
    let dst = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    vec.store(inout dst, 0usize, f32x4.splat(1.0))
}
)");
        EXPECT_TRUE(rLetStore.hasCode("E_SEMA_IMMUTABLE_ASSIGN")) << rLetStore.diags.renderHuman(rLetStore.sources);
    }

    // 4. Alias conflict (`E_SEMA_ALIAS_CONFLICT`).
    {
        const auto rAliasCopy = checkPerfSource(R"(
module m
fn main() {
    var buf = [1u8, 2u8, 3u8, 4u8]
    var s = Slice.as_mut(inout buf)
    let _ = Slice.copy(inout s, s)
}
)");
        EXPECT_TRUE(rAliasCopy.hasCode("E_SEMA_ALIAS_CONFLICT")) << rAliasCopy.diags.renderHuman(rAliasCopy.sources);

        const auto rAliasStore = checkPerfSource(R"(
module m
fn main() {
    var a = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    vec.store(inout a, 0usize, f32x4.load(a, 0usize))
}
)");
        EXPECT_TRUE(rAliasStore.hasCode("E_SEMA_ALIAS_CONFLICT")) << rAliasStore.diags.renderHuman(rAliasStore.sources);

        // Regress heap-UAF alias conflicts: mutating or moving a table in a later arg while its column is borrowed.
        const auto rLoadGrow = checkPerfSource(R"(
module m
table T { x: f32 }
fn grow(inout t: T) -> usize {
    let _ = Table.push(inout t, T.{ x: 1.0f32 })
    0usize
}
fn main() {
    var t = T.new(4usize)
    let _ = Table.push(inout t, T.{ x: 1.0f32 })
    let _ = f32x4.load(t.col.x, grow(inout t))
}
)");
        EXPECT_TRUE(rLoadGrow.hasCode("E_SEMA_ALIAS_CONFLICT")) << rLoadGrow.diags.renderHuman(rLoadGrow.sources);

        const auto rCopyAtGrow = checkPerfSource(R"(
module m
table T { b: u8 }
fn grow(inout t: T) -> usize {
    let _ = Table.push(inout t, T.{ b: 1u8 })
    0usize
}
fn main() {
    var t = T.new(4usize)
    var dst = [0u8, 0u8, 0u8, 0u8]
    Slice.copy_at(inout dst, 0usize, t.col.b, grow(inout t), 4usize)
}
)");
        EXPECT_TRUE(rCopyAtGrow.hasCode("E_SEMA_ALIAS_CONFLICT")) << rCopyAtGrow.diags.renderHuman(rCopyAtGrow.sources);

        const auto rCopyAtDrop = checkPerfSource(R"(
module m
table T { b: u8 }
fn drop_tbl(move t: T) -> usize {
    Table.len(t)
}
fn main() {
    var t = T.new(4usize)
    var dst = [0u8, 0u8, 0u8, 0u8]
    Slice.copy_at(inout dst, 0usize, t.col.b, 0usize, drop_tbl(move t))
}
)");
        EXPECT_TRUE(rCopyAtDrop.hasCode("E_SEMA_ALIAS_CONFLICT")) << rCopyAtDrop.diags.renderHuman(rCopyAtDrop.sources);
    }

    // 5. `@packed` field dst/src (`E_SEMA_PACKED_BORROW`) and strided `@layout(std140)` array dst/src
    // (`E_SEMA_LAYOUT_INVALID`).
    {
        const auto rPackedDst = checkPerfSource(R"(
module m
@packed struct Pkt { a: u8, b: [u8; 4] }
fn main() {
    var p = Pkt.{ a: 1u8, b: [0u8, 0u8, 0u8, 0u8] }
    Slice.fill(inout p.b, 1u8)
}
)");
        EXPECT_TRUE(rPackedDst.hasCode("E_SEMA_PACKED_BORROW")) << rPackedDst.diags.renderHuman(rPackedDst.sources);

        const auto rPackedSrc = checkPerfSource(R"(
module m
@packed struct Pkt { a: u8, b: [u8; 4] }
fn main() {
    let p = Pkt.{ a: 1u8, b: [1u8, 2u8, 3u8, 4u8] }
    var dst = [0u8, 0u8, 0u8, 0u8]
    let _ = Slice.copy(inout dst, p.b)
}
)");
        EXPECT_TRUE(rPackedSrc.hasCode("E_SEMA_PACKED_BORROW")) << rPackedSrc.diags.renderHuman(rPackedSrc.sources);

        const auto rStd140Fill = checkPerfSource(R"(
module m
@layout(std140) struct Ubo { taps: [f32; 4] }
fn main() {
    var u = Ubo.{ taps: [1.0f32, 2.0f32, 3.0f32, 4.0f32] }
    Slice.fill(inout u.taps, 0.0f32)
}
)");
        EXPECT_TRUE(rStd140Fill.hasCode("E_SEMA_LAYOUT_INVALID")) << rStd140Fill.diags.renderHuman(rStd140Fill.sources);

        const auto rStd140Store = checkPerfSource(R"(
module m
@layout(std140) struct Ubo { taps: [f32; 4] }
fn main() {
    var u = Ubo.{ taps: [1.0f32, 2.0f32, 3.0f32, 4.0f32] }
    f32x4.store(inout u.taps, 0usize, f32x4.splat(2.0))
}
)");
        EXPECT_TRUE(rStd140Store.hasCode("E_SEMA_LAYOUT_INVALID"))
            << rStd140Store.diags.renderHuman(rStd140Store.sources);

        const auto rStd140Load = checkPerfSource(R"(
module m
@layout(std140) struct Ubo { taps: [f32; 4] }
fn main() {
    let u = Ubo.{ taps: [1.0f32, 2.0f32, 3.0f32, 4.0f32] }
    let _ = f32x4.load(u.taps, 0usize)
}
)");
        EXPECT_TRUE(rStd140Load.hasCode("E_SEMA_LAYOUT_INVALID")) << rStd140Load.diags.renderHuman(rStd140Load.sources);
    }
}

} // namespace
