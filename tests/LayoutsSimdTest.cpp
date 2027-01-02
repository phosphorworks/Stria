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
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using StriaTest::ProcResult;
using StriaTest::runCommand;

struct LayoutsSimdCheckOutput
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

LayoutsSimdCheckOutput checkLayoutsSimdSource(std::string_view src)
{
    LayoutsSimdCheckOutput out;
    const Stria::FileId fid = out.sources.addFile("test.stria", std::string(src));
    const auto toks = Stria::lexFile(fid, out.sources, out.strings, out.diags);
    out.root = Stria::parseFile(toks, out.sources, out.strings, out.ast, out.diags);
    if (!out.diags.hasErrors()) {
        out.sema = Stria::checkModule(out.ast, out.root, out.strings, out.diags);
    }
    return out;
}

void compileAndRunLayoutsSimdC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                                 std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1",
        };
#if defined(__SANITIZE_ADDRESS__)
        ccArgs.emplace_back("-fsanitize=address,undefined");
        ccArgs.emplace_back("-fno-sanitize-recover=all");
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
        ccArgs.emplace_back("-fsanitize=address,undefined");
        ccArgs.emplace_back("-fno-sanitize-recover=all");
#endif
#endif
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

void emitAndRunLayoutsSimdC11(std::string_view src, std::string_view expectedStdout, const char* prefix)
{
    const auto res = checkLayoutsSimdSource(src);
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(res.ast, res.root, res.strings, res.sema, emitDiags, &res.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(res.sources);

    const auto dir = StriaTest::makeUniqueTempDir(prefix);
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "out.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    compileAndRunLayoutsSimdC11(cPath, guard.path(), expectedStdout, "layout_cc");
}

TEST(LayoutsSimdTest, RunsExampleEndToEndWithStrictGccAndClangAndAsanUbsan)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto exPath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "layouts_simd.stria";

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", exPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "9\n5\n");

    const ProcResult testRes = runCommand({STRIA_BIN_PATH, "test", exPath.string()});
    ASSERT_EQ(testRes.exitCode, 0) << "stderr:\n" << testRes.stderrText;
    EXPECT_TRUE(testRes.stderrText.empty()) << testRes.stderrText;
    EXPECT_NE(testRes.stdoutText.find("PASS layouts_simd::layouts and packed bitfields"), std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("PASS layouts_simd::simd arithmetic and intrinsics"), std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("test result: ok. 2 passed, 0 failed"), std::string::npos) << testRes.stdoutText;

    const auto dir = StriaTest::makeUniqueTempDir("stria_layout_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "layouts_simd.c";

    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", exPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunLayoutsSimdC11(cPath, guard.path(), "9\n5\n", "layout_ex");
}

TEST(LayoutsSimdTest, VerifiesGenericLayoutsPackedNestingBitWidthsAndAbiHash)
{
    emitAndRunLayoutsSimdC11(R"(
module layout_layouts

@flat @zero_pad @abi_hash
struct GenPadded[T: Plain] {
    tag: u8,
    val: T,
}

@flat @layout(std140) @abi_hash
struct GenStd140[T] {
    head: f32,
    item: T,
}

@flat @align(cacheline)
struct GenAligned[T: Plain] {
    v: T,
}

@flat @packed
struct InnerBits {
    flag: bool,
    code: u3,
    half: u4,
}

@flat @packed
struct OuterPacket {
    inner: InnerBits,
    signed_val: i16,
    wide: u33,
    flt: f32,
    dbl: f64,
    be32: u32_be,
}

@flat @zero_pad @abi_hash
struct AbiA {
    a: u8,
    b: u32,
}

@flat @zero_pad @abi_hash
struct AbiB {
    a: u8,
    c: u32,
}

@flat @zero_pad @layout(std430) @abi_hash
struct AbiC {
    x: u32,
    y: u32,
}

@flat @repr(C)
struct CCompat {
    a: u8,
    b: i32,
}

static_assert(size_of.[GenPadded[u32]]() == 8usize)
static_assert(offset_of.[GenPadded[u32], val]() == 0usize)
static_assert(offset_of.[GenPadded[u32], tag]() == 4usize)
static_assert(size_of.[GenPadded[u64]]() == 16usize)
static_assert(offset_of.[GenPadded[u64], val]() == 0usize)
static_assert(offset_of.[GenPadded[u64], tag]() == 8usize)
static_assert(size_of.[GenStd140[f32]]() == 16usize)
static_assert(offset_of.[GenStd140[f32x4], item]() == 16usize)
static_assert(size_of.[GenStd140[f32x4]]() == 32usize)
static_assert(align_of.[GenAligned[u32]]() == 64usize)
static_assert(size_of.[GenAligned[u32]]() == 64usize)
static_assert(size_of.[InnerBits]() == 1usize)
static_assert(size_of.[OuterPacket]() == 24usize)
static_assert(align_of.[OuterPacket]() == 1usize)
static_assert(offset_of.[OuterPacket, signed_val]() == 1usize)
static_assert(offset_of.[CCompat, b]() == 4usize)
static_assert(abi_hash.[AbiA]() == abi_hash.[AbiA]())
static_assert(abi_hash.[AbiA]() != abi_hash.[AbiB]())
static_assert(abi_hash.[GenPadded[u32]]() != abi_hash.[GenPadded[u64]]())
static_assert(abi_hash.[AbiC]() != 0u64)

fn main() {
    let g1 = GenPadded.[u32].{ tag: 1u8, val: 42u32 }
    let g2 = GenPadded.[u32].{ tag: 1u8, val: 42u32 }
    assert(g1 == g2)
    let bytes = bitcast.[[u8; 8]](g1)
    assert(bytes[0] == 42u8)
    assert(bytes[4] == 1u8)
    assert(bytes[5] == 0u8)
    assert(bytes[6] == 0u8)
    assert(bytes[7] == 0u8)

    var pkt = OuterPacket.{
        inner: InnerBits.{ flag: true, code: 5u3, half: 12 },
        signed_val: -1234i16,
        wide: u33.trunc(0x1_ABCD_EF01u64),
        flt: -3.5f32,
        dbl: 12.25,
        be32: u32_be.from(0x01020304u32),
    }
    assert(pkt.inner.flag)
    assert(u8.from(pkt.inner.code) == 5u8)
    assert(u8.from(pkt.inner.half) == 12u8)
    assert(pkt.signed_val == -1234i16)
    assert(u64.from(pkt.wide) == 0x1_ABCD_EF01u64)
    assert(pkt.flt == -3.5f32)
    assert(pkt.dbl == 12.25)
    assert(u32.from(pkt.be32) == 0x01020304u32)

    pkt.inner.flag = false
    pkt.inner.code = 7
    pkt.signed_val = 999i16
    assert(!pkt.inner.flag)
    assert(u8.from(pkt.inner.code) == 7u8)
    assert(pkt.signed_val == 999i16)

    let u63_val: u63 = u63.from(0x7FFF_FFFF_FFFF_FFFFu64)
    assert(u64.from(u63_val) == 0x7FFF_FFFF_FFFF_FFFFu64)

    io.println(u8.from(pkt.inner.code))
}
)",
                             "7\n", "stria_layout_layouts");
}

TEST(LayoutsSimdTest, VerifiesAllSimdTypesOperatorsIntrinsicsAndGenerics)
{
    emitAndRunLayoutsSimdC11(R"(
module layout_simd

fn add_generic_vec[const N: usize](a: vec[f32, N], b: vec[f32, N]) -> vec[f32, N] {
    a + b
}

@flat @zero_pad
struct SimdBox {
    p: f32x4,
    q: f64x2,
    bytes: u8x16,
}

static_assert(size_of.[f32x2]() == 8usize)
static_assert(align_of.[f32x2]() == 8usize)
static_assert(size_of.[f32x4]() == 16usize)
static_assert(align_of.[f32x4]() == 16usize)
static_assert(size_of.[f64x2]() == 16usize)
static_assert(align_of.[f64x2]() == 16usize)
static_assert(size_of.[u8x16]() == 16usize)
static_assert(align_of.[u8x16]() == 16usize)
static_assert(size_of.[vec[f64, 8]]() == 64usize)
static_assert(align_of.[vec[f64, 8]]() == 64usize)
static_assert(size_of.[vec[u8, 32]]() == 32usize)
static_assert(align_of.[vec[u8, 32]]() == 32usize)

fn main() {
    let a = vec.[f32, 4].new(1.0, 2.0, 3.0, 4.0)
    let b = vec.[f32, 4].splat(2.0)
    let c = vec.splat.[f32, 4](0.5)
    let sum_ab = add_generic_vec(a, b)
    assert(sum_ab == f32x4.new(3.0, 4.0, 5.0, 6.0))
    assert(sum_ab != a)

    let scaled1 = a * 2.0
    let scaled2 = 2.0 * a
    assert(scaled1 == scaled2)
    let diff_ab = sum_ab - b
    assert(diff_ab == a)
    let mul_ab = a * b
    assert(mul_ab == scaled1)
    let div_res = scaled1 / b
    assert(div_res == a)
    let fma_res = vec.fma(a, b, c)
    assert(fma_res.x == 2.5f32)
    assert(fma_res.w == 8.5f32)
    assert(vec.dot(a, b) == 20.0f32)

    let nested = vec.[f32, 4](
        vec.[f32, 2](1.0, 2.0).x,
        vec.[f32, 2](3.0, 4.0).y,
        if vec.[f64, 2](5.0, 6.0).x == 5.0 { 5.0 } else { 0.0 },
        7.0,
    )
    assert(nested == f32x4.new(1.0, 4.0, 5.0, 7.0))

    let d2 = f64x2.new(10.0, -4.0)
    let d2_abs = vec.abs(d2)
    assert(d2_abs.x == 10.0)
    assert(d2_abs.y == 4.0)
    assert(vec.sum(d2_abs) == 14.0)

    let i4 = i32x4.new(-10, 20, -30, 40)
    let j4 = i32x4.splat(5)
    let wadd = i4 +% j4
    let wsub = i4 -% j4
    let wmul = i4 *% j4
    assert(wadd.x == -5)
    assert(wsub.y == 15)
    assert(wmul.z == -150)
    assert(vec.min(i4, j4) == i32x4.new(-10, 5, -30, 5))
    assert(vec.max(i4, j4) == i32x4.new(5, 20, 5, 40))

    let bits_a = u32x4.new(0xF0u32, 0x0Fu32, 0xFFu32, 0x00u32)
    let bits_b = u32x4.new(0x0Fu32, 0x0Fu32, 0xAAu32, 0xFFu32)
    assert((bits_a & bits_b) == u32x4.new(0x00u32, 0x0Fu32, 0xAAu32, 0x00u32))
    assert((bits_a | bits_b) == u32x4.new(0xFFu32, 0x0Fu32, 0xFFu32, 0xFFu32))
    assert((bits_a ^ bits_b) == u32x4.new(0xFFu32, 0x00u32, 0x55u32, 0xFFu32))
    let inv = ~u32x4.splat(0u32)
    assert(inv[0] == 0xFFFF_FFFFu32)
    assert(vec.bitmask(inv) == 15u32)

    let s8 = i8x16.splat(100i8) +| i8x16.splat(100i8)
    assert(s8[0] == 127i8)
    let u16v = u16x8.splat(10u16) -| u16x8.splat(50u16)
    assert(u16v[7] == 0u16)
    let i16v = i16x8.splat(-20000i16) -| i16x8.splat(20000i16)
    assert(i16v[0] == -32768i16)

    let sel = vec.select(i32x4.new(1, 0, 1, 0), u32x4.splat(7u32), u32x4.splat(2u32))
    assert(vec.sum(sel) == 18u32)

    let box1 = SimdBox.{ p: a, q: d2, bytes: u8x16.splat(3u8) }
    let box2 = SimdBox.{ p: a, q: d2, bytes: u8x16.splat(3u8) }
    assert(box1 == box2)

    io.println(vec.sum(sel))
}
)",
                             "18\n", "stria_layout_simd");
}

TEST(LayoutsSimdTest, RejectsInvalidLayoutsInSema)
{
    // 1. @flat rejects view, linear, non-@flat struct, and Table fields.
    {
        const auto r1 = checkLayoutsSimdSource(R"(
module m
@flat struct BadView { s: Str }
fn main() {}
)");
        EXPECT_TRUE(r1.hasCode("E_SEMA_LAYOUT_INVALID")) << r1.diags.renderHuman(r1.sources);

        const auto r2 = checkLayoutsSimdSource(R"(
module m
struct NotFlat { x: i32 }
@flat struct BadNested { n: NotFlat }
fn main() {}
)");
        EXPECT_TRUE(r2.hasCode("E_SEMA_LAYOUT_INVALID")) << r2.diags.renderHuman(r2.sources);

        const auto r3 = checkLayoutsSimdSource(R"(
module m
table Rows { x: i32 }
@flat struct BadTable { r: Rows }
fn main() {}
)");
        EXPECT_TRUE(r3.hasCode("E_SEMA_LAYOUT_INVALID")) << r3.diags.renderHuman(r3.sources);

        const auto r4 = checkLayoutsSimdSource(R"(
module m
@flat linear struct BadLin { x: i32 }
fn main() {}
)");
        EXPECT_TRUE(r4.hasCode("E_SEMA_LAYOUT_INVALID")) << r4.diags.renderHuman(r4.sources);
    }

    // 2. @packed rejects combining with @layout / @align / @repr and illegal fields.
    {
        const auto r1 = checkLayoutsSimdSource(R"(
module m
@packed @align(16) struct BadPackedAlign { a: u8 }
fn main() {}
)");
        EXPECT_TRUE(r1.hasCode("E_SEMA_LAYOUT_INVALID")) << r1.diags.renderHuman(r1.sources);

        const auto r2 = checkLayoutsSimdSource(R"(
module m
@packed @layout(std140) struct BadPackedLayout { a: u32 }
fn main() {}
)");
        EXPECT_TRUE(r2.hasCode("E_SEMA_LAYOUT_INVALID")) << r2.diags.renderHuman(r2.sources);

        const auto r3 = checkLayoutsSimdSource(R"(
module m
@packed struct BadPackedField { a: usize }
fn main() {}
)");
        EXPECT_TRUE(r3.hasCode("E_SEMA_LAYOUT_INVALID")) << r3.diags.renderHuman(r3.sources);

        const auto r4 = checkLayoutsSimdSource(R"(
module m
@packed @repr(C) struct BadPackedRepr { a: u8 }
fn main() {}
)");
        EXPECT_TRUE(r4.hasCode("E_SEMA_LAYOUT_INVALID")) << r4.diags.renderHuman(r4.sources);
    }

    // 3. @layout(std140) / @layout(std430) reject GPU-illegal field types.
    {
        const auto rBool = checkLayoutsSimdSource(R"(
module m
@layout(std140) struct BadBool { b: bool }
fn main() {}
)");
        EXPECT_TRUE(rBool.hasCode("E_SEMA_LAYOUT_INVALID")) << rBool.diags.renderHuman(rBool.sources);

        const auto rUsize = checkLayoutsSimdSource(R"(
module m
@layout(std430) struct BadUsize { n: usize }
fn main() {}
)");
        EXPECT_TRUE(rUsize.hasCode("E_SEMA_LAYOUT_INVALID")) << rUsize.diags.renderHuman(rUsize.sources);

        const auto rU8 = checkLayoutsSimdSource(R"(
module m
@layout(std430) struct BadU8 { b: u8 }
fn main() {}
)");
        EXPECT_TRUE(rU8.hasCode("E_SEMA_LAYOUT_INVALID")) << rU8.diags.renderHuman(rU8.sources);

        const auto rEnum = checkLayoutsSimdSource(R"(
module m
enum Mode { A, B }
@layout(std140) struct BadEnum { m: Mode }
fn main() {}
)");
        EXPECT_TRUE(rEnum.hasCode("E_SEMA_LAYOUT_INVALID")) << rEnum.diags.renderHuman(rEnum.sources);

        const auto rVec = checkLayoutsSimdSource(R"(
module m
@layout(std430) struct BadVec { v: u8x16 }
fn main() {}
)");
        EXPECT_TRUE(rVec.hasCode("E_SEMA_LAYOUT_INVALID")) << rVec.diags.renderHuman(rVec.sources);
    }

    // 4. @align rejects non-power-of-2, > 4096, and < natural alignment.
    {
        const auto rNonPow2 = checkLayoutsSimdSource(R"(
module m
@align(12) struct BadAlign { x: u32 }
fn main() {}
)");
        EXPECT_TRUE(rNonPow2.hasCode("E_SEMA_LAYOUT_INVALID")) << rNonPow2.diags.renderHuman(rNonPow2.sources);

        const auto rTooBig = checkLayoutsSimdSource(R"(
module m
@align(8192) struct BadAlign { x: u32 }
fn main() {}
)");
        EXPECT_TRUE(rTooBig.hasCode("E_SEMA_LAYOUT_INVALID")) << rTooBig.diags.renderHuman(rTooBig.sources);

        const auto rTooSmall = checkLayoutsSimdSource(R"(
module m
@align(2) struct BadAlign { x: u64 }
fn main() {}
)");
        EXPECT_TRUE(rTooSmall.hasCode("E_SEMA_LAYOUT_INVALID")) << rTooSmall.diags.renderHuman(rTooSmall.sources);
    }

    // 5. Generic structs preserve and validate layout attributes on instantiation.
    {
        const auto rGen = checkLayoutsSimdSource(R"(
module m
@layout(std430) struct GpuBox[T] { v: T }
fn main() {
    let _b = GpuBox.[bool].{ v: true }
}
)");
        EXPECT_TRUE(rGen.hasCode("E_SEMA_LAYOUT_INVALID")) << rGen.diags.renderHuman(rGen.sources);
    }
}

TEST(LayoutsSimdTest, RejectsPackedBorrowsOffsetOfAbiHashStaticAssertAndBitUIntErrors)
{
    // 1. E_SEMA_PACKED_BORROW on inout to @packed field (direct and generic) and strided std140 array borrows.
    {
        const auto res = checkLayoutsSimdSource(R"(
module m
@packed struct Pkt { a: u4, b: u4, c: u32 }
fn bump(inout x: u32) { x = x + 1u32 }
fn main() {
    var p = Pkt.{ a: 1, b: 2, c: 3u32 }
    bump(inout p.c)
}
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_PACKED_BORROW")) << res.diags.renderHuman(res.sources);

        const auto resGenPacked = checkLayoutsSimdSource(R"(
module m
@packed struct Pkt { a: u4, b: u4, c: u32 }
fn touch[T](inout x: T) { let _ = x }
fn main() {
    var p = Pkt.{ a: 1, b: 2, c: 3u32 }
    touch(inout p.c)
}
)");
        EXPECT_TRUE(resGenPacked.hasCode("E_SEMA_PACKED_BORROW"))
            << resGenPacked.diags.renderHuman(resGenPacked.sources);

        const auto resStd140View = checkLayoutsSimdSource(R"(
module m
@layout(std140) struct Ubo { taps: [f32; 2] }
fn main() {
    let u = Ubo.{ taps: [1.0f32, 2.0f32] }
    let _s = Slice.as_view(u.taps)
}
)");
        EXPECT_TRUE(resStd140View.hasCode("E_SEMA_LAYOUT_INVALID"))
            << resStd140View.diags.renderHuman(resStd140View.sources);

        const auto resStd140Mut = checkLayoutsSimdSource(R"(
module m
@layout(std140) struct Ubo { taps: [f32; 2] }
fn main() {
    var u = Ubo.{ taps: [1.0f32, 2.0f32] }
    let _s = Slice.as_mut(inout u.taps)
}
)");
        EXPECT_TRUE(resStd140Mut.hasCode("E_SEMA_LAYOUT_INVALID"))
            << resStd140Mut.diags.renderHuman(resStd140Mut.sources);

        const auto resStd140Inout = checkLayoutsSimdSource(R"(
module m
@layout(std140) struct Ubo { taps: [f32; 2] }
fn edit(inout a: [f32; 2]) { a[0] = 3.0f32 }
fn main() {
    var u = Ubo.{ taps: [1.0f32, 2.0f32] }
    edit(inout u.taps)
}
)");
        EXPECT_TRUE(resStd140Inout.hasCode("E_SEMA_LAYOUT_INVALID"))
            << resStd140Inout.diags.renderHuman(resStd140Inout.sources);

        const auto resStd140GenInout = checkLayoutsSimdSource(R"(
module m
@layout(std140) struct Ubo { taps: [f32; 2] }
fn touch[T](inout x: T) { let _ = x }
fn main() {
    var u = Ubo.{ taps: [1.0f32, 2.0f32] }
    touch(inout u.taps)
}
)");
        EXPECT_TRUE(resStd140GenInout.hasCode("E_SEMA_LAYOUT_INVALID"))
            << resStd140GenInout.diags.renderHuman(resStd140GenInout.sources);
    }

    // 2. E_SEMA_OFFSET_OF: non-struct, unknown field, non-byte-aligned @packed bitfield.
    {
        const auto r1 = checkLayoutsSimdSource(R"(
module m
fn main() { let _ = offset_of.[u32, x]() }
)");
        EXPECT_TRUE(r1.hasCode("E_SEMA_OFFSET_OF")) << r1.diags.renderHuman(r1.sources);

        const auto r2 = checkLayoutsSimdSource(R"(
module m
struct S { x: u32 }
fn main() { let _ = offset_of.[S, missing]() }
)");
        EXPECT_TRUE(r2.hasCode("E_SEMA_OFFSET_OF")) << r2.diags.renderHuman(r2.sources);

        const auto r3 = checkLayoutsSimdSource(R"(
module m
@packed struct Pkt { a: u4, b: u12 }
fn main() { let _ = offset_of.[Pkt, b]() }
)");
        EXPECT_TRUE(r3.hasCode("E_SEMA_OFFSET_OF")) << r3.diags.renderHuman(r3.sources);
    }

    // 3. E_SEMA_ABI_HASH_MISSING.
    {
        const auto res = checkLayoutsSimdSource(R"(
module m
struct PlainS { x: u32 }
fn main() { let _ = abi_hash.[PlainS]() }
)");
        EXPECT_TRUE(res.hasCode("E_SEMA_ABI_HASH_MISSING")) << res.diags.renderHuman(res.sources);
    }

    // 4. E_SEMA_STATIC_ASSERT and E_SEMA_NOT_CONST.
    {
        const auto rFailTop = checkLayoutsSimdSource(R"(
module m
static_assert(size_of.[u32]() == 8usize)
fn main() {}
)");
        EXPECT_TRUE(rFailTop.hasCode("E_SEMA_STATIC_ASSERT")) << rFailTop.diags.renderHuman(rFailTop.sources);

        const auto rFailFn = checkLayoutsSimdSource(R"(
module m
fn main() {
    static_assert(1 + 1 == 3)
}
)");
        EXPECT_TRUE(rFailFn.hasCode("E_SEMA_STATIC_ASSERT")) << rFailFn.diags.renderHuman(rFailFn.sources);

        const auto rNotConst = checkLayoutsSimdSource(R"(
module m
fn check(x: i32) {
    static_assert(x == 1)
}
fn main() {}
)");
        EXPECT_TRUE(rNotConst.hasCode("E_SEMA_NOT_CONST")) << rNotConst.diags.renderHuman(rNotConst.sources);
    }

    // 5. uN literal range overflow and uN not BitValid.
    {
        const auto rOverflow = checkLayoutsSimdSource(R"(
module m
fn main() {
    let _x: u4 = 16
}
)");
        EXPECT_TRUE(rOverflow.hasCode("E_SEMA_INT_RANGE")) << rOverflow.diags.renderHuman(rOverflow.sources);

        const auto rSuffixOverflow = checkLayoutsSimdSource(R"(
module m
fn main() {
    let _x = 2u1
}
)");
        EXPECT_TRUE(rSuffixOverflow.hasCode("E_SEMA_INT_RANGE"))
            << rSuffixOverflow.diags.renderHuman(rSuffixOverflow.sources);

        const auto rBitValid = checkLayoutsSimdSource(R"(
module m
fn main() {
    let x: u4 = 3
    let _b = bitcast.[u8](x)
}
)");
        EXPECT_TRUE(rBitValid.hasCode("E_SEMA_NOT_BIT_VALID")) << rBitValid.diags.renderHuman(rBitValid.sources);
    }
}

TEST(LayoutsSimdTest, RejectsInvalidSimdTypesAndTrappingIntOperators)
{
    // 1. E_SEMA_SIMD_INVALID for illegal element types, non-power-of-2 lanes, and > 64 bytes.
    {
        const auto rBool = checkLayoutsSimdSource(R"(
module m
fn f(v: vec[bool, 4]) { let _ = v }
fn main() {}
)");
        EXPECT_TRUE(rBool.hasCode("E_SEMA_SIMD_INVALID")) << rBool.diags.renderHuman(rBool.sources);

        const auto rLanes = checkLayoutsSimdSource(R"(
module m
fn f(v: vec[f32, 3]) { let _ = v }
fn main() {}
)");
        EXPECT_TRUE(rLanes.hasCode("E_SEMA_SIMD_INVALID")) << rLanes.diags.renderHuman(rLanes.sources);

        const auto rWide = checkLayoutsSimdSource(R"(
module m
fn f(v: vec[f64, 16]) { let _ = v }
fn main() {}
)");
        EXPECT_TRUE(rWide.hasCode("E_SEMA_SIMD_INVALID")) << rWide.diags.renderHuman(rWide.sources);

        const auto rDotInt = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = i32x4.splat(1)
    let _ = vec.dot(a, a)
}
)");
        EXPECT_TRUE(rDotInt.hasCode("E_SEMA_SIMD_INVALID")) << rDotInt.diags.renderHuman(rDotInt.sources);

        const auto rBitmaskFloat = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = f32x4.splat(1.0)
    let _ = vec.bitmask(a)
}
)");
        EXPECT_TRUE(rBitmaskFloat.hasCode("E_SEMA_SIMD_INVALID"))
            << rBitmaskFloat.diags.renderHuman(rBitmaskFloat.sources);

        const auto rShiftFloat = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = f32x4.splat(1.0)
    let _ = vec.shl(a, 1u32)
}
)");
        EXPECT_TRUE(rShiftFloat.hasCode("E_SEMA_SIMD_INVALID")) << rShiftFloat.diags.renderHuman(rShiftFloat.sources);

        const auto rRotFloat = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = f64x2.splat(1.0)
    let _ = vec.rotl(a, 1u32)
}
)");
        EXPECT_TRUE(rRotFloat.hasCode("E_SEMA_SIMD_INVALID")) << rRotFloat.diags.renderHuman(rRotFloat.sources);

        const auto rShiftBadCnt = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = u32x4.splat(1u32)
    let _ = vec.shr(a, 1i32)
}
)");
        EXPECT_TRUE(rShiftBadCnt.hasCode("E_SEMA_TYPE_MISMATCH"))
            << rShiftBadCnt.diags.renderHuman(rShiftBadCnt.sources);

        const auto rShuffleBadTbl = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = u32x4.splat(1u32)
    let idx = u8x16.splat(0u8)
    let _ = vec.shuffle(a, idx)
}
)");
        EXPECT_TRUE(rShuffleBadTbl.hasCode("E_SEMA_SIMD_INVALID"))
            << rShuffleBadTbl.diags.renderHuman(rShuffleBadTbl.sources);

        const auto rShuffleBadIdx = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = u8x16.splat(1u8)
    let idx = i8x16.splat(0i8)
    let _ = vec.shuffle(a, idx)
}
)");
        EXPECT_TRUE(rShuffleBadIdx.hasCode("E_SEMA_TYPE_MISMATCH"))
            << rShuffleBadIdx.diags.renderHuman(rShuffleBadIdx.sources);
    }

    // 2. E_SEMA_SIMD_TRAPPING_OP on integer SIMD +, -, *, /, %, unary -.
    {
        const auto rAdd = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = i32x4.splat(1)
    let _ = a + a
}
)");
        EXPECT_TRUE(rAdd.hasCode("E_SEMA_SIMD_TRAPPING_OP")) << rAdd.diags.renderHuman(rAdd.sources);

        const auto rSub = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = u8x16.splat(5u8)
    let _ = a - a
}
)");
        EXPECT_TRUE(rSub.hasCode("E_SEMA_SIMD_TRAPPING_OP")) << rSub.diags.renderHuman(rSub.sources);

        const auto rMul = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = i32x4.splat(2)
    let _ = a * a
}
)");
        EXPECT_TRUE(rMul.hasCode("E_SEMA_SIMD_TRAPPING_OP")) << rMul.diags.renderHuman(rMul.sources);

        const auto rDiv = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = i32x4.splat(2)
    let _ = a / a
}
)");
        EXPECT_TRUE(rDiv.hasCode("E_SEMA_SIMD_TRAPPING_OP")) << rDiv.diags.renderHuman(rDiv.sources);

        const auto rNeg = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = i32x4.splat(2)
    let _ = -a
}
)");
        EXPECT_TRUE(rNeg.hasCode("E_SEMA_SIMD_TRAPPING_OP")) << rNeg.diags.renderHuman(rNeg.sources);

        const auto rRem = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = i32x4.splat(5)
    let _ = a % a
}
)");
        EXPECT_TRUE(rRem.hasCode("E_SEMA_SIMD_TRAPPING_OP")) << rRem.diags.renderHuman(rRem.sources);

        const auto rVecScalarMul = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = i32x4.splat(2)
    let _ = a * 2
}
)");
        EXPECT_TRUE(rVecScalarMul.hasCode("E_SEMA_SIMD_TRAPPING_OP"))
            << rVecScalarMul.diags.renderHuman(rVecScalarMul.sources);

        const auto rScalarVecMul = checkLayoutsSimdSource(R"(
module m
fn main() {
    let a = i32x4.splat(2)
    let _ = 2 * a
}
)");
        EXPECT_TRUE(rScalarVecMul.hasCode("E_SEMA_SIMD_TRAPPING_OP"))
            << rScalarVecMul.diags.renderHuman(rScalarVecMul.sources);

        const auto rAbsUnsigned = checkLayoutsSimdSource(R"(
module m
fn main() {
    let _ = vec.abs(u32x4.splat(1u32))
}
)");
        EXPECT_TRUE(rAbsUnsigned.hasCode("E_SEMA_SIMD_INVALID"))
            << rAbsUnsigned.diags.renderHuman(rAbsUnsigned.sources);
    }
}

TEST(LayoutsSimdTest, ConstFoldingStructuralEqPackedOrderDistinctStd140AndImportedSimd)
{
    // 1. Folded const expressions, structural ==/!= (payload enum, unit, packed endian), side-effecting nested packed
    // write, and distinct + plain strided std140 array read/write/==.
    emitAndRunLayoutsSimdC11(R"(
module layout_regress

const SAT_U8: u8 = 250u8 +| 10u8
const WRAP_I8: i8 = 127i8 +% 1i8
const MASKED_SHL: u32 = 1u32 << 32u32
const SHORT_IF: i32 = if true { 1 } else { 1 / 0 }
const SHORT_AND: bool = false and (1 / 0 == 1)

static_assert(SAT_U8 == 255u8)
static_assert(WRAP_I8 == -128i8)
static_assert(MASKED_SHL == 1u32)
static_assert(SHORT_IF == 1)
static_assert(!SHORT_AND)

@flat
enum PayloadKind {
    Empty,
    Pair(i32, u16),
}

@flat @zero_pad
struct ComplexEq {
    u: (),
    tag: u8,
    kind: PayloadKind,
}

@flat @packed @zero_pad
struct PackedEndianEq {
    ver: u4,
    pad: u4,
    be: u16_be,
}

type Taps = distinct [f32; 2]

@flat @zero_pad @layout(std140)
struct Std140Arrays {
    plain: [f32; 2],
    wrapped: Taps,
}

@flat @packed
struct InnerP {
    code: u4,
    flag: bool,
    rem: u3,
}

@flat @packed
struct OuterP {
    inner: InnerP,
    val: u8,
}

fn bump_idx(inout log: i32) -> usize {
    log = (log * 10) + 1
    1usize
}

fn make_rhs(inout log: i32) -> u4 {
    log = (log * 10) + 2
    9
}

fn main() {
    assert(SAT_U8 == 255u8)
    assert(WRAP_I8 == -128i8)
    assert(MASKED_SHL == 1u32)
    assert(SHORT_IF == 1)
    assert(!SHORT_AND)

    let c1 = ComplexEq.{ u: (), tag: 1u8, kind: PayloadKind.Pair(10, 20u16) }
    let c2 = ComplexEq.{ u: (), tag: 1u8, kind: PayloadKind.Pair(10, 20u16) }
    let c3 = ComplexEq.{ u: (), tag: 1u8, kind: PayloadKind.Pair(10, 21u16) }
    let c4 = ComplexEq.{ u: (), tag: 1u8, kind: PayloadKind.Empty }
    assert(c1 == c2)
    assert(c1 != c3)
    assert(c1 != c4)

    let pe1 = PackedEndianEq.{ ver: 5, pad: 0, be: u16_be.from(0xCAFEu16) }
    let pe2 = PackedEndianEq.{ ver: 5, pad: 0, be: u16_be.from(0xCAFEu16) }
    let pe3 = PackedEndianEq.{ ver: 5, pad: 0, be: u16_be.from(0xBEEFu16) }
    assert(pe1 == pe2)
    assert(pe1 != pe3)

    var u1 = Std140Arrays.{
        plain: [1.5f32, 2.5f32],
        wrapped: Taps.new([3.5f32, 4.5f32]),
    }
    let whole_plain: [f32; 2] = u1.plain
    assert(whole_plain[0] == 1.5f32)
    assert(whole_plain[1] == 2.5f32)
    u1.plain = [5.0f32, 6.0f32]
    assert(u1.plain[0] == 5.0f32)
    assert(u1.plain[1] == 6.0f32)

    let whole_wrapped: Taps = u1.wrapped
    assert(Taps.raw(whole_wrapped)[0] == 3.5f32)
    assert(Taps.raw(whole_wrapped)[1] == 4.5f32)
    u1.wrapped = Taps.new([7.0f32, 8.0f32])
    assert(Taps.raw(u1.wrapped)[0] == 7.0f32)
    assert(Taps.raw(u1.wrapped)[1] == 8.0f32)

    let u2 = Std140Arrays.{
        plain: [5.0f32, 6.0f32],
        wrapped: Taps.new([7.0f32, 8.0f32]),
    }
    assert(u1 == u2)

    var arr = [
        OuterP.{ inner: InnerP.{ code: 1, flag: false, rem: 0 }, val: 10u8 },
        OuterP.{ inner: InnerP.{ code: 2, flag: true, rem: 0 }, val: 20u8 },
    ]
    var log: i32 = 0
    arr[bump_idx(inout log)].inner.code = make_rhs(inout log)
    assert(log == 12)
    assert(u8.from(arr[0].inner.code) == 1u8)
    assert(u8.from(arr[1].inner.code) == 9u8)
    assert(arr[1].inner.flag)

    io.println(log)
}
)",
                             "12\n", "stria_layout_regress");

    // 2. Sema / Parser regressions: non-layout fields on @zero_pad/@align/@abi_hash, offset_of error distinction,
    // BitUInt match pattern range, static_assert(Never), and pub static_assert.
    {
        const auto rOptZeroPad = checkLayoutsSimdSource(R"(
module m
@zero_pad struct BadOpt { o: Option[i32] }
fn main() {}
)");
        EXPECT_TRUE(rOptZeroPad.hasCode("E_SEMA_LAYOUT_INVALID")) << rOptZeroPad.diags.renderHuman(rOptZeroPad.sources);

        const auto rOptAlign = checkLayoutsSimdSource(R"(
module m
@align(16) struct BadOptAlign { o: Option[i32] }
fn main() {}
)");
        EXPECT_TRUE(rOptAlign.hasCode("E_SEMA_LAYOUT_INVALID")) << rOptAlign.diags.renderHuman(rOptAlign.sources);

        const auto rOptAbiHash = checkLayoutsSimdSource(R"(
module m
@abi_hash struct BadOptHash { o: Option[i32] }
fn main() {}
)");
        EXPECT_TRUE(rOptAbiHash.hasCode("E_SEMA_LAYOUT_INVALID")) << rOptAbiHash.diags.renderHuman(rOptAbiHash.sources);

        const auto rOffUnknown = checkLayoutsSimdSource(R"(
module m
struct WithOpt { o: Option[i32] }
fn main() { let _ = offset_of.[WithOpt, nope]() }
)");
        EXPECT_TRUE(rOffUnknown.hasCode("E_SEMA_OFFSET_OF")) << rOffUnknown.diags.renderHuman(rOffUnknown.sources);
        EXPECT_NE(rOffUnknown.diags.renderHuman(rOffUnknown.sources).find("has no field"), std::string::npos);

        const auto rOffNoLayout = checkLayoutsSimdSource(R"(
module m
struct WithOpt { o: Option[i32] }
fn main() { let _ = offset_of.[WithOpt, o]() }
)");
        EXPECT_TRUE(rOffNoLayout.hasCode("E_SEMA_OFFSET_OF")) << rOffNoLayout.diags.renderHuman(rOffNoLayout.sources);
        EXPECT_NE(rOffNoLayout.diags.renderHuman(rOffNoLayout.sources).find("cannot compute layout"),
                  std::string::npos);

        const auto rBitMatch = checkLayoutsSimdSource(R"(
module m
fn main() {
    let x: u4 = 3
    let _ = match x {
        16 => 1,
        _ => 0,
    }
}
)");
        EXPECT_TRUE(rBitMatch.hasCode("E_SEMA_INT_RANGE")) << rBitMatch.diags.renderHuman(rBitMatch.sources);

        const auto rStaticNever = checkLayoutsSimdSource(R"(
module m
fn check() -> i32 {
    static_assert({ return 0 })
    1
}
fn main() {}
)");
        EXPECT_TRUE(rStaticNever.hasCode("E_SEMA_NOT_CONST")) << rStaticNever.diags.renderHuman(rStaticNever.sources);

        const auto rPubStaticAssert = checkLayoutsSimdSource(R"(
module m
pub static_assert(true)
fn main() {}
)");
        EXPECT_TRUE(rPubStaticAssert.hasCode("E_PARSE_UNEXPECTED_ATTR"))
            << rPubStaticAssert.diags.renderHuman(rPubStaticAssert.sources);
    }

    // 3. Imported SIMD type alias (`m.Vec4.new` / `m.Vec4.splat`) in a multi-module project.
    {
        const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
        const auto dir = StriaTest::makeUniqueTempDir("stria_layout_imp_simd");
        ASSERT_FALSE(dir.empty());
        const StriaTest::TempDirGuard guard(dir);

        ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "imp_simd"
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src" / "math.stria", R"(
module math

pub type Vec4 = vec[f32, 4]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src" / "main.stria", R"(
module main

import math as m

fn main() {
    let a = m.Vec4.new(1.0, 2.0, 3.0, 4.0)
    let b = m.Vec4.splat(2.0)
    let c = a + b
    assert(c.w == 6.0f32)
    io.println(vec.sum(c))
}
)"));

        const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
        ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "18\n");

        const auto cPath = guard.path() / "imp_simd.c";
        const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunLayoutsSimdC11(cPath, guard.path(), "18\n", "layout_imp");
    }
}

TEST(LayoutsSimdTest, ReordersDefaultStructFieldsAcrossC11AndNativeBackends)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const char* src = R"(
module reorder_check

@flat @zero_pad @abi_hash
pub struct Compact {
    a: u8,
    b: u64,
    c: u8,
    d: u32,
    e: u8,
}

@flat @repr(C)
pub struct ReprCExact {
    a: u8,
    b: u64,
    c: u8,
    d: u32,
    e: u8,
}

@flat @packed
pub struct PackedExact {
    a: u8,
    b: u64,
    c: u8,
    d: u32,
    e: u8,
}

@flat @zero_pad @align(64)
pub struct AlignedCompact {
    a: u8,
    b: u64,
    c: u8,
    d: u32,
    e: u8,
}

@flat
pub struct SameAlign {
    small: u8,
    big: [u8; 7],
    mid: [u8; 3],
}

@flat
pub struct Tight {
    a: u8,
    b: u32,
    c: u8,
    d: u16,
}

@flat
pub struct NestedOuter {
    lead: u8,
    inner: Compact,
    tail: u16,
}

@flat
pub enum ReorderedPayload {
    Empty,
    Full(u8, Compact),
}

@flat
pub struct Pair[A: Plain, B: Plain] {
    first: A,
    second: B,
}

@flat
pub struct WithUnit {
    u: (),
    big: u64,
    flag: bool,
}

const CONST_COMPACT: Compact = Compact.{
    a: 13u8,
    b: 0x0102030405060708u64,
    c: 29u8,
    d: 0x11223344u32,
    e: 47u8,
}

// Reordered default struct shrinks from 32 bytes to 16 bytes.
static_assert(size_of.[Compact]() == 16usize)
static_assert(align_of.[Compact]() == 8usize)
static_assert(offset_of.[Compact, b]() == 0usize)
static_assert(offset_of.[Compact, d]() == 8usize)
static_assert(offset_of.[Compact, a]() == 12usize)
static_assert(offset_of.[Compact, c]() == 13usize)
static_assert(offset_of.[Compact, e]() == 14usize)

// @repr(C) preserves declaration order and 32-byte size.
static_assert(size_of.[ReprCExact]() == 32usize)
static_assert(align_of.[ReprCExact]() == 8usize)
static_assert(offset_of.[ReprCExact, a]() == 0usize)
static_assert(offset_of.[ReprCExact, b]() == 8usize)
static_assert(offset_of.[ReprCExact, c]() == 16usize)
static_assert(offset_of.[ReprCExact, d]() == 20usize)
static_assert(offset_of.[ReprCExact, e]() == 24usize)

// @packed preserves declaration order with 1-byte alignment and 15-byte size.
static_assert(size_of.[PackedExact]() == 15usize)
static_assert(align_of.[PackedExact]() == 1usize)
static_assert(offset_of.[PackedExact, a]() == 0usize)
static_assert(offset_of.[PackedExact, b]() == 1usize)
static_assert(offset_of.[PackedExact, c]() == 9usize)
static_assert(offset_of.[PackedExact, d]() == 10usize)
static_assert(offset_of.[PackedExact, e]() == 14usize)

// @zero_pad @align(64) raises struct alignment while still reordering fields inside.
static_assert(size_of.[AlignedCompact]() == 64usize)
static_assert(align_of.[AlignedCompact]() == 64usize)
static_assert(offset_of.[AlignedCompact, b]() == 0usize)
static_assert(offset_of.[AlignedCompact, d]() == 8usize)
static_assert(offset_of.[AlignedCompact, a]() == 12usize)
static_assert(offset_of.[AlignedCompact, c]() == 13usize)
static_assert(offset_of.[AlignedCompact, e]() == 14usize)

// Equal alignment fields sort by descending byte size.
static_assert(size_of.[SameAlign]() == 11usize)
static_assert(align_of.[SameAlign]() == 1usize)
static_assert(offset_of.[SameAlign, big]() == 0usize)
static_assert(offset_of.[SameAlign, mid]() == 7usize)
static_assert(offset_of.[SameAlign, small]() == 10usize)

// Reordering eliminates padding so a non-@zero_pad @flat struct becomes BitValid.
static_assert(size_of.[Tight]() == 8usize)
static_assert(align_of.[Tight]() == 4usize)
static_assert(offset_of.[Tight, b]() == 0usize)
static_assert(offset_of.[Tight, d]() == 4usize)
static_assert(offset_of.[Tight, a]() == 6usize)
static_assert(offset_of.[Tight, c]() == 7usize)

// Nested reordered struct places inner (align 8, size 16) first, then tail (align 2), then lead (align 1).
static_assert(size_of.[NestedOuter]() == 24usize)
static_assert(align_of.[NestedOuter]() == 8usize)
static_assert(offset_of.[NestedOuter, inner]() == 0usize)
static_assert(offset_of.[NestedOuter, tail]() == 16usize)
static_assert(offset_of.[NestedOuter, lead]() == 18usize)

// Generic struct reorders per instantiation alignment.
static_assert(size_of.[Pair[u8, u64]]() == 16usize)
static_assert(offset_of.[Pair[u8, u64], second]() == 0usize)
static_assert(offset_of.[Pair[u8, u64], first]() == 8usize)
static_assert(size_of.[Pair[u64, u8]]() == 16usize)
static_assert(offset_of.[Pair[u64, u8], first]() == 0usize)
static_assert(offset_of.[Pair[u64, u8], second]() == 8usize)

// Unit field reorders after aligned fields and keeps declaration tie-break before bool.
static_assert(size_of.[WithUnit]() == 16usize)
static_assert(offset_of.[WithUnit, big]() == 0usize)
static_assert(offset_of.[WithUnit, u]() == 8usize)
static_assert(offset_of.[WithUnit, flag]() == 9usize)

fn next_step(inout log: u64, tag: u64) -> u64 {
    log = (log * 10u64) + tag
    tag
}

fn check_compact(c: Compact) -> u64 {
    u64.from(c.a) + c.b + u64.from(c.c) + u64.from(c.d) + u64.from(c.e)
}

fn main() {
    // Module-level const of a reordered struct.
    let cc = CONST_COMPACT
    assert(cc.a == 13u8)
    assert(cc.b == 0x0102030405060708u64)
    assert(cc.c == 29u8)
    assert(cc.d == 0x11223344u32)
    assert(cc.e == 47u8)

    var log: u64 = 0u64
    var c = Compact.{
        a: u8.trunc(next_step(inout log, 1u64)),
        b: next_step(inout log, 2u64) * 1000u64,
        c: u8.trunc(next_step(inout log, 3u64)),
        d: u32.trunc(next_step(inout log, 4u64) * 100u64),
        e: u8.trunc(next_step(inout log, 5u64)),
    }
    assert(log == 12345u64)
    assert(c.a == 1u8)
    assert(c.b == 2000u64)
    assert(c.c == 3u8)
    assert(c.d == 400u32)
    assert(c.e == 5u8)
    assert(check_compact(c) == 2409u64)

    c.a = 11u8
    c.b = 22000u64
    c.c = 33u8
    c.d = 4400u32
    c.e = 55u8
    assert(check_compact(c) == 26499u64)

    let raw = bitcast.[[u8; 16]](c)
    assert(raw[12] == 11u8)
    assert(raw[13] == 33u8)
    assert(raw[14] == 55u8)
    assert(raw[15] == 0u8)

    // Struct destructuring and match pattern binding on a reordered struct.
    let Compact { a: da, b: db, c: dc, d: dd, e: de } = c
    assert(da == 11u8)
    assert(db == 22000u64)
    assert(dc == 33u8)
    assert(dd == 4400u32)
    assert(de == 55u8)
    let matched = match c {
        Compact { a: 11u8, b: mb, d: md, .. } => mb + u64.from(md),
        _ => 0u64,
    }
    assert(matched == 26400u64)

    // @zero_pad @align(64) combined on a reordered struct.
    let ac = AlignedCompact.{ a: 1u8, b: 0x0807060504030201u64, c: 2u8, d: 0x04030201u32, e: 3u8 }
    let ac_bytes = bitcast.[[u8; 64]](ac)
    assert(ac_bytes[0] == 1u8)
    assert(ac_bytes[8] == 1u8)
    assert(ac_bytes[12] == 1u8)
    assert(ac_bytes[13] == 2u8)
    assert(ac_bytes[14] == 3u8)
    for zi in 15usize..64usize {
        assert(ac_bytes[zi] == 0u8)
    }

    // Equal-alignment secondary descending-size sort key.
    let sa = SameAlign.{
        small: 99u8,
        big: [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8],
        mid: [10u8, 20u8, 30u8],
    }
    let sa_bytes = bitcast.[[u8; 11]](sa)
    assert(sa_bytes[0] == 1u8)
    assert(sa_bytes[6] == 7u8)
    assert(sa_bytes[7] == 10u8)
    assert(sa_bytes[9] == 30u8)
    assert(sa_bytes[10] == 99u8)

    // Padding-free reordered @flat struct satisfies BitValid without @zero_pad.
    let tight = Tight.{ a: 0xAAu8, b: 0x04030201u32, c: 0xBBu8, d: 0x0605u16 }
    let tight_bytes = bitcast.[[u8; 8]](tight)
    assert(tight_bytes[0] == 0x01u8)
    assert(tight_bytes[3] == 0x04u8)
    assert(tight_bytes[4] == 0x05u8)
    assert(tight_bytes[5] == 0x06u8)
    assert(tight_bytes[6] == 0xAAu8)
    assert(tight_bytes[7] == 0xBBu8)

    let rc = ReprCExact.{ a: 7u8, b: 9000u64, c: 8u8, d: 500u32, e: 9u8 }
    assert(rc.a == 7u8)
    assert(rc.b == 9000u64)
    assert(rc.c == 8u8)
    assert(rc.d == 500u32)
    assert(rc.e == 9u8)

    var outer = NestedOuter.{ lead: 4u8, inner: c, tail: 777u16 }
    assert(outer.lead == 4u8)
    assert(outer.inner.b == 22000u64)
    assert(outer.inner.d == 4400u32)
    assert(outer.tail == 777u16)
    outer.inner.c = 99u8
    assert(outer.inner.c == 99u8)

    let ev = ReorderedPayload.Full(6u8, outer.inner)
    let extracted = match ev {
        .Empty => 0u64,
        .Full(k, inner) => u64.from(k) + u64.from(inner.c) + inner.b,
    }
    assert(extracted == 22105u64)

    let p1 = Pair.[u8, u64].{ first: 17u8, second: 9999u64 }
    let p2 = Pair.[u64, u8].{ first: 8888u64, second: 23u8 }
    assert(p1.first == 17u8)
    assert(p1.second == 9999u64)
    assert(p2.first == 8888u64)
    assert(p2.second == 23u8)

    let wu = WithUnit.{ u: (), big: 123456u64, flag: true }
    assert(wu.big == 123456u64)
    assert(wu.flag)

    io.println(size_of.[Compact]())
    io.println(size_of.[ReprCExact]())
    io.println(log)
    io.println(extracted)
    io.println(abi_hash.[Compact]())
}
)";

    // 1. Bootstrap C11 compile + strict GCC/Clang execution and emitted C field order check.
    std::string expectedStdout;
    {
        const auto res = checkLayoutsSimdSource(src);
        ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

        Stria::TypeId compactTid = Stria::kErrorType;
        for (Stria::TypeId tid : res.sema.types.allStructTypes()) {
            if (res.strings.view(res.sema.types.structInfo(tid).name) == "Compact") {
                compactTid = tid;
                break;
            }
        }
        ASSERT_NE(compactTid, Stria::kErrorType);
        const uint64_t expectedHash = res.sema.types.abiHashOf(compactTid, res.strings);
        ASSERT_NE(expectedHash, 0ULL);
        expectedStdout = "16\n32\n12345\n22105\n" + std::to_string(expectedHash) + "\n";

        Stria::DiagSink emitDiags;
        const std::string cSrc = Stria::emitC11(res.ast, res.root, res.strings, res.sema, emitDiags, &res.sources);
        ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(res.sources);

        // Verify emitted C struct declares Compact fields in physical order (b, d, a, c, e).
        const size_t compactDef = cSrc.find("_Compact {");
        ASSERT_NE(compactDef, std::string::npos);
        const size_t compactEnd = cSrc.find("};", compactDef);
        ASSERT_NE(compactEnd, std::string::npos);
        const std::string compactBody = cSrc.substr(compactDef, compactEnd - compactDef);
        const size_t posB = compactBody.find("f_b;");
        const size_t posD = compactBody.find("f_d;");
        const size_t posA = compactBody.find("f_a;");
        const size_t posC = compactBody.find("f_c;");
        const size_t posE = compactBody.find("f_e;");
        ASSERT_NE(posB, std::string::npos);
        ASSERT_NE(posD, std::string::npos);
        ASSERT_NE(posA, std::string::npos);
        ASSERT_NE(posC, std::string::npos);
        ASSERT_NE(posE, std::string::npos);
        EXPECT_LT(posB, posD);
        EXPECT_LT(posD, posA);
        EXPECT_LT(posA, posC);
        EXPECT_LT(posC, posE);

        // Verify ReprCExact preserves declaration order (a, b, c, d, e).
        const size_t reprDef = cSrc.find("_ReprCExact {");
        ASSERT_NE(reprDef, std::string::npos);
        const size_t reprEnd = cSrc.find("};", reprDef);
        ASSERT_NE(reprEnd, std::string::npos);
        const std::string reprBody = cSrc.substr(reprDef, reprEnd - reprDef);
        const size_t rPosA = reprBody.find("f_a;");
        const size_t rPosB = reprBody.find("f_b;");
        const size_t rPosC = reprBody.find("f_c;");
        const size_t rPosD = reprBody.find("f_d;");
        const size_t rPosE = reprBody.find("f_e;");
        ASSERT_NE(rPosA, std::string::npos);
        ASSERT_NE(rPosB, std::string::npos);
        ASSERT_NE(rPosC, std::string::npos);
        ASSERT_NE(rPosD, std::string::npos);
        ASSERT_NE(rPosE, std::string::npos);
        EXPECT_LT(rPosA, rPosB);
        EXPECT_LT(rPosB, rPosC);
        EXPECT_LT(rPosC, rPosD);
        EXPECT_LT(rPosD, rPosE);

        const auto dir = StriaTest::makeUniqueTempDir("stria_reorder_c11");
        ASSERT_FALSE(dir.empty());
        const StriaTest::TempDirGuard guard(dir);
        const auto cPath = guard.path() / "reorder.c";
        ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));
        compileAndRunLayoutsSimdC11(cPath, guard.path(), expectedStdout, "reorder_cc");

        // 2. Verify `stria query layout --json` reports physical order and sizes accurately.
        const auto srcPath = guard.path() / "reorder.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));
        const ProcResult qRes = runCommand({STRIA_BIN_PATH, "query", "layout", srcPath.string(), "Compact", "--json"});
        ASSERT_EQ(qRes.exitCode, 0) << qRes.stderrText << qRes.stdoutText;
        EXPECT_TRUE(qRes.stderrText.empty()) << qRes.stderrText;
        EXPECT_NE(qRes.stdoutText.find("\"size\":16"), std::string::npos) << qRes.stdoutText;
        EXPECT_NE(qRes.stdoutText.find("\"align\":8"), std::string::npos) << qRes.stdoutText;
        const size_t qPosB = qRes.stdoutText.find("\"name\":\"b\"");
        const size_t qPosD = qRes.stdoutText.find("\"name\":\"d\"");
        const size_t qPosA = qRes.stdoutText.find("\"name\":\"a\"");
        const size_t qPosC = qRes.stdoutText.find("\"name\":\"c\"");
        const size_t qPosE = qRes.stdoutText.find("\"name\":\"e\"");
        ASSERT_NE(qPosB, std::string::npos);
        ASSERT_NE(qPosD, std::string::npos);
        ASSERT_NE(qPosA, std::string::npos);
        ASSERT_NE(qPosC, std::string::npos);
        ASSERT_NE(qPosE, std::string::npos);
        EXPECT_LT(qPosB, qPosD);
        EXPECT_LT(qPosD, qPosA);
        EXPECT_LT(qPosA, qPosC);
        EXPECT_LT(qPosC, qPosE);
    }

    // 3. Wasm32 reordered struct layout emission and execution parity.
    const char* wasmSrc = R"(
module reorder_wasm

@flat
pub struct Compact {
    a: u8,
    b: u64,
    c: u8,
    d: u32,
    e: u8,
}

@flat @repr(C)
pub struct ReprCExact {
    a: u8,
    b: u64,
    c: u8,
    d: u32,
    e: u8,
}

@flat
pub struct SameAlign {
    small: u8,
    big: [u8; 7],
    mid: [u8; 3],
}

pub fn check_wasm_reorder() -> i32 {
    var c = Compact.{ a: 11u8, b: 22000u64, c: 33u8, d: 4400u32, e: 55u8 }
    c.c = 44u8
    let rc = ReprCExact.{ a: 1u8, b: 200u64, c: 2u8, d: 30u32, e: 3u8 }
    let sa = SameAlign.{
        small: 9u8,
        big: [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8],
        mid: [10u8, 20u8, 30u8],
    }
    let total = u64.from(c.a) + c.b + u64.from(c.c) + u64.from(c.d) + u64.from(c.e) +
        u64.from(rc.a) + rc.b + u64.from(rc.c) + u64.from(rc.d) + u64.from(rc.e) +
        u64.from(sa.small) + u64.from(sa.big[6]) + u64.from(sa.mid[2])
    i32.trunc(total)
}

pub fn main() -> i32 {
    check_wasm_reorder()
}
)";
    {
        const auto dir = StriaTest::makeUniqueTempDir("stria_reorder_wasm");
        ASSERT_FALSE(dir.empty());
        const StriaTest::TempDirGuard guard(dir);
        const auto wasmSrcPath = guard.path() / "reorder_wasm.stria";
        const auto bootWasmPath = guard.path() / "boot.wasm";
        ASSERT_TRUE(StriaTest::writeTextFile(wasmSrcPath, wasmSrc));

        const ProcResult bootBuild =
            runCommand({STRIA_BIN_PATH, "build", wasmSrcPath.string(), "--target=wasm32", "-o", bootWasmPath.string()});
        ASSERT_EQ(bootBuild.exitCode, 0) << bootBuild.stderrText << bootBuild.stdoutText;
        EXPECT_TRUE(bootBuild.stderrText.empty()) << bootBuild.stderrText;

        if (StriaTest::hasExecutableInPath("node")) {
            const auto jsPath = guard.path() / "check_wasm.mjs";
            ASSERT_TRUE(StriaTest::writeTextFile(jsPath, R"(
import fs from 'node:fs';
const bytes = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(bytes)) { process.exit(2); }
const { instance } = await WebAssembly.instantiate(bytes, {});
const got = instance.exports.main();
if (got !== 26792) {
    console.error('got=' + got);
    process.exit(3);
}
)"));
            const ProcResult nodeRes = runCommand({"node", jsPath.string(), bootWasmPath.string()});
            ASSERT_EQ(nodeRes.exitCode, 0) << nodeRes.stderrText << nodeRes.stdoutText;
        }
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    // 4. Self-hosted compiler parity: emit-c, wasm32, and native x86-64.
    {
        const auto selfHostNative = StriaTest::ensureSelfHostNative();
        ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();

        const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHostNative->stdDir.string());
        const auto dir = StriaTest::makeUniqueTempDir("stria_reorder_selfhost");
        ASSERT_FALSE(dir.empty());
        const StriaTest::TempDirGuard guard(dir);

        // The native backend does not support @packed structs. Test all non-packed cases end-to-end.
        const char* nativeSrc = R"(
module reorder_native

@flat @zero_pad @abi_hash
pub struct Compact {
    a: u8,
    b: u64,
    c: u8,
    d: u32,
    e: u8,
}

@flat @repr(C)
pub struct ReprCExact {
    a: u8,
    b: u64,
    c: u8,
    d: u32,
    e: u8,
}

@flat @zero_pad @align(64)
pub struct AlignedCompact {
    a: u8,
    b: u64,
    c: u8,
    d: u32,
    e: u8,
}

@flat
pub struct SameAlign {
    small: u8,
    big: [u8; 7],
    mid: [u8; 3],
}

@flat
pub struct Tight {
    a: u8,
    b: u32,
    c: u8,
    d: u16,
}

@flat
pub struct NestedOuter {
    lead: u8,
    inner: Compact,
    tail: u16,
}

@flat
pub enum ReorderedPayload {
    Empty,
    Full(u8, Compact),
}

@flat
pub struct Pair[A: Plain, B: Plain] {
    first: A,
    second: B,
}

@flat
pub struct WithUnit {
    u: (),
    big: u64,
    flag: bool,
}

const CONST_COMPACT: Compact = Compact.{
    a: 13u8,
    b: 0x0102030405060708u64,
    c: 29u8,
    d: 0x11223344u32,
    e: 47u8,
}

static_assert(size_of.[Compact]() == 16usize)
static_assert(offset_of.[Compact, b]() == 0usize)
static_assert(offset_of.[Compact, d]() == 8usize)
static_assert(offset_of.[Compact, a]() == 12usize)
static_assert(offset_of.[Compact, c]() == 13usize)
static_assert(offset_of.[Compact, e]() == 14usize)

static_assert(size_of.[ReprCExact]() == 32usize)
static_assert(offset_of.[ReprCExact, a]() == 0usize)
static_assert(offset_of.[ReprCExact, b]() == 8usize)
static_assert(offset_of.[ReprCExact, c]() == 16usize)
static_assert(offset_of.[ReprCExact, d]() == 20usize)
static_assert(offset_of.[ReprCExact, e]() == 24usize)

static_assert(size_of.[AlignedCompact]() == 64usize)
static_assert(align_of.[AlignedCompact]() == 64usize)
static_assert(offset_of.[AlignedCompact, b]() == 0usize)
static_assert(offset_of.[AlignedCompact, a]() == 12usize)

static_assert(size_of.[SameAlign]() == 11usize)
static_assert(offset_of.[SameAlign, big]() == 0usize)
static_assert(offset_of.[SameAlign, mid]() == 7usize)
static_assert(offset_of.[SameAlign, small]() == 10usize)

static_assert(size_of.[Tight]() == 8usize)
static_assert(offset_of.[Tight, b]() == 0usize)
static_assert(offset_of.[Tight, d]() == 4usize)
static_assert(offset_of.[Tight, a]() == 6usize)
static_assert(offset_of.[Tight, c]() == 7usize)

static_assert(size_of.[NestedOuter]() == 24usize)
static_assert(offset_of.[NestedOuter, inner]() == 0usize)
static_assert(offset_of.[NestedOuter, tail]() == 16usize)
static_assert(offset_of.[NestedOuter, lead]() == 18usize)

static_assert(offset_of.[Pair[u8, u64], second]() == 0usize)
static_assert(offset_of.[Pair[u8, u64], first]() == 8usize)
static_assert(offset_of.[Pair[u64, u8], first]() == 0usize)
static_assert(offset_of.[Pair[u64, u8], second]() == 8usize)

static_assert(offset_of.[WithUnit, big]() == 0usize)
static_assert(offset_of.[WithUnit, u]() == 8usize)
static_assert(offset_of.[WithUnit, flag]() == 9usize)

fn next_step(inout log: u64, tag: u64) -> u64 {
    log = (log * 10u64) + tag
    tag
}

fn check_compact(c: Compact) -> u64 {
    u64.from(c.a) + c.b + u64.from(c.c) + u64.from(c.d) + u64.from(c.e)
}

fn main() {
    // Module-level const of a reordered struct exercises serialize_const_bytes in native codegen.
    let cc = CONST_COMPACT
    assert(cc.a == 13u8)
    assert(cc.b == 0x0102030405060708u64)
    assert(cc.c == 29u8)
    assert(cc.d == 0x11223344u32)
    assert(cc.e == 47u8)

    var log: u64 = 0u64
    var c = Compact.{
        a: u8.trunc(next_step(inout log, 1u64)),
        b: next_step(inout log, 2u64) * 1000u64,
        c: u8.trunc(next_step(inout log, 3u64)),
        d: u32.trunc(next_step(inout log, 4u64) * 100u64),
        e: u8.trunc(next_step(inout log, 5u64)),
    }
    assert(log == 12345u64)
    assert(check_compact(c) == 2409u64)

    c.a = 11u8
    c.b = 22000u64
    c.c = 33u8
    c.d = 4400u32
    c.e = 55u8
    assert(check_compact(c) == 26499u64)

    let Compact { a: da, b: db, c: dc, d: dd, e: de } = c
    assert(da == 11u8)
    assert(db == 22000u64)
    assert(dc == 33u8)
    assert(dd == 4400u32)
    assert(de == 55u8)
    let matched = match c {
        Compact { a: 11u8, b: mb, d: md, .. } => mb + u64.from(md),
        _ => 0u64,
    }
    assert(matched == 26400u64)

    let ac = AlignedCompact.{ a: 1u8, b: 0x0807060504030201u64, c: 2u8, d: 0x04030201u32, e: 3u8 }
    let ac_bytes = bitcast.[[u8; 64]](ac)
    assert(ac_bytes[0] == 1u8)
    assert(ac_bytes[8] == 1u8)
    assert(ac_bytes[12] == 1u8)
    assert(ac_bytes[13] == 2u8)
    assert(ac_bytes[14] == 3u8)
    for zi in 15usize..64usize {
        assert(ac_bytes[zi] == 0u8)
    }

    let sa = SameAlign.{
        small: 99u8,
        big: [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8],
        mid: [10u8, 20u8, 30u8],
    }
    let sa_bytes = bitcast.[[u8; 11]](sa)
    assert(sa_bytes[0] == 1u8)
    assert(sa_bytes[6] == 7u8)
    assert(sa_bytes[7] == 10u8)
    assert(sa_bytes[9] == 30u8)
    assert(sa_bytes[10] == 99u8)

    let tight = Tight.{ a: 0xAAu8, b: 0x04030201u32, c: 0xBBu8, d: 0x0605u16 }
    let tight_bytes = bitcast.[[u8; 8]](tight)
    assert(tight_bytes[0] == 0x01u8)
    assert(tight_bytes[3] == 0x04u8)
    assert(tight_bytes[4] == 0x05u8)
    assert(tight_bytes[5] == 0x06u8)
    assert(tight_bytes[6] == 0xAAu8)
    assert(tight_bytes[7] == 0xBBu8)

    let rc = ReprCExact.{ a: 7u8, b: 9000u64, c: 8u8, d: 500u32, e: 9u8 }
    assert(rc.a == 7u8)
    assert(rc.b == 9000u64)
    assert(rc.c == 8u8)
    assert(rc.d == 500u32)
    assert(rc.e == 9u8)

    var outer = NestedOuter.{ lead: 4u8, inner: c, tail: 777u16 }
    outer.inner.c = 99u8
    let ev = ReorderedPayload.Full(6u8, outer.inner)
    let extracted = match ev {
        .Empty => 0u64,
        .Full(k, inner) => u64.from(k) + u64.from(inner.c) + inner.b,
    }
    assert(extracted == 22105u64)

    let p1 = Pair.[u8, u64].{ first: 17u8, second: 9999u64 }
    let p2 = Pair.[u64, u8].{ first: 8888u64, second: 23u8 }
    assert(p1.first == 17u8)
    assert(p1.second == 9999u64)
    assert(p2.first == 8888u64)
    assert(p2.second == 23u8)

    let wu = WithUnit.{ u: (), big: 123456u64, flag: true }
    assert(wu.big == 123456u64)
    assert(wu.flag)

    io.println(size_of.[Compact]())
    io.println(size_of.[ReprCExact]())
    io.println(log)
    io.println(extracted)
    io.println(abi_hash.[Compact]())
}
)";
        const auto fullPath = guard.path() / "full.stria";
        const auto nativePath = guard.path() / "native.stria";
        const auto wasmSrcPath = guard.path() / "reorder_wasm.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(fullPath, src));
        ASSERT_TRUE(StriaTest::writeTextFile(nativePath, nativeSrc));
        ASSERT_TRUE(StriaTest::writeTextFile(wasmSrcPath, wasmSrc));

        // Self-hosted C11 emission + strict GCC/Clang compile + run (including exact abi_hash parity).
        const auto gen2C = guard.path() / "gen2.c";
        const ProcResult gen2Emit =
            runCommand({selfHostNative->native.string(), "emit-c", fullPath.string(), "-o", gen2C.string()});
        ASSERT_EQ(gen2Emit.exitCode, 0) << gen2Emit.stderrText;
        EXPECT_TRUE(gen2Emit.stderrText.empty()) << gen2Emit.stderrText;
        compileAndRunLayoutsSimdC11(gen2C, guard.path(), expectedStdout, "reorder_gen2");

        // Self-hosted Wasm32 emission + Node V8 validation/execution.
        const auto gen2Wasm = guard.path() / "gen2.wasm";
        const ProcResult gen2WasmBuild = runCommand({selfHostNative->native.string(), "build-native",
                                                     wasmSrcPath.string(), "--target=wasm32", "-o", gen2Wasm.string()});
        ASSERT_EQ(gen2WasmBuild.exitCode, 0) << gen2WasmBuild.stderrText << gen2WasmBuild.stdoutText;
        EXPECT_TRUE(gen2WasmBuild.stderrText.empty()) << gen2WasmBuild.stderrText;
        if (StriaTest::hasExecutableInPath("node")) {
            const auto jsPath = guard.path() / "check_gen2_wasm.mjs";
            ASSERT_TRUE(StriaTest::writeTextFile(jsPath, R"(
import fs from 'node:fs';
const bytes = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(bytes)) { process.exit(2); }
const { instance } = await WebAssembly.instantiate(bytes, {});
const got = instance.exports.main();
if (got !== 26792) {
    console.error('got=' + got);
    process.exit(3);
}
)"));
            const ProcResult nodeRes = runCommand({"node", jsPath.string(), gen2Wasm.string()});
            ASSERT_EQ(nodeRes.exitCode, 0) << nodeRes.stderrText << nodeRes.stdoutText;
        }

        // Self-hosted native x86-64 compile + run (including const struct rodata + exact abi_hash parity).
        const auto nativeBin = guard.path() / "reorder_native";
        const ProcResult natBuild = runCommand({selfHostNative->native.string(), "build", "--backend=native",
                                                nativePath.string(), "-o", nativeBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText << natBuild.stdoutText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;
        const ProcResult natRun = runCommand({nativeBin.string()});
        ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
        EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
        EXPECT_EQ(natRun.stdoutText, expectedStdout);
    }
#endif
}

TEST(LayoutsSimdTest, Wasm32SimdShiftsRotatesAndShuffleParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_simd_shift_shuf_wasm");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto wasmSrcPath = guard.path() / "simd_shift_shuf_wasm.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(wasmSrcPath, R"(
module simd_shift_shuf_wasm

pub fn check_wasm_simd(rt0: u32) -> i32 {
    let v8 = u8x16.new(0x01u8, 0x81u8, 0xA5u8, 0xF0u8, 0x12u8, 0x34u8, 0x56u8, 0x78u8,
                       0x9Au8, 0xBCu8, 0xDEu8, 0xFFu8, 0x00u8, 0x0Fu8, 0x55u8, 0xAAu8)
    if vec.shl(v8, 0u32 +% rt0)[1] != 0x81u8 { return 1 }
    if (vec.shl(v8, 3u32 +% rt0)[0] != 0x08u8) or (vec.shl(v8, 3u32 +% rt0)[1] != 0x08u8) { return 2 }
    if vec.shl(v8, 11u32 +% rt0)[0] != 0x08u8 { return 3 }
    if vec.shr(v8, 4u32 +% rt0)[3] != 0x0Fu8 { return 4 }
    if (vec.rotl(v8, 3u32 +% rt0)[1] != 0x0Cu8) or (vec.rotl(v8, 11u32 +% rt0)[1] != 0x0Cu8) { return 5 }
    if (vec.rotr(v8, 3u32 +% rt0)[0] != 0x20u8) or (vec.rotr(v8, 0u32 +% rt0)[2] != 0xA5u8) { return 6 }

    let si8 = i8x16.new(-64i8, 64i8, -128i8, -1i8, -2i8, 2i8, 0i8, 127i8,
                        -32i8, 32i8, -16i8, 16i8, -8i8, 8i8, -4i8, 4i8)
    if (vec.shr(si8, 2u32 +% rt0)[0] != -16i8) or (vec.shr(si8, 2u32 +% rt0)[1] != 16i8) { return 7 }
    if (vec.shr(si8, 10u32 +% rt0)[0] != -16i8) or (vec.shr(si8, 7u32 +% rt0)[2] != -1i8) { return 8 }

    let v16 = u16x8.new(0x8001u16, 0x1234u16, 0x0001u16, 0xABCDu16, 0u16, 0u16, 0u16, 0u16)
    if (vec.rotl(v16, 4u32 +% rt0)[0] != 0x0018u16) or (vec.rotl(v16, 20u32 +% rt0)[1] != 0x2341u16) { return 9 }
    if (vec.rotr(v16, 4u32 +% rt0)[2] != 0x1000u16) or (vec.rotr(v16, 4u32 +% rt0)[3] != 0xDABCu16) { return 10 }
    let si16 = i16x8.splat(-256i16)
    if vec.shr(si16, 3u32 +% rt0)[0] != -32i16 { return 11 }

    let v32 = u32x4.new(0x8000_0001u32, 0x1234_5678u32, 0xDEAD_BEEFu32, 0x0000_0001u32)
    if (vec.shl(v32, 36u32 +% rt0)[3] != 0x0000_0010u32) or (vec.rotl(v32, 4u32 +% rt0)[0] != 0x0000_0018u32) { return 12 }
    if (vec.rotr(v32, 4u32 +% rt0)[1] != 0x8123_4567u32) or (vec.rotl(v32, 0u32 +% rt0)[2] != 0xDEAD_BEEFu32) { return 13 }
    let si32 = i32x4.new(-1024i32, 1024i32, -1i32, -2147483647i32 - 1i32)
    if (vec.shr(si32, 4u32 +% rt0)[0] != -64i32) or (vec.shr(si32, 31u32 +% rt0)[3] != -1i32) { return 14 }

    let v64 = vec.[u64, 2].new(0x8000_0000_0000_0001u64, 0x0123_4567_89AB_CDEFu64)
    if (vec.rotl(v64, 8u32 +% rt0)[0] != 0x0000_0000_0000_0180u64) or (vec.rotr(v64, 72u32 +% rt0)[1] != 0xEF01_2345_6789_ABCDu64) { return 15 }
    let si64 = vec.[i64, 2].new(-1024i64, 1024i64)
    if vec.shr(si64, 3u32 +% rt0)[0] != -128i64 { return 16 }

    let tbl = u8x16.new(11u8, 22u8, 33u8, 44u8, 55u8, 66u8, 77u8, 88u8,
                        99u8, 110u8, 121u8, 132u8, 143u8, 154u8, 165u8, 176u8)
    let idx = u8x16.new(15u8, 0u8, 7u8, 16u8, 17u8, 31u8, 64u8, 127u8,
                        128u8, 129u8, 200u8, 255u8, 1u8, 2u8, 14u8, 13u8)
    let sh = vec.shuffle(tbl, idx)
    if (sh[0] != 176u8) or (sh[1] != 11u8) or (sh[2] != 88u8) or (sh[12] != 22u8) or (sh[15] != 154u8) { return 17 }
    if (sh[3] != 0u8) or (sh[4] != 0u8) or (sh[5] != 0u8) or (sh[6] != 0u8) or (sh[7] != 0u8) { return 18 }
    if (sh[8] != 0u8) or (sh[9] != 0u8) or (sh[10] != 0u8) or (sh[11] != 0u8) { return 19 }

    let stbl = i8x16.new(-10i8, -20i8, -30i8, -40i8, 1i8, 2i8, 3i8, 4i8,
                         5i8, 6i8, 7i8, 8i8, 9i8, 10i8, 11i8, -128i8)
    let ssh = vec.shuffle(stbl, idx)
    if (ssh[0] != -128i8) or (ssh[1] != -10i8) or (ssh[3] != 0i8) or (ssh[7] != 0i8) or (ssh[8] != 0i8) or (ssh[11] != 0i8) { return 20 }
    42
}

pub fn main() -> i32 {
    check_wasm_simd(0u32)
}
)"));

    const auto readBin = [](const std::filesystem::path& p) -> std::string {
        std::ifstream in(p, std::ios::binary);
        std::ostringstream ss;
        ss << in.rdbuf();
        return ss.str();
    };

    const auto bootWasmPath = guard.path() / "boot.wasm";
    const ProcResult bootBuild =
        runCommand({STRIA_BIN_PATH, "build", wasmSrcPath.string(), "--target=wasm32", "-o", bootWasmPath.string()});
    ASSERT_EQ(bootBuild.exitCode, 0) << bootBuild.stderrText << bootBuild.stdoutText;
    EXPECT_TRUE(bootBuild.stderrText.empty()) << bootBuild.stderrText;
    const std::string bootBytes = readBin(bootWasmPath);
    ASSERT_FALSE(bootBytes.empty());

    const auto jsPath = guard.path() / "check_simd_wasm.mjs";
    ASSERT_TRUE(StriaTest::writeTextFile(jsPath, R"(
import fs from 'node:fs';
const bytes = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(bytes)) { process.exit(2); }
const { instance } = await WebAssembly.instantiate(bytes, {});
const gotMain = instance.exports.main();
const gotFn = instance.exports.check_wasm_simd(0);
if (gotMain !== 42 || gotFn !== 42) {
    console.error('gotMain=' + gotMain + ' gotFn=' + gotFn);
    process.exit(3);
}
)"));

    if (StriaTest::hasExecutableInPath("node")) {
        const ProcResult nodeRes = runCommand({"node", jsPath.string(), bootWasmPath.string()});
        ASSERT_EQ(nodeRes.exitCode, 0) << nodeRes.stderrText << nodeRes.stdoutText;
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHostNative = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHostNative->stdDir.string());

    const auto gen2WasmPath = guard.path() / "gen2.wasm";
    const ProcResult gen2Build = runCommand({selfHostNative->native.string(), "build-native", wasmSrcPath.string(),
                                             "--target=wasm32", "-o", gen2WasmPath.string()});
    ASSERT_EQ(gen2Build.exitCode, 0) << gen2Build.stderrText << gen2Build.stdoutText;
    EXPECT_TRUE(gen2Build.stderrText.empty()) << gen2Build.stderrText;

    const std::string gen2Bytes = readBin(gen2WasmPath);
    EXPECT_EQ(gen2Bytes, bootBytes) << "bootstrap and self-hosted wasm32 outputs diverged";

    if (StriaTest::hasExecutableInPath("node")) {
        const ProcResult nodeRes = runCommand({"node", jsPath.string(), gen2WasmPath.string()});
        ASSERT_EQ(nodeRes.exitCode, 0) << nodeRes.stderrText << nodeRes.stdoutText;
    }
#endif
}

} // namespace
