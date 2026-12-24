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
static_assert(offset_of.[GenPadded[u32], val]() == 4usize)
static_assert(size_of.[GenPadded[u64]]() == 16usize)
static_assert(offset_of.[GenPadded[u64], val]() == 8usize)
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
    assert(bytes[0] == 1u8)
    assert(bytes[1] == 0u8)
    assert(bytes[2] == 0u8)
    assert(bytes[3] == 0u8)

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

} // namespace
