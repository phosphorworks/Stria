// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace {

using StriaTest::ProcResult;
using StriaTest::runCommand;

struct CheckOutput
{
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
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

CheckOutput checkGenericsSource(std::string_view src)
{
    CheckOutput out;
    const Stria::FileId fid = out.sources.addFile("test.stria", std::string(src));
    const auto toks = Stria::lexFile(fid, out.sources, out.strings, out.diags);
    const Stria::NodeId root = Stria::parseFile(toks, out.sources, out.strings, out.ast, out.diags);
    if (!out.diags.hasErrors()) {
        out.sema = Stria::checkModule(out.ast, root, out.strings, out.diags);
    }
    return out;
}

bool hasExecutableInPath(std::string_view exe)
{
    if (exe.empty()) {
        return false;
    }
    if (exe.find('/') != std::string_view::npos) {
        return ::access(std::string(exe).c_str(), X_OK) == 0;
    }
    const char* pathEnv = std::getenv("PATH");
    if (pathEnv == nullptr) {
        return false;
    }
    std::stringstream ss(pathEnv);
    std::string dir;
    while (std::getline(ss, dir, ':')) {
        if (dir.empty()) {
            continue;
        }
        const auto candidate = std::filesystem::path(dir) / std::string(exe);
        if (::access(candidate.c_str(), X_OK) == 0) {
            return true;
        }
    }
    return false;
}

TEST(GenericsTest, RunsGenericsExampleEndToEndAndPassesStrictGccAndClangC11)
{
    const auto exPath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "generics.stria";

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", exPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "25\n7\n4\n");

    const auto dir = StriaTest::makeUniqueTempDir("stria_gen_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto cPath = guard.path() / "generics.c";

    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", exPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;

    std::vector<std::string> compilers;
    if (hasExecutableInPath("gcc")) {
        compilers.emplace_back("gcc");
    }
    if (hasExecutableInPath("clang")) {
        compilers.emplace_back("clang");
    }
    if (compilers.empty()) {
        if (const char* ccEnv = std::getenv("CC"); ccEnv != nullptr && hasExecutableInPath(ccEnv)) {
            compilers.emplace_back(ccEnv);
        } else if (hasExecutableInPath("cc")) {
            compilers.emplace_back("cc");
        }
    }
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = guard.path() / ("gen_cc_" + std::to_string(i));
        const ProcResult ccRes = runCommand({
            compilers[i],
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-O1",
            cPath.string(),
            "-o",
            outBin.string(),
            "-lm",
        });
        ASSERT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        const ProcResult ccRun = runCommand({outBin.string()});
        ASSERT_EQ(ccRun.exitCode, 0) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_EQ(ccRun.stdoutText, "25\n7\n4\n");
    }
}

TEST(GenericsTest, SupportsCrossModuleGenericsAndInference)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_gen_mod");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(
        StriaTest::writeTextFile(guard.path() / "stria.toml", "[package]\nname = \"genmod\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/box.stria", R"(
module box

pub struct Box[T] {
    value: T,
}

pub enum Either[L, R] {
    Left(L),
    Right(R),
}

pub fn wrap[T](v: T) -> Box[T] {
    Box.[T].{ value: v }
}

pub fn unwrap[T](b: Box[T]) -> T {
    b.value
}
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
import box

fn main() {
    let b = box.wrap(123)
    let v = box.unwrap(b)
    let e = box.Either.[i32, bool].Left(v)
    let out = match e {
        box.Either.Left(x) => x + 7,
        box.Either.Right(_) => 0,
    }
    io.println(out)
}
)"));

    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(r.exitCode, 0) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "130\n");
}

TEST(GenericsTest, EnforcesStructuralBoundsAndDefaultAffineBound)
{
    // Non-Plain table fails T: Plain
    {
        const auto out = checkGenericsSource(R"(
module m
table Items { v: i32 }
fn dup[T: Plain](x: T) -> (T, T) { (x, x) }
fn main() {
    var t = Items.new(2usize)
    let _ = dup(move t)
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_BOUND_VIOLATION")) << out.diags.renderHuman(out.sources);
    }

    // View type (`str`) fails default Affine bound
    {
        const auto out = checkGenericsSource(R"(
module m
struct Box[T] { v: T }
fn main() {
    let _ = Box.[str].{ v: "hi" }
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_BOUND_VIOLATION")) << out.diags.renderHuman(out.sources);
    }

    // Enum containing a view payload fails default Affine bound
    {
        const auto out = checkGenericsSource(R"(
module m
enum Msg { Text(str), Empty }
struct Box[T] { v: T }
fn main() {
    let _ = Box.[Msg].{ v: Msg.Empty }
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_BOUND_VIOLATION")) << out.diags.renderHuman(out.sources);
    }

    // Fixed-size array of a linear struct fails default Affine bound
    {
        const auto out = checkGenericsSource(R"(
module m
linear struct Handle { fd: i32 }
struct Box[T] { v: T }
fn main() {
    let _: Box[[Handle; 2]] = Box.[[Handle; 2]].{ v: [Handle.{ fd: 1 }, Handle.{ fd: 2 }] }
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_BOUND_VIOLATION")) << out.diags.renderHuman(out.sources);
    }

    // Padded @flat struct fails T: BitValid (u8 + 3 bytes padding + u32)
    {
        const auto out = checkGenericsSource(R"(
module m
@flat
struct Padded { a: u8, b: u32 }
fn check_bits[T: BitValid](x: T) -> usize {
    let _ = x
    size_of.[T]()
}
fn main() {
    let p = Padded.{ a: 1u8, b: 2u32 }
    let _ = check_bits(p)
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_BOUND_VIOLATION")) << out.diags.renderHuman(out.sources);
    }

    // bool fails T: BitValid but passes T: ZeroValid
    {
        const auto bad = checkGenericsSource(R"(
module m
fn f[T: BitValid](x: T) -> T { x }
fn main() { let _ = f(true) }
)");
        EXPECT_TRUE(bad.hasCode("E_SEMA_BOUND_VIOLATION")) << bad.diags.renderHuman(bad.sources);

        const auto good = checkGenericsSource(R"(
module m
fn f[T: ZeroValid](x: T) -> T { x }
fn main() { let _ = f(true) }
)");
        EXPECT_FALSE(good.diags.hasErrors()) << good.diags.renderHuman(good.sources);
    }
}

TEST(GenericsTest, EnforcesZeroValidOnStructLitZeroed)
{
    // Closed enum is not ZeroValid
    {
        const auto out = checkGenericsSource(R"(
module m
enum State { Idle, Active }
struct S { x: i32, st: State }
fn main() {
    let _ = S.{ x: 1, ..zeroed }
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_NOT_ZERO_VALID")) << out.diags.renderHuman(out.sources);
    }

    // Table is not ZeroValid
    {
        const auto out = checkGenericsSource(R"(
module m
table Items { v: i32 }
struct S { x: i32, items: Items }
fn main() {
    let _ = S.{ x: 1, ..zeroed }
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_NOT_ZERO_VALID")) << out.diags.renderHuman(out.sources);
    }

    // str (view) is not ZeroValid
    {
        const auto out = checkGenericsSource(R"(
module m
struct S { x: i32, name: str }
fn main() {
    let _ = S.{ x: 1, ..zeroed }
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_NOT_ZERO_VALID")) << out.diags.renderHuman(out.sources);
    }

    // Explicit initialization of a non-ZeroValid field while zeroing ZeroValid fields succeeds.
    {
        const auto out = checkGenericsSource(R"(
module m
enum State { Idle, Active }
struct S { x: i32, ok: bool, opt: Option[i32], st: State }
fn main() {
    let s = S.{ st: State.Idle, ..zeroed }
    assert(s.x == 0)
    assert(!s.ok)
}
)");
        EXPECT_FALSE(out.diags.hasErrors()) << out.diags.renderHuman(out.sources);
    }
}

TEST(GenericsTest, EnforcesDistinctNominalSafetyAndAffineDistinctDrops)
{
    // Distinct types are incompatible with sibling distinct types and their underlying type.
    {
        const auto siblingMismatch = checkGenericsSource(R"(
module m
type OutputId = distinct u32
type WindowId = distinct u32
fn take_out(id: OutputId) -> u32 { OutputId.raw(id) }
fn main() {
    let w = WindowId.new(1u32)
    let _ = take_out(w)
}
)");
        EXPECT_TRUE(siblingMismatch.hasCode("E_SEMA_TYPE_MISMATCH"))
            << siblingMismatch.diags.renderHuman(siblingMismatch.sources);

        const auto rawToDistinct = checkGenericsSource(R"(
module m
type OutputId = distinct u32
fn take_out(id: OutputId) -> u32 { OutputId.raw(id) }
fn main() {
    let _ = take_out(7u32)
}
)");
        EXPECT_TRUE(rawToDistinct.hasCode("E_SEMA_TYPE_MISMATCH"))
            << rawToDistinct.diags.renderHuman(rawToDistinct.sources);

        const auto distinctToRaw = checkGenericsSource(R"(
module m
type OutputId = distinct u32
fn take_u32(v: u32) -> u32 { v }
fn main() {
    let o = OutputId.new(7u32)
    let _ = take_u32(o)
}
)");
        EXPECT_TRUE(distinctToRaw.hasCode("E_SEMA_TYPE_MISMATCH"))
            << distinctToRaw.diags.renderHuman(distinctToRaw.sources);
    }

    // Distinct wrapping an affine Table moves, unwraps, and drops directly at scope exit without leaks.
    const auto dir = StriaTest::makeUniqueTempDir("stria_distinct_drop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "distinct_tbl.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"(
module distinct_tbl

table Rows {
    v: i32,
}

type OwnedRows = distinct Rows

type Wrap[T] = distinct T

fn unbox[T](w: Wrap[T]) -> T {
    Wrap.[T].raw(w)
}

fn main() {
    var r = Rows.new(2usize)
    let _ = Table.push(inout r, Rows.{ v: 55 })
    let wrapped = OwnedRows.new(move r)
    let unwrapped = OwnedRows.raw(move wrapped)
    io.println(unwrapped.col.v[0])

    var r2 = Rows.new(4usize)
    let _ = Table.push(inout r2, Rows.{ v: 99 })
    let dropped_wrapped = OwnedRows.new(move r2)
    let _ = dropped_wrapped

    let w = Wrap.[i32].new(12)
    io.println(unbox(w))
}
)"));

    const ProcResult res = runCommand({STRIA_BIN_PATH, "run", srcPath.string()});
    ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    EXPECT_EQ(res.stdoutText, "55\n12\n");
}

TEST(GenericsTest, VerifiesAllTwelveEndianTypesAndBitcastChecks)
{
    const auto dir = StriaTest::makeUniqueTempDir("stria_endian");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "endian.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"(
module endian

struct Padded {
    a: u8,
    b: u32,
}

fn main() {
    let u16l = u16_le.from(0x1234u16)
    let u16b = u16_be.from(0x1234u16)
    let u32l = u32_le.from(0x12345678u32)
    let u32b = u32_be.from(0x12345678u32)
    let u64l = u64_le.from(0x0102030405060708u64)
    let u64b = u64_be.from(0x0102030405060708u64)
    let i16l = i16_le.from(-2i16)
    let i16b = i16_be.from(-2i16)
    let i32l = i32_le.from(-100000i32)
    let i32b = i32_be.from(-100000i32)
    let i64l = i64_le.from(-9000000000i64)
    let i64b = i64_be.from(-9000000000i64)

    assert(u16.from(u16l) == 0x1234u16)
    assert(u16_be.to_native(u16b) == 0x1234u16)
    assert(u32.from(u32l) == 0x12345678u32)
    assert(u32_be.to_native(u32b) == 0x12345678u32)
    assert(u64.from(u64l) == 0x0102030405060708u64)
    assert(u64.from(u64b) == 0x0102030405060708u64)
    assert(i16.from(i16l) == -2i16)
    assert(i16_be.to_native(i16b) == -2i16)
    assert(i32.from(i32l) == -100000i32)
    assert(i32.from(i32b) == -100000i32)
    assert(i64.from(i64l) == -9000000000i64)
    assert(i64.from(i64b) == -9000000000i64)
    assert(u16l == u16_le.from(0x1234u16))
    assert(u16l != u16_le.from(0x1235u16))

    let b16_le = bitcast.[[u8; 2]](u16l)
    let b16_be = bitcast.[[u8; 2]](u16b)
    assert(b16_le[0] == 0x34u8)
    assert(b16_le[1] == 0x12u8)
    assert(b16_be[0] == 0x12u8)
    assert(b16_be[1] == 0x34u8)

    let b32_le = bitcast.[[u8; 4]](u32l)
    let b32_be = bitcast.[[u8; 4]](u32b)
    assert(b32_le[0] == 0x78u8)
    assert(b32_le[3] == 0x12u8)
    assert(b32_be[0] == 0x12u8)
    assert(b32_be[3] == 0x78u8)

    let b64_le = bitcast.[[u8; 8]](u64l)
    let b64_be = bitcast.[[u8; 8]](u64b)
    assert(b64_le[0] == 0x08u8)
    assert(b64_le[7] == 0x01u8)
    assert(b64_be[0] == 0x01u8)
    assert(b64_be[7] == 0x08u8)

    let bs16_le = bitcast.[[u8; 2]](i16l)
    let bs16_be = bitcast.[[u8; 2]](i16b)
    assert(bs16_le[0] == 0xfeu8)
    assert(bs16_le[1] == 0xffu8)
    assert(bs16_be[0] == 0xffu8)
    assert(bs16_be[1] == 0xfeu8)

    assert(align_of.[u8]() == 1usize)
    assert(align_of.[u32]() == 4usize)
    assert(align_of.[Padded]() == 4usize)
    assert(size_of.[Padded]() == 8usize)
    io.println("endian-ok")
}
)"));

    const ProcResult res = runCommand({STRIA_BIN_PATH, "run", srcPath.string()});
    ASSERT_EQ(res.exitCode, 0) << res.stderrText;
    EXPECT_EQ(res.stdoutText, "endian-ok\n");

    // Reject implicit arithmetic on endian integers and mismatched bitcast sizes/types.
    {
        const auto badArith = checkGenericsSource(R"(
module m
fn main() {
    let a = u32_le.from(1u32)
    let b = u32_le.from(2u32)
    let _ = a + b
}
)");
        EXPECT_TRUE(badArith.hasCode("E_SEMA_BINARY_OP")) << badArith.diags.renderHuman(badArith.sources);

        const auto badCast = checkGenericsSource(R"(
module m
fn main() {
    let a = u32_le.from(1u32)
    let _ = i32.from(a)
}
)");
        EXPECT_TRUE(badCast.hasCode("E_SEMA_INVALID_CAST")) << badCast.diags.renderHuman(badCast.sources);

        const auto badBitcastSize = checkGenericsSource(R"(
module m
fn main() {
    let _ = bitcast.[u64](1u32)
}
)");
        EXPECT_TRUE(badBitcastSize.hasCode("E_SEMA_BITCAST_SIZE"))
            << badBitcastSize.diags.renderHuman(badBitcastSize.sources);

        const auto badBitcastDstBool = checkGenericsSource(R"(
module m
fn main() {
    let _ = bitcast.[bool](1u8)
}
)");
        EXPECT_TRUE(badBitcastDstBool.hasCode("E_SEMA_NOT_BIT_VALID"))
            << badBitcastDstBool.diags.renderHuman(badBitcastDstBool.sources);

        const auto badBitcastSrcBool = checkGenericsSource(R"(
module m
fn main() {
    let _ = bitcast.[u8](true)
}
)");
        EXPECT_TRUE(badBitcastSrcBool.hasCode("E_SEMA_NOT_BIT_VALID"))
            << badBitcastSrcBool.diags.renderHuman(badBitcastSrcBool.sources);

        const auto badBitcastOverflow = checkGenericsSource(R"(
module m
fn main() {
    let _ = bitcast.[[u64; 4611686018427387904]](0u8)
}
)");
        EXPECT_TRUE(badBitcastOverflow.hasCode("E_SEMA_BITCAST_SIZE"))
            << badBitcastOverflow.diags.renderHuman(badBitcastOverflow.sources);
    }
}

TEST(GenericsTest, CatchesInfinitePolymorphicRecursionAndCyclicGenericTypes)
{
    // Infinite polymorphic recursion in a generic struct
    {
        const auto out = checkGenericsSource(R"(
module m
struct Inf[T] {
    next: Inf[Option[T]],
}
fn main() {
    let _: Inf[i32] = Inf.[i32].{ ..zeroed }
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_GENERIC_RECURSION")) << out.diags.renderHuman(out.sources);
    }

    // Infinite polymorphic recursion in a generic function body
    {
        const auto out = checkGenericsSource(R"(
module m
fn boom[T](x: T) {
    boom(Option.Some(x))
}
fn main() {
    boom(1)
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_GENERIC_RECURSION")) << out.diags.renderHuman(out.sources);
    }

    // Cyclic generic type alias
    {
        const auto out = checkGenericsSource(R"(
module m
type Loop[T] = Loop[T]
fn main() {
    let _: Loop[i32] = 0
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_CYCLIC_TYPE")) << out.diags.renderHuman(out.sources);
    }

    // Cyclic generic struct instantiated only inside a function body
    {
        const auto out = checkGenericsSource(R"(
module m
struct Self[T] {
    val: T,
    next: Self[T],
}
fn main() {
    let _: Option[Self[i32]] = Option.[Self[i32]].None
}
)");
        EXPECT_TRUE(out.hasCode("E_SEMA_CYCLIC_TYPE")) << out.diags.renderHuman(out.sources);
    }

    // Default generic type parameter referencing an earlier type parameter
    {
        const auto out = checkGenericsSource(R"(
module m
struct Pair[A, B = A] {
    first: A,
    second: B,
}
fn make_pair[A, B = A](a: A, b: B) -> Pair[A, B] {
    Pair.[A, B].{ first: a, second: b }
}
fn main() {
    let p: Pair[i32] = make_pair(3, 4)
    assert(p.first + p.second == 7)
}
)");
        EXPECT_FALSE(out.diags.hasErrors()) << out.diags.renderHuman(out.sources);
    }

    // Duplicate generic parameter and invalid const generic parameter type
    {
        const auto dup = checkGenericsSource(R"(
module m
struct Bad[T, T] { x: T }
fn main() {}
)");
        EXPECT_TRUE(dup.hasCode("E_SEMA_DUPLICATE_GEN_PARAM")) << dup.diags.renderHuman(dup.sources);

        const auto badConst = checkGenericsSource(R"(
module m
struct BadConst[const N: bool] { x: i32 }
fn main() {}
)");
        EXPECT_TRUE(badConst.hasCode("E_SEMA_CONST_GENERIC_TYPE")) << badConst.diags.renderHuman(badConst.sources);
    }
}

} // namespace
