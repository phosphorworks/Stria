// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::filesystem::path examplePath(const char* name)
{
    return std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / name;
}

TEST(EmitCTest, RunsHelloExampleEndToEnd)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", examplePath("hello.stria").string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "hello from Stria\n35\n");

    const ProcResult rArg =
        runCommand({STRIA_BIN_PATH, "run", examplePath("hello.stria").string(), "--", "custom greeting"});
    ASSERT_EQ(rArg.exitCode, 0) << "stderr:\n" << rArg.stderrText;
    EXPECT_TRUE(rArg.stderrText.empty()) << rArg.stderrText;
    EXPECT_EQ(rArg.stdoutText, "custom greeting\n35\n");
}

TEST(EmitCTest, RunsParticlesSoATableExampleEndToEnd)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", examplePath("particles.stria").string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "18\n16\n4\n255\n0\n");
}

TEST(EmitCTest, RunsStateMachineWithMatchOptionAndLifoDeferEndToEnd)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", examplePath("state_machine.stria").string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "12\ndefer:2\ndefer:1\n105\n");
}

TEST(EmitCTest, EmitCAndBuildCommandsProduceWorkingBinary)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_build_cmd");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto cOut = guard.path() / "hello.c";
    const ProcResult ec =
        runCommand({STRIA_BIN_PATH, "emit-c", examplePath("hello.stria").string(), "-o", cOut.string()});
    ASSERT_EQ(ec.exitCode, 0) << ec.stderrText;
    EXPECT_TRUE(std::filesystem::exists(cOut));

    const auto binOut = guard.path() / "hello_bin";
    const ProcResult bld =
        runCommand({STRIA_BIN_PATH, "build", examplePath("hello.stria").string(), "-o", binOut.string(), "--keep-c"});
    ASSERT_EQ(bld.exitCode, 0) << bld.stderrText;
    EXPECT_TRUE(bld.stderrText.empty()) << bld.stderrText;
    EXPECT_TRUE(std::filesystem::exists(binOut));
    EXPECT_TRUE(std::filesystem::exists(binOut.string() + ".c"));

    const ProcResult ran = runCommand({binOut.string()});
    ASSERT_EQ(ran.exitCode, 0) << ran.stderrText;
    EXPECT_EQ(ran.stdoutText, "hello from Stria\n35\n");
}

TEST(EmitCTest, HandlesTableReturnNestedDropsArrayAndSliceLoopsMinIntsAndUnitNever)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_edge_cases");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcFile = guard.path() / "edges.stria";
    {
        std::ofstream out(srcFile, std::ios::binary);
        out << R"stria(
module edges

const GREETING: str = "const-ok"
const MIN_I8: i8 = -128i8
const MIN_I32: i32 = -2147483648
const MIN_I64: i64 = -9223372036854775808i64

table Items { v: i32 }
struct Wrap { items: Items }

fn make_items() -> Items {
    var t = Items.new(2usize)
    let _ = Table.push(inout t, Items.{ v: 10 })
    let _ = Table.push(inout t, Items.{ v: 20 })
    t
}

fn diverge_test() -> i32 {
    let x: i32 = 1 + { return 7 }
    x
}

fn main() {
    io.println(GREETING)

    // Returned table moved into struct, iterated via column slice, then cleanly dropped.
    let w = Wrap.{ items: make_items() }
    var col_sum = 0
    for v in w.items.col.v {
        col_sum = col_sum + v
    }
    assert(col_sum == 30)

    // Discarded owned table and wildcard drop must not leak.
    let _ = make_items()
    make_items()

    // Array loop + integer-shaped f32 + wrapping u16 multiply without UB.
    let arr = [1, 2, 3, 4]
    var arr_sum = 0
    for x in arr {
        arr_sum = arr_sum + x
    }
    assert(arr_sum == 10)
    let f = 1f32
    assert(f32.to_i32_sat(f) == 1)
    let wm = 65535u16 *% 65535u16
    assert(wm == 1u16)

    // Minimum signed integer literals in vars, consts and match.
    let a: i8 = -128i8
    assert(a == MIN_I8)
    let matched_min = match a {
        -128i8 => 1,
        _ => 0,
    }
    assert(matched_min == 1)
    assert(MIN_I32 == -2147483648)
    assert(MIN_I64 == -9223372036854775808i64)

    // Unit value and diverging subexpression.
    let u = ()
    let uv = match u { _ => 42 }
    assert(uv == 42)
    assert(diverge_test() == 7)
    io.println(col_sum + arr_sum)
}
)stria";
        ASSERT_TRUE(out.good());
    }

    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", srcFile.string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "const-ok\n40\n");
}

TEST(EmitCTest, TrapsOnCheckedIntegerOverflowAndBoundsViolation)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_trap_test");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto ovfFile = guard.path() / "overflow.stria";
    {
        std::ofstream out(ovfFile, std::ios::binary);
        out << "module ovf\nfn main() {\n    var x: i32 = 2147483647\n    x = x + 1\n    io.println(x)\n}\n";
        ASSERT_TRUE(out.good());
    }
    const ProcResult ovf = runCommand({STRIA_BIN_PATH, "run", ovfFile.string()});
    EXPECT_NE(ovf.exitCode, 0);
    EXPECT_NE(ovf.stderrText.find("integer addition overflow"), std::string::npos) << ovf.stderrText;

    const auto oobFile = guard.path() / "oob.stria";
    {
        std::ofstream out(oobFile, std::ios::binary);
        out << "module oob\ntable T { x: i32 }\nfn main() {\n    var t = T.new(2usize)\n"
            << "    let _ = Table.push(inout t, T.{ x: 1 })\n    io.println(t.col.x[5usize])\n}\n";
        ASSERT_TRUE(out.good());
    }
    const ProcResult oob = runCommand({STRIA_BIN_PATH, "run", oobFile.string()});
    EXPECT_NE(oob.exitCode, 0);
    EXPECT_NE(oob.stderrText.find("index out of bounds"), std::string::npos) << oob.stderrText;
}

TEST(EmitCTest, CheckJsonReportsSemanticErrorsAcrossMultipleFiles)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_json_test");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto badFile1 = guard.path() / "bad1.stria";
    {
        std::ofstream out(badFile1, std::ios::binary);
        out << "module bad1\nfn f(inout a: i32, inout b: i32) { a = b }\n"
            << "fn main() { var x = 1\nf(inout x, inout x) }\n";
        ASSERT_TRUE(out.good());
    }
    const auto badFile2 = guard.path() / "bad2.stria";
    {
        std::ofstream out(badFile2, std::ios::binary);
        out << "module bad2\nfn g() { let y = 1\ny = 2 }\n";
        ASSERT_TRUE(out.good());
    }
    const ProcResult res = runCommand({STRIA_BIN_PATH, "check", "--json", badFile1.string(), badFile2.string()});
    EXPECT_EQ(res.exitCode, 1);
    EXPECT_NE(res.stdoutText.find("\"ok\":false"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("\"code\":\"E_SEMA_ALIAS_CONFLICT\""), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("\"code\":\"E_SEMA_IMMUTABLE_ASSIGN\""), std::string::npos) << res.stdoutText;
}

TEST(EmitCTest, HandlesNestedDefersWildcardDropsRvalueProjectionsAndSelfRefViews)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_edge_cases_test");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcFile = guard.path() / "edge_cases.stria";
    {
        std::ofstream out(srcFile, std::ios::binary);
        out << R"stria(
module edge_cases

table Items {
    v: i32
}

struct Holder {
    items: Items,
    tag: i32
}

struct Node {
    id: i32,
    kids: view [Node]
}

table NodePool {
    n: Node
}

fn make_items(val: i32) -> Items {
    var t = Items.new(2usize)
    let _ = Table.push(inout t, Items.{ v: val })
    t
}

fn make_holder(val: i32, tag: i32) -> Holder {
    Holder.{ items: make_items(val), tag: tag }
}

fn guarded_match_check(flag: bool) -> i32 {
    let opt = Option.Some(make_items(10))
    match opt {
        .Some(t) if flag and Table.len(t) == 1usize => 100,
        .Some(_) if !flag => 200,
        _ => 300,
    }
}

fn wildcard_drop_check() -> i32 {
    let opt = Option.Some(make_items(20))
    match opt {
        _ => 7,
    }
}

fn diverging_match_arms(x: i32) -> i32 {
    match x {
        1 if { return 11 } => 0,
        2 => { return 22 }
        _ => { return 33 }
    }
}

table HolderTable {
    h: Holder
}

table OuterTable {
    inner: Items
}

fn diverging_guard_drop() -> i32 {
    let opt = Option.Some(make_items(30))
    match opt {
        .Some(t) if {
            let _ = Table.len(t)
            return 44
        } => 0,
        _ => 55,
    }
}

fn diverging_sibling_drop() -> i32 {
    let _ = (make_items(40), { return 66 })
    0
}

fn diverging_array_elem() -> i32 {
    let _ = [1, { return 77 }]
    0
}

table Empty {
}

fn diverging_table_and_range() -> i32 {
    let _ = Table.len({ return 81 })
    0
}

fn make_int() -> i32 {
    0
}

fn diverging_range_for() -> i32 {
    for _ in make_int()..{ return 83 } {
    }
    0
}

fn diverging_assign_lhs() -> i32 {
    var arr = [make_items(50)]
    arr[{ return 84 }] = make_items(51)
    0
}

fn diverging_assign_rhs() -> i32 {
    var arr = [1, 2]
    arr[0usize] = { return 85 }
    0
}

struct MatBox {
    m: [[i32; 2]; 2]
}

table MatPool {
    box: MatBox
}

fn read_const_nested_array(in s: view [MatBox]) -> i32 {
    s[0usize].m[1usize][1usize]
}

fn use_self_ref(in n: Node) -> i32 {
    n.id
}

fn main() {
    // Nested defer with inner affine allocation and inner defer.
    {
        defer {
            let inner = make_items(1)
            defer io.println("inner-defer")
            assert(Table.len(inner) == 1usize)
        }
        io.println("body")
    }

    // Discarded affine local statement (must zero moved local, no double-free).
    {
        let doomed = make_items(2)
        doomed
    }

    // Rvalue projections on needsDrop containers (tuple, struct, table col, array, Table.len).
    let tup_val = (make_items(3), 42).1
    assert(tup_val == 42)
    let field_val = make_holder(4, 99).tag
    assert(field_val == 99)
    let len_val = Table.len(make_items(5))
    assert(len_val == 1usize)
    let (extracted, _) = (make_items(6), make_items(7))
    assert(extracted.col.v[0usize] == 6)
    let col_val = make_items(8).col.v[0usize]
    assert(col_val == 8)
    let arr_tag = [make_holder(9, 10), make_holder(11, 12)][1usize].tag
    assert(arr_tag == 12)

    // Guarded and wildcard match arms on needsDrop scrutinees.
    assert(guarded_match_check(true) == 100)
    assert(guarded_match_check(false) == 200)
    assert(wildcard_drop_check() == 7)
    assert(diverging_match_arms(1) == 11)
    assert(diverging_match_arms(2) == 22)
    assert(diverging_match_arms(9) == 33)

    // Borrowed projections on live table columns and non-local view slices must not double-free.
    var hs = HolderTable.new(2usize)
    let _ = Table.push(inout hs, HolderTable.{ h: make_holder(13, 14) })
    assert(hs.col.h[0usize].tag == 14)
    let hs_slice = hs.col.h
    assert((if true { hs_slice } else { hs_slice })[0usize].tag == 14)
    var ot = OuterTable.new(2usize)
    let _ = Table.push(inout ot, OuterTable.{ inner: make_items(15) })
    assert(Table.len(ot.col.inner[0usize]) == 1usize)

    // Diverging match guard, sibling operands, table/range/assign-lhs, and empty table push.
    assert(diverging_guard_drop() == 44)
    assert(diverging_sibling_drop() == 66)
    assert(diverging_array_elem() == 77)
    assert(diverging_table_and_range() == 81)
    assert(diverging_range_for() == 83)
    assert(diverging_assign_lhs() == 84)
    assert(diverging_assign_rhs() == 85)

    // Self-reassignment reading old table before replacing it, and single-eval LHS index.
    var self_t = make_items(3)
    self_t = Items.new(usize.from(self_t.col.v[0usize]))
    assert(Table.len(self_t) == 0usize)

    var side_tbl = Items.new(2usize)
    var slot_arr = [make_items(10), make_items(20)]
    slot_arr[Table.push(inout side_tbl, Items.{ v: 1 })] = make_items(99)
    assert(Table.len(side_tbl) == 1usize)
    assert(slot_arr[0usize].col.v[0usize] == 99)

    var empty_tbl = Empty.new(1usize)
    assert(Table.push(inout empty_tbl, Empty.{}) == 0usize)
    let unused_pat = match Option.Some(5) {
        .Some(unused_val) => 1,
        .None => 0,
    }
    assert(unused_pat == 1)

    // Assigning through a `view mut` slice projected from a temporary `needsDrop` tuple drops the temporary.
    var slice_owner = make_items(7)
    (make_items(88), slice_owner.col.v).1[0usize] = 77
    assert(slice_owner.col.v[0usize] == 77)

    // Reading a nested array through an immutable `view [T]` slice preserves `const` qualifiers in C11.
    var mp = MatPool.new(1usize)
    let _ = Table.push(inout mp, MatPool.{ box: MatBox.{ m: [[1, 2], [3, 4]] } })
    let ro_mat: view [MatBox] = mp.col.box
    assert(read_const_nested_array(ro_mat) == 4)
    assert(read_const_nested_array(mp.col.box) == 4)

    // Self-referential struct with `view [Node]` slice.
    let pool = NodePool.new(1usize)
    let root = Node.{ id: 42, kids: pool.col.n }
    assert(use_self_ref(root) == 42)

    // Zero-length array initialization.
    let empty_arr: [i32; 0] = []
    let _ = empty_arr

    io.println("edges-ok")
}
)stria";
        ASSERT_TRUE(out.good());
    }

    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", srcFile.string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "body\ninner-defer\nedges-ok\n");
}

std::string readWholeTextFile(const std::filesystem::path& filePath)
{
    std::ifstream in(filePath, std::ios::binary);
    if (!in.good()) {
        return {};
    }
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

std::string findFunctionLine(std::string_view cSrc, std::string_view needle)
{
    const size_t pos = cSrc.find(needle);
    if (pos == std::string_view::npos) {
        return {};
    }
    const size_t lineStart = cSrc.rfind('\n', pos);
    const size_t start = (lineStart == std::string_view::npos) ? 0U : (lineStart + 1U);
    const size_t lineEnd = cSrc.find('\n', pos);
    const size_t end = (lineEnd == std::string_view::npos) ? cSrc.size() : lineEnd;
    return std::string(cSrc.substr(start, end - start));
}

std::string findFunctionBody(std::string_view cSrc, std::string_view needle)
{
    size_t searchPos = 0U;
    while (true) {
        const size_t pos = cSrc.find(needle, searchPos);
        if (pos == std::string_view::npos) {
            return {};
        }
        const size_t lineEnd = cSrc.find('\n', pos);
        const std::string_view line =
            (lineEnd == std::string_view::npos) ? cSrc.substr(pos) : cSrc.substr(pos, lineEnd - pos);
        if (line.find('{') != std::string_view::npos) {
            const size_t bodyEnd = cSrc.find("\n}\n", pos);
            if (bodyEnd == std::string_view::npos) {
                return std::string(cSrc.substr(pos));
            }
            return std::string(cSrc.substr(pos, bodyEnd - pos + 2U));
        }
        if (lineEnd == std::string_view::npos) {
            return {};
        }
        searchPos = lineEnd + 1U;
    }
}

size_t countEmitCOccurrences(std::string_view haystack, std::string_view needle)
{
    if (needle.empty()) {
        return 0U;
    }
    size_t count = 0U;
    size_t pos = 0U;
    while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
        ++count;
        pos += needle.size();
    }
    return count;
}

void compileAndVerifyStrictC11(const std::filesystem::path& cFile, const std::filesystem::path& workDir,
                               const std::string& tag, const std::vector<std::string>& progArgs, int expectedExitCode,
                               std::string_view expectedStdout, bool checkEmptyStderr = true)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found";

    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const std::string& cc = compilers[ci];
        const auto optBin = workDir / (tag + "_o3_" + std::to_string(ci));
        const ProcResult ccO3 =
            runCommand({cc, "-std=c11", "-O3", "-ffp-contract=off", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                        cFile.string(), "-o", optBin.string(), "-lm", "-pthread"});
        ASSERT_EQ(ccO3.exitCode, 0) << cc << " " << tag << " -O3:\n" << ccO3.stderrText;

        std::vector<std::string> runArgs = {optBin.string()};
        runArgs.insert(runArgs.end(), progArgs.begin(), progArgs.end());
        const ProcResult runO3 = runCommand(runArgs);
        ASSERT_EQ(runO3.exitCode, expectedExitCode) << cc << " " << tag << " -O3:\n" << runO3.stderrText;
        if (checkEmptyStderr) {
            EXPECT_TRUE(runO3.stderrText.empty()) << cc << " " << tag << " -O3:\n" << runO3.stderrText;
        }
        if (expectedExitCode == 0) {
            EXPECT_EQ(runO3.stdoutText, expectedStdout) << cc << " " << tag << " -O3";
        }

        const auto sanBin = workDir / (tag + "_san_" + std::to_string(ci));
        const ProcResult ccSan =
            runCommand({cc, "-std=c11", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Wpedantic", "-Werror", cFile.string(), "-o",
                        sanBin.string(), "-lm", "-pthread"});
        if (ccSan.exitCode == 0) {
            std::vector<std::string> sanRunArgs = {sanBin.string()};
            sanRunArgs.insert(sanRunArgs.end(), progArgs.begin(), progArgs.end());
            const ProcResult runSan = runCommand(sanRunArgs);
            ASSERT_EQ(runSan.exitCode, expectedExitCode) << cc << " " << tag << " ASan+UBSan:\n" << runSan.stderrText;
            if (checkEmptyStderr) {
                EXPECT_TRUE(runSan.stderrText.empty()) << cc << " " << tag << " ASan+UBSan:\n" << runSan.stderrText;
            }
            if (expectedExitCode == 0) {
                EXPECT_EQ(runSan.stdoutText, expectedStdout) << cc << " " << tag << " ASan+UBSan";
            }
        }
    }
}

TEST(EmitCTest, EmitsRestrictColdHintsAndLinkageAcrossBothCompilers)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_c11_restrict_hints");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kExeSrc = R"stria(
module c11_restrict_hints

@extern("C")
fn modf(x: f64, inout iptr: f64) -> f64

struct VecHolder {
    data: Vec[i32],
    bias: i32,
}

fn holder_first_plus_bias(in h: VecHolder) -> i32 {
    h.data[0usize] + h.bias
}

fn dot_in_vecs(in lhs: Vec[i32], in rhs: Vec[i32], count: usize) -> i32 {
    var acc: i32 = 0
    for i in 0usize..count {
        acc = acc + (lhs[i] * rhs[i])
    }
    acc
}

fn add_scaled(inout dst: Vec[i32], in src: Vec[i32], count: usize) {
    for i in 0usize..count {
        dst[i] = dst[i] + (src[i] * 2)
    }
}

fn double_slice(sl: view mut [i32]) {
    independent for inout x in sl {
        x = x * 2
    }
}

fn double_slice_seq(sl: view mut [i32]) {
    for inout x in sl {
        x = x + 1
    }
}

struct AtomicBox {
    atom: Atomic[u32],
    buf: Vec[i32],
}

struct CPtrBox {
    ptr: CPtr[i32],
    buf: Vec[i32],
}

fn touch_atomic(inout a: Atomic[u32]) -> u32 {
    Atomic.fetch_add(a, 2u32, .relaxed)
}

fn touch_atomic_box_in(in box: AtomicBox) -> u32 {
    Atomic.load(box.atom, .relaxed)
}

fn touch_atomic_box_inout(inout box: AtomicBox) -> u32 {
    Atomic.fetch_add(box.atom, 1u32, .relaxed)
}

fn reset_cptr(inout p: CPtr[i32]) -> bool {
    p = CPtr.null.[i32]()
    CPtr.is_null(p)
}

fn peek_cptr(in p: CPtr[i32]) -> bool {
    CPtr.is_null(p)
}

fn peek_cptr_box_in(in box: CPtrBox) -> bool {
    CPtr.is_null(box.ptr)
}

fn reset_cptr_box_inout(inout box: CPtrBox) -> bool {
    box.ptr = CPtr.null.[i32]()
    CPtr.is_null(box.ptr)
}

fn main() needs Alloc {
    var hv = Vec.[i32].new()
    Vec.push(inout hv, 11)
    let h = VecHolder.{ data: move hv, bias: 19 }
    var a = Vec.[i32].new()
    var b = Vec.[i32].new()
    Vec.push(inout a, 1)
    Vec.push(inout a, 2)
    Vec.push(inout a, 3)
    Vec.push(inout b, 4)
    Vec.push(inout b, 5)
    Vec.push(inout b, 6)

    // Pass the same Vec to two immutable `in` parameters to verify read-only restrict rules.
    let self_dot = dot_in_vecs(a, a, 3usize)
    add_scaled(inout a, b, 3usize)
    var sl = Vec.as_mut_slice(inout a)
    double_slice(sl)
    var sl2 = Vec.as_mut_slice(inout a)
    double_slice_seq(sl2)

    var at = Atomic.[u32].new(5u32)
    let prev_at = touch_atomic(inout at)
    var ab = AtomicBox.{ atom: Atomic.[u32].new(9u32), buf: Vec.[i32].new() }
    let ab_v = touch_atomic_box_in(ab) + touch_atomic_box_inout(inout ab)
    var raw = CPtr.null.[i32]()
    var cb = CPtrBox.{ ptr: CPtr.null.[i32](), buf: Vec.[i32].new() }
    let cptr_ok = reset_cptr(inout raw) and peek_cptr(raw) and peek_cptr_box_in(cb) and reset_cptr_box_inout(inout cb)

    var ip: f64 = 0.0
    let frac = trust("C modf") { modf(2.5, inout ip) }
    assert(ip == 2.0)
    assert(frac == 0.5)
    assert(cptr_ok)
    assert(ab_v == 18u32)

    io.println(holder_first_plus_bias(h))
    io.println(self_dot)
    io.println(a[0usize] + a[1usize] + a[2usize])
    io.println(prev_at)
}
)stria";

    constexpr std::string_view kWeakLockSrc = R"stria(
module c11_weaklock_check

struct LockBox {
    lk: WeakLock[i32],
}

fn touch_lock(inout lk: WeakLock[i32]) -> i32 {
    var out: i32 = 0
    weak_section(lk) {
        let _ = 0
    } upgrade |inout x| {
        x = x + 3
        out = x
    }
    out
}

fn touch_lock_box_in(in box: LockBox) -> i32 {
    var out: i32 = 0
    weak_section(box.lk) {
        let _ = 0
    } upgrade |inout x| {
        out = x
    }
    out
}

fn touch_lock_box_inout(inout box: LockBox) -> i32 {
    touch_lock(inout box.lk)
}

fn main() {
    var lk = WeakLock.new(4i32)
    var box = LockBox.{ lk: WeakLock.new(2i32) }
    let v0 = touch_lock(inout lk)
    let v1 = touch_lock_box_in(box)
    let v2 = touch_lock_box_inout(inout box)
    assert(v1 == 2)
    assert(v2 == 5)
    io.println(v0)
}
)stria";

    constexpr std::string_view kLibSrc = R"stria(
module c11_lib_abi

@flat
pub struct AbiPair {
    x: i32,
    y: i32,
}

fn internal_add(inout p: AbiPair) -> i32 {
    p.x + p.y
}

fn internal_scale_loop(inout p: AbiPair, count: usize) {
    for _ in 0usize..count {
        p.x = p.x + 1
    }
}

pub fn pub_sum(in p: AbiPair) -> i32 {
    var copy = p
    internal_add(inout copy)
}

pub fn pub_bump(inout p: AbiPair, delta: i32) {
    internal_scale_loop(inout p, 1usize)
    p.x = p.x + delta
    p.y = p.y + delta
}
)stria";

    const auto exeSrcPath = guard.path() / "restrict_exe.stria";
    const auto lockSrcPath = guard.path() / "restrict_lock.stria";
    const auto libSrcPath = guard.path() / "restrict_lib.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(exeSrcPath, kExeSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(lockSrcPath, kWeakLockSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(libSrcPath, kLibSrc));

    constexpr std::string_view kExpectedStdout = "30\n14\n75\n5\n";

    auto verifyCompiler = [&](const std::string& striaBin, const std::string& tag, bool runWeakLockExe) {
        const auto exeC = guard.path() / (tag + "_exe.c");
        const ProcResult emitExe = runCommand({striaBin, "emit-c", exeSrcPath.string(), "-o", exeC.string()});
        ASSERT_EQ(emitExe.exitCode, 0) << tag << " emit-c:\n" << emitExe.stderrText;
        EXPECT_TRUE(emitExe.stderrText.empty()) << tag << " emit-c:\n" << emitExe.stderrText;

        const std::string cSrc = readWholeTextFile(exeC);
        ASSERT_FALSE(cSrc.empty()) << tag;

        // Prelude defines cold-trap and branch-prediction hints.
        EXPECT_NE(cSrc.find("#define STRIA_COLD __attribute__((cold))"), std::string::npos) << tag;
        EXPECT_NE(cSrc.find("#define STRIA_UNLIKELY(x) __builtin_expect(!!(x), 0)"), std::string::npos) << tag;
        EXPECT_NE(cSrc.find("#define STRIA_LIKELY(x) __builtin_expect(!!(x), 1)"), std::string::npos) << tag;
        EXPECT_NE(cSrc.find("STRIA_MAYBE_UNUSED STRIA_COLD static inline _Noreturn void stria_trap"), std::string::npos)
            << tag;

        // Non-interior-mutable in and inout pointer parameters emit restrict.
        const std::string holderSig = findFunctionLine(cSrc, "fn_holder_first_plus_bias(");
        const std::string dotSig = findFunctionLine(cSrc, "fn_dot_in_vecs(");
        const std::string addScaledSig = findFunctionLine(cSrc, "fn_add_scaled(");
        const std::string atomicSig = findFunctionLine(cSrc, "fn_touch_atomic(");
        const std::string atomicBoxInSig = findFunctionLine(cSrc, "fn_touch_atomic_box_in(");
        const std::string atomicBoxInoutSig = findFunctionLine(cSrc, "fn_touch_atomic_box_inout(");
        const std::string resetCptrSig = findFunctionLine(cSrc, "fn_reset_cptr(");
        const std::string peekCptrSig = findFunctionLine(cSrc, "fn_peek_cptr(");
        const std::string peekCptrBoxInSig = findFunctionLine(cSrc, "fn_peek_cptr_box_in(");
        const std::string resetCptrBoxInoutSig = findFunctionLine(cSrc, "fn_reset_cptr_box_inout(");
        const std::string modfSig = findFunctionLine(cSrc, "extern double modf(");

        ASSERT_FALSE(holderSig.empty()) << tag;
        ASSERT_FALSE(dotSig.empty()) << tag;
        ASSERT_FALSE(addScaledSig.empty()) << tag;
        ASSERT_FALSE(atomicSig.empty()) << tag;
        ASSERT_FALSE(atomicBoxInSig.empty()) << tag;
        ASSERT_FALSE(atomicBoxInoutSig.empty()) << tag;
        ASSERT_FALSE(resetCptrSig.empty()) << tag;
        ASSERT_FALSE(peekCptrSig.empty()) << tag;
        ASSERT_FALSE(peekCptrBoxInSig.empty()) << tag;
        ASSERT_FALSE(resetCptrBoxInoutSig.empty()) << tag;
        ASSERT_FALSE(modfSig.empty()) << tag;

        EXPECT_NE(holderSig.find("const "), std::string::npos) << tag << ": " << holderSig;
        EXPECT_NE(holderSig.find("* restrict "), std::string::npos) << tag << ": " << holderSig;
        EXPECT_EQ(countEmitCOccurrences(dotSig, "const "), 2U) << tag << ": " << dotSig;
        EXPECT_EQ(countEmitCOccurrences(dotSig, "* restrict "), 2U) << tag << ": " << dotSig;
        EXPECT_EQ(countEmitCOccurrences(addScaledSig, "* restrict "), 2U) << tag << ": " << addScaledSig;
        EXPECT_EQ(countEmitCOccurrences(addScaledSig, "const "), 1U) << tag << ": " << addScaledSig;

        // Interior-mutable types, CPtr (direct and nested in structs), and @extern("C") omit restrict.
        EXPECT_EQ(atomicSig.find("restrict"), std::string::npos) << tag << ": " << atomicSig;
        EXPECT_EQ(atomicBoxInSig.find("restrict"), std::string::npos) << tag << ": " << atomicBoxInSig;
        EXPECT_EQ(atomicBoxInoutSig.find("restrict"), std::string::npos) << tag << ": " << atomicBoxInoutSig;
        EXPECT_EQ(resetCptrSig.find("restrict"), std::string::npos) << tag << ": " << resetCptrSig;
        EXPECT_EQ(peekCptrSig.find("restrict"), std::string::npos) << tag << ": " << peekCptrSig;
        EXPECT_EQ(peekCptrBoxInSig.find("restrict"), std::string::npos) << tag << ": " << peekCptrBoxInSig;
        EXPECT_EQ(resetCptrBoxInoutSig.find("restrict"), std::string::npos) << tag << ": " << resetCptrBoxInoutSig;
        EXPECT_EQ(modfSig.find("restrict"), std::string::npos) << tag << ": " << modfSig;

        // WeakLock direct and struct-wrapped parameters omit restrict in both compilers.
        const auto lockC = guard.path() / (tag + "_lock.c");
        const ProcResult emitLock = runCommand({striaBin, "emit-c", lockSrcPath.string(), "-o", lockC.string()});
        ASSERT_EQ(emitLock.exitCode, 0) << tag << " emit-c weaklock:\n" << emitLock.stderrText;
        const std::string lockSrc = readWholeTextFile(lockC);
        const std::string lockSig = findFunctionLine(lockSrc, "fn_touch_lock(");
        const std::string lockBoxInSig = findFunctionLine(lockSrc, "fn_touch_lock_box_in(");
        const std::string lockBoxInoutSig = findFunctionLine(lockSrc, "fn_touch_lock_box_inout(");
        ASSERT_FALSE(lockSig.empty()) << tag;
        ASSERT_FALSE(lockBoxInSig.empty()) << tag;
        ASSERT_FALSE(lockBoxInoutSig.empty()) << tag;
        EXPECT_EQ(lockSig.find("restrict"), std::string::npos) << tag << ": " << lockSig;
        EXPECT_EQ(lockBoxInSig.find("restrict"), std::string::npos) << tag << ": " << lockBoxInSig;
        EXPECT_EQ(lockBoxInoutSig.find("restrict"), std::string::npos) << tag << ": " << lockBoxInoutSig;
        if (runWeakLockExe) {
            ASSERT_NO_FATAL_FAILURE(compileAndVerifyStrictC11(lockC, guard.path(), tag + "_lock", {}, 0, "7\n"));
        }

        // Loop hoisting and independent-for emit STRIA_LIKELY and restrict element pointers only where valid.
        EXPECT_NE(cSrc.find("if (STRIA_LIKELY("), std::string::npos) << tag;
        const std::string doubleSliceBody = findFunctionBody(cSrc, "fn_double_slice(");
        const std::string doubleSliceSeqBody = findFunctionBody(cSrc, "fn_double_slice_seq(");
        ASSERT_FALSE(doubleSliceBody.empty()) << tag;
        ASSERT_FALSE(doubleSliceSeqBody.empty()) << tag;
        EXPECT_NE(doubleSliceBody.find("int32_t* restrict "), std::string::npos) << tag << ":\n" << doubleSliceBody;
        EXPECT_EQ(doubleSliceSeqBody.find("restrict"), std::string::npos) << tag << ":\n" << doubleSliceSeqBody;

        // Library C-ABI exports and public headers never emit restrict and compile cleanly with a C11 consumer.
        const auto libC = guard.path() / (tag + "_lib.c");
        const auto libH = guard.path() / (tag + "_lib.h");
        const ProcResult emitLib = runCommand(
            {striaBin, "emit-c", libSrcPath.string(), "--lib", "--emit-header", libH.string(), "-o", libC.string()});
        ASSERT_EQ(emitLib.exitCode, 0) << tag << " emit-c --lib:\n" << emitLib.stderrText;
        EXPECT_TRUE(emitLib.stderrText.empty()) << tag << " emit-c --lib:\n" << emitLib.stderrText;

        const std::string hdrText = readWholeTextFile(libH);
        const std::string libCText = readWholeTextFile(libC);
        ASSERT_FALSE(hdrText.empty()) << tag;
        ASSERT_FALSE(libCText.empty()) << tag;
        EXPECT_EQ(hdrText.find("restrict"), std::string::npos) << tag << " header:\n" << hdrText;

        const std::string pubSumLine = findFunctionLine(libCText, "c11_lib_abi_pub_sum(");
        const std::string pubBumpLine = findFunctionLine(libCText, "c11_lib_abi_pub_bump(");
        const std::string internalAddLine = findFunctionLine(libCText, "fn_internal_add(");
        const std::string internalLoopLine = findFunctionLine(libCText, "fn_internal_scale_loop(");
        ASSERT_FALSE(pubSumLine.empty()) << tag;
        ASSERT_FALSE(pubBumpLine.empty()) << tag;
        ASSERT_FALSE(internalAddLine.empty()) << tag;
        ASSERT_FALSE(internalLoopLine.empty()) << tag;
        EXPECT_EQ(pubSumLine.find("restrict"), std::string::npos) << tag << ": " << pubSumLine;
        EXPECT_EQ(pubBumpLine.find("restrict"), std::string::npos) << tag << ": " << pubBumpLine;
        EXPECT_NE(internalAddLine.find("STRIA_MAYBE_UNUSED static inline "), std::string::npos)
            << tag << ": " << internalAddLine;
        EXPECT_NE(internalAddLine.find("* restrict "), std::string::npos) << tag << ": " << internalAddLine;
        EXPECT_NE(internalLoopLine.find("STRIA_MAYBE_UNUSED static "), std::string::npos)
            << tag << ": " << internalLoopLine;
        EXPECT_EQ(internalLoopLine.find("static inline "), std::string::npos) << tag << ": " << internalLoopLine;
        EXPECT_NE(internalLoopLine.find("* restrict "), std::string::npos) << tag << ": " << internalLoopLine;

        const auto consumerC = guard.path() / (tag + "_lib_consumer.c");
        const std::string consumerSrc = "#include \"" + libH.filename().string()
            + "\"\nint check_abi(void) {\n"
              "    c11_lib_abi_AbiPair p = { 3, 4 };\n"
              "    c11_lib_abi_pub_bump(&p, 5);\n"
              "    return c11_lib_abi_pub_sum(&p);\n"
              "}\n";
        ASSERT_TRUE(StriaTest::writeTextFile(consumerC, consumerSrc));
        const auto compilers = StriaTest::detectCCompilers();
        ASSERT_FALSE(compilers.empty());
        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            const auto libObj = guard.path() / (tag + "_lib_" + std::to_string(ci) + ".o");
            const auto consObj = guard.path() / (tag + "_cons_" + std::to_string(ci) + ".o");
            const ProcResult ccLib = runCommand({cc, "-c", "-std=c11", "-O3", "-Wall", "-Wextra", "-Wpedantic",
                                                 "-Werror", libC.string(), "-o", libObj.string()});
            ASSERT_EQ(ccLib.exitCode, 0) << cc << " " << tag << " libC:\n" << ccLib.stderrText;
            const ProcResult ccCons =
                runCommand({cc, "-c", "-std=c11", "-O3", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-I",
                            guard.path().string(), consumerC.string(), "-o", consObj.string()});
            ASSERT_EQ(ccCons.exitCode, 0) << cc << " " << tag << " libH consumer:\n" << ccCons.stderrText;
        }

        ASSERT_NO_FATAL_FAILURE(compileAndVerifyStrictC11(exeC, guard.path(), tag, {}, 0, kExpectedStdout));
    };

    ASSERT_NO_FATAL_FAILURE(verifyCompiler(STRIA_BIN_PATH, "bootstrap", true));

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHost->native.string(), "selfhost", false));
#endif
}

TEST(EmitCTest, LoopHoistFastPathFallbackAndTrapOrderMatchAcrossBothCompilers)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_c11_loop_hoist");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"stria(
module c11_loop_hoist

struct SimBox {
    next: Vec[i32],
    vals: Vec[i32],
}

struct InnerVecBox {
    inner: Vec[i32],
}

fn sum_range(in a: Vec[i32], in b: Vec[i32], lo: usize, hi: usize, trace: bool) -> i32 {
    var acc: i32 = 0
    for i in lo..hi {
        let term = a[i] + b[i]
        if trace {
            io.println(term)
        }
        acc = acc + term
    }
    acc
}

fn walk_list(in box: SimBox, start: i32, skip_idx: usize, trace: bool) -> i32 {
    var acc: i32 = 0
    for step in 0usize..1usize {
        let _ = step
        var cur: i32 = start
        loop {
            if cur < 0 {
                break
            }
            let j: usize = usize.from(cur)
            cur = box.next[j]
            if j == skip_idx {
                continue
            }
            let v = box.vals[j]
            if trace {
                io.println(v)
            }
            acc = acc + v
        }
    }
    acc
}

fn implicit_move_loop(v: Vec[i32], count: usize) -> i32 {
    var a = move v
    var total: i32 = 0
    for i in 0usize..count {
        total = total + a[i]
        if i == 1usize {
            var tmp = a
            tmp[0usize] = 99
            total = total + tmp[0usize]
            break
        }
    }
    total
}

fn inner_iter_hoist(inout v: Vec[i32], count: usize) -> i32 {
    var acc: i32 = 0
    for i in 0usize..count {
        for x in Vec.as_slice(v) {
            acc = acc + x
        }
        v[i] = v[i] + 1
    }
    acc
}

fn mutate_nested_arrays(inout rows: Vec[[i32; 4]], count: usize) -> i32 {
    for i in 0usize..count {
        rows[i][1usize] = rows[i][1usize] + 5
    }
    var sum: i32 = 0
    for i in 0usize..count {
        sum = sum + rows[i][1usize]
    }
    sum
}

fn mutate_nested_vecs(inout rows: Vec[Vec[i32]], count: usize) -> i32 {
    for i in 0usize..count {
        rows[i][0usize] = rows[i][0usize] + 7
    }
    var sum: i32 = 0
    for i in 0usize..count {
        sum = sum + rows[i][0usize]
    }
    sum
}

fn mutate_nested_field_vec(inout boxes: Vec[InnerVecBox], count: usize) -> i32 {
    for i in 0usize..count {
        boxes[i].inner[0usize] = boxes[i].inner[0usize] + 9
    }
    var sum: i32 = 0
    for i in 0usize..count {
        sum = sum + boxes[i].inner[0usize]
    }
    sum
}

fn safe_dec_usize(x: usize) -> usize {
    if x > 0usize {
        x - 1usize
    } else {
        0usize
    }
}

fn checked_sub_usize(a: usize, b: usize) -> usize {
    a - b
}

fn main(args: view [Str]) needs Alloc {
    var a = Vec.[i32].new()
    var b = Vec.[i32].new()
    Vec.push(inout a, 10)
    Vec.push(inout a, 20)
    Vec.push(inout a, 30)
    Vec.push(inout b, 1)
    Vec.push(inout b, 2)
    Vec.push(inout b, 3)

    if Slice.len(args) > 1usize {
        if args[1usize] == "range-oob" {
            // Trigger the range-loop fallback out-of-bounds trap after observable prints.
            let _ = sum_range(a, b, 0usize, 5usize, true)
            return
        }
        if args[1usize] == "dom-oob" {
            // Trigger the dominated-local fallback out-of-bounds trap after observable prints.
            var oob_next = Vec.[i32].new()
            var oob_vals = Vec.[i32].new()
            Vec.push(inout oob_next, 1)
            Vec.push(inout oob_next, 2)
            Vec.push(inout oob_next, -1)
            Vec.push(inout oob_vals, 50)
            Vec.push(inout oob_vals, 60)
            let oob_box = SimBox.{ next: move oob_next, vals: move oob_vals }
            let _ = walk_list(oob_box, 0, 99usize, true)
            return
        }
        if args[1usize] == "sub-underflow" {
            let _ = checked_sub_usize(0usize, 1usize)
            return
        }
    }

    // 1. Fast path with hi <= len.
    let fast_sum = sum_range(a, b, 0usize, 3usize, false)
    // 2. Empty range with lo > hi and hi > len takes the fallback path and does not trap.
    let empty_sum = sum_range(a, b, 10usize, 5usize, false)

    // 3. Dominated-local fast path with vals.len >= next.len.
    var fast_next = Vec.[i32].new()
    var fast_vals = Vec.[i32].new()
    Vec.push(inout fast_next, 1)
    Vec.push(inout fast_next, 2)
    Vec.push(inout fast_next, -1)
    Vec.push(inout fast_vals, 7)
    Vec.push(inout fast_vals, 8)
    Vec.push(inout fast_vals, 9)
    let fast_box = SimBox.{ next: move fast_next, vals: move fast_vals }
    let fast_walk = walk_list(fast_box, 0, 1usize, false)

    // 4. Dominated-local fallback path skips index 2 before reading vals[j] without a trap.
    var short_next = Vec.[i32].new()
    var short_vals = Vec.[i32].new()
    Vec.push(inout short_next, 2)
    Vec.push(inout short_next, -1)
    Vec.push(inout short_next, 1)
    Vec.push(inout short_vals, 100)
    Vec.push(inout short_vals, 200)
    let short_box = SimBox.{ next: move short_next, vals: move short_vals }
    let short_walk = walk_list(short_box, 0, 2usize, false)

    // 5. Implicit affine move inside a hoisted range loop disqualifies the moved Vec.
    var mv = Vec.[i32].new()
    Vec.push(inout mv, 10)
    Vec.push(inout mv, 20)
    Vec.push(inout mv, 30)
    let mv_sum = implicit_move_loop(move mv, 3usize)

    // 6. Inner non-inout iteration over a mutated Vec disables restrict hoisting.
    var iv = Vec.[i32].new()
    Vec.push(inout iv, 1)
    Vec.push(inout iv, 2)
    let inner_sum = inner_iter_hoist(inout iv, 2usize)

    // 7. Nested-index mutations preserve non-const hoisted pointers cleanly.
    var arr_rows = Vec.[[i32; 4]].new()
    Vec.push(inout arr_rows, [1, 2, 3, 4])
    Vec.push(inout arr_rows, [10, 20, 30, 40])
    let arr_sum = mutate_nested_arrays(inout arr_rows, 2usize)

    var r0 = Vec.[i32].new()
    Vec.push(inout r0, 3)
    var r1 = Vec.[i32].new()
    Vec.push(inout r1, 4)
    var vec_rows = Vec.[Vec[i32]].new()
    Vec.push(inout vec_rows, move r0)
    Vec.push(inout vec_rows, move r1)
    let vec_sum = mutate_nested_vecs(inout vec_rows, 2usize)

    var f0 = Vec.[i32].new()
    Vec.push(inout f0, 5)
    var f1 = Vec.[i32].new()
    Vec.push(inout f1, 6)
    var field_boxes = Vec.[InnerVecBox].new()
    Vec.push(inout field_boxes, InnerVecBox.{ inner: move f0 })
    Vec.push(inout field_boxes, InnerVecBox.{ inner: move f1 })
    let field_sum = mutate_nested_field_vec(inout field_boxes, 2usize)

    // 8. Proven-safe usize subtraction omits stria_sub_usize.
    let dec_ok = safe_dec_usize(5usize) + safe_dec_usize(0usize)

    io.println(fast_sum)
    io.println(empty_sum)
    io.println(fast_walk)
    io.println(short_walk)
    io.println(mv_sum)
    io.println(inner_sum)
    io.println(arr_sum)
    io.println(vec_sum)
    io.println(field_sum)
    io.println(dec_ok)
}
)stria";

    const auto srcPath = guard.path() / "loop_hoist.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));
    constexpr std::string_view kExpectedStdout = "66\n0\n16\n300\n129\n7\n32\n21\n29\n4\n";

    auto verifyCompiler = [&](const std::string& striaBin, const std::string& tag) {
        const auto cFile = guard.path() / (tag + "_hoist.c");
        const ProcResult emitRes = runCommand({striaBin, "emit-c", srcPath.string(), "-o", cFile.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << tag << " emit-c:\n" << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << tag << " emit-c:\n" << emitRes.stderrText;

        const std::string cSrc = readWholeTextFile(cFile);
        ASSERT_FALSE(cSrc.empty()) << tag;
        EXPECT_NE(cSrc.find("if (STRIA_LIKELY("), std::string::npos) << tag;
        EXPECT_NE(cSrc.find(".len >= "), std::string::npos) << tag;

        // Implicit affine moves and inner container iteration must not hoist restrict pointers.
        const std::string moveBody = findFunctionBody(cSrc, "fn_implicit_move_loop(");
        const std::string innerBody = findFunctionBody(cSrc, "fn_inner_iter_hoist(");
        ASSERT_FALSE(moveBody.empty()) << tag;
        ASSERT_FALSE(innerBody.empty()) << tag;
        EXPECT_EQ(moveBody.find("int32_t* restrict "), std::string::npos) << tag << ":\n" << moveBody;
        EXPECT_EQ(innerBody.find("int32_t* restrict "), std::string::npos) << tag << ":\n" << innerBody;

        // Proven-safe usize subtraction omits stria_sub_usize. Unchecked subtraction keeps it.
        const std::string safeDecBody = findFunctionBody(cSrc, "fn_safe_dec_usize(");
        const std::string checkedSubBody = findFunctionBody(cSrc, "fn_checked_sub_usize(");
        ASSERT_FALSE(safeDecBody.empty()) << tag;
        ASSERT_FALSE(checkedSubBody.empty()) << tag;
        EXPECT_EQ(safeDecBody.find("stria_sub_usize"), std::string::npos) << tag << ":\n" << safeDecBody;
        EXPECT_NE(checkedSubBody.find("stria_sub_usize"), std::string::npos) << tag << ":\n" << checkedSubBody;

        ASSERT_NO_FATAL_FAILURE(compileAndVerifyStrictC11(cFile, guard.path(), tag, {}, 0, kExpectedStdout));

        // Verify observable pre-OOB side effects and trap messages across every detected C compiler.
        const auto compilers = StriaTest::detectCCompilers();
        ASSERT_FALSE(compilers.empty());
        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            const auto trapBin = guard.path() / (tag + "_o3_" + std::to_string(ci));

            const ProcResult rangeOob = runCommand({trapBin.string(), "range-oob"});
            EXPECT_NE(rangeOob.exitCode, 0) << cc << " " << tag << " range-oob";
            EXPECT_EQ(rangeOob.stdoutText, "11\n22\n33\n") << cc << " " << tag << " range-oob stdout";
            EXPECT_NE(rangeOob.stderrText.find("index out of bounds"), std::string::npos)
                << cc << " " << tag << " range-oob stderr:\n"
                << rangeOob.stderrText;

            const ProcResult domOob = runCommand({trapBin.string(), "dom-oob"});
            EXPECT_NE(domOob.exitCode, 0) << cc << " " << tag << " dom-oob";
            EXPECT_EQ(domOob.stdoutText, "50\n60\n") << cc << " " << tag << " dom-oob stdout";
            EXPECT_NE(domOob.stderrText.find("index out of bounds"), std::string::npos)
                << cc << " " << tag << " dom-oob stderr:\n"
                << domOob.stderrText;

            const ProcResult subUnderflow = runCommand({trapBin.string(), "sub-underflow"});
            EXPECT_NE(subUnderflow.exitCode, 0) << cc << " " << tag << " sub-underflow";
            EXPECT_NE(subUnderflow.stderrText.find("integer subtraction overflow"), std::string::npos)
                << cc << " " << tag << " sub-underflow stderr:\n"
                << subUnderflow.stderrText;
        }
    };

    ASSERT_NO_FATAL_FAILURE(verifyCompiler(STRIA_BIN_PATH, "bootstrap"));

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHost->native.string(), "selfhost"));
#endif
}

TEST(EmitCTest, FallibleNeverCatchAndTryParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_never_catch");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr const char* kSrc = R"stria(module never_catch_test

enum ErrA { A1 }
enum ErrB { B1 }

type DistinctCode = distinct u32

cap FailCap {
    fn fail_cap(code: u32) -> Never fails u32
}

fn always_fail_u32(code: u32) -> Never fails u32 {
    fail code
}

fn always_fail_cap_u32(code: u32) -> Never fails u32 {
    fail code
}

fn always_fail_str(tag: Str) -> Never needs Alloc fails String {
    fail String.from_str(tag)
}

fn always_fail_a() -> Never fails ErrA {
    fail ErrA.A1
}

fn maybe_fail_distinct(do_fail: bool, c: u32) -> DistinctCode fails u32 {
    if do_fail {
        fail c
    }
    DistinctCode.new(c +% 10u32)
}

fn catch_value_u32(c: u32) -> u32 {
    let v: u32 = always_fail_u32(c) catch |e| {
        e +% 1u32
    }
    v
}

fn catch_bare_expr(c: u32) -> u32 {
    always_fail_u32(c) catch |e| e +% 7u32
}

fn catch_with_trace(c: u32) -> u32 {
    var mark: u32 = 0x5a5a5a50u32
    mark = mark +% 9u32
    let res: u32 = always_fail_u32(c) catch |e, trace| {
        if ErrorTrace.len(trace) > 0usize { e +% 1u32 } else { e }
    }
    if (c +% mark) == 0u32 { 0u32 } else { res }
}

fn catch_value_owning(c: u32) -> String needs Alloc {
    always_fail_u32(c) catch |e| {
        String.fmt("err={}", e)
    }
}

fn catch_lir_string(c: u32) -> String needs Alloc {
    always_fail_u32(c) catch |_| {
        String.from_str("lir-str")
    }
}

fn catch_move_err_bare() -> String needs Alloc {
    always_fail_str("delta") catch |e| e
}

fn catch_move_err_block() -> String needs Alloc {
    always_fail_str("epsilon") catch |e| {
        e
    }
}

fn catch_owning_err_named() -> usize needs Alloc {
    always_fail_str("alpha") catch |e| {
        String.len(e)
    }
}

fn catch_owning_err_discard() -> usize needs Alloc {
    always_fail_str("beta") catch |_| {
        77usize
    }
}

fn catch_return_stmt(c: u32) -> u32 {
    always_fail_u32(c) catch |e| {
        return e +% 5u32
    }
}

fn catch_return_val(c: u32) -> u32 {
    let x: u32 = always_fail_u32(c) catch |e| {
        return e +% 6u32
    }
    x +% 100u32
}

fn catch_owning_err_return() -> usize needs Alloc {
    always_fail_str("gamma") catch |e| {
        return String.len(e) + 10usize
    }
}

fn catch_refail(c: u32) -> Never fails u32 {
    always_fail_u32(c) catch |e| {
        fail e +% 3u32
    }
}

fn catch_break(c: u32) -> u32 {
    var out: u32 = 0u32
    loop {
        always_fail_u32(c) catch |e| {
            out = e +% 2u32
            break
        }
    }
    out
}

fn catch_discard(c: u32) -> u32 {
    var side: u32 = 0u32
    always_fail_u32(c) catch |e| {
        side = e +% 4u32
    }
    side
}

fn catch_in_if(flag: bool) -> u32 {
    if flag {
        always_fail_u32(31u32) catch |e| e
    } else {
        32u32
    }
}

fn catch_in_match(tag: u32) -> u32 {
    match tag {
        0u32 => always_fail_u32(41u32) catch |e| e,
        _ => 42u32,
    }
}

fn catch_in_defer(inout acc: u32) {
    defer {
        always_fail_u32(51u32) catch |e| {
            acc = acc +% e
        }
    }
}

fn catch_distinct_lhs(do_fail: bool, c: u32) -> u32 {
    let d: DistinctCode = maybe_fail_distinct(do_fail, c) catch |e| DistinctCode.new(e +% 1u32)
    DistinctCode.raw(d)
}

fn try_never_tail(c: u32, inout log_acc: u32) -> Never fails u32 {
    var tag: u32 = 0x13572460u32
    tag = tag +% 8u32
    errdefer {
        log_acc = log_acc +% 100u32
    }
    always_fail_u32(c +% tag)?
}

fn try_never_in_val_fn(c: u32) -> u32 fails u32 {
    var tag: u32 = 0x24681350u32
    tag = tag +% 7u32
    let v: u32 = always_fail_u32(c +% tag)?
    v +% 999u32
}

fn try_never_widen() -> Never fails ErrA | ErrB {
    always_fail_a()?
}

fn try_never_in_if(do_fail: bool, c: u32) -> u32 fails u32 {
    var tag: u32 = 0x35792460u32
    tag = tag +% 6u32
    if do_fail {
        always_fail_u32(c +% tag)?
    } else {
        5u32
    }
}

fn closure_never_catch(c: u32) -> u32 {
    let base: u32 = 30u32
    let f = |x: u32| -> Never fails u32 { fail x +% base }
    f(c) catch |e| {
        e +% 1u32
    }
}

fn closure_never_catch_owning(c: u32) -> String needs Alloc {
    let base: u32 = 40u32
    let f = |x: u32| -> Never fails u32 { fail x +% base }
    f(c) catch |e| {
        String.fmt("cls={}", e)
    }
}

fn cap_never_catch(c: u32) -> String needs Alloc, FailCap {
    FailCap.fail_cap(c) catch |e| {
        String.fmt("cap={}", e)
    }
}

fn main() needs Alloc {
    let owned = catch_value_owning(7u32)
    let lir_str = catch_lir_string(3u32)
    let moved_bare = catch_move_err_bare()
    let moved_blk = catch_move_err_block()
    let cls_owned = closure_never_catch_owning(6u32)
    var cap_owned = String.new()
    with FailCap = FailCap.{ fail_cap: always_fail_cap_u32 } {
        cap_owned = cap_never_catch(55u32)
    }
    let refail_v = catch_refail(10u32) catch |e| { e }
    var acc: u32 = 0u32
    let try_tail_v = try_never_tail(11u32, inout acc) catch |e| { e }
    let try_val_v = try_never_in_val_fn(12u32) catch |e| { e }
    let widen_v: u32 = try_never_widen() catch |e| match e {
        ErrA(_) => 91u32,
        ErrB(_) => 92u32,
    }
    let if_fail_v = try_never_in_if(true, 77u32) catch |e| e
    let if_ok_v = try_never_in_if(false, 77u32) catch |e| e
    var defer_acc: u32 = 0u32
    catch_in_defer(inout defer_acc)

    io.println(catch_value_u32(42u32))
    io.println(catch_bare_expr(10u32))
    io.println(catch_with_trace(19u32))
    io.println(String.as_str(owned))
    io.println(String.as_str(lir_str))
    io.println(String.as_str(moved_bare))
    io.println(String.as_str(moved_blk))
    io.println(String.as_str(cls_owned))
    io.println(String.as_str(cap_owned))
    io.println(catch_owning_err_named())
    io.println(catch_owning_err_discard())
    io.println(catch_return_stmt(10u32))
    io.println(catch_return_val(10u32))
    io.println(catch_owning_err_return())
    io.println(refail_v)
    io.println(catch_break(20u32))
    io.println(catch_discard(9u32))
    io.println(catch_in_if(true))
    io.println(catch_in_if(false))
    io.println(catch_in_match(0u32))
    io.println(catch_in_match(1u32))
    io.println(defer_acc)
    io.println(catch_distinct_lhs(true, 60u32))
    io.println(catch_distinct_lhs(false, 60u32))
    io.println(try_tail_v)
    io.println(acc)
    io.println(try_val_v)
    io.println(widen_v)
    io.println(if_fail_v)
    io.println(if_ok_v)
    io.println(closure_never_catch(8u32))
}
)stria";

    const auto srcPath = guard.path() / "never_catch.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));
    constexpr std::string_view kExpectedC11Stdout =
        "43\n17\n20\nerr=7\nlir-str\ndelta\nepsilon\ncls=46\ncap="
        "55\n5\n77\n15\n16\n15\n13\n22\n13\n31\n32\n41\n42\n51\n"
        "61\n70\n324478067\n100\n610800483\n91\n897131699\n5\n39\n";

    auto verifyCompiler = [&](const std::string& striaBin, const std::string& tag) {
        const auto cFile = guard.path() / (tag + "_never_catch.c");
        const ProcResult emitRes = runCommand({striaBin, "emit-c", srcPath.string(), "-o", cFile.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << tag << " emit-c:\n" << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << tag << " emit-c:\n" << emitRes.stderrText;

        const std::string cSrc = readWholeTextFile(cFile);
        ASSERT_FALSE(cSrc.empty()) << tag;

        const std::string catchValBody = findFunctionBody(cSrc, "fn_catch_value_u32(");
        const std::string tryTailBody = findFunctionBody(cSrc, "fn_try_never_tail(");
        ASSERT_FALSE(catchValBody.empty()) << tag;
        ASSERT_FALSE(tryTailBody.empty()) << tag;
        EXPECT_NE(catchValBody.find("stria_trap(\"unreachable\")"), std::string::npos) << tag << ":\n" << catchValBody;
        EXPECT_NE(tryTailBody.find("stria_trap(\"unreachable\")"), std::string::npos) << tag << ":\n" << tryTailBody;

        ASSERT_NO_FATAL_FAILURE(compileAndVerifyStrictC11(cFile, guard.path(), tag, {}, 0, kExpectedC11Stdout));
    };

    ASSERT_NO_FATAL_FAILURE(verifyCompiler(STRIA_BIN_PATH, "bootstrap"));

    // Verify bare catch handler consumes affine locals in both bootstrap and self-hosted sema.
    const auto uamPath = guard.path() / "catch_uam.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(uamPath, R"stria(module catch_uam_test

fn always_fail() -> Never fails u32 {
    fail 1u32
}

fn bad() -> String needs Alloc {
    let s = String.from_str("hi")
    let out = always_fail() catch |_| s
    let _ = String.len(s)
    out
}

fn main() needs Alloc {
    let _ = bad()
}
)stria"));

    const ProcResult bootUam = runCommand({STRIA_BIN_PATH, "check", uamPath.string()});
    EXPECT_NE(bootUam.exitCode, 0);
    EXPECT_NE(bootUam.stderrText.find("E_SEMA_USE_AFTER_MOVE"), std::string::npos) << bootUam.stderrText;

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHost->native.string(), "selfhost"));

    const ProcResult selfUam = runCommand({selfHost->native.string(), "check", uamPath.string()});
    EXPECT_NE(selfUam.exitCode, 0);
    EXPECT_NE(selfUam.stderrText.find("E_SEMA_USE_AFTER_MOVE"), std::string::npos) << selfUam.stderrText;

    const auto natBin = guard.path() / "never_catch_native";
    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const ProcResult natBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()},
        {{"PATH", ""}, {"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(natBuild.exitCode, 0) << "native build:\n" << natBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << "native run:\n" << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    // The native ELF64 backend leaves ErrorTrace empty, so catch_with_trace prints 19 instead of 20.
    constexpr std::string_view kExpectedNativeStdout =
        "43\n17\n19\nerr=7\nlir-str\ndelta\nepsilon\ncls=46\ncap="
        "55\n5\n77\n15\n16\n15\n13\n22\n13\n31\n32\n41\n42\n51\n"
        "61\n70\n324478067\n100\n610800483\n91\n897131699\n5\n39\n";
    EXPECT_EQ(natRun.stdoutText, kExpectedNativeStdout);

    // Verify that Mem2Reg folds the mutable tags in all three Never-try functions through LIR lowering.
    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        const std::string_view dis = disRes.stdoutText;
        EXPECT_NE(dis.find("0x13572468"), std::string_view::npos) << "try_never_tail did not lower via LIR";
        EXPECT_EQ(dis.find("0x13572460"), std::string_view::npos) << "unfolded try_never_tail probe remained";
        EXPECT_NE(dis.find("0x24681357"), std::string_view::npos) << "try_never_in_val_fn did not lower via LIR";
        EXPECT_EQ(dis.find("0x24681350"), std::string_view::npos) << "unfolded try_never_in_val_fn probe remained";
        EXPECT_NE(dis.find("0x35792466"), std::string_view::npos) << "try_never_in_if did not lower via LIR";
        EXPECT_EQ(dis.find("0x35792460"), std::string_view::npos) << "unfolded try_never_in_if probe remained";

        EXPECT_NE(dis.find("0x5a5a5a59"), std::string_view::npos) << "catch_with_trace did not lower via LIR";
        EXPECT_EQ(dis.find("0x5a5a5a50"), std::string_view::npos) << "unfolded catch_with_trace probe remained";
    }
#endif
}

TEST(EmitCTest, FoldedFloatConstantsPreserveExactIeee754BitsAcrossBootstrapAndSelfHost)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }
    const std::string& cc = compilers[0];

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_emit_c_float_hex");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto srcPath = guard.path() / "float_consts.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module float_consts
import std/io as io
import std/math as math

struct Coeffs {
    pi64: f64,
    tau64: f64,
    inv32k: f32,
    inv2g: f32,
    sub64: f64,
    sub32: f32,
}

const PI_64: f64 = math.PI
const TAU_64: f64 = math.TAU
const PI_32: f32 = 3.14159265358979323846f32
const TAU_32: f32 = 2.0f32 * PI_32
const INV_32768_F32: f32 = 1.0f32 / 32768.0f32
const INV_8388608_F32: f32 = 1.0f32 / 8388608.0f32
const INV_2147483648_F32: f32 = 1.0f32 / 2147483648.0f32
const THIRD_F32: f32 = 1.0f32 / 3.0f32
const THIRD_F64: f64 = 1.0 / 3.0
const SUB_32: f32 = 1.401298464324817e-45f32
const NEG_SUB_32: f32 = -SUB_32
const SUB_64: f64 = 4.9406564584124654e-324
const NEG_SUB_64: f64 = -SUB_64
const MAX_32: f32 = 3.4028234663852886e+38f32
const MAX_64: f64 = 1.7976931348623157e+308
const POS_ZERO_32: f32 = 0.0f32
const NEG_ZERO_32: f32 = -0.0f32
const POS_ZERO_64: f64 = 0.0
const NEG_ZERO_64: f64 = -0.0

const STATIC_COEFFS: Coeffs = Coeffs.{
    pi64: PI_64,
    tau64: TAU_64,
    inv32k: INV_32768_F32,
    inv2g: INV_2147483648_F32,
    sub64: SUB_64,
    sub32: SUB_32,
}
const STATIC_ARR: [f64; 3] = [PI_64, THIRD_F64, SUB_64]

fn main() -> i32 {
    io.println(bitcast.[u64](PI_64))
    io.println(bitcast.[u64](TAU_64))
    io.println(bitcast.[u32](PI_32))
    io.println(bitcast.[u32](TAU_32))
    io.println(bitcast.[u32](INV_32768_F32))
    io.println(bitcast.[u32](INV_8388608_F32))
    io.println(bitcast.[u32](INV_2147483648_F32))
    io.println(bitcast.[u32](THIRD_F32))
    io.println(bitcast.[u64](THIRD_F64))
    io.println(bitcast.[u32](SUB_32))
    io.println(bitcast.[u32](NEG_SUB_32))
    io.println(bitcast.[u64](SUB_64))
    io.println(bitcast.[u64](NEG_SUB_64))
    io.println(bitcast.[u32](MAX_32))
    io.println(bitcast.[u64](MAX_64))
    io.println(bitcast.[u32](POS_ZERO_32))
    io.println(bitcast.[u32](NEG_ZERO_32))
    io.println(bitcast.[u64](POS_ZERO_64))
    io.println(bitcast.[u64](NEG_ZERO_64))
    io.println(bitcast.[u64](STATIC_COEFFS.pi64))
    io.println(bitcast.[u64](STATIC_COEFFS.tau64))
    io.println(bitcast.[u32](STATIC_COEFFS.inv32k))
    io.println(bitcast.[u32](STATIC_COEFFS.inv2g))
    io.println(bitcast.[u64](STATIC_COEFFS.sub64))
    io.println(bitcast.[u32](STATIC_COEFFS.sub32))
    io.println(bitcast.[u64](STATIC_ARR[1usize]))
    0
}
)stria"));

    constexpr std::string_view kExpectedStdout =
        "4614256656552045848\n"
        "4618760256179416344\n"
        "1078530011\n"
        "1086918619\n"
        "939524096\n"
        "872415232\n"
        "805306368\n"
        "1051372203\n"
        "4599676419421066581\n"
        "1\n"
        "2147483649\n"
        "1\n"
        "9223372036854775809\n"
        "2139095039\n"
        "9218868437227405311\n"
        "0\n"
        "2147483648\n"
        "0\n"
        "9223372036854775808\n"
        "4614256656552045848\n"
        "4618760256179416344\n"
        "939524096\n"
        "805306368\n"
        "1\n"
        "1\n"
        "4599676419421066581\n";

    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    auto verifyCompiler = [&](const std::string& striaBin, const std::string& tag, std::string& outC) {
        const auto cPath = guard.path() / (tag + ".c");
        const auto exePath = guard.path() / (tag + ".out");
        const ProcResult emitRes = StriaTest::runCommandWithEnv(
            {striaBin, "emit-c", srcPath.string(), "-o", cPath.string()}, {{"STRIA_STD_DIR", stdDir}});
        ASSERT_EQ(emitRes.exitCode, 0) << tag << " emit-c:\n" << emitRes.stderrText;
        outC = readWholeTextFile(cPath);
        ASSERT_FALSE(outC.empty()) << tag;

        EXPECT_NE(outC.find("0x1.921fb54442d18p+1"), std::string::npos) << tag;
        EXPECT_NE(outC.find("0x1.921fb54442d18p+2"), std::string::npos) << tag;
        EXPECT_NE(outC.find("0x1.921fb6p+1f"), std::string::npos) << tag;
        EXPECT_NE(outC.find("0x1.000000p-15f"), std::string::npos) << tag;
        EXPECT_NE(outC.find("0x1.000000p-23f"), std::string::npos) << tag;
        EXPECT_NE(outC.find("0x1.000000p-31f"), std::string::npos) << tag;
        EXPECT_NE(outC.find("0x0.000002p-126f"), std::string::npos) << tag;
        EXPECT_NE(outC.find("0x0.0000000000001p-1022"), std::string::npos) << tag;
        EXPECT_NE(outC.find("0x1.fffffep+127f"), std::string::npos) << tag;
        EXPECT_NE(outC.find("0x1.fffffffffffffp+1023"), std::string::npos) << tag;
        EXPECT_NE(outC.find("((float)(-0.0f))"), std::string::npos) << tag;
        EXPECT_NE(outC.find("((double)(-0.0))"), std::string::npos) << tag;

        const ProcResult ccRes =
            runCommand({cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-Wno-overlength-strings",
                        cPath.string(), "-o", exePath.string(), "-lm", "-pthread"});
        ASSERT_EQ(ccRes.exitCode, 0) << tag << " cc:\n" << ccRes.stderrText;

        const ProcResult runRes = runCommand({exePath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << tag << " run:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << tag << " stderr:\n" << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, kExpectedStdout) << tag;
    };

    std::string bootC;
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(STRIA_BIN_PATH, "bootstrap", bootC));

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHostGen2 = StriaTest::ensureSelfHostGen2(cc);
    ASSERT_TRUE(selfHostGen2.has_value()) << selfHostGen2.error();
    ASSERT_FALSE(selfHostGen2->gen2.empty());
    const auto selfHostNative = StriaTest::ensureSelfHostNative(cc);
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();
    ASSERT_FALSE(selfHostNative->native.empty());
    std::string gen2C;
    std::string nativeC;
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHostGen2->gen2.string(), "selfhost_gen2_c11", gen2C));
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHostNative->native.string(), "selfhost_native", nativeC));
    EXPECT_EQ(gen2C, nativeC);
#endif

    // Verify C API headers also emit exact hex float macros under strict C11.
    const auto libPath = guard.path() / "float_hdr_lib.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(libPath, R"stria(module float_hdr_lib
import std/math as math

pub const PI_64: f64 = math.PI
pub const INV_32768_F32: f32 = 1.0f32 / 32768.0f32
pub const SUB_32: f32 = 1.401298464324817e-45f32
pub const SUB_64: f64 = 4.9406564584124654e-324

pub fn touch(x: f64) -> f64 {
    x + PI_64
}
)stria"));

    auto verifyHeader = [&](const std::string& striaBin, const std::string& tag, std::string& outH) {
        const auto libC = guard.path() / (tag + "_hdr.c");
        const auto libH = guard.path() / (tag + "_hdr.h");
        const ProcResult res = StriaTest::runCommandWithEnv(
            {striaBin, "emit-c", libPath.string(), "--lib", "--emit-header", libH.string(), "-o", libC.string()},
            {{"STRIA_STD_DIR", stdDir}});
        ASSERT_EQ(res.exitCode, 0) << tag << " emit-header:\n" << res.stderrText;
        outH = readWholeTextFile(libH);
        EXPECT_NE(outH.find("0x1.921fb54442d18p+1"), std::string::npos) << tag << ":\n" << outH;
        EXPECT_NE(outH.find("0x1.000000p-15f"), std::string::npos) << tag << ":\n" << outH;
        EXPECT_NE(outH.find("0x0.000002p-126f"), std::string::npos) << tag << ":\n" << outH;
        EXPECT_NE(outH.find("0x0.0000000000001p-1022"), std::string::npos) << tag << ":\n" << outH;

        const auto hdrCheckC = guard.path() / (tag + "_hdr_check.c");
        ASSERT_TRUE(
            StriaTest::writeTextFile(hdrCheckC,
                                     "#include \"" + libH.string()
                                         + "\"\nint main(void) { return (float_hdr_lib_PI_64 > 3.14 && "
                                           "float_hdr_lib_INV_32768_F32 > 0.0f && float_hdr_lib_SUB_32 > 0.0f && "
                                           "float_hdr_lib_SUB_64 > 0.0) ? 0 : 1; }\n"));
        const auto hdrCheckBin = guard.path() / (tag + "_hdr_check.out");
        const ProcResult ccHdr = runCommand({cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                             hdrCheckC.string(), "-o", hdrCheckBin.string()});
        ASSERT_EQ(ccHdr.exitCode, 0) << tag << " cc header:\n" << ccHdr.stderrText;
        const ProcResult runHdr = runCommand({hdrCheckBin.string()});
        ASSERT_EQ(runHdr.exitCode, 0) << tag << " run header:\n" << runHdr.stderrText;
    };

    std::string bootH;
    ASSERT_NO_FATAL_FAILURE(verifyHeader(STRIA_BIN_PATH, "bootstrap", bootH));
#if defined(__linux__) && defined(__x86_64__)
    std::string gen2H;
    std::string nativeH;
    ASSERT_NO_FATAL_FAILURE(verifyHeader(selfHostGen2->gen2.string(), "selfhost_gen2_c11", gen2H));
    ASSERT_NO_FATAL_FAILURE(verifyHeader(selfHostNative->native.string(), "selfhost_native", nativeH));
    EXPECT_EQ(bootH, gen2H);
    EXPECT_EQ(gen2H, nativeH);
#endif
}

TEST(EmitCTest, MatchBorrowDroppableEnumZeroDropParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_match_borrow_drop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"stria(module match_borrow_drop
import std/io as io
import std/mem as mem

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

struct Tracked {
    buf: Vec[u8],
}

enum Runtime {
    Live(Tracked, u32),
    Null,
}

struct Inner {
    runtime: Runtime,
}

struct System {
    runtime: Runtime,
    inner: Inner,
    opt: Option[Tracked],
}

fn make_tracked(seed: u8) -> Tracked needs Alloc {
    var b = Vec.[u8].with_capacity(8usize)
    Vec.push(inout b, seed)
    Vec.push(inout b, seed +% 1u8)
    Tracked.{ buf: move b }
}

fn make_runtime(id: u32) -> Runtime needs Alloc {
    Runtime.Live(make_tracked(u8.trunc(id)), id)
}

fn sys_is_live(in self: System) -> bool {
    match self.runtime {
        .Live(_, _) => true,
        _ => false,
    }
}

fn is_live_inout(inout self: System) -> bool {
    match self.runtime {
        .Live(_, _) => true,
        _ => false,
    }
}

fn live_id_guarded(in self: System, want: u32) -> u32 {
    match self.runtime {
        .Live(_, id) if id == want => id,
        _ => 0u32,
    }
}

fn is_inner_live(in self: System) -> bool {
    match self.inner.runtime {
        .Live(_, _) => true,
        _ => false,
    }
}

fn has_opt(in self: System) -> bool {
    match self.opt {
        .Some(_) => true,
        .None => false,
    }
}

@flat
struct Meta {
    id: u32,
    tag: u32,
}

enum MetaRuntime {
    Live(Tracked, Meta),
    Null,
}

struct MetaSys {
    rt: MetaRuntime,
}

enum SyncRuntime {
    Live(Atomic[u32], Tracked),
    Null,
}

struct SyncSys {
    rt: SyncRuntime,
}

fn check_vec_elem(in v: Vec[Runtime], idx: usize) -> u32 {
    match v[idx] {
        .Live(_, id) => id,
        .Null => 0u32,
    }
}

fn check_slice_elem(s: view [Runtime], idx: usize) -> u32 {
    match s[idx] {
        .Live(_, id) => id,
        .Null => 0u32,
    }
}

fn is_sync_live(in self: SyncSys) -> bool {
    match self.rt {
        .Live(_, _) => true,
        .Null => false,
    }
}

fn take_meta_and_reset(inout self: MetaSys) -> u32 {
    match self.rt {
        .Live(_, m) => {
            self.rt = MetaRuntime.Null
            m.id + m.tag
        }
        .Null => 0u32,
    }
}

fn check_arr_elem(in arr: [Runtime; 2], idx: usize) -> u32 {
    match arr[idx] {
        .Live(_, id) => id,
        .Null => 0u32,
    }
}

fn call_check(in f: fn() -> bool) -> bool {
    f()
}

enum PairEnum {
    Empty,
    PairNum(i64, i64),
}

// Multi-payload Copy-only MatchBorrow inside a capturing-closure function tests GP register preservation (R10) across payload bindings.
fn ast_multi_payload_borrow(x: i64, y: i64) -> i64 {
    let keep0: i64 = x + 1i64
    let keep1: i64 = x + 2i64
    let keep2: i64 = x + 3i64
    let keep3: i64 = x + 4i64
    let keep4: i64 = x + 5i64
    let keep5: i64 = x + 6i64
    let tv = PairEnum.PairNum(x, y)
    var acc: i64 = match tv {
        .Empty => 0i64,
        .PairNum(a, b) => (a * 10i64) + b,
    }
    let keep_sum = keep0 + keep1 + keep2 + keep3 + keep4 + keep5
    if call_check(|| acc > 0i64) {
        acc = acc + keep_sum
    }
    acc
}

// Capturing closure forces the native AST emitter path in addition to SSA LIR.
fn is_live_ast(in self: System) -> bool {
    call_check(|| {
        match self.runtime {
            .Live(_, _) => true,
            _ => false,
        }
    })
}

fn main() needs Alloc {
    // 1. Borrowing matches on in self, inout self, nested fields, Option, and closures do not drop live values. Each field drops once on exit.
    var a1 = CountingAlloc.new(4096usize)
    with Alloc = inout a1 {
        var sys = System.{
            runtime: make_runtime(42u32),
            inner: Inner.{ runtime: make_runtime(7u32) },
            opt: Option.Some(make_tracked(9u8)),
        }
        var live_hits: u32 = 0u32
        for _ in 0u32..5u32 {
            if sys_is_live(in sys) { live_hits = live_hits + 1u32 }
        }
        assert(live_hits == 5u32)
        assert(is_live_inout(inout sys))
        assert(live_id_guarded(in sys, 42u32) == 42u32)
        assert(live_id_guarded(in sys, 99u32) == 0u32)
        assert(is_inner_live(in sys))
        assert(has_opt(in sys))
        var ast_hits: u32 = 0u32
        for _ in 0u32..5u32 {
            if is_live_ast(in sys) { ast_hits = ast_hits + 1u32 }
        }
        assert(ast_hits == 5u32)
    }
    assert(a1.alloc_calls == 3usize)
    assert(a1.free_calls == 3usize)
    assert(a1.cur_live == 0usize)

    // 2. Local variable borrowed by match stays live and usable, then drops once at scope exit.
    var a2 = CountingAlloc.new(4096usize)
    with Alloc = inout a2 {
        let r = make_runtime(11u32)
        let id1 = match r {
            .Live(_, id) => id,
            .Null => 0u32,
        }
        let id2 = match r {
            .Live(_, id) => id,
            .Null => 0u32,
        }
        assert(id1 == 11u32)
        assert(id2 == 11u32)
    }
    assert(a2.alloc_calls == 1usize)
    assert(a2.free_calls == 1usize)
    assert(a2.cur_live == 0usize)

    // 3. Matching an array element leaves it live during the match and drops it once at scope exit.
    var a3 = CountingAlloc.new(4096usize)
    with Alloc = inout a3 {
        let arr: [Runtime; 2] = [make_runtime(21u32), Runtime.Null]
        assert(check_arr_elem(in arr, 0usize) == 21u32)
        assert(check_arr_elem(in arr, 0usize) == 21u32)
        assert(check_arr_elem(in arr, 1usize) == 0u32)
    }
    assert(a3.alloc_calls == 1usize)
    assert(a3.free_calls == 1usize)
    assert(a3.cur_live == 0usize)

    // 4. Genuine rvalue temporary drops exactly once when match exits.
    var a4 = CountingAlloc.new(4096usize)
    with Alloc = inout a4 {
        let ok = match make_runtime(55u32) {
            .Live(_, id) => id == 55u32,
            .Null => false,
        }
        assert(ok)
    }
    assert(a4.alloc_calls == 1usize)
    assert(a4.free_calls == 1usize)
    assert(a4.cur_live == 0usize)

    // 5. Explicit `match move r` consumes and drops exactly once.
    var a5 = CountingAlloc.new(4096usize)
    with Alloc = inout a5 {
        let r = make_runtime(66u32)
        let ok = match move r {
            .Live(_, id) => id == 66u32,
            .Null => false,
        }
        assert(ok)
    }
    assert(a5.alloc_calls == 1usize)
    assert(a5.free_calls == 1usize)
    assert(a5.cur_live == 0usize)

    // 6. Owning match binding non-Copy payload consumes local and drops payload once.
    var a6 = CountingAlloc.new(4096usize)
    with Alloc = inout a6 {
        let r = make_runtime(77u32)
        let n = match r {
            .Live(t, id) => u32.trunc(Vec.len(t.buf)) + id,
            .Null => 0u32,
        }
        assert(n == 79u32)
    }
    assert(a6.alloc_calls == 1usize)
    assert(a6.free_calls == 1usize)
    assert(a6.cur_live == 0usize)

    // 7. Borrowing match on Vec[Runtime][i] and view [Runtime][i] leaves elements live until scope exit.
    var a7 = CountingAlloc.new(4096usize)
    with Alloc = inout a7 {
        var v = Vec.[Runtime].with_capacity(2usize)
        Vec.push(inout v, make_runtime(31u32))
        Vec.push(inout v, Runtime.Null)
        assert(check_vec_elem(in v, 0usize) == 31u32)
        assert(check_vec_elem(in v, 1usize) == 0u32)
        let s = Vec.as_slice(v)
        assert(check_slice_elem(s, 0usize) == 31u32)
        assert(check_slice_elem(s, 0usize) == 31u32)
        assert(check_slice_elem(s, 1usize) == 0u32)
    }
    assert(a7.alloc_calls == 2usize)
    assert(a7.free_calls == 2usize)
    assert(a7.cur_live == 0usize)

    // 8. Borrowing match on a tuple field leaves the tuple element live until scope exit.
    var a8 = CountingAlloc.new(4096usize)
    with Alloc = inout a8 {
        let pair = (make_runtime(33u32), 5u32)
        let id1 = match pair.0 {
            .Live(_, id) => id,
            .Null => 0u32,
        }
        let id2 = match pair.0 {
            .Live(_, id) => id,
            .Null => 0u32,
        }
        assert(id1 == 33u32)
        assert(id2 == 33u32)
        assert(pair.1 == 5u32)
    }
    assert(a8.alloc_calls == 1usize)
    assert(a8.free_calls == 1usize)
    assert(a8.cur_live == 0usize)

    // 9. Borrowing match on an interior-mutable non-Copy enum field on in self leaves it live until scope exit.
    var a9 = CountingAlloc.new(4096usize)
    with Alloc = inout a9 {
        let sync_sys = SyncSys.{
            rt: SyncRuntime.Live(Atomic.[u32].new(1u32), make_tracked(4u8)),
        }
        assert(is_sync_live(in sync_sys))
        assert(is_sync_live(in sync_sys))
        assert(is_sync_live(in sync_sys))
    }
    assert(a9.alloc_calls == 1usize)
    assert(a9.free_calls == 1usize)
    assert(a9.cur_live == 0usize)

    // 10. Mutating inout self inside a MatchBorrow arm body after binding a @flat Copy payload drops the old value once.
    var a10 = CountingAlloc.new(4096usize)
    with Alloc = inout a10 {
        var meta_sys = MetaSys.{
            rt: MetaRuntime.Live(make_tracked(8u8), Meta.{ id: 40u32, tag: 2u32 }),
        }
        assert(take_meta_and_reset(inout meta_sys) == 42u32)
        assert(take_meta_and_reset(inout meta_sys) == 0u32)
    }
    assert(a10.alloc_calls == 1usize)
    assert(a10.free_calls == 1usize)
    assert(a10.cur_live == 0usize)

    // 11. Multi-payload Copy-only MatchBorrow in native AST preserves call-free GP registers across bindings.
    assert(ast_multi_payload_borrow(17i64, 25i64) == 318i64)

    io.println("match-borrow-ok")
}
)stria";

    const auto srcPath = guard.path() / "match_borrow_drop.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    // Bootstrap strict C11 (-Wall -Wextra -Wpedantic -Werror + ASan/UBSan).
    const auto bootCPath = guard.path() / "match_borrow_boot.c";
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", srcPath.string(), "-o", bootCPath.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << "bootstrap emit-c:\n" << bootEmit.stderrText;
    compileAndVerifyStrictC11(bootCPath, guard.path(), "match_borrow_boot", {}, 0, "match-borrow-ok\n");

    // Multi-module qualified enum variant patterns (`dep.Runtime.Live(...)`) classify borrowing and owning matches
    // cleanly.
    const auto modDir = guard.path() / "qual_mod";
    ASSERT_TRUE(StriaTest::writeTextFile(modDir / "dep.stria", R"stria(module dep
pub struct Tracked {
    buf: Vec[u8],
}
pub enum Runtime {
    Live(Tracked, u32),
    Null,
}
pub fn make_runtime(id: u32) -> Runtime needs Alloc {
    var b = Vec.[u8].with_capacity(4usize)
    Vec.push(inout b, 1u8)
    Runtime.Live(Tracked.{ buf: move b }, id)
}
)stria"));
    const auto qualOkPath = modDir / "main_ok.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(qualOkPath, R"stria(module main_ok
import std/io as io
import dep as dep
struct Holder {
    rt: dep.Runtime,
}
fn read_id(in self: Holder) -> u32 {
    match self.rt {
        dep.Runtime.Live(_, id) => id,
        dep.Runtime.Null => 0u32,
    }
}
fn main() needs Alloc {
    let h = Holder.{ rt: dep.make_runtime(88u32) }
    assert(read_id(in h) == 88u32)
    assert(read_id(in h) == 88u32)
    io.println("qual-ok")
}
)stria"));
    const auto qualBadPath = modDir / "main_bad.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(qualBadPath, R"stria(module main_bad
import dep as dep
struct Holder {
    rt: dep.Runtime,
}
fn bad(in self: Holder) -> usize {
    match self.rt {
        dep.Runtime.Live(t, _) => Vec.len(t.buf),
        dep.Runtime.Null => 0usize,
    }
}
)stria"));
    const ProcResult qualBootRun = runCommand({STRIA_BIN_PATH, "run", qualOkPath.string()});
    ASSERT_EQ(qualBootRun.exitCode, 0) << "bootstrap qual run:\n" << qualBootRun.stderrText;
    EXPECT_EQ(qualBootRun.stdoutText, "qual-ok\n");
    const ProcResult qualBootBad = runCommand({STRIA_BIN_PATH, "check", qualBadPath.string(), "--json"});
    EXPECT_NE(qualBootBad.exitCode, 0) << qualBootBad.stdoutText;
    EXPECT_NE(qualBootBad.stdoutText.find("\"code\":\"E_SEMA_PARTIAL_MOVE\""), std::string::npos)
        << qualBootBad.stdoutText;

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    // Self-hosted strict C11 (-Wall -Wextra -Wpedantic -Werror + ASan/UBSan).
    const auto selfCPath = guard.path() / "match_borrow_self.c";
    const ProcResult selfEmit = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "emit-c", srcPath.string(), "-o", selfCPath.string()}, {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(selfEmit.exitCode, 0) << "self-host emit-c:\n" << selfEmit.stderrText;
    compileAndVerifyStrictC11(selfCPath, guard.path(), "match_borrow_self", {}, 0, "match-borrow-ok\n");

    // Self-hosted multi-module qualified enum variant pattern parity.
    const ProcResult qualSelfRun = StriaTest::runCommandWithEnv({selfHost->native.string(), "run", qualOkPath.string()},
                                                                {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(qualSelfRun.exitCode, 0) << "self-host qual run:\n" << qualSelfRun.stderrText;
    EXPECT_EQ(qualSelfRun.stdoutText, "qual-ok\n");
    const ProcResult qualSelfBad = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "check", qualBadPath.string(), "--json"}, {{"STRIA_STD_DIR", stdDir}});
    EXPECT_NE(qualSelfBad.exitCode, 0) << qualSelfBad.stdoutText;
    EXPECT_NE(qualSelfBad.stdoutText.find("\"code\":\"E_SEMA_PARTIAL_MOVE\""), std::string::npos)
        << qualSelfBad.stdoutText;

    // Self-hosted native x86-64 ELF64 (LIR + AST) run.
    const auto natBin = guard.path() / "match_borrow_drop_native";
    const ProcResult natBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()},
        {{"PATH", ""}, {"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(natBuild.exitCode, 0) << "native build:\n" << natBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << "native run:\n" << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, "match-borrow-ok\n");

    // Verify AArch64 native emission succeeds cleanly on borrowing match over a droppable enum field.
    constexpr std::string_view kA64Src = R"stria(module match_borrow_a64
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked, u32), Null }
struct System { runtime: Runtime }
fn sys_is_live(in self: System) -> bool {
    match self.runtime {
        .Live(_, _) => true,
        _ => false,
    }
}
fn main() -> i32 needs Alloc {
    let sys = System.{ runtime: Runtime.Live(Tracked.{ buf: Vec.[u8].new() }, 42u32) }
    if sys_is_live(in sys) { 0 } else { 1 }
}
)stria";
    const auto a64SrcPath = guard.path() / "match_borrow_a64.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(a64SrcPath, kA64Src));
    const auto a64Bin = guard.path() / "match_borrow_drop_a64";
    const ProcResult a64Build =
        StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--target=aarch64-linux-elf",
                                      a64SrcPath.string(), "-o", a64Bin.string()},
                                     {{"PATH", ""}, {"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(a64Build.exitCode, 0) << "aarch64 build:\n" << a64Build.stderrText;

    // Verify RVSDG query parity and zero DropValue in `sys_is_live`.
    const ProcResult irBoot = StriaTest::runCommandWithEnv(
        {STRIA_BIN_PATH, "query", "ir", srcPath.string(), "sys_is_live", "--json"}, {{"STRIA_STD_DIR", stdDir}});
    const ProcResult irSelf = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "query", "ir", srcPath.string(), "sys_is_live", "--json"},
        {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(irBoot.exitCode, 0) << irBoot.stderrText;
    ASSERT_EQ(irSelf.exitCode, 0) << irSelf.stderrText;
    ASSERT_FALSE(irBoot.stdoutText.empty());
    EXPECT_NE(irBoot.stdoutText.find("\"sys_is_live\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irBoot.stdoutText, irSelf.stdoutText);
    EXPECT_EQ(irBoot.stdoutText.find("\"DropValue\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irBoot.stdoutText;
#endif
}

TEST(EmitCTest, C11DisablesFpContractionAcrossScalarSimdKernelsAndCompilers)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_c11_fp_contract");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    // Include an exact @compute kernel before host functions to catch any trailing FP_CONTRACT DEFAULT reset.
    const auto srcPath = guard.path() / "fp_contract.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module fp_contract
import std/io as io

@flat @layout(std430)
struct KernelParams {
    scale: f32,
    bias: f32,
    count: u32,
}

@compute(wg = (4, 1, 1), fp = .exact)
fn exact_saxpy(gid: u32, p: KernelParams, src: view [f32], dst: view mut [f32]) {
    if gid < p.count {
        dst[gid] = src[gid] * p.scale + p.bias
    }
}

fn scalar_mul_add_f32(a: f32, b: f32, c: f32) -> f32 {
    a * b + c
}

fn scalar_fma_f32(a: f32, b: f32, c: f32) -> f32 {
    f32.fma(a, b, c)
}

fn simd_mul_add_f32(a: f32x4, b: f32x4, c: f32x4) -> f32x4 {
    (a * b) + c
}

fn simd_fma_f32(a: f32x4, b: f32x4, c: f32x4) -> f32x4 {
    vec.fma(a, b, c)
}

fn scalar_mul_add_f64(a: f64, b: f64, c: f64) -> f64 {
    a * b + c
}

fn scalar_fma_f64(a: f64, b: f64, c: f64) -> f64 {
    f64.fma(a, b, c)
}

fn simd_mul_add_f64(a: f64x2, b: f64x2, c: f64x2) -> f64x2 {
    (a * b) + c
}

fn simd_fma_f64(a: f64x2, b: f64x2, c: f64x2) -> f64x2 {
    vec.fma(a, b, c)
}

fn main(args: view [Str]) -> i32 {
    let z32 = f32.from(Slice.len(args)) * 0.0f32
    let z64 = f64.from(Slice.len(args)) * 0.0

    // For f32, (1 + 2^-23)^2 equals 1 + 2^-22 + 2^-46. Two-step rounding gives 0, and FMA keeps 2^-46 (0x28800000).
    let a32 = f32.from_bits(0x3F80_0001u32) + z32
    let b32 = f32.from_bits(0x3F80_0001u32) + z32
    let c32 = f32.from_bits(0xBF80_0002u32) + z32
    let sc32_ma = f32.to_bits(scalar_mul_add_f32(a32, b32, c32))
    let sc32_fma = f32.to_bits(scalar_fma_f32(a32, b32, c32))
    let va32 = f32x4.splat(a32)
    let vb32 = f32x4.splat(b32)
    let vc32 = f32x4.splat(c32)
    let vr32_ma = simd_mul_add_f32(va32, vb32, vc32)
    let vr32_fma = simd_fma_f32(va32, vb32, vc32)
    let dot32 = f32.to_bits(vec.dot(f32x4.new(a32, 1.0f32, 0.0f32, 0.0f32), f32x4.new(b32, c32, 0.0f32, 0.0f32)))

    // For f64, (1 + 2^-27)^2 equals 1 + 2^-26 + 2^-54. Two-step rounding gives 0, and FMA keeps 2^-54 (0x3C90000000000000).
    let a64 = f64.from_bits(0x3FF0_0000_0200_0000u64) + z64
    let b64 = f64.from_bits(0x3FF0_0000_0200_0000u64) + z64
    let c64 = f64.from_bits(0xBFF0_0000_0400_0000u64) + z64
    let sc64_ma = f64.to_bits(scalar_mul_add_f64(a64, b64, c64))
    let sc64_fma = f64.to_bits(scalar_fma_f64(a64, b64, c64))
    let va64 = f64x2.splat(a64)
    let vb64 = f64x2.splat(b64)
    let vc64 = f64x2.splat(c64)
    let vr64_ma = simd_mul_add_f64(va64, vb64, vc64)
    let vr64_fma = simd_fma_f64(va64, vb64, vc64)

    assert(sc32_ma == 0u32)
    assert(f32.to_bits(vr32_ma.x) == sc32_ma)
    assert(f32.to_bits(vr32_ma.w) == sc32_ma)
    assert(dot32 == 0u32)
    assert(sc32_fma == 0x2880_0000u32)
    assert(f32.to_bits(vr32_fma.x) == sc32_fma)
    assert(f32.to_bits(vr32_fma.w) == sc32_fma)

    assert(sc64_ma == 0u64)
    assert(f64.to_bits(vr64_ma.x) == sc64_ma)
    assert(f64.to_bits(vr64_ma.y) == sc64_ma)
    assert(sc64_fma == 0x3C90_0000_0000_0000u64)
    assert(f64.to_bits(vr64_fma.x) == sc64_fma)
    assert(f64.to_bits(vr64_fma.y) == sc64_fma)

    io.println(sc32_ma)
    io.println(f32.to_bits(vr32_ma.x))
    io.println(sc32_fma)
    io.println(f32.to_bits(vr32_fma.x))
    io.println(sc64_ma)
    io.println(f64.to_bits(vr64_ma.x))
    io.println(sc64_fma)
    io.println(f64.to_bits(vr64_fma.x))
    0
}
)stria"));

    constexpr std::string_view kExpectedStdout =
        "0\n"
        "0\n"
        "679477248\n"
        "679477248\n"
        "0\n"
        "0\n"
        "4363988038922010624\n"
        "4363988038922010624\n";

    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    // Write the probe source once to test whether the host CPU and each compiler execute -mfma instructions.
    const auto fmaProbeC = guard.path() / "fma_probe.c";
    ASSERT_TRUE(StriaTest::writeTextFile(fmaProbeC,
                                         "#include <math.h>\n"
                                         "#include <signal.h>\n"
                                         "#include <stdlib.h>\n"
                                         "static void on_ill(int s) { (void)s; _Exit(2); }\n"
                                         "int main(void) {\n"
                                         "    signal(SIGILL, on_ill);\n"
                                         "    volatile float a = 1.0f;\n"
                                         "    return fmaf(a, a, -1.0f) == 0.0f ? 0 : 1;\n"
                                         "}\n"));

    auto verifyEmittedC = [&](const std::string& striaBin, const std::string& tag) {
        const auto cPath = guard.path() / (tag + ".c");
        const ProcResult emitRes = StriaTest::runCommandWithEnv(
            {striaBin, "emit-c", srcPath.string(), "-o", cPath.string()}, {{"STRIA_STD_DIR", stdDir}});
        ASSERT_EQ(emitRes.exitCode, 0) << tag << " emit-c:\n" << emitRes.stderrText;

        const std::string emittedC = readWholeTextFile(cPath);
        ASSERT_FALSE(emittedC.empty()) << tag;
        EXPECT_NE(emittedC.find("#pragma STDC FP_CONTRACT OFF"), std::string::npos) << tag;
        EXPECT_NE(emittedC.find("!defined(_MSC_VER)"), std::string::npos) << tag;
        EXPECT_NE(emittedC.find("#pragma GCC optimize(\"fp-contract=off\")"), std::string::npos) << tag;
        EXPECT_EQ(emittedC.find("#pragma STDC FP_CONTRACT DEFAULT"), std::string::npos) << tag;

        // Compile WITHOUT -ffp-contract=off so the emitted file-scope pragmas carry the guarantee alone.
        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            for (const char* optFlag : {"-O1", "-O2"}) {
                const auto exePath = guard.path() / (tag + "_" + std::to_string(ci) + "_" + (optFlag + 1) + ".out");
                const ProcResult ccRes = runCommand({cc, "-std=c11", optFlag, "-Wall", "-Wextra", "-Wpedantic",
                                                     "-Wunknown-pragmas", "-Werror", "-Wno-overlength-strings",
                                                     cPath.string(), "-o", exePath.string(), "-lm", "-pthread"});
                ASSERT_EQ(ccRes.exitCode, 0) << tag << " " << cc << " " << optFlag << ":\n" << ccRes.stderrText;
                const ProcResult runRes = runCommand({exePath.string()});
                ASSERT_EQ(runRes.exitCode, 0) << tag << " " << cc << " " << optFlag << ":\n" << runRes.stderrText;
                EXPECT_TRUE(runRes.stderrText.empty()) << tag << " " << cc << " " << optFlag;
                EXPECT_EQ(runRes.stdoutText, kExpectedStdout) << tag << " " << cc << " " << optFlag;
            }

            // When the host executes -mfma, verify Clang and GCC do not contract scalar or SIMD mul+add into FMA.
            const auto probeBin = guard.path() / (tag + "_fmaprobe_" + std::to_string(ci));
            const ProcResult probeCc =
                runCommand({cc, "-std=c11", "-O2", "-mfma", fmaProbeC.string(), "-o", probeBin.string(), "-lm"});
            if (probeCc.exitCode == 0 && runCommand({probeBin.string()}).exitCode == 0) {
                const auto fmaExe = guard.path() / (tag + "_" + std::to_string(ci) + "_mfma.out");
                const ProcResult fmaCc = runCommand({cc, "-std=c11", "-O2", "-mfma", "-Wall", "-Wextra", "-Wpedantic",
                                                     "-Wunknown-pragmas", "-Werror", "-Wno-overlength-strings",
                                                     cPath.string(), "-o", fmaExe.string(), "-lm", "-pthread"});
                ASSERT_EQ(fmaCc.exitCode, 0) << tag << " " << cc << " -mfma:\n" << fmaCc.stderrText;
                const ProcResult fmaRun = runCommand({fmaExe.string()});
                ASSERT_EQ(fmaRun.exitCode, 0) << tag << " " << cc << " -mfma:\n" << fmaRun.stderrText;
                EXPECT_EQ(fmaRun.stdoutText, kExpectedStdout) << tag << " " << cc << " -mfma";

                // Also verify default dialect (without -std=c11, e.g. GCC gnu17) keeps contraction disabled.
                const auto gnuExe = guard.path() / (tag + "_" + std::to_string(ci) + "_gnu_mfma.out");
                const ProcResult gnuCc =
                    runCommand({cc, "-O2", "-mfma", "-Wall", "-Wextra", "-Wunknown-pragmas", "-Werror",
                                "-Wno-overlength-strings", cPath.string(), "-o", gnuExe.string(), "-lm", "-pthread"});
                ASSERT_EQ(gnuCc.exitCode, 0) << tag << " " << cc << " gnu -mfma:\n" << gnuCc.stderrText;
                const ProcResult gnuRun = runCommand({gnuExe.string()});
                ASSERT_EQ(gnuRun.exitCode, 0) << tag << " " << cc << " gnu -mfma:\n" << gnuRun.stderrText;
                EXPECT_EQ(gnuRun.stdoutText, kExpectedStdout) << tag << " " << cc << " gnu -mfma";
            }
        }
    };

    ASSERT_NO_FATAL_FAILURE(verifyEmittedC(STRIA_BIN_PATH, "bootstrap"));

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    ASSERT_NO_FATAL_FAILURE(verifyEmittedC(selfHost->native.string(), "selfhost_native"));

    // Verify native x86-64 ELF64 backend matches C11 bit-for-bit on scalar and SIMD mul+add vs FMA.
    const auto natBin = guard.path() / "fp_contract_native";
    const ProcResult natBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()},
        {{"PATH", ""}, {"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(natBuild.exitCode, 0) << "native build:\n" << natBuild.stderrText;
    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << "native run:\n" << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, kExpectedStdout);
#endif
}

TEST(EmitCTest, HardwareVectorAndScalarFmaC11ParityAndDisasm)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C11 compiler found on PATH";
    }

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_hw_fma_c11_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::string stdDir = std::string(STRIA_SOURCE_DIR) + "/std";
    const auto src128Path = guard.path() / "hw_fma_128.stria";
    const auto src256Path = guard.path() / "hw_fma_256.stria";

    // Exact IEEE-754 single-rounding FMA check:
    // (1 + 2^-23) * (1 + 2^-23) - (1 + 2^-22) == 2^-46 (0x28800000), while unfused mul+add rounds to 0.
    // (1 + 2^-52) * (1 + 2^-52) - (1 + 2^-51) == 2^-104 (0x3970000000000000), while unfused rounds to 0.
    ASSERT_TRUE(StriaTest::writeTextFile(src128Path, R"stria(module hw_fma_128
import std/io as io

fn run_f32x4_fma(a: f32x4, b: f32x4, c: f32x4) -> f32x4 {
    vec.fma(a, b, c)
}

fn run_f64x2_fma(a: f64x2, b: f64x2, c: f64x2) -> f64x2 {
    vec.fma(a, b, c)
}

fn run_f32x2_fma(a: f32x2, b: f32x2, c: f32x2) -> f32x2 {
    vec.fma(a, b, c)
}

fn run_scalar_fma(af: f32, bf: f32, cf: f32, ad: f64, bd: f64, cd: f64) -> (u32, u64) {
    (bitcast.[u32](f32.fma(af, bf, cf)), bitcast.[u64](f64.fma(ad, bd, cd)))
}

fn main() -> i32 needs Alloc {
    let f32_a = bitcast.[f32](0x3F80_0001u32)
    let f32_c = bitcast.[f32](0xBF80_0002u32)
    let f64_a = bitcast.[f64](0x3FF0_0000_0000_0001u64)
    let f64_c = bitcast.[f64](0xBFF0_0000_0000_0002u64)

    let r4 = run_f32x4_fma(f32x4.splat(f32_a), f32x4.splat(f32_a), f32x4.splat(f32_c))
    let d2 = run_f64x2_fma(f64x2.splat(f64_a), f64x2.splat(f64_a), f64x2.splat(f64_c))
    let r2 = run_f32x2_fma(f32x2.splat(f32_a), f32x2.splat(f32_a), f32x2.splat(f32_c))
    let (sf, sd) = run_scalar_fma(f32_a, f32_a, f32_c, f64_a, f64_a, f64_c)

    for i in 0usize..4usize {
        assert(bitcast.[u32](vec.extract(r4, i)) == 0x2880_0000u32)
    }
    for i in 0usize..2usize {
        assert(bitcast.[u64](vec.extract(d2, i)) == 0x3970_0000_0000_0000u64)
        assert(bitcast.[u32](vec.extract(r2, i)) == 0x2880_0000u32)
    }
    assert(sf == 0x2880_0000u32)
    assert(sd == 0x3970_0000_0000_0000u64)
    let msg = String.fmt("fma_ok {} {}", sf, sd)
    io.println(String.as_str(msg))
    0
}
)stria"));

    ASSERT_TRUE(StriaTest::writeTextFile(src256Path, R"stria(module hw_fma_256
import std/io as io

fn run_f32x8_fma(a: f32x8, b: f32x8, c: f32x8) -> f32x8 {
    vec.fma(a, b, c)
}

fn run_f64x4_fma(a: f64x4, b: f64x4, c: f64x4) -> f64x4 {
    vec.fma(a, b, c)
}

fn main() -> i32 needs Alloc {
    let f32_a = bitcast.[f32](0x3F80_0001u32)
    let f32_c = bitcast.[f32](0xBF80_0002u32)
    let f64_a = bitcast.[f64](0x3FF0_0000_0000_0001u64)
    let f64_c = bitcast.[f64](0xBFF0_0000_0000_0002u64)

    let r8 = run_f32x8_fma(f32x8.splat(f32_a), f32x8.splat(f32_a), f32x8.splat(f32_c))
    let d4 = run_f64x4_fma(f64x4.splat(f64_a), f64x4.splat(f64_a), f64x4.splat(f64_c))
    for i in 0usize..8usize {
        assert(bitcast.[u32](vec.extract(r8, i)) == 0x2880_0000u32)
    }
    for i in 0usize..4usize {
        assert(bitcast.[u64](vec.extract(d4, i)) == 0x3970_0000_0000_0000u64)
    }
    let msg = String.fmt("fma_ok {} {}", bitcast.[u32](vec.extract(r8, 7usize)), bitcast.[u64](vec.extract(d4, 3usize)))
    io.println(String.as_str(msg))
    0
}
)stria"));

    const std::string kExpectedStdout = "fma_ok 679477248 4138808057553485824\n";

#if defined(__x86_64__)
    // Write a SIGILL-guarded probe to check whether the host CPU executes -mavx -mfma instructions.
    const auto avxFmaProbeC = guard.path() / "avx_fma_probe.c";
    ASSERT_TRUE(StriaTest::writeTextFile(avxFmaProbeC,
                                         "#include <immintrin.h>\n"
                                         "#include <signal.h>\n"
                                         "#include <stdlib.h>\n"
                                         "static void on_ill(int s) { (void)s; _Exit(2); }\n"
                                         "int main(void) {\n"
                                         "    signal(SIGILL, on_ill);\n"
                                         "    volatile float a = 1.0f;\n"
                                         "    __m256 va = _mm256_set1_ps(a);\n"
                                         "    __m256 vr = _mm256_fmadd_ps(va, va, _mm256_set1_ps(-1.0f));\n"
                                         "    float out[8];\n"
                                         "    _mm256_storeu_ps(out, vr);\n"
                                         "    return out[0] == 0.0f ? 0 : 1;\n"
                                         "}\n"));
#endif

    auto verifyCompiler = [&](const std::string& striaBin, const std::filesystem::path& inSrc, const std::string& tag,
                              bool check256, std::string& emittedC) {
        const auto cPath = guard.path() / (tag + ".c");
        const ProcResult emitRes = StriaTest::runCommandWithEnv(
            {striaBin, "emit-c", inSrc.string(), "-o", cPath.string()}, {{"STRIA_STD_DIR", stdDir}});
        ASSERT_EQ(emitRes.exitCode, 0) << tag << " emit-c:\n" << emitRes.stderrText;
        emittedC = readWholeTextFile(cPath);
        if (check256) {
            EXPECT_NE(emittedC.find("_mm256_fmadd_ps"), std::string::npos) << tag;
            EXPECT_NE(emittedC.find("_mm256_fmadd_pd"), std::string::npos) << tag;
        }
        EXPECT_NE(emittedC.find("_mm_fmadd_ps"), std::string::npos) << tag;
        EXPECT_NE(emittedC.find("_mm_fmadd_pd"), std::string::npos) << tag;
        EXPECT_NE(emittedC.find("vfmaq_f32"), std::string::npos) << tag;
        EXPECT_NE(emittedC.find("vfmaq_f64"), std::string::npos) << tag;
        EXPECT_NE(emittedC.find("stria_fmaf"), std::string::npos) << tag;
        EXPECT_NE(emittedC.find("stria_fma("), std::string::npos) << tag;

        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            const auto portBin = guard.path() / (tag + "_" + std::to_string(ci) + "_port.out");
            const ProcResult portCc =
                runCommand({cc, "-std=c11", "-O3", "-ffp-contract=off", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                            "-Wno-overlength-strings", cPath.string(), "-o", portBin.string(), "-lm", "-pthread"});
            ASSERT_EQ(portCc.exitCode, 0) << tag << " " << cc << " portable:\n" << portCc.stderrText;
            const ProcResult portRun = runCommand({portBin.string()});
            ASSERT_EQ(portRun.exitCode, 0) << tag << " " << cc << " portable run:\n" << portRun.stderrText;
            EXPECT_EQ(portRun.stdoutText, kExpectedStdout) << tag << " " << cc << " portable";

#if defined(__x86_64__)
            // Verify -O3 -mavx -mfma -ffp-contract=off compiles vector and scalar FMA to vfmadd with zero libm calls.
            const auto asmPath = guard.path() / (tag + "_" + std::to_string(ci) + "_fma.s");
            const ProcResult asmCc = runCommand({cc, "-std=c11", "-O3", "-mavx", "-mfma", "-ffp-contract=off", "-Wall",
                                                 "-Wextra", "-Wpedantic", "-Werror", "-Wno-overlength-strings", "-S",
                                                 cPath.string(), "-o", asmPath.string()});
            ASSERT_EQ(asmCc.exitCode, 0) << tag << " " << cc << " -mavx -mfma -S:\n" << asmCc.stderrText;
            const std::string asmText = readWholeTextFile(asmPath);
            EXPECT_NE(asmText.find("vfmadd"), std::string::npos) << tag << " " << cc;
            EXPECT_EQ(asmText.find("call\tfmaf"), std::string::npos) << tag << " " << cc;
            EXPECT_EQ(asmText.find("callq\tfmaf"), std::string::npos) << tag << " " << cc;
            EXPECT_EQ(asmText.find("call\tfma@"), std::string::npos) << tag << " " << cc;
            EXPECT_EQ(asmText.find("callq\tfma@"), std::string::npos) << tag << " " << cc;

            // Execute under -mavx -mfma when the host CPU passes the SIGILL-guarded hardware FMA probe.
            const auto probeBin = guard.path() / (tag + "_" + std::to_string(ci) + "_avxfma_probe");
            const ProcResult probeCc =
                runCommand({cc, "-std=c11", "-O2", "-mavx", "-mfma", avxFmaProbeC.string(), "-o", probeBin.string()});
            if (probeCc.exitCode == 0 && runCommand({probeBin.string()}).exitCode == 0) {
                const auto fmaBin = guard.path() / (tag + "_" + std::to_string(ci) + "_avxfma.out");
                const ProcResult fmaCc = runCommand(
                    {cc, "-std=c11", "-O3", "-mavx", "-mfma", "-ffp-contract=off", "-Wall", "-Wextra", "-Wpedantic",
                     "-Werror", "-Wno-overlength-strings", cPath.string(), "-o", fmaBin.string(), "-lm", "-pthread"});
                ASSERT_EQ(fmaCc.exitCode, 0) << tag << " " << cc << " -mavx -mfma:\n" << fmaCc.stderrText;
                const ProcResult fmaRun = runCommand({fmaBin.string()});
                ASSERT_EQ(fmaRun.exitCode, 0) << tag << " " << cc << " -mavx -mfma run:\n" << fmaRun.stderrText;
                EXPECT_EQ(fmaRun.stdoutText, kExpectedStdout) << tag << " " << cc << " -mavx -mfma";
            }
#endif
        }
    };

    std::string bootC;
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(STRIA_BIN_PATH, src128Path, "bootstrap_128", false, bootC));
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    std::string self128C;
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHost->native.string(), src128Path, "selfhost_128", false, self128C));
    std::string self256C;
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHost->native.string(), src256Path, "selfhost_256", true, self256C));
#endif
}

TEST(EmitCTest, HardwareSimdBitmaskAndReductionsParity)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_c11_simd_bitmask");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "simd_bitmask.stria";
    const auto noSimdPath = guard.path() / "no_simd.stria";
    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    ASSERT_TRUE(StriaTest::writeTextFile(noSimdPath, R"stria(module no_simd
fn main() -> i32 {
    0
}
)stria"));

    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module simd_bitmask
import std/io as io

pub fn bm_u8x16(v: u8x16) -> u32 { vec.bitmask(v) }
pub fn bm_i8x16(v: i8x16) -> u32 { vec.bitmask(v) }
pub fn bm_u8x32(v: vec[u8, 32]) -> u32 { vec.bitmask(v) }
pub fn bm_i8x32(v: vec[i8, 32]) -> u32 { vec.bitmask(v) }
pub fn bm_u16x8(v: u16x8) -> u32 { vec.bitmask(v) }
pub fn bm_i16x8(v: i16x8) -> u32 { vec.bitmask(v) }
pub fn bm_u16x16(v: vec[u16, 16]) -> u32 { vec.bitmask(v) }
pub fn bm_i16x16(v: vec[i16, 16]) -> u32 { vec.bitmask(v) }
pub fn bm_u32x4(v: u32x4) -> u32 { vec.bitmask(v) }
pub fn bm_i32x4(v: i32x4) -> u32 { vec.bitmask(v) }
pub fn bm_u32x8(v: vec[u32, 8]) -> u32 { vec.bitmask(v) }
pub fn bm_i32x8(v: vec[i32, 8]) -> u32 { vec.bitmask(v) }
pub fn bm_u64x2(v: vec[u64, 2]) -> u32 { vec.bitmask(v) }
pub fn bm_i64x2(v: vec[i64, 2]) -> u32 { vec.bitmask(v) }
pub fn bm_u64x4(v: vec[u64, 4]) -> u32 { vec.bitmask(v) }
pub fn bm_i64x4(v: vec[i64, 4]) -> u32 { vec.bitmask(v) }
pub fn sat_u8x32(a: vec[u8, 32], b: vec[u8, 32]) -> vec[u8, 32] { a +| b }

fn main(args: view [Str]) -> i32 needs Alloc {
    let z_rt: u8 = if Slice.len(args) == 999999usize { 1u8 } else { 0u8 }
    var chk: u64 = 0u64

    // Test u8x16 and i8x16 masks, boundaries, reductions, and equality.
    let z8 = u8x16.splat(z_rt)
    let f8 = u8x16.splat(0xFFu8 ^ z_rt)
    let b7f = u8x16.splat(0x7Fu8 ^ z_rt)
    let b80 = u8x16.splat(0x80u8 ^ z_rt)
    assert(bm_u8x16(z8) == 0u32)
    assert(bm_u8x16(f8) == 0xFFFFu32)
    assert(bm_u8x16(b7f) == 0u32)
    assert(bm_u8x16(b80) == 0xFFFFu32)
    assert((!vec.any(z8)) and (!vec.all(z8)))
    assert(vec.any(f8) and vec.all(f8))
    assert(vec.any(b7f) and vec.all(b7f))
    assert(z8 == u8x16.splat(0u8))
    assert(z8 != b7f)
    for i in 0usize..16usize {
        let single_hi = vec.insert(b7f, i, 0x80u8)
        assert(bm_u8x16(single_hi) == (1u32 << u32.trunc(i)))
        let single_nz = vec.insert(z8, i, 1u8)
        assert((bm_u8x16(single_nz) == 0u32) and vec.any(single_nz) and (!vec.all(single_nz)))
        let single_z = vec.insert(b7f, i, 0u8)
        assert(vec.any(single_z) and (!vec.all(single_z)))
        assert(single_z != b7f)
        chk = chk ^ u64.from(bm_u8x16(single_hi))
    }
    let si8_pos = i8x16.splat(127i8)
    let si8_neg = i8x16.splat(-128i8)
    assert((bm_i8x16(si8_pos) == 0u32) and (bm_i8x16(si8_neg) == 0xFFFFu32))
    assert(vec.all(si8_neg) and (!vec.all(vec.insert(si8_neg, 9usize, 0i8))))

    // Test u8x32 and i8x32 masks, saturating add, reductions, and equality.
    let z8w = vec.[u8, 32].splat(z_rt)
    let p8w = vec.[u8, 32].splat(0x7Fu8 ^ z_rt)
    let n8w = vec.[u8, 32].splat(0x80u8 ^ z_rt)
    assert((bm_u8x32(z8w) == 0u32) and (bm_u8x32(p8w) == 0u32) and (bm_u8x32(n8w) == 0xFFFF_FFFFu32))
    assert((!vec.any(z8w)) and vec.any(vec.insert(z8w, 31usize, 1u8)))
    assert(vec.all(p8w) and (!vec.all(vec.insert(p8w, 29usize, 0u8))))
    assert(vec.insert(p8w, 17usize, 0x80u8) != p8w)
    for i in 0usize..32usize {
        let m = bm_u8x32(vec.insert(p8w, i, 0x80u8))
        assert(m == (1u32 << u32.trunc(i)))
        chk = chk ^ u64.from(m)
    }
    let sat32 = sat_u8x32(vec.[u8, 32].splat(200u8 ^ z_rt), vec.[u8, 32].splat(100u8 ^ z_rt))
    assert(sat32 == vec.[u8, 32].splat(255u8))
    let si8w = vec.insert(vec.[i8, 32].splat(1i8), 24usize, -1i8)
    assert((bm_i8x32(si8w) == (1u32 << 24u32)) and vec.all(si8w))

    // Test u16x8, i16x8, u16x16, and i16x16 around signed saturation boundaries.
    let u16_edge = u16x8.new(0x0000u16, 0x007Fu16, 0x0080u16, 0x7FFFu16, 0x8000u16, 0xFF7Fu16, 0xFF80u16, 0xFFFFu16)
    assert(bm_u16x8(u16_edge) == 0xF0u32)
    assert(vec.any(u16_edge) and (!vec.all(u16_edge)))
    let u16_one = u16x8.splat(0x0001u16)
    assert((bm_u16x8(u16_one) == 0u32) and vec.all(u16_one))
    assert(!vec.all(vec.insert(u16_one, 5usize, 0u16)))
    let i16_edge = i16x8.new(0i16, 127i16, 128i16, 32767i16, -32768i16, -129i16, -128i16, -1i16)
    assert(bm_i16x8(i16_edge) == 0xF0u32)

    var u16w = vec.[u16, 16].splat(0x0080u16)
    assert((bm_u16x16(u16w) == 0u32) and vec.all(u16w))
    u16w = vec.insert(u16w, 0usize, 0x8000u16)
    u16w = vec.insert(u16w, 7usize, 0xFF7Fu16)
    u16w = vec.insert(u16w, 8usize, 0x8001u16)
    u16w = vec.insert(u16w, 15usize, 0xFFFFu16)
    assert(bm_u16x16(u16w) == 0x8181u32)
    let i16w = vec.insert(vec.[i16, 16].splat(32767i16), 11usize, -129i16)
    assert((bm_i16x16(i16w) == (1u32 << 11u32)) and vec.all(i16w))
    chk = chk ^ u64.from(bm_u16x16(u16w))

    // Test u32x4, i32x4, u32x8, and i32x8 lane-width zero checks and sign masks.
    let u32_edge = u32x4.new(0x0000_0001u32, 0x7FFF_FFFFu32, 0x8000_0000u32, 0xFFFF_FFFFu32)
    assert((bm_u32x4(u32_edge) == 0x0Cu32) and vec.all(u32_edge) and vec.any(u32_edge))
    assert(!vec.all(vec.insert(u32_edge, 2usize, 0u32)))
    let i32_edge = i32x4.new(-1i32, 0i32, 2147483647i32, -2147483648i32)
    assert(bm_i32x4(i32_edge) == 0x09u32)

    var u32w = vec.[u32, 8].splat(0x0000_0001u32)
    assert((bm_u32x8(u32w) == 0u32) and vec.all(u32w))
    u32w = vec.insert(u32w, 1usize, 0x8000_0000u32)
    u32w = vec.insert(u32w, 4usize, 0xFFFF_FFFFu32)
    u32w = vec.insert(u32w, 7usize, 0x8000_0001u32)
    assert(bm_u32x8(u32w) == 0x92u32)
    assert(!vec.all(vec.insert(u32w, 6usize, 0u32)))
    let i32w = vec.insert(vec.[i32, 8].splat(1i32), 5usize, -2147483648i32)
    assert((bm_i32x8(i32w) == (1u32 << 5u32)) and vec.all(i32w))
    chk = chk ^ u64.from(bm_u32x8(u32w))

    // Test u64x2, i64x2, u64x4, and i64x4.
    let u64_a = vec.[u64, 2].new(0x7FFF_FFFF_FFFF_FFFFu64, 0x8000_0000_0000_0000u64)
    let u64_b = vec.[u64, 2].new(0x8000_0000_0000_0001u64, 0x0000_0000_0000_0001u64)
    assert((bm_u64x2(u64_a) == 2u32) and (bm_u64x2(u64_b) == 1u32))
    assert(vec.all(u64_a) and (u64_a != u64_b))
    let i64_a = vec.[i64, 2].new(-1i64, -9223372036854775807i64 - 1i64)
    assert(bm_i64x2(i64_a) == 3u32)

    let u64w = vec.[u64, 4].new(1u64, 0x8000_0000_0000_0000u64, 0x7FFF_FFFF_FFFF_FFFFu64, 0xFFFF_FFFF_FFFF_FFFFu64)
    assert((bm_u64x4(u64w) == 0x0Au32) and vec.all(u64w) and vec.any(u64w))
    assert(!vec.all(vec.insert(u64w, 3usize, 0u64)))
    let i64w = vec.[i64, 4].new(-1i64, 1i64, -2i64, 3i64)
    assert((bm_i64x4(i64w) == 0x05u32) and vec.all(i64w))
    chk = chk ^ u64.from(bm_u64x4(u64w))

    // Test non-128/256-bit fallback integer vector.
    let small = vec.[u8, 4].new(0x7Fu8, 0x80u8, 0x00u8, 0xFFu8)
    assert((vec.bitmask(small) == 0x0Au32) and vec.any(small) and (!vec.all(small)))

    let msg = String.fmt("bitmask_ok {}", chk)
    io.println(String.as_str(msg))
    0
}
)stria"));

    const std::string kExpectedStdout = "bitmask_ok 4294934809\n";

#if defined(__x86_64__)
    const auto avx2ProbeC = guard.path() / "avx2_probe.c";
    ASSERT_TRUE(StriaTest::writeTextFile(avx2ProbeC,
                                         "#include <immintrin.h>\n"
                                         "#include <signal.h>\n"
                                         "#include <stdlib.h>\n"
                                         "static void on_ill(int s) { (void)s; _Exit(2); }\n"
                                         "int main(void) {\n"
                                         "    signal(SIGILL, on_ill);\n"
                                         "    volatile signed char x = -1;\n"
                                         "    __m256i v = _mm256_set1_epi8((char)x);\n"
                                         "    return (unsigned)_mm256_movemask_epi8(v) == 0xFFFFFFFFu ? 0 : 1;\n"
                                         "}\n"));
#endif

    auto verifyCompiler = [&](const std::string& striaBin, const std::string& tag) {
        // Non-SIMD programs must not pull in SIMD intrinsic headers.
        const auto noSimdC = guard.path() / (tag + "_nosimd.c");
        const ProcResult noSimdEmit = StriaTest::runCommandWithEnv(
            {striaBin, "emit-c", noSimdPath.string(), "-o", noSimdC.string()}, {{"STRIA_STD_DIR", stdDir}});
        ASSERT_EQ(noSimdEmit.exitCode, 0) << tag << " nosimd emit-c:\n" << noSimdEmit.stderrText;
        const std::string noSimdText = readWholeTextFile(noSimdC);
        EXPECT_EQ(noSimdText.find("<immintrin.h>"), std::string::npos) << tag;
        EXPECT_EQ(noSimdText.find("<emmintrin.h>"), std::string::npos) << tag;
        EXPECT_EQ(noSimdText.find("<arm_neon.h>"), std::string::npos) << tag;

        const auto cPath = guard.path() / (tag + ".c");
        const ProcResult emitRes = StriaTest::runCommandWithEnv(
            {striaBin, "emit-c", srcPath.string(), "-o", cPath.string()}, {{"STRIA_STD_DIR", stdDir}});
        ASSERT_EQ(emitRes.exitCode, 0) << tag << " emit-c:\n" << emitRes.stderrText;
        const std::string cText = readWholeTextFile(cPath);

        EXPECT_NE(cText.find("_mm_movemask_epi8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm256_movemask_epi8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm_packs_epi16"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm_movemask_ps"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm256_movemask_ps"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm_movemask_pd"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm256_movemask_pd"), std::string::npos) << tag;
        EXPECT_NE(cText.find("vaddv_u8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("vaddvq_u16"), std::string::npos) << tag;
        EXPECT_NE(cText.find("vaddvq_u32"), std::string::npos) << tag;
        EXPECT_NE(cText.find("vmaxvq_u8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("vminvq_u8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm256_adds_epu8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("vqaddq_u8"), std::string::npos) << tag;

        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            const auto sseBin = guard.path() / (tag + "_" + std::to_string(ci) + "_sse2.out");
            const ProcResult sseCc =
                runCommand({cc, "-std=c11", "-O3", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                            "-Wno-overlength-strings", cPath.string(), "-o", sseBin.string(), "-lm", "-pthread"});
            ASSERT_EQ(sseCc.exitCode, 0) << tag << " " << cc << " -O3:\n" << sseCc.stderrText;
            const ProcResult sseRun = runCommand({sseBin.string()});
            ASSERT_EQ(sseRun.exitCode, 0) << tag << " " << cc << " -O3 run:\n" << sseRun.stderrText;
            EXPECT_EQ(sseRun.stdoutText, kExpectedStdout) << tag << " " << cc;

#if defined(__x86_64__)
            // Verify SSE2 and AVX2 assembly emit hardware movemask instructions.
            const auto sseAsmPath = guard.path() / (tag + "_" + std::to_string(ci) + "_sse2.s");
            const ProcResult sseAsmCc =
                runCommand({cc, "-std=c11", "-O3", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                            "-Wno-overlength-strings", "-S", cPath.string(), "-o", sseAsmPath.string()});
            ASSERT_EQ(sseAsmCc.exitCode, 0) << tag << " " << cc << " -S:\n" << sseAsmCc.stderrText;
            const std::string sseAsm = readWholeTextFile(sseAsmPath);
            EXPECT_NE(sseAsm.find("pmovmskb"), std::string::npos) << tag << " " << cc;

            const auto avxAsmPath = guard.path() / (tag + "_" + std::to_string(ci) + "_avx2.s");
            const ProcResult avxAsmCc =
                runCommand({cc, "-std=c11", "-O3", "-mavx2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                            "-Wno-overlength-strings", "-S", cPath.string(), "-o", avxAsmPath.string()});
            ASSERT_EQ(avxAsmCc.exitCode, 0) << tag << " " << cc << " -mavx2 -S:\n" << avxAsmCc.stderrText;
            const std::string avxAsm = readWholeTextFile(avxAsmPath);
            EXPECT_NE(avxAsm.find("vpmovmskb"), std::string::npos) << tag << " " << cc;

            const auto probeBin = guard.path() / (tag + "_" + std::to_string(ci) + "_avx2_probe");
            const ProcResult probeCc =
                runCommand({cc, "-std=c11", "-O2", "-mavx2", avx2ProbeC.string(), "-o", probeBin.string()});
            if (probeCc.exitCode == 0 && runCommand({probeBin.string()}).exitCode == 0) {
                const auto avxBin = guard.path() / (tag + "_" + std::to_string(ci) + "_avx2.out");
                const ProcResult avxCc =
                    runCommand({cc, "-std=c11", "-O3", "-mavx2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                "-Wno-overlength-strings", cPath.string(), "-o", avxBin.string(), "-lm", "-pthread"});
                ASSERT_EQ(avxCc.exitCode, 0) << tag << " " << cc << " -mavx2:\n" << avxCc.stderrText;
                const ProcResult avxRun = runCommand({avxBin.string()});
                ASSERT_EQ(avxRun.exitCode, 0) << tag << " " << cc << " -mavx2 run:\n" << avxRun.stderrText;
                EXPECT_EQ(avxRun.stdoutText, kExpectedStdout) << tag << " " << cc << " -mavx2";
            }
#endif
        }
    };

    ASSERT_NO_FATAL_FAILURE(verifyCompiler(STRIA_BIN_PATH, "bootstrap"));
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHost->native.string(), "selfhost"));

    // Verify native ELF64 execution matches C11 output byte-for-byte.
    const auto natBin = guard.path() / "simd_bitmask_nat";
#if defined(__FreeBSD__)
    const char* kHostTarget = "x86_64-freebsd-elf";
#else
    const char* kHostTarget = "x86_64-linux-elf";
#endif
    const ProcResult natBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--target", kHostTarget, srcPath.string(), "-o", natBin.string()},
        {{"PATH", ""}, {"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(natBuild.exitCode, 0) << "native build:\n" << natBuild.stderrText;
    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << "native run:\n" << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, kExpectedStdout);
#endif
}

TEST(EmitCTest, HardwareSimdShiftsRotatesAndShuffleParity)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_c11_simd_shifts_shuffle");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "simd_shifts_shuffle.stria";
    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module simd_shifts_shuffle
import std/io as io

pub fn shl_u32x4_const(v: u32x4) -> u32x4 { vec.shl(v, 7u32) }
pub fn shr_i32x4_const(v: i32x4) -> i32x4 { vec.shr(v, 5u32) }
pub fn rotl_u32x4_const(v: u32x4) -> u32x4 { vec.rotl(v, 12u32) }
pub fn shl_u32x8_const(v: vec[u32, 8]) -> vec[u32, 8] { vec.shl(v, 9u32) }
pub fn shuffle_bgra_u8x16(px: u8x16, idx: u8x16) -> u8x16 { vec.shuffle(px, idx) }
pub fn shuffle_u8x32(tbl: vec[u8, 32], idx: vec[u8, 32]) -> vec[u8, 32] { vec.shuffle(tbl, idx) }

fn chacha_qround(a0: u32x4, b0: u32x4, c0: u32x4, d0: u32x4) -> (u32x4, u32x4, u32x4, u32x4) {
    var a = a0 +% b0
    var d = vec.rotl(d0 ^ a, 16u32)
    var c = c0 +% d
    var b = vec.rotl(b0 ^ c, 12u32)
    a = a +% b
    d = vec.rotl(d ^ a, 8u32)
    c = c +% d
    b = vec.rotl(b ^ c, 7u32)
    (a, b, c, d)
}

fn main(args: view [Str]) -> i32 needs Alloc {
    let rt0: u32 = if Slice.len(args) == 999999usize { 1u32 } else { 0u32 }
    var acc: u64 = 0u64

    // Verify u8x16 and i8x16 shifts and rotates for constant and runtime counts including 0 and >= 8.
    let vu8 = u8x16.new(0x01u8, 0x80u8, 0xA5u8, 0xFFu8, 0x7Fu8, 0x5Au8, 0x12u8, 0x34u8,
                        0x56u8, 0x78u8, 0x9Au8, 0xBCu8, 0xDEu8, 0xF0u8, 0x0Fu8, 0x00u8)
    let vi8 = i8x16.new(-128i8, -1i8, 127i8, -64i8, 64i8, -33i8, 33i8, 0i8,
                        -127i8, -2i8, 1i8, 2i8, -16i8, 16i8, -9i8, 9i8)
    assert(vec.shl(vu8, 0u32) == vu8)
    assert(vec.shl(vu8, 8u32) == vu8)
    assert(vec.shr(vu8, 8u32) == vu8)
    assert(vec.rotl(vu8, 0u32) == vu8)
    assert(vec.rotr(vu8, 8u32) == vu8)
    let sh8_c = vec.shl(vu8, 3u32)
    let sh8_r = vec.shl(vu8, 3u32 +% rt0)
    assert(sh8_c == sh8_r)
    assert((sh8_c[0] == 0x08u8) and (sh8_c[1] == 0x00u8) and (sh8_c[2] == 0x28u8) and (sh8_c[3] == 0xF8u8))
    let sr8_c = vec.shr(vu8, 3u32)
    let sr8_r = vec.shr(vu8, 11u32 +% rt0)
    assert(sr8_c == sr8_r)
    assert((sr8_c[0] == 0x00u8) and (sr8_c[1] == 0x10u8) and (sr8_c[2] == 0x14u8) and (sr8_c[3] == 0x1Fu8))
    let sra8_c = vec.shr(vi8, 3u32)
    let sra8_r = vec.shr(vi8, 3u32 +% rt0)
    assert(sra8_c == sra8_r)
    assert((sra8_c[0] == -16i8) and (sra8_c[1] == -1i8) and (sra8_c[2] == 15i8) and (sra8_c[3] == -8i8))
    assert(vec.shr(vi8, 7u32 +% rt0)[0] == -1i8)
    assert(vec.shr(vi8, 0u32 +% rt0) == vi8)
    let rl8_c = vec.rotl(vu8, 3u32)
    let rl8_r = vec.rotl(vu8, 19u32 +% rt0)
    assert(rl8_c == rl8_r)
    assert((rl8_c[1] == 0x04u8) and (rl8_c[2] == 0x2Du8))
    let rr8_c = vec.rotr(vu8, 3u32)
    let rr8_r = vec.rotr(vu8, 3u32 +% rt0)
    assert((rr8_c == rr8_r) and (vec.rotl(rr8_c, 3u32 +% rt0) == vu8))
    assert(vec.rotl(vu8, 0u32 +% rt0) == vu8)
    assert(vec.rotr(vu8, 0u32 +% rt0) == vu8)
    acc = acc +% u64.from(rl8_r[2])

    // Verify u16x8 and i16x8 shifts and rotates.
    let vu16 = u16x8.new(0x0001u16, 0x8000u16, 0xA55Au16, 0xFFFFu16, 0x1234u16, 0x7FFFu16, 0x00FFu16, 0xFF00u16)
    let vi16 = i16x8.new(-32768i16, -1i16, 32767i16, -1024i16, 1024i16, -7i16, 7i16, 0i16)
    assert(vec.shl(vu16, 5u32) == vec.shl(vu16, 21u32 +% rt0))
    assert(vec.shr(vu16, 5u32) == vec.shr(vu16, 5u32 +% rt0))
    assert(vec.shr(vi16, 4u32) == vec.shr(vi16, 4u32 +% rt0))
    assert((vec.shr(vi16, 4u32)[0] == -2048i16) and (vec.shr(vi16, 15u32)[0] == -1i16))
    let rl16 = vec.rotl(vu16, 7u32 +% rt0)
    assert((rl16 == vec.rotl(vu16, 7u32)) and (vec.rotr(rl16, 7u32 +% rt0) == vu16))
    acc = acc +% u64.from(rl16[2])

    // Verify u32x4, i32x4, and ChaCha20 quarter-round (RFC 8439 Section 2.1.1 test vector).
    let vu32 = u32x4.new(0x1111_1111u32, 0x0102_0304u32, 0x9B8D_6F43u32, 0x0123_4567u32)
    let vi32 = i32x4.new(-2147483648i32, -1i32, 2147483647i32, -64i32)
    assert(shl_u32x4_const(vu32) == vec.shl(vu32, 39u32 +% rt0))
    assert(shr_i32x4_const(vi32) == vec.shr(vi32, 5u32 +% rt0))
    assert((shr_i32x4_const(vi32)[0] == -67108864i32) and (shr_i32x4_const(vi32)[1] == -1i32))
    assert(rotl_u32x4_const(vu32) == vec.rotl(vu32, 12u32 +% rt0))
    assert(vec.rotr(rotl_u32x4_const(vu32), 12u32 +% rt0) == vu32)
    let (qa, qb, qc, qd) = chacha_qround(
        u32x4.splat(0x1111_1111u32),
        u32x4.splat(0x0102_0304u32),
        u32x4.splat(0x9B8D_6F43u32),
        u32x4.splat(0x0123_4567u32),
    )
    assert((qa[0] == 0xEA2A_92F4u32) and (qb[0] == 0xCB1C_F8CEu32) and (qc[0] == 0x4581_472Eu32) and (qd[0] == 0x5881_C4BBu32))
    acc = acc +% u64.from(qa[0] ^ qb[1] ^ qc[2] ^ qd[3])

    // Verify u64x2 and i64x2 shifts and rotates including i64 arithmetic right shift.
    let vu64 = vec.[u64, 2].new(0x0123_4567_89AB_CDEFu64, 0x8000_0000_0000_0001u64)
    let vi64 = vec.[i64, 2].new(-9223372036854775807i64 - 1i64, 0x7FFF_0000_0000_0000i64)
    assert(vec.shl(vu64, 13u32) == vec.shl(vu64, 77u32 +% rt0))
    assert(vec.shr(vu64, 13u32) == vec.shr(vu64, 13u32 +% rt0))
    assert(vec.shr(vi64, 63u32) == vec.shr(vi64, 63u32 +% rt0))
    assert((vec.shr(vi64, 63u32)[0] == -1i64) and (vec.shr(vi64, 63u32)[1] == 0i64))
    assert((vec.shr(vi64, 1u32 +% rt0)[0] == -4611686018427387904i64))
    let rl64 = vec.rotl(vu64, 19u32 +% rt0)
    assert((rl64 == vec.rotl(vu64, 19u32)) and (vec.rotr(rl64, 19u32 +% rt0) == vu64))
    acc = acc +% (rl64[0] & 0xFFFFu64)

    // Verify 256-bit integer shifts and rotates (u8/i8/u16/i16/u32/i32/u64/i64).
    let w32 = vec.[u32, 8].new(1u32, 2u32, 0x8000_0000u32, 0xDEAD_BEEFu32, 0xCAFE_BABEu32, 0x1234_5678u32, 0x9ABC_DEF0u32, 0xFFFF_FFFFu32)
    assert(shl_u32x8_const(w32) == vec.shl(w32, 41u32 +% rt0))
    assert(vec.rotr(vec.rotl(w32, 13u32 +% rt0), 13u32) == w32)
    let w8 = vec.insert(vec.[u8, 32].splat(0xA5u8), 29usize, 0x81u8)
    assert(vec.rotl(w8, 5u32) == vec.rotl(w8, 5u32 +% rt0))
    assert(vec.rotr(vec.rotl(w8, 5u32 +% rt0), 5u32 +% rt0) == w8)
    let wi8 = vec.insert(vec.[i8, 32].splat(-64i8), 20usize, 64i8)
    assert(vec.shr(wi8, 2u32) == vec.shr(wi8, 2u32 +% rt0))
    assert((vec.shr(wi8, 2u32)[0] == -16i8) and (vec.shr(wi8, 2u32)[20] == 16i8))
    let wi64 = vec.[i64, 4].new(-16i64, 16i64, -9223372036854775807i64 - 1i64, 64i64)
    assert(vec.shr(wi64, 3u32) == vec.shr(wi64, 3u32 +% rt0))
    assert((vec.shr(wi64, 3u32)[0] == -2i64) and (vec.shr(wi64, 3u32)[2] == -1152921504606846976i64))
    acc = acc +% u64.from(shl_u32x8_const(w32)[3])

    // Verify sub-128-bit integer shifts and rotates with explicit intermediate lane checks.
    let sm8 = vec.[u8, 4].new(0x01u8, 0x81u8, 0xA5u8, 0xF0u8)
    assert((vec.shl(sm8, 2u32)[0] == 0x04u8) and (vec.shr(sm8, 4u32)[3] == 0x0Fu8))
    let sm8_rl_c = vec.rotl(sm8, 3u32)
    let sm8_rl_r = vec.rotl(sm8, 3u32 +% rt0)
    let sm8_rr_c = vec.rotr(sm8, 3u32)
    let sm8_rr_r = vec.rotr(sm8, 3u32 +% rt0)
    assert((sm8_rl_c == sm8_rl_r) and (sm8_rr_c == sm8_rr_r))
    assert((sm8_rl_r[0] == 0x08u8) and (sm8_rl_r[1] == 0x0Cu8) and (sm8_rl_r[2] == 0x2Du8) and (sm8_rl_r[3] == 0x87u8))
    assert((sm8_rr_r[0] == 0x20u8) and (sm8_rr_r[1] == 0x30u8) and (sm8_rr_r[2] == 0xB4u8) and (sm8_rr_r[3] == 0x1Eu8))
    assert(vec.rotr(sm8_rl_r, 3u32) == sm8)

    let sm16 = vec.[u16, 4].new(0x8001u16, 0x1234u16, 0x0001u16, 0xABCDu16)
    let sm16_rl = vec.rotl(sm16, 4u32 +% rt0)
    let sm16_rr = vec.rotr(sm16, 4u32 +% rt0)
    assert((sm16_rl == vec.rotl(sm16, 4u32)) and (sm16_rr == vec.rotr(sm16, 4u32)))
    assert((sm16_rl[0] == 0x0018u16) and (sm16_rl[1] == 0x2341u16) and (sm16_rr[2] == 0x1000u16) and (sm16_rr[3] == 0xDABCu16))
    assert(vec.rotr(sm16_rl, 4u32 +% rt0) == sm16)

    let sm32 = vec.[u32, 2].new(0x8000_0001u32, 0x1234_5678u32)
    let sm32_rl = vec.rotl(sm32, 4u32 +% rt0)
    let sm32_rr = vec.rotr(sm32, 4u32 +% rt0)
    assert((sm32_rl == vec.rotl(sm32, 4u32)) and (sm32_rr == vec.rotr(sm32, 4u32)))
    assert((sm32_rl[0] == 0x0000_0018u32) and (sm32_rl[1] == 0x2345_6781u32) and (sm32_rr[0] == 0x1800_0000u32) and (sm32_rr[1] == 0x8123_4567u32))
    assert(vec.rotr(sm32_rl, 4u32 +% rt0) == sm32)

    // Verify vec.shuffle on u8x16 (BGRA->RGBA, reverse, and all 256 byte index values 0..255).
    let bgra = u8x16.new(10u8, 20u8, 30u8, 255u8, 40u8, 50u8, 60u8, 254u8,
                         70u8, 80u8, 90u8, 253u8, 100u8, 110u8, 120u8, 252u8)
    let bgra_to_rgba = u8x16.new(2u8, 1u8, 0u8, 3u8, 6u8, 5u8, 4u8, 7u8,
                                 10u8, 9u8, 8u8, 11u8, 14u8, 13u8, 12u8, 15u8)
    let rgba = shuffle_bgra_u8x16(bgra, bgra_to_rgba)
    assert((rgba[0] == 30u8) and (rgba[1] == 20u8) and (rgba[2] == 10u8) and (rgba[3] == 255u8))
    assert((rgba[12] == 120u8) and (rgba[13] == 110u8) and (rgba[14] == 100u8) and (rgba[15] == 252u8))

    // Sweep all 256 byte index values (0..15 select, 16..127 and 128..255 must zero).
    let tbl16 = u8x16.new(11u8, 22u8, 33u8, 44u8, 55u8, 66u8, 77u8, 88u8,
                          99u8, 110u8, 121u8, 132u8, 143u8, 154u8, 165u8, 176u8)
    for blk in 0usize..16usize {
        var idx = u8x16.splat(0u8)
        for lane in 0usize..16usize {
            idx = vec.insert(idx, lane, u8.trunc((blk * 16usize) + lane))
        }
        let res = shuffle_bgra_u8x16(tbl16, idx)
        for lane in 0usize..16usize {
            let k = (blk * 16usize) + lane
            let want = if k < 16usize { vec.extract(tbl16, k) } else { 0u8 }
            assert(vec.extract(res, lane) == want)
        }
    }

    // Verify signed i8x16 shuffle and 32-byte cross-lane vec[u8, 32] / vec[i8, 32] shuffle over all 256 indices.
    let stbl16 = i8x16.new(-10i8, -20i8, -30i8, -40i8, 1i8, 2i8, 3i8, 4i8, 5i8, 6i8, 7i8, 8i8, 9i8, 10i8, 11i8, -128i8)
    let sres16 = vec.shuffle(stbl16, u8x16.new(15u8, 0u8, 16u8, 127u8, 128u8, 255u8, 3u8, 2u8, 1u8, 0u8, 17u8, 31u8, 64u8, 4u8, 5u8, 6u8))
    assert((sres16[0] == -128i8) and (sres16[1] == -10i8) and (sres16[2] == 0i8) and (sres16[3] == 0i8) and (sres16[4] == 0i8) and (sres16[5] == 0i8))

    var tbl32 = vec.[u8, 32].splat(0u8)
    for i in 0usize..32usize {
        tbl32 = vec.insert(tbl32, i, u8.trunc(200usize - (i * 5usize)))
    }
    for blk in 0usize..8usize {
        var idx32 = vec.[u8, 32].splat(0u8)
        for lane in 0usize..32usize {
            idx32 = vec.insert(idx32, lane, u8.trunc((blk * 32usize) + lane))
        }
        let res32 = shuffle_u8x32(tbl32, idx32)
        for lane in 0usize..32usize {
            let k = (blk * 32usize) + lane
            let want = if k < 32usize { vec.extract(tbl32, k) } else { 0u8 }
            assert(vec.extract(res32, lane) == want)
        }
    }
    let rev_idx32 = vec.insert(vec.insert(vec.[u8, 32].splat(16u8), 0usize, 31u8), 31usize, 0u8)
    let rev_res32 = shuffle_u8x32(tbl32, rev_idx32)
    assert((rev_res32[0] == tbl32[31]) and (rev_res32[1] == tbl32[16]) and (rev_res32[31] == tbl32[0]))

    // Verify signed 32-byte cross-lane vec[i8, 32] shuffle with negative values and out-of-range indices.
    var stbl32 = vec.[i8, 32].splat(-1i8)
    for i in 0usize..32usize {
        stbl32 = vec.insert(stbl32, i, i8.trunc(i32.trunc(i) * 7 - 120))
    }
    var sidx32 = vec.[u8, 32].splat(0u8)
    sidx32 = vec.insert(sidx32, 0usize, 31u8)
    sidx32 = vec.insert(sidx32, 1usize, 0u8)
    sidx32 = vec.insert(sidx32, 2usize, 16u8)
    sidx32 = vec.insert(sidx32, 3usize, 15u8)
    sidx32 = vec.insert(sidx32, 4usize, 32u8)
    sidx32 = vec.insert(sidx32, 5usize, 127u8)
    sidx32 = vec.insert(sidx32, 6usize, 128u8)
    sidx32 = vec.insert(sidx32, 7usize, 255u8)
    let sres32 = vec.shuffle(stbl32, sidx32)
    assert((sres32[0] == stbl32[31]) and (sres32[1] == stbl32[0]) and (sres32[2] == stbl32[16]) and (sres32[3] == stbl32[15]))
    assert((sres32[4] == 0i8) and (sres32[5] == 0i8) and (sres32[6] == 0i8) and (sres32[7] == 0i8))
    acc = acc +% u64.from(rev_res32[0]) +% u64.from(u8.trunc(sres32[0]))

    let msg = String.fmt("simd_shift_shuf_ok {}", acc)
    io.println(String.as_str(msg))
    0
}
)stria"));

    std::string expectedStdout;

#if defined(__x86_64__)
    const auto avx2ProbeC = guard.path() / "avx2_shuf_probe.c";
    ASSERT_TRUE(StriaTest::writeTextFile(avx2ProbeC,
                                         "#include <immintrin.h>\n"
                                         "#include <signal.h>\n"
                                         "#include <stdlib.h>\n"
                                         "static void on_ill(int s) { (void)s; _Exit(2); }\n"
                                         "int main(void) {\n"
                                         "    signal(SIGILL, on_ill);\n"
                                         "    volatile signed char x = 7;\n"
                                         "    volatile signed char z = 0;\n"
                                         "    __m256i v = _mm256_set1_epi8((char)x);\n"
                                         "    __m256i idx = _mm256_set1_epi8((char)z);\n"
                                         "    __m256i r = _mm256_shuffle_epi8(v, idx);\n"
                                         "    return (_mm256_movemask_epi8(r) == 0) ? 0 : 1;\n"
                                         "}\n"));
#endif

    auto verifyCompiler = [&](const std::string& striaBin, const std::string& tag) {
        const auto cPath = guard.path() / (tag + ".c");
        const ProcResult emitRes = StriaTest::runCommandWithEnv(
            {striaBin, "emit-c", srcPath.string(), "-o", cPath.string()}, {{"STRIA_STD_DIR", stdDir}});
        ASSERT_EQ(emitRes.exitCode, 0) << tag << " emit-c:\n" << emitRes.stderrText;
        const std::string cText = readWholeTextFile(cPath);

        EXPECT_NE(cText.find("_mm_sll_epi32"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm256_sll_epi32"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm_shuffle_epi8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("_mm256_shuffle_epi8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("vqtbl1q_u8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("vqtbl2q_u8"), std::string::npos) << tag;
        EXPECT_NE(cText.find("vshlq_u32"), std::string::npos) << tag;

        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            const auto sseBin = guard.path() / (tag + "_" + std::to_string(ci) + "_sse2.out");
            const ProcResult sseCc =
                runCommand({cc, "-std=c11", "-O3", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                            "-Wno-overlength-strings", cPath.string(), "-o", sseBin.string(), "-lm", "-pthread"});
            ASSERT_EQ(sseCc.exitCode, 0) << tag << " " << cc << " -O3:\n" << sseCc.stderrText;
            const ProcResult sseRun = runCommand({sseBin.string()});
            ASSERT_EQ(sseRun.exitCode, 0) << tag << " " << cc << " -O3 run:\n" << sseRun.stderrText;
            ASSERT_EQ(sseRun.stdoutText.rfind("simd_shift_shuf_ok ", 0), 0U) << sseRun.stdoutText;
            if (expectedStdout.empty()) {
                expectedStdout = sseRun.stdoutText;
            } else {
                EXPECT_EQ(sseRun.stdoutText, expectedStdout) << tag << " " << cc;
            }

#if defined(__x86_64__)
            // Verify SSE2/SSSE3 and AVX2 assembly emit hardware shift and shuffle instructions.
            const auto ssse3AsmPath = guard.path() / (tag + "_" + std::to_string(ci) + "_ssse3.s");
            const ProcResult ssse3AsmCc =
                runCommand({cc, "-std=c11", "-O3", "-mssse3", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                            "-Wno-overlength-strings", "-S", cPath.string(), "-o", ssse3AsmPath.string()});
            ASSERT_EQ(ssse3AsmCc.exitCode, 0) << tag << " " << cc << " -mssse3 -S:\n" << ssse3AsmCc.stderrText;
            const std::string ssse3Asm = readWholeTextFile(ssse3AsmPath);
            EXPECT_NE(ssse3Asm.find("pslld"), std::string::npos) << tag << " " << cc;
            EXPECT_NE(ssse3Asm.find("pshufb"), std::string::npos) << tag << " " << cc;

            const auto avxAsmPath = guard.path() / (tag + "_" + std::to_string(ci) + "_avx2.s");
            const ProcResult avxAsmCc =
                runCommand({cc, "-std=c11", "-O3", "-mavx2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                            "-Wno-overlength-strings", "-S", cPath.string(), "-o", avxAsmPath.string()});
            ASSERT_EQ(avxAsmCc.exitCode, 0) << tag << " " << cc << " -mavx2 -S:\n" << avxAsmCc.stderrText;
            const std::string avxAsm = readWholeTextFile(avxAsmPath);
            EXPECT_NE(avxAsm.find("vpslld"), std::string::npos) << tag << " " << cc;
            EXPECT_NE(avxAsm.find("vpshufb"), std::string::npos) << tag << " " << cc;

            const auto probeBin = guard.path() / (tag + "_" + std::to_string(ci) + "_avx2_probe");
            const ProcResult probeCc =
                runCommand({cc, "-std=c11", "-O2", "-mavx2", avx2ProbeC.string(), "-o", probeBin.string()});
            if (probeCc.exitCode == 0 && runCommand({probeBin.string()}).exitCode == 0) {
                const auto avxBin = guard.path() / (tag + "_" + std::to_string(ci) + "_avx2.out");
                const ProcResult avxCc =
                    runCommand({cc, "-std=c11", "-O3", "-mavx2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                "-Wno-overlength-strings", cPath.string(), "-o", avxBin.string(), "-lm", "-pthread"});
                ASSERT_EQ(avxCc.exitCode, 0) << tag << " " << cc << " -mavx2:\n" << avxCc.stderrText;
                const ProcResult avxRun = runCommand({avxBin.string()});
                ASSERT_EQ(avxRun.exitCode, 0) << tag << " " << cc << " -mavx2 run:\n" << avxRun.stderrText;
                EXPECT_EQ(avxRun.stdoutText, expectedStdout) << tag << " " << cc << " -mavx2";
            }
#endif
        }
    };

    ASSERT_NO_FATAL_FAILURE(verifyCompiler(STRIA_BIN_PATH, "bootstrap"));
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHost->native.string(), "selfhost"));

    // Verify RVSDG query parity between bootstrap and self-hosted compilers.
    const ProcResult irBoot = StriaTest::runCommandWithEnv(
        {STRIA_BIN_PATH, "query", "ir", srcPath.string(), "shuffle_bgra_u8x16", "--json"}, {{"STRIA_STD_DIR", stdDir}});
    const ProcResult irSelf = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "query", "ir", srcPath.string(), "shuffle_bgra_u8x16", "--json"},
        {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(irBoot.exitCode, 0) << irBoot.stderrText;
    ASSERT_EQ(irSelf.exitCode, 0) << irSelf.stderrText;
    EXPECT_NE(irBoot.stdoutText.find("\"SimdShuffle\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irBoot.stdoutText, irSelf.stdoutText);

    // Verify native ELF64 execution matches C11 output byte-for-byte.
    const auto natBin = guard.path() / "simd_shifts_shuffle_nat";
#if defined(__FreeBSD__)
    const char* kHostTarget = "x86_64-freebsd-elf";
#else
    const char* kHostTarget = "x86_64-linux-elf";
#endif
    const ProcResult natBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--target", kHostTarget, srcPath.string(), "-o", natBin.string()},
        {{"PATH", ""}, {"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(natBuild.exitCode, 0) << "native build:\n" << natBuild.stderrText;
    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << "native run:\n" << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, expectedStdout);
#endif
}

TEST(EmitCTest, C11MatchBorrowRecursiveEnumAndDropDeclsAsanParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_c11_drop_rec_match");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto srcPath = guard.path() / "drop_rec_match.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module drop_rec_match
import std/core as core
import std/io as io

enum Node {
    Leaf(String),
    Boxed(ArcBox[Node]),
    Children(Vec[Node]),
    Empty,
}

enum ExprA {
    Text(String),
    Right(Vec[ExprB]),
}

enum ExprB {
    Items(Vec[ExprA]),
    Link(Option[ArcBox[ExprA]]),
}

struct InnerData {
    items: Vec[i32],
}

struct OuterHolder {
    name: String,
    node: Node,
    inner: InnerData,
}

fn is_leaf_node(in n: Node) -> bool {
    match n {
        .Leaf(_) => true,
        _ => false,
    }
}

fn tag_code(in n: Node) -> i32 {
    match n {
        .Leaf(_) => 1,
        .Boxed(_) => 2,
        .Children(_) => 3,
        .Empty => 0,
    }
}

fn check_holder_inout(inout h: OuterHolder) -> i32 {
    match h.node {
        .Children(_) => 30,
        .Leaf(_) => 10,
        .Boxed(_) => 20,
        .Empty => 0,
    }
}

fn apply_pred(f: fn() -> bool) -> bool {
    f()
}

fn check_in_closure(in n: Node) -> bool {
    apply_pred(|| -> bool {
        match n {
            .Leaf(_) => true,
            _ => false,
        }
    })
}

fn make_owned_leaf() -> Node needs Alloc {
    Node.Leaf(String.from_str("owned temporary leaf string for heap allocation!"))
}

fn main() -> i32 needs Alloc {
    // Borrow match on an in parameter keeps the caller value live for reuse and drops once at exit.
    let single = Node.Leaf(String.from_str("borrowed leaf string for heap allocation!"))
    assert(is_leaf_node(in single))
    assert(is_leaf_node(in single))
    assert(check_in_closure(in single))
    assert(tag_code(in single) == 1)

    // Borrow match on a local twice, then consume the local with an owning match.
    let local_leaf = Node.Leaf(String.from_str("local enum string for double borrow then move!"))
    let b1 = match local_leaf {
        .Leaf(_) => 1,
        _ => 0,
    }
    let b2 = match local_leaf {
        .Leaf(_) => 2,
        _ => 0,
    }
    assert((b1 + b2) == 3)
    let moved_len = match move local_leaf {
        .Leaf(s) => String.len(s),
        _ => 0usize,
    }
    assert(moved_len == 46usize)

    // Owned rvalue temporary drops once at match exit without leaking.
    let tmp_ok = match make_owned_leaf() {
        .Leaf(_) => true,
        _ => false,
    }
    assert(tmp_ok)

    // Self-recursive owning enum with String, ArcBox, and Vec drops cleanly.
    let child_a = Node.Boxed(ArcBox.[Node].new(Node.Leaf(String.from_str("boxed child string for heap allocation!"))))
    var kids = Vec.[Node].new()
    Vec.push(inout kids, move child_a)
    Vec.push(inout kids, Node.Leaf(String.from_str("second child string for heap allocation!")))
    var nums = Vec.[i32].new()
    Vec.push(inout nums, 11)
    Vec.push(inout nums, 22)
    var holder = OuterHolder.{
        name: String.from_str("holder name string for heap allocation!"),
        node: Node.Children(move kids),
        inner: InnerData.{ items: move nums },
    }
    assert(check_holder_inout(inout holder) == 30)
    assert(check_holder_inout(inout holder) == 30)
    let taken_name = core.replace(inout holder.name, String.new())
    let taken_items = core.replace(inout holder.inner.items, Vec.[i32].new())
    assert(String.len(taken_name) == 39usize)
    assert(String.len(holder.name) == 0usize)
    assert((Vec.len(taken_items) == 2usize) and (taken_items[0usize] + taken_items[1usize] == 33))

    // Mutually recursive owning enums drop cleanly across Vec, Option, and ArcBox.
    let leaf_a = ArcBox.[ExprA].new(ExprA.Text(String.from_str("mutual recursion leaf string for heap!")))
    let b_link = ExprB.Link(Option.[ArcBox[ExprA]].Some(move leaf_a))
    var b_list = Vec.[ExprB].new()
    Vec.push(inout b_list, move b_link)
    let root_a = ExprA.Right(move b_list)
    let mut_ok = match root_a {
        .Right(_) => true,
        .Text(_) => false,
    }
    assert(mut_ok)

    io.println("drop_rec_match_ok")
    0
}
)stria"));

    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    // Probe which detected C compilers support ASan and UBSan on this host.
    const auto sanProbeC = guard.path() / "san_probe.c";
    ASSERT_TRUE(StriaTest::writeTextFile(sanProbeC, "int main(void) { return 0; }\n"));
    std::vector<bool> compilerHasAsan(compilers.size(), false);
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto probeBin = guard.path() / ("san_probe_" + std::to_string(ci));
        const ProcResult probeCc =
            runCommand({compilers[ci], "-std=c11", "-O2", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        sanProbeC.string(), "-o", probeBin.string()});
        if (probeCc.exitCode == 0 && runCommand({probeBin.string()}).exitCode == 0) {
            compilerHasAsan[ci] = true;
        }
    }

    auto verifyCompiler = [&](const std::string& striaBin, const std::string& tag) {
        const auto cPath = guard.path() / (tag + ".c");
        const ProcResult emitRes = StriaTest::runCommandWithEnv(
            {striaBin, "emit-c", srcPath.string(), "-o", cPath.string()}, {{"STRIA_STD_DIR", stdDir}});
        ASSERT_EQ(emitRes.exitCode, 0) << tag << " emit-c:\n" << emitRes.stderrText;
        const std::string cText = readWholeTextFile(cPath);

        // Verify forward stria_drop_t declarations precede the first stria_drop_t body.
        const size_t firstDropDecl = cText.find("static inline void stria_drop_t");
        ASSERT_NE(firstDropDecl, std::string::npos) << tag;
        const size_t firstSemi = cText.find(";\n", firstDropDecl);
        const size_t firstBody = cText.find(") {\n", firstDropDecl);
        ASSERT_NE(firstSemi, std::string::npos) << tag;
        ASSERT_NE(firstBody, std::string::npos) << tag;
        EXPECT_LT(firstSemi, firstBody) << tag << " must forward-declare stria_drop_t helpers before bodies";

        // Verify is_leaf_node borrows its in parameter without dropping or zeroing it.
        const size_t fnProtoPos = cText.find("_fn_is_leaf_node(");
        ASSERT_NE(fnProtoPos, std::string::npos) << tag;
        const size_t fnBodyStart = cText.find("_fn_is_leaf_node(", fnProtoPos + 1U);
        ASSERT_NE(fnBodyStart, std::string::npos) << tag;
        const size_t fnEnd = cText.find("\n}\n", fnBodyStart);
        ASSERT_NE(fnEnd, std::string::npos) << tag;
        const std::string_view fnBody(cText.data() + fnBodyStart, fnEnd - fnBodyStart);
        EXPECT_NE(fnBody.find(") {\n"), std::string_view::npos) << tag << ":\n" << fnBody;
        EXPECT_NE(fnBody.find("const "), std::string_view::npos) << tag << ":\n" << fnBody;
        EXPECT_EQ(fnBody.find("stria_drop_"), std::string_view::npos) << tag << ":\n" << fnBody;
        EXPECT_EQ(fnBody.find("memset("), std::string_view::npos) << tag << ":\n" << fnBody;

        bool ranSanitized = false;
        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            const auto binPath = guard.path() / (tag + "_" + std::to_string(ci) + ".out");
            std::vector<std::string> cmd = {cc,        "-std=c11",   "-O2",     "-Wall",
                                            "-Wextra", "-Wpedantic", "-Werror", "-Wno-overlength-strings"};
            if (compilerHasAsan[ci]) {
                cmd.emplace_back("-fsanitize=address,undefined");
                cmd.emplace_back("-fno-sanitize-recover=all");
            }
            cmd.push_back(cPath.string());
            cmd.emplace_back("-o");
            cmd.push_back(binPath.string());
            cmd.emplace_back("-lm");
            cmd.emplace_back("-pthread");

            const ProcResult ccRes = runCommand(cmd);
            ASSERT_EQ(ccRes.exitCode, 0) << tag << " " << cc << ":\n" << ccRes.stderrText;
            const ProcResult runRes = runCommand({binPath.string()});
            ASSERT_EQ(runRes.exitCode, 0) << tag << " " << cc << " run:\n" << runRes.stderrText;
            EXPECT_EQ(runRes.stdoutText, "drop_rec_match_ok\n") << tag << " " << cc;
            if (compilerHasAsan[ci]) {
                ranSanitized = true;
            }
        }
#if defined(__linux__) && defined(__x86_64__)
        EXPECT_TRUE(ranSanitized) << tag << " expected ASan and UBSan execution on Linux x86-64";
#else
        (void)ranSanitized;
#endif
    };

    ASSERT_NO_FATAL_FAILURE(verifyCompiler(STRIA_BIN_PATH, "bootstrap"));
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHost->native.string(), "selfhost"));
#endif
}

TEST(EmitCTest, C11MoveFieldPlaceZeroesSourceWithoutDoubleFreeAsan)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }
#if !((defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__))
    GTEST_SKIP() << "requires self-hosted compiler";
#else
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_c11_move_field");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto srcPath = guard.path() / "move_field.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module move_field
import std/io as io

struct SingleField {
    name: Option[String],
}

struct InnerItems {
    items: Option[Vec[i32]],
}

struct OuterWrap {
    inner: InnerItems,
}

struct ListHolder {
    items: Vec[i32],
}

fn take_single_field() -> String needs Alloc {
    var s = SingleField.{
        name: Option.[String].Some(String.from_str("single moved struct field string for heap!")),
    }
    (move s.name) ?? String.from_str("fallback")
}

fn take_nested_field() -> Vec[i32] needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 10)
    Vec.push(inout v, 32)
    var outer = OuterWrap.{ inner: InnerItems.{ items: Option.[Vec[i32]].Some(move v) } }
    (move outer.inner.items) ?? Vec.[i32].new()
}

fn sum_moved_field_vec() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 15)
    Vec.push(inout v, 27)
    var h = ListHolder.{ items: move v }
    var total: i32 = 0
    for x in move h.items {
        total = total + x
    }
    total
}

fn main() -> i32 needs Alloc {
    let taken_name = take_single_field()
    assert(String.len(taken_name) == 42usize)
    let taken_items = take_nested_field()
    assert((Vec.len(taken_items) == 2usize) and ((taken_items[0usize] + taken_items[1usize]) == 42))
    assert(sum_moved_field_vec() == 42)
    io.println("move_field_ok")
    0
}
)stria"));

    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const auto cPath = guard.path() / "move_field.c";
    const ProcResult emitRes = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()}, {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    const std::string cText = readWholeTextFile(cPath);

    // Verify nested field move evaluates the place address once and zeroes the source slot.
    EXPECT_NE(cText.find("_outer.f_inner.f_items);"), std::string::npos) << cText;
    EXPECT_NE(cText.find("_s.f_name);"), std::string::npos) << cText;
    EXPECT_NE(cText.find("_h.f_items);"), std::string::npos) << cText;
    EXPECT_NE(cText.find("memset("), std::string::npos) << cText;

    const auto sanProbeC = guard.path() / "san_probe.c";
    ASSERT_TRUE(StriaTest::writeTextFile(sanProbeC, "int main(void) { return 0; }\n"));
    bool ranSanitized = false;
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const std::string& cc = compilers[ci];
        const auto probeBin = guard.path() / ("san_probe_" + std::to_string(ci));
        const bool hasAsan = (runCommand({cc, "-std=c11", "-O2", "-fsanitize=address,undefined",
                                          "-fno-sanitize-recover=all", sanProbeC.string(), "-o", probeBin.string()})
                                  .exitCode
                              == 0)
            && (runCommand({probeBin.string()}).exitCode == 0);

        const auto binPath = guard.path() / ("move_field_" + std::to_string(ci) + ".out");
        std::vector<std::string> cmd = {cc,        "-std=c11",   "-O2",     "-Wall",
                                        "-Wextra", "-Wpedantic", "-Werror", "-Wno-overlength-strings"};
        if (hasAsan) {
            cmd.emplace_back("-fsanitize=address,undefined");
            cmd.emplace_back("-fno-sanitize-recover=all");
        }
        cmd.push_back(cPath.string());
        cmd.emplace_back("-o");
        cmd.push_back(binPath.string());
        cmd.emplace_back("-lm");
        cmd.emplace_back("-pthread");

        const ProcResult ccRes = runCommand(cmd);
        ASSERT_EQ(ccRes.exitCode, 0) << cc << ":\n" << ccRes.stderrText;
        const ProcResult runRes = runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << cc << " run:\n" << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "move_field_ok\n") << cc;
        if (hasAsan) {
            ranSanitized = true;
        }
    }
#if defined(__linux__) && defined(__x86_64__)
    EXPECT_TRUE(ranSanitized) << "expected ASan and UBSan execution on Linux x86-64";
#else
    (void)ranSanitized;
#endif
#endif
}

TEST(EmitCTest, OptionEqualityParityStrictC11AndAsan)
{
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C11 compiler found in PATH";
    }
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_opt_eq_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::string stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    const std::string src = R"stria(module opt_eq_test

@flat
enum Color {
    Red,
    Green,
    Blue,
}

@flat
@zero_pad
struct Point {
    x: i32,
    y: i32,
}

type MaybeInt = distinct Option[i32]

fn make_opt_string(s: Str) -> Option[String] needs Alloc {
    Option.[String].Some(String.from_str(s))
}

fn next_opt(inout calls: i32, v: i32) -> Option[i32] {
    calls = calls + 1
    if v < 0 {
        Option.[i32].None
    } else {
        Option.[i32].Some(v)
    }
}

fn touch_non_eq_option() -> usize needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 1)
    let ov = Option.[Vec[i32]].Some(move v)
    match ov {
        .Some(xs) => Vec.len(xs),
        .None => 0usize,
    }
}

fn main() -> i32 needs Alloc {
    // Primitive integer options.
    let i_a = Option.[i32].Some(42)
    let i_b = Option.[i32].Some(42)
    let i_c = Option.[i32].Some(7)
    let i_n = Option.[i32].None
    assert(i_a == i_b)
    assert(!(i_a != i_b))
    assert(i_a != i_c)
    assert(!(i_a == i_c))
    assert(i_a != i_n)
    assert(!(i_a == i_n))
    assert(i_n == Option.[i32].None)
    assert(!(i_n != Option.[i32].None))

    // Str options (original reproducer).
    let s_a = Option.[Str].Some("hello")
    let s_b = Option.[Str].Some("hello")
    let s_c = Option.[Str].Some("world")
    let s_e = Option.[Str].Some("")
    let s_n = Option.[Str].None
    assert(s_a == s_b)
    assert(!(s_a != s_b))
    assert(s_a != s_c)
    assert(s_e == Option.[Str].Some(""))
    assert(s_e != s_n)
    assert(s_n == Option.[Str].None)

    // Owning Option[String] locals and rvalue temporaries (ASan leak and double-free check).
    let o_a = Option.[String].Some(String.from_str("heap_allocated_option_string_payload_alpha_1234567890"))
    let o_b = Option.[String].Some(String.from_str("heap_allocated_option_string_payload_alpha_1234567890"))
    let o_c = Option.[String].Some(String.from_str("heap_allocated_option_string_payload_beta_0987654321"))
    let o_n = Option.[String].None
    assert(o_a == o_b)
    assert(!(o_a != o_b))
    assert(o_a != o_c)
    assert(o_a != o_n)
    assert(o_n == Option.[String].None)
    assert(make_opt_string("temporary_heap_string_equality_check_0123456789") == make_opt_string("temporary_heap_string_equality_check_0123456789"))
    assert(make_opt_string("temporary_heap_string_left_0123456789") != make_opt_string("temporary_heap_string_right_0123456789"))
    assert(make_opt_string("temporary_heap_string_some_0123456789") != Option.[String].None)
    assert(Option.[String].None != make_opt_string("temporary_heap_string_some_0123456789"))

    // IEEE-754 float options including -0.0 == 0.0 and NaN != NaN.
    var zero: f64 = 0.0
    let nan = zero / zero
    assert(Option.[f64].Some(1.5) == Option.[f64].Some(1.5))
    assert(Option.[f64].Some(-0.0) == Option.[f64].Some(0.0))
    assert(!(Option.[f64].Some(-0.0) != Option.[f64].Some(0.0)))
    assert(!(Option.[f64].Some(nan) == Option.[f64].Some(nan)))
    assert(Option.[f64].Some(nan) != Option.[f64].Some(nan))
    assert(Option.[f64].Some(nan) != Option.[f64].None)
    assert(Option.[f64].None == Option.[f64].None)

    // Nested Option[Option[T]].
    let nn = Option.[Option[i32]].None
    let sn = Option.[Option[i32]].Some(Option.[i32].None)
    let ss1 = Option.[Option[i32]].Some(Option.[i32].Some(9))
    let ss2 = Option.[Option[i32]].Some(Option.[i32].Some(9))
    let ss3 = Option.[Option[i32]].Some(Option.[i32].Some(8))
    assert(nn == Option.[Option[i32]].None)
    assert(sn == Option.[Option[i32]].Some(Option.[i32].None))
    assert(sn != nn)
    assert(ss1 == ss2)
    assert(ss1 != ss3)
    assert(ss1 != sn)
    assert(Option.[Option[Str]].Some(Option.[Str].Some("nest")) == Option.[Option[Str]].Some(Option.[Str].Some("nest")))
    assert(Option.[Option[Str]].Some(Option.[Str].Some("nest")) != Option.[Option[Str]].Some(Option.[Str].None))

    // Unit payload Option[()].
    assert(Option.[()].None == Option.[()].None)
    assert(Option.[()].Some(()) == Option.[()].Some(()))
    assert(Option.[()].Some(()) != Option.[()].None)

    // Unit enum, @flat @zero_pad struct, and distinct Option wrappers.
    assert(Option.[Color].Some(Color.Red) == Option.[Color].Some(Color.Red))
    assert(Option.[Color].Some(Color.Red) != Option.[Color].Some(Color.Blue))
    assert(Option.[Color].Some(Color.Red) != Option.[Color].None)
    assert(Option.[Point].Some(Point.{ x: 3, y: 4 }) == Option.[Point].Some(Point.{ x: 3, y: 4 }))
    assert(Option.[Point].Some(Point.{ x: 3, y: 4 }) != Option.[Point].Some(Point.{ x: 3, y: 5 }))
    assert(MaybeInt.new(Option.[i32].Some(5)) == MaybeInt.new(Option.[i32].Some(5)))
    assert(MaybeInt.new(Option.[i32].Some(5)) != MaybeInt.new(Option.[i32].None))

    // Side-effecting operands evaluate strictly once.
    var calls: i32 = 0
    assert(next_opt(inout calls, 10) == next_opt(inout calls, 10))
    assert(calls == 2)
    assert(next_opt(inout calls, 10) != next_opt(inout calls, 20))
    assert(calls == 4)
    assert(next_opt(inout calls, -1) == next_opt(inout calls, -1))
    assert(calls == 6)

    // Coexistence with a non-equality-comparable Option[Vec[i32]].
    assert(touch_non_eq_option() == 1usize)
    io.println("opt_eq_ok")
    0
}
)stria";

    const auto srcPath = guard.path() / "opt_eq_test.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    // Verify bootstrap C11 emission, strict C11 compilation, and ASan/UBSan execution.
    const auto bootCPath = guard.path() / "opt_eq_boot.c";
    const auto bootBin = guard.path() / "opt_eq_boot.out";
    const ProcResult bootEmit = StriaTest::runCommandWithEnv(
        {STRIA_BIN_PATH, "emit-c", srcPath.string(), "-o", bootCPath.string()}, {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    EXPECT_NE(readWholeTextFile(bootCPath).find("_eq(stria_opt_"), std::string::npos);

    // Verify both compilers reject equality on Option containing a non-comparable type.
    const auto badOptSrc = guard.path() / "bad_opt_eq.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(badOptSrc, R"stria(module bad_opt_eq
fn main() -> i32 needs Alloc {
    let a = Option.[Vec[i32]].None
    let b = Option.[Vec[i32]].None
    if a == b { 0 } else { 1 }
}
)stria"));
    const ProcResult badCheck =
        StriaTest::runCommandWithEnv({STRIA_BIN_PATH, "check", badOptSrc.string()}, {{"STRIA_STD_DIR", stdDir}});
    EXPECT_NE(badCheck.exitCode, 0);
    EXPECT_NE(badCheck.stderrText.find("cannot compare values"), std::string::npos) << badCheck.stderrText;

    const auto badOpaqueSrc = guard.path() / "bad_opaque_opt_eq.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(badOpaqueSrc, R"stria(module bad_opaque_opt_eq
@opaque
struct OpaqueHandle {
    raw: i32,
}
fn main() -> i32 {
    let a: Option[OpaqueHandle] = Option.[OpaqueHandle].None
    let b: Option[OpaqueHandle] = Option.[OpaqueHandle].None
    if a == b { 0 } else { 1 }
}
)stria"));
    const ProcResult badOpaqueBoot =
        StriaTest::runCommandWithEnv({STRIA_BIN_PATH, "check", badOpaqueSrc.string()}, {{"STRIA_STD_DIR", stdDir}});
    EXPECT_NE(badOpaqueBoot.exitCode, 0);
    EXPECT_NE(badOpaqueBoot.stderrText.find("cannot compare values"), std::string::npos) << badOpaqueBoot.stderrText;

    const auto sanProbeC = guard.path() / "san_probe.c";
    ASSERT_TRUE(StriaTest::writeTextFile(sanProbeC, "int main(void) { return 0; }\n"));
    const std::string& cc = compilers[0];
    const auto probeBin = guard.path() / "san_probe";
    const bool hasAsan = (runCommand({cc, "-std=c11", "-O2", "-fsanitize=address,undefined",
                                      "-fno-sanitize-recover=all", sanProbeC.string(), "-o", probeBin.string()})
                              .exitCode
                          == 0)
        && (runCommand({probeBin.string()}).exitCode == 0);

    auto compileAndRunC = [&](const std::filesystem::path& cFile, const std::filesystem::path& outBin) {
        std::vector<std::string> cmd = {cc,        "-std=c11",   "-O2",     "-Wall",
                                        "-Wextra", "-Wpedantic", "-Werror", "-Wno-overlength-strings"};
        if (hasAsan) {
            cmd.emplace_back("-fsanitize=address,undefined");
            cmd.emplace_back("-fno-sanitize-recover=all");
        }
        cmd.push_back(cFile.string());
        cmd.emplace_back("-o");
        cmd.push_back(outBin.string());
        cmd.emplace_back("-lm");
        cmd.emplace_back("-pthread");
        const ProcResult ccRes = runCommand(cmd);
        ASSERT_EQ(ccRes.exitCode, 0) << cFile << ":\n" << ccRes.stderrText;
        const ProcResult runRes = runCommand({outBin.string()});
        ASSERT_EQ(runRes.exitCode, 0) << cFile << " run:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << cFile << " stderr:\n" << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "opt_eq_ok\n") << cFile;
    };

    ASSERT_NO_FATAL_FAILURE(compileAndRunC(bootCPath, bootBin));

#if defined(__linux__) && defined(__x86_64__)
    EXPECT_TRUE(hasAsan) << "expected ASan and UBSan execution on Linux x86-64";
    // Verify self-hosted C11 and self-hosted Native parity on the same source.
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const ProcResult badSelfCheck = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "check", badOptSrc.string()}, {{"STRIA_STD_DIR", stdDir}});
    EXPECT_NE(badSelfCheck.exitCode, 0);
    EXPECT_NE(badSelfCheck.stderrText.find("cannot compare values"), std::string::npos) << badSelfCheck.stderrText;

    const ProcResult badOpaqueSelf = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "check", badOpaqueSrc.string()}, {{"STRIA_STD_DIR", stdDir}});
    EXPECT_NE(badOpaqueSelf.exitCode, 0);
    EXPECT_NE(badOpaqueSelf.stderrText.find("cannot compare values"), std::string::npos) << badOpaqueSelf.stderrText;

    const auto selfCPath = guard.path() / "opt_eq_self.c";
    const auto selfCBin = guard.path() / "opt_eq_self.out";
    const ProcResult emitRes = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "emit-c", srcPath.string(), "-o", selfCPath.string()}, {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_NE(readWholeTextFile(selfCPath).find("_eq(stria_opt_"), std::string::npos);
    ASSERT_NO_FATAL_FAILURE(compileAndRunC(selfCPath, selfCBin));

    const auto selfNatBin = guard.path() / "opt_eq_nat";
    const ProcResult natBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", selfNatBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    const ProcResult natRun = runCommand({selfNatBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, "opt_eq_ok\n");

    // Verify Option[@opaque] and Option[@extern("C")] structs compile cleanly without generating _eq.
    const auto extHdr = guard.path() / "opt_ext.h";
    const auto extSrc = guard.path() / "opt_ext.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(extHdr, "typedef struct ExtPoint { int x; int y; } ExtPoint;\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(extSrc, R"stria(module opt_ext
cimport "opt_ext.h" as ce

@opaque
struct OpaqueHandle {
    raw: i32,
}

fn main() -> i32 {
    let o: Option[ce.ExtPoint] = Option.[ce.ExtPoint].None
    let opq: Option[OpaqueHandle] = Option.[OpaqueHandle].None
    let a = match o {
        .Some(p) => p.x,
        .None => 0,
    }
    let b = match opq {
        .Some(_) => 1,
        .None => 0,
    }
    a + b
}
)stria"));
    for (const auto& [label, bin] :
         std::vector<std::pair<std::string, std::string>>{{"boot", STRIA_BIN_PATH},
                                                          {"self", selfHost->native.string()}}) {
        const auto extC = guard.path() / ("opt_ext_" + label + ".c");
        const auto extOut = guard.path() / ("opt_ext_" + label + ".out");
        const ProcResult extEmit = StriaTest::runCommandWithEnv({bin, "emit-c", extSrc.string(), "-o", extC.string()},
                                                                {{"STRIA_STD_DIR", stdDir}});
        ASSERT_EQ(extEmit.exitCode, 0) << label << ":\n" << extEmit.stderrText;
        EXPECT_EQ(readWholeTextFile(extC).find("_eq(stria_opt_"), std::string::npos) << label;
        const ProcResult extCc =
            runCommand({cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-Wno-overlength-strings",
                        "-I" + guard.path().string(), extC.string(), "-o", extOut.string(), "-lm", "-pthread"});
        ASSERT_EQ(extCc.exitCode, 0) << label << ":\n" << extCc.stderrText;
        const ProcResult extRun = runCommand({extOut.string()});
        ASSERT_EQ(extRun.exitCode, 0) << label << ":\n" << extRun.stderrText;
        EXPECT_TRUE(extRun.stderrText.empty()) << label << ":\n" << extRun.stderrText;
    }
#endif
}

} // namespace
