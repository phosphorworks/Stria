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

#if defined(__linux__) && defined(__x86_64__)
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

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    ASSERT_NO_FATAL_FAILURE(verifyCompiler(selfHost->native.string(), "selfhost"));
#endif
}

} // namespace
