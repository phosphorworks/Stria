// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

extern char** environ;

namespace {

struct ProcResult
{
    int exitCode = -1;
    std::string stdoutText;
    std::string stderrText;
};

ProcResult runCommand(const std::vector<std::string>& args)
{
    ProcResult res;
    if (args.empty()) {
        return res;
    }

    int outPipe[2] = {-1, -1};
    int errPipe[2] = {-1, -1};
    if (pipe(outPipe) != 0) {
        return res;
    }
    if (pipe(errPipe) != 0) {
        close(outPipe[0]);
        close(outPipe[1]);
        return res;
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, errPipe[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, outPipe[0]);
    posix_spawn_file_actions_addclose(&actions, outPipe[1]);
    posix_spawn_file_actions_addclose(&actions, errPipe[0]);
    posix_spawn_file_actions_addclose(&actions, errPipe[1]);

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& s : args) {
        argv.push_back(const_cast<char*>(s.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = 0;
    const int rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    close(outPipe[1]);
    close(errPipe[1]);

    if (rc != 0) {
        close(outPipe[0]);
        close(errPipe[0]);
        return res;
    }

    // Drain stdout and stderr concurrently with poll() to prevent pipe-buffer deadlocks.
    pollfd fds[2];
    fds[0].fd = outPipe[0];
    fds[0].events = POLLIN;
    fds[1].fd = errPipe[0];
    fds[1].events = POLLIN;
    int openCount = 2;
    char buf[4096];

    while (openCount > 0) {
        const int pr = poll(fds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        for (int i = 0; i < 2; ++i) {
            if (fds[i].fd < 0) {
                continue;
            }
            if ((fds[i].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                const ssize_t n = read(fds[i].fd, buf, sizeof(buf));
                if (n > 0) {
                    if (i == 0) {
                        res.stdoutText.append(buf, static_cast<size_t>(n));
                    } else {
                        res.stderrText.append(buf, static_cast<size_t>(n));
                    }
                } else if (n == 0 || errno != EINTR) {
                    close(fds[i].fd);
                    fds[i].fd = -1;
                    --openCount;
                }
            }
        }
    }
    if (fds[0].fd >= 0) {
        close(fds[0].fd);
    }
    if (fds[1].fd >= 0) {
        close(fds[1].fd);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return res;
        }
    }
    if (WIFEXITED(status)) {
        res.exitCode = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.exitCode = 128 + WTERMSIG(status);
    }
    return res;
}

std::filesystem::path examplePath(const char* name)
{
    return std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / name;
}

TEST(EmitCTest, RunsHelloExampleEndToEnd)
{
    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", examplePath("hello.stria").string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "hello from Stria\n35\n");
}

TEST(EmitCTest, RunsParticlesSoATableExampleEndToEnd)
{
    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", examplePath("particles.stria").string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "18\n16\n4\n255\n");
}

TEST(EmitCTest, RunsStateMachineWithMatchOptionAndLifoDeferEndToEnd)
{
    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", examplePath("state_machine.stria").string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
    EXPECT_EQ(r.stdoutText, "12\ndefer:2\ndefer:1\n105\n");
}

TEST(EmitCTest, EmitCAndBuildCommandsProduceWorkingBinary)
{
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

} // namespace
