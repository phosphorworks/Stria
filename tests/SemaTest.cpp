// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "Sema.h"
#include "Source.h"

#include <gtest/gtest.h>

#include <string>

namespace {

using namespace Stria;

struct CheckRun
{
    SourceManager sources;
    StringPool strings;
    DiagSink diags;
    AstPool ast;
    SemaResult sema;
    NodeId root = kInvalidNode;
};

CheckRun checkSource(const std::string& src)
{
    CheckRun r;
    const FileId fid = r.sources.addFile("test.stria", src);
    const TokenPool toks = lexFile(fid, r.sources, r.strings, r.diags);
    r.root = parseFile(toks, r.sources, r.strings, r.ast, r.diags);
    if (!r.diags.hasErrors()) {
        r.sema = checkModule(r.ast, r.root, r.strings, r.diags);
    }
    return r;
}

TEST(SemaTest, AcceptsValidProgramWithStructsEnumsTablesAndOption)
{
    const auto res = checkSource(R"stria(
module ok

type Coord = i32

@flat
struct Point { x: Coord, y: Coord }

enum Mode { Off, On(i32) }

table Dots { x: f32, y: f32 }

fn bump(inout p: Point, d: i32) {
    p.x = p.x + d
}

fn main() {
    var p = Point.{ x: 1, y: 2 }
    bump(inout p, 3)
    var dots = Dots.new(2usize)
    let _ = Table.push(inout dots, Dots.{ x: 1.0f32, y: 2.0f32 })
    let opt: Option[i32] = Option.Some(7)
    let v = opt ?? 0
    let m = Mode.On(v)
    let out = match m {
        .Off => 0,
        .On(k) => k,
    }
    assert(out == 7)
}
)stria");
    EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
}

TEST(SemaTest, RejectsImplicitNumericConversions)
{
    const char* badCases[] = {
        "module t\nfn f(a: i32, b: i64) -> i64 { a + b }\n",
        "module t\nfn f(a: i32, b: u32) -> u32 { a + b }\n",
        "module t\nfn f(a: f32, b: f64) -> f64 { a + b }\n",
        "module t\nfn f(a: i32) -> i64 { a }\n",
    };
    for (const char* src : badCases) {
        SCOPED_TRACE(src);
        const auto res = checkSource(src);
        EXPECT_TRUE(res.diags.hasErrors());
        if (!res.diags.diagnostics().empty()) {
            EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_TYPE_MISMATCH");
        }
    }
}

TEST(SemaTest, EnforcesImmutabilityAndExplicitInoutAtCallSites)
{
    {
        const auto res = checkSource("module t\nfn f() { let x = 1\nx = 2 }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_IMMUTABLE_ASSIGN");
    }
    {
        const auto res = checkSource("module t\nfn inc(inout x: i32) { x = x + 1 }\nfn f() { var a = 1\ninc(a) }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_INOUT_REQUIRED");
    }
    {
        const auto res =
            checkSource("module t\nfn inc(inout x: i32) { x = x + 1 }\nfn f() { let a = 1\ninc(inout a) }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_IMMUTABLE_ASSIGN");
    }
}

TEST(SemaTest, RejectsSimultaneousInoutAliasingIncludingMove)
{
    const char* badCases[] = {
        "module t\nfn swap_like(inout a: i32, inout b: i32) { a = b }\nfn main() { var x = 1\nswap_like(inout x, inout "
        "x) }\n",
        "module t\nfn mix(a: i32, inout b: i32) { b = a }\nfn main() { var x = 1\nmix(x, inout x) }\n",
        "module t\nstruct H { x: i32 }\nfn mix(inout a: H, b: H) { a.x = b.x }\nfn main() { var h = H.{ x: 1 "
        "}\nmix(inout h, move h) }\n",
    };
    for (const char* src : badCases) {
        SCOPED_TRACE(src);
        const auto res = checkSource(src);
        EXPECT_TRUE(res.diags.hasErrors());
        if (!res.diags.diagnostics().empty()) {
            EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT");
        }
    }
}

TEST(SemaTest, EnforcesAffineMoveSemanticsAcrossBranchesLoopsAndTailReturns)
{
    // Basic use-after-move on affine struct.
    {
        const auto res = checkSource(R"stria(
module t
struct Handle { fd: i32 }
fn take(h: Handle) {}
fn main() {
    let h = Handle.{ fd: 3 }
    take(move h)
    take(h)
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE");
    }
    // Move tracking must stay intact after an if/else that introduces inner locals.
    {
        const auto res = checkSource(R"stria(
module t
struct Handle { fd: i32 }
fn take(h: Handle) {}
fn main() {
    if true {
        let inner1 = 1
        let inner2 = 2
        assert(inner1 < inner2)
    } else {
        let inner3 = 3
        assert(inner3 == 3)
    }
    let h = Handle.{ fd: 9 }
    take(move h)
    take(h)
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE");
    }
    // Moving out of an inout parameter via tail expression is forbidden.
    {
        const auto res = checkSource(R"stria(
module t
struct Handle { fd: i32 }
fn bad(inout h: Handle) -> Handle {
    h
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_MOVE_FROM_INOUT");
    }
    // Partial move out of a struct field is forbidden.
    {
        const auto res = checkSource(R"stria(
module t
struct Handle { fd: i32 }
struct Wrap { h: Handle }
fn take(h: Handle) {}
fn main() {
    let w = Wrap.{ h: Handle.{ fd: 1 } }
    take(w.h)
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_PARTIAL_MOVE");
    }
    // Moving an outer affine local inside a loop is forbidden.
    {
        const auto res = checkSource(R"stria(
module t
struct Handle { fd: i32 }
fn take(h: Handle) {}
fn main() {
    let h = Handle.{ fd: 1 }
    for _ in 0..3 {
        take(move h)
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_MOVE_IN_LOOP");
    }
    // Reassigning a moved `var` restores validity.
    {
        const auto res = checkSource(R"stria(
module t
struct Handle { fd: i32 }
fn take(h: Handle) {}
fn main() {
    var h = Handle.{ fd: 3 }
    take(move h)
    h = Handle.{ fd: 4 }
    take(move h)
}
)stria");
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    }
}

TEST(SemaTest, EnforcesExhaustiveMatchAndValidatesPatterns)
{
    const char* badMatches[] = {
        "module t\nfn f(b: bool) -> i32 { match b { true => 1 } }\n",
        "module t\nfn f(o: Option[i32]) -> i32 { match o { .Some(v) => v } }\n",
        "module t\nenum Color { Red, Green, Blue }\nfn f(c: Color) -> i32 { match c { .Red => 1, .Green => 2 } }\n",
        "module t\nfn f(n: i32) -> i32 { match n { 0 => 1, 1 => 2 } }\n",
    };
    for (const char* src : badMatches) {
        SCOPED_TRACE(src);
        const auto res = checkSource(src);
        EXPECT_TRUE(res.diags.hasErrors());
        if (!res.diags.diagnostics().empty()) {
            EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_NON_EXHAUSTIVE_MATCH");
        }
    }

    // Wrong enum qualifier and negative pattern on unsigned.
    {
        const auto res = checkSource(R"stria(
module t
enum A { X }
enum B { X }
fn f(a: A) -> i32 { match a { B.X => 1, _ => 0 } }
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_PATTERN_MISMATCH");
    }
    {
        const auto res = checkSource("module t\nfn f(u: u32) -> i32 { match u { -1 => 1, _ => 0 } }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_PATTERN_MISMATCH");
    }
}

TEST(SemaTest, RejectsCyclicTypesDeferExitsTableRowConfusionAndNonValues)
{
    // Cyclic struct.
    {
        const auto res = checkSource("module t\nstruct A { b: B }\nstruct B { a: A }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_CYCLIC_TYPE");
    }
    // Control flow inside defer.
    {
        const auto res = checkSource("module t\nfn f() { defer { return } }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_DEFER_CONTROL_FLOW");
    }
    // Conflating TableRow with Table.
    {
        const auto res = checkSource("module t\ntable T { x: i32 }\nfn main() { var d: T = T.{ x: 1 } }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_TYPE_MISMATCH");
    }
    // Payload enum equality rejected.
    {
        const auto res = checkSource("module t\nenum E { A(i32), B }\nfn f(x: E, y: E) -> bool { x == y }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_BINARY_OP");
    }
    // Non-value identifier and bare tbl.col rejected.
    {
        const auto res = checkSource("module t\nfn foo() -> i32 { 1 }\nfn main() { let x: i32 = foo }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_NOT_A_VALUE");
    }
    {
        const auto res =
            checkSource("module t\ntable T { x: i32 }\nfn main() { let t = T.new(2usize)\nlet c = t.col }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_TABLE_FIELD");
    }
}

TEST(SemaTest, RejectsBreakAndContinueOutsideLoopOrUnknownLabel)
{
    {
        const auto res = checkSource("module t\nfn f() { break }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_OUTSIDE_LOOP");
    }
    {
        const auto res = checkSource("module t\nfn f() { loop @outer { continue @missing } }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_UNKNOWN_LABEL");
    }
}

TEST(SemaTest, EnforcesAffineSoundnessAcrossDiscardsGuardsLoopsAndShortCircuit)
{
    // Non-tail discarded affine expression consumes the local.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn main() {
    let t = Items.new(2usize)
    t
    let n = Table.len(t)
    let _ = n
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE");
    }

    // By-value `for` over array of non-Plain elements is rejected.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn main() {
    let arr = [Items.new(1usize)]
    for x in arr {
        let _ = Table.len(x)
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_FOR_NON_PLAIN");
    }

    // Moving an affine binding inside a match guard is rejected.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn take(move t: Items) -> bool { Table.len(t) == 0usize }
fn main() {
    let o = Option.Some(Items.new(1usize))
    let r = match o {
        .Some(t) if take(move t) => 1,
        _ => 0,
    }
    let _ = r
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_MOVE_IN_GUARD");
    }

    // Nested field write through immutable `view [Box]` slice is rejected, while `view mut [Box]` is allowed.
    {
        const auto res = checkSource(R"stria(
module t
struct Box { x: i32 }
fn bad(in s: view [Box]) {
    var sv: view [Box] = s
    sv[0usize].x = 5
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_IMMUTABLE_ASSIGN");
    }
    {
        const auto res = checkSource(R"stria(
module t
struct Box { x: i32 }
fn ok(in s: view mut [Box]) {
    s[0usize].x = 5
}
)stria");
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.diagnostics()[0].message;
    }

    // Conditional reinitialization in zero-trip `for`, `loop` with `break`, and short-circuit `and` cannot clear move.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn consume(move t: Items) { let _ = Table.len(t) }
fn main() {
    var h = Items.new(1usize)
    consume(move h)
    for _ in 0..0 {
        h = Items.new(1usize)
    }
    let _ = Table.len(h)
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE");
    }
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn consume(move t: Items) { let _ = Table.len(t) }
fn f(c: bool) {
    var h = Items.new(1usize)
    loop {
        consume(move h)
        if c { break }
        h = Items.new(1usize)
    }
    let _ = Table.len(h)
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE");
    }
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn consume(move t: Items) { let _ = Table.len(t) }
fn f(c: bool) {
    var h = Items.new(1usize)
    consume(move h)
    let _ = c and {
        h = Items.new(1usize)
        true
    }
    let _ = Table.len(h)
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE");
    }

    // Cyclic table definition is rejected.
    {
        const auto res = checkSource("module t\ntable T { sub: T }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_CYCLIC_TYPE");
    }

    // Non-tail diverging ExprStmt makes block diverge cleanly.
    {
        const auto res = checkSource(R"stria(
module t
fn f(c: bool) -> i32 {
    if c {
        match true {
            true => { return 1 }
            false => { return 2 }
        }
        let x: i32 = 3
        let _ = x
    } else {
        4
    }
}
)stria");
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.diagnostics()[0].message;
    }

    // Standalone column view slice on temporary table is rejected.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn main() {
    let s = Items.new(1usize).col.v
    let _ = s
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_TEMP_TABLE_SLICE");
    }

    // Table column write through immutable `view [Holder]` is rejected, while `view mut [Holder]` is allowed.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
struct Holder { items: Items }
fn bad(in s: view [Holder]) {
    var sv: view [Holder] = s
    sv[0usize].items.col.v[0usize] = 42
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_IMMUTABLE_ASSIGN");
    }
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
struct Holder { items: Items }
fn ok(in s: view mut [Holder]) {
    s[0usize].items.col.v[0usize] = 42
}
)stria");
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.diagnostics()[0].message;
    }

    // Tuple match patterns are supported, while refutable binding patterns are rejected in Sema.
    {
        const auto res = checkSource("module t\nfn f() -> i32 { match (1, 2) { (_, _) => 1 } }\n");
        EXPECT_FALSE(res.diags.hasErrors());
    }
    {
        const auto res = checkSource("module t\nfn f() { let 1 = 2 }\n");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_UNSUPPORTED_PATTERN");
    }

    // Block argument aliasing an `inout` parameter in the same call is rejected.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn consume(move t: Items) { let _ = Table.len(t) }
fn read_tbl(inout t: Items, x: i32) { let _ = Table.len(t) + usize.from(x) }
fn main() {
    var t = Items.new(1usize)
    read_tbl(inout t, {
        consume(move t)
        1
    })
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT");
    }

    // Exhaustive bool and Option matches without wildcards are accepted.
    {
        const auto res = checkSource(R"stria(
module t
fn f(b: bool, o: Option[i32]) -> i32 {
    let x = match b {
        true => 1,
        false => 2,
    }
    let y = match o {
        .Some(v) => v,
        .None => 0,
    }
    x + y
}
)stria");
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.diagnostics()[0].message;
    }

    // Post-projection use-after-move inside index expression is rejected.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn consume(move a: [Items; 1]) { let _ = Table.len(a[0usize]) }
fn main() {
    var arr = [Items.new(1usize)]
    let _ = Table.push(inout arr[{
        consume(move arr)
        0usize
    }], Items.{ v: 1 })
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE");
    }
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
struct Box { t: Items, x: i32 }
fn consume(move a: [Box; 1]) { let _ = a[0usize].x }
fn main() {
    var arr = [Box.{ t: Items.new(1usize), x: 0 }]
    arr[{
        consume(move arr)
        0usize
    }].x = 5
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE");
    }

    // Read-side indexing UAF when index expression moves base array or table.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn consume(move t: Items) { let _ = Table.len(t) }
fn main() {
    let t = Items.new(1usize)
    let _ = t.col.v[{
        consume(move t)
        0usize
    }]
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE");
    }

    // AssignStmt LHS-then-RHS evaluation order: mutating projected LHS root in RHS is rejected,
    // and mutating/reinitializing an indexed base inside its index expression is rejected.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
table Outer { inner: Items }
fn main() {
    var o = Outer.new(2usize)
    o.col.inner[0usize] = {
        let _ = Table.push(inout o, Outer.{ inner: Items.new(1usize) })
        Items.new(1usize)
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT");
    }
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
table Outer { inner: Items }
fn consume(move o: Outer) { let _ = Table.len(o) }
fn main() {
    var o = Outer.new(2usize)
    let _ = o.col.inner[0usize].col.v[{
        consume(move o)
        o = Outer.new(2usize)
        0usize
    }]
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT");
    }

    // Non-integer range bound is rejected even when the other bound diverges.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn f() -> i32 {
    for _ in Items.new(1usize)..{ return 1 } {}
    0
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_RANGE_TYPE");
    }

    // Invalid binary operand and non-indexable base are rejected even when the other operand diverges.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn f() -> i32 {
    let _ = Items.new(1usize) + { return 1 }
    0
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_BINARY_OP");
    }
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn f() -> i32 {
    let _ = Items.new(1usize)[{ return 1 }]
    0
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_NOT_INDEXABLE");
    }

    // Mutating a table while iterating over one of its columns (including via `move`) is rejected.
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn main() {
    var t = Items.new(2usize)
    for x in t.col.v {
        let _ = Table.push(inout t, Items.{ v: x })
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT");
    }
    {
        const auto res = checkSource(R"stria(
module t
table Items { v: i32 }
fn main() {
    var t = Items.new(2usize)
    for x in move t.col.v {
        let _ = Table.push(inout t, Items.{ v: x })
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT");
    }

    // Diverging left bound in typed range and tuple destructuring of diverging expression are accepted.
    {
        const auto res = checkSource(R"stria(
module t
fn f() -> i32 {
    for _ in { return 1 }..10i32 {}
    let (a, b) = { return 2 }
    let _ = (a, b)
    0
}
)stria");
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.diagnostics()[0].message;
    }
}

TEST(SemaTest, PreservesPerFunctionLocalStateAndTypePropCacheAcrossFunctions)
{
    // Linear branch mismatch in a later function after earlier functions allocate locals (m_fnLocalBase > 1).
    {
        const auto res = checkSource(R"stria(
module t
linear struct Token { id: i32 }
fn consume(move tok: Token) {
    let _ = Token.unpack(move tok)
}
fn warmup1() -> i32 {
    let a = 1i32
    let b = 2i32
    let c = 3i32
    let d = 4i32
    a + b + c + d
}
fn warmup2(x: i32) -> i32 {
    if x > 0i32 and x < 10i32 {
        let y = x + 1i32
        y
    } else {
        let z = x - 1i32
        z
    }
}
fn bad_linear_branch(cond: bool) {
    let tok = Token.{ id: 7i32 }
    if cond {
        consume(move tok)
    }
    consume(move tok)
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        bool sawMismatch = false;
        for (const auto& d : res.diags.diagnostics()) {
            if (d.code == "E_SEMA_LINEAR_BRANCH_MISMATCH") {
                sawMismatch = true;
            }
        }
        EXPECT_TRUE(sawMismatch);
    }

    // Loop back-edge affine move in a later function after earlier functions allocate locals.
    {
        const auto res = checkSource(R"stria(
module t
struct Boxed { v: i32 }
fn take(move b: Boxed) { let _ = b.v }
fn filler() -> i32 {
    let a = 1i32
    let b = 2i32
    a + b
}
fn bad_loop_move() {
    let b = Boxed.{ v: 1i32 }
    for _ in 0i32..3i32 {
        take(move b)
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_MOVE_IN_LOOP");
    }

    // Sparse borrow invalidation across branch merge in a later function (m_fnLocalBase > 1).
    {
        const auto res = checkSource(R"stria(
module t
fn filler() -> i32 {
    let a = 1i32
    let b = 2i32
    a + b
}
fn bad_branch_borrow(cond: bool) needs Alloc {
    var xs = Vec.[i32].new()
    Vec.push(inout xs, 1i32)
    let view_xs = Vec.as_slice(xs)
    if cond {
        Vec.push(inout xs, 2i32)
    }
    let _ = view_xs[0usize]
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT");
    }

    // `defer` / `errdefer` simulation in checkExitEdge/popScope with m_fnLocalBase > 1.
    {
        const auto okRes = checkSource(R"stria(
module t
linear struct Token { id: i32 }
fn consume(move tok: Token) {
    let _ = Token.unpack(move tok)
}
fn filler() -> i32 {
    let a = 1i32
    let b = 2i32
    a + b
}
fn defer_consumes_linear() {
    let tok = Token.{ id: 9i32 }
    defer consume(move tok)
}
)stria");
        EXPECT_FALSE(okRes.diags.hasErrors()) << okRes.diags.renderHuman(okRes.sources);
    }
    {
        const auto res = checkSource(R"stria(
module t
struct Err { code: i32 }
linear struct Token { id: i32 }
fn consume(move tok: Token) {
    let _ = Token.unpack(move tok)
}
fn step() fails Err {
    fail Err.{ code: 1i32 }
}
fn filler() -> i32 {
    let a = 1i32
    let b = 2i32
    a + b
}
fn bad_errdefer_after_move() fails Err {
    let tok = Token.{ id: 9i32 }
    errdefer consume(move tok)
    consume(move tok)
    step()?
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        bool sawDeferUam = false;
        for (const auto& d : res.diags.diagnostics()) {
            if (d.code == "E_SEMA_DEFER_USE_AFTER_MOVE") {
                sawDeferUam = true;
            }
        }
        EXPECT_TRUE(sawDeferUam) << res.diags.renderHuman(res.sources);
    }
    {
        const auto res = checkSource(R"stria(
module t
fn use_slice(s: view [i32]) -> usize { Slice.len(s) }
fn filler() -> i32 {
    let a = 1i32
    let b = 2i32
    a + b
}
fn bad_defer_invalidated_borrow() needs Alloc {
    var xs = Vec.[i32].new()
    Vec.push(inout xs, 1i32)
    let view_xs = Vec.as_slice(xs)
    defer { let _ = use_slice(view_xs) }
    Vec.push(inout xs, 2i32)
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT") << res.diags.renderHuman(res.sources);
    }

    // Nested closure capturing and moving an outer local in a later function (m_fnLocalBase > 1).
    {
        const auto res = checkSource(R"stria(
module t
struct Boxed { v: i32 }
fn take(move b: Boxed) { let _ = b.v }
fn filler() -> i32 {
    let a = 1i32
    let b = 2i32
    a + b
}
fn bad_closure_move() {
    let b = Boxed.{ v: 5i32 }
    let f: par fn once() = par || { take(move b) }
    let _ = b.v
    f()
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE") << res.diags.renderHuman(res.sources);
    }

    // Direct TypePool cache invalidation check: mutating a referenced struct invalidates cached properties.
    {
        TypePool pool;
        StringPool strings;
        StructInfo innerInfo;
        innerInfo.name = strings.intern("Inner");
        innerInfo.isFlat = true;
        const TypeId innerTy = pool.addStruct(std::move(innerInfo));

        StructInfo outerInfo;
        outerInfo.name = strings.intern("Outer");
        outerInfo.isFlat = true;
        outerInfo.fields.push_back(FieldInfo{strings.intern("inner"), innerTy, false});
        const TypeId outerTy = pool.addStruct(std::move(outerInfo));

        EXPECT_TRUE(pool.isFlat(outerTy));
        EXPECT_TRUE(pool.isPlain(outerTy));
        EXPECT_FALSE(pool.needsDrop(outerTy));
        EXPECT_FALSE(pool.containsShaderOnlyHandle(outerTy));

        pool.structInfo(innerTy).fields.push_back(FieldInfo{strings.intern("items"), pool.internVec(kI32Type), false});
        pool.invalidatePropertyCache();

        EXPECT_FALSE(pool.isFlat(outerTy));
        EXPECT_FALSE(pool.isPlain(outerTy));
        EXPECT_TRUE(pool.needsDrop(outerTy));
        EXPECT_FALSE(pool.containsShaderOnlyHandle(outerTy));

        pool.structInfo(innerTy).fields.push_back(FieldInfo{strings.intern("tex"), kSampler2DType, false});
        pool.invalidatePropertyCache();

        EXPECT_TRUE(pool.containsShaderOnlyHandle(outerTy));
        EXPECT_TRUE(pool.containsShaderOnlyHandle(innerTy));
    }

    // Forward-referenced struct containing a shader-only handle invalidates cached shader-handle property.
    {
        auto res = checkSource(R"stria(
module t
struct Outer { inner: Inner }
struct Inner { tex: Sampler2D }
fn bad_cpu(in o: Outer) {}
fn main() {}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        bool sawShaderHandleErr = false;
        for (const auto& d : res.diags.diagnostics()) {
            if (d.code == "E_SEMA_GPU_STAGE") {
                sawShaderHandleErr = true;
            }
        }
        EXPECT_TRUE(sawShaderHandleErr) << res.diags.renderHuman(res.sources);
        const auto outerIt = res.sema.typeByName.find(res.strings.intern("Outer"));
        ASSERT_NE(outerIt, res.sema.typeByName.end());
        EXPECT_TRUE(res.sema.types.containsShaderOnlyHandle(outerIt->second));
    }

    // Forward-referenced @flat enum caches isFlat(Outer) == true before Outer/Inner fields populate.
    {
        auto res = checkSource(R"stria(
module t
@flat
enum Tag { Hold(Outer) }
@flat
struct Outer { inner: Inner }
struct Inner { items: Vec[i32] }
fn main() {}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        bool sawLayoutInvalid = false;
        for (const auto& d : res.diags.diagnostics()) {
            if (d.code == "E_SEMA_LAYOUT_INVALID") {
                sawLayoutInvalid = true;
            }
        }
        EXPECT_TRUE(sawLayoutInvalid) << res.diags.renderHuman(res.sources);
        const auto outerIt = res.sema.typeByName.find(res.strings.intern("Outer"));
        ASSERT_NE(outerIt, res.sema.typeByName.end());
        EXPECT_FALSE(res.sema.types.isFlat(outerIt->second));
        EXPECT_FALSE(res.sema.types.isPlain(outerIt->second));
        EXPECT_TRUE(res.sema.types.needsDrop(outerIt->second));
    }

    // Generic struct instantiation invalidates TypePool property cache during field resolution.
    {
        auto res = checkSource(R"stria(
module t
struct Box[T] { val: T }
struct Holder[T] { first: Box[T], second: Vec[T] }
fn take(move h: Holder[i32]) { let _ = h.first.val }
fn main() needs Alloc {
    let h = Holder.[i32].{ first: Box.[i32].{ val: 1i32 }, second: Vec.[i32].new() }
    take(move h)
}
)stria");
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    }
    {
        auto res = checkSource(R"stria(
module t
struct Box[T] { val: T }
struct Holder[T] { first: Box[T], second: Vec[T] }
fn take(move h: Holder[i32]) { let _ = h.first.val }
fn main() needs Alloc {
    let h = Holder.[i32].{ first: Box.[i32].{ val: 1i32 }, second: Vec.[i32].new() }
    take(move h)
    let _ = h.first.val
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE") << res.diags.renderHuman(res.sources);
    }
}

TEST(SemaTest, MatchBorrowAndOwnershipRules)
{
    // Borrowing match on droppable enum field (in/inout/nested/local/array/linear) succeeds without moving.
    {
        const auto res = checkSource(R"stria(
module t
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked, u32), Null }
struct Inner { runtime: Runtime }
struct System { runtime: Runtime, inner: Inner }
linear struct Tok { id: i32 }
linear enum LinJob { Active(Tok), Idle }

fn is_live(in self: System) -> bool {
    match self.runtime {
        .Live(_, _) => true,
        _ => false,
    }
}

fn live_id(in self: System) -> u32 {
    match self.runtime {
        .Live(_, id) if id > 0u32 => id,
        _ => 0u32,
    }
}

fn is_live_inout(inout self: System) -> bool {
    match self.runtime {
        .Live(_, _) => true,
        _ => false,
    }
}

fn is_inner_live(in self: System) -> bool {
    match self.inner.runtime {
        .Live(_, _) => true,
        _ => false,
    }
}

fn check_arr(in arr: [Runtime; 2], idx: usize) -> bool {
    match arr[idx] {
        .Live(_, _) => true,
        _ => false,
    }
}

fn check_local_still_live() -> bool needs Alloc {
    let r = Runtime.Live(Tracked.{ buf: Vec.[u8].new() }, 7u32)
    let ok = match r {
        .Live(_, id) => id == 7u32,
        .Null => false,
    }
    let again = match r {
        .Live(_, _) => true,
        .Null => false,
    }
    ok and again
}

fn is_job_active(in j: LinJob) -> bool {
    match j {
        .Active(_) => true,
        .Idle => false,
    }
}
)stria");
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    }

    // Sema rejects binding a non-Copy payload out of `in self.runtime` with E_SEMA_PARTIAL_MOVE.
    {
        const auto res = checkSource(R"stria(
module t
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked), Null }
struct System { runtime: Runtime }
fn bad(in self: System) -> usize {
    match self.runtime {
        .Live(t) => Vec.len(t.buf),
        .Null => 0usize,
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_PARTIAL_MOVE") << res.diags.renderHuman(res.sources);
    }

    // Sema rejects binding a non-Copy payload out of `in r: Runtime` with E_SEMA_MOVE_FROM_IN.
    {
        const auto res = checkSource(R"stria(
module t
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked), Null }
fn bad(in r: Runtime) -> usize {
    match r {
        .Live(t) => Vec.len(t.buf),
        .Null => 0usize,
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_MOVE_FROM_IN") << res.diags.renderHuman(res.sources);
    }

    // Sema rejects binding a non-Copy payload out of `inout r: Runtime` with E_SEMA_MOVE_FROM_INOUT.
    {
        const auto res = checkSource(R"stria(
module t
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked), Null }
fn bad(inout r: Runtime) -> usize {
    match r {
        .Live(t) => Vec.len(t.buf),
        .Null => 0usize,
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_MOVE_FROM_INOUT") << res.diags.renderHuman(res.sources);
    }

    // Sema rejects using a local after an owning match with E_SEMA_USE_AFTER_MOVE.
    {
        const auto res = checkSource(R"stria(
module t
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked), Null }
fn bad() -> bool needs Alloc {
    let r = Runtime.Live(Tracked.{ buf: Vec.[u8].new() })
    let _ = match r {
        .Live(t) => Vec.len(t.buf),
        .Null => 0usize,
    }
    match r {
        .Live(_) => true,
        .Null => false,
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE") << res.diags.renderHuman(res.sources);
    }

    // Sema rejects a borrowing match over an already-moved local with E_SEMA_USE_AFTER_MOVE.
    {
        const auto res = checkSource(R"stria(
module t
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked), Null }
fn bad() -> bool needs Alloc {
    let r = Runtime.Live(Tracked.{ buf: Vec.[u8].new() })
    let _ = move r
    match r {
        .Live(_) => true,
        .Null => false,
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_USE_AFTER_MOVE") << res.diags.renderHuman(res.sources);
    }

    // Sema rejects mutating a MatchBorrow scrutinee inside a guard with E_SEMA_ALIAS_CONFLICT.
    {
        const auto res = checkSource(R"stria(
module t
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked), Null }
fn bad() -> bool needs Alloc {
    var r = Runtime.Live(Tracked.{ buf: Vec.[u8].new() })
    match r {
        .Live(_) if {
            r = Runtime.Null
            true
        } => true,
        _ => false,
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT") << res.diags.renderHuman(res.sources);
    }

    // Sema rejects mutating a backing Vec inside a MatchBorrow guard with E_SEMA_ALIAS_CONFLICT.
    {
        const auto res = checkSource(R"stria(
module t
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked), Null }
fn bad() -> bool needs Alloc {
    var v = Vec.[Runtime].new()
    Vec.push(inout v, Runtime.Live(Tracked.{ buf: Vec.[u8].new() }))
    match v[0usize] {
        .Live(_) if {
            Vec.push(inout v, Runtime.Null)
            true
        } => true,
        _ => false,
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT") << res.diags.renderHuman(res.sources);
    }

    // Sema rejects mutating a Vec backing a view slice inside a MatchBorrow guard with E_SEMA_ALIAS_CONFLICT.
    {
        const auto res = checkSource(R"stria(
module t
struct Tracked { buf: Vec[u8] }
enum Runtime { Live(Tracked), Null }
fn bad() -> bool needs Alloc {
    var v = Vec.[Runtime].new()
    Vec.push(inout v, Runtime.Live(Tracked.{ buf: Vec.[u8].new() }))
    let s = Vec.as_slice(v)
    match s[0usize] {
        .Live(_) if {
            Vec.push(inout v, Runtime.Null)
            true
        } => true,
        _ => false,
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_ALIAS_CONFLICT") << res.diags.renderHuman(res.sources);
    }

    // Sema rejects a wildcard inside owning `match move j` on a linear enum with E_SEMA_LINEAR_DISCARD.
    {
        const auto res = checkSource(R"stria(
module t
linear struct Tok { id: i32 }
linear enum LinJob { Active(Tok), Idle }
fn bad(move j: LinJob) -> bool {
    match move j {
        .Active(_) => true,
        .Idle => false,
    }
}
)stria");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_SEMA_LINEAR_DISCARD") << res.diags.renderHuman(res.sources);
    }
}

} // namespace
