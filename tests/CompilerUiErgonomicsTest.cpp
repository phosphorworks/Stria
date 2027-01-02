// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#ifndef _WIN32
#include <sys/stat.h>
#endif
#include <vector>

namespace CompilerUiErgonomicsDetail {

using StriaTest::EnvOverride;
using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::runCommandWithEnv;

std::string stdDirPath()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

ProcResult runStria(const std::vector<std::string>& args, std::vector<EnvOverride> extraEnv = {})
{
    extraEnv.emplace_back("STRIA_STD_DIR", stdDirPath());
    return runCommandWithEnv(args, extraEnv);
}

void makeExecutable(const std::filesystem::path& p)
{
#ifndef _WIN32
    ASSERT_EQ(::chmod(p.c_str(), 0755), 0) << p.string();
#else
    (void)p;
#endif
}

struct ScopedCurrentPath
{
    std::filesystem::path prev;
    explicit ScopedCurrentPath(const std::filesystem::path& next)
        : prev(std::filesystem::current_path())
    {
        std::filesystem::current_path(next);
    }
    ~ScopedCurrentPath()
    {
        std::error_code ec;
        std::filesystem::current_path(prev, ec);
    }
    ScopedCurrentPath(const ScopedCurrentPath&) = delete;
    ScopedCurrentPath& operator=(const ScopedCurrentPath&) = delete;
};

void collectCompilers(std::vector<std::pair<std::string, std::string>>& outCompilers)
{
    outCompilers.clear();
    outCompilers.emplace_back("bootstrap", STRIA_BOOTSTRAP_BIN_PATH);
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    outCompilers.emplace_back("selfhost", selfHost->native.string());
#else
    if (std::filesystem::exists(STRIA_SELFHOST_BIN_PATH)) {
        outCompilers.emplace_back("selfhost", STRIA_SELFHOST_BIN_PATH);
    }
#endif
}

std::string readTextFile(const std::filesystem::path& p)
{
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) {
        return {};
    }
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

size_t countLines(std::string_view text)
{
    size_t n = 0;
    for (char c : text) {
        if (c == '\n') {
            ++n;
        }
    }
    return n;
}

void bumpFileMtime(const std::filesystem::path& p, int secondsOffset)
{
    std::error_code ec;
    const auto now = std::filesystem::file_time_type::clock::now();
    std::filesystem::last_write_time(p, now + std::chrono::seconds(secondsOffset), ec);
    ASSERT_FALSE(ec) << ec.message();
}

void runBothCompilersBothBackends(const std::filesystem::path& srcFile, int expectedExitCode = 0)
{
    std::vector<std::pair<std::string, std::string>> compilers;
    collectCompilers(compilers);
    ASSERT_FALSE(compilers.empty());

    const auto workDir = srcFile.parent_path();

    for (const auto& [label, bin] : compilers) {
        // C11 backend via `stria build --backend=c`
        const auto cBin = workDir / ("out_c_" + label);
        const ProcResult buildC =
            runStria({bin, "build", "--backend=c", "--no-cache", srcFile.string(), "-o", cBin.string()});
        ASSERT_EQ(buildC.exitCode, 0) << label << " C11 build failed:\n"
                                      << buildC.stdoutText << "\n"
                                      << buildC.stderrText;
        const ProcResult runC = runCommand({cBin.string()});
        EXPECT_EQ(runC.exitCode, expectedExitCode) << label << " C11 run failed:\n"
                                                   << runC.stdoutText << "\n"
                                                   << runC.stderrText;

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
        // Native x86-64 backend via `stria build-native` with empty PATH to prove zero external tools.
        if (label == "selfhost") {
            const auto natBin = workDir / ("out_native_" + label);
            const ProcResult buildNat =
                runStria({bin, "build-native", "--no-cache", srcFile.string(), "-o", natBin.string()},
                         {{"PATH", std::string("")}});
            ASSERT_EQ(buildNat.exitCode, 0) << label << " native build failed:\n"
                                            << buildNat.stdoutText << "\n"
                                            << buildNat.stderrText;
            const ProcResult runNat = runCommand({natBin.string()});
            EXPECT_EQ(runNat.exitCode, expectedExitCode) << label << " native run failed:\n"
                                                         << runNat.stdoutText << "\n"
                                                         << runNat.stderrText;
        }
#endif
    }
}

TEST(CompilerUiErgonomicsTest, Bug1_StructContainingTableAndOption_BothBackends)
{
    const auto root = StriaTest::makeUniqueTempDir("stria_w2_bug1_table_opt");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string src = R"(module bug1_table_opt

import std/mem as mem

pub table Widget {
    label: String,
    width: i32,
    tags: Vec[i32],
}

pub table Theme {
    accent: u32,
}

pub struct UiScene {
    widgets: Table[Widget],
    focused: Option[Id[Widget]],
    title: Option[String],
    themes: Table[Theme],
}

pub struct AppState {
    scene: UiScene,
    active_theme: Option[Id[Theme]],
    frame: u64,
}

pub struct UnitOptPacked {
    a: Option[()],
    b: u8,
}

fn exercise_scene() -> i32 needs Alloc {
    var app = AppState.{
        scene: UiScene.{
            widgets: Widget.new(8usize),
            focused: Option.[Id[Widget]].None,
            title: Option.[String].Some(String.from_str("stria-ui")),
            themes: Theme.new(4usize),
        },
        active_theme: Option.[Id[Theme]].None,
        frame: 1u64,
    }

    var t1 = Vec.[i32].new()
    Vec.push(inout t1, 10)
    Vec.push(inout t1, 20)
    let w1 = Table.insert(
        inout app.scene.widgets,
        Widget.{ label: String.from_str("button"), width: 120, tags: move t1 },
    )
    let _ = Table.insert(
        inout app.scene.widgets,
        Widget.{ label: String.from_str("panel"), width: 320, tags: Vec.[i32].new() },
    )
    let th = Table.insert(inout app.scene.themes, Theme.{ accent: 0xFF00AAu32 })

    app.scene.focused = Option.[Id[Widget]].Some(w1)
    app.active_theme = Option.[Id[Theme]].Some(th)
    app.frame = app.frame + 1u64

    var total: i32 = 0
    for w in app.scene.widgets.col.width {
        total = total + w
    }
    Table.each(inout app.scene.widgets.col.tags, |_, inout ts| {
        if Vec.len(ts) > 1usize {
            total = total + ts[1usize]
        }
    })
    match app.scene.focused {
        .Some(fid) => {
            if fid == w1 {
                total = total + 1
            }
        }
        .None => {}
    }
    match app.active_theme {
        .Some(tid) => match Table.get(in app.scene.themes, tid) {
            .Some(row) => {
                if row.accent == 0xFF00AAu32 {
                    total = total + 7
                }
            }
            .None => {}
        },
        .None => {}
    }
    match move app {
        AppState { scene: UiScene { title: .Some(s), .. }, .. } => {
            if String.as_str(s) == "stria-ui" {
                total = total + 3
            }
        }
        _ => {}
    }
    total
}

fn main() -> i32 needs Alloc {
    var uo = UnitOptPacked.{ a: Option.[()].None, b: 0xABu8 }
    uo.a = Option.[()].Some(())
    assert(uo.b == 0xABu8)
    match uo.a {
        .Some(_) => assert(uo.b == 0xABu8),
        .None => assert(false),
    }

    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    var sum: i32 = 0
    with Alloc = ta {
        sum = exercise_scene()
    }
    assert(sum == 471)
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    0
}
)";

    const auto srcFile = root / "bug1.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcFile, src));
    runBothCompilersBothBackends(srcFile, 0);
}

TEST(CompilerUiErgonomicsTest, Bug2_SelfReferentialIdInTable_BothBackends)
{
    const auto root = StriaTest::makeUniqueTempDir("stria_w2_bug2_self_id");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string src = R"(module bug2_self_id

@flat
pub struct EdgeLink {
    target: Id[TreeNode],
    weight: i32,
}

pub table TreeNode {
    parent: Id[TreeNode],
    next_sibling: Option[Id[TreeNode]],
    link: EdgeLink,
    val: i32,
}

fn main() -> i32 needs Alloc {
    var nodes = TreeNode.new(8usize)
    let root_id = Table.insert(
        inout nodes,
        TreeNode.{
            parent: Id.[TreeNode].NULL,
            next_sibling: Option.[Id[TreeNode]].None,
            link: EdgeLink.{ target: Id.[TreeNode].NULL, weight: 0 },
            val: 10,
        },
    )
    let child_a = Table.insert(
        inout nodes,
        TreeNode.{
            parent: root_id,
            next_sibling: Option.[Id[TreeNode]].None,
            link: EdgeLink.{ target: root_id, weight: 3 },
            val: 25,
        },
    )
    let child_b = Table.insert(
        inout nodes,
        TreeNode.{
            parent: root_id,
            next_sibling: Option.[Id[TreeNode]].Some(child_a),
            link: EdgeLink.{ target: child_a, weight: 5 },
            val: 40,
        },
    )

    match Table.get(in nodes, root_id) {
        .Some(r) => assert(r.parent == Id.[TreeNode].NULL),
        .None => assert(false),
    }
    var p_val: i32 = 0
    var sib_val: i32 = 0
    var b_val: i32 = 0
    match Table.get(in nodes, child_b) {
        .Some(rb) => {
            assert(rb.parent == root_id)
            assert(rb.link.target == child_a)
            b_val = rb.val
            match Table.get(in nodes, rb.parent) {
                .Some(rp) => { p_val = rp.val }
                .None => assert(false),
            }
            match rb.next_sibling {
                .Some(sid) => match Table.get(in nodes, sid) {
                    .Some(rs) => { sib_val = rs.val }
                    .None => assert(false),
                },
                .None => assert(false),
            }
        }
        .None => assert(false),
    }
    assert((p_val + sib_val + b_val) == 75)
    0
}
)";

    const auto srcFile = root / "bug2.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcFile, src));
    runBothCompilersBothBackends(srcFile, 0);
}

TEST(CompilerUiErgonomicsTest, Bug3_FlatStructEqWithoutZeroPad_BothBackends)
{
    const auto root = StriaTest::makeUniqueTempDir("stria_w2_bug3_flat_eq");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string src = R"(module bug3_flat_eq

import std/traits as traits

@flat
pub struct PaddedBox {
    tag: u8,
    id: u32,
    flag: bool,
    radius: f32,
}

@flat
pub struct WithImplEq {
    kind: u8,
    code: u64,
}

impl traits.Eq for WithImplEq {
    fn eq(in self: Self, in other: Self) -> bool {
        (self.kind == other.kind) and (self.code == other.code)
    }
}

@flat
pub enum ShapeKind {
    Empty,
    Circle(f32),
    Boxed(PaddedBox),
}

@flat
pub struct DrawItem {
    layer: u8,
    shape: ShapeKind,
    key: WithImplEq,
}

@flat
pub struct ErrCode {
    code: i32,
}

@flat
pub struct ErrTag {
    tag: u8,
}

pub type FlatErr = ErrCode | ErrTag

pub table PointRow {
    x: i32,
    y: i32,
}

@flat
pub struct WithErr {
    flag: bool,
    status: FlatErr,
}

@flat
pub struct RowWrap[T] {
    flag: bool,
    item: T,
}

fn wrap_row[T](it: T) -> RowWrap[T] {
    RowWrap.[T].{ flag: true, item: it }
}

fn fail_flat(which: i32) -> i32 fails FlatErr {
    if which == 0 {
        fail ErrCode.{ code: 7 }
    }
    fail ErrTag.{ tag: 7u8 }
}

fn make_flat_err(which: i32) -> FlatErr {
    let _ = fail_flat(which) catch |e| {
        return e
    }
    fail_flat(0) catch |e| {
        return e
    }
    make_flat_err(0)
}

fn check_eq[T: traits.Eq](in a: T, in b: T) -> bool {
    T.eq(a, b)
}

fn make_box(t: u8, id: u32, f: bool, r: f32) -> PaddedBox {
    var b = PaddedBox.{ tag: 255u8, id: 999u32, flag: false, radius: -1.0f32 }
    b.tag = t
    b.id = id
    b.flag = f
    b.radius = r
    b
}

fn main() -> i32 {
    let a = PaddedBox.{ tag: 1u8, id: 42u32, flag: true, radius: 3.5f32 }
    let b = make_box(1u8, 42u32, true, 3.5f32)
    let c = PaddedBox.{ tag: 1u8, id: 43u32, flag: true, radius: 3.5f32 }
    assert(a == b)
    assert(!(a != b))
    assert(a != c)
    assert(!(a == c))

    let k1 = WithImplEq.{ kind: 2u8, code: 100u64 }
    let k2 = WithImplEq.{ kind: 2u8, code: 100u64 }
    let k3 = WithImplEq.{ kind: 3u8, code: 100u64 }
    assert(k1 == k2)
    assert(k1 != k3)
    assert(check_eq.[WithImplEq](k1, k2))
    assert(!check_eq.[WithImplEq](k1, k3))

    let d1 = DrawItem.{ layer: 1u8, shape: ShapeKind.Boxed(a), key: k1 }
    let d2 = DrawItem.{ layer: 1u8, shape: ShapeKind.Boxed(b), key: k2 }
    let d3 = DrawItem.{ layer: 1u8, shape: ShapeKind.Circle(3.5f32), key: k1 }
    assert(d1 == d2)
    assert(d1 != d3)

    let r1 = WithErr.{ flag: true, status: make_flat_err(0) }
    let r2 = WithErr.{ flag: true, status: make_flat_err(0) }
    let r3 = WithErr.{ flag: true, status: make_flat_err(1) }
    assert(r1 == r2)
    assert(r1 != r3)

    let w1 = wrap_row(PointRow.{ x: 10, y: 20 })
    let w2 = wrap_row(PointRow.{ x: 10, y: 20 })
    let w3 = wrap_row(PointRow.{ x: 10, y: 21 })
    assert(w1 == w2)
    assert(w1 != w3)
    0
}
)";

    const auto srcFile = root / "bug3.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcFile, src));
    runBothCompilersBothBackends(srcFile, 0);
}

TEST(CompilerUiErgonomicsTest, Feature4_StructFieldDefaults_BothBackends)
{
    const auto root = StriaTest::makeUniqueTempDir("stria_w2_feat4_defaults");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string manifestToml = R"([package]
name = "defaults_demo"
entry = "src/main.stria"
)";

    const std::string styleMod = R"(module theme

pub const BASE_GAP: f32 = 4.0f32

@flat
pub struct BoxStyle {
    radius: f32 = 0.0f32,
    gap: f32 = BASE_GAP * 2.0f32,
    border: i32 = 1,
}
)";

    const std::string mainMod = R"(module main

import std/mem as mem
import theme

pub struct Card {
    style: theme.BoxStyle = theme.BoxStyle.{ radius: 4.0f32 },
    title: String = String.from_str("untitled"),
    elevated: bool = false,
}

pub struct Tagged[T] {
    value: T,
    tag: u32 = 7u32,
}

const CONST_STYLE: theme.BoxStyle = theme.BoxStyle.{ radius: 12.0f32 }

fn run_defaults() -> i32 needs Alloc {
    assert(CONST_STYLE.radius == 12.0f32)
    assert(CONST_STYLE.gap == 8.0f32)
    assert(CONST_STYLE.border == 1)

    let s0 = theme.BoxStyle.{}
    assert((s0.radius == 0.0f32) and (s0.gap == 8.0f32) and (s0.border == 1))

    let s1 = theme.BoxStyle.{ border: 3 }
    assert((s1.radius == 0.0f32) and (s1.gap == 8.0f32) and (s1.border == 3))

    let c0 = Card.{}
    assert(c0.style.radius == 4.0f32)
    assert(c0.style.gap == 8.0f32)
    assert(String.as_str(c0.title) == "untitled")
    assert(!c0.elevated)

    let c1 = Card.{ title: String.from_str("header"), elevated: true }
    assert(c1.style.radius == 4.0f32)
    assert(String.as_str(c1.title) == "header")
    assert(c1.elevated)

    let g0 = Tagged.[i32].{ value: 55 }
    assert((g0.value == 55) and (g0.tag == 7u32))

    let g1 = Tagged.[String].{ value: String.from_str("ok"), tag: 99u32 }
    assert((String.as_str(g1.value) == "ok") and (g1.tag == 99u32))

    c1.style.border + g0.value
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    var out: i32 = 0
    with Alloc = ta {
        out = run_defaults()
    }
    assert(out == 56)
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    0
}
)";

    ASSERT_TRUE(StriaTest::writeTextFile(root / "stria.toml", manifestToml));
    ASSERT_TRUE(StriaTest::writeTextFile(root / "src" / "theme.stria", styleMod));
    ASSERT_TRUE(StriaTest::writeTextFile(root / "src" / "main.stria", mainMod));
    runBothCompilersBothBackends(root / "src" / "main.stria", 0);
}

TEST(CompilerUiErgonomicsTest, Feature4_FunctionalStructUpdateAndDropSafety_BothBackends)
{
    const auto root = StriaTest::makeUniqueTempDir("stria_w2_feat4_update");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string src = R"(module feat4_update

import std/mem as mem

@flat
pub struct BoxStyle {
    radius: f32 = 0.0f32,
    gap: f32 = 4.0f32,
    border: i32 = 1,
}

pub struct Panel {
    title: String,
    subtitle: String,
    items: Vec[i32],
    count: i32,
}

pub table RowItem {
    x: i32,
    y: i32,
    tag: u32,
}

pub struct MsgErr {
    msg: String,
}

pub struct CodeErr {
    code: i32,
}

pub type DynErr = MsgErr | CodeErr

pub struct CellBox {
    val: DynErr,
    note: String,
}

fn fail_dyn(which: i32) -> i32 needs Alloc fails DynErr {
    if which == 0 {
        fail MsgErr.{ msg: String.from_str("heap-variant") }
    }
    fail CodeErr.{ code: 42 }
}

fn make_dyn_err(which: i32) -> DynErr needs Alloc {
    let _ = fail_dyn(which) catch |e| {
        return e
    }
    fail_dyn(1) catch |e| {
        return e
    }
    make_dyn_err(1)
}

@flat
pub struct EvalPair {
    a: i32,
    b: i32,
}

fn bump_b(inout p: EvalPair) -> i32 {
    p.b = p.b + 32
    7
}

const BASE_STYLE: BoxStyle = BoxStyle.{ radius: 2.0f32, gap: 6.0f32, border: 2 }
const OVERRIDDEN_STYLE: BoxStyle = BoxStyle.{ radius: 10.0f32, ..BASE_STYLE }

fn make_panel(t: Str, s: Str, n: i32) -> Panel needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, n)
    Vec.push(inout v, n * 2)
    Panel.{
        title: String.from_str(t),
        subtitle: String.from_str(s),
        items: move v,
        count: n,
    }
}

fn exercise_updates() -> i32 needs Alloc {
    assert(OVERRIDDEN_STYLE.radius == 10.0f32)
    assert(OVERRIDDEN_STYLE.gap == 6.0f32)
    assert(OVERRIDDEN_STYLE.border == 2)

    // Plain struct update copies base without consuming it.
    let s1 = BoxStyle.{ radius: 4.0f32, gap: 8.0f32, border: 2 }
    let s2 = BoxStyle.{ radius: s1.radius + 4.0f32, ..s1 }
    let s3 = BoxStyle.{ ..s1 }
    assert((s1.radius == 4.0f32) and (s2.radius == 8.0f32) and (s2.gap == 8.0f32) and (s2.border == 2))
    assert(s3 == s1)

    // Explicit fields run before `..base` reads the base value.
    var ep = EvalPair.{ a: 1, b: 10 }
    let ep2 = EvalPair.{ a: bump_b(inout ep), ..ep }
    assert((ep2.a == 7) and (ep2.b == 42))

    // Override `title` (drops old heap String), move `subtitle` and `items`, and read `p1.count` before `move p1`.
    let p1 = make_panel("old-title", "keep-sub", 15)
    let p2 = Panel.{
        title: String.from_str("new-title"),
        count: p1.count + 5,
        ..move p1
    }
    assert(String.as_str(p2.title) == "new-title")
    assert(String.as_str(p2.subtitle) == "keep-sub")
    assert((Vec.len(p2.items) == 2usize) and (p2.items[0usize] == 15) and (p2.items[1usize] == 30))
    assert(p2.count == 20)

    // Functional update on an rvalue base expression directly.
    let p3 = Panel.{
        subtitle: String.from_str("replaced-sub"),
        ..make_panel("keep-t", "drop-sub", 7)
    }
    assert(String.as_str(p3.title) == "keep-t")
    assert(String.as_str(p3.subtitle) == "replaced-sub")
    assert(p3.items[1usize] == 14)

    // Override an affine ErrorUnion field without leaking the old heap String variant.
    let c0 = CellBox.{ val: make_dyn_err(0), note: String.from_str("keep-note") }
    let c1 = CellBox.{ val: make_dyn_err(1), ..move c0 }
    assert(String.as_str(c1.note) == "keep-note")
    match move c1 {
        CellBox { val: CodeErr(ce), .. } => assert(ce.code == 42),
        CellBox { val: MsgErr(_), .. } => assert(false),
    }

    // Table row functional update.
    var tbl = RowItem.new(4usize)
    let r0 = RowItem.{ x: 1, y: 2, tag: 3u32 }
    let r1 = RowItem.{ x: 99, ..r0 }
    let rid = Table.insert(inout tbl, r1)
    var rx: i32 = 0
    match Table.get(in tbl, rid) {
        .Some(row) => {
            assert(row.x == 99)
            assert(row.y == 2)
            assert(row.tag == 3u32)
            rx = row.x
        }
        .None => assert(false),
    }

    p2.count + p3.count + rx
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    var sum: i32 = 0
    with Alloc = ta {
        sum = exercise_updates()
    }
    assert(sum == 126)
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    0
}
)";

    const auto srcFile = root / "update.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcFile, src));
    runBothCompilersBothBackends(srcFile, 0);
}

TEST(CompilerUiErgonomicsTest, Feature4_NegativeTypecheckErrors_Parity)
{
    std::vector<std::pair<std::string, std::string>> compilers;
    collectCompilers(compilers);
    ASSERT_FALSE(compilers.empty());

    const auto root = StriaTest::makeUniqueTempDir("stria_w2_feat4_neg");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    struct NegCase
    {
        const char* name;
        const char* expectedCode;
        const char* source;
    };

    const std::vector<NegCase> cases = {
        {"missing_required_field", "E_SEMA_MISSING_FIELD",
         "module neg\nstruct S { req: i32, opt: i32 = 5 }\nfn main() -> i32 {\n    let s = S.{}\n    s.opt\n}\n"},
        {"default_type_mismatch", "E_SEMA_TYPE_MISMATCH",
         "module neg\nstruct S { x: i32 = true }\nfn main() -> i32 { 0 }\n"},
        {"base_type_mismatch", "E_SEMA_TYPE_MISMATCH",
         "module neg\n@flat struct A { x: i32 }\n@flat struct B { x: i32 }\nfn main() -> i32 {\n    let b = B.{ x: 1 "
         "}\n"
         "    let a = A.{ ..b }\n    a.x\n}\n"},
        {"affine_base_use_after_move", "E_SEMA_USE_AFTER_MOVE",
         "module neg\nstruct S { name: String, x: i32 }\nfn f() -> i32 needs Alloc {\n"
         "    let s = S.{ name: String.from_str(\"a\"), x: 1 }\n"
         "    let s2 = S.{ x: 2, ..move s }\n    s.x + s2.x\n}\nfn main() -> i32 needs Alloc { f() }\n"},
        {"affine_base_move_from_in", "E_SEMA_MOVE_FROM_IN",
         "module neg\nstruct S { name: String, x: i32 }\nfn f(in s: S) -> i32 {\n"
         "    let s2 = S.{ x: 2, ..s }\n    s2.x\n}\nfn main() -> i32 needs Alloc {\n"
         "    let s = S.{ name: String.from_str(\"a\"), x: 1 }\n    f(in s)\n}\n"},
        {"override_linear_field_in_update", "E_SEMA_LINEAR_CONSUME",
         "module neg\nlinear struct Tok { id: i32 }\nlinear struct Holder { tok: Tok, x: i32 }\n"
         "fn drop_tok(move t: Tok) { let _ = t.id }\n"
         "fn f(move h: Holder) -> i32 {\n"
         "    let h2 = Holder.{ tok: Tok.{ id: 9 }, ..move h }\n"
         "    let x = h2.x\n"
         "    drop_tok(move h2.tok)\n    x\n}\n"
         "fn main() -> i32 { f(Holder.{ tok: Tok.{ id: 1 }, x: 2 }) }\n"},
        {"missing_cap_from_default", "E_SEMA_MISSING_CAP",
         "module neg\nstruct Named { s: String = String.from_str(\"x\"), n: i32 = 1 }\n"
         "fn pure_fn() -> i32 {\n    let x = Named.{}\n    x.n\n}\nfn main() -> i32 { pure_fn() }\n"},
        {"generic_missing_cap_from_default", "E_SEMA_MISSING_CAP",
         "module neg\nstruct GenNamed[T] { s: String = String.from_str(\"x\"), val: T }\n"
         "fn pure_fn() -> i32 {\n    let x = GenNamed.[i32].{ val: 1 }\n    x.val\n}\nfn main() -> i32 { pure_fn() "
         "}\n"},
        {"cyclic_defaults", "E_SEMA_CYCLIC_DEFAULT",
         "module neg\nstruct A { x: i32 = B.{}.y }\nstruct B { y: i32 = A.{}.x }\nfn main() -> i32 { 0 }\n"},
        {"cyclic_generic_defaults", "E_SEMA_CYCLIC_DEFAULT",
         "module neg\nstruct GA[T] { x: i32 = GB.[T].{}.y }\nstruct GB[T] { y: i32 = GA.[T].{}.x }\n"
         "fn main() -> i32 {\n    let a = GA.[i32].{}\n    a.x\n}\n"},
        {"cyclic_generic_type_annotation_only", "E_SEMA_CYCLIC_DEFAULT",
         "module neg\nstruct Bad[T] { x: i32 = Bad.[T].{}.x }\nfn touch(in _b: Bad[i32]) {}\nfn main() -> i32 { 0 }\n"},
        {"const_cyclic_defaults", "E_SEMA_CYCLIC_DEFAULT",
         "module neg\nstruct CA { x: i32 = CB.{}.y }\nstruct CB { y: i32 = CA.{}.x }\n"
         "const X: CA = CA.{}\nfn main() -> i32 { X.x }\n"},
        {"return_in_default", "E_SEMA_CONTROL_FLOW",
         "module neg\nstruct BadRet { x: i32 = { return 1 } }\nfn main() -> i32 { 0 }\n"},
        {"non_flat_struct_eq", "E_SEMA_BINARY_OP",
         "module neg\nstruct NonFlat { x: i32 }\nfn main() -> i32 {\n"
         "    let a = NonFlat.{ x: 1 }\n    let b = NonFlat.{ x: 1 }\n    if a == b { 1 } else { 0 }\n}\n"},
    };

    for (const auto& tc : cases) {
        const auto file = root / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(file, tc.source));

        for (const auto& [label, bin] : compilers) {
            const ProcResult res = runStria({bin, "check", "--no-cache", file.string()});
            EXPECT_NE(res.exitCode, 0) << label << " unexpectedly accepted " << tc.name;
            const std::string combined = res.stdoutText + "\n" + res.stderrText;
            EXPECT_NE(combined.find(tc.expectedCode), std::string::npos)
                << label << " missing " << tc.expectedCode << " for " << tc.name << ":\n"
                << combined;
        }
    }
}

TEST(CompilerUiErgonomicsTest, Feature4_Wasm32DefaultsAndAffineBase_Parity)
{
    std::vector<std::pair<std::string, std::string>> compilers;
    collectCompilers(compilers);
    ASSERT_FALSE(compilers.empty());

    const auto root = StriaTest::makeUniqueTempDir("stria_w2_feat4_wasm32");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string src = R"(module wasm_defaults

@flat
pub struct Style {
    radius: f32 = 4.0f32,
    border: i32 = 2,
}

pub struct Card {
    items: Vec[i32] = Vec.[i32].new(),
    extra: Vec[i32] = Vec.[i32].new(),
    style: Style = Style.{},
}

fn main() -> i32 needs Alloc {
    let c0 = Card.{}
    var v = Vec.[i32].new()
    Vec.push(inout v, 10)
    let c1 = Card.{ items: move v, ..move c0 }
    c1.style.border + i32.trunc(Vec.len(c1.items))
}
)";
    const auto srcFile = root / "wasm_defaults.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcFile, src));

    for (const auto& [label, bin] : compilers) {
        const auto wasmOut = root / ("out_" + label + ".wasm");
        const ProcResult res = runStria(
            {bin, "build-native", "--no-cache", "--target", "wasm32", srcFile.string(), "-o", wasmOut.string()});
        ASSERT_EQ(res.exitCode, 0) << label << " wasm32 emit failed:\n" << res.stdoutText << "\n" << res.stderrText;
        ASSERT_TRUE(std::filesystem::exists(wasmOut)) << label;
        const std::string bytes = readTextFile(wasmOut);
        ASSERT_GE(bytes.size(), 8U) << label;
        EXPECT_EQ(bytes.substr(0, 4), std::string("\0asm", 4)) << label;
    }
}

TEST(CompilerUiErgonomicsTest, Feature4_CUnionNegativeDiagnostics_Parity)
{
    std::vector<std::pair<std::string, std::string>> compilers;
    collectCompilers(compilers);
    ASSERT_FALSE(compilers.empty());

    struct UnionCase
    {
        const char* name;
        const char* expectedCode;
        const char* mainSrc;
    };

    const std::vector<UnionCase> cases = {
        {"c_union_struct_update", "E_SEMA_STRUCT_UPDATE",
         "module main\ncimport \"u.h\" as c\nfn main() -> i32 {\n    let u0 = c.MyUnion.{ a: 1 }\n"
         "    let u1 = c.MyUnion.{ b: 2.0f32, ..u0 }\n    let _ = u1\n    0\n}\n"},
        {"flat_struct_holding_c_union_eq", "E_SEMA_BINARY_OP",
         "module main\ncimport \"u.h\" as c\n@flat struct WrapUnion { u: c.MyUnion, tag: i32 }\nfn main() -> i32 {\n"
         "    let a = WrapUnion.{ u: c.MyUnion.{ a: 1 }, tag: 0 }\n"
         "    let b = WrapUnion.{ u: c.MyUnion.{ a: 1 }, tag: 0 }\n"
         "    if a == b { 1 } else { 0 }\n}\n"},
    };

    for (const auto& tc : cases) {
        const auto root = StriaTest::makeUniqueTempDir(("stria_w2_cunion_" + std::string(tc.name)).c_str());
        ASSERT_FALSE(root.empty());
        const StriaTest::TempDirGuard guard(root);

        ASSERT_TRUE(StriaTest::writeTextFile(root / "stria.toml",
                                             "[package]\nname = \"u_neg\"\nentry = \"src/main.stria\"\n"
                                             "ffi_modules = [\"main\"]\n\n"
                                             "[[c_headers]]\nmodule = \"main\"\nheader = \"u.h\"\n"
                                             "include_dirs = [\"inc\"]\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "inc" / "u.h",
                                             "#pragma once\ntypedef union MyUnion { int a; float b; } MyUnion;\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "src" / "main.stria", tc.mainSrc));

        for (const auto& [label, bin] : compilers) {
            const ProcResult res = runStria({bin, "check", "--no-cache", root.string()});
            EXPECT_NE(res.exitCode, 0) << label << " unexpectedly accepted " << tc.name;
            const std::string combined = res.stdoutText + "\n" + res.stderrText;
            EXPECT_NE(combined.find(tc.expectedCode), std::string::npos)
                << label << " missing " << tc.expectedCode << " for " << tc.name << ":\n"
                << combined;
        }
    }
}

TEST(CompilerUiErgonomicsTest, Feature4_FormatterIdempotency_Parity)
{
    std::vector<std::pair<std::string, std::string>> compilers;
    collectCompilers(compilers);
    ASSERT_FALSE(compilers.empty());

    const auto root = StriaTest::makeUniqueTempDir("stria_w2_feat4_fmt");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string messy =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n"
        "\n"
        "module fmt_defaults\n"
        "\n"
        "@flat\n"
        "pub struct BoxStyle {\n"
        "radius: f32 = 0.0f32,\n"
        "gap: f32 = 4.0f32,\n"
        "}\n"
        "\n"
        "fn demo(base: BoxStyle) -> BoxStyle {\n"
        "let a = BoxStyle.{ radius: 8.0f32, ..base }\n"
        "let b = BoxStyle.{\n"
        "gap: 12.0f32,\n"
        "..a,\n"
        "}\n"
        "b\n"
        "}\n";

    std::string firstOut;
    for (const auto& [label, bin] : compilers) {
        const auto f = root / (label + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(f, messy));
        const ProcResult rFmt = runStria({bin, "fmt", f.string()});
        ASSERT_EQ(rFmt.exitCode, 0) << label << ": " << rFmt.stderrText;
        const std::string out = readTextFile(f);
        if (firstOut.empty()) {
            firstOut = out;
        } else {
            EXPECT_EQ(out, firstOut) << label << " formatter output diverged";
        }
        EXPECT_NE(out.find("    radius: f32 = 0.0f32,"), std::string::npos) << label;
        EXPECT_NE(out.find("    let a = BoxStyle.{ radius: 8.0f32, ..base }"), std::string::npos) << label;

        const ProcResult rChk = runStria({bin, "fmt", "--check", f.string()});
        EXPECT_EQ(rChk.exitCode, 0) << label << ": " << rChk.stderrText;
    }
}

#ifndef _WIN32
TEST(CompilerUiErgonomicsTest, Feature5_BuildTimeCodegenHook_IncrementalCacheAndNoCodegen_Parity)
{
    std::vector<std::pair<std::string, std::string>> compilers;
    collectCompilers(compilers);
    ASSERT_FALSE(compilers.empty());

    for (const auto& [label, bin] : compilers) {
        const auto root = StriaTest::makeUniqueTempDir(("stria_w2_codegen_" + label).c_str());
        ASSERT_FALSE(root.empty());
        const StriaTest::TempDirGuard guard(root);

        const std::string manifestToml = R"([package]
name = "codegen_app"
entry = "src/main.stria"

[[codegen]]
tool = "tools/sui_gen.sh"
inputs = ["ui/**/*.sui"]
outputs = ["src/ui_gen.stria"]
args = ["ui/app.sui", "src/ui_gen.stria", "codegen_runs.log"]
)";

        const std::string toolScript = R"SH(#!/bin/sh
set -eu
in_file="$1"
out_file="$2"
log_file="$3"
val="$(cat "$in_file")"
cat > "$out_file" <<EOF
module ui_gen

pub fn generated_val() -> i32 {
    $val
}
EOF
echo "run:$val" >> "$log_file"
)SH";

        const std::string mainSrc = R"(module main

import ui_gen

fn main() -> i32 {
    ui_gen.generated_val()
}

test "generated value check" {
    assert(ui_gen.generated_val() > 0)
}
)";

        ASSERT_TRUE(StriaTest::writeTextFile(root / "stria.toml", manifestToml));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "tools" / "sui_gen.sh", toolScript));
        makeExecutable(root / "tools" / "sui_gen.sh");
        ASSERT_TRUE(StriaTest::writeTextFile(root / "ui" / "app.sui", "42"));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "ui" / "sub" / "theme.sui", "dark"));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "src" / "main.stria", mainSrc));

        // Give inputs, manifest, and tool older timestamps than newly generated outputs.
        bumpFileMtime(root / "stria.toml", -20);
        bumpFileMtime(root / "tools" / "sui_gen.sh", -20);
        bumpFileMtime(root / "ui" / "app.sui", -20);
        bumpFileMtime(root / "ui" / "sub" / "theme.sui", -20);

        // 1. Fresh check runs codegen once from a relative project path.
        {
            const ScopedCurrentPath cwdGuard(root.parent_path());
            const ProcResult check1 = runStria({bin, "check", "--no-cache", root.filename().string()});
            ASSERT_EQ(check1.exitCode, 0) << label << " relative check1 failed:\n" << check1.stderrText;
        }
        ASSERT_TRUE(std::filesystem::exists(root / "src" / "ui_gen.stria"));
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 1U) << label;

        // 2. Repeated check and build skip codegen when inputs stay older than outputs.
        const ProcResult check2 = runStria({bin, "check", "--no-cache", root.string()});
        ASSERT_EQ(check2.exitCode, 0) << label << " check2 failed:\n" << check2.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 1U) << label << " should skip on cache hit";

        const auto exe1 = root / "app1";
        const ProcResult build1 =
            runStria({bin, "build", "--backend=c", "--no-cache", root.string(), "-o", exe1.string()});
        ASSERT_EQ(build1.exitCode, 0) << label << " build1 failed:\n" << build1.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 1U) << label << " build should hit cache";
        const ProcResult run1 = runCommand({exe1.string()});
        EXPECT_EQ(run1.exitCode, 42) << label;

        // 3. Newer input triggers regeneration with value 99.
        ASSERT_TRUE(StriaTest::writeTextFile(root / "ui" / "app.sui", "99"));
        bumpFileMtime(root / "ui" / "app.sui", 5);
        const auto exe2 = root / "app2";
        const ProcResult build2 =
            runStria({bin, "build", "--backend=c", "--no-cache", root.string(), "-o", exe2.string()});
        ASSERT_EQ(build2.exitCode, 0) << label << " build2 failed:\n" << build2.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 2U) << label << " should regenerate on change";
        const ProcResult run2 = runCommand({exe2.string()});
        EXPECT_EQ(run2.exitCode, 99) << label;

        // 4. Newer nested glob file triggers regeneration.
        bumpFileMtime(root / "src" / "ui_gen.stria", 6);
        bumpFileMtime(root / "ui" / "sub" / "theme.sui", 10);
        const ProcResult check3 = runStria({bin, "check", "--no-cache", root.string()});
        ASSERT_EQ(check3.exitCode, 0) << label << " check3 failed:\n" << check3.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 3U) << label << " glob match should regenerate";

        // 5. Newer stria.toml invalidates the cache.
        bumpFileMtime(root / "src" / "ui_gen.stria", 11);
        bumpFileMtime(root / "stria.toml", 14);
        const ProcResult check4 = runStria({bin, "check", "--no-cache", root.string()});
        ASSERT_EQ(check4.exitCode, 0) << label << " check4 failed:\n" << check4.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 4U)
            << label << " manifest mtime should invalidate";

        // 6. Newer relative tool script invalidates the cache.
        bumpFileMtime(root / "src" / "ui_gen.stria", 15);
        bumpFileMtime(root / "tools" / "sui_gen.sh", 18);
        const ProcResult check5 = runStria({bin, "check", "--no-cache", root.string()});
        ASSERT_EQ(check5.exitCode, 0) << label << " check5 failed:\n" << check5.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 5U) << label << " tool mtime should invalidate";

        // 7. --no-codegen skips codegen across check, build, test, and emit-c. Query symbols auto-skips too.
        bumpFileMtime(root / "src" / "ui_gen.stria", 19);
        ASSERT_TRUE(StriaTest::writeTextFile(root / "ui" / "app.sui", "7"));
        bumpFileMtime(root / "ui" / "app.sui", 25);

        const ProcResult checkNoCg = runStria({bin, "check", "--no-codegen", "--no-cache", root.string()});
        ASSERT_EQ(checkNoCg.exitCode, 0) << label << " check --no-codegen failed:\n" << checkNoCg.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 5U) << label;

        const auto exeNoCg = root / "app_nocg";
        const ProcResult buildNoCg = runStria(
            {bin, "build", "--backend=c", "--no-codegen", "--no-cache", root.string(), "-o", exeNoCg.string()});
        ASSERT_EQ(buildNoCg.exitCode, 0) << label << " build --no-codegen failed:\n" << buildNoCg.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 5U) << label;

        const ProcResult testNoCg = runStria({bin, "test", "--no-codegen", root.string()});
        ASSERT_EQ(testNoCg.exitCode, 0) << label << " test --no-codegen failed:\n" << testNoCg.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 5U) << label;

        const auto cOutNoCg = root / "out_nocg.c";
        const ProcResult emitCNoCg = runStria({bin, "emit-c", "--no-codegen", root.string(), "-o", cOutNoCg.string()});
        ASSERT_EQ(emitCNoCg.exitCode, 0) << label << " emit-c --no-codegen failed:\n" << emitCNoCg.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 5U) << label;

        const ProcResult queryCheck = runStria({bin, "query", "symbols", root.string()});
        ASSERT_EQ(queryCheck.exitCode, 0) << label << " query symbols failed:\n" << queryCheck.stderrText;
        EXPECT_EQ(countLines(readTextFile(root / "codegen_runs.log")), 5U) << label << " query must skip codegen";

        // 8. PATH-resolved tool executes cleanly when present in PATH.
        const auto pathProj = StriaTest::makeUniqueTempDir(("stria_w2_cg_path_" + label).c_str());
        ASSERT_FALSE(pathProj.empty());
        const StriaTest::TempDirGuard pathGuard(pathProj);
        const auto binDir = pathProj / "fakebin";
        ASSERT_TRUE(StriaTest::writeTextFile(binDir / "fake_sui_tool", toolScript));
        makeExecutable(binDir / "fake_sui_tool");
        ASSERT_TRUE(StriaTest::writeTextFile(pathProj / "stria.toml",
                                             "[package]\nname = \"path_cg\"\nentry = \"src/main.stria\"\n\n"
                                             "[[codegen]]\ntool = \"fake_sui_tool\"\ninputs = [\"ui/app.sui\"]\n"
                                             "outputs = [\"src/ui_gen.stria\"]\n"
                                             "args = [\"ui/app.sui\", \"src/ui_gen.stria\", \"path_runs.log\"]\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(pathProj / "ui" / "app.sui", "13"));
        ASSERT_TRUE(StriaTest::writeTextFile(pathProj / "src" / "main.stria", mainSrc));
        const char* curPath = std::getenv("PATH");
        const std::string newPath = binDir.string() + (curPath != nullptr ? (std::string(":") + curPath) : "");
        const ProcResult pathChk = runStria({bin, "check", "--no-cache", pathProj.string()}, {{"PATH", newPath}});
        ASSERT_EQ(pathChk.exitCode, 0) << label << " PATH tool check failed:\n" << pathChk.stderrText;
        EXPECT_EQ(countLines(readTextFile(pathProj / "path_runs.log")), 1U) << label;
    }
}

TEST(CompilerUiErgonomicsTest, Feature5_CodegenNegativeValidation_Parity)
{
    std::vector<std::pair<std::string, std::string>> compilers;
    collectCompilers(compilers);
    ASSERT_FALSE(compilers.empty());

    struct NegCodegen
    {
        const char* name;
        const char* expectedCode;
        const char* expectedStderrSubstr;
        const char* toml;
        const char* scriptBody;
    };

    const std::vector<NegCodegen> cases = {
        {"unsafe_tool_shell", "E_MANIFEST_PARSE", nullptr,
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = \"sh;rm\"\ninputs = "
         "[\"a.sui\"]\noutputs = [\"src/gen.stria\"]\n",
         nullptr},
        {"drive_relative_input", "E_MANIFEST_PARSE", nullptr,
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = \"tools/gen.sh\"\ninputs = "
         "[\"C:a.sui\"]\noutputs = [\"src/gen.stria\"]\n",
         nullptr},
        {"traversal_input", "E_MANIFEST_PARSE", nullptr,
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = \"tools/gen.sh\"\ninputs = "
         "[\"../escape.sui\"]\noutputs = [\"src/gen.stria\"]\n",
         nullptr},
        {"glob_output", "E_MANIFEST_PARSE", nullptr,
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = \"tools/gen.sh\"\ninputs = "
         "[\"a.sui\"]\noutputs = [\"src/*.stria\"]\n",
         nullptr},
        {"missing_input", "E_CODEGEN_INPUT", nullptr,
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = \"tools/gen.sh\"\ninputs = "
         "[\"does_not_exist.sui\"]\noutputs = [\"src/gen.stria\"]\n",
         "#!/bin/sh\nexit 0\n"},
        {"missing_tool", "E_CODEGEN_TOOL", nullptr,
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = \"tools/missing.sh\"\ninputs = "
         "[\"a.sui\"]\noutputs = [\"src/gen.stria\"]\n",
         nullptr},
        {"missing_path_tool", "E_CODEGEN_TOOL", nullptr,
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = "
         "\"stria_nonexistent_codegen_tool_xyz\"\ninputs = [\"a.sui\"]\noutputs = [\"src/gen.stria\"]\n",
         nullptr},
        {"failing_tool", "E_CODEGEN_FAILED", "boom",
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = \"tools/gen.sh\"\ninputs = "
         "[\"a.sui\"]\noutputs = [\"src/gen.stria\"]\n",
         "#!/bin/sh\necho boom >&2\nexit 1\n"},
        {"exit_127_tool_reports_failed", "E_CODEGEN_FAILED", "script-127-detail",
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = \"tools/gen.sh\"\ninputs = "
         "[\"a.sui\"]\noutputs = [\"src/gen.stria\"]\n",
         "#!/bin/sh\necho script-127-detail >&2\nexit 127\n"},
        {"missing_output", "E_CODEGEN_OUTPUT", nullptr,
         "[package]\nname = \"neg\"\nentry = \"src/main.stria\"\n[[codegen]]\ntool = \"tools/gen.sh\"\ninputs = "
         "[\"a.sui\"]\noutputs = [\"src/gen.stria\"]\n",
         "#!/bin/sh\nexit 0\n"},
    };

    for (const auto& tc : cases) {
        const auto root = StriaTest::makeUniqueTempDir(("stria_w2_cg_neg_" + std::string(tc.name)).c_str());
        ASSERT_FALSE(root.empty());
        const StriaTest::TempDirGuard guard(root);

        ASSERT_TRUE(StriaTest::writeTextFile(root / "stria.toml", tc.toml));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "a.sui", "x"));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
        if (tc.scriptBody != nullptr) {
            ASSERT_TRUE(StriaTest::writeTextFile(root / "tools" / "gen.sh", tc.scriptBody));
            makeExecutable(root / "tools" / "gen.sh");
        }

        for (const auto& [label, bin] : compilers) {
            const ProcResult res = runStria({bin, "check", "--no-cache", root.string()});
            EXPECT_NE(res.exitCode, 0) << label << " unexpectedly succeeded for " << tc.name;
            const std::string combined = res.stdoutText + "\n" + res.stderrText;
            EXPECT_NE(combined.find(tc.expectedCode), std::string::npos)
                << label << " missing " << tc.expectedCode << " for " << tc.name << ":\n"
                << combined;
            if (tc.expectedStderrSubstr != nullptr) {
                EXPECT_NE(combined.find(tc.expectedStderrSubstr), std::string::npos)
                    << label << " missing stderr '" << tc.expectedStderrSubstr << "' for " << tc.name << ":\n"
                    << combined;
            }
        }
    }

    // Reject a symlink output that escapes the project root with E_CODEGEN_OUTPUT.
    {
        const auto root = StriaTest::makeUniqueTempDir("stria_w2_cg_symlink");
        const auto outside = StriaTest::makeUniqueTempDir("stria_w2_cg_outside");
        ASSERT_FALSE(root.empty());
        ASSERT_FALSE(outside.empty());
        const StriaTest::TempDirGuard g1(root);
        const StriaTest::TempDirGuard g2(outside);

        ASSERT_TRUE(StriaTest::writeTextFile(root / "stria.toml",
                                             "[package]\nname = \"sym\"\nentry = \"src/main.stria\"\n[[codegen]]\n"
                                             "tool = \"tools/gen.sh\"\ninputs = [\"a.sui\"]\n"
                                             "outputs = [\"linkdir/gen.stria\"]\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "a.sui", "x"));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(root / "tools" / "gen.sh", "#!/bin/sh\nexit 0\n"));
        makeExecutable(root / "tools" / "gen.sh");
        std::error_code symEc;
        std::filesystem::create_directory_symlink(outside, root / "linkdir", symEc);
        ASSERT_FALSE(symEc) << symEc.message();

        for (const auto& [label, bin] : compilers) {
            const ProcResult res = runStria({bin, "check", "--no-cache", root.string()});
            EXPECT_NE(res.exitCode, 0) << label;
            const std::string combined = res.stdoutText + "\n" + res.stderrText;
            EXPECT_NE(combined.find("E_CODEGEN_OUTPUT"), std::string::npos) << label << ":\n" << combined;
        }
    }
}
#endif

} // namespace CompilerUiErgonomicsDetail
