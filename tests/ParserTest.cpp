// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Formatter.h"
#include "Lexer.h"
#include "Parser.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ParserTestDetail {

using namespace Stria;

struct ParseResult
{
    SourceManager sources;
    StringPool strings;
    AstPool ast;
    DiagSink diags;
    NodeId root = kInvalidNode;
};

ParseResult parseSource(const std::string& code, const std::string& filename = "test.stria")
{
    ParseResult res;
    const FileId fid = res.sources.addFile(filename, code);
    const TokenPool toks = lexFile(fid, res.sources, res.strings, res.diags);
    res.root = parseFile(toks, res.sources, res.strings, res.ast, res.diags);
    return res;
}

TEST(ParserTest, ParsesSpecSection9CompositorExampleCleanly)
{
    const std::string code = R"stria(
module compositor/frame

import sys/vulkan as vk

pub type OutputId = distinct u32

@flat @zero_pad @layout(std430)
pub struct QuadPush {
    x: f32, y: f32, w: f32, h: f32,
    alpha: f32,
    tex_id: u32,
}

pub table Surface {
    pos: vec[f32, 2], vel: vec[f32, 2], size: vec[f32, 2],
    alpha: f32, tex_id: u32, dirty: bool,
    cold title: String,
}

pub fn render_frame(
    inout surfaces: Table[Surface],
    inout gpu:      vk.Device,
    inout arena:    BumpArena,
    out_id:         OutputId,
    dt:             f32,
) needs Tasks, Clock fails vk.Error | vk.SwapchainLost {
    let t0 = Clock.now_ns()

    scope |s| {
        let t1 = Scope.spawn(inout s, par || {
            Table.par_each(inout surfaces.col.pos, in surfaces.col.vel, par |_, inout p, v| {
                p = p + (v * dt)
            })
        })
        let t2 = Scope.spawn(inout s, par || {
            Table.par_each(inout surfaces.col.alpha, in surfaces.col.dirty, par |_, inout a, d| {
                if d { a = f32.min(a + (dt * 4.0), 1.0) }
            })
        })
        Task.join(move t1)
        Task.join(move t2)
    }

    let (img, cmd) = {
        let img = vk.acquire_next(inout gpu, out_id)?
        errdefer vk.discard_image(inout gpu, move img)

        var cmd = vk.begin_cmd(inout gpu)?
        errdefer vk.abort_cmd(inout gpu, move cmd)

        with Scratch = inout arena {
            var quads = TempVec.[QuadPush].with_capacity(Table.len(surfaces))
            Table.each(
                in surfaces.col.pos, in surfaces.col.size,
                in surfaces.col.alpha, in surfaces.col.tex_id,
                |_, p, sz, a, tex| {
                    if a > 0.001 {
                        TempVec.push(inout quads, QuadPush.{
                            x: p.x, y: p.y, w: sz.x, h: sz.y, alpha: a, tex_id: tex,
                        })
                    }
                },
            )
            vk.record_quads(inout cmd, in img, TempVec.as_slice(quads))
        }

        (move img, move cmd)
    }

    vk.submit_and_present(inout gpu, move cmd, move img)?
    let _elapsed = Clock.now_ns() - t0
}
)stria";

    const auto res = parseSource(code, "compositor/frame.stria");
    EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    EXPECT_NE(res.root, kInvalidNode);
    EXPECT_GT(res.ast.nodeCount(), 50U);
}

TEST(ParserTest, ParsesAllCoreLanguageConstructs)
{
    const std::string code = R"stria(
module demo/all

import core/log as log
cimport "vulkan/vulkan.h" as cvk
cppimport "PhosphorScripting/LuauEngine.h" as luau

pub par cap Metrics {
    @no_drop_alloc
    fn tick(ns: u64)
}

pub cap Store {
    @no_drop_alloc
    mut fn put(k: u32, v: u32)
}

pub capset FrameCaps = Tasks, log.Log

pub linear struct CmdToken {
    id: u32,
}

pub view struct SlicePair {
    a: view [u8],
    b: view mut [u32],
    c: view Cfg,
}

pub enum Res[T: Plain] : u8 {
    Ok(T),
    Err(u32),
}

overlay c "vulkan/vulkan.h" {
    dispatch DeviceFns { vkCmdDraw, vkQueueSubmit2 };
    fn create_swapchain = vkCreateSwapchainKHR(in info, out swapchain);
}

pub fn payload(in cfg: Cfg, in buf: view [u8]) -> view(buf) [u8] {
    buf
}

pub fn run[T: Plain + Send, err E = Never](
    xs: view [T],
    f: @no_drop_alloc fn(in T) -> u32 fails E,
    pair: ((u32, u32), u32),
) -> u32 needs FrameCaps fails E {
    let nested = pair.0.1
    let zero_st = QuadPush.{ x: 1.0, ..zeroed }
    let raw = bitcast.[u32](zero_st.x)
    let v = match raw {
        -1 => 99,
        0 => {
            let tmp = nested +% 1u32
            tmp
        }
        1 if nested > 0 => 10,
        _ => 20
    }
    let out = loop @outer {
        independent for x in 0..10 {
            if x == 5 {
                continue
            }
        }
        break @outer v
    }
    weak_section(wlock) {
        let _ = out
    } upgrade |inout data| {
        data = out
    }
    let handled = f(xs[0]) catch |e, trace| {
        let _ = trace
        fail e
    }
    with log.Log = log.Log.{ write: my_write } {
        let _ = trust("verified c call") {
            0u32
        }
    }
    handled ?? 0u32
}

test "basic" {
    let ok = (1u32 & 3u32) == 1u32
    let _ = (ok and true) or false
}
)stria";

    const auto res = parseSource(code, "demo/all.stria");
    EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    EXPECT_NE(res.root, kInvalidNode);
    EXPECT_GT(res.ast.nodeCount(), 80U);
}

TEST(ParserTest, UnaryExprDoesNotCorruptDumpAstOnLargeTree)
{
    // Regression: UnaryExpr previously stored TokenKind in ast.b[id], causing dumpAst to recurse into
    // unrelated AST nodes (or stack-overflow) whenever AST size exceeded ~84 nodes.
    std::string code = "module u\nfn big(x: i32, b: bool) -> i32 {\n";
    for (int i = 0; i < 60; ++i) {
        code += "    let v" + std::to_string(i) + " = x + " + std::to_string(i) + "\n";
    }
    code += "    let c = !b\n    let y = -x\n    ~y\n}\n";

    const auto res = parseSource(code);
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    ASSERT_GT(res.ast.nodeCount(), 120U);

    const std::string dumped = dumpAst(res.ast, res.root, res.strings);
    EXPECT_NE(dumped.find("UnaryExpr '-'"), std::string::npos);
    EXPECT_NE(dumped.find("UnaryExpr '!'"), std::string::npos);
    EXPECT_NE(dumped.find("UnaryExpr '~'"), std::string::npos);
}

TEST(ParserTest, MalformedMatchArmDoesNotInfiniteLoop)
{
    const auto res = parseSource("module m\nfn f(x: u32) { match x { + } }\n");
    EXPECT_TRUE(res.diags.hasErrors());
    EXPECT_NE(res.root, kInvalidNode);
}

TEST(ParserTest, EnforcesNewlineStatementTermination)
{
    const std::string code = R"stria(
module nl
fn f(a: i32, b: i32) {
    let x = a
    (b + 1)
    let y = a
    -b
    return
    foo()
}
)stria";
    const auto res = parseSource(code);
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    // Find the FnDecl block and inspect exact statement count and children.
    NodeId fnId = kInvalidNode;
    for (NodeId id = 1; id <= res.ast.nodeCount(); ++id) {
        if (res.ast.kinds[id] == NodeKind::FnDecl) {
            fnId = id;
            break;
        }
    }
    ASSERT_NE(fnId, kInvalidNode);
    const NodeId blkId = res.ast.d[fnId];
    ASSERT_EQ(res.ast.kinds[blkId], NodeKind::Block);
    ASSERT_EQ(res.ast.b[blkId], 6U); // let x, (b+1), let y, -b, return, foo()

    const uint32_t s0 = res.ast.listPool[res.ast.a[blkId] + 0];
    const uint32_t s1 = res.ast.listPool[res.ast.a[blkId] + 1];
    const uint32_t s2 = res.ast.listPool[res.ast.a[blkId] + 2];
    const uint32_t s3 = res.ast.listPool[res.ast.a[blkId] + 3];
    const uint32_t s4 = res.ast.listPool[res.ast.a[blkId] + 4];
    const uint32_t s5 = res.ast.listPool[res.ast.a[blkId] + 5];

    EXPECT_EQ(res.ast.kinds[s0], NodeKind::LetStmt);
    EXPECT_EQ(res.ast.kinds[res.ast.c[s0]], NodeKind::IdentExpr); // `a`, NOT `a(b + 1)`
    EXPECT_EQ(res.ast.kinds[s1], NodeKind::ExprStmt);
    EXPECT_EQ(res.ast.kinds[s2], NodeKind::LetStmt);
    EXPECT_EQ(res.ast.kinds[res.ast.c[s2]], NodeKind::IdentExpr); // `a`, NOT `a - b`
    EXPECT_EQ(res.ast.kinds[s3], NodeKind::ExprStmt);
    EXPECT_EQ(res.ast.kinds[res.ast.a[s3]], NodeKind::UnaryExpr); // `-b`
    EXPECT_EQ(res.ast.kinds[s4], NodeKind::ReturnStmt);
    EXPECT_EQ(res.ast.a[s4], kInvalidNode); // bare `return`, did NOT swallow `foo()`
    EXPECT_EQ(res.ast.kinds[s5], NodeKind::ExprStmt);
    EXPECT_EQ(res.ast.kinds[res.ast.a[s5]], NodeKind::CallExpr);
}

TEST(ParserTest, CoalesceIsRightAssociative)
{
    const auto res = parseSource("module c\nfn f(a: u32, b: u32, c: u32) -> u32 { a ?? b ?? c }\n");
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    NodeId rootCoalesce = kInvalidNode;
    for (NodeId id = 1; id <= res.ast.nodeCount(); ++id) {
        if (res.ast.kinds[id] == NodeKind::ExprStmt) {
            rootCoalesce = res.ast.a[id];
            break;
        }
    }
    ASSERT_EQ(res.ast.kinds[rootCoalesce], NodeKind::CoalesceExpr);
    EXPECT_EQ(res.ast.kinds[res.ast.a[rootCoalesce]], NodeKind::IdentExpr); // `a`
    EXPECT_EQ(res.ast.kinds[res.ast.b[rootCoalesce]], NodeKind::CoalesceExpr); // `b ?? c`
}

TEST(ParserTest, DistinguishesGroupingFromOneTupleAndViewSliceFromViewPath)
{
    const auto res = parseSource(R"stria(
module d
fn f(g: (u32), t1: (u32,), vs: view [u8], vp: view Cfg) -> u32 {
    let a = (1u32)
    let b = (1u32,)
    b.0
}
)stria");
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    uint32_t typeTuples = 0;
    uint32_t exprTuples = 0;
    uint32_t viewSlices = 0;
    uint32_t viewPaths = 0;
    for (NodeId id = 1; id <= res.ast.nodeCount(); ++id) {
        if (res.ast.kinds[id] == NodeKind::TypeTuple) {
            ++typeTuples;
        } else if (res.ast.kinds[id] == NodeKind::TupleExpr) {
            ++exprTuples;
        } else if (res.ast.kinds[id] == NodeKind::TypeView) {
            if ((res.ast.flags[id] & kFlagSlice) != 0) {
                ++viewSlices;
            } else {
                ++viewPaths;
            }
        }
    }
    EXPECT_EQ(typeTuples, 1U); // only `(u32,)`
    EXPECT_EQ(exprTuples, 1U); // only `(1u32,)`
    EXPECT_EQ(viewSlices, 1U); // `view [u8]`
    EXPECT_EQ(viewPaths, 1U); // `view Cfg`
}

TEST(ParserTest, DistinguishesNeedsAndFailsInAst)
{
    const auto res = parseSource("module nf\nfn f() needs Tasks, Clock fails ErrA | ErrB {}\n");
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    uint32_t needsCount = 0;
    uint32_t failsCount = 0;
    for (NodeId id = 1; id <= res.ast.nodeCount(); ++id) {
        if (res.ast.kinds[id] == NodeKind::NeedsItem) {
            ++needsCount;
        } else if (res.ast.kinds[id] == NodeKind::FailsItem) {
            ++failsCount;
        }
    }
    EXPECT_EQ(needsCount, 2U);
    EXPECT_EQ(failsCount, 2U);
}

TEST(ParserTest, RejectsMissingRequiredIdentifiersAndEmptyLists)
{
    const char* badCases[] = {
        "module t\nconst : u32 = 1\n",
        "module t\nenum {}\n",
        "module t\ntype = u32\n",
        "module t\ncap {}\n",
        "module t\ncapset = Alloc\n",
        "module t\nfn f() { scope || {} }\n",
        "module t\nfn f[]() {}\n",
        "module t\nfn f() { let x = foo.[]() }\n",
        "module t\noverlay c \"a.h\" { fn foo = bar }\n",
        "module t\nfn f() { loop @ {} }\n",
    };
    for (const char* src : badCases) {
        SCOPED_TRACE(src);
        const auto res = parseSource(src);
        EXPECT_TRUE(res.diags.hasErrors());
    }
}

TEST(ParserTest, AllowsIdentifierNamedWhileInNonLoopPosition)
{
    const auto res = parseSource(R"stria(
module w
fn f(while: Option[u32]) -> u32 fails Err {
    while?
    while ?? 0u32
    while catch |e| 0u32
}
fn g() {
    var while = 1u32
    while = 2u32
}
)stria");
    EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
}

TEST(ParserTest, NestedTupleIndexIsSafeAcrossStringPoolGrowth)
{
    std::string src = "module growth\nfn f(pair: ((u32, u32), u32)) -> u32 {\n";
    // Intern enough unique symbols to trigger StringPool vector reallocation right around `pair.0.1`.
    for (int i = 0; i < 254; ++i) {
        src += "    let s" + std::to_string(i) + " = " + std::to_string(i + 10) + "\n";
    }
    src += "    let out = pair.0.1\n";
    src += "    out\n}\n";

    const auto res = parseSource(src);
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    uint32_t tupleIdxCount = 0;
    for (NodeId id = 1; id <= res.ast.nodeCount(); ++id) {
        if (res.ast.kinds[id] == NodeKind::TupleIndexExpr) {
            ++tupleIdxCount;
        }
    }
    EXPECT_EQ(tupleIdxCount, 2U);
}

TEST(ParserTest, MissingInnerBlockBraceDoesNotSwallowEnclosingBlock)
{
    const auto res = parseSource("module b\nfn f(a: bool) {\n    if a\n        let x = 1\n}\nfn g() {}\n");
    ASSERT_TRUE(res.diags.hasErrors());
    uint32_t fnCount = 0;
    for (NodeId id = 1; id <= res.ast.nodeCount(); ++id) {
        if (res.ast.kinds[id] == NodeKind::FnDecl) {
            ++fnCount;
        }
    }
    EXPECT_EQ(fnCount, 2U);
}

TEST(ParserTest, RejectsMixedPrecedenceFamiliesWithoutParens)
{
    const char* badExprs[] = {
        "module t\nfn f(a: u32, b: u32, c: u32) -> bool { a & b == c }",
        "module t\nfn f(a: bool, b: bool, c: bool) -> bool { a and b or c }",
        "module t\nfn f(a: u32, b: u32, c: u32) -> bool { a < b < c }",
    };
    for (const char* src : badExprs) {
        SCOPED_TRACE(src);
        const auto res = parseSource(src);
        EXPECT_TRUE(res.diags.hasErrors());
        if (!res.diags.diagnostics().empty()) {
            EXPECT_EQ(res.diags.diagnostics()[0].code, "E_PRECEDENCE_MIX");
        }
    }
}

TEST(ParserTest, EmitsPriorAwareDiagnostics)
{
    struct Case
    {
        const char* src;
        const char* expectedCode;
    };
    const Case cases[] = {
        {"module t\nfn f(x: &mut u32) {}", "E_PRIOR_RUST_AMP_MUT"},
        {"module t\nfn f(c: bool) { while c { break } }", "E_PRIOR_WHILE_LOOP"},
        {"module t\nfn f() { unsafe { 1 } }", "E_PRIOR_UNSAFE"},
    };
    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.src);
        const auto res = parseSource(tc.src);
        EXPECT_TRUE(res.diags.hasErrors());
        if (!res.diags.diagnostics().empty()) {
            EXPECT_EQ(res.diags.diagnostics()[0].code, tc.expectedCode);
        }
    }
}

TEST(ParserTest, ParsesTraitAndImplDeclsAndRecoversFromInvalidMembers)
{
    const std::string validSrc = R"stria(
module t

pub trait Printable {
    pub fn show(in self: Self) -> i32
}

@flat
pub struct Item[T: Plain] {
    val: T,
}

impl[T: Plain + Printable] Printable for Item[T] {
    pub fn show(in self: Self) -> i32 {
        T.show(in self.val)
    }
}
)stria";
    const auto res = parseSource(validSrc);
    EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    const std::string dump = dumpAst(res.ast, res.root, res.strings);
    EXPECT_NE(dump.find("TraitDecl"), std::string::npos) << dump;
    EXPECT_NE(dump.find("ImplDecl"), std::string::npos) << dump;

    bool sawTrait = false;
    bool sawImpl = false;
    for (size_t i = 0; i < res.ast.kinds.size(); ++i) {
        if (res.ast.kinds[i] == NodeKind::TraitDecl) {
            sawTrait = true;
        }
        if (res.ast.kinds[i] == NodeKind::ImplDecl) {
            sawImpl = true;
        }
    }
    EXPECT_TRUE(sawTrait);
    EXPECT_TRUE(sawImpl);

    const auto badImpl = parseSource("module t\nimpl Foo { let x = 1\n fn ok() {} }\n");
    EXPECT_TRUE(badImpl.diags.hasErrors());
    bool sawExpectedFn = false;
    for (const auto& d : badImpl.diags.diagnostics()) {
        if (d.code == "E_PARSE_EXPECTED_FN") {
            sawExpectedFn = true;
            break;
        }
    }
    EXPECT_TRUE(sawExpectedFn) << badImpl.diags.renderHuman(badImpl.sources);
}

TEST(ParserTest, CompactStorageAndSlabStringPoolStability)
{
    static_assert(sizeof(TokenKind) == 1);
    static_assert(sizeof(NodeKind) == 1);
    static_assert(sizeof(Span) == 12);
    static_assert(sizeof(LineCol) == 8);
    static_assert(sizeof(NodeList) == 8);

    StringPool strings;
    const SymId emptyA = strings.intern("");
    const SymId emptyB = strings.intern("");
    EXPECT_EQ(emptyA, emptyB);
    EXPECT_TRUE(strings.view(emptyA).empty());

    const SymId first = strings.intern("alpha_identifier_longer_than_sso");
    const std::string_view firstView = strings.view(first);
    const char* firstPtr = firstView.data();

    for (int i = 0; i < 4000; ++i) {
        const std::string s = "ident_slab_entry_" + std::to_string(i);
        const SymId id = strings.intern(s);
        EXPECT_EQ(strings.view(id), s);
    }

    // Earlier string_view pointers must remain valid across slab and slot table growth.
    EXPECT_EQ(strings.view(first).data(), firstPtr);
    EXPECT_EQ(strings.view(first), "alpha_identifier_longer_than_sso");
    EXPECT_GT(strings.arenaBytes(), ByteSlabArena::kDefaultSlabSize);
    EXPECT_GE(strings.slabCount(), 2U);
    EXPECT_LE(strings.slabCount(), 4U);

    // Oversized strings (> 64 KiB) get a dedicated slab without disturbing prior slabs.
    const std::string huge(70000U, 'z');
    const SymId hugeId = strings.intern(huge);
    EXPECT_EQ(strings.view(hugeId), huge);
    EXPECT_EQ(strings.view(first).data(), firstPtr);

    // Moving StringPool preserves interned storage and deduplication.
    StringPool moved = std::move(strings);
    EXPECT_EQ(moved.view(first).data(), firstPtr);
    EXPECT_EQ(moved.intern("alpha_identifier_longer_than_sso"), first);
    EXPECT_EQ(moved.intern(huge), hugeId);

    StringPool movedAssign;
    movedAssign = std::move(moved);
    EXPECT_EQ(movedAssign.view(first).data(), firstPtr);
    EXPECT_EQ(movedAssign.intern("alpha_identifier_longer_than_sso"), first);
    EXPECT_EQ(movedAssign.intern(huge), hugeId);
}

TEST(ParserTest, MultiFileReserveScratchReuseAndSubtreeClone)
{
    SourceManager sources;
    StringPool strings;
    AstPool ast;
    DiagSink diags;

    std::vector<NodeId> roots;
    for (int m = 0; m < 8; ++m) {
        std::string src = "module pkg/mod" + std::to_string(m) + "\n";
        src += "@flat pub struct Box" + std::to_string(m) + "[T: Plain] { v: T }\n";
        src += "pub fn f" + std::to_string(m) + "(a: (u32), b: (u32, u32)) -> u32 {\n";
        src += "    let (x) = (a)\n";
        src += "    let y = ((x + 1u32) * (b.0 + b.1)) |> g(_, 2u32)\n";
        src += "    match y { 0u32 | 1u32 => { y + 1u32 }, _ => y }\n";
        src += "}\n";
        const FileId fid = sources.addFile("mod" + std::to_string(m) + ".stria", src);
        const TokenPool toks = lexFile(fid, sources, strings, diags);
        ASSERT_FALSE(diags.hasErrors()) << diags.renderHuman(sources);
        const NodeId root = parseFile(toks, sources, strings, ast, diags);
        ASSERT_FALSE(diags.hasErrors()) << diags.renderHuman(sources);
        ASSERT_NE(root, kInvalidNode);
        roots.push_back(root);
    }

    EXPECT_GT(ast.nodeCount(), 200U);
    const std::string beforeDump = dumpAst(ast, roots.back(), strings);
    const NodeId cloned = cloneSubtree(ast, roots.back());
    ASSERT_NE(cloned, kInvalidNode);
    ASSERT_NE(cloned, roots.back());
    EXPECT_EQ(dumpAst(ast, cloned, strings), beforeDump);
}

TEST(ParserTest, ParsesFnTypeNeedsClausesInCommaSeparatedListsAndFmtRoundTrip)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const std::string parseCode = R"stria(module fn_needs_param

pub view struct Hooks {
    cb: fn() needs Alloc,
    count: usize,
}

pub struct OwnHooks {
    cb: own fn() needs Alloc,
    count: usize,
}

pub struct TrailingHook {
    cb: fn() needs Alloc, Clock,
}

pub fn run_tail(
    body: fn(inout slab.DeclSlab, in tokens.ThemeTokens) needs Alloc,
) -> i32 {
    0
}

pub fn run_mid(
    body: fn(in i32) needs Alloc,
    other: i32,
) -> i32 {
    other
}

pub fn run_multi_and_mods(
    body: fn() needs Alloc, Clock,
    other: i32,
    inout out_val: i32,
    in in_val: i32,
    move moved_val: String,
) -> i32 {
    other + out_val + in_val
}

pub fn run_qualified_and_rest(
    body: fn() needs Alloc, pkg.Cap, ..,
    other: i32,
) -> i32 {
    other
}

pub fn run_rest_trailing(
    body: fn() needs ..,
) -> i32 {
    0
}

pub type OptCb = Option[fn() needs Alloc,]
pub type PairCb = Pair[fn() needs Alloc, Vec[u8]]
pub type SliceCb = Pair[fn() needs Alloc, view [u8]]
)stria";

    const auto res = parseSource(parseCode);
    ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);

    uint32_t typeFnCount = 0;
    uint32_t needsCount = 0;
    for (NodeId id = 1; id <= res.ast.nodeCount(); ++id) {
        if (res.ast.kinds[id] == NodeKind::TypeFn) {
            ++typeFnCount;
        } else if (res.ast.kinds[id] == NodeKind::NeedsItem) {
            ++needsCount;
        }
    }
    EXPECT_EQ(typeFnCount, 11U);
    EXPECT_EQ(needsCount, 15U);

    // Invalid trailing commas outside comma-separated type lists must remain errors.
    const char* badCases[] = {
        "module bad\nfn f() needs Alloc, {}\n",
        "module bad\nfn f() { let cb: fn() needs Alloc, = g }\n",
        "module bad\nfn f(cb: fn() needs Alloc, ,) {}\n",
    };
    for (const char* bad : badCases) {
        SCOPED_TRACE(bad);
        const auto badRes = parseSource(bad);
        EXPECT_TRUE(badRes.diags.hasErrors());
    }

    // Verify full typecheck and fmt round-trip across bootstrap and self-hosted compilers.
    const std::string checkSrc = R"stria(module fn_needs_roundtrip

pub struct DeclSlab {
    count: usize,
}

pub struct ThemeTokens {
    accent: u32,
}

pub view struct Hooks {
    cb: fn() needs Alloc,
    count: usize,
}

pub fn run_tail(
    inout s: DeclSlab,
    in t: ThemeTokens,
    body: fn(inout DeclSlab, in ThemeTokens) needs Alloc,
) -> i32 needs Alloc {
    body(inout s, in t)
    i32.trunc(s.count)
}

pub fn run_mid(
    body: fn(i32) -> i32 needs Alloc, Clock,
    other: i32,
    inout extra: i32,
) -> i32 needs Alloc, Clock {
    extra = extra + 1
    body(other) + extra
}

pub fn run_inout_next(
    body: fn() needs Alloc,
    inout extra: i32,
) -> i32 needs Alloc {
    body()
    extra = extra + 1
    extra
}

pub fn run_opt(
    opt_cb: Option[fn() needs Alloc,],
) -> i32 {
    match opt_cb {
        .Some(_) => 1,
        .None => 0,
    }
}

pub fn main() -> i32 needs Alloc, Clock {
    var s = DeclSlab.{ count: 0usize }
    let t = ThemeTokens.{ accent: 7u32 }
    let a = run_tail(inout s, in t, |inout sl, in th| needs Alloc {
        var v = Vec.[u32].new()
        Vec.push(inout v, th.accent)
        sl.count = Vec.len(v)
    })
    var ex = 2
    let b = run_mid(|x| -> i32 needs Alloc, Clock {
        var v = Vec.[i32].new()
        Vec.push(inout v, x)
        v[0]
    }, 3, inout ex)
    let c = run_opt(Option.[fn() needs Alloc].None)
    a + b + c
}
)stria";

    std::string formatted;
    std::string fmtErr;
    ASSERT_TRUE(Stria::formatStriaSource(checkSrc, formatted, fmtErr)) << fmtErr;
    std::string formattedAgain;
    ASSERT_TRUE(Stria::formatStriaSource(formatted, formattedAgain, fmtErr)) << fmtErr;
    EXPECT_EQ(formattedAgain, formatted);

    const auto dir = StriaTest::makeUniqueTempDir("stria_fn_needs_fmt");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    auto verifyBin = [&](const std::string& bin, const std::string& tag) {
        const auto filePath = guard.path() / (tag + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(filePath, checkSrc));
        const auto fmtRes = StriaTest::runCommand({bin, "fmt", filePath.string()});
        ASSERT_EQ(fmtRes.exitCode, 0) << tag << " fmt:\n" << fmtRes.stderrText;
        const auto checkRes = StriaTest::runCommand({bin, "check", filePath.string()});
        ASSERT_EQ(checkRes.exitCode, 0) << tag << " check:\n" << checkRes.stderrText;
        const auto fmtCheckRes = StriaTest::runCommand({bin, "fmt", "--check", filePath.string()});
        ASSERT_EQ(fmtCheckRes.exitCode, 0) << tag << " fmt --check:\n" << fmtCheckRes.stderrText;
    };

    ASSERT_NO_FATAL_FAILURE(verifyBin(STRIA_BIN_PATH, "bootstrap"));

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    ASSERT_NO_FATAL_FAILURE(verifyBin(selfHost->native.string(), "selfhost"));
#endif
}

} // namespace ParserTestDetail
