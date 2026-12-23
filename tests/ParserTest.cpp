// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "Source.h"

#include <gtest/gtest.h>

namespace {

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
}

pub enum Res[T: Plain] {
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
    pair: (u32, u32),
) -> u32 needs FrameCaps fails E {
    let first = pair.0
    let zero_st = QuadPush.{ x: 1.0, ..zeroed }
    let raw = bitcast.[u32](zero_st.x)
    let v = match raw {
        0 => {
            let tmp = first +% 1u32
            tmp
        }
        1 if first > 0 => 10,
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
}

TEST(ParserTest, RejectsMixedPrecedenceFamiliesWithoutParens)
{
    {
        const auto res = parseSource("module t\nfn f(a: u32, b: u32, c: u32) -> bool { a & b == c }");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_PRECEDENCE_MIX");
    }
    {
        const auto res = parseSource("module t\nfn f(a: bool, b: bool, c: bool) -> bool { a and b or c }");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_PRECEDENCE_MIX");
    }
    {
        const auto res = parseSource("module t\nfn f(a: u32, b: u32, c: u32) -> bool { a < b < c }");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_PRECEDENCE_MIX");
    }
}

TEST(ParserTest, EnforcesNewlineStatementTermination)
{
    const std::string code = R"stria(
module nl
fn f(a: u32, b: u32) {
    let x = a
    (b + 1)
    return
    foo()
}
)stria";
    const auto res = parseSource(code);
    EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    const std::string tree = dumpAst(res.ast, res.root, res.strings);
    // `return` must not swallow `foo()` across a newline.
    EXPECT_NE(tree.find("ReturnStmt\n"), std::string::npos);
    EXPECT_NE(tree.find("Call\n"), std::string::npos);
}

TEST(ParserTest, EmitsPriorAwareDiagnostics)
{
    {
        const auto res = parseSource("module t\nfn f(x: &mut u32) {}");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_PRIOR_RUST_AMP_MUT");
    }
    {
        const auto res = parseSource("module t\nfn f(c: bool) { while c { break } }");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_PRIOR_WHILE_LOOP");
    }
    {
        const auto res = parseSource("module t\nimpl Foo { fn bar() {} }");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_PRIOR_TRAIT_IMPL");
    }
    {
        const auto res = parseSource("module t\nfn f() { unsafe { 1 } }");
        ASSERT_TRUE(res.diags.hasErrors());
        EXPECT_EQ(res.diags.diagnostics()[0].code, "E_PRIOR_UNSAFE");
    }
}

} // namespace
