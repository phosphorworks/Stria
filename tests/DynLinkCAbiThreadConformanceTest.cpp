// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include <gtest/gtest.h>

#include "Ast.h"
#include "Diag.h"
#include "ModuleGraph.h"
#include "Sema.h"
#include "Source.h"
#include "TargetInfo.h"
#include "TestHelpers.h"

#include <filesystem>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace DynLinkCAbiThreadConformanceDetail {

using namespace Stria;
using namespace StriaTest;

struct CheckOutcome
{
    bool ok = false;
    std::string rendered;
    std::vector<std::string> codes;
};

static CheckOutcome checkBootstrapSource(std::string_view src, TargetInfo target = hostTargetInfo(),
                                         const std::filesystem::path& stdDir = std::filesystem::path(STRIA_SOURCE_DIR)
                                             / "std")
{
    CheckOutcome out;
    const auto dir = makeUniqueTempDir("stria_dl_cabi_bs_");
    if (dir.empty()) {
        out.rendered = "failed to create temp dir";
        return out;
    }
    TempDirGuard guard(dir);
    const auto filePath = dir / "main.stria";
    if (!writeTextFile(filePath, src)) {
        out.rendered = "failed to write source";
        return out;
    }
    ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDir.string());
    SourceManager sources;
    StringPool strings;
    AstPool ast;
    DiagSink diags;
    LoadOptions opts;
    opts.target = target;
    Program prog;
    if (loadProgram(filePath, sources, strings, ast, diags, prog, opts) && !diags.hasErrors()) {
        (void)checkProgram(ast, prog, strings, diags);
    }
    out.ok = !diags.hasErrors();
    out.rendered = diags.renderHuman(sources);
    for (const auto& d : diags.diagnostics()) {
        out.codes.push_back(d.code);
    }
    return out;
}

static bool hasDiagCode(const CheckOutcome& o, std::string_view code)
{
    for (const auto& c : o.codes) {
        if (c == code) {
            return true;
        }
    }
    return false;
}

static std::string sanitizeCompilerTag(const std::string& cc, size_t idx)
{
    std::string base = std::filesystem::path(cc).filename().string();
    for (char& ch : base) {
        const bool ok =
            (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
        if (!ok) {
            ch = '_';
        }
    }
    return base + "_" + std::to_string(idx);
}

static const std::vector<std::string>& sevenTargetTriples()
{
    static const std::vector<std::string> kTargets = {
        "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
        "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
    };
    return kTargets;
}

static const char* kSevenTargetErrnoThreadSrc = R"STRIA(
module main

import std/os/errno as errno
import std/sync/thread as thread

struct SimpleJob {
    val: i32,
}

impl thread.Runnable for SimpleJob {
    fn run(inout self: Self) {
        self.val = self.val + 1
    }
}

fn check_errno_api() -> i32 needs Ffi {
    errno.set_errno(errno.ENOENT)
    errno.get_errno()
}

fn main() -> i32 needs Threads {
    let b = thread.Builder.stack_size(thread.Builder.new(), 262144usize)
    let _ = thread.Builder.spawn.[SimpleJob](move b, SimpleJob.{ val: 1 }) catch |e| {
        match e {
            .Unsupported => { return 0 }
            _ => { return 1 }
        }
    }
    let e = trust("errno check") { check_errno_api() }
    if e < 0 { 1 } else { 0 }
}
)STRIA";

static const char* kRepeatedCAbiFieldsSrc = R"STRIA(
module main

@flat @repr(C)
struct InnerPair {
    a: i32,
    b: f32,
}

@repr(C)
struct RepeatedFields {
    v0: [f32; 4],
    v1: [f32; 4],
    in0: InnerPair,
    in1: InnerPair,
    p0: CPtr[u8],
    p1: CPtr[u8],
}

@extern("C", symbol = "stria_rep_probe")
fn ext_rep(x: RepeatedFields) -> RepeatedFields needs Ffi

fn cb_rep(x: RepeatedFields) -> RepeatedFields {
    x
}

fn main() {
    let f: CFn[fn(RepeatedFields) -> RepeatedFields] = CFn.from_fn(cb_rep)
    assert(!CFn.is_null(f))
}
)STRIA";

#if defined(__linux__) && defined(__x86_64__)
static const char* kDeepStackSrc = R"STRIA(
module main

import std/sync/thread as thread

@flat
struct Frame16K {
    data: [u8; 16384],
}

fn recurse_deep(depth: i32, seed: u8) -> u64 {
    var f = Frame16K.{ ..zeroed }
    f.data[0usize] = seed
    f.data[16383usize] = seed +% 1u8
    if depth <= 0 {
        return u64.from(f.data[0usize]) + u64.from(f.data[16383usize])
    }
    let sub = recurse_deep(depth - 1, seed +% 3u8)
    sub + u64.from(f.data[0usize])
}

struct DeepJob {
    out: ArcBox[Atomic[u64]],
}

impl thread.Runnable for DeepJob {
    fn run(inout self: Self) {
        // 100 frames * 16 KiB = 1.6 MiB stack consumption. Requires > 1 MiB stack.
        let sum = recurse_deep(100, 7u8)
        let _ = ArcBox.with_ref(in self.out, |in a| {
            Atomic.store(a, sum, .release)
            sum
        })
    }
}

struct SmallJob {
    out: ArcBox[Atomic[u64]],
}

impl thread.Runnable for SmallJob {
    fn run(inout self: Self) {
        let _ = ArcBox.with_ref(in self.out, |in a| {
            Atomic.store(a, 123u64, .release)
            123u64
        })
    }
}

fn main() -> i32 needs Threads, Alloc {
    let expected = recurse_deep(100, 7u8)
    let slot = ArcBox.[Atomic[u64]].new(Atomic.[u64].new(0u64))
    let job = DeepJob.{ out: ArcBox.clone(in slot) }
    let b = thread.Builder.stack_size(thread.Builder.new(), 4194304usize)
    let h = thread.Builder.spawn.[DeepJob](move b, move job) catch |e| {
        match e {
            _ => {
                io.eprintln("spawn failed")
                return 1
            }
        }
    }
    JoinHandle.join(move h)
    let got = ArcBox.with_ref(in slot, |in a| Atomic.load(a, .acquire))
    assert(got == expected)
    assert(got > 0u64)

    // Non-page-aligned stack size (100000 bytes) must round up cleanly without EINVAL.
    let small_slot = ArcBox.[Atomic[u64]].new(Atomic.[u64].new(0u64))
    let b_small = thread.Builder.stack_size(thread.Builder.new(), 100000usize)
    let h_small = thread.Builder.spawn.[SmallJob](move b_small, SmallJob.{ out: ArcBox.clone(in small_slot) }) catch |e| {
        match e {
            _ => {
                io.eprintln("unaligned stack spawn failed")
                return 2
            }
        }
    }
    JoinHandle.join(move h_small)
    assert(ArcBox.with_ref(in small_slot, |in a| Atomic.load(a, .acquire)) == 123u64)
    io.println("DEEP_STACK_OK")
    0
}
)STRIA";

static const char* kDeepStackDynamicSrc = R"STRIA(
module main

import std/os/errno as errno
import std/sync/thread as thread

@flat
struct Frame16K {
    data: [u8; 16384],
}

fn recurse_deep(depth: i32, seed: u8) -> u64 {
    var f = Frame16K.{ ..zeroed }
    f.data[0usize] = seed
    f.data[16383usize] = seed +% 1u8
    if depth <= 0 {
        return u64.from(f.data[0usize]) + u64.from(f.data[16383usize])
    }
    let sub = recurse_deep(depth - 1, seed +% 3u8)
    sub + u64.from(f.data[0usize])
}

struct DeepDynJob {
    out: ArcBox[Atomic[u64]],
}

impl thread.Runnable for DeepDynJob {
    fn run(inout self: Self) {
        trust("set thread errno") { errno.set_errno(errno.EAGAIN) }
        let sum = recurse_deep(100, 11u8)
        let got_e = trust("get thread errno") { errno.get_errno() }
        assert(got_e == errno.EAGAIN)
        let _ = ArcBox.with_ref(in self.out, |in a| {
            Atomic.store(a, sum, .release)
            sum
        })
    }
}

struct SmallDynJob {
    out: ArcBox[Atomic[u64]],
}

impl thread.Runnable for SmallDynJob {
    fn run(inout self: Self) {
        let _ = ArcBox.with_ref(in self.out, |in a| {
            Atomic.store(a, 456u64, .release)
            456u64
        })
    }
}

fn main() -> i32 needs Threads, Alloc {
    trust("set main errno") { errno.set_errno(errno.ENOENT) }
    let expected = recurse_deep(100, 11u8)
    let slot = ArcBox.[Atomic[u64]].new(Atomic.[u64].new(0u64))
    let job = DeepDynJob.{ out: ArcBox.clone(in slot) }
    let b = thread.Builder.stack_size(thread.Builder.new(), 4194304usize)
    let h = thread.Builder.spawn.[DeepDynJob](move b, move job) catch |e| {
        match e {
            _ => {
                io.eprintln("spawn failed")
                return 1
            }
        }
    }
    JoinHandle.join(move h)
    let got = ArcBox.with_ref(in slot, |in a| Atomic.load(a, .acquire))
    assert(got == expected)

    let small_slot = ArcBox.[Atomic[u64]].new(Atomic.[u64].new(0u64))
    let b_small = thread.Builder.stack_size(thread.Builder.new(), 100000usize)
    let h_small = thread.Builder.spawn.[SmallDynJob](move b_small, SmallDynJob.{ out: ArcBox.clone(in small_slot) }) catch |e| {
        match e {
            _ => {
                io.eprintln("unaligned dyn stack spawn failed")
                return 2
            }
        }
    }
    JoinHandle.join(move h_small)
    assert(ArcBox.with_ref(in small_slot, |in a| Atomic.load(a, .acquire)) == 456u64)

    let main_e = trust("check main errno") { errno.get_errno() }
    assert(main_e == errno.ENOENT)
    io.println("DEEP_STACK_DYN_OK")
    0
}
)STRIA";

static const char* kCallbackProbeLibraryC = R"C(
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef struct LayerProps {
    uint8_t name[16];
    uint32_t flags;
    int32_t code;
} LayerProps;

typedef struct SmallPair {
    int32_t x;
    float y;
} SmallPair;

typedef int32_t VkLikeResult;

typedef double (*MixCb)(int32_t, double, float);
typedef LayerProps (*LayerCb)(LayerProps, int32_t);
typedef SmallPair (*PairCb)(SmallPair, int32_t);
typedef VkLikeResult (*VkCb)(VkLikeResult);

double call_mix_cb(MixCb cb, int32_t a, double b, float c) {
    return cb(a, b, c);
}

LayerProps call_layer_cb(LayerCb cb, LayerProps in_p, int32_t delta) {
    return cb(in_p, delta);
}

SmallPair call_pair_cb(PairCb cb, SmallPair in_p, int32_t delta) {
    return cb(in_p, delta);
}

VkLikeResult call_vk_cb(VkCb cb, VkLikeResult in_r) {
    return cb(in_r);
}

VkLikeResult echo_negative_vk(VkLikeResult in_r) {
    return in_r;
}
)C";

static std::string makeCallbackClientProgram(const std::string& soPath)
{
    std::string out = R"STRIA(
module main

import std/os/dl as dl

@flat @repr(C)
struct LayerProps {
    name: [u8; 16],
    flags: u32,
    code: i32,
}

@flat @repr(C)
struct SmallPair {
    x: i32,
    y: f32,
}

@extern("C", symbol = "calloc")
fn c_calloc(n: usize, sz: usize) -> CPtr[mut ()] needs Ffi

@extern("C", symbol = "free")
fn c_free(p: CPtr[mut ()]) needs Ffi

@extern("C", symbol = "qsort")
fn c_qsort(
    base: CPtr[mut ()],
    nmemb: usize,
    size: usize,
    compar: CFn[fn(CPtr[()], CPtr[()]) -> i32],
) needs Ffi

fn cmp_i32(a: CPtr[()], b: CPtr[()]) -> i32 needs Ffi {
    let pa = CPtr.cast.[i32](a)
    let pb = CPtr.cast.[i32](b)
    let va = CPtr.read(pa)
    let vb = CPtr.read(pb)
    if va < vb { return -1 }
    if va > vb { return 1 }
    0
}

fn mix_cb(a: i32, b: f64, c: f32) -> f64 {
    f64.from(a) * b + f64.from(c)
}

fn layer_cb(p: LayerProps, delta: i32) -> LayerProps {
    var out = p
    out.name[0usize] = out.name[0usize] +% 1u8
    out.name[15usize] = 0x5Au8
    out.flags = out.flags + 10u32
    out.code = out.code + delta
    out
}

fn pair_cb(p: SmallPair, delta: i32) -> SmallPair {
    SmallPair.{ x: p.x + delta, y: p.y + 1.5f32 }
}

fn vk_cb(r: c_vk.VkLikeResult) -> c_vk.VkLikeResult {
    r
}

fn main() -> i32 needs Alloc {
    // 1. Direct glibc qsort with Stria CFn.from_fn comparator callback.
    let init_vals = [42, -7, 19, 0, -100, 3, 99, 1]
    let cmp = CFn.from_fn(cmp_i32)
    assert(!CFn.is_null(cmp))
    trust("glibc qsort with Stria CFn.from_fn") {
        let raw = c_calloc(8usize, size_of.[i32]())
        let ip = CPtr.cast_mut.[i32](raw)
        for i in 0usize..8usize {
            CPtr.write(CPtr.add(ip, i), init_vals[i])
        }
        c_qsort(raw, 8usize, size_of.[i32](), cmp)
        assert(CPtr.read(CPtr.add(ip, 0usize)) == -100)
        assert(CPtr.read(CPtr.add(ip, 1usize)) == -7)
        assert(CPtr.read(CPtr.add(ip, 2usize)) == 0)
        assert(CPtr.read(CPtr.add(ip, 3usize)) == 1)
        assert(CPtr.read(CPtr.add(ip, 4usize)) == 3)
        assert(CPtr.read(CPtr.add(ip, 5usize)) == 19)
        assert(CPtr.read(CPtr.add(ip, 6usize)) == 42)
        assert(CPtr.read(CPtr.add(ip, 7usize)) == 99)
        c_free(raw)
    }

    // 2. Custom shared library callbacks: GP/float, @repr(C) struct with [u8; 16], small reg struct, negative extern(c) enum.
    var lib = dl.Library.open(")STRIA";
    out += soPath;
    out += R"STRIA(") catch |e| {
        io.eprintln(dl.DlError.message(in e))
        return 1
    }

    let p_mix = dl.Library.symbol(in lib, "call_mix_cb") catch |e| {
        io.eprintln(dl.DlError.message(in e))
        return 2
    }
    let p_layer = dl.Library.symbol(in lib, "call_layer_cb") catch |e| {
        io.eprintln(dl.DlError.message(in e))
        return 3
    }
    let p_pair = dl.Library.symbol(in lib, "call_pair_cb") catch |e| {
        io.eprintln(dl.DlError.message(in e))
        return 4
    }
    let p_vk = dl.Library.symbol(in lib, "call_vk_cb") catch |e| {
        io.eprintln(dl.DlError.message(in e))
        return 5
    }
    let p_echo = dl.Library.symbol(in lib, "echo_negative_vk") catch |e| {
        io.eprintln(dl.DlError.message(in e))
        return 6
    }

    let f_mix = CFn.from_ptr.[fn(CFn[fn(i32, f64, f32) -> f64], i32, f64, f32) -> f64](p_mix)
    let f_layer = CFn.from_ptr.[fn(CFn[fn(LayerProps, i32) -> LayerProps], LayerProps, i32) -> LayerProps](p_layer)
    let f_pair = CFn.from_ptr.[fn(CFn[fn(SmallPair, i32) -> SmallPair], SmallPair, i32) -> SmallPair](p_pair)
    let f_vk = CFn.from_ptr.[fn(CFn[fn(c_vk.VkLikeResult) -> c_vk.VkLikeResult], c_vk.VkLikeResult) -> c_vk.VkLikeResult](p_vk)
    let f_echo = CFn.from_ptr.[fn(c_vk.VkLikeResult) -> c_vk.VkLikeResult](p_echo)

    let r_mix = trust("call_mix_cb") { f_mix(CFn.from_fn(mix_cb), 4, 2.5, 0.75f32) }
    assert(r_mix == 10.75)

    var lp = LayerProps.{ ..zeroed }
    lp.name[0usize] = 'A'
    lp.name[1usize] = 'B'
    lp.flags = 5u32
    lp.code = -12
    let lp_out = trust("call_layer_cb") { f_layer(CFn.from_fn(layer_cb), lp, -8) }
    assert(lp_out.name[0usize] == 'B')
    assert(lp_out.name[1usize] == 'B')
    assert(lp_out.name[15usize] == 0x5Au8)
    assert(lp_out.flags == 15u32)
    assert(lp_out.code == -20)

    let sp_out = trust("call_pair_cb") { f_pair(CFn.from_fn(pair_cb), SmallPair.{ x: -5, y: 2.0f32 }, 12) }
    assert(sp_out.x == 7)
    assert(sp_out.y == 3.5f32)

    let neg1 = trust("echo_negative_vk -1") { f_echo(c_vk.VK_ERR_NOT_READY) }
    assert(neg1 == c_vk.VK_ERR_NOT_READY)
    let neg_ood = trust("call_vk_cb -1000001004") { f_vk(CFn.from_fn(vk_cb), c_vk.VK_ERR_OUT_OF_DATE) }
    assert(neg_ood == c_vk.VK_ERR_OUT_OF_DATE)

    dl.Library.close(inout lib) catch |e| {
        io.eprintln(dl.DlError.message(in e))
        return 7
    }
    io.println("CALLBACK_PARITY_OK")
    0
}
)STRIA";
    return out;
}
#endif

} // namespace DynLinkCAbiThreadConformanceDetail

TEST(DynLinkCAbiThreadConformanceTest, BootstrapSemaCAbiLayoutArraysAndCFnFromFn)
{
    using namespace DynLinkCAbiThreadConformanceDetail;

    // Positive: @repr(C) struct with [u8; 256] array field + @layout(std430) + @layout(std140) + CFn.from_fn.
    const auto pos = checkBootstrapSource(R"STRIA(
module main

@flat @repr(C)
struct LayerProps {
    name: [u8; 256],
    flags: u32,
}

@flat @layout(std430)
struct GpuItem {
    pos: [f32; 4],
    id: u32,
}

@flat @layout(std140)
struct UniformItem {
    vals: [f32; 4],
}

@extern("C", symbol = "dummy_layer")
fn ext_layer(p: LayerProps) -> LayerProps needs Ffi

fn cb_layer(p: LayerProps, g: GpuItem, u: UniformItem) -> i32 {
    i32.trunc(u32.from(p.name[0usize]) + g.id + u32.trunc(u.vals[0usize]))
}

fn cb_ffi(p: CPtr[i32]) -> i32 needs Ffi {
    CPtr.read(p)
}

fn cb_void(x: i32) {
    let _ = x
}

fn main() {
    let f1 = CFn.from_fn(cb_layer)
    let f2 = CFn.from_fn(cb_ffi)
    let f3 = CFn.from_fn(cb_void)
    assert(!CFn.is_null(f1))
    assert(!CFn.is_null(f2))
    assert(!CFn.is_null(f3))
}
)STRIA");
    EXPECT_TRUE(pos.ok) << pos.rendered;

    // Positive 2: @repr(C) struct with repeated [f32; 4], repeated nested @repr(C) struct, and repeated CPtr fields.
    const auto posRep = checkBootstrapSource(kRepeatedCAbiFieldsSrc);
    EXPECT_TRUE(posRep.ok) << posRep.rendered;

    // Negative 1: non-@repr(C) @flat struct rejected in CFn[...] and @extern("C").
    const auto badFlatCfn = checkBootstrapSource(R"STRIA(
module main
@flat
struct Reordered {
    a: u8,
    b: u64,
}
fn bad(cb: CFn[fn(Reordered) -> i32]) {}
fn main() {}
)STRIA");
    EXPECT_FALSE(badFlatCfn.ok);
    EXPECT_TRUE(hasDiagCode(badFlatCfn, "E_SEMA_EXTERN_INVALID")) << badFlatCfn.rendered;

    const auto badFlatExt = checkBootstrapSource(R"STRIA(
module main
@flat
struct Reordered {
    a: u8,
    b: u64,
}
@extern("C", symbol = "foo")
fn ext(r: Reordered) -> i32 needs Ffi
fn main() {}
)STRIA");
    EXPECT_FALSE(badFlatExt.ok);
    EXPECT_TRUE(hasDiagCode(badFlatExt, "E_SEMA_EXTERN_INVALID")) << badFlatExt.rendered;

    // Negative 2: bare array at top-level CFn parameter rejected (arrays only inside @repr(C) structs).
    const auto badTopArr = checkBootstrapSource(R"STRIA(
module main
fn bad(cb: CFn[fn([u8; 16]) -> i32]) {}
fn main() {}
)STRIA");
    EXPECT_FALSE(badTopArr.ok);
    EXPECT_TRUE(hasDiagCode(badTopArr, "E_SEMA_EXTERN_INVALID")) << badTopArr.rendered;

    // Negative 3: CFn.from_fn rejects lambda (capturing or non-capturing), failing fn, needs Alloc fn, generic fn,
    // inout param, extern fn.
    const std::vector<std::pair<std::string, std::string>> badFromFnCases = {
        {"capturing_lambda", "module main\nfn main() { let k = 1\nlet _ = CFn.from_fn(|x: i32| -> i32 { x + k }) }\n"},
        {"plain_lambda", "module main\nfn main() { let _ = CFn.from_fn(|x: i32| -> i32 { x }) }\n"},
        {"failing_fn",
         "module main\nenum E { Bad }\nfn f(x: i32) -> i32 fails E { x }\nfn main() { let _ = CFn.from_fn(f) }\n"},
        {"needs_alloc", "module main\nfn f(x: i32) -> i32 needs Alloc { x }\nfn main() { let _ = CFn.from_fn(f) }\n"},
        {"inout_param", "module main\nfn f(inout x: i32) -> i32 { x }\nfn main() { let _ = CFn.from_fn(f) }\n"},
        {"extern_fn",
         "module main\n@extern(\"C\", symbol = \"abs\")\nfn c_abs(x: i32) -> i32 needs Ffi\nfn main() { let _ = "
         "CFn.from_fn(c_abs) }\n"},
        {"generic_fn", "module main\nfn id[T](x: T) -> T { x }\nfn main() { let _ = CFn.from_fn(id) }\n"},
    };
    for (const auto& [name, src] : badFromFnCases) {
        const auto res = checkBootstrapSource(src);
        EXPECT_FALSE(res.ok) << "case " << name << " unexpectedly succeeded";
    }

    // Negative 4: CFn.from_fn respects ffi_modules quarantine.
    {
        const auto dir = makeUniqueTempDir("stria_dl_cabi_quar_");
        ASSERT_FALSE(dir.empty());
        TempDirGuard guard(dir);
        const std::string manifest = R"TOML(
[package]
name = "cb_quar"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["ffi_ok"]
)TOML";
        ASSERT_TRUE(writeTextFile(dir / "stria.toml", manifest));
        ASSERT_TRUE(writeTextFile(dir / "src" / "main.stria",
                                  "module main\nfn f(x: i32) -> i32 { x }\nfn main() { let _ = CFn.from_fn(f) }\n"));
        ASSERT_TRUE(writeTextFile(dir / "src" / "ffi_ok.stria", "module ffi_ok\npub fn ok() {}\n"));
        ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
        SourceManager sources;
        StringPool strings;
        AstPool ast;
        DiagSink diags;
        LoadOptions opts;
        opts.target = hostTargetInfo();
        Program prog;
        ASSERT_TRUE(loadProgram(dir / "stria.toml", sources, strings, ast, diags, prog, opts));
        (void)checkProgram(ast, prog, strings, diags);
        EXPECT_TRUE(diags.hasErrors());
        bool sawQuar = false;
        for (const auto& d : diags.diagnostics()) {
            if (d.code == "E_SEMA_FFI_QUARANTINE") {
                sawQuar = true;
            }
        }
        EXPECT_TRUE(sawQuar) << diags.renderHuman(sources);
    }

    // Negative 5: bootstrap build-native rejects dynamic-linking CLI flags on non-executable outputs.
    {
        const auto dir = makeUniqueTempDir("stria_dl_cabi_bs_dynflag_");
        ASSERT_FALSE(dir.empty());
        TempDirGuard guard(dir);
        const auto srcPath = dir / "hello.stria";
        const auto outPath = dir / "hello_out";
        ASSERT_TRUE(writeTextFile(srcPath, "module main\nfn main() {}\n"));
        ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        const std::vector<std::vector<std::string>> flagCases = {
            {"--emit-obj", "--link", "z"},
            {"--emit-staticlib", "--rpath", dir.string()},
            {"--target", "x86_64-windows-coff", "--dynamic-linker", "/lib64/ld-linux-x86-64.so.2"},
        };
        for (const auto& extra : flagCases) {
            std::vector<std::string> cmd = {STRIA_BOOTSTRAP_BIN_PATH, "build-native", srcPath.string(), "-o",
                                            outPath.string()};
            cmd.insert(cmd.end(), extra.begin(), extra.end());
            const auto res = runCommand(cmd);
            EXPECT_NE(res.exitCode, 0) << "flag " << extra[0] << " unexpectedly succeeded in bootstrap";
            EXPECT_NE(res.stderrText.find("E_TARGET_UNSUPPORTED"), std::string::npos) << res.stderrText;
            EXPECT_NE(res.stderrText.find("require an executable output target"), std::string::npos) << res.stderrText;
        }
    }
}

TEST(DynLinkCAbiThreadConformanceTest, BootstrapSevenTargetCheckErrnoAndThreadBuilder)
{
    using namespace DynLinkCAbiThreadConformanceDetail;
    for (const auto& triple : sevenTargetTriples()) {
        const auto parsed = parseTargetTriple(triple);
        ASSERT_TRUE(parsed.has_value()) << triple;
        const auto res = checkBootstrapSource(kSevenTargetErrnoThreadSrc, *parsed);
        EXPECT_TRUE(res.ok) << "target=" << triple << "\n" << res.rendered;
    }
}

TEST(DynLinkCAbiThreadConformanceTest, BootstrapC11QsortCallbackErrnoAndBuilderStackSize)
{
    using namespace DynLinkCAbiThreadConformanceDetail;
    const auto compilers = detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto dir = makeUniqueTempDir("stria_dl_cabi_bsc11_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    const std::string src = R"STRIA(
module main

import std/os/errno as errno
import std/sync/thread as thread

@flat
struct Frame16K {
    buf: [u8; 16384],
}

@extern("C", symbol = "calloc")
fn c_calloc(n: usize, sz: usize) -> CPtr[mut ()] needs Ffi

@extern("C", symbol = "free")
fn c_free(p: CPtr[mut ()]) needs Ffi

@extern("C", symbol = "qsort")
fn c_qsort(
    base: CPtr[mut ()],
    nmemb: usize,
    size: usize,
    compar: CFn[fn(CPtr[()], CPtr[()]) -> i32],
) needs Ffi

fn cmp_asc(a: CPtr[()], b: CPtr[()]) -> i32 needs Ffi {
    let va = CPtr.read(CPtr.cast.[i32](a))
    let vb = CPtr.read(CPtr.cast.[i32](b))
    if va < vb { return -1 }
    if va > vb { return 1 }
    0
}

fn deep_rec(n: i32, s: u8) -> u64 {
    var f = Frame16K.{ ..zeroed }
    f.buf[0usize] = s
    f.buf[16383usize] = s +% 2u8
    if n <= 0 {
        return u64.from(f.buf[0usize]) + u64.from(f.buf[16383usize])
    }
    deep_rec(n - 1, s +% 1u8) + u64.from(f.buf[0usize])
}

struct StackWorker {
    out: ArcBox[Atomic[u64]],
}

impl thread.Runnable for StackWorker {
    fn run(inout self: Self) {
        let sum = deep_rec(100, 5u8)
        let _ = ArcBox.with_ref(in self.out, |in a| {
            Atomic.store(a, sum, .release)
            sum
        })
    }
}

struct SmallStackWorker {
    out: ArcBox[Atomic[u64]],
}

impl thread.Runnable for SmallStackWorker {
    fn run(inout self: Self) {
        let _ = ArcBox.with_ref(in self.out, |in a| {
            Atomic.store(a, 789u64, .release)
            789u64
        })
    }
}

fn main() -> i32 needs Threads, Alloc {
    let init_data = [9, -3, 15, 0, -20, 4]
    let cmp = CFn.from_fn(cmp_asc)
    trust("qsort") {
        let raw = c_calloc(6usize, size_of.[i32]())
        let ip = CPtr.cast_mut.[i32](raw)
        for i in 0usize..6usize {
            CPtr.write(CPtr.add(ip, i), init_data[i])
        }
        c_qsort(raw, 6usize, size_of.[i32](), cmp)
        assert(CPtr.read(CPtr.add(ip, 0usize)) == -20)
        assert(CPtr.read(CPtr.add(ip, 1usize)) == -3)
        assert(CPtr.read(CPtr.add(ip, 2usize)) == 0)
        assert(CPtr.read(CPtr.add(ip, 3usize)) == 4)
        assert(CPtr.read(CPtr.add(ip, 4usize)) == 9)
        assert(CPtr.read(CPtr.add(ip, 5usize)) == 15)
        c_free(raw)
    }

    trust("errno") {
        errno.set_errno(errno.ENOENT)
        assert(errno.get_errno() == errno.ENOENT)
        errno.set_errno(0)
        assert(errno.get_errno() == 0)
    }

    let want = deep_rec(100, 5u8)
    let slot = ArcBox.[Atomic[u64]].new(Atomic.[u64].new(0u64))
    let b = thread.Builder.stack_size(thread.Builder.new(), 4194304usize)
    let h = thread.Builder.spawn.[StackWorker](move b, StackWorker.{ out: ArcBox.clone(in slot) }) catch |e| {
        match e {
            _ => {
                io.eprintln("spawn failed")
                return 1
            }
        }
    }
    JoinHandle.join(move h)
    let got = ArcBox.with_ref(in slot, |in a| Atomic.load(a, .acquire))
    assert(got == want)

    let unaligned_slot = ArcBox.[Atomic[u64]].new(Atomic.[u64].new(0u64))
    let b2 = thread.Builder.stack_size(thread.Builder.new(), 100000usize)
    let h2 = thread.Builder.spawn.[SmallStackWorker](move b2, SmallStackWorker.{ out: ArcBox.clone(in unaligned_slot) }) catch |e| {
        match e {
            _ => {
                io.eprintln("unaligned spawn failed")
                return 2
            }
        }
    }
    JoinHandle.join(move h2)
    assert(ArcBox.with_ref(in unaligned_slot, |in a| Atomic.load(a, .acquire)) == 789u64)
    io.println("BS_C11_CONFORMANCE_OK")
    0
}
)STRIA";

    const auto srcPath = dir / "bs.stria";
    const auto cPath = dir / "bs.c";
    ASSERT_TRUE(writeTextFile(srcPath, src));
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDir.string());
        const auto emit = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emit.exitCode, 0) << emit.stderrText;
        EXPECT_TRUE(emit.stderrText.empty()) << emit.stderrText;
    }
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto& cc = compilers[ci];
        const auto binPath = dir / ("bs_" + sanitizeCompilerTag(cc, ci));
        std::vector<std::string> ccArgs = {cc,        "-std=c11",     "-O2", "-Wall",          "-Wextra", "-Wpedantic",
                                           "-Werror", cPath.string(), "-o",  binPath.string(), "-lm"};
#if !defined(_WIN32)
        ccArgs.push_back("-pthread");
#endif
        const auto ccRes = runCommand(ccArgs);
        ASSERT_EQ(ccRes.exitCode, 0) << cc << " failed:\n" << ccRes.stderrText;
        const auto runRes = runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "BS_C11_CONFORMANCE_OK\n");
    }
}

#if defined(__linux__) && defined(__x86_64__)

TEST(DynLinkCAbiThreadConformanceTest, MultithreadedDynamicElf64PthreadAndPoolTlsSafety)
{
    using namespace DynLinkCAbiThreadConformanceDetail;
    const auto compilers = detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_dl_cabi_mt_dyn_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    const std::string src = R"STRIA(
module main

import std/os/dl as dl
import std/os/errno as errno

@extern("C", symbol = "calloc")
fn c_calloc(n: usize, sz: usize) -> CPtr[mut u8] needs Ffi

@extern("C", symbol = "free")
fn c_free(p: CPtr[mut u8]) needs Ffi

@extern("C", symbol = "sin", link = "m")
fn c_sin(x: f64) -> f64 needs Ffi

@extern("C", symbol = "snprintf", variadic_after = 3)
fn c_snprintf_i(buf: CPtr[mut u8], n: usize, fmt: CStr, iv: i32) -> i32 needs Ffi

fn exercise_glibc_tls(worker_id: i32) -> i64 needs Alloc {
    var acc: i64 = 0i64
    let buf = trust("calloc fmt buf") { c_calloc(1usize, 64usize) }
    for iter in 0..32 {
        let code = 100 + worker_id * 10 + (iter % 7)
        trust("glibc errno + snprintf + sin") {
            errno.set_errno(code)
            let n = c_snprintf_i(buf, 64usize, "w=%d", worker_id)
            assert(n >= 3)
            let s = c_sin(0.0)
            assert(s == 0.0)
            let after = errno.get_errno()
            assert(after == code)
        }
        // Concurrently invoke glibc dlopen/dlsym/dlclose across threads.
        var lib = dl.Library.open_with_flags("libm.so.6", dl.RTLD_NOW) catch |e| {
            io.eprintln(dl.DlError.message(in e))
            assert(false)
            return -1i64
        }
        let sym = dl.Library.symbol(in lib, "cos") catch |e| {
            io.eprintln(dl.DlError.message(in e))
            dl.Library.close(inout lib) catch |ce| { io.eprintln(dl.DlError.message(in ce)) }
            assert(false)
            return -1i64
        }
        let f_cos = CFn.from_ptr.[fn(f64) -> f64](sym)
        let c0 = trust("call dlsym cos") { f_cos(0.0) }
        assert(c0 == 1.0)
        dl.Library.close(inout lib) catch |e| {
            io.eprintln(dl.DlError.message(in e))
            assert(false)
            return -1i64
        }
        acc = acc + i64.from(worker_id) + 1i64
    }
    trust("free fmt buf") { c_free(buf) }
    acc
}

fn main() -> i32 needs Threads, Tasks, Alloc {
    let thread_sum = ArcBox.[Atomic[i64]].new(Atomic.[i64].new(0i64))
    let pool_sum = ArcBox.[Atomic[i64]].new(Atomic.[i64].new(0i64))

    // 1. Spawn 8 dedicated threads via Thread.spawn (routed to glibc pthread_create).
    var handles = Vec.[JoinHandle[i64]].new()
    for tid in 0..8 {
        let w = tid
        let s_clone = ArcBox.clone(in thread_sum)
        let h = Thread.spawn(own || -> i64 needs Alloc {
            let r = exercise_glibc_tls(w)
            let _ = ArcBox.with_ref(in s_clone, |in a| {
                let _ = Atomic.fetch_add(a, r, .acq_rel)
                0i64
            })
            r
        })
        Vec.push(inout handles, move h)
    }

    // 2. Simultaneously dispatch 8 Scope.spawn tasks on the persistent work-stealing pool
    //    (whose persistent workers are also spawned via glibc pthread_create in dynamic ELF64).
    scope |sc| {
        for pid in 0..8 {
            let w = pid + 10
            let _ = Scope.spawn(inout sc, par || needs Alloc {
                let r = exercise_glibc_tls(w)
                let _ = ArcBox.with_ref(in pool_sum, |in a| {
                    let _ = Atomic.fetch_add(a, r, .acq_rel)
                    0i64
                })
            })
        }
    }

    var join_total: i64 = 0i64
    loop {
        if Vec.len(handles) == 0usize { break }
        let h = Vec.pop(inout handles)
        match move h {
            .Some(jh) => { join_total = join_total + JoinHandle.join(move jh) }
            .None => {}
        }
    }

    // Expected thread sum: sum_{w=0..7} 32*(w+1) = 32 * 36 = 1152.
    // Expected pool sum:   sum_{w=10..17} 32*(w+1) = 32 * 116 = 3712.
    let got_th = ArcBox.with_ref(in thread_sum, |in a| Atomic.load(a, .acquire))
    let got_pool = ArcBox.with_ref(in pool_sum, |in a| Atomic.load(a, .acquire))
    assert(join_total == 1152i64)
    assert(got_th == 1152i64)
    assert(got_pool == 3712i64)
    io.println("MT_DYN_ELF_TLS_OK")
    0
}
)STRIA";

    const auto srcPath = dir / "mt_dyn.stria";
    const auto exePath = dir / "mt_dyn_exe";
    ASSERT_TRUE(writeTextFile(srcPath, src));

    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto buildRes =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", exePath.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }

    if (hasExecutableInPath("readelf")) {
        const auto re = runCommand({"readelf", "--dyn-syms", exePath.string()});
        ASSERT_EQ(re.exitCode, 0) << re.stderrText;
        EXPECT_NE(re.stdoutText.find("pthread_create"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("pthread_join"), std::string::npos) << re.stdoutText;
    }

    const auto runRes = runCommand({exePath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "MT_DYN_ELF_TLS_OK\n");
}

TEST(DynLinkCAbiThreadConformanceTest, CFnFromFnQsortAndCustomSoParity)
{
    using namespace DynLinkCAbiThreadConformanceDetail;
    const auto compilers = detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_dl_cabi_cb_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    const auto libCPath = dir / "cb_probe.c";
    const auto soPath = dir / "libstria_cb_probe.so";
    ASSERT_TRUE(writeTextFile(libCPath, kCallbackProbeLibraryC));
    const auto soBuild = runCommand({compilers.front(), "-std=c11", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra",
                                     "-Wpedantic", "-Werror", libCPath.string(), "-o", soPath.string()});
    ASSERT_EQ(soBuild.exitCode, 0) << soBuild.stderrText;

    const auto projDir = dir / "proj";
    const std::string vkHeader = R"C(
#pragma once
typedef enum VkLikeResult {
    VK_OK = 0,
    VK_ERR_NOT_READY = -1,
    VK_ERR_OUT_OF_DATE = -1000001004
} VkLikeResult;
)C";
    const std::string manifest = R"TOML(
[package]
name = "cb_parity"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "vk_like.h"
include_dirs = ["third_party"]
)TOML";
    ASSERT_TRUE(writeTextFile(projDir / "stria.toml", manifest));
    ASSERT_TRUE(writeTextFile(projDir / "third_party" / "vk_like.h", vkHeader));

    std::string clientSrc = "module main\n\ncimport \"vk_like.h\" as c_vk\n";
    const std::string body = makeCallbackClientProgram(soPath.string());
    // Strip leading "module main" from body so cimport sits cleanly at the top.
    const auto posMod = body.find("module main");
    ASSERT_NE(posMod, std::string::npos);
    clientSrc += body.substr(posMod + std::string("module main").size());
    ASSERT_TRUE(writeTextFile(projDir / "src" / "main.stria", clientSrc));

    const auto incFlag = "-I" + (projDir / "third_party").string();

    // 1. Bootstrap C11
    const auto bsCPath = dir / "cb_bs.c";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        const auto emitBs =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", (projDir / "stria.toml").string(), "-o", bsCPath.string()});
        ASSERT_EQ(emitBs.exitCode, 0) << emitBs.stderrText;
        EXPECT_TRUE(emitBs.stderrText.empty()) << emitBs.stderrText;
    }
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto& cc = compilers[ci];
        const auto binPath = dir / ("cb_bs_" + sanitizeCompilerTag(cc, ci));
        const auto ccRes = runCommand({cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror", incFlag,
                                       bsCPath.string(), "-o", binPath.string(), "-lm", "-ldl"});
        ASSERT_EQ(ccRes.exitCode, 0) << cc << " failed:\n" << ccRes.stderrText;
        const auto runRes = runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "CALLBACK_PARITY_OK\n");
    }

    // 2. Self-hosted C11
    const auto shCPath = dir / "cb_sh.c";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        const auto emitSh = runCommand(
            {selfHost->native.string(), "emit-c", (projDir / "stria.toml").string(), "-o", shCPath.string()});
        ASSERT_EQ(emitSh.exitCode, 0) << emitSh.stderrText;
        EXPECT_TRUE(emitSh.stderrText.empty()) << emitSh.stderrText;
    }
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto& cc = compilers[ci];
        const auto binPath = dir / ("cb_sh_" + sanitizeCompilerTag(cc, ci));
        const auto ccRes = runCommand({cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror", incFlag,
                                       shCPath.string(), "-o", binPath.string(), "-lm", "-ldl"});
        ASSERT_EQ(ccRes.exitCode, 0) << cc << " failed:\n" << ccRes.stderrText;
        const auto runRes = runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "CALLBACK_PARITY_OK\n");
    }

    // 3. Self-hosted native x86-64 ELF64 (PATH="")
    const auto natBinPath = dir / "cb_native";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto buildNat = runCommand(
            {selfHost->native.string(), "build-native", (projDir / "stria.toml").string(), "-o", natBinPath.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    const auto runNat = runCommand({natBinPath.string()});
    ASSERT_EQ(runNat.exitCode, 0) << "stdout:\n" << runNat.stdoutText << "\nstderr:\n" << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_EQ(runNat.stdoutText, "CALLBACK_PARITY_OK\n");
}

TEST(DynLinkCAbiThreadConformanceTest, DynamicElf64FullRelroWxRunpathInterpAndRealSoname)
{
    using namespace DynLinkCAbiThreadConformanceDetail;
    const auto compilers = detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_dl_cabi_relro_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    const auto emptyDir = dir / "empty_libs";
    const auto libDir = dir / "custom_libs";
    std::error_code ec;
    std::filesystem::create_directories(emptyDir, ec);
    ASSERT_FALSE(ec);
    std::filesystem::create_directories(libDir, ec);
    ASSERT_FALSE(ec);

    const auto sonameC = dir / "soname_lib.c";
    ASSERT_TRUE(writeTextFile(sonameC, "int stria_soname_magic(int x) { return x * 3 + 7; }\n"));
    const auto soReal = libDir / "libstria_soname_test.so.42";
    const auto soLink = libDir / "libstria_soname_test.so";
    const auto soRes = runCommand({compilers.front(), "-std=c11", "-shared", "-fPIC", "-O2",
                                   "-Wl,-soname,libstria_soname_test.so.42", sonameC.string(), "-o", soReal.string()});
    ASSERT_EQ(soRes.exitCode, 0) << soRes.stderrText;
    std::filesystem::create_symlink("libstria_soname_test.so.42", soLink, ec);
    ASSERT_FALSE(ec);

    const std::string src = R"STRIA(
module main

@extern("C", symbol = "stria_soname_magic")
fn c_magic(x: i32) -> i32 needs Ffi

fn main() -> i32 {
    let v = trust("call custom soname lib") { c_magic(11) }
    assert(v == 40)
    io.println("RELRO_RUNPATH_SONAME_OK")
    0
}
)STRIA";
    const auto srcPath = dir / "relro.stria";
    const auto exePath = dir / "relro_exe";
    ASSERT_TRUE(writeTextFile(srcPath, src));

    // Build with colon-separated --rpath, --link stria_soname_test, and --link z (probing host DT_SONAME libz.so.1).
    const std::string colonRpath = emptyDir.string() + ":" + libDir.string();
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto buildRes =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", exePath.string(), "--rpath",
                        colonRpath, "--link", "stria_soname_test", "--link", "z"});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }

    if (hasExecutableInPath("readelf")) {
        const auto re = runCommand({"readelf", "-W", "-l", "-d", exePath.string()});
        ASSERT_EQ(re.exitCode, 0) << re.stderrText;
        EXPECT_NE(re.stdoutText.find("GNU_RELRO"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("BIND_NOW"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("RUNPATH"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find(colonRpath), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("libstria_soname_test.so.42"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("libz.so.1"), std::string::npos) << re.stdoutText;

        // Verify strict W^X on LOAD segments only: at least one R, one R E, one RW, and zero W+E.
        bool hasRoLoad = false;
        bool hasRxLoad = false;
        bool hasRwLoad = false;
        bool hasWxLoad = false;
        std::istringstream iss(re.stdoutText);
        std::string line;
        while (std::getline(iss, line)) {
            const auto first = line.find_first_not_of(" \t");
            if (first == std::string::npos || line.compare(first, 4, "LOAD") != 0) {
                continue;
            }
            std::istringstream lss(line.substr(first));
            std::vector<std::string> toks;
            std::string tok;
            while (lss >> tok) {
                toks.push_back(tok);
            }
            // readelf -W -l LOAD format: LOAD Offset VirtAddr PhysAddr FileSiz MemSiz Flg... Align
            if (toks.size() < 8) {
                continue;
            }
            std::string flags;
            for (size_t ti = 6; ti + 1 < toks.size(); ++ti) {
                if (!flags.empty()) {
                    flags.push_back(' ');
                }
                flags += toks[ti];
            }
            if (flags == "R") {
                hasRoLoad = true;
            } else if (flags == "R E") {
                hasRxLoad = true;
            } else if (flags == "RW") {
                hasRwLoad = true;
            }
            if (flags.find('W') != std::string::npos && flags.find('E') != std::string::npos) {
                hasWxLoad = true;
            }
        }
        EXPECT_TRUE(hasRoLoad) << re.stdoutText;
        EXPECT_TRUE(hasRxLoad) << re.stdoutText;
        EXPECT_TRUE(hasRwLoad) << re.stdoutText;
        EXPECT_FALSE(hasWxLoad) << re.stdoutText;
    }

    // Run without LD_LIBRARY_PATH to prove DT_RUNPATH and DT_SONAME resolution work live under ld-linux.
    {
        const auto runRes = runCommand({exePath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "RELRO_RUNPATH_SONAME_OK\n");
    }

    // Verify --link with a direct versioned .so path resolves its DT_SONAME instead of embedding the full path.
    const auto directPathExe = dir / "direct_path_exe";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto buildDirect =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", directPathExe.string(),
                        "--rpath", libDir.string(), "--link", soReal.string()});
        ASSERT_EQ(buildDirect.exitCode, 0) << buildDirect.stderrText;
        EXPECT_TRUE(buildDirect.stderrText.empty()) << buildDirect.stderrText;
    }
    if (hasExecutableInPath("readelf")) {
        const auto re = runCommand({"readelf", "-W", "-d", directPathExe.string()});
        ASSERT_EQ(re.exitCode, 0) << re.stderrText;
        EXPECT_NE(re.stdoutText.find("Shared library: [libstria_soname_test.so.42]"), std::string::npos)
            << re.stdoutText;
        EXPECT_EQ(re.stdoutText.find("Shared library: [" + soReal.string() + "]"), std::string::npos) << re.stdoutText;
    }
    {
        const auto runDirect = runCommand({directPathExe.string()});
        ASSERT_EQ(runDirect.exitCode, 0) << runDirect.stderrText;
        EXPECT_TRUE(runDirect.stderrText.empty()) << runDirect.stderrText;
        EXPECT_EQ(runDirect.stdoutText, "RELRO_RUNPATH_SONAME_OK\n");
    }

    // Verify manifest [[c_headers]] link_libs propagation to native ELF64 DT_NEEDED.
    const auto mfDir = dir / "mf_proj";
    ASSERT_TRUE(writeTextFile(mfDir / "third_party" / "magic.h", "int stria_soname_magic(int x);\n"));
    ASSERT_TRUE(writeTextFile(mfDir / "stria.toml", R"TOML(
[package]
name = "mf_link"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "magic.h"
include_dirs = ["third_party"]
link_libs = ["stria_soname_test"]
)TOML"));
    ASSERT_TRUE(writeTextFile(mfDir / "src" / "main.stria", R"STRIA(
module main
cimport "magic.h" as cm
fn main() -> i32 {
    let v = trust("manifest link_libs") { cm.stria_soname_magic(10) }
    assert(v == 37)
    io.println("MANIFEST_LINK_OK")
    0
}
)STRIA"));
    const auto mfExe = dir / "mf_exe";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto buildMf = runCommand({selfHost->native.string(), "build-native", (mfDir / "stria.toml").string(),
                                         "-o", mfExe.string(), "--rpath", libDir.string()});
        ASSERT_EQ(buildMf.exitCode, 0) << buildMf.stderrText;
        EXPECT_TRUE(buildMf.stderrText.empty()) << buildMf.stderrText;
    }
    const auto runMf = runCommand({mfExe.string()});
    ASSERT_EQ(runMf.exitCode, 0) << runMf.stderrText;
    EXPECT_TRUE(runMf.stderrText.empty()) << runMf.stderrText;
    EXPECT_EQ(runMf.stdoutText, "MANIFEST_LINK_OK\n");

    // Verify --dynamic-linker overrides PT_INTERP cleanly.
    const auto interpExe = dir / "interp_exe";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto buildInterp = runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o",
                                             interpExe.string(), "--dynamic-linker", "/custom/nix/ld-linux-x86-64.so.2",
                                             "--rpath", libDir.string(), "--link", "stria_soname_test"});
        ASSERT_EQ(buildInterp.exitCode, 0) << buildInterp.stderrText;
        EXPECT_TRUE(buildInterp.stderrText.empty()) << buildInterp.stderrText;
    }
    if (hasExecutableInPath("readelf")) {
        const auto re = runCommand({"readelf", "-l", interpExe.string()});
        ASSERT_EQ(re.exitCode, 0) << re.stderrText;
        EXPECT_NE(re.stdoutText.find("/custom/nix/ld-linux-x86-64.so.2"), std::string::npos) << re.stdoutText;
    }
}

TEST(DynLinkCAbiThreadConformanceTest, BuilderStackSize4MiBDeepRecursionParity)
{
    using namespace DynLinkCAbiThreadConformanceDetail;
    const auto compilers = detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_dl_cabi_stack4m_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    const auto staticSrc = dir / "deep_static.stria";
    const auto dynSrc = dir / "deep_dyn.stria";
    ASSERT_TRUE(writeTextFile(staticSrc, kDeepStackSrc));
    ASSERT_TRUE(writeTextFile(dynSrc, kDeepStackDynamicSrc));

    // 1. Self-hosted C11 (-pthread)
    const auto shC = dir / "deep_sh.c";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        const auto emitSh = runCommand({selfHost->native.string(), "emit-c", staticSrc.string(), "-o", shC.string()});
        ASSERT_EQ(emitSh.exitCode, 0) << emitSh.stderrText;
        EXPECT_TRUE(emitSh.stderrText.empty()) << emitSh.stderrText;
    }
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto& cc = compilers[ci];
        const auto bin = dir / ("deep_sh_" + sanitizeCompilerTag(cc, ci));
        const auto ccRes = runCommand({cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror", shC.string(),
                                       "-o", bin.string(), "-lm", "-pthread"});
        ASSERT_EQ(ccRes.exitCode, 0) << cc << " failed:\n" << ccRes.stderrText;
        const auto runRes = runCommand({bin.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "DEEP_STACK_OK\n");
    }

    // 2. Static zero-libc native ELF64 (PATH="")
    const auto natStatic = dir / "deep_nat_static";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto b =
            runCommand({selfHost->native.string(), "build-native", staticSrc.string(), "-o", natStatic.string()});
        ASSERT_EQ(b.exitCode, 0) << b.stderrText;
        EXPECT_TRUE(b.stderrText.empty()) << b.stderrText;
    }
    if (hasExecutableInPath("readelf")) {
        const auto re = runCommand({"readelf", "-l", natStatic.string()});
        ASSERT_EQ(re.exitCode, 0) << re.stderrText;
        EXPECT_EQ(re.stdoutText.find("INTERP"), std::string::npos) << re.stdoutText;
    }
    {
        const auto runRes = runCommand({natStatic.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "DEEP_STACK_OK\n");
    }

    // 3. Dynamic native ELF64 (PATH="", pthread_attr_setstacksize)
    const auto natDyn = dir / "deep_nat_dyn";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto b = runCommand({selfHost->native.string(), "build-native", dynSrc.string(), "-o", natDyn.string()});
        ASSERT_EQ(b.exitCode, 0) << b.stderrText;
        EXPECT_TRUE(b.stderrText.empty()) << b.stderrText;
    }
    if (hasExecutableInPath("readelf")) {
        const auto re = runCommand({"readelf", "-W", "-l", "--dyn-syms", natDyn.string()});
        ASSERT_EQ(re.exitCode, 0) << re.stderrText;
        EXPECT_NE(re.stdoutText.find("INTERP"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("pthread_attr_setstacksize"), std::string::npos) << re.stdoutText;
    }
    {
        const auto runRes = runCommand({natDyn.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "DEEP_STACK_DYN_OK\n");
    }
}

TEST(DynLinkCAbiThreadConformanceTest, SelfHostNegativeSemaAndSevenTargetErrnoThreadMatrix)
{
    using namespace DynLinkCAbiThreadConformanceDetail;
    const auto compilers = detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_dl_cabi_shneg_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    struct NegCase
    {
        const char* name;
        const char* src;
        const char* code;
    };
    const std::vector<NegCase> cases = {
        {"flat_no_repr_cfn",
         "module main\n@flat\nstruct S { a: u8, b: u64 }\nfn f(cb: CFn[fn(S) -> i32]) {}\nfn main() {}\n",
         "E_SEMA_EXTERN_INVALID"},
        {"flat_no_repr_extern",
         "module main\n@flat\nstruct S { a: u8, b: u64 }\n@extern(\"C\", symbol = \"x\")\nfn ext(s: S) -> i32 needs "
         "Ffi\nfn main() {}\n",
         "E_SEMA_EXTERN_INVALID"},
        {"top_level_array_cfn", "module main\nfn f(cb: CFn[fn([u8; 8]) -> i32]) {}\nfn main() {}\n",
         "E_SEMA_EXTERN_INVALID"},
        {"from_fn_lambda", "module main\nfn main() { let k = 2\nlet _ = CFn.from_fn(|x: i32| -> i32 { x + k }) }\n",
         "E_SEMA_EXTERN_INVALID"},
        {"from_fn_fails",
         "module main\nenum E { X }\nfn f(x: i32) -> i32 fails E { x }\nfn main() { let _ = CFn.from_fn(f) }\n",
         "E_SEMA_EXTERN_INVALID"},
        {"from_fn_needs_alloc",
         "module main\nfn f(x: i32) -> i32 needs Alloc { x }\nfn main() { let _ = CFn.from_fn(f) }\n",
         "E_SEMA_EXTERN_INVALID"},
        {"from_fn_generic", "module main\nfn id[T](x: T) -> T { x }\nfn main() { let _ = CFn.from_fn(id) }\n",
         "E_SEMA_"},
    };
    for (const auto& c : cases) {
        const auto p = dir / (std::string(c.name) + ".stria");
        ASSERT_TRUE(writeTextFile(p, c.src));
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        const auto res = runCommand({selfHost->native.string(), "check", p.string()});
        EXPECT_NE(res.exitCode, 0) << "case " << c.name << " unexpectedly passed";
        EXPECT_NE(res.stderrText.find(c.code), std::string::npos) << "case " << c.name << ":\n" << res.stderrText;
    }

    // Positive parity check: repeated non-primitive C-ABI fields under self-hosted compiler.
    {
        const auto repPath = dir / "repeated_cabi.stria";
        ASSERT_TRUE(writeTextFile(repPath, kRepeatedCAbiFieldsSrc));
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        const auto chk = runCommand({selfHost->native.string(), "check", repPath.string()});
        EXPECT_EQ(chk.exitCode, 0) << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;
    }

    // Negative CLI check: self-hosted build-native rejects dynamic-link flags for --emit-obj, --emit-staticlib, and
    // non-executable targets.
    {
        const auto trivialPath = dir / "trivial.stria";
        const auto outPath = dir / "trivial_out";
        ASSERT_TRUE(writeTextFile(trivialPath, "module main\nfn main() {}\n"));
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        const std::vector<std::vector<std::string>> badCmds = {
            {selfHost->native.string(), "build-native", trivialPath.string(), "-o", outPath.string(), "--emit-obj",
             "--link", "z"},
            {selfHost->native.string(), "build-native", trivialPath.string(), "-o", outPath.string(),
             "--emit-staticlib", "--link", "z"},
            {selfHost->native.string(), "build-native", trivialPath.string(), "-o", outPath.string(), "--target",
             "x86_64-windows-coff", "--rpath", dir.string()},
        };
        for (const auto& cmd : badCmds) {
            const auto res = runCommand(cmd);
            EXPECT_NE(res.exitCode, 0) << "unexpectedly accepted unsupported dynamic-link flag combination";
            EXPECT_NE(res.stderrText.find("require an executable output target"), std::string::npos) << res.stderrText;
        }
    }

    // 7-target check matrix on std/os/errno + std/sync/thread under self-hosted compiler.
    const auto matrixPath = dir / "matrix.stria";
    ASSERT_TRUE(writeTextFile(matrixPath, kSevenTargetErrnoThreadSrc));
    for (const auto& triple : sevenTargetTriples()) {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        const auto chk = runCommand({selfHost->native.string(), "check", "--target", triple, matrixPath.string()});
        EXPECT_EQ(chk.exitCode, 0) << "target=" << triple << "\n" << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << "target=" << triple << "\n" << chk.stderrText;
    }
}

#endif // defined(__linux__) && defined(__x86_64__)
