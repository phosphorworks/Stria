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
#include <string>
#include <string_view>
#include <vector>

namespace NativeDynLinkCAbiDetail {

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
    const auto dir = makeUniqueTempDir("stria_cfn_bs_");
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

static CheckOutcome checkBootstrapQuarantine(std::string_view mainSrc, std::string_view ffiSrc)
{
    CheckOutcome out;
    const auto dir = makeUniqueTempDir("stria_cfn_quar_");
    if (dir.empty()) {
        out.rendered = "failed to create temp dir";
        return out;
    }
    TempDirGuard guard(dir);
    const std::string manifest = R"TOML(
[package]
name = "cfn_quar"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["ffi_ok"]
)TOML";
    if (!writeTextFile(dir / "stria.toml", manifest) || !writeTextFile(dir / "src" / "main.stria", mainSrc)
        || !writeTextFile(dir / "src" / "ffi_ok.stria", ffiSrc)) {
        out.rendered = "failed to write quarantine fixture";
        return out;
    }
    ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    SourceManager sources;
    StringPool strings;
    AstPool ast;
    DiagSink diags;
    LoadOptions opts;
    opts.target = hostTargetInfo();
    Program prog;
    if (loadProgram(dir / "stria.toml", sources, strings, ast, diags, prog, opts) && !diags.hasErrors()) {
        (void)checkProgram(ast, prog, strings, diags);
    }
    out.ok = !diags.hasErrors();
    out.rendered = diags.renderHuman(sources);
    for (const auto& d : diags.diagnostics()) {
        out.codes.push_back(d.code);
    }
    return out;
}

static CheckOutcome checkBootstrapOpaqueStruct(std::string_view mainSrc)
{
    CheckOutcome out;
    const auto dir = makeUniqueTempDir("stria_cfn_opaque_");
    if (dir.empty()) {
        out.rendered = "failed to create temp dir";
        return out;
    }
    TempDirGuard guard(dir);
    const std::string header = "#pragma once\ntypedef struct OpaqueC OpaqueC;\n";
    const std::string manifest = R"TOML(
[package]
name = "cfn_opaque"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "opaque.h"
include_dirs = ["third_party"]
)TOML";
    if (!writeTextFile(dir / "stria.toml", manifest) || !writeTextFile(dir / "third_party" / "opaque.h", header)
        || !writeTextFile(dir / "src" / "main.stria", mainSrc)) {
        out.rendered = "failed to write opaque fixture";
        return out;
    }
    ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    SourceManager sources;
    StringPool strings;
    AstPool ast;
    DiagSink diags;
    LoadOptions opts;
    opts.target = hostTargetInfo();
    Program prog;
    if (loadProgram(dir / "stria.toml", sources, strings, ast, diags, prog, opts) && !diags.hasErrors()) {
        (void)checkProgram(ast, prog, strings, diags);
    }
    out.ok = !diags.hasErrors();
    out.rendered = diags.renderHuman(sources);
    for (const auto& d : diags.diagnostics()) {
        out.codes.push_back(d.code);
    }
    return out;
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

static const char* kSevenTargetCFnProgram = R"STRIA(
module main

import std/os/dl as dl

@flat
struct Dispatch {
    get_proc: CFn[fn(CStr) -> CPtr[mut ()]],
    compute: CFn[fn(i32, f64) -> f64],
    notify: CFn[fn(i32)],
}

fn check_traits[T: Plain + ZeroValid + Send + Share](x: T) -> T {
    x
}

fn main() -> i32 {
    var d = Dispatch.{ ..zeroed }
    let n = CFn.null.[fn(i32, f64) -> f64]()
    assert(CFn.is_null(d.compute))
    assert(d.compute == n)
    assert(CFn.addr(d.compute) == 0u64)
    let p = CFn.to_ptr(d.compute)
    assert(CPtr.is_null(p))
    let back = CFn.from_ptr.[fn(i32, f64) -> f64](p)
    assert(back == n)
    let from_a = CFn.from_addr.[fn(i32, f64) -> f64](0u64)
    assert(from_a == n)
    let d2 = check_traits(d)
    assert(CFn.is_null(d2.notify))
    let lib = dl.Library.empty()
    assert(!dl.Library.is_open(in lib))
    dl.Library.drop(move lib)
    0
}
)STRIA";

#if defined(__linux__) && defined(__x86_64__)

static const char* kDispatchLibraryC = R"C(
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    int32_t a;
    int32_t b;
} PairI32;

typedef struct {
    float x;
    float y;
} Vec2f;

typedef struct {
    int32_t a;
    float b;
    double c;
} Mixed16;

typedef struct {
    float a;
    float b;
    float c;
    float d;
} Vec4f;

typedef struct {
    int64_t a;
    int64_t b;
    double c;
    double d;
} Big32;

typedef struct {
    uint8_t _empty;
} EmptyTag;

typedef struct {
    EmptyTag tag;
    float v;
} WithEmpty;

__extension__ typedef __int128 test_i128;
__extension__ typedef unsigned __int128 test_u128;

int64_t test_sum8_i64(int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t a7)
{
    return a0 * 1 + a1 * 2 + a2 * 3 + a3 * 4 + a4 * 5 + a5 * 6 + a6 * 7 + a7 * 8;
}

double test_sum10_f64(double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8,
                      double d9)
{
    return d0 + d1 * 2.0 + d2 * 3.0 + d3 * 4.0 + d4 * 5.0 + d5 * 6.0 + d6 * 7.0 + d7 * 8.0 + d8 * 9.0 + d9 * 10.0;
}

float test_sum10_f32(float f0, float f1, float f2, float f3, float f4, float f5, float f6, float f7, float f8, float f9)
{
    return f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + f8 + f9;
}

bool test_mixed_out(int32_t a, double x, int64_t b, float y, uint64_t* out_u, double* out_d)
{
    if (!out_u || !out_d) {
        return false;
    }
    *out_u = (uint64_t)((int64_t)a * 100 + b);
    *out_d = x + (double)y * 2.0;
    return (a > 0) && (b > 0);
}

PairI32 test_pair_i32(PairI32 p, int32_t delta)
{
    PairI32 r;
    r.a = p.a + delta;
    r.b = p.b - delta;
    return r;
}

Vec2f test_vec2f(Vec2f v, float scale)
{
    Vec2f r;
    r.x = v.x * scale;
    r.y = v.y * scale;
    return r;
}

Mixed16 test_mixed16(Mixed16 m, int32_t k)
{
    Mixed16 r;
    r.a = m.a + k;
    r.b = m.b + (float)k;
    r.c = m.c * 2.0 + (double)k;
    return r;
}

Vec4f test_vec4f(Vec4f v, float add)
{
    Vec4f r;
    r.a = v.a + add;
    r.b = v.b + add * 2.0f;
    r.c = v.c + add * 3.0f;
    r.d = v.d + add * 4.0f;
    return r;
}

Big32 test_big32(Big32 v, int64_t scale, double bias)
{
    Big32 r;
    r.a = v.a * scale;
    r.b = v.b * scale + 1;
    r.c = v.c + bias;
    r.d = v.d * (double)scale + bias;
    return r;
}

void test_void_bump(int32_t* counter, int32_t delta)
{
    if (counter) {
        *counter += delta;
    }
}

test_i128 test_add_i128(test_i128 a, test_i128 b)
{
    return a + b;
}

test_u128 test_xor_u128(test_u128 a, test_u128 b, uint64_t tag)
{
    return (a ^ b) + (test_u128)tag;
}

int32_t test_empty_before_i32(EmptyTag e, int32_t x, float y)
{
    (void)e;
    return x * 3 + (int32_t)y;
}

float test_with_empty(WithEmpty w, float scale)
{
    return w.v * scale;
}

void* test_get_proc_addr(const char* name)
{
    if (!name) {
        return NULL;
    }
    if (strcmp(name, "sum8_i64") == 0) {
        return (void*)(uintptr_t)&test_sum8_i64;
    }
    if (strcmp(name, "sum10_f64") == 0) {
        return (void*)(uintptr_t)&test_sum10_f64;
    }
    if (strcmp(name, "sum10_f32") == 0) {
        return (void*)(uintptr_t)&test_sum10_f32;
    }
    if (strcmp(name, "mixed_out") == 0) {
        return (void*)(uintptr_t)&test_mixed_out;
    }
    if (strcmp(name, "pair_i32") == 0) {
        return (void*)(uintptr_t)&test_pair_i32;
    }
    if (strcmp(name, "vec2f") == 0) {
        return (void*)(uintptr_t)&test_vec2f;
    }
    if (strcmp(name, "mixed16") == 0) {
        return (void*)(uintptr_t)&test_mixed16;
    }
    if (strcmp(name, "vec4f") == 0) {
        return (void*)(uintptr_t)&test_vec4f;
    }
    if (strcmp(name, "big32") == 0) {
        return (void*)(uintptr_t)&test_big32;
    }
    if (strcmp(name, "void_bump") == 0) {
        return (void*)(uintptr_t)&test_void_bump;
    }
    if (strcmp(name, "add_i128") == 0) {
        return (void*)(uintptr_t)&test_add_i128;
    }
    if (strcmp(name, "xor_u128") == 0) {
        return (void*)(uintptr_t)&test_xor_u128;
    }
    if (strcmp(name, "empty_before_i32") == 0) {
        return (void*)(uintptr_t)&test_empty_before_i32;
    }
    if (strcmp(name, "with_empty") == 0) {
        return (void*)(uintptr_t)&test_with_empty;
    }
    return NULL;
}
)C";

static std::string makeDispatchClientProgram(const std::string& soPath)
{
    std::string src = R"STRIA(
module main

import std/os/dl as dl

@flat @repr(C)
struct PairI32 {
    a: i32,
    b: i32,
}

@flat @repr(C)
struct Vec2f {
    x: f32,
    y: f32,
}

@flat @repr(C)
struct Mixed16 {
    a: i32,
    b: f32,
    c: f64,
}

@flat @repr(C)
struct Vec4f {
    a: f32,
    b: f32,
    c: f32,
    d: f32,
}

@flat @repr(C)
struct Big32 {
    a: i64,
    b: i64,
    c: f64,
    d: f64,
}

@flat @repr(C)
struct EmptyTag {}

@flat @repr(C)
struct WithEmpty {
    tag: EmptyTag,
    v: f32,
}

@extern("C", symbol = "calloc")
fn c_calloc(n: usize, sz: usize) -> CPtr[mut ()] needs Ffi

@extern("C", symbol = "free")
fn c_free(p: CPtr[mut ()]) needs Ffi

@flat
struct TestDispatch {
    get_proc: CFn[fn(CStr) -> CPtr[mut ()]],
    sum8_i64: CFn[fn(i64, i64, i64, i64, i64, i64, i64, i64) -> i64],
    sum10_f64: CFn[fn(f64, f64, f64, f64, f64, f64, f64, f64, f64, f64) -> f64],
    sum10_f32: CFn[fn(f32, f32, f32, f32, f32, f32, f32, f32, f32, f32) -> f32],
    mixed_out: CFn[fn(i32, f64, i64, f32, CPtr[mut u64], CPtr[mut f64]) -> bool],
    pair_i32: CFn[fn(PairI32, i32) -> PairI32],
    vec2f: CFn[fn(Vec2f, f32) -> Vec2f],
    mixed16: CFn[fn(Mixed16, i32) -> Mixed16],
    vec4f: CFn[fn(Vec4f, f32) -> Vec4f],
    big32: CFn[fn(Big32, i64, f64) -> Big32],
    void_bump: CFn[fn(CPtr[mut i32], i32)],
    add_i128: CFn[fn(i128, i128) -> i128],
    xor_u128: CFn[fn(u128, u128, u64) -> u128],
    empty_before_i32: CFn[fn(EmptyTag, i32, f32) -> i32],
    with_empty: CFn[fn(WithEmpty, f32) -> f32],
}

fn check_dispatch_traits[T: Plain + ZeroValid + Send + Share](v: T) -> T {
    v
}

fn apply_i64(cb: fn(i64) -> i64, x: i64) -> i64 {
    cb(x)
}

fn lookup_proc(get_proc: CFn[fn(CStr) -> CPtr[mut ()]], name: CStr) -> CPtr[mut ()] {
    trust("test_get_proc_addr returns a valid function pointer or NULL") {
        get_proc(name)
    }
}

fn main() -> i32 needs Alloc {
    let so_path = ")STRIA";
    src += soPath;
    src += R"STRIA("
    var lib = dl.Library.open(so_path) catch |e| {
        io.eprintln(dl.DlError.message(in e))
        return 11
    }
    let sym_get = dl.Library.symbol(in lib, "test_get_proc_addr") catch |e| {
        io.eprintln(dl.DlError.message(in e))
        dl.Library.drop(move lib)
        return 12
    }

    var d = TestDispatch.{ ..zeroed }
    assert(CFn.is_null(d.get_proc))
    assert(CFn.is_null(d.big32))
    d.get_proc = CFn.from_ptr.[fn(CStr) -> CPtr[mut ()]](sym_get)
    assert(!CFn.is_null(d.get_proc))
    let addr = CFn.addr(d.get_proc)
    assert(addr != 0u64)
    let roundtrip = CFn.from_addr.[fn(CStr) -> CPtr[mut ()]](addr)
    assert(roundtrip == d.get_proc)
    assert(roundtrip != CFn.null.[fn(CStr) -> CPtr[mut ()]]())
    let raw_p = CFn.to_ptr(d.get_proc)
    assert(!CPtr.is_null(raw_p))

    d.sum8_i64 = CFn.from_ptr.[fn(i64, i64, i64, i64, i64, i64, i64, i64) -> i64](lookup_proc(d.get_proc, "sum8_i64"))
    d.sum10_f64 = CFn.from_ptr.[fn(f64, f64, f64, f64, f64, f64, f64, f64, f64, f64) -> f64](lookup_proc(d.get_proc, "sum10_f64"))
    d.sum10_f32 = CFn.from_ptr.[fn(f32, f32, f32, f32, f32, f32, f32, f32, f32, f32) -> f32](lookup_proc(d.get_proc, "sum10_f32"))
    d.mixed_out = CFn.from_ptr.[fn(i32, f64, i64, f32, CPtr[mut u64], CPtr[mut f64]) -> bool](lookup_proc(d.get_proc, "mixed_out"))
    d.pair_i32 = CFn.from_ptr.[fn(PairI32, i32) -> PairI32](lookup_proc(d.get_proc, "pair_i32"))
    d.vec2f = CFn.from_ptr.[fn(Vec2f, f32) -> Vec2f](lookup_proc(d.get_proc, "vec2f"))
    d.mixed16 = CFn.from_ptr.[fn(Mixed16, i32) -> Mixed16](lookup_proc(d.get_proc, "mixed16"))
    d.vec4f = CFn.from_ptr.[fn(Vec4f, f32) -> Vec4f](lookup_proc(d.get_proc, "vec4f"))
    d.big32 = CFn.from_ptr.[fn(Big32, i64, f64) -> Big32](lookup_proc(d.get_proc, "big32"))
    d.void_bump = CFn.from_ptr.[fn(CPtr[mut i32], i32)](lookup_proc(d.get_proc, "void_bump"))
    d.add_i128 = CFn.from_ptr.[fn(i128, i128) -> i128](lookup_proc(d.get_proc, "add_i128"))
    d.xor_u128 = CFn.from_ptr.[fn(u128, u128, u64) -> u128](lookup_proc(d.get_proc, "xor_u128"))
    d.empty_before_i32 = CFn.from_ptr.[fn(EmptyTag, i32, f32) -> i32](lookup_proc(d.get_proc, "empty_before_i32"))
    d.with_empty = CFn.from_ptr.[fn(WithEmpty, f32) -> f32](lookup_proc(d.get_proc, "with_empty"))
    let missing = lookup_proc(d.get_proc, "does_not_exist")
    assert(CPtr.is_null(missing))

    let disp = check_dispatch_traits(d)

    // 1. 8 integer args (6 GP regs + 2 stack spills).
    let s8 = trust("sum8_i64") { disp.sum8_i64(1i64, 2i64, 3i64, 4i64, 5i64, 6i64, 7i64, 8i64) }
    assert(s8 == 204i64)

    // 2. 10 f64 args (8 XMM regs + 2 stack spills) and 10 f32 args.
    let sf64 = trust("sum10_f64") {
        disp.sum10_f64(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0)
    }
    assert(sf64 == 385.0)
    let sf32 = trust("sum10_f32") {
        disp.sum10_f32(1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32, 9.0f32, 10.0f32)
    }
    assert(sf32 == 55.0f32)

    // 3. Mixed GP + XMM + pointer out-params + bool return.
    let out_u_raw = trust("calloc 8 bytes") { c_calloc(1usize, 8usize) }
    let out_d_raw = trust("calloc 8 bytes") { c_calloc(1usize, 8usize) }
    let out_u_ptr = CPtr.cast_mut.[u64](out_u_raw)
    let out_d_ptr = CPtr.cast_mut.[f64](out_d_raw)
    let ok_mix = trust("mixed_out writes to valid heap slots") {
        disp.mixed_out(7, 12.5, 42i64, 3.25f32, out_u_ptr, out_d_ptr)
    }
    assert(ok_mix)
    let out_u_val = trust("read out_u") { CPtr.read(out_u_ptr) }
    let out_d_val = trust("read out_d") { CPtr.read(out_d_ptr) }
    assert(out_u_val == 742u64)
    assert(out_d_val == 19.0)
    trust("free out slots") {
        c_free(out_u_raw)
        c_free(out_d_raw)
    }

    // 4. 8B GP struct by value and return.
    let p_res = trust("pair_i32") { disp.pair_i32(PairI32.{ a: 10, b: 30 }, 5) }
    assert((p_res.a == 15) and (p_res.b == 25))

    // 5. 8B SSE {f32, f32} struct by value and return.
    let v2_res = trust("vec2f") { disp.vec2f(Vec2f.{ x: 2.5f32, y: -4.0f32 }, 4.0f32) }
    assert((v2_res.x == 10.0f32) and (v2_res.y == -16.0f32))

    // 6. 16B mixed INTEGER+SSE struct by value and return (RAX + XMM0).
    let m16 = trust("mixed16") { disp.mixed16(Mixed16.{ a: 10, b: 1.5f32, c: 20.25 }, 3) }
    assert((m16.a == 13) and (m16.b == 4.5f32) and (m16.c == 43.5))

    // 7. 16B pure SSE struct by value and return (XMM0 + XMM1).
    let v4 = trust("vec4f") { disp.vec4f(Vec4f.{ a: 1.0f32, b: 2.0f32, c: 3.0f32, d: 4.0f32 }, 0.5f32) }
    assert((v4.a == 1.5f32) and (v4.b == 3.0f32) and (v4.c == 4.5f32) and (v4.d == 6.0f32))

    // 8. 32B sret struct passed on stack and returned via hidden RDI sret pointer.
    let b32 = trust("big32") { disp.big32(Big32.{ a: 3i64, b: 5i64, c: 1.5, d: 2.5 }, 4i64, 0.25) }
    assert((b32.a == 12i64) and (b32.b == 21i64) and (b32.c == 1.75) and (b32.d == 10.25))

    // 9. Void-returning CFn call mutating through CPtr[mut i32].
    let cnt_raw = trust("calloc 4 bytes") { c_calloc(1usize, 4usize) }
    let cnt_ptr = CPtr.cast_mut.[i32](cnt_raw)
    trust("void_bump") {
        CPtr.write(cnt_ptr, 10)
        disp.void_bump(cnt_ptr, 32)
    }
    let cnt_val = trust("read cnt") { CPtr.read(cnt_ptr) }
    assert(cnt_val == 42)
    trust("free cnt") { c_free(cnt_raw) }

    // 10. i128 / u128 passed and returned in RDI:RSI / RDX:RCX and RAX:RDX (SysV AMD64 two-GP-reg INTEGER class).
    let a128: i128 = (i128.from(0x12345678i64) << 64u32) + i128.from(100i64)
    let b128: i128 = (i128.from(-0x00000001i64) << 64u32) + i128.from(55i64)
    let sum128 = trust("add_i128") { disp.add_i128(a128, b128) }
    assert(sum128 == (a128 + b128))
    let u1: u128 = (u128.from(0xF0F0000011112222u64) << 64u32) | u128.from(0xAAAABBBBCCCCDDDDu64)
    let u2: u128 = (u128.from(0x0F0F000011110000u64) << 64u32) | u128.from(0x0000BBBB00001111u64)
    let x128 = trust("xor_u128") { disp.xor_u128(u1, u2, 99u64) }
    assert(x128 == ((u1 ^ u2) + u128.from(99u64)))

    // 11. Empty @flat struct before i32 and embedded with f32 (matches C11 synthetic uint8_t _empty -> INTEGER class).
    let emp_res = trust("empty_before_i32") { disp.empty_before_i32(EmptyTag.{}, 11, 4.0f32) }
    assert(emp_res == 37)
    let wemp_res = trust("with_empty") { disp.with_empty(WithEmpty.{ tag: EmptyTag.{}, v: 3.5f32 }, 4.0f32) }
    assert(wemp_res == 14.0f32)

    // 12. Lambda capturing a CFn local and capturing the dispatch struct directly.
    let sum8_local = disp.sum8_i64
    let lam_direct = apply_i64(|x| {
        trust("lambda captured CFn local") {
            sum8_local(x, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 1i64)
        }
    }, 10i64)
    assert(lam_direct == 18i64)
    let lam_struct = apply_i64(|x| {
        trust("lambda captured dispatch struct") {
            disp.sum8_i64(0i64, x, 0i64, 0i64, 0i64, 0i64, 0i64, 2i64)
        }
    }, 5i64)
    assert(lam_struct == 26i64)

    dl.Library.close(inout lib) catch |e| {
        io.eprintln(dl.DlError.message(in e))
        dl.Library.drop(move lib)
        return 13
    }
    dl.Library.drop(move lib)
    io.println("DISPATCH_OK")
    0
}
)STRIA";
    return src;
}

#endif

} // namespace NativeDynLinkCAbiDetail

TEST(NativeDynLinkCAbiTest, CFnBootstrapSemaNegativeAndPositive)
{
    using namespace NativeDynLinkCAbiDetail;

    // Positive check with traits, helpers, nested CFn, and valid calls.
    const std::string posSrc = R"STRIA(
module main

@flat
struct VTable {
    f0: CFn[fn()],
    f1: CFn[fn(i32, f64) -> bool],
    f2: CFn[fn(CFn[fn(i32) -> i32]) -> i32],
}

fn require_traits[T: Plain + ZeroValid + Send + Share](v: T) -> T {
    v
}

fn invoke_with_cap(f: CFn[fn(i32, f64) -> bool]) -> bool needs Ffi {
    f(1, 2.0)
}

fn main() -> i32 {
    static_assert(size_of.[CFn[fn(i32) -> i32]]() == size_of.[usize]())
    let vt = require_traits(VTable.{ ..zeroed })
    assert(CFn.is_null(vt.f0))
    assert(vt.f1 == CFn.null.[fn(i32, f64) -> bool]())
    if !CFn.is_null(vt.f1) {
        let _ = trust("checked non-null") { invoke_with_cap(vt.f1) }
    }
    0
}
)STRIA";
    const auto pos = checkBootstrapSource(posSrc);
    EXPECT_TRUE(pos.ok) << pos.rendered;

    // Negative 1: Calling CFn without trust or needs Ffi.
    {
        const auto res = checkBootstrapSource(R"STRIA(
module main
fn call_raw(f: CFn[fn(i32) -> i32]) -> i32 {
    f(1)
}
fn main() {}
)STRIA");
        EXPECT_FALSE(res.ok);
        EXPECT_TRUE(hasDiagCode(res, "E_SEMA_MISSING_CAP")) << res.rendered;
    }

    // Negative 2: Calling needs Ffi wrapper without trust or needs Ffi.
    {
        const auto res = checkBootstrapSource(R"STRIA(
module main
fn call_ffi(f: CFn[fn(i32) -> i32]) -> i32 needs Ffi {
    f(1)
}
fn main() {
    let f = CFn.null.[fn(i32) -> i32]()
    let _ = call_ffi(f)
}
)STRIA");
        EXPECT_FALSE(res.ok);
        EXPECT_TRUE(hasDiagCode(res, "E_SEMA_MISSING_CAP")) << res.rendered;
    }

    // Negative 3: Non-C-ABI param/return types (String, Vec[i32], Option[i32]).
    for (const char* badSig : {
             "CFn[fn(String) -> i32]",
             "CFn[fn(Vec[i32]) -> i32]",
             "CFn[fn(i32) -> String]",
             "CFn[fn(i32) -> Option[i32]]",
             "CFn[i32]",
             "CFn[fn mut(i32) -> i32]",
             "CFn[par fn once(i32) -> i32]",
             "CFn[fn(i32) -> i32 needs Alloc]",
             "CFn[fn(i32) -> i32 fails i32]",
             "CFn[fn(inout i32) -> i32]",
         }) {
        const std::string src = std::string("module main\nfn bad(f: ") + badSig + ") {}\nfn main() {}\n";
        const auto res = checkBootstrapSource(src);
        EXPECT_FALSE(res.ok) << "Expected rejection for " << badSig;
        EXPECT_TRUE(hasDiagCode(res, "E_SEMA_EXTERN_INVALID")) << badSig << ": " << res.rendered;
    }

    // Negative 4: CFn quarantined outside ffi_modules.
    {
        const auto res = checkBootstrapQuarantine(
            R"STRIA(
module main
fn bad(f: CFn[fn(i32) -> i32]) {}
fn main() {}
)STRIA",
            R"STRIA(
module ffi_ok
pub fn ok_sig(f: CFn[fn(i32) -> i32]) -> bool {
    CFn.is_null(f)
}
)STRIA");
        EXPECT_FALSE(res.ok);
        EXPECT_TRUE(hasDiagCode(res, "E_SEMA_FFI_QUARANTINE")) << res.rendered;
    }

    // Negative 5: Opaque extern(c) struct by value rejected in CFn[...] (CPtr[OpaqueC] still allowed).
    {
        const auto badParam = checkBootstrapOpaqueStruct(R"STRIA(
module main
cimport "opaque.h" as oh
fn bad(f: CFn[fn(oh.OpaqueC) -> i32]) {}
fn main() {}
)STRIA");
        EXPECT_FALSE(badParam.ok);
        EXPECT_TRUE(hasDiagCode(badParam, "E_SEMA_EXTERN_INVALID")) << badParam.rendered;

        const auto badRet = checkBootstrapOpaqueStruct(R"STRIA(
module main
cimport "opaque.h" as oh
fn bad(f: CFn[fn(i32) -> oh.OpaqueC]) {}
fn main() {}
)STRIA");
        EXPECT_FALSE(badRet.ok);
        EXPECT_TRUE(hasDiagCode(badRet, "E_SEMA_EXTERN_INVALID")) << badRet.rendered;

        const auto okPtr = checkBootstrapOpaqueStruct(R"STRIA(
module main
cimport "opaque.h" as oh
fn ok(f: CFn[fn(CPtr[oh.OpaqueC]) -> i32]) -> bool { CFn.is_null(f) }
fn main() {}
)STRIA");
        EXPECT_TRUE(okPtr.ok) << okPtr.rendered;
    }
}

TEST(NativeDynLinkCAbiTest, CFnBootstrapC11HelpersAndNullTrap)
{
    using namespace NativeDynLinkCAbiDetail;
    const auto compilers = detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "No C11 compiler detected in PATH";
    }

    const auto dir = makeUniqueTempDir("stria_cfn_bs_c11_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    // 1. Portable bootstrap C11 compile/run: CFn helpers, ..zeroed, @extern("C") `in` param, and lambda capture.
    const std::string okSrc = R"STRIA(
module main

@extern("C", symbol = "strlen")
fn c_strlen_in(in s: CStr) -> usize needs Ffi

@flat @repr(C)
struct EmptyTag {}

@flat
struct Table {
    cb: CFn[fn(EmptyTag, i32) -> i32],
}

fn run_lambda(f: fn(i32) -> bool, x: i32) -> bool {
    f(x)
}

fn main() -> i32 {
    let t = Table.{ ..zeroed }
    assert(CFn.is_null(t.cb))
    let p = CFn.to_ptr(t.cb)
    assert(CPtr.is_null(p))
    let back = CFn.from_ptr.[fn(EmptyTag, i32) -> i32](p)
    assert(back == t.cb)
    assert(CFn.addr(back) == 0u64)
    let from_a = CFn.from_addr.[fn(EmptyTag, i32) -> i32](0u64)
    assert(from_a == t.cb)

    let s: CStr = "stria_in_param"
    let ln = trust("strlen with in CStr param") { c_strlen_in(in s) }
    assert(ln == 14usize)

    let captured_cb = t.cb
    let is_null_res = run_lambda(|_| { CFn.is_null(captured_cb) }, 0)
    assert(is_null_res)
    io.println("BOOTSTRAP_C11_CFN_OK")
    0
}
)STRIA";
    const auto okSrcPath = dir / "bs_ok.stria";
    const auto okCPath = dir / "bs_ok.c";
    ASSERT_TRUE(writeTextFile(okSrcPath, okSrc));
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDir.string());
        const auto emitBs =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", okSrcPath.string(), "-o", okCPath.string()});
        ASSERT_EQ(emitBs.exitCode, 0) << emitBs.stderrText;
        EXPECT_TRUE(emitBs.stderrText.empty()) << emitBs.stderrText;
    }
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto& cc = compilers[ci];
        const auto binPath = dir / ("bs_ok_" + sanitizeCompilerTag(cc, ci));
        const auto ccRes = runCommand({cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                       okCPath.string(), "-o", binPath.string(), "-lm"});
        ASSERT_EQ(ccRes.exitCode, 0) << cc << " failed:\n" << ccRes.stderrText;
        const auto runRes = runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "BOOTSTRAP_C11_CFN_OK\n");
    }

    // 2. Portable bootstrap C11 null CFn call trap.
    const std::string nullSrc = R"STRIA(
module main
fn main() -> i32 {
    let f = CFn.null.[fn(i32) -> i32]()
    trust("intentional null trap test") {
        f(42)
    }
}
)STRIA";
    const auto nullSrcPath = dir / "bs_null.stria";
    const auto nullCPath = dir / "bs_null.c";
    ASSERT_TRUE(writeTextFile(nullSrcPath, nullSrc));
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDir.string());
        const auto emitBs =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", nullSrcPath.string(), "-o", nullCPath.string()});
        ASSERT_EQ(emitBs.exitCode, 0) << emitBs.stderrText;
        EXPECT_TRUE(emitBs.stderrText.empty()) << emitBs.stderrText;
    }
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto& cc = compilers[ci];
        const auto binPath = dir / ("bs_null_" + sanitizeCompilerTag(cc, ci));
        const auto ccRes = runCommand({cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", nullCPath.string(),
                                       "-o", binPath.string(), "-lm"});
        ASSERT_EQ(ccRes.exitCode, 0) << cc << " failed:\n" << ccRes.stderrText;
        const auto runRes = runCommand({binPath.string()});
        EXPECT_NE(runRes.exitCode, 0);
        EXPECT_NE(runRes.stderrText.find("null CFn call"), std::string::npos) << runRes.stderrText;
    }
}

TEST(NativeDynLinkCAbiTest, CFnBootstrapSevenTargetMatrix)
{
    using namespace NativeDynLinkCAbiDetail;
    for (const auto& triple : sevenTargetTriples()) {
        const auto parsed = parseTargetTriple(triple);
        ASSERT_TRUE(parsed.has_value()) << triple;
        const auto res = checkBootstrapSource(kSevenTargetCFnProgram, *parsed);
        EXPECT_TRUE(res.ok) << "target " << triple << " failed:\n" << res.rendered;
    }
}

#if defined(__linux__) && defined(__x86_64__)

TEST(NativeDynLinkCAbiTest, StaticZeroLibcPreservedForHelloAndUnusedDlImport)
{
    using namespace NativeDynLinkCAbiDetail;
    const auto selfHost = ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_static_pres_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    auto verifyStatic = [&](const char* name, std::string_view src, std::string_view expectedStdout) {
        const auto srcPath = dir / (std::string(name) + ".stria");
        const auto exePath = dir / name;
        ASSERT_TRUE(writeTextFile(srcPath, src));
        {
            ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
            ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
            ScopedSetEnv emptyPath("PATH", "");
            const auto buildRes =
                runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", exePath.string()});
            ASSERT_EQ(buildRes.exitCode, 0) << name << " stderr:\n" << buildRes.stderrText;
            EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
        }
        std::error_code ec;
        const auto sz = std::filesystem::file_size(exePath, ec);
        ASSERT_FALSE(ec);
        EXPECT_LE(sz, 16384U) << name << " static ELF64 exceeded 16 KiB: " << sz;

        if (hasExecutableInPath("readelf")) {
            const auto re = runCommand({"readelf", "-l", exePath.string()});
            ASSERT_EQ(re.exitCode, 0) << re.stderrText;
            EXPECT_EQ(re.stdoutText.find("INTERP"), std::string::npos) << name << " unexpectedly has PT_INTERP:\n"
                                                                       << re.stdoutText;
            EXPECT_EQ(re.stdoutText.find("DYNAMIC"), std::string::npos) << name << " unexpectedly has PT_DYNAMIC:\n"
                                                                        << re.stdoutText;
        }
        const auto runRes = runCommand({exePath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, expectedStdout);
    };

    verifyStatic("hello",
                 R"STRIA(
module main
fn main() {
    io.println("hello static")
}
)STRIA",
                 "hello static\n");

    verifyStatic("unused_dl",
                 R"STRIA(
module main
import std/os/dl as dl
fn main() {
    let lib = dl.Library.empty()
    assert(!dl.Library.is_open(in lib))
    assert(dl.RTLD_NOW == 2)
    io.println("unused dl static")
}
)STRIA",
                 "unused dl static\n");
}

TEST(NativeDynLinkCAbiTest, DynamicElf64ReadelfDirectExternLibmLibcAndArgs)
{
    using namespace NativeDynLinkCAbiDetail;
    const auto selfHost = ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_dynelf_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    const std::string src = R"STRIA(
module main

import std/env/vars as env

@extern("C", symbol = "sin", link = "m")
fn c_sin(x: f64) -> f64 needs Ffi

@extern("C", symbol = "cos", link = "m")
fn c_cos(x: f64) -> f64 needs Ffi

@extern("C", symbol = "atan2", link = "m")
fn c_atan2(y: f64, x: f64) -> f64 needs Ffi

@extern("C", symbol = "fma", link = "m")
fn c_fma(a: f64, b: f64, c: f64) -> f64 needs Ffi

@extern("C", symbol = "strlen")
fn c_strlen(s: CStr) -> usize needs Ffi

@extern("C", symbol = "strlen")
fn c_strlen_in(in s: CStr) -> usize needs Ffi

@extern("C", symbol = "fma", link = "m")
fn c_fma_in(in a: f64, in b: f64, in c: f64) -> f64 needs Ffi

@extern("C", symbol = "calloc")
fn c_calloc(n: usize, sz: usize) -> CPtr[mut u8] needs Ffi

@extern("C", symbol = "free")
fn c_free(p: CPtr[mut u8]) needs Ffi

@extern("C", symbol = "snprintf", variadic_after = 3)
fn c_snprintf_if(buf: CPtr[mut u8], n: usize, fmt: CStr, iv: i32, fv: f64) -> i32 needs Ffi

fn main(args: view [Str]) -> i32 needs Alloc {
    let s0 = trust("libm sin") { c_sin(0.0) }
    let c0 = trust("libm cos") { c_cos(0.0) }
    let a1 = trust("libm atan2") { c_atan2(0.0, 1.0) }
    let fm = trust("libm fma") { c_fma(2.5, 4.0, 1.5) }
    assert((s0 == 0.0) and (c0 == 1.0) and (a1 == 0.0) and (fm == 11.5))

    let ln = trust("libc strlen") { c_strlen("phosphor") }
    assert(ln == 8usize)
    let in_s: CStr = "phosphor_in"
    let ln_in = trust("libc strlen with in param") { c_strlen_in(in in_s) }
    assert(ln_in == 11usize)
    let fa = 3.0
    let fb = 5.0
    let fc = 2.5
    let fm_in = trust("libm fma with in params") { c_fma_in(in fa, in fb, in fc) }
    assert(fm_in == 17.5)

    let p = trust("libc calloc") { c_calloc(1usize, 64usize) }
    let n = trust("libc snprintf variadic") { c_snprintf_if(p, 64usize, "k=%d v=%.2f", 7, 3.25) }
    assert(n == 10)
    let cstr_out = CPtr.as_cstr(p)
    let formatted = CStr.as_bytes(cstr_out)
    assert(formatted == "k=7 v=3.25")
    trust("libc free") { c_free(p) }

    assert(Slice.len(args) == 3usize)
    assert(args[1usize] == "arg_alpha")
    assert(args[2usize] == "arg_beta")

    let env_val = env.get("STRIA_DYN_TEST_VAR")
    match env_val {
        .Some(v) => { assert(String.as_str(v) == "ok_env") }
        .None => { assert(false) }
    }

    io.println("DYN_ELF_OK")
    0
}
)STRIA";

    const auto srcPath = dir / "dyn.stria";
    const auto exePath = dir / "dyn_exe";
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
        const auto re = runCommand({"readelf", "-l", "-d", "-r", "--dyn-syms", exePath.string()});
        ASSERT_EQ(re.exitCode, 0) << re.stderrText;
        EXPECT_NE(re.stdoutText.find("/lib64/ld-linux-x86-64.so.2"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("DYNAMIC"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("GNU_STACK"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("libc.so.6"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("libm.so.6"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("R_X86_64_GLOB_DAT"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("__libc_start_main"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("snprintf"), std::string::npos) << re.stdoutText;
        EXPECT_NE(re.stdoutText.find("fma"), std::string::npos) << re.stdoutText;
    }

    {
        ScopedSetEnv testEnv("STRIA_DYN_TEST_VAR", "ok_env");
        const auto runRes = runCommand({exePath.string(), "arg_alpha", "arg_beta"});
        ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "DYN_ELF_OK\n");
    }
}

TEST(NativeDynLinkCAbiTest, CustomSharedLibDispatchTableSysVAbiParity)
{
    using namespace NativeDynLinkCAbiDetail;
    const auto compilers = detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_dispatch_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    const auto libCPath = dir / "dispatch.c";
    const auto soPath = dir / "libstria_test_dispatch.so";
    ASSERT_TRUE(writeTextFile(libCPath, kDispatchLibraryC));
    const auto soBuild = runCommand({compilers.front(), "-std=c11", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra",
                                     "-Wpedantic", "-Werror", libCPath.string(), "-o", soPath.string()});
    ASSERT_EQ(soBuild.exitCode, 0) << soBuild.stderrText;

    const auto srcPath = dir / "client.stria";
    ASSERT_TRUE(writeTextFile(srcPath, makeDispatchClientProgram(soPath.string())));

    // 1. Bootstrap C11 under strict -std=c11 -Wall -Wextra -Wpedantic -Werror across detected C compilers.
    const auto bsCPath = dir / "client_bs.c";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        const auto emitBs = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", bsCPath.string()});
        ASSERT_EQ(emitBs.exitCode, 0) << emitBs.stderrText;
        EXPECT_TRUE(emitBs.stderrText.empty()) << emitBs.stderrText;
    }
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto& cc = compilers[ci];
        const auto binPath = dir / ("client_bs_" + sanitizeCompilerTag(cc, ci));
        const auto ccRes = runCommand({cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                       bsCPath.string(), "-o", binPath.string(), "-lm", "-ldl", "-pthread"});
        ASSERT_EQ(ccRes.exitCode, 0) << cc << " failed:\n" << ccRes.stderrText;
        const auto runRes = runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "DISPATCH_OK\n");
    }

    // 2. Self-hosted C11 under strict -std=c11 -Wall -Wextra -Wpedantic -Werror across detected C compilers.
    const auto shCPath = dir / "client_sh.c";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        const auto emitSh = runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", shCPath.string()});
        ASSERT_EQ(emitSh.exitCode, 0) << emitSh.stderrText;
        EXPECT_TRUE(emitSh.stderrText.empty()) << emitSh.stderrText;
    }
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const auto& cc = compilers[ci];
        const auto binPath = dir / ("client_sh_" + sanitizeCompilerTag(cc, ci));
        const auto ccRes = runCommand({cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                       shCPath.string(), "-o", binPath.string(), "-lm", "-ldl", "-pthread"});
        ASSERT_EQ(ccRes.exitCode, 0) << cc << " failed:\n" << ccRes.stderrText;
        const auto runRes = runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "DISPATCH_OK\n");
    }

    // 3. Self-hosted native x86-64 ELF64 (ZERO external C compiler / linker: PATH="").
    const auto natBinPath = dir / "client_native";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto buildNat =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBinPath.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    {
        const auto runRes = runCommand({natBinPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, "DISPATCH_OK\n");
    }
}

TEST(NativeDynLinkCAbiTest, NullCFnCallTrapsCleanlyInSelfHostC11AndNative)
{
    using namespace NativeDynLinkCAbiDetail;
    const auto compilers = detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_null_cfn_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    const std::string src = R"STRIA(
module main
fn main() -> i32 {
    let f = CFn.null.[fn(i32) -> i32]()
    trust("intentional null trap test") {
        f(42)
    }
}
)STRIA";
    const auto srcPath = dir / "null_cfn.stria";
    ASSERT_TRUE(writeTextFile(srcPath, src));

    // Self-hosted C11 trap.
    const auto shC = dir / "null_sh.c";
    const auto shBin = dir / "null_sh";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        const auto emitSh = runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", shC.string()});
        ASSERT_EQ(emitSh.exitCode, 0) << emitSh.stderrText;
        EXPECT_TRUE(emitSh.stderrText.empty()) << emitSh.stderrText;
    }
    const auto ccSh = runCommand({compilers.front(), "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                  shC.string(), "-o", shBin.string(), "-lm"});
    ASSERT_EQ(ccSh.exitCode, 0) << ccSh.stderrText;
    const auto runSh = runCommand({shBin.string()});
    EXPECT_NE(runSh.exitCode, 0);
    EXPECT_NE(runSh.stderrText.find("null CFn call"), std::string::npos) << runSh.stderrText;

    // Self-hosted native ELF64 trap (also verifies static ELF64 stays static when no @extern("C") is used).
    const auto natBin = dir / "null_nat";
    {
        ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
        ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        ScopedSetEnv emptyPath("PATH", "");
        const auto buildNat =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
        EXPECT_TRUE(buildNat.stderrText.empty()) << buildNat.stderrText;
    }
    if (hasExecutableInPath("readelf")) {
        const auto re = runCommand({"readelf", "-l", natBin.string()});
        ASSERT_EQ(re.exitCode, 0) << re.stderrText;
        EXPECT_EQ(re.stdoutText.find("INTERP"), std::string::npos) << re.stdoutText;
        EXPECT_EQ(re.stdoutText.find("DYNAMIC"), std::string::npos) << re.stdoutText;
    }
    const auto runNat = runCommand({natBin.string()});
    EXPECT_NE(runNat.exitCode, 0);
    EXPECT_NE(runNat.stderrText.find("null CFn call"), std::string::npos) << runNat.stderrText;
}

TEST(NativeDynLinkCAbiTest, SelfHostNegativeSemaAndSevenTargetMatrix)
{
    using namespace NativeDynLinkCAbiDetail;
    const auto selfHost = ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = makeUniqueTempDir("stria_sh_cfn_");
    ASSERT_FALSE(dir.empty());
    TempDirGuard guard(dir);

    ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());

    // 7-target check matrix under self-hosted compiler.
    const auto matrixPath = dir / "matrix.stria";
    ASSERT_TRUE(writeTextFile(matrixPath, kSevenTargetCFnProgram));
    for (const auto& triple : sevenTargetTriples()) {
        const auto res = runCommand({selfHost->native.string(), "check", matrixPath.string(), "--target", triple});
        EXPECT_EQ(res.exitCode, 0) << "self-hosted target " << triple << " failed:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << triple << ": " << res.stderrText;
    }

    // Dual-compiler negative sema parity under self-hosted compiler.
    struct NegCase
    {
        const char* name;
        const char* src;
        const char* code;
    };
    const std::vector<NegCase> cases = {
        {"no_trust_or_cap", "module main\nfn f(cb: CFn[fn(i32) -> i32]) -> i32 { cb(1) }\nfn main() {}\n",
         "E_SEMA_MISSING_CAP"},
        {"no_needs_ffi_caller",
         "module main\nfn f(cb: CFn[fn(i32) -> i32]) -> i32 needs Ffi { cb(1) }\nfn main() { let _ = "
         "f(CFn.null.[fn(i32) -> i32]()) }\n",
         "E_SEMA_MISSING_CAP"},
        {"bad_param_string", "module main\nfn f(cb: CFn[fn(String) -> i32]) {}\nfn main() {}\n",
         "E_SEMA_EXTERN_INVALID"},
        {"bad_ret_vec", "module main\nfn f(cb: CFn[fn(i32) -> Vec[i32]]) {}\nfn main() {}\n", "E_SEMA_EXTERN_INVALID"},
        {"bad_non_fn", "module main\nfn f(cb: CFn[i32]) {}\nfn main() {}\n", "E_SEMA_EXTERN_INVALID"},
        {"bad_fn_mut", "module main\nfn f(cb: CFn[fn mut(i32) -> i32]) {}\nfn main() {}\n", "E_SEMA_EXTERN_INVALID"},
        {"bad_needs", "module main\nfn f(cb: CFn[fn(i32) -> i32 needs Alloc]) {}\nfn main() {}\n",
         "E_SEMA_EXTERN_INVALID"},
        {"bad_fails", "module main\nfn f(cb: CFn[fn(i32) -> i32 fails i32]) {}\nfn main() {}\n",
         "E_SEMA_EXTERN_INVALID"},
    };
    for (const auto& tc : cases) {
        const auto p = dir / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(writeTextFile(p, tc.src));
        const auto res = runCommand({selfHost->native.string(), "check", p.string()});
        EXPECT_NE(res.exitCode, 0) << tc.name;
        EXPECT_NE(res.stderrText.find(tc.code), std::string::npos) << tc.name << ":\n" << res.stderrText;
    }

    // FFI quarantine parity under self-hosted compiler.
    const auto qdir = dir / "quar";
    ASSERT_TRUE(writeTextFile(qdir / "stria.toml", R"TOML(
[package]
name = "cfn_quar"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["ffi_ok"]
)TOML"));
    ASSERT_TRUE(
        writeTextFile(qdir / "src" / "main.stria", "module main\nfn bad(f: CFn[fn(i32) -> i32]) {}\nfn main() {}\n"));
    ASSERT_TRUE(writeTextFile(qdir / "src" / "ffi_ok.stria",
                              "module ffi_ok\npub fn ok(f: CFn[fn(i32) -> i32]) -> bool { CFn.is_null(f) }\n"));
    const auto qres = runCommand({selfHost->native.string(), "check", (qdir / "stria.toml").string()});
    EXPECT_NE(qres.exitCode, 0);
    EXPECT_NE(qres.stderrText.find("E_SEMA_FFI_QUARANTINE"), std::string::npos) << qres.stderrText;

    // Opaque extern(c) struct by value rejected in CFn[...] under self-hosted compiler.
    const auto odir = dir / "opaque";
    ASSERT_TRUE(writeTextFile(odir / "third_party" / "opaque.h", "#pragma once\ntypedef struct OpaqueC OpaqueC;\n"));
    ASSERT_TRUE(writeTextFile(odir / "stria.toml", R"TOML(
[package]
name = "cfn_opaque"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "opaque.h"
include_dirs = ["third_party"]
)TOML"));
    ASSERT_TRUE(writeTextFile(
        odir / "src" / "main.stria",
        "module main\ncimport \"opaque.h\" as oh\nfn bad(f: CFn[fn(oh.OpaqueC) -> i32]) {}\nfn main() {}\n"));
    const auto opRes = runCommand({selfHost->native.string(), "check", (odir / "stria.toml").string()});
    EXPECT_NE(opRes.exitCode, 0);
    EXPECT_NE(opRes.stderrText.find("E_SEMA_EXTERN_INVALID"), std::string::npos) << opRes.stderrText;

    ASSERT_TRUE(writeTextFile(
        odir / "src" / "main.stria",
        "module main\ncimport \"opaque.h\" as oh\nfn ok(f: CFn[fn(CPtr[oh.OpaqueC]) -> i32]) -> bool { CFn.is_null(f) "
        "}\nfn main() {}\n"));
    const auto opPtrRes = runCommand({selfHost->native.string(), "check", (odir / "stria.toml").string()});
    EXPECT_EQ(opPtrRes.exitCode, 0) << opPtrRes.stderrText;
    EXPECT_TRUE(opPtrRes.stderrText.empty()) << opPtrRes.stderrText;
}

#endif
