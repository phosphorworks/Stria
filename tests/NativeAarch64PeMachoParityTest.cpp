// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace NativeAarch64PeMachoParityDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

bool readBinaryFile(const std::filesystem::path& path, std::string& out)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    out = oss.str();
    return in.good() || in.eof();
}

uint16_t readLe16(std::string_view b, size_t off)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(b[off])
                                 | (static_cast<uint16_t>(static_cast<uint8_t>(b[off + 1U])) << 8U));
}

uint32_t readLe32(std::string_view b, size_t off)
{
    return static_cast<uint32_t>(static_cast<uint8_t>(b[off]))
        | (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 1U])) << 8U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 2U])) << 16U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 3U])) << 24U);
}

uint64_t readLe64(std::string_view b, size_t off)
{
    return static_cast<uint64_t>(readLe32(b, off)) | (static_cast<uint64_t>(readLe32(b, off + 4U)) << 32U);
}

struct CompilerUnderTest
{
    std::string label;
    std::string binPath;
};

void collectCompilers(std::vector<CompilerUnderTest>& out)
{
    out.clear();
    out.push_back(CompilerUnderTest{"bootstrap", STRIA_BIN_PATH});
#if defined(__linux__) && defined(__x86_64__)
    const auto ccs = StriaTest::detectCCompilers();
    ASSERT_FALSE(ccs.empty()) << "Linux x86-64 host requires a C compiler to build self-hosted stria";
    const auto selfHost = StriaTest::ensureSelfHostNative(ccs[0]);
    ASSERT_TRUE(selfHost.has_value()) << "ensureSelfHostNative() failed on Linux x86-64";
    out.push_back(CompilerUnderTest{"selfhost", selfHost->native.string()});
#endif
}

const std::vector<std::string>& allSixTargets()
{
    static const std::vector<std::string> kTargets = {
        "aarch64-linux-elf",   "aarch64-freebsd-elf", "x86_64-windows-pe",
        "x86_64-windows-coff", "aarch64-macos-macho", "x86_64-macos-macho",
    };
    return kTargets;
}

bool isAarch64Target(std::string_view t)
{
    return t.starts_with("aarch64-");
}

void verifyContainerHeader(const std::filesystem::path& path, std::string_view target, std::string& bytesOut,
                           bool expectObject = false)
{
    ASSERT_TRUE(readBinaryFile(path, bytesOut)) << "cannot read " << path;
    ASSERT_GE(bytesOut.size(), 64U) << target;

    if (target == "aarch64-linux-elf" || target == "aarch64-freebsd-elf") {
        EXPECT_EQ(static_cast<uint8_t>(bytesOut[0]), 0x7FU);
        EXPECT_EQ(bytesOut[1], 'E');
        EXPECT_EQ(bytesOut[2], 'L');
        EXPECT_EQ(bytesOut[3], 'F');
        EXPECT_EQ(static_cast<uint8_t>(bytesOut[4]), 2U); // ELFCLASS64
        EXPECT_EQ(static_cast<uint8_t>(bytesOut[7]), target == "aarch64-freebsd-elf" ? 9U : 0U);
        EXPECT_EQ(readLe16(bytesOut, 16U), expectObject ? 1U : 2U); // ET_REL or ET_EXEC
        EXPECT_EQ(readLe16(bytesOut, 18U), 183U); // EM_AARCH64
    } else if (target == "x86_64-windows-pe" && !expectObject) {
        EXPECT_EQ(bytesOut[0], 'M');
        EXPECT_EQ(bytesOut[1], 'Z');
        const uint32_t peOff = readLe32(bytesOut, 0x3CU);
        ASSERT_LE(static_cast<uint64_t>(peOff) + 24ULL + 112ULL, bytesOut.size());
        EXPECT_EQ(bytesOut.substr(peOff, 4U), std::string("PE\0\0", 4U));
        EXPECT_EQ(readLe16(bytesOut, peOff + 4U), 0x8664U); // IMAGE_FILE_MACHINE_AMD64
        EXPECT_EQ(readLe16(bytesOut, peOff + 24U), 0x020BU); // PE32+
    } else if (target == "x86_64-windows-coff" || (target == "x86_64-windows-pe" && expectObject)) {
        EXPECT_EQ(readLe16(bytesOut, 0U), 0x8664U); // IMAGE_FILE_MACHINE_AMD64
        EXPECT_GE(readLe16(bytesOut, 2U), 1U); // NumberOfSections
        EXPECT_GT(readLe32(bytesOut, 12U), 0U); // NumberOfSymbols
    } else if (target == "aarch64-macos-macho" || target == "x86_64-macos-macho") {
        EXPECT_EQ(readLe32(bytesOut, 0U), 0xFEEDFACFU); // MH_MAGIC_64
        const uint32_t wantCpu = (target == "aarch64-macos-macho") ? 0x0100000CU : 0x01000007U;
        EXPECT_EQ(readLe32(bytesOut, 4U), wantCpu);
        EXPECT_EQ(readLe32(bytesOut, 12U), expectObject ? 1U : 2U); // MH_OBJECT or MH_EXECUTE
    }
}

void verifyObjdumpNoUnknown(const std::filesystem::path& path, std::string_view label, std::string* disasmOut = nullptr)
{
    if (!StriaTest::hasExecutableInPath("llvm-objdump")) {
        return;
    }
    std::vector<std::string> cmd = {"llvm-objdump", "-d"};
    std::string raw;
    if (readBinaryFile(path, raw) && raw.size() >= 64U && static_cast<uint8_t>(raw[0]) == 0x7FU && raw[1] == 'E'
        && raw[2] == 'L' && raw[3] == 'F' && readLe16(raw, 16U) == 2U) {
        const uint64_t entry = readLe64(raw, 24U);
        std::ostringstream oss;
        oss << "--start-address=0x" << std::hex << entry;
        cmd.push_back(oss.str());
    }
    cmd.push_back(path.string());
    const ProcResult dis = runCommand(cmd);
    ASSERT_EQ(dis.exitCode, 0) << label << " llvm-objdump failed:\n" << dis.stderrText;
    EXPECT_NE(dis.stdoutText.find(":\t"), std::string::npos) << label << " produced empty disassembly:\n"
                                                             << dis.stdoutText;
    EXPECT_EQ(dis.stdoutText.find("<unknown>"), std::string::npos) << label << " emitted undecodable instruction:\n"
                                                                   << dis.stdoutText;
    EXPECT_EQ(dis.stdoutText.find(".word"), std::string::npos) << label << " emitted invalid .word instruction:\n"
                                                               << dis.stdoutText;
    if (disasmOut != nullptr) {
        *disasmOut = dis.stdoutText;
    }
}

void compileProgram(const CompilerUnderTest& comp, const std::filesystem::path& srcPath, std::string_view target,
                    const std::filesystem::path& outPath, const std::vector<std::string>& extraArgs = {})
{
    const StriaTest::ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
    const StriaTest::ScopedSetEnv emptyPath("PATH", "");
    std::vector<std::string> cmd = {
        comp.binPath, "build-native", srcPath.string(), "--target", std::string(target), "-o", outPath.string(),
    };
    for (const auto& a : extraArgs) {
        cmd.push_back(a);
    }
    const ProcResult res = runCommand(cmd);
    ASSERT_EQ(res.exitCode, 0) << "[" << comp.label << " / " << target << "] compile failed:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << "[" << comp.label << " / " << target << "] unexpected stderr:\n"
                                        << res.stderrText;
}

constexpr std::string_view kClosuresProgram = R"(module parity_closures

fn apply_fn(f: fn(i32) -> i32, x: i32) -> i32 {
    f(x)
}

fn apply_mut(move f: fn mut(i32) -> i32, x: i32) -> i32 {
    f(x)
}

fn apply_nested(base: i32, x: i32) -> i32 {
    let k = base * 2
    let inner = |v: i32| -> i32 { v + k }
    apply_fn(inner, x)
}

fn triple(v: i32) -> i32 {
    v * 3
}

pub fn main() -> i32 {
    let non_cap = |x: i32| -> i32 { x + 5 }
    let r1 = apply_fn(non_cap, 10)

    let bias: i32 = 7
    let borrow_cap = |x: i32| -> i32 { x + bias }
    let r2 = apply_fn(borrow_cap, 3)

    var acc: i32 = 4
    let r3 = apply_mut(|x: i32| -> i32 {
        acc = acc + x
        acc
    }, 6)

    let r4 = apply_nested(3, 1)

    let fn_val: fn(i32) -> i32 = triple
    let r5 = apply_fn(fn_val, 2)

    r1 + r2 + r3 + r4 + r5
}
)";

constexpr std::string_view kErrorUnionsProgram = R"(module parity_errors

enum MathErr {
    DivZero,
    NegInput(i32),
}

enum OtherErr {
    Limit(i32),
}

fn checked_div(a: i32, b: i32) -> i32 fails MathErr {
    if b == 0 {
        fail MathErr.DivZero
    }
    if a < 0 {
        fail MathErr.NegInput(a)
    }
    a / b
}

fn run_pipeline(a: i32, b: i32, inout log_acc: i32) -> (i32, i32) fails MathErr | OtherErr {
    defer {
        log_acc = log_acc + 1
    }
    errdefer {
        log_acc = log_acc + 10
    }
    if a > 1000 {
        fail OtherErr.Limit(a)
    }
    let q = checked_div(a, b)?
    (q, q * 2)
}

fn maybe_val(flag: bool) -> Option[i32] {
    if flag {
        Option.[i32].Some(19)
    } else {
        Option.[i32].None
    }
}

pub fn main() -> i32 {
    var log_acc: i32 = 0
    let ok_pair = run_pipeline(20, 4, inout log_acc) catch |_| {
        (0, 0)
    }
    let err_pair = run_pipeline(20, 0, inout log_acc) catch |_| {
        (7, 1)
    }
    let v1 = maybe_val(true) ?? 0
    let v2 = maybe_val(false) ?? 5
    ok_pair.0 + ok_pair.1 + err_pair.0 + log_acc + v1 + v2
}
)";

constexpr std::string_view kWithAllocProgram = R"(module parity_with_alloc

import std/mem as mem

table SlotItem {
    val: i32,
}

@flat
struct BumpAlloc {
    buf: [u8; 4096],
    used: usize,
    alloc_calls: usize,
    realloc_calls: usize,
    free_calls: usize,
}

impl BumpAlloc {
    fn new() -> BumpAlloc {
        BumpAlloc.{ ..zeroed }
    }
}

impl mem.Allocator for BumpAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.alloc_calls = self.alloc_calls + 1usize
        let eff_align = if align < 16usize { 16usize } else { align }
        let base = usize.trunc(u64.trunc(Sys.slice_ptr(Slice.as_view(self.buf))))
        let cur = base + self.used
        let rem = cur % eff_align
        let pad = if rem == 0usize { 0usize } else { eff_align - rem }
        let start_off = self.used + pad
        let eff_sz = if size == 0usize { 16usize } else { size }
        if (start_off + eff_sz) > 4096usize {
            fail mem.AllocError.OutOfMemory
        }
        self.used = start_off + eff_sz
        mem.AllocBlock.{ ptr: base + start_off, size: eff_sz, align: eff_align }
    }

    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        self.realloc_calls = self.realloc_calls + 1usize
        let _ = block
        BumpAlloc.alloc(inout self, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        self.free_calls = self.free_calls + 1usize
        let _ = block
    }

    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        let _ = block
        let _ = offset
    }

    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        let _ = block
        let _ = offset
        let _ = src
    }
}

enum ScopedErr {
    Boom,
}

fn inner_alloc_work(fail_now: bool) -> i32 needs Alloc fails ScopedErr {
    var t = Table.[SlotItem].new(4usize)
    let id = Table.insert(inout t, SlotItem.{ val: 17 })
    if fail_now {
        fail ScopedErr.Boom
    }
    match Table.get(t, id) {
        .Some(r) => r.val,
        .None => 0,
    }
}

pub fn main() -> i32 needs Alloc {
    var outer_alloc = BumpAlloc.new()
    var inner_alloc = BumpAlloc.new()
    var exit_acc: i32 = 0

    with Alloc = outer_alloc {
        defer {
            exit_acc = exit_acc + 3
        }
        let ok_v = inner_alloc_work(false) catch |_| { 0 }
        exit_acc = exit_acc + ok_v
        with Alloc = inner_alloc {
            let err_v = inner_alloc_work(true) catch |_| { 4 }
            exit_acc = exit_acc + err_v
        }
    }

    let outer_ok = if (outer_alloc.alloc_calls + outer_alloc.realloc_calls) > 0usize { 1 } else { 0 }
    let inner_ok = if (inner_alloc.alloc_calls + inner_alloc.realloc_calls) > 0usize { 1 } else { 0 }
    exit_acc + outer_ok + inner_ok
}
)";

constexpr std::string_view kSimdProgram = R"(module parity_simd

pub fn simd_compute(scale: f32) -> i32 {
    let a = f32x4.new(1.25f32, 2.5f32, 3.75f32, 4.5f32)
    let b = f32x4.splat(scale)
    let sum_v = a + b
    let diff_v = sum_v - f32x4.splat(0.5f32)
    let prod_v = diff_v * f32x4.splat(2.0f32)
    let quot_v = prod_v / f32x4.splat(2.0f32)
    let fma_v = vec.fma(a, b, f32x4.splat(1.0f32))
    let root_v = vec.sqrt(vec.abs(fma_v))
    let fl_v = vec.floor(a)
    let ce_v = vec.ceil(a)
    let rn_v = vec.round(a)
    let tr_v = vec.trunc(a)
    let rounded = fl_v + ce_v + rn_v + tr_v
    let clamped = vec.min(vec.max(root_v, f32x4.splat(1.0f32)), f32x4.splat(20.0f32))
    let swiz = clamped.yxzw
    let d = vec.dot(swiz, quot_v)

    var fbuf: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    f32x4.store(inout fbuf, 0usize, clamped)
    let reloaded = f32x4.load(fbuf, 0usize)

    let ia = i32x4.new(2, 4, 6, 8)
    let ib = i32x4.splat(3)
    let ic = (ia +% ib) *% i32x4.splat(2) -% i32x4.splat(1)
    let isum = vec.sum(ic)

    let d2 = f64x2.new(1.5, 2.5) + f64x2.splat(0.5)
    let p2 = f32x2.new(1.0f32, 2.0f32) + f32x2.splat(3.0f32)
    let p3 = f32x3.new(1.0f32, 2.0f32, 3.0f32) * f32x3.splat(2.0f32)

    let m = i32x4.new(-1, 0, -1, 0)
    let bm = vec.bitmask(m)
    let has_any = if vec.any(m) { 1 } else { 0 }
    let has_all = if vec.all(i32x4.splat(1)) { 1 } else { 0 }
    let sel = vec.select(m, a, b)

    i32.trunc(d + rounded[0usize] + reloaded[0usize] + f32.trunc(d2[0usize]) + p2[1usize] + p3[2usize] + sel[0usize]) + isum + i32.trunc(bm) + has_any + has_all
}

pub fn main() -> i32 {
    simd_compute(2.0f32)
}
)";

constexpr std::string_view kTableSoaProgram = R"(module parity_table

table Entity {
    x: f32,
    y: f32,
    hp: i32,
}

pub fn main() -> i32 needs Alloc {
    var tbl = Table.[Entity].new(8usize)
    let id0 = Table.insert(inout tbl, Entity.{ x: 1.0f32, y: 2.0f32, hp: 10 })
    let id1 = Table.insert(inout tbl, Entity.{ x: 3.0f32, y: 4.0f32, hp: 20 })
    let id2 = Table.insert(inout tbl, Entity.{ x: 5.0f32, y: 6.0f32, hp: 30 })

    // Verify multi-float column Table.each and row index arg 0.
    Table.each(inout tbl.col.hp, in tbl.col.x, in tbl.col.y, |row_i, inout hp, in x, in y| {
        hp = hp + i32.trunc(x + y) + i32.trunc(row_i)
    })

    let col_x0 = i32.trunc(tbl.col.x[0usize])
    let same_id = if id0 == id0 { 1 } else { 0 }
    let diff_id = if id0 != id1 { 1 } else { 0 }
    let alive_before = if Table.is_alive(tbl, id1) { 1 } else { 0 }
    let removed = if Table.remove(inout tbl, id1) { 1 } else { 0 }
    let alive_after = if Table.is_alive(tbl, id1) { 1 } else { 0 }

    let r0 = match Table.get(tbl, id0) {
        .Some(e) => e.hp,
        .None => 0,
    }
    let r2 = match Table.get(tbl, id2) {
        .Some(e) => e.hp,
        .None => 0,
    }
    let stale = match Table.get(tbl, id1) {
        .Some(e) => e.hp,
        .None => 0,
    }

    // Verify Table.clear prevents ABA resurrection and Table.push returns usize row index.
    Table.clear(inout tbl)
    let pushed_idx = Table.push(inout tbl, Entity.{ x: 9.0f32, y: 1.0f32, hp: 7 })
    let aba_resurrected = if Table.is_alive(tbl, id0) { 100 } else { 0 }

    r0 + r2 + stale + col_x0 + same_id + diff_id + alive_before + removed - alive_after + i32.trunc(Table.len(tbl)) + i32.trunc(pushed_idx) + aba_resurrected
}
)";

constexpr std::string_view kDynLinkAbiProgram = R"(module parity_dynlink_abi

@extern("C")
fn ext_mix_args(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, x: f64, y: f64) -> i32

@extern("C")
fn abs(v: i32) -> i32

@extern("C", symbol = "printf", variadic_after = 1)
fn c_printf(fmt: CStr, n: i32, x: f64) -> i32

pub fn helper_six_args(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) -> i32 {
    a + b + c + d + e + f
}

pub fn main() -> i32 needs Ffi {
    let local_sum = helper_six_args(1, 2, 3, 4, 5, 6)
    let r1 = ext_mix_args(1, 2, 3, 4, 5, 6, 1.5, 2.5)
    let r2 = abs(-local_sum)
    let _ = c_printf("%d %f\n", local_sum, 3.25)
    r1 + r2
}
)";

constexpr std::string_view kFallibleMainOkProgram = R"(module parity_fallible_main_ok

enum AppErr {
    Bad,
}

table Boxed {
    v: i32,
}

fn compute(flag: bool) -> i32 needs Alloc fails AppErr {
    if flag {
        fail AppErr.Bad
    }
    var t = Table.[Boxed].new(4usize)
    let id = Table.insert(inout t, Boxed.{ v: 42 })
    match Table.get(t, id) {
        .Some(r) => r.v,
        .None => 0,
    }
}

pub fn main() -> i32 needs Alloc fails AppErr {
    compute(false)?
}
)";

constexpr std::string_view kFallibleMainErrProgram = R"(module parity_fallible_main_err

enum AppErr {
    Bad,
}

fn fail_now() -> i32 fails AppErr {
    fail AppErr.Bad
}

pub fn main() -> i32 fails AppErr {
    fail_now()?
}
)";

constexpr std::string_view kQemuLiveAllInOneProgram = R"(module parity_live_all

import std/mem as mem

enum CalcErr {
    ZeroDiv,
}

fn safe_div(a: i32, b: i32) -> i32 fails CalcErr {
    if b == 0 {
        fail CalcErr.ZeroDiv
    }
    a / b
}

@flat
struct LiveBump {
    buf: [u8; 4096],
    used: usize,
    allocs: usize,
    reallocs: usize,
}

impl LiveBump {
    fn new() -> LiveBump {
        LiveBump.{ ..zeroed }
    }
}

impl mem.Allocator for LiveBump {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.allocs = self.allocs + 1usize
        let eff_align = if align < 16usize { 16usize } else { align }
        let base = usize.trunc(u64.trunc(Sys.slice_ptr(Slice.as_view(self.buf))))
        let cur = base + self.used
        let rem = cur % eff_align
        let pad = if rem == 0usize { 0usize } else { eff_align - rem }
        let start_off = self.used + pad
        let eff_sz = if size == 0usize { 16usize } else { size }
        if (start_off + eff_sz) > 4096usize {
            fail mem.AllocError.OutOfMemory
        }
        self.used = start_off + eff_sz
        mem.AllocBlock.{ ptr: base + start_off, size: eff_sz, align: eff_align }
    }
    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        self.reallocs = self.reallocs + 1usize
        let _ = block
        LiveBump.alloc(inout self, new_size, new_align)?
    }
    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        let _ = block
    }
    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        let _ = block
        let _ = offset
    }
    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        let _ = block
        let _ = offset
        let _ = src
    }
}

table Score {
    val: i32,
    wx: f32,
    wy: f32,
}

fn call_fn(f: fn(i32) -> i32, x: i32) -> i32 {
    f(x)
}

pub fn main() -> i32 needs Alloc {
    // 1. Closure capture: (5 + 7) = 12
    let k: i32 = 7
    let c1 = call_fn(|x: i32| -> i32 { x + k }, 5)

    // 2. Error union: 20/4 = 5, 10/0 caught as 3 => 8
    let e1 = safe_div(20, 4) catch |_| { 0 }
    let e2 = safe_div(10, 0) catch |_| { 3 }

    // 3. NEON SIMD: floor(1.8)=1, ceil(1.2)=2, round(2.5)=3, trunc(1.9)=1 => 7; swizzle yxzw ok => 1
    let vf = f32x4.new(1.8f32, 1.2f32, 2.5f32, 1.9f32)
    let r_check = i32.trunc(vec.floor(vf)[0usize]) + i32.trunc(vec.ceil(vf)[1usize]) + i32.trunc(vec.round(vf)[2usize]) + i32.trunc(vec.trunc(vf)[3usize])
    let sw_v = f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32).yxzw
    let sw_ok = if (i32.trunc(sw_v[0usize]) == 2) and (i32.trunc(sw_v[1usize]) == 1) { 1 } else { 0 }

    // 4. Table SoA + multi-float Table.each + row index + Id == + Table.clear ABA check
    var tbl = Table.[Score].new(4usize)
    let id0 = Table.insert(inout tbl, Score.{ val: 4, wx: 1.0f32, wy: 2.0f32 })
    let id1 = Table.insert(inout tbl, Score.{ val: 6, wx: 3.0f32, wy: 4.0f32 })
    var t_sum: i32 = 0
    Table.each(in tbl.col.val, in tbl.col.wx, in tbl.col.wy, |idx, in v_in, in wx, in wy| {
        // row 0: 0 + 4 + 1 + 2 = 7; row 1: 1 + 6 + 3 + 4 = 14 => 21
        t_sum = t_sum + i32.trunc(idx) + v_in + i32.trunc(wx) + i32.trunc(wy)
    })
    let id_eq_ok = if (id0 == id0) and (id0 != id1) { 1 } else { 0 }
    Table.clear(inout tbl)
    let pushed_i = Table.push(inout tbl, Score.{ val: 9, wx: 0.0f32, wy: 0.0f32 })
    let no_aba = if (!Table.is_alive(tbl, id0)) and (tbl.col.val[pushed_i] == 9) and (Table.len(tbl) == 1usize) { 1 } else { 0 }

    // 5. Scoped with Alloc executing real Table allocations through LiveBump
    var bump = LiveBump.new()
    var scoped_val: i32 = 0
    with Alloc = bump {
        defer { scoped_val = scoped_val + 1 }
        var scoped_tbl = Table.[Score].new(4usize)
        let sid = Table.insert(inout scoped_tbl, Score.{ val: 3, wx: 0.0f32, wy: 0.0f32 })
        let got = match Table.get(scoped_tbl, sid) {
            .Some(r) => r.val,
            .None => 0,
        }
        scoped_val = scoped_val + got
    }
    let alloc_called = if (bump.allocs + bump.reallocs) > 0usize { 1 } else { 0 }

    // Sum: c1(12) + e1(5) + e2(3) + r_check(7) + sw_ok(1) + t_sum(21) + id_eq_ok(1) + no_aba(1) + scoped_val(4) + alloc_called(1) = 56
    c1 + e1 + e2 + r_check + sw_ok + t_sum + id_eq_ok + no_aba + scoped_val + alloc_called
}
)";

TEST(NativeAarch64PeMachoParityTest, ClosuresParityAcrossAllSixTargetsAndBothCompilers)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_parity_closures");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "closures.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kClosuresProgram));

    std::vector<CompilerUnderTest> compilers;
    ASSERT_NO_FATAL_FAILURE(collectCompilers(compilers));

    for (const auto& comp : compilers) {
        for (const auto& target : allSixTargets()) {
            const auto outPath = guard.path() / (comp.label + "_" + target + ".bin");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, srcPath, target, outPath));

            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(outPath, target, bytes));

            std::string disasm;
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(outPath, comp.label + "/" + target, &disasm));
            if (!disasm.empty()) {
                if (isAarch64Target(target)) {
                    EXPECT_NE(disasm.find("blr"), std::string::npos)
                        << comp.label << "/" << target << " missing AArch64 indirect closure call (blr)";
                    EXPECT_NE(disasm.find("stp\tx29, x30"), std::string::npos)
                        << comp.label << "/" << target << " missing AAPCS64 frame prologue";
                } else {
                    EXPECT_TRUE(disasm.find("callq\t*%") != std::string::npos
                                || disasm.find("call\t*%") != std::string::npos)
                        << comp.label << "/" << target << " missing x86-64 indirect closure call:\n"
                        << disasm;
                }
            }
        }
    }
}

TEST(NativeAarch64PeMachoParityTest, ErrorUnionsDeferAndOptionParityAcrossAllSixTargets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_parity_errors");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "errors.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kErrorUnionsProgram));

    std::vector<CompilerUnderTest> compilers;
    ASSERT_NO_FATAL_FAILURE(collectCompilers(compilers));

    for (const auto& comp : compilers) {
        for (const auto& target : allSixTargets()) {
            const auto outPath = guard.path() / (comp.label + "_" + target + ".bin");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, srcPath, target, outPath));

            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(outPath, target, bytes));
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(outPath, comp.label + "/" + target));
        }
    }
}

TEST(NativeAarch64PeMachoParityTest, ScopedWithAllocParityAcrossAllSixTargets)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_parity_with_alloc");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto manifestPath = guard.path() / "stria.toml";
    const auto srcPath = guard.path() / "src" / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(manifestPath,
                                         "[package]\n"
                                         "name = \"parity_with_alloc\"\n"
                                         "version = \"0.1.0\"\n"
                                         "edition = \"2026\"\n"
                                         "entry = \"src/main.stria\"\n"
                                         "ffi_modules = [\"parity_with_alloc\"]\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kWithAllocProgram));

    std::vector<CompilerUnderTest> compilers;
    ASSERT_NO_FATAL_FAILURE(collectCompilers(compilers));

    for (const auto& comp : compilers) {
        for (const auto& target : allSixTargets()) {
            const auto outPath = guard.path() / (comp.label + "_" + target + ".bin");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, manifestPath, target, outPath));

            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(outPath, target, bytes));
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(outPath, comp.label + "/" + target));
        }

#if defined(__linux__) && defined(__x86_64__)
        // Verify live execution on Linux x86-64: outer ok (17) + inner catch (4) + defer (3) + outer_ok (1) + inner_ok
        // (1) = 26.
        const auto hostExe = guard.path() / (comp.label + "_with_alloc_x64");
        ASSERT_NO_FATAL_FAILURE(compileProgram(comp, manifestPath, "x86_64-linux-elf", hostExe));
        const ProcResult run = runCommand({hostExe.string()});
        EXPECT_EQ(run.exitCode, 26) << comp.label << " live x86-64 with Alloc returned " << run.exitCode
                                    << " stderr: " << run.stderrText;
#endif
    }
}

TEST(NativeAarch64PeMachoParityTest, SimdNeonAndSseParityAcrossAllSixTargets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_parity_simd");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "simd.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSimdProgram));

    std::vector<CompilerUnderTest> compilers;
    ASSERT_NO_FATAL_FAILURE(collectCompilers(compilers));

    for (const auto& comp : compilers) {
        for (const auto& target : allSixTargets()) {
            const auto outPath = guard.path() / (comp.label + "_" + target + ".bin");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, srcPath, target, outPath));

            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(outPath, target, bytes));

            std::string disasm;
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(outPath, comp.label + "/" + target, &disasm));
            if (!disasm.empty()) {
                if (isAarch64Target(target)) {
                    EXPECT_NE(disasm.find("fadd"), std::string::npos)
                        << comp.label << "/" << target << " missing NEON fadd";
                    EXPECT_NE(disasm.find("fmul"), std::string::npos)
                        << comp.label << "/" << target << " missing NEON fmul";
                    EXPECT_NE(disasm.find("fmla"), std::string::npos)
                        << comp.label << "/" << target << " missing NEON fmla";
                    EXPECT_NE(disasm.find("fsqrt"), std::string::npos)
                        << comp.label << "/" << target << " missing NEON fsqrt";
                    EXPECT_NE(disasm.find("frintm"), std::string::npos)
                        << comp.label << "/" << target << " missing NEON frintm (floor)";
                    EXPECT_NE(disasm.find("frintp"), std::string::npos)
                        << comp.label << "/" << target << " missing NEON frintp (ceil)";
                    EXPECT_NE(disasm.find("frinta"), std::string::npos)
                        << comp.label << "/" << target << " missing NEON frinta (round)";
                    EXPECT_NE(disasm.find("frintz"), std::string::npos)
                        << comp.label << "/" << target << " missing NEON frintz (trunc)";
                    EXPECT_NE(disasm.find("dup"), std::string::npos)
                        << comp.label << "/" << target << " missing NEON dup";
                } else {
                    EXPECT_NE(disasm.find("addps"), std::string::npos)
                        << comp.label << "/" << target << " missing SSE addps";
                    EXPECT_NE(disasm.find("mulps"), std::string::npos)
                        << comp.label << "/" << target << " missing SSE mulps";
                    EXPECT_NE(disasm.find("sqrtps"), std::string::npos)
                        << comp.label << "/" << target << " missing SSE sqrtps";
                    EXPECT_TRUE(disasm.find("roundps") != std::string::npos
                                || disasm.find("cvttss2si") != std::string::npos)
                        << comp.label << "/" << target << " missing SSE rounding instruction";
                    EXPECT_NE(disasm.find("paddd"), std::string::npos)
                        << comp.label << "/" << target << " missing SSE paddd";
                    EXPECT_NE(disasm.find("addpd"), std::string::npos)
                        << comp.label << "/" << target << " missing SSE addpd";
                }
            }
        }
    }
}

TEST(NativeAarch64PeMachoParityTest, TableSoaParityAcrossAllSixTargets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_parity_table");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "table_soa.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kTableSoaProgram));

    std::vector<CompilerUnderTest> compilers;
    ASSERT_NO_FATAL_FAILURE(collectCompilers(compilers));

    for (const auto& comp : compilers) {
        for (const auto& target : allSixTargets()) {
            const auto outPath = guard.path() / (comp.label + "_" + target + ".bin");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, srcPath, target, outPath));

            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(outPath, target, bytes));
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(outPath, comp.label + "/" + target));
        }
    }
}

TEST(NativeAarch64PeMachoParityTest, DynamicLinkingAndAbiParityAcrossAllSixTargets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_parity_dynlink");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "dynlink.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kDynLinkAbiProgram));

    std::vector<CompilerUnderTest> compilers;
    ASSERT_NO_FATAL_FAILURE(collectCompilers(compilers));

    for (const auto& comp : compilers) {
        // 1. AArch64 Linux & FreeBSD dynamic ELF64 with PT_INTERP, PT_DYNAMIC, PLT/GOT, RELRO, DT_NEEDED, DT_RUNPATH.
        for (const std::string& elfTarget : {std::string("aarch64-linux-elf"), std::string("aarch64-freebsd-elf")}) {
            const auto outPath = guard.path() / (comp.label + "_" + elfTarget + "_dyn");
            ASSERT_NO_FATAL_FAILURE(
                compileProgram(comp, srcPath, elfTarget, outPath, {"--link", "m", "--rpath", "/opt/stria/lib"}));

            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(outPath, elfTarget, bytes));

            const uint64_t phoff = readLe64(bytes, 32U);
            const uint16_t phentsize = readLe16(bytes, 54U);
            const uint16_t phnum = readLe16(bytes, 56U);
            ASSERT_GE(phentsize, 56U) << comp.label << "/" << elfTarget;
            ASSERT_GT(phnum, 0U) << comp.label << "/" << elfTarget;
            ASSERT_LE(phoff, bytes.size()) << comp.label << "/" << elfTarget;
            ASSERT_LE(static_cast<uint64_t>(phnum) * static_cast<uint64_t>(phentsize), bytes.size() - phoff)
                << comp.label << "/" << elfTarget;

            bool sawInterp = false;
            bool sawDynamic = false;
            bool sawRelro = false;
            bool sawStack = false;
            bool sawNote = false;
            for (uint16_t i = 0; i < phnum; ++i) {
                const uint32_t pType =
                    readLe32(bytes, static_cast<size_t>(phoff) + (static_cast<size_t>(i) * phentsize));
                if (pType == 3U) {
                    sawInterp = true;
                } else if (pType == 2U) {
                    sawDynamic = true;
                } else if (pType == 0x6474E552U) {
                    sawRelro = true;
                } else if (pType == 0x6474E551U) {
                    sawStack = true;
                } else if (pType == 4U) {
                    sawNote = true;
                }
            }
            EXPECT_TRUE(sawInterp) << comp.label << "/" << elfTarget << " missing PT_INTERP";
            EXPECT_TRUE(sawDynamic) << comp.label << "/" << elfTarget << " missing PT_DYNAMIC";
            EXPECT_TRUE(sawRelro) << comp.label << "/" << elfTarget << " missing PT_GNU_RELRO";
            EXPECT_TRUE(sawStack) << comp.label << "/" << elfTarget << " missing PT_GNU_STACK";
            if (elfTarget == "aarch64-freebsd-elf") {
                EXPECT_TRUE(sawNote) << comp.label << " FreeBSD AArch64 missing PT_NOTE";
            }

            if (StriaTest::hasExecutableInPath("readelf")) {
                const ProcResult re = runCommand({"readelf", "-W", "-l", "-d", outPath.string()});
                ASSERT_EQ(re.exitCode, 0) << re.stderrText;
                EXPECT_NE(re.stdoutText.find("INTERP"), std::string::npos) << re.stdoutText;
                EXPECT_NE(re.stdoutText.find("DYNAMIC"), std::string::npos) << re.stdoutText;
                EXPECT_NE(re.stdoutText.find("NEEDED"), std::string::npos) << re.stdoutText;
                EXPECT_NE(re.stdoutText.find("libm.so"), std::string::npos) << re.stdoutText;
                EXPECT_NE(re.stdoutText.find("libc.so"), std::string::npos) << re.stdoutText;
                EXPECT_NE(re.stdoutText.find("RUNPATH"), std::string::npos) << re.stdoutText;
                EXPECT_NE(re.stdoutText.find("/opt/stria/lib"), std::string::npos) << re.stdoutText;
            }
            std::string disasm;
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(outPath, comp.label + "/" + elfTarget, &disasm));
            if (!disasm.empty()) {
                EXPECT_NE(disasm.find("adrp"), std::string::npos)
                    << comp.label << "/" << elfTarget << " missing PLT adrp";
                EXPECT_NE(disasm.find("br\tx16"), std::string::npos)
                    << comp.label << "/" << elfTarget << " missing PLT br x16";
            }
        }

        // 2. Windows PE32+ multi-DLL IAT + Win64 ABI (shadow space, >4 stack args, FF 15 indirect IAT call).
        {
            const auto pePath = guard.path() / (comp.label + "_win64_dyn.exe");
            ASSERT_NO_FATAL_FAILURE(
                compileProgram(comp, srcPath, "x86_64-windows-pe", pePath, {"--link", "c", "--link", "user32"}));
            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(pePath, "x86_64-windows-pe", bytes));

            const uint32_t peOff = readLe32(bytes, 0x3CU);
            const size_t optOff = static_cast<size_t>(peOff) + 24U;
            const size_t dataDirOff = optOff + 112U;
            ASSERT_LE(dataDirOff + (13U * 8U), bytes.size()) << comp.label << " PE32+ data directory truncated";
            const uint32_t numDataDirs = readLe32(bytes, optOff + 108U);
            ASSERT_GE(numDataDirs, 13U) << comp.label << " PE32+ NumberOfRvaAndSizes < 13";
            const uint32_t importRva = readLe32(bytes, dataDirOff + 8U);
            const uint32_t importSize = readLe32(bytes, dataDirOff + 12U);
            const uint32_t iatRva = readLe32(bytes, dataDirOff + (12U * 8U));
            const uint32_t iatSize = readLe32(bytes, dataDirOff + (12U * 8U) + 4U);
            EXPECT_GT(importRva, 0U) << comp.label << " PE32+ missing Import Directory";
            EXPECT_GT(importSize, 0U) << comp.label << " PE32+ Import Directory size is 0";
            EXPECT_GT(iatRva, 0U) << comp.label << " PE32+ missing IAT directory";
            EXPECT_GT(iatSize, 0U) << comp.label << " PE32+ IAT size is 0";
            EXPECT_NE(bytes.find("ucrtbase.dll"), std::string::npos)
                << comp.label << " PE32+ expected --link c to normalize to ucrtbase.dll";
            EXPECT_NE(bytes.find("user32.dll"), std::string::npos) << comp.label << " PE32+ missing user32.dll import";
            EXPECT_EQ(bytes.find("c.dll"), std::string::npos)
                << comp.label << " PE32+ must not emit raw c.dll for --link c";
            EXPECT_NE(bytes.find("ext_mix_args"), std::string::npos) << comp.label << " PE32+ missing ext_mix_args";
            EXPECT_NE(bytes.find("abs"), std::string::npos) << comp.label << " PE32+ missing abs";

            std::string disasm;
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(pePath, comp.label + "/x86_64-windows-pe", &disasm));
            if (!disasm.empty()) {
                EXPECT_TRUE(disasm.find("callq\t*") != std::string::npos || disasm.find("call\t*") != std::string::npos)
                    << comp.label << " PE32+ missing indirect IAT call (FF 15)";
                EXPECT_TRUE(disasm.find("$0x20, %rsp") != std::string::npos
                            || disasm.find("$0x28, %rsp") != std::string::npos
                            || disasm.find("$0x30, %rsp") != std::string::npos
                            || disasm.find("$0x40, %rsp") != std::string::npos)
                    << comp.label << " PE32+ missing Win64 32-byte shadow space reservation";
            }
        }

        // 3. Windows COFF relocatable object with undefined extern symbols and IMAGE_REL_AMD64_REL32 (type == 4).
        {
            const auto coffPath = guard.path() / (comp.label + "_win64.obj");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, srcPath, "x86_64-windows-coff", coffPath));
            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(coffPath, "x86_64-windows-coff", bytes, true));
            EXPECT_NE(bytes.find("ext_mix_args"), std::string::npos) << comp.label << " COFF missing ext_mix_args";
            EXPECT_NE(bytes.find("abs"), std::string::npos) << comp.label << " COFF missing abs";

            const uint16_t numSections = readLe16(bytes, 2U);
            ASSERT_LE(20ULL + (static_cast<uint64_t>(numSections) * 40ULL), bytes.size());
            bool sawRel32 = false;
            for (uint16_t si = 0; si < numSections; ++si) {
                const size_t shOff = 20U + (static_cast<size_t>(si) * 40U);
                const std::string sname(bytes.data() + shOff, strnlen(bytes.data() + shOff, 8U));
                if (sname == ".text") {
                    const uint32_t ptrRel = readLe32(bytes, shOff + 24U);
                    const uint16_t numRel = readLe16(bytes, shOff + 32U);
                    ASSERT_GT(numRel, 0U) << comp.label << " COFF .text has no relocations";
                    ASSERT_LE(static_cast<uint64_t>(ptrRel) + (static_cast<uint64_t>(numRel) * 10ULL), bytes.size());
                    for (uint16_t ri = 0; ri < numRel; ++ri) {
                        const uint16_t rtype = readLe16(bytes, static_cast<size_t>(ptrRel) + (ri * 10U) + 8U);
                        if (rtype == 4U) { // IMAGE_REL_AMD64_REL32
                            sawRel32 = true;
                        }
                    }
                }
            }
            EXPECT_TRUE(sawRel32) << comp.label << " COFF .text missing IMAGE_REL_AMD64_REL32 (type 4)";
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(coffPath, comp.label + "/x86_64-windows-coff"));
        }

        // 4. macOS Mach-O 64 (ARM64 + x86-64) dynamic linking: LC_BUILD_VERSION, multi LC_LOAD_DYLIB, LC_RPATH,
        //    __TEXT,__stubs, __DATA,__got, LC_DYLD_INFO_ONLY, LC_SYMTAB, LC_DYSYMTAB (with indirect symtab).
        for (const std::string& machTarget : {std::string("aarch64-macos-macho"), std::string("x86_64-macos-macho")}) {
            const auto outPath = guard.path() / (comp.label + "_" + machTarget + "_dyn");
            ASSERT_NO_FATAL_FAILURE(
                compileProgram(comp, srcPath, machTarget, outPath,
                               {"--link", "pthread", "--link", "libz", "--rpath", "@executable_path/../lib"}));
            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(outPath, machTarget, bytes));

            const uint32_t ncmds = readLe32(bytes, 16U);
            const uint32_t sizeofcmds = readLe32(bytes, 20U);
            ASSERT_LE(32ULL + static_cast<uint64_t>(sizeofcmds), bytes.size());
            const size_t cmdsEnd = 32U + static_cast<size_t>(sizeofcmds);

            size_t pos = 32U;
            bool sawBuildVer = false;
            bool sawDyldInfo = false;
            bool sawSymtab = false;
            bool sawDysymtab = false;
            bool sawIndirectSyms = false;
            bool sawRpath = false;
            bool sawMain = false;
            bool sawDataSeg = false;
            bool sawLinkedit = false;
            uint32_t dylibCount = 0U;
            for (uint32_t i = 0; i < ncmds; ++i) {
                ASSERT_LE(pos + 8U, cmdsEnd);
                const uint32_t cmd = readLe32(bytes, pos);
                const uint32_t cmdsize = readLe32(bytes, pos + 4U);
                ASSERT_GE(cmdsize, 8U);
                ASSERT_LE(cmdsize, cmdsEnd - pos);
                if (cmd == 0x32U) {
                    sawBuildVer = true;
                } else if (cmd == 0x80000022U) {
                    sawDyldInfo = true;
                } else if (cmd == 0x02U) {
                    sawSymtab = true;
                } else if (cmd == 0x0BU) {
                    sawDysymtab = true;
                    if (cmdsize >= 64U) {
                        const uint32_t indOff = readLe32(bytes, pos + 56U);
                        const uint32_t nInd = readLe32(bytes, pos + 60U);
                        sawIndirectSyms = (indOff > 0U && nInd > 0U);
                    }
                } else if (cmd == 0x8000001CU) {
                    sawRpath = true;
                } else if (cmd == 0x80000028U) {
                    sawMain = true;
                } else if (cmd == 0x0CU) {
                    ++dylibCount;
                } else if (cmd == 0x19U && cmdsize >= 24U) {
                    const std::string segname(bytes.data() + pos + 8U, strnlen(bytes.data() + pos + 8U, 16U));
                    if (segname == "__DATA") {
                        sawDataSeg = true;
                    } else if (segname == "__LINKEDIT") {
                        sawLinkedit = true;
                    }
                }
                pos += cmdsize;
            }
            EXPECT_TRUE(sawBuildVer) << comp.label << "/" << machTarget << " missing LC_BUILD_VERSION";
            EXPECT_TRUE(sawDyldInfo) << comp.label << "/" << machTarget << " missing LC_DYLD_INFO_ONLY";
            EXPECT_TRUE(sawSymtab) << comp.label << "/" << machTarget << " missing LC_SYMTAB";
            EXPECT_TRUE(sawDysymtab) << comp.label << "/" << machTarget << " missing LC_DYSYMTAB";
            EXPECT_TRUE(sawIndirectSyms) << comp.label << "/" << machTarget << " missing indirect symbol table";
            EXPECT_TRUE(sawRpath) << comp.label << "/" << machTarget << " missing LC_RPATH";
            EXPECT_TRUE(sawMain) << comp.label << "/" << machTarget << " missing LC_MAIN";
            EXPECT_TRUE(sawDataSeg) << comp.label << "/" << machTarget << " missing __DATA segment";
            EXPECT_TRUE(sawLinkedit) << comp.label << "/" << machTarget << " missing __LINKEDIT segment";
            EXPECT_EQ(dylibCount, 2U) << comp.label << "/" << machTarget
                                      << " expected libSystem.B (deduped pthread) + libz dylib";
            EXPECT_NE(bytes.find("/usr/lib/libSystem.B.dylib"), std::string::npos) << comp.label << "/" << machTarget;
            EXPECT_NE(bytes.find("@rpath/libz.dylib"), std::string::npos) << comp.label << "/" << machTarget;
            EXPECT_EQ(bytes.find("liblibz.dylib"), std::string::npos)
                << comp.label << "/" << machTarget << " duplicated lib prefix on libz";
            EXPECT_EQ(bytes.find("libpthread.dylib"), std::string::npos)
                << comp.label << "/" << machTarget << " failed to normalize pthread to libSystem.B";
            EXPECT_NE(bytes.find("@executable_path/../lib"), std::string::npos) << comp.label << "/" << machTarget;
            EXPECT_NE(bytes.find("__stubs"), std::string::npos) << comp.label << "/" << machTarget;
            EXPECT_NE(bytes.find("__got"), std::string::npos) << comp.label << "/" << machTarget;
            EXPECT_NE(bytes.find("_ext_mix_args"), std::string::npos) << comp.label << "/" << machTarget;
            EXPECT_NE(bytes.find("_abs"), std::string::npos) << comp.label << "/" << machTarget;

            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(outPath, comp.label + "/" + machTarget));
        }
    }
}

TEST(NativeAarch64PeMachoParityTest, FallibleMainAndNonEmptyBssObjectRegressionAcrossAllSixTargets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_parity_fallible_bss");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto okSrc = guard.path() / "fallible_ok.stria";
    const auto errSrc = guard.path() / "fallible_err.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(okSrc, kFallibleMainOkProgram));
    ASSERT_TRUE(StriaTest::writeTextFile(errSrc, kFallibleMainErrProgram));

    std::vector<CompilerUnderTest> compilers;
    ASSERT_NO_FATAL_FAILURE(collectCompilers(compilers));

    std::string qemuBin;
    if (StriaTest::hasExecutableInPath("qemu-aarch64")) {
        qemuBin = "qemu-aarch64";
    } else if (StriaTest::hasExecutableInPath("qemu-aarch64-static")) {
        qemuBin = "qemu-aarch64-static";
    }

    for (const auto& comp : compilers) {
        // Fallible main() across all 6 targets (non-empty .bss from Table).
        for (const auto& target : allSixTargets()) {
            const auto outPath = guard.path() / (comp.label + "_fallible_" + target + ".bin");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, okSrc, target, outPath));
            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(outPath, target, bytes, target == "x86_64-windows-coff"));
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(outPath, comp.label + "/fallible/" + target));
        }

        // Mach-O 64 relocatable objects (--emit-obj) with non-empty .bss.
        for (const std::string& machTarget : {std::string("aarch64-macos-macho"), std::string("x86_64-macos-macho")}) {
            const auto objPath = guard.path() / (comp.label + "_bss_" + machTarget + ".o");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, okSrc, machTarget, objPath, {"--emit-obj"}));
            std::string bytes;
            ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(objPath, machTarget, bytes, true));
            EXPECT_NE(bytes.find("__bss"), std::string::npos) << comp.label << "/" << machTarget << " missing __bss";
            ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(objPath, comp.label + "/obj/" + machTarget));
        }

#if defined(__linux__) && defined(__x86_64__)
        // Live Linux x86-64 verification of fallible main Ok(42) -> exit 42 and fail -> exit 1.
        {
            const auto okExe = guard.path() / (comp.label + "_fallible_ok_x64");
            const auto errExe = guard.path() / (comp.label + "_fallible_err_x64");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, okSrc, "x86_64-linux-elf", okExe));
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, errSrc, "x86_64-linux-elf", errExe));

            const ProcResult rOk = runCommand({okExe.string()});
            EXPECT_EQ(rOk.exitCode, 42) << comp.label << " live x86-64 fallible main Ok returned " << rOk.exitCode;
            const ProcResult rErr = runCommand({errExe.string()});
            EXPECT_EQ(rErr.exitCode, 1) << comp.label << " live x86-64 fallible main Err returned " << rErr.exitCode;
        }
#endif

        // Live QEMU AArch64 verification of fallible main Ok(42) -> exit 42 and fail -> exit 1.
        if (!qemuBin.empty()) {
            const auto okExe = guard.path() / (comp.label + "_fallible_ok_a64");
            const auto errExe = guard.path() / (comp.label + "_fallible_err_a64");
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, okSrc, "aarch64-linux-elf", okExe));
            ASSERT_NO_FATAL_FAILURE(compileProgram(comp, errSrc, "aarch64-linux-elf", errExe));

            const ProcResult rOk = runCommand({qemuBin, okExe.string()});
            EXPECT_EQ(rOk.exitCode, 42) << comp.label << " fallible main Ok returned " << rOk.exitCode;
            const ProcResult rErr = runCommand({qemuBin, errExe.string()});
            EXPECT_EQ(rErr.exitCode, 1) << comp.label << " fallible main Err returned " << rErr.exitCode;
        }
    }
}

TEST(NativeAarch64PeMachoParityTest, Aarch64AllInOneStructuralAndGuardedQemuLiveExecution)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_parity_qemu_live");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto manifestPath = guard.path() / "stria.toml";
    const auto srcPath = guard.path() / "src" / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(manifestPath,
                                         "[package]\n"
                                         "name = \"parity_live_all\"\n"
                                         "version = \"0.1.0\"\n"
                                         "edition = \"2026\"\n"
                                         "entry = \"src/main.stria\"\n"
                                         "ffi_modules = [\"parity_live_all\"]\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kQemuLiveAllInOneProgram));

    std::vector<CompilerUnderTest> compilers;
    ASSERT_NO_FATAL_FAILURE(collectCompilers(compilers));

    std::string qemuBin;
    if (StriaTest::hasExecutableInPath("qemu-aarch64")) {
        qemuBin = "qemu-aarch64";
    } else if (StriaTest::hasExecutableInPath("qemu-aarch64-static")) {
        qemuBin = "qemu-aarch64-static";
    }

    for (const auto& comp : compilers) {
        const auto exePath = guard.path() / (comp.label + "_live_all_aarch64");
        ASSERT_NO_FATAL_FAILURE(compileProgram(comp, manifestPath, "aarch64-linux-elf", exePath));

        std::string bytes;
        ASSERT_NO_FATAL_FAILURE(verifyContainerHeader(exePath, "aarch64-linux-elf", bytes));

        std::string disasm;
        ASSERT_NO_FATAL_FAILURE(verifyObjdumpNoUnknown(exePath, comp.label + "/aarch64-linux-elf", &disasm));
        if (!disasm.empty()) {
            EXPECT_NE(disasm.find("svc\t#0"), std::string::npos) << comp.label << " missing Linux AArch64 svc #0";
            EXPECT_NE(disasm.find("blr"), std::string::npos) << comp.label << " missing closure blr";
            EXPECT_NE(disasm.find("frintm"), std::string::npos) << comp.label << " missing NEON frintm";
            EXPECT_NE(disasm.find("frintp"), std::string::npos) << comp.label << " missing NEON frintp";
            EXPECT_NE(disasm.find("frinta"), std::string::npos) << comp.label << " missing NEON frinta";
            EXPECT_NE(disasm.find("frintz"), std::string::npos) << comp.label << " missing NEON frintz";
        }

#if defined(__linux__) && defined(__x86_64__)
        const auto hostExe = guard.path() / (comp.label + "_live_all_x64");
        ASSERT_NO_FATAL_FAILURE(compileProgram(comp, manifestPath, "x86_64-linux-elf", hostExe));
        const ProcResult hostRun = runCommand({hostExe.string()});
        EXPECT_EQ(hostRun.exitCode, 56) << comp.label << " live x86-64 all-in-one returned " << hostRun.exitCode
                                        << " stderr: " << hostRun.stderrText;
#endif

        if (!qemuBin.empty()) {
            const ProcResult run = runCommand({qemuBin, exePath.string()});
            EXPECT_EQ(run.exitCode, 56) << comp.label << " QEMU live AArch64 execution returned " << run.exitCode
                                        << " stderr: " << run.stderrText;
        }
    }
}

} // namespace NativeAarch64PeMachoParityDetail
