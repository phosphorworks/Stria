// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#if defined(__linux__) && defined(__x86_64__)
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>
#endif

namespace NativeAarch64LirDetail {

#if defined(__linux__) && defined(__x86_64__)

using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::runCommandWithEnv;

std::string stdDirString()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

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

void verifyAarch64Container(const std::filesystem::path& path, std::string_view target, bool expectObject,
                            std::string& bytesOut)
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
    } else if (target == "aarch64-macos-macho") {
        EXPECT_EQ(readLe32(bytesOut, 0U), 0xFEEDFACFU); // MH_MAGIC_64
        EXPECT_EQ(readLe32(bytesOut, 4U), 0x0100000CU); // CPU_TYPE_ARM64
        EXPECT_EQ(readLe32(bytesOut, 12U), expectObject ? 1U : 2U);
    } else {
        FAIL() << "unknown AArch64 target: " << target;
    }
}

void assertNoReservedX18(std::string_view disasm, std::string_view label)
{
    auto isHexChar = [](char c) -> bool {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    };
    auto isRegChar = [](char c) -> bool {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
    };
    size_t inspectedInsns = 0U;
    size_t lineStart = 0U;
    while (lineStart < disasm.size()) {
        const size_t nl = disasm.find('\n', lineStart);
        const std::string_view line =
            (nl == std::string_view::npos) ? disasm.substr(lineStart) : disasm.substr(lineStart, nl - lineStart);
        lineStart = (nl == std::string_view::npos) ? disasm.size() : nl + 1U;
        size_t p = 0U;
        while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) {
            ++p;
        }
        const size_t hexStart = p;
        while (p < line.size() && isHexChar(line[p])) {
            ++p;
        }
        if (p == hexStart || p + 1U >= line.size() || line[p] != ':' || (line[p + 1U] != ' ' && line[p + 1U] != '\t')) {
            continue;
        }
        const size_t mnemTab = line.find('\t', p + 1U);
        if (mnemTab == std::string_view::npos) {
            continue;
        }
        ++inspectedInsns;
        const std::string_view ops = line.substr(mnemTab + 1U);
        for (const std::string_view reg : {"x18", "w18"}) {
            size_t pos = ops.find(reg);
            while (pos != std::string_view::npos) {
                const bool leftOk = (pos == 0U) || !isRegChar(ops[pos - 1U]);
                const bool rightOk = (pos + reg.size() >= ops.size()) || !isRegChar(ops[pos + reg.size()]);
                EXPECT_FALSE(leftOk && rightOk) << label << " used platform-reserved " << reg << " in: " << line;
                pos = ops.find(reg, pos + reg.size());
            }
        }
    }
    EXPECT_GT(inspectedInsns, 0U) << label << " inspected zero instructions in:\n" << disasm;
}

void verifyDisasmClean(const std::filesystem::path& path, std::string_view label, std::string& disasmOut)
{
    disasmOut.clear();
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
    EXPECT_EQ(dis.stdoutText.find("<unknown>"), std::string::npos) << label << " emitted undecodable instruction:\n"
                                                                   << dis.stdoutText;
    EXPECT_EQ(dis.stdoutText.find(".word"), std::string::npos) << label << " emitted invalid .word instruction:\n"
                                                               << dis.stdoutText;
    assertNoReservedX18(dis.stdoutText, label);
    disasmOut = dis.stdoutText;
}

std::string_view extractFunctionDisasm(std::string_view disasm, std::string_view fnName)
{
    const std::string header = "<" + std::string(fnName) + ">:";
    const size_t start = disasm.find(header);
    if (start == std::string_view::npos) {
        return {};
    }
    const size_t nextBlank = disasm.find("\n\n", start);
    if (nextBlank == std::string_view::npos) {
        return disasm.substr(start);
    }
    return disasm.substr(start, nextBlank - start);
}

void compileAarch64(const std::filesystem::path& nativeCompiler, const std::filesystem::path& srcPath,
                    std::string_view target, const std::filesystem::path& outPath, bool emitObj = false)
{
    std::vector<std::string> cmd = {
        nativeCompiler.string(), "build-native", srcPath.string(), "--target",
        std::string(target),     "-o",           outPath.string(),
    };
    if (emitObj) {
        cmd.push_back("--emit-obj");
    }
    const ProcResult res = runCommandWithEnv(
        cmd, {{"PATH", std::string("")}, {"STRIA_NO_CACHE", std::string("1")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(res.exitCode, 0) << "[" << target << (emitObj ? " obj" : "") << "] compile failed:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << "[" << target << (emitObj ? " obj" : "") << "] unexpected stderr:\n"
                                        << res.stderrText;
}

void verifyGuardedQemuParity(const std::filesystem::path& srcPath, const std::filesystem::path& linuxA64Bin,
                             const std::filesystem::path& workDir, std::string_view stem)
{
    if (!StriaTest::hasExecutableInPath("qemu-aarch64")) {
        return;
    }
    const auto cBin = workDir / (std::string(stem) + "_c11");
    const ProcResult cBuild = runCommandWithEnv({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult cRun = runCommand({cBin.string()});
    const ProcResult qRun = runCommand({"qemu-aarch64", linuxA64Bin.string()});
    EXPECT_EQ(qRun.exitCode, cRun.exitCode) << stem << " qemu stderr:\n" << qRun.stderrText;
    EXPECT_EQ(qRun.stdoutText, cRun.stdoutText) << stem;
}

constexpr std::string_view kLirOpsProgram = R"(module a64_lir_ops

struct Pair {
    a: i64,
    b: i64,
}

pub fn int_ops(a: i64, b: i64, u: u32, v: u32) -> i64 {
    let s = a + b
    let d = a - b
    let m = a * b
    let w = a +% b
    let sat = a +| b
    let sat_u = u -| v
    let q = a / (b | 1i64)
    let r = a % (b | 1i64)
    let q_or = div_or(a, b, 7i64)
    let r_or = rem_or(a, b, 9i64)
    let sh = (a << 3i64) ^ (b >> 2i64)
    let c1 = i64.from(u32.clz(u))
    let c2 = i64.from(u32.ctz(u))
    let c3 = i64.from(u32.popcnt(u))
    let c4 = i64.from(u32.reverse_bits(u))
    let sel = if a < b { s + d } else { m - w }
    sel + sat + i64.from(sat_u) + q + r + q_or + r_or + sh + c1 + c2 + c3 + c4
}

pub fn fp_ops(a: f64, b: f64, c: f64, x: f32) -> f64 {
    let fma_v = f64.fma(a, b, c)
    let sq = f64.sqrt(f64.max(fma_v, -fma_v)) + f64.from(f32.sqrt(gpu.abs(x)))
    let mn = f64.min(sq, a + b)
    let mx = f64.max(mn, c - b)
    let bits = bitcast.[u64](mx)
    let back = bitcast.[f64](bits ^ 0u64)
    let w = f64.from(x)
    let iv = i64.trunc(back)
    let fv = f64.from(iv)
    if back <= w { -fv } else { fv + w }
}

pub fn sum_slice_i32(xs: view [i32]) -> i64 {
    var acc: i64 = 0i64
    let n = Slice.len(xs)
    var i: usize = 0usize
    loop {
        if i >= n { break }
        acc = acc +% i64.from(xs[i])
        i = i + 1usize
    }
    acc
}

pub fn read_slice_checked(xs: view [i32], idx: usize) -> i32 {
    xs[idx]
}

pub fn forward_slice_i32(xs: view [i32], idx: usize) -> i64 {
    sum_slice_i32(xs) +% i64.from(read_slice_checked(xs, idx))
}

pub fn sum_arr_i64(arr: [i64; 4]) -> i64 {
    var acc: i64 = 0i64
    var i: usize = 0usize
    loop {
        if i >= 4usize { break }
        acc = acc +% arr[i]
        i = i + 1usize
    }
    acc
}

pub fn switch_i32(k: i32) -> i32 {
    match k {
        0 => 10,
        1 => 20,
        2 => 30,
        3 => 40,
        _ => 99,
    }
}

pub fn switch_signed(k: i64) -> i32 {
    match k {
        -2i64 => 11,
        0i64 => 22,
        1i64 => 33,
        2i64 => 44,
        _ => 99,
    }
}

pub fn bump_pair(inout p: Pair, delta: i64) -> i64 {
    p.a = p.a +% delta
    p.b = p.b +% (delta *% 2i64)
    p.a +% p.b
}

pub fn main() -> i32 {
    let arr = [1i64, 2i64, 3i64, 4i64]
    let s = sum_arr_i64(arr)
    let nums = [10, 20, 30, 40]
    let s32 = forward_slice_i32(Slice.as_view(nums), 2usize) +% sum_slice_i32(Slice.as_view(nums))
    var p = Pair.{ a: 5i64, b: 6i64 }
    let bp = bump_pair(inout p, 3i64)
    let r1 = int_ops(10i64, 3i64, 12u32, 5u32)
    let r2 = i64.trunc(fp_ops(2.0, 3.0, 4.0, 1.5f32))
    let r3 = i64.from(switch_signed(-2i64) + switch_i32(2))
    i32.trunc((s +% s32 +% bp +% r1 +% r2 +% r3) & 0x7Fi64)
}
)";

constexpr std::string_view kPressureAndInteropProgram = R"(module a64_lir_pressure

pub fn ast_neon_helper(x: f32) -> f32 {
    let a = f32x4.splat(x)
    let b = f32x4.splat(2.0f32)
    let c = a + b
    c.x
}

pub fn unit_param_helper(u: (), a: i64, b: i64) -> i64 {
    let _ = u
    (a *% 3i64) +% b
}

pub fn unit_fn_value_target(u: (), a: i64) -> i64 {
    let _ = u
    a *% 5i64 +% 1i64
}

pub fn call_unit_closure(f: fn((), i64) -> i64, x: i64) -> i64 {
    f((), x)
}

pub fn pressure_with_calls(a: i64, b: i64, x: f64, y: f64) -> i64 {
    let g0 = a +% 1i64
    let g1 = a +% 2i64
    let g2 = a +% 3i64
    let g3 = a +% 4i64
    let g4 = a +% 5i64
    let g5 = a +% 6i64
    let g6 = a +% 7i64
    let g7 = a +% 8i64
    let g8 = a +% 9i64
    let g9 = a +% 10i64
    let g10 = b +% 11i64
    let g11 = b +% 12i64
    let g12 = b +% 13i64
    let g13 = b +% 14i64
    let g14 = b +% 15i64
    let g15 = b +% 16i64
    let g16 = b +% 17i64
    let g17 = b +% 18i64
    let g18 = b +% 19i64
    let g19 = b +% 20i64
    let g20 = a ^ b
    let g21 = g0 +% g10
    let g22 = g1 +% g11
    let g23 = g2 +% g12
    let g24 = g3 +% g13
    let g25 = g4 +% g14
    let g26 = g5 +% g15

    let f0 = x + 1.0
    let f1 = x + 2.0
    let f2 = x + 3.0
    let f3 = x + 4.0
    let f4 = x + 5.0
    let f5 = y + 6.0
    let f6 = y + 7.0
    let f7 = y + 8.0
    let f8 = y + 9.0
    let f9 = y + 10.0

    // Call AST helper across all live GP and FP values to force callee-saved X19..X28, D8..D15, and spills.
    let nval = f64.from(ast_neon_helper(f32.trunc(f0 + f5)))

    let gsum = g0 +% g1 +% g2 +% g3 +% g4 +% g5 +% g6 +% g7 +% g8 +% g9 +%
        g10 +% g11 +% g12 +% g13 +% g14 +% g15 +% g16 +% g17 +% g18 +% g19 +%
        g20 +% g21 +% g22 +% g23 +% g24 +% g25 +% g26
    let fsum = nval + f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + f8 + f9
    gsum +% i64.trunc(fsum)
}

pub fn main() -> i32 {
    let r = pressure_with_calls(3i64, 5i64, 1.5, 2.5)
    let uval = unit_param_helper((), r, 7i64)
    let fn_val: fn((), i64) -> i64 = unit_fn_value_target
    let c1 = call_unit_closure(fn_val, 4i64)
    let c2 = call_unit_closure(|u: (), x: i64| -> i64 {
        let _ = u
        x +% 9i64
    }, 6i64)
    let neon = ast_neon_helper(4.0f32)
    i32.trunc((uval +% c1 +% c2 +% i64.trunc(neon)) & 0x7Fi64)
}
)";

constexpr std::string_view kFramesArgsSretEnumsProgram = R"(module a64_lir_abi_frames

struct Triple {
    x: i64,
    y: i64,
    z: i64,
}

enum CalcErr {
    Zero,
    Neg(i64),
}

enum Shape {
    Unit,
    Circle(i64),
    Rect(i64, i64),
}

pub fn make_triple(a: i64, b: i64, c: i64) -> Triple {
    Triple.{ x: a +% 1i64, y: b +% 2i64, z: c +% 3i64 }
}

pub fn sum_ten_gp(
    a0: i64, a1: i64, a2: i64, a3: i64, a4: i64,
    a5: i64, a6: i64, a7: i64, a8: i64, a9: i64,
) -> i64 {
    a0 +% a1 +% a2 +% a3 +% a4 +% a5 +% a6 +% a7 +% (a8 *% 2i64) +% (a9 *% 3i64)
}

pub fn sum_ten_fp(
    f0: f64, f1: f64, f2: f64, f3: f64, f4: f64,
    f5: f64, f6: f64, f7: f64, f8: f64, f9: f64,
) -> f64 {
    f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + (f8 * 2.0) + (f9 * 3.0)
}

@flat
struct Row64 {
    a0: i64,
    a1: i64,
    a2: i64,
    a3: i64,
    a4: i64,
    a5: i64,
    a6: i64,
    a7: i64,
}

@flat
struct Block512 {
    r0: Row64,
    r1: Row64,
    r2: Row64,
    r3: Row64,
    r4: Row64,
    r5: Row64,
    r6: Row64,
    r7: Row64,
}

fn make_row64(seed: i64) -> Row64 {
    Row64.{
        a0: seed,
        a1: seed +% 1i64,
        a2: seed +% 2i64,
        a3: seed +% 3i64,
        a4: seed +% 4i64,
        a5: seed +% 5i64,
        a6: seed +% 6i64,
        a7: seed +% 7i64,
    }
}

fn make_block512(seed: i64) -> Block512 {
    let r = make_row64(seed)
    Block512.{ r0: r, r1: r, r2: r, r3: r, r4: r, r5: r, r6: r, r7: r }
}

pub fn large_frame_512(seed: i64) -> i64 {
    var b = make_block512(seed)
    b.r7.a7 = b.r0.a0 +% 55i64
    b.r0.a0 +% b.r7.a7
}

pub fn large_frame_4096(seed: i64) -> i64 {
    let b0 = make_block512(seed)
    let b1 = make_block512(seed +% 1i64)
    let b2 = make_block512(seed +% 2i64)
    let b3 = make_block512(seed +% 3i64)
    let b4 = make_block512(seed +% 4i64)
    let b5 = make_block512(seed +% 5i64)
    let b6 = make_block512(seed +% 6i64)
    let b7 = make_block512(seed +% 7i64)
    let b8 = make_block512(seed +% 8i64)
    b0.r0.a0 +% b1.r1.a1 +% b2.r2.a2 +% b3.r3.a3 +% b4.r4.a4 +% b5.r5.a5 +% b6.r6.a6 +% b7.r7.a7 +% b8.r7.a7
}

pub fn checked_calc(a: i64, b: i64) -> i64 fails CalcErr {
    if b == 0i64 {
        fail CalcErr.Zero
    }
    if a < 0i64 {
        fail CalcErr.Neg(a)
    }
    a / b
}

pub fn run_calc_chain(a: i64, b: i64) -> i64 fails CalcErr {
    let q = checked_calc(a, b)?
    q *% 2i64
}

pub fn eval_option_and_enum(flag: bool, v: i64) -> i64 {
    let opt = if flag { Option.[i64].Some(v +% 4i64) } else { Option.[i64].None }
    let ov = match opt {
        .Some(x) => x,
        .None => 7i64,
    }
    let sh = if flag { Shape.Rect(v, 3i64) } else { Shape.Circle(v) }
    let sv = match sh {
        .Unit => 0i64,
        .Circle(r) => r *% r,
        .Rect(w, h) => w *% h,
    }
    ov +% sv
}

pub fn main() -> i32 {
    let t = make_triple(10i64, 20i64, 30i64)
    let gp = sum_ten_gp(1i64, 2i64, 3i64, 4i64, 5i64, 6i64, 7i64, 8i64, 9i64, 10i64)
    let fp = i64.trunc(sum_ten_fp(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0))
    let f1 = large_frame_512(5i64)
    let f2 = large_frame_4096(3i64)
    let c_ok = run_calc_chain(20i64, 4i64) catch |e| match e {
        .Zero => 1i64,
        .Neg(n) => -n,
    }
    let c_err = run_calc_chain(-6i64, 2i64) catch |e| match e {
        .Zero => 1i64,
        .Neg(n) => -n,
    }
    let oe = eval_option_and_enum(true, 5i64) +% eval_option_and_enum(false, 4i64)
    i32.trunc((t.x +% t.y +% t.z +% gp +% fp +% f1 +% f2 +% c_ok +% c_err +% oe) & 0x7Fi64)
}
)";

constexpr std::string_view kDropVecAllocProgram = R"(module a64_lir_drop_rt

import std/mem as mem

struct Triple {
    a: u64,
    b: u64,
    c: u64,
}

struct OwnedBox {
    items: Vec[String],
    label: String,
    tag: u64,
}

enum Payload {
    Empty,
    Text(String),
    List(Vec[u64]),
}

enum WorkErr {
    Failed,
}

@flat
struct CountingAlloc {
    buf: [u8; 2048],
    used: usize,
    allocs: u64,
    frees: u64,
}

impl CountingAlloc {
    fn new() -> CountingAlloc {
        CountingAlloc.{ ..zeroed }
    }
}

impl mem.Allocator for CountingAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.allocs = self.allocs +% 1u64
        let eff_align = if align < 16usize { 16usize } else { align }
        let base = usize.trunc(u64.trunc(Sys.slice_ptr(Slice.as_view(self.buf))))
        let cur = base + self.used
        let rem = cur % eff_align
        let pad = if rem == 0usize { 0usize } else { eff_align - rem }
        let start_off = self.used + pad
        let eff_sz = if size == 0usize { 16usize } else { size }
        if (start_off + eff_sz) > 2048usize {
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
        let _ = block
        CountingAlloc.alloc(inout self, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        if block.ptr != 0usize {
            self.frees = self.frees +% 1u64
        }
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

pub fn drop_composites(box_in: OwnedBox, p: Payload, inout opt_v: Option[Vec[u8]]) -> u64 needs Alloc {
    let arr: [String; 2] = [String.from_str("x"), String.from_str("y")]
    let tup: (String, Vec[u64]) = (String.from_str("t"), Vec.[u64].with_capacity(2usize))
    opt_v = .None
    let p_len: u64 = match p {
        .Empty => 0u64,
        .Text(s) => u64.from(String.len(s)),
        .List(v) => u64.from(Vec.len(v)),
    }
    box_in.tag +% p_len +% u64.from(String.len(box_in.label)) +% u64.from(String.len(arr[0usize])) +% u64.from(String.len(tup.0))
}

pub fn stack_buf_and_rodata_str(n: u64) -> usize needs Alloc {
    var live_gp: u64 = (n *% 3u64) +% 11u64
    var live_fp: f64 = f64.from(n) * 0.5f64 + 7.25f64
    var s = String.from_str("prefix_")
    for _ in 0u64..32u64 {
        String.push_str(inout s, "a64_chunk_")
    }
    String.push_char(inout s, 0x1F600u32)
    var v = Vec.[u64].with_capacity(4usize)
    for i in 0u64..n {
        Vec.push(inout v, i +% 1u64)
        live_gp = live_gp +% (i & 3u64)
    }
    var fv = Vec.[f64].with_capacity(2usize)
    for i in 0u64..n {
        Vec.push(inout fv, f64.from(i) + 1.5f64)
        live_fp = live_fp + 0.25f64
    }
    var pv = Vec.[Triple].new()
    for i in 0u64..12u64 {
        Vec.push(inout pv, Triple.{ a: i +% 1u64, b: i +% 2u64, c: i +% 3u64 })
    }
    let last_v = v[usize.trunc(n -% 1u64)]
    let last_fv = u64.trunc(fv[usize.trunc(n -% 1u64)])
    let last_pv = pv[11usize].c
    String.len(s) +% Vec.len(v) +% Vec.len(fv) +% Vec.len(pv) +% usize.trunc(live_gp +% u64.trunc(live_fp) +% last_v +% last_fv +% last_pv)
}

pub fn bulk_fill_and_copy(n: usize) -> usize needs Alloc {
    var dst = Vec.[u8].with_capacity(n)
    for _ in 0usize..n {
        Vec.push(inout dst, 0x5Au8)
    }
    var out = Vec.[u8].new()
    let len = Vec.len(dst)
    for i in 0usize..len {
        Vec.push(inout out, dst[i])
    }
    Vec.len(out) +% usize.from(out[0usize])
}

pub fn defer_errdefer_with_alloc(do_fail: bool) -> u64 needs Alloc fails WorkErr {
    var ca = CountingAlloc.new()
    var log_acc: u64 = 0u64
    with Alloc = ca {
        var v = Vec.[u64].with_capacity(4usize)
        var s = String.from_str("scoped")
        defer { log_acc = log_acc +% u64.from(Vec.len(v)) +% 10u64 }
        errdefer { log_acc = log_acc +% u64.from(String.len(s)) +% 100u64 }
        Vec.push(inout v, 7u64)
        Vec.push(inout v, 8u64)
        Vec.reserve(inout v, 16usize)
        String.push_str(inout s, "_work")
        if do_fail {
            fail WorkErr.Failed
        }
    }
    log_acc +% ca.allocs +% ca.frees
}

fn main() -> i32 needs Alloc {
    var items = Vec.[String].new()
    Vec.push(inout items, String.from_str("one"))
    let bx = OwnedBox.{ items: move items, label: String.from_str("lbl"), tag: 5u64 }
    var opt_v: Option[Vec[u8]] = .Some(Vec.[u8].with_capacity(4usize))
    let a = drop_composites(move bx, Payload.Text(String.from_str("hi")), inout opt_v)
    let b = stack_buf_and_rodata_str(40u64)
    let c = bulk_fill_and_copy(24usize)
    let d = defer_errdefer_with_alloc(false) catch |_| { 1u64 }
    let e = defer_errdefer_with_alloc(true) catch |_| { 2u64 }
    i32.trunc((a +% u64.from(b) +% u64.from(c) +% d +% e) & 0x7Fu64)
}
)";

// Exercises Table SoA, String.fmt, fmt.to, Scratch, BumpArena, TempVec, and TempStr on AArch64 LIR.
// Also covers Vec container ops, assert, and Str equality across all three targets.
constexpr std::string_view kTableFmtScratchVecProgram = R"(module a64_lir_table_fmt_scratch

table Dummy {
    pad: i32,
}

table Entity {
    hp: i64,
    label: String,
}

table Metric {
    score: i64,
    tag: String,
}

@flat
struct Pair {
    a: i64,
    b: i64,
}

pub fn sum_scores(scores: view [i64]) -> i64 {
    var total: i64 = 0i64
    for i in 0usize..Slice.len(scores) {
        total = total +% scores[i]
    }
    total
}

pub fn table_ops() -> i64 needs Alloc {
    var t = Table.[Entity].new(2usize)
    assert(Table.is_empty(t))
    assert(Table.capacity(t) >= 2usize)
    Table.reserve(inout t, 6usize)
    assert(Table.capacity(t) >= 6usize)

    let id0 = Table.insert(inout t, Entity.{ hp: 100i64, label: String.from_str("alpha") })
    let id1 = Table.insert(inout t, Entity.{ hp: 250i64, label: String.from_str("beta") })
    let id2 = Table.insert(inout t, Entity.{ hp: 400i64, label: String.from_str("gamma") })
    assert(Table.len(t) == 3usize)
    assert((id0 == id0) and (id0 != id1))
    assert(Table.is_alive(t, id0) and Table.is_alive(t, id1) and Table.is_alive(t, id2))

    var acc: i64 = 0i64
    match Table.get(t, id1) {
        .Some(row) => {
            acc = acc +% row.hp +% i64.from(String.len(row.label))
        }
        .None => {
            assert(false)
        }
    }

    assert(Table.remove(inout t, id1))
    assert(!Table.remove(inout t, id1))
    assert(!Table.is_alive(t, id1))
    assert(Table.len(t) == 2usize)
    match Table.get(t, id1) {
        .Some(_) => { assert(false) }
        .None => { acc = acc +% 7i64 }
    }

    // Re-insert reuses the freed slot with a bumped generation so stale id1 remains dead.
    let sparse_hp = t.col.hp[0usize]
    acc = acc +% sparse_hp
    let id3 = Table.insert(inout t, Entity.{ hp: 999i64, label: String.from_str("delta") })
    assert((id3 != id1) and (!Table.is_alive(t, id1)) and Table.is_alive(t, id3))
    match Table.get(t, id3) {
        .Some(row) => { acc = acc +% row.hp +% i64.from(String.len(row.label)) }
        .None => { assert(false) }
    }

    // Standalone TableRow drop with mismatched table_row_targets vs tables index.
    let standalone = Entity.{ hp: 11i64, label: String.from_str("owned_row") }
    acc = acc +% standalone.hp +% i64.from(String.len(standalone.label))

    Table.clear(inout t)
    assert(Table.is_empty(t))
    assert(!Table.is_alive(t, id0))
    assert(!Table.is_alive(t, id3))

    // Dense push + column slice projection.
    var m = Table.[Metric].new(2usize)
    let r0 = Table.push(inout m, Metric.{ score: 15i64, tag: String.from_str("m0") })
    let r1 = Table.push(inout m, Metric.{ score: 25i64, tag: String.from_str("m1") })
    let r2 = Table.push(inout m, Metric.{ score: 35i64, tag: String.from_str("m2") })
    assert((r0 == 0usize) and (r1 == 1usize) and (r2 == 2usize))
    acc = acc +% sum_scores(m.col.score)
    acc
}

pub fn fmt_and_str_eq(neg_i: i64, pos_u: u64, f_val: f64, f_small: f64, f_big: f64, f_32: f32) -> i64 needs Alloc {
    let s1 = String.fmt("i={} u={} f={} b={}", neg_i, pos_u, f_val, true)
    assert(String.as_str(s1) == "i=-42 u=123456789 f=-3.25 b=true")
    assert(String.as_str(s1) != "i=-42 u=123456789 f=-3.25 b=false")

    let s2 = String.fmt("s={} big={} z={} f32={}", f_small, f_big, 0.0, f_32)
    assert(String.as_str(s2) == "s=0.00125 big=1.25e+20 z=0 f32=1.5")

    var buf: [u8; 16] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    var dst = Slice.as_mut(inout buf)
    let ok_len = fmt.to(inout dst, "n={}!", 42i32) ?? 999usize
    assert((ok_len == 5usize) and (Slice.sub(Slice.as_view(buf), 0usize, ok_len) == "n=42!"))
    var dst2 = Slice.as_mut(inout buf)
    let ovf_len = fmt.to(inout dst2, "overflow_beyond_16_bytes_{}", 12345i32) ?? 777usize
    assert(ovf_len == 777usize)

    let opt_some: Option[i64] = .Some(19i64)
    let opt_none: Option[i64] = .None
    let v1 = opt_some ?? 1i64
    let v2 = opt_none ?? 23i64
    v1 +% v2 +% i64.from(String.len(s1)) +% i64.from(String.len(s2)) +% i64.from(ok_len) +% i64.from(ovf_len)
}

pub fn scratch_and_temp(base_n: i64) -> i64 needs Alloc {
    var outer = BumpArena.new(4096usize)
    var inner = BumpArena.new(2048usize)
    var acc: i64 = 0i64
    with Scratch = inout outer {
        var tv = TempVec.[i32].new()
        TempVec.reserve(inout tv, 8usize)
        TempVec.push(inout tv, 10)
        TempVec.push(inout tv, 30)
        TempVec.insert(inout tv, 1usize, 20)
        let extra: [i32; 2] = [40, 50]
        TempVec.extend_from_slice(inout tv, Slice.as_view(extra))
        let rem0 = TempVec.remove(inout tv, 1usize)
        let swp = TempVec.swap_remove(inout tv, 0usize)
        TempVec.resize(inout tv, 5usize, 7)

        var pv = TempVec.[Pair].new()
        TempVec.push(inout pv, Pair.{ a: base_n, b: base_n +% 5i64 })
        TempVec.push(inout pv, Pair.{ a: 3i64, b: 4i64 })

        with Scratch = inout inner {
            var ts_in = TempStr.fmt("in={}", base_n)
            TempStr.push_char(inout ts_in, 0x1F600u32)
            assert(TempStr.len(ts_in) == 9usize)
            acc = acc +% i64.from(TempStr.len(ts_in))
        }

        // Outer Scratch arena remains active after nested scope restores X28.
        var ts = TempStr.fmt("tv={}:{}:{}", rem0, swp, TempVec.len(tv))
        TempStr.push_char(inout ts, 33u32)
        assert(TempStr.as_str(ts) == "tv=20:10:5!")
        acc = acc +% i64.from(rem0) +% i64.from(swp) +% pv[0usize].b +% i64.from(TempStr.len(ts))
        for i in 0usize..TempVec.len(tv) {
            acc = acc +% i64.from(tv[i])
        }
    }
    acc
}

pub fn vec_container_ops() -> i64 needs Alloc {
    var acc: i64 = 0i64

    // Scalar 1B, 2B, 4B, 8B, and f64 resize (including stack-buf overflow past 256B and shrink).
    var vb = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout vb, 300usize, 0x11u8)
    Vec.resize(inout vb, 10usize, 0u8)
    acc = acc +% i64.from(vb[9usize]) +% i64.from(Vec.len(vb))

    var vh = Vec.[u16].new()
    Vec.resize(inout vh, 6usize, 300u16)
    acc = acc +% i64.from(vh[5usize])

    var vi = Vec.[i32].new()
    Vec.resize(inout vi, 4usize, 5)
    Vec.insert(inout vi, 0usize, 1)
    Vec.insert(inout vi, 2usize, 9)
    Vec.insert(inout vi, Vec.len(vi), 13)
    let r_mid = Vec.remove(inout vi, 2usize)
    let r_swp = Vec.swap_remove(inout vi, 0usize)
    let tail: [i32; 3] = [20, 30, 40]
    Vec.extend_from_slice(inout vi, Slice.as_view(tail))
    acc = acc +% i64.from(r_mid) +% i64.from(r_swp)
    for i in 0usize..Vec.len(vi) {
        acc = acc +% i64.from(vi[i])
    }

    var vf = Vec.[f64].new()
    Vec.resize(inout vf, 40usize, 2.5)
    acc = acc +% i64.trunc(vf[39usize] * 10.0)

    // Exercise droppable Vec push, insert, remove, and swap_remove.
    var vs = Vec.[String].new()
    Vec.push(inout vs, String.from_str("aa"))
    Vec.push(inout vs, String.from_str("bbb"))
    Vec.insert(inout vs, 1usize, String.from_str("cccc"))
    let s_rem = Vec.remove(inout vs, 0usize)
    let s_swp = Vec.swap_remove(inout vs, 0usize)
    acc = acc +% i64.from(String.len(s_rem)) +% i64.from(String.len(s_swp)) +% i64.from(Vec.len(vs))
    acc
}

fn main() -> i32 needs Alloc {
    let a = table_ops()
    let b = fmt_and_str_eq(-42i64, 123456789u64, -3.25, 0.00125, 1.25e20, 1.5f32)
    let c = scratch_and_temp(17i64)
    let d = vec_container_ops()
    i32.trunc((a +% b +% c +% d) & 0x7Fi64)
}
)";

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace NativeAarch64LirDetail

#if defined(__linux__) && defined(__x86_64__)

TEST(NativeAarch64LirTest, IntegerFloatBitopsSwitchAndSibAcrossAarch64Targets)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_ops");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "a64_lir_ops.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kLirOpsProgram));

    // Verify object emission across all three AArch64 targets and detailed ELF64 disassembly.
    std::string linuxObjDisasm;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto objPath = guard.path() / ("a64_lir_ops_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string dis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, std::string(target) + " obj", dis));
        if (target == "aarch64-linux-elf") {
            linuxObjDisasm = dis;
        }
    }

    if (!linuxObjDisasm.empty()) {
        const std::string_view intWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "int_ops");
        ASSERT_FALSE(intWin.empty()) << linuxObjDisasm;
        EXPECT_NE(intWin.find("adds\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("b.vs\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("smulh\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("csel\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("sdiv\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("msub\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("clz\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("rbit\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("cnt\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("addv\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("umov\t"), std::string_view::npos) << intWin;
        EXPECT_NE(intWin.find("brk\t#0"), std::string_view::npos) << intWin;

        const std::string_view fpWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "fp_ops");
        ASSERT_FALSE(fpWin.empty()) << linuxObjDisasm;
        EXPECT_NE(fpWin.find("fmadd\t"), std::string_view::npos) << fpWin;
        EXPECT_NE(fpWin.find("fmaxnm\t"), std::string_view::npos) << fpWin;
        EXPECT_NE(fpWin.find("fminnm\t"), std::string_view::npos) << fpWin;
        EXPECT_NE(fpWin.find("fsqrt\t"), std::string_view::npos) << fpWin;
        EXPECT_NE(fpWin.find("fabs\t"), std::string_view::npos) << fpWin;
        EXPECT_NE(fpWin.find("fneg\t"), std::string_view::npos) << fpWin;
        EXPECT_NE(fpWin.find("fcvt\t"), std::string_view::npos) << fpWin;
        EXPECT_NE(fpWin.find("fcvtzs\t"), std::string_view::npos) << fpWin;
        EXPECT_NE(fpWin.find("scvtf\t"), std::string_view::npos) << fpWin;
        EXPECT_NE(fpWin.find("fcmp\t"), std::string_view::npos) << fpWin;

        // Verify LI_LEA_SIB decodes scale from aux low byte (delta * 2 -> lsl #1).
        const std::string_view bumpWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "bump_pair");
        ASSERT_FALSE(bumpWin.empty()) << linuxObjDisasm;
        EXPECT_NE(bumpWin.find("lsl #1"), std::string_view::npos) << bumpWin;

        // Verify register-allocated indexed slice loop uses scaled address with zero x29 spill loads.
        const std::string_view sliceWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "sum_slice_i32");
        ASSERT_FALSE(sliceWin.empty()) << linuxObjDisasm;
        EXPECT_NE(sliceWin.find("lsl #2"), std::string_view::npos) << sliceWin;
        EXPECT_EQ(sliceWin.find("[x29,"), std::string_view::npos) << sliceWin;

        // Verify LIR slice-forwarding caller marshals view [i32] through CARG_SLICE_PTR into sum_slice_i32.
        const std::string_view fwdWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "forward_slice_i32");
        ASSERT_FALSE(fwdWin.empty()) << linuxObjDisasm;
        EXPECT_NE(fwdWin.find("bl\t"), std::string_view::npos) << fwdWin;

        // Verify dynamic-index slice bounds check emits unsigned compare + b.hs trap stub.
        const std::string_view chkWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "read_slice_checked");
        ASSERT_FALSE(chkWin.empty()) << linuxObjDisasm;
        EXPECT_NE(chkWin.find("b.hs\t"), std::string_view::npos) << chkWin;
        EXPECT_NE(chkWin.find("brk\t#0"), std::string_view::npos) << chkWin;

        // Verify signed 64-bit switch handles negative case (-2) and dense 32-bit switch emits LI_SWITCH b.eq chain.
        const std::string_view swWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "switch_signed");
        ASSERT_FALSE(swWin.empty()) << linuxObjDisasm;
        EXPECT_NE(swWin.find("#-0x2"), std::string_view::npos) << swWin;
        EXPECT_NE(swWin.find("csel\t"), std::string_view::npos) << swWin;
        const std::string_view sw32Win = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "switch_i32");
        ASSERT_FALSE(sw32Win.empty()) << linuxObjDisasm;
        EXPECT_NE(sw32Win.find("b.eq\t"), std::string_view::npos) << sw32Win;
    }

    // Verify all three executable AArch64 targets emit valid containers and clean disassembly.
    std::filesystem::path linuxExePath;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto outPath = guard.path() / ("a64_lir_ops_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, outPath, false));
        std::string binBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(outPath, target, false, binBytes));
        std::string exeDisasm;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(outPath, target, exeDisasm));
        if (target == "aarch64-linux-elf") {
            linuxExePath = outPath;
        }
    }
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxExePath, guard.path(), "a64_lir_ops"));
}

TEST(NativeAarch64LirTest, HighRegisterPressureCalleeSavedAndAstInterop)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_pressure");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "a64_lir_pressure.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kPressureAndInteropProgram));

    const auto objPath = guard.path() / "a64_lir_pressure.o";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, "aarch64-linux-elf", objPath, true));
    std::string objBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(objPath, "aarch64-linux-elf", true, objBytes));

    std::string disasm;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, "a64_lir_pressure.o", disasm));
    if (!disasm.empty()) {
        const std::string_view pWin = NativeAarch64LirDetail::extractFunctionDisasm(disasm, "pressure_with_calls");
        ASSERT_FALSE(pWin.empty()) << disasm;
        // High live-across-call pressure saves and restores AAPCS64 GP and FP callee-saved pairs.
        EXPECT_NE(pWin.find("stp\tx19, x20"), std::string_view::npos) << pWin;
        EXPECT_NE(pWin.find("ldp\tx19, x20"), std::string_view::npos) << pWin;
        EXPECT_NE(pWin.find("stp\td8, d9"), std::string_view::npos) << pWin;
        EXPECT_NE(pWin.find("ldp\td8, d9"), std::string_view::npos) << pWin;
        EXPECT_NE(pWin.find("bl\t"), std::string_view::npos) << pWin;
    }

    // Verify executable emission and byte-for-byte determinism across Linux, FreeBSD, and macOS AArch64.
    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_lir_pressure_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_lir_pressure_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxBin, guard.path(), "a64_lir_pressure"));
}

TEST(NativeAarch64LirTest, LargeFramesOverflowArgsSretOptionEnumsAndTryCatch)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_abi_frames");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "a64_lir_abi_frames.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kFramesArgsSretEnumsProgram));

    const auto objPath = guard.path() / "a64_lir_abi_frames.o";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, "aarch64-linux-elf", objPath, true));
    std::string objBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(objPath, "aarch64-linux-elf", true, objBytes));

    std::string disasm;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, "a64_lir_abi_frames.o", disasm));
    if (!disasm.empty()) {
        // Verify sret pointer uses X8 in make_triple.
        const std::string_view sretWin = NativeAarch64LirDetail::extractFunctionDisasm(disasm, "make_triple");
        ASSERT_FALSE(sretWin.empty()) << disasm;
        EXPECT_NE(sretWin.find("x8"), std::string_view::npos) << sretWin;

        // Verify 10-GP and 10-FP overflow argument functions read incoming stack args at [x29, #0x10] / [x29, #0x18].
        const std::string_view gp10Win = NativeAarch64LirDetail::extractFunctionDisasm(disasm, "sum_ten_gp");
        ASSERT_FALSE(gp10Win.empty()) << disasm;
        EXPECT_NE(gp10Win.find("[x29, #0x10]"), std::string_view::npos) << gp10Win;
        EXPECT_NE(gp10Win.find("[x29, #0x18]"), std::string_view::npos) << gp10Win;

        const std::string_view fp10Win = NativeAarch64LirDetail::extractFunctionDisasm(disasm, "sum_ten_fp");
        ASSERT_FALSE(fp10Win.empty()) << disasm;
        EXPECT_NE(fp10Win.find("[x29, #0x10]"), std::string_view::npos) << fp10Win;
        EXPECT_NE(fp10Win.find("[x29, #0x18]"), std::string_view::npos) << fp10Win;

        // Verify > 4096 B stack frame adjusts SP via materialized immediate (not truncated sub imm12).
        const std::string_view f4kWin = NativeAarch64LirDetail::extractFunctionDisasm(disasm, "large_frame_4096");
        ASSERT_FALSE(f4kWin.empty()) << disasm;
        EXPECT_NE(f4kWin.find("sub\tx16, x16, x17"), std::string_view::npos) << f4kWin;
    }

    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto exePath = guard.path() / ("a64_lir_abi_frames_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, exePath, false));
        std::string bytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(exePath, target, false, bytes));
        std::string exeDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(exePath, target, exeDis));
        if (target == "aarch64-linux-elf") {
            linuxBin = exePath;
        }
    }
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxBin, guard.path(), "a64_lir_abi_frames"));
}

TEST(NativeAarch64LirTest, DropVecStringDeferWithAllocStackBufAndBulkOpsAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_drop_rt");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "proj";
    std::filesystem::create_directories(projDir / "src");
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"([package]
name = "a64_lir_drop_rt"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["a64_lir_drop_rt"]
)"));
    const auto srcPath = projDir / "src" / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kDropVecAllocProgram));

    // Verify object emission and disassembly across Linux ELF64, FreeBSD ELF64, and Apple Silicon Mach-O64.
    std::string linuxObjDisasm;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto objPath = guard.path() / ("a64_lir_drop_rt_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string dis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, std::string(target) + " obj", dis));
        if (target == "aarch64-linux-elf") {
            linuxObjDisasm = dis;
        }
    }

    if (!linuxObjDisasm.empty()) {
        // Prove LIR lowered composite drop glue calls in drop_composites without AST fallback.
        const std::string_view dropWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "drop_composites");
        ASSERT_FALSE(dropWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(dropWin.find("sub\tsp, sp, x17"), std::string_view::npos) << dropWin;
        EXPECT_NE(dropWin.find("bl\t"), std::string_view::npos) << dropWin;
        EXPECT_NE(dropWin.find("adrp\t"), std::string_view::npos) << dropWin;

        // Prove LIR lowered IFLAG_RODATA_STR (adrp+add), inline Vec.push fast path + caller-save cold grow, and UTF-8
        // push without AST fallback.
        const std::string_view strWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "stack_buf_and_rodata_str");
        ASSERT_FALSE(strWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(strWin.find("sub\tsp, sp, x17"), std::string_view::npos) << strWin;
        EXPECT_NE(strWin.find("adrp\t"), std::string_view::npos) << strWin;
        EXPECT_NE(strWin.find("b.hs\t"), std::string_view::npos) << strWin;
        EXPECT_NE(strWin.find("stp\tx0, x1, [sp, #-0x10]!"), std::string_view::npos) << strWin;
        EXPECT_NE(strWin.find("bl\t"), std::string_view::npos) << strWin;

        // Prove LIR lowered bulk byte-fill and byte-copy loops via LI_VEC_RESERVE, LI_MEMSET_DYN, and LI_MEMCPY_DYN.
        const std::string_view bulkWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "bulk_fill_and_copy");
        ASSERT_FALSE(bulkWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(bulkWin.find("sub\tsp, sp, x17"), std::string_view::npos) << bulkWin;
        EXPECT_NE(bulkWin.find("adds\tx1, x1, x2"), std::string_view::npos) << bulkWin;
        EXPECT_NE(bulkWin.find("bl\t"), std::string_view::npos) << bulkWin;
        EXPECT_NE(linuxObjDisasm.find("#0x101, lsl #16"), std::string_view::npos) << linuxObjDisasm;

        // Prove LIR lowered with Alloc hook save/install/restore (adrp to .bss + adr for trampolines).
        const std::string_view allocWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "defer_errdefer_with_alloc");
        ASSERT_FALSE(allocWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(allocWin.find("sub\tsp, sp, x17"), std::string_view::npos) << allocWin;
        EXPECT_NE(allocWin.find("adrp\tx9"), std::string_view::npos) << allocWin;
        EXPECT_NE(allocWin.find("adr\tx10"), std::string_view::npos) << allocWin;
        EXPECT_NE(allocWin.find("bl\t"), std::string_view::npos) << allocWin;
    }

    // Verify executable emission, clean disassembly, and byte-for-byte determinism across all three AArch64 targets.
    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_lir_drop_rt_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_lir_drop_rt_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }

    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(projDir, linuxBin, guard.path(), "a64_lir_drop_rt"));
}

TEST(NativeAarch64LirTest, TableFmtScratchVecContainerAssertAndStrEqAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_tbl_fmt_scr");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "a64_lir_tbl_fmt_scr.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kTableFmtScratchVecProgram));

    // Verify object emission and disassembly across Linux ELF64, FreeBSD ELF64, and Apple Silicon Mach-O64.
    std::string linuxObjDisasm;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto objPath = guard.path() / ("a64_lir_tbl_fmt_scr_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string dis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, std::string(target) + " obj", dis));
        if (target == "aarch64-linux-elf") {
            linuxObjDisasm = dis;
        }
    }

    if (!linuxObjDisasm.empty()) {
        // Prove LIR lowers all four feature functions without AST patchable-frame fallback.
        const std::string_view tblWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "table_ops");
        ASSERT_FALSE(tblWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(tblWin.find("sub\tsp, sp, x17"), std::string_view::npos) << tblWin;
        EXPECT_NE(tblWin.find("bl\t"), std::string_view::npos) << tblWin;
        EXPECT_NE(tblWin.find("brk\t#0"), std::string_view::npos) << tblWin;

        const std::string_view fmtWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "fmt_and_str_eq");
        ASSERT_FALSE(fmtWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(fmtWin.find("sub\tsp, sp, x17"), std::string_view::npos) << fmtWin;
        EXPECT_NE(fmtWin.find("adrp\t"), std::string_view::npos) << fmtWin;
        EXPECT_NE(fmtWin.find("fcvt\td0, s"), std::string_view::npos) << fmtWin;
        EXPECT_NE(fmtWin.find("bl\t"), std::string_view::npos) << fmtWin;

        // Prove Scratch saves and restores dedicated callee-saved X28 without touching X18.
        const std::string_view scrWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "scratch_and_temp");
        ASSERT_FALSE(scrWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(scrWin.find("sub\tsp, sp, x17"), std::string_view::npos) << scrWin;
        EXPECT_NE(scrWin.find("x28"), std::string_view::npos) << scrWin;
        EXPECT_NE(scrWin.find("bl\t"), std::string_view::npos) << scrWin;

        const std::string_view vecWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "vec_container_ops");
        ASSERT_FALSE(vecWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(vecWin.find("sub\tsp, sp, x17"), std::string_view::npos) << vecWin;
        EXPECT_NE(vecWin.find("bl\t"), std::string_view::npos) << vecWin;
    }

    // Verify executable emission, clean disassembly, and byte-for-byte determinism across all three AArch64 targets.
    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_lir_tbl_fmt_scr_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_lir_tbl_fmt_scr_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }

    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxBin, guard.path(), "a64_lir_tbl_fmt_scr"));
}

#endif // defined(__linux__) && defined(__x86_64__)
