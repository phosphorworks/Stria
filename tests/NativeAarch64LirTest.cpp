// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#if defined(__linux__) && defined(__x86_64__)
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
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

uint64_t elfExecTextSize(std::string_view b)
{
    if (b.size() < 64U) {
        return 0U;
    }
    const uint64_t phoff = readLe64(b, 32U);
    const uint16_t phentsize = readLe16(b, 54U);
    const uint16_t phnum = readLe16(b, 56U);
    if (phentsize < 56U || phoff > b.size()) {
        return 0U;
    }
    for (uint16_t i = 0U; i < phnum; ++i) {
        const uint64_t stride = static_cast<uint64_t>(i) * static_cast<uint64_t>(phentsize);
        if (stride > b.size() - phoff || b.size() - phoff - stride < 56U) {
            break;
        }
        const size_t off = static_cast<size_t>(phoff + stride);
        const uint32_t pType = readLe32(b, off);
        const uint32_t pFlags = readLe32(b, off + 4U);
        if (pType == 1U && (pFlags & 1U) != 0U) {
            return readLe64(b, off + 32U);
        }
    }
    return 0U;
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
    let bump: fn(f32) -> f32 = |v: f32| -> f32 { v + 2.0f32 }
    let a = f32x4.splat(bump(x))
    let b = f32x4.splat(0.5f32)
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

constexpr std::string_view kSysBuiltinsAndTailcallProgram = R"(module a64_lir_sys_builtins
import std/core as core

@compute(wg = (1, 1, 1), fp = .exact)
fn noop_kernel() {}

@flat
struct Wide3 {
    a: u64,
    b: u64,
    c: u64,
}

@tailcall
pub fn tail_sum(n: i64, acc: i64) -> i64 {
    if n <= 0i64 { return acc }
    tail_sum(n -% 1i64, acc +% n)
}

pub fn ping(n: i64, acc: i64) -> i64 {
    if n <= 0i64 { return acc }
    pong(n -% 1i64, acc +% 1i64)
}

pub fn pong(n: i64, acc: i64) -> i64 {
    if n <= 0i64 { return acc }
    ping(n -% 1i64, acc +% 2i64)
}

pub fn numeric_and_bitops(x: u64, sh: u32) -> u64 {
    let l8 = u64.from(u8.ilog2(129u8))
    let l32 = u64.from(u32.ilog2(1024u32))
    let l64 = u64.from(u64.ilog2(x))
    let li = u64.from(i32.ilog2(65))
    let b16 = u64.from(u16.bswap(0x1234u16))
    let b32 = u64.from(u32.bswap(0x12345678u32))
    let b64 = u64.bswap(0x0102030405060708u64) & 0xFFFFu64
    let r8l = u64.from(u8.rotl(0x81u8, 1u32))
    let r8r = u64.from(u8.rotr(0x81u8, 1u32))
    let r16l = u64.from(u16.rotl(0x8001u16, 4u32))
    let r16r = u64.from(u16.rotr(0x8001u16, 0u32))
    let r32l = u64.from(u32.rotl(0x12345678u32, sh))
    let r64r = u64.rotr(x, sh) & 0xFFFFu64
    let p0 = u64.next_power_of_two(0u64)
    let p1 = u64.next_power_of_two(1u64)
    let p33 = u64.next_power_of_two(33u64)
    let cl0 = u64.from(u32.clz(0x0F000000u32))
    let ct0 = u64.from(u32.ctz(0x00000080u32))
    let pc0 = u64.from(u32.popcnt(0xF0F00F0Fu32))
    let be = u64.from(u32_be.to_native(u32_be.from(0xCAFEBABEu32)) & 0xFFu32)
    let le = u64.from(u32_le.to_native(u32_le.from(0x12345678u32)) & 0xFFu32)
    l8 +% l32 +% l64 +% li +% b16 +% (b32 & 0xFFFFu64) +% b64 +% r8l +% r8r +% r16l +% r16r +% (r32l & 0xFFFFu64) +% r64r +% p0 +% p1 +% p33 +% cl0 +% ct0 +% pc0 +% be +% le
}

pub fn checked_div_mul_float_cast(a: i64, b: i64, f: f64, f32v: f32) -> i64 {
    let ca_ok = i64.checked_add(a, b) ?? -1i64
    let ca_ov = i64.checked_add(9223372036854775807i64, 1i64) ?? -11i64
    let cs_ov = u64.checked_sub(2u64, 5u64) ?? 99u64
    let cm_ok = i64.checked_mul(a, b) ?? -1i64
    let cm_ov = i64.checked_mul(9223372036854775807i64, 2i64) ?? -13i64
    let cd_z = i64.checked_div(a, 0i64) ?? -17i64
    let cd_min = i64.checked_div(-9223372036854775807i64 -% 1i64, -1i64) ?? -19i64
    let cr_ok = i32.checked_rem(-17, 5) ?? 0
    let c8_ov = u8.checked_add(250u8, 10u8) ?? 77u8
    let c8_ok = i8.checked_sub(10i8, 25i8) ?? 0i8

    let dc1 = i64.div_ceil(7i64, 3i64)
    let dc2 = i64.div_ceil(-7i64, 3i64)
    let dc3 = i64.div_ceil(-7i64, -3i64)
    let de1 = i64.div_euclid(-7i64, 3i64)
    let re1 = i64.rem_euclid(-7i64, 3i64)
    let de2 = i64.div_euclid(-7i64, -3i64)
    let re2 = i64.rem_euclid(-7i64, -3i64)
    let udc = u64.div_ceil(10u64, 3u64)

    let mw32 = i32.mul_wide(-100000, 100000)
    let mwu32 = u32.mul_wide(100000u32, 100000u32)
    let mw16 = i64.from(i16.mul_wide(-300i16, 400i16))

    let tf_ok = i64.from(i8.try_from(127i64) ?? 0i8)
    let tf_no = i64.from(i8.try_from(128i64) ?? -5i8)
    let tf_u = i64.from(u32.try_from(-1i64) ?? 42u32)

    let fl_sum = f64.floor(f) + f64.ceil(f) + f64.trunc(f) + f64.round(f)
    let fl32 = f32.floor(f32v) + f32.ceil(f32v) + f32.trunc(f32v) + f32.round(f32v)
    let zero_d: f64 = 0.0
    let nan_v = zero_d / zero_d
    let inf_v = 1.0 / zero_d
    let cls: i64 = (if f64.is_nan(nan_v) { 1i64 } else { 0i64 }) +%
        (if f64.is_infinite(inf_v) { 2i64 } else { 0i64 }) +%
        (if f64.is_finite(fl_sum) { 4i64 } else { 0i64 }) +%
        (if f32.is_finite(fl32) { 8i64 } else { 0i64 })

    ca_ok +% ca_ov +% bitcast.[i64](cs_ov) +% cm_ok +% cm_ov +% cd_z +% cd_min +% i64.from(cr_ok) +%
        i64.from(c8_ov) +% i64.from(c8_ok) +% dc1 +% dc2 +% dc3 +% de1 +% re1 +% de2 +% re2 +%
        bitcast.[i64](udc) +% (mw32 / 1000000i64) +% bitcast.[i64](mwu32 / 1000000u64) +% mw16 +%
        tf_ok +% tf_no +% tf_u +% i64.trunc(fl_sum) +% i64.trunc(fl32) +% cls
}

pub fn slice_cont_mem_ops() -> i64 needs Alloc {
    var src: [i32; 6] = [1, 2, 3, 4, 5, 6]
    var dst: [i32; 6] = [0, 0, 0, 0, 0, 0]
    var dst_sl = Slice.as_mut(inout dst)
    let n_cp = Slice.copy(inout dst_sl, Slice.as_view(src))
    Slice.copy_at(inout dst_sl, 1usize, Slice.as_view(src), 3usize, 3usize)
    Slice.copy_within(inout dst_sl, 0usize, 3usize, 2usize)
    var bfill: [u8; 4] = [0u8, 0u8, 0u8, 0u8]
    var bfill_sl = Slice.as_mut(inout bfill)
    Slice.fill(inout bfill_sl, 7u8)
    var hfill: [u16; 3] = [0u16, 0u16, 0u16]
    var hfill_sl = Slice.as_mut(inout hfill)
    Slice.fill(inout hfill_sl, 9u16)
    var wfill: [Wide3; 3] = [
        Wide3.{ a: 11u64, b: 22u64, c: 33u64 },
        Wide3.{ a: 0u64, b: 0u64, c: 0u64 },
        Wide3.{ a: 0u64, b: 0u64, c: 0u64 },
    ]
    let alias_elem = wfill[0usize]
    var wfill_sl = Slice.as_mut(inout wfill)
    Slice.fill(inout wfill_sl, alias_elem)
    let (left, right) = Slice.split_at(Slice.as_view(dst), 2usize)
    let sf = Slice.first(left) ?? -1
    let sl = Slice.last(right) ?? -1
    let sg_ok = Slice.get(right, 1usize) ?? -1
    let sg_oob = Slice.get(right, 99usize) ?? -7

    var x: i32 = 10
    var y: i32 = 20
    core.swap(inout x, inout y)
    let old_x = core.replace(inout x, 30)
    var opt: Option[i32] = Option.[i32].Some(42)
    let taken = Option.take(inout opt) ?? -1
    let taken2 = Option.take(inout opt) ?? -2
    let rep_old = Option.replace(inout opt, 55) ?? -3
    let rep_now = Option.take(inout opt) ?? -4

    var v = Vec.[i32].new()
    for i in 0..12 {
        assert(Vec.try_push(inout v, i * 3))
    }
    let vf = Vec.first(v) ?? -1
    let vl = Vec.last(v) ?? -1
    let vg = Vec.get(v, 5usize) ?? -1
    Vec.shrink_to_fit(inout v)
    Vec.clear(inout v)
    Vec.shrink_to_fit(inout v)

    var ub = Vec.[u8].new()
    let _ = Vec.try_push(inout ub, 65u8)
    let _ = Vec.try_push(inout ub, 0xC3u8)
    let _ = Vec.try_push(inout ub, 0xA9u8)
    let _ = Vec.try_push(inout ub, 0xF0u8)
    let _ = Vec.try_push(inout ub, 0x9Fu8)
    let _ = Vec.try_push(inout ub, 0x98u8)
    let _ = Vec.try_push(inout ub, 0x80u8)
    var s = String.from_utf8(move ub) ?? String.from_str("")
    let cp4 = String.pop(inout s) ?? 0u32
    let cp2 = String.pop(inout s) ?? 0u32
    String.truncate(inout s, 1usize)
    String.shrink_to_fit(inout s)
    let slen = String.len(s)

    var bad_ub = Vec.[u8].new()
    let _ = Vec.try_push(inout bad_ub, 0xFFu8)
    let bad_is_none: i64 = match String.from_utf8(move bad_ub) {
        .Some(_) => 0i64,
        .None => 1i64,
    }

    i64.from(n_cp) +% i64.from(bfill[3usize]) +% i64.from(hfill[2usize]) +%
        bitcast.[i64](wfill[2usize].a +% wfill[2usize].c) +%
        i64.from(sf +% sl +% sg_ok +% sg_oob +% x +% y +% old_x +% taken +% taken2 +% rep_old +% rep_now) +%
        i64.from(vf +% vl +% vg) +% i64.from(cp4 +% cp2) +% i64.from(slen) +% bad_is_none
}

pub fn io_sys_and_rodata() -> i64 {
    let emb = @embed_str("asset.txt")
    let spv = Shader.spirv(noop_kernel)
    let spv_magic_ok: i64 = if (Slice.len(spv) >= 5usize) and (spv[0usize] == 0x07230203u32) { 1i64 } else { 0i64 }

    var src_b: [u8; 8] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8]
    var dst_b: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    let sp_u = u64.trunc(Sys.slice_ptr(Slice.as_view(src_b)))
    let dp_u = u64.trunc(Sys.mut_slice_ptr(Slice.as_mut(inout dst_b)))
    var dst_b_sl = Slice.as_mut(inout dst_b)
    let rc1 = Sys.raw_copy_from(inout dst_b_sl, sp_u, 8usize)
    let rc2 = Sys.raw_copy_to(dp_u, Slice.as_view(src_b), 8usize)
    let rc_oob = Sys.raw_copy_from(inout dst_b_sl, sp_u, 16usize)

    var ent: [u8; 32] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    var ent_sl = Slice.as_mut(inout ent)
    let ent_n = Sys.os_entropy(inout ent_sl)
    var bt: [u64; 8] = [0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64]
    var bt_sl = Slice.as_mut(inout bt)
    let bt_n = Sys.capture_backtrace(inout bt_sl)

    // Use platform getpid syscall number (Linux x86-64=39, Linux AArch64=172, FreeBSD/macOS=20).
    let pid_nr: i64 = if target.os == TargetOs.Linux {
        if target.arch == TargetArch.Aarch64 { 172i64 } else { 39i64 }
    } else {
        20i64
    }
    let pid = Sys.syscall0(pid_nr)
    let pid_ok: i64 = if pid > 0i64 { 1i64 } else { 0i64 }

    var sig_ok: i64 = 1i64
    if target.os == TargetOs.Linux {
        let ins_r = Sys.signal_flag_install(10)
        let chk0 = Sys.signal_flag_check(10)
        let tak0 = Sys.signal_flag_take(10)
        let rst_r = Sys.signal_flag_restore(10)
        if (ins_r != 0) or chk0 or tak0 or (rst_r != 0) {
            sig_ok = 0i64
        }
    }

    io.println(emb)
    io.println(spv_magic_ok)
    io.println(true)
    io.println(false)
    i64.from(Slice.len(emb)) +% spv_magic_ok +% i64.from(rc1 +% rc2 +% rc_oob) +%
        (if ent_n == 32i64 { 32i64 } else { 0i64 }) +% (if bt_n >= 0usize { 1i64 } else { 0i64 }) +% pid_ok +% sig_ok
}

fn main() -> i32 needs Alloc {
    let t1 = tail_sum(100000i64, 0i64)
    let t2 = ping(50000i64, 0i64)
    let n1 = numeric_and_bitops(0x123456789ABCDEF0u64, 5u32)
    let n2 = checked_div_mul_float_cast(-17i64, 6i64, -2.5, 3.25f32)
    let n3 = slice_cont_mem_ops()
    let n4 = io_sys_and_rodata()
    io.println(t1)
    io.println(t2)
    io.println(n1)
    io.println(n2)
    io.println(n3)
    io.println(n4)
    0
}
)";

constexpr std::string_view kReflectElf64Program = R"(module a64_lir_reflect_elf

@attr
struct Tag {
    label: Str,
    weight: u32,
}

@Tag(label = "pair_tag", weight = 7u32)
struct Pair {
    x: i32,
    y: i64,
}

pub fn reflect_summary() -> usize {
    let fs = fields_of.[Pair]()
    let ats = attrs_of.[Pair, Tag]()
    Slice.len(fs) +% Slice.len(ats) +% Slice.len(fs[0usize].name) +% Slice.len(ats[0usize].label) +% usize.from(ats[0usize].weight)
}

fn main() -> i32 {
    let r = reflect_summary()
    io.println(r)
    0
}
)";

constexpr std::string_view kSimd128NeonProgram = R"(module a64_lir_simd128
import std/io as io

struct SimdPair {
    a: f32x4,
    b: f64x2,
}

fn mix_u64(h: u64, v: u64) -> u64 {
    (h ^ v) *% 1099511628211u64
}

pub fn hot_f32x4_kernel(a: f32x4, b: f32x4, n: u64) -> f32x4 {
    var acc = f32x4.new(a.x, a.y, a.z, a.w)
    var i: u64 = 0u64
    loop {
        if i >= n { break }
        let sw = acc.wzyx
        let rebuilt = f32x4.new(sw.x, b.y, sw.z, a.w)
        acc = vec.fma(rebuilt, b, acc) + f32x4.splat(0.25f32)
        i = i +% 1u64
    }
    acc
}

pub fn sum_ten_f32x4(
    v0: f32x4,
    v1: f32x4,
    v2: f32x4,
    v3: f32x4,
    v4: f32x4,
    v5: f32x4,
    v6: f32x4,
    v7: f32x4,
    v8: f32x4,
    v9: f32x4,
) -> f32x4 {
    ((((v0 + v1) + (v2 + v3)) + ((v4 + v5) + (v6 + v7))) + v8) + v9
}

pub fn bump_simd_pair(inout sp: SimdPair, d: f32x4) {
    sp.a = sp.a + d
    sp.b = sp.b + f64x2.new(f64.from(d.x), f64.from(d.w))
}

pub fn simd_live_across_call(a: f32x4, b: f32x4, c: f32x4) -> f32x4 {
    let k0 = a + f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32)
    let k1 = b * f32x4.new(5.0f32, 6.0f32, 7.0f32, 8.0f32)
    let k2 = c - f32x4.new(9.0f32, 10.0f32, 11.0f32, 12.0f32)
    let r0 = hot_f32x4_kernel(a, b, 2u64)
    let r1 = hot_f32x4_kernel(b, c, 2u64)
    (k0 + k1) + (k2 + r0 + r1)
}

pub fn load_window_safe(xs: view [f32], idx: usize) -> f32x4 {
    f32x4.load(xs, idx)
}

pub fn simd_all_types_kernel(zero_f32: f32, zero_f64: f64, dyn_lane: usize) -> u64 needs Alloc {
    if dyn_lane == 0x5151_5151usize { return 0u64 }

    // f32x4 arithmetic, swizzle, lane mutation, load/store, min/max with NaN and -0.0, fma, rounding.
    let nan32 = zero_f32 / zero_f32
    let nz32 = -zero_f32
    var vf = f32x4.new(1.5f32, -2.25f32, 3.75f32, -4.5f32)
    vf.y = -2.5f32
    let vf2 = f32x4.splat(2.0f32)
    let vf_arith = ((vf + vf2) - f32x4.new(0.5f32, 0.5f32, 0.5f32, 0.5f32)) * vf2 / vf2
    let vf_sw = vf_arith.wzyx
    let vf_fma = vec.fma(vf_sw, vf2, vf)
    let vf_abs = vec.abs(vf_fma)
    let vf_sq = vec.sqrt(vf_abs)
    let vf_rnd = vec.floor(vf_fma) + vec.ceil(vf_fma) + vec.trunc(vf_fma) + vec.round(vf_fma)
    let vf_nan = f32x4.new(nan32, nz32, zero_f32, 2.0f32)
    let vf_oth = f32x4.new(5.0f32, zero_f32, nz32, nan32)
    let vf_mn = vec.min(vf_nan, vf_oth)
    let vf_mx = vec.max(vf_nan, vf_oth)
    let vf_dot = vec.dot(vf_fma, vf2)
    let vf_sum = vec.sum(vf_sq)
    let vf_rmin = vec.reduce_min(vf_nan)
    let vf_rmax = vec.reduce_max(vf_oth)
    var f_buf: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    f32x4.store(inout f_buf, 2usize, vf_fma)
    let vf_reloaded = load_window_safe(Slice.as_view(f_buf), 2usize)
    assert(vf_reloaded == vf_fma)
    assert(vf_reloaded != vf_sw)

    // f64x2 arithmetic, swizzle, fma, rounding, min/max with NaN and -0.0.
    let nan64 = zero_f64 / zero_f64
    let nz64 = -zero_f64
    let vd = f64x2.new(1.25, -3.75)
    let vd2 = f64x2.splat(2.5)
    let vd_fma = vec.fma(vd.yx, vd2, vd)
    let vd_rnd = vec.floor(vd_fma) + vec.ceil(vd_fma) + vec.trunc(vd_fma) + vec.round(vd_fma)
    let vd_mn = vec.min(f64x2.new(nan64, nz64), f64x2.new(7.0, zero_f64))
    let vd_mx = vec.max(f64x2.new(nan64, nz64), f64x2.new(7.0, zero_f64))
    let vd_sum = vec.sum(vd_fma) + vec.dot(vd, vd2) + vec.reduce_min(vd_fma) + vec.reduce_max(vd_fma)

    // i32x4 / u32x4 wrapping add/sub/mul, abs(INT_MIN), min/max, select, bitmask, any/all.
    let i4a = i32x4.new(-2147483647 -% 1, -10, 0, 2147483647)
    let i4b = i32x4.new(5, -3, 7, 100)
    let i4_add = (i4a +% i4b) -% i32x4.splat(10)
    let i4_mul = i4a *% i4b
    let i4_abs = vec.abs(i4a)
    let i4_mn = vec.min(i4_add, i4_mul)
    let i4_mx = vec.max(i4_abs, i4b)
    let i4_mask = i32x4.new(-1, 0, -1, 0)
    let i4_sel = vec.select(i4_mask, i4_mn, i4_mx)
    let i4_bm = vec.bitmask(i4_sel)
    let i4_any = vec.any(i4_mask)
    let i4_all = vec.all(i4_mask)
    let i4_all2 = vec.all(i32x4.new(1, 2, 3, 4))
    let i4_any0 = vec.any(i32x4.splat(0))
    let u4a = u32x4.new(4000000000u32, 10u32, 0u32, 99u32)
    let u4b = u32x4.new(500000000u32, 20u32, 5u32, 50u32)
    let u4_mm = vec.min(u4a +% u4b, u4a -% u4b) +% vec.max(u4a, u4b)
    let u4_bit = (~u4_mm) | (u4a & u4b)
    let u4_sum = vec.sum(u4_bit) +% vec.reduce_min(u4_bit) +% vec.reduce_max(u4_bit)

    // i16x8 / u16x8 saturating, wrapping mul, abs, min/max, dynamic extract/insert.
    let i8a = i16x8.new(-32768i16, -500i16, 0i16, 30000i16, 123i16, -456i16, 789i16, 32767i16)
    let i8b = i16x8.splat(5000i16)
    let i8_sat = (i8a +| i8b) -| i16x8.splat(1000i16)
    let i8_mul = i8a *% i16x8.splat(3i16)
    let i8_abs = vec.abs(i8a)
    let i8_mm = vec.min(i8_sat, i8_mul) +% vec.max(i8_abs, i8b)
    let i8_ins = vec.insert(i8_mm, dyn_lane, 77i16)
    let i8_ex = vec.extract(i8_ins, dyn_lane)
    let u8_16a = u16x8.splat(60000u16)
    let u8_16b = u16x8.splat(10000u16)
    let u8_16s = (u8_16a +| u8_16b) -| u16x8.splat(5000u16)
    let u8_16mm = vec.min(u8_16s, u8_16a) +% vec.max(u8_16s, u8_16b)

    // i8x16 / u8x16 saturating, wrapping mul, abs, min/max, bitmask, load/store.
    let b16a = i8x16.splat(-128i8)
    let b16b = i8x16.splat(100i8)
    let b16_sat = (b16a -| b16b) +| i8x16.splat(50i8)
    let b16_mul = b16b *% i8x16.splat(3i8)
    let b16_abs = vec.abs(b16a)
    let b16_mm = vec.min(b16_sat, b16_mul) ^ vec.max(b16_abs, b16b)
    let ub16a = u8x16.splat(220u8)
    let ub16b = u8x16.splat(90u8)
    let ub16s = (ub16a +| ub16b) -| ub16b
    let ub16m = ub16a *% u8x16.splat(5u8)
    let ub16_bm = vec.bitmask(ub16a)
    var b_arr: [u8; 20] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    u8x16.store(inout b_arr, 2usize, ub16s ^ ub16m)
    let ub16_ld = u8x16.load(b_arr, 2usize)

    // i64x2 / u64x2 wrapping add/sub/mul, abs, min/max, bitmask, sum.
    let q2a = i64x2.new(-9223372036854775807i64 -% 1i64, 1234567890123i64)
    let q2b = i64x2.new(987654321i64, -42i64)
    let q2_op = ((q2a +% q2b) -% i64x2.splat(7i64)) *% i64x2.new(3i64, -5i64)
    let q2_abs = vec.abs(q2a)
    let q2_mm = vec.min(q2a, q2b) +% vec.max(q2a, q2b)
    let uq2a = u64x2.new(0xFFFF_FFFF_0000_0001u64, 17u64)
    let uq2b = u64x2.new(5u64, 0x8000_0000_0000_0000u64)
    let uq2_mm = vec.min(uq2a, uq2b) ^ vec.max(uq2a, uq2b)
    let q2_bm = vec.bitmask(i64x2.new(-1i64, 0i64))

    // Vec[f32x4], TempVec[f32x4], 10-SIMD overflow ABI, Q8..Q15 live across call, and hot loop.
    var vecs = Vec.[f32x4].new()
    Vec.push(inout vecs, vf_reloaded)
    Vec.push(inout vecs, vf_sw)
    Vec.insert(inout vecs, 1usize, vf_sq)
    let removed = Vec.remove(inout vecs, 1usize)
    Vec.resize(inout vecs, 4usize, f32x4.new(11.0f32, 22.0f32, 33.0f32, 44.0f32))
    assert(vecs[3usize].z == 33.0f32)
    assert(vecs[3usize].w == 44.0f32)
    var v_acc = removed
    for item in Vec.as_slice(vecs) {
        v_acc = v_acc + item
    }
    var arena = BumpArena.new(4096usize)
    with Scratch = inout arena {
        var tv = TempVec.[f32x4].new()
        TempVec.push(inout tv, vf_fma)
        TempVec.push(inout tv, vf_sw)
        v_acc = v_acc + tv[0usize] + tv[1usize]
    }
    let hot_v = hot_f32x4_kernel(vf_fma, vf2, 6u64)
    let ten_v = sum_ten_f32x4(
        vf_fma, vf_sw, vf_sq, vf_reloaded, hot_v,
        f32x4.splat(1.0f32), f32x4.splat(2.0f32), f32x4.splat(3.0f32),
        f32x4.new(4.0f32, 5.0f32, 6.0f32, 7.0f32), f32x4.new(8.0f32, 9.0f32, 10.0f32, 11.0f32),
    )
    let live_v = simd_live_across_call(hot_v, ten_v, v_acc)
    var sp = SimdPair.{ a: live_v, b: vd_fma }
    bump_simd_pair(inout sp, ten_v)

    var h: u64 = 14695981039346656037u64
    h = mix_u64(h, u64.from(bitcast.[u32](vf_dot)))
    h = mix_u64(h, u64.from(bitcast.[u32](vf_sum)))
    h = mix_u64(h, u64.from(bitcast.[u32](vf_rmin)))
    h = mix_u64(h, u64.from(bitcast.[u32](vf_rmax)))
    h = mix_u64(h, u64.from(bitcast.[u32](vec.sum(vf_rnd))))
    h = mix_u64(h, u64.from(bitcast.[u32](vf_mn.x)))
    h = mix_u64(h, u64.from(bitcast.[u32](vf_mn.y)))
    h = mix_u64(h, u64.from(bitcast.[u32](vf_mx.y)))
    h = mix_u64(h, u64.from(bitcast.[u32](vf_mx.z)))
    h = mix_u64(h, bitcast.[u64](vd_sum))
    h = mix_u64(h, bitcast.[u64](vec.sum(vd_rnd)))
    h = mix_u64(h, bitcast.[u64](vd_mn.x))
    h = mix_u64(h, bitcast.[u64](vd_mn.y))
    h = mix_u64(h, bitcast.[u64](vd_mx.y))
    h = mix_u64(h, u64.from(i4_bm))
    h = mix_u64(h, if i4_any and (!i4_all) and i4_all2 and (!i4_any0) { 1u64 } else { 0u64 })
    h = mix_u64(h, u64.from(u4_sum))
    h = mix_u64(h, u64.from(bitcast.[u32](vec.sum(i4_mn))))
    h = mix_u64(h, u64.from(bitcast.[u32](vec.sum(i4_mx))))
    h = mix_u64(h, u64.from(u16.trunc(i8_ex)))
    h = mix_u64(h, u64.from(u16.trunc(vec.sum(i8_ins))))
    h = mix_u64(h, u64.from(vec.sum(u8_16mm)))
    h = mix_u64(h, u64.from(u8.trunc(vec.sum(b16_mm))))
    h = mix_u64(h, u64.from(vec.sum(ub16_ld)))
    h = mix_u64(h, u64.from(ub16_bm))
    h = mix_u64(h, u64.trunc(vec.sum(q2_op)))
    h = mix_u64(h, u64.trunc(vec.sum(q2_abs)))
    h = mix_u64(h, u64.trunc(vec.sum(q2_mm)))
    h = mix_u64(h, vec.sum(uq2_mm))
    h = mix_u64(h, u64.from(q2_bm))
    h = mix_u64(h, u64.from(bitcast.[u32](vec.sum(sp.a))))
    h = mix_u64(h, bitcast.[u64](vec.sum(sp.b)))
    h
}

pub fn main() -> i32 needs Alloc {
    io.println(simd_all_types_kernel(0.0f32, 0.0, 2usize))
    0
}
)";

constexpr std::string_view kSimdWindowOobProgram = R"(module a64_lir_simd_oob
pub fn load_oob(xs: view [f32], idx: usize) -> f32x4 {
    f32x4.load(xs, idx)
}
pub fn main() -> i32 {
    let arr: [f32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    let v = load_oob(Slice.as_view(arr), 2usize)
    i32.trunc(v.x)
}
)";

constexpr std::string_view kSyncAtomicArcCrossOsProgram = R"(module a64_lir_sync

import std/io as io
import std/mem as mem

struct SharedCounter {
    v: Atomic[u32],
    acc: Atomic[i64],
}

struct OwnedBundle {
    arc: ArcBox[Vec[u32]],
    hits: Atomic[u32],
}

@align(32)
struct Aligned32 {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
}

fn read_counter_leaf(in c: SharedCounter) -> u32 {
    Atomic.load(c.v, .acquire)
}

pub fn exercise_atomics_and_sys(in c: SharedCounter, in sl: view [Atomic[u32]]) -> u64 {
    var ab = Atomic.[bool].new(false)
    let b0 = Atomic.swap(ab, true, .acq_rel)
    let b1 = Atomic.compare_exchange(ab, true, false, .seq_cst, .acquire)
    var a8 = Atomic.[u8].new(0x0Fu8)
    let o8 = Atomic.fetch_or(a8, 0xF0u8, .acq_rel)
    let x8 = Atomic.fetch_xor(a8, 0xAAu8, .acq_rel)
    let a8_and = Atomic.fetch_and(a8, 0x0Fu8, .relaxed)
    var s8 = Atomic.[i8].new(-5i8)
    let mn8 = Atomic.fetch_min(s8, -12i8, .acq_rel)
    let mx8 = Atomic.fetch_max(s8, 9i8, .acq_rel)
    var a16 = Atomic.[i16].new(-10i16)
    let mn16 = Atomic.fetch_min(a16, -25i16, .acq_rel)
    let mx16 = Atomic.fetch_max(a16, 40i16, .acq_rel)
    var a32 = Atomic.[u32].new(100u32)
    let p_add = Atomic.fetch_add(a32, 23u32, .seq_cst)
    let p_sub = Atomic.fetch_sub(a32, 13u32, .acq_rel)
    let cas_ok = Atomic.compare_exchange(a32, 110u32, 250u32, .acq_rel, .acquire)
    let cas_no = Atomic.compare_exchange_weak(a32, 110u32, 999u32, .relaxed, .relaxed)
    Atomic.store(a32, 300u32, .release)
    Atomic.fence(.acquire)
    Atomic.fence(.seq_cst)
    Atomic.compiler_fence(.acq_rel)
    Atomic.spin_loop_hint()
    let prev_c = Atomic.fetch_add(c.v, 7u32, .seq_cst)
    let prev_acc = Atomic.fetch_add(c.acc, -5i64, .acq_rel)
    let s0 = Atomic.fetch_add(sl[0usize], 11u32, .relaxed)
    let s1 = Atomic.load(sl[1usize], .acquire)
    let c_now = read_counter_leaf(c)

    let raw_addr = Sys.atomic_u32_addr(c.v)
    Sys.atomic_store_u32_rel(raw_addr, 41u32)
    let sys_prev = Sys.atomic_fetch_add_u32_seq_cst(raw_addr, 19u32)
    let sys_now = Sys.atomic_load_u32_acq(raw_addr)

    var out: u64 = if (!b0) and b1 { 1u64 } else { 0u64 }
    out = out +% u64.from(o8) +% u64.from(x8) +% u64.from(a8_and)
    out = out +% u64.trunc(i64.from(mn8) +% i64.from(mx8))
    out = out +% u64.trunc(i64.from(mn16) +% i64.from(mx16))
    out = out +% u64.from(p_add) +% u64.from(p_sub) +% u64.from(Atomic.load(a32, .acquire))
    out = out +% (if cas_ok and (!cas_no) { 1000u64 } else { 0u64 })
    out = out +% u64.from(prev_c) +% u64.trunc(prev_acc) +% u64.from(s0 +% s1 +% c_now)
    out = out +% u64.from(sys_prev +% sys_now)
    out
}

pub fn hot_arc_with_ref_loop(in a: ArcBox[SharedCounter], n: usize) -> u64 {
    var sum: u64 = 0u64
    for i in 0usize..n {
        let step = ArcBox.with_ref(a, |in sc: SharedCounter| -> u64 {
            if (i & 3usize) == 3usize {
                return u64.from(Atomic.load(sc.v, .relaxed))
            }
            let prev = Atomic.fetch_add(sc.v, 1u32, .relaxed)
            sum = sum +% 1u64
            u64.from(prev)
        })
        sum = sum +% step
    }
    sum
}

pub fn simd_live_across_arc_call(v: f32x4, in a: ArcBox[SharedCounter]) -> f32 {
    let scaled = v * f32x4.new(1.5f32, 2.5f32, 3.5f32, 4.5f32)
    let c1 = ArcBox.clone(a)
    let c2 = ArcBox.clone(c1)
    let cnt = ArcBox.strong_count(c2)
    let out = scaled + f32x4.splat(f32.from(i32.trunc(cnt)))
    vec.sum(out)
}

pub fn exercise_arc_weak_and_overaligned() -> u64 needs Alloc {
    var total: u64 = 0u64
    var xs = Vec.[u32].with_capacity(4usize)
    Vec.push(inout xs, 10u32)
    Vec.push(inout xs, 20u32)
    Vec.push(inout xs, 30u32)
    var a = ArcBox.[Vec[u32]].new(move xs)
    assert(ArcBox.strong_count(a) == 1usize)
    assert(ArcBox.weak_count(a) == 0usize)

    let m1 = ArcBox.with_mut(inout a, |inout v: Vec[u32]| -> usize {
        defer { v[1usize] = v[1usize] +% 4u32 }
        if Vec.len(v) == 0usize {
            return 0usize
        }
        v[0usize] = v[0usize] +% 5u32
        Vec.len(v)
    })
    match m1 {
        .Some(ln) => { total = total +% u64.from(ln) }
        .None => assert(false),
    }
    let m1_early = ArcBox.with_mut(inout a, |inout v: Vec[u32]| -> usize {
        defer { v[2usize] = v[2usize] +% 6u32 }
        if Vec.len(v) >= 3usize {
            return Vec.len(v)
        }
        0usize
    })
    match m1_early {
        .Some(ln) => { total = total +% u64.from(ln) }
        .None => assert(false),
    }

    let b = ArcBox.clone(a)
    assert(ArcBox.ptr_eq(a, b))
    assert(ArcBox.strong_count(a) == 2usize)

    let m2 = ArcBox.with_mut(inout a, |inout v: Vec[u32]| -> usize { Vec.len(v) })
    match m2 {
        .Some(_) => assert(false),
        .None => { total = total +% 7u64 }
    }
    match ArcBox.try_unwrap(move b) {
        .Some(_) => assert(false),
        .None => { total = total +% 11u64 }
    }
    assert(ArcBox.strong_count(a) == 1usize)

    let w0 = WeakBox.[Vec[u32]].new()
    assert(WeakBox.strong_count(w0) == 0usize)
    let w1 = ArcBox.downgrade(a)
    let w2 = WeakBox.clone(w1)
    assert(WeakBox.ptr_eq(w1, w2))
    assert(!WeakBox.ptr_eq(w0, w1))
    assert(ArcBox.weak_count(a) == 2usize)
    assert(WeakBox.weak_count(w1) == 2usize)
    match WeakBox.upgrade(w1) {
        .Some(up) => {
            let s = ArcBox.with_ref(up, |in v: Vec[u32]| -> u64 {
                u64.from(v[0usize] +% v[1usize] +% v[2usize])
            })
            total = total +% s
        }
        .None => assert(false),
    }

    var bundles = Vec.[OwnedBundle].new()
    Vec.push(inout bundles, OwnedBundle.{ arc: ArcBox.clone(a), hits: Atomic.[u32].new(3u32) })
    let bh = Atomic.fetch_add(bundles[0usize].hits, 2u32, .relaxed)
    total = total +% u64.from(bh)
    Vec.clear(inout bundles)

    let al = ArcBox.[Aligned32].new(Aligned32.{ a: 11u64, b: 22u64, c: 33u64, d: 44u64 })
    let al_sum = ArcBox.with_ref(al, |in x: Aligned32| -> u64 { x.a +% x.b +% x.c +% x.d })
    total = total +% al_sum

    match ArcBox.try_unwrap(move a) {
        .Some(owned_v) => {
            total = total +% u64.from(owned_v[0usize] +% owned_v[2usize])
        }
        .None => assert(false),
    }
    assert(WeakBox.strong_count(w2) == 0usize)
    match WeakBox.upgrade(w2) {
        .Some(_) => assert(false),
        .None => { total = total +% 19u64 }
    }
    total
}

pub fn exercise_error_trace(t: ErrorTrace) -> u64 {
    ErrorTrace.print(t)
    let trace_len = ErrorTrace.len(t)
    u64.from(trace_len) +% 17u64
}

fn run_all_under_ta(t: ErrorTrace) -> u64 needs Alloc {
    let sc = SharedCounter.{ v: Atomic.[u32].new(2u32), acc: Atomic.[i64].new(50i64) }
    var arr: [Atomic[u32]; 2] = [Atomic.[u32].new(3u32), Atomic.[u32].new(4u32)]
    let r0 = exercise_atomics_and_sys(sc, Slice.as_view(arr))
    let arc_sc = ArcBox.[SharedCounter].new(SharedCounter.{ v: Atomic.[u32].new(1u32), acc: Atomic.[i64].new(0i64) })
    let r1 = hot_arc_with_ref_loop(arc_sc, 16usize)
    let r_simd = simd_live_across_arc_call(f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32), arc_sc)
    let r2 = exercise_arc_weak_and_overaligned()
    let r3 = exercise_error_trace(t)
    r0 ^ r1 ^ r2 ^ r3 ^ u64.from(bitcast.[u32](r_simd))
}

fn maybe_fail(flag: bool) -> u64 fails u32 {
    if flag { fail 9u32 }
    1u64
}

fn run_with_trace_and_ta() -> u64 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(131072usize, 1024usize)
    var res: u64 = 0u64
    let _ = maybe_fail(true) catch |_, tr| {
        with Alloc = ta {
            res = run_all_under_ta(tr)
        }
        0u64
    }
    assert(!mem.TestingAllocator.has_leaks(in ta))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    res
}

pub fn main() -> i32 needs Alloc {
    io.println(run_with_trace_and_ta())
    0
}
)";

constexpr std::string_view kWeakLockLinuxProgram = R"(module a64_lir_weak_lock

import std/io as io
import std/mem as mem
import std/sync/rwlock as rwlock

pub fn exercise_raw_rwlock() -> u64 {
    let rw = rwlock.RawRwLock.new()
    assert(!rwlock.RawRwLock.is_write_locked(in rw))
    assert(rwlock.RawRwLock.try_lock_read(in rw))
    let r1 = rwlock.RawRwLock.reader_count(in rw)
    rwlock.RawRwLock.unlock_read(in rw)
    let r0 = rwlock.RawRwLock.reader_count(in rw)
    u64.from(r1) +% u64.from(r0)
}

pub fn weak_lock_early_return(in wl: WeakLock[Vec[u32]], early: bool) -> u64 needs Alloc {
    var out: u64 = 0u64
    weak_section (wl) {
        out = 1u64
    } upgrade |inout xs| {
        defer { Vec.push(inout xs, 77u32) }
        Vec.push(inout xs, 42u32)
        if early {
            return u64.from(Vec.len(xs)) +% 100u64
        }
        out = out +% u64.from(Vec.len(xs))
    }
    out
}

pub fn weak_lock_sum(in wl: WeakLock[Vec[u32]]) -> u64 {
    var total: u64 = 0u64
    weak_section (wl) {
        total = 0u64
    } upgrade |inout xs| {
        for i in 0usize..Vec.len(xs) {
            total = total +% u64.from(xs[i])
        }
    }
    total
}

fn run_weak_lock_under_ta() -> u64 needs Alloc {
    var init_v = Vec.[u32].new()
    Vec.push(inout init_v, 9u32)
    let wl = WeakLock.[Vec[u32]].new(move init_v)
    let a = weak_lock_early_return(wl, true)
    let b = weak_lock_early_return(wl, false)
    let c = weak_lock_sum(wl)
    let d = exercise_raw_rwlock()
    a +% b +% c +% d
}

pub fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    var total: u64 = 0u64
    with Alloc = ta {
        total = run_weak_lock_under_ta()
    }
    assert(!mem.TestingAllocator.has_leaks(in ta))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    io.println(total)
    0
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

        // Verify signed 64-bit switch handles negative case (-2) and dense constant 32-bit switch emits a rodata lookup
        // table.
        const std::string_view swWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "switch_signed");
        ASSERT_FALSE(swWin.empty()) << linuxObjDisasm;
        EXPECT_NE(swWin.find("#-0x2"), std::string_view::npos) << swWin;
        EXPECT_NE(swWin.find("csel\t"), std::string_view::npos) << swWin;
        const std::string_view sw32Win = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "switch_i32");
        ASSERT_FALSE(sw32Win.empty()) << linuxObjDisasm;
        EXPECT_NE(sw32Win.find("b.hs\t"), std::string_view::npos) << sw32Win;
        EXPECT_NE(sw32Win.find("adrp\t"), std::string_view::npos) << sw32Win;
        EXPECT_NE(sw32Win.find("ldursw\t"), std::string_view::npos) << sw32Win;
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

TEST(NativeAarch64LirTest, SysBuiltinsNumericSliceMemIoAndTailcallAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_sys_builtins");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "proj";
    std::filesystem::create_directories(projDir / "src");
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"([package]
name = "a64_lir_sys_builtins"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["a64_lir_sys_builtins"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "asset.txt", "a64_embed_ok"));
    const auto srcPath = projDir / "src" / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kSysBuiltinsAndTailcallProgram));

    // Verify object emission and disassembly across Linux ELF64, FreeBSD ELF64, and Apple Silicon Mach-O64.
    std::string linuxObjDisasm;
    std::string macObjDisasm;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto objPath = guard.path() / ("a64_lir_sys_builtins_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string dis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, std::string(target) + " obj", dis));
        if (target == "aarch64-linux-elf") {
            linuxObjDisasm = dis;
        } else if (target == "aarch64-macos-macho") {
            macObjDisasm = dis;
        }
    }

    if (!linuxObjDisasm.empty()) {
        // Prove LIR lowers every function without AST patchable-frame fallback.
        const std::string_view tailWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "tail_sum");
        ASSERT_FALSE(tailWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(tailWin.find("sub\tsp, sp, x17"), std::string_view::npos) << tailWin;
        EXPECT_EQ(tailWin.find("bl\t"), std::string_view::npos) << tailWin;
        EXPECT_NE(tailWin.find("b\t"), std::string_view::npos) << tailWin;

        const std::string_view bitWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "numeric_and_bitops");
        ASSERT_FALSE(bitWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(bitWin.find("sub\tsp, sp, x17"), std::string_view::npos) << bitWin;
        EXPECT_NE(bitWin.find("rev\t"), std::string_view::npos) << bitWin;
        EXPECT_NE(bitWin.find("ror\t"), std::string_view::npos) << bitWin;

        const std::string_view chkWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "checked_div_mul_float_cast");
        ASSERT_FALSE(chkWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(chkWin.find("sub\tsp, sp, x17"), std::string_view::npos) << chkWin;
        EXPECT_NE(chkWin.find("smulh\t"), std::string_view::npos) << chkWin;
        EXPECT_NE(chkWin.find("frintm\t"), std::string_view::npos) << chkWin;
        EXPECT_NE(chkWin.find("frintp\t"), std::string_view::npos) << chkWin;
        EXPECT_NE(chkWin.find("frintz\t"), std::string_view::npos) << chkWin;
        EXPECT_NE(chkWin.find("frinta\t"), std::string_view::npos) << chkWin;

        const std::string_view scmWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "slice_cont_mem_ops");
        ASSERT_FALSE(scmWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(scmWin.find("sub\tsp, sp, x17"), std::string_view::npos) << scmWin;
        EXPECT_NE(scmWin.find("bl\t"), std::string_view::npos) << scmWin;

        const std::string_view sysWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "io_sys_and_rodata");
        ASSERT_FALSE(sysWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(sysWin.find("sub\tsp, sp, x17"), std::string_view::npos) << sysWin;
        EXPECT_NE(sysWin.find("svc\t#0"), std::string_view::npos) << sysWin;
    }
    if (!macObjDisasm.empty()) {
        EXPECT_NE(macObjDisasm.find("svc\t#0x80"), std::string_view::npos) << macObjDisasm;
    }

    // Verify executable emission, clean disassembly, and byte-for-byte determinism across all three AArch64 targets.
    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_lir_sys_builtins_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_lir_sys_builtins_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }

    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(projDir, linuxBin, guard.path(), "a64_lir_sys_builtins"));

    // Verify compile-time reflection tables (ROSLICE_REFLECT + rodata_ptr_relocs) on Linux and FreeBSD ELF64.
    const auto reflPath = guard.path() / "a64_lir_reflect_elf.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(reflPath, NativeAarch64LirDetail::kReflectElf64Program));
    std::filesystem::path reflLinuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf"}) {
        const auto bin = guard.path() / ("a64_lir_reflect_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, reflPath, target, bin, false));
        std::string bytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin, target, false, bytes));
        std::string dis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin, target, dis));
        if (target == "aarch64-linux-elf") {
            reflLinuxBin = bin;
        }
    }
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(reflPath, reflLinuxBin, guard.path(), "a64_lir_reflect_elf"));

    // Verify AArch64 object output fails closed when rodata_ptr_relocs are present.
    const auto reflObj = guard.path() / "a64_lir_reflect_linux.o";
    const StriaTest::ProcResult reflObjRes = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "--target", "aarch64-linux-elf", "--emit-obj",
         reflPath.string(), "-o", reflObj.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", NativeAarch64LirDetail::stdDirString()}});
    EXPECT_NE(reflObjRes.exitCode, 0);
    EXPECT_NE(reflObjRes.stderrText.find("reflection tables are not supported in AArch64 object output"),
              std::string::npos)
        << reflObjRes.stderrText;
}

TEST(NativeAarch64LirTest, Simd128NeonAllTypesFmaSwizzleReductionsAbiAndWindowBoundsAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_simd128");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "a64_lir_simd128.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kSimd128NeonProgram));

    // Verify object emission and clean NEON disassembly across all three AArch64 targets.
    std::string linuxObjDisasm;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto objPath = guard.path() / ("a64_lir_simd128_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string objDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, target, objDis));
        if (target == "aarch64-linux-elf") {
            linuxObjDisasm = objDis;
        }
    }

    if (!linuxObjDisasm.empty()) {
        // Verify hot f32x4 kernel uses register-resident NEON FMLA, TBL, INS, and DUP with zero Q stack spills.
        const std::string_view hotWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "hot_f32x4_kernel");
        ASSERT_FALSE(hotWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(hotWin.find("sub\tsp, sp, x17"), std::string_view::npos) << hotWin;
        EXPECT_NE(hotWin.find("fmla\t"), std::string_view::npos) << hotWin;
        EXPECT_NE(hotWin.find("tbl\t"), std::string_view::npos) << hotWin;
        EXPECT_NE(hotWin.find(".s[0], v"), std::string_view::npos) << hotWin;
        EXPECT_NE(hotWin.find("dup\t"), std::string_view::npos) << hotWin;
        EXPECT_EQ(hotWin.find("ldr\tq"), std::string_view::npos) << hotWin;
        EXPECT_EQ(hotWin.find("str\tq"), std::string_view::npos) << hotWin;
        EXPECT_EQ(hotWin.find("ldur\tq"), std::string_view::npos) << hotWin;
        EXPECT_EQ(hotWin.find("stur\tq"), std::string_view::npos) << hotWin;
        EXPECT_EQ(hotWin.find("ldp\tq"), std::string_view::npos) << hotWin;
        EXPECT_EQ(hotWin.find("stp\tq"), std::string_view::npos) << hotWin;

        // Verify 10-SIMD overflow ABI loads 16-byte aligned stack args at [x29, #0x10] and [x29, #0x20].
        const std::string_view tenWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "sum_ten_f32x4");
        ASSERT_FALSE(tenWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(tenWin.find("sub\tsp, sp, x17"), std::string_view::npos) << tenWin;
        EXPECT_NE(tenWin.find("[x29, #0x10]"), std::string_view::npos) << tenWin;
        EXPECT_NE(tenWin.find("[x29, #0x20]"), std::string_view::npos) << tenWin;

        // Verify 128-bit values live across calls preserve full Q8..Q15 registers.
        const std::string_view liveWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "simd_live_across_call");
        ASSERT_FALSE(liveWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(liveWin.find("sub\tsp, sp, x17"), std::string_view::npos) << liveWin;
        EXPECT_NE(liveWin.find("bl\t"), std::string_view::npos) << liveWin;
        const bool hasQSave =
            (liveWin.find("stp\tq8") != std::string_view::npos) || (liveWin.find("str\tq8") != std::string_view::npos);
        EXPECT_TRUE(hasQSave) << liveWin;

        // Verify window bounds check emits wrap-safe range checks and NEON 128-bit load.
        const std::string_view winWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "load_window_safe");
        ASSERT_FALSE(winWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(winWin.find("sub\tsp, sp, x17"), std::string_view::npos) << winWin;
        EXPECT_NE(winWin.find("b.lo\t"), std::string_view::npos) << winWin;
        EXPECT_NE(winWin.find("b.hi\t"), std::string_view::npos) << winWin;

        // Verify all-types SIMD kernel lowers via LIR with NEON saturating, min/max, rounding, and bitmask ops.
        const std::string_view allWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "simd_all_types_kernel");
        ASSERT_FALSE(allWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(allWin.find("sub\tsp, sp, x17"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("fminnm\t"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("fmaxnm\t"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("sqabs\t"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("sqadd\t"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("uqsub\t"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("bsl\t"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("frintm\t"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("frintp\t"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("frintz\t"), std::string_view::npos) << allWin;
        EXPECT_NE(allWin.find("frinta\t"), std::string_view::npos) << allWin;
    }

    // Verify executable emission, clean disassembly, and byte-for-byte determinism across all three AArch64 targets.
    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_lir_simd128_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_lir_simd128_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }

    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxBin, guard.path(), "a64_lir_simd128"));

    // Verify out-of-bounds window load traps cleanly across all three AArch64 targets and under guarded QEMU.
    const auto oobPath = guard.path() / "a64_lir_simd_oob.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(oobPath, NativeAarch64LirDetail::kSimdWindowOobProgram));
    std::filesystem::path oobLinuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto oobBin = guard.path() / ("a64_lir_simd_oob_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, oobPath, target, oobBin, false));
        std::string bytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(oobBin, target, false, bytes));
        std::string dis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(oobBin, target, dis));
        if (target == "aarch64-linux-elf") {
            oobLinuxBin = oobBin;
        }
    }
    if (StriaTest::hasExecutableInPath("qemu-aarch64")) {
        const auto cOobBin = guard.path() / "a64_lir_simd_oob_c11";
        const StriaTest::ProcResult cBuild =
            StriaTest::runCommandWithEnv({STRIA_BIN_PATH, "build", oobPath.string(), "-o", cOobBin.string()},
                                         {{"STRIA_STD_DIR", NativeAarch64LirDetail::stdDirString()}});
        ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;
        const StriaTest::ProcResult cRun = StriaTest::runCommand({cOobBin.string()});
        const StriaTest::ProcResult qRun = StriaTest::runCommand({"qemu-aarch64", oobLinuxBin.string()});
        EXPECT_NE(cRun.exitCode, 0);
        EXPECT_NE(qRun.exitCode, 0);
    }
}

TEST(NativeAarch64LirTest, AtomicSysAtomicArcBoxWeakLockAndErrorTraceAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_sync");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "sync_proj";
    std::filesystem::create_directories(projDir / "src");
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"([package]
name = "a64_lir_sync"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["a64_lir_sync"]
)"));
    const auto srcPath = projDir / "src" / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kSyncAtomicArcCrossOsProgram));

    // Verify object emission and clean ARMv8.0-A disassembly across all three AArch64 targets.
    std::string linuxObjDisasm;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto objPath = guard.path() / ("a64_lir_sync_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string objDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, target, objDis));
        if (target == "aarch64-linux-elf") {
            linuxObjDisasm = objDis;
        }
    }

    if (!linuxObjDisasm.empty()) {
        // Verify Atomic* and Sys.atomic_* emit ARMv8.0-A LL/SC, acquire/release, barriers, and yield without AST
        // fallback.
        const std::string_view atomWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "exercise_atomics_and_sys");
        ASSERT_FALSE(atomWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(atomWin.find("sub\tsp, sp, x17"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("ldaxrb\t"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("stlxrb\t"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("ldaxrh\t"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("stlxrh\t"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("ldaxr\t"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("stlxr\t"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("ldar\t"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("stlr\t"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("dmb\tishld"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("dmb\tish\n"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("yield"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("clrex"), std::string_view::npos) << atomWin;

        // Verify hot ArcBox.with_ref loop lowers inlined without indirect calls.
        const std::string_view arcWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "hot_arc_with_ref_loop");
        ASSERT_FALSE(arcWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(arcWin.find("sub\tsp, sp, x17"), std::string_view::npos) << arcWin;
        EXPECT_EQ(arcWin.find("bl\t"), std::string_view::npos) << arcWin;
        EXPECT_NE(arcWin.find("ldaxr\t"), std::string_view::npos) << arcWin;
        EXPECT_NE(arcWin.find("stlxr\t"), std::string_view::npos) << arcWin;

        // Verify 128-bit SIMD values live across ArcBox runtime calls preserve full Q8..Q15 registers.
        const std::string_view qArcWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "simd_live_across_arc_call");
        ASSERT_FALSE(qArcWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(qArcWin.find("sub\tsp, sp, x17"), std::string_view::npos) << qArcWin;
        EXPECT_NE(qArcWin.find("bl\t"), std::string_view::npos) << qArcWin;
        const bool hasQSave = (qArcWin.find("stur\tq8") != std::string_view::npos)
            || (qArcWin.find("str\tq8") != std::string_view::npos)
            || (qArcWin.find("stp\tq8") != std::string_view::npos);
        EXPECT_TRUE(hasQSave) << qArcWin;

        // Verify ErrorTrace lowers through LIR without AST fallback.
        const std::string_view traceWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "exercise_error_trace");
        ASSERT_FALSE(traceWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(traceWin.find("sub\tsp, sp, x17"), std::string_view::npos) << traceWin;
    }

    // Verify executable emission, clean disassembly, and byte-for-byte determinism across all three AArch64 targets.
    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_lir_sync_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_lir_sync_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }

    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(projDir, linuxBin, guard.path(), "a64_lir_sync"));

    // Verify Linux WeakLock lowers via LIR with defer, early return, and zero leaks.
    const auto wlSrcPath = guard.path() / "a64_lir_weak_lock.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(wlSrcPath, NativeAarch64LirDetail::kWeakLockLinuxProgram));
    const auto wlObjPath = guard.path() / "a64_lir_weak_lock.o";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, wlSrcPath, "aarch64-linux-elf", wlObjPath, true));
    std::string wlObjBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(wlObjPath, "aarch64-linux-elf", true, wlObjBytes));
    std::string wlObjDis;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(wlObjPath, "aarch64-linux-elf wl obj", wlObjDis));
    if (!wlObjDis.empty()) {
        const std::string_view wlWin =
            NativeAarch64LirDetail::extractFunctionDisasm(wlObjDis, "weak_lock_early_return");
        ASSERT_FALSE(wlWin.empty()) << wlObjDis;
        EXPECT_EQ(wlWin.find("sub\tsp, sp, x17"), std::string_view::npos) << wlWin;
        EXPECT_NE(wlWin.find("bl\t"), std::string_view::npos) << wlWin;

        const std::string_view rwWin = NativeAarch64LirDetail::extractFunctionDisasm(wlObjDis, "exercise_raw_rwlock");
        ASSERT_FALSE(rwWin.empty()) << wlObjDis;
        EXPECT_EQ(rwWin.find("sub\tsp, sp, x17"), std::string_view::npos) << rwWin;
    }

    const auto wlBin1 = guard.path() / "a64_lir_weak_lock_linux";
    const auto wlBin2 = guard.path() / "a64_lir_weak_lock_linux_2";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, wlSrcPath, "aarch64-linux-elf", wlBin1, false));
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, wlSrcPath, "aarch64-linux-elf", wlBin2, false));
    std::string wlBytes1;
    std::string wlBytes2;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(wlBin1, "aarch64-linux-elf", false, wlBytes1));
    ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(wlBin2, wlBytes2));
    EXPECT_EQ(wlBytes1, wlBytes2);
    std::string wlBinDis;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(wlBin1, "aarch64-linux-elf wl", wlBinDis));
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(wlSrcPath, wlBin1, guard.path(), "a64_lir_weak_lock"));

    // Verify null and misaligned Sys.atomic_* addresses trap cleanly on all three AArch64 targets and under QEMU.
    const std::pair<const char*, const char*> trapCases[] = {
        {"sys_atomic_null_load", "module main\npub fn main() -> i32 { i32.trunc(Sys.atomic_load_u32_acq(0u64)) }\n"},
        {"sys_atomic_misaligned_store",
         "module main\npub fn main() -> i32 {\n    Sys.atomic_store_u32_rel(1u64, 5u32)\n    0\n}\n"},
    };
    for (const auto& [name, code] : trapCases) {
        const auto tPkg = guard.path() / name;
        std::filesystem::create_directories(tPkg / "src");
        ASSERT_TRUE(StriaTest::writeTextFile(tPkg / "stria.toml", R"([package]
name = "trap_sys_atom"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(tPkg / "src" / "main.stria", code));
        std::filesystem::path trapLinuxBin;
        for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
            const auto tBin = guard.path() / (std::string(name) + "_" + std::string(target));
            ASSERT_NO_FATAL_FAILURE(
                NativeAarch64LirDetail::compileAarch64(selfHost->native, tPkg, target, tBin, false));
            std::string tBytes;
            ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(tBin, target, false, tBytes));
            std::string tDis;
            ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(tBin, target, tDis));
            if (target == "aarch64-linux-elf") {
                trapLinuxBin = tBin;
            }
        }
        if (StriaTest::hasExecutableInPath("qemu-aarch64")) {
            const StriaTest::ProcResult qRun = StriaTest::runCommand({"qemu-aarch64", trapLinuxBin.string()});
            EXPECT_NE(qRun.exitCode, 0) << name << " expected address validation trap";
            EXPECT_NE(qRun.stderrText.find("invalid raw address"), std::string::npos)
                << name << ": " << qRun.stderrText;
        }
    }
}

namespace NativeAarch64LirDetail {

constexpr std::string_view kClosuresCapsI128ConstBigProgram = R"(module a64_lir_closures_caps_i128

import std/io as io

cap ScaleCap {
    fn scale(x: i64) -> i64
}

struct CapErr {
    code: i32,
}

struct BigBuf {
    data: [u64; 8192],
}

const TAGS: [Str; 3] = ["alpha", "beta", "gamma"]
const PAIR_TABLE: [(Str, i64); 2] = [("ok", 7i64), ("go", 11i64)]

fn add_three(x: i64) -> i64 {
    x +% 3i64
}

pub fn apply_closure(f: fn(i64) -> i64, x: i64) -> i64 {
    f(x)
}

pub fn apply_mut_closure(inout f: fn mut(i64) -> i64, a: i64, b: i64) -> i64 {
    f(a) +% f(b)
}

pub fn apply_fallible_closure(f: fn(i64) -> i64 fails CapErr, x: i64) -> i64 {
    f(x) catch |e| i64.from(e.code)
}

pub fn simd_live_across_closure_call(v: f32x4, f: fn(i64) -> i64, x: i64) -> f32 {
    let scaled = v * f32x4.new(1.5f32, 2.5f32, 3.5f32, 4.5f32)
    let k = f(x)
    let out = scaled + f32x4.splat(f32.from(i32.trunc(k)))
    vec.sum(out)
}

fn cap_early_return(early: bool) -> i64 needs ScaleCap {
    if early {
        return ScaleCap.scale(9i64)
    }
    ScaleCap.scale(4i64) +% ScaleCap.scale(5i64)
}

pub fn exercise_caps_clock_rng() -> i64 needs Clock, Rng {
    let fixed_clk = Clock.{ now_ns: par || -> u64 { 123456789u64 } }
    var t_fixed: u64 = 0u64
    with Clock = fixed_clk {
        t_fixed = Clock.now_ns()
    }
    let mult: i64 = 3i64
    let sh = ScaleCap.{ scale: |x: i64| -> i64 { x *% mult } }
    var cap_sum: i64 = 0i64
    with ScaleCap = sh {
        cap_sum = cap_early_return(true) +% cap_early_return(false)
    }
    let r0 = Rng.next_u64()
    let rb = Rng.next_bool()
    let rf = Rng.next_f64()
    let rr = Rng.range_u64(1000u64)
    let ru = Rng.uniform_u64(10u64, 50u64)
    let ri = Rng.uniform_i64(-20i64, 20i64)
    var raw: [u8; 13] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    var raw_mut = Slice.as_mut(inout raw)
    Rng.fill_bytes(inout raw_mut)
    var out: i64 = i64.trunc(t_fixed) +% cap_sum +% i64.trunc(r0 & 0xFFFFu64)
    out = out +% (if rb { 1i64 } else { 0i64 }) +% i64.trunc(rf * 1000.0)
    out = out +% i64.trunc(rr +% ru) +% ri +% i64.from(raw[0usize]) +% i64.from(raw[12usize])
    out
}

pub fn exercise_i128_and_u128(x: i64, y: i64) -> i64 {
    let wide_u: u128 = u64.mul_wide(u64.trunc(x), u64.trunc(y))
    let wide_s: i128 = i64.mul_wide(x, y)
    let a: i128 = wide_s + i128.from(12345i64)
    let b: i128 = a - i128.from(777i64)
    let q: i128 = b / i128.from(-13i64)
    let r: i128 = b % i128.from(-13i64)
    let prod: i128 = (q * i128.from(-13i64)) + r
    assert(prod == b)
    let sh0: i128 = (b << 0i128) | (b >> 0i128)
    let sh7: i128 = (b << 7i128) ^ (b >> 5i128)
    let sh70: i128 = (b << 70i128) ^ (b >> 70i128)
    let neg_b: i128 = -b
    let inv_b: i128 = ~b
    let sat_u: u128 = (wide_u +| u128.from(99u64)) -| u128.from(50u64)
    let wrap_s: i128 = (a +% b) *% i128.from(3i64)
    let cmp_bits: i64 = (if a > b { 1i64 } else { 0i64 }) +% (if neg_b < b { 2i64 } else { 0i64 }) +%
        (if b <= a { 4i64 } else { 0i64 }) +% (if b != neg_b { 8i64 } else { 0i64 })
    i64.trunc(sh0 ^ sh7 ^ sh70 ^ neg_b ^ inv_b ^ wrap_s) +% i64.trunc(sat_u) +% cmp_bits
}

pub fn exercise_const_agg_and_large_stack(idx: usize) -> i64 {
    let big = BigBuf.{ ..zeroed }
    let t_len = Slice.len(TAGS[idx % 3usize]) + Slice.len(PAIR_TABLE[idx % 2usize].0)
    let p_val = PAIR_TABLE[idx % 2usize].1
    i64.trunc(t_len) +% p_val +% i64.trunc(big.data[0usize] +% big.data[8191usize])
}

pub fn main() -> i32 needs Clock, Rng {
    let fref: fn(i64) -> i64 = add_three
    let bias: i64 = 12i64
    let clos: fn(i64) -> i64 = |v: i64| -> i64 { v +% bias }
    var acc: i64 = 0i64
    var mclos: fn mut(i64) -> i64 = |v: i64| -> i64 {
        acc = acc +% v
        acc
    }
    let fall_clos: fn(i64) -> i64 fails CapErr = |v: i64| -> i64 fails CapErr {
        if v < 0i64 {
            fail CapErr.{ code: 99 }
        }
        v +% bias
    }
    let r_clos = apply_closure(fref, 5i64) +% apply_closure(clos, 7i64) +%
        apply_mut_closure(inout mclos, 3i64, 4i64) +%
        apply_fallible_closure(fall_clos, 8i64) +% apply_fallible_closure(fall_clos, -1i64)
    let r_simd = simd_live_across_closure_call(f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32), clos, 2i64)
    let r_cap = exercise_caps_clock_rng()
    let r_128 = exercise_i128_and_u128(1000003i64, 999983i64)
    let r_const = exercise_const_agg_and_large_stack(1usize)
    io.println(r_clos +% r_cap +% r_128 +% r_const +% i64.from(bitcast.[u32](r_simd)))
    0
}
)";

constexpr std::string_view kFfiCAbiAarch64Program = R"(module main

@flat @repr(C)
struct Vec2F {
    x: f64,
    y: f64,
}

@flat @repr(C)
struct Big4 {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
}

@extern("C")
fn c_hfa_add(a: Vec2F, b: Vec2F) -> Vec2F

@extern("C")
fn c_big_sum(s: Big4) -> Big4

@extern("C", symbol = "c_variadic_sum", variadic_after = 1)
fn c_variadic_sum(n: i32, a: i32, b: f32, c: i64) -> i32

fn stria_cb(a: i32, b: Vec2F) -> i64 {
    i64.from(a) +% i64.trunc(b.x + b.y)
}

pub fn call_cabi_all(x: f64, y: f64, n: i32) -> i64 {
    let h = trust("c_hfa_add") { c_hfa_add(Vec2F.{ x: x, y: y }, Vec2F.{ x: 1.0, y: 2.0 }) }
    let big = trust("c_big_sum") { c_big_sum(Big4.{ a: 1u64, b: 2u64, c: 3u64, d: 4u64 }) }
    let vs = trust("c_variadic_sum") { c_variadic_sum(n, 10i32, 2.5f32, 30i64) }
    let cb: CFn[fn(i32, Vec2F) -> i64] = CFn.from_fn(stria_cb)
    let cb_res = if CFn.is_null(cb) { 0i64 } else { trust("cfn_call") { cb(n, h) } }
    var raw_slot: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    let p_null = CPtr.null.[i64]()
    let p_slot = CPtr.from_addr_mut.[i64](u64.trunc(Sys.slice_ptr(Slice.as_view(raw_slot))))
    let p_ok = if CPtr.is_null(p_null) and (!CPtr.is_null(CPtr.cast.[i64](p_slot))) {
        trust("cptr_rw") {
            CPtr.write(p_slot, 77i64)
            CPtr.read(CPtr.cast.[i64](p_slot))
        }
    } else {
        0i64
    }
    let cs: CStr = "hello"
    let clen = CStr.len(cs)
    let b0 = CStr.as_bytes(cs)
    let b1 = CStr.as_bytes_with_nul(cs)
    let s_ok = match CStr.to_str(cs) {
        .Some(sv) => Slice.len(sv),
        .None => 0usize,
    }
    i64.trunc(h.x + h.y) +% i64.trunc(big.a +% big.d) +% i64.from(vs) +% cb_res +% p_ok +%
        i64.trunc(clen + Slice.len(b0) + Slice.len(b1) + s_ok)
}

pub fn main() -> i32 {
    i32.trunc(call_cabi_all(3.0, 4.0, 2))
}
)";

} // namespace NativeAarch64LirDetail

TEST(NativeAarch64LirTest, ClosuresCapsFfiCAbiI128ConstAndLargeStackAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_closures_ffi");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "a64_lir_closures_caps_i128.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kClosuresCapsI128ConstBigProgram));

    // Verify ET_REL object disassembly proves LIR lowering (no AST fallback, BLR, ADCS/SBCS, UMULH, and Q8 save).
    std::string linuxObjDisasm;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf"}) {
        const auto objPath = guard.path() / ("a64_lir_clos_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string objDis;
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::verifyDisasmClean(objPath, std::string(target) + " obj", objDis));
        if (target == "aarch64-linux-elf") {
            linuxObjDisasm = objDis;
        }
    }

    if (!linuxObjDisasm.empty()) {
        for (const std::string_view fnName : {
                 "apply_closure",
                 "apply_mut_closure",
                 "apply_fallible_closure",
                 "simd_live_across_closure_call",
                 "exercise_caps_clock_rng",
                 "exercise_i128_and_u128",
                 "exercise_const_agg_and_large_stack",
             }) {
            const std::string_view win = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, fnName);
            ASSERT_FALSE(win.empty()) << fnName << "\n" << linuxObjDisasm;
            EXPECT_EQ(win.find("sub\tsp, sp, x17"), std::string_view::npos) << fnName << " fell back to AST:\n" << win;
        }

        const std::string_view closWin = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "apply_closure");
        EXPECT_NE(closWin.find("blr\tx16"), std::string_view::npos) << closWin;

        const std::string_view qClosWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "simd_live_across_closure_call");
        EXPECT_NE(qClosWin.find("blr\tx16"), std::string_view::npos) << qClosWin;
        const bool hasQSave = (qClosWin.find("stur\tq8") != std::string_view::npos)
            || (qClosWin.find("str\tq8") != std::string_view::npos)
            || (qClosWin.find("stp\tq8") != std::string_view::npos);
        EXPECT_TRUE(hasQSave) << qClosWin;

        const std::string_view i128Win =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "exercise_i128_and_u128");
        EXPECT_NE(i128Win.find("adcs\t"), std::string_view::npos) << i128Win;
        EXPECT_NE(i128Win.find("sbcs\t"), std::string_view::npos) << i128Win;
        EXPECT_NE(i128Win.find("umulh\t"), std::string_view::npos) << i128Win;
        EXPECT_NE(i128Win.find("smulh\t"), std::string_view::npos) << i128Win;
    }

    // Verify executable emission, clean disassembly, and determinism across Linux, FreeBSD, and macOS.
    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_lir_clos_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_lir_clos_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }

    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxBin, guard.path(), "a64_lir_clos_caps_i128"));

    // Verify FFI C-ABI calls (HFA, >16B indirect X8, variadics, CPtr, CFn callbacks, CStr) across all three targets.
    const auto ffiPkg = guard.path() / "a64_lir_ffi_pkg";
    std::filesystem::create_directories(ffiPkg / "src");
    ASSERT_TRUE(StriaTest::writeTextFile(ffiPkg / "stria.toml", R"([package]
name = "a64_lir_ffi_pkg"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));
    ASSERT_TRUE(
        StriaTest::writeTextFile(ffiPkg / "src" / "main.stria", NativeAarch64LirDetail::kFfiCAbiAarch64Program));

    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf"}) {
        const auto objPath = guard.path() / ("a64_lir_ffi_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, ffiPkg, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string objDis;
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::verifyDisasmClean(objPath, std::string(target) + " ffi obj", objDis));
        if (!objDis.empty()) {
            const std::string_view cabiWin = NativeAarch64LirDetail::extractFunctionDisasm(objDis, "call_cabi_all");
            ASSERT_FALSE(cabiWin.empty()) << objDis;
            EXPECT_EQ(cabiWin.find("sub\tsp, sp, x17"), std::string_view::npos) << cabiWin;
            EXPECT_NE(cabiWin.find("blr\tx16"), std::string_view::npos) << cabiWin;
            EXPECT_NE(cabiWin.find("fcvt\td"), std::string_view::npos) << cabiWin;
        }
    }

    // Verify Darwin Mach-O64 FFI executable emits cleanly and passes variadic arguments on the stack.
    const auto macFfiBin = guard.path() / "a64_lir_ffi_macos";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, ffiPkg, "aarch64-macos-macho", macFfiBin, false));
    std::string macBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(macFfiBin, "aarch64-macos-macho", false, macBytes));
    std::string macDis;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(macFfiBin, "aarch64-macos-macho ffi", macDis));
}

namespace NativeAarch64LirDetail {

constexpr std::string_view kFinalOpsAarch64Program = R"(module a64_lir_final_ops
import std/io as io

table Cell {
    a: f32,
    b: f32,
    tag: u64,
}

struct TaskErr {
    code: i32,
}

@flat
@layout(std430)
struct ScalePush {
    factor: f32,
    pad0: u32,
    pad1: u32,
    pad2: u32,
}

@compute(wg = (4, 1, 1), fp = .exact)
pub fn exact_scale_kernel(gid: u32, push: ScalePush, out: view mut [f32]) {
    let idx = usize.from(gid)
    if idx < Slice.len(out) {
        out[idx] = (f32.from(gid) + 1.0f32) * push.factor
    }
}

@compute(wg = (2, 2, 1), fp = .fast_gpu)
pub fn vec3_grid_kernel(gid: u32x3, out: view mut [u32]) {
    let idx = usize.from((gid.y *% 4u32) +% gid.x)
    if idx < Slice.len(out) {
        out[idx] = (gid.x *% 10u32) +% gid.y +% (gid.z *% 100u32) +% 1u32
    }
}

@flat
@layout(std430)
struct BiasPush {
    bias: f32x3,
    pad0: f32,
}

@compute(wg = (2, 1, 1), fp = .exact)
pub fn simd96_bias_kernel(gid: u32, push: BiasPush, out: view mut [f32]) {
    let idx = usize.from(gid)
    if idx < Slice.len(out) {
        out[idx] = f32.from(gid) + push.bias.x + push.bias.y + push.bias.z
    }
}

fn fallible_task_work(v: i64, should_fail: bool) -> i64 fails TaskErr {
    if should_fail {
        fail TaskErr.{ code: i32.trunc(v) }
    }
    v *% 7i64
}

fn sum_vec_u32(v: Vec[u32]) -> i64 {
    i64.from(v[0usize] +% v[1usize])
}

fn make_owned_str(s: Str) -> String needs Alloc {
    String.from_str(s)
}

fn str_len_i64(in s: String) -> i64 {
    i64.trunc(String.len(s))
}

pub fn make_sret_str(flag: bool) -> Str {
    if flag { "phosphor_a64_sret" } else { "fallback_str" }
}

pub fn exercise_sret_str_ops(flag: bool) -> u64 needs Alloc {
    let eq_ok: u64 = if make_sret_str(flag) == "phosphor_a64_sret" { 1u64 } else { 0u64 }
    let ne_ok: u64 = if make_sret_str(!flag) != "phosphor_a64_sret" { 2u64 } else { 0u64 }
    let slen = u64.from(Slice.len(make_sret_str(flag)))
    let sub = Slice.sub(make_sret_str(flag), 0usize, 8usize)
    let sub_ok: u64 = if sub == "phosphor" { 4u64 } else { 0u64 }
    let formatted = String.fmt("[{}]", make_sret_str(flag))
    eq_ok +% ne_ok +% slen +% sub_ok +% u64.from(String.len(formatted))
}

pub fn exercise_autovec_and_table(n: usize) -> u64 needs Alloc, Tasks {
    var a = Vec.[f32].with_capacity(n)
    var b = Vec.[f32].with_capacity(n)
    var dst = Vec.[f32].with_capacity(n)
    var u1 = Vec.[u8].with_capacity(n)
    var u2 = Vec.[u8].with_capacity(n)
    var usat = Vec.[u8].with_capacity(n)
    var usub = Vec.[u8].with_capacity(n)
    for i in 0usize..n {
        Vec.push(inout a, f32.from(i32.trunc((i % 13usize) +% 1usize)))
        Vec.push(inout b, 1.5f32)
        Vec.push(inout dst, 0.0f32)
        Vec.push(inout u1, u8.trunc((i *% 11usize) & 255usize))
        Vec.push(inout u2, u8.trunc((i *% 7usize +% 50usize) & 255usize))
        Vec.push(inout usat, 0u8)
        Vec.push(inout usub, 0u8)
    }
    var dst_m = Vec.as_mut_slice(inout dst)
    let a_v = Vec.as_slice(a)
    let b_v = Vec.as_slice(b)
    for i in 0usize..n {
        dst_m[i] = (a_v[i] * 2.0f32) + b_v[i]
    }
    var usat_m = Vec.as_mut_slice(inout usat)
    var usub_m = Vec.as_mut_slice(inout usub)
    let u1_v = Vec.as_slice(u1)
    let u2_v = Vec.as_slice(u2)
    for i in 0usize..n {
        usat_m[i] = u1_v[i] +| u2_v[i]
    }
    for i in 0usize..n {
        usub_m[i] = u1_v[i] -| u2_v[i]
    }
    var u8_sum: u64 = 0u64
    for i in 0usize..n {
        u8_sum = u8_sum +% u64.from(usat_m[i])
    }
    var ov = Vec.[u32].with_capacity(40usize)
    for i in 0usize..40usize { Vec.push(inout ov, u32.trunc(i +% 1usize)) }
    var ov_m = Vec.as_mut_slice(inout ov)
    for i in 0usize..32usize {
        ov_m[i +% 1usize] = ov_m[i] +% 1u32
    }
    var arr: [u64; 4] = [3u64, 5u64, 7u64, 11u64]
    independent for inout x in arr {
        x = x *% 2u64 +% 1u64
    }
    var tbl = Cell.new(n)
    var ids = Vec.[Id[Cell]].with_capacity(n)
    for i in 0usize..n {
        let id = Table.insert(inout tbl, Cell.{
            a: f32.from(i32.trunc(i % 17usize)),
            b: 2.25f32,
            tag: u64.from(i +% 1usize),
        })
        Vec.push(inout ids, id)
    }
    Table.each(inout tbl.col.a, in tbl.col.b, |_idx, inout x, y| {
        x = x + y
    })
    for i in 0usize..n {
        if (i % 5usize) == 0usize {
            let _ = Table.remove(inout tbl, ids[i])
        }
    }
    let scale: f32 = 1.5f32
    Table.par_each(inout tbl.col.a, inout tbl.col.tag, par |idx, inout x, inout t| {
        if (idx % 7usize) == 0usize { return }
        x = x * scale
        t = t ^ u64.from(idx)
    })
    var acc: u64 = u8_sum +% arr[0usize] +% arr[3usize]
    for i in 0usize..n {
        acc = acc +% u64.from(bitcast.[u32](dst[i])) +% u64.from(usub[i])
    }
    for i in 0usize..33usize {
        acc = acc +% u64.from(ov[i])
    }
    Table.each(in tbl.col.a, in tbl.col.tag, |idx, x, t| {
        acc = (acc ^ (u64.from(idx) +% u64.from(bitcast.[u32](x)) +% t)) *% 1099511628211u64
    })
    acc
}

pub fn exercise_scope_and_threads(seed: i64) -> i64 needs Alloc, Tasks, Threads {
    var out: i64 = 0i64
    var moved_vec = Vec.[u32].with_capacity(4usize)
    Vec.push(inout moved_vec, 10u32)
    Vec.push(inout moved_vec, 20u32)
    let indir: fn() -> i64 = || -> i64 { seed +% 19i64 }
    scope |s| {
        let t1 = Scope.spawn(inout s, par || -> i64 { seed +% 11i64 })
        let t2 = Scope.spawn(inout s, indir)
        let t3 = Scope.spawn(inout s, par || -> i64 {
            sum_vec_u32(move moved_vec)
        })
        let t4 = Scope.spawn(inout s, par || -> i64 fails TaskErr { fallible_task_work(seed, false)? })
        let t5 = Scope.spawn(inout s, par || -> i64 fails TaskErr { fallible_task_work(seed +% 2i64, true)? })
        let _unjoined = Scope.spawn(inout s, par || -> String needs Alloc { make_owned_str("drop_unjoined") })
        let t_v2 = Scope.spawn(inout s, par || -> f32x2 { f32x2.new(1.5f32, 2.5f32) })
        let t_v3 = Scope.spawn(inout s, par || -> f32x3 { f32x3.new(3.0f32, 4.0f32, 5.0f32) })
        let v1 = Task.join(move t1)
        let v2 = Task.join(move t2)
        let v3 = Task.join(move t3)
        let v4 = Task.join(move t4) catch |_| { -1i64 }
        let v5 = Task.join(move t5) catch |e| { i64.from(e.code) *% 100i64 }
        let sv2 = Task.join(move t_v2)
        let sv3 = Task.join(move t_v3)
        let c_before = Scope.cancelled(s)
        Scope.cancel(s)
        let c_after = Scope.cancelled(s)
        let cbits: i64 = (if c_before { 1000i64 } else { 0i64 }) +% (if c_after { 1i64 } else { 0i64 })
        out = v1 +% v2 +% v3 +% v4 +% v5 +% cbits +% i64.trunc(sv2.x + sv2.y + sv3.x + sv3.y + sv3.z)
    }
    let owned_msg = String.from_str("thread_payload")
    let h1 = Thread.spawn(own || -> i64 { seed *% 5i64 +% str_len_i64(in owned_msg) })
    let h2 = Thread.spawn(own || -> String needs Alloc { make_owned_str("returned_str") })
    let h3 = Thread.spawn(own || -> f32x2 { f32x2.new(6.0f32, 7.0f32) })
    let h4 = Thread.spawn(own || -> f32x3 { f32x3.new(8.0f32, 9.0f32, 10.0f32) })
    let fin_flag: i64 = if JoinHandle.is_finished(in h1) { 1i64 } else { 0i64 }
    let j1 = JoinHandle.join(move h1)
    let j2 = JoinHandle.join(move h2)
    let jv2 = JoinHandle.join(move h3)
    let jv3 = JoinHandle.join(move h4)
    out +% j1 +% i64.trunc(String.len(j2)) +% fin_flag +% i64.trunc(jv2.x + jv2.y + jv3.x + jv3.y + jv3.z)
}

pub fn exercise_matrices_and_subsimd() -> u64 {
    let m2 = mat2.new(f32x2.new(2.0f32, 0.0f32), f32x2.new(1.0f32, 4.0f32))
    let m2_t = gpu.transpose(m2)
    let m2_inv = gpu.inverse(m2)
    let m2_id = m2 * m2_inv
    let m2_s = (m2 + m2_t) - (m2 * 0.5f32)
    let m2_neg = -m2
    let eq2 = m2 == m2
    let ne2 = m2 != m2_neg
    let v2 = f32x2.new(3.0f32, -2.0f32)
    let mv2 = m2 * v2
    let vm2 = v2 * m2

    let m3 = mat3.new(
        f32x3.new(2.0f32, 0.0f32, 0.0f32),
        f32x3.new(0.0f32, 3.0f32, 0.0f32),
        f32x3.new(0.0f32, 0.0f32, 4.0f32),
    )
    let d3 = gpu.determinant(m3)
    let i3 = gpu.inverse(m3)
    let v3 = f32x3.new(2.0f32, 6.0f32, 8.0f32)
    let r3 = i3 * v3

    let m4 = mat4.diag(2.0f32)
    let d4 = gpu.determinant(m4)
    let i4 = gpu.inverse(m4)
    let v4 = f32x4.new(4.0f32, 6.0f32, 8.0f32, 10.0f32)
    let r4 = i4 * v4

    let c2 = m2_s[1usize]
    let iv2 = i32x2.new(10, 20)
    let sum_f: f32 = gpu.determinant(m2) + m2_id[0usize].x + mv2.x + vm2.y + c2.y + d3 + r3.z + d4 + r4.w
    let bits: u64 = u64.from(bitcast.[u32](sum_f)) +% u64.from(iv2.x +% iv2.y)
    let flags: u64 = (if eq2 { 1u64 } else { 0u64 }) +% (if ne2 { 2u64 } else { 0u64 })
    bits ^ flags
}

pub fn exercise_shader_dispatch_cpu(factor: f32) -> u64 {
    var fbuf: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    let fsl = Slice.as_mut(inout fbuf)
    let push = ScalePush.{ factor: factor, pad0: 0u32, pad1: 0u32, pad2: 0u32 }
    Shader.dispatch_cpu(exact_scale_kernel, (2u32, 1u32, 1u32), push, fsl)
    var facc: f32 = 0.0f32
    for i in 0usize..8usize {
        facc = facc + fbuf[i]
    }
    var gbuf: [u32; 8] = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
    let gsl = Slice.as_mut(inout gbuf)
    Shader.dispatch_cpu(vec3_grid_kernel, (2u32, 1u32, 1u32), gsl)
    var gacc: u64 = 0u64
    for i in 0usize..8usize {
        gacc = gacc +% u64.from(gbuf[i])
    }
    u64.from(bitcast.[u32](facc)) +% gacc
}

pub fn exercise_kernel_simd96_param(bias: f32x3) -> u64 {
    var out: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    let osl = Slice.as_mut(inout out)
    let push = BiasPush.{ bias: bias, pad0: 0.0f32 }
    Shader.dispatch_cpu(simd96_bias_kernel, (2u32, 1u32, 1u32), push, osl)
    var acc: f32 = 0.0f32
    for i in 0usize..4usize {
        acc = acc + out[i]
    }
    u64.from(bitcast.[u32](acc))
}

pub fn main() -> i32 needs Alloc, Tasks, Threads {
    io.println(exercise_sret_str_ops(true))
    io.println(exercise_autovec_and_table(48usize))
    io.println(exercise_scope_and_threads(10i64))
    io.println(exercise_matrices_and_subsimd())
    io.println(exercise_shader_dispatch_cpu(2.5f32))
    io.println(exercise_kernel_simd96_param(f32x3.new(1.25f32, 2.5f32, 3.75f32)))
    0
}
)";

constexpr std::string_view kWideZeroRawCopyAggPushAarch64Program = R"(module main
import std/io as io

struct BigScratch {
    buf: [u8; 4096],
}

struct Zero32 {
    buf: [u8; 32],
}

struct Zero96 {
    buf: [u8; 96],
}

@flat
struct Rec24 {
    x: u64,
    y: u64,
    z: u64,
}

pub fn wide_zero_early_return(fast: bool, seed: u8) -> u64 {
    if fast {
        return u64.from(seed) +% 5u64
    }
    var med = Zero96.{ ..zeroed }
    var big = BigScratch.{ ..zeroed }
    med.buf[0usize] = seed
    big.buf[0usize] = seed
    big.buf[4095usize] = seed +% 1u8
    var acc: u64 = u64.from(med.buf[0usize]) +% u64.from(med.buf[95usize])
    acc +% u64.from(big.buf[0usize]) +% u64.from(big.buf[4095usize])
}

pub fn inline_raw_copy_widths(seed: u8) -> u64 {
    var src = Zero32.{ ..zeroed }
    var dst = Zero32.{ ..zeroed }
    for i in 0usize..32usize {
        src.buf[i] = seed +% u8.trunc(i)
    }
    let sp = u64.trunc(Sys.slice_ptr(Slice.as_view(src.buf)))
    let dp = u64.trunc(Sys.mut_slice_ptr(Slice.as_mut(inout dst.buf)))
    var dst_sl = Slice.as_mut(inout dst.buf)
    let n0 = Sys.raw_copy_from(inout dst_sl, sp, 0usize)
    let n1 = Sys.raw_copy_from(inout dst_sl, sp, 1usize)
    let n2 = Sys.raw_copy_from(inout dst_sl, sp +% 1u64, 2usize)
    let n4 = Sys.raw_copy_from(inout dst_sl, sp +% 3u64, 4usize)
    let n8 = Sys.raw_copy_from(inout dst_sl, sp +% 5u64, 8usize)
    let n16 = Sys.raw_copy_from(inout dst_sl, sp +% 3u64, 16usize)
    let nt = Sys.raw_copy_to(dp +% 16u64, Slice.as_view(src.buf), 8usize)
    let bad = Sys.raw_copy_from(inout dst_sl, 0u64, 8usize)
    let wrap = Sys.raw_copy_from(inout dst_sl, 0xFFFF_FFFF_FFFF_FFF8u64, 16usize)
    u64.from(n0 +% n1 +% n2 +% n4 +% n8 +% n16 +% nt +% bad +% wrap) +% u64.from(dst.buf[0usize]) +% u64.from(dst.buf[16usize])
}

pub fn dyn_raw_copy_overlap(n: usize) -> u64 needs Alloc {
    var buf = Vec.[u8].with_capacity(n +% 64usize)
    for i in 0usize..(n +% 64usize) {
        Vec.push(inout buf, u8.trunc((i *% 13usize +% 7usize) & 0xFFusize))
    }
    let bp = u64.trunc(Sys.mut_slice_ptr(Vec.as_mut_slice(inout buf)))
    let nb = Sys.raw_copy_to(bp +% 7u64, Vec.as_slice(buf), n)
    var bmsl = Vec.as_mut_slice(inout buf)
    let nf = Sys.raw_copy_from(inout bmsl, bp +% 3u64, n)
    u64.from(nb +% nf) +% u64.from(buf[0usize]) +% u64.from(buf[n - 1usize])
}

pub fn push_vec_and_temp_agg(n: usize, seed: u64) -> u64 needs Alloc, Scratch {
    var v = Vec.[Rec24].new()
    var tv = TempVec.[Rec24].new()
    let k0 = seed +% 1u64
    let k1 = seed +% 2u64
    for i in 0usize..n {
        let u = u64.from(i) +% seed
        let rec = Rec24.{ x: u, y: u *% 3u64, z: u ^ k0 }
        Vec.push(inout v, rec)
        TempVec.push(inout tv, rec)
    }
    let tsl = TempVec.as_slice(tv)
    var acc: u64 = k0 +% k1
    for i in 0usize..n {
        acc = acc +% v[i].x +% v[i].z +% tsl[i].y
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    var arena = BumpArena.new(65536usize)
    var psum: u64 = 0u64
    with Scratch = inout arena {
        psum = push_vec_and_temp_agg(64usize, 11u64)
    }
    io.println(wide_zero_early_return(true, 7u8))
    io.println(wide_zero_early_return(false, 7u8))
    io.println(inline_raw_copy_widths(5u8))
    io.println(dyn_raw_copy_overlap(257usize))
    io.println(psum)
    0
}
)";

} // namespace NativeAarch64LirDetail

TEST(NativeAarch64LirTest, ConcurrencyMatricesAutoVecShaderDispatchAndSretStrEqAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_final_ops");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "a64_lir_final_ops.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kFinalOpsAarch64Program));

    // Verify ET_REL object disassembly proves LIR lowering without AST fallback across all non-kernel functions.
    std::string linuxObjDisasm;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf"}) {
        const auto objPath = guard.path() / ("a64_lir_final_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string objDis;
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::verifyDisasmClean(objPath, std::string(target) + " obj", objDis));
        if (target == "aarch64-linux-elf") {
            linuxObjDisasm = objDis;
        }
    }

    if (!linuxObjDisasm.empty()) {
        for (const std::string_view fnName : {
                 "make_sret_str",
                 "exercise_sret_str_ops",
                 "exercise_autovec_and_table",
                 "exercise_scope_and_threads",
                 "exercise_matrices_and_subsimd",
                 "exercise_shader_dispatch_cpu",
                 "exercise_kernel_simd96_param",
             }) {
            const std::string_view win = NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, fnName);
            ASSERT_FALSE(win.empty()) << fnName << "\n" << linuxObjDisasm;
            EXPECT_EQ(win.find("sub\tsp, sp, x17"), std::string_view::npos) << fnName << " fell back to AST:\n" << win;
        }

        const std::string_view vecWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "exercise_autovec_and_table");
        EXPECT_NE(vecWin.find("uaddlv\t"), std::string_view::npos) << vecWin;
        EXPECT_NE(vecWin.find("uqadd\t"), std::string_view::npos) << vecWin;
        EXPECT_NE(vecWin.find("uqsub\t"), std::string_view::npos) << vecWin;

        const std::string_view concWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "exercise_scope_and_threads");
        EXPECT_NE(concWin.find("stlr\t"), std::string_view::npos) << concWin;
        EXPECT_NE(concWin.find("ldar\t"), std::string_view::npos) << concWin;
        // Verify lambdas returning f32x2 and f32x3 use the unified LIR sret ABI (x8).
        EXPECT_NE(concWin.find("add\tx8,"), std::string_view::npos) << concWin;

        const std::string_view matWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "exercise_matrices_and_subsimd");
        EXPECT_NE(matWin.find("fcmp\t"), std::string_view::npos) << matWin;
        EXPECT_NE(matWin.find("fdiv\t"), std::string_view::npos) << matWin;

        const std::string_view kWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "exercise_shader_dispatch_cpu");
        EXPECT_NE(kWin.find("mrs\t"), std::string_view::npos) << kWin;
        EXPECT_NE(kWin.find("msr\t"), std::string_view::npos) << kWin;

        const std::string_view s96Win =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "exercise_kernel_simd96_param");
        EXPECT_NE(s96Win.find("mrs\t"), std::string_view::npos) << s96Win;
        EXPECT_EQ(s96Win.find("ldr\tq"), std::string_view::npos) << s96Win;
    }

    // Verify executable emission, clean disassembly, and determinism across Linux, FreeBSD, and macOS.
    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_lir_final_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_lir_final_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }

    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxBin, guard.path(), "a64_lir_final_ops"));
}

TEST(NativeAarch64LirTest, WideMemzeroInlineRawCopyAndAggPushAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_lir_perf_pr_a");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto projDir = guard.path() / "proj";
    std::filesystem::create_directories(projDir / "src");
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"([package]
name = "a64_lir_perf_pr_a"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));
    const auto srcPath = projDir / "src" / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, NativeAarch64LirDetail::kWideZeroRawCopyAggPushAarch64Program));

    std::string linuxObjDisasm;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto objPath = guard.path() / ("a64_lir_perf_pr_a_" + std::string(target) + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string objDis;
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::verifyDisasmClean(objPath, std::string(target) + " obj", objDis));
        if (target == "aarch64-linux-elf") {
            linuxObjDisasm = objDis;
        }
    }

    if (!linuxObjDisasm.empty()) {
        // Verify wide STP XZR, XZR zeroing executes after the early-return guard.
        const std::string_view zWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "wide_zero_early_return");
        ASSERT_FALSE(zWin.empty()) << linuxObjDisasm;
        const std::size_t fastAddPos = zWin.find("#0x5");
        const std::size_t stpZeroPos = zWin.find("stp\txzr, xzr");
        ASSERT_NE(fastAddPos, std::string_view::npos) << zWin;
        ASSERT_NE(stpZeroPos, std::string_view::npos) << zWin;
        EXPECT_LT(fastAddPos, stpZeroPos) << zWin;

        // Verify constant 0/1/2/4/8/16-byte raw copies inline with zero bl calls.
        const std::string_view rWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "inline_raw_copy_widths");
        ASSERT_FALSE(rWin.empty()) << linuxObjDisasm;
        EXPECT_EQ(rWin.find("bl\t"), std::string_view::npos) << rWin;

        // Verify aggregate Vec.push and TempVec.push inline len < cap before register-preserving cold grow.
        const std::string_view pWin =
            NativeAarch64LirDetail::extractFunctionDisasm(linuxObjDisasm, "push_vec_and_temp_agg");
        ASSERT_FALSE(pWin.empty()) << linuxObjDisasm;
        EXPECT_NE(pWin.find("b.hs\t"), std::string_view::npos) << pWin;
        EXPECT_NE(pWin.find("stp\tx0, x1, [sp, #-0x10]!"), std::string_view::npos) << pWin;
    }

    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_lir_perf_pr_a_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_lir_perf_pr_a_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, projDir, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }

    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(projDir, linuxBin, guard.path(), "a64_lir_perf_pr_a"));
}

TEST(NativeAarch64LirTest, Aarch64LirDeepNestedCyclicAndLargeAggTypeGraphParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stdDir = selfHost->stdDir.string();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_a64_lir_deep_cyclic_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto srcPath = guard.path() / "a64_deep_cyclic.stria";

    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module main

import std/core as core
import std/io as io
import std/mem as mem

struct CountingAlloc {
    inner: mem.FixedBufferAllocator,
    alloc_calls: usize,
    free_calls: usize,
    cur_live: usize,
}

impl CountingAlloc {
    pub fn new(byte_cap: usize) -> CountingAlloc needs Alloc {
        CountingAlloc.{
            inner: mem.FixedBufferAllocator.new(byte_cap),
            alloc_calls: 0usize,
            free_calls: 0usize,
            cur_live: 0usize,
        }
    }
}

impl mem.Allocator for CountingAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.alloc_calls = self.alloc_calls + 1usize
        self.cur_live = self.cur_live + 1usize
        mem.FixedBufferAllocator.alloc(inout self.inner, size, align)?
    }

    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        mem.FixedBufferAllocator.realloc(inout self.inner, block, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        self.free_calls = self.free_calls + 1usize
        self.cur_live = self.cur_live - 1usize
        mem.FixedBufferAllocator.free(inout self.inner, block)?
    }

    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.read_bytes(in self.inner, block, offset, inout dst)?
    }

    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.write_bytes(inout self.inner, block, offset, src)?
    }
}

struct D01 { leaf: u32 }
struct D02 { arr: [D01; 2] }
struct D04 { pair: (D02, u32) }
struct D06 { opt: Option[D04] }
struct D08 { items: Vec[D06] }
struct D10 { label: String, inner: D08 }
struct D11 { elems: [D10; 1] }
struct D13 { group: Vec[D11] }
struct D15 { holder: D13, tick: u32 }
struct D16 { world: D15 }
struct D17 { session: D16, paused: bool }

enum ProcState {
    Menu,
    Sleep,
    Starve,
    Active,
}

struct DeepManager {
    game: Option[D17],
    state: ProcState,
}

impl DeepManager {
    pub fn wake_from_sleep(inout self: Self) {
        match self.state {
            .Sleep | .Starve => {
                match core.replace(inout self.game, Option.[D17].None) {
                    .Some(g_val) => {
                        var g = move g_val
                        g.session.world.tick = g.session.world.tick + 10u32
                        self.state = ProcState.Active
                        self.game = Option.[D17].Some(move g)
                    }
                    .None => {}
                }
            }
            _ => {}
        }
    }
}

struct TreeNode {
    val: i64,
    children: Vec[TreeNode],
}

fn sum_tree(in node: TreeNode) -> i64 {
    var acc = node.val
    let n = Vec.len(node.children)
    for i in 0usize..n {
        acc = acc + sum_tree(in node.children[i])
    }
    acc
}

struct LargeBuf {
    words: [u64; 20000],
    tag: u64,
}

fn touch_large_buf(inout b: LargeBuf, seed: u64) -> u64 {
    b.words[0usize] = seed + 1u64
    b.words[19999usize] = seed + 2u64
    b.tag = seed + 3u64
    b.words[0usize] + b.words[19999usize] + b.tag
}

fn main() -> i32 needs Alloc {
    var ca = CountingAlloc.new(131072usize)
    var mgr_tick: u32 = 0u32
    var tree_sum: i64 = 0i64
    with Alloc = ca {
        var d08_items = Vec.[D06].new()
        Vec.push(inout d08_items, D06.{ opt: Option.[D04].Some(D04.{ pair: (D02.{ arr: [D01.{ leaf: 5u32 }, D01.{ leaf: 7u32 }] }, 3u32) }) })
        var d13_group = Vec.[D11].new()
        Vec.push(inout d13_group, D11.{ elems: [D10.{ label: String.from_str("rw"), inner: D08.{ items: move d08_items } }] })
        var mgr = DeepManager.{
            game: Option.[D17].Some(D17.{
                session: D16.{ world: D15.{ holder: D13.{ group: move d13_group }, tick: 32u32 } },
                paused: false,
            }),
            state: ProcState.Sleep,
        }
        DeepManager.wake_from_sleep(inout mgr)
        match core.replace(inout mgr.game, Option.[D17].None) {
            .Some(g) => { mgr_tick = g.session.world.tick }
            .None => {}
        }

        var c0 = Vec.[TreeNode].new()
        Vec.push(inout c0, TreeNode.{ val: 11i64, children: Vec.[TreeNode].new() })
        Vec.push(inout c0, TreeNode.{ val: 19i64, children: Vec.[TreeNode].new() })
        var root = TreeNode.{ val: 7i64, children: move c0 }
        tree_sum = sum_tree(in root)
    }
    assert(ca.alloc_calls > 0usize)
    assert(ca.cur_live == 0usize)

    var big = LargeBuf.{ ..zeroed }
    let big_sum = touch_large_buf(inout big, 100u64)

    let out = String.fmt("ok {} {} {}", mgr_tick, tree_sum, big_sum)
    io.println(String.as_str(out))
    0
}
)stria"));

    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto bin1 = guard.path() / ("a64_deep_cyclic_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin1, false));
        std::string bytes1;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(bin1, target, false, bytes1));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(bin1, target, binDis));

        const auto bin2 = guard.path() / ("a64_deep_cyclic_" + std::string(target) + "_2");
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, bin2, false));
        std::string bytes2;
        ASSERT_TRUE(NativeAarch64LirDetail::readBinaryFile(bin2, bytes2));
        EXPECT_EQ(bytes1, bytes2) << target;
        if (target == "aarch64-linux-elf") {
            linuxBin = bin1;
        }
    }

    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxBin, guard.path(), "a64_deep_cyclic"));

    // Verify unsupported layouts nested past depth 16 still fail closed on AArch64.
    const auto badPackedSrc = guard.path() / "a64_deep_packed_reject.stria";
    const auto badPackedBin = guard.path() / "a64_deep_packed_reject_bin";
    ASSERT_TRUE(StriaTest::writeTextFile(badPackedSrc, R"stria(module main

@packed
struct BadLeaf { a: u8, b: u32 }
struct N01 { x: BadLeaf }
struct N02 { x: N01 }
struct N03 { x: N02 }
struct N04 { x: N03 }
struct N05 { x: N04 }
struct N06 { x: N05 }
struct N07 { x: N06 }
struct N08 { x: N07 }
struct N09 { x: N08 }
struct N10 { x: N09 }
struct N11 { x: N10 }
struct N12 { x: N11 }
struct N13 { x: N12 }
struct N14 { x: N13 }
struct N15 { x: N14 }
struct N16 { x: N15 }
struct N17 { x: N16 }
struct N18 { x: N17 }

fn touch(inout w: N18) -> u8 { w.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.a }

fn main() -> i32 {
    var w = N18.{ ..zeroed }
    i32.from(touch(inout w))
}
)stria"));
    const StriaTest::ProcResult bBad =
        StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--target",
                                      "aarch64-linux-elf", badPackedSrc.string(), "-o", badPackedBin.string()},
                                     {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    EXPECT_NE(bBad.exitCode, 0);
    EXPECT_NE(bBad.stderrText.find("E_EMIT_AARCH64"), std::string::npos) << bBad.stderrText;
}

TEST(NativeAarch64LirTest, MatchFoldingJumpTableBranchFusionAndHeapScalarizeAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_match_branch_heap");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "a64_match_branch_heap.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module a64_match_branch_heap

enum Kind {
    K0, K1, K2, K3, K4, K5, K6, K7,
    K8, K9, K10, K11, K12, K13, K14, K15,
    K16, K17, K18, K19, K20, K21, K22, K23,
    K24, K25, K26, K27, K28, K29, K30, K31,
}

pub fn kind_id(k: Kind) -> i32 {
    match k {
        .K0 => 0, .K1 => 1, .K2 => 2, .K3 => 3, .K4 => 4, .K5 => 5, .K6 => 6, .K7 => 7,
        .K8 => 8, .K9 => 9, .K10 => 10, .K11 => 11, .K12 => 12, .K13 => 13, .K14 => 14, .K15 => 15,
        .K16 => 16, .K17 => 17, .K18 => 18, .K19 => 19, .K20 => 20, .K21 => 21, .K22 => 22, .K23 => 23,
        .K24 => 24, .K25 => 25, .K26 => 26, .K27 => 27, .K28 => 28, .K29 => 29, .K30 => 30, .K31 => 31,
    }
}

pub fn kind_weight(k: Kind) -> i32 {
    match k {
        .K0 => 10, .K1 => 30, .K2 => 15, .K3 => 7, .K4 => 22, .K5 => 100, .K6 => 4, .K7 => 55,
        _ => 5,
    }
}

pub fn dense_switch_nonconst(tag: i32, x: i32) -> i32 {
    match tag {
        -2 => x * 3 - 5,
        -1 => x ^ 0x55,
        0 => x + 29,
        2 => x * 5 + 1,
        3 => (x >> 1) + 7,
        4 => x - 19,
        5 => x * 7 + 3,
        _ => x + 101,
    }
}

pub fn float_branch_nan_mask(a: f64, b: f64, c: f32, d: f32) -> i32 {
    var mask = 0
    if (a < b) and (c <= d) { mask = mask | 1 }
    if !((a < b) or (c > d)) { mask = mask | 2 }
    if (a == b) or (c != d) { mask = mask | 4 }
    if (a >= b) and !(c < d) { mask = mask | 8 }
    mask
}

@flat
struct HeapEntry {
    prio: i32,
    idx: i32,
}

fn heap_sift_up(inout heap: Vec[HeapEntry], start: usize) {
    var pos = start
    loop {
        if pos == 0usize { break }
        let parent = (pos - 1usize) >> 1usize
        let cur = heap[pos]
        let pe = heap[parent]
        if cur.prio >= pe.prio { break }
        heap[pos] = pe
        heap[parent] = cur
        pos = parent
    }
}

fn heap_pop(inout heap: Vec[HeapEntry]) -> HeapEntry {
    let top = heap[0usize]
    let n = Vec.len(heap)
    let last = heap[n - 1usize]
    let _ = Vec.pop(inout heap)
    let new_n = Vec.len(heap)
    if new_n > 0usize {
        var pos = 0usize
        loop {
            let left = (pos << 1usize) + 1usize
            if left >= new_n { break }
            var best = left
            let right = left + 1usize
            if (right < new_n) and (heap[right].prio < heap[left].prio) {
                best = right
            }
            if last.prio <= heap[best].prio { break }
            heap[pos] = heap[best]
            pos = best
        }
        heap[pos] = last
    }
    top
}

fn main() -> i32 needs Alloc {
    let a = kind_id(.K0) + kind_id(.K17) + kind_id(.K31)
    let b = kind_weight(.K0) + kind_weight(.K5) + kind_weight(.K31)
    var sw_acc: i64 = 0
    for t in -4..8 {
        sw_acc = sw_acc + i64.from(dense_switch_nonconst(t, t * 2 + 13))
    }
    let nan64 = 0.0 / 0.0
    let nan32 = 0.0f32 / 0.0f32
    let m0 = float_branch_nan_mask(1.0, 2.0, 1.0f32, 2.0f32)
    let m1 = float_branch_nan_mask(nan64, 2.0, 1.0f32, 2.0f32)
    let m2 = float_branch_nan_mask(2.0, 1.0, nan32, 1.0f32)
    let m3 = float_branch_nan_mask(-0.0, 0.0, -0.0f32, 0.0f32)

    var heap = Vec.[HeapEntry].new()
    let prios: [i32; 8] = [42, 7, 19, 3, 25, 11, 1, 30]
    for i in 0usize..8usize {
        Vec.push(inout heap, HeapEntry.{ prio: prios[i], idx: i32.trunc(i) })
        heap_sift_up(inout heap, i)
    }
    var heap_chk: i64 = 0
    for _ in 0usize..8usize {
        let e = heap_pop(inout heap)
        heap_chk = heap_chk * 31i64 + i64.from(e.prio * 10 + e.idx)
    }
    io.println(a)
    io.println(b)
    io.println(sw_acc)
    io.println(m0 * 1000 + m1 * 100 + m2 * 10 + m3)
    io.println(heap_chk)
    0
}
)stria"));

    // Verify object disassembly for folded identity enum, rodata table, BR X16 jump table, and fused float branches.
    const auto objPath = guard.path() / "a64_match_branch_heap.o";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, "aarch64-linux-elf", objPath, true));
    std::string objDisasm;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, "aarch64-linux-elf", objDisasm));
    if (!objDisasm.empty()) {
        const std::string_view idWin = NativeAarch64LirDetail::extractFunctionDisasm(objDisasm, "kind_id");
        ASSERT_FALSE(idWin.empty()) << objDisasm;
        EXPECT_EQ(idWin.find("b.eq\t"), std::string_view::npos) << idWin;

        const std::string_view wtWin = NativeAarch64LirDetail::extractFunctionDisasm(objDisasm, "kind_weight");
        ASSERT_FALSE(wtWin.empty()) << objDisasm;
        EXPECT_NE(wtWin.find("adrp\t"), std::string_view::npos) << wtWin;
        EXPECT_NE(wtWin.find("ldursw\t"), std::string_view::npos) << wtWin;
        EXPECT_EQ(wtWin.find("b.eq\t"), std::string_view::npos) << wtWin;

        const std::string_view jtWin =
            NativeAarch64LirDetail::extractFunctionDisasm(objDisasm, "dense_switch_nonconst");
        ASSERT_FALSE(jtWin.empty()) << objDisasm;
        EXPECT_NE(jtWin.find("adr\tx16"), std::string_view::npos) << jtWin;
        EXPECT_NE(jtWin.find("lsl #2"), std::string_view::npos) << jtWin;
        EXPECT_NE(jtWin.find("br\tx16"), std::string_view::npos) << jtWin;

        const std::string_view fpWin =
            NativeAarch64LirDetail::extractFunctionDisasm(objDisasm, "float_branch_nan_mask");
        ASSERT_FALSE(fpWin.empty()) << objDisasm;
        EXPECT_NE(fpWin.find("fcmp\t"), std::string_view::npos) << fpWin;
        EXPECT_EQ(fpWin.find("cset\t"), std::string_view::npos) << fpWin;
    }

    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto binPath = guard.path() / ("a64_match_branch_heap_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, binPath, false));
        std::string binBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(binPath, target, false, binBytes));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(binPath, target, binDis));
        if (target == "aarch64-linux-elf") {
            linuxBin = binPath;
        }
    }
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxBin, guard.path(), "a64_match_branch_heap"));
}

TEST(NativeAarch64LirTest, LirAarch64NeonSimd256MinMaxReduceFmaDecodeAndParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_a64_simd256_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto srcPath = guard.path() / "a64_simd256.stria";

    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module a64_simd256
import std/io as io

pub fn exercise_simd256_neon(left: view [f32], right: view [f32], out_buf: view mut [f32], n8: usize) -> u32 {
    let abs_m = u32x8.splat(0x7FFF_FFFFu32)
    let scale = f32x8.splat(0.5f32)
    var vpl = f32x8.splat(0.0f32)
    var vmn = f32x8.splat(100.0f32)
    var max_u: u32 = 0u32
    var k: usize = 0usize
    loop {
        if k >= n8 { break }
        let vl = f32x8.load(left, k)
        let vr = f32x8.load(right, k)
        let ab = bitcast.[u32x8](vl) & abs_m
        let rm = vec.reduce_max(ab)
        if rm > max_u { max_u = rm }
        let mixed = vec.fma(vl, scale, vr)
        f32x8.store(inout out_buf, k, mixed)
        vpl = vec.max(vpl, vec.abs(mixed))
        vmn = vec.min(vmn, mixed)
        k = k +% 8usize
    }
    let pk = vec.reduce_max(vpl)
    let mn = vec.reduce_min(vmn)
    max_u +% bitcast.[u32](pk) +% bitcast.[u32](mn)
}

pub fn main() -> i32 needs Alloc {
    var l = Vec.[f32].new()
    var r = Vec.[f32].new()
    var o = Vec.[f32].new()
    for i in 0usize..16usize {
        Vec.push(inout l, f32.from(i) - 4.0f32)
        Vec.push(inout r, f32.from(16usize - i) * 0.25f32)
        Vec.push(inout o, 0.0f32)
    }
    let h = exercise_simd256_neon(Vec.as_slice(l), Vec.as_slice(r), Vec.as_mut_slice(inout o), 16usize)
    let u8v = u32x8.new(10u32, 0xFFFF_FFF0u32, 3u32, 0x8000_0001u32, 7u32, 0x7FFF_FFFFu32, 0u32, 42u32)
    let i8v = i32x8.new(-5, 100, -2147483647 - 1, 7, 2147483647, -1, 0, 42)
    let d4a = f64x4.new(0.0, -0.0, 3.5, -2.0)
    let d4b = f64x4.new(-0.0, 0.0, 1.5, 4.0)
    assert(vec.reduce_min(u8v) == 0u32)
    assert(vec.reduce_max(u8v) == 0xFFFF_FFF0u32)
    assert(vec.reduce_min(i8v) == (-2147483647 - 1))
    assert(vec.reduce_max(i8v) == 2147483647)
    assert(vec.reduce_max(vec.max(d4a, d4b)) == 4.0)
    assert(vec.reduce_min(vec.min(d4a, d4b)) == -2.0)
    var arena = BumpArena.new(4096usize)
    with Scratch = inout arena {
        var tv = TempVec.[f32x8].new()
        let v0 = f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32)
        let v1 = f32x8.new(-1.5f32, 2.5f32, -3.5f32, 4.5f32, -5.5f32, 6.5f32, -7.5f32, 8.5f32)
        TempVec.push(inout tv, v0)
        TempVec.push(inout tv, v1)
        assert(TempVec.len(tv) == 2usize)
        assert(vec.extract(tv[0usize], 7usize) == 8.0f32)
        assert(vec.extract(tv[1usize], 4usize) == -5.5f32)
        assert(vec.extract(tv[1usize], 7usize) == 8.5f32)
    }
    let msg = String.fmt("a64_simd256_ok {} {}", h, bitcast.[u32](o[15usize]))
    io.println(String.as_str(msg))
    0
}
)stria"));

    const auto objPath = guard.path() / "a64_simd256.o";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, "aarch64-linux-elf", objPath, true));
    std::string objBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(objPath, "aarch64-linux-elf", true, objBytes));
    std::string objDis;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, "aarch64-linux-elf", objDis));
    if (!objDis.empty()) {
        const std::string_view fnWin = NativeAarch64LirDetail::extractFunctionDisasm(objDis, "exercise_simd256_neon");
        ASSERT_FALSE(fnWin.empty()) << objDis;
        EXPECT_NE(fnWin.find("fmla\t"), std::string_view::npos) << fnWin;
        EXPECT_NE(fnWin.find("fmaxnm\t"), std::string_view::npos) << fnWin;
        EXPECT_NE(fnWin.find("fminnm\t"), std::string_view::npos) << fnWin;
        EXPECT_NE(fnWin.find("fmaxnmv\t"), std::string_view::npos) << fnWin;
        EXPECT_NE(fnWin.find("fminnmv\t"), std::string_view::npos) << fnWin;
        EXPECT_NE(fnWin.find("umax\t"), std::string_view::npos) << fnWin;
        EXPECT_NE(fnWin.find("umaxv\t"), std::string_view::npos) << fnWin;
        EXPECT_NE(fnWin.find("\tq"), std::string_view::npos) << fnWin;
    }

    std::filesystem::path linuxBin;
    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"}) {
        const auto binPath = guard.path() / ("a64_simd256_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, binPath, false));
        std::string binBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(binPath, target, false, binBytes));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(binPath, target, binDis));
        if (target == "aarch64-linux-elf") {
            linuxBin = binPath;
        }
    }
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, linuxBin, guard.path(), "a64_simd256"));
}

TEST(NativeAarch64LirTest, MultiMibTextVeneersAndFarAdrAcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_multi_mib_veneers");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Generate a multi-MiB module with early trap branches, with_alloc, and signal handlers.
    std::ostringstream src;
    src << "module a64_multi_mib_veneers\n\n"
        << "import std/mem as mem\n"
        << "import std/os/signals as signals\n\n"
        << "pub fn early_with_alloc_and_sig(a: i64, b: i64, xs: view [i32], idx: usize) -> i64 needs Alloc {\n"
        << "    let sig_flag = signals.SignalFlag.install(signals.SIGINT) catch |_| signals.SignalFlag.new()\n"
        << "    var ta = mem.TestingAllocator.with_capacity(4096usize, 64usize)\n"
        << "    var out: i64 = 0i64\n"
        << "    with Alloc = ta {\n"
        << "        var v = Vec.[i64].with_capacity(4usize)\n"
        << "        Vec.push(inout v, a + b)\n"
        << "        Vec.push(inout v, a / (b | 1i64))\n"
        << "        out = v[0usize] +% v[1usize] +% i64.from(xs[idx])\n"
        << "    }\n"
        << "    if signals.SignalFlag.is_set(in sig_flag) { out +% 1i64 } else { out }\n"
        << "}\n\n";

    constexpr int kHelperFns = 220;
    constexpr int kStepsPerFn = 140;
    for (int f = 0; f < kHelperFns; ++f) {
        src << "fn pad_fn_" << f << "(x: i64, y: i64, xs: view [i32], idx: usize) -> i64 {\n"
            << "    var acc: i64 = (x / (y | 1i64)) +% i64.from(xs[idx])\n";
        for (int s = 0; s < kStepsPerFn; ++s) {
            const uint64_t k1 = 0x1020304050607081ULL + static_cast<uint64_t>(f) * 0x10001ULL
                + static_cast<uint64_t>(s) * 0x01010101ULL;
            const uint64_t k2 = 0x0F1E2D3C4B5A6977ULL + static_cast<uint64_t>(f) * 0x20003ULL
                + static_cast<uint64_t>(s) * 0x02030507ULL;
            src << "    acc = (acc + (y ^ " << (k1 & 0x7FFFFFFFFFFFFFFFULL) << "i64)) ^ (x +% "
                << (k2 & 0x7FFFFFFFFFFFFFFFULL) << "i64)\n";
        }
        src << "    acc\n}\n\n";
    }

    src << "pub fn main() -> i32 needs Alloc {\n"
        << "    let arr: [i32; 4] = [3, 5, 7, 11]\n"
        << "    let sl = Slice.as_view(arr)\n"
        << "    var acc = early_with_alloc_and_sig(19i64, 5i64, sl, 1usize)\n";
    for (int f = 0; f < kHelperFns; ++f) {
        src << "    acc = acc ^ pad_fn_" << f << "(acc, " << (f + 3) << "i64, sl, " << (f % 4) << "usize)\n";
    }
    src << "    i32.trunc(acc & 0x7Fi64)\n}\n";

    const auto srcPath = guard.path() / "a64_multi_mib.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src.str()));

    const auto objPath = guard.path() / "a64_multi_mib.o";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, "aarch64-linux-elf", objPath, true));
    std::string objBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(objPath, "aarch64-linux-elf", true, objBytes));
    std::string objDisasm;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, "aarch64-linux-elf obj", objDisasm));
    if (!objDisasm.empty()) {
        const std::string_view earlyWin =
            NativeAarch64LirDetail::extractFunctionDisasm(objDisasm, "early_with_alloc_and_sig");
        ASSERT_FALSE(earlyWin.empty());
        EXPECT_NE(earlyWin.find("add\tx10, x10, w11, sxtw"), std::string_view::npos) << earlyWin;
        EXPECT_NE(objDisasm.find("add\tx11, x11, w12, sxtw"), std::string_view::npos);
    }

    for (const std::string_view target : {"aarch64-linux-elf", "aarch64-freebsd-elf"}) {
        const auto binPath = guard.path() / ("a64_multi_mib_" + std::string(target));
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, binPath, false));
        std::string binBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(binPath, target, false, binBytes));
        EXPECT_GT(NativeAarch64LirDetail::elfExecTextSize(binBytes), 1572864U) << target;
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(binPath, target, binDis));
    }
}

TEST(NativeAarch64LirTest, OversizedSingleFunctionLongConditionalBranches)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_oversized_fn");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Build a single function larger than 1.1 MiB with an intra-function conditional branch across it.
    std::ostringstream src;
    src << "module a64_oversized_fn\n\n"
        << "pub fn huge_branch_fn(flag: bool, x: i64, y: i64) -> i64 {\n"
        << "    var acc: i64 = x\n"
        << "    if flag {\n";
    constexpr int kSteps = 22000;
    for (int s = 0; s < kSteps; ++s) {
        const uint64_t k1 = 0x1122334455667781ULL + static_cast<uint64_t>(s) * 0x0101010101ULL;
        const uint64_t k2 = 0x0F1E2D3C4B5A6973ULL + static_cast<uint64_t>(s) * 0x020305070BULL;
        src << "        acc = (acc + (y ^ " << (k1 & 0x7FFFFFFFFFFFFFFFULL) << "i64)) ^ (x +% "
            << (k2 & 0x7FFFFFFFFFFFFFFFULL) << "i64)\n";
    }
    src << "    } else {\n"
        << "        acc = acc +% y +% 7i64\n"
        << "    }\n"
        << "    acc\n"
        << "}\n\n"
        << "pub fn main() -> i32 {\n"
        << "    let a = huge_branch_fn(true, 11i64, 29i64)\n"
        << "    let b = huge_branch_fn(false, 11i64, 29i64)\n"
        << "    i32.trunc((a ^ b) & 0x7Fi64)\n"
        << "}\n";

    const auto srcPath = guard.path() / "a64_oversized_fn.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src.str()));

    const auto objPath = guard.path() / "a64_oversized_fn.o";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, "aarch64-linux-elf", objPath, true));
    std::string objBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(objPath, "aarch64-linux-elf", true, objBytes));
    std::string objDisasm;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, "aarch64-linux-elf obj", objDisasm));
    if (!objDisasm.empty()) {
        const std::string_view fnWin = NativeAarch64LirDetail::extractFunctionDisasm(objDisasm, "huge_branch_fn");
        ASSERT_FALSE(fnWin.empty());
        // Long conditional branches emit an inverted short skip (+8) followed by an unconditional B.
        auto parseHex = [](std::string_view s, uint64_t& out) -> bool {
            if (s.empty()) {
                return false;
            }
            uint64_t v = 0U;
            for (const char c : s) {
                uint64_t d = 0U;
                if (c >= '0' && c <= '9') {
                    d = static_cast<uint64_t>(c - '0');
                } else if (c >= 'a' && c <= 'f') {
                    d = 10U + static_cast<uint64_t>(c - 'a');
                } else if (c >= 'A' && c <= 'F') {
                    d = 10U + static_cast<uint64_t>(c - 'A');
                } else {
                    return false;
                }
                v = (v << 4U) | d;
            }
            out = v;
            return true;
        };
        bool foundSkipPair = false;
        bool prevWasSkip8 = false;
        uint64_t prevSkipAddr = 0U;
        size_t pos = 0U;
        while (pos < fnWin.size()) {
            const size_t nl = fnWin.find('\n', pos);
            const std::string_view line =
                (nl == std::string_view::npos) ? fnWin.substr(pos) : fnWin.substr(pos, nl - pos);
            pos = (nl == std::string_view::npos) ? fnWin.size() : nl + 1U;
            const size_t colon = line.find(':');
            if (colon == std::string_view::npos) {
                prevWasSkip8 = false;
                continue;
            }
            size_t aStart = 0U;
            while (aStart < colon && (line[aStart] == ' ' || line[aStart] == '\t')) {
                ++aStart;
            }
            uint64_t addr = 0U;
            if (!parseHex(line.substr(aStart, colon - aStart), addr)) {
                prevWasSkip8 = false;
                continue;
            }
            if (prevWasSkip8 && addr == prevSkipAddr + 4U && line.find("\tb\t") != std::string_view::npos) {
                foundSkipPair = true;
                break;
            }
            prevWasSkip8 = false;
            const bool isCond = line.find("\tb.") != std::string_view::npos
                || line.find("\tcbz\t") != std::string_view::npos || line.find("\tcbnz\t") != std::string_view::npos;
            if (!isCond) {
                continue;
            }
            const size_t ox = line.find("0x", colon);
            if (ox == std::string_view::npos) {
                continue;
            }
            size_t endHex = ox + 2U;
            while (endHex < line.size()
                   && ((line[endHex] >= '0' && line[endHex] <= '9') || (line[endHex] >= 'a' && line[endHex] <= 'f')
                       || (line[endHex] >= 'A' && line[endHex] <= 'F'))) {
                ++endHex;
            }
            uint64_t targetAddr = 0U;
            if (parseHex(line.substr(ox + 2U, endHex - (ox + 2U)), targetAddr) && targetAddr == addr + 8U) {
                prevWasSkip8 = true;
                prevSkipAddr = addr;
            }
        }
        EXPECT_TRUE(foundSkipPair);
    }

    const auto binPath = guard.path() / "a64_oversized_fn";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, "aarch64-linux-elf", binPath, false));
    std::string binBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(binPath, "aarch64-linux-elf", false, binBytes));
    EXPECT_GT(NativeAarch64LirDetail::elfExecTextSize(binBytes), 1153433U);
    std::string binDis;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(binPath, "aarch64-linux-elf", binDis));
}

TEST(NativeAarch64LirTest, TinyAarch64ElfSizeHasZeroVeneerOverhead)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_tiny_elf");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "tiny.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, "module tiny\npub fn main() -> i32 { 0 }\n"));

    const auto binPath = guard.path() / "tiny_a64";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, "aarch64-linux-elf", binPath, false));
    std::string binBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(binPath, "aarch64-linux-elf", false, binBytes));
    EXPECT_LE(binBytes.size(), 164U);
    std::string binDis;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(binPath, "aarch64-linux-elf", binDis));
}

TEST(NativeAarch64LirTest, LirAarch64NeonShiftsRotatesAndShuffleDecodeAudit)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_simd_shift_shuf");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "a64_shift_shuf.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module a64_shift_shuf

pub fn neon_shifts_const(a: u32x4, b: i16x8, c: u8x16) -> u32 {
    let s1 = vec.shl(a, 7u32)
    let s2 = vec.shr(b, 3u32)
    let s3 = vec.rotl(s1, 12u32)
    let s4 = vec.rotr(c, 5u32)
    s3[0] +% u32.trunc(s2[0]) +% u32.from(s4[0])
}

pub fn neon_shifts_runtime(a: u32x4, b: i32x4, n: u32) -> u32 {
    let s1 = vec.shl(a, n)
    let s2 = vec.shr(b, n)
    let s3 = vec.rotl(s1, n)
    let s4 = vec.rotr(s3, n)
    s4[0] +% u32.trunc(s2[0])
}

pub fn neon_shuffle_16_32(t16: u8x16, i16: u8x16, t32: vec[u8, 32], i32v: vec[u8, 32], w: vec[u32, 8], n: u32) -> u32 {
    let r16 = vec.shuffle(t16, i16)
    let r32 = vec.shuffle(t32, i32v)
    let rw = vec.rotl(vec.shl(w, 5u32), n)
    u32.from(r16[0]) +% u32.from(r32[31]) +% rw[7]
}

pub fn neon_sub128_rotates(s8: vec[u8, 4], s16: vec[u16, 4], n: u32) -> u32 {
    let r8c = vec.rotl(s8, 3u32)
    let r8r = vec.rotr(r8c, n)
    let r16c = vec.rotl(s16, 4u32)
    let r16r = vec.rotr(r16c, n)
    u32.from(r8r[1]) +% u32.from(r16r[0])
}

pub fn main() -> i32 {
    let a = u32x4.splat(0x1234_5678u32)
    let b = i16x8.splat(-100i16)
    let c = u8x16.splat(0xA5u8)
    let d = i32x4.splat(-1024i32)
    let t32 = vec.[u8, 32].splat(7u8)
    let i32v = vec.[u8, 32].splat(19u8)
    let w = vec.[u32, 8].splat(9u32)
    let s8 = vec.[u8, 4].new(0x01u8, 0x81u8, 0xA5u8, 0xF0u8)
    let s16 = vec.[u16, 4].new(0x8001u16, 0x1234u16, 0x0001u16, 0xABCDu16)
    let r = neon_shifts_const(a, b, c) +% neon_shifts_runtime(a, d, 11u32) +% neon_shuffle_16_32(c, c, t32, i32v, w, 7u32) +% neon_sub128_rotates(s8, s16, 3u32)
    i32.trunc(r)
}
)stria"));

    const auto binPath = guard.path() / "a64_shift_shuf";
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, "aarch64-linux-elf", binPath, false));
    std::string binBytes;
    ASSERT_NO_FATAL_FAILURE(
        NativeAarch64LirDetail::verifyAarch64Container(binPath, "aarch64-linux-elf", false, binBytes));
    std::string binDis;
    ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(binPath, "aarch64-linux-elf", binDis));
    if (!binDis.empty()) {
        EXPECT_NE(binDis.find("\tshl\t"), std::string::npos);
        EXPECT_NE(binDis.find("\tushr\t"), std::string::npos);
        EXPECT_NE(binDis.find("\tsshr\t"), std::string::npos);
        EXPECT_NE(binDis.find("\tsli\t"), std::string::npos);
        EXPECT_NE(binDis.find("\tushl\t"), std::string::npos);
        EXPECT_NE(binDis.find("\tsshl\t"), std::string::npos);
        EXPECT_NE(binDis.find("\ttbl\t"), std::string::npos);
    }
}

TEST(NativeAarch64LirTest, LargeCfgMatch200AndConstEnumArray184AcrossAarch64Targets)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_a64_large_cfg_enum");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    std::string src = "module a64_large_cfg_enum\n\n";
    src += "@flat\npub enum IconId {\n";
    for (int i = 0; i < 184; ++i) {
        src += "    Icon" + std::to_string(i) + ",\n";
    }
    src += "}\n\n";
    src += "const ALL_ICONS: [IconId; 184] = [\n";
    for (int i = 0; i < 184; ++i) {
        src += "    IconId.Icon" + std::to_string(i) + ",\n";
    }
    src += "]\n\n";
    src += "pub fn match_200_usize(idx: usize) -> u32 {\n";
    src += "    match idx {\n";
    for (int i = 0; i < 200; ++i) {
        src += "        " + std::to_string(i) + "usize => " + std::to_string(i * 3 + 1) + "u32,\n";
    }
    src += "        _ => 777u32,\n";
    src += "    }\n}\n\n";
    src += "pub fn icon_num(id: IconId) -> i32 {\n";
    src += "    match id {\n";
    for (int i = 0; i < 184; ++i) {
        src += "        .Icon" + std::to_string(i) + " => " + std::to_string(i) + ",\n";
    }
    src += "    }\n}\n\n";
    src += "pub fn get_icon(idx: usize) -> IconId {\n    ALL_ICONS[idx]\n}\n\n";
    src += R"stria(pub fn main() -> i32 {
    var ok = true
    if match_200_usize(0usize) != 1u32 { ok = false }
    if match_200_usize(100usize) != 301u32 { ok = false }
    if match_200_usize(199usize) != 598u32 { ok = false }
    if match_200_usize(250usize) != 777u32 { ok = false }
    if icon_num(ALL_ICONS[0usize]) != 0 { ok = false }
    if icon_num(ALL_ICONS[92usize]) != 92 { ok = false }
    if icon_num(ALL_ICONS[183usize]) != 183 { ok = false }
    var sum: i32 = 0
    for i in 0usize..184usize {
        sum = sum + icon_num(get_icon(i))
    }
    if sum != 16836 { ok = false }
    io.println(sum)
    if ok { 0 } else { 1 }
}
)stria";

    const auto srcPath = guard.path() / "a64_large_cfg_enum.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    const std::array<std::string_view, 3> targets = {"aarch64-linux-elf", "aarch64-freebsd-elf", "aarch64-macos-macho"};
    for (const std::string_view target : targets) {
        const std::string stem = std::string("a64_cfg_enum_") + std::string(target);
        const auto objPath = guard.path() / (stem + ".o");
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, objPath, true));
        std::string objBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(objPath, target, true, objBytes));
        std::string objDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(objPath, target, objDis));
        if (!objDis.empty()) {
            EXPECT_NE(objDis.find("\tadrp\t"), std::string::npos);
        }

        const auto binPath = guard.path() / stem;
        ASSERT_NO_FATAL_FAILURE(
            NativeAarch64LirDetail::compileAarch64(selfHost->native, srcPath, target, binPath, false));
        std::string binBytes;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyAarch64Container(binPath, target, false, binBytes));
        std::string binDis;
        ASSERT_NO_FATAL_FAILURE(NativeAarch64LirDetail::verifyDisasmClean(binPath, target, binDis));

        if (target == "aarch64-linux-elf") {
            ASSERT_NO_FATAL_FAILURE(
                NativeAarch64LirDetail::verifyGuardedQemuParity(srcPath, binPath, guard.path(), stem));
        }
    }
}

#endif // defined(__linux__) && defined(__x86_64__)
