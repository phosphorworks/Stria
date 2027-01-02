// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
#include "SelfHostTestHelpers.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <ios>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>
#endif

namespace NativeLirBackendDetail {

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::runCommandWithEnv;

std::string stdDirString()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

void assertNativeAndCParity(const std::filesystem::path& nativeCompiler, const std::filesystem::path& workDir,
                            std::string_view stem, std::string_view src)
{
    const auto srcPath = workDir / (std::string(stem) + ".stria");
    const auto nativeBin = workDir / (std::string(stem) + "_native");
    const auto cBin = workDir / (std::string(stem) + "_c11");
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    const ProcResult nativeBuild =
        runCommandWithEnv({nativeCompiler.string(), "build-native", srcPath.string(), "-o", nativeBin.string()},
                          {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(nativeBuild.exitCode, 0) << "native build stderr:\n" << nativeBuild.stderrText;

    const ProcResult cBuild = runCommandWithEnv({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(cBuild.exitCode, 0) << "c11 build stderr:\n" << cBuild.stderrText;

    const ProcResult nativeRun = runCommand({nativeBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << "c11 run failed:\n" << cRun.stderrText;
    ASSERT_EQ(nativeRun.exitCode, cRun.exitCode) << "native stderr:\n" << nativeRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << "unexpected c11 stderr:\n" << cRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << "unexpected native stderr:\n" << nativeRun.stderrText;
    EXPECT_FALSE(cRun.stdoutText.empty()) << "expected non-empty stdout for " << stem;
    EXPECT_EQ(nativeRun.stdoutText, cRun.stdoutText);
}

std::string disassembleNativeBinary(const std::filesystem::path& binPath)
{
    const std::string objdumpBin = StriaTest::findGnuObjdump();
    if (objdumpBin.empty()) {
        return {};
    }
    const ProcResult disRes = runCommand({objdumpBin, "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                                          "--adjust-vma=0x400000", binPath.string()});
    if (disRes.exitCode != 0) {
        return {};
    }
    return disRes.stdoutText;
}

std::string_view extractWindowBetweenSentinels(std::string_view disasm, std::string_view startMarker,
                                               std::string_view endMarker);

void assertNativeTrap(const std::filesystem::path& nativeCompiler, const std::filesystem::path& workDir,
                      std::string_view stem, std::string_view src, std::string_view expectedStderrSubstr,
                      bool requireCallInMainWindow = false)
{
    const auto srcPath = workDir / (std::string(stem) + ".stria");
    const auto nativeBin = workDir / (std::string(stem) + "_native");
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    const ProcResult nativeBuild =
        runCommandWithEnv({nativeCompiler.string(), "build-native", srcPath.string(), "-o", nativeBin.string()},
                          {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(nativeBuild.exitCode, 0) << "native build stderr:\n" << nativeBuild.stderrText;

    if (requireCallInMainWindow && StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(nativeBin);
        ASSERT_FALSE(dis.empty());
        const std::string_view mainWin = extractWindowBetweenSentinels(dis, "0x61616161", "0x62626262");
        ASSERT_FALSE(mainWin.empty()) << "missing main sentinel window for " << stem;
        EXPECT_NE(mainWin.find("\tcall "), std::string_view::npos)
            << "expected non-inlined call to LIR trap helper for " << stem << ":\n"
            << mainWin;
    }

    const ProcResult nativeRun = runCommand({nativeBin.string()});
    EXPECT_NE(nativeRun.exitCode, 0) << "expected runtime trap for " << stem;
    EXPECT_NE(nativeRun.stderrText.find(expectedStderrSubstr), std::string::npos)
        << "expected '" << expectedStderrSubstr << "' in stderr:\n"
        << nativeRun.stderrText;
}

std::string_view extractWindowBetweenSentinels(std::string_view disasm, std::string_view startMarker,
                                               std::string_view endMarker)
{
    const size_t startPos = disasm.find(startMarker);
    if (startPos == std::string_view::npos) {
        return {};
    }
    const size_t endPos = disasm.find(endMarker, startPos + startMarker.size());
    if (endPos == std::string_view::npos) {
        return {};
    }
    return disasm.substr(startPos, endPos - startPos);
}

void expectLirMem2RegConstFold(std::string_view fnWin, std::string_view fnName)
{
    // LIR Mem2Reg and constant folding collapse `var p = 0x1020_3040u32; p ^ 0x0102_0304u32` into 0x11223344.
    // The AST emitter keeps 0x10203040 in a stack slot, so this assertion fails on AST fallback.
    EXPECT_NE(fnWin.find("0x11223344"), std::string_view::npos)
        << "expected folded constant 0x11223344 in " << fnName << " (proving LIR lowering):\n"
        << fnWin;
    EXPECT_EQ(fnWin.find("0x10203040"), std::string_view::npos)
        << "unexpected unfolded 0x10203040 in " << fnName << " (indicates AST fallback):\n"
        << fnWin;
}

uint32_t countSubstringLines(std::string_view text, std::string_view needle)
{
    uint32_t count = 0U;
    size_t pos = 0U;
    while (pos < text.size()) {
        const size_t nl = text.find('\n', pos);
        const std::string_view line = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        if (line.find(needle) != std::string_view::npos) {
            ++count;
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1U;
    }
    return count;
}

TEST(NativeLirBackendTest, IntegerArithmeticAndNarrowTypesParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_int_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_int_parity

type TagId = distinct u16

enum Color {
    Red,
    Green,
    Blue,
}

fn narrow_ops(a: i8, b: u8, c: i16, d: u16) -> i64 {
    var acc: i64 = 0i64
    if i32.from(c) == 0x5151 {
        return 0i64
    }
    for _k in 0u32..1u32 {
        let x1 = a +% 10i8
        let x2 = a +| 120i8
        let x3 = a -| 120i8
        let y1 = b -% 5u8
        let y2 = b +| 250u8
        let y3 = b -| 250u8
        let z1 = c *% 3i16
        let z2 = c +| 32000i16
        let z3 = d -| 65000u16
        let s1 = (i32.from(x1) << 33) ^ (i32.from(z1) >> 2)
        let s2 = (u32.from(y1) << 35u32) | (u32.from(z3) >> 1u32)
        acc = acc +% i64.from(x2) +% i64.from(x3) +% i64.from(y2) +% i64.from(y3) +% i64.from(z2) +% i64.from(s1) +% i64.from(s2)
    }
    if i32.from(d) == 0x5252 {
        return 1i64
    }
    acc
}

fn div_and_magic_u32(n: u32, m: i64) -> u64 {
    if n == 0x5353_5353u32 {
        return 0u64
    }
    let q3 = n / 3u32
    let r3 = n % 3u32
    let q7 = n / 7u32
    let r7 = n % 7u32
    let q10 = n / 10u32
    let r10 = n % 10u32
    let q100 = n / 100u32
    let r100 = n % 100u32
    let q65537 = n / 65537u32
    let r65537 = n % 65537u32
    let q16 = n / 16u32
    let r16 = n % 16u32
    let sq = m / -7i64
    let sr = m % -7i64
    let d0 = div_or(m, 0i64, 99i64)
    let r0 = rem_or(m, 0i64, -17i64)
    let d1 = div_or(n, 0u32, 42u32)
    let r1 = rem_or(n, 0u32, 13u32)
    let bops = u64.from(u32.clz(n)) +% u64.from(u32.ctz(n)) +% u64.from(u32.popcnt(n)) +% u64.from(u32.reverse_bits(n))
    let min32: i32 = -2147483648
    let min64: i64 = -9223372036854775808i64
    let mins = u64.trunc(min32 >> 1) ^ u64.trunc(min64 >> 2)
    let u_sum = u64.from(q3 +% r3 +% q7 +% r7 +% q10 +% r10 +% q100 +% r100 +% q65537 +% r65537 +% q16 +% r16 +% d1 +% r1)
    if n == 0x5454_5454u32 {
        return 1u64
    }
    u_sum +% u64.trunc(sq +% sr +% d0 +% r0) +% bops +% mins
}

fn tag_and_enum(t: TagId, c: Color) -> u64 {
    let base = u64.from(TagId.raw(t))
    let add = match c {
        Color.Red => 11u64,
        Color.Green => 29u64,
        Color.Blue => 47u64,
    }
    (base *% 3u64) +% add
}

fn main() -> i32 {
    let a = narrow_ops(-42i8, 200u8, -12000i16, 50000u16)
    let a2 = narrow_ops(100i8, 12u8, 25000i16, 300u16)
    let b = div_and_magic_u32(4294967291u32, -1234567890123i64)
    let c = div_and_magic_u32(0u32, 987654321i64)
    let d = div_and_magic_u32(131075u32, -42i64)
    let e = tag_and_enum(TagId.new(77u16), Color.Green)
    io.println(a)
    io.println(a2)
    io.println(b)
    io.println(c)
    io.println(d)
    io.println(e)
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_int", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_int_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view narrowWin = extractWindowBetweenSentinels(dis, "0x5151", "0x5252");
        ASSERT_FALSE(narrowWin.empty()) << "missing standalone narrow_ops window";
        const std::string_view divWin = extractWindowBetweenSentinels(dis, "0x53535353", "0x54545454");
        ASSERT_FALSE(divWin.empty()) << "missing standalone div_and_magic_u32 window";
        EXPECT_NE(divWin.find("imul"), std::string_view::npos) << divWin;
    }
}

TEST(NativeLirBackendTest, FloatArithmeticCastsAndBitcastsParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_flt_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_flt_parity

fn float_kernel(a: f32, b: f32, c: f64, d: f64) -> u64 {
    if bitcast.[u32](a) == 0x5555_5555u32 {
        return 0u64
    }
    let s32 = f32.sqrt((a * a) + (b * b))
    let fma32 = f32.fma(a, b, -s32)
    let abs32 = gpu.abs(fma32)
    let mn32 = f32.min(-0.0f32, 0.0f32)
    let mx32 = f32.max(-0.0f32, 0.0f32)
    let nan32 = 0.0f32 / 0.0f32
    let mn_nan = f32.min(nan32, 3.5f32)
    let mx_nan = f32.max(3.5f32, nan32)
    let cmp0 = if nan32 == nan32 { 1u64 } else { 0u64 }
    let cmp1 = if nan32 != nan32 { 2u64 } else { 0u64 }
    let cmp2 = if a < b { 4u64 } else { 0u64 }
    let cmp3 = if c >= d { 8u64 } else { 0u64 }
    let cmp_bits = cmp0 | cmp1 | cmp2 | cmp3
    let prod64 = c * d
    let abs64 = if prod64 < 0.0 { -prod64 } else { prod64 }
    let s64 = f64.sqrt(abs64)
    let fma64 = f64.fma(c, d, s64)
    let sat32 = f32.to_i32_sat(1.0e20f32) +% f32.to_i32_sat(-1.0e20f32) +% f32.to_i32_sat(nan32)
    let sat64 = f64.to_i64_sat(1.0e30) +% f64.to_i64_sat(-1.0e30) +% f64.to_i64_sat(f64.from(nan32))
    let big_u64: u64 = 0x9000_0000_0000_0100u64
    let f_from_u64 = f64.from(big_u64)
    let u64_back = u64.trunc(f_from_u64)
    let f32_from_u64 = f32.from(big_u64)
    let u64_from_f32 = u64.trunc(f32_from_u64)
    let b0 = u64.from(bitcast.[u32](abs32))
    let b1 = u64.from(bitcast.[u32](mn32))
    let b2 = u64.from(bitcast.[u32](mx32))
    let b3 = u64.from(bitcast.[u32](mn_nan)) ^ u64.from(bitcast.[u32](mx_nan))
    let b4 = bitcast.[u64](fma64)
    let b5 = u64.from(bitcast.[u32](f32.trunc(fma64)))
    if bitcast.[u32](b) == 0x5656_5656u32 {
        return 1u64
    }
    b0 +% (b1 << 1) +% (b2 << 2) +% b3 +% b4 +% b5 +% cmp_bits +% u64.trunc(sat32) +% u64.trunc(sat64) +% u64_back +% u64_from_f32
}

fn main() -> i32 {
    let r1 = float_kernel(-3.25f32, 4.5f32, -12.75, 5.125)
    let r2 = float_kernel(1.5f32, -2.25f32, 0.5, -0.25)
    io.println(r1)
    io.println(r2)
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_flt", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_flt_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x55555555", "0x56565656");
        ASSERT_FALSE(fnWin.empty()) << "missing standalone float_kernel window";
        EXPECT_NE(fnWin.find("sqrtss"), std::string_view::npos) << fnWin;
        EXPECT_NE(fnWin.find("sqrtsd"), std::string_view::npos) << fnWin;
    }
}

TEST(NativeLirBackendTest, ControlFlowLoopsSwitchAndMem2RegParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_cf_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_cf_parity

fn control_flow_kernel(n: i32) -> i64 {
    if n == 0x5757_5757 {
        return 0i64
    }
    var acc: i64 = 1i64
    var alt: i64 = 7i64
    for i in 0..n {
        if (i % 5) == 0 {
            acc = acc +% i64.from(i * 2)
            continue
        }
        let step = match i % 4 {
            0 => i64.from(i) +% 11i64,
            1 => {
                alt = alt ^ i64.from(i)
                alt +% 3i64
            }
            2 => if (i & 8) != 0 { i64.from(i) *% 5i64 } else { i64.from(i) -% 9i64 },
            _ => i64.from(i) +% 1i64,
        }
        acc = acc +% step
        if i > 40 {
            break
        }
    }
    for j in 1i32..=12i32 {
        acc = acc +% i64.from(j * j)
    }
    var outer_i: i32 = 0
    loop @outer {
        if outer_i >= 10 {
            break @outer
        }
        outer_i = outer_i + 1
        var inner_j: i32 = 0
        loop {
            inner_j = inner_j + 1
            if inner_j == 3 {
                continue
            }
            acc = acc +% i64.from((outer_i * 10) + inner_j)
            if (outer_i == 6) and (inner_j == 4) {
                break @outer
            }
            if inner_j >= 5 {
                break
            }
        }
    }
    if n == 0x5858_5858 {
        return 1i64
    }
    acc ^ (alt << 3)
}

fn main() -> i32 {
    io.println(control_flow_kernel(60))
    io.println(control_flow_kernel(15))
    io.println(control_flow_kernel(0))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_cf", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_cf_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x57575757", "0x58585858");
        ASSERT_FALSE(fnWin.empty()) << "missing standalone control_flow_kernel window";
    }
}

TEST(NativeLirBackendTest, SlicesInoutMutFixedArraysAndButterflyDisasm)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_slice_bfly");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_slice_bfly

struct Plan {
    n: usize,
    tw_cos: Vec[f32],
    tw_sin: Vec[f32],
}

fn butterfly_kernel(in plan: Plan, spec: view [f32], inout buf: view mut [f32]) -> f32 {
    if plan.n == 0x5151_5151usize {
        return 0.0f32
    }
    let twc = Vec.as_slice(plan.tw_cos)
    let tws = Vec.as_slice(plan.tw_sin)
    let half = plan.n / 2usize
    var local_lut: [f32; 8] = [0.5f32, -0.25f32, 0.125f32, 0.75f32, -0.5f32, 0.25f32, -0.125f32, 1.0f32]
    for i in 0usize..half {
        let u = i * 2usize
        let v = (i + half) * 2usize
        let ur = buf[u]
        let ui = buf[u + 1usize]
        let vr = buf[v]
        let vi = buf[v + 1usize]
        let c = twc[i]
        let s = tws[i]
        let dr = ur - vr
        let di = ui - vi
        buf[u] = ur + vr + spec[u]
        buf[u + 1usize] = ui + vi + spec[u + 1usize]
        buf[v] = (dr * c) - (di * s)
        buf[v + 1usize] = (dr * s) + (di * c)
        local_lut[i & 7usize] = local_lut[i & 7usize] + (dr * 0.0625f32)
    }
    var sum: f32 = 0.0f32
    for k in 0usize..8usize {
        sum = sum + local_lut[k]
    }
    if plan.n == 0x5252_5252usize {
        return 1.0f32
    }
    sum + buf[0usize] + buf[1usize]
}

fn main() -> i32 needs Alloc {
    let n: usize = 32usize
    var tw_cos = Vec.[f32].with_capacity(16usize)
    var tw_sin = Vec.[f32].with_capacity(16usize)
    for i in 0usize..16usize {
        Vec.push(inout tw_cos, 0.875f32 - (f32.from(i) * 0.025f32))
        Vec.push(inout tw_sin, 0.125f32 + (f32.from(i) * 0.015f32))
    }
    let plan = Plan.{ n: n, tw_cos: move tw_cos, tw_sin: move tw_sin }
    var spec = Vec.[f32].with_capacity(64usize)
    var buf = Vec.[f32].with_capacity(64usize)
    for i in 0usize..64usize {
        Vec.push(inout spec, f32.from(i) * 0.03125f32)
        Vec.push(inout buf, (f32.from(i) * 0.25f32) - 4.0f32)
    }
    var bview = Vec.as_mut_slice(inout buf)
    let r1 = butterfly_kernel(plan, Vec.as_slice(spec), inout bview)
    let r2 = butterfly_kernel(plan, Vec.as_slice(spec), inout bview)
    var checksum: u64 = u64.from(bitcast.[u32](r1)) ^ (u64.from(bitcast.[u32](r2)) << 1)
    for i in 0usize..64usize {
        checksum = (checksum *% 1315423911u64) ^ u64.from(bitcast.[u32](buf[i]))
    }
    io.println(checksum)
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_bfly", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const auto binPath = guard.path() / "lir_bfly_native";
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", binPath.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;

        const std::string_view fnDis = extractWindowBetweenSentinels(disRes.stdoutText, "0x51515151", "0x52525252");
        ASSERT_FALSE(fnDis.empty()) << "missing butterfly_kernel sentinel window in binary disassembly";

        // Verify SIB displacement folding ([base + idx*4 + 0x4]) for u+1 / v+1 accesses.
        const bool hasSibDisp4 = (fnDis.find("*4+0x4]") != std::string_view::npos);
        EXPECT_TRUE(hasSibDisp4) << "expected SIB *4+0x4 displacement folding in butterfly_kernel:\n" << fnDis;

        // Plain-slice preheader versioning emits a fast loop with coalesced buf bounds checks
        // plus a cold slow fallback loop, keeping total jae branches below naive 17.
        const uint32_t jaeCount = countSubstringLines(fnDis, "\tjae ");
        EXPECT_LE(jaeCount, 14U) << "expected dominating BCE and slice versioning to cut bounds checks:\n" << fnDis;
        const size_t slowJa = fnDis.find("\tja ");
        ASSERT_NE(slowJa, std::string_view::npos) << "expected preheader slice-versioning guard:\n" << fnDis;
        const std::string_view fastWin = fnDis.substr(slowJa, std::min<size_t>(2200U, fnDis.size() - slowJa));
        const uint32_t fastJae = countSubstringLines(fastWin, "\tjae ");
        EXPECT_LE(fastJae, 6U) << "expected fast versioned loop to have <= 6 jae checks:\n" << fastWin;
    }
}

TEST(NativeLirBackendTest, HighRegisterPressureSpillsAndRematParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_pressure");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_pressure

fn helper_mix(a: u64, b: f64) -> u64 {
    if a == 0xFFFF_FFFF_FFFF_FFFFu64 {
        return helper_mix(a - 1u64, b)
    }
    var out = a
    let trips = (a & 1u64) + 1u64
    for _k in 0u64..trips {
        out = (out *% 6364136223846793005u64) ^ bitcast.[u64](b)
    }
    out
}

fn high_pressure_gp_and_xmm(iters: u64, seed: u64) -> u64 {
    if iters == 0x5959_5959u64 {
        return 0u64
    }
    // 16 simultaneously live GP locals across a loop with a call and rematerializable constants.
    var g0 = seed +% 1u64
    var g1 = seed +% 3u64
    var g2 = seed +% 5u64
    var g3 = seed +% 7u64
    var g4 = seed +% 11u64
    var g5 = seed +% 13u64
    var g6 = seed +% 17u64
    var g7 = seed +% 19u64
    var g8 = seed +% 23u64
    var g9 = seed +% 29u64
    var g10 = seed +% 31u64
    var g11 = seed +% 37u64
    var g12 = seed +% 41u64
    var g13 = seed +% 43u64
    var g14 = seed +% 47u64
    var g15 = seed +% 53u64

    // 18 simultaneously live XMM locals across the same loop.
    var f0: f64 = 1.125
    var f1: f64 = 2.25
    var f2: f64 = 3.375
    var f3: f64 = 4.5
    var f4: f64 = 5.625
    var f5: f64 = 6.75
    var f6: f64 = 7.875
    var f7: f64 = 8.125
    var f8: f64 = 9.25
    var f9: f64 = 10.375
    var f10: f64 = 11.5
    var f11: f64 = 12.625
    var f12: f64 = 13.75
    var f13: f64 = 14.875
    var f14: f64 = 15.125
    var f15: f64 = 16.25
    var f16: f64 = 17.375
    var f17: f64 = 18.5

    let k0: u64 = 0x9E37_79B9_7F4A_7C15u64
    let k1: u64 = 0xBF58_476D_1CE4_E5B9u64
    let kf: f64 = 0.015625

    for i in 0u64..iters {
        let tmp_g = g0
        g0 = g1 +% k0
        g1 = g2 ^ g3
        g2 = g3 +% g4
        g3 = g4 ^ g5
        g4 = g5 +% g6
        g5 = g6 ^ g7
        g6 = g7 +% g8
        g7 = g8 ^ g9
        g8 = g9 +% g10
        g9 = g10 ^ g11
        g10 = g11 +% g12
        g11 = g12 ^ g13
        g12 = g13 +% g14
        g13 = g14 ^ g15
        g14 = g15 +% k1
        g15 = tmp_g ^ i

        let tmp_f = f0
        f0 = f1 + kf
        f1 = f2 - kf
        f2 = f3 + kf
        f3 = f4 - kf
        f4 = f5 + kf
        f5 = f6 - kf
        f6 = f7 + kf
        f7 = f8 - kf
        f8 = f9 + kf
        f9 = f10 - kf
        f10 = f11 + kf
        f11 = f12 - kf
        f12 = f13 + kf
        f13 = f14 - kf
        f14 = f15 + kf
        f15 = f16 - kf
        f16 = f17 + kf
        f17 = tmp_f + (kf * 0.5)

        if (i & 7u64) == 3u64 {
            g0 = helper_mix(g0 ^ g8, f0 + f9 + f17)
        }
    }

    let gsum = g0 +% g1 +% g2 +% g3 +% g4 +% g5 +% g6 +% g7 +% g8 +% g9 +% g10 +% g11 +% g12 +% g13 +% g14 +% g15
    let fsum = f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + f8 + f9 + f10 + f11 + f12 + f13 + f14 + f15 + f16 + f17
    if seed == 0x5A5A_5A5Au64 {
        return 1u64
    }
    gsum ^ bitcast.[u64](fsum)
}

fn main() -> i32 {
    io.println(high_pressure_gp_and_xmm(40u64, 1234567u64))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_pressure", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_pressure_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x59595959", "0x5a5a5a5a");
        ASSERT_FALSE(fnWin.empty()) << "missing high_pressure_gp_and_xmm sentinel window";
        EXPECT_NE(fnWin.find("\tcall "), std::string_view::npos)
            << "expected high_pressure_gp_and_xmm to emit a call to non-inlinable helper_mix:\n"
            << fnWin;
    }
}

TEST(NativeLirBackendTest, AstEmitterInteropAndMultiReturnAbiParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_interop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_interop

struct GpPair {
    lo: i64,
    hi: u64,
}

struct XmmPair {
    re: f64,
    im: f64,
}

// LIR-eligible non-inlinable function returning RET_ABI_GP2 struct.
fn make_gp_pair(x: i64, y: u64) -> GpPair {
    var lo = x
    var hi = y
    for _k in 0u32..1u32 {
        lo = lo *% 3i64
        hi = hi +% 17u64
    }
    GpPair.{ lo: lo, hi: hi }
}

// LIR-eligible non-inlinable function returning RET_ABI_XMM2 struct.
fn make_xmm_pair(a: f64, b: f64) -> XmmPair {
    var re = 0.0
    var im = 0.0
    for _k in 0u32..1u32 {
        re = (a * a) - (b * b)
        im = 2.0 * a * b
    }
    XmmPair.{ re: re, im: im }
}

// LIR-eligible non-inlinable function returning RET_ABI_GP2 tuple.
fn make_gp_tuple(a: i32, b: i32) -> (i32, i32) {
    var p0 = a
    var p1 = b
    for _k in 0u32..1u32 {
        p0 = a +% b
        p1 = a -% b
    }
    (p0, p1)
}

// LIR-eligible non-inlinable function returning RET_ABI_XMM2 tuple.
fn make_xmm_tuple(a: f32, b: f32) -> (f32, f32) {
    var p0 = a
    var p1 = b
    for _k in 0u32..1u32 {
        p0 = a + b
        p1 = a - b
    }
    (p0, p1)
}

// AST-emitted function (uses a capturing closure) called by a LIR-eligible function.
fn ast_emitted_helper(v: i64) -> i64 needs Alloc {
    var acc: i64 = v
    defer {
        acc = acc +% 1i64
    }
    let bump: fn(i64) -> i64 = |d: i64| -> i64 { d +% v }
    let s = String.fmt("v={}", bump(1i64))
    acc +% i64.trunc(String.len(s))
}

// LIR-eligible function calling both LIR multi-return functions and AST-emitted helper.
fn lir_caller(x: i64, a: f64, b: f64) -> u64 needs Alloc {
    if x == 0x5B5B_5B5Bi64 {
        return 0u64
    }
    let gp = make_gp_pair(x, u64.trunc(x) +% 5u64)
    let xp = make_xmm_pair(a, b)
    let gt = make_gp_tuple(i32.trunc(gp.lo), 19)
    let xt = make_xmm_tuple(f32.trunc(xp.re), f32.trunc(xp.im))
    let from_ast = ast_emitted_helper(gp.lo +% i64.from(gt.0))
    if x == 0x5C5C_5C5Ci64 {
        return 1u64
    }
    u64.trunc(from_ast) ^ gp.hi ^ bitcast.[u64](xp.re + xp.im) ^ u64.from(bitcast.[u32](xt.0 + xt.1)) ^ u64.trunc(gt.1)
}

fn main() -> i32 needs Alloc {
    // AST-emitted main calls LIR multi-return functions and lir_caller directly.
    let gp = make_gp_pair(11i64, 22u64)
    let xp = make_xmm_pair(1.5, -0.75)
    let res = lir_caller(42i64, 2.25, -1.5)
    io.println(gp.lo)
    io.println(gp.hi)
    io.println(bitcast.[u64](xp.re) ^ bitcast.[u64](xp.im))
    io.println(res)
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_interop", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_interop_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x5b5b5b5b", "0x5c5c5c5c");
        ASSERT_FALSE(fnWin.empty()) << "missing lir_caller sentinel window";
        EXPECT_GE(countSubstringLines(fnWin, "\tcall "), 5U)
            << "expected lir_caller to emit calls to all 4 LIR multi-return callees and ast_emitted_helper:\n"
            << fnWin;
    }
}

TEST(NativeLirBackendTest, RuntimeSafetyTrapsParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_traps");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    assertNativeTrap(selfHost->native, guard.path(), "trap_add_ovf",
                     R"(module trap_add_ovf
fn add_ovf(a: i32, b: i32, tag: u32) -> i32 {
    var out: i32 = 0
    for _k in 0u32..1u32 {
        out = (a + b) +% bitcast.[i32](tag)
    }
    out
}
fn main() -> i32 {
    let r = add_ovf(2147483647, 1, 0x6161_6161u32)
    r ^ bitcast.[i32](0x6262_6262u32)
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_sub_ovf",
                     R"(module trap_sub_ovf
fn sub_ovf(a: i32, b: i32, tag: u32) -> i32 {
    var out: i32 = 0
    for _k in 0u32..1u32 {
        out = (a - b) +% bitcast.[i32](tag)
    }
    out
}
fn main() -> i32 {
    let r = sub_ovf(-2147483648, 1, 0x6161_6161u32)
    r ^ bitcast.[i32](0x6262_6262u32)
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_mul_ovf",
                     R"(module trap_mul_ovf
fn mul_ovf(a: i64, b: i64, tag: u32) -> i64 {
    var out: i64 = 0i64
    for _k in 0u32..1u32 {
        out = (a * b) +% i64.from(tag)
    }
    out
}
fn main() -> i32 {
    let r = mul_ovf(4000000000000i64, 4000000000000i64, 0x6161_6161u32)
    i32.trunc(r) ^ bitcast.[i32](0x6262_6262u32)
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_uadd_ovf",
                     R"(module trap_uadd_ovf
fn uadd_ovf(a: u32, b: u32, tag: u32) -> u32 {
    var out: u32 = 0u32
    for _k in 0u32..1u32 {
        out = (a + b) +% tag
    }
    out
}
fn main() -> i32 {
    let r = uadd_ovf(4294967295u32, 1u32, 0x6161_6161u32)
    bitcast.[i32](r ^ 0x6262_6262u32)
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_div_min",
                     R"(module trap_div_min
fn div_min(a: i64, b: i64, tag: u32) -> i64 {
    var out: i64 = 0i64
    for _k in 0u32..1u32 {
        out = (a / b) +% i64.from(tag)
    }
    out
}
fn main() -> i32 {
    let r = div_min(-9223372036854775808i64, -1i64, 0x6161_6161u32)
    i32.trunc(r) ^ bitcast.[i32](0x6262_6262u32)
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_div_zero",
                     R"(module trap_div_zero
fn div_zero(a: i64, b: i64, tag: u32) -> i64 {
    var out: i64 = 0i64
    for _k in 0u32..1u32 {
        out = (a / b) +% i64.from(tag)
    }
    out
}
fn main() -> i32 {
    let r = div_zero(42i64, 0i64, 0x6161_6161u32)
    i32.trunc(r) ^ bitcast.[i32](0x6262_6262u32)
}
)",
                     "division by zero", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_rem_zero",
                     R"(module trap_rem_zero
fn rem_zero(a: u32, b: u32, tag: u32) -> u32 {
    var out: u32 = 0u32
    for _k in 0u32..1u32 {
        out = (a % b) +% tag
    }
    out
}
fn main() -> i32 {
    let r = rem_zero(42u32, 0u32, 0x6161_6161u32)
    bitcast.[i32](r ^ 0x6262_6262u32)
}
)",
                     "division by zero", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_oob_read",
                     R"(module trap_oob_read
fn read_at(s: view [i32], idx: usize, tag: u32) -> i32 {
    var out: i32 = 0
    for _k in 0u32..1u32 {
        out = s[idx] +% bitcast.[i32](tag)
    }
    out
}
fn main() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 10)
    Vec.push(inout v, 20)
    let r = read_at(Vec.as_slice(v), 2usize, 0x6161_6161u32)
    r ^ bitcast.[i32](0x6262_6262u32)
}
)",
                     "bounds", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_oob_write",
                     R"(module trap_oob_write
fn write_at(inout s: view mut [i32], idx: usize, val: i32, tag: u32) -> i32 {
    for _k in 0u32..1u32 {
        s[idx] = val +% bitcast.[i32](tag)
    }
    s[0usize]
}
fn main() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 10)
    var sl = Vec.as_mut_slice(inout v)
    let r = write_at(inout sl, 1usize, 99, 0x6161_6161u32)
    r ^ bitcast.[i32](0x6262_6262u32)
}
)",
                     "bounds", true);

    // Non-dominating BCE fact inside a conditional branch must not strip overflow traps on earlier adds.
    assertNativeTrap(selfHost->native, guard.path(), "trap_bce_nondom_ovf",
                     R"(module trap_bce_nondom_ovf
fn check_nondom(arr: view [i32], i: usize, cond: bool, tag: u32) -> i32 {
    var out: i32 = bitcast.[i32](tag)
    for _k in 0u32..1u32 {
        let j = i + 2usize
        if cond {
            out = arr[i + 4usize] +% arr[j]
        }
    }
    out
}
fn main() -> i32 needs Alloc {
    var v = Vec.[i32].with_capacity(8usize)
    for k in 0i32..8i32 { Vec.push(inout v, k) }
    let r = check_nondom(Vec.as_slice(v), 0xFFFF_FFFF_FFFF_FFFFusize, false, 0x6161_6161u32)
    r ^ bitcast.[i32](0x6262_6262u32)
}
)",
                     "overflow", true);
}

TEST(NativeLirBackendTest, SoundnessRegressionsParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_regressions");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_regressions

struct OwnedBuf {
    data: Vec[u64],
    tag: u64,
}

// By-value Vec and needs_drop struct parameters must stay on the dropping path.
fn consume_vec(v: Vec[u64]) -> u64 {
    var sum: u64 = 0u64
    let sl = Vec.as_slice(v)
    for i in 0usize..Slice.len(sl) {
        sum = sum +% sl[i]
    }
    sum
}

fn consume_owned_struct(b: OwnedBuf) -> u64 {
    let sl = Vec.as_slice(b.data)
    var sum: u64 = b.tag
    for i in 0usize..Slice.len(sl) {
        sum = sum +% sl[i]
    }
    sum
}

// Borrowed Vec parameter lowers through LIR without owning a drop.
fn sum_borrowed_vec(in v: Vec[u64]) -> u64 {
    let sl = Vec.as_slice(v)
    var sum: u64 = 0u64
    for i in 0usize..Slice.len(sl) {
        sum = sum +% sl[i]
    }
    sum
}

// Mutable fixed-size array reassigned inside branches and a loop.
fn fixed_array_branch_reassign(c: bool, iters: usize) -> i32 {
    var a: [i32; 2] = [1, 2]
    if c {
        a = [10, 20]
    } else {
        a[0usize] = 99
    }
    var acc: i32 = a[0usize] +% a[1usize]
    for i in 0usize..iters {
        if (i & 1usize) == 0usize {
            a = [i32.trunc(i) +% 3, i32.trunc(i) +% 7]
        } else {
            a[1usize] = a[1usize] +% 5
        }
        acc = acc +% a[0usize] +% a[1usize]
    }
    acc
}

// Nested-loop LICM where inner loop has a conditional entry and an outer-dependent invariant.
fn nested_licm_kernel(n: u64, k: u64, gate: bool) -> u64 {
    var acc: u64 = 0u64
    for oi in 0u64..n {
        if gate or ((oi & 1u64) == 0u64) {
            for ij in 0u64..n {
                let outer_inv = (oi *% 17u64) +% k
                let pure_inv = (k *% 3u64) +% 11u64
                acc = acc +% outer_inv +% pure_inv +% ij
            }
        }
    }
    acc
}

// 64-bit usize and isize match must preserve upper 32 bits.
fn match_usize_64(x: usize) -> i64 {
    var out: i64 = 0i64
    for _k in 0u32..1u32 {
        out = match x {
            0x1_0000_0001usize => 11i64,
            1usize => 22i64,
            _ => 33i64,
        }
    }
    out
}

fn match_isize_64(y: isize) -> i64 {
    var out: i64 = 0i64
    for _k in 0u32..1u32 {
        out = match y {
            0x8000_0000isize => 44i64,
            -2147483648isize => 55i64,
            _ => 66i64,
        }
    }
    out
}

fn main() -> i32 needs Alloc {
    var drop_sum: u64 = 0u64
    for r in 0usize..16usize {
        var v1 = Vec.[u64].with_capacity(64usize)
        var v2 = Vec.[u64].with_capacity(64usize)
        for j in 0usize..64usize {
            Vec.push(inout v1, u64.from(r + j))
            Vec.push(inout v2, u64.from((r * 2usize) + j))
        }
        drop_sum = drop_sum +% sum_borrowed_vec(v1)
        drop_sum = drop_sum +% consume_vec(move v1)
        drop_sum = drop_sum +% consume_owned_struct(OwnedBuf.{ data: move v2, tag: u64.from(r) })
    }
    io.println(drop_sum)
    io.println(fixed_array_branch_reassign(true, 6usize))
    io.println(fixed_array_branch_reassign(false, 6usize))
    io.println(nested_licm_kernel(12u64, 5u64, false))
    io.println(nested_licm_kernel(12u64, 5u64, true))
    io.println(match_usize_64(0x1_0000_0001usize))
    io.println(match_usize_64(1usize))
    io.println(match_usize_64(2usize))
    io.println(match_isize_64(0x8000_0000isize))
    io.println(match_isize_64(-2147483648isize))
    io.println(match_isize_64(0isize))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_regressions", kSrc);
}

TEST(NativeLirBackendTest, InoutFlatStructSroaAndInlineDisasm)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_struct_sroa");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_struct_sroa

const WEIGHTS: [u8; 8] = [0u8, 9u8, 18u8, 27u8, 37u8, 46u8, 55u8, 64u8]

@flat
struct BitCursor {
    lo: u64,
    hi: u64,
    pos: u32,
}

@flat
struct BigConfig {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
}

fn cursor_from_pair(a: u64, b: u64) -> BitCursor {
    BitCursor.{ lo: a, hi: b, pos: 0u32 }
}

fn cursor_read(inout c: BitCursor, bits: u32) -> u32 {
    let p = c.pos
    c.pos = p +% bits
    let mask = (1u64 << u64.from(bits)) -% 1u64
    let raw = if p < 64u32 {
        c.lo >> u64.from(p)
    } else {
        c.hi >> u64.from(p -% 64u32)
    }
    u32.trunc(raw & mask)
}

fn run_cursor_loop(a: u64, b: u64, rounds: usize) -> u64 {
    if a == 0x6161_6161u64 {
        return 0u64
    }
    var c = cursor_from_pair(a, b)
    var acc: u64 = 0u64
    for i in 0usize..rounds {
        let v0 = cursor_read(inout c, 5u32)
        let v1 = cursor_read(inout c, 7u32)
        let w = u64.from(WEIGHTS[usize.from(v0 & 7u32)])
        acc = (acc *% 31u64) +% u64.from(v0) +% (u64.from(v1) *% w) +% u64.from(i)
    }
    if b == 0x6262_6262u64 {
        return 1u64
    }
    acc +% u64.from(c.pos)
}

fn sum_big_config(in cfg: BigConfig, inout out: [u32; 4]) -> u64 {
    out[0usize] = u32.trunc(cfg.a)
    out[1usize] = u32.trunc(cfg.b)
    out[2usize] = u32.trunc(cfg.c)
    out[3usize] = u32.trunc(cfg.d)
    cfg.a +% cfg.b +% cfg.c +% cfg.d
}

fn main() -> i32 {
    io.println(run_cursor_loop(0x1234_5678_9ABC_DEF0u64, 0xFEDC_BA98_7654_3210u64, 8usize))
    io.println(run_cursor_loop(0xAAAA_5555_FFFF_0001u64, 0x1111_2222_3333_4444u64, 10usize))
    let cfg = BigConfig.{ a: 101u64, b: 202u64, c: 303u64, d: 404u64 }
    var arr: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    let total = sum_big_config(in cfg, inout arr)
    io.println(total)
    io.println(arr[0usize] +% arr[1usize] +% arr[2usize] +% arr[3usize])
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_struct_sroa", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_struct_sroa_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x61616161", "0x62626262");
        ASSERT_FALSE(fnWin.empty()) << "missing run_cursor_loop window";
        EXPECT_EQ(fnWin.find("\tcall "), std::string_view::npos)
            << "expected LIR inlining of cursor_from_pair and cursor_read:\n"
            << fnWin;
        EXPECT_EQ(fnWin.find("[rbp-"), std::string_view::npos)
            << "expected local BitCursor SROA to eliminate all stack accesses in run_cursor_loop:\n"
            << fnWin;
    }
}

TEST(NativeLirBackendTest, InoutVecPushIndexingStringAndSliceSubParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_vec_str");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_vec_str

@flat
struct Point3 {
    x: i32,
    y: i32,
    z: i32,
}

fn fill_and_mutate_vec(inout out: Vec[u32], count: usize) -> u64 needs Alloc {
    if count == 0x6363_6363usize {
        return 0u64
    }
    for i in 0usize..count {
        Vec.push(inout out, u32.trunc((i *% 7usize) +% 3usize))
    }
    let n = Vec.len(out)
    for i in 0usize..n {
        out[i] = out[i] +% u32.trunc(i)
    }
    let s = Vec.as_slice(out)
    let sub = Slice.sub(s, 4usize, n - 4usize)
    var acc: u64 = 0u64
    for i in 0usize..Slice.len(sub) {
        acc = (acc *% 17u64) +% u64.from(sub[i])
    }
    if count == 0x6464_6464usize {
        return 1u64
    }
    acc +% u64.from(Vec.len(out))
}

fn hash_string_and_points(in s: String, pts: view [Point3]) -> u64 {
    let bytes = String.as_str(s)
    var acc: u64 = u64.from(String.len(s))
    for i in 0usize..Slice.len(bytes) {
        acc = (acc *% 33u64) +% u64.from(bytes[i])
    }
    for i in 0usize..Slice.len(pts) {
        let p = pts[i]
        acc = acc +% u64.trunc(i64.from(p.x) *% 3i64 +% i64.from(p.y) *% 5i64 +% i64.from(p.z))
    }
    acc
}

fn main() -> i32 needs Alloc {
    var v = Vec.[u32].with_capacity(4usize)
    io.println(fill_and_mutate_vec(inout v, 40usize))
    let s = String.from_str("phosphor-lir-string")
    var pts: [Point3; 3] = [
        Point3.{ x: 1, y: -2, z: 3 },
        Point3.{ x: 10, y: 20, z: -30 },
        Point3.{ x: -7, y: 11, z: 13 },
    ]
    io.println(hash_string_and_points(in s, Slice.as_view(pts)))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_vec_str", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_vec_str_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x63636363", "0x64646464");
        ASSERT_FALSE(fnWin.empty()) << "missing fill_and_mutate_vec window";
        EXPECT_NE(fnWin.find("DWORD PTR ["), std::string_view::npos) << fnWin;
    }

    // Verify Vec out-of-bounds read, Vec out-of-bounds write, and Slice.sub out-of-range trap identically to C11.
    constexpr std::string_view kVecOobReadSrc = R"(module lir_vec_oob_read
fn bad_vec_idx(inout v: Vec[u32], idx: usize) -> u32 {
    if idx == 0x7777usize { return bad_vec_idx(inout v, 0usize) }
    v[idx]
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u32].with_capacity(4usize)
    Vec.push(inout v, 1u32)
    Vec.push(inout v, 2u32)
    let _ = bad_vec_idx(inout v, 5usize)
    0
}
)";
    constexpr std::string_view kVecOobWriteSrc = R"(module lir_vec_oob_write
fn bad_vec_write(inout v: Vec[u32], idx: usize, val: u32) -> u32 {
    if idx == 0x7777usize { return bad_vec_write(inout v, 0usize, val) }
    v[idx] = val
    v[0usize]
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u32].with_capacity(4usize)
    Vec.push(inout v, 1u32)
    Vec.push(inout v, 2u32)
    let _ = bad_vec_write(inout v, 5usize, 99u32)
    0
}
)";
    constexpr std::string_view kSubRangeSrc = R"(module lir_sub_range
fn bad_sub(s: view [u8], a: usize, b: usize) -> usize {
    if a == 0x7777usize { return bad_sub(s, 0usize, 0usize) }
    Slice.len(Slice.sub(s, a, b))
}
fn main() -> i32 {
    var buf: [u8; 4] = [1u8, 2u8, 3u8, 4u8]
    let _ = bad_sub(Slice.as_view(buf), 3usize, 1usize)
    0
}
)";
    struct TrapSpec
    {
        const char* name;
        std::string_view src;
        const char* errNeedle;
    };
    const TrapSpec traps[] = {
        {"vec_oob_read", kVecOobReadSrc, "bounds"},
        {"vec_oob_write", kVecOobWriteSrc, "bounds"},
        {"sub_range", kSubRangeSrc, "range"},
    };
    for (const auto& t : traps) {
        const auto sp = guard.path() / (std::string(t.name) + ".stria");
        const auto nb = guard.path() / (std::string(t.name) + "_nat");
        const auto cb = guard.path() / (std::string(t.name) + "_c11");
        EXPECT_TRUE(StriaTest::writeTextFile(sp, t.src)) << t.name;
        const ProcResult br =
            runCommandWithEnv({selfHost->native.string(), "build-native", sp.string(), "-o", nb.string()},
                              {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(br.exitCode, 0) << t.name << ": " << br.stderrText;
        if (br.exitCode != 0) {
            continue;
        }
        const ProcResult cbr = runCommandWithEnv({STRIA_BIN_PATH, "build", sp.string(), "-o", cb.string()},
                                                 {{"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(cbr.exitCode, 0) << t.name << ": " << cbr.stderrText;
        if (cbr.exitCode != 0) {
            continue;
        }
        const ProcResult nr = runCommand({nb.string()});
        const ProcResult cr = runCommand({cb.string()});
        EXPECT_NE(nr.exitCode, 0) << t.name;
        EXPECT_NE(cr.exitCode, 0) << t.name;
        EXPECT_NE(nr.stderrText.find(t.errNeedle), std::string::npos) << t.name << ": " << nr.stderrText;
        EXPECT_NE(cr.stderrText.find(t.errNeedle), std::string::npos) << t.name << ": " << cr.stderrText;
    }
}

TEST(NativeLirBackendTest, OptionTaggedEnumTryFailAndCrossAbiParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_opt_err");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_opt_err

enum ErrCode {
    Neg,
    Zero,
    TooBig,
}

enum TokenVal {
    Empty,
    Int(i64),
    Flt(f64),
    Pair(u32, u32),
}

@flat
struct Pair16 {
    lo: u64,
    hi: u64,
}

@flat
struct Vec2F64 {
    x: f64,
    y: f64,
}

@flat
struct Triple24 {
    a: u64,
    b: u64,
    c: u64,
}

// LIR RET_ABI_GP2 callee (dead self-recursion preserves out-of-line call ABI).
fn lir_make_pair(a: u64, b: u64) -> Pair16 {
    if a == 0x7777_7777u64 {
        return lir_make_pair(a -% 1u64, b)
    }
    Pair16.{ lo: a +% 3u64, hi: b *% 5u64 }
}

// LIR RET_ABI_XMM2 callee (dead self-recursion preserves out-of-line call ABI).
fn lir_make_vec2(x: f64, y: f64) -> Vec2F64 {
    if x == -9999.0 {
        return lir_make_vec2(1.0, y)
    }
    Vec2F64.{ x: x + 2.5, y: y * 1.5 }
}

// AST-emitted RET_ABI_GP2 callee (capturing closure keeps callee on emit_native).
fn ast_make_pair(a: u64, b: u64) -> Pair16 needs Alloc {
    let bias: u64 = 11u64
    let f: fn(u64) -> u64 = |v: u64| -> u64 { v +% bias }
    Pair16.{ lo: f(a), hi: b +% 1u64 }
}

// AST-emitted RET_ABI_XMM2 callee (capturing closure keeps callee on emit_native).
fn ast_make_vec2(x: f64, y: f64) -> Vec2F64 needs Alloc {
    let delta: f64 = 2.0
    let f: fn(f64) -> f64 = |v: f64| -> f64 { v + delta }
    Vec2F64.{ x: f(x), y: y - 0.5 }
}

fn find_first_gt(xs: view [u64], thresh: u64) -> Option[u64] {
    for i in 0usize..Slice.len(xs) {
        if xs[i] > thresh {
            return Option.[u64].Some(xs[i])
        }
    }
    Option.[u64].None
}

fn eval_token(t: TokenVal) -> i64 {
    match t {
        TokenVal.Empty => 1i64,
        TokenVal.Int(v) => v *% 3i64,
        TokenVal.Flt(f) => i64.trunc(f * 10.0),
        TokenVal.Pair(x, y) => i64.from(x) +% (i64.from(y) *% 7i64),
    }
}

// LIR fallible RET_ABI_RES_GP callee (dead self-recursion keeps out-of-line ABI active).
fn lir_checked_u32(x: i64) -> u32 fails ErrCode {
    if x == 0x7777_7777i64 {
        return lir_checked_u32(x - 1i64)?
    }
    if x < 0i64 { fail ErrCode.Neg }
    if x > 1000i64 { fail ErrCode.TooBig }
    u32.trunc(x) *% 2u32
}

// LIR fallible RET_ABI_RES_XMM callee.
fn lir_safe_div(a: f64, b: f64) -> f64 fails ErrCode {
    if b == -9999.0 {
        return lir_safe_div(a, 1.0)?
    }
    if b == 0.0 { fail ErrCode.Zero }
    a / b
}

// LIR fallible sret callee (returns 24B struct).
fn lir_make_triple(x: i64, y: i64) -> Triple24 fails ErrCode {
    if x == 0x7777_7777i64 {
        return lir_make_triple(1i64, y)?
    }
    let u = lir_checked_u32(x)?
    let v = lir_checked_u32(y)?
    Triple24.{ a: u64.from(u), b: u64.from(v), c: u64.from(u +% v) }
}

// AST-emitted fallible RET_ABI_RES_GP callee (capturing closure keeps callee on emit_native).
fn ast_checked_gp(x: i64) -> u64 needs Alloc fails ErrCode {
    let add: u64 = 7u64
    let f: fn(u64) -> u64 = |v: u64| -> u64 { v +% add }
    if x < 0i64 { fail ErrCode.Neg }
    f(u64.trunc(x))
}

// AST-emitted fallible RET_ABI_RES_XMM callee (capturing closure keeps callee on emit_native).
fn ast_checked_xmm(a: f64, b: f64) -> f64 needs Alloc fails ErrCode {
    let one: f64 = 1.0
    let f: fn(f64) -> f64 = |v: f64| -> f64 { v + one }
    if b == 0.0 { fail ErrCode.Zero }
    f(a / b)
}

// LIR caller invoking both LIR and AST callees across GP2, XMM2, RES_GP, RES_XMM, and fallible sret ABIs.
fn lir_try_chain(x: i64, y: i64, d: f64) -> u64 needs Alloc fails ErrCode {
    if x == 0x6565_6565i64 {
        return 0u64
    }
    let t = lir_make_triple(x, y)?
    let p1 = lir_make_pair(t.a, t.b)
    let p2 = ast_make_pair(p1.lo, p1.hi)
    let v1 = lir_make_vec2(d, f64.from(t.c))
    let v2 = ast_make_vec2(v1.x, v1.y)
    let q = lir_safe_div(v2.x + v2.y, d)?
    let ag = ast_checked_gp(x)?
    let ax = ast_checked_xmm(q, d)?
    if x == 0x6666_6666i64 {
        return 1u64
    }
    p2.lo +% p2.hi +% ag +% u64.trunc(ax * 100.0)
}

fn run_case(x: i64, y: i64, d: f64) -> i64 needs Alloc {
    let val = lir_try_chain(x, y, d) catch |e| {
        let code = match e {
            ErrCode.Neg => -1i64,
            ErrCode.Zero => -2i64,
            ErrCode.TooBig => -3i64,
        }
        return code
    }
    i64.trunc(val)
}

fn main() -> i32 needs Alloc {
    var nums: [u64; 4] = [3u64, 12u64, 55u64, 99u64]
    let o1 = find_first_gt(Slice.as_view(nums), 20u64)
    let o2 = find_first_gt(Slice.as_view(nums), 200u64)
    let r1 = match o1 {
        Option.Some(v) => v,
        Option.None => 0u64,
    }
    let r2 = match o2 {
        Option.Some(v) => v,
        Option.None => 999u64,
    }
    let ast_p = lir_make_pair(4u64, 9u64)
    let ast_v = lir_make_vec2(3.0, 4.0)
    io.println(r1)
    io.println(r2)
    io.println(ast_p.lo +% ast_p.hi)
    io.println(i64.trunc((ast_v.x + ast_v.y) * 10.0))
    io.println(eval_token(TokenVal.Empty))
    io.println(eval_token(TokenVal.Int(-14i64)))
    io.println(eval_token(TokenVal.Flt(3.5)))
    io.println(eval_token(TokenVal.Pair(9u32, 4u32)))
    io.println(run_case(10i64, 25i64, 2.0))
    io.println(run_case(-5i64, 25i64, 2.0))
    io.println(run_case(10i64, 25i64, 0.0))
    io.println(run_case(2000i64, 25i64, 2.0))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_opt_err", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_opt_err_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x65656565", "0x66666666");
        ASSERT_FALSE(fnWin.empty()) << "missing lir_try_chain window";
        // Keep all 8 cross-ABI callees out of line inside lir_try_chain.
        EXPECT_GE(countSubstringLines(fnWin, "\tcall "), 8U) << fnWin;
    }
}

TEST(NativeLirBackendTest, SroaZeroInitNestedIndexStoreCopyIsolationAndOrPatternParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_r2_soundness");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_r2_soundness

@flat
struct Pt2 {
    x: i32,
    y: i32,
}

@flat
struct WrapPt {
    inner: Pt2,
}

@flat
struct InnerArr {
    vals: [i32; 3],
}

@flat
struct OuterBox {
    inner: InnerArr,
}

enum Dual {
    A(i64),
    B(i64),
    C,
}

// Entry-block read of a zero-initialized local struct (tests block-0 SROA zero-init ordering).
fn sroa_entry_zero_init(k: i32) -> i32 {
    if k == 0x7777_0001 {
        return sroa_entry_zero_init(0)
    }
    var p = Pt2.{ x: 0, y: 0 }
    let a = p.x + p.y
    p.x = k
    a + p.x + p.y
}

// Nested fixed-array and struct-nested fixed-array index stores must mutate live storage.
fn nested_array_and_struct_stores(v0: i32, v1: i32, v2: i32) -> i32 {
    if v0 == 0x7777_0002 {
        return nested_array_and_struct_stores(0, 0, 0)
    }
    var grid: [[i32; 2]; 2] = [[1, 2], [3, 4]]
    grid[0usize][1usize] = v0
    grid[1usize][0usize] = v1
    var box = OuterBox.{ inner: InnerArr.{ vals: [5, 6, 7] } }
    box.inner.vals[1usize] = v2
    let gsum = grid[0usize][0usize] + (grid[0usize][1usize] * 10) + (grid[1usize][0usize] * 100) + grid[1usize][1usize]
    let bsum = box.inner.vals[0usize] + (box.inner.vals[1usize] * 1000) + box.inner.vals[2usize]
    gsum + bsum
}

// Value-copied local structs, enum payloads, and nested index projections must isolate from later writes.
fn value_copy_isolation(base: i32) -> i32 {
    if base == 0x7777_0003 {
        return value_copy_isolation(0)
    }
    var a = Pt2.{ x: base, y: base + 5 }
    let b = a
    a.x = 99
    let c1 = (b.x * 100) + a.x

    var o = Option.[Pt2].Some(Pt2.{ x: base + 7, y: base + 19 })
    let c2 = match o {
        Option.Some(q) => {
            o = Option.[Pt2].None
            (q.x * 100) + q.y
        }
        Option.None => -1,
    }

    var arr: [WrapPt; 2] = [
        WrapPt.{ inner: Pt2.{ x: base + 21, y: base + 31 } },
        WrapPt.{ inner: Pt2.{ x: 51, y: 61 } },
    ]
    let w = arr[0usize]
    let inner = w.inner
    arr[0usize].inner.x = 88
    let c3 = (inner.x * 100) + arr[0usize].inner.x

    c1 + c2 + c3
}

// Or-patterns binding Option.Some and payloaded enum variants.
fn eval_or_patterns(d: Dual, tag: i32, opt: Option[i64]) -> i64 {
    if tag == 0x7777_0004 {
        return eval_or_patterns(Dual.C, 0, Option.[i64].None)
    }
    let r1 = match d {
        Dual.A(x) | Dual.B(x) => x *% 3i64,
        Dual.C => -1i64,
    }
    let r2 = match (tag, opt) {
        (0, Option.Some(v)) | (1, Option.Some(v)) => v +% 10i64,
        _ => -5i64,
    }
    (r1 *% 100i64) +% r2
}

fn main() -> i32 {
    io.println(sroa_entry_zero_init(13))
    io.println(nested_array_and_struct_stores(42, 99, 77))
    io.println(value_copy_isolation(10))
    io.println(eval_or_patterns(Dual.A(7i64), 0, Option.[i64].Some(25i64)))
    io.println(eval_or_patterns(Dual.B(-4i64), 1, Option.[i64].Some(9i64)))
    io.println(eval_or_patterns(Dual.C, 2, Option.[i64].Some(99i64)))
    io.println(eval_or_patterns(Dual.A(5i64), 0, Option.[i64].None))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_r2_soundness", kSrc);
}

TEST(NativeLirBackendTest, LoopRotationJumpThreadingCatchAndNonLirMathCallersParityAndDisasm)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto td = StriaTest::makeUniqueTempDir("stria_lir_pr3_rot_catch");
    ASSERT_FALSE(td.empty());
    StriaTest::TempDirGuard guard(td);

    constexpr std::string_view kSrc = R"(module lir_rot_catch
import std/io
import std/math

enum LowErr {
    TooSmall,
    TooLarge,
}

enum HighErr {
    BadInput,
    Overflowed,
}

fn scan_lines_rotated(src: Str, limit: usize) -> u64 {
    if limit == 0x61a1_0001usize {
        return scan_lines_rotated(src, 0usize)
    }
    let n = Slice.len(src)
    let lim = if limit <= n { limit } else { n }
    var i: usize = 0usize
    var line: u64 = 1u64
    var col: u64 = 1u64
    loop {
        if i >= lim {
            break
        }
        let b = src[i]
        if b == 0x0Au8 {
            line = line +% 1u64
            col = 1u64
            i = i + 1usize
        } else if b == 0x0Du8 {
            line = line +% 1u64
            col = 1u64
            if ((i + 1usize) < lim) and (src[i + 1usize] == 0x0Au8) {
                i = i + 2usize
            } else {
                i = i + 1usize
            }
        } else {
            if (b & 0xC0u8) != 0x80u8 {
                col = col +% 1u64
            }
            i = i + 1usize
        }
    }
    (line *% 10000u64) +% col +% 0x61a1_0002u64
}

fn sum_rotated_single_latch(src: Str, limit: usize) -> u64 {
    if limit == 0x61a1_0006usize {
        return sum_rotated_single_latch(src, 0usize)
    }
    let n = Slice.len(src)
    let lim = if limit <= n { limit } else { n }
    var acc: u64 = 0u64
    for i in 0usize..lim {
        let b = u64.from(src[i])
        acc = (acc *% 31u64) +% b
    }
    acc +% 0x61a1_0007u64
}

fn low_check(x: i32) -> i32 fails LowErr {
    if x == 0x61a1_0003 {
        return low_check(0)?
    }
    if x < 0 {
        fail LowErr.TooSmall
    }
    if x > 100 {
        fail LowErr.TooLarge
    }
    x * 3
}

fn translate_catch(x: i32) -> i32 fails HighErr {
    if x == 0x61a1_0004 {
        return translate_catch(0)?
    }
    let v = low_check(x) catch |e| {
        match e {
            LowErr.TooSmall => fail HighErr.BadInput,
            LowErr.TooLarge => fail HighErr.Overflowed,
        }
    }
    v + 7
}

fn infallible_catch_driver(x: i32) -> i32 {
    if x == 0x61a1_0005 {
        return infallible_catch_driver(0)
    }
    let a = translate_catch(x) catch |he| {
        match he {
            HighErr.BadInput => -100,
            HighErr.Overflowed => -200,
        }
    }
    let b = low_check(x + 50) catch |_| -9
    a + b
}

fn catch_default_query(x: i32) -> i32 {
    low_check(x) catch |e| {
        match e {
            LowErr.TooSmall => -1,
            LowErr.TooLarge => -2,
        }
    }
}

fn trig_math_kernel(x: f64) -> i64 {
    if x == 123456.75 {
        return trig_math_kernel(0.5)
    }
    let c = math.cos(x)
    let a = math.acos(c * 0.5)
    let r = math.cbrt(a + 1.0)
    i64.trunc(r * 1000000.0)
}

fn main() -> i32 {
    let s = "alpha\nbeta\r\ngamma\rdelta"
    io.println(scan_lines_rotated(s, Slice.len(s)))
    io.println(scan_lines_rotated(s, 7usize))
    io.println(sum_rotated_single_latch(s, Slice.len(s)))
    io.println(sum_rotated_single_latch(s, 0usize))
    io.println(infallible_catch_driver(10))
    io.println(infallible_catch_driver(-3))
    io.println(infallible_catch_driver(60))
    io.println(infallible_catch_driver(120))
    io.println(catch_default_query(-2))
    io.println(trig_math_kernel(0.75))
    io.println(trig_math_kernel(1.25))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_rot_catch", kSrc);

    // Verify bootstrap and self-hosted query ir --json agree identically on OP_CATCH and REG_CATCH.
    {
        const auto srcPath = guard.path() / "lir_rot_catch.stria";
        const ProcResult qBoot =
            runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", srcPath.string(), "catch_default_query", "--json"},
                              {{"STRIA_STD_DIR", stdDirString()}});
        const ProcResult qSelf = runCommandWithEnv(
            {selfHost->native.string(), "query", "ir", srcPath.string(), "catch_default_query", "--json"},
            {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
        ASSERT_EQ(qBoot.exitCode, 0) << qBoot.stderrText;
        ASSERT_EQ(qSelf.exitCode, 0) << qSelf.stderrText;
        EXPECT_EQ(qSelf.stdoutText, qBoot.stdoutText);
        EXPECT_NE(qSelf.stdoutText.find("\"op\":\"Catch\""), std::string::npos) << qSelf.stdoutText;
        EXPECT_NE(qSelf.stdoutText.find("\"kind\":\"Catch\""), std::string::npos) << qSelf.stdoutText;
    }

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_rot_catch_native");
        ASSERT_FALSE(dis.empty());
        const auto pos1 = dis.find("0x61a10006");
        ASSERT_NE(pos1, std::string::npos);
        const auto pos2 = dis.find("0x61a10007", pos1);
        ASSERT_NE(pos2, std::string::npos);
        const std::string_view fnWin = std::string_view(dis).substr(pos1, pos2 - pos1);
        // Parse PC and branch target hex addresses to prove a conditional backward back-edge exists.
        bool hasCondBackward = false;
        size_t lp = 0U;
        while (lp < fnWin.size()) {
            const size_t nl = fnWin.find('\n', lp);
            const std::string_view line = (nl == std::string_view::npos) ? fnWin.substr(lp) : fnWin.substr(lp, nl - lp);
            const size_t colon = line.find(':');
            size_t brPos = line.find("\tjb ");
            if (brPos == std::string_view::npos) {
                brPos = line.find("\tjne ");
            }
            if ((colon != std::string_view::npos) && (brPos != std::string_view::npos)) {
                const size_t hx = line.find("0x", brPos);
                if (hx != std::string_view::npos) {
                    const uint64_t pc = std::strtoull(std::string(line.substr(0U, colon)).c_str(), nullptr, 16);
                    const uint64_t tgt = std::strtoull(std::string(line.substr(hx + 2U)).c_str(), nullptr, 16);
                    if ((pc != 0U) && (tgt != 0U) && (tgt < pc)) {
                        hasCondBackward = true;
                        break;
                    }
                }
            }
            if (nl == std::string_view::npos) {
                break;
            }
            lp = nl + 1U;
        }
        EXPECT_TRUE(hasCondBackward) << "expected bottom-tested conditional backward branch:\n" << fnWin;
    }
}

TEST(NativeLirBackendTest, CheckedU32ImulConstTableUbDirectInitWidenedCopyAndR15Parity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto td = StriaTest::makeUniqueTempDir("stria_lir_pr3_bc7_r15");
    ASSERT_FALSE(td.empty());
    StriaTest::TempDirGuard guard(td);

    constexpr std::string_view kSrc = R"(module lir_bc7_r15
import std/io

const WEIGHTS4: [u32; 4] = [0u32, 21u32, 43u32, 64u32]

@flat
struct Pair2 {
    x: i64,
    y: i64,
}

fn self_ref_direct_init_swap(a: u32, b: u32) -> i64 {
    if a == 0x62a2_0008u32 {
        return self_ref_direct_init_swap(0u32, 0u32)
    }
    var arr: [u32; 4] = [a, b, a +% 10u32, b +% 20u32]
    arr = [arr[1usize], arr[0usize], arr[3usize], arr[2usize]]
    var pts: [Pair2; 2] = [
        Pair2.{ x: i64.from(a), y: i64.from(b) },
        Pair2.{ x: i64.from(b) + 100i64, y: i64.from(a) + 200i64 },
    ]
    pts = [pts[1usize], pts[0usize]]
    i64.from(arr[0usize]) * 1000i64 + i64.from(arr[2usize]) + pts[0usize].x + pts[1usize].y
}

fn overlap_copy16_local(d_off: usize, s_off: usize) -> u32 {
    var buf: [u8; 64] = [
        0u8, 1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8,
        8u8, 9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8,
        16u8, 17u8, 18u8, 19u8, 20u8, 21u8, 22u8, 23u8,
        24u8, 25u8, 26u8, 27u8, 28u8, 29u8, 30u8, 31u8,
        32u8, 33u8, 34u8, 35u8, 36u8, 37u8, 38u8, 39u8,
        40u8, 41u8, 42u8, 43u8, 44u8, 45u8, 46u8, 47u8,
        48u8, 49u8, 50u8, 51u8, 52u8, 53u8, 54u8, 55u8,
        56u8, 57u8, 58u8, 59u8, 60u8, 61u8, 62u8, 63u8,
    ]
    for k in 0usize..16usize {
        buf[d_off + k] = buf[s_off + k]
    }
    var sum: u32 = 0u32
    for i in 0usize..32usize {
        sum = sum +% (u32.from(buf[i]) *% u32.trunc(i + 1usize))
    }
    sum
}

fn overlap_copy16_slice(inout dst: view mut [u8], d_off: usize, s_off: usize) -> u32 {
    for k in 0usize..16usize {
        dst[d_off + k] = dst[s_off + k]
    }
    var sum: u32 = 0u32
    for i in 0usize..32usize {
        sum = sum +% (u32.from(dst[i]) *% u32.trunc(i + 1usize))
    }
    sum
}

fn interp_u32(e0: u32, e1: u32, widx: usize) -> u32 {
    if e0 == 0x62a2_0001u32 {
        return interp_u32(0u32, 0u32, 0usize)
    }
    let w = WEIGHTS4[widx & 3usize]
    let c0 = e0 & 0xFFu32
    let c1 = e1 & 0xFFu32
    (((64u32 - w) * c0) + (w * c1) + 32u32) >> 6u32
}

fn checked_u32_mul_kernel(a: u32, b: u32) -> u32 {
    if a == 0x62a2_0002u32 {
        return checked_u32_mul_kernel(0u32, 0u32)
    }
    a * b
}

fn direct_init_and_copy16(inout dst: view mut [u8], d_off: usize, seed: u32) -> u32 {
    if seed == 0x62a2_0003u32 {
        return u32.trunc(leaf_bump(0u64))
    }
    var zeros: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    var ones: [u32; 6] = [255u32, 255u32, 255u32, 255u32, 255u32, 255u32]
    zeros[1usize] = seed
    ones[2usize] = seed + 1u32

    var blk: [u8; 64] = [
        0u8, 1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8,
        8u8, 9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8,
        16u8, 17u8, 18u8, 19u8, 20u8, 21u8, 22u8, 23u8,
        24u8, 25u8, 26u8, 27u8, 28u8, 29u8, 30u8, 31u8,
        32u8, 33u8, 34u8, 35u8, 36u8, 37u8, 38u8, 39u8,
        40u8, 41u8, 42u8, 43u8, 44u8, 45u8, 46u8, 47u8,
        48u8, 49u8, 50u8, 51u8, 52u8, 53u8, 54u8, 55u8,
        56u8, 57u8, 58u8, 59u8, 60u8, 61u8, 62u8, 63u8,
    ]
    blk[16usize] = u8.trunc(seed & 0xFFu32)
    let s_off: usize = 16usize
    var off = d_off
    for k in 0usize..16usize {
        dst[off + k] = blk[s_off + k]
    }
    zeros[0usize] + zeros[1usize] + ones[0usize] + ones[2usize] + u32.from(dst[off + 15usize]) + 0x62a2_0004u32
}

fn leaf_bump(v: u64) -> u64 {
    if v == 0x62a2_0005u64 {
        return leaf_bump(0u64)
    }
    (v *% 17u64) +% 3u64
}

// High-pressure GP function with calls allocates R15 and must preserve it for Scratch callers.
fn high_gp_with_calls(a: u64, b: u64, c: u64, d: u64) -> u64 {
    if a == 0x62a2_0006u64 {
        return high_gp_with_calls(0u64, 0u64, 0u64, 0u64)
    }
    let x0 = a +% 1u64
    let x1 = b +% 2u64
    let x2 = c +% 3u64
    let x3 = d +% 4u64
    let x4 = x0 ^ x1
    let x5 = x2 ^ x3
    let x6 = x4 +% x5
    let m = leaf_bump(x6)
    let x7 = x0 +% m
    let x8 = x1 +% m
    let x9 = x2 +% m
    let x10 = x3 +% m
    let m2 = leaf_bump(x7 ^ x8 ^ x9 ^ x10)
    x0 +% x1 +% x2 +% x3 +% x4 +% x5 +% x6 +% x7 +% x8 +% x9 +% x10 +% m2
}

fn scratch_leaf_tempvec(seed: u64) -> u64 needs Scratch {
    if seed == 0x62a2_0009u64 {
        return scratch_leaf_tempvec(0u64)
    }
    var tv = TempVec.[u64].new()
    TempVec.push(inout tv, seed)
    TempVec.push(inout tv, seed +% 5u64)
    let sl = TempVec.as_slice(tv)
    sl[0usize] +% sl[1usize]
}

fn scratch_inline_bridge(v: u64) -> u64 needs Scratch {
    scratch_leaf_tempvec(v +% 1u64) +% 2u64
}

// High-GP-pressure LIR function with Scratch must keep R15 untouched across inlined and direct Scratch calls.
fn high_gp_scratch_caller(a: u64, b: u64, c: u64, d: u64) -> u64 needs Scratch {
    if a == 0x62a2_000au64 {
        return high_gp_scratch_caller(0u64, 0u64, 0u64, 0u64)
    }
    let g0 = a +% 1u64
    let g1 = b +% 2u64
    let g2 = c +% 3u64
    let g3 = d +% 4u64
    let g4 = g0 ^ g1
    let g5 = g2 ^ g3
    let g6 = g4 +% g5
    let g7 = g0 +% g6
    let g8 = g1 +% g6
    let g9 = g2 +% g6
    let g10 = g3 +% g6
    let g11 = g7 ^ g8 ^ g9 ^ g10
    let s1 = scratch_inline_bridge(g11)
    let s2 = scratch_leaf_tempvec(s1 ^ g6)
    g0 +% g1 +% g2 +% g3 +% g4 +% g5 +% g6 +% g7 +% g8 +% g9 +% g10 +% g11 +% s1 +% s2
}

fn scratch_caller_preserves_r15(seed: u64) -> u64 needs Scratch {
    var tv = TempVec.[u64].new()
    TempVec.push(inout tv, seed)
    TempVec.push(inout tv, seed +% 10u64)
    let h = high_gp_with_calls(seed, seed +% 1u64, seed +% 2u64, seed +% 3u64)
    let sh = high_gp_scratch_caller(seed, seed +% 2u64, seed +% 4u64, seed +% 6u64)
    TempVec.push(inout tv, h +% sh)
    let sl = TempVec.as_slice(tv)
    sl[0usize] +% sl[1usize] +% sl[2usize]
}

fn main() -> i32 needs Alloc {
    io.println(interp_u32(10u32, 240u32, 0usize))
    io.println(interp_u32(10u32, 240u32, 1usize))
    io.println(interp_u32(10u32, 240u32, 2usize))
    io.println(interp_u32(10u32, 240u32, 3usize))
    io.println(checked_u32_mul_kernel(65535u32, 65535u32))
    io.println(checked_u32_mul_kernel(u32.trunc(0xDEAD_BEEF_0000_0007u64), u32.trunc(0xCAFE_BABE_0000_0009u64)))
    io.println(checked_u32_mul_kernel(0xFFFF_FFFFu32, 1u32))
    io.println(self_ref_direct_init_swap(13u32, 29u32))
    io.println(overlap_copy16_local(4usize, 4usize))
    io.println(overlap_copy16_local(8usize, 4usize))
    var buf = Vec.[u8].with_capacity(64usize)
    for i in 0usize..64usize { Vec.push(inout buf, u8.trunc(i)) }
    var bv = Vec.as_mut_slice(inout buf)
    io.println(overlap_copy16_slice(inout bv, 4usize, 4usize))
    io.println(overlap_copy16_slice(inout bv, 8usize, 4usize))
    io.println(direct_init_and_copy16(inout bv, 4usize, 77u32))
    io.println(u32.from(bv[4usize]) + u32.from(bv[19usize]))
    var arena = BumpArena.new(8192usize)
    var scratch_sum: u64 = 0u64
    with Scratch = inout arena {
        scratch_sum = scratch_caller_preserves_r15(42u64)
    }
    io.println(scratch_sum)
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_bc7_r15", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_bc7_r15_native");
        ASSERT_FALSE(dis.empty());
        const auto pos1 = dis.find("0x62a20003");
        ASSERT_NE(pos1, std::string::npos);
        const auto pos2 = dis.find("0x62a20004", pos1);
        ASSERT_NE(pos2, std::string::npos);
        const std::string_view fnWin = std::string_view(dis).substr(pos1, pos2 - pos1);
        EXPECT_NE(fnWin.find("movdqu"), std::string_view::npos)
            << "expected widened 16-byte movdqu copy in direct_init_and_copy16:\n"
            << fnWin;
    }

    // Verify checked u32 imul overflow trap and widened copy16 fallback OOB trap match C11.
    struct TrapCase
    {
        const char* name;
        const char* src;
        const char* needle;
    };
    const TrapCase traps[] = {
        {
            "u32_mul_ovf",
            "module u32_mul_ovf\n"
            "fn mul_u32(a: u32, b: u32) -> u32 {\n"
            "    if a == 0x62a2_0010u32 { return mul_u32(0u32, 0u32) }\n"
            "    a * b\n"
            "}\n"
            "fn main() -> i32 {\n"
            "    let _ = mul_u32(65536u32, 65536u32)\n"
            "    0\n"
            "}\n",
            "overflow",
        },
        {
            "u32_mul_max_ovf",
            "module u32_mul_max_ovf\n"
            "fn mul_u32(a: u32, b: u32) -> u32 {\n"
            "    if a == 0x62a2_0010u32 { return mul_u32(0u32, 0u32) }\n"
            "    a * b\n"
            "}\n"
            "fn main() -> i32 {\n"
            "    let _ = mul_u32(0xFFFF_FFFFu32, 0xFFFF_FFFFu32)\n"
            "    0\n"
            "}\n",
            "overflow",
        },
        {
            "copy16_oob_dst_short",
            "module copy16_oob_dst_short\n"
            "fn do_copy(inout dst: view mut [u8], d_off: usize) -> usize {\n"
            "    var blk: [u8; 32] = [\n"
            "        0u8,1u8,2u8,3u8,4u8,5u8,6u8,7u8,8u8,9u8,10u8,11u8,12u8,13u8,14u8,15u8,\n"
            "        16u8,17u8,18u8,19u8,20u8,21u8,22u8,23u8,24u8,25u8,26u8,27u8,28u8,29u8,30u8,31u8,\n"
            "    ]\n"
            "    var off = d_off\n"
            "    for k in 0usize..16usize {\n"
            "        dst[off + k] = blk[k]\n"
            "    }\n"
            "    off\n"
            "}\n"
            "fn main() -> i32 needs Alloc {\n"
            "    var v = Vec.[u8].with_capacity(12usize)\n"
            "    for _ in 0usize..12usize { Vec.push(inout v, 0u8) }\n"
            "    var mv = Vec.as_mut_slice(inout v)\n"
            "    let _ = do_copy(inout mv, 4usize)\n"
            "    0\n"
            "}\n",
            "bounds",
        },
        {
            "copy16_oob_dst_off",
            "module copy16_oob_dst_off\n"
            "fn do_copy(inout dst: view mut [u8], d_off: usize) -> usize {\n"
            "    var blk: [u8; 32] = [\n"
            "        0u8,1u8,2u8,3u8,4u8,5u8,6u8,7u8,8u8,9u8,10u8,11u8,12u8,13u8,14u8,15u8,\n"
            "        16u8,17u8,18u8,19u8,20u8,21u8,22u8,23u8,24u8,25u8,26u8,27u8,28u8,29u8,30u8,31u8,\n"
            "    ]\n"
            "    var off = d_off\n"
            "    for k in 0usize..16usize {\n"
            "        dst[off + k] = blk[k]\n"
            "    }\n"
            "    off\n"
            "}\n"
            "fn main() -> i32 needs Alloc {\n"
            "    var v = Vec.[u8].with_capacity(20usize)\n"
            "    for _ in 0usize..20usize { Vec.push(inout v, 0u8) }\n"
            "    var mv = Vec.as_mut_slice(inout v)\n"
            "    let _ = do_copy(inout mv, 8usize)\n"
            "    0\n"
            "}\n",
            "bounds",
        },
        {
            "copy16_ovf_dst_off",
            "module copy16_ovf_dst_off\n"
            "fn do_copy(inout dst: view mut [u8], d_off: usize) -> usize {\n"
            "    var blk: [u8; 32] = [\n"
            "        0u8,1u8,2u8,3u8,4u8,5u8,6u8,7u8,8u8,9u8,10u8,11u8,12u8,13u8,14u8,15u8,\n"
            "        16u8,17u8,18u8,19u8,20u8,21u8,22u8,23u8,24u8,25u8,26u8,27u8,28u8,29u8,30u8,31u8,\n"
            "    ]\n"
            "    var off = d_off\n"
            "    for k in 0usize..16usize {\n"
            "        dst[off + k] = blk[k]\n"
            "    }\n"
            "    off\n"
            "}\n"
            "fn main() -> i32 needs Alloc {\n"
            "    var v = Vec.[u8].with_capacity(32usize)\n"
            "    for _ in 0usize..32usize { Vec.push(inout v, 0u8) }\n"
            "    var mv = Vec.as_mut_slice(inout v)\n"
            "    let _ = do_copy(inout mv, 0xFFFF_FFFF_FFFF_FFF8usize)\n"
            "    0\n"
            "}\n",
            "bounds",
        },
        {
            "copy16_oob_src_off",
            "module copy16_oob_src_off\n"
            "fn do_copy(inout dst: view mut [u8], s_off: usize) -> usize {\n"
            "    var blk: [u8; 32] = [\n"
            "        0u8,1u8,2u8,3u8,4u8,5u8,6u8,7u8,8u8,9u8,10u8,11u8,12u8,13u8,14u8,15u8,\n"
            "        16u8,17u8,18u8,19u8,20u8,21u8,22u8,23u8,24u8,25u8,26u8,27u8,28u8,29u8,30u8,31u8,\n"
            "    ]\n"
            "    for k in 0usize..16usize {\n"
            "        dst[k] = blk[s_off + k]\n"
            "    }\n"
            "    s_off\n"
            "}\n"
            "fn main() -> i32 needs Alloc {\n"
            "    var v = Vec.[u8].with_capacity(32usize)\n"
            "    for _ in 0usize..32usize { Vec.push(inout v, 0u8) }\n"
            "    var mv = Vec.as_mut_slice(inout v)\n"
            "    let _ = do_copy(inout mv, 20usize)\n"
            "    0\n"
            "}\n",
            "bounds",
        },
        {
            "copy16_ovf_src_off",
            "module copy16_ovf_src_off\n"
            "fn do_copy(inout dst: view mut [u8], s_off: usize) -> usize {\n"
            "    var blk: [u8; 32] = [\n"
            "        0u8,1u8,2u8,3u8,4u8,5u8,6u8,7u8,8u8,9u8,10u8,11u8,12u8,13u8,14u8,15u8,\n"
            "        16u8,17u8,18u8,19u8,20u8,21u8,22u8,23u8,24u8,25u8,26u8,27u8,28u8,29u8,30u8,31u8,\n"
            "    ]\n"
            "    for k in 0usize..16usize {\n"
            "        dst[k] = blk[s_off + k]\n"
            "    }\n"
            "    s_off\n"
            "}\n"
            "fn main() -> i32 needs Alloc {\n"
            "    var v = Vec.[u8].with_capacity(32usize)\n"
            "    for _ in 0usize..32usize { Vec.push(inout v, 0u8) }\n"
            "    var mv = Vec.as_mut_slice(inout v)\n"
            "    let _ = do_copy(inout mv, 0xFFFF_FFFF_FFFF_FFF8usize)\n"
            "    0\n"
            "}\n",
            "bounds",
        },
    };
    for (const auto& tc : traps) {
        const auto sp = guard.path() / (std::string(tc.name) + ".stria");
        const auto nBin = guard.path() / (std::string(tc.name) + "_native");
        const auto cBin = guard.path() / (std::string(tc.name) + "_c11");
        if (!StriaTest::writeTextFile(sp, tc.src)) {
            ADD_FAILURE() << "cannot write " << tc.name;
            continue;
        }
        const ProcResult bn =
            runCommandWithEnv({selfHost->native.string(), "build-native", sp.string(), "-o", nBin.string()},
                              {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(bn.exitCode, 0) << tc.name << " native build failed:\n" << bn.stderrText;
        if (bn.exitCode != 0) {
            continue;
        }
        const ProcResult bc = runCommandWithEnv({STRIA_BIN_PATH, "build", sp.string(), "-o", cBin.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(bc.exitCode, 0) << tc.name << " C11 build failed:\n" << bc.stderrText;
        if (bc.exitCode != 0) {
            continue;
        }
        const ProcResult nr = runCommand({nBin.string()});
        const ProcResult cr = runCommand({cBin.string()});
        EXPECT_NE(nr.exitCode, 0) << tc.name << " native expected trap";
        EXPECT_NE(cr.exitCode, 0) << tc.name << " C11 expected trap";
        EXPECT_NE(nr.stderrText.find(tc.needle), std::string::npos) << tc.name << " native stderr: " << nr.stderrText;
        EXPECT_NE(cr.stderrText.find(tc.needle), std::string::npos) << tc.name << " C11 stderr: " << cr.stderrText;
    }
}

TEST(NativeLirBackendTest, LirSoundnessLicmNarrowBceCatchAndCopyGuardsParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto td = StriaTest::makeUniqueTempDir("stria_lir_r2_soundness");
    ASSERT_FALSE(td.empty());
    StriaTest::TempDirGuard guard(td);

    constexpr std::string_view kSrc = R"(module lir_r2_soundness
import std/io

const TBL16: [u64; 16] = [
    11u64, 22u64, 33u64, 44u64, 55u64, 66u64, 77u64, 88u64,
    99u64, 110u64, 121u64, 132u64, 143u64, 154u64, 165u64, 176u64,
]

// Guarded rodata table load inside a loop must never hoist past `if k < 16` or out of a 0-trip loop.
fn guarded_rodata_loop(n: usize, k: usize) -> u64 {
    if n == 0x63a3_0001usize {
        return guarded_rodata_loop(0usize, 0usize)
    }
    var acc: u64 = 1u64
    for i in 0usize..n {
        if k < 16usize {
            acc = acc +% TBL16[15usize - k] +% u64.from(i)
        } else {
            acc = acc +% u64.from(i) +% 3u64
        }
    }
    acc
}

fn peek_in_u32(in x: u32) -> u32 {
    if x == 0x63a3_0002u32 {
        return peek_in_u32(in x)
    }
    x +% 5u32
}

fn fail_gp(v: i32) -> i32 fails u32 {
    if v == 0x63a3_0003 {
        return fail_gp(0)?
    }
    if v < 0 {
        fail 41u32
    }
    v + 2
}

fn fail_f64(v: f64) -> f64 fails u32 {
    if v == 99999.5 {
        return fail_f64(0.0)?
    }
    if v < 0.0 {
        fail 52u32
    }
    v + 1.5
}

fn fail_arr16(flag: bool) -> u64 fails [u8; 16] {
    if flag {
        fail [
            10u8, 11u8, 12u8, 13u8, 14u8, 15u8, 16u8, 17u8,
            18u8, 19u8, 20u8, 21u8, 22u8, 23u8, 24u8, 25u8,
        ]
    }
    777u64
}

fn catch_addr_taken_and_arr(flag: bool) -> i64 {
    let r1 = fail_gp(-3) catch |e| {
        i32.trunc(peek_in_u32(in e))
    }
    let r2 = fail_f64(-2.0) catch |e| {
        f64.from(peek_in_u32(in e))
    }
    let r3 = fail_arr16(flag) catch |earr| {
        u64.from(earr[0usize]) +% u64.from(earr[15usize])
    }
    i64.from(r1) + i64.trunc(r2 * 10.0) + i64.trunc(r3)
}

fn bump_usize(inout x: usize) -> usize {
    if x == 0x63a3_0005usize {
        return bump_usize(inout x)
    }
    x = x + 4usize
    x
}

fn copy16_saved_off_and_snap(inout out: view mut [u8]) -> u32 {
    var src: [u8; 32] = [
        100u8, 101u8, 102u8, 103u8, 104u8, 105u8, 106u8, 107u8,
        108u8, 109u8, 110u8, 111u8, 112u8, 113u8, 114u8, 115u8,
        116u8, 117u8, 118u8, 119u8, 120u8, 121u8, 122u8, 123u8,
        124u8, 125u8, 126u8, 127u8, 128u8, 129u8, 130u8, 131u8,
    ]
    var off: usize = 0usize
    let saved = off
    off = 32usize
    let snap = src
    src[0usize] = 99u8
    for k in 0usize..16usize {
        out[saved + k] = snap[k]
    }
    var aoff: usize = 12usize
    let _ = bump_usize(inout aoff)
    for k in 0usize..16usize {
        out[aoff + k] = src[k]
    }
    u32.from(out[0usize]) * 1000u32 + u32.from(out[16usize]) + u32.from(off)
}

fn main() -> i32 needs Alloc {
    io.println(guarded_rodata_loop(5usize, 100000usize))
    io.println(guarded_rodata_loop(0usize, 100000usize))
    io.println(guarded_rodata_loop(4usize, 3usize))
    io.println(catch_addr_taken_and_arr(true))
    io.println(catch_addr_taken_and_arr(false))
    var buf = Vec.[u8].with_capacity(64usize)
    for _ in 0usize..64usize { Vec.push(inout buf, 0u8) }
    var mv = Vec.as_mut_slice(inout buf)
    io.println(copy16_saved_off_and_snap(inout mv))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_r2_soundness", kSrc);

    // Verify native LIR handles Never-returning fallible callees caught into f64, Str, and [i32; 4].
    {
        constexpr std::string_view kNeverCatchSrc = R"(module lir_never_catch
import std/io

fn always_fail(code: u32) -> Never fails u32 {
    if code == 0x63a3_0004u32 {
        return always_fail(0u32)?
    }
    fail code
}

fn catch_never_f64(code: u32) -> f64 {
    always_fail(code) catch |e| {
        return f64.from(e) + 0.5
    }
}

fn catch_never_str(code: u32) -> Str {
    always_fail(code) catch |_| {
        return "ok_str"
    }
}

fn catch_never_arr4(code: u32) -> [i32; 4] {
    always_fail(code) catch |e| {
        return [i32.trunc(e), 2, 3, 4]
    }
}

fn main() -> i32 {
    let fv: f64 = catch_never_f64(19u32)
    let sv: Str = catch_never_str(19u32)
    let av: [i32; 4] = catch_never_arr4(19u32)
    io.println(i64.trunc(fv * 10.0) + i64.trunc(Slice.len(sv)) + i64.from(av[0usize] + av[3usize]))
    0
}
)";
        const auto sp = guard.path() / "lir_never_catch.stria";
        const auto nb = guard.path() / "lir_never_catch_native";
        ASSERT_TRUE(StriaTest::writeTextFile(sp, kNeverCatchSrc));
        const ProcResult bn =
            runCommandWithEnv({selfHost->native.string(), "build-native", sp.string(), "-o", nb.string()},
                              {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
        ASSERT_EQ(bn.exitCode, 0) << bn.stderrText;
        EXPECT_TRUE(bn.stderrText.empty()) << bn.stderrText;
        const ProcResult nr = runCommand({nb.string()});
        ASSERT_EQ(nr.exitCode, 0) << nr.stderrText;
        EXPECT_TRUE(nr.stderrText.empty()) << nr.stderrText;
        EXPECT_EQ(nr.stdoutText, "224\n");
    }

    // Verify unrelated trapping OP_ADD inside a 16-byte copy loop and narrow u8 + 1 overflow still trap.
    struct SoundTrap
    {
        const char* name;
        const char* src;
        const char* needle;
    };
    const SoundTrap traps[] = {
        {
            "copy16_extra_add_trap",
            "module copy16_extra_add_trap\n"
            "fn copy_with_trap(inout dst: view mut [u8], a: u64, b: u64) -> u64 {\n"
            "    var blk: [u8; 32] = [\n"
            "        0u8,1u8,2u8,3u8,4u8,5u8,6u8,7u8,8u8,9u8,10u8,11u8,12u8,13u8,14u8,15u8,\n"
            "        16u8,17u8,18u8,19u8,20u8,21u8,22u8,23u8,24u8,25u8,26u8,27u8,28u8,29u8,30u8,31u8,\n"
            "    ]\n"
            "    for k in 0usize..16usize {\n"
            "        let _ = a + b\n"
            "        dst[k] = blk[k]\n"
            "    }\n"
            "    0u64\n"
            "}\n"
            "fn main() -> i32 needs Alloc {\n"
            "    var v = Vec.[u8].with_capacity(32usize)\n"
            "    for _ in 0usize..32usize { Vec.push(inout v, 0u8) }\n"
            "    var mv = Vec.as_mut_slice(inout v)\n"
            "    let _ = copy_with_trap(inout mv, 0xFFFF_FFFF_FFFF_FFFFu64, 1u64)\n"
            "    0\n"
            "}\n",
            "overflow",
        },
        {
            "narrow_u8_add_after_index_trap",
            "module narrow_u8_add_trap\n"
            "fn index_then_inc(s: view [u8], x: u8) -> u8 {\n"
            "    if x == 123u8 { return index_then_inc(s, 0u8) }\n"
            "    let _ = s[usize.from(x)]\n"
            "    x + 1u8\n"
            "}\n"
            "fn main() -> i32 needs Alloc {\n"
            "    var v = Vec.[u8].with_capacity(300usize)\n"
            "    for _ in 0usize..300usize { Vec.push(inout v, 7u8) }\n"
            "    let _ = index_then_inc(Vec.as_slice(v), 255u8)\n"
            "    0\n"
            "}\n",
            "overflow",
        },
    };
    for (const auto& tc : traps) {
        const auto sp = guard.path() / (std::string(tc.name) + ".stria");
        const auto nBin = guard.path() / (std::string(tc.name) + "_native");
        const auto cBin = guard.path() / (std::string(tc.name) + "_c11");
        if (!StriaTest::writeTextFile(sp, tc.src)) {
            ADD_FAILURE() << "cannot write " << tc.name;
            continue;
        }
        const ProcResult bn =
            runCommandWithEnv({selfHost->native.string(), "build-native", sp.string(), "-o", nBin.string()},
                              {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(bn.exitCode, 0) << tc.name << " native build failed:\n" << bn.stderrText;
        if (bn.exitCode != 0) {
            continue;
        }
        const ProcResult bc = runCommandWithEnv({STRIA_BIN_PATH, "build", sp.string(), "-o", cBin.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(bc.exitCode, 0) << tc.name << " C11 build failed:\n" << bc.stderrText;
        if (bc.exitCode != 0) {
            continue;
        }
        const ProcResult nr = runCommand({nBin.string()});
        const ProcResult cr = runCommand({cBin.string()});
        EXPECT_NE(nr.exitCode, 0) << tc.name << " native expected trap";
        EXPECT_NE(cr.exitCode, 0) << tc.name << " C11 expected trap";
        EXPECT_NE(nr.stderrText.find(tc.needle), std::string::npos) << tc.name << " native stderr: " << nr.stderrText;
        EXPECT_NE(cr.stderrText.find(tc.needle), std::string::npos) << tc.name << " C11 stderr: " << cr.stderrText;
    }
}

TEST(NativeLirBackendTest, FloatAbsBitcastTailWrappersAndMultiUseConstRetention)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_fabs_tail");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_fabs_tail

import std/io
import std/math

fn leaf_calc(x: f64, y: f64) -> f64 {
    let ax = math.abs(x)
    let ay = math.abs(y)
    let ny = f64.from_bits(f64.to_bits(ay) ^ 0x8000_0000_0000_0000u64)
    let k1 = 1.375
    let k2 = 0.625
    ((ax * k1) + (ay * k2)) - ((ax * k2) + (ny * k1))
}

fn mid_wrap(x: f64, y: f64) -> f64 {
    leaf_calc(x, y)
}

fn outer_wrap(x: f64, y: f64) -> f64 {
    mid_wrap(x, y)
}

fn eval_values(xs: view [f64], ys: view [f64]) -> f64 {
    let n = Slice.len(xs)
    if n == 0x6363_6363usize {
        return 0.0
    }
    var acc = 0.0
    for i in 0usize..n {
        let xf = f32.from(xs[i])
        let af = math.abs_f32(xf)
        let nf = f32.from_bits(f32.to_bits(af) ^ 0x8000_0000u32)
        acc = acc + outer_wrap(xs[i], ys[i]) + f64.from(af) - f64.from(nf)
    }
    if n == 0x6464_6464usize {
        return 1.0
    }
    acc
}

// Verify deep mutual tail recursion (2-cycle and 17-node fail-closed cycle) stays O(1) stack.
fn is_even_tco(n: u64) -> u64 {
    if n == 0u64 { return 1u64 }
    is_odd_tco(n - 1u64)
}

fn is_odd_tco(n: u64) -> u64 {
    if n == 0u64 { return 0u64 }
    is_even_tco(n - 1u64)
}

fn cyc_00(n: u64) -> u64 { if n == 0u64 { return 17u64 } cyc_01(n - 1u64) }
fn cyc_01(n: u64) -> u64 { if n == 0u64 { return 1u64 } cyc_02(n - 1u64) }
fn cyc_02(n: u64) -> u64 { if n == 0u64 { return 2u64 } cyc_03(n - 1u64) }
fn cyc_03(n: u64) -> u64 { if n == 0u64 { return 3u64 } cyc_04(n - 1u64) }
fn cyc_04(n: u64) -> u64 { if n == 0u64 { return 4u64 } cyc_05(n - 1u64) }
fn cyc_05(n: u64) -> u64 { if n == 0u64 { return 5u64 } cyc_06(n - 1u64) }
fn cyc_06(n: u64) -> u64 { if n == 0u64 { return 6u64 } cyc_07(n - 1u64) }
fn cyc_07(n: u64) -> u64 { if n == 0u64 { return 7u64 } cyc_08(n - 1u64) }
fn cyc_08(n: u64) -> u64 { if n == 0u64 { return 8u64 } cyc_09(n - 1u64) }
fn cyc_09(n: u64) -> u64 { if n == 0u64 { return 9u64 } cyc_10(n - 1u64) }
fn cyc_10(n: u64) -> u64 { if n == 0u64 { return 10u64 } cyc_11(n - 1u64) }
fn cyc_11(n: u64) -> u64 { if n == 0u64 { return 11u64 } cyc_12(n - 1u64) }
fn cyc_12(n: u64) -> u64 { if n == 0u64 { return 12u64 } cyc_13(n - 1u64) }
fn cyc_13(n: u64) -> u64 { if n == 0u64 { return 13u64 } cyc_14(n - 1u64) }
fn cyc_14(n: u64) -> u64 { if n == 0u64 { return 14u64 } cyc_15(n - 1u64) }
fn cyc_15(n: u64) -> u64 { if n == 0u64 { return 15u64 } cyc_16(n - 1u64) }
fn cyc_16(n: u64) -> u64 { if n == 0u64 { return 16u64 } cyc_00(n - 1u64) }

fn main() -> i32 {
    let xs: [f64; 6] = [-3.5, -0.0, 0.0, 4.25, -1.0e-308, 12.75]
    let ys: [f64; 6] = [2.0, -5.5, -0.0, -1.25, 3.0e-308, -8.5]
    io.println(f64.to_bits(eval_values(Slice.as_view(xs), Slice.as_view(ys))))
    // Verify exact bit-level sign clearing on -0.0 and -NaN for both f64 and f32.
    let neg_zero64 = f64.from_bits(0x8000_0000_0000_0000u64)
    let neg_nan64 = f64.from_bits(0xFFF8_0000_0000_0001u64)
    let neg_zero32 = f32.from_bits(0x8000_0000u32)
    let neg_nan32 = f32.from_bits(0xFFC0_0001u32)
    io.println(f64.to_bits(math.abs(neg_zero64)))
    io.println(f64.to_bits(math.abs(neg_nan64)))
    io.println(f32.to_bits(math.abs_f32(neg_zero32)))
    io.println(f32.to_bits(math.abs_f32(neg_nan32)))
    io.println(is_even_tco(200000u64))
    io.println(cyc_00(340000u64))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_fabs_tail", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_fabs_tail_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x63636363", "0x64646464");
        ASSERT_FALSE(fnWin.empty()) << "missing eval_values sentinel window";
        EXPECT_EQ(countSubstringLines(fnWin, "\tcall "), 0U)
            << "expected tail wrapper chain and math.abs to inline without calls:\n"
            << fnWin;
        EXPECT_NE(fnWin.find("\tandpd "), std::string_view::npos) << "expected SSE andpd for folded f64 abs:\n"
                                                                  << fnWin;
        EXPECT_NE(fnWin.find("\tandps "), std::string_view::npos) << "expected SSE andps for folded f32 abs:\n"
                                                                  << fnWin;
        EXPECT_NE(fnWin.find("\txorpd "), std::string_view::npos) << "expected SSE xorpd for folded f64 neg:\n"
                                                                  << fnWin;
        EXPECT_NE(fnWin.find("\txorps "), std::string_view::npos) << "expected SSE xorps for folded f32 neg:\n"
                                                                  << fnWin;
    }
}

TEST(NativeLirBackendTest, PlainSliceVersioningCoalescedBceGuardedPreheaderAndConstInline)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_slice_const_in");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_slice_const_in

import std/io

@flat
struct BitReader {
    lo: u64,
    hi: u64,
    pos: u32,
}

fn read_bits(inout r: BitReader, nbits: u32) -> u32 {
    if nbits == 0u32 {
        return 0u32
    }
    let p = r.pos
    r.pos = p + nbits
    let mask = (1u64 << u64.from(nbits)) - 1u64
    let v = if p < 64u32 {
        let s = r.lo >> u64.from(p)
        if (p + nbits) <= 64u32 {
            s & mask
        } else {
            let take = 64u32 - p
            (s | (r.hi << u64.from(take))) & mask
        }
    } else {
        (r.hi >> u64.from(p - 64u32)) & mask
    }
    u32.trunc(v)
}

fn paired_kernel(inout buf: view mut [u32], weights: view [u32], n: usize, seed: u64) -> u64 {
    if n == 0x6565_6565usize {
        return 0u64
    }
    var r = BitReader.{ lo: seed, hi: seed ^ 0xA5A5_5A5A_F0F0_0F0Fu64, pos: 0u32 }
    var acc: u64 = 0u64
    for k in 0usize..n {
        // Checked n - 1 must hoist only into the guarded preheader so n == 0 never traps.
        let last = n - 1usize
        let p = k + k
        let a = buf[p]
        let b = buf[p + 1usize]
        let w = weights[k]
        let bits = read_bits(inout r, 5u32) +% read_bits(inout r, 3u32)
        buf[p] = a +% w +% bits
        buf[p + 1usize] = b +% u32.trunc(last)
        acc = acc +% u64.from(buf[p]) +% u64.from(buf[p + 1usize])
    }
    if n == 0x6666_6666usize {
        return 1u64
    }
    acc
}

fn main() -> i32 {
    var buf: [u32; 16] = [1u32, 2u32, 3u32, 4u32, 5u32, 6u32, 7u32, 8u32, 9u32, 10u32, 11u32, 12u32, 13u32, 14u32, 15u32, 16u32]
    let w: [u32; 8] = [10u32, 20u32, 30u32, 40u32, 50u32, 60u32, 70u32, 80u32]
    var bm = Slice.as_mut(inout buf)
    // Verify 0-trip loop never traps on n - 1 inside the loop body.
    io.println(paired_kernel(inout bm, Slice.as_view(w), 0usize, 0x1234_5678_9ABC_DEF0u64))
    io.println(paired_kernel(inout bm, Slice.as_view(w), 8usize, 0x1234_5678_9ABC_DEF0u64))
    io.println(paired_kernel(inout bm, Slice.as_view(w), 1usize, 0xFEDC_BA98_7654_3210u64))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_slice_const_in", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_slice_const_in_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x65656565", "0x66666666");
        ASSERT_FALSE(fnWin.empty()) << "missing paired_kernel sentinel window";
        EXPECT_EQ(countSubstringLines(fnWin, "\tcall "), 0U)
            << "expected constant-argument BitReader.read_bits calls to inline:\n"
            << fnWin;
        EXPECT_NE(fnWin.find("\tcmovb "), std::string_view::npos)
            << "expected LI_SAT_SUB cmovb from coalesced sequential bounds checks:\n"
            << fnWin;
    }

    // Verify coalesced BCE trap, trap ordering across barriers, VER_SLICE_INOUT slow OOB, and 1-trip hoisted trap.
    struct TrapCase
    {
        const char* name;
        const char* src;
        const char* needle;
    };
    const TrapCase traps[] = {
        {
            "lir_coalesced_oob",
            "module lir_coalesced_oob\n"
            "fn touch_pair(inout buf: view mut [u32], k: usize) -> u32 {\n"
            "    if k == 0xFFFF_FFFFusize { return touch_pair(inout buf, 0usize) }\n"
            "    let p = k + k\n"
            "    let a = buf[p]\n"
            "    let b = buf[p + 1usize]\n"
            "    a +% b\n"
            "}\n"
            "fn main() -> i32 {\n"
            "    var buf: [u32; 3] = [1u32, 2u32, 3u32]\n"
            "    var bm = Slice.as_mut(inout buf)\n"
            "    let _ = touch_pair(inout bm, 1usize)\n"
            "    0\n"
            "}\n",
            "bounds",
        },
        {
            "lir_coalesced_trap_order",
            "module lir_coalesced_trap_order\n"
            "fn pair_with_div(inout buf: view mut [u32], k: usize, d: u64) -> u64 {\n"
            "    if k == 0xFFFF_FFFFusize { return pair_with_div(inout buf, 0usize, 1u64) }\n"
            "    let p = k + k\n"
            "    let a = u64.from(buf[p])\n"
            "    let q = a / d\n"
            "    let b = u64.from(buf[p + 1usize])\n"
            "    q +% b\n"
            "}\n"
            "fn main() -> i32 {\n"
            "    var buf: [u32; 3] = [10u32, 20u32, 30u32]\n"
            "    var bm = Slice.as_mut(inout buf)\n"
            "    let _ = pair_with_div(inout bm, 1usize, 0u64)\n"
            "    0\n"
            "}\n",
            "division by zero",
        },
        {
            "lir_ver_slice_inout_slow_oob",
            "module lir_ver_slice_inout_slow_oob\n"
            "fn bump_inout(inout buf: view mut [u32], n: usize) -> u64 {\n"
            "    if n == 0xFFFF_FFFFusize { return bump_inout(inout buf, 0usize) }\n"
            "    var acc: u64 = 0u64\n"
            "    for k in 0usize..n {\n"
            "        buf[k] = buf[k] +% 1u32\n"
            "        acc = acc +% u64.from(buf[k])\n"
            "    }\n"
            "    acc\n"
            "}\n"
            "fn main() -> i32 {\n"
            "    var buf: [u32; 4] = [1u32, 2u32, 3u32, 4u32]\n"
            "    var bm = Slice.as_mut(inout buf)\n"
            "    let _ = bump_inout(inout bm, 6usize)\n"
            "    0\n"
            "}\n",
            "bounds",
        },
        {
            "lir_guarded_preheader_one_trip_ovf",
            "module lir_guarded_preheader_one_trip_ovf\n"
            "fn loop_prefix_sub(n: usize, m: usize) -> usize {\n"
            "    if n == 0xFFFF_FFFFusize { return loop_prefix_sub(0usize, m) }\n"
            "    var acc: usize = 0usize\n"
            "    for k in 0usize..n {\n"
            "        let x = m - 1usize\n"
            "        acc = acc +% x +% k\n"
            "    }\n"
            "    acc\n"
            "}\n"
            "fn main() -> i32 {\n"
            "    let _ = loop_prefix_sub(0usize, 0usize)\n"
            "    let _ = loop_prefix_sub(1usize, 0usize)\n"
            "    0\n"
            "}\n",
            "overflow",
        },
    };
    for (const auto& tc : traps) {
        const auto sp = guard.path() / (std::string(tc.name) + ".stria");
        const auto nBin = guard.path() / (std::string(tc.name) + "_nat");
        const auto cBin = guard.path() / (std::string(tc.name) + "_c11");
        if (!StriaTest::writeTextFile(sp, tc.src)) {
            ADD_FAILURE() << "cannot write " << tc.name;
            continue;
        }
        const ProcResult bn =
            runCommandWithEnv({selfHost->native.string(), "build-native", sp.string(), "-o", nBin.string()},
                              {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(bn.exitCode, 0) << tc.name << " native build failed:\n" << bn.stderrText;
        if (bn.exitCode != 0) {
            continue;
        }
        const ProcResult bc = runCommandWithEnv({STRIA_BIN_PATH, "build", sp.string(), "-o", cBin.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(bc.exitCode, 0) << tc.name << " C11 build failed:\n" << bc.stderrText;
        if (bc.exitCode != 0) {
            continue;
        }
        const ProcResult nr = runCommand({nBin.string()});
        const ProcResult cr = runCommand({cBin.string()});
        EXPECT_NE(nr.exitCode, 0) << tc.name << " native expected trap";
        EXPECT_NE(cr.exitCode, 0) << tc.name << " C11 expected trap";
        EXPECT_NE(nr.stderrText.find(tc.needle), std::string::npos) << tc.name << " native stderr: " << nr.stderrText;
        EXPECT_NE(cr.stderrText.find(tc.needle), std::string::npos) << tc.name << " C11 stderr: " << cr.stderrText;
    }
}

TEST(NativeLirBackendTest, ZeroIndexStructFieldVecUnsignedSubElisionAndIrParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_zero_field");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_zero_field

import std/io

struct State {
    probs: Vec[u32],
    acc: u64,
}

fn update_zero_field(inout st: State, data: view [u8], limit: usize) -> u64 needs Alloc {
    Vec.push(inout st.probs, 1024u32)
    var s = Vec.as_mut_slice(inout st.probs)
    let n = Slice.len(s)
    var x = limit
    var m: usize = 0usize
    var sum: u64 = 0u64
    for i in 0usize..n {
        if x != 0usize {
            x = x - 1usize
        }
        let d = s[i] - (s[i] >> 3u32)
        let d2 = d - (d & 7u32)
        s[i] = d2
        if m < Slice.len(data) {
            sum = sum +% u64.from(data[m])
            m = m + 1usize
        }
        sum = sum +% u64.from(d2) +% u64.from(x)
    }
    st.acc = st.acc +% sum
    st.acc
}

fn main() -> i32 needs Alloc {
    var st = State.{ probs: Vec.[u32].with_capacity(8usize), acc: 5u64 }
    Vec.push(inout st.probs, 2048u32)
    Vec.push(inout st.probs, 512u32)
    let bytes: [u8; 4] = [3u8, 7u8, 11u8, 19u8]
    io.println(update_zero_field(inout st, Slice.as_view(bytes), 2usize))
    io.println(update_zero_field(inout st, Slice.as_view(bytes), 0usize))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_zero_field", kSrc);

    // Verify bootstrap and self-hosted query ir JSON agree on zero-field Vec refs and float bitcasts.
    constexpr std::string_view kIrParitySrc = R"(module lir_ir_parity_zero_bits

struct BoxVec {
    first: Vec[u32],
    tag: u64,
}

fn check_ops(inout b: BoxVec, v: f64) -> u64 needs Alloc {
    let s = Vec.as_mut_slice(inout b.first)
    let bits = f64.to_bits(v)
    let back = f64.from_bits(bits & 0x7FFF_FFFF_FFFF_FFFFu64)
    u64.from(s[0usize]) +% f64.to_bits(back)
}

fn main() -> i32 { 0 }
)";
    const auto irSrc = guard.path() / "lir_ir_parity_zero_bits.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(irSrc, kIrParitySrc));
    const ProcResult irBoot = runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", irSrc.string(), "check_ops", "--json"},
                                                {{"STRIA_STD_DIR", stdDirString()}});
    const ProcResult irSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", irSrc.string(), "check_ops", "--json"},
                          {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(irBoot.exitCode, 0) << irBoot.stderrText;
    ASSERT_EQ(irSelf.exitCode, 0) << irSelf.stderrText;
    EXPECT_EQ(irBoot.stdoutText, irSelf.stdoutText);
    EXPECT_NE(irSelf.stdoutText.find("\"op\":\"Bitcast\""), std::string::npos);
    EXPECT_EQ(irSelf.stdoutText.find("\"op\":\"OpaqueExpr\""), std::string::npos);

    // Verify signed x != 0 never elides x - 1 overflow traps on i32.MIN and i64.MIN.
    struct SignedSubTrap
    {
        const char* name;
        const char* src;
    };
    const SignedSubTrap signedTraps[] = {
        {
            "signed_i32_min_sub_trap",
            "module signed_i32_min_sub_trap\n"
            "fn dec_if_nz32(x: i32) -> i32 {\n"
            "    if x == 12345678i32 { return dec_if_nz32(0i32) }\n"
            "    if x != 0i32 { return x - 1i32 }\n"
            "    0i32\n"
            "}\n"
            "fn main() -> i32 {\n"
            "    let m = -2147483647i32 - 1i32\n"
            "    let _ = dec_if_nz32(m)\n"
            "    0\n"
            "}\n",
        },
        {
            "signed_i64_min_sub_trap",
            "module signed_i64_min_sub_trap\n"
            "fn dec_if_nz64(x: i64) -> i64 {\n"
            "    if x == 12345678i64 { return dec_if_nz64(0i64) }\n"
            "    if x != 0i64 { return x - 1i64 }\n"
            "    0i64\n"
            "}\n"
            "fn main() -> i32 {\n"
            "    let m = -9223372036854775807i64 - 1i64\n"
            "    let _ = dec_if_nz64(m)\n"
            "    0\n"
            "}\n",
        },
    };
    for (const auto& tc : signedTraps) {
        const auto sp = guard.path() / (std::string(tc.name) + ".stria");
        const auto nBin = guard.path() / (std::string(tc.name) + "_nat");
        const auto cBin = guard.path() / (std::string(tc.name) + "_c11");
        if (!StriaTest::writeTextFile(sp, tc.src)) {
            ADD_FAILURE() << "cannot write " << tc.name;
            continue;
        }
        const ProcResult bn =
            runCommandWithEnv({selfHost->native.string(), "build-native", sp.string(), "-o", nBin.string()},
                              {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(bn.exitCode, 0) << tc.name << " native build failed:\n" << bn.stderrText;
        if (bn.exitCode != 0) {
            continue;
        }
        const ProcResult bc = runCommandWithEnv({STRIA_BIN_PATH, "build", sp.string(), "-o", cBin.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(bc.exitCode, 0) << tc.name << " C11 build failed:\n" << bc.stderrText;
        if (bc.exitCode != 0) {
            continue;
        }
        const ProcResult nr = runCommand({nBin.string()});
        const ProcResult cr = runCommand({cBin.string()});
        EXPECT_NE(nr.exitCode, 0) << tc.name << " native expected overflow trap";
        EXPECT_NE(cr.exitCode, 0) << tc.name << " C11 expected overflow trap";
        EXPECT_NE(nr.stderrText.find("overflow"), std::string::npos) << tc.name << " native stderr: " << nr.stderrText;
        EXPECT_NE(cr.stderrText.find("overflow"), std::string::npos) << tc.name << " C11 stderr: " << cr.stderrText;
    }
}

TEST(NativeLirBackendTest, BulkVecBytePushWideningAndZeroLtLoopUnswitching)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_bulk_unswitch");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_bulk_unswitch

import std/io

fn append_subrange_slice(inout out: Vec[u8], src: view [u8], start: usize, end: usize) needs Alloc {
    for j in start..end {
        Vec.push(inout out, src[j])
    }
}

fn append_subrange_vec(inout out: Vec[u8], in src: Vec[u8], start: usize, end: usize) needs Alloc {
    for j in start..end {
        Vec.push(inout out, src[j])
    }
}

fn append_self_alias(inout out: Vec[u8], n: usize) needs Alloc {
    for j in 0usize..n {
        let b = out[j]
        Vec.push(inout out, b)
    }
}

// Exercise bulk reserve+memcpy byte-push widening on a local Vec[u8].
fn build_local_vec_bulk(src: view [u8], in src_v: Vec[u8], start: usize, end: usize) -> Vec[u8] needs Alloc {
    if start == 0x6969_6969usize {
        return Vec.[u8].new()
    }
    var out = Vec.[u8].with_capacity(4usize)
    for j in 500usize..500usize {
        Vec.push(inout out, src[j])
    }
    for j in 500usize..490usize {
        Vec.push(inout out, src[j])
    }
    for j in start..end {
        Vec.push(inout out, src[j])
    }
    for j in 10usize..60usize {
        Vec.push(inout out, src_v[j])
    }
    let lit: Str = "abcdef0123456789"
    for j in 2usize..14usize {
        Vec.push(inout out, lit[j])
    }
    let fixed: [u8; 8] = [11u8, 22u8, 33u8, 44u8, 55u8, 66u8, 77u8, 88u8]
    for j in 1usize..7usize {
        Vec.push(inout out, fixed[j])
    }
    if end == 0x6A6A_6A6Ausize {
        return Vec.[u8].new()
    }
    move out
}

fn lz4_match_copy(dict: view [u8], inout dst: view mut [u8], op_init: usize, offset: usize, mlen: usize) -> usize {
    let dlen = Slice.len(dict)
    var op = op_init
    var ref_vpos = (dlen + op) - offset
    for _ in 0usize..mlen {
        let b = if ref_vpos < dlen { dict[ref_vpos] } else { dst[ref_vpos - dlen] }
        dst[op] = b
        op = op + 1usize
        ref_vpos = ref_vpos + 1usize
    }
    op
}

fn checksum_bytes(xs: view [u8]) -> u64 {
    var h: u64 = 1469598103934665603u64
    for i in 0usize..Slice.len(xs) {
        h = (h ^ u64.from(xs[i])) *% 1099511628211u64
    }
    h
}

fn main() -> i32 needs Alloc {
    var src_v = Vec.[u8].with_capacity(200usize)
    for i in 0usize..200usize {
        Vec.push(inout src_v, u8.trunc((i *% 37usize +% 11usize) & 255usize))
    }
    var out = Vec.[u8].with_capacity(4usize)
    // Empty and inverted ranges must never touch src or trap even when start > src.len.
    append_subrange_slice(inout out, Vec.as_slice(src_v), 500usize, 500usize)
    append_subrange_slice(inout out, Vec.as_slice(src_v), 500usize, 490usize)
    // Normal copy forcing growth past initial capacity.
    append_subrange_slice(inout out, Vec.as_slice(src_v), 7usize, 185usize)
    append_subrange_vec(inout out, in src_v, 10usize, 60usize)
    // Self-aliasing append from out into out.
    append_self_alias(inout out, 24usize)
    io.println(Vec.len(out))
    io.println(checksum_bytes(Vec.as_slice(out)))

    let local_out = build_local_vec_bulk(Vec.as_slice(src_v), in src_v, 7usize, 185usize)
    io.println(Vec.len(local_out))
    io.println(checksum_bytes(Vec.as_slice(local_out)))

    // Test LZ4 match copy with empty dict (dlen == 0 fast clone) and non-empty dict (crossing boundary).
    var dst1 = Vec.[u8].with_capacity(64usize)
    for _ in 0usize..64usize {
        Vec.push(inout dst1, 0u8)
    }
    for i in 0usize..8usize {
        dst1[i] = u8.trunc(65usize + i)
    }
    var dm1 = Vec.as_mut_slice(inout dst1)
    let op1 = lz4_match_copy("", inout dm1, 8usize, 4usize, 40usize)
    io.println(op1)
    io.println(checksum_bytes(Vec.as_slice(dst1)))

    let dict_arr: [u8; 8] = [10u8, 20u8, 30u8, 40u8, 50u8, 60u8, 70u8, 80u8]
    var dst2 = Vec.[u8].with_capacity(64usize)
    for _ in 0usize..64usize {
        Vec.push(inout dst2, 0u8)
    }
    dst2[0usize] = 90u8
    dst2[1usize] = 91u8
    var dm2 = Vec.as_mut_slice(inout dst2)
    let op2 = lz4_match_copy(Slice.as_view(dict_arr), inout dm2, 2usize, 6usize, 20usize)
    io.println(op2)
    io.println(checksum_bytes(Vec.as_slice(dst2)))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_bulk_unswitch", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_bulk_unswitch_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x69696969", "0x6a6a6a6a");
        ASSERT_FALSE(fnWin.empty()) << "missing build_local_vec_bulk sentinel window";
        // Bulk widening emits direct reserve/memcpy calls for the widened byte-push loops.
        EXPECT_GE(countSubstringLines(fnWin, "\tcall "), 4U)
            << "expected widened reserve and memcpy calls in build_local_vec_bulk:\n"
            << fnWin;
    }

    // Verify OOB trap on bulk byte-push loop with slow_lbl reallocation when end > src.len.
    constexpr std::string_view kBulkOobSrc = R"(module lir_bulk_oob

fn append_oob_local(src: view [u8], start: usize, end: usize) -> Vec[u8] needs Alloc {
    var out = Vec.[u8].with_capacity(2usize)
    for j in start..end {
        Vec.push(inout out, src[j])
    }
    move out
}

fn main() -> i32 needs Alloc {
    let src: [u8; 8] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8]
    let _ = append_oob_local(Slice.as_view(src), 0usize, 10usize)
    0
}
)";
    const auto oobSrc = guard.path() / "lir_bulk_oob.stria";
    const auto oobNat = guard.path() / "lir_bulk_oob_nat";
    const auto oobC11 = guard.path() / "lir_bulk_oob_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(oobSrc, kBulkOobSrc));
    ASSERT_EQ(runCommandWithEnv({selfHost->native.string(), "build-native", oobSrc.string(), "-o", oobNat.string()},
                                {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}})
                  .exitCode,
              0);
    ASSERT_EQ(runCommandWithEnv({STRIA_BIN_PATH, "build", oobSrc.string(), "-o", oobC11.string()},
                                {{"STRIA_STD_DIR", stdDirString()}})
                  .exitCode,
              0);
    const ProcResult nr = runCommand({oobNat.string()});
    const ProcResult cr = runCommand({oobC11.string()});
    EXPECT_NE(nr.exitCode, 0);
    EXPECT_NE(cr.exitCode, 0);
    EXPECT_NE(nr.stderrText.find("bounds"), std::string::npos) << nr.stderrText;
    EXPECT_NE(cr.stderrText.find("bounds"), std::string::npos) << cr.stderrText;
}

TEST(NativeLirBackendTest, DropGlueWithAllocCountingAndMoveReassignParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_drop_alloc");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_drop_alloc
import std/io as io
import std/mem as mem

struct CountingAlloc {
    inner: mem.FixedBufferAllocator,
    alloc_calls: usize,
    realloc_calls: usize,
    free_calls: usize,
}

impl CountingAlloc {
    pub fn new(byte_cap: usize) -> CountingAlloc needs Alloc {
        CountingAlloc.{
            inner: mem.FixedBufferAllocator.new(byte_cap),
            alloc_calls: 0usize,
            realloc_calls: 0usize,
            free_calls: 0usize,
        }
    }
}

impl mem.Allocator for CountingAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.alloc_calls = self.alloc_calls + 1usize
        mem.FixedBufferAllocator.alloc(inout self.inner, size, align)?
    }

    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        self.realloc_calls = self.realloc_calls + 1usize
        mem.FixedBufferAllocator.realloc(inout self.inner, block, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        self.free_calls = self.free_calls + 1usize
        mem.FixedBufferAllocator.free(inout self.inner, block)?
    }

    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.read_bytes(in self.inner, block, offset, inout dst)?
    }

    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.write_bytes(inout self.inner, block, offset, src)?
    }
}

struct Bag {
    nums: Vec[u32],
    label: String,
}

enum DropErr {
    Payload(Vec[u8]),
    Code(u32),
}

fn make_vec(n: usize, seed: u8) -> Vec[u8] needs Alloc {
    var out = Vec.[u8].with_capacity(n + 2usize)
    for i in 0usize..n {
        Vec.push(inout out, seed +% u8.trunc(i))
    }
    move out
}

fn consume_vec(v: Vec[u8]) -> u64 {
    var acc: u64 = 0u64
    let sl = Vec.as_slice(v)
    for i in 0usize..Slice.len(sl) {
        acc = (acc *% 131u64) +% u64.from(sl[i])
    }
    acc
}

fn consume_bag(b: Bag) -> u64 {
    var acc: u64 = u64.from(String.len(b.label)) *% 1000u64
    for i in 0usize..Vec.len(b.nums) {
        acc = acc +% u64.from(b.nums[i])
    }
    acc
}

fn replace_inout_vec(inout dst: Vec[u8], seed: u8) needs Alloc {
    dst = make_vec(6usize, seed)
}

fn maybe_fail_with_vec(do_fail: bool) -> Vec[u8] needs Alloc fails DropErr {
    var local_keep = make_vec(5usize, 10u8)
    var err_buf = make_vec(4usize, 77u8)
    if do_fail {
        fail DropErr.Payload(move err_buf)
    }
    Vec.push(inout local_keep, u8.trunc(Vec.len(err_buf)))
    move local_keep
}

fn exercise_all_drop_paths(flag: bool, early: bool, trigger_err: bool) -> u64 needs Alloc fails DropErr {
    var acc: u64 = 0x7171_7171u64

    // Nested Vec[Vec[u32]] and struct-with-Vec+String.
    var nested = Vec.[Vec[u32]].new()
    for i in 0usize..4usize {
        var row = Vec.[u32].with_capacity(4usize)
        for j in 0usize..4usize {
            Vec.push(inout row, u32.trunc((i * 10usize) + j))
        }
        Vec.push(inout nested, move row)
    }
    for i in 0usize..Vec.len(nested) {
        acc = acc +% u64.from(nested[i][2usize])
    }

    // Reassignment drops the previous local buffer before overwriting.
    var rv = make_vec(5usize, 1u8)
    rv = make_vec(7usize, 20u8)
    replace_inout_vec(inout rv, 40u8)
    acc = acc +% u64.from(rv[3usize])

    // Conditional move exercises drop-flag zeroing on moved path and live drop on unmoved path.
    var cond_v = make_vec(5usize, 33u8)
    if flag {
        acc = acc +% consume_vec(move cond_v)
    } else {
        acc = acc +% u64.from(cond_v[0usize])
    }

    // Loop break and continue drop inner locals while keeping outer locals intact.
    var outer_s = String.from_str("outer")
    for k in 0usize..5usize {
        var inner_v = make_vec(4usize, u8.trunc(k))
        if k == 1usize {
            continue
        }
        acc = acc +% u64.from(inner_v[1usize])
        if k == 3usize {
            break
        }
    }
    String.push_str(inout outer_s, "_ok")
    acc = acc +% u64.from(String.len(outer_s))

    // Wildcard tuple destructure, Option wildcard match, and discarded expression statement.
    let pair = (42u64, make_vec(3usize, 9u8))
    let (kept_val, _) = move pair
    acc = acc +% kept_val

    let opt: Option[Vec[u8]] = if flag { .Some(make_vec(4usize, 55u8)) } else { .None }
    match opt {
        .Some(_) => { acc = acc +% 100u64 },
        .None => { acc = acc +% 200u64 },
    }

    let _ = make_vec(3usize, 88u8)

    // Struct with multiple droppable fields consumed by value.
    var bag_nums = Vec.[u32].new()
    Vec.push(inout bag_nums, 11u32)
    Vec.push(inout bag_nums, 22u32)
    let bag = Bag.{ nums: move bag_nums, label: String.from_str("bag_name") }
    acc = acc +% consume_bag(move bag)

    // Catch with wildcard drops unused droppable error payload.
    let caught = maybe_fail_with_vec(true) catch |_| {
        make_vec(2usize, 5u8)
    }
    acc = acc +% u64.from(caught[0usize])

    // Early return drops all currently live locals.
    if early {
        return acc -% 0x7171_7171u64
    }

    // Try propagation drops all live locals on failure.
    let ok_v = maybe_fail_with_vec(trigger_err)?
    acc = acc +% consume_vec(move ok_v)
    (acc -% 0x7171_7171u64) ^ 0x7272_7272u64 ^ 0x7272_7272u64
}

fn run_counted(flag: bool, early: bool, trigger_err: bool) -> (u64, usize, usize) needs Alloc {
    var ca = CountingAlloc.new(131072usize)
    let val: u64 = {
        with Alloc = ca {
            exercise_all_drop_paths(flag, early, trigger_err) catch |e| {
                match e {
                    DropErr.Payload(ev) => consume_vec(move ev),
                    DropErr.Code(c) => u64.from(c),
                }
            }
        }
    }
    (val, ca.alloc_calls, ca.free_calls)
}

fn main() -> i32 needs Alloc {
    let (v0, a0, f0) = run_counted(false, false, false)
    let (v1, a1, f1) = run_counted(true, false, false)
    let (v2, a2, f2) = run_counted(true, true, false)
    let (v3, a3, f3) = run_counted(false, false, true)
    assert((a0 > 0usize) and (a0 == f0))
    assert((a1 > 0usize) and (a1 == f1))
    assert((a2 > 0usize) and (a2 == f2))
    assert((a3 > 0usize) and (a3 == f3))
    io.println(v0)
    io.println(v1)
    io.println(v2)
    io.println(v3)
    io.println(a0 == f0)
    io.println(a1 == f1)
    io.println(a2 == f2)
    io.println(a3 == f3)
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_drop_alloc", kSrc);
}

TEST(NativeLirBackendTest, DeferErrdeferLifoOrderVecStringOpsAndBulkWidening)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_defer_ops");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_defer_ops
import std/io as io
import std/mem as mem

struct CountingAlloc {
    inner: mem.FixedBufferAllocator,
    alloc_calls: usize,
    free_calls: usize,
    cur_live: usize,
    peak_live: usize,
}

impl CountingAlloc {
    pub fn new(byte_cap: usize) -> CountingAlloc needs Alloc {
        CountingAlloc.{
            inner: mem.FixedBufferAllocator.new(byte_cap),
            alloc_calls: 0usize,
            free_calls: 0usize,
            cur_live: 0usize,
            peak_live: 0usize,
        }
    }
}

impl mem.Allocator for CountingAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.alloc_calls = self.alloc_calls + 1usize
        self.cur_live = self.cur_live + 1usize
        if self.cur_live > self.peak_live {
            self.peak_live = self.cur_live
        }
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

enum OrderErr {
    Boom,
}

fn push_event(inout log: Vec[u32], code: u32) needs Alloc {
    Vec.push(inout log, code)
}

fn check_step(should_fail: bool) -> u32 fails OrderErr {
    if should_fail {
        fail OrderErr.Boom
    }
    7u32
}

fn test_defer_order(mode: i32, inout log: Vec[u32]) -> u32 needs Alloc fails OrderErr {
    defer { push_event(inout log, 1u32) }
    errdefer { push_event(inout log, 2u32) }
    {
        defer { push_event(inout log, 3u32) }
        errdefer { push_event(inout log, 4u32) }
        if mode == 1 {
            return 10u32
        }
        if mode == 2 {
            let _ = check_step(true)?
        }
        push_event(inout log, 5u32)
    }
    for i in 0u32..4u32 {
        defer { push_event(inout log, 20u32 + i) }
        if i == 1u32 {
            continue
        }
        if i == 2u32 {
            break
        }
        push_event(inout log, 10u32 + i)
    }
    push_event(inout log, 6u32)
    99u32
}

fn exercise_vec_and_string_ops() -> u64 needs Alloc {
    var ca = CountingAlloc.new(131072usize)
    let hash: u64 = {
        with Alloc = ca {
            var v = Vec.[u32].new()
            assert(Vec.is_empty(v))
            Vec.reserve(inout v, 16usize)
            assert(Vec.capacity(v) >= 16usize)
            for i in 0u32..10u32 {
                Vec.push(inout v, i * 3u32)
            }
            let p0 = match Vec.pop(inout v) { .Some(x) => x, .None => 999u32 }
            Vec.truncate(inout v, 4usize)
            let len_after_trunc = Vec.len(v)
            Vec.clear(inout v)
            assert(Vec.is_empty(v))

            // Nested droppable Vec clear, truncate, and pop must free dropped inner Vecs.
            var nv = Vec.[Vec[u32]].with_capacity(6usize)
            for i in 0u32..5u32 {
                var inner = Vec.[u32].with_capacity(4usize)
                Vec.push(inout inner, i + 10u32)
                Vec.push(inout nv, move inner)
            }
            let popped_sum: u32 = match Vec.pop(inout nv) {
                .Some(iv) => iv[0usize],
                .None => 0u32,
            }
            Vec.truncate(inout nv, 2usize)
            let nv_len_mid = Vec.len(nv)
            Vec.clear(inout nv)
            assert(Vec.is_empty(nv))

            // String operations: new, with_capacity, from_str, reserve, push_str, push_char, clear, as_str.
            var s0 = String.new()
            assert(String.is_empty(s0))
            String.reserve(inout s0, 32usize)
            assert(String.capacity(s0) >= 32usize)
            String.push_str(inout s0, "stria")
            String.push_char(inout s0, 33u32)
            String.push_char(inout s0, 0x03BBu32)
            let s0_len = String.len(s0)
            let s0_b0 = String.as_str(s0)[0usize]
            String.clear(inout s0)
            assert(String.is_empty(s0))

            var s1 = String.with_capacity(8usize)
            String.push_str(inout s1, "alpha_beta_gamma")
            var s2 = String.from_str("hello")
            String.push_str(inout s2, "_world")
            u64.from(p0) +% (u64.from(len_after_trunc) *% 100u64) +% u64.from(popped_sum) +%
                (u64.from(nv_len_mid) *% 1000u64) +% (u64.from(s0_len) *% 10000u64) +%
                u64.from(s0_b0) +% u64.from(String.len(s1)) +% u64.from(String.len(s2))
        }
    }
    assert((ca.alloc_calls > 0usize) and (ca.alloc_calls == ca.free_calls))
    hash
}

fn exercise_lir_bulk_byte_widening() -> u64 needs Alloc {
    var src = Vec.[u8].with_capacity(40usize)
    for i in 0usize..40usize {
        Vec.push(inout src, u8.trunc((i * 7usize) + 3usize))
    }
    var out = Vec.[u8].with_capacity(4usize)
    // Empty range does nothing.
    for j in 5usize..5usize {
        Vec.push(inout out, src[j])
    }
    // Bulk copy across capacity growth.
    for j in 4usize..36usize {
        Vec.push(inout out, src[j])
    }
    // Bulk constant byte fill.
    for _ in 0usize..12usize {
        Vec.push(inout out, 0x5Au8)
    }
    // Self-aliasing push from out into out must fall back safely and preserve bytes.
    for j in 0usize..24usize {
        let b = out[j]
        Vec.push(inout out, b)
    }
    var h: u64 = 0u64
    for i in 0usize..Vec.len(out) {
        h = (h *% 131u64) +% u64.from(out[i])
    }
    h
}

fn hash_log(in log: Vec[u32]) -> u64 {
    var h: u64 = 0u64
    for i in 0usize..Vec.len(log) {
        h = (h *% 100u64) +% u64.from(log[i])
    }
    h
}

fn main() -> i32 needs Alloc {
    var l0 = Vec.[u32].new()
    let r0 = test_defer_order(0, inout l0) catch |_| { 0u32 }
    var l1 = Vec.[u32].new()
    let r1 = test_defer_order(1, inout l1) catch |_| { 0u32 }
    var l2 = Vec.[u32].new()
    let r2 = test_defer_order(2, inout l2) catch |_| { 555u32 }
    io.println(r0)
    io.println(hash_log(l0))
    io.println(r1)
    io.println(hash_log(l1))
    io.println(r2)
    io.println(hash_log(l2))
    io.println(exercise_vec_and_string_ops())
    io.println(exercise_lir_bulk_byte_widening())
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_defer_ops", kSrc);

    // Verify LIR bulk byte-push OOB trap parity when end > src.len.
    constexpr std::string_view kOobSrc = R"(module lir_bulk_vec_oob
fn run_oob(src: view [u8], end: usize) -> usize needs Alloc {
    var out = Vec.[u8].with_capacity(2usize)
    for j in 0usize..end {
        Vec.push(inout out, src[j])
    }
    Vec.len(out)
}
fn main() -> i32 needs Alloc {
    let arr: [u8; 6] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8]
    let _ = run_oob(Slice.as_view(arr), 9usize)
    0
}
)";
    const auto oobPath = guard.path() / "lir_bulk_vec_oob.stria";
    const auto oobNat = guard.path() / "lir_bulk_vec_oob_nat";
    const auto oobC11 = guard.path() / "lir_bulk_vec_oob_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(oobPath, kOobSrc));
    ASSERT_EQ(runCommandWithEnv({selfHost->native.string(), "build-native", oobPath.string(), "-o", oobNat.string()},
                                {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}})
                  .exitCode,
              0);
    ASSERT_EQ(runCommandWithEnv({STRIA_BIN_PATH, "build", oobPath.string(), "-o", oobC11.string()},
                                {{"STRIA_STD_DIR", stdDirString()}})
                  .exitCode,
              0);
    const ProcResult nr = runCommand({oobNat.string()});
    const ProcResult cr = runCommand({oobC11.string()});
    EXPECT_NE(nr.exitCode, 0);
    EXPECT_NE(cr.exitCode, 0);
    EXPECT_NE(nr.stderrText.find("bounds"), std::string::npos) << nr.stderrText;
    EXPECT_NE(cr.stderrText.find("bounds"), std::string::npos) << cr.stderrText;
}

TEST(NativeLirBackendTest, ParallelDeterminismAndQueryIrJsonParityForDropDeferAlloc)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_par_ir");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    std::string kSrc = R"(module lir_par_ir
import std/io as io
import std/mem as mem

enum IrErr {
    Fail,
}

fn check_nz(x: u32) -> u32 fails IrErr {
    if x == 0u32 { fail IrErr.Fail }
    x
}

fn ir_showcase(x: u32) -> u64 needs Alloc fails IrErr {
    var acc: u64 = 0u64
    defer { acc = acc +% 1u64 }
    errdefer { acc = acc +% 2u64 }
    var arena = mem.FixedBufferAllocator.new(32768usize)
    let inner_val: u64 = {
        with Alloc = arena {
            var v = Vec.[u32].with_capacity(4usize)
            Vec.reserve(inout v, 8usize)
            Vec.push(inout v, check_nz(x)?)
            let c = Vec.capacity(v)
            let _ = Vec.pop(inout v)
            Vec.push(inout v, x +% 1u32)
            Vec.truncate(inout v, 1usize)
            Vec.clear(inout v)
            var v2 = Vec.[u32].new()
            let v3 = move v2

            var s = String.with_capacity(8usize)
            String.reserve(inout s, 16usize)
            String.push_str(inout s, "stria")
            String.push_char(inout s, 33u32)
            let sc = String.capacity(s)
            String.clear(inout s)
            var s2 = String.new()
            var s3 = String.from_str("ir_json")
            u64.from(c) +% u64.from(Vec.len(v3)) +% u64.from(sc) +% u64.from(String.len(s2)) +% u64.from(String.len(s3))
        }
    }
    {
        var tmp = Vec.[u8].new()
        defer { acc = acc +% u64.from(Vec.len(tmp)) }
        Vec.push(inout tmp, 9u8)
    }
    acc +% inner_val
}
)";
    // Emit 20 non-inlinable functions so parallel native emission spawns worker chunks.
    for (int i = 0; i < 20; ++i) {
        kSrc += "fn par_worker_" + std::to_string(i) + "(n: u32) -> u64 needs Alloc {\n";
        kSrc += "    var acc: u64 = " + std::to_string(i + 1) + "u64\n";
        kSrc += "    var buf = Vec.[u8].with_capacity(8usize)\n";
        kSrc += "    defer { acc = acc +% u64.from(Vec.len(buf)) }\n";
        kSrc += "    for k in 0u32..4u32 { Vec.push(inout buf, u8.trunc(n +% k)) }\n";
        kSrc += "    let base = ir_showcase(n +% " + std::to_string(i % 4) + "u32) catch |_| { "
            + std::to_string((i + 1) * 10) + "u64 }\n";
        kSrc += "    acc +% base\n}\n";
    }
    kSrc += "fn main() -> i32 needs Alloc {\n    var total: u64 = 0u64\n";
    for (int i = 0; i < 20; ++i) {
        kSrc += "    total = total +% par_worker_" + std::to_string(i) + "(" + std::to_string(i % 3) + "u32)\n";
    }
    kSrc += "    io.println(total)\n    0\n}\n";

    const auto srcPath = guard.path() / "lir_par_ir.stria";
    const auto binJ1a = guard.path() / "lir_par_ir_j1a";
    const auto binJ1b = guard.path() / "lir_par_ir_j1b";
    const auto binJ4a = guard.path() / "lir_par_ir_j4a";
    const auto binJ4b = guard.path() / "lir_par_ir_j4b";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    // Verify byte-exact determinism for both serial (-j 1) and parallel (-j 4) native emission.
    const ProcResult b1a = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "-j", "1", srcPath.string(), "-o", binJ1a.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(b1a.exitCode, 0) << b1a.stderrText;
    const ProcResult b1b = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "-j", "1", srcPath.string(), "-o", binJ1b.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(b1b.exitCode, 0) << b1b.stderrText;
    const ProcResult b4a = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "-j", "4", srcPath.string(), "-o", binJ4a.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(b4a.exitCode, 0) << b4a.stderrText;
    const ProcResult b4b = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "-j", "4", srcPath.string(), "-o", binJ4b.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(b4b.exitCode, 0) << b4b.stderrText;

    std::string bytesJ1a;
    std::string bytesJ1b;
    std::string bytesJ4a;
    std::string bytesJ4b;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(binJ1a, bytesJ1a));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(binJ1b, bytesJ1b));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(binJ4a, bytesJ4a));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(binJ4b, bytesJ4b));
    EXPECT_EQ(bytesJ1a, bytesJ1b) << "serial (-j 1) native binaries diverged across repeated builds";
    EXPECT_EQ(bytesJ4a, bytesJ4b) << "parallel (-j 4) native binaries diverged across repeated builds";

    const ProcResult r1 = runCommand({binJ1a.string()});
    const ProcResult r4 = runCommand({binJ4a.string()});
    ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
    ASSERT_EQ(r4.exitCode, 0) << r4.stderrText;
    EXPECT_EQ(r1.stdoutText, r4.stdoutText);

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_par_ir_run", kSrc);

    // Verify exact query ir --json parity between stria-bootstrap and self-hosted native compiler.
    const ProcResult qBoot =
        runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", srcPath.string(), "ir_showcase", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(qBoot.exitCode, 0) << qBoot.stderrText;
    const ProcResult qSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", srcPath.string(), "ir_showcase", "--json"},
                          {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(qSelf.exitCode, 0) << qSelf.stderrText;
    std::string bootNorm = qBoot.stdoutText;
    const std::string strLower = "\"type\":\"str\"";
    const std::string strUpper = "\"type\":\"Str\"";
    for (size_t pos = 0U; (pos = bootNorm.find(strLower, pos)) != std::string::npos; pos += strUpper.size()) {
        bootNorm.replace(pos, strLower.size(), strUpper);
    }
    EXPECT_EQ(bootNorm, qSelf.stdoutText);

    for (const std::string_view token :
         {"\"op\":\"Scope\"",         "\"op\":\"Defer\"",         "\"op\":\"ErrDefer\"",
          "\"op\":\"WithAlloc\"",     "\"op\":\"MoveLocal\"",     "\"op\":\"ConstStr\"",
          "\"op\":\"VecNew\"",        "\"op\":\"VecWithCap\"",    "\"op\":\"VecCap\"",
          "\"op\":\"VecReserve\"",    "\"op\":\"VecClear\"",      "\"op\":\"VecTruncate\"",
          "\"op\":\"VecPop\"",        "\"op\":\"StringNew\"",     "\"op\":\"StringWithCap\"",
          "\"op\":\"StringFromStr\"", "\"op\":\"StringPushStr\"", "\"op\":\"StringPushChar\"",
          "\"op\":\"StringClear\"",   "\"op\":\"StringCap\"",     "\"op\":\"StringReserve\"",
          "\"kind\":\"Scope\"",       "\"kind\":\"Defer\"",       "\"kind\":\"ErrDefer\"",
          "\"kind\":\"WithAlloc\""}) {
        EXPECT_NE(qSelf.stdoutText.find(token), std::string::npos) << "missing token " << token << " in query ir JSON";
    }
}

TEST(NativeLirBackendTest, DropDeferAllocEdgeCasesAndSoundnessRegressions)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_drop_edge");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_drop_edge
import std/io as io
import std/mem as mem

struct CountingAlloc {
    inner: mem.FixedBufferAllocator,
    alloc_calls: usize,
    free_calls: usize,
    cur_live: usize,
    peak_live: usize,
}

impl CountingAlloc {
    pub fn new(byte_cap: usize) -> CountingAlloc needs Alloc {
        CountingAlloc.{
            inner: mem.FixedBufferAllocator.new(byte_cap),
            alloc_calls: 0usize,
            free_calls: 0usize,
            cur_live: 0usize,
            peak_live: 0usize,
        }
    }
}

impl mem.Allocator for CountingAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.alloc_calls = self.alloc_calls + 1usize
        self.cur_live = self.cur_live + 1usize
        if self.cur_live > self.peak_live {
            self.peak_live = self.cur_live
        }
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

enum EdgeErr {
    Fail(u32),
}

struct Big32 {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
}

struct PairBig {
    tag: u32,
    v: Vec[u8],
    big: Big32,
}

enum DropVar0 {
    Owned(Vec[u8]),
    Empty,
}

fn make_vec(n: usize, seed: u8) -> Vec[u8] needs Alloc {
    var out = Vec.[u8].with_capacity(n + 1usize)
    for i in 0usize..n {
        Vec.push(inout out, seed +% u8.trunc(i))
    }
    move out
}

fn clone_vec(in src: Vec[u8]) -> Vec[u8] needs Alloc {
    var out = Vec.[u8].with_capacity(Vec.len(src) + 2usize)
    for i in 0usize..Vec.len(src) {
        Vec.push(inout out, src[i] +% 1u8)
    }
    move out
}

fn borrow_sum(in v: Vec[u8]) -> u64 {
    var acc: u64 = 0u64
    for i in 0usize..Vec.len(v) {
        acc = (acc *% 131u64) +% u64.from(v[i])
    }
    acc
}

fn consume_vec(v: Vec[u8]) -> u64 {
    borrow_sum(in v)
}

fn may_fail(do_fail: bool) -> i32 fails EdgeErr {
    if do_fail {
        fail EdgeErr.Fail(9u32)
    }
    40i32
}

// Soundness regression: scalar Mem2Reg state must not leak mutations from terminating defer/errdefer blocks.
fn scalar_errdefer_try(do_fail: bool) -> i32 fails EdgeErr {
    var c: i32 = 2i32
    errdefer { c = c +% 100i32 }
    let y = may_fail(do_fail)?
    c +% y
}

fn scalar_defer_early_return(cond: bool) -> i32 {
    var x: i32 = 10i32
    defer { x = x +% 50i32 }
    if cond {
        return 7i32
    }
    x
}

fn scalar_defer_loop_control() -> i32 {
    var acc: i32 = 0i32
    for i in 0i32..5i32 {
        defer { acc = acc +% 10i32 }
        if i == 1i32 {
            continue
        }
        if i == 3i32 {
            break
        }
        acc = acc +% (i +% 1i32)
    }
    acc
}

// Soundness regression: destructuring non-drop aggregate (>16B) out of droppable temp must copy before disarm.
fn make_pair_big(seed: u64) -> PairBig needs Alloc {
    PairBig.{
        tag: u32.trunc(seed),
        v: make_vec(4usize, u8.trunc(seed)),
        big: Big32.{ a: seed +% 1u64, b: seed +% 2u64, c: seed +% 3u64, d: seed +% 4u64 },
    }
}

fn destructure_pair_big(seed: u64) -> u64 needs Alloc {
    match make_pair_big(seed) {
        PairBig { tag, v, big } => {
            u64.from(tag) +% u64.from(Vec.len(v)) +% big.a +% big.b +% big.c +% big.d
        }
    }
}

// Soundness regression: bulk byte-push from inout fixed-size array parameter.
fn push_inout_arr(inout out: Vec[u8], inout arr: [u8; 32], start: usize, end: usize) needs Alloc {
    for j in start..end {
        Vec.push(inout out, arr[j])
    }
}

// Soundness regression: droppable temp defined outside an if branch passed by value inside one branch.
fn branch_move_outer_temp(cond: bool) -> u64 needs Alloc {
    let tmp = make_vec(5usize, 11u8)
    var res: u64 = 0u64
    if cond {
        res = consume_vec(move tmp)
    } else {
        res = u64.from(tmp[0usize]) +% u64.from(tmp[4usize])
    }
    res
}

// Soundness regression: unconditional single-arm match binding drops immediately on match exit.
fn single_arm_match_immediate_drop(in_branch: bool) -> u64 needs Alloc {
    var ca = CountingAlloc.new(32768usize)
    var out: u64 = 0u64
    with Alloc = ca {
        let n1 = match make_vec(5usize, 1u8) {
            v => Vec.len(v),
        }
        let n1b = match make_vec(7usize, 3u8) {
            vb => Vec.len(vb),
        }
        var n2: usize = 0usize
        if in_branch {
            n2 = match make_vec(6usize, 2u8) {
                v2 => Vec.len(v2),
            }
            n2 = n2 +% match make_vec(4usize, 4u8) {
                v3 => Vec.len(v3),
            }
        }
        out = u64.from(n1 +% n1b +% n2)
    }
    let expected_allocs: usize = if in_branch { 4usize } else { 2usize }
    assert((ca.alloc_calls == expected_allocs) and (ca.free_calls == expected_allocs))
    assert(ca.peak_live == 1usize)
    out
}

// Edge case: variant-0 droppable tagged enum conditional move and disarm.
fn variant0_cond_move(cond: bool) -> u64 needs Alloc {
    var e = DropVar0.Owned(make_vec(4usize, 3u8))
    if cond {
        match move e {
            DropVar0.Owned(v) => consume_vec(move v),
            DropVar0.Empty => 0u64,
        }
    } else {
        17u64
    }
}

// Edge case: self-referencing reassignment for String and Vec.
fn self_referencing_reassign() -> u64 needs Alloc {
    var s = String.from_str("hello")
    s = String.from_str(String.as_str(s))
    String.push_str(inout s, "_world")
    var v = make_vec(4usize, 10u8)
    v = clone_vec(in v)
    u64.from(String.len(s)) +% borrow_sum(in v)
}

// Edge case: nested with Alloc across normal exit, early return, loop break, and fail/?.
fn nested_with_alloc_inner(mode: i32) -> u64 needs Alloc fails EdgeErr {
    var outer_v = make_vec(4usize, 2u8)
    var inner_ca = CountingAlloc.new(32768usize)
    defer {
        assert((inner_ca.alloc_calls > 0usize) and (inner_ca.alloc_calls == inner_ca.free_calls))
        assert(inner_ca.cur_live == 0usize)
    }
    var acc: u64 = u64.from(outer_v[0usize])
    for step in 0i32..3i32 {
        with Alloc = inner_ca {
            var inner_v = make_vec(6usize, u8.trunc(step))
            acc = acc +% u64.from(inner_v[2usize])
            if mode == 1i32 {
                return acc +% 100u64
            }
            if mode == 2i32 {
                break
            }
            if mode == 3i32 {
                let _ = may_fail(true)?
            }
        }
        assert((inner_ca.alloc_calls > 0usize) and (inner_ca.alloc_calls == inner_ca.free_calls))
    }
    acc +% u64.from(Vec.len(outer_v))
}

fn test_nested_with_alloc(mode: i32) -> u64 needs Alloc {
    var outer_ca = CountingAlloc.new(131072usize)
    let res: u64 = {
        with Alloc = outer_ca {
            nested_with_alloc_inner(mode) catch |e| {
                match e {
                    EdgeErr.Fail(c) => u64.from(c),
                }
            }
        }
    }
    assert((outer_ca.alloc_calls > 0usize) and (outer_ca.alloc_calls == outer_ca.free_calls))
    assert(outer_ca.cur_live == 0usize)
    res
}

// Edge case: defer reading a droppable local declared before defer across normal, return, break, and fail/?.
fn defer_reads_droppable(mode: i32, inout sink: u64) -> u64 needs Alloc fails EdgeErr {
    var s = String.from_str("hello")
    defer { sink = sink +% u64.from(String.len(s)) }
    if mode == 1i32 {
        String.push_str(inout s, "!")
        return 11u64
    }
    for i in 0i32..3i32 {
        var row = make_vec(3usize, u8.trunc(i))
        defer { sink = sink +% u64.from(Vec.len(row)) }
        if mode == 2i32 {
            break
        }
        if mode == 3i32 {
            let _ = may_fail(true)?
        }
    }
    22u64
}

// Edge case: stack-promoted Vec and String within stack capacity and spilling past 256B into heap.
fn stack_promoted_small_and_spill(spill: bool) -> u64 needs Alloc {
    var pad: u64 = 1u64
    var v = Vec.[u8].new()
    var s = String.new()
    let count: usize = if spill { 320usize } else { 12usize }
    for i in 0usize..count {
        Vec.push(inout v, u8.trunc(i))
    }
    if spill {
        for _ in 0usize..40usize {
            String.push_str(inout s, "abcdefgh")
        }
    } else {
        String.push_str(inout s, "tiny")
    }
    pad = pad +% u64.from(Vec.len(v)) +% u64.from(String.len(s)) +% u64.from(v[count - 1usize])
    pad
}

fn run_stack_promoted_counted(spill: bool) -> u64 needs Alloc {
    var ca = CountingAlloc.new(65536usize)
    let val: u64 = {
        with Alloc = ca {
            stack_promoted_small_and_spill(spill)
        }
    }
    if spill {
        assert((ca.alloc_calls > 0usize) and (ca.alloc_calls == ca.free_calls) and (ca.cur_live == 0usize))
    } else {
        assert((ca.alloc_calls == 0usize) and (ca.free_calls == 0usize))
    }
    val
}

fn run_counted_edges(flag: bool) -> u64 needs Alloc {
    var ca = CountingAlloc.new(131072usize)
    let val: u64 = {
        with Alloc = ca {
            var acc: u64 = destructure_pair_big(100u64)
            var arr: [u8; 32] = [
                1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8,
                9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8, 16u8,
                17u8, 18u8, 19u8, 20u8, 21u8, 22u8, 23u8, 24u8,
                25u8, 26u8, 27u8, 28u8, 29u8, 30u8, 31u8, 32u8,
            ]
            var pushed = Vec.[u8].with_capacity(4usize)
            push_inout_arr(inout pushed, inout arr, 4usize, 24usize)
            acc = acc +% borrow_sum(in pushed)
            acc = acc +% branch_move_outer_temp(flag)
            acc = acc +% variant0_cond_move(flag)
            acc = acc +% self_referencing_reassign()
            // Borrowed in param receiving a droppable temp alongside by-value param.
            acc = acc +% borrow_sum(make_vec(4usize, 5u8))
            acc = acc +% consume_vec(make_vec(4usize, 5u8))
            // Bare discarded expression statement without let _.
            make_vec(3usize, 88u8)
            var sink: u64 = 0u64
            let d0 = defer_reads_droppable(0i32, inout sink) catch |_| { 0u64 }
            let d1 = defer_reads_droppable(1i32, inout sink) catch |_| { 0u64 }
            let d2 = defer_reads_droppable(2i32, inout sink) catch |_| { 0u64 }
            let d3 = defer_reads_droppable(3i32, inout sink) catch |_| { 77u64 }
            acc +% sink +% d0 +% d1 +% d2 +% d3
        }
    }
    assert((ca.alloc_calls > 0usize) and (ca.alloc_calls == ca.free_calls))
    val
}

fn main() -> i32 needs Alloc {
    let e0 = scalar_errdefer_try(false) catch |_| { -1i32 }
    let e1 = scalar_errdefer_try(true) catch |_| { -2i32 }
    io.println(e0)
    io.println(e1)
    io.println(scalar_defer_early_return(false))
    io.println(scalar_defer_early_return(true))
    io.println(scalar_defer_loop_control())
    io.println(single_arm_match_immediate_drop(false))
    io.println(single_arm_match_immediate_drop(true))
    io.println(test_nested_with_alloc(0i32))
    io.println(test_nested_with_alloc(1i32))
    io.println(test_nested_with_alloc(2i32))
    io.println(test_nested_with_alloc(3i32))
    io.println(run_stack_promoted_counted(false))
    io.println(run_stack_promoted_counted(true))
    io.println(run_counted_edges(false))
    io.println(run_counted_edges(true))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_drop_edge", kSrc);
}

bool parseHexUint64(std::string_view text, uint64_t& valueOut)
{
    if (text.empty()) {
        return false;
    }
    uint64_t acc = 0ULL;
    for (const char ch : text) {
        uint64_t digit = 0ULL;
        if (ch >= '0' && ch <= '9') {
            digit = static_cast<uint64_t>(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            digit = static_cast<uint64_t>(10 + (ch - 'a'));
        } else if (ch >= 'A' && ch <= 'F') {
            digit = static_cast<uint64_t>(10 + (ch - 'A'));
        } else {
            return false;
        }
        acc = (acc << 4U) | digit;
    }
    valueOut = acc;
    return true;
}

TEST(NativeLirBackendTest, FloatFmaSoftwareFallbackStaysWithinReservedFrameParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_fma_frame");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_fma_frame
import std/io as io

fn burn_stack(n: u64, seed: f64) -> f64 {
    if n == 0x7777_7777u64 { return 0.0 }
    var acc: u64 = n +% 17u64
    var f: f64 = seed
    for _ in 0u64..8u64 {
        acc = (acc *% 6364136223846793005u64) +% 1442695040888963407u64
        f = f + f64.from(acc & 0xFFFFu64) * 0.0001
    }
    f
}

fn lir_fma_multi(n: u64, a: f64, b: f64, c: f64, fx: f32, fy: f32, fz: f32) -> u64 {
    if n == 0x6767_6767u64 { return 0u64 }
    var acc64: f64 = c
    var acc32: f32 = fz
    for i in 0u64..n {
        let x64 = a + f64.from(i) * 0.0001
        let t64 = f64.fma(x64, b, acc64)
        let mid = burn_stack(i, t64)
        acc64 = f64.fma(mid, b - 0.00005, t64)
        let x32 = fx + f32.from(i) * 0.001f32
        let t32 = f32.fma(x32, fy, acc32)
        acc32 = f32.fma(t32, fy - 0.0005f32, x32)
    }
    if n == 0x6868_6868u64 { return 1u64 }
    bitcast.[u64](acc64) ^ u64.from(bitcast.[u32](acc32))
}

fn main() -> i32 {
    io.println(lir_fma_multi(4u64, 1.0000000000000002, 1.0000000000000002, -1.0, 1.0000001f32, 1.0000001f32, -1.0f32))
    io.println(lir_fma_multi(3u64, 2.5, -4.25, 0.125, 2.5f32, -4.25f32, 0.125f32))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_fma_frame", kSrc);

    const auto natBin = guard.path() / "lir_fma_frame_native";
    const auto cBin = guard.path() / "lir_fma_frame_c11";
    const auto softBin = guard.path() / "lir_fma_frame_soft";

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        const size_t startPos = dis.find("0x67676767");
        ASSERT_NE(startPos, std::string::npos) << "missing lir_fma_multi start sentinel";
        const size_t endPos = dis.find("0x68686868", startPos);
        ASSERT_NE(endPos, std::string::npos) << "missing lir_fma_multi end sentinel";
        const size_t proPos = dis.rfind("mov    rbp,rsp", startPos);
        ASSERT_NE(proPos, std::string::npos) << "missing lir_fma_multi prologue";

        const std::string_view fnWin(dis.data() + proPos, endPos - proPos);
        EXPECT_NE(fnWin.find("\tcall "), std::string_view::npos) << "expected non-leaf call in lir_fma_multi:\n"
                                                                 << fnWin;
        EXPECT_NE(fnWin.find("\tvfmadd231sd "), std::string_view::npos) << "expected f64 FMA3 in lir_fma_multi";
        EXPECT_NE(fnWin.find("\tvfmadd231ss "), std::string_view::npos) << "expected f32 FMA3 in lir_fma_multi";

        const std::string_view prologueWin(dis.data() + proPos, startPos - proPos);
        uint64_t pushedCalleeBytes = 0ULL;
        const char* const kCalleePushes[] = {"\tpush   rbx", "\tpush   r12", "\tpush   r13", "\tpush   r14",
                                             "\tpush   r15"};
        for (const char* needle : kCalleePushes) {
            pushedCalleeBytes += static_cast<uint64_t>(countSubstringLines(prologueWin, needle)) * 8ULL;
        }

        const size_t subPos = prologueWin.find("sub    rsp,0x");
        ASSERT_NE(subPos, std::string_view::npos) << "expected sub rsp in lir_fma_multi prologue:\n" << prologueWin;
        const size_t hexStart = subPos + 13U;
        size_t hexEnd = hexStart;
        while (hexEnd < prologueWin.size()
               && ((prologueWin[hexEnd] >= '0' && prologueWin[hexEnd] <= '9')
                   || (prologueWin[hexEnd] >= 'a' && prologueWin[hexEnd] <= 'f')
                   || (prologueWin[hexEnd] >= 'A' && prologueWin[hexEnd] <= 'F'))) {
            ++hexEnd;
        }
        uint64_t subBytes = 0ULL;
        ASSERT_TRUE(parseHexUint64(prologueWin.substr(hexStart, hexEnd - hexStart), subBytes));
        const uint64_t reservedBytes = pushedCalleeBytes + subBytes;
        EXPECT_GE(reservedBytes, 88ULL);

        uint64_t maxRbpOff = 0ULL;
        size_t scan = 0U;
        while (true) {
            const size_t hit = fnWin.find("[rbp-0x", scan);
            if (hit == std::string_view::npos) {
                break;
            }
            const size_t oStart = hit + 7U;
            size_t oEnd = oStart;
            while (oEnd < fnWin.size() && fnWin[oEnd] != ']') {
                ++oEnd;
            }
            uint64_t offVal = 0ULL;
            ASSERT_TRUE(parseHexUint64(fnWin.substr(oStart, oEnd - oStart), offVal))
                << "failed to parse offset in: " << fnWin.substr(hit, 16U);
            maxRbpOff = std::max(maxRbpOff, offVal);
            scan = oEnd;
        }
        EXPECT_GT(maxRbpOff, 0ULL);
        EXPECT_LE(maxRbpOff, reservedBytes) << "LI_FFMA software fallback referenced [rbp-0x" << std::hex << maxRbpOff
                                            << "] below reserved frame of 0x" << reservedBytes << std::dec;
    }

    // Force the SSE2 software FMA fallback by patching the CPUID AVX2/FMA flag store in _start from 1 to 0.
    std::string elfBytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(natBin, elfBytes));
    const std::string kCpuidStore("\x41\xC6\x81\x80\x00\x00\x00\x01", 8U);
    const size_t patchPos = elfBytes.find(kCpuidStore);
    ASSERT_NE(patchPos, std::string::npos) << "expected CPUID AVX2/FMA flag store in _start";
    EXPECT_EQ(elfBytes.find(kCpuidStore, patchPos + 1U), std::string::npos);
    elfBytes[patchPos + 7U] = '\x00';
    {
        std::ofstream outFile(softBin, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(outFile.is_open());
        outFile.write(elfBytes.data(), static_cast<std::streamsize>(elfBytes.size()));
        ASSERT_TRUE(outFile.good());
    }
    std::filesystem::permissions(softBin,
                                 std::filesystem::perms::owner_read | std::filesystem::perms::owner_write
                                     | std::filesystem::perms::owner_exec);

    const ProcResult cRun = runCommand({cBin.string()});
    const ProcResult softRun = runCommand({softBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    ASSERT_EQ(softRun.exitCode, 0) << softRun.stderrText;
    EXPECT_TRUE(softRun.stderrText.empty()) << softRun.stderrText;
    EXPECT_EQ(softRun.stdoutText, cRun.stdoutText);
}

TEST(NativeLirBackendTest, TableSoaIdColumnSlicesAndDropCountingParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_table");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_table_test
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

table UnusedBefore {
    x: i32,
}

table OwnedOnly {
    label: String,
    tag: u32,
}

table Entity {
    id_val: i32,
    hp: i64,
}

table OwnedRow {
    tag: u32,
    label: String,
    vals: Vec[u8],
}

enum TErr {
    Abort,
}

fn sum_dense_slice(s: view [i64]) -> i64 {
    var acc: i64 = 0i64
    for i in 0usize..Slice.len(s) {
        acc = acc +% s[i]
    }
    acc
}

fn borrow_table_len(in t: Entity) -> usize {
    Table.len(t)
}

fn leaf_fp_call(x: f64) -> f64 {
    var acc: f64 = x
    for _ in 0u32..2u32 {
        acc = acc + 0.5f64
    }
    acc
}

// AST-emitted function with live call-crossing XMM locals defined before LIR table functions.
fn ast_xmm_predecessor(a: f64, b: f64) -> f64 {
    let f: fn(f64) -> f64 = |v: f64| -> f64 { v + a }
    let x1 = a * 1.25f64 + b
    let x2 = b * 2.5f64 - a
    let x3 = leaf_fp_call(x1)
    let x4 = f(x2)
    x1 + x2 + x3 + x4
}

fn run_entity_lifecycle() -> i64 needs Alloc {
    var t = Entity.new(2usize)
    assert(Table.is_empty(t))
    let null_id = Id.[Entity].NULL
    assert(!Table.is_alive(t, null_id))
    assert(!Table.remove(inout t, null_id))
    Table.reserve(inout t, 12usize)
    assert(Table.capacity(t) >= 12usize)

    let id0 = Table.insert(inout t, Entity.{ id_val: 10, hp: 100i64 })
    let id1 = Table.insert(inout t, Entity.{ id_val: 20, hp: 200i64 })
    let idx2 = Table.push(inout t, Entity.{ id_val: 30, hp: 300i64 })
    assert((id0 != null_id) and (id0 == id0) and (id0 != id1))
    assert((Table.len(t) == 3usize) and (borrow_table_len(in t) == 3usize) and (idx2 == 2usize))
    assert(!Table.is_empty(t))

    // Exercise discarded Table.get so opt_ptr can live in RAX without clobbering.
    let _ = Table.get(t, id1)
    let _ = Table.get(t, null_id)

    // Dense column slice projection and iteration.
    let dense_hp = sum_dense_slice(t.col.hp)
    let row1_sum: i64 = match Table.get(t, id1) {
        .Some(r) => i64.from(r.id_val) +% r.hp,
        .None => -1i64,
    }

    // Remove id0 to make the table sparse. Verify direct sparse indexing on alive slot 1 still works.
    assert(Table.remove(inout t, id0))
    assert(!Table.remove(inout t, id0))
    assert(!Table.is_alive(t, id0))
    assert(Table.is_alive(t, id1))
    let stale_get: i64 = match Table.get(t, id0) {
        .Some(_) => -999i64,
        .None => 7i64,
    }
    let sparse_hp1 = t.col.hp[1usize] +% 50i64

    // Re-insert reuses slot 0 with a new generation. The old id0 remains dead.
    let id3 = Table.insert(inout t, Entity.{ id_val: 40, hp: 400i64 })
    assert((id3 != id0) and Table.is_alive(t, id3) and (!Table.is_alive(t, id0)))
    let dense_after_reuse = sum_dense_slice(t.col.hp)

    Table.clear(inout t)
    assert(Table.is_empty(t) and (!Table.is_alive(t, id1)) and (!Table.is_alive(t, id3)))
    dense_hp +% row1_sum +% stale_get +% sparse_hp1 +% dense_after_reuse
}

fn owned_table_with_fail(should_fail: bool, inout log: Vec[u32]) -> u64 needs Alloc fails TErr {
    var ot = OwnedRow.new(2usize)
    defer { Vec.push(inout log, 10u32) }
    errdefer { Vec.push(inout log, 20u32) }
    var ids = Vec.[Id[OwnedRow]].with_capacity(6usize)
    var mark_acc: u64 = 0x7272_7272u64
    for i in 0u32..5u32 {
        var lb = String.fmt("row_{}", i)
        var vs = Vec.[u8].with_capacity(4usize)
        Vec.push(inout vs, u8.trunc(i +% 1u32))
        let id = Table.insert(inout ot, OwnedRow.{ tag: i *% 10u32, label: move lb, vals: move vs })
        Vec.push(inout ids, id)
        mark_acc = mark_acc ^ u64.from(i)
    }
    var lir_probe: u32 = 0x1020_3040u32
    let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
    mark_acc = mark_acc +% u64.from(lir_folded)
    mark_acc = mark_acc ^ 0x7373_7373u64
    assert(Table.remove(inout ot, ids[1usize]))
    assert(Table.remove(inout ot, ids[3usize]))
    if should_fail {
        fail TErr.Abort
    }
    let alive_tag = u64.from(ot.col.tag[2usize])
    Table.clear(inout ot)
    alive_tag +% u64.from(Table.len(ot)) +% (mark_acc & 0xFFu64)
}

fn drop_standalone_table_row() -> u32 needs Alloc {
    var vs = Vec.[u8].with_capacity(8usize)
    Vec.push(inout vs, 42u8)
    let standalone = OwnedRow.{ tag: 55u32, label: String.from_str("drop_standalone_row"), vals: move vs }
    let distinct_idx_row = OwnedOnly.{ label: String.from_str("drop_owned_only_row"), tag: 11u32 }
    standalone.tag +% distinct_idx_row.tag
}

fn run_owned_table_counted() -> u64 needs Alloc {
    var ca = CountingAlloc.new(262144usize)
    let total: u64 = {
        with Alloc = ca {
            let row_tag = drop_standalone_table_row()
            var log = Vec.[u32].new()
            let ok_v = owned_table_with_fail(false, inout log) catch |_| { 0u64 }
            let fail_v = owned_table_with_fail(true, inout log) catch |_| { 77u64 }
            var acc: u64 = ok_v +% fail_v +% u64.from(row_tag)
            for i in 0usize..Vec.len(log) {
                acc = (acc *% 100u64) +% u64.from(log[i])
            }
            acc
        }
    }
    assert((ca.alloc_calls > 0usize) and (ca.alloc_calls == ca.free_calls) and (ca.cur_live == 0usize))
    total
}

fn main() -> i32 needs Alloc {
    io.println(i64.trunc(ast_xmm_predecessor(1.5f64, 2.5f64) * 100.0f64))
    io.println(run_entity_lifecycle())
    io.println(run_owned_table_counted())
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_table_test", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_table_test_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x72727272", "0x73737373");
        ASSERT_FALSE(fnWin.empty()) << "missing owned_table_with_fail sentinel window";
        expectLirMem2RegConstFold(fnWin, "owned_table_with_fail");
    }

    // Verify sparse column slice materialization and dead-slot direct indexing both trap with OOB parity.
    constexpr std::string_view kSparseSliceTrap = R"(module lir_table_sparse_slice_trap
table E { x: i32 }
fn read_slice(s: view [i32]) -> i32 { s[0usize] }
fn main() -> i32 needs Alloc {
    var t = E.new(4usize)
    let a = Table.insert(inout t, E.{ x: 1 })
    let _ = Table.insert(inout t, E.{ x: 2 })
    let _ = Table.remove(inout t, a)
    read_slice(t.col.x)
}
)";
    constexpr std::string_view kDeadSlotTrap = R"(module lir_table_dead_slot_trap
table E { x: i32 }
fn main() -> i32 needs Alloc {
    var t = E.new(4usize)
    let a = Table.insert(inout t, E.{ x: 1 })
    let _ = Table.insert(inout t, E.{ x: 2 })
    let _ = Table.remove(inout t, a)
    t.col.x[0usize]
}
)";
    struct TrapCase
    {
        std::string_view name;
        std::string_view code;
        std::string_view c11Msg;
    };
    for (const auto& tc : std::array<TrapCase, 2>{{{"sparse_slice_trap", kSparseSliceTrap, "dense table"},
                                                   {"dead_slot_trap", kDeadSlotTrap, "not alive"}}}) {
        SCOPED_TRACE(tc.name);
        const auto sp = guard.path() / (std::string(tc.name) + ".stria");
        const auto nat = guard.path() / (std::string(tc.name) + "_nat");
        const auto c11 = guard.path() / (std::string(tc.name) + "_c11");
        if (!StriaTest::writeTextFile(sp, tc.code)) {
            ADD_FAILURE() << "failed to write " << sp;
            continue;
        }
        const ProcResult natBuild = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", sp.string(), "-o", nat.string()},
            {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        if (natBuild.exitCode != 0) {
            continue;
        }
        const ProcResult c11Build = runCommandWithEnv({STRIA_BIN_PATH, "build", sp.string(), "-o", c11.string()},
                                                      {{"STRIA_STD_DIR", stdDirString()}});
        EXPECT_EQ(c11Build.exitCode, 0) << c11Build.stderrText;
        if (c11Build.exitCode != 0) {
            continue;
        }
        const ProcResult nr = runCommand({nat.string()});
        const ProcResult cr = runCommand({c11.string()});
        EXPECT_NE(nr.exitCode, 0) << tc.name;
        EXPECT_NE(cr.exitCode, 0) << tc.name;
        EXPECT_NE(nr.stderrText.find("bounds"), std::string::npos) << tc.name << ": " << nr.stderrText;
        EXPECT_NE(cr.stderrText.find(tc.c11Msg), std::string::npos) << tc.name << ": " << cr.stderrText;
    }
}

TEST(NativeLirBackendTest, FormatInterpolationFmtToAndCoalesceParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_fmt");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_fmt_test
import std/io as io
import std/mem as mem

struct CountingAlloc {
    inner: mem.FixedBufferAllocator,
    alloc_calls: usize,
    free_calls: usize,
    cur_live: usize,
    peak_live: usize,
}

impl CountingAlloc {
    pub fn new(byte_cap: usize) -> CountingAlloc needs Alloc {
        CountingAlloc.{
            inner: mem.FixedBufferAllocator.new(byte_cap),
            alloc_calls: 0usize,
            free_calls: 0usize,
            cur_live: 0usize,
            peak_live: 0usize,
        }
    }
}

impl mem.Allocator for CountingAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.alloc_calls = self.alloc_calls + 1usize
        self.cur_live = self.cur_live + 1usize
        if self.cur_live > self.peak_live {
            self.peak_live = self.cur_live
        }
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

fn make_tag(k: u32) -> String needs Alloc {
    String.fmt("tag_{}", k)
}

fn opt_str(some: bool) -> Option[String] needs Alloc {
    if some {
        return Option.[String].Some(String.from_str("present"))
    }
    Option.[String].None
}

fn hash_bytes(s: Str) -> u64 {
    var h: u64 = 14695981039346656037u64
    for i in 0usize..Slice.len(s) {
        h = (h ^ u64.from(s[i])) *% 1099511628211u64
    }
    h
}

fn exercise_all_fmt_and_coalesce() -> u64 needs Alloc {
    var ca = CountingAlloc.new(262144usize)
    let out_hash: u64 = {
        with Alloc = ca {
            let b_t = true
            let b_f = false
            let i8v: i8 = -42i8
            let i16v: i16 = -1234i16
            let i32v: i32 = -987654i32
            let i64v: i64 = -1234567890123i64
            let u8v: u8 = 250u8
            let u16v: u16 = 65000u16
            let u32v: u32 = 4000000000u32
            let u64v: u64 = 18000000000000000000u64
            let f32v: f32 = 1.5f32
            let f64v: f64 = -2.25f64
            let base = String.from_str("owned")
            let full = String.fmt(
                "s={} o={} b={}/{} i={},{},{},{} u={},{},{},{} f={}/{}",
                "lit", base, b_t, b_f, i8v, i16v, i32v, i64v, u8v, u16v, u32v, u64v, f32v, f64v,
            )
            var h = hash_bytes(String.as_str(full))

            // Format temporary droppable Strings inside a loop and verify immediate drop keeps peak_live bounded.
            h = h ^ 0x7474_7474u64
            for i in 0u32..40u32 {
                let s = String.fmt("[{}:{}]", i, make_tag(i))
                h = h ^ hash_bytes(String.as_str(s))
            }
            var lir_probe: u32 = 0x1020_3040u32
            let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
            h = h +% u64.from(lir_folded)
            h = h ^ 0x7575_7575u64

            // fmt.to exact-fit and overflow paths plus ?? coalescing.
            var buf: [u8; 16] = [
                0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
                0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
            ]
            var dst = Slice.as_mut(inout buf)
            let ok_len = fmt.to(inout dst, "n={}!", 42i32) ?? 999usize
            assert(ok_len == 5usize)
            let ok_slice = Slice.sub(Slice.as_view(buf), 0usize, ok_len)
            assert(ok_slice == "n=42!")
            var dst2 = Slice.as_mut(inout buf)
            let ovf_len = fmt.to(inout dst2, "this_string_is_way_longer_than_16_{}", 12345i32) ?? 777usize
            assert(ovf_len == 777usize)

            // Coalesce on droppable Option[String] for both Some and None paths.
            let s_some = opt_str(true) ?? String.from_str("fallback")
            let s_none = opt_str(false) ?? String.from_str("fallback")
            assert(String.as_str(s_some) == "present")
            assert(String.as_str(s_none) == "fallback")
            h ^ u64.from(ok_len) ^ u64.from(ovf_len) ^ hash_bytes(String.as_str(s_some)) ^ hash_bytes(String.as_str(s_none))
        }
    }
    assert((ca.alloc_calls > 0usize) and (ca.alloc_calls == ca.free_calls) and (ca.cur_live == 0usize))
    assert(ca.peak_live < 16usize)
    out_hash
}

fn main() -> i32 needs Alloc {
    io.println(exercise_all_fmt_and_coalesce())
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_fmt_test", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_fmt_test_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x74747474", "0x75757575");
        ASSERT_FALSE(fnWin.empty()) << "missing exercise_all_fmt_and_coalesce sentinel window";
        expectLirMem2RegConstFold(fnWin, "exercise_all_fmt_and_coalesce");
    }
}

TEST(NativeLirBackendTest, ScratchBumpArenaTempVecTempStrAndWithScratchParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_scratch");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_scratch_test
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

enum SErr {
    Boom,
}

fn scratch_helper(n: u32) -> u64 needs Scratch {
    var tv = TempVec.[u32].with_capacity(4usize)
    assert(TempVec.is_empty(tv) and (TempVec.capacity(tv) >= 4usize))
    TempVec.reserve(inout tv, 8usize)
    var mark_acc: u64 = 0x7676_7676u64
    for i in 0u32..n {
        TempVec.push(inout tv, i *% 3u32)
        mark_acc = mark_acc ^ u64.from(i)
    }
    var lir_probe: u32 = 0x1020_3040u32
    let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
    mark_acc = mark_acc +% u64.from(lir_folded)
    mark_acc = mark_acc ^ 0x7777_7777u64
    TempVec.insert(inout tv, 1usize, 99u32)
    let rem0 = TempVec.remove(inout tv, 2usize)
    let rem1 = TempVec.swap_remove(inout tv, 0usize)
    TempVec.resize(inout tv, 6usize, 7u32)
    let extra: [u32; 2] = [11u32, 13u32]
    TempVec.extend_from_slice(inout tv, Slice.as_view(extra))
    let popped = TempVec.pop(inout tv) ?? 0u32
    TempVec.truncate(inout tv, 5usize)
    let msl = TempVec.as_mut_slice(inout tv)
    msl[0usize] = msl[0usize] +% 5u32
    var acc: u64 = u64.from(rem0) +% u64.from(rem1) +% u64.from(popped) +% (mark_acc & 0xFFu64)
    let rsl = TempVec.as_slice(tv)
    for i in 0usize..Slice.len(rsl) {
        acc = (acc *% 31u64) +% u64.from(rsl[i])
    }
    TempVec.clear(inout tv)
    assert(TempVec.is_empty(tv))

    var ts = TempStr.from_str("hi")
    TempStr.push_str(inout ts, "_stria")
    TempStr.push_char(inout ts, 33u32)
    TempStr.push_char(inout ts, 0x03BBu32)
    let tf = TempStr.fmt("[{}:{}]", TempStr.len(ts), ts)
    let bytes = TempStr.as_bytes(tf)
    for i in 0usize..Slice.len(bytes) {
        acc = (acc *% 131u64) +% u64.from(bytes[i])
    }
    TempStr.clear(inout ts)
    assert(TempStr.is_empty(ts))
    acc
}

fn early_exit_scratch(inout arena: BumpArena, mode: i32) -> u64 needs Alloc fails SErr {
    with Scratch = inout arena {
        var tv = TempVec.[u64].with_capacity(16usize)
        TempVec.push(inout tv, 42u64)
        if mode == 1 {
            return 100u64 +% tv[0usize]
        }
        if mode == 2 {
            fail SErr.Boom
        }
        // Nested with Scratch inside loop with break/continue.
        var inner = BumpArena.new(2048usize)
        var sum: u64 = 0u64
        for i in 0u32..6u32 {
            let mark = BumpArena.used_bytes(inner)
            with Scratch = inout inner {
                var s = TempStr.fmt("iter_{}", i)
                sum = sum +% u64.from(TempStr.len(s))
                if i == 2u32 { continue }
                if i == 4u32 { break }
                sum = sum +% 10u64
            }
            assert(BumpArena.used_bytes(inner) == mark)
        }
        sum +% scratch_helper(5u32)
    }
}

fn run_scratch_counted() -> u64 needs Alloc {
    var ca = CountingAlloc.new(262144usize)
    let total: u64 = {
        with Alloc = ca {
            var arena = BumpArena.new(8192usize)
            assert((BumpArena.capacity(arena) == 8192usize) and (BumpArena.used_bytes(arena) == 0usize))
            assert(BumpArena.remaining(arena) == 8192usize)

            let r0 = early_exit_scratch(inout arena, 0) catch |_| { 0u64 }
            assert(BumpArena.used_bytes(arena) == 0usize)
            let r1 = early_exit_scratch(inout arena, 1) catch |_| { 0u64 }
            assert(BumpArena.used_bytes(arena) == 0usize)
            let r2 = early_exit_scratch(inout arena, 2) catch |_| { 555u64 }
            assert(BumpArena.used_bytes(arena) == 0usize)

            // Verify BumpArena.reset works cleanly on an arena after scoped scratch activity.
            with Scratch = inout arena {
                var tv = TempVec.[u8].with_capacity(64usize)
                TempVec.push(inout tv, 7u8)
                assert(TempVec.len(tv) == 1usize)
            }
            BumpArena.reset(inout arena)
            assert((BumpArena.used_bytes(arena) == 0usize) and (BumpArena.remaining(arena) == 8192usize))
            r0 ^ r1 ^ r2
        }
    }
    assert((ca.alloc_calls > 0usize) and (ca.alloc_calls == ca.free_calls) and (ca.cur_live == 0usize))
    total
}

fn main() -> i32 needs Alloc {
    io.println(run_scratch_counted())
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_scratch_test", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_scratch_test_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x76767676", "0x77777777");
        ASSERT_FALSE(fnWin.empty()) << "missing scratch_helper sentinel window";
        expectLirMem2RegConstFold(fnWin, "scratch_helper");
    }
}

TEST(NativeLirBackendTest, VecContainerOpsByteLitNumericConstAssertAndQueryIrParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_vec_cont");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_vec_cont_test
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

@flat
struct Pair {
    a: i32,
    b: f64,
}

fn check_byte_lits_and_numeric_consts(ch: u8) -> u64 {
    let one = [ch]
    let two: [u8; 2] = ['B', 'C']
    var mut_sl = Slice.as_view(one)
    let b_before = Slice.as_view(mut_sl)[0usize]
    mut_sl = Slice.as_view(two)
    let v_after = Slice.as_view(mut_sl)
    assert((b_before == ch) and (v_after[0usize] == 'B') and (Slice.len(v_after) == 2usize))
    let s = Slice.as_view(one)
    assert(!Slice.is_empty(s))
    let empty_s = Slice.sub(s, 0usize, 0usize)
    assert(Slice.is_empty(empty_s))
    let nl: u8 = '\n'
    let hex_b: u8 = '\x7f'
    let imax = i32.MAX
    let imin = i32.MIN
    let umax = u64.MAX
    let eps_ok = f64.EPSILON > 0.0f64
    assert(eps_ok)
    assert((s == "A") and (s != "B") and (s != "AA") and (empty_s == ""))
    u64.from(s[0usize]) +% u64.from(nl) +% u64.from(hex_b) +% u64.from(u32.trunc(imax)) +%
        u64.from(u32.trunc(bitcast.[u32](imin))) +% (umax & 0xFFu64)
}

fn exercise_vec_containers() -> u64 needs Alloc {
    var ca = CountingAlloc.new(262144usize)
    let res: u64 = {
        with Alloc = ca {
            // Stack-promoted small Vec with resize + extend_from_slice.
            var small = Vec.[u8].with_capacity(16usize)
            Vec.resize(inout small, 4usize, 'z')
            let tail: [u8; 3] = ['a', 'b', 'c']
            Vec.extend_from_slice(inout small, Slice.as_view(tail))
            assert(Vec.len(small) == 7usize)

            // Heap Vec with insert, remove, swap_remove, and aggregate elements.
            var pv = Vec.[Pair].new()
            Vec.resize(inout pv, 3usize, Pair.{ a: 5, b: 1.25f64 })
            Vec.insert(inout pv, 0usize, Pair.{ a: 1, b: 2.5f64 })
            Vec.insert(inout pv, 2usize, Pair.{ a: 9, b: 3.5f64 })
            let r0 = Vec.remove(inout pv, 1usize)
            let r1 = Vec.swap_remove(inout pv, 0usize)
            Vec.resize(inout pv, 1usize, Pair.{ a: 0, b: 0.0f64 })
            assert(Vec.len(pv) == 1usize)
            var fpv = Vec.[f64].new()
            Vec.resize(inout fpv, 4usize, 2.5f64)
            let fr = Vec.swap_remove(inout fpv, 1usize)

            // Exercise insert, remove, swap_remove, and truncate shrink on a droppable String Vec.
            var sv = Vec.[String].new()
            Vec.push(inout sv, String.from_str("zero"))
            Vec.push(inout sv, String.from_str("two"))
            Vec.insert(inout sv, 1usize, String.from_str("one"))
            let removed_s = Vec.remove(inout sv, 1usize)
            assert(String.as_str(removed_s) == "one")
            let swapped_s = Vec.swap_remove(inout sv, 0usize)
            assert(String.as_str(swapped_s) == "zero")
            assert((Vec.len(sv) == 1usize) and (String.as_str(sv[0usize]) == "two"))
            Vec.push(inout sv, String.from_str("drop_a"))
            Vec.push(inout sv, String.from_str("drop_b"))
            Vec.truncate(inout sv, 1usize)
            assert((Vec.len(sv) == 1usize) and (String.as_str(sv[0usize]) == "two"))

            var scan_acc: u64 = u64.from(small[0usize]) ^ 0x7878_7878u64
            var lir_probe: u32 = 0x1020_3040u32
            let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
            scan_acc = scan_acc +% u64.from(lir_folded)
            scan_acc = scan_acc ^ 0x7979_7979u64

            u64.from(small[0usize]) +% u64.from(small[6usize]) +% u64.from(u32.trunc(r0.a +% r1.a)) +%
                u64.from(i64.trunc(r0.b + r1.b + fr)) +% u64.from(String.len(removed_s) +% String.len(swapped_s)) +%
                (scan_acc & 0xFFu64)
        }
    }
    assert((ca.alloc_calls > 0usize) and (ca.alloc_calls == ca.free_calls) and (ca.cur_live == 0usize))
    res
}

fn main() -> i32 needs Alloc {
    io.println(check_byte_lits_and_numeric_consts('A'))
    io.println(exercise_vec_containers())
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_vec_cont_test", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_vec_cont_test_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x78787878", "0x79797979");
        ASSERT_FALSE(fnWin.empty()) << "missing exercise_vec_containers sentinel window";
        expectLirMem2RegConstFold(fnWin, "exercise_vec_containers");
    }

    // Verify assert(false) traps with identical stderr message in both native and C11.
    constexpr std::string_view kAssertTrap = R"(module lir_assert_trap
fn check_val(x: i32) -> i32 {
    assert(x > 0)
    x
}
fn main() -> i32 {
    check_val(0)
}
)";
    const auto ap = guard.path() / "lir_assert_trap.stria";
    const auto anat = guard.path() / "lir_assert_trap_nat";
    const auto ac11 = guard.path() / "lir_assert_trap_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(ap, kAssertTrap));
    ASSERT_EQ(
        runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", ap.string(), "-o", anat.string()},
                          {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}})
            .exitCode,
        0);
    ASSERT_EQ(runCommandWithEnv({STRIA_BIN_PATH, "build", ap.string(), "-o", ac11.string()},
                                {{"STRIA_STD_DIR", stdDirString()}})
                  .exitCode,
              0);
    const ProcResult anr = runCommand({anat.string()});
    const ProcResult acr = runCommand({ac11.string()});
    EXPECT_NE(anr.exitCode, 0);
    EXPECT_NE(acr.exitCode, 0);
    EXPECT_NE(anr.stderrText.find("assertion failed"), std::string::npos) << anr.stderrText;
    EXPECT_NE(acr.stderrText.find("assertion failed"), std::string::npos) << acr.stderrText;

    // Verify stria-bootstrap vs self-hosted native query ir --json parity across all new RVSDG ops.
    constexpr std::string_view kIrParitySrc = R"(module lir_tfs_ir_parity
table Row { k: u32, v: i32 }
fn all_tfs_ops(x: i32) -> u64 needs Alloc {
    assert(x >= 0)
    var t = Row.new(4usize)
    Table.reserve(inout t, 8usize)
    let id = Table.insert(inout t, Row.{ k: 3u32, v: x })
    let _ = Table.is_alive(t, id)
    let _ = Table.get(t, id)
    let c0 = t.col.k[0usize]
    let _ = Table.remove(inout t, id)
    Table.clear(inout t)
    var arr: [u8; 4] = ['a', 'b', 'c', 'd']
    var v = Vec.[u8].new()
    Vec.resize(inout v, 2usize, 'x')
    Vec.extend_from_slice(inout v, Slice.as_view(arr))
    Vec.insert(inout v, 0usize, 'y')
    let _ = Vec.swap_remove(inout v, 0usize)
    let s = String.fmt("v={}", x)
    var arena = BumpArena.new(1024usize)
    var used: usize = 0usize
    with Scratch = inout arena {
        var tv = TempVec.[u8].new()
        TempVec.push(inout tv, 'z')
    }
    used = BumpArena.used_bytes(arena)
    BumpArena.reset(inout arena)
    u64.from(c0) +% u64.from(String.len(s)) +% u64.from(used) +% u64.from(Table.len(t))
}
fn main() -> i32 needs Alloc { i32.trunc(all_tfs_ops(1)) }
)";
    const auto irPath = guard.path() / "lir_tfs_ir_parity.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(irPath, kIrParitySrc));
    const ProcResult irBoot = runCommandWithEnv(
        {STRIA_BIN_PATH, "query", "ir", irPath.string(), "all_tfs_ops", "--json"}, {{"STRIA_STD_DIR", stdDirString()}});
    const ProcResult irSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", irPath.string(), "all_tfs_ops", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(irBoot.exitCode, 0) << irBoot.stderrText;
    ASSERT_EQ(irSelf.exitCode, 0) << irSelf.stderrText;
    const auto normalizeKnownBootTypeSpellings = [](std::string json) {
        const auto replaceAll = [](std::string& text, std::string_view from, std::string_view to) {
            std::size_t pos = 0;
            while ((pos = text.find(from, pos)) != std::string::npos) {
                text.replace(pos, from.size(), to);
                pos += to.size();
            }
        };
        // Normalize pre-existing C++ vs self-hosted type-printer spellings while preserving mutability and all other
        // types.
        replaceAll(json, "\"type\":\"Row\"", "\"type\":\"Table[Row]\"");
        replaceAll(json, "\"type\":\"Row.Row\"", "\"type\":\"Row\"");
        replaceAll(json, "\"type\":\"Option[Row.Row]\"", "\"type\":\"Option[Row]\"");
        replaceAll(json, "\"type\":\"str\"", "\"type\":\"Str\"");
        replaceAll(json, "\"type\":\"!\"", "\"type\":\"Never\"");
        return json;
    };
    EXPECT_EQ(normalizeKnownBootTypeSpellings(irBoot.stdoutText), irSelf.stdoutText);
    for (const char* opTag :
         {"\"WithScratch\"", "\"Assert\"", "\"SliceFromArray\"", "\"VecResize\"", "\"VecExtendSlice\"", "\"VecInsert\"",
          "\"VecRemove\"", "\"FmtCall\"", "\"BumpArenaNew\"", "\"BumpArenaReset\"", "\"BumpArenaQuery\"",
          "\"TableNew\"", "\"TableQuery\"", "\"TableClear\"", "\"TableReserve\"", "\"TableInsert\"", "\"TableRemove\"",
          "\"TableGet\"", "\"TableCol\""}) {
        EXPECT_NE(irBoot.stdoutText.find(opTag), std::string::npos) << "Bootstrap missing RVSDG op " << opTag;
        EXPECT_NE(irSelf.stdoutText.find(opTag), std::string::npos) << "Self-host missing RVSDG op " << opTag;
    }
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irSelf.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irSelf.stdoutText;
}

TEST(NativeLirBackendTest, LirNumericBitFloatEndianCastAndStrMatchParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_num_endian");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_num_endian
import std/io as io

const TAG_STR: Str = "alpha"

fn exercise_numeric_and_endian(a: u32, b: u32, si: i32, f: f64, f32v: f32) -> u64 {
    var acc: u64 = u64.from(a) ^ 0x6161_6161u64
    var lir_probe: u32 = 0x1020_3040u32
    let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
    acc = acc +% u64.from(lir_folded)

    // Bit builtins across widths.
    let il0 = u32.ilog2(a | 1u32)
    let il1 = u64.ilog2(u64.from(a) | 1u64)
    let np2 = u32.next_power_of_two(a & 1023u32)
    let rl = u32.rotl(a, 5u32)
    let rr = u32.rotr(b, 7u32)
    let bs16 = u16.bswap(u16.trunc(a))
    let bs32 = u32.bswap(a)
    let bs64 = u64.bswap(u64.from(a) | (u64.from(b) << 32u64))
    let cl0 = u32.clz(a | 1u32)
    let ct0 = u32.ctz(a | 0xFFu32)
    let pc0 = u32.popcnt(a ^ b)
    acc = acc +% u64.from(il0) +% u64.from(il1) +% u64.from(np2) +% u64.from(rl ^ rr ^ bs32) +%
        u64.from(bs16) +% bs64 +% u64.from(cl0 +% ct0 +% pc0)

    // Checked arithmetic, Euclidean/ceil division, and wide multiply.
    let ca_ok = u32.checked_add(a, b) ?? 99u32
    let ca_ov = u32.checked_add(0xFFFF_FFFFu32, 1u32) ?? 77u32
    let cs_ok = i32.checked_sub(si, 5) ?? -1
    let cs_ov = i32.checked_sub(i32.MIN, 1) ?? -2
    let cm_ok = u64.checked_mul(u64.from(a), u64.from(b)) ?? 0u64
    let cm_ov = u64.checked_mul(u64.MAX, 2u64) ?? 55u64
    let cd_ok = i32.checked_div(si, 3) ?? 0
    let cd_z = i32.checked_div(si, 0) ?? 13
    let cr_ok = u32.checked_rem(a, b | 1u32) ?? 0u32
    let cr_z = u32.checked_rem(a, 0u32) ?? 19u32
    let dc = u32.div_ceil(a, b | 1u32)
    let de = i32.div_euclid(si, 5)
    let re = i32.rem_euclid(si, 5)
    let mw_u = u32.mul_wide(a, b)
    let mw_i = i32.mul_wide(si, -7)
    acc = acc +% u64.from(ca_ok +% ca_ov +% cr_ok +% cr_z +% dc) +% cm_ok +% cm_ov +%
        u64.from(u32.trunc(cs_ok +% cs_ov +% cd_ok +% cd_z +% de +% re)) +% mw_u +% bitcast.[u64](mw_i)

    // Float classify and rounding builtins.
    let nan64 = f64.from_bits(0x7FF8_0000_0000_0001u64)
    let inf64 = f64.from_bits(0x7FF0_0000_0000_0000u64)
    assert(f64.is_nan(nan64) and (!f64.is_finite(nan64)) and (!f64.is_infinite(nan64)))
    assert(f64.is_infinite(inf64) and (!f64.is_finite(inf64)) and (!f64.is_nan(inf64)))
    assert(f64.is_finite(f) and (!f64.is_nan(f)) and (!f64.is_infinite(f)))
    let r_sum = f64.trunc(f) + f64.floor(f) + f64.ceil(f) + f64.round(f)
    let r32_sum = f32.trunc(f32v) + f32.floor(f32v) + f32.ceil(f32v) + f32.round(f32v)
    acc = acc +% u64.from(u32.trunc(i32.trunc(r_sum))) +% u64.from(u32.trunc(i32.trunc(r32_sum)))

    // Endian conversions, try_from, and saturating float-to-int casts.
    let u16b = u16_be.to_native(u16_be.from(u16.trunc(a)))
    let u32b = u32_be.to_native(u32_be.from(a))
    let u64b = u64_be.to_native(u64_be.from(u64.from(a)))
    let i32l = i32_le.to_native(i32_le.from(si))
    let tf_ok = u8.try_from(a & 0x7Fu32) ?? 0u8
    let tf_no = u8.try_from(300u32) ?? 222u8
    let tf_neg = u16.try_from(-5i32) ?? 111u16
    let sat0 = f32.to_i32_sat(1.0e20f32)
    let sat1 = f32.to_i32_sat(-1.0e20f32)
    let sat2 = f32.to_i32_sat(f32.from_bits(0x7FC0_0001u32))
    let sat3 = f64.to_i64_sat(1.0e30)
    let sat4 = f64.to_i64_sat(-1.0e30)
    let sat5 = f32.to_i32_sat(f32v * 100.0f32)
    let sat6 = f64.to_i64_sat(nan64)
    acc = acc +% u64.from(u16b) +% u64.from(u32b) +% u64b +% u64.from(u32.trunc(i32l)) +%
        u64.from(tf_ok +% tf_no) +% u64.from(tf_neg) +%
        u64.from(u32.trunc(sat0 +% sat1 +% sat2 +% sat5)) +% bitcast.[u64](sat3 +% sat4 +% sat6)

    // String equality, match on Str, CV_STR, and signed nonneg optimization soundness.
    let neg64: i64 = i64.from(si)
    assert((neg64 >= 0i64) == (si >= 0))
    let sel_neg_l: i64 = if neg64 < -50i64 { 0i64 } else { neg64 }
    let sel_neg_r: i64 = if -50i64 < neg64 { neg64 } else { 0i64 }
    assert((sel_neg_l == neg64) and ((sel_neg_l >= 0i64) == (si >= 0)))
    assert((sel_neg_r == neg64) and ((sel_neg_r >= 0i64) == (si >= 0)))
    let s1: Str = TAG_STR
    let s2: Str = "beta"
    assert((s1 != s2) and (s1 == "alpha") and (s2 == "beta"))
    let mv: u64 = match s1 {
        "beta" => 1u64,
        "alpha" => 42u64,
        _ => 0u64,
    }
    acc = acc +% mv +% bitcast.[u64](sel_neg_l +% sel_neg_r)
    acc = acc ^ 0x6262_6262u64
    acc
}

fn main() -> i32 {
    io.println(exercise_numeric_and_endian(12345u32, 67u32, -23, -3.6, 2.5f32))
    io.println(exercise_numeric_and_endian(0u32, 1u32, 17, 4.4, -1.5f32))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_num_endian", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_num_endian_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x61616161", "0x62626262");
        ASSERT_FALSE(fnWin.empty()) << "missing exercise_numeric_and_endian sentinel window";
        expectLirMem2RegConstFold(fnWin, "exercise_numeric_and_endian");
    }
}

TEST(NativeLirBackendTest, LirIndexedPlaceRefSliceContExtMemOpsAndControlFlowParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_slice_mem_cf");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_slice_mem_cf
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
        let blk = mem.FixedBufferAllocator.alloc(inout self.inner, size, align)?
        self.alloc_calls = self.alloc_calls + 1usize
        self.cur_live = self.cur_live + 1usize
        blk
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

struct Cell {
    tag: u32,
    buf: Vec[u8],
}

struct Grid {
    cells: Vec[Cell],
}

fn push_into_cell(inout c: Cell, b: u8) needs Alloc {
    Vec.push(inout c.buf, b)
    c.tag = c.tag +% 1u32
}

enum TaggedOwned {
    A(String),
    B(String),
    Empty,
}

fn match_drop_guard_and_or(x: TaggedOwned, want_len: usize) -> usize {
    match x {
        .A(s) | .B(s) if String.len(s) == want_len => String.len(s) +% 100usize,
        .A(s) | .B(s) => String.len(s),
        .Empty => 0usize,
    }
}

fn match_drop_guard_wildcard(x: TaggedOwned, cond: bool) -> usize {
    match x {
        _ if cond => 77usize,
        .A(s) => String.len(s) +% 10usize,
        .B(s) => String.len(s) +% 20usize,
        .Empty => 0usize,
    }
}

fn match_drop_opt_guard(o: Option[String], cond: bool) -> usize {
    match o {
        .Some(_) if cond => 55usize,
        .Some(s) => String.len(s),
        .None => 0usize,
    }
}

fn match_drop_or_lir(x: TaggedOwned) -> usize {
    match x {
        .A(s) | .B(s) => String.len(s) +% 200usize,
        .Empty => 0usize,
    }
}

fn exercise_all_ops(seed: u32) -> u64 needs Alloc {
    var ca = CountingAlloc.new(262144usize)
    let out: u64 = {
        with Alloc = ca {
            var acc: u64 = u64.from(seed) ^ 0x6363_6363u64
            var lir_probe: u32 = 0x1020_3040u32
            let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
            acc = acc +% u64.from(lir_folded)

            // Indexed place-refs through Vec[Cell] and nested field projections.
            var g = Grid.{ cells: Vec.[Cell].new() }
            Vec.push(inout g.cells, Cell.{ tag: 10u32, buf: Vec.[u8].new() })
            Vec.push(inout g.cells, Cell.{ tag: 20u32, buf: Vec.[u8].new() })
            push_into_cell(inout g.cells[1usize], 7u8)
            Vec.push(inout g.cells[1usize].buf, 9u8)
            let prev_tag = mem_replace(inout g.cells[0usize].tag, 42u32)
            assert((prev_tag == 10u32) and (g.cells[0usize].tag == 42u32) and (Vec.len(g.cells[1usize].buf) == 2usize))
            acc = acc +% u64.from(g.cells[1usize].tag) +% u64.from(g.cells[1usize].buf[1usize])

            // Slice ops: fill, copy, copy_at, copy_within, first, last, get, split_at, split_at_mut.
            var dst: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
            let src: [u8; 4] = [10u8, 20u8, 30u8, 40u8]
            var dst_sl = Slice.as_mut(inout dst)
            Slice.fill(inout dst_sl, 5u8)
            let copied = Slice.copy(inout dst_sl, Slice.as_view(src))
            assert((copied == 4usize) and (dst_sl[0usize] == 10u8) and (dst_sl[4usize] == 5u8))
            Slice.copy_at(inout dst_sl, 4usize, Slice.as_view(src), 1usize, 3usize)
            assert((dst_sl[4usize] == 20u8) and (dst_sl[6usize] == 40u8))
            Slice.copy_within(inout dst_sl, 0usize, 4usize, 2usize)
            assert((dst_sl[2usize] == 10u8) and (dst_sl[5usize] == 40u8))
            let (l_mut, r_mut) = Slice.split_at_mut(inout dst_sl, 3usize)
            l_mut[0usize] = 99u8
            r_mut[0usize] = 88u8
            let (lh, rh) = Slice.split_at(Slice.as_view(dst), 3usize)
            let sf = Slice.first(lh) ?? 0u8
            let sl = Slice.last(rh) ?? 0u8
            let sg = Slice.get(rh, 0usize) ?? 0u8
            let sg_oob = Slice.get(rh, 99usize) ?? 77u8
            assert((sf == 99u8) and (sg == 88u8) and (sg_oob == 77u8))
            acc = acc +% u64.from(sf) +% u64.from(sl) +% u64.from(sg)

            // Vec and String extended ops.
            var vb = Vec.[u8].with_capacity(16usize)
            assert(Vec.try_push(inout vb, 'h'))
            assert(Vec.try_push(inout vb, 'i'))
            assert(Vec.try_push(inout vb, '!'))
            let vf = Vec.first(vb) ?? 0u8
            let vl = Vec.last(vb) ?? 0u8
            let vg = Vec.get(vb, 1usize) ?? 0u8
            Vec.shrink_to_fit(inout vb)
            let s_opt = String.from_utf8(move vb)
            var s_ok = match s_opt {
                .Some(sv) => sv,
                .None => String.new(),
            }
            assert(String.as_str(s_ok) == "hi!")
            let popped = String.pop(inout s_ok) ?? 0u32
            assert(popped == u32.from('!'))
            String.truncate(inout s_ok, 1usize)
            String.shrink_to_fit(inout s_ok)
            let raw_b = String.into_bytes(move s_ok)
            assert((Vec.len(raw_b) == 1usize) and (raw_b[0usize] == 'h'))
            var bad_utf8 = Vec.[u8].new()
            Vec.push(inout bad_utf8, 0xFFu8)
            let bad_opt = String.from_utf8(move bad_utf8)
            assert(match bad_opt { .None => true, .Some(_) => false })
            acc = acc +% u64.from(vf) +% u64.from(vl) +% u64.from(vg) +% u64.from(popped)

            // TempVec and TempStr extended ops inside with Scratch.
            var arena = BumpArena.new(4096usize)
            with Scratch = inout arena {
                var tv = TempVec.[u32].new()
                TempVec.push(inout tv, 11u32)
                TempVec.push(inout tv, 22u32)
                TempVec.push(inout tv, 33u32)
                let tf = TempVec.first(tv) ?? 0u32
                let tl = TempVec.last(tv) ?? 0u32
                let tg = TempVec.get(tv, 1usize) ?? 0u32
                var ts = TempStr.from_str("abc")
                let tp = TempStr.pop(inout ts) ?? 0u32
                TempStr.truncate(inout ts, 1usize)
                assert((tf == 11u32) and (tl == 33u32) and (tg == 22u32) and (tp == u32.from('c')) and (TempStr.len(ts) == 1usize))
                acc = acc +% u64.from(tf +% tl +% tg +% tp)
            }

            // Option.take, Option.replace, core.swap, core.replace on droppable Strings.
            var opt_s: Option[String] = .Some(String.from_str("owned"))
            let taken = Option.take(inout opt_s)
            let prev_none = Option.replace(inout opt_s, String.from_str("fresh"))
            assert(match prev_none { .None => true, .Some(_) => false })
            let taken_len = match taken { .Some(v) => String.len(v), .None => 0usize }
            assert(taken_len == 5usize)
            let opt_len = match opt_s { .Some(v) => String.len(v), .None => 0usize }
            assert(opt_len == 5usize)
            var s_a = String.from_str("swap_a")
            var s_b = String.from_str("swap_b")
            core.swap(inout s_a, inout s_b)
            assert((String.as_str(s_a) == "swap_b") and (String.as_str(s_b) == "swap_a"))
            let old_a = core.replace(inout s_a, String.from_str("replaced"))
            assert((String.as_str(old_a) == "swap_b") and (String.as_str(s_a) == "replaced"))

            // Match on droppable scrutinee with guards, wildcards, and or-patterns.
            let m0 = match_drop_guard_and_or(.A(String.from_str("xyz")), 3usize)
            let m1 = match_drop_guard_and_or(.B(String.from_str("xy")), 3usize)
            let m2 = match_drop_guard_wildcard(.A(String.from_str("abcd")), true)
            let m3 = match_drop_guard_wildcard(.A(String.from_str("abcd")), false)
            let m4 = match_drop_opt_guard(.Some(String.from_str("hello")), true)
            let m5 = match_drop_opt_guard(.Some(String.from_str("hello")), false)
            let m6 = match_drop_or_lir(.B(String.from_str("hello!")))
            assert((m0 == 103usize) and (m1 == 2usize) and (m2 == 77usize) and (m3 == 14usize))
            assert((m4 == 55usize) and (m5 == 5usize) and (m6 == 206usize))
            acc = acc +% u64.from(m0 +% m1 +% m2 +% m3 +% m4 +% m5 +% m6)

            // Non-range for-in over slice and Vec.as_slice.
            for item in Slice.as_view(dst) {
                acc = acc +% u64.from(item)
            }
            for item in Vec.as_slice(g.cells[1usize].buf) {
                acc = acc +% u64.from(item)
            }

            acc = acc ^ 0x6464_6464u64
            acc
        }
    }
    assert((ca.alloc_calls > 0usize) and (ca.alloc_calls == ca.free_calls) and (ca.cur_live == 0usize))
    out
}

fn main() -> i32 needs Alloc {
    io.println(exercise_all_ops(7u32))
    0
}
)";

    assertNativeAndCParity(selfHost->native, guard.path(), "lir_slice_mem_cf", kSrc);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(guard.path() / "lir_slice_mem_cf_native");
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x63636363", "0x64646464");
        ASSERT_FALSE(fnWin.empty()) << "missing exercise_all_ops sentinel window";
        expectLirMem2RegConstFold(fnWin, "exercise_all_ops");
    }

    // Verify self-hosted LIR break-value loop and direct for-in over Vec[u8].
    constexpr std::string_view kBreakValSrc = R"(module lir_break_val
import std/io as io

fn sum_vec_and_break_val(limit: u64) -> u64 needs Alloc {
    var v = Vec.[u8].new()
    Vec.push(inout v, 3u8)
    Vec.push(inout v, 7u8)
    Vec.push(inout v, 11u8)
    var acc: u64 = limit ^ 0x6767_6767u64
    var lir_probe: u32 = 0x1020_3040u32
    let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
    acc = acc +% u64.from(lir_folded)
    var vec_sum: u64 = 0u64
    for b in v {
        vec_sum = vec_sum +% u64.from(b)
        acc = acc +% u64.from(b)
    }
    assert(vec_sum == 21u64)
    var i: u64 = 0u64
    let found: u64 = loop {
        i = i +% 1u64
        if i == limit { break i *% 10u64 }
    }
    assert(found == (limit *% 10u64))
    acc = (acc +% found) ^ 0x6868_6868u64
    acc
}

fn main() -> i32 needs Alloc {
    io.println(sum_vec_and_break_val(5u64))
    0
}
)";
    const auto bvSrc = guard.path() / "lir_break_val.stria";
    const auto bvNat = guard.path() / "lir_break_val_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(bvSrc, kBreakValSrc));
    const ProcResult bvBuild = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", bvSrc.string(), "-o", bvNat.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(bvBuild.exitCode, 0) << bvBuild.stderrText;
    const ProcResult bvRun = runCommand({bvNat.string()});
    ASSERT_EQ(bvRun.exitCode, 0) << bvRun.stderrText;
    EXPECT_TRUE(bvRun.stderrText.empty()) << bvRun.stderrText;
    const uint64_t expectedBreakVal = ((((5ULL ^ 0x67676767ULL) + 0x11223344ULL) + 21ULL) + 50ULL) ^ 0x68686868ULL;
    EXPECT_EQ(bvRun.stdoutText, std::to_string(expectedBreakVal) + "\n");
    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(bvNat);
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x67676767", "0x68686868");
        ASSERT_FALSE(fnWin.empty()) << "missing sum_vec_and_break_val sentinel window";
        expectLirMem2RegConstFold(fnWin, "sum_vec_and_break_val");
    }
}

TEST(NativeLirBackendTest, LirContractsTailcallAndSysSyscallParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_tco_sys");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "tco_sys_proj";
    ASSERT_TRUE(StriaTest::writeTextFile(
        projDir / "stria.toml", "[package]\nname = \"lir_tco_sys\"\nversion = \"0.1.0\"\nffi_modules = [\"main\"]\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "payload.txt", "EMBED_LIR_42"));

    constexpr std::string_view kSrc = R"(module main
import std/io as io

@abi_hash
struct MetaRec {
    x: u32,
    y: u64,
}

const EMBED_B: view [u8] = @embed_bytes("payload.txt")
const EMBED_S: Str = @embed_str("payload.txt")

fn checked_inc(x: i32) -> i32
    requires(x >= 0)
    ensures(result == (x +% 1))
{
    x +% 1
}

@tailcall
fn tco_self_sum(n: u64, acc: u64) -> u64 {
    if n == 0u64 { return acc }
    tco_self_sum(n - 1u64, acc +% n)
}

fn tco_even(n: u64, tag: u64) -> u64 {
    if n == 0u64 {
        var lir_probe: u32 = 0x1020_3040u32
        let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
        return ((tag ^ 0x6969_6969u64) +% u64.from(lir_folded)) ^ 0x6A6A_6A6Au64
    }
    tco_odd(n - 1u64, tag)
}

fn tco_odd(n: u64, tag: u64) -> u64 {
    if n == 0u64 { return 0u64 }
    tco_even(n - 1u64, tag)
}

struct AccCfg {
    step: u64,
}

struct AccState {
    total: u64,
}

fn tco_borrow_accum(in cfg: AccCfg, inout st: AccState, rem: u64) -> u64 {
    if rem == 0u64 {
        var lir_probe: u32 = 0x1020_3040u32
        let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
        return ((st.total ^ 0x6B6B_6B6Bu64) +% u64.from(lir_folded)) ^ 0x6C6C_6C6Cu64
    }
    st.total = st.total +% cfg.step
    tco_borrow_accum(cfg, inout st, rem - 1u64)
}

fn exercise_sys_and_tco(seed: u64) -> u64 {
    var acc: u64 = seed ^ 0x6565_6565u64
    var lir_probe: u32 = 0x1020_3040u32
    let lir_folded: u32 = lir_probe ^ 0x0102_0304u32
    acc = acc +% u64.from(lir_folded)

    // Contracts, deep self TCO, deep mutual TCO, and deep borrowed-pointer TCO.
    let c0 = checked_inc(41)
    let s0 = tco_self_sum(250000u64, 0u64)
    let ev = tco_even(250000u64, seed)
    let od = tco_odd(250001u64, seed)
    let expect_ev: u64 = ((seed ^ 0x6969_6969u64) +% u64.from(lir_folded)) ^ 0x6A6A_6A6Au64
    let cfg = AccCfg.{ step: 3u64 }
    var st = AccState.{ total: 0u64 }
    let bt = tco_borrow_accum(cfg, inout st, 250000u64)
    let expect_bt: u64 = ((750000u64 ^ 0x6B6B_6B6Bu64) +% u64.from(lir_folded)) ^ 0x6C6C_6C6Cu64
    assert((c0 == 42) and (s0 == 31250125000u64) and (ev == expect_ev) and (od == expect_ev) and (bt == expect_bt))

    // Direct OS syscall (getpid = 39 on Linux, 20 on FreeBSD), slice_ptr, mut_slice_ptr, cstr_ptr, raw_copy, entropy, signal flag.
    let pid = Sys.syscall0(if target.os == .FreeBSD { 20i64 } else { 39i64 })
    assert(pid > 0i64)
    let cs: CStr = "ok_sys"
    let cp = Sys.cstr_ptr(cs)
    assert(cp != 0i64)
    var src_b: [u8; 8] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8]
    var dst_b: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    let sp = u64.trunc(Sys.slice_ptr(Slice.as_view(src_b)))
    let dp = u64.trunc(Sys.mut_slice_ptr(Slice.as_mut(inout dst_b)))
    var dst_sl = Slice.as_mut(inout dst_b)
    let live0: u64 = seed +% 11u64
    let live1: u64 = seed +% 22u64
    let live2: u64 = seed +% 33u64
    let n_from = Sys.raw_copy_from(inout dst_sl, sp, 5usize)
    src_b[0usize] = 99u8
    let n_to = Sys.raw_copy_to(dp, Slice.as_view(src_b), 3usize)
    assert((n_from == 5usize) and (n_to == 3usize) and (dst_b[0usize] == 99u8) and (dst_b[4usize] == 5u8) and (dst_b[5usize] == 0u8))
    assert((live0 == (seed +% 11u64)) and (live1 == (seed +% 22u64)) and (live2 == (seed +% 33u64)))
    acc = acc +% u64.from(n_from) +% u64.from(n_to) +% live0 +% live1 +% live2
    var ent: [u8; 16] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    var ent_sl = Slice.as_mut(inout ent)
    let got_ent = Sys.os_entropy(inout ent_sl)
    assert(got_ent == 16i64)
    let _ = Sys.signal_flag_check(2i32)

    // Embed bytes/str and compile-time reflection + ABI hash.
    assert((Slice.len(EMBED_B) == 12usize) and (EMBED_S == "EMBED_LIR_42"))
    let flds = fields_of.[MetaRec]()
    let h = abi_hash.[MetaRec]()
    assert((Slice.len(flds) == 2usize) and (h != 0u64))

    acc = acc +% u64.from(u32.trunc(c0)) +% s0 +% ev +% od +% bt +% u64.from(Slice.len(EMBED_B)) +% u64.from(Slice.len(flds)) +% u64.from(dst_b[0usize])
    acc = acc ^ 0x6666_6666u64
    acc
}

fn main() -> i32 {
    io.print("res=")
    let seed: u64 = if Sys.syscall0(if target.os == .FreeBSD { 20i64 } else { 39i64 }) > 0i64 { 7u64 } else { 0u64 }
    io.println(exercise_sys_and_tco(seed))
    0
}
)";

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria", kSrc));
    const auto natBin = guard.path() / "lir_tco_sys_native";
    const auto cBin = guard.path() / "lir_tco_sys_c11";
    const ProcResult nb = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", projDir.string(), "-o", natBin.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(nb.exitCode, 0) << nb.stderrText;
    const ProcResult cb = runCommandWithEnv({STRIA_BIN_PATH, "build", projDir.string(), "-o", cBin.string()},
                                            {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(cb.exitCode, 0) << cb.stderrText;
    const ProcResult nr = runCommand({natBin.string()});
    const ProcResult cr = runCommand({cBin.string()});
    ASSERT_EQ(nr.exitCode, 0) << nr.stderrText;
    ASSERT_EQ(cr.exitCode, 0) << cr.stderrText;
    EXPECT_TRUE(nr.stderrText.empty()) << nr.stderrText;
    EXPECT_TRUE(cr.stderrText.empty()) << cr.stderrText;
    EXPECT_FALSE(cr.stdoutText.empty());
    EXPECT_EQ(nr.stdoutText, cr.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x65656565", "0x66666666");
        ASSERT_FALSE(fnWin.empty()) << "missing exercise_sys_and_tco sentinel window";
        expectLirMem2RegConstFold(fnWin, "exercise_sys_and_tco");
        const std::string_view evenWin = extractWindowBetweenSentinels(dis, "0x69696969", "\tret");
        ASSERT_FALSE(evenWin.empty()) << "missing tco_even sentinel window";
        expectLirMem2RegConstFold(evenWin, "tco_even");
        EXPECT_EQ(evenWin.find("\tcall"), std::string_view::npos) << evenWin;
        EXPECT_NE(evenWin.find("\tjmp"), std::string_view::npos) << evenWin;
        const std::string_view borrowWin = extractWindowBetweenSentinels(dis, "0x6b6b6b6b", "\tret");
        ASSERT_FALSE(borrowWin.empty()) << "missing tco_borrow_accum sentinel window";
        expectLirMem2RegConstFold(borrowWin, "tco_borrow_accum");
        EXPECT_EQ(borrowWin.find("\tcall"), std::string_view::npos) << borrowWin;
        EXPECT_NE(borrowWin.find("\tjmp"), std::string_view::npos) << borrowWin;
    }

    // Verify requires and ensures contract violations trap in both native and C11.
    constexpr std::string_view kReqTrap = R"(module lir_req_trap
fn need_pos(x: i32) -> i32
    requires(x > 0)
{
    x
}
fn main() -> i32 { need_pos(0) }
)";
    constexpr std::string_view kEnsTrap = R"(module lir_ens_trap
fn bad_post(x: i32) -> i32
    ensures(result > x)
{
    x
}
fn main() -> i32 { bad_post(5) }
)";
    struct ContractTrapCase
    {
        const char* name;
        std::string_view src;
        const char* msg;
    };
    const std::array<ContractTrapCase, 2> trapCases = {{
        {"req_trap", kReqTrap, "precondition"},
        {"ens_trap", kEnsTrap, "postcondition"},
    }};
    for (const ContractTrapCase& tc : trapCases) {
        SCOPED_TRACE(tc.name);
        const auto sp = guard.path() / (std::string(tc.name) + ".stria");
        const auto nat = guard.path() / (std::string(tc.name) + "_nat");
        const auto c11 = guard.path() / (std::string(tc.name) + "_c11");
        ASSERT_TRUE(StriaTest::writeTextFile(sp, tc.src));
        const ProcResult bn = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", sp.string(), "-o", nat.string()},
            {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDirString()}});
        ASSERT_EQ(bn.exitCode, 0) << bn.stderrText;
        const ProcResult bc = runCommandWithEnv({STRIA_BIN_PATH, "build", sp.string(), "-o", c11.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}});
        ASSERT_EQ(bc.exitCode, 0) << bc.stderrText;
        const ProcResult rn = runCommand({nat.string()});
        const ProcResult rc = runCommand({c11.string()});
        EXPECT_NE(rn.exitCode, 0);
        EXPECT_NE(rc.exitCode, 0);
        EXPECT_NE(rn.stderrText.find(tc.msg), std::string::npos) << rn.stderrText;
        EXPECT_NE(rc.stderrText.find(tc.msg), std::string::npos) << rc.stderrText;
    }
}

TEST(NativeLirBackendTest, RvsdgSysBuiltinsControlFlowQueryIrJsonParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_sys_ir_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "sys_ir_proj";
    ASSERT_TRUE(StriaTest::writeTextFile(
        projDir / "stria.toml", "[package]\nname = \"lir_sys_ir\"\nversion = \"0.1.0\"\nffi_modules = [\"main\"]\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "data.bin", "BIN123"));

    constexpr std::string_view kIrSrc = R"(module main
import std/io as io

struct Elem { v: u32 }
struct Box { items: Vec[Elem] }

const EB: view [u8] = @embed_bytes("data.bin")

@compute(wg = (1, 1, 1), fp = .exact)
fn dummy_kern() {}

fn all_sys_builtin_ops(inout bx: Box, x: u32, f: f64) -> u64 needs Alloc
    requires(x > 0u32)
    ensures(result > 0u64)
{
    let old_v = mem_replace(inout bx.items[0usize].v, x)
    let b0 = u32.ilog2(x)
    let ck = u32.checked_add(x, 1u32) ?? 0u32
    let dc = u32.div_ceil(x, 3u32)
    let mw = u32.mul_wide(x, 2u32)
    let fin = f64.is_finite(f)
    let flr = f64.floor(f)
    let tf = u16.try_from(x) ?? 0u16
    let be = u32_be.to_native(u32_be.from(x))
    io.println(be)
    var dst: [u8; 4] = [0u8, 0u8, 0u8, 0u8]
    var dst_sl = Slice.as_mut(inout dst)
    Slice.fill(inout dst_sl, 1u8)
    var vb = Vec.[u8].new()
    let _ = Vec.try_push(inout vb, 2u8)
    let pid = Sys.syscall0(39i64)
    let sp = Sys.slice_ptr(EB)
    let flds = fields_of.[Elem]()
    let spv = Shader.spirv(dummy_kern)
    var acc: u64 = u64.from(old_v +% b0 +% ck +% dc +% u32.from(tf) +% be) +% mw +% u64.trunc(sp) +% u64.from(Slice.len(flds)) +% u64.from(Slice.len(spv)) +% u64.trunc(pid)
    if fin { acc = acc +% u64.from(u32.trunc(flr)) }
    for b in Slice.as_view(dst) { acc = acc +% u64.from(b) }
    loop {
        if acc > 0u64 { break }
        acc = 1u64
    }
    acc
}

fn main() -> i32 needs Alloc {
    var bx = Box.{ items: Vec.[Elem].new() }
    Vec.push(inout bx.items, Elem.{ v: 1u32 })
    i32.trunc(all_sys_builtin_ops(inout bx, 7u32, 1.5))
}
)";

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria", kIrSrc));
    const ProcResult irBoot =
        runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", projDir.string(), "all_sys_builtin_ops", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    const ProcResult irSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", projDir.string(), "all_sys_builtin_ops", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(irBoot.exitCode, 0) << irBoot.stderrText;
    ASSERT_EQ(irSelf.exitCode, 0) << irSelf.stderrText;
    const auto normalizeKnownBootTypeSpellings = [](std::string json) {
        const auto replaceAll = [](std::string& text, std::string_view from, std::string_view to) {
            std::size_t pos = 0;
            while ((pos = text.find(from, pos)) != std::string::npos) {
                text.replace(pos, from.size(), to);
                pos += to.size();
            }
        };
        replaceAll(json, "\"type\":\"str\"", "\"type\":\"Str\"");
        replaceAll(json, "\"type\":\"!\"", "\"type\":\"Never\"");
        return json;
    };
    EXPECT_EQ(normalizeKnownBootTypeSpellings(irBoot.stdoutText), irSelf.stdoutText);
    for (const char* opTag : {"\"IndexRef\"", "\"FieldRef\"", "\"ConstEmbed\"", "\"ReflectSlice\"", "\"KernelSpirv\"",
                              "\"IntBitOp\"", "\"IntCheckedOp\"", "\"IntDivOp\"", "\"IntMulWide\"", "\"FloatClassify\"",
                              "\"FloatRound\"", "\"CastTryFrom\"", "\"EndianConv\"", "\"IoPrint\"", "\"SliceOp\"",
                              "\"ContExtOp\"", "\"MemOp\"", "\"SysSyscall\"", "\"SysOp\""}) {
        EXPECT_NE(irBoot.stdoutText.find(opTag), std::string::npos) << "Bootstrap missing RVSDG op " << opTag;
        EXPECT_NE(irSelf.stdoutText.find(opTag), std::string::npos) << "Self-host missing RVSDG op " << opTag;
    }
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irSelf.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irSelf.stdoutText;
}

TEST(NativeLirBackendTest, LirSimd128AllTypesOpsAndTrapsParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_simd128_all");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    constexpr std::string_view kSrc = R"(module main
import std/io as io

struct SimdPair {
    a: f32x4,
    b: f64x2,
}

fn store_slice_inner(inout dst: view mut [f32], v: f32x4) {
    f32x4.store(inout dst, 0usize, v)
}

fn ptr_backed_slice_simd(inout sl: view mut [f32], v: f32x4) -> f32x4 {
    let before = f32x4.load(sl, 0usize)
    store_slice_inner(inout sl, v + before)
    f32x4.load(sl, 0usize)
}

fn mix_u64(h: u64, v: u64) -> u64 {
    (h ^ v) *% 1099511628211u64
}

fn bump_pair(inout sp: SimdPair, d: f32x4) {
    sp.a = sp.a + d
    sp.b = sp.b + f64x2.new(f64.from(d.x), f64.from(d.w))
}

fn simd_all_types_kernel(zero_f32: f32, zero_f64: f64, dyn_lane: usize) -> u64 needs Alloc {
    if dyn_lane == 0x5151_5151usize { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32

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
    let vf_ex = vec.extract(vf_fma, dyn_lane)
    let vf_ins = vec.insert(vf_fma, dyn_lane, vf_ex + 1.0f32)
    let vf_ins_c = vec.insert(vf_ins, 3usize, -9.25f32)
    var f32_buf: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 1.0f32, 2.0f32, 3.0f32, 4.0f32]
    let f32_snap = f32_buf
    f32x4.store(inout f32_buf, 1usize, vf_ins_c)
    assert(f32_snap[1usize] == 0.0f32)
    assert(f32_snap[4usize] == 1.0f32)
    let vf_reloaded = f32x4.load(f32_buf, 1usize)
    assert(vf_reloaded == vf_ins_c)
    assert(vf_reloaded != vf2)
    var sl_buf: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    var sl_mut = Slice.as_mut(inout sl_buf)
    let vf_ptr_sl = ptr_backed_slice_simd(inout sl_mut, vf_reloaded)
    assert(vf_ptr_sl == vf_reloaded)
    let vf_dot = vec.dot(vf_reloaded, vf_sw)
    let vf_sum = vec.sum(vf_reloaded)
    let vf_rmin = vec.reduce_min(f32x4.new(nan32, 3.0f32, -1.5f32, 2.0f32))
    let vf_rmax = vec.reduce_max(f32x4.new(nan32, 3.0f32, -1.5f32, 2.0f32))
    let vf_rmin_sz = vec.reduce_min(f32x4.new(zero_f32, nz32, 1.0f32, 2.0f32))
    let vf_rmax_sz = vec.reduce_max(f32x4.new(nz32, zero_f32, -1.0f32, -2.0f32))
    assert(bitcast.[u32](vf_rmin_sz) == 0x8000_0000u32)
    assert(bitcast.[u32](vf_rmax_sz) == 0u32)

    // f64x2 ops including NaN/signed-zero min/max, fma, rounding, swizzle.
    let nan64 = zero_f64 / zero_f64
    let nz64 = -zero_f64
    var vd = f64x2.new(1.75, -3.25)
    vd.x = 2.25
    let vd2 = f64x2.splat(4.0)
    let vd_fma = vec.fma(vd, vd2, f64x2.new(-0.5, 1.5))
    let vd_sw = vd_fma.yx
    let vd_sq = vec.sqrt(vec.abs(vd_sw))
    let vd_rnd = vec.floor(vd_fma) + vec.ceil(vd_fma) + vec.trunc(vd_fma) + vec.round(vd_fma)
    let vd_mn = vec.min(f64x2.new(nan64, nz64), f64x2.new(7.0, zero_f64))
    let vd_mx = vec.max(f64x2.new(nan64, nz64), f64x2.new(7.0, zero_f64))
    let vd_sum = vec.sum(vd_sq) + vec.dot(vd_fma, vd_sw) + vec.reduce_min(vd_fma) + vec.reduce_max(vd_fma)
    let vd_rmin_sz = vec.reduce_min(f64x2.new(zero_f64, nz64))
    let vd_rmax_sz = vec.reduce_max(f64x2.new(nz64, zero_f64))
    assert(bitcast.[u64](vd_rmin_sz) == 0x8000_0000_0000_0000u64)
    assert(bitcast.[u64](vd_rmax_sz) == 0u64)

    // i32x4 / u32x4 wrapping, bitwise, abs (with INT_MIN), min/max, select, bitmask, any/all, bitcast.
    let i4a = i32x4.new(-2147483648, -7, 0, 19)
    let i4b = i32x4.new(5, -3, 12, -20)
    let i4_arith = ((i4a +% i4b) -% i32x4.splat(1)) *% i32x4.new(2, 3, -1, 4)
    let i4_abs = vec.abs(i4a)
    let i4_mn = vec.min(i4a, i4b)
    let i4_mx = vec.max(i4a, i4b)
    let i4_mask = i32x4.new(-1, 0, -1, 0)
    let i4_sel = vec.select(i4_mask, i4_arith, i4_abs)
    let i4_bm = vec.bitmask(i4_mask)
    let i4_any = vec.any(i4_mask)
    let i4_all = vec.all(i4_mask)
    let i4_all2 = vec.all(i32x4.splat(-1))
    let i4_any0 = vec.any(i32x4.splat(0))
    let u4a = bitcast.[u32x4](i4_sel)
    let u4b = u32x4.new(10u32, 20u32, 30u32, 40u32)
    let u4_mm = vec.min(u4a, u4b) ^ vec.max(u4a, u4b)
    let u4_bit = (~u4_mm) | (u4a & u4b)
    let u4_sum = vec.sum(u4_bit) +% vec.reduce_min(u4_bit) +% vec.reduce_max(u4_bit)

    // i16x8 / u16x8 saturating, wrapping mul, abs, min/max, select, bitmask, extract/insert.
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

    // i64x2 / u64x2 wrapping add/sub/mul, abs, min/max, bitmask, select, sum.
    let q2a = i64x2.new(-9223372036854775807i64 -% 1i64, 1234567890123i64)
    let q2b = i64x2.new(987654321i64, -42i64)
    let q2_op = ((q2a +% q2b) -% i64x2.splat(7i64)) *% i64x2.new(3i64, -5i64)
    let q2_abs = vec.abs(q2a)
    let q2_mm = vec.min(q2a, q2b) +% vec.max(q2a, q2b)
    let uq2a = u64x2.new(0xFFFF_FFFF_0000_0001u64, 17u64)
    let uq2b = u64x2.new(5u64, 0x8000_0000_0000_0000u64)
    let uq2_mm = vec.min(uq2a, uq2b) ^ vec.max(uq2a, uq2b)
    let q2_bm = vec.bitmask(i64x2.new(-1i64, 0i64))

    // Vec[f32x4] container ops, fixed array [f32x4; 2], for-in slice, and struct SROA/inout.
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
    var arr4: [f32x4; 2] = [vf_reloaded, vf_sw]
    arr4[1usize] = arr4[0usize] + f32x4.splat(1.0f32)
    var sp = SimdPair.{ a: arr4[1usize], b: vd_fma }
    bump_pair(inout sp, v_acc)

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
    h = mix_u64(h, u64.from(q))
    h
}

pub fn main() -> i32 needs Alloc {
    io.println(simd_all_types_kernel(0.0f32, 0.0, 2usize))
    0
}
)";

    const auto srcPath = tmpDir / "simd_all.stria";
    const auto cPath = tmpDir / "simd_all.c";
    const auto cBin = tmpDir / "simd_all_c11";
    const auto natBin = tmpDir / "simd_all_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const ProcResult emitC =
        runCommandWithEnv({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, buildErr)) << buildErr;

    const ProcResult buildNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runC.stdoutText.empty());
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x51515151", "\tret");
        ASSERT_FALSE(fnWin.empty());
        expectLirMem2RegConstFold(fnWin, "simd_all_types_kernel");
    }

    // Verify OOB traps fire for SimdLoad (including wraparound offset), SimdStore, SimdExtract, and SimdInsert.
    const std::vector<std::pair<std::string, std::string>> trapCases = {
        {"load_oob", R"(module main
fn bad_load(sl: view [f32], off: usize) -> f32 { f32x4.load(sl, off).x }
pub fn main() -> i32 {
    let a: [f32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    i32.trunc(bad_load(Slice.as_view(a), 1usize))
}
)"},
        {"load_wrap", R"(module main
fn bad_wrap(sl: view [f32], off: usize) -> f32 { f32x4.load(sl, off).x }
pub fn main() -> i32 {
    let a: [f32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    i32.trunc(bad_wrap(Slice.as_view(a), 0xFFFF_FFFF_FFFF_FFFFusize))
}
)"},
        {"store_oob", R"(module main
fn bad_store(inout sl: view mut [f32], off: usize) { f32x4.store(inout sl, off, f32x4.splat(1.0f32)) }
pub fn main() -> i32 {
    var a: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    var sl = Slice.as_mut(inout a)
    bad_store(inout sl, 1usize)
    0
}
)"},
        {"extract_oob", R"(module main
fn bad_ex(v: f32x4, lane: usize) -> f32 { vec.extract(v, lane) }
pub fn main() -> i32 {
    i32.trunc(bad_ex(f32x4.splat(1.0f32), 4usize))
}
)"},
        {"insert_oob", R"(module main
fn bad_ins(v: f32x4, lane: usize) -> f32 { vec.insert(v, lane, 2.0f32).x }
pub fn main() -> i32 {
    i32.trunc(bad_ins(f32x4.splat(1.0f32), 4usize))
}
)"},
    };
    for (const auto& [name, code] : trapCases) {
        SCOPED_TRACE(name);
        const auto tSrc = tmpDir / (name + ".stria");
        const auto tBin = tmpDir / (name + "_bin");
        ASSERT_TRUE(StriaTest::writeTextFile(tSrc, code));
        const ProcResult bRes = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", tSrc.string(), "-o", tBin.string()},
            {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
        ASSERT_EQ(bRes.exitCode, 0) << bRes.stderrText;
        const ProcResult rRes = runCommand({tBin.string()});
        EXPECT_NE(rRes.exitCode, 0) << "expected OOB trap for " << name;
        EXPECT_NE(rRes.stderrText.find("index out of bounds"), std::string::npos) << rRes.stderrText;
    }
}

TEST(NativeLirBackendTest, LirSimd128ZeroSpillLoopDisasmHighPressureAndAbiParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_simd128_abi");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    constexpr std::string_view kSrc = R"(module main
import std/io as io

fn hot_simd_construct_lane_loop(n: usize, a_in: f32x4, b_in: f32x4) -> u64 {
    if n == 0x5353_5353usize { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var acc = a_in
    var cur = b_in
    for _i in 0usize..n {
        let built = f32x4.new(acc.x + cur.w, acc.y * cur.z, acc.z - cur.y, acc.w + cur.x)
        let sw = built.wzyx
        acc = (acc + sw) * f32x4.splat(0.5f32)
        cur = cur + f32x4.new(0.25f32, -0.125f32, 0.5f32, -0.25f32)
    }
    u64.from(bitcast.[u32](vec.dot(acc, cur))) +% u64.from(q)
}

fn high_pressure_16_xmm(base: f32x4) -> f32x4 {
    let v0 = base + f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32)
    let v1 = v0 * f32x4.splat(1.25f32) + f32x4.new(0.5f32, 1.5f32, 2.5f32, 3.5f32)
    let v2 = v1 + f32x4.new(2.0f32, -1.0f32, 4.0f32, -3.0f32)
    let v3 = v2 - f32x4.new(0.25f32, 0.5f32, 0.75f32, 1.0f32)
    let v4 = v3.wzyx + v0
    let v5 = v4 + f32x4.new(5.0f32, 6.0f32, 7.0f32, 8.0f32)
    let v6 = v5 - v1
    let v7 = v6 + f32x4.new(-2.0f32, 3.0f32, -4.0f32, 5.0f32)
    let v8 = v7.yxwz + v2
    let v9 = v8 + f32x4.new(1.0f32, -2.0f32, 3.0f32, -4.0f32)
    let v10 = v9 - v3
    let v11 = v10 + f32x4.new(0.125f32, 0.25f32, 0.375f32, 0.5f32)
    let v12 = v11 + v4
    let v13 = v12 - v5
    let v14 = v13 + v6
    let v15 = v14 - v7
    let s0 = v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7
    let s1 = v8 + v9 + v10 + v11 + v12 + v13 + v14 + v15
    s0 + s1
}

fn sum_ten_f32x4(
    v0: f32x4, v1: f32x4, v2: f32x4, v3: f32x4, v4: f32x4,
    v5: f32x4, v6: f32x4, v7: f32x4, v8: f32x4, v9: f32x4,
) -> f32x4 {
    (v0 + v1 + v2 + v3 + v4) + (v5 + v6 + v7 + v8 + v9)
}

fn pair_f32x4(a: f32x4, b: f32x4) -> (f32x4, f32x4) {
    (a + b, a - b)
}

fn mutate_inout_f32x4(inout v: f32x4, d: f32x4) {
    v = (v + d).wzyx
}

@tailcall
fn tco_simd_acc(n: u32, acc: f32x4, step: f32x4) -> f32x4 {
    if n == 0u32 {
        return acc
    }
    tco_simd_acc(n - 1u32, acc + step, step)
}

// Keep this helper on the AST emitter with a capturing closure to test bidirectional LIR/AST SIMD ABI.
fn ast_simd_interop(a: f32x4, b: f32x4) -> f32x4 {
    let bias: f32 = 0.5f32
    let add_bias = |x: f32| -> f32 { x + bias }
    let c = f32x4.splat(add_bias(1.0f32))
    let s = sum_ten_f32x4(a, b, c, a, b, c, a, b, c, a + b)
    let (p0, p1) = pair_f32x4(s, c)
    p0 + p1
}

pub fn main() -> i32 {
    let a = f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32)
    let b = f32x4.new(0.5f32, -1.5f32, 2.5f32, -3.5f32)
    let hot = hot_simd_construct_lane_loop(16usize, a, b)
    let hp = high_pressure_16_xmm(a)
    let ten = sum_ten_f32x4(
        a, b, a + b, a - b, hp,
        f32x4.new(10.0f32, 20.0f32, 30.0f32, 40.0f32),
        f32x4.new(-1.0f32, -2.0f32, -3.0f32, -4.0f32),
        f32x4.new(0.25f32, 0.5f32, 0.75f32, 1.0f32),
        f32x4.new(11.0f32, 22.0f32, 33.0f32, 44.0f32),
        f32x4.new(100.0f32, 200.0f32, 300.0f32, 400.0f32),
    )
    let (pr0, pr1) = pair_f32x4(ten, hp)
    var mv = pr0
    mutate_inout_f32x4(inout mv, pr1)
    let interop = ast_simd_interop(a, b)
    let tco = tco_simd_acc(50000u32, f32x4.splat(0.0f32), f32x4.new(0.25f32, 0.5f32, 1.0f32, 2.0f32))
    io.println(hot)
    io.println(bitcast.[u32](hp.x))
    io.println(bitcast.[u32](hp.y))
    io.println(bitcast.[u32](hp.z))
    io.println(bitcast.[u32](hp.w))
    io.println(bitcast.[u32](ten.z))
    io.println(bitcast.[u32](ten.w))
    io.println(bitcast.[u32](mv.x))
    io.println(bitcast.[u32](mv.w))
    io.println(bitcast.[u32](interop.z))
    io.println(bitcast.[u32](interop.w))
    io.println(bitcast.[u32](tco.x))
    io.println(bitcast.[u32](tco.w))
    0
}
)";

    const auto srcPath = tmpDir / "simd_abi.stria";
    const auto cPath = tmpDir / "simd_abi.c";
    const auto cBin = tmpDir / "simd_abi_c11";
    const auto natBin = tmpDir / "simd_abi_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const ProcResult emitC =
        runCommandWithEnv({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, buildErr)) << buildErr;

    const ProcResult buildNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runC.stdoutText.empty());
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        const std::string_view hotWin = extractWindowBetweenSentinels(dis, "0x53535353", "\tret");
        ASSERT_FALSE(hotWin.empty());
        expectLirMem2RegConstFold(hotWin, "hot_simd_construct_lane_loop");
        EXPECT_NE(hotWin.find("\tunpcklps "), std::string_view::npos) << hotWin;
        EXPECT_NE(hotWin.find("\tmovlhps "), std::string_view::npos) << hotWin;
        EXPECT_NE(hotWin.find("\tpshufd "), std::string_view::npos) << hotWin;
        EXPECT_NE(hotWin.find("\taddps "), std::string_view::npos) << hotWin;
        EXPECT_NE(hotWin.find("\tmulps "), std::string_view::npos) << hotWin;
        // Verify zero 16-byte stack spills on SimdConstruct, SimdLane, SimdSwizzle, and arithmetic.
        EXPECT_EQ(hotWin.find("PTR [rbp"), std::string_view::npos)
            << "expected zero rbp stack spills in hot_simd_construct_lane_loop:\n"
            << hotWin;
        EXPECT_EQ(hotWin.find("PTR [rsp"), std::string_view::npos)
            << "expected zero rsp stack spills in hot_simd_construct_lane_loop:\n"
            << hotWin;
    }
}

TEST(NativeLirBackendTest, LirSimd128QueryIrJsonParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_simd_ir_parity");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto projDir = tmpDir / "proj";
    ASSERT_TRUE(
        StriaTest::writeTextFile(projDir / "stria.toml", "[package]\nname = \"simd_ir\"\nversion = \"0.1.0\"\n"));

    constexpr std::string_view kIrSrc = R"(module main

fn all_simd_ops(a: f32x4, b: f32x4, mask: i32x4, src: view [f32], inout dst: view mut [f32]) -> f32 {
    let ld = f32x4.load(src, 0usize)
    let c = f32x4.new(a.x, b.y, ld.z, ld.w)
    let s = f32x4.splat(2.0f32)
    let sw = c.wzyx
    let sel = vec.select(mask, sw, s)
    let bm = vec.bitmask(mask)
    let any_b = vec.any(mask)
    let all_b = vec.all(mask)
    let r = vec.trunc(sel) + vec.round(sel) + vec.floor(sel) + vec.ceil(sel)
    let ex = vec.extract(r, 1usize)
    let ins = vec.insert(r, 2usize, ex)
    f32x4.store(inout dst, 0usize, ins)
    let mn = vec.reduce_min(ins)
    let mx = vec.reduce_max(ins)
    vec.dot(ins, vec.abs(c)) + vec.sum(ins) + mn + mx + f32.from(bm) + (if any_b or all_b { 1.0f32 } else { 0.0f32 })
}

pub fn main() -> i32 {
    let arr: [f32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    var out_arr: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    var out_sl = Slice.as_mut(inout out_arr)
    i32.trunc(all_simd_ops(f32x4.splat(1.0f32), f32x4.splat(2.0f32), i32x4.splat(-1), Slice.as_view(arr), inout out_sl))
}
)";

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria", kIrSrc));
    const ProcResult irBoot =
        runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", projDir.string(), "all_simd_ops", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    const ProcResult irSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", projDir.string(), "all_simd_ops", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(irBoot.exitCode, 0) << irBoot.stderrText;
    ASSERT_EQ(irSelf.exitCode, 0) << irSelf.stderrText;
    EXPECT_EQ(irBoot.stdoutText, irSelf.stdoutText);
    for (const char* opTag : {"\"SimdLoad\"", "\"SimdStore\"", "\"SimdSelect\"", "\"SimdBitmask\"", "\"SimdAnyAll\"",
                              "\"SimdReduceMinMax\"", "\"SimdRound\"", "\"SimdConstruct\"", "\"SimdSplat\"",
                              "\"SimdLane\"", "\"SimdSwizzle\"", "\"SimdExtract\"", "\"SimdInsert\"", "\"SimdAbs\"",
                              "\"SimdDot\"", "\"SimdSum\"", "\"SimdFloor\"", "\"SimdCeil\""}) {
        EXPECT_NE(irBoot.stdoutText.find(opTag), std::string::npos) << "Bootstrap missing RVSDG op " << opTag;
        EXPECT_NE(irSelf.stdoutText.find(opTag), std::string::npos) << "Self-host missing RVSDG op " << opTag;
    }
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irSelf.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irSelf.stdoutText;
}

TEST(NativeLirBackendTest, LirSimdLeafInlineAndWindowBceDisasmAndTraps)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_simd_inline_bce");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    constexpr std::string_view kSrc = R"(module simd_inline_bce

import std/io as io

fn soft_clip_leaf(v: f32x4, vceil: f32x4, c27: f32x4, c9: f32x4) -> f32x4 {
    let x = v * vceil
    let x2 = x * x
    let num = x * (c27 + x2)
    let den = c27 + (c9 * x2)
    num / den
}

fn mix_clip_lim4_loop(src: view [f32], inout dst: view mut [f32], gain: f32, inv_ceil: f32) -> u64 {
    if Slice.len(src) == 0x5454_5454usize {
        return 0u64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    let n = if Slice.len(src) < Slice.len(dst) { Slice.len(src) } else { Slice.len(dst) }
    let lim4 = n & (~3usize)
    let vgain = f32x4.splat(gain)
    let vceil = f32x4.splat(inv_ceil)
    let c27 = f32x4.splat(27.0f32)
    let c9 = f32x4.splat(9.0f32)
    var acc = f32x4.splat(0.0f32)
    var i: usize = 0usize
    loop {
        if i >= lim4 {
            break
        }
        let a = f32x4.load(src, i)
        let b = f32x4.load(dst, i)
        let mixed = (a * vgain) + b
        let clipped = soft_clip_leaf(mixed, vceil, c27, c9)
        f32x4.store(inout dst, i, clipped)
        acc = acc + clipped
        i = i +% 4usize
    }
    u64.from(bitcast.[u32](vec.sum(acc))) +% u64.from(q)
}

fn mix_add4_le_loop(inout buf: view mut [f32], scale: f32) -> u64 {
    if Slice.len(buf) == 0x5656_5656usize {
        return 0u64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    let vscale = f32x4.splat(scale)
    var acc = f32x4.splat(0.0f32)
    var i: usize = 0usize
    loop {
        if (i + 4usize) > Slice.len(buf) {
            break
        }
        let v = f32x4.load(buf, i) * vscale
        f32x4.store(inout buf, i, v)
        acc = acc + v
        i = i + 4usize
    }
    u64.from(bitcast.[u32](vec.sum(acc))) +% u64.from(q)
}

fn mix_chunks_div4_loop(inout buf: view mut [f32], bias: f32) -> u64 {
    if Slice.len(buf) == 0x5757_5757usize {
        return 0u64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    let chunks = Slice.len(buf) / 4usize
    let vbias = f32x4.splat(bias)
    var acc = f32x4.splat(0.0f32)
    var k: usize = 0usize
    loop {
        if k >= chunks {
            break
        }
        let off = k * 4usize
        let v = f32x4.load(buf, off) + vbias
        f32x4.store(inout buf, off, v)
        acc = acc + v
        k = k + 1usize
    }
    u64.from(bitcast.[u32](vec.sum(acc))) +% u64.from(q)
}

fn mix_lim8_paired_loop(inout buf: view mut [f32], delta: f32) -> u64 {
    let n = Slice.len(buf)
    let lim8 = n - (n % 8usize)
    let vd = f32x4.splat(delta)
    var acc = f32x4.splat(0.0f32)
    var i: usize = 0usize
    loop {
        if i >= lim8 {
            break
        }
        let lo = f32x4.load(buf, i) + vd
        let hi = f32x4.load(buf, i +% 4usize) - vd
        f32x4.store(inout buf, i, lo)
        f32x4.store(inout buf, i +% 4usize, hi)
        acc = acc + lo + hi
        i = i +% 8usize
    }
    u64.from(bitcast.[u32](vec.sum(acc)))
}

pub fn main() -> i32 needs Alloc {
    var src = Vec.[f32].with_capacity(64usize)
    var dst = Vec.[f32].with_capacity(64usize)
    for i in 0usize..67usize {
        Vec.push(inout src, f32.from(i32.trunc(i)) * 0.0625f32 - 1.5f32)
        Vec.push(inout dst, f32.from(i32.trunc(i)) * 0.03125f32 + 0.25f32)
    }
    var dst_sl = Vec.as_mut_slice(inout dst)
    let h0 = mix_clip_lim4_loop(Vec.as_slice(src), inout dst_sl, 0.75f32, 0.5f32)
    let h1 = mix_add4_le_loop(inout dst_sl, 1.25f32)
    let h2 = mix_chunks_div4_loop(inout dst_sl, 0.125f32)
    let h3 = mix_lim8_paired_loop(inout dst_sl, 0.0625f32)
    io.println(h0)
    io.println(h1)
    io.println(h2)
    io.println(h3)
    io.println(bitcast.[u32](dst[0usize]))
    io.println(bitcast.[u32](dst[31usize]))
    io.println(bitcast.[u32](dst[63usize]))
    0
}
)";

    const auto srcPath = tmpDir / "simd_inline_bce.stria";
    const auto cPath = tmpDir / "simd_inline_bce.c";
    const auto cBin = tmpDir / "simd_inline_bce_c11";
    const auto natBin = tmpDir / "simd_inline_bce_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const ProcResult emitC =
        runCommandWithEnv({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, buildErr)) << buildErr;

    const ProcResult buildNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runC.stdoutText.empty());
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());

        auto checkZeroExternalBranches = [](std::string_view fnWin, const char* fnName) {
            uint64_t loAddr = ~uint64_t{0};
            uint64_t hiAddr = 0;
            std::vector<uint64_t> jumpTargets;
            size_t pos = 0;
            while (pos < fnWin.size()) {
                size_t nl = fnWin.find('\n', pos);
                if (nl == std::string_view::npos) {
                    nl = fnWin.size();
                }
                const std::string_view line = fnWin.substr(pos, nl - pos);
                pos = (nl < fnWin.size()) ? (nl + 1) : fnWin.size();
                const size_t colon = line.find(':');
                if (colon != std::string_view::npos) {
                    size_t s = 0;
                    while (s < colon && line[s] == ' ') {
                        ++s;
                    }
                    if (s < colon) {
                        uint64_t addr = 0;
                        bool hexOk = true;
                        for (size_t k = s; k < colon; ++k) {
                            const char ch = line[k];
                            uint64_t d = 0;
                            if (ch >= '0' && ch <= '9') {
                                d = static_cast<uint64_t>(ch - '0');
                            } else if (ch >= 'a' && ch <= 'f') {
                                d = static_cast<uint64_t>(ch - 'a' + 10);
                            } else if (ch >= 'A' && ch <= 'F') {
                                d = static_cast<uint64_t>(ch - 'A' + 10);
                            } else {
                                hexOk = false;
                                break;
                            }
                            addr = (addr << 4) | d;
                        }
                        if (hexOk) {
                            if (addr < loAddr) {
                                loAddr = addr;
                            }
                            if (addr > hiAddr) {
                                hiAddr = addr;
                            }
                        }
                    }
                }
                const size_t jpos = line.find("\tj");
                if (jpos != std::string_view::npos) {
                    const size_t hx = line.find("0x", jpos);
                    if (hx != std::string_view::npos) {
                        uint64_t tgt = 0;
                        for (size_t k = hx + 2; k < line.size(); ++k) {
                            const char ch = line[k];
                            if (ch >= '0' && ch <= '9') {
                                tgt = (tgt << 4) | static_cast<uint64_t>(ch - '0');
                            } else if (ch >= 'a' && ch <= 'f') {
                                tgt = (tgt << 4) | static_cast<uint64_t>(ch - 'a' + 10);
                            } else if (ch >= 'A' && ch <= 'F') {
                                tgt = (tgt << 4) | static_cast<uint64_t>(ch - 'A' + 10);
                            } else {
                                break;
                            }
                        }
                        jumpTargets.push_back(tgt);
                    }
                }
            }
            ASSERT_LT(loAddr, hiAddr) << fnName << ":\n" << fnWin;
            EXPECT_FALSE(jumpTargets.empty()) << fnName << " expected rotated loop branch:\n" << fnWin;
            for (uint64_t tgt : jumpTargets) {
                EXPECT_GE(tgt, loAddr) << fnName << " jumped outside function (trap stub):\n" << fnWin;
                EXPECT_LE(tgt, hiAddr + 16) << fnName << " jumped outside function (trap stub):\n" << fnWin;
            }
        };

        // Verify mix_clip_lim4_loop inlines the leaf f32x4 helper with zero calls, zero spills, and zero OOB jumps.
        const std::string_view clipWin = extractWindowBetweenSentinels(dis, "0x54545454", "\tret");
        ASSERT_FALSE(clipWin.empty());
        expectLirMem2RegConstFold(clipWin, "mix_clip_lim4_loop");
        EXPECT_EQ(clipWin.find("\tcall "), std::string_view::npos) << clipWin;
        EXPECT_EQ(clipWin.find("PTR [rbp"), std::string_view::npos) << clipWin;
        EXPECT_EQ(clipWin.find("PTR [rsp"), std::string_view::npos) << clipWin;
        EXPECT_NE(clipWin.find("\tdivps "), std::string_view::npos) << clipWin;
        checkZeroExternalBranches(clipWin, "mix_clip_lim4_loop");

        // Verify mix_add4_le_loop elides load and store window checks while keeping the sound i + 4usize overflow
        // guard.
        const std::string_view add4Win = extractWindowBetweenSentinels(dis, "0x56565656", "\tret");
        ASSERT_FALSE(add4Win.empty());
        expectLirMem2RegConstFold(add4Win, "mix_add4_le_loop");
        EXPECT_EQ(add4Win.find("\tcall "), std::string_view::npos) << add4Win;
        EXPECT_EQ(add4Win.find("PTR [rbp"), std::string_view::npos) << add4Win;
        const size_t jaPos = add4Win.find("\tja ");
        ASSERT_NE(jaPos, std::string_view::npos) << add4Win;
        const size_t jmpBack = add4Win.find("\tjmp ", jaPos);
        ASSERT_NE(jmpBack, std::string_view::npos) << add4Win;
        const std::string_view add4Body = add4Win.substr(jaPos, jmpBack - jaPos);
        EXPECT_NE(add4Body.find("\tmovdqu "), std::string_view::npos) << add4Body;
        EXPECT_NE(add4Body.find("\tmulps "), std::string_view::npos) << add4Body;
        EXPECT_EQ(add4Body.find("\tcmp "), std::string_view::npos)
            << "expected zero OOB checks in mix_add4_le_loop body:\n"
            << add4Body;
        EXPECT_EQ(add4Body.find("\tjae "), std::string_view::npos)
            << "expected zero OOB checks in mix_add4_le_loop body:\n"
            << add4Body;
        EXPECT_EQ(add4Body.find("\tjb "), std::string_view::npos)
            << "expected zero OOB checks in mix_add4_le_loop body:\n"
            << add4Body;

        // Verify mix_chunks_div4_loop elides both load and store window checks for chunks = len / 4 with k * 4.
        const std::string_view chunkWin = extractWindowBetweenSentinels(dis, "0x57575757", "\tret");
        ASSERT_FALSE(chunkWin.empty());
        expectLirMem2RegConstFold(chunkWin, "mix_chunks_div4_loop");
        EXPECT_EQ(chunkWin.find("\tcall "), std::string_view::npos) << chunkWin;
        EXPECT_EQ(chunkWin.find("PTR [rbp"), std::string_view::npos) << chunkWin;
        checkZeroExternalBranches(chunkWin, "mix_chunks_div4_loop");
    }

    // Verify unproven window checks still trap with "index out of bounds".
    const std::pair<const char*, const char*> trapCases[] = {
        {"wrap_add4_oob",
         "module t\nfn probe(s: view [f32], start: usize) -> f32 {\n"
         "    if (start +% 4usize) <= Slice.len(s) {\n"
         "        return vec.sum(f32x4.load(s, start))\n"
         "    }\n    0.0f32\n}\n"
         "pub fn main() -> i32 {\n"
         "    let a: [f32; 8] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32]\n"
         "    i32.trunc(probe(Slice.as_view(a), 0xFFFF_FFFF_FFFF_FFFEusize))\n}\n"},
        {"align2_win4_oob",
         "module t\nfn probe(s: view [f32]) -> f32 {\n"
         "    let lim2 = Slice.len(s) & (~1usize)\n"
         "    var acc = 0.0f32\n    var i: usize = 0usize\n"
         "    loop {\n        if i >= lim2 { break }\n"
         "        acc = acc + vec.sum(f32x4.load(s, i))\n        i = i +% 2usize\n    }\n    acc\n}\n"
         "pub fn main() -> i32 {\n"
         "    let a: [f32; 6] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32]\n"
         "    i32.trunc(probe(Slice.as_view(a)))\n}\n"},
        {"odd_start_lim4_oob",
         "module t\nfn probe(s: view [f32]) -> f32 {\n"
         "    let lim4 = Slice.len(s) & (~3usize)\n"
         "    var acc = 0.0f32\n    var i: usize = 1usize\n"
         "    loop {\n        if i >= lim4 { break }\n"
         "        acc = acc + vec.sum(f32x4.load(s, i))\n        i = i +% 4usize\n    }\n    acc\n}\n"
         "pub fn main() -> i32 {\n"
         "    let a: [f32; 8] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32]\n"
         "    i32.trunc(probe(Slice.as_view(a)))\n}\n"},
        {"mutated_vec_len_oob",
         "module t\nfn probe(inout v: Vec[f32]) -> f32 {\n"
         "    let lim4 = Vec.len(v) & (~3usize)\n"
         "    var acc = 0.0f32\n    var i: usize = 0usize\n"
         "    loop {\n        if i >= lim4 { break }\n"
         "        Vec.truncate(inout v, 2usize)\n"
         "        acc = acc + vec.sum(f32x4.load(v, i))\n        i = i +% 4usize\n    }\n    acc\n}\n"
         "pub fn main() -> i32 needs Alloc {\n"
         "    var v = Vec.[f32].with_capacity(8usize)\n"
         "    for _ in 0usize..8usize { Vec.push(inout v, 1.0f32) }\n"
         "    i32.trunc(probe(inout v))\n}\n"},
        {"rem_or_zero_oob",
         "module t\nfn probe(s: view [f32], d: usize) -> f32 {\n"
         "    let n = Slice.len(s)\n"
         "    let lim4 = (n -% rem_or(n, d, 12usize)) & (~3usize)\n"
         "    var acc = 0.0f32\n    var i: usize = 0usize\n"
         "    loop {\n        if i >= lim4 { break }\n"
         "        acc = acc + vec.sum(f32x4.load(s, i))\n        i = i +% 4usize\n    }\n    acc\n}\n"
         "pub fn main() -> i32 {\n"
         "    let a: [f32; 8] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32]\n"
         "    i32.trunc(probe(Slice.as_view(a), 0usize))\n}\n"},
        {"shl64_oob",
         "module t\nfn probe(s: view [f32]) -> f32 {\n"
         "    let n = Slice.len(s)\n"
         "    let sh: usize = 64usize\n"
         "    let lim = (n << sh) & n\n"
         "    var acc = 0.0f32\n    var i: usize = 0usize\n"
         "    loop {\n        if i >= lim { break }\n"
         "        acc = acc + vec.sum(f32x4.load(s, i))\n        i = i +% 4usize\n    }\n    acc\n}\n"
         "pub fn main() -> i32 {\n"
         "    let a: [f32; 6] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32]\n"
         "    i32.trunc(probe(Slice.as_view(a)))\n}\n"},
    };
    for (const auto& [name, code] : trapCases) {
        const auto tSrc = tmpDir / (std::string(name) + ".stria");
        const auto tBin = tmpDir / (std::string(name) + "_nat");
        ASSERT_TRUE(StriaTest::writeTextFile(tSrc, code));
        const ProcResult bRes = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", tSrc.string(), "-o", tBin.string()},
            {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
        ASSERT_EQ(bRes.exitCode, 0) << name << ": " << bRes.stderrText;
        const ProcResult rRes = runCommand({tBin.string()});
        EXPECT_NE(rRes.exitCode, 0) << name << " expected OOB trap";
        EXPECT_NE(rRes.stderrText.find("index out of bounds"), std::string::npos) << name << ": " << rRes.stderrText;
    }
}

TEST(NativeLirBackendTest, LirSimdFma3AndAvx256ParityAndDisasm)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_simd_fma3_avx256");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    constexpr std::string_view kSrc = R"(module simd_fma3_avx256

import std/io as io

fn hot_fma128_loop(a: view [f32], b: view [f32], da: view [f64], db: view [f64]) -> u64 {
    if Slice.len(a) == 0x5858_5858usize {
        return 0u64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    let n4 = (if Slice.len(a) < Slice.len(b) { Slice.len(a) } else { Slice.len(b) }) & (~3usize)
    var acc4 = f32x4.splat(0.25f32)
    var i: usize = 0usize
    loop {
        if i >= n4 {
            break
        }
        acc4 = vec.fma(f32x4.load(a, i), f32x4.load(b, i), acc4)
        i = i +% 4usize
    }
    let n2 = (if Slice.len(da) < Slice.len(db) { Slice.len(da) } else { Slice.len(db) }) & (~1usize)
    var acc2 = f64x2.splat(0.5)
    var j: usize = 0usize
    loop {
        if j >= n2 {
            break
        }
        acc2 = vec.fma(f64x2.load(da, j), f64x2.load(db, j), acc2)
        j = j +% 2usize
    }
    u64.from(bitcast.[u32](vec.sum(acc4))) ^ bitcast.[u64](vec.sum(acc2)) ^ u64.from(q)
}

fn scale_fma_f32x8(a: f32x8, b: f32x8, c: f32x8) -> f32x8 {
    let t = vec.fma(a, b, c)
    (t + a) * f32x8.splat(0.5f32)
}

fn hot_avx256_fma_loop(a: view [f32], b: view [f32], inout out: view mut [f32]) -> u64 {
    if Slice.len(a) == 0x5959_5959usize {
        return 0u64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    let n_ab = if Slice.len(a) < Slice.len(b) { Slice.len(a) } else { Slice.len(b) }
    let n = if n_ab < Slice.len(out) { n_ab } else { Slice.len(out) }
    let lim8 = n & (~7usize)
    var acc = f32x8.splat(0.0f32)
    var i: usize = 0usize
    loop {
        if i >= lim8 {
            break
        }
        let va = f32x8.load(a, i)
        let vb = f32x8.load(b, i)
        let r = scale_fma_f32x8(va, vb, acc)
        f32x8.store(inout out, i, r)
        acc = vec.fma(va, vb, acc)
        i = i +% 8usize
    }
    u64.from(bitcast.[u32](vec.sum(acc))) +% u64.from(q)
}

fn high_pressure_16_ymm(base: f32x8) -> f32x8 {
    let v0 = base + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32)
    let v1 = v0 * f32x8.splat(1.25f32) + f32x8.splat(0.5f32)
    let v2 = v1 - base
    let v3 = vec.fma(v2, f32x8.splat(0.75f32), v0)
    let v4 = v3 + f32x8.splat(2.0f32)
    let v5 = v4 - v1
    let v6 = v5 + f32x8.splat(-1.5f32)
    let v7 = v6 + v2
    let v8 = v7 - v3
    let v9 = v8 + f32x8.splat(3.5f32)
    let v10 = v9 + v4
    let v11 = v10 - v5
    let v12 = v11 + v6
    let v13 = v12 - v7
    let v14 = v13 + v8
    let v15 = v14 - v9
    (v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7) + (v8 + v9 + v10 + v11 + v12 + v13 + v14 + v15)
}

fn ast_avx256_interop(v: f32x8) -> f32x8 {
    let bias: f32 = 1.5f32
    let add_bias = |x: f32| -> f32 { x + bias }
    v + f32x8.splat(add_bias(0.5f32))
}

fn exercise_avx256_float_ops(lane: usize, nan_f: f32, nan_d: f64) -> u64 {
    let a = f32x8.new(-2.75f32, -0.0f32, 0.0f32, 1.5f32, 2.25f32, -3.5f32, 4.0f32, nan_f)
    let b = f32x8.new(1.25f32, 0.0f32, -0.0f32, 2.5f32, -1.0f32, 3.5f32, 9.0f32, 5.0f32)
    let mn = vec.min(a, b)
    let mx = vec.max(a, b)
    let neg_v = -b
    let ab = vec.abs(neg_v)
    let sq = vec.sqrt(ab + f32x8.splat(1.0f32))
    let fl = vec.floor(a)
    let ce = vec.ceil(b)
    let tr = vec.trunc(b)
    let rd = vec.round(b)
    let sz_f = f32x8.new(0.0f32, -0.0f32, 1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32)
    let sz_f2 = f32x8.new(-0.0f32, 0.0f32, -1.0f32, -2.0f32, -3.0f32, -4.0f32, -5.0f32, -6.0f32)
    let rmin_f = vec.reduce_min(sz_f)
    let rmax_f = vec.reduce_max(sz_f2)
    let ex_dyn = vec.extract(sq, lane)
    let ins_dyn = vec.insert(sq, lane, ex_dyn + 1.0f32)
    let ins_c = vec.insert(ins_dyn, 5usize, 7.5f32)
    let dot_f = vec.dot(ins_c, b)
    let eq_f = if (b == b) and (!(b != b)) { 1u64 } else { 0u64 }

    let d0 = f64x4.new(-1.5, -0.0, 4.0, nan_d)
    let d1 = f64x4.new(2.25, 0.0, 9.0, 3.0)
    let d_sw = d1.wzyx
    let d_fma = vec.fma(d_sw, f64x4.splat(0.5), d1)
    let d_mn = vec.min(d0, d1)
    let d_mx = vec.max(d0, d1)
    let d_sq = vec.sqrt(vec.abs(d_fma))
    let d_rd = vec.floor(d1) + vec.ceil(d1) + vec.trunc(d1) + vec.round(d1)
    let sz_d = f64x4.new(0.0, -0.0, 2.0, 3.0)
    let sz_d2 = f64x4.new(-0.0, 0.0, -2.0, -3.0)
    let rmin_d = vec.reduce_min(sz_d)
    let rmax_d = vec.reduce_max(sz_d2)
    let d_dot = vec.dot(d_sq, d_rd)

    var h: u64 = eq_f
    h = h ^ u64.from(bitcast.[u32](vec.extract(mn, 1usize)))
    h = (h *% 131u64) ^ u64.from(bitcast.[u32](vec.extract(mx, 2usize)))
    h = (h *% 131u64) ^ u64.from(bitcast.[u32](vec.extract(mn, 7usize)))
    h = (h *% 131u64) ^ u64.from(bitcast.[u32](vec.extract(mx, 7usize)))
    h = (h *% 131u64) ^ u64.from(bitcast.[u32](rmin_f))
    h = (h *% 131u64) ^ u64.from(bitcast.[u32](rmax_f))
    h = (h *% 131u64) ^ u64.from(bitcast.[u32](vec.sum(fl) + vec.sum(ce) + vec.sum(tr) + vec.sum(rd) + dot_f))
    h = (h *% 131u64) ^ bitcast.[u64](vec.extract(d_mn, 1usize))
    h = (h *% 131u64) ^ bitcast.[u64](vec.extract(d_mx, 3usize))
    h = (h *% 131u64) ^ bitcast.[u64](rmin_d)
    h = (h *% 131u64) ^ bitcast.[u64](rmax_d)
    h = (h *% 131u64) ^ bitcast.[u64](d_dot + vec.sum(d_sq))
    h
}

fn exercise_avx256_int_ops(lane: usize) -> u64 needs Alloc {
    let i32a = i32x8.new(-2147483648, -5, 0, 7, 100, -200, 300, -400)
    let i32b = i32x8.new(3, 4, -2, 5, 10, 20, -30, 40)
    let i32_ab = vec.abs(i32a)
    let i32_ops = ((i32a +% i32b) -% i32b) *% i32b
    let i32_mm = vec.min(i32a, i32b) +% vec.max(i32a, i32b)
    let u32a = u32x8.new(0xFFFF_FFF0u32, 10u32, 20u32, 30u32, 40u32, 50u32, 60u32, 70u32)
    let u32b = u32x8.splat(25u32)
    let u32_mm = vec.min(u32a, u32b) +% vec.max(u32a, u32b)
    let mask32 = i32x8.new(-1, 0, -1, 0, -1, -1, 0, 0)
    let sel32 = vec.select(mask32, i32_ab, i32_ops)
    let bm32 = vec.bitmask(mask32)
    let any32 = if vec.any(mask32) { 1u64 } else { 0u64 }
    let all32 = if vec.all(mask32) { 2u64 } else { 0u64 }
    let all32_t = if vec.all(i32x8.splat(-1)) { 4u64 } else { 0u64 }
    let bc_f = bitcast.[f32x8](sel32)
    let bc_i = bitcast.[i32x8](bc_f)

    let u8a = u8x32.splat(250u8)
    let u8b = u8x32.splat(10u8)
    let u8_s = vec.min(u8a +| u8b, u8x32.splat(200u8)) -| u8b
    let u8_m = vec.insert(u8_s, lane, 129u8)
    let bm8 = vec.bitmask(u8_m)
    let u8_eq = if (u8a == u8a) and (u8a != u8b) { 8u64 } else { 0u64 }
    let u8_ex = vec.extract(u8_m, lane)

    var vvec = Vec.[f32x8].with_capacity(2usize)
    Vec.push(inout vvec, f32x8.splat(1.5f32))
    Vec.push(inout vvec, f32x8.splat(2.5f32))
    Vec.push(inout vvec, f32x8.splat(3.5f32))
    let rem_v = Vec.remove(inout vvec, 1usize)

    var h: u64 = u64.from(bm32) ^ u64.from(bm8) ^ any32 ^ all32 ^ all32_t ^ u8_eq
    h = (h *% 131u64) ^ u64.from(bitcast.[u32](vec.sum(bc_i) +% vec.sum(i32_mm)))
    h = (h *% 131u64) ^ u64.from(vec.sum(u32_mm) +% vec.reduce_min(u32a) +% vec.reduce_max(u32a))
    h = (h *% 131u64) ^ u64.from(vec.sum(u8_s)) ^ u64.from(u8_ex)
    h = (h *% 131u64) ^ u64.from(vec.reduce_min(u8_m)) ^ u64.from(vec.reduce_max(u8_m))
    h = (h *% 131u64) ^ u64.from(bitcast.[u32](vec.sum(rem_v) + vec.sum(vvec[1usize])))
    h
}

pub fn main() -> i32 needs Alloc {
    var fa = Vec.[f32].with_capacity(64usize)
    var fb = Vec.[f32].with_capacity(64usize)
    var fout = Vec.[f32].with_capacity(64usize)
    for i in 0usize..64usize {
        Vec.push(inout fa, f32.from(i32.trunc(i)) * 0.125f32 + 0.5f32)
        Vec.push(inout fb, f32.from(i32.trunc(i)) * 0.0625f32 - 1.0f32)
        Vec.push(inout fout, 0.0f32)
    }
    var da = Vec.[f64].with_capacity(32usize)
    var db = Vec.[f64].with_capacity(32usize)
    for i in 0usize..32usize {
        Vec.push(inout da, f64.from(i32.trunc(i)) * 0.25 + 1.0)
        Vec.push(inout db, f64.from(i32.trunc(i)) * 0.125 - 0.5)
    }
    var fout_sl = Vec.as_mut_slice(inout fout)
    let h_fma128 = hot_fma128_loop(Vec.as_slice(fa), Vec.as_slice(fb), Vec.as_slice(da), Vec.as_slice(db))
    let h_avx256 = hot_avx256_fma_loop(Vec.as_slice(fa), Vec.as_slice(fb), inout fout_sl)
    let hp = high_pressure_16_ymm(f32x8.new(1.0f32, -2.0f32, 3.0f32, -4.0f32, 5.0f32, -6.0f32, 7.0f32, -8.0f32))
    let interop = ast_avx256_interop(hp)
    let nan_f = bitcast.[f32](0x7FC0_0000u32)
    let nan_d = bitcast.[f64](0x7FF8_0000_0000_0000u64)
    let h_flt = exercise_avx256_float_ops(3usize, nan_f, nan_d)
    let h_int = exercise_avx256_int_ops(2usize)
    io.println(h_fma128)
    io.println(h_avx256)
    io.println(bitcast.[u32](vec.sum(hp)))
    io.println(bitcast.[u32](vec.sum(interop)))
    io.println(bitcast.[u32](fout[0usize]))
    io.println(bitcast.[u32](fout[63usize]))
    io.println(h_flt)
    io.println(h_int)
    0
}
)";

    const auto srcPath = tmpDir / "simd_fma3_avx256.stria";
    const auto cPath = tmpDir / "simd_fma3_avx256.c";
    const auto cBin = tmpDir / "simd_fma3_avx256_c11";
    const auto natBin = tmpDir / "simd_fma3_avx256_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const ProcResult emitC =
        runCommandWithEnv({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, buildErr)) << buildErr;

    const ProcResult buildNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runC.stdoutText.empty());
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());

        // 1. 128-bit FMA3 fast path uses register-resident vfmadd231ps / vfmadd231pd.
        const std::string_view fma128Win = extractWindowBetweenSentinels(dis, "0x58585858", "\tret");
        ASSERT_FALSE(fma128Win.empty());
        expectLirMem2RegConstFold(fma128Win, "hot_fma128_loop");
        EXPECT_NE(fma128Win.find("\tvfmadd231ps "), std::string_view::npos) << fma128Win;
        EXPECT_NE(fma128Win.find("\tvfmadd231pd "), std::string_view::npos) << fma128Win;
        // Verify function-entry FMA3 dispatch leaves zero per-instruction CPUID branches and zero stack spills in the
        // loop.
        EXPECT_EQ(fma128Win.find("\tje "), std::string_view::npos)
            << "expected zero per-instruction CPUID branch inside 128-bit FMA3 fast path:\n"
            << fma128Win;
        EXPECT_EQ(fma128Win.find("PTR [rbp"), std::string_view::npos)
            << "expected zero stack spills on 128-bit FMA3 fast path:\n"
            << fma128Win;

        // Verify the 256-bit AVX2 loop inlines the leaf helper with YMM FMA3, vzeroupper, zero calls, and zero spills.
        const std::string_view avx256Win = extractWindowBetweenSentinels(dis, "0x59595959", "\tret");
        ASSERT_FALSE(avx256Win.empty());
        expectLirMem2RegConstFold(avx256Win, "hot_avx256_fma_loop");
        EXPECT_NE(avx256Win.find("\tvmovdqu "), std::string_view::npos) << avx256Win;
        EXPECT_NE(avx256Win.find("\tvfmadd231ps "), std::string_view::npos) << avx256Win;
        EXPECT_NE(avx256Win.find("\tvzeroupper"), std::string_view::npos) << avx256Win;
        EXPECT_EQ(avx256Win.find("\tcall "), std::string_view::npos) << avx256Win;
        const size_t loopBackPos = avx256Win.find("\tjb ");
        ASSERT_NE(loopBackPos, std::string_view::npos) << avx256Win;
        const std::string_view avx256Loop = avx256Win.substr(0, loopBackPos);
        EXPECT_NE(avx256Loop.find("\tvfmadd231ps "), std::string_view::npos) << avx256Loop;
        EXPECT_EQ(avx256Loop.find("PTR [rbp"), std::string_view::npos)
            << "expected zero rbp stack spills in hot_avx256_fma_loop body:\n"
            << avx256Loop;
        EXPECT_EQ(avx256Loop.find("PTR [rsp"), std::string_view::npos)
            << "expected zero rsp stack spills in hot_avx256_fma_loop body:\n"
            << avx256Loop;
    }

    // Verify 256-bit out-of-bounds load, dynamic extract, and dynamic insert trap with "index out of bounds".
    const std::pair<const char*, const char*> trapCases256[] = {
        {"avx256_load_oob",
         "module t\npub fn main() -> i32 {\n"
         "    let a: [f32; 8] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32]\n"
         "    i32.trunc(vec.sum(f32x8.load(Slice.as_view(a), 1usize)))\n}\n"},
        {"avx256_extract_oob",
         "module t\nfn ext(v: f32x8, k: usize) -> f32 { vec.extract(v, k) }\n"
         "pub fn main() -> i32 { i32.trunc(ext(f32x8.splat(1.0f32), 8usize)) }\n"},
        {"avx256_insert_oob",
         "module t\nfn ins(v: f32x8, k: usize) -> f32x8 { vec.insert(v, k, 2.0f32) }\n"
         "pub fn main() -> i32 { i32.trunc(vec.sum(ins(f32x8.splat(1.0f32), 8usize))) }\n"},
    };
    for (const auto& [name, code] : trapCases256) {
        const auto tSrc = tmpDir / (std::string(name) + ".stria");
        const auto tBin = tmpDir / (std::string(name) + "_nat");
        ASSERT_TRUE(StriaTest::writeTextFile(tSrc, code));
        const ProcResult bRes = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", tSrc.string(), "-o", tBin.string()},
            {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
        ASSERT_EQ(bRes.exitCode, 0) << name << ": " << bRes.stderrText;
        const ProcResult rRes = runCommand({tBin.string()});
        EXPECT_NE(rRes.exitCode, 0) << name << " expected OOB trap";
        EXPECT_NE(rRes.stderrText.find("index out of bounds"), std::string::npos) << name << ": " << rRes.stderrText;
    }
}

TEST(NativeLirBackendTest, LirZeroCopyBorrowBitcastAndSimdCopyParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C compiler found";
    }
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_zero_copy_stlf_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    constexpr std::string_view kSrc = R"(module lir_zero_copy_stlf

import std/io as io

@flat @zero_pad
struct Sgr {
    text: [u8; 16],
    len: usize,
}

fn make_sgr_entry(tag: u8, len: usize) -> Sgr {
    var s = Sgr.{ ..zeroed }
    for i in 0usize..16usize {
        s.text[i] = tag +% u8.trunc(i)
    }
    s.len = len
    s
}

// Borrows an immutable view [Sgr] element across u8x16.store without copying Sgr or s.text.
fn emit_sgr_ro(sgr_tbl: view [Sgr], idx: usize, inout dst: view mut [u8], pos_in: usize) -> usize {
    if Slice.len(sgr_tbl) == 0x6161_6161usize {
        return 0usize
    }
    var mp: u32 = 0x1020_3040u32
    let mq: u32 = mp ^ 0x0102_0304u32
    let s = sgr_tbl[idx]
    let v = u8x16.load(Slice.as_view(s.text), 0usize)
    u8x16.store(inout dst, pos_in, v)
    pos_in +% s.len +% usize.from(mq)
}

// Loads four 16-byte rows from a local [u8; 64] without duplicating the 64-byte array per load.
fn store_block64(in init_blk: [u8; 64], inout dst: view mut [u8], stride: usize) -> u64 {
    if stride == 0x6262_6262usize {
        return 0u64
    }
    var mp: u32 = 0x1020_3040u32
    let mq: u32 = mp ^ 0x0102_0304u32
    var blk: [u8; 64] = init_blk
    var d_off: usize = 0usize
    u8x16.store(inout dst, d_off, u8x16.load(blk, 0usize))
    d_off = d_off +% stride
    u8x16.store(inout dst, d_off, u8x16.load(blk, 16usize))
    d_off = d_off +% stride
    u8x16.store(inout dst, d_off, u8x16.load(blk, 32usize))
    d_off = d_off +% stride
    u8x16.store(inout dst, d_off, u8x16.load(blk, 48usize))
    u64.from(dst[0usize]) +% (u64.from(dst[stride *% 3usize +% 15usize]) << 8u64) +% u64.from(mq)
}

// Packs two 64-bit scalars directly into 128-bit SIMD vectors without stack spills.
fn pack_u64_pair_bitcast(d0: u64, d1: u64) -> u64 {
    if d0 == 0x6363_6363u64 {
        return 0u64
    }
    var mp: u32 = 0x1020_3040u32
    let mq: u32 = mp ^ 0x0102_0304u32
    let v: u8x16 = bitcast.[u8x16]([d0, d1])
    let f: f64x2 = bitcast.[f64x2]([f64.from(d0 & 255u64), f64.from(d1 & 255u64)])
    let s0 = u64.from(vec.extract(v, 0usize)) +% (u64.from(vec.extract(v, 8usize)) << 8u64) +%
        (u64.from(vec.extract(v, 15usize)) << 16u64)
    let fsum = u64.trunc(vec.extract(f, 0usize) + vec.extract(f, 1usize))
    s0 +% (fsum << 24u64) +% u64.from(mq)
}

@flat
struct U32Quad {
    vals: [u32; 4],
    tag: u32,
}

fn view_let_u32_field(q: U32Quad) -> u32 {
    let sl = Slice.as_view(q.vals)
    sl[0usize] +% sl[3usize] +% q.tag
}

// Loads a 128-bit SIMD vector directly from an immutable array parameter via bitcast.
fn bitcast_arr16_direct(in a: [u8; 16]) -> u64 {
    let v: u8x16 = bitcast.[u8x16](a)
    u64.from(vec.extract(v, 0usize)) +% (u64.from(vec.extract(v, 15usize)) << 8u64)
}

// Verifies value-copy isolation when mutating local arrays, view mut tables, and escaping slices.
fn aliasing_soundness_checks(inout mut_tbl: view mut [Sgr]) -> u64 {
    var arr: [Sgr; 2] = [make_sgr_entry(0x20u8, 11usize), make_sgr_entry(0x40u8, 9usize)]
    let s_loc = arr[0usize]
    arr[0usize].len = 99usize
    arr[0usize].text[0usize] = 0x5Au8
    let v_loc = u8x16.load(Slice.as_view(s_loc.text), 0usize)
    assert(s_loc.len == 11usize)
    assert(s_loc.text[0usize] == 0x20u8)
    assert(vec.extract(v_loc, 0usize) == 0x20u8)

    let s_mut = mut_tbl[0usize]
    mut_tbl[0usize].len = 77usize
    mut_tbl[0usize].text[0usize] = 0x7Eu8
    let v_mut = u8x16.load(Slice.as_view(s_mut.text), 0usize)
    assert(s_mut.len == 12usize)
    assert(s_mut.text[0usize] == 0x30u8)
    assert(vec.extract(v_mut, 0usize) == 0x30u8)

    var esc_arr: [Sgr; 2] = [make_sgr_entry(0x60u8, 7usize), make_sgr_entry(0x70u8, 8usize)]
    let s_esc = esc_arr[0usize]
    let sl = Slice.as_view(s_esc.text)
    esc_arr[0usize].text[0usize] = 0x33u8
    assert(sl[0usize] == 0x60u8)

    var blk: [u8; 64] = [
        1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8, 9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8, 16u8,
        17u8, 18u8, 19u8, 20u8, 21u8, 22u8, 23u8, 24u8, 25u8, 26u8, 27u8, 28u8, 29u8, 30u8, 31u8, 32u8,
        33u8, 34u8, 35u8, 36u8, 37u8, 38u8, 39u8, 40u8, 41u8, 42u8, 43u8, 44u8, 45u8, 46u8, 47u8, 48u8,
        49u8, 50u8, 51u8, 52u8, 53u8, 54u8, 55u8, 56u8, 57u8, 58u8, 59u8, 60u8, 61u8, 62u8, 63u8, 64u8,
    ]
    let snap = blk
    blk[0usize] = 0xFFu8
    blk[48usize] = 0xEEu8
    let r0 = u8x16.load(snap, 0usize)
    let r3 = u8x16.load(snap, 48usize)
    assert(vec.extract(r0, 0usize) == 1u8)
    assert(vec.extract(r3, 0usize) == 49u8)
    u64.from(s_loc.len) +% (u64.from(s_mut.len) << 8u64) +% (u64.from(sl[0usize]) << 16u64) +%
        (u64.from(vec.extract(r3, 15usize)) << 24u64)
}

// Preserves upper 128 bits of live f32x8 vectors across 64-byte SIMD memcpy and 128-bit pair bitcast.
fn ymm_preserved_across_simd_copy_and_bitcast(in src64: [u8; 64], d0: u64, d1: u64, a: f32x8, b: f32x8) -> u64 {
    let keep0 = a + b
    let keep1 = (a * f32x8.splat(2.0f32)) - b
    var copy64: [u8; 64] = src64
    let v: u8x16 = bitcast.[u8x16]([d0, d1])
    let c0 = u64.from(copy64[0usize]) +% u64.from(copy64[63usize]) +% u64.from(vec.extract(v, 9usize))
    let total = keep0 + keep1
    let hi_sum = vec.extract(total, 4usize) + vec.extract(total, 5usize) + vec.extract(total, 6usize) +
        vec.extract(total, 7usize)
    let lo_sum = vec.extract(total, 0usize) + vec.extract(total, 1usize) + vec.extract(total, 2usize) +
        vec.extract(total, 3usize)
    (u64.from(bitcast.[u32](hi_sum)) +% (u64.from(bitcast.[u32](lo_sum)) << 32u64)) ^ c0
}

// Verifies let bindings captured by parallel loops keep materialization and snapshot isolation.
fn par_capture_pair_and_snap(d0: u64, d1: u64) -> u64 {
    let pair: [u64; 2] = [d0, d1]
    let v: u8x16 = bitcast.[u8x16](pair)
    var out_a: [u64; 2] = [0u64, 0u64]
    independent for inout x in out_a {
        x = pair[0usize] +% pair[1usize]
    }
    var blk: [u8; 64] = [
        1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8, 9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8, 16u8,
        17u8, 18u8, 19u8, 20u8, 21u8, 22u8, 23u8, 24u8, 25u8, 26u8, 27u8, 28u8, 29u8, 30u8, 31u8, 32u8,
        33u8, 34u8, 35u8, 36u8, 37u8, 38u8, 39u8, 40u8, 41u8, 42u8, 43u8, 44u8, 45u8, 46u8, 47u8, 48u8,
        49u8, 50u8, 51u8, 52u8, 53u8, 54u8, 55u8, 56u8, 57u8, 58u8, 59u8, 60u8, 61u8, 62u8, 63u8, 64u8,
    ]
    let snap = blk
    let row0 = u8x16.load(snap, 0usize)
    blk[0usize] = 0xEEu8
    var out_b: [u64; 2] = [0u64, 0u64]
    independent for inout y in out_b {
        y = u64.from(snap[0usize]) +% u64.from(snap[15usize])
    }
    assert(out_b[0usize] == 17u64)
    assert(out_b[1usize] == 17u64)
    out_a[0usize] +% out_a[1usize] +% out_b[0usize] +% u64.from(vec.extract(v, 0usize)) +% u64.from(vec.extract(row0, 0usize))
}

pub fn main() -> i32 needs Alloc {
    var tbl: [Sgr; 4] = [
        make_sgr_entry(0x10u8, 10usize),
        make_sgr_entry(0x20u8, 11usize),
        make_sgr_entry(0x30u8, 12usize),
        make_sgr_entry(0x40u8, 13usize),
    ]
    var dst = Vec.[u8].with_capacity(128usize)
    for _ in 0usize..128usize {
        Vec.push(inout dst, 0u8)
    }
    var dst_sl = Vec.as_mut_slice(inout dst)
    let p1_raw = emit_sgr_ro(Slice.as_view(tbl), 1usize, inout dst_sl, 0usize)
    let p1 = p1_raw -% 0x1122_3344usize
    let p2 = emit_sgr_ro(Slice.as_view(tbl), 3usize, inout dst_sl, p1)
    let h_quad = view_let_u32_field(U32Quad.{ vals: [10u32, 20u32, 30u32, 40u32], tag: 5u32 })

    var blk64: [u8; 64] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    for i in 0usize..64usize {
        blk64[i] = u8.trunc((i *% 3usize) +% 7usize)
    }
    var blk_dst = Vec.[u8].with_capacity(64usize)
    for _ in 0usize..64usize {
        Vec.push(inout blk_dst, 0u8)
    }
    var blk_dst_sl = Vec.as_mut_slice(inout blk_dst)
    let h_blk = store_block64(in blk64, inout blk_dst_sl, 16usize)
    let h_pack = pack_u64_pair_bitcast(0x0102_0304_0506_0708u64, 0x1112_1314_1516_1718u64)
    let arr16: [u8; 16] = [5u8, 6u8, 7u8, 8u8, 9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8, 16u8, 17u8, 18u8, 19u8, 20u8]
    let h_arr = bitcast_arr16_direct(in arr16)

    var mut_tbl: [Sgr; 2] = [make_sgr_entry(0x30u8, 12usize), make_sgr_entry(0x50u8, 14usize)]
    var mut_sl = Slice.as_mut(inout mut_tbl)
    let h_alias = aliasing_soundness_checks(inout mut_sl)

    let va = f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 10.5f32, 20.5f32, 30.5f32, 40.5f32)
    let vb = f32x8.new(0.25f32, 0.5f32, 0.75f32, 1.0f32, 100.0f32, 200.0f32, 300.0f32, 400.0f32)
    let h_ymm = ymm_preserved_across_simd_copy_and_bitcast(in blk64, 0xA1B2_C3D4_E5F6_0718u64, 0x192A_3B4C_5D6E_7F80u64, va, vb)
    let h_par = par_capture_pair_and_snap(0x0102_0304_0506_0708u64, 0x1112_1314_1516_1718u64)

    io.println(p1)
    io.println(p2)
    io.println(dst[0usize])
    io.println(dst[11usize])
    io.println(h_blk)
    io.println(h_pack)
    io.println(h_arr)
    io.println(h_alias)
    io.println(h_ymm)
    io.println(h_quad)
    io.println(h_par)
    0
}
)";

    const auto srcPath = tmpDir / "zero_copy_stlf.stria";
    const auto cPath = tmpDir / "zero_copy_stlf.c";
    const auto cBin = tmpDir / "zero_copy_stlf_c11";
    const auto natBin = tmpDir / "zero_copy_stlf_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const ProcResult emitC =
        runCommandWithEnv({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, buildErr)) << buildErr;

    const ProcResult buildNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runC.stdoutText.empty());
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    // Verify bootstrap and self-host RVSDG query IR parity on read-only Slice.as_view(q.vals).
    const ProcResult irBoot =
        runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", srcPath.string(), "view_let_u32_field", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    const ProcResult irSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", srcPath.string(), "view_let_u32_field", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(irBoot.exitCode, 0) << irBoot.stderrText;
    ASSERT_EQ(irSelf.exitCode, 0) << irSelf.stderrText;
    EXPECT_EQ(irSelf.stdoutText, irBoot.stdoutText);
    EXPECT_NE(irSelf.stdoutText.find("\"SliceFromArray\""), std::string::npos);
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueExpr\""), std::string::npos);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());

        const std::string_view sgrWin = extractWindowBetweenSentinels(dis, "0x61616161", "\tret");
        ASSERT_FALSE(sgrWin.empty());
        expectLirMem2RegConstFold(sgrWin, "emit_sgr_ro");
        EXPECT_NE(sgrWin.find("\tmovdqu "), std::string_view::npos) << sgrWin;
        EXPECT_EQ(sgrWin.find("movdqu xmm14,"), std::string_view::npos)
            << "expected zero stack copy of Sgr or s.text in emit_sgr_ro:\n"
            << sgrWin;
        EXPECT_EQ(sgrWin.find("XMMWORD PTR [rbp"), std::string_view::npos)
            << "expected zero rbp SIMD copy in emit_sgr_ro:\n"
            << sgrWin;

        const std::string_view blkWin = extractWindowBetweenSentinels(dis, "0x62626262", "\tret");
        ASSERT_FALSE(blkWin.empty());
        expectLirMem2RegConstFold(blkWin, "store_block64");
        size_t movdquXmm14Loads = 0;
        for (size_t pos = blkWin.find("movdqu xmm14,"); pos != std::string_view::npos;
             pos = blkWin.find("movdqu xmm14,", pos + 13U)) {
            ++movdquXmm14Loads;
        }
        // Only the single initial 64-byte copy (4 x 16B) should copy blk, never the 4 u8x16.load sites.
        EXPECT_EQ(movdquXmm14Loads, 4U) << "expected exactly 4 SIMD copy loads for initial blk copy:\n" << blkWin;

        const std::string_view packWin = extractWindowBetweenSentinels(dis, "0x63636363", "\tret");
        ASSERT_FALSE(packWin.empty());
        expectLirMem2RegConstFold(packWin, "pack_u64_pair_bitcast");
        EXPECT_NE(packWin.find("\tmovq "), std::string_view::npos) << packWin;
        EXPECT_NE(packWin.find("\tpunpcklqdq "), std::string_view::npos) << packWin;
        EXPECT_EQ(packWin.find("PTR [rbp"), std::string_view::npos)
            << "expected zero rbp stack traffic in pack_u64_pair_bitcast:\n"
            << packWin;
        EXPECT_EQ(packWin.find("PTR [rsp"), std::string_view::npos)
            << "expected zero rsp stack traffic in pack_u64_pair_bitcast:\n"
            << packWin;
    }

    // Verify AArch64 LIR codegen decodes cleanly without unknown instructions, .word, or x18.
    const auto a64Bin = tmpDir / "zero_copy_stlf_a64";
    const ProcResult bA64 = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--target",
                                               "aarch64-linux-elf", srcPath.string(), "-o", a64Bin.string()},
                                              {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(bA64.exitCode, 0) << bA64.stderrText;
    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        std::string elfBytes;
        ASSERT_TRUE(StriaSelfHost::readFileBytes(a64Bin, elfBytes));
        ASSERT_GE(elfBytes.size(), 32U);
        uint64_t entry = 0U;
        for (size_t i = 0U; i < 8U; ++i) {
            entry |= static_cast<uint64_t>(static_cast<uint8_t>(elfBytes[24U + i])) << (i * 8U);
        }
        std::ostringstream addrArg;
        addrArg << "--start-address=0x" << std::hex << entry;
        const ProcResult dis = runCommand({"llvm-objdump", "-d", addrArg.str(), a64Bin.string()});
        ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
        EXPECT_EQ(dis.stdoutText.find("<unknown>"), std::string::npos);
        EXPECT_EQ(dis.stdoutText.find(".word"), std::string::npos);
        EXPECT_EQ(dis.stdoutText.find("\tx18"), std::string::npos);
        EXPECT_EQ(dis.stdoutText.find(", x18"), std::string::npos);
        EXPECT_EQ(dis.stdoutText.find("[x18"), std::string::npos);
        EXPECT_NE(dis.stdoutText.find(".d[1]"), std::string::npos);
    }
}

TEST(NativeLirBackendTest, NativeOwningTemporaryDropsStayBoundedAndLeakFree)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_temp_drops_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const std::string_view src = R"stria(module temp_drops_parity
import std/io as io
import std/mem as mem

struct Boxed {
    tag: usize,
    text: String,
    nums: Vec[u8],
}

enum EErr {
    Boom,
    Msg(String),
}

fn make_s(n: i64) -> String needs Alloc {
    String.fmt("str_payload_{}", n)
}

fn make_v(n: usize) -> Vec[u8] needs Alloc {
    var v = Vec.[u8].with_capacity(n)
    for i in 0usize..n {
        Vec.push(inout v, u8.trunc(i))
    }
    v
}

fn make_box(n: i64) -> Boxed needs Alloc {
    Boxed.{ tag: usize.trunc(n), text: make_s(n), nums: make_v(8usize) }
}

fn fallible_s(n: i64, do_fail: bool) -> String needs Alloc fails EErr {
    if do_fail {
        fail EErr.Msg(String.fmt("err_payload_{}", n))
    }
    String.fmt("ok_payload_{}", n)
}

fn borrow_s(in s: String) -> usize {
    String.len(s)
}

fn borrow_two(in s: String, n: usize) -> usize {
    let bytes = String.as_bytes(s)
    var sum: usize = n
    for i in 0usize..Slice.len(bytes) {
        sum = sum + usize.from(bytes[i])
    }
    sum
}

fn borrow_two_s(in a: String, in b: String) -> usize {
    let ba = String.as_bytes(a)
    let bb = String.as_bytes(b)
    var sum: usize = 0usize
    for i in 0usize..Slice.len(ba) {
        sum = sum + usize.from(ba[i])
    }
    for i in 0usize..Slice.len(bb) {
        sum = sum + usize.from(bb[i])
    }
    sum
}

fn t1_loop_50k() -> usize needs Alloc {
    var acc: usize = 0usize
    for i in 0i64..50000i64 {
        let a = String.len(String.fmt("iter_{}", i))
        let b = make_box(i).tag
        let c = borrow_s(in make_box(i).text)
        let d = if String.fmt("eq_{}", i) == String.fmt("eq_{}", i) { 1usize } else { 0usize }
        acc = acc + a + (b % 7usize) + c + d
    }
    acc
}

fn t2_discarded_catch() -> usize needs Alloc {
    var acc: usize = 0usize
    for i in 0i64..100i64 {
        let _ = fallible_s(i, false) catch |_| { return 999999usize }
        let _ = fallible_s(i, true) catch |e| {
            match e {
                .Boom => String.from_str("b"),
                .Msg(m) => {
                    acc = acc + String.len(m)
                    String.from_str("x")
                }
            }
        }
        fallible_s(i, false) catch |_| { return 888888usize }
        acc = acc + 1usize
    }
    acc
}

fn t3_nested_block_arg() -> usize needs Alloc {
    var acc: usize = 0usize
    for i in 0i64..100i64 {
        let v = borrow_two(in make_s(i), {
            let n1 = String.len(String.fmt("inner_a_{}", i))
            let n2 = String.len(String.fmt("inner_b_{}", i))
            n1 + n2
        })
        let w = borrow_two_s(in make_s(i), in make_s(i + 1i64))
        acc = acc + v + w
    }
    acc
}

fn t4_moved_and_option() -> usize needs Alloc {
    var v = Vec.[String].with_capacity(16usize)
    for i in 0i64..16i64 {
        Vec.push(inout v, make_s(i))
    }
    let opt = Option.[String].Some(make_s(99i64))
    let opt_len = match opt {
        .Some(s) => String.len(s),
        .None => 0usize,
    }
    var acc = opt_len
    for i in 0usize..Vec.len(v) {
        acc = acc + String.len(v[i])
    }
    acc
}

fn t5_straight_line_10() -> usize needs Alloc {
    let a0 = String.len(String.fmt("line_00000000000000000000000000_{}", 0))
    let a1 = String.len(String.fmt("line_00000000000000000000000001_{}", 1))
    let a2 = String.len(String.fmt("line_00000000000000000000000002_{}", 2))
    let a3 = String.len(String.fmt("line_00000000000000000000000003_{}", 3))
    let a4 = String.len(String.fmt("line_00000000000000000000000004_{}", 4))
    let a5 = String.len(String.fmt("line_00000000000000000000000005_{}", 5))
    let a6 = String.len(String.fmt("line_00000000000000000000000006_{}", 6))
    let a7 = String.len(String.fmt("line_00000000000000000000000007_{}", 7))
    let a8 = String.len(String.fmt("line_00000000000000000000000008_{}", 8))
    let a9 = String.len(String.fmt("line_00000000000000000000000009_{}", 9))
    a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9
}

fn t6_cond_short_circuit_and_bounds() -> usize needs Alloc {
    var acc: usize = 0usize
    for i in 0usize..String.len(String.fmt("bound_000000000000000000000000000_{}", 1)) {
        if ((i % 2usize) == 0usize) and (String.len(String.fmt("and_000000000000000000000000_{}", i)) > 5usize) {
            acc = acc + String.len(String.fmt("body_000000000000000000000000_{}", i))
        }
        if ((i % 2usize) == 1usize) or (String.len(String.fmt("or_000000000000000000000000_{}", i)) > 5usize) {
            acc = acc + 1usize
        }
    }
    acc
}

struct Holder {
    total: usize,
    last_len: usize,
}

fn accum_inout_scalar(inout acc: usize, in s: String) {
    let bytes = String.as_bytes(s)
    for i in 0usize..Slice.len(bytes) {
        acc = acc + usize.from(bytes[i])
    }
}

fn stash_inout_struct(inout h: Holder, in s: String) {
    h.last_len = String.len(s)
    h.total = h.total + h.last_len
}

fn make_opt_s(n: i64) -> Option[String] needs Alloc {
    if (n % 3i64) == 0i64 {
        Option.[String].None
    } else {
        Option.[String].Some(make_s(n))
    }
}

fn t7_subregion_match_and_inout() -> usize needs Alloc {
    var acc: usize = 0usize
    var holder = Holder.{ total: 0usize, last_len: 0usize }
    for i in 0i64..200i64 {
        let m_len = match make_opt_s(i) {
            .Some(s) => String.len(s),
            .None => 0usize,
        }
        let branch_s = if (i % 2i64) == 0i64 { make_s(i) } else { make_s(i + 1i64) }
        let b_len = String.len(branch_s)
        accum_inout_scalar(inout acc, in make_box(i).text)
        stash_inout_struct(inout holder, in make_box(i).text)
        acc = acc + m_len + b_len
    }
    acc + holder.total + holder.last_len
}

fn check_case(name: Str, r: usize, max_peak: usize, in ta: mem.TestingAllocator) needs Alloc {
    let st = mem.TestingAllocator.stats(in ta)
    let df = mem.TestingAllocator.double_free_count(in ta)
    let inf = mem.TestingAllocator.invalid_free_count(in ta)
    assert(st.live_allocs == 0usize)
    assert(st.alloc_count == st.free_count)
    assert(df == 0usize)
    assert(inf == 0usize)
    assert(st.peak_bytes <= max_peak)
    let msg = String.fmt("{}: r={} alloc={} live={}", name, r, st.alloc_count, st.live_allocs)
    io.println(String.as_str(msg))
}

fn main() -> i32 needs Alloc {
    var ta1 = mem.TestingAllocator.new()
    var r1: usize = 0usize
    with Alloc = ta1 { r1 = t1_loop_50k() }
    check_case("t1_50k", r1, 256usize, in ta1)

    var ta2 = mem.TestingAllocator.new()
    var r2: usize = 0usize
    with Alloc = ta2 { r2 = t2_discarded_catch() }
    check_case("t2_catch", r2, 256usize, in ta2)

    var ta3 = mem.TestingAllocator.new()
    var r3: usize = 0usize
    with Alloc = ta3 { r3 = t3_nested_block_arg() }
    check_case("t3_nested", r3, 256usize, in ta3)

    var ta4 = mem.TestingAllocator.new()
    var r4: usize = 0usize
    with Alloc = ta4 { r4 = t4_moved_and_option() }
    check_case("t4_moved", r4, 4096usize, in ta4)

    var ta5 = mem.TestingAllocator.new()
    var r5: usize = 0usize
    with Alloc = ta5 { r5 = t5_straight_line_10() }
    check_case("t5_line10", r5, 256usize, in ta5)

    var ta6 = mem.TestingAllocator.new()
    var r6: usize = 0usize
    with Alloc = ta6 { r6 = t6_cond_short_circuit_and_bounds() }
    check_case("t6_cond", r6, 256usize, in ta6)

    var ta7 = mem.TestingAllocator.new()
    var r7: usize = 0usize
    with Alloc = ta7 { r7 = t7_subregion_match_and_inout() }
    check_case("t7_sub_inout", r7, 256usize, in ta7)
    0
}
)stria";

    assertNativeAndCParity(selfHost->native, guard.path(), "temp_drops_parity", src);

    const auto srcPath = guard.path() / "temp_drops_parity.stria";
    const auto a64Bin = guard.path() / "temp_drops_parity_a64";
    const ProcResult bA64 = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--target",
                                               "aarch64-linux-elf", srcPath.string(), "-o", a64Bin.string()},
                                              {{"STRIA_STD_DIR", stdDirString()}, {"PATH", std::string("")}});
    ASSERT_EQ(bA64.exitCode, 0) << bA64.stderrText;

    // Verify RegionTempPlan pins temporaries passed to inout Str calls, capturing closures, and if subregions.
    // Stashed views stay valid across later allocations with zero UAF or leaks.
    const auto stashSrc = guard.path() / "temp_stash_uaf_guard.stria";
    const auto stashBin = guard.path() / "temp_stash_uaf_guard_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(stashSrc, R"stria(module temp_stash_uaf_guard
import std/io as io
import std/mem as mem

struct Boxed {
    tag: usize,
    text: String,
}

fn make_box(n: i64) -> Boxed needs Alloc {
    Boxed.{ tag: usize.trunc(n), text: String.fmt("stash_payload_{}", n) }
}

fn stash_inout(inout saved: Str, in s: String) {
    saved = String.as_str(s)
}

fn sum_bytes(s: Str) -> usize {
    var acc: usize = 0usize
    for i in 0usize..Slice.len(s) {
        acc = acc + usize.from(s[i])
    }
    acc
}

fn run_stash_guards(n: i64) -> usize needs Alloc {
    var saved1: Str = ""
    stash_inout(inout saved1, in make_box(n).text)
    let _clobber1 = String.len(String.fmt("clobber_aaaaaaaaaaaaa_{}", n))
    let a = sum_bytes(saved1)

    var saved2: Str = ""
    var mut_clos = |in s: String| {
        saved2 = String.as_str(s)
    }
    mut_clos(in make_box(n + 1i64).text)
    let _clobber2 = String.len(String.fmt("clobber_bbbbbbbbbbbbb_{}", n))
    let b = sum_bytes(saved2)

    var c: usize = 0usize
    if n >= 0i64 {
        var saved3: Str = ""
        stash_inout(inout saved3, in make_box(n + 2i64).text)
        let _clobber3 = String.len(String.fmt("clobber_ccccccccccccc_{}", n))
        c = sum_bytes(saved3)
    }
    a + b + c
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.new()
    var r: usize = 0usize
    with Alloc = ta {
        r = run_stash_guards(5i64)
    }
    let st = mem.TestingAllocator.stats(in ta)
    let df = mem.TestingAllocator.double_free_count(in ta)
    let inf = mem.TestingAllocator.invalid_free_count(in ta)
    assert(st.live_allocs == 0usize)
    assert(st.alloc_count == st.free_count)
    assert(df == 0usize)
    assert(inf == 0usize)
    let expected = sum_bytes("stash_payload_5") + sum_bytes("stash_payload_6") + sum_bytes("stash_payload_7")
    assert(r == expected)
    let msg = String.fmt("stash_ok={} alloc={} live={}", r, st.alloc_count, st.live_allocs)
    io.println(String.as_str(msg))
    0
}
)stria"));
    const ProcResult bStash = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", stashSrc.string(), "-o", stashBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", std::string("")}});
    ASSERT_EQ(bStash.exitCode, 0) << bStash.stderrText;
    const ProcResult rStash = runCommand({stashBin.string()});
    ASSERT_EQ(rStash.exitCode, 0) << rStash.stderrText;
    EXPECT_TRUE(rStash.stderrText.empty()) << rStash.stderrText;
    EXPECT_NE(rStash.stdoutText.find("stash_ok="), std::string::npos) << rStash.stdoutText;
}

TEST(NativeLirBackendTest, FreeBsdNativeThreadSpawnJoinAndWeakLock)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_freebsd_threads_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto srcPath = guard.path() / "freebsd_threads.stria";
    const auto fbsdBin = guard.path() / "freebsd_threads_x64";
    const auto fbsdA64Bin = guard.path() / "freebsd_threads_a64";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module freebsd_threads
import std/io as io
import std/sync/arc as arc

fn main() -> i32 needs Alloc, Threads {
    let counter = arc.Arc.[Atomic[u64]].new(Atomic.[u64].new(0u64))
    let c1 = arc.Arc.clone(in counter)
    let c2 = arc.Arc.clone(in counter)
    let lock = arc.Arc.[WeakLock[i64]].new(WeakLock.new(0i64))
    let l1 = arc.Arc.clone(in lock)
    let l2 = arc.Arc.clone(in lock)
    let h1 = Thread.spawn(own || -> i64 needs Alloc {
        let _ = arc.Arc.with_ref.[u64](in c1, |in a| Atomic.fetch_add(in a, 10u64, .seq_cst))
        for _ in 0..10 {
            arc.Arc.with_ref.[()](in l1, |in w| {
                weak_section(w) {
                } upgrade |inout v| {
                    v = v + 1i64
                }
            })
        }
        let s = String.fmt("worker1_{}", 1)
        i64.trunc(String.len(s))
    })
    let h2 = Thread.spawn(own || -> String needs Alloc {
        let _ = arc.Arc.with_ref.[u64](in c2, |in a| Atomic.fetch_add(in a, 32u64, .seq_cst))
        for _ in 0..17 {
            arc.Arc.with_ref.[()](in l2, |in w| {
                weak_section(w) {
                } upgrade |inout v| {
                    v = v + 1i64
                }
            })
        }
        String.fmt("hello_{}", 2)
    })
    let _fin = JoinHandle.is_finished(in h1)
    let r1 = JoinHandle.join(move h1)
    let s2 = JoinHandle.join(move h2)
    let total = arc.Arc.with_ref.[u64](in counter, |in a| Atomic.load(in a, .seq_cst))
    let lv = arc.Arc.with_ref.[i64](in lock, |in w| {
        var out: i64 = 0i64
        weak_section(w) {
        } upgrade |inout v| {
            out = v
        }
        out
    })
    let msg = String.fmt("r1={} s2={} total={} lv={}", r1, String.as_str(s2), total, lv)
    io.println(String.as_str(msg))
    0
}
)stria"));

    const ProcResult bFbsd = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--target",
                                                "x86_64-freebsd-elf", srcPath.string(), "-o", fbsdBin.string()},
                                               {{"STRIA_STD_DIR", stdDirString()}, {"PATH", std::string("")}});
    ASSERT_EQ(bFbsd.exitCode, 0) << bFbsd.stderrText;
    EXPECT_EQ(bFbsd.stderrText.find("E_EMIT_NATIVE"), std::string::npos) << bFbsd.stderrText;

    // Verify FreeBSD ELF64 header (EI_OSABI = 9, e_machine = 62).
    std::string elfBytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(fbsdBin, elfBytes));
    ASSERT_GE(elfBytes.size(), 64U);
    EXPECT_EQ(static_cast<uint8_t>(elfBytes[0]), 0x7FU);
    EXPECT_EQ(static_cast<uint8_t>(elfBytes[1]), static_cast<uint8_t>('E'));
    EXPECT_EQ(static_cast<uint8_t>(elfBytes[2]), static_cast<uint8_t>('L'));
    EXPECT_EQ(static_cast<uint8_t>(elfBytes[3]), static_cast<uint8_t>('F'));
    EXPECT_EQ(static_cast<uint8_t>(elfBytes[4]), 2U);
    EXPECT_EQ(static_cast<uint8_t>(elfBytes[7]), 9U);
    EXPECT_EQ(static_cast<uint8_t>(elfBytes[18]), 62U);

    // Verify FreeBSD thread syscalls in x86-64 disassembly (thr_new=455, thr_exit=431, _umtx_op=454, thr_self=432,
    // sysarch=165).
    if (StriaTest::hasGnuObjdump()) {
        const std::string disasm = disassembleNativeBinary(fbsdBin);
        ASSERT_FALSE(disasm.empty());
        EXPECT_NE(disasm.find("eax,0x1c7"), std::string::npos) << "missing FreeBSD SYS_thr_new (455)";
        EXPECT_NE(disasm.find("eax,0x1af"), std::string::npos) << "missing FreeBSD SYS_thr_exit (431)";
        EXPECT_NE(disasm.find("eax,0x1c6"), std::string::npos) << "missing FreeBSD SYS__umtx_op (454)";
        EXPECT_NE(disasm.find("eax,0x1b0"), std::string::npos) << "missing FreeBSD SYS_thr_self (432)";
        EXPECT_NE(disasm.find("eax,0xa5"), std::string::npos) << "missing FreeBSD SYS_sysarch (165)";
        EXPECT_NE(disasm.find("eax,0x1dd"), std::string::npos) << "missing FreeBSD SYS_mmap (477)";
        EXPECT_NE(disasm.find("eax,0x49"), std::string::npos) << "missing FreeBSD SYS_munmap (73)";
        EXPECT_NE(disasm.find("eax,0x4a"), std::string::npos) << "missing FreeBSD SYS_mprotect (74)";
        // Verify stubs save and restore FreeBSD sysretq-zeroed argument registers around SYS_sysarch and SYS_thr_self.
        const size_t sysarchPos = disasm.find("eax,0xa5");
        ASSERT_NE(sysarchPos, std::string::npos);
        const size_t sysarchSyscall = disasm.find("syscall", sysarchPos);
        ASSERT_NE(sysarchSyscall, std::string::npos);
        const size_t sysarchStart = sysarchPos > 320U ? sysarchPos - 320U : 0U;
        const std::string_view sysarchBefore(disasm.data() + sysarchStart, sysarchPos - sysarchStart);
        const std::string_view sysarchAfter(disasm.data() + sysarchSyscall,
                                            std::min<size_t>(320U, disasm.size() - sysarchSyscall));
        EXPECT_NE(sysarchBefore.find("push   r9"), std::string_view::npos) << sysarchBefore;
        EXPECT_NE(sysarchBefore.find("push   r10"), std::string_view::npos) << sysarchBefore;
        EXPECT_NE(sysarchAfter.find("pop    r10"), std::string_view::npos) << sysarchAfter;
        EXPECT_NE(sysarchAfter.find("pop    r9"), std::string_view::npos) << sysarchAfter;
        const size_t thrSelfPos = disasm.find("eax,0x1b0");
        ASSERT_NE(thrSelfPos, std::string::npos);
        const size_t thrSelfSyscall = disasm.find("syscall", thrSelfPos);
        ASSERT_NE(thrSelfSyscall, std::string::npos);
        const size_t thrSelfStart = thrSelfPos > 480U ? thrSelfPos - 480U : 0U;
        const std::string_view thrSelfBefore(disasm.data() + thrSelfStart, thrSelfPos - thrSelfStart);
        const std::string_view thrSelfAfter(disasm.data() + thrSelfSyscall,
                                            std::min<size_t>(480U, disasm.size() - thrSelfSyscall));
        EXPECT_NE(thrSelfBefore.find("push   rdi"), std::string_view::npos) << thrSelfBefore;
        EXPECT_NE(thrSelfBefore.find("push   rsi"), std::string_view::npos) << thrSelfBefore;
        EXPECT_NE(thrSelfBefore.find("push   rdx"), std::string_view::npos) << thrSelfBefore;
        EXPECT_NE(thrSelfBefore.find("push   r8"), std::string_view::npos) << thrSelfBefore;
        EXPECT_NE(thrSelfBefore.find("push   r9"), std::string_view::npos) << thrSelfBefore;
        EXPECT_NE(thrSelfBefore.find("push   r10"), std::string_view::npos) << thrSelfBefore;
        EXPECT_NE(thrSelfAfter.find("pop    r10"), std::string_view::npos) << thrSelfAfter;
        EXPECT_NE(thrSelfAfter.find("pop    r9"), std::string_view::npos) << thrSelfAfter;
        EXPECT_NE(thrSelfAfter.find("pop    r8"), std::string_view::npos) << thrSelfAfter;
        EXPECT_NE(thrSelfAfter.find("pop    rdx"), std::string_view::npos) << thrSelfAfter;
        EXPECT_NE(thrSelfAfter.find("pop    rsi"), std::string_view::npos) << thrSelfAfter;
        EXPECT_NE(thrSelfAfter.find("pop    rdi"), std::string_view::npos) << thrSelfAfter;
    }

    // Verify AArch64 FreeBSD emission succeeds cleanly too.
    const ProcResult bFbsdA64 = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--target",
                                                   "aarch64-freebsd-elf", srcPath.string(), "-o", fbsdA64Bin.string()},
                                                  {{"STRIA_STD_DIR", stdDirString()}, {"PATH", std::string("")}});
    ASSERT_EQ(bFbsdA64.exitCode, 0) << bFbsdA64.stderrText;

#if defined(__FreeBSD__) && defined(__x86_64__)
    const ProcResult runFbsd = runCommand({fbsdBin.string()});
    ASSERT_EQ(runFbsd.exitCode, 0) << runFbsd.stderrText;
    EXPECT_TRUE(runFbsd.stderrText.empty()) << runFbsd.stderrText;
    EXPECT_EQ(runFbsd.stdoutText, "r1=9 s2=hello_2 total=42 lv=27\n");
#elif defined(__linux__) && defined(__x86_64__)
    const auto linuxBin = guard.path() / "freebsd_threads_linux_x64";
    const ProcResult bLinux = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--target",
                                                 "x86_64-linux-elf", srcPath.string(), "-o", linuxBin.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}, {"PATH", std::string("")}});
    ASSERT_EQ(bLinux.exitCode, 0) << bLinux.stderrText;
    const ProcResult runLinux = runCommand({linuxBin.string()});
    ASSERT_EQ(runLinux.exitCode, 0) << runLinux.stderrText;
    EXPECT_TRUE(runLinux.stderrText.empty()) << runLinux.stderrText;
    EXPECT_EQ(runLinux.stdoutText, "r1=9 s2=hello_2 total=42 lv=27\n");
#endif
}

#endif // (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

#if defined(__linux__) && defined(__x86_64__)

TEST(NativeLirBackendTest, LirAtomicArcWeakLockErrorTraceAndDisasmParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_sync_parity");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    static constexpr std::string_view kSrc = R"(
module lir_sync_parity

import std/io as io
import std/mem as mem
import std/sync/mutex as mutex
import std/sync/rwlock as rwlock

struct SharedCounter {
    v: Atomic[u32],
    acc: Atomic[i64],
}

struct OwnedBundle {
    arc: ArcBox[Vec[u32]],
    hits: Atomic[u32],
}

fn read_counter_leaf(in c: SharedCounter) -> u32 {
    Atomic.load(c.v, .acquire)
}

fn exercise_atomics_and_in_struct(in c: SharedCounter, in sl: view [Atomic[u32]]) -> u64 {
    let sent_tag: u32 = Atomic.load(c.v, .relaxed) ^ 0x6262_6262u32
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var ab = Atomic.[bool].new(false)
    let b0 = Atomic.swap(ab, true, .acq_rel)
    let b1 = Atomic.compare_exchange(ab, true, false, .seq_cst, .acquire)
    var a8 = Atomic.[u8].new(0x0Fu8)
    let o8 = Atomic.fetch_or(a8, 0xF0u8, .acq_rel)
    let x8 = Atomic.fetch_xor(a8, 0xAAu8, .acq_rel)
    let a8_and = Atomic.fetch_and(a8, 0x0Fu8, .relaxed)
    var a16 = Atomic.[i16].new(-10i16)
    let mn16 = Atomic.fetch_min(a16, -25i16, .acq_rel)
    let mx16 = Atomic.fetch_max(a16, 40i16, .acq_rel)
    var a32 = Atomic.[u32].new(100u32)
    let p_add = Atomic.fetch_add(a32, 23u32, .seq_cst)
    let p_sub = Atomic.fetch_sub(a32, 13u32, .acq_rel)
    let cas_ok = Atomic.compare_exchange(a32, 110u32, 250u32, .acq_rel, .acquire)
    let cas_no = Atomic.compare_exchange_weak(a32, 110u32, 999u32, .relaxed, .relaxed)
    Atomic.store(a32, 300u32, .release)
    Atomic.fence(.seq_cst)
    Atomic.compiler_fence(.acq_rel)
    Atomic.spin_loop_hint()
    let prev_c = Atomic.fetch_add(c.v, 7u32, .seq_cst)
    let prev_acc = Atomic.fetch_add(c.acc, -5i64, .acq_rel)
    let s0 = Atomic.fetch_add(sl[0usize], 11u32, .relaxed)
    let s1 = Atomic.load(sl[1usize], .acquire)
    let c_now = read_counter_leaf(c)
    var out: u64 = u64.from(sent_tag) +% u64.from(q)
    out = out +% (if (!b0) and b1 { 1u64 } else { 0u64 })
    out = out +% u64.from(o8) +% u64.from(x8) +% u64.from(a8_and)
    out = out +% u64.trunc(i64.from(mn16) +% i64.from(mx16))
    out = out +% u64.from(p_add) +% u64.from(p_sub) +% u64.from(Atomic.load(a32, .acquire))
    out = out +% (if cas_ok and (!cas_no) { 1000u64 } else { 0u64 })
    out = out +% u64.from(prev_c) +% u64.trunc(prev_acc) +% u64.from(s0 +% s1 +% c_now)
    out
}

fn hot_arc_with_ref_loop(in a: ArcBox[SharedCounter], n: usize) -> u64 {
    if n == 0x6363_6363usize {
        return 0u64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var sum: u64 = u64.from(q)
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

fn exercise_arc_weak_and_overaligned() -> u64 needs Alloc {
    var total: u64 = 0u64
    var xs = Vec.[u32].with_capacity(4usize)
    Vec.push(inout xs, 10u32)
    Vec.push(inout xs, 20u32)
    Vec.push(inout xs, 30u32)
    var a = ArcBox.[Vec[u32]].new(move xs)
    assert(ArcBox.strong_count(a) == 1usize)
    assert(ArcBox.weak_count(a) == 0usize)

    // Unique ArcBox allows in-place with_mut and runs defer with live param access.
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

    // Shared ArcBox returns None on with_mut and fails try_unwrap cleanly.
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

    // WeakBox downgrade, clone, ptr_eq, upgrade, and post-drop None behavior.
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

    // Nested ArcBox inside struct and Vec drops cleanly.
    var bundles = Vec.[OwnedBundle].new()
    Vec.push(inout bundles, OwnedBundle.{ arc: ArcBox.clone(a), hits: Atomic.[u32].new(3u32) })
    let bh = Atomic.fetch_add(bundles[0usize].hits, 2u32, .relaxed)
    total = total +% u64.from(bh)
    Vec.clear(inout bundles)

    // Over-aligned 32-byte f32x8 payload inside ArcBox.
    let av = ArcBox.[f32x8].new(f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32))
    let av_sum = ArcBox.with_ref(av, |in vf: f32x8| -> f32 { vec.sum(vf) })
    total = total +% u64.from(bitcast.[u32](av_sum))

    // Sole remaining strong handle succeeds on try_unwrap.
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

fn weak_lock_early_return(in wl: WeakLock[Vec[u32]], early: bool) -> u64 needs Alloc {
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

fn weak_lock_sum(in wl: WeakLock[Vec[u32]]) -> u64 {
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

fn exercise_weak_lock_mutex_rwlock_trace(t: ErrorTrace) -> u64 needs Alloc {
    ErrorTrace.print(t)
    let _ = ErrorTrace.len(t)
    var acc: u64 = 0u64
    var init_v = Vec.[u32].new()
    Vec.push(inout init_v, 9u32)
    let wl = WeakLock.[Vec[u32]].new(move init_v)
    acc = acc +% weak_lock_early_return(wl, true)
    acc = acc +% weak_lock_early_return(wl, false)
    acc = acc +% weak_lock_sum(wl)

    let m = mutex.Mutex.[i64].new(10i64)
    let mv = mutex.Mutex.with_lock.[i64](in m, |inout x| {
        x = x +% 15i64
        x
    })
    let rw = rwlock.RwLock.[i64].new(20i64)
    let _ = rwlock.RwLock.write.[i64](in rw, |inout x| {
        x = x +% 7i64
        x
    })
    let rv = rwlock.RwLock.read.[i64](in rw, |x| x)
    acc +% u64.trunc(mv +% rv)
}

fn run_all_under_ta(t: ErrorTrace) -> u64 needs Alloc {
    let sc = SharedCounter.{ v: Atomic.[u32].new(2u32), acc: Atomic.[i64].new(50i64) }
    var arr: [Atomic[u32]; 2] = [Atomic.[u32].new(3u32), Atomic.[u32].new(4u32)]
    let r0 = exercise_atomics_and_in_struct(sc, Slice.as_view(arr))
    let arc_sc = ArcBox.[SharedCounter].new(SharedCounter.{ v: Atomic.[u32].new(1u32), acc: Atomic.[i64].new(0i64) })
    let r1 = hot_arc_with_ref_loop(arc_sc, 16usize)
    let r2 = exercise_arc_weak_and_overaligned()
    let r3 = exercise_weak_lock_mutex_rwlock_trace(t)
    r0 ^ r1 ^ r2 ^ r3
}

fn maybe_fail(flag: bool) -> u64 fails u32 {
    if flag { fail 9u32 }
    1u64
}

pub fn main() -> i32 needs Alloc {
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
    io.println(res)
    0
}
)";

    const auto srcPath = tmpDir / "sync_parity.stria";
    const auto cPath = tmpDir / "sync_parity.c";
    const auto cBin = tmpDir / "sync_parity_c11";
    const auto natBin = tmpDir / "sync_parity_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const ProcResult emitC =
        runCommandWithEnv({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, buildErr)) << buildErr;

    const ProcResult buildNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runC.stdoutText.empty());
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());

        // Verify the atomic function lowers through LIR with hardware atomic instructions.
        const std::string_view atomWin = extractWindowBetweenSentinels(dis, "0x62626262", "\tret");
        ASSERT_FALSE(atomWin.empty());
        expectLirMem2RegConstFold(atomWin, "exercise_atomics_and_in_struct");
        EXPECT_NE(atomWin.find("\tlock xadd "), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("\tlock cmpxchg "), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("\txchg "), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("\tmfence"), std::string_view::npos) << atomWin;
        EXPECT_NE(atomWin.find("\tpause"), std::string_view::npos) << atomWin;

        // Verify the ArcBox.with_ref loop lowers through LIR without indirect closure calls.
        const std::string_view arcWin = extractWindowBetweenSentinels(dis, "0x63636363", "\tret");
        ASSERT_FALSE(arcWin.empty());
        expectLirMem2RegConstFold(arcWin, "hot_arc_with_ref_loop");
        EXPECT_NE(arcWin.find("\tlock xadd "), std::string_view::npos) << arcWin;
        EXPECT_EQ(arcWin.find("\tcall "), std::string_view::npos) << arcWin;
    }
}

TEST(NativeLirBackendTest, LirSysAtomicAndQueryIrSyncParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_sys_atomic");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto pkgDir = tmpDir / "pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "stria.toml", R"(
[package]
name = "sys_atom_pkg"
version = "0.1.0"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));

    static constexpr std::string_view kPkgSrc = R"(
module main

import std/io as io

struct Holder {
    cell: Atomic[u32],
}

fn sys_atomic_ops(in h: Holder) -> u32 {
    let addr = Sys.atomic_u32_addr(h.cell)
    if addr == 0x6464_6464u64 {
        return 0u32
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    Sys.atomic_store_u32_rel(addr, 17u32)
    let prev = Sys.atomic_fetch_add_u32_seq_cst(addr, 25u32)
    let now = Sys.atomic_load_u32_acq(addr)
    q +% prev +% now
}

fn all_sync_ir_ops(in h: Holder, x: i32) -> i32 needs Alloc {
    let cur_cell = Atomic.load(h.cell, .acquire)
    let addr = Sys.atomic_u32_addr(h.cell)
    let old = Sys.atomic_fetch_add_u32_seq_cst(addr, 1u32)
    let a = ArcBox.[i32].new(x)
    let c = ArcBox.clone(a)
    let r = ArcBox.with_ref(a, |in v: i32| -> i32 { v +% 2 })
    var wl = WeakLock.[i32].new(r)
    var out: i32 = 0
    weak_section (wl) { } upgrade |inout d| {
        d = d +% 3
        out = d
    }
    let _ = ArcBox.try_unwrap(move c)
    out +% i32.trunc(old +% cur_cell)
}

pub fn main() -> i32 needs Alloc {
    let h = Holder.{ cell: Atomic.[u32].new(0u32) }
    let r0 = sys_atomic_ops(h)
    let r1 = all_sync_ir_ops(h, 9)
    io.println(r0)
    io.println(r1)
    0
}
)";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "main.stria", kPkgSrc));

    const auto cPath = tmpDir / "sys_atom.c";
    const auto cBin = tmpDir / "sys_atom_c11";
    const auto natBin = tmpDir / "sys_atom_native";

    const ProcResult emitC =
        runCommandWithEnv({selfHost->native.string(), "emit-c", pkgDir.string(), "-o", cPath.string()},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, buildErr)) << buildErr;

    const ProcResult buildNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", pkgDir.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runC.stdoutText.empty());
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        const std::string_view sysWin = extractWindowBetweenSentinels(dis, "0x64646464", "\tret");
        ASSERT_FALSE(sysWin.empty());
        expectLirMem2RegConstFold(sysWin, "sys_atomic_ops");
        EXPECT_NE(sysWin.find("\tlock xadd "), std::string_view::npos) << sysWin;
    }

    // Verify bootstrap and self-hosted query ir --json match identically on sync RVSDG ops.
    const ProcResult irBoot =
        runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", pkgDir.string(), "all_sync_ir_ops", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    const ProcResult irSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", pkgDir.string(), "all_sync_ir_ops", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(irBoot.exitCode, 0) << irBoot.stderrText;
    ASSERT_EQ(irSelf.exitCode, 0) << irSelf.stderrText;
    EXPECT_EQ(irSelf.stdoutText, irBoot.stdoutText);
    for (const char* token : {"\"AtomicOp\"", "\"SysAtomicOp\"", "\"ArcOp\"", "\"ArcWith\"", "\"WeakLock\""}) {
        EXPECT_NE(irSelf.stdoutText.find(token), std::string::npos) << "missing " << token;
    }
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irSelf.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irSelf.stdoutText;

    // Verify null and misaligned Sys.atomic_* addresses trap cleanly.
    const std::pair<const char*, const char*> trapCases[] = {
        {"sys_atomic_null_load", "module main\npub fn main() -> i32 { i32.trunc(Sys.atomic_load_u32_acq(0u64)) }\n"},
        {"sys_atomic_misaligned_store",
         "module main\npub fn main() -> i32 {\n    Sys.atomic_store_u32_rel(1u64, 5u32)\n    0\n}\n"},
    };
    for (const auto& [name, code] : trapCases) {
        const auto tPkg = tmpDir / name;
        ASSERT_TRUE(StriaTest::writeTextFile(tPkg / "stria.toml", R"(
[package]
name = "trap_sys_atom"
version = "0.1.0"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(tPkg / "src" / "main.stria", code));
        const auto tBin = tmpDir / (std::string(name) + "_nat");
        const ProcResult bRes = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", tPkg.string(), "-o", tBin.string()},
            {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
        ASSERT_EQ(bRes.exitCode, 0) << name << ": " << bRes.stderrText;
        const ProcResult rRes = runCommand({tBin.string()});
        EXPECT_NE(rRes.exitCode, 0) << name << " expected address validation trap";
        EXPECT_NE(rRes.stderrText.find("invalid raw address"), std::string::npos) << name << ": " << rRes.stderrText;
    }
}

TEST(NativeLirBackendTest, LirClosuresCapabilitiesInt128AndDisasmParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_clos_cap_i128");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module lir_clos_cap_i128

import std/algo as algo

enum CapErr {
    Boom,
}

cap Accum {
    fn add(delta: i64) -> i64
}

cap Bonus {
    fn scale(x: i64) -> i64
}

@flat
struct BigStack64K {
    bytes: [u8; 65536],
}

const LABELS: [Str; 3] = ["alpha", "beta", "gamma"]
const PAIRS: [(Str, i64); 2] = [("alpha", 11i64), ("beta", 29i64)]

fn check_bias(ok: bool) -> i64 fails CapErr {
    if !ok {
        fail CapErr.Boom
    }
    50i64
}

fn with_cap_diverging_bind(ok: bool) -> i64 fails CapErr {
    var bias: i64 = 0i64
    with Accum = {
        bias = check_bias(ok)?
        Accum.{
            add: |d: i64| -> i64 { d +% bias },
        }
    } {
        return Accum.add(5i64)
    }
}

fn with_cap_uncond_diverging_bind() -> i64 fails CapErr {
    with Accum = { fail CapErr.Boom } {
        return Accum.add(5i64)
    }
}

fn rng_high_bit_f64_bits(raw_val: u64) -> u64 {
    let fixed_rng = Rng.{
        next_u64: || -> u64 { raw_val },
    }
    var bits: u64 = 0u64
    with Rng = fixed_rng {
        let f = Rng.next_f64()
        assert((f >= 0.5) and (f < 1.0))
        bits = f64.to_bits(f)
    }
    bits
}

fn zeroed_across_weak_and_branch(in wl: WeakLock[u64], pick: bool) -> u64 {
    let z_imm = BigStack64K.{ ..zeroed }
    var copy_z = z_imm
    copy_z.bytes[1usize] = 5u8
    var acc: u64 = 0u64
    weak_section (wl) {
        acc = 1u64
    } upgrade |inout v| {
        v = v +% 3u64
        acc = v
    }
    let extra: u64 = if pick {
        u64.from(copy_z.bytes[1usize]) +% u64.from(z_imm.bytes[1usize]) +% 10u64
    } else {
        u64.from(copy_z.bytes[65535usize]) +% u64.from(z_imm.bytes[65534usize]) +% 20u64
    }
    acc +% extra
}

fn double_val(x: i64) -> i64 {
    x *% 2i64
}

fn apply_twice(f: fn(i64) -> i64, x: i64) -> i64 {
    f(f(x))
}

fn fib_rec(n: u64) -> u64 {
    if n <= 1u64 {
        return n
    }
    fib_rec(n - 1u64) +% fib_rec(n - 2u64)
}

fn closures_and_hof(in words: Vec[String], seed: i64, pick: bool) -> i64 {
    if seed == 0x7171_7171i64 {
        return 0i64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32

    var total: i64 = seed
    var bump: fn mut(i64) -> i64 = |d: i64| -> i64 {
        total = total +% d
        total
    }
    let a0 = bump(5i64)
    let a1 = bump(7i64)

    let word_len: fn(usize) -> usize = |idx: usize| -> usize {
        String.len(words[idx])
    }
    let wl = word_len(0usize) +% word_len(1usize)

    let fv: fn(i64) -> i64 = double_val
    let r_hof = apply_twice(|v: i64| -> i64 { v +% 3i64 }, seed) +% apply_twice(fv, 4i64)

    let fall_clos: fn(i64) -> i64 fails CapErr = |v: i64| -> i64 fails CapErr {
        if v < 0i64 {
            fail CapErr.Boom
        }
        v +% 11i64
    }
    let ok_c = fall_clos(seed) catch |_| { -1i64 }
    let err_c = fall_clos(-3i64) catch |_| { 99i64 }

    let d0 = |v: i64| -> i64 { v +% 100i64 }
    let d1 = |v: i64| -> i64 { v *% 3i64 }
    let dyn_f = if pick { d0 } else { d1 }
    let r_dyn = dyn_f(seed)

    var arr: [i32; 5] = [50, 10, 40, 20, 30]
    var sl = Slice.as_mut(inout arr)
    algo.sort_by(inout sl, |in x: i32, in y: i32| -> i32 {
        if x < y { -1 } else if x > y { 1 } else { 0 }
    })
    let sorted_sum = i64.from(arr[0usize]) *% 1000i64 +% i64.from(arr[4usize])

    let out = a0 +% a1 +% i64.from(wl) +% r_hof +% ok_c +% err_c +% r_dyn +% sorted_sum +% i64.from(q)
    if seed == 0x7272_7272i64 {
        return 1i64
    }
    out
}

fn cap_early_exit(do_fail: bool) -> i64 needs Accum fails CapErr {
    let inner = Accum.{
        add: |d: i64| -> i64 { d *% 10i64 },
    }
    with Accum = inner {
        let v = Accum.add(3i64)
        if do_fail {
            fail CapErr.Boom
        }
        return v +% 1i64
    }
}

fn capabilities_and_rng(seed: u64) -> u64 needs Clock, Rng {
    if seed == 0x7373_7373u64 {
        return 0u64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32

    let outer = Accum.{
        add: |d: i64| -> i64 { d +% 100i64 },
    }
    let bonus = Bonus.{
        scale: |x: i64| -> i64 { x *% 2i64 },
    }
    var cap_acc: i64 = 0i64
    with Accum = outer, Bonus = bonus {
        let before = Bonus.scale(Accum.add(2i64))
        let early_ok = cap_early_exit(false) catch |_| { -1i64 }
        let after_ok = Accum.add(2i64)
        let early_err = cap_early_exit(true) catch |_| { 77i64 }
        let after_err = Accum.add(2i64)
        cap_acc = before +% early_ok +% after_ok +% early_err +% after_err
    }

    var rng_state: u64 = seed
    let det_rng = Rng.{
        next_u64: || -> u64 {
            rng_state = (rng_state *% 6364136223846793005u64) +% 1442695040888963407u64
            rng_state
        },
    }
    var rng_sum: u64 = 0u64
    with Rng = det_rng {
        let r0 = Rng.next_u64()
        let rb = Rng.next_bool()
        let rf = Rng.next_f64()
        let rr = Rng.range_u64(1000u64)
        let ru = Rng.uniform_u64(10u64, 50u64)
        let ri = Rng.uniform_i64(-20i64, 20i64)
        var bytes: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
        var bsl = Slice.as_mut(inout bytes)
        Rng.fill_bytes(inout bsl)
        let bsum = u64.from(bytes[0usize]) +% u64.from(bytes[7usize])
        let rf_bits = if (rf >= 0.0) and (rf < 1.0) { 1u64 } else { 0u64 }
        rng_sum = (r0 & 0xFFFFu64) +% (if rb { 1u64 } else { 0u64 }) +% rf_bits +% rr +% ru +% u64.trunc(ri +% 100i64) +% bsum
    }

    let t0 = Clock.now_ns()
    let clock_ok: u64 = if t0 > 0u64 { 1u64 } else { 0u64 }

    let out = u64.trunc(cap_acc) +% rng_sum +% clock_ok +% u64.from(q)
    if seed == 0x7474_7474u64 {
        return 1u64
    }
    out
}

fn int128_and_const_agg(a: u64, b: u64, idx: usize) -> u64 {
    if a == 0x7575_7575u64 {
        return 0u64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32

    let pu: u128 = u64.mul_wide(a, b)
    let pu_hi = u64.trunc(pu >> 64u128)
    let pu_lo = u64.trunc(pu)
    let ps: i128 = i64.mul_wide(i64.trunc(a), -7i64)
    let ps_neg: i128 = -ps
    let sum128: u128 = (pu +% u128.from(a)) -% u128.from(1u64)
    let quot128: u128 = sum128 / u128.from(97u64)
    let rem128: u128 = sum128 % u128.from(97u64)
    let cmp_bits: u64 = (if pu > u128.from(a) { 1u64 } else { 0u64 }) +% (if ps_neg > 0i128 { 2u64 } else { 0u64 })
    let shl128: u128 = (u128.from(a) << 70u128) ^ (~u128.from(b))

    var big = BigStack64K.{ ..zeroed }
    big.bytes[0usize] = 17u8
    big.bytes[65535usize] = 29u8
    let big_sum = u64.from(big.bytes[0usize]) +% u64.from(big.bytes[65535usize])

    let lbl = LABELS[idx % 3usize]
    let pair = PAIRS[idx % 2usize]
    let pair_sum = u64.from(Slice.len(pair.0)) +% u64.trunc(pair.1)
    let rec = fib_rec(12u64)

    let out = pu_hi +% pu_lo +% u64.trunc(quot128) +% u64.trunc(rem128) +% u64.trunc(shl128 >> 64u128) +% cmp_bits +% big_sum +% u64.from(Slice.len(lbl)) +% pair_sum +% rec +% u64.from(q)
    if a == 0x7676_7676u64 {
        return 1u64
    }
    out
}

fn main() -> i32 needs Alloc, Clock, Rng {
    var words = Vec.[String].new()
    Vec.push(inout words, String.from_str("hello"))
    Vec.push(inout words, String.from_str("world!"))
    io.println(closures_and_hof(in words, 13i64, true))
    io.println(closures_and_hof(in words, 13i64, false))
    io.println(capabilities_and_rng(42u64))
    io.println(int128_and_const_agg(0x1234_5678_9ABC_DEF0u64, 0x0FED_CBA9_8765_4321u64, 1usize))
    io.println(rng_high_bit_f64_bits(0x8000_0000_0000_0000u64))
    io.println(rng_high_bit_f64_bits(0xFFFF_FFFF_FFFF_FFFFu64))
    io.println(with_cap_diverging_bind(true) catch |_| { -1i64 })
    io.println(with_cap_diverging_bind(false) catch |_| { 91i64 })
    io.println(with_cap_uncond_diverging_bind() catch |_| { 93i64 })
    let wl = WeakLock.[u64].new(4u64)
    io.println(zeroed_across_weak_and_branch(in wl, true))
    io.println(zeroed_across_weak_and_branch(in wl, false))
    0
}
)";

    const auto srcPath = dir / "clos_cap_i128.stria";
    const auto cBin = dir / "clos_cap_i128_c11";
    const auto natBin = dir / "clos_cap_i128_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const ProcResult buildC = runCommandWithEnv({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(buildC.exitCode, 0) << buildC.stderrText;
    const ProcResult buildNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runC.stdoutText.empty());
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());

        auto checkWindow = [&](const char* loSent, const char* hiSent, const char* fnName) {
            const std::string_view fnWin = extractWindowBetweenSentinels(dis, loSent, hiSent);
            ASSERT_FALSE(fnWin.empty()) << "missing sentinel window " << loSent << ".." << hiSent << " for " << fnName;
            expectLirMem2RegConstFold(fnWin, fnName);
        };
        checkWindow("0x71717171", "0x72727272", "closures_and_hof");
        checkWindow("0x73737373", "0x74747474", "capabilities_and_rng");
        checkWindow("0x75757575", "0x76767676", "int128_and_const_agg");
    }
}

TEST(NativeLirBackendTest, LirFfiCAbiCPtrCFnCStrTrapsAndQueryIrParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_ffi_cabi_ir");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto pkgDir = tmpDir / "pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "stria.toml", R"(
[package]
name = "lir_ffi_cabi_pkg"
version = "0.1.0"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));

    constexpr std::string_view kMainSrc = R"(module main

@extern("C")
fn abs(x: i32) -> i32

@extern("C")
fn strlen(s: CStr) -> usize

@extern("C")
fn memcmp(a: CPtr[()], b: CPtr[()], n: usize) -> i32

@extern("C")
fn qsort(base: CPtr[mut ()], nmemb: usize, size: usize, cmp: CFn[fn(CPtr[()], CPtr[()]) -> i32])

cap Probe {
    fn ping(v: i32) -> i32
}

fn cmp_i32_asc(a: CPtr[()], b: CPtr[()]) -> i32 {
    trust("qsort comparator reads valid i32 elements") {
        let va = CPtr.read(CPtr.cast.[i32](a))
        let vb = CPtr.read(CPtr.cast.[i32](b))
        if va < vb { -1 } else if va > vb { 1 } else { 0 }
    }
}

fn add_ten(x: i32) -> i32 {
    x +% 10
}

fn ffi_all_ops(v: i32) -> i64 {
    if v == 0x7777_7777 {
        return 0i64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32

    let a_abs = trust("libc abs") { abs(v) }
    let cs_ok: CStr = "stria_ffi"
    let slen = trust("libc strlen") { strlen(cs_ok) }
    let clen = CStr.len(cs_ok)
    let b0 = CStr.as_bytes(cs_ok)
    let b1 = CStr.as_bytes_with_nul(cs_ok)
    let valid_ok: i64 = match CStr.to_str(cs_ok) {
        .Some(s) => i64.from(Slice.len(s)),
        .None => -1i64,
    }

    var bad_utf8: [u8; 3] = [0xFFu8, 0xFEu8, 0u8]
    let bad_cstr = CPtr.as_cstr(CPtr.from_addr.[u8](u64.trunc(Sys.slice_ptr(Slice.as_view(bad_utf8)))))
    let invalid_ok: i64 = match CStr.to_str(bad_cstr) {
        .Some(_) => -1i64,
        .None => 7i64,
    }

    var m_a: [u8; 4] = [1u8, 2u8, 3u8, 4u8]
    var m_b: [u8; 4] = [1u8, 2u8, 3u8, 4u8]
    let mc = trust("libc memcmp") {
        memcmp(
            CPtr.from_addr.[()](u64.trunc(Sys.slice_ptr(Slice.as_view(m_a)))),
            CPtr.from_addr.[()](u64.trunc(Sys.slice_ptr(Slice.as_view(m_b)))),
            4usize,
        )
    }
    let n_fmt: i32 = if mc == 0 { 7 } else { -1 }

    var nums: [i32; 4] = [30, -5, 12, 0]
    var raw_bytes: [u8; 16] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    let ip = CPtr.from_addr_mut.[i32](u64.trunc(Sys.slice_ptr(Slice.as_view(raw_bytes))))
    trust("write and sort CPtr buffer") {
        for i in 0usize..4usize {
            CPtr.write(CPtr.add(ip, i), nums[i])
        }
        qsort(CPtr.cast_mut.[()](ip), 4usize, 4usize, CFn.from_fn(cmp_i32_asc))
    }
    let s0 = trust("read sorted 0") { CPtr.read(CPtr.cast.[i32](ip)) }
    let s3 = trust("read sorted 3") { CPtr.read(CPtr.cast.[i32](CPtr.add(ip, 3usize))) }
    let null_ok: i64 = if CPtr.is_null(CPtr.null.[i32]()) and (!CPtr.is_null(CPtr.cast.[i32](ip))) {
        1i64
    } else {
        0i64
    }
    let cb: CFn[fn(i32) -> i32] = CFn.from_fn(add_ten)
    let cb_ok: i64 = if (!CFn.is_null(cb)) and CFn.is_null(CFn.null.[fn(i32) -> i32]()) {
        i64.from(trust("indirect CFn call") { cb(a_abs) })
    } else {
        -1i64
    }

    let out = i64.from(a_abs) +% i64.from(slen) +% i64.from(clen) +% i64.from(Slice.len(b0)) +% i64.from(Slice.len(b1)) +%
        valid_ok +% invalid_ok +% i64.from(n_fmt) +% i64.from(s0) +% i64.from(s3) +% null_ok +% cb_ok +% i64.from(q)
    if v == 0x7878_7878 {
        return 1i64
    }
    out
}

fn ping_probe(x: i32) -> i32 needs Probe {
    Probe.ping(x)
}

fn all_clos_ffi_ir_ops(x: i32) -> i64 needs Rng {
    let f: fn(i32) -> i32 = |v: i32| -> i32 { v +% x }
    let r0 = f(2)
    let h = Probe.{
        ping: |v: i32| -> i32 { v +% 1 },
    }
    var fv: fn mut(i32) -> i32 needs Probe = ping_probe
    var r2: i32 = 0
    with Probe = h {
        let r1 = fv(r0)
        r2 = Probe.ping(r1)
    }
    let rn = Rng.range_u64(10u64)
    let p_null = CPtr.null.[i32]()
    let is_pn = CPtr.is_null(p_null)
    let cf = CFn.from_fn(add_ten)
    let is_cn = CFn.is_null(cf)
    let cs: CStr = "ok"
    let cl = CStr.len(cs)
    let ca = trust("abs ir parity") { abs(r2) }
    i64.from(ca) +% i64.trunc(rn) +% i64.from(cl) +% (if is_pn and (!is_cn) { 1i64 } else { 0i64 })
}

pub fn main() -> i32 needs Rng {
    io.println(ffi_all_ops(-42))
    let _ = all_clos_ffi_ir_ops(3)
    0
}
)";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "main.stria", kMainSrc));

    const auto cBin = tmpDir / "ffi_c11";
    const auto natBin = tmpDir / "ffi_nat";
    const ProcResult buildC = runCommandWithEnv({STRIA_BIN_PATH, "build", pkgDir.string(), "-o", cBin.string()},
                                                {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(buildC.exitCode, 0) << buildC.stderrText;
    const ProcResult buildNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", pkgDir.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;

    const ProcResult runC = runCommand({cBin.string()});
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;
    EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
    EXPECT_TRUE(runNat.stderrText.empty()) << runNat.stderrText;
    EXPECT_FALSE(runC.stdoutText.empty());
    EXPECT_EQ(runNat.stdoutText, runC.stdoutText);

    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        const std::string_view fnWin = extractWindowBetweenSentinels(dis, "0x77777777", "0x78787878");
        ASSERT_FALSE(fnWin.empty()) << "missing sentinel window 0x77777777..0x78787878 in ffi_all_ops";
        expectLirMem2RegConstFold(fnWin, "ffi_all_ops");
    }

    // Verify byte-for-byte C++ bootstrap vs self-hosted RVSDG JSON parity across all 11 new opcodes.
    const ProcResult irBoot =
        runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", pkgDir.string(), "all_clos_ffi_ir_ops", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    const ProcResult irSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", pkgDir.string(), "all_clos_ffi_ir_ops", "--json"},
                          {{"STRIA_STD_DIR", stdDirString()}});
    ASSERT_EQ(irBoot.exitCode, 0) << irBoot.stderrText;
    ASSERT_EQ(irSelf.exitCode, 0) << irSelf.stderrText;
    EXPECT_EQ(irSelf.stdoutText, irBoot.stdoutText);
    for (const char* tok : {"\"Lambda\"", "\"FnRef\"", "\"ClosureCall\"", "\"CapHandler\"", "\"CapCall\"", "\"RngOp\"",
                            "\"WithCap\"", "\"CPtrOp\"", "\"CFnOp\"", "\"CStrOp\"", "\"CAbiCall\""}) {
        EXPECT_NE(irSelf.stdoutText.find(tok), std::string::npos) << "missing " << tok;
    }
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irBoot.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irBoot.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << irSelf.stdoutText;
    EXPECT_EQ(irSelf.stdoutText.find("\"OpaqueStmt\""), std::string::npos) << irSelf.stdoutText;

    // Verify variadic C-ABI f32 -> f64 promotion through native LIR snprintf.
    const auto varPkg = tmpDir / "var_snprintf";
    ASSERT_TRUE(StriaTest::writeTextFile(varPkg / "stria.toml", R"(
[package]
name = "var_snprintf_pkg"
version = "0.1.0"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(varPkg / "src" / "main.stria", R"(module main

@extern("C", symbol = "snprintf", variadic_after = 3)
fn c_snprintf_if(buf: CPtr[mut u8], n: usize, fmt_s: CStr, iv: i32, fv: f32) -> i32

fn run_var(v: i32, f: f32) -> i32 {
    var buf: [u8; 32] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    let p = CPtr.from_addr_mut.[u8](u64.trunc(Sys.slice_ptr(Slice.as_view(buf))))
    let n = trust("variadic snprintf f32 promotion") { c_snprintf_if(p, 32usize, "%d:%.2f", v, f) }
    assert(n == 7)
    let cs = CPtr.as_cstr(CPtr.cast.[u8](p))
    match CStr.to_str(cs) {
        .Some(s) => {
            assert(s == "42:3.25")
            0
        },
        .None => 1,
    }
}

pub fn main() -> i32 {
    run_var(42, 3.25f32)
}
)"));
    const auto varBin = tmpDir / "var_snprintf_nat";
    const ProcResult bVar = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", varPkg.string(), "-o", varBin.string()},
        {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
    ASSERT_EQ(bVar.exitCode, 0) << bVar.stderrText;
    const ProcResult rVar = runCommand({varBin.string()});
    ASSERT_EQ(rVar.exitCode, 0) << rVar.stderrText;
    EXPECT_TRUE(rVar.stderrText.empty()) << rVar.stderrText;

    // Verify null CPtr read, null CPtr write, and null CFn call trap cleanly.
    const std::tuple<const char*, const char*, const char*> trapCases[] = {
        {"cptr_null_read",
         "module main\npub fn main() -> i32 { trust(\"null read\") { CPtr.read(CPtr.null.[i32]()) } }\n",
         "invalid raw address"},
        {"cptr_null_write",
         "module main\npub fn main() -> i32 {\n    trust(\"null write\") { CPtr.write(CPtr.null_mut.[i32](), 1) }\n    "
         "0\n}\n",
         "invalid raw address"},
        {"cfn_null_call",
         "module main\npub fn main() -> i32 {\n    let f = CFn.null.[fn(i32) -> i32]()\n    trust(\"null cfn\") { f(1) "
         "}\n}\n",
         "null"},
    };
    for (const auto& [name, code, errSub] : trapCases) {
        const auto tPkg = tmpDir / name;
        ASSERT_TRUE(StriaTest::writeTextFile(tPkg / "stria.toml", R"(
[package]
name = "trap_ffi_lir"
version = "0.1.0"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(tPkg / "src" / "main.stria", code));
        const auto tBin = tmpDir / (std::string(name) + "_nat");
        const ProcResult bRes = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", tPkg.string(), "-o", tBin.string()},
            {{"STRIA_STD_DIR", stdDirString()}, {"PATH", ""}});
        ASSERT_EQ(bRes.exitCode, 0) << name << ": " << bRes.stderrText;
        const ProcResult rRes = runCommand({tBin.string()});
        EXPECT_NE(rRes.exitCode, 0) << name << " expected trap";
        EXPECT_NE(rRes.stderrText.find(errSub), std::string::npos) << name << ": " << rRes.stderrText;
    }
}

TEST(NativeLirBackendTest, LirFinalConcurrencyAutoVecAndQueryIrParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stdDir = selfHost->stdDir.string();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_final_conc_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    constexpr std::string_view kSrc = R"(module lir_final_conc_parity
import std/io as io

table Item {
    a: f32,
    b: f32,
    tag: u64,
}

struct TaskErr {
    code: i32,
}

fn fallible_work(v: i64, do_fail: bool) -> i64 fails TaskErr {
    if do_fail {
        fail TaskErr.{ code: i32.trunc(v) }
    }
    v *% 7i64
}

fn run_scope_and_cancel(seed: i64, mode: u64) -> i64 needs Alloc, Tasks {
    if mode == 0x5151_5151u64 { return 0i64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var out: i64 = 0i64
    scope |s| {
        let t1 = Scope.spawn(inout s, par || -> i64 { seed +% 11i64 })
        let t2 = Scope.spawn(inout s, par || -> i64 { seed *% 3i64 })
        let t3 = Scope.spawn(inout s, par || -> i64 fails TaskErr { fallible_work(seed, false)? })
        let t4 = Scope.spawn(inout s, par || -> i64 fails TaskErr { fallible_work(seed +% 2i64, true)? })
        let _unjoined = Scope.spawn(inout s, par || -> String needs Alloc { String.from_str("dropped_unjoined") })
        let v1 = Task.join(move t1)
        let v2 = Task.join(move t2)
        let v3 = Task.join(move t3) catch |_| { -1i64 }
        let v4 = Task.join(move t4) catch |e| { i64.from(e.code) *% 100i64 }
        let before_c = Scope.cancelled(s)
        Scope.cancel(s)
        let after_c = Scope.cancelled(s)
        let cb: i64 = (if before_c { 1000i64 } else { 0i64 }) +% (if after_c { 1i64 } else { 0i64 })
        out = v1 +% v2 +% v3 +% v4 +% cb +% i64.from(q)
    }
    if mode == 0x5252_5252u64 { return 1i64 }
    out
}

fn run_thread_join(seed: i64, mode: u64) -> i64 needs Alloc, Threads {
    if mode == 0x5353_5353u64 { return 0i64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    let h1 = Thread.spawn(own || -> i64 { seed *% 5i64 +% 3i64 })
    let h2 = Thread.spawn(own || -> String needs Alloc { String.from_str("thread_str_ok") })
    let _fin = JoinHandle.is_finished(in h1)
    let v1 = JoinHandle.join(move h1)
    let s2 = JoinHandle.join(move h2)
    let res = v1 +% i64.from(String.len(s2)) +% i64.from(q)
    if mode == 0x5454_5454u64 { return 1i64 }
    res
}

fn run_table_each_and_par(n: usize, mode: u64) -> u64 needs Alloc, Tasks {
    if mode == 0x5555_5555u64 { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var tbl = Item.new(n)
    var ids = Vec.[Id[Item]].with_capacity(n)
    for i in 0usize..n {
        let id = Table.insert(inout tbl, Item.{
            a: f32.from(i32.trunc(i % 19usize)),
            b: 2.5f32,
            tag: u64.from(i +% 1usize),
        })
        Vec.push(inout ids, id)
    }
    // Dense Table.each triggers auto-vectorized core before scalar remainder.
    Table.each(inout tbl.col.a, in tbl.col.b, |_idx, inout a, b| {
        a = a + b
    })
    // Remove every 5th row to test sparse tombstone skipping and early return.
    for i in 0usize..n {
        if (i % 5usize) == 0usize {
            let _ = Table.remove(inout tbl, ids[i])
        }
    }
    let k: f32 = 1.5f32
    Table.par_each(inout tbl.col.a, inout tbl.col.tag, par |idx, inout a, inout t| {
        if (idx % 7usize) == 0usize { return }
        a = a * k
        t = t ^ u64.from(idx)
    })
    var h: u64 = u64.from(q)
    Table.each(in tbl.col.a, in tbl.col.tag, |idx, a, t| {
        h = (h ^ (u64.from(idx) +% u64.from(bitcast.[u32](a)) +% t)) *% 1099511628211u64
    })
    if mode == 0x5656_5656u64 { return 1u64 }
    h
}

fn run_autovec_and_inout_for(mode: u64) -> u64 needs Alloc, Tasks {
    if mode == 0x5757_5757u64 { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    let n: usize = 64usize
    var a = Vec.[u32].with_capacity(n)
    var b = Vec.[u32].with_capacity(n)
    var dst = Vec.[u32].with_capacity(n)
    for i in 0usize..n {
        Vec.push(inout a, u32.trunc(i *% 3usize +% 1usize))
        Vec.push(inout b, u32.trunc(i *% 5usize +% 2usize))
        Vec.push(inout dst, 0u32)
    }
    var dst_m = Vec.as_mut_slice(inout dst)
    let a_v = Vec.as_slice(a)
    let b_v = Vec.as_slice(b)
    for i in 0usize..n {
        dst_m[i] = a_v[i] +% b_v[i]
    }
    // Overlapping destination and source offsets fall back safely to the scalar loop.
    var ov = Vec.[u32].with_capacity(40usize)
    for i in 0usize..40usize { Vec.push(inout ov, u32.trunc(i +% 1usize)) }
    var ov_m = Vec.as_mut_slice(inout ov)
    for i in 0usize..32usize {
        ov_m[i +% 1usize] = ov_m[i] +% 1u32
    }
    // Mutable fixed-size array in both serial and independent inout for loops.
    var arr: [u64; 4] = [3u64, 5u64, 7u64, 11u64]
    for inout x in arr {
        x = x *% 2u64
    }
    independent for inout x in arr {
        x = x +% 1u64
    }
    var acc: u64 = u64.from(q)
    for i in 0usize..n { acc = acc +% u64.from(dst[i]) }
    for i in 0usize..33usize { acc = acc +% u64.from(ov[i]) }
    acc = acc +% arr[0usize] +% arr[1usize] +% arr[2usize] +% arr[3usize]
    if mode == 0x5858_5858u64 { return 1u64 }
    acc
}

fn run_captured_for_loop_vars(mode: u64) -> i64 needs Alloc, Tasks, Threads {
    if mode == 0x5959_5959u64 { return 0i64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var acc: i64 = i64.from(q)
    for i in 0usize..4usize {
        var r_sc: i64 = 0i64
        scope |s| {
            let t = Scope.spawn(inout s, par || -> i64 { i64.trunc(i) *% 10i64 +% 1i64 })
            r_sc = Task.join(move t)
        }
        let h = Thread.spawn(own || -> i64 { i64.trunc(i) *% 3i64 })
        acc = acc +% r_sc +% JoinHandle.join(move h) +% i64.trunc(i)
    }
    let vals: [i64; 3] = [10i64, 20i64, 30i64]
    for v in vals {
        var r_sc: i64 = 0i64
        scope |s| {
            let t = Scope.spawn(inout s, par || -> i64 { v *% 2i64 })
            r_sc = Task.join(move t)
        }
        let h = Thread.spawn(own || -> i64 { v +% 5i64 })
        acc = acc +% r_sc +% JoinHandle.join(move h) +% v
    }
    var strs = Vec.[String].with_capacity(2usize)
    Vec.push(inout strs, String.from_str("alpha"))
    Vec.push(inout strs, String.from_str("beta"))
    for inout s_el in Vec.as_mut_slice(inout strs) {
        String.push_str(inout s_el, "!")
        acc = acc +% i64.trunc(String.len(s_el))
    }
    if mode == 0x5a5a_5a5au64 { return 1i64 }
    acc
}

fn query_conc_ir(seed: i64) -> i64 needs Alloc, Tasks, Threads {
    var acc: i64 = 0i64
    scope |s| {
        let t = Scope.spawn(inout s, par || -> i64 { seed +% 1i64 })
        Scope.cancel(s)
        let c = Scope.cancelled(s)
        acc = Task.join(move t) +% (if c { 1i64 } else { 0i64 })
    }
    let h = Thread.spawn(own || -> i64 { seed *% 2i64 })
    let _f = JoinHandle.is_finished(in h)
    acc +% JoinHandle.join(move h)
}

pub fn main() -> i32 needs Alloc, Tasks, Threads {
    io.println(run_scope_and_cancel(10i64, 0u64))
    io.println(run_thread_join(12i64, 0u64))
    io.println(run_table_each_and_par(48usize, 0u64))
    io.println(run_autovec_and_inout_for(0u64))
    io.println(run_captured_for_loop_vars(0u64))
    io.println(query_conc_ir(4i64))
    0
}
)";

    const auto srcPath = tmpDir / "lir_final_conc.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const auto natBin = tmpDir / "lir_final_conc_nat";
    const auto cBin = tmpDir / "lir_final_conc_c11";

    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
    EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;

    const ProcResult bC = runCommandWithEnv({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()},
                                            {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;

    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_FALSE(rC.stdoutText.empty());
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);

    // Prove every concurrency and auto-vec function lowers through LIR Mem2Reg and constant folding.
    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        expectLirMem2RegConstFold(extractWindowBetweenSentinels(dis, "0x51515151", "0x52525252"),
                                  "run_scope_and_cancel");
        expectLirMem2RegConstFold(extractWindowBetweenSentinels(dis, "0x53535353", "0x54545454"), "run_thread_join");
        expectLirMem2RegConstFold(extractWindowBetweenSentinels(dis, "0x55555555", "0x56565656"),
                                  "run_table_each_and_par");
        const std::string_view avWin = extractWindowBetweenSentinels(dis, "0x57575757", "0x58585858");
        expectLirMem2RegConstFold(avWin, "run_autovec_and_inout_for");
        EXPECT_TRUE(avWin.find("vmovdqu") != std::string::npos || avWin.find("movdqu") != std::string::npos) << avWin;
        expectLirMem2RegConstFold(extractWindowBetweenSentinels(dis, "0x59595959", "0x5a5a5a5a"),
                                  "run_captured_for_loop_vars");
    }

    // Verify exact byte-for-byte C++ vs self-hosted query ir JSON parity on ParScope and ConcOp.
    const ProcResult qBootConc = runCommandWithEnv(
        {STRIA_BIN_PATH, "query", "ir", srcPath.string(), "query_conc_ir", "--json"}, {{"STRIA_STD_DIR", stdDir}});
    const ProcResult qSelfConc =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", srcPath.string(), "query_conc_ir", "--json"},
                          {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(qBootConc.exitCode, 0) << qBootConc.stderrText;
    ASSERT_EQ(qSelfConc.exitCode, 0) << qSelfConc.stderrText;
    EXPECT_EQ(qSelfConc.stdoutText, qBootConc.stdoutText);
    EXPECT_NE(qSelfConc.stdoutText.find("\"ParScope\""), std::string::npos);
    EXPECT_NE(qSelfConc.stdoutText.find("\"ConcOp\""), std::string::npos);
    EXPECT_EQ(qSelfConc.stdoutText.find("\"OpaqueExpr\""), std::string::npos);
    EXPECT_EQ(qSelfConc.stdoutText.find("\"OpaqueStmt\""), std::string::npos);

    // Verify RVSDG parity on TableEach across both compilers using narrow type-spelling normalization.
    const auto normalizeKnownBootTypeSpellings = [](std::string json) {
        const auto replaceAll = [](std::string& text, std::string_view from, std::string_view to) {
            std::size_t pos = 0;
            while ((pos = text.find(from, pos)) != std::string::npos) {
                text.replace(pos, from.size(), to);
                pos += to.size();
            }
        };
        replaceAll(json, "\"type\":\"Item\"", "\"type\":\"Table[Item]\"");
        replaceAll(json, "\"type\":\"Item.Row\"", "\"type\":\"Item\"");
        replaceAll(json, "\"type\":\"!\"", "\"type\":\"Never\"");
        return json;
    };
    const ProcResult qBootTbl =
        runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", srcPath.string(), "run_table_each_and_par", "--json"},
                          {{"STRIA_STD_DIR", stdDir}});
    const ProcResult qSelfTbl = runCommandWithEnv(
        {selfHost->native.string(), "query", "ir", srcPath.string(), "run_table_each_and_par", "--json"},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(qBootTbl.exitCode, 0) << qBootTbl.stderrText;
    ASSERT_EQ(qSelfTbl.exitCode, 0) << qSelfTbl.stderrText;
    EXPECT_EQ(normalizeKnownBootTypeSpellings(qBootTbl.stdoutText), qSelfTbl.stdoutText);
    EXPECT_NE(qSelfTbl.stdoutText.find("\"TableEach\""), std::string::npos);
    EXPECT_EQ(qSelfTbl.stdoutText.find("\"OpaqueExpr\""), std::string::npos);
    EXPECT_EQ(qSelfTbl.stdoutText.find("\"OpaqueStmt\""), std::string::npos);
}

TEST(NativeLirBackendTest, LirFinalMatricesSubSimdShaderDispatchAndDwarfParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stdDir = selfHost->stdDir.string();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_final_mat_dbg_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    constexpr std::string_view kSrc = R"(module lir_final_mat_dbg
import std/io as io

@flat
@layout(std430)
struct ScalePush {
    factor: f32,
    pad0: u32,
    pad1: u32,
    pad2: u32,
}

@compute(wg = (4, 1, 1), fp = .exact)
pub fn scale_buf(gid: u32, push: ScalePush, out: view mut [f32]) {
    let idx = usize.from(gid)
    if idx < Slice.len(out) {
        out[idx] = (f32.from(gid) + 1.0f32) * push.factor
    }
}

fn mat_and_subsimd(mode: u64) -> u64 {
    if mode == 0x6161_6161u64 { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32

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

    let m3 = mat3.new(f32x3.new(2.0f32, 0.0f32, 0.0f32), f32x3.new(0.0f32, 3.0f32, 0.0f32), f32x3.new(0.0f32, 0.0f32, 4.0f32))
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
    let bits: u64 = u64.from(bitcast.[u32](sum_f)) +% u64.from(q) +% u64.from(iv2.x +% iv2.y)
    let flags: u64 = (if eq2 { 1u64 } else { 0u64 }) +% (if ne2 { 2u64 } else { 0u64 })
    if mode == 0x6262_6262u64 { return 1u64 }
    bits ^ flags
}

fn dispatch_helper(factor: f32, mode: u64) -> u64 {
    if mode == 0x6363_6363u64 { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var buf: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    let sl = Slice.as_mut(inout buf)
    let push = ScalePush.{ factor: factor, pad0: 0u32, pad1: 0u32, pad2: 0u32 }
    Shader.dispatch_cpu(scale_buf, (2u32, 1u32, 1u32), push, sl)
    var acc: f32 = 0.0f32
    for i in 0usize..8usize {
        acc = acc + buf[i]
    }
    let out_val: u64 = u64.from(bitcast.[u32](acc)) +% u64.from(q)
    if mode == 0x6464_6464u64 { return 1u64 }
    out_val
}

fn query_dispatch_ir(factor: f32) -> f32 {
    var buf: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    let sl = Slice.as_mut(inout buf)
    let push = ScalePush.{ factor: factor, pad0: 0u32, pad1: 0u32, pad2: 0u32 }
    Shader.dispatch_cpu(scale_buf, (1u32, 1u32, 1u32), push, sl)
    buf[0usize] + buf[3usize]
}

fn dbg_tail_sum(a: i32, b: i64) -> i64 {
    let doubled: i64 = i64.from(a) *% 2i64
    let total: i64 = doubled +% b
    total
}

pub fn main() -> i32 {
    io.println(mat_and_subsimd(0u64))
    io.println(dispatch_helper(2.5f32, 0u64))
    io.println(bitcast.[u32](query_dispatch_ir(2.0f32)))
    io.println(dbg_tail_sum(15, 12i64))
    0
}
)";

    const auto srcPath = tmpDir / "lir_final_mat_dbg.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const auto natBin = tmpDir / "lir_final_mat_nat";
    const auto dbgBin = tmpDir / "lir_final_mat_dbg_bin";
    const auto cBin = tmpDir / "lir_final_mat_c11";

    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
    EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;

    const ProcResult bDbg = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "-g", "--no-cache", srcPath.string(), "-o", dbgBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bDbg.exitCode, 0) << bDbg.stderrText;
    EXPECT_TRUE(bDbg.stderrText.empty()) << bDbg.stderrText;

    const ProcResult bC = runCommandWithEnv({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()},
                                            {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;

    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    const ProcResult rDbg = runCommand({dbgBin.string()});
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    ASSERT_EQ(rDbg.exitCode, 0) << rDbg.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_TRUE(rDbg.stderrText.empty()) << rDbg.stderrText;
    EXPECT_FALSE(rC.stdoutText.empty());
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);
    EXPECT_EQ(rDbg.stdoutText, rC.stdoutText);

    // Prove matrix, sub-128-bit SIMD, and Shader.dispatch_cpu lower through LIR Mem2Reg and constant folding.
    if (StriaTest::hasExecutableInPath("objdump")) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        expectLirMem2RegConstFold(extractWindowBetweenSentinels(dis, "0x61616161", "0x62626262"), "mat_and_subsimd");
        expectLirMem2RegConstFold(extractWindowBetweenSentinels(dis, "0x63636363", "0x64646464"), "dispatch_helper");
    }

    // Verify DWARF5 sections with llvm-dwarfdump when available.
    if (StriaTest::hasExecutableInPath("llvm-dwarfdump")) {
        const ProcResult dwRes = runCommand({"llvm-dwarfdump", "--verify", dbgBin.string()});
        EXPECT_EQ(dwRes.exitCode, 0) << dwRes.stdoutText << "\n" << dwRes.stderrText;
    }

    // Verify DWARF5 -g lowering on a 256-bit f32x8 parameter (pk == 5u8 pointer ABI).
    constexpr std::string_view kSimd256DbgSrc = R"(module lir_final_dbg256
import std/io as io

fn dbg_f32x8_param(v: f32x8, bias: f32) -> f32 {
    let summed: f32 = vec.sum(v)
    summed + bias
}

pub fn main() -> i32 {
    let v8 = f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32)
    io.println(bitcast.[u32](dbg_f32x8_param(v8, 0.5f32)))
    0
}
)";
    const auto dbg256Src = tmpDir / "lir_final_dbg256.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(dbg256Src, kSimd256DbgSrc));
    const auto dbg256Bin = tmpDir / "lir_final_dbg256_bin";
    const auto dbg256C = tmpDir / "lir_final_dbg256_c11";
    const ProcResult bDbg256 = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "-g", "--no-cache", dbg256Src.string(), "-o", dbg256Bin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bDbg256.exitCode, 0) << bDbg256.stderrText;
    EXPECT_TRUE(bDbg256.stderrText.empty()) << bDbg256.stderrText;
    const ProcResult bDbg256C = runCommandWithEnv(
        {selfHost->native.string(), "build", dbg256Src.string(), "-o", dbg256C.string()}, {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bDbg256C.exitCode, 0) << bDbg256C.stderrText;
    const ProcResult rDbg256N = runCommand({dbg256Bin.string()});
    const ProcResult rDbg256C = runCommand({dbg256C.string()});
    ASSERT_EQ(rDbg256N.exitCode, 0) << rDbg256N.stderrText;
    ASSERT_EQ(rDbg256C.exitCode, 0) << rDbg256C.stderrText;
    EXPECT_EQ(rDbg256N.stdoutText, rDbg256C.stdoutText);
    if (StriaTest::hasExecutableInPath("llvm-dwarfdump")) {
        const ProcResult dw256 = runCommand({"llvm-dwarfdump", "--verify", dbg256Bin.string()});
        EXPECT_EQ(dw256.exitCode, 0) << dw256.stdoutText << "\n" << dw256.stderrText;
    }

    // Verify exact byte-for-byte C++ vs self-hosted query ir JSON parity on KernelDispatchCpu.
    const ProcResult qBoot = runCommandWithEnv(
        {STRIA_BIN_PATH, "query", "ir", srcPath.string(), "query_dispatch_ir", "--json"}, {{"STRIA_STD_DIR", stdDir}});
    const ProcResult qSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", srcPath.string(), "query_dispatch_ir", "--json"},
                          {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(qBoot.exitCode, 0) << qBoot.stderrText;
    ASSERT_EQ(qSelf.exitCode, 0) << qSelf.stderrText;
    EXPECT_EQ(qSelf.stdoutText, qBoot.stdoutText);
    EXPECT_NE(qSelf.stdoutText.find("\"KernelDispatchCpu\""), std::string::npos);
    EXPECT_EQ(qSelf.stdoutText.find("\"OpaqueExpr\""), std::string::npos);
    EXPECT_EQ(qSelf.stdoutText.find("\"OpaqueStmt\""), std::string::npos);
}

TEST(NativeLirBackendTest, GuardedDropMatchInoutAndTailcallAggParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stdDir = selfHost->stdDir.string();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_guard_drop_tco_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::filesystem::path srcPath = tmpDir / "guard_drop_tco.stria";
    const std::filesystem::path cBin = tmpDir / "guard_drop_tco_c";
    const std::filesystem::path natBin = tmpDir / "guard_drop_tco_nat";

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

struct BigAcc {
    a: i64,
    b: i64,
    c: i64,
    d: i64,
}

struct TrackedWrap {
    name: String,
    cnt: Atomic[i64],
}

fn guarded_drop_capture(move opt: Option[String]) -> usize needs Alloc {
    match move opt {
        .Some(s) if String.len(s) >= 3usize => {
            let f = || String.len(s)
            f() + 100usize
        },
        .Some(s) => {
            let f = || String.len(s)
            f()
        },
        .None => 0usize,
    }
}

fn guarded_drop_inout(move opt: Option[TrackedWrap]) -> i64 needs Alloc {
    match move opt {
        .Some(w) if String.len(w.name) >= 3usize => {
            let f = || String.len(w.name)
            let prev = Atomic.fetch_add(w.cnt, 10i64, .relaxed)
            prev + i64.trunc(f()) + 100i64
        },
        .Some(w) => {
            let f = || String.len(w.name)
            let prev = Atomic.fetch_add(w.cnt, 1i64, .relaxed)
            prev + i64.trunc(f())
        },
        .None => -1i64,
    }
}

@tailcall
fn tco_agg_sum(n: i64, in acc: BigAcc) -> i64 {
    if n <= 0i64 {
        return acc.a + acc.b + acc.c + acc.d
    }
    let next = BigAcc.{
        a: acc.a + n,
        b: acc.b + (n * 2i64),
        c: acc.c + (n * 3i64),
        d: acc.d + (n * 4i64),
    }
    tco_agg_sum(n - 1i64, next)
}

fn main() -> i32 needs Alloc {
    var ca = CountingAlloc.new(65536usize)
    var r1: usize = 0usize
    var r2: usize = 0usize
    var r3: i64 = 0i64
    var r4: i64 = 0i64
    with Alloc = ca {
        r1 = guarded_drop_capture(Option.[String].Some(String.from_str("hello")))
        r2 = guarded_drop_capture(Option.[String].Some(String.from_str("hi")))
        r3 = guarded_drop_inout(Option.[TrackedWrap].Some(TrackedWrap.{
            name: String.from_str("world"),
            cnt: Atomic.new(7i64),
        }))
        r4 = guarded_drop_inout(Option.[TrackedWrap].Some(TrackedWrap.{
            name: String.from_str("ok"),
            cnt: Atomic.new(3i64),
        }))
        assert(r1 == 105usize)
        assert(r2 == 2usize)
        assert(r3 == 112i64)
        assert(r4 == 5i64)
    }
    assert(ca.alloc_calls > 0usize)
    assert(ca.cur_live == 0usize)
    let tsum = tco_agg_sum(100i64, BigAcc.{ a: 1i64, b: 2i64, c: 3i64, d: 4i64 })
    assert(tsum == 50510i64)
    let line = String.fmt("ok {} {} {} {} {}", r1, r2, r3, r4, tsum)
    io.println(String.as_str(line))
    0
}
)stria"));

    const ProcResult bC =
        runCommandWithEnv({selfHost->native.string(), "build", "--backend=c", srcPath.string(), "-o", cBin.string()},
                          {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
    EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;

    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);
    EXPECT_EQ(rNat.stdoutText, "ok 105 2 112 5 50510\n");

    const ProcResult qBoot = runCommandWithEnv(
        {STRIA_BIN_PATH, "query", "ir", srcPath.string(), "guarded_drop_inout", "--json"}, {{"STRIA_STD_DIR", stdDir}});
    const ProcResult qSelf =
        runCommandWithEnv({selfHost->native.string(), "query", "ir", srcPath.string(), "guarded_drop_inout", "--json"},
                          {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(qBoot.exitCode, 0) << qBoot.stderrText;
    ASSERT_EQ(qSelf.exitCode, 0) << qSelf.stderrText;
    EXPECT_EQ(qSelf.stdoutText, qBoot.stdoutText);
    EXPECT_EQ(qSelf.stdoutText.find("\"OpaqueExpr\""), std::string::npos);
    EXPECT_EQ(qSelf.stdoutText.find("\"OpaqueStmt\""), std::string::npos);
}

TEST(NativeLirBackendTest, LirSunkZeroInitWideMemzeroAndRawCopyInlineParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stdDir = selfHost->stdDir.string();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_zero_rawcopy_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::filesystem::path projDir = tmpDir / "proj";
    std::filesystem::create_directories(projDir / "src");
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"([package]
name = "zero_rawcopy"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));
    const std::filesystem::path srcPath = projDir / "src" / "main.stria";
    const std::filesystem::path cBin = tmpDir / "zero_rawcopy_c";
    const std::filesystem::path natBin = tmpDir / "zero_rawcopy_nat";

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

struct BigScratch {
    buf: [u8; 40960],
}

struct BigDropScratch {
    tag: String,
    buf: [u8; 40960],
}

struct Zero12 {
    buf: [u8; 12],
}

struct Zero24 {
    buf: [u8; 24],
}

struct Zero32 {
    buf: [u8; 32],
}

struct Zero80 {
    buf: [u8; 80],
}

struct Zero205 {
    buf: [u8; 205],
}

struct Zero519 {
    buf: [u8; 519],
}

struct CanaryZero {
    head: u64,
    small12: Zero12,
    med80: Zero80,
    med205: Zero205,
    large519: Zero519,
    tail: u64,
}

fn early_return_big_zero(fast: bool, seed: u8, mode: u64) -> u64 {
    if mode == 0x7171_7171u64 { return 0u64 }
    if fast {
        return u64.from(seed) +% 7u64
    }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var s = BigScratch.{ ..zeroed }
    s.buf[0usize] = seed
    s.buf[12345usize] = seed +% 3u8
    s.buf[40959usize] = seed +% 5u8
    var acc: u64 = u64.from(q)
    for i in 0usize..40960usize {
        acc = acc +% u64.from(s.buf[i])
    }
    if mode == 0x7272_7272u64 { return 1u64 }
    acc
}

fn early_return_big_drop(fast: bool, seed: u8) -> u64 needs Alloc {
    if fast {
        return u64.from(seed) +% 11u64
    }
    var tag = String.with_capacity(512usize)
    String.push_str(inout tag, "drop_ok")
    var s = BigDropScratch.{
        tag: move tag,
        buf: BigScratch.{ ..zeroed }.buf,
    }
    s.buf[7usize] = seed
    s.buf[40958usize] = seed +% 2u8
    var acc: u64 = u64.from(String.len(s.tag))
    for i in 0usize..40960usize {
        acc = acc +% u64.from(s.buf[i])
    }
    acc
}

fn check_memzero_tiers(mode: u64) -> u64 {
    if mode == 0x7373_7373u64 { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var c = CanaryZero.{
        head: 0xDEAD_BEEF_CAFE_BABEu64,
        small12: Zero12.{ ..zeroed },
        med80: Zero80.{ ..zeroed },
        med205: Zero205.{ ..zeroed },
        large519: Zero519.{ ..zeroed },
        tail: 0x1234_5678_9ABC_DEF0u64,
    }
    assert(c.head == 0xDEAD_BEEF_CAFE_BABEu64)
    assert(c.tail == 0x1234_5678_9ABC_DEF0u64)
    var sum: u64 = u64.from(q)
    for i in 0usize..12usize { sum = sum +% u64.from(c.small12.buf[i]) }
    for i in 0usize..80usize { sum = sum +% u64.from(c.med80.buf[i]) }
    for i in 0usize..205usize { sum = sum +% u64.from(c.med205.buf[i]) }
    for i in 0usize..519usize { sum = sum +% u64.from(c.large519.buf[i]) }
    if mode == 0x7474_7474u64 { return 1u64 }
    sum
}

fn inline_const_raw_copies(mode: u64) -> u64 {
    if mode == 0x7575_7575u64 { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var src = Zero32.{ ..zeroed }
    var dst = Zero32.{ ..zeroed }
    for i in 0usize..32usize {
        src.buf[i] = u8.trunc((i *% 7usize +% 3usize) & 0xFFusize)
    }
    let sp = u64.trunc(Sys.slice_ptr(Slice.as_view(src.buf)))
    let dp = u64.trunc(Sys.mut_slice_ptr(Slice.as_mut(inout dst.buf)))
    var dst_sl = Slice.as_mut(inout dst.buf)
    let n0 = Sys.raw_copy_from(inout dst_sl, sp, 0usize)
    let n1 = Sys.raw_copy_from(inout dst_sl, sp +% 1u64, 1usize)
    let n2 = Sys.raw_copy_from(inout dst_sl, sp +% 3u64, 2usize)
    let n4 = Sys.raw_copy_from(inout dst_sl, sp +% 5u64, 4usize)
    let n8 = Sys.raw_copy_from(inout dst_sl, sp +% 7u64, 8usize)
    let n16 = Sys.raw_copy_from(inout dst_sl, sp +% 3u64, 16usize)
    // Exercise overlapping backward copy in place for 16 bytes.
    var ov = Zero24.{ ..zeroed }
    for i in 0usize..24usize { ov.buf[i] = u8.trunc(i +% 10usize) }
    let ov_p = u64.trunc(Sys.mut_slice_ptr(Slice.as_mut(inout ov.buf)))
    let n_ov = Sys.raw_copy_to(ov_p +% 1u64, Slice.as_view(ov.buf), 16usize)
    // Exercise null, short bound, and u64 wraparound rejection without faulting.
    var tiny: [u8; 2] = [0u8, 0u8]
    var tiny_sl = Slice.as_mut(inout tiny)
    let f_null = Sys.raw_copy_from(inout dst_sl, 0u64, 8usize)
    let f_null_to = Sys.raw_copy_to(0u64, Slice.as_view(src.buf), 4usize)
    let f_short = Sys.raw_copy_from(inout tiny_sl, sp, 4usize)
    let f_wrap1 = Sys.raw_copy_from(inout dst_sl, 0xFFFF_FFFF_FFFF_FFFFu64, 1usize)
    let f_wrap16 = Sys.raw_copy_from(inout dst_sl, 0xFFFF_FFFF_FFFF_FFF8u64, 16usize)
    let f_wrap_to = Sys.raw_copy_to(0xFFFF_FFFF_FFFF_FFFEu64, Slice.as_view(src.buf), 2usize)
    let n_to8 = Sys.raw_copy_to(dp +% 16u64, Slice.as_view(src.buf), 8usize)
    var acc: u64 = u64.from(q) +% u64.from(n0 +% n1 +% n2 +% n4 +% n8 +% n16 +% n_ov +% n_to8)
    acc = acc +% u64.from(f_null +% f_null_to +% f_short +% f_wrap1 +% f_wrap16 +% f_wrap_to)
    for i in 0usize..24usize {
        acc = (acc *% 131u64) +% u64.from(dst.buf[i]) +% u64.from(ov.buf[i])
    }
    if mode == 0x7676_7676u64 { return 1u64 }
    acc
}

fn check_bulk_raw_copy_and_memmove() -> u64 needs Alloc {
    let max_sz: usize = 65536usize
    var src = Vec.[u8].with_capacity(max_sz +% 128usize)
    var dst = Vec.[u8].with_capacity(max_sz +% 128usize)
    var work = Vec.[u8].with_capacity(max_sz +% 128usize)
    var ref_buf = Vec.[u8].with_capacity(max_sz +% 128usize)
    for i in 0usize..(max_sz +% 128usize) {
        let b = u8.trunc((((i *% 37usize) ^ (i >> 3usize)) +% 11usize) & 0xFFusize)
        Vec.push(inout src, b)
        Vec.push(inout dst, 0u8)
        Vec.push(inout work, b)
        Vec.push(inout ref_buf, b)
    }
    let sizes: [usize; 14] = [0usize, 1usize, 7usize, 8usize, 15usize, 16usize, 31usize, 32usize, 33usize, 64usize, 129usize, 1025usize, 4097usize, 65536usize]
    var h: u64 = 14695981039346656037u64
    let sp = u64.trunc(Sys.slice_ptr(Vec.as_slice(src)))
    for si in 0usize..14usize {
        let sz = sizes[si]
        var dsl = Vec.as_mut_slice(inout dst)
        let copied = Sys.raw_copy_from(inout dsl, sp +% 3u64, sz)
        assert(copied == sz)
        for k in 0usize..sz {
            assert(dst[k] == src[k +% 3usize])
        }
        if sz > 0usize {
            h = (h ^ u64.from(dst[0usize]) ^ u64.from(dst[sz - 1usize])) *% 1099511628211u64
        }
    }
    // Verify forward and backward overlapping raw_copy across offsets 1, 3, 7, 8, 15, 16, 31, 32, and 64.
    let offs: [usize; 9] = [1usize, 3usize, 7usize, 8usize, 15usize, 16usize, 31usize, 32usize, 64usize]
    let ov_sizes: [usize; 6] = [17usize, 33usize, 65usize, 131usize, 513usize, 2048usize]
    for oi in 0usize..9usize {
        let off = offs[oi]
        for si in 0usize..6usize {
            let sz = ov_sizes[si]
            for k in 0usize..(sz +% off +% 8usize) {
                let b = u8.trunc(((k *% 19usize) +% oi +% si) & 0xFFusize)
                work[k] = b
                ref_buf[k] = b
            }
            let wp = u64.trunc(Sys.mut_slice_ptr(Vec.as_mut_slice(inout work)))
            // Backward overlap where dst = work + off and src = work.
            let wsl = Vec.as_slice(work)
            let nb = Sys.raw_copy_to(wp +% u64.from(off), wsl, sz)
            assert(nb == sz)
            var bi: usize = sz
            loop {
                if bi == 0usize { break }
                bi = bi - 1usize
                ref_buf[bi +% off] = ref_buf[bi]
            }
            for k in 0usize..(sz +% off +% 8usize) {
                assert(work[k] == ref_buf[k])
            }
            // Forward overlap where dst = work and src = work + off.
            var wmsl = Vec.as_mut_slice(inout work)
            let nf = Sys.raw_copy_from(inout wmsl, wp +% u64.from(off), sz)
            assert(nf == sz)
            for k in 0usize..sz {
                ref_buf[k] = ref_buf[k +% off]
            }
            for k in 0usize..(sz +% off +% 8usize) {
                assert(work[k] == ref_buf[k])
            }
            h = (h ^ u64.from(work[0usize]) ^ u64.from(work[sz - 1usize])) *% 1099511628211u64
        }
    }
    h
}

pub fn main() -> i32 needs Alloc {
    let f1 = early_return_big_zero(true, 9u8, 0u64)
    let f2 = early_return_big_zero(false, 9u8, 0u64)
    var ca_fast = CountingAlloc.new(65536usize)
    var d_fast: u64 = 0u64
    with Alloc = ca_fast {
        d_fast = early_return_big_drop(true, 5u8)
    }
    assert((ca_fast.alloc_calls == 0usize) and (ca_fast.cur_live == 0usize))
    var ca_slow = CountingAlloc.new(65536usize)
    var d_slow: u64 = 0u64
    with Alloc = ca_slow {
        d_slow = early_return_big_drop(false, 5u8)
    }
    assert((ca_slow.alloc_calls > 0usize) and (ca_slow.cur_live == 0usize))
    let tz = check_memzero_tiers(0u64)
    let ic = inline_const_raw_copies(0u64)
    let bk = check_bulk_raw_copy_and_memmove()
    io.println(f1)
    io.println(f2)
    io.println(d_fast)
    io.println(d_slow)
    io.println(tz)
    io.println(ic)
    io.println(bk)
    0
}
)stria"));

    const ProcResult bC = runCommandWithEnv({STRIA_BIN_PATH, "build", projDir.string(), "-o", cBin.string()},
                                            {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", projDir.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
    EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;

    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_FALSE(rC.stdoutText.empty());
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());

        const std::string_view bigWin = extractWindowBetweenSentinels(dis, "0x71717171", "0x72727272");
        expectLirMem2RegConstFold(bigWin, "early_return_big_zero");
        // Verify early-return path jumps to epilogue before any rep stos zeroing and uses direct-in-place stosq.
        const std::size_t stosPos = bigWin.find("rep stos QWORD");
        const std::size_t fastAddPos = bigWin.find(",0x7");
        ASSERT_NE(stosPos, std::string_view::npos) << bigWin;
        ASSERT_NE(fastAddPos, std::string_view::npos) << bigWin;
        EXPECT_LT(fastAddPos, stosPos) << bigWin;
        EXPECT_EQ(bigWin.find("rep stos BYTE"), std::string_view::npos) << bigWin;
        EXPECT_EQ(bigWin.find("rep movs"), std::string_view::npos) << bigWin;

        const std::string_view tierWin = extractWindowBetweenSentinels(dis, "0x73737373", "0x74747474");
        expectLirMem2RegConstFold(tierWin, "check_memzero_tiers");
        EXPECT_TRUE(tierWin.find("movdqu") != std::string_view::npos
                    || tierWin.find("vmovdqu") != std::string_view::npos)
            << tierWin;
        EXPECT_NE(tierWin.find("rep stos QWORD"), std::string_view::npos) << tierWin;
        EXPECT_EQ(tierWin.find("rep stos BYTE"), std::string_view::npos) << tierWin;

        const std::string_view rawWin = extractWindowBetweenSentinels(dis, "0x75757575", "0x76767676");
        expectLirMem2RegConstFold(rawWin, "inline_const_raw_copies");
        EXPECT_EQ(rawWin.find("\tcall "), std::string_view::npos) << rawWin;
    }
}

TEST(NativeLirBackendTest, LirVecPushAggregateAndTempVecPushFastPathParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stdDir = selfHost->stdDir.string();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_vec_temp_push_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::filesystem::path srcPath = tmpDir / "vec_temp_push.stria";
    const std::filesystem::path cBin = tmpDir / "vec_temp_push_c";
    const std::filesystem::path natBin = tmpDir / "vec_temp_push_nat";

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

@flat
struct Rec12 {
    a: u32,
    b: u32,
    c: u32,
}

@flat
struct Rec24 {
    x: u64,
    y: u64,
    z: u64,
}

@flat
struct Rec40 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    v4: u64,
}

struct Rec71 {
    bytes: [u8; 71],
}

struct NamedEntry {
    label: String,
    score: u64,
}

fn push_vec_agg_hot(n: usize, seed: u64, mode: u64) -> u64 needs Alloc {
    if mode == 0x7777_7777u64 { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var v24 = Vec.[Rec24].new()
    // Keep live GP and FP values across growth from cap 0 to verify register preservation.
    let g0: u64 = seed +% 1u64
    let g1: u64 = seed +% 2u64
    let g2: u64 = seed +% 3u64
    let g3: u64 = seed +% 4u64
    let g4: u64 = seed +% 5u64
    let g5: u64 = seed +% 6u64
    let f0: f64 = f64.from(i64.trunc(seed)) + 1.25
    let f1: f64 = f0 * 2.0
    let f2: f64 = f1 + 3.5
    let f3: f64 = f2 * 0.5
    for i in 0usize..n {
        let u = u64.from(i) +% seed
        Vec.push(inout v24, Rec24.{ x: u, y: u *% 3u64, z: u ^ 0x55AAu64 })
    }
    var acc: u64 = u64.from(q) +% g0 +% g1 +% g2 +% g3 +% g4 +% g5 +% u64.trunc(i64.trunc(f0 + f1 + f2 + f3))
    for i in 0usize..Vec.len(v24) {
        acc = acc +% v24[i].x +% v24[i].y +% v24[i].z
    }
    if mode == 0x7878_7878u64 { return 1u64 }
    acc
}

fn push_temp_vec_agg_hot(n: usize, seed: u64, mode: u64) -> u64 needs Scratch {
    if mode == 0x7979_7979u64 { return 0u64 }
    var p: u32 = 0x1020_3040u32
    let q: u32 = p ^ 0x0102_0304u32
    var tv24 = TempVec.[Rec24].new()
    var tv_f = TempVec.[f64].new()
    var tv_u = TempVec.[u32].new()
    let live_a: u64 = seed ^ 0x1122_3344u64
    let live_b: u64 = seed +% 0x5566_7788u64
    let live_f: f64 = 12.75
    for i in 0usize..n {
        let u = u64.from(i) +% seed
        TempVec.push(inout tv24, Rec24.{ x: u +% 1u64, y: u *% 5u64, z: u ^ live_a })
        TempVec.push(inout tv_f, f64.from(i64.trunc(i)) + live_f)
        TempVec.push(inout tv_u, u32.trunc(u))
    }
    let sl24 = TempVec.as_slice(tv24)
    let slf = TempVec.as_slice(tv_f)
    let slu = TempVec.as_slice(tv_u)
    var acc: u64 = u64.from(q) +% live_a +% live_b
    for i in 0usize..n {
        acc = acc +% sl24[i].x +% sl24[i].y +% sl24[i].z +% u64.from(slu[i]) +% u64.trunc(i64.trunc(slf[i]))
    }
    if mode == 0x7a7a_7a7au64 { return 1u64 }
    acc
}

fn push_all_sizes_and_drops(seed: u64) -> u64 needs Alloc {
    var v12 = Vec.[Rec12].new()
    var v40 = Vec.[Rec40].with_capacity(8usize)
    var v71 = Vec.[Rec71].new()
    var vn = Vec.[NamedEntry].new()
    for i in 0usize..40usize {
        let u = u64.from(i) +% seed
        Vec.push(inout v12, Rec12.{ a: u32.trunc(u), b: u32.trunc(u *% 3u64), c: u32.trunc(u ^ 9u64) })
        Vec.push(inout v40, Rec40.{ v0: u, v1: u +% 1u64, v2: u +% 2u64, v3: u +% 3u64, v4: u +% 4u64 })
        var r71 = Rec71.{ ..zeroed }
        r71.bytes[0usize] = u8.trunc(u & 0xFFu64)
        r71.bytes[70usize] = u8.trunc((u +% 17u64) & 0xFFu64)
        Vec.push(inout v71, r71)
        Vec.push(inout vn, NamedEntry.{ label: String.from_str("item"), score: u })
    }
    var acc: u64 = 0u64
    for i in 0usize..40usize {
        acc = acc +% u64.from(v12[i].a) +% u64.from(v12[i].b) +% u64.from(v12[i].c)
        acc = acc +% v40[i].v0 +% v40[i].v4
        acc = acc +% u64.from(v71[i].bytes[0usize]) +% u64.from(v71[i].bytes[70usize])
        acc = acc +% u64.from(String.len(vn[i].label)) +% vn[i].score
    }
    acc
}

pub fn main() -> i32 needs Alloc {
    let r1 = push_vec_agg_hot(160usize, 13u64, 0u64)
    var arena = BumpArena.new(65536usize)
    var r2: u64 = 0u64
    with Scratch = inout arena {
        r2 = push_temp_vec_agg_hot(160usize, 19u64, 0u64)
    }
    var ca = CountingAlloc.new(262144usize)
    var r3: u64 = 0u64
    with Alloc = ca {
        r3 = push_all_sizes_and_drops(29u64)
    }
    assert((ca.alloc_calls > 0usize) and (ca.cur_live == 0usize))
    io.println(r1)
    io.println(r2)
    io.println(r3)
    0
}
)stria"));

    const ProcResult bC = runCommandWithEnv({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()},
                                            {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
    EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;

    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_FALSE(rC.stdoutText.empty());
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        const std::string_view vWin = extractWindowBetweenSentinels(dis, "0x77777777", "0x78787878");
        expectLirMem2RegConstFold(vWin, "push_vec_agg_hot");
        // Verify inline len < cap compare and 24-byte index multiply precede the cold grow call.
        const std::size_t vCmp = vWin.find("cmp    r11,QWORD PTR [");
        const std::size_t vCall = vWin.find("\tcall ");
        ASSERT_NE(vCmp, std::string_view::npos) << vWin;
        ASSERT_NE(vCall, std::string_view::npos) << vWin;
        EXPECT_LT(vCmp, vCall) << vWin;
        EXPECT_NE(vWin.find(",0x18"), std::string_view::npos) << vWin;

        const std::string_view tWin = extractWindowBetweenSentinels(dis, "0x79797979", "0x7a7a7a7a");
        expectLirMem2RegConstFold(tWin, "push_temp_vec_agg_hot");
        const std::size_t tCmp = tWin.find("cmp    r11,QWORD PTR [");
        const std::size_t tCall = tWin.find("\tcall ");
        ASSERT_NE(tCmp, std::string_view::npos) << tWin;
        ASSERT_NE(tCall, std::string_view::npos) << tWin;
        EXPECT_LT(tCmp, tCall) << tWin;
    }

    // Verify Vec.push OOM traps cleanly when the active allocator runs out of space.
    const std::filesystem::path oomPath = tmpDir / "vec_push_oom.stria";
    const std::filesystem::path oomNat = tmpDir / "vec_push_oom_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(oomPath, R"stria(module main
import std/mem as mem

@flat
struct Rec24 {
    x: u64,
    y: u64,
    z: u64,
}

pub fn main() -> i32 needs Alloc {
    var fba = mem.FixedBufferAllocator.new(64usize)
    with Alloc = fba {
        var v = Vec.[Rec24].new()
        for i in 0usize..32usize {
            Vec.push(inout v, Rec24.{ x: u64.from(i), y: 1u64, z: 2u64 })
        }
    }
    0
}
)stria"));
    const ProcResult bOom = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", oomPath.string(), "-o", oomNat.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bOom.exitCode, 0) << bOom.stderrText;
    const ProcResult rOom = runCommand({oomNat.string()});
    EXPECT_NE(rOom.exitCode, 0);
    EXPECT_NE(rOom.stderrText.find("allocation failed"), std::string::npos) << rOom.stderrText;
}

TEST(NativeLirBackendTest, LirDeepNestedCyclicAndLargeAggTypeGraphParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stdDir = selfHost->stdDir.string();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_deep_cyclic_agg_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::filesystem::path srcPath = tmpDir / "deep_cyclic_agg.stria";
    const std::filesystem::path bootCBin = tmpDir / "deep_cyclic_agg_boot_c";
    const std::filesystem::path cBin = tmpDir / "deep_cyclic_agg_c";
    const std::filesystem::path natBin = tmpDir / "deep_cyclic_agg_nat";
    const std::filesystem::path dbgBin = tmpDir / "deep_cyclic_agg_dbg";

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

// Type graph with nesting depth 20 across structs, arrays, Vecs, Options, and tuples.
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

// Cyclic value graph via Vec[Self].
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

// Aggregate larger than 128 KiB (160,008 bytes).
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

    const ProcResult bBootC =
        runCommandWithEnv({STRIA_BIN_PATH, "build", "--backend=c", srcPath.string(), "-o", bootCBin.string()},
                          {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bBootC.exitCode, 0) << bBootC.stderrText;
    const ProcResult bC =
        runCommandWithEnv({selfHost->native.string(), "build", "--backend=c", srcPath.string(), "-o", cBin.string()},
                          {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
    EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;

    const ProcResult bDbg = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "-g", srcPath.string(), "-o", dbgBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bDbg.exitCode, 0) << bDbg.stderrText;
    EXPECT_TRUE(bDbg.stderrText.empty()) << bDbg.stderrText;

    const ProcResult rBootC = runCommand({bootCBin.string()});
    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    const ProcResult rDbg = runCommand({dbgBin.string()});
    ASSERT_EQ(rBootC.exitCode, 0) << rBootC.stderrText;
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    ASSERT_EQ(rDbg.exitCode, 0) << rDbg.stderrText;
    EXPECT_TRUE(rBootC.stderrText.empty()) << rBootC.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_TRUE(rDbg.stderrText.empty()) << rDbg.stderrText;
    EXPECT_EQ(rBootC.stdoutText, rC.stdoutText);
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);
    EXPECT_EQ(rDbg.stdoutText, rC.stdoutText);
    EXPECT_EQ(rNat.stdoutText, "ok 42 37 306\n");

    if (StriaTest::hasExecutableInPath("llvm-dwarfdump")) {
        const ProcResult dwRes = runCommand({"llvm-dwarfdump", "--verify", dbgBin.string()});
        EXPECT_EQ(dwRes.exitCode, 0) << dwRes.stdoutText << "\n" << dwRes.stderrText;
    }

    // Verify unsupported layouts nested past depth 16 still fail closed cleanly.
    const std::filesystem::path badPackedSrc = tmpDir / "deep_packed_reject.stria";
    const std::filesystem::path badPackedBin = tmpDir / "deep_packed_reject_bin";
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
    const ProcResult bBad = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", badPackedSrc.string(), "-o", badPackedBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    EXPECT_NE(bBad.exitCode, 0);
    EXPECT_NE(bBad.stderrText.find("E_EMIT_NATIVE"), std::string::npos) << bBad.stderrText;
}

TEST(NativeLirBackendTest, MatchFoldingJumpTableBranchFusionAndHeapScalarizeParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_lir_match_branch_heap");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const std::string stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const auto srcPath = guard.path() / "match_branch_heap.stria";
    const auto cBin = guard.path() / "match_branch_heap_c11";
    const auto natBin = guard.path() / "match_branch_heap_nat";
    const auto dbgBin = guard.path() / "match_branch_heap_dbg";

    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module match_branch_heap

enum Kind {
    K0, K1, K2, K3, K4, K5, K6, K7,
    K8, K9, K10, K11, K12, K13, K14, K15,
    K16, K17, K18, K19, K20, K21, K22, K23,
    K24, K25, K26, K27, K28, K29, K30, K31,
    K32, K33, K34, K35, K36, K37, K38, K39,
    K40, K41, K42, K43, K44, K45, K46, K47,
    K48, K49, K50, K51, K52, K53, K54, K55,
    K56, K57, K58, K59, K60, K61, K62, K63,
    K64, K65, K66, K67, K68, K69, K70, K71,
}

fn kind_id(k: Kind) -> i32 {
    match k {
        .K0 => 0, .K1 => 1, .K2 => 2, .K3 => 3, .K4 => 4, .K5 => 5, .K6 => 6, .K7 => 7,
        .K8 => 8, .K9 => 9, .K10 => 10, .K11 => 11, .K12 => 12, .K13 => 13, .K14 => 14, .K15 => 15,
        .K16 => 16, .K17 => 17, .K18 => 18, .K19 => 19, .K20 => 20, .K21 => 21, .K22 => 22, .K23 => 23,
        .K24 => 24, .K25 => 25, .K26 => 26, .K27 => 27, .K28 => 28, .K29 => 29, .K30 => 30, .K31 => 31,
        .K32 => 32, .K33 => 33, .K34 => 34, .K35 => 35, .K36 => 36, .K37 => 37, .K38 => 38, .K39 => 39,
        .K40 => 40, .K41 => 41, .K42 => 42, .K43 => 43, .K44 => 44, .K45 => 45, .K46 => 46, .K47 => 47,
        .K48 => 48, .K49 => 49, .K50 => 50, .K51 => 51, .K52 => 52, .K53 => 53, .K54 => 54, .K55 => 55,
        .K56 => 56, .K57 => 57, .K58 => 58, .K59 => 59, .K60 => 60, .K61 => 61, .K62 => 62, .K63 => 63,
        .K64 => 64, .K65 => 65, .K66 => 66, .K67 => 67, .K68 => 68, .K69 => 69, .K70 => 70, .K71 => 71,
    }
}

fn kind_offset(k: Kind) -> i32 {
    match k {
        .K0 => 100, .K1 => 101, .K2 => 102, .K3 => 103, .K4 => 104, .K5 => 105, .K6 => 106, .K7 => 107,
        .K8 => 108, .K9 => 109, .K10 => 110, .K11 => 111, .K12 => 112, .K13 => 113, .K14 => 114, .K15 => 115,
        .K16 => 116, .K17 => 117, .K18 => 118, .K19 => 119, .K20 => 120, .K21 => 121, .K22 => 122, .K23 => 123,
        .K24 => 124, .K25 => 125, .K26 => 126, .K27 => 127, .K28 => 128, .K29 => 129, .K30 => 130, .K31 => 131,
        .K32 => 132, .K33 => 133, .K34 => 134, .K35 => 135, .K36 => 136, .K37 => 137, .K38 => 138, .K39 => 139,
        .K40 => 140, .K41 => 141, .K42 => 142, .K43 => 143, .K44 => 144, .K45 => 145, .K46 => 146, .K47 => 147,
        .K48 => 148, .K49 => 149, .K50 => 150, .K51 => 151, .K52 => 152, .K53 => 153, .K54 => 154, .K55 => 155,
        .K56 => 156, .K57 => 157, .K58 => 158, .K59 => 159, .K60 => 160, .K61 => 161, .K62 => 162, .K63 => 163,
        .K64 => 164, .K65 => 165, .K66 => 166, .K67 => 167, .K68 => 168, .K69 => 169, .K70 => 170, .K71 => 171,
    }
}

fn kind_weight_f64(k: Kind) -> f64 {
    match k {
        .K0 => 1.5, .K1 => -2.25, .K2 => 3.0, .K3 => 0.5, .K4 => 4.75, .K5 => -1.0, .K6 => 2.0, .K7 => 8.5,
        _ => 0.25,
    }
}

fn dense_switch_nonconst(tag: i32, x: i32) -> i32 {
    match tag {
        -3 => x + 11,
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

fn sum_kinds(ks: view [Kind], guard_v: u32) -> i64 {
    if guard_v == 0x7171_7171u32 { return 0i64 }
    var acc: i64 = 0
    for i in 0usize..Slice.len(ks) {
        acc = acc + i64.from(kind_id(ks[i])) + i64.from(kind_offset(ks[i]))
    }
    if guard_v == 0x7272_7272u32 { return 1i64 }
    acc
}

@flat
struct Coord {
    x: i32,
    y: i32,
}

fn grid_can_step(grid: view [u8], w: i32, h: i32, from: Coord, to: Coord) -> bool {
    if (to.x < 0) or (to.x >= w) or (to.y < 0) or (to.y >= h) {
        return false
    }
    let idx = usize.from(to.y * w + to.x)
    let cur = usize.from(from.y * w + from.x)
    (grid[idx] == 0u8) and (grid[cur] != 2u8) and ((from.x != to.x) or (from.y != to.y))
}

fn float_branch_nan_mask(a: f64, b: f64, c: f32, d: f32) -> i32 {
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
    var ks = Vec.[Kind].new()
    Vec.push(inout ks, .K0)
    Vec.push(inout ks, .K7)
    Vec.push(inout ks, .K35)
    Vec.push(inout ks, .K71)
    let ks_sum = sum_kinds(Vec.as_slice(ks), 1u32)
    let w_sum = i64.trunc((kind_weight_f64(.K0) + kind_weight_f64(.K1) + kind_weight_f64(.K7) + kind_weight_f64(.K71)) * 100.0)

    var sw_acc: i64 = 0
    for t in -5..8 {
        sw_acc = sw_acc + i64.from(dense_switch_nonconst(t, t * 2 + 13))
    }

    var grid = Vec.[u8].new()
    for _ in 0usize..16usize { Vec.push(inout grid, 0u8) }
    grid[6usize] = 1u8
    let step_ok = grid_can_step(Vec.as_slice(grid), 4, 4, Coord.{ x: 1, y: 1 }, Coord.{ x: 1, y: 2 })
    let step_oob = grid_can_step(Vec.as_slice(grid), 4, 4, Coord.{ x: 1, y: 1 }, Coord.{ x: -1, y: 1 })
    let step_wall = grid_can_step(Vec.as_slice(grid), 4, 4, Coord.{ x: 1, y: 1 }, Coord.{ x: 2, y: 1 })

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
    for i in 0usize..8usize {
        let e = heap_pop(inout heap)
        heap_chk = heap_chk * 31i64 + i64.from(e.prio * 10 + e.idx)
    }

    io.println(ks_sum)
    io.println(w_sum)
    io.println(sw_acc)
    io.println(if step_ok { 1 } else { 0 })
    io.println(if step_oob { 1 } else { 0 })
    io.println(if step_wall { 1 } else { 0 })
    io.println(m0 * 1000 + m1 * 100 + m2 * 10 + m3)
    io.println(heap_chk)
    0
}
)stria"));

    const ProcResult bC = runCommandWithEnv({selfHost->native.string(), "build", srcPath.string(), "-o", cBin.string()},
                                            {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
    const ProcResult bDbg = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "-g", srcPath.string(), "-o", dbgBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bDbg.exitCode, 0) << bDbg.stderrText;

    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    const ProcResult rDbg = runCommand({dbgBin.string()});
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    ASSERT_EQ(rDbg.exitCode, 0) << rDbg.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_TRUE(rDbg.stderrText.empty()) << rDbg.stderrText;
    EXPECT_FALSE(rC.stdoutText.empty());
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);
    EXPECT_EQ(rDbg.stdoutText, rC.stdoutText);

    // Verify optimized native binary uses jump-table dispatch for dense_switch_nonconst and folds kind_id/kind_offset.
    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());
        EXPECT_NE(dis.find("jmp    r10"), std::string::npos) << "expected x86-64 dense switch jump table jmp r10";
        const std::string_view sumWin = extractWindowBetweenSentinels(dis, "0x71717171", "0x72727272");
        ASSERT_FALSE(sumWin.empty()) << "missing standalone sum_kinds window";
        EXPECT_EQ(sumWin.find(",0x47"), std::string_view::npos) << "72-arm enum match was not folded:\n" << sumWin;
    }

    // Verify a general loop calling a helper that clears inout Vec still reloads len and traps OOB.
    const auto capTrapSrc = guard.path() / "loop_clear_trap.stria";
    const auto capTrapBin = guard.path() / "loop_clear_trap_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(capTrapSrc, R"stria(module loop_clear_trap

fn clear_vec(inout v: Vec[u8]) {
    Vec.clear(inout v)
}

fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout v, 4usize, 9u8)
    var i = 0usize
    loop {
        if i >= 4usize { break }
        clear_vec(inout v)
        io.println(v[i])
        i = i + 1usize
    }
    0
}
)stria"));
    const ProcResult bCap = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", capTrapSrc.string(), "-o", capTrapBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bCap.exitCode, 0) << bCap.stderrText;
    const ProcResult rCap = runCommand({capTrapBin.string()});
    EXPECT_NE(rCap.exitCode, 0) << "loop_clear_trap did not trap (stdout: " << rCap.stdoutText << ")";
    EXPECT_NE(rCap.stderrText.find("bounds"), std::string::npos) << rCap.stderrText;

    // Verify a general loop with CPtr.write or a CPtr helper does not hoist a Vec header across the write.
    const auto cptrProj = guard.path() / "loop_cptr_proj";
    ASSERT_TRUE(StriaTest::writeTextFile(
        cptrProj / "stria.toml",
        "[package]\nname = \"loop_cptr_proj\"\nversion = \"0.1.0\"\nffi_modules = [\"main\"]\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(cptrProj / "src" / "main.stria", R"stria(module main

fn write_byte_via_cptr(p: CPtr[mut u8], idx: usize, val: u8) {
    trust("write byte through cptr") {
        CPtr.write(CPtr.add(p, idx), val)
    }
}

fn read_after_cptr_call(inout v: Vec[u8], p: CPtr[mut u8], guard_v: u32) -> u64 {
    if guard_v == 0x7373_7373u32 { return 0u64 }
    var acc: u64 = 0u64
    var i = 0usize
    loop {
        if i >= 4usize { break }
        write_byte_via_cptr(p, i, u8.trunc(i + 10usize))
        acc = acc + u64.from(v[i]) + u64.from(Vec.len(v))
        i = i + 1usize
    }
    if guard_v == 0x7474_7474u32 { return 1u64 }
    acc
}

fn read_after_direct_cptr_write(inout v: Vec[u8], p: CPtr[mut u8], guard_v: u32) -> u64 {
    if guard_v == 0x7575_7575u32 { return 0u64 }
    var acc: u64 = 0u64
    var i = 0usize
    loop {
        if i >= 4usize { break }
        trust("write byte directly") {
            CPtr.write(CPtr.add(p, i), u8.trunc(i + 20usize))
        }
        acc = acc + u64.from(v[i]) + u64.from(Vec.len(v))
        i = i + 1usize
    }
    if guard_v == 0x7676_7676u32 { return 1u64 }
    acc
}

fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout v, 4usize, 1u8)
    let p = CPtr.from_addr_mut.[u8](u64.trunc(Sys.slice_ptr(Vec.as_slice(v))))
    io.println(read_after_cptr_call(inout v, p, 1u32))
    io.println(read_after_direct_cptr_write(inout v, p, 1u32))
    0
}
)stria"));
    const auto cptrCBin = guard.path() / "loop_cptr_c11";
    const auto cptrNatBin = guard.path() / "loop_cptr_nat";
    const ProcResult bCptrC = runCommandWithEnv(
        {selfHost->native.string(), "build", cptrProj.string(), "-o", cptrCBin.string()}, {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bCptrC.exitCode, 0) << bCptrC.stderrText;
    const ProcResult bCptrNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", cptrProj.string(), "-o", cptrNatBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bCptrNat.exitCode, 0) << bCptrNat.stderrText;
    const ProcResult rCptrC = runCommand({cptrCBin.string()});
    const ProcResult rCptrNat = runCommand({cptrNatBin.string()});
    ASSERT_EQ(rCptrC.exitCode, 0) << rCptrC.stderrText;
    ASSERT_EQ(rCptrNat.exitCode, 0) << rCptrNat.stderrText;
    EXPECT_TRUE(rCptrC.stderrText.empty()) << rCptrC.stderrText;
    EXPECT_TRUE(rCptrNat.stderrText.empty()) << rCptrNat.stderrText;
    EXPECT_EQ(rCptrNat.stdoutText, rCptrC.stdoutText);
    EXPECT_EQ(rCptrNat.stdoutText, "62\n102\n");
    if (StriaTest::hasGnuObjdump()) {
        const std::string cptrDis = disassembleNativeBinary(cptrNatBin);
        ASSERT_FALSE(cptrDis.empty());
        auto countLenReloads = [](std::string_view win) {
            size_t cnt = 0U;
            size_t pos = 0U;
            while ((pos = win.find("+0x8]", pos)) != std::string_view::npos) {
                ++cnt;
                pos += 5U;
            }
            return cnt;
        };
        const std::string_view callWin = extractWindowBetweenSentinels(cptrDis, "0x73737373", "0x74747474");
        ASSERT_FALSE(callWin.empty()) << "missing read_after_cptr_call window";
        EXPECT_GE(countLenReloads(callWin), 2U) << "expected Vec.len reloads inside CPtr call loop:\n" << callWin;
        const std::string_view directWin = extractWindowBetweenSentinels(cptrDis, "0x75757575", "0x76767676");
        ASSERT_FALSE(directWin.empty()) << "missing read_after_direct_cptr_write window";
        EXPECT_GE(countLenReloads(directWin), 2U) << "expected Vec.len reloads inside direct CPtr.write loop:\n"
                                                  << directWin;
    }
}

TEST(NativeLirBackendTest, LirSimd256MinMaxReduceAndScalarFmaAudioParityAndDisasm)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_audio_simd_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::string stdDir = std::string(STRIA_SOURCE_DIR) + "/std";
    const auto srcPath = guard.path() / "audio_simd_parity.stria";
    const auto cBin = guard.path() / "audio_simd_c11";
    const auto natBin = guard.path() / "audio_simd_nat";

    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module audio_simd_parity
import std/io as io

const Q32_FRAC_MASK: u64 = 0xFFFF_FFFFu64
const Q32_INV_F32: f32 = 2.3283064365386963e-10f32

fn audio_fma_hot(
    samples: view [i16],
    p_start: u64,
    step_q32: u64,
    gl: f32,
    bus_l: view mut [f32],
    n: usize,
) -> u64 {
    if n == 0x6161_6161usize {
        return 0u64
    }
    var p = p_start
    let scale_l = gl * (1.0f32 / 32768.0f32)
    for j in 0usize..n {
        let o = usize.from(p >> 32u64)
        let s0 = f32.from(samples[o])
        let s1 = f32.from(samples[o +% 1usize])
        let tf = f32.from(bitcast.[i64](p & Q32_FRAC_MASK)) * Q32_INV_F32
        let s = f32.fma(s1 - s0, tf, s0)
        bus_l[j] = f32.fma(s, scale_l, bus_l[j])
        p = p +% step_q32
    }
    p
}

fn limiter_hot(
    left: view [f32],
    right: view [f32],
    inout peak_l: f32,
    inout peak_r: f32,
    n8: usize,
) -> u32 {
    if n8 == 0x6262_6262usize {
        return 0u32
    }
    let abs_m = u32x8.splat(0x7FFF_FFFFu32)
    var vpl = f32x8.splat(peak_l)
    var vpr = f32x8.splat(peak_r)
    var max_u: u32 = 0u32
    var k: usize = 0usize
    loop {
        if k >= n8 { break }
        let vl = f32x8.load(left, k)
        let vr = f32x8.load(right, k)
        let ab = bitcast.[u32x8](vl) & abs_m
        let rm = vec.reduce_max(ab)
        if rm > max_u { max_u = rm }
        vpl = vec.max(vpl, vec.abs(vl))
        vpr = vec.max(vpr, vec.abs(vr))
        k = k +% 8usize
    }
    peak_l = vec.reduce_max(vpl)
    peak_r = vec.reduce_max(vpr)
    max_u
}

@flat
struct ArrWrap {
    data: [f32; 256],
}

fn const_win_hot(in w: ArrWrap, n8: usize) -> f32 {
    if n8 == 0x6363_6363usize {
        return 0.0f32
    }
    let s = Slice.as_view(w.data)
    var acc = f32x8.splat(0.0f32)
    var k: usize = 0usize
    loop {
        if k >= n8 { break }
        acc = vec.max(acc, f32x8.load(s, k))
        k = k +% 8usize
    }
    vec.reduce_max(acc)
}

// Keep 16 live 256-bit f32x8 vectors across spilled scalar FMA, 128-bit vec.fma, 128-bit vec.max,
// and 256-bit vec.reduce_max so every YMM0..YMM13 upper-128-bit lane must survive temp saves.
fn live_ymm_pressure_across_spills(a: view [f32], b: view [f32]) -> f32 {
    let y0 = f32x8.load(a, 0usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 101.0f32, 102.0f32, 103.0f32, 104.0f32)
    let y1 = f32x8.load(a, 8usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 111.0f32, 112.0f32, 113.0f32, 114.0f32)
    let y2 = f32x8.load(a, 16usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 121.0f32, 122.0f32, 123.0f32, 124.0f32)
    let y3 = f32x8.load(a, 24usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 131.0f32, 132.0f32, 133.0f32, 134.0f32)
    let y4 = f32x8.load(a, 32usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 141.0f32, 142.0f32, 143.0f32, 144.0f32)
    let y5 = f32x8.load(a, 40usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 151.0f32, 152.0f32, 153.0f32, 154.0f32)
    let y6 = f32x8.load(a, 48usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 161.0f32, 162.0f32, 163.0f32, 164.0f32)
    let y7 = f32x8.load(a, 56usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 171.0f32, 172.0f32, 173.0f32, 174.0f32)
    let y8 = f32x8.load(b, 0usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 181.0f32, 182.0f32, 183.0f32, 184.0f32)
    let y9 = f32x8.load(b, 8usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 191.0f32, 192.0f32, 193.0f32, 194.0f32)
    let y10 = f32x8.load(b, 16usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 201.0f32, 202.0f32, 203.0f32, 204.0f32)
    let y11 = f32x8.load(b, 24usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 211.0f32, 212.0f32, 213.0f32, 214.0f32)
    let y12 = f32x8.load(b, 32usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 221.0f32, 222.0f32, 223.0f32, 224.0f32)
    let y13 = f32x8.load(b, 40usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 231.0f32, 232.0f32, 233.0f32, 234.0f32)
    let y14 = f32x8.load(b, 48usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 241.0f32, 242.0f32, 243.0f32, 244.0f32)
    let y15 = f32x8.load(b, 56usize) + f32x8.new(1.0f32, 2.0f32, 3.0f32, 4.0f32, 251.0f32, 252.0f32, 253.0f32, 254.0f32)

    let sf0 = a[64usize]
    let sf1 = b[64usize]
    let sf2 = a[65usize]
    let sf_out = f32.fma(sf0, sf1, sf2)

    let x0 = f32x4.load(a, 68usize)
    let x1 = f32x4.load(b, 68usize)
    let x2 = f32x4.load(a, 72usize)
    let x_fma = vec.fma(x0, x1, x2)
    let x_max = vec.max(x_fma, f32x4.load(b, 72usize))
    let x_min = vec.min(x_fma, x2)

    let r_max = vec.reduce_max(y15)
    let r_min = vec.reduce_min(y14)
    let r128_max = vec.reduce_max(x_max)
    let r128_min = vec.reduce_min(x_min)

    let sum_a = ((y0 + y1) + (y2 + y3)) + ((y4 + y5) + (y6 + y7))
    let sum_b = ((y8 + y9) + (y10 + y11)) + ((y12 + y13) + (y14 + y15))
    let tot = sum_a + sum_b
    let hi = vec.extract(tot, 4usize) + vec.extract(tot, 5usize) + vec.extract(tot, 6usize) + vec.extract(tot, 7usize)
    assert(hi > 10000.0f32)
    hi + sf_out + r_max + r_min + r128_max + r128_min
}

fn main() -> i32 needs Alloc {
    let pos0_f32: f32 = 0.0f32
    let neg0_f32: f32 = bitcast.[f32](0x8000_0000u32)
    let nan_f32: f32 = bitcast.[f32](0x7FC0_0001u32)
    let inf_f32: f32 = bitcast.[f32](0x7F80_0000u32)
    let ninf_f32: f32 = bitcast.[f32](0xFF80_0000u32)

    let a8 = f32x8.new(pos0_f32, neg0_f32, nan_f32, 3.5f32, -2.5f32, inf_f32, nan_f32, -0.0f32)
    let b8 = f32x8.new(neg0_f32, pos0_f32, 4.25f32, nan_f32, 1.5f32, ninf_f32, nan_f32, neg0_f32)
    let mn8 = vec.min(a8, b8)
    let mx8 = vec.max(a8, b8)
    assert(bitcast.[u32](vec.extract(mn8, 0usize)) == 0x8000_0000u32)
    assert(bitcast.[u32](vec.extract(mn8, 1usize)) == 0x8000_0000u32)
    assert(bitcast.[u32](vec.extract(mn8, 2usize)) == bitcast.[u32](4.25f32))
    assert(bitcast.[u32](vec.extract(mn8, 3usize)) == bitcast.[u32](3.5f32))
    assert(bitcast.[u32](vec.extract(mn8, 4usize)) == bitcast.[u32](-2.5f32))
    assert(bitcast.[u32](vec.extract(mn8, 5usize)) == 0xFF80_0000u32)
    assert(vec.extract(mn8, 6usize) != vec.extract(mn8, 6usize))
    assert(bitcast.[u32](vec.extract(mn8, 7usize)) == 0x8000_0000u32)

    assert(bitcast.[u32](vec.extract(mx8, 0usize)) == 0x0000_0000u32)
    assert(bitcast.[u32](vec.extract(mx8, 1usize)) == 0x0000_0000u32)
    assert(bitcast.[u32](vec.extract(mx8, 2usize)) == bitcast.[u32](4.25f32))
    assert(bitcast.[u32](vec.extract(mx8, 3usize)) == bitcast.[u32](3.5f32))
    assert(bitcast.[u32](vec.extract(mx8, 4usize)) == bitcast.[u32](1.5f32))
    assert(bitcast.[u32](vec.extract(mx8, 5usize)) == 0x7F80_0000u32)
    assert(vec.extract(mx8, 6usize) != vec.extract(mx8, 6usize))
    assert(bitcast.[u32](vec.extract(mx8, 7usize)) == 0x8000_0000u32)

    let z8 = f32x8.new(nan_f32, pos0_f32, neg0_f32, nan_f32, pos0_f32, pos0_f32, nan_f32, pos0_f32)
    assert(bitcast.[u32](vec.reduce_min(z8)) == 0x8000_0000u32)
    assert(bitcast.[u32](vec.reduce_max(z8)) == 0x0000_0000u32)
    let all_nan8 = f32x8.splat(nan_f32)
    let rn8 = vec.reduce_min(all_nan8)
    assert(rn8 != rn8)

    let pos0_f64: f64 = 0.0
    let neg0_f64: f64 = bitcast.[f64](0x8000_0000_0000_0000u64)
    let nan_f64: f64 = bitcast.[f64](0x7FF8_0000_0000_0001u64)
    let d4a = f64x4.new(pos0_f64, neg0_f64, nan_f64, -7.25)
    let d4b = f64x4.new(neg0_f64, pos0_f64, 9.5, nan_f64)
    let d4mn = vec.min(d4a, d4b)
    let d4mx = vec.max(d4a, d4b)
    assert(bitcast.[u64](vec.extract(d4mn, 0usize)) == 0x8000_0000_0000_0000u64)
    assert(bitcast.[u64](vec.extract(d4mn, 1usize)) == 0x8000_0000_0000_0000u64)
    assert(bitcast.[u64](vec.extract(d4mn, 2usize)) == bitcast.[u64](9.5))
    assert(bitcast.[u64](vec.extract(d4mn, 3usize)) == bitcast.[u64](-7.25))
    assert(bitcast.[u64](vec.extract(d4mx, 0usize)) == 0u64)
    assert(bitcast.[u64](vec.extract(d4mx, 1usize)) == 0u64)
    assert(bitcast.[u64](vec.extract(d4mx, 2usize)) == bitcast.[u64](9.5))
    assert(bitcast.[u64](vec.extract(d4mx, 3usize)) == bitcast.[u64](-7.25))
    let dz4 = f64x4.new(nan_f64, pos0_f64, neg0_f64, nan_f64)
    assert(bitcast.[u64](vec.reduce_min(dz4)) == 0x8000_0000_0000_0000u64)
    assert(bitcast.[u64](vec.reduce_max(dz4)) == 0u64)

    // 128-bit float & integer min/max/reduce edge cases.
    let a4 = f32x4.new(pos0_f32, neg0_f32, nan_f32, -4.0f32)
    let b4 = f32x4.new(neg0_f32, pos0_f32, 2.0f32, nan_f32)
    assert(bitcast.[u32](vec.extract(vec.min(a4, b4), 0usize)) == 0x8000_0000u32)
    assert(bitcast.[u32](vec.extract(vec.max(a4, b4), 0usize)) == 0u32)
    assert(bitcast.[u32](vec.extract(vec.min(a4, b4), 2usize)) == bitcast.[u32](2.0f32))
    assert(bitcast.[u32](vec.extract(vec.max(a4, b4), 3usize)) == bitcast.[u32](-4.0f32))
    assert(bitcast.[u32](vec.reduce_min(a4)) == bitcast.[u32](-4.0f32))
    assert(bitcast.[u32](vec.reduce_max(a4)) == 0u32)

    let u8v = u32x8.new(10u32, 0xFFFF_FFF0u32, 3u32, 0x8000_0001u32, 7u32, 0x7FFF_FFFFu32, 0u32, 42u32)
    assert(vec.reduce_min(u8v) == 0u32)
    assert(vec.reduce_max(u8v) == 0xFFFF_FFF0u32)
    let i8v = i32x8.new(-5, 100, -2147483647 - 1, 7, 2147483647, -1, 0, 42)
    assert(vec.reduce_min(i8v) == (-2147483647 - 1))
    assert(vec.reduce_max(i8v) == 2147483647)

    let b32 = u8x32.new(
        10u8, 250u8, 3u8, 128u8, 7u8, 127u8, 1u8, 42u8,
        9u8, 200u8, 255u8, 2u8, 88u8, 4u8, 19u8, 22u8,
        5u8, 6u8, 7u8, 8u8, 9u8, 10u8, 11u8, 12u8,
        13u8, 14u8, 0u8, 16u8, 17u8, 18u8, 19u8, 20u8,
    )
    assert(vec.reduce_min(b32) == 0u8)
    assert(vec.reduce_max(b32) == 255u8)

    let i16v = i16x8.new(-300i16, 12i16, -32767i16 - 1i16, 5i16, 32767i16, -1i16, 0i16, 4i16)
    assert(vec.reduce_min(i16v) == (-32767i16 - 1i16))
    assert(vec.reduce_max(i16v) == 32767i16)
    let u16v = u16x8.new(9u16, 65535u16, 3u16, 32768u16, 7u16, 1u16, 0u16, 4u16)
    assert(vec.reduce_min(u16v) == 0u16)
    assert(vec.reduce_max(u16v) == 65535u16)
    let i8x = i8x16.new(-5i8, 12i8, -127i8 - 1i8, 5i8, 127i8, -1i8, 0i8, 4i8, 9i8, -7i8, 10i8, -2i8, 8i8, 1i8, -9i8, 2i8)
    assert(vec.reduce_min(i8x) == (-127i8 - 1i8))
    assert(vec.reduce_max(i8x) == 127i8)

    let i64v = i64x2.new(-9000000000000i64, 9000000000000i64)
    assert(vec.reduce_min(i64v) == -9000000000000i64)
    assert(vec.reduce_max(i64v) == 9000000000000i64)
    let u64v = u64x2.new(5u64, 0xFFFF_FFFF_FFFF_FFFEu64)
    assert(vec.reduce_min(u64v) == 5u64)
    assert(vec.reduce_max(u64v) == 0xFFFF_FFFF_FFFF_FFFEu64)

    // Audio hot loops parity.
    var pcm = Vec.[i16].new()
    for i in 0usize..1024usize {
        Vec.push(inout pcm, i16.trunc(((i * 97usize) & 1023usize)) - 512i16)
    }
    var bus_l = Vec.[f32].new()
    var bus_r = Vec.[f32].new()
    Vec.resize(inout bus_l, 256usize, 0.0f32)
    Vec.resize(inout bus_r, 256usize, -0.0625f32)
    let end_p = audio_fma_hot(Vec.as_slice(pcm), 0x0000_0001_4000_0000u64, 0x0000_0001_1333_3333u64, 0.75f32, Vec.as_mut_slice(inout bus_l), 256usize)
    var pl: f32 = 0.0f32
    var pr: f32 = 0.0f32
    let max_u = limiter_hot(Vec.as_slice(bus_l), Vec.as_slice(bus_r), inout pl, inout pr, 256usize)
    var w = ArrWrap.{ ..zeroed }
    for i in 0usize..256usize {
        w.data[i] = bus_l[i]
    }
    let cw = const_win_hot(in w, 256usize)
    let ymm_hi = live_ymm_pressure_across_spills(Vec.as_slice(bus_l), Vec.as_slice(bus_r))
    let line = String.fmt(
        "audio_ok {} {} {} {} {} {} {}",
        end_p,
        max_u,
        bitcast.[u32](pl),
        bitcast.[u32](pr),
        bitcast.[u32](cw),
        bitcast.[u32](bus_l[127usize]),
        bitcast.[u32](ymm_hi),
    )
    io.println(String.as_str(line))
    0
}
)stria"));

    const ProcResult bC =
        runCommandWithEnv({selfHost->native.string(), "build", "--backend=c", srcPath.string(), "-o", cBin.string()},
                          {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;

    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);
    EXPECT_NE(rNat.stdoutText.find("audio_ok "), std::string::npos) << rNat.stdoutText;

    if (StriaTest::hasGnuObjdump()) {
        const std::string dis = disassembleNativeBinary(natBin);
        ASSERT_FALSE(dis.empty());

        const std::string_view fmaWin = extractWindowBetweenSentinels(dis, "0x61616161", "\tret");
        ASSERT_FALSE(fmaWin.empty()) << "missing audio_fma_hot window";
        EXPECT_NE(fmaWin.find("\tvfmadd231ss "), std::string_view::npos) << fmaWin;
        EXPECT_NE(fmaWin.find("\tvcvtsi2ss "), std::string_view::npos) << fmaWin;
        EXPECT_EQ(fmaWin.find("BYTE PTR"), std::string_view::npos)
            << "expected zero per-instruction CPUID checks in audio_fma_hot fast path:\n"
            << fmaWin;
        EXPECT_EQ(fmaWin.find("PTR [rbp"), std::string_view::npos)
            << "expected zero rbp stack spills in audio_fma_hot fast path:\n"
            << fmaWin;

        const std::string_view limWin = extractWindowBetweenSentinels(dis, "0x62626262", "\tret");
        ASSERT_FALSE(limWin.empty()) << "missing limiter_hot window";
        EXPECT_NE(limWin.find("\tvextracti128 "), std::string_view::npos) << limWin;
        EXPECT_NE(limWin.find("\tvpmaxud "), std::string_view::npos) << limWin;
        EXPECT_NE(limWin.find("\tvmaxps "), std::string_view::npos) << limWin;
        EXPECT_NE(limWin.find("\tvblendvps "), std::string_view::npos) << limWin;
        const size_t limVmovd = limWin.find("\tvmovd ");
        ASSERT_NE(limVmovd, std::string_view::npos) << limWin;
        EXPECT_EQ(limWin.substr(0, limVmovd).find("\tcmova "), std::string_view::npos)
            << "expected zero scalar cmova reduction loop in limiter_hot:\n"
            << limWin;
        const size_t limLoopBack = limWin.find("\tjb ");
        ASSERT_NE(limLoopBack, std::string_view::npos) << limWin;
        const std::string_view limLoop = limWin.substr(0, limLoopBack);
        EXPECT_EQ(limLoop.find("PTR [rbp"), std::string_view::npos)
            << "expected zero rbp stack spills in limiter_hot loop:\n"
            << limLoop;

        const std::string_view cwWin = extractWindowBetweenSentinels(dis, "0x63636363", "\tret");
        ASSERT_FALSE(cwWin.empty()) << "missing const_win_hot window";
        EXPECT_NE(cwWin.find(",0xf8"), std::string_view::npos) << cwWin;
        EXPECT_EQ(cwWin.find("\tsub "), std::string_view::npos) << cwWin;
        EXPECT_EQ(cwWin.find("PTR [rbp"), std::string_view::npos) << cwWin;
        EXPECT_NE(cwWin.find("\tvextractf128 "), std::string_view::npos) << cwWin;
        EXPECT_NE(cwWin.find("\tvmovhlps "), std::string_view::npos) << cwWin;
        EXPECT_NE(cwWin.find("\tvshufps "), std::string_view::npos) << cwWin;
    }
}

TEST(NativeLirBackendTest, FmtToAndMutSliceOpsOnFixedByteArraysParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_fmt_to_arr_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::string stdDir = std::string(STRIA_SOURCE_DIR) + "/std";
    const auto srcPath = guard.path() / "fmt_to_arr.stria";
    const auto cBin = guard.path() / "fmt_to_arr_c11";
    const auto natBin = guard.path() / "fmt_to_arr_nat";
    const auto a64Bin = guard.path() / "fmt_to_arr_a64";

    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module fmt_to_arr
import std/io as io

@flat
struct Sgr {
    text: [u8; 16],
    len: usize,
}

fn make_sgr(layer: u8, color: u8) -> Sgr {
    var sgr = Sgr.{ ..zeroed }
    let len = fmt.to(inout sgr.text, "\x1b[{};5;{}m", layer, color) ?? 0usize
    sgr.len = len
    sgr
}

fn fmt_into_param(inout dst: [u8; 16], a: i32, b: u32) -> Option[usize] {
    fmt.to(inout dst, "{}:{}", a, b)
}

fn fmt_into_local(tag: u32) -> u64 {
    var buf: [u8; 16] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    let n = fmt.to(inout buf, "v={}", tag) ?? 0usize
    assert(n == 5usize)
    assert(Slice.sub(Slice.as_view(buf), 0usize, n) == "v=429")
    var h: u64 = 0u64
    for i in 0usize..n {
        h = (h *% 131u64) +% u64.from(buf[i])
    }
    h
}

fn fmt_overflow_checks() -> u32 {
    var tiny: [u8; 4] = [0xAAu8, 0xAAu8, 0xAAu8, 0xAAu8]
    let ovf = fmt.to(inout tiny, "12345")
    assert((ovf ?? 999usize) == 999usize)
    let exact = fmt.to(inout tiny, "abcd")
    assert((exact ?? 999usize) == 4usize)
    assert(Slice.as_view(tiny) == "abcd")
    var empty_backing: [u8; 4] = [0u8, 0u8, 0u8, 0u8]
    var empty_sl = Slice.sub(Slice.as_mut(inout empty_backing), 0usize, 0usize)
    assert((fmt.to(inout empty_sl, "") ?? 999usize) == 0usize)
    assert((fmt.to(inout empty_sl, "x") ?? 999usize) == 999usize)
    1u32
}

fn mut_slice_ops_on_struct_array_field() -> u64 {
    var sgr = Sgr.{ ..zeroed }
    Slice.fill(inout sgr.text, 0x2Du8)
    assert(sgr.text[0usize] == 0x2Du8)
    assert(sgr.text[15usize] == 0x2Du8)

    let copied = Slice.copy(inout sgr.text, "hello")
    assert(copied == 5usize)
    assert(Slice.sub(Slice.as_view(sgr.text), 0usize, 6usize) == "hello-")

    Slice.copy_at(inout sgr.text, 5usize, "world", 0usize, 5usize)
    assert(Slice.sub(Slice.as_view(sgr.text), 0usize, 10usize) == "helloworld")

    Slice.copy_within(inout sgr.text, 0usize, 5usize, 10usize)
    assert(Slice.sub(Slice.as_view(sgr.text), 10usize, 15usize) == "hello")

    let (left_m, right_m) = Slice.split_at_mut(inout sgr.text, 4usize)
    left_m[0usize] = 0x48u8
    right_m[0usize] = 0x4Fu8
    assert(sgr.text[0usize] == 0x48u8)
    assert(sgr.text[4usize] == 0x4Fu8)
    u64.from(sgr.text[0usize]) +% (u64.from(sgr.text[4usize]) *% 256u64) +% u64.from(sgr.text[14usize])
}

fn main() -> i32 needs Alloc {
    let fg = make_sgr(38u8, 196u8)
    let bg = make_sgr(48u8, 0u8)
    assert(fg.len == 11usize)
    assert(bg.len == 9usize)
    assert(Slice.sub(Slice.as_view(fg.text), 0usize, fg.len) == "\x1b[38;5;196m")
    assert(Slice.sub(Slice.as_view(bg.text), 0usize, bg.len) == "\x1b[48;5;0m")

    var pbuf: [u8; 16] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    let pn = fmt_into_param(inout pbuf, -7, 89u32) ?? 0usize
    assert(pn == 5usize)
    assert(Slice.sub(Slice.as_view(pbuf), 0usize, pn) == "-7:89")

    var items = Vec.[Sgr].new()
    Vec.push(inout items, Sgr.{ ..zeroed })
    Vec.push(inout items, Sgr.{ ..zeroed })
    let idx_n = fmt.to(inout items[1usize].text, "k={}", 77u32) ?? 0usize
    items[1usize].len = idx_n
    assert(idx_n == 4usize)
    assert(Slice.sub(Slice.as_view(items[1usize].text), 0usize, idx_n) == "k=77")

    let h_loc = fmt_into_local(429u32)
    let ovf_ok = fmt_overflow_checks()
    let sl_chk = mut_slice_ops_on_struct_array_field()
    let line = String.fmt("fmt_arr_ok {} {} {} {} {}", fg.len, bg.len, h_loc, ovf_ok, sl_chk)
    io.println(String.as_str(line))
    0
}
)stria"));

    const ProcResult bC =
        runCommandWithEnv({selfHost->native.string(), "build", "--backend=c", srcPath.string(), "-o", cBin.string()},
                          {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;

    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);
    EXPECT_NE(rNat.stdoutText.find("fmt_arr_ok 11 9 "), std::string::npos) << rNat.stdoutText;

    for (const char* fnName : {"make_sgr", "mut_slice_ops_on_struct_array_field"}) {
        const ProcResult qBoot = runCommandWithEnv({STRIA_BIN_PATH, "query", "ir", srcPath.string(), fnName, "--json"},
                                                   {{"STRIA_STD_DIR", stdDir}});
        const ProcResult qSelf =
            runCommandWithEnv({selfHost->native.string(), "query", "ir", srcPath.string(), fnName, "--json"},
                              {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
        ASSERT_EQ(qBoot.exitCode, 0) << fnName << ": " << qBoot.stderrText;
        ASSERT_EQ(qSelf.exitCode, 0) << fnName << ": " << qSelf.stderrText;
        EXPECT_NE(qBoot.stdoutText.find("\"LocalRef\""), std::string::npos) << fnName;
        EXPECT_NE(qSelf.stdoutText.find("\"LocalRef\""), std::string::npos) << fnName;
        EXPECT_EQ(qBoot.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << fnName;
        EXPECT_EQ(qSelf.stdoutText.find("\"OpaqueExpr\""), std::string::npos) << fnName;
        if (std::string_view(fnName) == "make_sgr") {
            EXPECT_EQ(qSelf.stdoutText, qBoot.stdoutText);
        }
    }

    const auto a64Obj = guard.path() / "fmt_to_arr_a64.o";
    const ProcResult bA64 =
        runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--target", "aarch64-linux-elf",
                           "--emit-obj", srcPath.string(), "-o", a64Obj.string()},
                          {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bA64.exitCode, 0) << bA64.stderrText;
    const ProcResult bA64Exe = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--target",
                                                  "aarch64-linux-elf", srcPath.string(), "-o", a64Bin.string()},
                                                 {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bA64Exe.exitCode, 0) << bA64Exe.stderrText;
    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const ProcResult dis = runCommand({"llvm-objdump", "-d", a64Obj.string()});
        ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
        EXPECT_EQ(dis.stdoutText.find("<unknown>"), std::string::npos);
        EXPECT_EQ(dis.stdoutText.find(".word"), std::string::npos);
    }
}

TEST(NativeLirBackendTest, LirSroaMemcpyRotateIdiomBitmaskBceAndDeadPhiParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_sroa_rotl_bce_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::string stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    const auto srcPath = guard.path() / "sroa_rotl_bce.stria";
    const auto cBin = guard.path() / "sroa_rotl_bce_c";
    const auto natBin = guard.path() / "sroa_rotl_bce_nat";
    const auto a64Obj = guard.path() / "sroa_rotl_bce_a64.o";

    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module sroa_rotl_bce

import std/io as io

@flat @zero_pad
struct Rng4 {
    s0: u64,
    s1: u64,
    s2: u64,
    s3: u64,
}

@flat
struct PaddedPair {
    tag: u8,
    val: u64,
}

fn rotl64(x: u64, k: u32) -> u64 {
    (x << k) | (x >> (64u32 - k))
}

fn xoshiro_step(inout r: Rng4) -> u64 {
    let out = rotl64(r.s0 +% r.s3, 23u32) +% r.s0
    let t = r.s1 << 17u64
    r.s2 = r.s2 ^ r.s0
    r.s3 = r.s3 ^ r.s1
    r.s1 = r.s1 ^ r.s2
    r.s0 = r.s0 ^ r.s3
    r.s2 = r.s2 ^ t
    r.s3 = rotl64(r.s3, 45u32)
    out
}

pub fn sroa_xoshiro_kernel(inout rng: Rng4, n: usize) -> u64 {
    var rstate = rng
    var acc: u64 = 0u64
    for _ in 0usize..n {
        acc = acc ^ xoshiro_step(inout rstate)
    }
    rng = rstate
    acc
}

pub fn padded_struct_copy_kernel(inout dst: PaddedPair, in src: PaddedPair, n: u64) -> u64 {
    var cur = src
    for i in 0u64..n {
        cur.tag = cur.tag +% 1u8
        cur.val = cur.val +% i
    }
    dst = cur
    u64.from(dst.tag) +% dst.val
}

pub fn rotl_u32_and_u64(x64: u64, x32: u32, dyn_k: u32) -> u64 {
    let a = (x64 << 23u64) | (x64 >> 41u64)
    let b = (x64 >> 19u64) | (x64 << 45u64)
    let c = (x32 << 7u32) | (x32 >> 25u32)
    let d = (x32 >> 11u32) +% (x32 << 21u32)
    let e = u64.rotl(x64, dyn_k)
    let f = u32.rotr(x32, dyn_k)
    a ^ b ^ u64.from(c ^ d ^ f) ^ e
}

pub fn signed_shift_not_rotate(x: i64, y: i32) -> i64 {
    let a = (x << 23i64) | (x >> 41i64)
    let b = (y << 7i32) | (y >> 25i32)
    a ^ i64.from(b)
}

pub fn bitmask_and_guard_bce_kernel(
    xs: view [u64],
    out: view mut [u8],
    width: usize,
    height: usize,
    flag: bool,
) -> u64 {
    let w8: [u32; 8] = [3u32, 7u32, 11u32, 13u32, 17u32, 19u32, 23u32, 29u32]
    let p6: [u32; 6] = [101u32, 103u32, 107u32, 109u32, 113u32, 127u32]
    var acc: u64 = 0u64
    let n = Slice.len(xs)
    for i in 0usize..n {
        let v = xs[i]
        var idx: usize = 0usize
        if (i & 1usize) == 0usize {
            idx = usize.from(v & 3u64)
        } else {
            idx = usize.from(v & 7u64)
        }
        let ep = usize.from(u16.trunc(v) & 1u16) << 1usize
        acc = acc +% u64.from(w8[usize.from(v & 7u64)] +% w8[idx] +% p6[ep] +% p6[ep +% 1usize])
    }

    var dst = out
    let out_len = Slice.len(dst)
    var pos: usize = 0usize
    for _ in 0usize..height {
        for _ in 0usize..width {
            if flag {
                if (out_len < 16usize) or (pos > (out_len - 16usize)) {
                    break
                }
                u8x16.store(inout dst, pos, u8x16.splat(0x5Au8))
                pos = pos +% 4usize
            }
            if (out_len < 3usize) or (pos > (out_len - 3usize)) {
                break
            }
            dst[pos] = 0xE2u8
            dst[pos +% 1usize] = 0x96u8
            dst[pos +% 2usize] = 0x80u8
            pos = pos +% 3usize
        }
    }
    acc +% u64.from(pos)
}

pub fn dead_phi_loop_kernel(xs: view [f32], ys: view [f32], n: usize) -> f32 {
    var acc_x: f32 = 0.0f32
    var acc_y: f32 = 0.0f32
    var dx: f32 = 0.0f32
    var dy: f32 = 0.0f32
    for i in 0usize..n {
        dx = xs[i] - 1.5f32
        dy = ys[i] - 2.5f32
        if dx > 10.0f32 {
            dx = dx - 20.0f32
        } else if dx < -10.0f32 {
            dx = dx + 20.0f32
        }
        if dy > 10.0f32 {
            dy = dy - 20.0f32
        } else if dy < -10.0f32 {
            dy = dy + 20.0f32
        }
        acc_x = acc_x + dx
        acc_y = acc_y + dy
    }
    acc_x + acc_y
}

struct Buf64 {
    data: [u8; 64],
}

pub fn main() -> i32 {
    var rng = Rng4.{
        s0: 0x1234_5678_9ABC_DEF0u64,
        s1: 0x0FED_CBA9_8765_4321u64,
        s2: 0xCAFE_BABE_DEAD_BEEFu64,
        s3: 0x0123_4567_89AB_CDEFu64,
    }
    let h_rng = sroa_xoshiro_kernel(inout rng, 64usize)
    let h_state = rng.s0 ^ rng.s1 ^ rng.s2 ^ rng.s3

    let psrc = PaddedPair.{ tag: 5u8, val: 100u64 }
    var pdst = PaddedPair.{ tag: 0u8, val: 0u64 }
    let h_pad = padded_struct_copy_kernel(inout pdst, psrc, 12u64)

    let h_rot = rotl_u32_and_u64(0x89AB_CDEF_0123_4567u64, 0xA5B6_C7D8u32, 9u32) ^
        rotl_u32_and_u64(0xF0E1_D2C3_B4A5_9687u64, 0x8000_0001u32, 0u32)

    let h_sgn = bitcast.[u64](signed_shift_not_rotate(-1i64, -5i32)) ^
        bitcast.[u64](signed_shift_not_rotate(-0x1234_5678_9ABCi64, -2147483647 - 1))

    let xs: [u64; 8] = [0u64, 1u64, 7u64, 8u64, 15u64, 16u64, 255u64, 0xFFFF_FFFF_FFFF_FFFFu64]
    var buf = Buf64.{ ..zeroed }
    let h_bce = bitmask_and_guard_bce_kernel(Slice.as_view(xs), Slice.as_mut(inout buf.data), 4usize, 2usize, true)

    let fxs: [f32; 4] = [1.0f32, 15.0f32, -12.0f32, 3.5f32]
    let fys: [f32; 4] = [-14.0f32, 2.0f32, 16.0f32, 4.5f32]
    let fsum = dead_phi_loop_kernel(Slice.as_view(fxs), Slice.as_view(fys), 4usize)

    io.println(h_rng)
    io.println(h_state)
    io.println(h_pad)
    io.println(h_rot)
    io.println(h_sgn)
    io.println(h_bce)
    io.println(u64.from(buf.data[0usize]) +% u64.from(buf.data[4usize]) +% u64.from(buf.data[5usize]) +% u64.from(buf.data[6usize]))
    io.println(bitcast.[u32](fsum))
    0
}
)stria"));

    const ProcResult bC =
        runCommandWithEnv({selfHost->native.string(), "build", "--backend=c", srcPath.string(), "-o", cBin.string()},
                          {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
    const ProcResult bNat = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "--symbols", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;

    const ProcResult rC = runCommand({cBin.string()});
    const ProcResult rNat = runCommand({natBin.string()});
    ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rC.stderrText.empty()) << rC.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, rC.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult dis = runCommand({"objdump", "-d", "-M", "intel", natBin.string()});
        ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
        auto extractFn = [&](std::string_view name) -> std::string_view {
            const std::string hdr = "<" + std::string(name) + ">:";
            const size_t pos = dis.stdoutText.find(hdr);
            if (pos == std::string::npos) {
                return {};
            }
            const size_t end = dis.stdoutText.find("\n\n", pos);
            return (end == std::string::npos) ? std::string_view(dis.stdoutText).substr(pos)
                                              : std::string_view(dis.stdoutText).substr(pos, end - pos);
        };

        const std::string_view sroaWin = extractFn("sroa_xoshiro_kernel");
        ASSERT_FALSE(sroaWin.empty());
        EXPECT_NE(sroaWin.find("\trol "), std::string_view::npos) << sroaWin;
        EXPECT_EQ(sroaWin.find("lea    rbx,[rbp-"), std::string_view::npos) << sroaWin;

        const std::string_view rotWin = extractFn("rotl_u32_and_u64");
        ASSERT_FALSE(rotWin.empty());
        EXPECT_NE(rotWin.find("\trol "), std::string_view::npos) << rotWin;
        EXPECT_NE(rotWin.find("\tror "), std::string_view::npos) << rotWin;

        const std::string_view sgnWin = extractFn("signed_shift_not_rotate");
        ASSERT_FALSE(sgnWin.empty());
        EXPECT_NE(sgnWin.find("\tsar "), std::string_view::npos) << sgnWin;
        EXPECT_EQ(sgnWin.find("\trol "), std::string_view::npos) << sgnWin;
        EXPECT_EQ(sgnWin.find("\tror "), std::string_view::npos) << sgnWin;

        const std::string_view bceWin = extractFn("bitmask_and_guard_bce_kernel");
        ASSERT_FALSE(bceWin.empty());
        EXPECT_EQ(bceWin.find(",0x8\n"), std::string_view::npos) << bceWin;
        EXPECT_EQ(bceWin.find(",0x6\n"), std::string_view::npos) << bceWin;
        EXPECT_EQ(bceWin.find("<_start+"), std::string_view::npos) << bceWin;
    }

    const ProcResult bA64 =
        runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--target", "aarch64-linux-elf",
                           "--emit-obj", srcPath.string(), "-o", a64Obj.string()},
                          {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bA64.exitCode, 0) << bA64.stderrText;
    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const ProcResult dis = runCommand({"llvm-objdump", "-d", a64Obj.string()});
        ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
        EXPECT_EQ(dis.stdoutText.find("<unknown>"), std::string::npos);
        EXPECT_EQ(dis.stdoutText.find(".word"), std::string::npos);
        EXPECT_NE(dis.stdoutText.find("\tror\t"), std::string::npos);
    }
}

TEST(NativeLirBackendTest, LirBitmaskAndGuardBceNegativeTrapsPreserved)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_bce_neg_trap_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::string stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    // Verify ((x & 3) << 1) still traps at index 6 on a length-6 array.
    const auto srcMask = guard.path() / "neg_mask_oob.stria";
    const auto binMask = guard.path() / "neg_mask_oob";
    ASSERT_TRUE(StriaTest::writeTextFile(srcMask, R"stria(module neg_mask_oob
pub fn pick(x: u64) -> u32 {
    let arr: [u32; 6] = [1u32, 2u32, 3u32, 4u32, 5u32, 6u32]
    let idx = usize.from(x & 3u64) << 1usize
    arr[idx]
}
pub fn main() -> i32 {
    i32.trunc(pick(3u64))
}
)stria"));
    const ProcResult bMask = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcMask.string(), "-o", binMask.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bMask.exitCode, 0) << bMask.stderrText;
    const ProcResult rMask = runCommand({binMask.string()});
    EXPECT_NE(rMask.exitCode, 0);

    // Verify guard pos <= len - 2 still traps when accessing pos + 2.
    const auto srcGuard = guard.path() / "neg_guard_oob.stria";
    const auto binGuard = guard.path() / "neg_guard_oob";
    ASSERT_TRUE(StriaTest::writeTextFile(srcGuard, R"stria(module neg_guard_oob
struct Buf10 {
    data: [u8; 10],
}
pub fn write_past_guard(out: view mut [u8], pos: usize) -> u8 {
    let n = Slice.len(out)
    if (n < 2usize) or (pos > (n - 2usize)) {
        return 0u8
    }
    out[pos +% 2usize] = 9u8
    out[pos +% 2usize]
}
pub fn main() -> i32 {
    var b = Buf10.{ ..zeroed }
    i32.from(write_past_guard(Slice.as_mut(inout b.data), 8usize))
}
)stria"));
    const ProcResult bGuard = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcGuard.string(), "-o", binGuard.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(bGuard.exitCode, 0) << bGuard.stderrText;
    const ProcResult rGuard = runCommand({binGuard.string()});
    EXPECT_NE(rGuard.exitCode, 0);
}

TEST(NativeLirBackendTest, LirSimdShiftsRotatesAndShuffleDisasmAndSse2Fallback)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_simd_shift_shuf");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto srcPath = guard.path() / "lir_shift_shuf.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, R"stria(module lir_shift_shuf
import std/io as io

fn probe_sse2_shift(v: u32x4, s: i32x4) -> u64 {
    let a = vec.shl(v, 7u32)
    let b = vec.shr(s, 5u32)
    let c = vec.rotl(a, 12u32)
    u64.from(c[0]) +% u64.from(u32.trunc(b[1]))
}

fn probe_avx2_shift_and_shuffle(w: vec[u32, 8], tbl: u8x16, idx: u8x16, tbl32: vec[u8, 32], idx32: vec[u8, 32], r: u32) -> u64 {
    let sh = vec.shl(w, 9u32)
    let rt = vec.rotr(vec.rotl(sh, r), r)
    let s16 = vec.shuffle(tbl, idx)
    let s32 = vec.shuffle(tbl32, idx32)
    u64.from(rt[3]) +% u64.from(s16[0]) +% u64.from(s16[15]) +% u64.from(s32[0]) +% u64.from(s32[31])
}

fn main(args: view [Str]) -> i32 {
    let r: u32 = 13u32 +% (if Slice.len(args) == 999999usize { 1u32 } else { 0u32 })
    let v = u32x4.new(0x1234_5678u32, 0x9ABC_DEF0u32, 0xCAFE_BABEu32, 0xDEAD_BEEFu32)
    let s = i32x4.new(-1024i32, -64i32, 1024i32, -1i32)
    let w = vec.[u32, 8].new(1u32, 2u32, 3u32, 0x8000_0001u32, 5u32, 6u32, 7u32, 8u32)
    let tbl = u8x16.new(10u8, 20u8, 30u8, 40u8, 50u8, 60u8, 70u8, 80u8,
                        90u8, 100u8, 110u8, 120u8, 130u8, 140u8, 150u8, 160u8)
    let idx = u8x16.new(15u8, 16u8, 17u8, 127u8, 128u8, 255u8, 2u8, 1u8,
                        0u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8, 0u8)
    var tbl32 = vec.[u8, 32].splat(0u8)
    for i in 0usize..32usize { tbl32 = vec.insert(tbl32, i, u8.trunc(i + 100usize)) }
    var idx32 = vec.[u8, 32].splat(32u8)
    idx32 = vec.insert(idx32, 0usize, 31u8)
    idx32 = vec.insert(idx32, 31usize, 0u8)
    let x1 = probe_sse2_shift(v, s)
    let x2 = probe_avx2_shift_and_shuffle(w, tbl, idx, tbl32, idx32, r)
    io.println(x1 +% x2)
    0
}
)stria"));

    const auto stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const auto natBin = guard.path() / "lir_shift_shuf";
    const ProcResult natBuild = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin.string()},
        {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;

    // Run default binary (uses AVX2 path on AVX2 hosts).
    const ProcResult avxRun = runCommand({natBin.string()});
    ASSERT_EQ(avxRun.exitCode, 0) << avxRun.stderrText;
    ASSERT_FALSE(avxRun.stdoutText.empty());

    // Patch the CPUID AVX2/FMA flag store in _start from 1 to 0 to execute the SSE2 fallback live.
    std::string elfBytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(natBin, elfBytes));
    const std::string kCpuidStore("\x41\xC6\x81\x80\x00\x00\x00\x01", 8U);
    const size_t patchPos = elfBytes.find(kCpuidStore);
    ASSERT_NE(patchPos, std::string::npos) << "expected CPUID AVX2/FMA flag store in _start";
    elfBytes[patchPos + 7U] = '\x00';
    const auto sse2Bin = guard.path() / "lir_shift_shuf_sse2";
    {
        std::ofstream outFile(sse2Bin, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(outFile.is_open());
        outFile.write(elfBytes.data(), static_cast<std::streamsize>(elfBytes.size()));
        ASSERT_TRUE(outFile.good());
    }
    std::filesystem::permissions(sse2Bin, std::filesystem::perms::owner_all);
    const ProcResult sse2Run = runCommand({sse2Bin.string()});
    ASSERT_EQ(sse2Run.exitCode, 0) << sse2Run.stderrText;
    EXPECT_EQ(sse2Run.stdoutText, avxRun.stdoutText);

    // Verify hardware shift and shuffle instructions appear in raw binary disassembly.
    const std::string dis = disassembleNativeBinary(natBin);
    if (!dis.empty()) {
        EXPECT_NE(dis.find("\tpslld "), std::string::npos);
        EXPECT_NE(dis.find("\tpsrad "), std::string::npos);
        EXPECT_NE(dis.find("\tvpslld "), std::string::npos);
        EXPECT_NE(dis.find("\tvpshufb "), std::string::npos);
    }
}

TEST(NativeLirBackendTest, LargeCfgMatch200And250StringChecksParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_large_cfg_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::string stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    std::string src = "module large_cfg_parity\n\n";
    src += "pub fn match_200_u32(idx: usize) -> u32 {\n";
    src += "    match idx {\n";
    for (int i = 0; i < 200; ++i) {
        src += "        " + std::to_string(i) + "usize => " + std::to_string(i * 7 + 3) + "u32,\n";
    }
    src += "        _ => 9999u32,\n";
    src += "    }\n}\n\n";

    src += "pub fn match_200_str(idx: usize) -> Str {\n";
    src += "    match idx {\n";
    for (int i = 0; i < 200; ++i) {
        src += "        " + std::to_string(i) + "usize => \"arm_" + std::to_string(i) + "\",\n";
    }
    src += "        _ => \"default\",\n";
    src += "    }\n}\n\n";

    src += "pub fn match_25_with_250_str_checks(cat: usize, key: Str) -> i32 {\n";
    src += "    match cat {\n";
    int k = 0;
    for (int arm = 0; arm < 25; ++arm) {
        src += "        " + std::to_string(arm) + "usize => {\n";
        for (int j = 0; j < 10; ++j) {
            src += "            if key == \"k_" + std::to_string(k) + "\" { return " + std::to_string(k + 1) + " }\n";
            ++k;
        }
        src += "            -1\n";
        src += "        }\n";
    }
    src += "        _ => -2,\n";
    src += "    }\n}\n\n";

    src += "pub fn elseif_250_str(key: Str) -> i32 {\n";
    for (int i = 0; i < 250; ++i) {
        src += (i == 0 ? "    if " : "    } else if ");
        src += "key == \"e_" + std::to_string(i) + "\" {\n";
        src += "        " + std::to_string(i + 10) + "\n";
    }
    src += "    } else {\n        -1\n    }\n}\n\n";

    src += R"stria(pub fn main() -> i32 {
    var ok = true
    if match_200_u32(0usize) != 3u32 { ok = false }
    if match_200_u32(100usize) != 703u32 { ok = false }
    if match_200_u32(199usize) != 1396u32 { ok = false }
    if match_200_u32(250usize) != 9999u32 { ok = false }
    if match_200_str(0usize) != "arm_0" { ok = false }
    if match_200_str(100usize) != "arm_100" { ok = false }
    if match_200_str(199usize) != "arm_199" { ok = false }
    if match_200_str(250usize) != "default" { ok = false }
    if match_25_with_250_str_checks(0usize, "k_0") != 1 { ok = false }
    if match_25_with_250_str_checks(12usize, "k_125") != 126 { ok = false }
    if match_25_with_250_str_checks(24usize, "k_249") != 250 { ok = false }
    if match_25_with_250_str_checks(24usize, "miss") != -1 { ok = false }
    if match_25_with_250_str_checks(30usize, "k_0") != -2 { ok = false }
    if elseif_250_str("e_0") != 10 { ok = false }
    if elseif_250_str("e_125") != 135 { ok = false }
    if elseif_250_str("e_249") != 259 { ok = false }
    if elseif_250_str("none") != -1 { ok = false }
    var sum: u32 = 0u32
    for i in 0usize..201usize {
        sum = sum +% match_200_u32(i)
    }
    if sum != 149899u32 { ok = false }
    io.println(sum)
    io.println(match_200_str(199usize))
    if ok { 0 } else { 1 }
}

test "large cfg native test runner" {
    assert(match_200_u32(0usize) == 3u32)
    assert(match_200_u32(199usize) == 1396u32)
    assert(match_200_u32(250usize) == 9999u32)
    assert(match_25_with_250_str_checks(24usize, "k_249") == 250)
    assert(elseif_250_str("e_249") == 259)
}
)stria";

    ASSERT_NO_FATAL_FAILURE(assertNativeAndCParity(selfHost->native, guard.path(), "large_cfg_parity", src));

    const auto srcPath = guard.path() / "large_cfg_parity.stria";
    const ProcResult testRes = runCommandWithEnv({selfHost->native.string(), "test", srcPath.string()},
                                                 {{"STRIA_STD_DIR", stdDir}, {"STRIA_NO_CACHE", "1"}});
    ASSERT_EQ(testRes.exitCode, 0) << testRes.stdoutText << testRes.stderrText;
}

TEST(NativeLirBackendTest, ConstEnumArrayIndexingConstantAndRuntimeParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_lir_const_enum_arr_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const std::string stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();

    std::string src = "module const_enum_arr\n\n";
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
    src += "const DOT_ICONS: [IconId; 4] = [.Icon0, .Icon92, .Icon183, .Icon1]\n";
    src += "const PICKED_ICON: IconId = ALL_ICONS[42usize]\n";
    src += "pub enum PlainTag { Zero, One, Two, Three }\n";
    src += "const PLAIN_TAGS: [PlainTag; 4] = [PlainTag.Three, PlainTag.One, PlainTag.Zero, PlainTag.Two]\n\n";
    src += "pub fn icon_num(id: IconId) -> i32 {\n";
    src += "    match id {\n";
    for (int i = 0; i < 184; ++i) {
        src += "        .Icon" + std::to_string(i) + " => " + std::to_string(i) + ",\n";
    }
    src += "    }\n}\n\n";
    src += R"stria(pub fn get_icon(idx: usize) -> IconId {
    ALL_ICONS[idx]
}

pub fn get_plain(idx: usize) -> i32 {
    match PLAIN_TAGS[idx] {
        .Zero => 0,
        .One => 10,
        .Two => 20,
        .Three => 30,
    }
}

pub fn main() -> i32 {
    var ok = true
    if icon_num(ALL_ICONS[0usize]) != 0 { ok = false }
    if icon_num(ALL_ICONS[92usize]) != 92 { ok = false }
    if icon_num(ALL_ICONS[183usize]) != 183 { ok = false }
    if icon_num(PICKED_ICON) != 42 { ok = false }
    if icon_num(DOT_ICONS[0usize]) != 0 { ok = false }
    if icon_num(DOT_ICONS[1usize]) != 92 { ok = false }
    if icon_num(DOT_ICONS[2usize]) != 183 { ok = false }
    if icon_num(DOT_ICONS[3usize]) != 1 { ok = false }
    var sum: i32 = 0
    for i in 0usize..184usize {
        let got = icon_num(get_icon(i))
        if got != i32.trunc(i) { ok = false }
        sum = sum + got
    }
    if sum != 16836 { ok = false }
    if get_plain(0usize) != 30 { ok = false }
    if get_plain(1usize) != 10 { ok = false }
    if get_plain(2usize) != 0 { ok = false }
    if get_plain(3usize) != 20 { ok = false }
    io.println(sum)
    io.println(icon_num(PICKED_ICON))
    if ok { 0 } else { 1 }
}
)stria";

    ASSERT_NO_FATAL_FAILURE(assertNativeAndCParity(selfHost->native, guard.path(), "const_enum_arr", src));

    // Verify x86-64 container object emission (cx.stria) succeeds on const enum arrays.
    const auto objSrcPath = guard.path() / "const_enum_arr_obj.stria";
    const auto objPath = guard.path() / "const_enum_arr.o";
    std::string objSrc = "module const_enum_arr_obj\n\n@flat\npub enum IconId {\n";
    for (int i = 0; i < 184; ++i) {
        objSrc += "    Icon" + std::to_string(i) + ",\n";
    }
    objSrc += "}\nconst ALL_ICONS: [IconId; 184] = [\n";
    for (int i = 0; i < 184; ++i) {
        objSrc += "    IconId.Icon" + std::to_string(i) + ",\n";
    }
    objSrc += "]\nconst PICKED: IconId = ALL_ICONS[42usize]\n";
    objSrc += "pub fn get_icon(idx: usize) -> IconId { ALL_ICONS[idx] }\n";
    objSrc += "pub fn main() -> i32 { if get_icon(42usize) == PICKED { 0 } else { 1 } }\n";
    ASSERT_TRUE(StriaTest::writeTextFile(objSrcPath, objSrc));
    const ProcResult objRes = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--emit-obj",
                                                 objSrcPath.string(), "-o", objPath.string()},
                                                {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(objRes.exitCode, 0) << objRes.stderrText;

    // Verify imported module-qualified const enum arrays also match between C11 and native.
    const auto modDir = guard.path() / "mod_proj";
    std::filesystem::create_directories(modDir);
    ASSERT_TRUE(
        StriaTest::writeTextFile(modDir / "stria.toml", "[package]\nname = \"mod_proj\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(modDir / "icons.stria", R"stria(module icons
@flat
pub enum IconId {
    Alpha,
    Beta,
    Gamma,
    Delta,
}
)stria"));
    ASSERT_TRUE(StriaTest::writeTextFile(modDir / "main.stria", R"stria(module main
import icons

const IMP_ICONS: [icons.IconId; 4] = [
    icons.IconId.Delta,
    icons.IconId.Alpha,
    icons.IconId.Gamma,
    icons.IconId.Beta,
]

fn code(id: icons.IconId) -> i32 {
    match id {
        .Alpha => 1,
        .Beta => 2,
        .Gamma => 3,
        .Delta => 4,
    }
}

pub fn pick(i: usize) -> i32 {
    code(IMP_ICONS[i])
}

pub fn main() -> i32 {
    var acc = 0
    for i in 0usize..4usize {
        acc = acc * 10 + pick(i)
    }
    if (acc == 4132) and (code(IMP_ICONS[2usize]) == 3) { 0 } else { 1 }
}
)stria"));
    const auto modBinNat = guard.path() / "mod_proj_nat";
    const auto modBinC = guard.path() / "mod_proj_c";
    const ProcResult buildModNat = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                      (modDir / "main.stria").string(), "-o", modBinNat.string()},
                                                     {{"STRIA_STD_DIR", stdDir}, {"PATH", std::string("")}});
    ASSERT_EQ(buildModNat.exitCode, 0) << buildModNat.stderrText;
    const ProcResult buildModC = runCommandWithEnv({selfHost->native.string(), "build", "--no-cache", "--backend", "c",
                                                    (modDir / "main.stria").string(), "-o", modBinC.string()},
                                                   {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(buildModC.exitCode, 0) << buildModC.stderrText;
    const ProcResult runModNat = runCommand({modBinNat.string()});
    const ProcResult runModC = runCommand({modBinC.string()});
    EXPECT_EQ(runModNat.exitCode, 0);
    EXPECT_EQ(runModC.exitCode, 0);
    EXPECT_EQ(runModNat.exitCode, runModC.exitCode);
}

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace NativeLirBackendDetail
