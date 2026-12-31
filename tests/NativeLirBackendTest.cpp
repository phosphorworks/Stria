// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#if defined(__linux__) && defined(__x86_64__)
#include "SelfHostTestHelpers.h"

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>
#endif

namespace NativeLirBackendDetail {

#if defined(__linux__) && defined(__x86_64__)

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
    const ProcResult disRes = runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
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

    if (requireCallInMainWindow && StriaTest::hasExecutableInPath("objdump")) {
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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

    if (StriaTest::hasExecutableInPath("objdump")) {
        const auto binPath = guard.path() / "lir_bfly_native";
        const ProcResult disRes = runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                                              "--adjust-vma=0x400000", binPath.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;

        const std::string_view fnDis = extractWindowBetweenSentinels(disRes.stdoutText, "0x51515151", "0x52525252");
        ASSERT_FALSE(fnDis.empty()) << "missing butterfly_kernel sentinel window in binary disassembly";

        // Verify SIB displacement folding ([base + idx*4 + 0x4]) for u+1 / v+1 accesses.
        const bool hasSibDisp4 = (fnDis.find("*4+0x4]") != std::string_view::npos);
        EXPECT_TRUE(hasSibDisp4) << "expected SIB *4+0x4 displacement folding in butterfly_kernel:\n" << fnDis;

        // A naive butterfly emits 17 jae branches across loop headers, slice accesses, and local_lut writes.
        // Dominating BCE removes the duplicate buf and local_lut write bounds checks.
        const uint32_t jaeCount = countSubstringLines(fnDis, "\tjae ");
        EXPECT_LE(jaeCount, 11U) << "expected dominating BCE to eliminate redundant bounds checks:\n" << fnDis;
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
    var out = a
    for _k in 0u32..1u32 {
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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

// AST-emitted function (uses String/defer) called by a LIR-eligible function.
fn ast_emitted_helper(v: i64) -> i64 needs Alloc {
    var acc: i64 = v
    defer {
        acc = acc +% 1i64
    }
    let s = String.fmt("v={}", v)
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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
fn add_ovf(a: i32, b: i32) -> i32 {
    var out: i32 = 0
    for _k in 0u32..1u32 {
        out = a + b
    }
    out
}
fn main() -> i32 {
    var k: u32 = 0x6161_6161u32
    defer { k = 0u32 }
    let _ = add_ovf(2147483647, 1)
    k = 0x6262_6262u32
    0
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_sub_ovf",
                     R"(module trap_sub_ovf
fn sub_ovf(a: i32, b: i32) -> i32 {
    var out: i32 = 0
    for _k in 0u32..1u32 {
        out = a - b
    }
    out
}
fn main() -> i32 {
    var k: u32 = 0x6161_6161u32
    defer { k = 0u32 }
    let _ = sub_ovf(-2147483648, 1)
    k = 0x6262_6262u32
    0
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_mul_ovf",
                     R"(module trap_mul_ovf
fn mul_ovf(a: i64, b: i64) -> i64 {
    var out: i64 = 0i64
    for _k in 0u32..1u32 {
        out = a * b
    }
    out
}
fn main() -> i32 {
    var k: u32 = 0x6161_6161u32
    defer { k = 0u32 }
    let _ = mul_ovf(4000000000000i64, 4000000000000i64)
    k = 0x6262_6262u32
    0
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_uadd_ovf",
                     R"(module trap_uadd_ovf
fn uadd_ovf(a: u32, b: u32) -> u32 {
    var out: u32 = 0u32
    for _k in 0u32..1u32 {
        out = a + b
    }
    out
}
fn main() -> i32 {
    var k: u32 = 0x6161_6161u32
    defer { k = 0u32 }
    let _ = uadd_ovf(4294967295u32, 1u32)
    k = 0x6262_6262u32
    0
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_div_min",
                     R"(module trap_div_min
fn div_min(a: i64, b: i64) -> i64 {
    var out: i64 = 0i64
    for _k in 0u32..1u32 {
        out = a / b
    }
    out
}
fn main() -> i32 {
    var k: u32 = 0x6161_6161u32
    defer { k = 0u32 }
    let _ = div_min(-9223372036854775808i64, -1i64)
    k = 0x6262_6262u32
    0
}
)",
                     "overflow", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_div_zero",
                     R"(module trap_div_zero
fn div_zero(a: i64, b: i64) -> i64 {
    var out: i64 = 0i64
    for _k in 0u32..1u32 {
        out = a / b
    }
    out
}
fn main() -> i32 {
    var k: u32 = 0x6161_6161u32
    defer { k = 0u32 }
    let _ = div_zero(42i64, 0i64)
    k = 0x6262_6262u32
    0
}
)",
                     "division by zero", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_rem_zero",
                     R"(module trap_rem_zero
fn rem_zero(a: u32, b: u32) -> u32 {
    var out: u32 = 0u32
    for _k in 0u32..1u32 {
        out = a % b
    }
    out
}
fn main() -> i32 {
    var k: u32 = 0x6161_6161u32
    defer { k = 0u32 }
    let _ = rem_zero(42u32, 0u32)
    k = 0x6262_6262u32
    0
}
)",
                     "division by zero", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_oob_read",
                     R"(module trap_oob_read
fn read_at(s: view [i32], idx: usize) -> i32 {
    var out: i32 = 0
    for _k in 0u32..1u32 {
        out = s[idx]
    }
    out
}
fn main() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 10)
    Vec.push(inout v, 20)
    var k: u32 = 0x6161_6161u32
    defer { k = 0u32 }
    let _ = read_at(Vec.as_slice(v), 2usize)
    k = 0x6262_6262u32
    0
}
)",
                     "bounds", true);

    assertNativeTrap(selfHost->native, guard.path(), "trap_oob_write",
                     R"(module trap_oob_write
fn write_at(inout s: view mut [i32], idx: usize, val: i32) {
    for _k in 0u32..1u32 {
        s[idx] = val
    }
}
fn main() -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, 10)
    var sl = Vec.as_mut_slice(inout v)
    var k: u32 = 0x6161_6161u32
    defer { k = 0u32 }
    write_at(inout sl, 1usize, 99)
    k = 0x6262_6262u32
    0
}
)",
                     "bounds", true);

    // Non-dominating BCE fact inside a conditional branch must not strip overflow traps on earlier adds.
    assertNativeTrap(selfHost->native, guard.path(), "trap_bce_nondom_ovf",
                     R"(module trap_bce_nondom_ovf
fn check_nondom(arr: view [i32], i: usize, cond: bool) -> i32 {
    var out: i32 = 0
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
    var m: u32 = 0x6161_6161u32
    defer { m = 0u32 }
    let _ = check_nondom(Vec.as_slice(v), 0xFFFF_FFFF_FFFF_FFFFusize, false)
    m = 0x6262_6262u32
    0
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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

// AST-emitted RET_ABI_GP2 callee (local Vec drop stays on emit_native).
fn ast_make_pair(a: u64, b: u64) -> Pair16 needs Alloc {
    var tmp = Vec.[u64].with_capacity(2usize)
    Vec.push(inout tmp, 11u64)
    Pair16.{ lo: a +% tmp[0usize], hi: b +% 1u64 }
}

// AST-emitted RET_ABI_XMM2 callee (local Vec drop stays on emit_native).
fn ast_make_vec2(x: f64, y: f64) -> Vec2F64 needs Alloc {
    var tmp = Vec.[u64].with_capacity(2usize)
    Vec.push(inout tmp, 2u64)
    Vec2F64.{ x: x + f64.from(tmp[0usize]), y: y - 0.5 }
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

// AST-emitted fallible RET_ABI_RES_GP callee (uses local Vec drop to stay on emit_native).
fn ast_checked_gp(x: i64) -> u64 needs Alloc fails ErrCode {
    var tmp = Vec.[u64].with_capacity(4usize)
    Vec.push(inout tmp, 7u64)
    if x < 0i64 { fail ErrCode.Neg }
    u64.trunc(x) +% tmp[0usize]
}

// AST-emitted fallible RET_ABI_RES_XMM callee.
fn ast_checked_xmm(a: f64, b: f64) -> f64 needs Alloc fails ErrCode {
    var tmp = Vec.[u64].with_capacity(2usize)
    Vec.push(inout tmp, 1u64)
    if b == 0.0 { fail ErrCode.Zero }
    (a / b) + f64.from(tmp[0usize])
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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

    if (StriaTest::hasExecutableInPath("objdump")) {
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

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace NativeLirBackendDetail
