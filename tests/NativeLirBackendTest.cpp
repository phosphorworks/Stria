// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#if defined(__linux__) && defined(__x86_64__)
#include "SelfHostTestHelpers.h"

#include <cstdint>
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

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace NativeLirBackendDetail
