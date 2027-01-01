// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace StdEventMathDetail {

using StriaSelfHost::buildStandaloneProgram;
using StriaTest::ProcResult;
using StriaTest::runCommand;

constexpr std::string_view kCombinedUserProgram = R"stria(
module main

import std/event/bus as bus
import std/math/scalar as scalar
import std/math/vec as vec
import std/math/quat as quat
import std/math/mat as mat
import std/math/mat_view as mat_view
import std/math/dyn_mat as dyn_mat
import std/ffi/cnode as cnode

@flat
struct TransformEvent {
    angle: f32,
    tx: f32,
    ty: f32,
}

@flat
struct HookNode {
    listener_tag: u64,
}

fn main() -> i32 needs Alloc {
    var eb = bus.EventBus.[TransformEvent].new()
    let s1 = bus.EventBus.subscribe(inout eb, 10u64)
    let s2 = bus.EventBus.subscribe(inout eb, 20u64)

    var pool = cnode.CNodePool.[HookNode].new()
    var head = cnode.CListHead.new(1u32)
    let g1 = cnode.CNodePool.register_listener(inout pool, inout head, HookNode.{ listener_tag: 100u64 })
    defer { let _ = cnode.ListenerGuard.release(move g1, inout pool, inout head) }

    // Grow the pinned pool across multiple chunks while g1 stays registered.
    var extra = Vec.[cnode.NodeId].with_capacity(24usize)
    for i in 0u64..24u64 {
        let id = cnode.CNodePool.insert_linked(inout pool, inout head, HookNode.{ listener_tag: 200u64 + i })
        Vec.push(inout extra, id)
    }

    bus.EventBus.post(inout eb, TransformEvent.{ angle: f32.trunc(scalar.FRAC_PI_2), tx: 3.0f32, ty: 4.0f32 })
    bus.EventBus.post(inout eb, TransformEvent.{ angle: 0.0f32, tx: 1.0f32, ty: -2.0f32 })

    var accum_x: f32 = 0.0f32
    let flushed = bus.EventBus.flush(inout eb, |inout b, id, _tag, in e| {
        let m = mat.Mat4.mul(
            mat.Mat4.[f32].translate(vec.Vec3.[f32].new(e.tx, e.ty, 0.0f32)),
            mat.Mat4.[f32].rotate_z(e.angle),
        )
        let pt = mat.Mat4.mul_vec(m, vec.Vec4.[f32].new(1.0f32, 0.0f32, 0.0f32, 1.0f32))
        accum_x = accum_x + pt.x
        if id == s1 {
            let _ = bus.EventBus.unsubscribe(inout b, s2)
        }
    })
    assert(flushed == 2usize)
    assert(bus.EventBus.len(eb) == 1usize)
    assert(scalar.approx_eq.[f32](accum_x, 5.0f32, 1.0e-4f32))

    let qz = quat.Quat.[f32].from_axis_angle(vec.Vec3.[f32].new(0.0f32, 0.0f32, 1.0f32), f32.trunc(scalar.FRAC_PI_2))
    let qrot = quat.Quat.rotate(qz, vec.Vec3.[f32].new(1.0f32, 0.0f32, 0.0f32))
    assert(scalar.approx_eq.[f32](qrot.y, 1.0f32, 1.0e-5f32))

    var dm = dyn_mat.DynMat.[f64].identity(3usize)
    dyn_mat.DynMat.set(inout dm, 0usize, 2usize, 7.0)
    let dm_view = dyn_mat.DynMat.as_view(in dm)
    let dm_sub = mat_view.MatView.submatrix(dm_view, 0usize, 1usize, 2usize, 2usize)
    assert(scalar.approx_eq.[f64](mat_view.MatView.get(dm_sub, 0usize, 1usize), 7.0, 1.0e-12))

    let visited = cnode.CNodePool.list_for_each(inout pool, inout head, |inout _p, inout _h, _id, _node| {})
    assert(visited == 25usize)

    let en = Vec.len(extra)
    for i in 0usize..en {
        assert(cnode.CNodePool.unlink_and_remove(inout pool, inout head, extra[i]))
    }
    assert(cnode.CListHead.len(head) == 1usize)

    io.println("ok")
    0
}
)stria";

struct NegativeCheckCase
{
    const char* name;
    std::string_view src;
    const char* expectedCode;
    bool checkInGen2;
};

constexpr NegativeCheckCase kNegativeCases[] = {
    {
        "move_out_of_in_mat_view_mut",
        R"stria(
module bad_in_move
import std/math/mat_view as mv

fn bad(in v: mv.MatViewMut[f64]) {
    var w = v
    let _ = mv.MatViewMut.get(in w, 0usize, 0usize)
}

fn main() {}
)stria",
        "E_SEMA_MOVE_FROM_IN",
        true,
    },
    {
        "move_into_in_mat_view",
        R"stria(
module bad_move_into_in
import std/math/dyn_mat as dyn_mat
import std/math/mat_view as mv

fn bad() needs Alloc {
    let dm = dyn_mat.DynMat.[f64].identity(2usize)
    let v = dyn_mat.DynMat.as_view(in dm)
    let _ = mv.MatView.get(move v, 0usize, 0usize)
}

fn main() {}
)stria",
        "E_SEMA_MOVE_INTO_IN",
        true,
    },
    {
        "mut_view_struct_read_owner_conflict",
        R"stria(
module bad_mut_view_alias
import std/math/dyn_mat as dyn_mat
import std/math/mat_view as mv

fn bad() needs Alloc {
    var dm = dyn_mat.DynMat.[f64].identity(2usize)
    var m = dyn_mat.DynMat.as_view_mut(inout dm)
    let _ = dyn_mat.DynMat.get(in dm, 0usize, 0usize)
    mv.MatViewMut.set(inout m, 0usize, 0usize, 1.0)
}

fn main() {}
)stria",
        "E_SEMA_ALIAS_CONFLICT",
        false,
    },
    {
        "multihop_mut_view_same_call_alias",
        R"stria(
module bad_multihop_alias
import std/math/dyn_mat as dyn_mat
import std/math/mat_view as mv

fn touch_both(inout v: mv.MatViewMut[f64], in dm: dyn_mat.DynMat[f64]) {
    mv.MatViewMut.set(inout v, 0usize, 0usize, dyn_mat.DynMat.get(in dm, 0usize, 0usize))
}

fn bad() needs Alloc {
    var dm = dyn_mat.DynMat.[f64].identity(4usize)
    var m = dyn_mat.DynMat.as_view_mut(inout dm)
    var msub = mv.MatViewMut.submatrix(move m, 0usize, 0usize, 2usize, 2usize)
    var msub_t = mv.MatViewMut.transpose(move msub)
    touch_both(inout msub_t, in dm)
}

fn main() {}
)stria",
        "E_SEMA_ALIAS_CONFLICT",
        true,
    },
    {
        "private_linear_unpack_outside_module",
        R"stria(
module bad_private_unpack
import std/ffi/cnode as cnode

fn bad(move g: cnode.ListenerGuard) {
    let _ = cnode.ListenerGuard.unpack(move g)
}

fn main() {}
)stria",
        "E_SEMA_PRIVATE_UNPACK",
        true,
    },
};

constexpr const char* kStdSubmodules[] = {
    "event/signal.stria", "event/bus.stria",     "math.stria",         "math/int.stria",  "math/scalar.stria",
    "math/trig.stria",    "math/exp.stria",      "math/vec.stria",     "math/quat.stria", "math/geom.stria",
    "math/mat.stria",     "math/mat_view.stria", "math/dyn_mat.stria", "ffi/cnode.stria",
};

TEST(StdEventMathTest, InlineTestsPassForEventMathAndCNode)
{
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto& stdDir = selfHost->stdDir;
#else
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
#endif
    for (const char* mod : kStdSubmodules) {
        SCOPED_TRACE(mod);
        std::string stem(mod);
        if (stem.size() > 6 && stem.compare(stem.size() - 6, 6, ".stria") == 0) {
            stem.resize(stem.size() - 6);
        }
        const std::string modFilter = "std/" + stem + "::";
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
        const ProcResult res = StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / mod, modFilter);
#else
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
#endif
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        if (res.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
}

TEST(StdEventMathTest, EndToEndUserProgramImportsEventMathAndCNode)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_event_math_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedUserProgram));

    const auto cPath = guard.path() / "combined.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto binPath = guard.path() / ("combined_cc_" + std::to_string(i));
        std::string buildErr;
        const bool built = buildStandaloneProgram(cPath, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "ok\n") << compilers[i];
    }
}

TEST(StdEventMathTest, RejectsInvalidBorrowMovesAndMutViewAliasing)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_event_math_neg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const auto& tc : kNegativeCases) {
        SCOPED_TRACE(tc.name);
        const auto srcPath = guard.path() / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, tc.src));
        const ProcResult res = runCommand({STRIA_BIN_PATH, "check", "--json", srcPath.string()});
        EXPECT_NE(res.exitCode, 0) << "expected failure for " << tc.name << ", stdout:\n" << res.stdoutText;
        EXPECT_NE(res.stdoutText.find(tc.expectedCode), std::string::npos)
            << "expected " << tc.expectedCode << ", got stdout:\n"
            << res.stdoutText << "\nstderr:\n"
            << res.stderrText;
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdEventMathTest, SelfHostNativeChecksAndEmitsEventMathAndCNode)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_event_math_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& selfHostBin = selfHost->native;
    const std::filesystem::path& stdDir = selfHost->stdDir;
    std::string buildErr;

    for (const char* mod : kStdSubmodules) {
        SCOPED_TRACE(mod);
        const ProcResult checkRes = runCommand({selfHostBin.string(), "check", "--json", (stdDir / mod).string()});
        EXPECT_EQ(checkRes.exitCode, 0) << "stdout:\n" << checkRes.stdoutText << "\nstderr:\n" << checkRes.stderrText;
        if (checkRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(checkRes.stderrText.empty()) << checkRes.stderrText;
        EXPECT_NE(checkRes.stdoutText.find("\"ok\":true"), std::string::npos) << checkRes.stdoutText;
        EXPECT_NE(checkRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << checkRes.stdoutText;
    }

    // Check, emit C11, compile, and run the combined program through self-hosted stria.
    const auto mainPath = guard.path() / "combined.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedUserProgram));
    const ProcResult combCheck = runCommand({selfHostBin.string(), "check", "--json", mainPath.string()});
    EXPECT_EQ(combCheck.exitCode, 0) << "stdout:\n" << combCheck.stdoutText << "\nstderr:\n" << combCheck.stderrText;
    EXPECT_TRUE(combCheck.stderrText.empty()) << combCheck.stderrText;
    EXPECT_NE(combCheck.stdoutText.find("\"ok\":true"), std::string::npos) << combCheck.stdoutText;
    EXPECT_NE(combCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << combCheck.stdoutText;

    const auto selfHostC = guard.path() / "combined_selfhost.c";
    const ProcResult selfHostEmit =
        runCommand({selfHostBin.string(), "emit-c", mainPath.string(), "-o", selfHostC.string()});
    EXPECT_EQ(selfHostEmit.exitCode, 0) << selfHostEmit.stderrText;
    EXPECT_TRUE(selfHostEmit.stderrText.empty()) << selfHostEmit.stderrText;
    if (selfHostEmit.exitCode == 0) {
        for (size_t i = 0; i < compilers.size(); ++i) {
            SCOPED_TRACE(compilers[i]);
            const auto binPath = guard.path() / ("combined_selfhost_cc_" + std::to_string(i));
            const bool built = buildStandaloneProgram(selfHostC, compilers[i], binPath, buildErr);
            EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
            if (!built) {
                continue;
            }
            const ProcResult execRes = runCommand({binPath.string()});
            EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
            EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
            EXPECT_EQ(execRes.stdoutText, "ok\n") << compilers[i];
        }
    }

    // Verify self-hosted stria rejects negative borrow, private unpack, and multi-hop alias cases.
    for (const auto& tc : kNegativeCases) {
        if (!tc.checkInGen2) {
            continue;
        }
        SCOPED_TRACE(tc.name);
        const auto negPath = guard.path() / (std::string("selfhost_") + tc.name + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(negPath, tc.src));
        const ProcResult negRes = runCommand({selfHostBin.string(), "check", "--json", negPath.string()});
        EXPECT_NE(negRes.exitCode, 0) << "selfhost should fail for " << tc.name << ", stdout:\n" << negRes.stdoutText;
        EXPECT_NE(negRes.stdoutText.find(tc.expectedCode), std::string::npos)
            << "selfhost expected " << tc.expectedCode << ", got stdout:\n"
            << negRes.stdoutText << "\nstderr:\n"
            << negRes.stderrText;
    }

    // Verify native x86-64 ELF64 codegen for 0-, 1-, and 2-field linear struct unpack.
    constexpr std::string_view kNativeUnpackSrc = R"stria(
module native_unpack

linear struct EmptyTok {}
linear struct OneTok { v: i64 }
linear struct PairTok { a: i64, b: i64 }

fn main() -> i32 {
    let e = EmptyTok.{}
    let _ = EmptyTok.unpack(move e)
    let o = OneTok.{ v: 19i64 }
    let ov = OneTok.unpack(move o)
    let p = PairTok.{ a: 10i64, b: 13i64 }
    let (pa, pb) = PairTok.unpack(move p)
    io.println(ov + pa + pb)
    0
}
)stria";
    const auto nativeSrc = guard.path() / "native_unpack.stria";
    const auto nativeExe = guard.path() / "native_unpack_bin";
    ASSERT_TRUE(StriaTest::writeTextFile(nativeSrc, kNativeUnpackSrc));
    const ProcResult natBuild =
        runCommand({selfHostBin.string(), "build-native", nativeSrc.string(), "-o", nativeExe.string()});
    EXPECT_EQ(natBuild.exitCode, 0) << "stderr:\n" << natBuild.stderrText << "\nstdout:\n" << natBuild.stdoutText;
    if (natBuild.exitCode == 0) {
        const ProcResult natRun = runCommand({nativeExe.string()});
        EXPECT_EQ(natRun.exitCode, 0) << natRun.stderrText;
        EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
        EXPECT_EQ(natRun.stdoutText, "42\n");
    }
}
#endif

struct UnaryF64Case
{
    const char* fn;
    double x;
    double expected;
    uint64_t maxUlp;
    bool checkZeroSign = true;
};

struct BinaryF64Case
{
    const char* fn;
    double x;
    double y;
    double expected;
    uint64_t maxUlp;
    bool checkZeroSign = true;
};

struct UnaryF32Case
{
    const char* fn;
    float x;
    float expected;
    uint32_t maxUlp;
    bool checkZeroSign = true;
};

struct BinaryF32Case
{
    const char* fn;
    float x;
    float y;
    float expected;
    uint32_t maxUlp;
    bool checkZeroSign = true;
};

struct FloatIntF64Case
{
    const char* fn;
    double x;
    int32_t n;
    double expected;
    uint64_t maxUlp;
    bool checkZeroSign = true;
};

struct FloatIntF32Case
{
    const char* fn;
    float x;
    int32_t n;
    float expected;
    uint32_t maxUlp;
    bool checkZeroSign = true;
};

struct FrexpF64Case
{
    double x;
    double expectedM;
    int32_t expectedE;
};

struct FrexpF32Case
{
    float x;
    float expectedM;
    int32_t expectedE;
};

double refRemEuclidF64(double x, double y)
{
    const double r = std::fmod(x, y);
    if (std::isnan(r)) {
        return r;
    }
    if (r == 0.0) {
        return 0.0;
    }
    if (r < 0.0) {
        const double ay = std::fabs(y);
        const double res = r + ay;
        if (res >= ay && std::isfinite(ay)) {
            return 0.0;
        }
        return res;
    }
    return r;
}

float refRemEuclidF32(float x, float y)
{
    const float r = std::fmod(x, y);
    if (std::isnan(r)) {
        return r;
    }
    if (r == 0.0f) {
        return 0.0f;
    }
    if (r < 0.0f) {
        const float ay = std::fabs(y);
        const float res = r + ay;
        if (res >= ay && std::isfinite(ay)) {
            return 0.0f;
        }
        return res;
    }
    return r;
}

uint64_t orderedF64Bits(double v)
{
    const uint64_t u = std::bit_cast<uint64_t>(v);
    return ((u >> 63U) != 0U) ? (~u) : (u | (uint64_t{1} << 63U));
}

uint64_t ulpDiffF64(double a, double b)
{
    const uint64_t oa = orderedF64Bits(a);
    const uint64_t ob = orderedF64Bits(b);
    return (oa >= ob) ? (oa - ob) : (ob - oa);
}

uint32_t orderedF32Bits(float v)
{
    const uint32_t u = std::bit_cast<uint32_t>(v);
    return ((u >> 31U) != 0U) ? (~u) : (u | (uint32_t{1} << 31U));
}

uint32_t ulpDiffF32(float a, float b)
{
    const uint32_t oa = orderedF32Bits(a);
    const uint32_t ob = orderedF32Bits(b);
    return (oa >= ob) ? (oa - ob) : (ob - oa);
}

std::string hexU64(uint64_t v)
{
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << std::setfill('0') << std::setw(16) << v << "u64";
    return oss.str();
}

std::string hexU32(uint32_t v)
{
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << std::setfill('0') << std::setw(8) << v << "u32";
    return oss.str();
}

std::vector<uint64_t> parseBitLines(const std::string& text)
{
    std::vector<uint64_t> out;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) {
            continue;
        }
        out.push_back(std::stoull(line));
    }
    return out;
}

void verifyF64Result(const char* label, double expected, uint64_t actualBits, uint64_t maxUlp, bool checkZeroSign)
{
    const double actual = std::bit_cast<double>(actualBits);
    const uint64_t expBits = std::bit_cast<uint64_t>(expected);
    if (std::isnan(expected)) {
        EXPECT_TRUE(std::isnan(actual)) << label << ": expected NaN, got " << hexU64(actualBits);
        return;
    }
    if (std::isinf(expected)) {
        EXPECT_EQ(actualBits, expBits) << label << ": expected " << hexU64(expBits) << ", got " << hexU64(actualBits);
        return;
    }
    if (expected == 0.0) {
        EXPECT_EQ(actual, 0.0) << label << ": expected 0, got " << actual << " (" << hexU64(actualBits) << ")";
        if (checkZeroSign) {
            EXPECT_EQ(actualBits >> 63U, expBits >> 63U)
                << label << ": zero sign mismatch, expected " << hexU64(expBits) << ", got " << hexU64(actualBits);
        }
        return;
    }
    ASSERT_TRUE(std::isfinite(actual)) << label << ": expected finite " << expected << ", got " << hexU64(actualBits);
    const uint64_t ulps = ulpDiffF64(actual, expected);
    EXPECT_LE(ulps, maxUlp) << label << ": expected " << std::setprecision(17) << expected << " (" << hexU64(expBits)
                            << "), got " << actual << " (" << hexU64(actualBits) << "), ulps=" << ulps;
}

void verifyF32Result(const char* label, float expected, uint32_t actualBits, uint32_t maxUlp, bool checkZeroSign)
{
    const float actual = std::bit_cast<float>(actualBits);
    const uint32_t expBits = std::bit_cast<uint32_t>(expected);
    if (std::isnan(expected)) {
        EXPECT_TRUE(std::isnan(actual)) << label << ": expected NaN, got " << hexU32(actualBits);
        return;
    }
    if (std::isinf(expected)) {
        EXPECT_EQ(actualBits, expBits) << label << ": expected " << hexU32(expBits) << ", got " << hexU32(actualBits);
        return;
    }
    if (expected == 0.0f) {
        EXPECT_EQ(actual, 0.0f) << label << ": expected 0, got " << actual << " (" << hexU32(actualBits) << ")";
        if (checkZeroSign) {
            EXPECT_EQ(actualBits >> 31U, expBits >> 31U)
                << label << ": zero sign mismatch, expected " << hexU32(expBits) << ", got " << hexU32(actualBits);
        }
        return;
    }
    ASSERT_TRUE(std::isfinite(actual)) << label << ": expected finite " << expected << ", got " << hexU32(actualBits);
    const uint32_t ulps = ulpDiffF32(actual, expected);
    EXPECT_LE(ulps, maxUlp) << label << ": expected " << std::setprecision(9) << expected << " (" << hexU32(expBits)
                            << "), got " << actual << " (" << hexU32(actualBits) << "), ulps=" << ulps;
}

TEST(StdEventMathTest, StdMathLibmReferenceAccuracyC11AndNative)
{
    const double inf64 = std::numeric_limits<double>::infinity();
    const double ninf64 = -inf64;
    const double qnan64 = std::numeric_limits<double>::quiet_NaN();
    const double sub64 = std::bit_cast<double>(uint64_t{1});
    const double sub64Mid = std::bit_cast<double>(uint64_t{0x0008000000000000ULL});
    const float inf32 = std::numeric_limits<float>::infinity();
    const float ninf32 = -inf32;
    const float qnan32 = std::numeric_limits<float>::quiet_NaN();
    const float sub32 = std::bit_cast<float>(uint32_t{1});

    std::vector<UnaryF64Case> u64Cases;
    std::vector<BinaryF64Case> b64Cases;
    std::vector<UnaryF32Case> u32Cases;
    std::vector<BinaryF32Case> b32Cases;
    std::vector<FloatIntF64Case> fi64Cases;
    std::vector<FloatIntF32Case> fi32Cases;
    std::vector<FrexpF64Case> frexp64Cases;
    std::vector<FrexpF32Case> frexp32Cases;

    const double trigPts[] = {
        0.0,    -0.0,    1.0e-12, -1.0e-12, 0.1,    -0.1,   0.5,    0.7853981633974483, 1.0,   1.5,
        2.3,    3.14,    -3.14,   6.28,     10.0,   -100.0, 1000.0, -100000.0,          1.0e9, -1.0e15,
        1.0e50, 1.0e200, sub64,   inf64,    ninf64, qnan64,
    };
    for (double x : trigPts) {
        u64Cases.push_back({"sin", x, std::sin(x), 2U, true});
        u64Cases.push_back({"cos", x, std::cos(x), 2U, true});
        u64Cases.push_back({"tan", x, std::tan(x), 3U, true});
    }

    const double invTrigPts[] = {
        -1.5,    -1.0, -0.9999999, -0.9, -0.75, -0.5,   -0.25,     -1.0e-10, -0.0, 0.0,
        1.0e-10, 0.25, 0.5,        0.75, 0.9,   0.9999, 0.9999999, 1.0,      1.5,  qnan64,
    };
    for (double x : invTrigPts) {
        u64Cases.push_back({"asin", x, std::asin(x), 2U, true});
        u64Cases.push_back({"acos", x, std::acos(x), 2U, true});
    }

    const double atanPts[] = {
        ninf64,  -1.0e12, -10.0, -2.0, -1.0, -0.5, -0.26,  -1.0e-12, -0.0,   0.0,
        1.0e-12, 0.26,    0.5,   1.0,  2.0,  10.0, 1.0e12, inf64,    qnan64,
    };
    for (double x : atanPts) {
        u64Cases.push_back({"atan", x, std::atan(x), 2U, true});
    }

    const double expPts[] = {
        ninf64, -800.0, -740.0, -708.0, -50.0, -10.0, -1.0, -0.5,  -1.0e-7, -1.0e-15, -0.0,  0.0,   1.0e-15,
        1.0e-7, 0.25,   0.5,    1.0,    2.5,   10.0,  50.0, 500.0, 709.0,   709.78,   800.0, inf64, qnan64,
    };
    for (double x : expPts) {
        u64Cases.push_back({"exp", x, std::exp(x), 2U, false});
        u64Cases.push_back({"exp_m1", x, std::expm1(x), 2U, true});
    }

    const double exp2Pts[] = {
        ninf64, -1075.0, -1074.0, -1022.0, -10.5, -1.0,   -0.25,  -0.0,  0.0,    0.25,
        0.5,    1.0,     10.0,    53.5,    500.0, 1023.0, 1024.0, inf64, qnan64,
    };
    for (double x : exp2Pts) {
        u64Cases.push_back({"exp2", x, std::exp2(x), 2U, false});
    }

    const double logPts[] = {
        ninf64, -2.0,    -0.0,    0.0,   sub64,  sub64Mid, 1.0e-300, 1.0e-10,           0.25,
        0.5,    0.7071,  0.9999,  1.0,   1.0001, 1.4142,   2.0,      2.718281828459045, 10.0,
        1000.0, 1.0e100, 1.0e300, inf64, qnan64,
    };
    for (double x : logPts) {
        u64Cases.push_back({"ln", x, std::log(x), 2U, false});
        u64Cases.push_back({"log2", x, std::log2(x), 2U, false});
        u64Cases.push_back({"log10", x, std::log10(x), 2U, false});
    }

    const double ln1pPts[] = {
        ninf64,  -2.0,   -1.0, -0.9999, -0.5, -0.25, -1.0e-6, -1.0e-14, -0.0,  0.0,
        1.0e-14, 1.0e-6, 0.25, 0.5,     1.0,  10.0,  1.0e10,  1.0e100,  inf64, qnan64,
    };
    for (double x : ln1pPts) {
        u64Cases.push_back({"ln_1p", x, std::log1p(x), 2U, true});
    }

    const double cbrtPts[] = {
        ninf64, -1.0e300, -1000.0, -27.0, -2.0, -1.0, -0.125, -sub64,  -0.0,  0.0,
        sub64,  sub64Mid, 0.125,   1.0,   2.0,  27.0, 1000.0, 1.0e300, inf64, qnan64,
    };
    for (double x : cbrtPts) {
        u64Cases.push_back({"cbrt", x, std::cbrt(x), 2U, true});
    }

    const double roundPts[] = {
        ninf64,
        -1.0e200,
        -4503599627370496.0,
        -4503599627370495.5,
        -3.5,
        -2.5,
        -1.75,
        -1.5,
        -1.25,
        -0.75,
        -0.5,
        -std::bit_cast<double>(std::bit_cast<uint64_t>(0.5) - 1ULL),
        -sub64,
        -0.0,
        0.0,
        sub64,
        std::bit_cast<double>(std::bit_cast<uint64_t>(0.5) - 1ULL),
        0.5,
        0.75,
        1.25,
        1.5,
        1.75,
        2.5,
        3.5,
        4503599627370495.5,
        4503599627370496.0,
        1.0e200,
        inf64,
        qnan64,
    };
    for (double x : roundPts) {
        u64Cases.push_back({"floor", x, std::floor(x), 0U, true});
        u64Cases.push_back({"ceil", x, std::ceil(x), 0U, true});
        u64Cases.push_back({"trunc", x, std::trunc(x), 0U, true});
        u64Cases.push_back({"round", x, std::round(x), 0U, true});
        u64Cases.push_back({"round_ties_even", x, std::nearbyint(x), 0U, true});
    }

    const double hypPts[] = {
        ninf64,  -710.0, -709.0, -25.0, -10.0, -1.5, -0.5,  -1.0e-7, -1.0e-15, -0.0,  0.0,
        1.0e-15, 1.0e-7, 0.5,    1.5,   10.0,  25.0, 709.0, 710.0,   711.0,    inf64, qnan64,
    };
    for (double x : hypPts) {
        u64Cases.push_back({"sinh", x, std::sinh(x), 2U, true});
        u64Cases.push_back({"cosh", x, std::cosh(x), 2U, false});
        u64Cases.push_back({"tanh", x, std::tanh(x), 2U, true});
    }

    const double asinhPts[] = {
        ninf64,  -1.0e300, -1.0e10, -10.0, -1.5,   -0.5,    -1.0e-10, -0.0,   0.0,
        1.0e-10, 0.5,      1.5,     10.0,  1.0e10, 1.0e300, inf64,    qnan64,
    };
    for (double x : asinhPts) {
        u64Cases.push_back({"asinh", x, std::asinh(x), 2U, true});
    }

    const double acoshPts[] = {
        ninf64, -1.0, 0.5, 1.0, 1.000001, 1.5, 2.0, 10.0, 1.0e10, 1.0e300, inf64, qnan64,
    };
    for (double x : acoshPts) {
        u64Cases.push_back({"acosh", x, std::acosh(x), 2U, false});
    }

    const double atanhPts[] = {
        -1.5, -1.0, -0.999999, -0.5, -0.25, -1.0e-10, -0.0, 0.0, 1.0e-10, 0.25, 0.5, 0.999999, 1.0, 1.5, qnan64,
    };
    for (double x : atanhPts) {
        u64Cases.push_back({"atanh", x, std::atanh(x), 2U, true});
    }

    const std::pair<double, double> atan2Pairs[] = {
        {0.0, 0.0},      {-0.0, 0.0},      {0.0, -0.0},  {-0.0, -0.0},  {1.0, 1.0},    {1.0, -1.0},    {-1.0, -1.0},
        {-1.0, 1.0},     {3.0, 4.0},       {-3.0, 4.0},  {1.0, 0.0},    {-1.0, 0.0},   {inf64, inf64}, {ninf64, inf64},
        {inf64, ninf64}, {ninf64, ninf64}, {inf64, 1.0}, {1.0, ninf64}, {qnan64, 1.0}, {1.0, qnan64},
    };
    for (auto [y, x] : atan2Pairs) {
        b64Cases.push_back({"atan2", y, x, std::atan2(y, x), 2U, true});
    }

    const std::pair<double, double> powPairs[] = {
        {qnan64, 0.0},
        {qnan64, -0.0},
        {0.0, 0.0},
        {inf64, 0.0},
        {1.0, qnan64},
        {1.0, inf64},
        {-1.0, inf64},
        {-1.0, ninf64},
        {0.0, -1.0},
        {-0.0, -3.0},
        {-0.0, -2.0},
        {-0.0, 3.0},
        {-0.0, 2.0},
        {-0.0, 0.5},
        {-2.0, 3.0},
        {-2.0, 4.0},
        {-2.0, 0.5},
        {ninf64, 0.5},
        {ninf64, 3.0},
        {ninf64, 2.0},
        {ninf64, -3.0},
        {2.0, inf64},
        {0.5, inf64},
        {2.0, ninf64},
        {0.5, ninf64},
        {2.0, 10.0},
        {2.0, -10.0},
        {3.0, 0.5},
        {10.0, 20.0},
        {1.00001, 100000.0},
        {0.99999, 100000.0},
        {2.5, 3.7},
        {0.3, -4.2},
        {1.5, 100.5},
        {sub64, 0.5},
        {3.0, std::bit_cast<double>(uint64_t{0x408430939835353dULL})},
        {6.0, std::bit_cast<double>(uint64_t{0xc079fdde47e38026ULL})},
        {-2.0, 9007199254740992.0},
        {-2.0, 1.0e20},
    };
    for (auto [x, y] : powPairs) {
        b64Cases.push_back({"pow", x, y, std::pow(x, y), 2U, true});
    }

    const std::pair<double, double> hypotPairs[] = {
        {0.0, 0.0},
        {-0.0, -0.0},
        {3.0, 4.0},
        {5.0, 12.0},
        {3.0e200, 4.0e200},
        {3.0e-200, 4.0e-200},
        {3.0 * sub64, 4.0 * sub64},
        {1.0e308, 1.0e308},
        {inf64, qnan64},
        {qnan64, ninf64},
        {qnan64, 1.0},
    };
    for (auto [x, y] : hypotPairs) {
        b64Cases.push_back({"hypot", x, y, std::hypot(x, y), 2U, false});
    }

    const std::pair<double, double> fmodPairs[] = {
        {5.5, 2.0},    {-5.5, 2.0},  {5.5, -2.0}, {-4.0, 2.0}, {1.0e300, 3.0}, {1.0e300, 1.0e-300},
        {3.5, inf64},  {inf64, 1.0}, {1.0, 0.0},  {0.0, 1.0},  {-0.0, 1.0},    {3.0 * sub64, 2.0 * sub64},
        {qnan64, 1.0},
    };
    for (auto [x, y] : fmodPairs) {
        b64Cases.push_back({"fmod", x, y, std::fmod(x, y), 0U, true});
        b64Cases.push_back({"rem_euclid", x, y, refRemEuclidF64(x, y), 0U, true});
    }
    b64Cases.push_back({"rem_euclid", -1.0e-300, 1.0, refRemEuclidF64(-1.0e-300, 1.0), 0U, true});

    const std::pair<double, double> copysignPairs[] = {
        {3.5, -0.0}, {-3.5, 0.0}, {0.0, -1.0}, {-0.0, 1.0}, {inf64, -2.0}, {ninf64, 2.0},
    };
    for (auto [x, y] : copysignPairs) {
        b64Cases.push_back({"copysign", x, y, std::copysign(x, y), 0U, true});
    }

    const int32_t i32Min = std::numeric_limits<int32_t>::min();
    const int32_t i32Max = std::numeric_limits<int32_t>::max();
    const std::pair<double, int32_t> ldexp64Cases[] = {
        {std::bit_cast<double>(uint64_t{0x3FD000000000000BULL}), -1023},
        {1.0, -1074},
        {1.0, -1023},
        {1.0, 1023},
        {1.0, 1024},
        {sub64, 54},
        {-0.0, 100},
        {inf64, -10},
        {qnan64, 5},
        {1.0, i32Min},
        {1.0, i32Max},
        {-1.0, i32Min},
    };
    for (auto [x, n] : ldexp64Cases) {
        fi64Cases.push_back({"ldexp", x, n, std::ldexp(x, n), 0U, true});
    }

    const std::pair<double, int32_t> powi64Cases[] = {
        {qnan64, 0}, {2.0, 10},  {2.0, -1024},  {2.0, -1074},  {10.0, -320},
        {-2.0, 3},   {-2.0, -3}, {2.0, i32Min}, {0.5, i32Min}, {-1.0, i32Min},
    };
    for (auto [x, n] : powi64Cases) {
        const uint64_t tol = (x == 10.0 && n == -320) ? 3U : 0U;
        fi64Cases.push_back({"powi", x, n, std::pow(x, static_cast<double>(n)), tol, true});
    }

    const double frexp64Pts[] = {0.0, -0.0, 12.0, -0.75, sub64, sub64Mid, 1.0e300, inf64, ninf64, qnan64};
    for (double x : frexp64Pts) {
        int expOut = 0;
        const double m = std::frexp(x, &expOut);
        frexp64Cases.push_back({x, m, static_cast<int32_t>(expOut)});
    }

    // Single-precision counterparts across normal, subnormal, large, and special values.
    const float f32Pts[] = {
        ninf32, -10.0f, -1.75f, -1.5f, -1.25f, -1.0f, -0.75f, -0.5f, -0.25f, -sub32, -0.0f,  0.0f,
        sub32,  0.25f,  0.5f,   0.75f, 1.0f,   1.25f, 1.5f,   1.75f, 10.0f,  inf32,  qnan32,
    };
    for (float x : f32Pts) {
        u32Cases.push_back({"sin_f32", x, std::sin(x), 1U, true});
        u32Cases.push_back({"cos_f32", x, std::cos(x), 1U, true});
        u32Cases.push_back({"tan_f32", x, std::tan(x), 1U, true});
        u32Cases.push_back({"asin_f32", x, std::asin(x), 1U, true});
        u32Cases.push_back({"acos_f32", x, std::acos(x), 1U, true});
        u32Cases.push_back({"atan_f32", x, std::atan(x), 1U, true});
        u32Cases.push_back({"exp_f32", x, std::exp(x), 1U, false});
        u32Cases.push_back({"exp2_f32", x, std::exp2(x), 1U, false});
        u32Cases.push_back({"exp_m1_f32", x, std::expm1(x), 1U, true});
        u32Cases.push_back({"ln_f32", x, std::log(x), 1U, false});
        u32Cases.push_back({"ln_1p_f32", x, std::log1p(x), 1U, true});
        u32Cases.push_back({"log2_f32", x, std::log2(x), 1U, false});
        u32Cases.push_back({"log10_f32", x, std::log10(x), 1U, false});
        u32Cases.push_back({"cbrt_f32", x, std::cbrt(x), 1U, true});
        u32Cases.push_back({"floor_f32", x, std::floor(x), 0U, true});
        u32Cases.push_back({"ceil_f32", x, std::ceil(x), 0U, true});
        u32Cases.push_back({"trunc_f32", x, std::trunc(x), 0U, true});
        u32Cases.push_back({"round_f32", x, std::round(x), 0U, true});
        u32Cases.push_back({"round_ties_even_f32", x, std::nearbyint(x), 0U, true});
        u32Cases.push_back({"sinh_f32", x, std::sinh(x), 1U, true});
        u32Cases.push_back({"cosh_f32", x, std::cosh(x), 1U, false});
        u32Cases.push_back({"tanh_f32", x, std::tanh(x), 1U, true});
        u32Cases.push_back({"asinh_f32", x, std::asinh(x), 1U, true});
        u32Cases.push_back({"acosh_f32", x, std::acosh(x), 1U, false});
        u32Cases.push_back({"atanh_f32", x, std::atanh(x), 1U, true});
    }
    const std::pair<float, float> f32Pairs[] = {
        {3.0f, 4.0f}, {-1.0f, 1.0f}, {3.0e30f, 4.0e30f}, {3.0e-30f, 4.0e-30f}, {inf32, qnan32}, {-0.0f, 3.0f},
    };
    for (auto [x, y] : f32Pairs) {
        b32Cases.push_back({"atan2_f32", x, y, std::atan2(x, y), 1U, true});
        b32Cases.push_back({"pow_f32", x, y, std::pow(x, y), 1U, true});
        b32Cases.push_back({"hypot_f32", x, y, std::hypot(x, y), 1U, false});
        b32Cases.push_back({"fmod_f32", x, y, std::fmod(x, y), 0U, true});
        b32Cases.push_back({"rem_euclid_f32", x, y, refRemEuclidF32(x, y), 0U, true});
        b32Cases.push_back({"copysign_f32", x, y, std::copysign(x, y), 0U, true});
    }
    b32Cases.push_back({"rem_euclid_f32", -1.0e-30f, 1.0f, refRemEuclidF32(-1.0e-30f, 1.0f), 0U, true});

    const std::pair<float, int32_t> ldexp32Cases[] = {
        {1.0f, -149}, {1.0f, 127}, {sub32, 24}, {-0.0f, 10}, {inf32, -5}, {1.0f, i32Min}, {1.0f, i32Max},
    };
    for (auto [x, n] : ldexp32Cases) {
        fi32Cases.push_back({"ldexp_f32", x, n, std::ldexp(x, n), 0U, true});
    }

    const std::pair<float, int32_t> powi32Cases[] = {
        {qnan32, 0}, {2.0f, -149}, {-3.0f, 3}, {2.0f, i32Min}, {0.5f, i32Min},
    };
    for (auto [x, n] : powi32Cases) {
        fi32Cases.push_back({"powi_f32", x, n, std::pow(x, static_cast<float>(n)), 0U, true});
    }

    const float frexp32Pts[] = {0.0f, -0.0f, 12.0f, -0.75f, sub32, 1.0e30f, inf32, ninf32, qnan32};
    for (float x : frexp32Pts) {
        int expOut = 0;
        const float m = std::frexp(x, &expOut);
        frexp32Cases.push_back({x, m, static_cast<int32_t>(expOut)});
    }

    // Generate Stria evaluation harness printing exact raw IEEE-754 bits per case.
    std::ostringstream src;
    src << "module math_ref_probe\n\nimport std/math as math\n\nfn main() -> i32 {\n";
    for (const auto& c : u64Cases) {
        src << "    io.println(bitcast.[u64](math." << c.fn << "(bitcast.[f64](" << hexU64(std::bit_cast<uint64_t>(c.x))
            << "))))\n";
    }
    for (const auto& c : b64Cases) {
        src << "    io.println(bitcast.[u64](math." << c.fn << "(bitcast.[f64](" << hexU64(std::bit_cast<uint64_t>(c.x))
            << "), bitcast.[f64](" << hexU64(std::bit_cast<uint64_t>(c.y)) << "))))\n";
    }
    for (const auto& c : u32Cases) {
        src << "    io.println(u64.from(bitcast.[u32](math." << c.fn << "(bitcast.[f32]("
            << hexU32(std::bit_cast<uint32_t>(c.x)) << ")))))\n";
    }
    for (const auto& c : b32Cases) {
        src << "    io.println(u64.from(bitcast.[u32](math." << c.fn << "(bitcast.[f32]("
            << hexU32(std::bit_cast<uint32_t>(c.x)) << "), bitcast.[f32](" << hexU32(std::bit_cast<uint32_t>(c.y))
            << ")))))\n";
    }
    for (const auto& c : fi64Cases) {
        src << "    io.println(bitcast.[u64](math." << c.fn << "(bitcast.[f64](" << hexU64(std::bit_cast<uint64_t>(c.x))
            << "), bitcast.[i32](" << hexU32(std::bit_cast<uint32_t>(c.n)) << "))))\n";
    }
    for (const auto& c : fi32Cases) {
        src << "    io.println(u64.from(bitcast.[u32](math." << c.fn << "(bitcast.[f32]("
            << hexU32(std::bit_cast<uint32_t>(c.x)) << "), bitcast.[i32](" << hexU32(std::bit_cast<uint32_t>(c.n))
            << ")))))\n";
    }
    for (size_t i = 0; i < frexp64Cases.size(); ++i) {
        src << "    {\n        let (fm, fe) = math.frexp(bitcast.[f64]("
            << hexU64(std::bit_cast<uint64_t>(frexp64Cases[i].x)) << "))\n"
            << "        io.println(bitcast.[u64](fm))\n"
            << "        io.println(u64.from(bitcast.[u32](fe)))\n    }\n";
    }
    for (size_t i = 0; i < frexp32Cases.size(); ++i) {
        src << "    {\n        let (fm, fe) = math.frexp_f32(bitcast.[f32]("
            << hexU32(std::bit_cast<uint32_t>(frexp32Cases[i].x)) << "))\n"
            << "        io.println(u64.from(bitcast.[u32](fm)))\n"
            << "        io.println(u64.from(bitcast.[u32](fe)))\n    }\n";
    }
    src << "    0\n}\n";

    const auto totalExpected = u64Cases.size() + b64Cases.size() + u32Cases.size() + b32Cases.size() + fi64Cases.size()
        + fi32Cases.size() + (2U * frexp64Cases.size()) + (2U * frexp32Cases.size());
    auto verifyAll = [&](const std::vector<uint64_t>& bits, const char* backendTag) {
        SCOPED_TRACE(backendTag);
        ASSERT_EQ(bits.size(), totalExpected);
        size_t idx = 0;
        for (const auto& c : u64Cases) {
            std::ostringstream lbl;
            lbl << backendTag << " " << c.fn << "(" << std::setprecision(17) << c.x << ")";
            verifyF64Result(lbl.str().c_str(), c.expected, bits[idx++], c.maxUlp, c.checkZeroSign);
        }
        for (const auto& c : b64Cases) {
            std::ostringstream lbl;
            lbl << backendTag << " " << c.fn << "(" << std::setprecision(17) << c.x << ", " << c.y << ")";
            verifyF64Result(lbl.str().c_str(), c.expected, bits[idx++], c.maxUlp, c.checkZeroSign);
        }
        for (const auto& c : u32Cases) {
            std::ostringstream lbl;
            lbl << backendTag << " " << c.fn << "(" << std::setprecision(9) << c.x << ")";
            verifyF32Result(lbl.str().c_str(), c.expected, static_cast<uint32_t>(bits[idx++]), c.maxUlp,
                            c.checkZeroSign);
        }
        for (const auto& c : b32Cases) {
            std::ostringstream lbl;
            lbl << backendTag << " " << c.fn << "(" << std::setprecision(9) << c.x << ", " << c.y << ")";
            verifyF32Result(lbl.str().c_str(), c.expected, static_cast<uint32_t>(bits[idx++]), c.maxUlp,
                            c.checkZeroSign);
        }
        for (const auto& c : fi64Cases) {
            std::ostringstream lbl;
            lbl << backendTag << " " << c.fn << "(" << std::setprecision(17) << c.x << ", " << c.n << ")";
            verifyF64Result(lbl.str().c_str(), c.expected, bits[idx++], c.maxUlp, c.checkZeroSign);
        }
        for (const auto& c : fi32Cases) {
            std::ostringstream lbl;
            lbl << backendTag << " " << c.fn << "(" << std::setprecision(9) << c.x << ", " << c.n << ")";
            verifyF32Result(lbl.str().c_str(), c.expected, static_cast<uint32_t>(bits[idx++]), c.maxUlp,
                            c.checkZeroSign);
        }
        for (const auto& c : frexp64Cases) {
            std::ostringstream lbl;
            lbl << backendTag << " frexp(" << std::setprecision(17) << c.x << ")";
            verifyF64Result(lbl.str().c_str(), c.expectedM, bits[idx++], 0U, true);
            const int32_t gotE = std::bit_cast<int32_t>(static_cast<uint32_t>(bits[idx++]));
            if (std::isfinite(c.x)) {
                EXPECT_EQ(gotE, c.expectedE) << lbl.str();
            }
        }
        for (const auto& c : frexp32Cases) {
            std::ostringstream lbl;
            lbl << backendTag << " frexp_f32(" << std::setprecision(9) << c.x << ")";
            verifyF32Result(lbl.str().c_str(), c.expectedM, static_cast<uint32_t>(bits[idx++]), 0U, true);
            const int32_t gotE = std::bit_cast<int32_t>(static_cast<uint32_t>(bits[idx++]));
            if (std::isfinite(c.x)) {
                EXPECT_EQ(gotE, c.expectedE) << lbl.str();
            }
        }
    };

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_math_ref");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "math_ref.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src.str()));

    // 1. Bootstrap C11 backend verification against C <cmath>.
    const auto cPath = guard.path() / "math_ref.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto cBin = guard.path() / "math_ref_c11";
    std::string buildErr;
    ASSERT_TRUE(buildStandaloneProgram(cPath, compilers[0], cBin, buildErr)) << compilers[0] << ":\n" << buildErr;

    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << "stderr:\n" << cRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    const auto c11Bits = parseBitLines(cRun.stdoutText);
    verifyAll(c11Bits, "stria-bootstrap-c11");

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    // 2. Self-hosted native x86-64 ELF64 verification and bit-exact parity with C11.
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setNativeStd("STRIA_STD_DIR", selfHost->stdDir.string());

    const auto nativeBin = guard.path() / "math_ref_native";
    std::vector<uint64_t> nativeBits;
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", nativeBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << "stdout:\n" << natBuild.stdoutText << "\nstderr:\n" << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

        const ProcResult natRun = runCommand({nativeBin.string()});
        ASSERT_EQ(natRun.exitCode, 0) << "stderr:\n" << natRun.stderrText;
        EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
        nativeBits = parseBitLines(natRun.stdoutText);
    }
    verifyAll(nativeBits, "selfhost-native-x86_64");
    EXPECT_EQ(nativeBits, c11Bits) << "native x86-64 and C11 std/math outputs diverged";
#endif
}

} // namespace StdEventMathDetail
