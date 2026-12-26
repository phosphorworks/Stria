// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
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
    "event/signal.stria",  "event/bus.stria",    "math/scalar.stria", "math/trig.stria",
    "math/vec.stria",      "math/quat.stria",    "math/geom.stria",   "math/mat.stria",
    "math/mat_view.stria", "math/dyn_mat.stria", "ffi/cnode.stria",
};

TEST(StdEventMathTest, InlineTestsPassForEventMathAndCNode)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    for (const char* mod : kStdSubmodules) {
        SCOPED_TRACE(mod);
        std::string stem(mod);
        if (stem.size() > 6 && stem.compare(stem.size() - 6, 6, ".stria") == 0) {
            stem.resize(stem.size() - 6);
        }
        const std::string modFilter = "std/" + stem + "::";
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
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

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", mainPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "ok\n");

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

#if defined(__linux__) && defined(__x86_64__)
TEST(StdEventMathTest, SelfHostGen2ChecksAndEmitsEventMathAndCNode)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_event_math_gen2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostGen2(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& gen2Bin = selfHost->gen2;
    const std::filesystem::path& stdDir = selfHost->stdDir;
    std::string buildErr;

    for (const char* mod : kStdSubmodules) {
        SCOPED_TRACE(mod);
        const ProcResult checkRes = runCommand({gen2Bin.string(), "check", "--json", (stdDir / mod).string()});
        EXPECT_EQ(checkRes.exitCode, 0) << "stdout:\n" << checkRes.stdoutText << "\nstderr:\n" << checkRes.stderrText;
        if (checkRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(checkRes.stderrText.empty()) << checkRes.stderrText;
        EXPECT_NE(checkRes.stdoutText.find("\"ok\":true"), std::string::npos) << checkRes.stdoutText;
        EXPECT_NE(checkRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << checkRes.stdoutText;
    }

    // Check, emit C11, compile, and run the combined program through stria_gen2.
    const auto mainPath = guard.path() / "combined.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedUserProgram));
    const ProcResult combCheck = runCommand({gen2Bin.string(), "check", "--json", mainPath.string()});
    EXPECT_EQ(combCheck.exitCode, 0) << "stdout:\n" << combCheck.stdoutText << "\nstderr:\n" << combCheck.stderrText;
    EXPECT_TRUE(combCheck.stderrText.empty()) << combCheck.stderrText;
    EXPECT_NE(combCheck.stdoutText.find("\"ok\":true"), std::string::npos) << combCheck.stdoutText;
    EXPECT_NE(combCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << combCheck.stdoutText;

    const auto gen2C = guard.path() / "combined_gen2.c";
    const ProcResult gen2Emit = runCommand({gen2Bin.string(), "emit-c", mainPath.string(), "-o", gen2C.string()});
    EXPECT_EQ(gen2Emit.exitCode, 0) << gen2Emit.stderrText;
    EXPECT_TRUE(gen2Emit.stderrText.empty()) << gen2Emit.stderrText;
    if (gen2Emit.exitCode == 0) {
        for (size_t i = 0; i < compilers.size(); ++i) {
            SCOPED_TRACE(compilers[i]);
            const auto binPath = guard.path() / ("combined_gen2_cc_" + std::to_string(i));
            const bool built = buildStandaloneProgram(gen2C, compilers[i], binPath, buildErr);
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

    // Verify stria_gen2 rejects negative borrow, private unpack, and multi-hop alias cases.
    for (const auto& tc : kNegativeCases) {
        if (!tc.checkInGen2) {
            continue;
        }
        SCOPED_TRACE(tc.name);
        const auto negPath = guard.path() / (std::string("gen2_") + tc.name + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(negPath, tc.src));
        const ProcResult negRes = runCommand({gen2Bin.string(), "check", "--json", negPath.string()});
        EXPECT_NE(negRes.exitCode, 0) << "gen2 should fail for " << tc.name << ", stdout:\n" << negRes.stdoutText;
        EXPECT_NE(negRes.stdoutText.find(tc.expectedCode), std::string::npos)
            << "gen2 expected " << tc.expectedCode << ", got stdout:\n"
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
        runCommand({gen2Bin.string(), "build-native", nativeSrc.string(), "-o", nativeExe.string()});
    EXPECT_EQ(natBuild.exitCode, 0) << "stderr:\n" << natBuild.stderrText << "\nstdout:\n" << natBuild.stdoutText;
    if (natBuild.exitCode == 0) {
        const ProcResult natRun = runCommand({nativeExe.string()});
        EXPECT_EQ(natRun.exitCode, 0) << natRun.stderrText;
        EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
        EXPECT_EQ(natRun.stdoutText, "42\n");
    }
}
#endif

} // namespace StdEventMathDetail
