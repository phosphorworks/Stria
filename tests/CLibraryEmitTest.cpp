// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace CLibraryEmitDetail {

using StriaSelfHost::addActiveSanitizerFlags;
using StriaSelfHost::readFileBytes;
using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string deriveCxx(const std::string& cc)
{
    if (cc == "clang") {
        return "clang++";
    }
    if (cc == "gcc") {
        return "g++";
    }
    if (cc.size() > 6 && cc.ends_with("/clang")) {
        return cc + "++";
    }
    if (cc.size() > 4 && cc.ends_with("/gcc")) {
        return cc.substr(0, cc.size() - 3) + "g++";
    }
    return "c++";
}

bool hasToolAvailable(const std::string& tool)
{
    if (tool.find('/') != std::string::npos) {
        return std::filesystem::exists(tool);
    }
    return StriaTest::hasExecutableInPath(tool);
}

constexpr std::string_view kDemoLibSrc = R"(module demo

pub const MAGIC_NUM: u32 = 42u32
pub const SCALE_FACTOR: f64 = 2.5

pub type DistinctId = distinct u32

pub const BASE_ID: DistinctId = DistinctId.new(100u32)

@flat
pub struct Vec2 {
    x: f32,
    y: f32,
}

@flat
pub struct BoxedVec {
    id: DistinctId,
    pos: Vec2,
    weights: [i32; 2],
}

fn helper_mul(a: i32, b: i32) -> i32 {
    a * b
}

pub fn add_ids(a: DistinctId, b: DistinctId) -> DistinctId {
    DistinctId.new(DistinctId.raw(a) + DistinctId.raw(b))
}

pub fn bump_vec2(inout v: Vec2, dx: f32, dy: f32) {
    v.x = v.x + dx
    v.y = v.y + dy
}

pub fn sum_i32(xs: view [i32]) -> i32 {
    var acc: i32 = 0
    for i in 0usize..Slice.len(xs) {
        acc = acc + xs[i]
    }
    acc
}

pub fn scale_f32(xs: view mut [f32], factor: f32) {
    for i in 0usize..Slice.len(xs) {
        xs[i] = xs[i] * factor
    }
}

pub fn make_boxed(id: DistinctId, x: f32, y: f32, w0: i32, w1: i32) -> BoxedVec {
    BoxedVec.{
        id: id,
        pos: Vec2.{ x: x, y: y },
        weights: [helper_mul(w0, 2), helper_mul(w1, 3)],
    }
}

pub fn sum_vec2_x(vs: view [Vec2]) -> f32 {
    var acc: f32 = 0.0f32
    for i in 0usize..Slice.len(vs) {
        acc = acc + vs[i].x
    }
    acc
}

pub fn shift_vec2_slice(vs: view mut [Vec2], dx: f32) {
    for i in 0usize..Slice.len(vs) {
        vs[i].x = vs[i].x + dx
    }
}

pub fn str_len_plus(s: Str, extra: i32) -> i32 {
    i32.trunc(Slice.len(s)) + extra
}

pub fn sum_alloc_range(n: i32) -> i32 needs Alloc {
    var vals = Vec.[i32].new()
    for i in 0..n {
        Vec.push(inout vals, i + 1)
    }
    var acc: i32 = 0
    for i in 0usize..Vec.len(vals) {
        acc = acc + vals[i]
    }
    acc
}
)";

constexpr std::string_view kAlphaLibSrc = R"(module alpha

pub fn double_i32(x: i32) -> i32 {
    x * 2
}
)";

constexpr std::string_view kC11ConsumerSrc = R"(#include "demo.h"

#include <stdio.h>

int main(void)
{
    if (demo_MAGIC_NUM != 42u) {
        return 1;
    }
    if (demo_SCALE_FACTOR != 2.5) {
        return 2;
    }
    demo_DistinctId id = demo_add_ids(demo_BASE_ID, (demo_DistinctId)7u);
    if (id != 107u) {
        return 3;
    }
    demo_Vec2 v = {1.5f, -2.0f};
    demo_bump_vec2(&v, 2.5f, 5.0f);
    if (v.x != 4.0f || v.y != 3.0f) {
        return 4;
    }
    int32_t nums[4] = {2, 4, 6, 8};
    int32_t sum = demo_sum_i32(nums, 4u);
    float scales[3] = {1.0f, 2.0f, 3.0f};
    demo_scale_f32(scales, 3u, 4.0f);
    demo_BoxedVec bv = demo_make_boxed(id, v.x, v.y, 5, 7);
    demo_Vec2 pts[2] = {{1.0f, 0.0f}, {2.0f, 0.0f}};
    demo_shift_vec2_slice(pts, 2u, 10.0f);
    float sum_x = demo_sum_vec2_x(pts, 2u);
    int32_t slen = demo_str_len_plus("stria", 5u, 5);
    int32_t alloc_sum = demo_sum_alloc_range(5);
    printf("id=%u sum=%d s2=%d w=%d,%d sx=%d slen=%d alloc=%d\n",
           (unsigned)bv.id,
           (int)sum,
           (int)scales[2],
           (int)bv.weights[0],
           (int)bv.weights[1],
           (int)sum_x,
           (int)slen,
           (int)alloc_sum);
    return 0;
}
)";

constexpr std::string_view kCpp23ConsumerSrc = R"(#include "demo.h"
#ifdef WITH_ALPHA
#include "alpha.h"
#endif

#include <array>
#include <cstdint>
#include <cstdio>

int main()
{
    if (demo_MAGIC_NUM != 42u || demo_SCALE_FACTOR != 2.5) {
        return 1;
    }
    const demo_DistinctId id = demo_add_ids(demo_BASE_ID, static_cast<demo_DistinctId>(7u));
    demo_Vec2 v{1.5f, -2.0f};
    demo_bump_vec2(&v, 2.5f, 5.0f);
    const std::array<int32_t, 4> nums{2, 4, 6, 8};
    const int32_t sum = demo_sum_i32(nums.data(), nums.size());
    std::array<float, 3> scales{1.0f, 2.0f, 3.0f};
    demo_scale_f32(scales.data(), scales.size(), 4.0f);
    const demo_BoxedVec bv = demo_make_boxed(id, v.x, v.y, 5, 7);
    std::array<demo_Vec2, 2> pts{demo_Vec2{1.0f, 0.0f}, demo_Vec2{2.0f, 0.0f}};
    demo_shift_vec2_slice(pts.data(), pts.size(), 10.0f);
    const float sum_x = demo_sum_vec2_x(pts.data(), pts.size());
    const int32_t slen = demo_str_len_plus("stria", 5u, 5);
    const int32_t alloc_sum = demo_sum_alloc_range(5);
    int32_t extra = 0;
#ifdef WITH_ALPHA
    extra = alpha_double_i32(11);
#endif
    std::printf("id=%u sum=%d s2=%d w=%d,%d sx=%d slen=%d alloc=%d extra=%d\n",
                static_cast<unsigned>(bv.id),
                static_cast<int>(sum),
                static_cast<int>(scales[2]),
                static_cast<int>(bv.weights[0]),
                static_cast<int>(bv.weights[1]),
                static_cast<int>(sum_x),
                static_cast<int>(slen),
                static_cast<int>(alloc_sum),
                static_cast<int>(extra));
    return 0;
}
)";

TEST(CLibraryEmitTest, StaticLibCdylibAndSelfHostHeadersWorkWithStrictC11AndCpp23)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_clib_emit");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no host C compiler detected";
    }
    const std::string cc = compilers[0];
    const std::string cxx = deriveCxx(cc);
    if (!hasToolAvailable("ar") || !hasToolAvailable(cxx)) {
        GTEST_SKIP() << "missing required archiver 'ar' or C++ compiler '" << cxx << "'";
    }

    const auto demoSrc = guard.path() / "demo.stria";
    const auto alphaSrc = guard.path() / "alpha.stria";
    const auto cConsumer = guard.path() / "consumer.c";
    const auto cppConsumer = guard.path() / "consumer.cpp";
    ASSERT_TRUE(StriaTest::writeTextFile(demoSrc, kDemoLibSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(alphaSrc, kAlphaLibSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(cConsumer, kC11ConsumerSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(cppConsumer, kCpp23ConsumerSrc));

    // 1. Emit staticlib (.a) and header for demo and alpha.
    const auto demoStatic = guard.path() / "libdemo.a";
    const auto demoHdr = guard.path() / "demo.h";
    const ProcResult buildStatic = runCommand({
        STRIA_BIN_PATH,
        "build",
        demoSrc.string(),
        "--emit",
        "staticlib",
        "-o",
        demoStatic.string(),
        "--emit-header",
        demoHdr.string(),
        "--cc",
        cc,
    });
    ASSERT_EQ(buildStatic.exitCode, 0) << "stderr:\n" << buildStatic.stderrText;
    EXPECT_TRUE(buildStatic.stderrText.empty()) << buildStatic.stderrText;
    ASSERT_TRUE(std::filesystem::exists(demoStatic));
    ASSERT_TRUE(std::filesystem::exists(demoHdr));

    const auto alphaStatic = guard.path() / "libalpha.a";
    const auto alphaHdr = guard.path() / "alpha.h";
    const ProcResult buildAlpha = runCommand({
        STRIA_BIN_PATH,
        "build",
        alphaSrc.string(),
        "--emit",
        "staticlib",
        "-o",
        alphaStatic.string(),
        "--emit-header",
        alphaHdr.string(),
        "--cc",
        cc,
    });
    ASSERT_EQ(buildAlpha.exitCode, 0) << "stderr:\n" << buildAlpha.stderrText;
    EXPECT_TRUE(buildAlpha.stderrText.empty()) << buildAlpha.stderrText;

    // 2. Emit cdylib (.so) and header.
    const auto demoShared = guard.path() / "libdemo.so";
    const auto demoSharedHdr = guard.path() / "demo_shared.h";
    const ProcResult buildShared = runCommand({
        STRIA_BIN_PATH,
        "build",
        demoSrc.string(),
        "--emit",
        "cdylib",
        "-o",
        demoShared.string(),
        "--emit-header",
        demoSharedHdr.string(),
        "--cc",
        cc,
    });
    ASSERT_EQ(buildShared.exitCode, 0) << "stderr:\n" << buildShared.stderrText;
    EXPECT_TRUE(buildShared.stderrText.empty()) << buildShared.stderrText;
    ASSERT_TRUE(std::filesystem::exists(demoShared));
    ASSERT_TRUE(std::filesystem::exists(demoSharedHdr));

    std::string staticHdrText;
    std::string sharedHdrText;
    ASSERT_TRUE(readFileBytes(demoHdr, staticHdrText));
    ASSERT_TRUE(readFileBytes(demoSharedHdr, sharedHdrText));
    EXPECT_EQ(staticHdrText, sharedHdrText);
    EXPECT_EQ(staticHdrText.find("helper_mul"), std::string::npos) << "private function leaked to header";
    EXPECT_NE(staticHdrText.find("#ifndef STRIA_DEMO_H"), std::string::npos);
    EXPECT_NE(staticHdrText.find("#define STRIA_DEMO_H"), std::string::npos);
    EXPECT_NE(staticHdrText.find("extern \"C\""), std::string::npos);

    const std::string expectedC11 = "id=107 sum=20 s2=12 w=10,21 sx=23 slen=10 alloc=15\n";
    const std::string expectedCpp = "id=107 sum=20 s2=12 w=10,21 sx=23 slen=10 alloc=15 extra=0\n";
    const std::string expectedCppMulti = "id=107 sum=20 s2=12 w=10,21 sx=23 slen=10 alloc=15 extra=22\n";

    // 3. Compile, link, and execute strict C11 consumers against staticlib and cdylib.
    {
        const auto exeStaticC = guard.path() / "c_static_consumer";
        const ProcResult build = runCommand({
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-I",
            guard.path().string(),
            cConsumer.string(),
            demoStatic.string(),
            "-lm",
            "-o",
            exeStaticC.string(),
        });
        EXPECT_EQ(build.exitCode, 0) << "C11 staticlib build stderr:\n" << build.stderrText;
        if (build.exitCode == 0) {
            const ProcResult run = runCommand({exeStaticC.string()});
            EXPECT_EQ(run.exitCode, 0) << run.stderrText;
            EXPECT_TRUE(run.stderrText.empty()) << run.stderrText;
            EXPECT_EQ(run.stdoutText, expectedC11);
        }
    }
    {
        const auto exeSharedC = guard.path() / "c_shared_consumer";
        const ProcResult build = runCommand({
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-I",
            guard.path().string(),
            cConsumer.string(),
            "-L",
            guard.path().string(),
            "-ldemo",
            "-Wl,-rpath," + guard.path().string(),
            "-lm",
            "-o",
            exeSharedC.string(),
        });
        EXPECT_EQ(build.exitCode, 0) << "C11 cdylib build stderr:\n" << build.stderrText;
        if (build.exitCode == 0) {
            const ProcResult run = runCommand({exeSharedC.string()});
            EXPECT_EQ(run.exitCode, 0) << run.stderrText;
            EXPECT_TRUE(run.stderrText.empty()) << run.stderrText;
            EXPECT_EQ(run.stdoutText, expectedC11);
        }
    }

#if defined(__linux__) && defined(__x86_64__)
    // 4. Emit C library TU and header via the self-hosted compiler and run C11/C++23 consumers.
    {
        const auto srcRoot = std::filesystem::path(STRIA_SOURCE_DIR);
        const auto projDir = guard.path() / "compiler";
        const auto stdDir = guard.path() / "std";
        std::string copyErr;
        ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "compiler", projDir, copyErr)) << copyErr;
        ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "std", stdDir, copyErr)) << copyErr;

        std::filesystem::path gen2Bin;
        std::string selfErr;
        ASSERT_TRUE(StriaSelfHost::buildSelfHostGen2(guard.path(), projDir, cc, gen2Bin, selfErr)) << selfErr;

        const auto selfhostDir = guard.path() / "selfhost_out";
        std::error_code ec;
        std::filesystem::create_directories(selfhostDir, ec);
        ASSERT_FALSE(ec);
        const auto selfhostC = selfhostDir / "demo_selfhost.c";
        const auto selfhostHdr = selfhostDir / "demo.h";
        const ProcResult selfEmit = runCommand({
            gen2Bin.string(),
            "emit-c",
            demoSrc.string(),
            "--lib",
            "--emit-header",
            selfhostHdr.string(),
            "-o",
            selfhostC.string(),
        });
        ASSERT_EQ(selfEmit.exitCode, 0) << "selfhost emit-c --lib stderr:\n" << selfEmit.stderrText;
        EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;
        ASSERT_TRUE(std::filesystem::exists(selfhostC));
        ASSERT_TRUE(std::filesystem::exists(selfhostHdr));

        std::string selfhostHdrText;
        ASSERT_TRUE(readFileBytes(selfhostHdr, selfhostHdrText));
        EXPECT_EQ(selfhostHdrText, staticHdrText);

        const auto selfObj = selfhostDir / "demo_selfhost.o";
        std::vector<std::string> libCompile = {
            cc,   "-std=c11",         "-Wall", "-Wextra",        "-Werror=implicit-function-declaration",
            "-c", selfhostC.string(), "-o",    selfObj.string(),
        };
        addActiveSanitizerFlags(libCompile);
        const ProcResult objRes = runCommand(libCompile);
        EXPECT_EQ(objRes.exitCode, 0) << "selfhost C TU compile stderr:\n" << objRes.stderrText;

        if (objRes.exitCode == 0) {
            const auto exeSelfC = selfhostDir / "c_selfhost_consumer";
            std::vector<std::string> linkC = {
                cc,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                "-I",
                selfhostDir.string(),
                cConsumer.string(),
                selfObj.string(),
                "-lm",
                "-o",
                exeSelfC.string(),
            };
            addActiveSanitizerFlags(linkC);
            const ProcResult build = runCommand(linkC);
            EXPECT_EQ(build.exitCode, 0) << "C11 selfhost build stderr:\n" << build.stderrText;
            if (build.exitCode == 0) {
                const ProcResult run = runCommand({exeSelfC.string()});
                EXPECT_EQ(run.exitCode, 0) << run.stderrText;
                EXPECT_TRUE(run.stderrText.empty()) << run.stderrText;
                EXPECT_EQ(run.stdoutText, expectedC11);
            }

            const auto exeSelfCpp = selfhostDir / "cpp_selfhost_consumer";
            std::vector<std::string> linkCpp = {
                cxx,
                "-std=c++23",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                "-I",
                selfhostDir.string(),
                cppConsumer.string(),
                selfObj.string(),
                "-lm",
                "-o",
                exeSelfCpp.string(),
            };
            addActiveSanitizerFlags(linkCpp);
            const ProcResult buildCpp = runCommand(linkCpp);
            EXPECT_EQ(buildCpp.exitCode, 0) << "C++23 selfhost build stderr:\n" << buildCpp.stderrText;
            if (buildCpp.exitCode == 0) {
                const ProcResult run = runCommand({exeSelfCpp.string()});
                EXPECT_EQ(run.exitCode, 0) << run.stderrText;
                EXPECT_TRUE(run.stderrText.empty()) << run.stderrText;
                EXPECT_EQ(run.stdoutText, expectedCpp);
            }
        }
    }
#endif

    // 5. Compile, link, and execute strict C++23 consumers against two static libs together and against cdylib.
    {
        const auto exeStaticCpp = guard.path() / "cpp_static_multi_consumer";
        std::vector<std::string> args = {
            cxx,
            "-std=c++23",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-DWITH_ALPHA",
            "-I",
            guard.path().string(),
            cppConsumer.string(),
            demoStatic.string(),
            alphaStatic.string(),
            "-lm",
            "-o",
            exeStaticCpp.string(),
        };
        addActiveSanitizerFlags(args);
        const ProcResult build = runCommand(args);
        EXPECT_EQ(build.exitCode, 0) << "C++23 multi-staticlib build stderr:\n" << build.stderrText;
        if (build.exitCode == 0) {
            const ProcResult run = runCommand({exeStaticCpp.string()});
            EXPECT_EQ(run.exitCode, 0) << run.stderrText;
            EXPECT_TRUE(run.stderrText.empty()) << run.stderrText;
            EXPECT_EQ(run.stdoutText, expectedCppMulti);
        }
    }
    {
        const auto exeSharedCpp = guard.path() / "cpp_shared_consumer";
        std::vector<std::string> args = {
            cxx,
            "-std=c++23",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-I",
            guard.path().string(),
            cppConsumer.string(),
            "-L",
            guard.path().string(),
            "-ldemo",
            "-Wl,-rpath," + guard.path().string(),
            "-lm",
            "-o",
            exeSharedCpp.string(),
        };
        addActiveSanitizerFlags(args);
        const ProcResult build = runCommand(args);
        EXPECT_EQ(build.exitCode, 0) << "C++23 cdylib build stderr:\n" << build.stderrText;
        if (build.exitCode == 0) {
            const ProcResult run = runCommand({exeSharedCpp.string()});
            EXPECT_EQ(run.exitCode, 0) << run.stderrText;
            EXPECT_TRUE(run.stderrText.empty()) << run.stderrText;
            EXPECT_EQ(run.stdoutText, expectedCpp);
        }
    }

    // 6. Verify invalid --emit mode and CLI edge cases are rejected cleanly.
    const ProcResult badEmit = runCommand({STRIA_BIN_PATH, "build", demoSrc.string(), "--emit", "bogus"});
    EXPECT_NE(badEmit.exitCode, 0);
    EXPECT_FALSE(badEmit.stderrText.empty());
}

TEST(CLibraryEmitTest, HeaderEscapingZeroArrayNonFiniteAndCliDiagnostics)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_clib_edge");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no host C compiler detected";
    }
    const std::string cc = compilers[0];
    const std::string cxx = deriveCxx(cc);
    if (!hasToolAvailable("ar") || !hasToolAvailable(cxx)) {
        GTEST_SKIP() << "missing required archiver 'ar' or C++ compiler '" << cxx << "'";
    }

    constexpr std::string_view kEdgeSrc = R"(module edge

pub const BIG_INF: f64 = 1.0e999
pub const FINITE_VAL: f64 = 3.5

@flat
pub struct ZeroArr {
    empty: [u8; 0],
    tag: i32,
}

@flat
pub struct KwStruct {
    class: i32,
    class_: i32,
    new: i32,
    template: i32,
    operator: i32,
}

pub fn kw_and_slice_collide(class: i32, new: i32, x: Str, x_len: usize, _stria_ret: i32) -> KwStruct {
    KwStruct.{
        class: class + i32.trunc(Slice.len(x)),
        class_: class * 3,
        new: new + i32.trunc(x_len),
        template: _stria_ret,
        operator: class + new,
    }
}

pub fn swap_kw_class(s: KwStruct) -> KwStruct {
    KwStruct.{
        class: s.class_,
        class_: s.class,
        new: s.new,
        template: s.template,
        operator: s.operator,
    }
}

pub fn non_c_abi_str() -> String needs Alloc {
    String.from_str("internal")
}
)";

    const auto edgeSrc = guard.path() / "edge.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(edgeSrc, kEdgeSrc));

    // Emit staticlib and header. Expect a W_CLIB_SKIPPED_FN warning and clean strict C11/C++23 compilation.
    const auto edgeLib = guard.path() / "libedge.a";
    const auto edgeHdr = guard.path() / "edge.h";
    const ProcResult buildEdge = runCommand({
        STRIA_BIN_PATH,
        "build",
        edgeSrc.string(),
        "--emit",
        "staticlib",
        "-o",
        edgeLib.string(),
        "--emit-header",
        edgeHdr.string(),
        "--cc",
        cc,
    });
    ASSERT_EQ(buildEdge.exitCode, 0) << "stderr:\n" << buildEdge.stderrText;
    EXPECT_NE(buildEdge.stderrText.find("W_CLIB_SKIPPED_FN"), std::string::npos) << buildEdge.stderrText;

    std::string edgeHdrText;
    ASSERT_TRUE(readFileBytes(edgeHdr, edgeHdrText));
    EXPECT_NE(edgeHdrText.find("#ifndef STRIA_EDGE_H"), std::string::npos);
    EXPECT_NE(edgeHdrText.find("int32_t class_;"), std::string::npos) << edgeHdrText;
    EXPECT_NE(edgeHdrText.find("int32_t class_1;"), std::string::npos) << edgeHdrText;
    EXPECT_NE(edgeHdrText.find("int32_t new_;"), std::string::npos) << edgeHdrText;
    EXPECT_NE(edgeHdrText.find("int32_t template_;"), std::string::npos) << edgeHdrText;
    EXPECT_NE(edgeHdrText.find("int32_t operator_;"), std::string::npos) << edgeHdrText;
    EXPECT_NE(edgeHdrText.find("size_t x_len_1"), std::string::npos) << edgeHdrText;
    EXPECT_NE(edgeHdrText.find("int32_t p_stria_ret"), std::string::npos) << edgeHdrText;
    EXPECT_EQ(edgeHdrText.find("ZeroArr"), std::string::npos) << edgeHdrText;
    EXPECT_EQ(edgeHdrText.find("[0]"), std::string::npos) << edgeHdrText;
    EXPECT_EQ(edgeHdrText.find("BIG_INF"), std::string::npos) << edgeHdrText;
    EXPECT_NE(edgeHdrText.find("edge_FINITE_VAL"), std::string::npos) << edgeHdrText;
    EXPECT_EQ(edgeHdrText.find("non_c_abi_str"), std::string::npos) << edgeHdrText;

    constexpr std::string_view kEdgeConsumerC = R"(#include "edge.h"
#include <stdio.h>
int main(void)
{
    edge_KwStruct r = edge_kw_and_slice_collide(10, 20, "abcd", 4u, 7u, 99);
    edge_KwStruct s = edge_swap_kw_class(r);
    if (edge_FINITE_VAL != 3.5) {
        return 1;
    }
    printf("%d,%d,%d,%d,%d,%d,%d\n", (int)r.class_, (int)r.class_1, (int)r.new_, (int)r.template_, (int)r.operator_,
           (int)s.class_, (int)s.class_1);
    return 0;
}
)";
    constexpr std::string_view kEdgeConsumerCpp = R"(#include "edge.h"
#include <cstdio>
int main()
{
    const edge_KwStruct r = edge_kw_and_slice_collide(10, 20, "abcd", 4u, 7u, 99);
    const edge_KwStruct s = edge_swap_kw_class(r);
    if (edge_FINITE_VAL != 3.5) {
        return 1;
    }
    std::printf("%d,%d,%d,%d,%d,%d,%d\n", static_cast<int>(r.class_), static_cast<int>(r.class_1),
                static_cast<int>(r.new_), static_cast<int>(r.template_), static_cast<int>(r.operator_),
                static_cast<int>(s.class_), static_cast<int>(s.class_1));
    return 0;
}
)";
    const auto edgeConsumerC = guard.path() / "edge_consumer.c";
    const auto edgeConsumerCpp = guard.path() / "edge_consumer.cpp";
    ASSERT_TRUE(StriaTest::writeTextFile(edgeConsumerC, kEdgeConsumerC));
    ASSERT_TRUE(StriaTest::writeTextFile(edgeConsumerCpp, kEdgeConsumerCpp));

    const auto edgeExeC = guard.path() / "edge_c_bin";
    const ProcResult buildEdgeC = runCommand({
        cc,
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        "-I",
        guard.path().string(),
        edgeConsumerC.string(),
        edgeLib.string(),
        "-lm",
        "-o",
        edgeExeC.string(),
    });
    EXPECT_EQ(buildEdgeC.exitCode, 0) << "C11 edge consumer build stderr:\n" << buildEdgeC.stderrText;
    if (buildEdgeC.exitCode == 0) {
        const ProcResult run = runCommand({edgeExeC.string()});
        EXPECT_EQ(run.exitCode, 0) << run.stderrText;
        EXPECT_EQ(run.stdoutText, "14,30,27,99,30,30,14\n");
    }

    const auto edgeExeCpp = guard.path() / "edge_cpp_bin";
    std::vector<std::string> buildEdgeCppArgs = {
        cxx,
        "-std=c++23",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        "-I",
        guard.path().string(),
        edgeConsumerCpp.string(),
        edgeLib.string(),
        "-lm",
        "-o",
        edgeExeCpp.string(),
    };
    addActiveSanitizerFlags(buildEdgeCppArgs);
    const ProcResult buildEdgeCpp = runCommand(buildEdgeCppArgs);
    EXPECT_EQ(buildEdgeCpp.exitCode, 0) << "C++23 edge consumer build stderr:\n" << buildEdgeCpp.stderrText;
    if (buildEdgeCpp.exitCode == 0) {
        const ProcResult run = runCommand({edgeExeCpp.string()});
        EXPECT_EQ(run.exitCode, 0) << run.stderrText;
        EXPECT_EQ(run.stdoutText, "14,30,27,99,30,30,14\n");
    }

    // Verify reserved C/C++ export prefix sanitization (__123-bad__ -> stria_123_bad).
    const auto badPkgDir = guard.path() / "bad_prefix_pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(badPkgDir / "stria.toml",
                                         "[package]\nname = \"__123-bad__\"\nentry = \"src/main.stria\"\n"));
    ASSERT_TRUE(
        StriaTest::writeTextFile(badPkgDir / "src" / "main.stria", "module main\npub fn ping() -> i32 { 7 }\n"));
    const auto badPrefixC = guard.path() / "bad_prefix.c";
    const auto badPrefixH = guard.path() / "bad_prefix.h";
    const ProcResult badPrefixRes = runCommand({
        STRIA_BIN_PATH,
        "emit-c",
        badPkgDir.string(),
        "--lib",
        "--emit-header",
        badPrefixH.string(),
        "-o",
        badPrefixC.string(),
    });
    ASSERT_EQ(badPrefixRes.exitCode, 0) << badPrefixRes.stderrText;
    std::string badPrefixHdrText;
    ASSERT_TRUE(readFileBytes(badPrefixH, badPrefixHdrText));
    EXPECT_NE(badPrefixHdrText.find("#ifndef STRIA_STRIA_123_BAD_H"), std::string::npos) << badPrefixHdrText;
    EXPECT_NE(badPrefixHdrText.find("int32_t stria_123_bad_ping(void);"), std::string::npos) << badPrefixHdrText;

    // Verify CLI negative cases for --emit-header without library mode and empty paths.
    const auto unusedHdr = guard.path() / "unused.h";
    const ProcResult emitHdrNoLib =
        runCommand({STRIA_BIN_PATH, "emit-c", edgeSrc.string(), "--emit-header", unusedHdr.string()});
    EXPECT_NE(emitHdrNoLib.exitCode, 0);
    EXPECT_FALSE(emitHdrNoLib.stderrText.empty());

    const ProcResult emitHdrEmptyEq =
        runCommand({STRIA_BIN_PATH, "emit-c", edgeSrc.string(), "--lib", "--emit-header="});
    EXPECT_NE(emitHdrEmptyEq.exitCode, 0);
    EXPECT_FALSE(emitHdrEmptyEq.stderrText.empty());

    const ProcResult emitHdrEmptyArg =
        runCommand({STRIA_BIN_PATH, "emit-c", edgeSrc.string(), "--lib", "--emit-header", ""});
    EXPECT_NE(emitHdrEmptyArg.exitCode, 0);
    EXPECT_FALSE(emitHdrEmptyArg.stderrText.empty());

    const ProcResult buildHdrNoLib =
        runCommand({STRIA_BIN_PATH, "build", edgeSrc.string(), "--emit-header", unusedHdr.string()});
    EXPECT_NE(buildHdrNoLib.exitCode, 0);
    EXPECT_FALSE(buildHdrNoLib.stderrText.empty());

    const ProcResult buildHdrEmptyEq =
        runCommand({STRIA_BIN_PATH, "build", edgeSrc.string(), "--emit", "staticlib", "--emit-header="});
    EXPECT_NE(buildHdrEmptyEq.exitCode, 0);
    EXPECT_FALSE(buildHdrEmptyEq.stderrText.empty());

#if defined(__linux__) && defined(__x86_64__)
    // Verify self-hosted compiler parity on edge header, W_CLIB_SKIPPED_FN warning, prefix sanitization, and CLI
    // checks.
    {
        const auto srcRoot = std::filesystem::path(STRIA_SOURCE_DIR);
        const auto projDir = guard.path() / "compiler";
        const auto stdDir = guard.path() / "std";
        std::string copyErr;
        ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "compiler", projDir, copyErr)) << copyErr;
        ASSERT_TRUE(StriaSelfHost::copyDirExcludingCache(srcRoot / "std", stdDir, copyErr)) << copyErr;

        std::filesystem::path gen2Bin;
        std::string selfErr;
        ASSERT_TRUE(StriaSelfHost::buildSelfHostGen2(guard.path(), projDir, cc, gen2Bin, selfErr)) << selfErr;

        const auto selfEdgeDir = guard.path() / "edge_selfhost_out";
        std::error_code selfEc;
        std::filesystem::create_directories(selfEdgeDir, selfEc);
        ASSERT_FALSE(selfEc);
        const auto selfEdgeC = selfEdgeDir / "edge_selfhost.c";
        const auto selfEdgeH = selfEdgeDir / "edge.h";
        const ProcResult selfEdgeRes = runCommand({
            gen2Bin.string(),
            "emit-c",
            edgeSrc.string(),
            "--lib",
            "--emit-header",
            selfEdgeH.string(),
            "-o",
            selfEdgeC.string(),
        });
        ASSERT_EQ(selfEdgeRes.exitCode, 0) << selfEdgeRes.stderrText;
        EXPECT_NE(selfEdgeRes.stderrText.find("W_CLIB_SKIPPED_FN"), std::string::npos) << selfEdgeRes.stderrText;
        std::string selfEdgeHdrText;
        ASSERT_TRUE(readFileBytes(selfEdgeH, selfEdgeHdrText));
        EXPECT_EQ(selfEdgeHdrText, edgeHdrText);

        const auto selfEdgeObj = selfEdgeDir / "edge_selfhost.o";
        std::vector<std::string> selfEdgeObjArgs = {
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror=implicit-function-declaration",
            "-c",
            selfEdgeC.string(),
            "-o",
            selfEdgeObj.string(),
        };
        addActiveSanitizerFlags(selfEdgeObjArgs);
        const ProcResult selfEdgeObjRes = runCommand(selfEdgeObjArgs);
        EXPECT_EQ(selfEdgeObjRes.exitCode, 0) << "selfhost edge C TU compile stderr:\n" << selfEdgeObjRes.stderrText;
        if (selfEdgeObjRes.exitCode == 0) {
            const auto selfEdgeExeC = selfEdgeDir / "edge_selfhost_c_bin";
            std::vector<std::string> selfEdgeCArgs = {
                cc,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                "-I",
                selfEdgeDir.string(),
                edgeConsumerC.string(),
                selfEdgeObj.string(),
                "-lm",
                "-o",
                selfEdgeExeC.string(),
            };
            addActiveSanitizerFlags(selfEdgeCArgs);
            const ProcResult buildSelfC = runCommand(selfEdgeCArgs);
            EXPECT_EQ(buildSelfC.exitCode, 0) << "C11 selfhost edge build stderr:\n" << buildSelfC.stderrText;
            if (buildSelfC.exitCode == 0) {
                const ProcResult run = runCommand({selfEdgeExeC.string()});
                EXPECT_EQ(run.exitCode, 0) << run.stderrText;
                EXPECT_EQ(run.stdoutText, "14,30,27,99,30,30,14\n");
            }

            const auto selfEdgeExeCpp = selfEdgeDir / "edge_selfhost_cpp_bin";
            std::vector<std::string> selfEdgeCppArgs = {
                cxx,
                "-std=c++23",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                "-I",
                selfEdgeDir.string(),
                edgeConsumerCpp.string(),
                selfEdgeObj.string(),
                "-lm",
                "-o",
                selfEdgeExeCpp.string(),
            };
            addActiveSanitizerFlags(selfEdgeCppArgs);
            const ProcResult buildSelfCpp = runCommand(selfEdgeCppArgs);
            EXPECT_EQ(buildSelfCpp.exitCode, 0) << "C++23 selfhost edge build stderr:\n" << buildSelfCpp.stderrText;
            if (buildSelfCpp.exitCode == 0) {
                const ProcResult run = runCommand({selfEdgeExeCpp.string()});
                EXPECT_EQ(run.exitCode, 0) << run.stderrText;
                EXPECT_EQ(run.stdoutText, "14,30,27,99,30,30,14\n");
            }
        }

        const auto selfBadC = guard.path() / "bad_prefix_selfhost.c";
        const auto selfBadH = guard.path() / "bad_prefix_selfhost.h";
        const ProcResult selfBadRes = runCommand({
            gen2Bin.string(),
            "emit-c",
            badPkgDir.string(),
            "--lib",
            "--emit-header",
            selfBadH.string(),
            "-o",
            selfBadC.string(),
        });
        ASSERT_EQ(selfBadRes.exitCode, 0) << selfBadRes.stderrText;
        std::string selfBadHdrText;
        ASSERT_TRUE(readFileBytes(selfBadH, selfBadHdrText));
        EXPECT_EQ(selfBadHdrText, badPrefixHdrText);

        const ProcResult selfNoLib =
            runCommand({gen2Bin.string(), "emit-c", edgeSrc.string(), "--emit-header", unusedHdr.string()});
        EXPECT_NE(selfNoLib.exitCode, 0);
        EXPECT_FALSE(selfNoLib.stderrText.empty());

        const ProcResult selfEmptyEq =
            runCommand({gen2Bin.string(), "emit-c", edgeSrc.string(), "--lib", "--emit-header="});
        EXPECT_NE(selfEmptyEq.exitCode, 0);
        EXPECT_FALSE(selfEmptyEq.stderrText.empty());

        const ProcResult selfEmptyArg =
            runCommand({gen2Bin.string(), "emit-c", edgeSrc.string(), "--lib", "--emit-header", ""});
        EXPECT_NE(selfEmptyArg.exitCode, 0);
        EXPECT_FALSE(selfEmptyArg.stderrText.empty());

        const ProcResult selfUnknownFlag = runCommand({gen2Bin.string(), "emit-c", "--bogus", edgeSrc.string()});
        EXPECT_NE(selfUnknownFlag.exitCode, 0);
        EXPECT_FALSE(selfUnknownFlag.stderrText.empty());
    }
#endif
}

} // namespace CLibraryEmitDetail
