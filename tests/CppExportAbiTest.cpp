// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace CppExportAbiDetail {

using StriaSelfHost::addActiveSanitizerFlags;
using StriaSelfHost::readFileBytes;
using StriaTest::ProcResult;
using StriaTest::runCommand;

std::vector<std::string> detectCxxCompilers()
{
    std::vector<std::string> compilers;
    if constexpr (StriaTest::kSanitizersActive) {
#if defined(__clang__)
        if (StriaTest::hasExecutableInPath("clang++")) {
            compilers.emplace_back("clang++");
        } else if (StriaTest::hasExecutableInPath("g++")) {
            compilers.emplace_back("g++");
        }
#else
        if (StriaTest::hasExecutableInPath("g++")) {
            compilers.emplace_back("g++");
        } else if (StriaTest::hasExecutableInPath("clang++")) {
            compilers.emplace_back("clang++");
        }
#endif
    } else {
        if (StriaTest::hasExecutableInPath("g++")) {
            compilers.emplace_back("g++");
        }
        if (StriaTest::hasExecutableInPath("clang++")) {
            compilers.emplace_back("clang++");
        }
    }
    if (compilers.empty()) {
        if (const char* cxxEnv = std::getenv("CXX"); cxxEnv != nullptr && StriaTest::hasExecutableInPath(cxxEnv)) {
            compilers.emplace_back(cxxEnv);
        } else if (StriaTest::hasExecutableInPath("c++")) {
            compilers.emplace_back("c++");
        }
    }
    return compilers;
}

constexpr std::string_view kStatefulLibSrc = R"(module stateful

pub const MAX_ITEMS: usize = 64usize

pub enum StoreErr {
    Empty,
    Negative,
    OutOfBounds,
}

@flat
pub struct CalcErr {
    code: i32,
}

@flat
pub struct Stats {
    count: usize,
    sum: i32,
}

pub struct Store {
    items: Vec[i32],
    label: String,
}

impl Store {
    @export
    pub fn create(label: Str) -> Store needs Alloc {
        Store.{
            items: Vec.[i32].new(),
            label: String.from_str(label),
        }
    }

    @export
    pub fn try_create(label: Str, initial: i32) -> Store needs Alloc fails StoreErr {
        if initial < 0 {
            fail StoreErr.Negative
        }
        var items = Vec.[i32].new()
        Vec.push(inout items, initial)
        Store.{
            items: move items,
            label: String.from_str(label),
        }
    }

    @export
    pub fn push(inout self: Store, v: i32) needs Alloc {
        Vec.push(inout self.items, v)
    }

    @export
    pub fn push_slice(inout self: Store, xs: view [i32]) needs Alloc {
        for i in 0usize..Slice.len(xs) {
            Vec.push(inout self.items, xs[i])
        }
    }

    @export
    pub fn scale_inplace(inout self: Store, xs: view mut [i32], factor: i32) {
        let bias = i32.trunc(Vec.len(self.items))
        for i in 0usize..Slice.len(xs) {
            xs[i] = (xs[i] * factor) + bias
        }
    }

    @export
    pub fn append_label(inout self: Store, suffix: Str) needs Alloc {
        String.push_str(inout self.label, suffix)
    }

    @export
    pub fn len(in self: Store) -> usize {
        Vec.len(self.items)
    }

    @export
    pub fn label_len(in self: Store) -> usize {
        String.len(in self.label)
    }

    @export
    pub fn stats(in self: Store) -> Stats {
        var acc: i32 = 0
        for i in 0usize..Vec.len(self.items) {
            acc = acc + self.items[i]
        }
        Stats.{
            count: Vec.len(self.items),
            sum: acc,
        }
    }

    @export
    pub fn validate(in self: Store) fails StoreErr {
        if Vec.len(self.items) == 0usize {
            fail StoreErr.Empty
        }
        for i in 0usize..Vec.len(self.items) {
            if self.items[i] < 0 {
                fail StoreErr.Negative
            }
        }
    }

    @export
    pub fn checked_at(in self: Store, idx: usize) -> i32 fails StoreErr {
        if idx >= Vec.len(self.items) {
            fail StoreErr.OutOfBounds
        }
        self.items[idx]
    }

    @export
    pub fn for_each(in self: Store, cb: CFn[fn(i32, CPtr[mut ()])], ud: CPtr[mut ()]) needs Ffi {
        for i in 0usize..Vec.len(self.items) {
            cb(self.items[i], ud)
        }
    }

    @export
    pub fn map_sum(in self: Store, cb: CFn[fn(i32, CPtr[mut ()]) -> i32], ud: CPtr[mut ()]) -> i32 needs Ffi {
        var acc: i32 = 0
        for i in 0usize..Vec.len(self.items) {
            acc = acc + cb(self.items[i], ud)
        }
        acc
    }

    @export
    pub fn into_total(move self: Store) -> i32 {
        var acc: i32 = 0
        for i in 0usize..Vec.len(self.items) {
            acc = acc + self.items[i]
        }
        acc + i32.trunc(String.len(in self.label))
    }
}

@export
pub fn make_store_with(label: Str, xs: view [i32]) -> Store needs Alloc {
    var s = Store.create(label)
    Store.push_slice(inout s, xs)
    move s
}

@export
pub fn peek_sum(in s: Store) -> i32 {
    Store.stats(in s).sum
}

@export
pub fn merge_into(inout dst: Store, move src: Store) needs Alloc {
    for i in 0usize..Vec.len(src.items) {
        Vec.push(inout dst.items, src.items[i])
    }
    String.push_str(inout dst.label, String.as_str(src.label))
}

@export
pub fn divide_checked(a: i32, b: i32) -> i32 fails CalcErr {
    if b == 0 {
        fail CalcErr.{ code: 1 }
    }
    a / b
}

@export
pub fn check_positive(x: i32) fails CalcErr {
    if x <= 0 {
        fail CalcErr.{ code: 2 }
    }
}

@export
pub fn apply_bytes_cb(xs: view [i32], cb: CFn[fn(i32, CPtr[mut u8]) -> i32], ud: CPtr[mut u8]) -> i32 needs Ffi {
    var acc: i32 = 0
    for i in 0usize..Slice.len(xs) {
        acc = acc + cb(xs[i], ud)
    }
    acc
}
)";

constexpr std::string_view kC11ConsumerSrc = R"(#include "stateful.h"

#include <stdio.h>
#include <string.h>

typedef struct VisitCtx {
    int32_t acc;
    int32_t count;
} VisitCtx;

static void visit_item(int32_t v, void* ud)
{
    VisitCtx* ctx = (VisitCtx*)ud;
    ctx->acc += v;
    ctx->count += 1;
}

static int32_t double_plus(int32_t v, void* ud)
{
    int32_t* delta = (int32_t*)ud;
    return (v * 2) + (*delta);
}

static int32_t byte_scale(int32_t v, uint8_t* ud)
{
    return v * (int32_t)(*ud);
}

int main(int argc, char** argv)
{
    if (argc > 1 && strcmp(argv[1], "--alias-trap") == 0) {
        stateful_Store* s = stateful_Store_create("a", 1u);
        stateful_merge_into(s, s);
        stateful_Store_destroy(s);
        return 0;
    }

    if (stateful_MAX_ITEMS != 64u) {
        return 1;
    }

    stateful_Store_destroy(NULL);

    stateful_Result_Store_StoreErr bad = stateful_Store_try_create("bad", 3u, -5);
    if (bad.ok || bad.value != NULL || bad.error != stateful_StoreErr_Negative) {
        return 2;
    }

    stateful_Result_Store_StoreErr ok = stateful_Store_try_create("st", 2u, 10);
    if (!ok.ok || ok.value == NULL) {
        return 3;
    }
    stateful_Store* store = ok.value;

    stateful_Store_push(store, 20);
    int32_t extra[2] = {30, 40};
    stateful_Store_push_slice(store, extra, 2u);
    stateful_Store_push_slice(store, NULL, 0u);
    stateful_Store_append_label(store, NULL, 0u);
    stateful_Store_append_label(store, "ria", 3u);

    int32_t buf[2] = {1, 2};
    stateful_Store_scale_inplace(store, buf, 2u, 3);
    if (buf[0] != 7 || buf[1] != 10) {
        stateful_Store_destroy(store);
        return 4;
    }

    stateful_Result_void_StoreErr vr = stateful_Store_validate(store);
    if (!vr.ok) {
        stateful_Store_destroy(store);
        return 5;
    }

    stateful_Result_i32_StoreErr at_ok = stateful_Store_checked_at(store, 2u);
    stateful_Result_i32_StoreErr at_bad = stateful_Store_checked_at(store, 99u);
    if (!at_ok.ok || at_ok.value != 30 || at_bad.ok || at_bad.error != stateful_StoreErr_OutOfBounds) {
        stateful_Store_destroy(store);
        return 6;
    }

    VisitCtx vctx = {0, 0};
    stateful_Store_for_each(store, visit_item, &vctx);
    int32_t delta = 1;
    int32_t mapped = stateful_Store_map_sum(store, double_plus, &delta);

    int32_t tail_vals[2] = {5, 6};
    stateful_Store* other = stateful_make_store_with("!", 1u, tail_vals, 2u);
    if (other == NULL || stateful_peek_sum(other) != 11) {
        stateful_Store_destroy(other);
        stateful_Store_destroy(store);
        return 7;
    }

    stateful_merge_into(store, other);
    /* `other` is consumed and freed by merge_into. */

    stateful_Stats st = stateful_Store_stats(store);
    int32_t total = stateful_Store_into_total(store);
    /* `store` is consumed and freed by into_total. */

    stateful_Result_i32_CalcErr div_ok = stateful_divide_checked(42, 6);
    stateful_Result_i32_CalcErr div_err = stateful_divide_checked(42, 0);
    stateful_Result_void_CalcErr pos_ok = stateful_check_positive(5);
    stateful_Result_void_CalcErr pos_err = stateful_check_positive(0);
    if (!div_ok.ok || div_ok.value != 7 || div_err.ok || div_err.error.code != 1 || !pos_ok.ok || pos_err.ok
        || pos_err.error.code != 2) {
        return 8;
    }

    uint8_t mul = 4u;
    int32_t bsum = stateful_apply_bytes_cb(tail_vals, 2u, byte_scale, &mul);

    printf("visit=%d/%d map=%d stats=%zu/%d total=%d bsum=%d\n",
           (int)vctx.acc,
           (int)vctx.count,
           (int)mapped,
           st.count,
           (int)st.sum,
           (int)total,
           (int)bsum);
    return 0;
}
)";

constexpr std::string_view kCpp23ConsumerSrc = R"(#ifdef INCLUDE_BOTH_C_FIRST
#include "stateful.h"
#include "stateful.hpp"
#elif defined(INCLUDE_BOTH_CPP_FIRST)
#include "stateful.hpp"
#include "stateful.h"
#else
#include "stateful.hpp"
#endif

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <expected>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

static_assert(!std::is_copy_constructible_v<stateful::Store>);
static_assert(!std::is_copy_assignable_v<stateful::Store>);
static_assert(std::is_move_constructible_v<stateful::Store>);
static_assert(std::is_nothrow_move_constructible_v<stateful::Store>);
static_assert(std::is_move_assignable_v<stateful::Store>);
static_assert(std::is_nothrow_move_assignable_v<stateful::Store>);

int main(int argc, char** argv)
{
    if (argc > 1 && std::strcmp(argv[1], "--alias-trap") == 0) {
        auto s = stateful::Store::create("a");
        stateful::merge_into(s, std::move(s));
        return 0;
    }

    if (stateful::MAX_ITEMS != 64u) {
        return 1;
    }

    stateful::Store emptyHandle;
    if (static_cast<bool>(emptyHandle) || emptyHandle.raw() != nullptr || emptyHandle.get() != nullptr) {
        return 2;
    }

    auto bad = stateful::Store::try_create("bad", -5);
    if (bad.has_value() || bad.error() != stateful_StoreErr_Negative) {
        return 3;
    }

    auto ok = stateful::Store::try_create("st", 10);
    if (!ok.has_value() || !static_cast<bool>(*ok)) {
        return 4;
    }
    stateful::Store moved = std::move(*ok);
    if (static_cast<bool>(*ok) || !static_cast<bool>(moved)) {
        return 5;
    }

    stateful::Store store;
    store = std::move(moved);
    if (static_cast<bool>(moved) || !static_cast<bool>(store)) {
        return 6;
    }

    // Self-move-assignment and self-reset must leave the handle intact.
    {
        auto* beforePtr = store.raw();
        stateful::Store& selfRef = store;
        store = std::move(selfRef);
        store.reset(store.raw());
        if (!static_cast<bool>(store) || store.raw() != beforePtr) {
            return 16;
        }
    }

    store.push(20);
    const std::vector<int32_t> extra{30, 40};
    store.push_slice(extra);
    store.push_slice(std::span<const int32_t>{});
    store.append_label(std::string_view{});
    store.append_label("ria");

    std::array<int32_t, 2> buf{1, 2};
    store.scale_inplace(buf, 3);
    if (buf[0] != 7 || buf[1] != 10) {
        return 7;
    }

    const std::expected<void, stateful::StoreErr> vr = store.validate();
    if (!vr.has_value()) {
        return 8;
    }

    const auto atOk = store.checked_at(2u);
    const auto atBad = store.checked_at(99u);
    if (!atOk.has_value() || *atOk != 30 || atBad.has_value() || atBad.error() != stateful_StoreErr_OutOfBounds) {
        return 9;
    }

    // Empty store triggers Empty error on validate.
    {
        auto emptyStore = stateful::Store::create("");
        const auto ev = emptyStore.validate();
        if (ev.has_value() || ev.error() != stateful_StoreErr_Empty) {
            return 10;
        }
        emptyStore.reset();
        if (static_cast<bool>(emptyStore)) {
            return 11;
        }
    }

    // Capturing lambdas (mutable rvalue and const lvalue) for callbacks.
    int32_t visitAcc = 0;
    int32_t visitCount = 0;
    store.for_each([&](int32_t v) {
        visitAcc += v;
        ++visitCount;
    });

    int32_t delta = 1;
    const auto mapFn = [delta](int32_t v) -> int32_t { return (v * 2) + delta; };
    const int32_t mapped = store.map_sum(mapFn);

    const std::array<int32_t, 2> tailVals{5, 6};
    auto other = stateful::make_store_with("!", tailVals);
    if (!static_cast<bool>(other) || stateful::peek_sum(other) != 11) {
        return 12;
    }

    stateful::merge_into(store, std::move(other));
    if (static_cast<bool>(other)) {
        return 13;
    }

    const stateful::Stats st = store.stats();
    const int32_t total = std::move(store).into_total();
    if (static_cast<bool>(store)) {
        return 14;
    }

    const auto divOk = stateful::divide_checked(42, 6);
    const auto divErr = stateful::divide_checked(42, 0);
    const auto posOk = stateful::check_positive(5);
    const auto posErr = stateful::check_positive(0);
    if (!divOk.has_value() || *divOk != 7 || divErr.has_value() || divErr.error().code != 1 || !posOk.has_value()
        || posErr.has_value() || posErr.error().code != 2) {
        return 15;
    }

    int32_t mul = 4;
    const int32_t bsum = stateful::apply_bytes_cb(tailVals, [mul](int32_t v) -> int32_t { return v * mul; });

    std::printf("visit=%d/%d map=%d stats=%zu/%d total=%d bsum=%d\n",
                static_cast<int>(visitAcc),
                static_cast<int>(visitCount),
                static_cast<int>(mapped),
                st.count,
                static_cast<int>(st.sum),
                static_cast<int>(total),
                static_cast<int>(bsum));
    return 0;
}
)";

TEST(CppExportAbiTest, OpaqueHandlesSlicesErrorsCallbacksC11AndCpp23)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_cpp_export_abi");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto cCompilers = StriaTest::detectCCompilers();
    const auto cxxCompilers = detectCxxCompilers();
    if (cCompilers.empty() || cxxCompilers.empty() || !StriaTest::hasExecutableInPath("ar")) {
        GTEST_SKIP() << "missing required C/C++ compiler or archiver 'ar'";
    }
    const std::string cc = cCompilers[0];

    const auto libSrc = guard.path() / "stateful.stria";
    const auto cConsumer = guard.path() / "consumer.c";
    const auto cppConsumer = guard.path() / "consumer.cpp";
    ASSERT_TRUE(StriaTest::writeTextFile(libSrc, kStatefulLibSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(cConsumer, kC11ConsumerSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(cppConsumer, kCpp23ConsumerSrc));

    const auto bootDir = guard.path() / "boot";
    std::error_code ec;
    std::filesystem::create_directories(bootDir, ec);
    ASSERT_FALSE(ec);

    const auto bootLib = bootDir / "libstateful.a";
    const auto bootH = bootDir / "stateful.h";
    const auto bootHpp = bootDir / "stateful.hpp";
    const ProcResult bootBuild = runCommand({
        STRIA_BOOTSTRAP_BIN_PATH,
        "build",
        libSrc.string(),
        "--emit",
        "staticlib",
        "-o",
        bootLib.string(),
        "--emit-header",
        bootH.string(),
        "--emit-cpp-header",
        bootHpp.string(),
        "--cc",
        cc,
    });
    ASSERT_EQ(bootBuild.exitCode, 0) << "bootstrap staticlib build stderr:\n" << bootBuild.stderrText;
    EXPECT_TRUE(bootBuild.stderrText.empty()) << bootBuild.stderrText;
    ASSERT_TRUE(std::filesystem::exists(bootLib));
    ASSERT_TRUE(std::filesystem::exists(bootH));
    ASSERT_TRUE(std::filesystem::exists(bootHpp));

    // Also verify emit-c --lib --emit-cpp-header works standalone (without --emit-header) and matches build .hpp.
    const auto standaloneC = guard.path() / "standalone.c";
    const auto standaloneHpp = guard.path() / "standalone.hpp";
    const ProcResult bootEmitStandalone = runCommand({
        STRIA_BOOTSTRAP_BIN_PATH,
        "emit-c",
        libSrc.string(),
        "--lib",
        "--emit-cpp-header",
        standaloneHpp.string(),
        "-o",
        standaloneC.string(),
    });
    ASSERT_EQ(bootEmitStandalone.exitCode, 0) << bootEmitStandalone.stderrText;
    std::string bootHText;
    std::string bootHppText;
    std::string standaloneHppText;
    ASSERT_TRUE(readFileBytes(bootH, bootHText));
    ASSERT_TRUE(readFileBytes(bootHpp, bootHppText));
    ASSERT_TRUE(readFileBytes(standaloneHpp, standaloneHppText));
    EXPECT_EQ(bootHppText, standaloneHppText);
    EXPECT_NE(bootHText.find("typedef struct stateful_Store stateful_Store;"), std::string::npos) << bootHText;
    EXPECT_NE(bootHText.find("void stateful_Store_destroy(stateful_Store* handle);"), std::string::npos) << bootHText;
    EXPECT_NE(bootHppText.find("namespace stateful {"), std::string::npos) << bootHppText;
    EXPECT_NE(bootHppText.find("std::expected<Store, StoreErr>"), std::string::npos) << bootHppText;
    EXPECT_NE(bootHppText.find("std::expected<void, StoreErr>"), std::string::npos) << bootHppText;
    EXPECT_NE(bootHppText.find("std::span<const int32_t>"), std::string::npos) << bootHppText;
    EXPECT_NE(bootHppText.find("std::span<int32_t>"), std::string::npos) << bootHppText;
    EXPECT_NE(bootHppText.find("std::string_view"), std::string::npos) << bootHppText;

    // Also verify --emit cdylib --emit-cpp-header emits byte-identical .hpp to staticlib.
    {
        const auto cdylibOut = bootDir / "libstateful.so";
        const auto cdylibHpp = bootDir / "stateful_cdylib.hpp";
        const ProcResult cdylibBuild = runCommand({
            STRIA_BOOTSTRAP_BIN_PATH,
            "build",
            libSrc.string(),
            "--emit",
            "cdylib",
            "-o",
            cdylibOut.string(),
            "--emit-cpp-header",
            cdylibHpp.string(),
            "--cc",
            cc,
        });
        ASSERT_EQ(cdylibBuild.exitCode, 0) << "bootstrap cdylib build stderr:\n" << cdylibBuild.stderrText;
        std::string cdylibHppText;
        ASSERT_TRUE(readFileBytes(cdylibHpp, cdylibHppText));
        EXPECT_EQ(cdylibHppText, bootHppText);
    }

    const std::string expectedOut = "visit=100/4 map=204 stats=6/111 total=117 bsum=44\n";

    // Strict C11 consumer against bootstrap staticlib.
    {
        const auto exeC = bootDir / "c11_consumer";
        std::vector<std::string> args = {
            cc,        "-std=c11", "-Wall",          "-Wextra",          "-Wpedantic",
            "-Werror", "-I",       bootDir.string(), cConsumer.string(), bootLib.string(),
            "-lm",     "-o",       exeC.string(),
        };
        addActiveSanitizerFlags(args);
        const ProcResult buildRes = runCommand(args);
        ASSERT_EQ(buildRes.exitCode, 0) << "C11 consumer build stderr:\n" << buildRes.stderrText;
        const ProcResult runRes = runCommand({exeC.string()});
        EXPECT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, expectedOut);

        const ProcResult aliasTrap = runCommand({exeC.string(), "--alias-trap"});
        EXPECT_NE(aliasTrap.exitCode, 0);
        EXPECT_NE(aliasTrap.stderrText.find("aliased handle arguments"), std::string::npos) << aliasTrap.stderrText;
    }

    // Strict C++23 consumer compiled with every available C++ compiler (g++ and clang++),
    // testing standalone .hpp, .h + .hpp, and .hpp + .h include orders.
    for (size_t cxxIdx = 0; cxxIdx < cxxCompilers.size(); ++cxxIdx) {
        const std::string& cxx = cxxCompilers[cxxIdx];
        const std::vector<std::pair<std::string, std::string>> modes = {
            {"standalone", ""},
            {"c_first", "-DINCLUDE_BOTH_C_FIRST"},
            {"cpp_first", "-DINCLUDE_BOTH_CPP_FIRST"},
        };
        for (const auto& [tag, defFlag] : modes) {
            const auto exeCpp = bootDir / ("cpp23_" + std::to_string(cxxIdx) + "_" + tag);
            std::vector<std::string> args = {
                cxx, "-std=c++23", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            };
            if (!defFlag.empty()) {
                args.push_back(defFlag);
            }
            args.push_back("-I");
            args.push_back(bootDir.string());
            args.push_back(cppConsumer.string());
            args.push_back(bootLib.string());
            args.push_back("-lm");
            args.push_back("-o");
            args.push_back(exeCpp.string());
            addActiveSanitizerFlags(args);
            const ProcResult buildRes = runCommand(args);
            ASSERT_EQ(buildRes.exitCode, 0) << "C++23 (" << cxx << ", " << tag << ") stderr:\n" << buildRes.stderrText;
            const ProcResult runRes = runCommand({exeCpp.string()});
            EXPECT_EQ(runRes.exitCode, 0) << runRes.stderrText;
            EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
            EXPECT_EQ(runRes.stdoutText, expectedOut);
            if (tag == "standalone") {
                const ProcResult aliasTrap = runCommand({exeCpp.string(), "--alias-trap"});
                EXPECT_NE(aliasTrap.exitCode, 0);
                EXPECT_NE(aliasTrap.stderrText.find("aliased handle arguments"), std::string::npos)
                    << aliasTrap.stderrText;
            }
        }
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    // Self-hosted compiler full parity: staticlib, C header, C++23 header, and strict C11/C++23 consumers.
    {
        const auto selfHost = StriaTest::ensureSelfHostNative();
        ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
        const std::filesystem::path& selfHostBin = selfHost->native;

        const auto selfDir = guard.path() / "selfhost";
        std::filesystem::create_directories(selfDir, ec);
        ASSERT_FALSE(ec);

        const auto selfLib = selfDir / "libstateful.a";
        const auto selfH = selfDir / "stateful.h";
        const auto selfHpp = selfDir / "stateful.hpp";
        const ProcResult selfBuild = runCommand({
            selfHostBin.string(),
            "build",
            libSrc.string(),
            "--emit",
            "staticlib",
            "-o",
            selfLib.string(),
            "--emit-header",
            selfH.string(),
            "--emit-cpp-header",
            selfHpp.string(),
            "--cc",
            cc,
        });
        ASSERT_EQ(selfBuild.exitCode, 0) << "selfhost build stderr:\n" << selfBuild.stderrText;
        EXPECT_TRUE(selfBuild.stderrText.empty()) << selfBuild.stderrText;
        ASSERT_TRUE(std::filesystem::exists(selfLib));
        ASSERT_TRUE(std::filesystem::exists(selfH));
        ASSERT_TRUE(std::filesystem::exists(selfHpp));

        std::string selfHText;
        std::string selfHppText;
        ASSERT_TRUE(readFileBytes(selfH, selfHText));
        ASSERT_TRUE(readFileBytes(selfHpp, selfHppText));
        EXPECT_EQ(selfHText, bootHText);
        EXPECT_EQ(selfHppText, bootHppText);

        // Also check self-hosted emit-c --lib --emit-cpp-header standalone.
        const auto selfStandaloneC = selfDir / "standalone.c";
        const auto selfStandaloneHpp = selfDir / "standalone.hpp";
        const ProcResult selfEmit = runCommand({
            selfHostBin.string(),
            "emit-c",
            libSrc.string(),
            "--lib",
            "--emit-cpp-header",
            selfStandaloneHpp.string(),
            "-o",
            selfStandaloneC.string(),
        });
        ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
        std::string selfStandaloneHppText;
        ASSERT_TRUE(readFileBytes(selfStandaloneHpp, selfStandaloneHppText));
        EXPECT_EQ(selfStandaloneHppText, bootHppText);

        const auto selfExeC = selfDir / "self_c11_consumer";
        std::vector<std::string> linkC = {
            cc,        "-std=c11", "-Wall",           "-Wextra",          "-Wpedantic",
            "-Werror", "-I",       selfDir.string(),  cConsumer.string(), selfLib.string(),
            "-lm",     "-o",       selfExeC.string(),
        };
        addActiveSanitizerFlags(linkC);
        const ProcResult buildC = runCommand(linkC);
        ASSERT_EQ(buildC.exitCode, 0) << "selfhost C11 consumer build stderr:\n" << buildC.stderrText;
        const ProcResult runC = runCommand({selfExeC.string()});
        EXPECT_EQ(runC.exitCode, 0) << runC.stderrText;
        EXPECT_TRUE(runC.stderrText.empty()) << runC.stderrText;
        EXPECT_EQ(runC.stdoutText, expectedOut);

        for (size_t cxxIdx = 0; cxxIdx < cxxCompilers.size(); ++cxxIdx) {
            const std::string& cxx = cxxCompilers[cxxIdx];
            const auto selfExeCpp = selfDir / ("self_cpp23_" + std::to_string(cxxIdx));
            std::vector<std::string> linkCpp = {
                cxx,
                "-std=c++23",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                "-I",
                selfDir.string(),
                cppConsumer.string(),
                selfLib.string(),
                "-lm",
                "-o",
                selfExeCpp.string(),
            };
            addActiveSanitizerFlags(linkCpp);
            const ProcResult buildCpp = runCommand(linkCpp);
            ASSERT_EQ(buildCpp.exitCode, 0) << "selfhost C++23 (" << cxx << ") build stderr:\n" << buildCpp.stderrText;
            const ProcResult runCpp = runCommand({selfExeCpp.string()});
            EXPECT_EQ(runCpp.exitCode, 0) << runCpp.stderrText;
            EXPECT_TRUE(runCpp.stderrText.empty()) << runCpp.stderrText;
            EXPECT_EQ(runCpp.stdoutText, expectedOut);
        }
    }
#endif
}

TEST(CppExportAbiTest, EdgeCasesAlignmentAtomicsCollisionsAndExclusion)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_cpp_export_edge");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto cCompilers = StriaTest::detectCCompilers();
    const auto cxxCompilers = detectCxxCompilers();
    if (cCompilers.empty() || cxxCompilers.empty() || !StriaTest::hasExecutableInPath("ar")) {
        GTEST_SKIP() << "missing required C/C++ compiler or archiver 'ar'";
    }
    const std::string cc = cCompilers[0];

    constexpr std::string_view kEdgeLibSrc = R"(module edge

pub struct Counter {
    val: Atomic[i32],
}

impl Counter {
    @export
    pub fn create(initial: i32) -> Counter {
        Counter.{ val: Atomic.[i32].new(initial) }
    }

    @export
    pub fn inc(in self: Counter, delta: i32) -> i32 {
        Atomic.fetch_add(self.val, delta, .seq_cst) + delta
    }

    @export
    pub fn load(in self: Counter) -> i32 {
        Atomic.load(self.val, .seq_cst)
    }
}

@align(64)
pub struct AlignedBox {
    items: Vec[i32],
    tag: i64,
}

impl AlignedBox {
    @export
    pub fn create(tag: i64) -> AlignedBox needs Alloc {
        var xs = Vec.[i32].new()
        Vec.push(inout xs, i32.trunc(tag))
        AlignedBox.{ items: move xs, tag: tag }
    }

    @export
    pub fn tag(in self: AlignedBox) -> i64 {
        self.tag
    }

    @export
    pub fn into_tag(move self: AlignedBox) -> i64 {
        self.tag + i64.from(self.items[0usize])
    }
}

pub struct Widget {
    data: Vec[i32],
}

impl Widget {
    @export
    pub fn create(v: i32) -> Widget needs Alloc {
        var xs = Vec.[i32].new()
        Vec.push(inout xs, v)
        Widget.{ data: move xs }
    }

    @export
    pub fn class(in self: Widget) -> i32 {
        self.data[0usize] + 1
    }

    @export
    pub fn reset(in self: Widget, x: i32) -> i32 {
        self.data[0usize] + x
    }

    @export
    pub fn m_ptr(in self: Widget) -> i32 {
        self.data[0usize] + 2
    }

    @export
    pub fn from_raw(in self: Widget, x: i32) -> i32 {
        self.data[0usize] + x + 3
    }

    @export
    pub fn raw(in self: Widget) -> i32 {
        self.data[0usize] + 4
    }

    @export
    pub fn raw_(in self: Widget) -> i32 {
        self.data[0usize] + 5
    }
}

@flat
pub struct Result_i32_i32 {
    x: i32,
}

@export
pub fn fallible_pair(v: i32) -> i32 fails i32 {
    if v < 0 {
        fail -v
    }
    v * 2
}

// Collides with synthesized edge_Widget_destroy and must be skipped with a warning.
pub fn Widget_destroy() {
}

pub linear struct MustConsume {
    v: i32,
}

pub view struct BorrowView {
    s: Str,
}
)";

    constexpr std::string_view kEdgeC11Src = R"(#include "edge.h"

#include <stdint.h>
#include <stdio.h>

int main(void)
{
    edge_Counter* c = edge_Counter_create(10);
    int32_t v1 = edge_Counter_inc(c, 5);
    int32_t v2 = edge_Counter_load(c);
    edge_Counter_destroy(c);

    edge_AlignedBox* ab = edge_AlignedBox_create(42);
    if (((uintptr_t)ab % 64u) != 0u) {
        edge_AlignedBox_destroy(ab);
        return 1;
    }
    int64_t t1 = edge_AlignedBox_tag(ab);
    int64_t t2 = edge_AlignedBox_into_tag(ab);

    edge_Widget* w = edge_Widget_create(10);
    int32_t wsum = edge_Widget_class(w) + edge_Widget_reset(w, 1) + edge_Widget_m_ptr(w) + edge_Widget_from_raw(w, 1)
        + edge_Widget_raw(w) + edge_Widget_raw_(w);
    edge_Widget_destroy(w);

    edge_Result_i32_i32_1 r_ok = edge_fallible_pair(7);
    edge_Result_i32_i32_1 r_err = edge_fallible_pair(-3);
    if (!r_ok.ok || r_ok.value != 14 || r_err.ok || r_err.error != 3) {
        return 2;
    }

    printf("c=%d/%d a=%lld/%lld w=%d\n", (int)v1, (int)v2, (long long)t1, (long long)t2, (int)wsum);
    return 0;
}
)";

    constexpr std::string_view kEdgeCpp23Src = R"(#include "edge.hpp"

#include <cstdint>
#include <cstdio>

int main()
{
    auto c = edge::Counter::create(10);
    const int32_t v1 = c.inc(5);
    const int32_t v2 = c.load();

    auto ab = edge::AlignedBox::create(42);
    if ((reinterpret_cast<uintptr_t>(ab.raw()) % 64u) != 0u) {
        return 1;
    }
    const int64_t t1 = ab.tag();
    const int64_t t2 = std::move(ab).into_tag();

    auto w = edge::Widget::create(10);
    const int32_t wsum =
        w.class_() + w.reset_(1) + w.m_ptr_() + w.from_raw_(1) + w.raw_() + w.raw_1();

    const auto rOk = edge::fallible_pair(7);
    const auto rErr = edge::fallible_pair(-3);
    if (!rOk.has_value() || *rOk != 14 || rErr.has_value() || rErr.error() != 3) {
        return 2;
    }

    std::printf("c=%d/%d a=%lld/%lld w=%d\n",
                static_cast<int>(v1),
                static_cast<int>(v2),
                static_cast<long long>(t1),
                static_cast<long long>(t2),
                static_cast<int>(wsum));
    return 0;
}
)";

    const auto srcPath = guard.path() / "edge.stria";
    const auto cPath = guard.path() / "edge_c.c";
    const auto cppPath = guard.path() / "edge_cpp.cpp";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kEdgeLibSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, kEdgeC11Src));
    ASSERT_TRUE(StriaTest::writeTextFile(cppPath, kEdgeCpp23Src));

    const auto bootDir = guard.path() / "boot";
    std::error_code ec;
    std::filesystem::create_directories(bootDir, ec);
    ASSERT_FALSE(ec);
    const auto bootLib = bootDir / "libedge.a";
    const auto bootH = bootDir / "edge.h";
    const auto bootHpp = bootDir / "edge.hpp";
    const ProcResult bootBuild = runCommand({
        STRIA_BOOTSTRAP_BIN_PATH,
        "build",
        srcPath.string(),
        "--emit",
        "staticlib",
        "-o",
        bootLib.string(),
        "--emit-header",
        bootH.string(),
        "--emit-cpp-header",
        bootHpp.string(),
        "--cc",
        cc,
    });
    ASSERT_EQ(bootBuild.exitCode, 0) << bootBuild.stderrText;
    EXPECT_NE(bootBuild.stderrText.find("W_CLIB_SKIPPED_FN"), std::string::npos) << bootBuild.stderrText;
    EXPECT_NE(bootBuild.stderrText.find("collides"), std::string::npos) << bootBuild.stderrText;

    std::string bootHText;
    std::string bootHppText;
    ASSERT_TRUE(readFileBytes(bootH, bootHText));
    ASSERT_TRUE(readFileBytes(bootHpp, bootHppText));
    EXPECT_EQ(bootHText.find("edge_MustConsume"), std::string::npos) << bootHText;
    EXPECT_EQ(bootHText.find("edge_BorrowView"), std::string::npos) << bootHText;
    EXPECT_NE(bootHText.find("typedef struct edge_Result_i32_i32_1"), std::string::npos) << bootHText;
    EXPECT_NE(bootHppText.find("#include <stddef.h>"), std::string::npos) << bootHppText;
    EXPECT_NE(bootHppText.find("#include <stdint.h>"), std::string::npos) << bootHppText;

    const std::string expectedOut = "c=15/15 a=42/84 w=77\n";
    {
        const auto exeC = bootDir / "edge_c11";
        std::vector<std::string> args = {
            cc,        "-std=c11", "-Wall",          "-Wextra",      "-Wpedantic",
            "-Werror", "-I",       bootDir.string(), cPath.string(), bootLib.string(),
            "-lm",     "-o",       exeC.string(),
        };
        addActiveSanitizerFlags(args);
        const ProcResult br = runCommand(args);
        ASSERT_EQ(br.exitCode, 0) << br.stderrText;
        const ProcResult rr = runCommand({exeC.string()});
        EXPECT_EQ(rr.exitCode, 0) << rr.stderrText;
        EXPECT_TRUE(rr.stderrText.empty()) << rr.stderrText;
        EXPECT_EQ(rr.stdoutText, expectedOut);
    }
    for (size_t cxxIdx = 0; cxxIdx < cxxCompilers.size(); ++cxxIdx) {
        const std::string& cxx = cxxCompilers[cxxIdx];
        const auto exeCpp = bootDir / ("edge_cpp23_" + std::to_string(cxxIdx));
        std::vector<std::string> args = {
            cxx,       "-std=c++23", "-Wall",          "-Wextra",        "-Wpedantic",
            "-Werror", "-I",         bootDir.string(), cppPath.string(), bootLib.string(),
            "-lm",     "-o",         exeCpp.string(),
        };
        addActiveSanitizerFlags(args);
        const ProcResult br = runCommand(args);
        ASSERT_EQ(br.exitCode, 0) << "C++23 (" << cxx << ") stderr:\n" << br.stderrText;
        const ProcResult rr = runCommand({exeCpp.string()});
        EXPECT_EQ(rr.exitCode, 0) << rr.stderrText;
        EXPECT_TRUE(rr.stderrText.empty()) << rr.stderrText;
        EXPECT_EQ(rr.stdoutText, expectedOut);
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    {
        const auto selfHost = StriaTest::ensureSelfHostNative();
        ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
        const auto selfDir = guard.path() / "selfhost";
        std::filesystem::create_directories(selfDir, ec);
        ASSERT_FALSE(ec);
        const auto selfLib = selfDir / "libedge.a";
        const auto selfH = selfDir / "edge.h";
        const auto selfHpp = selfDir / "edge.hpp";
        const ProcResult selfBuild = runCommand({
            selfHost->native.string(),
            "build",
            srcPath.string(),
            "--emit",
            "staticlib",
            "-o",
            selfLib.string(),
            "--emit-header",
            selfH.string(),
            "--emit-cpp-header",
            selfHpp.string(),
            "--cc",
            cc,
        });
        ASSERT_EQ(selfBuild.exitCode, 0) << selfBuild.stderrText;
        EXPECT_NE(selfBuild.stderrText.find("W_CLIB_SKIPPED_FN"), std::string::npos) << selfBuild.stderrText;
        std::string selfHText;
        std::string selfHppText;
        ASSERT_TRUE(readFileBytes(selfH, selfHText));
        ASSERT_TRUE(readFileBytes(selfHpp, selfHppText));
        EXPECT_EQ(selfHText, bootHText);
        EXPECT_EQ(selfHppText, bootHppText);
    }
#endif
}

TEST(CppExportAbiTest, CppHeaderCliValidationAndCacheInvalidation)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");
    const auto dir = StriaTest::makeUniqueTempDir("stria_cpp_hdr_cli");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto cCompilers = StriaTest::detectCCompilers();
    if (cCompilers.empty() || !StriaTest::hasExecutableInPath("ar")) {
        GTEST_SKIP() << "missing host C compiler or archiver 'ar'";
    }
    const std::string cc = cCompilers[0];

    const auto srcPath = guard.path() / "tiny.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, "module tiny\npub fn add(a: i32, b: i32) -> i32 { a + b }\n"));
    const auto unusedHpp = guard.path() / "unused.hpp";

    auto checkNegativeCli = [&](const std::string& bin) {
        const ProcResult emitMissingVal = runCommand({bin, "emit-c", srcPath.string(), "--lib", "--emit-cpp-header"});
        EXPECT_NE(emitMissingVal.exitCode, 0);
        EXPECT_FALSE(emitMissingVal.stderrText.empty());

        const ProcResult emitEmptyArg = runCommand({bin, "emit-c", srcPath.string(), "--lib", "--emit-cpp-header", ""});
        EXPECT_NE(emitEmptyArg.exitCode, 0);
        EXPECT_FALSE(emitEmptyArg.stderrText.empty());

        const ProcResult emitEmptyEq = runCommand({bin, "emit-c", srcPath.string(), "--lib", "--emit-cpp-header="});
        EXPECT_NE(emitEmptyEq.exitCode, 0);
        EXPECT_FALSE(emitEmptyEq.stderrText.empty());

        const ProcResult emitNoLib =
            runCommand({bin, "emit-c", srcPath.string(), "--emit-cpp-header", unusedHpp.string()});
        EXPECT_NE(emitNoLib.exitCode, 0);
        EXPECT_FALSE(emitNoLib.stderrText.empty());

        const ProcResult buildMissingVal =
            runCommand({bin, "build", srcPath.string(), "--emit", "staticlib", "--emit-cpp-header"});
        EXPECT_NE(buildMissingVal.exitCode, 0);
        EXPECT_FALSE(buildMissingVal.stderrText.empty());

        const ProcResult buildEmptyArg =
            runCommand({bin, "build", srcPath.string(), "--emit", "staticlib", "--emit-cpp-header", ""});
        EXPECT_NE(buildEmptyArg.exitCode, 0);
        EXPECT_FALSE(buildEmptyArg.stderrText.empty());

        const ProcResult buildNoLib =
            runCommand({bin, "build", srcPath.string(), "--emit-cpp-header", unusedHpp.string()});
        EXPECT_NE(buildNoLib.exitCode, 0);
        EXPECT_FALSE(buildNoLib.stderrText.empty());

        const ProcResult buildEmptyEq =
            runCommand({bin, "build", srcPath.string(), "--emit", "staticlib", "--emit-cpp-header="});
        EXPECT_NE(buildEmptyEq.exitCode, 0);
        EXPECT_FALSE(buildEmptyEq.stderrText.empty());
    };

    checkNegativeCli(STRIA_BOOTSTRAP_BIN_PATH);

    // Build cache verification: warm hit keeps mtimes, tamper or deletion invalidates and regenerates .hpp.
    auto checkCache = [&](const std::string& bin, const std::string& sub) {
        const auto subDir = guard.path() / sub;
        const auto cacheDir = subDir / "cache";
        const auto libOut = subDir / "libtiny.a";
        const auto hppOut = subDir / "tiny.hpp";
        const ProcResult first = runCommand({
            bin,
            "build",
            srcPath.string(),
            "--emit",
            "staticlib",
            "-o",
            libOut.string(),
            "--emit-cpp-header",
            hppOut.string(),
            "--cache-dir",
            cacheDir.string(),
            "--cc",
            cc,
        });
        ASSERT_EQ(first.exitCode, 0) << first.stderrText;
        std::string origHpp;
        ASSERT_TRUE(readFileBytes(hppOut, origHpp));
        EXPECT_NE(origHpp.find("inline int32_t add("), std::string::npos);

        // Backdate outputs and verify warm cache hit does not rewrite them.
        std::error_code ec;
        const auto backdated = std::filesystem::last_write_time(libOut, ec) - std::chrono::seconds(10);
        ASSERT_FALSE(ec);
        std::filesystem::last_write_time(libOut, backdated, ec);
        ASSERT_FALSE(ec);
        std::filesystem::last_write_time(hppOut, backdated, ec);
        ASSERT_FALSE(ec);
        const auto libMtimeBefore = std::filesystem::last_write_time(libOut, ec);
        ASSERT_FALSE(ec);
        const auto hppMtimeBefore = std::filesystem::last_write_time(hppOut, ec);
        ASSERT_FALSE(ec);

        const ProcResult second = runCommand({
            bin,
            "build",
            srcPath.string(),
            "--emit",
            "staticlib",
            "-o",
            libOut.string(),
            "--emit-cpp-header",
            hppOut.string(),
            "--cache-dir",
            cacheDir.string(),
            "--cc",
            cc,
        });
        ASSERT_EQ(second.exitCode, 0) << second.stderrText;
        EXPECT_EQ(std::filesystem::last_write_time(libOut, ec), libMtimeBefore);
        EXPECT_EQ(std::filesystem::last_write_time(hppOut, ec), hppMtimeBefore);

        // Tamper .hpp -> rebuild restores original content.
        ASSERT_TRUE(StriaTest::writeTextFile(hppOut, "// tampered\n"));
        const ProcResult third = runCommand({
            bin,
            "build",
            srcPath.string(),
            "--emit",
            "staticlib",
            "-o",
            libOut.string(),
            "--emit-cpp-header",
            hppOut.string(),
            "--cache-dir",
            cacheDir.string(),
            "--cc",
            cc,
        });
        ASSERT_EQ(third.exitCode, 0) << third.stderrText;
        std::string restoredHpp;
        ASSERT_TRUE(readFileBytes(hppOut, restoredHpp));
        EXPECT_EQ(restoredHpp, origHpp);

        // Delete .hpp -> rebuild regenerates identical content.
        ASSERT_TRUE(std::filesystem::remove(hppOut, ec));
        ASSERT_FALSE(ec);
        const ProcResult fourth = runCommand({
            bin,
            "build",
            srcPath.string(),
            "--emit",
            "staticlib",
            "-o",
            libOut.string(),
            "--emit-cpp-header",
            hppOut.string(),
            "--cache-dir",
            cacheDir.string(),
            "--cc",
            cc,
        });
        ASSERT_EQ(fourth.exitCode, 0) << fourth.stderrText;
        std::string recreatedHpp;
        ASSERT_TRUE(readFileBytes(hppOut, recreatedHpp));
        EXPECT_EQ(recreatedHpp, origHpp);
    };

    ASSERT_NO_FATAL_FAILURE(checkCache(STRIA_BOOTSTRAP_BIN_PATH, "cache_boot"));

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    {
        const auto selfHost = StriaTest::ensureSelfHostNative();
        ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
        checkNegativeCli(selfHost->native.string());
        ASSERT_NO_FATAL_FAILURE(checkCache(selfHost->native.string(), "cache_self"));
    }
#endif
}

} // namespace CppExportAbiDetail
