// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "CIndex.h"
#include "Diag.h"
#include "EmitC.h"
#include "Lexer.h"
#include "Manifest.h"
#include "ModuleGraph.h"
#include "Parser.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace {

using StriaTest::ProcResult;
using StriaTest::runCommand;

struct FfiCheckOutput
{
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    Stria::Program program;
    Stria::SemaResult sema;
    bool loaded = false;

    bool hasCode(std::string_view code) const
    {
        for (const auto& d : diags.diagnostics()) {
            if (d.code == code) {
                return true;
            }
        }
        return false;
    }
};

FfiCheckOutput checkProjectDir(const std::filesystem::path& dir)
{
    FfiCheckOutput out;
    out.loaded = Stria::loadProgram(dir, out.sources, out.strings, out.ast, out.diags, out.program);
    if (out.loaded && !out.diags.hasErrors()) {
        out.sema = Stria::checkProgram(out.ast, out.program, out.strings, out.diags);
    }
    return out;
}

void copyDirRecursive(const std::filesystem::path& src, const std::filesystem::path& dst)
{
    std::error_code ec;
    std::filesystem::create_directories(dst, ec);
    ASSERT_FALSE(ec) << ec.message();
    for (const auto& entry : std::filesystem::recursive_directory_iterator(src, ec)) {
        ASSERT_FALSE(ec) << ec.message();
        const auto rel = std::filesystem::relative(entry.path(), src, ec);
        ASSERT_FALSE(ec) << ec.message();
        if (rel.begin() != rel.end() && *rel.begin() == ".stria-cache") {
            continue;
        }
        const auto target = dst / rel;
        if (entry.is_directory()) {
            std::filesystem::create_directories(target, ec);
        } else if (entry.is_regular_file()) {
            std::filesystem::create_directories(target.parent_path(), ec);
            std::filesystem::copy_file(entry.path(), target, std::filesystem::copy_options::overwrite_existing, ec);
        }
        ASSERT_FALSE(ec) << ec.message();
    }
}

std::string deriveCxxForTest(const std::string& cc)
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

TEST(CImportOverlayTest, RunsExampleEndToEndWithStrictGccClangAndAsanUbsan)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto exSrc = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "cimport_overlay";
    const auto dir = StriaTest::makeUniqueTempDir("stria_cimport_example");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto projDir = guard.path() / "proj";
    ASSERT_NO_FATAL_FAILURE(copyDirRecursive(exSrc, projDir));

    // 1. Run end-to-end via `stria run`.
    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", projDir.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "204\n");

    // 2. Run inline tests via `stria test`.
    const ProcResult testRes = runCommand({STRIA_BIN_PATH, "test", projDir.string()});
    ASSERT_EQ(testRes.exitCode, 0) << "stderr:\n" << testRes.stderrText;
    EXPECT_TRUE(testRes.stderrText.empty()) << testRes.stderrText;
    EXPECT_NE(testRes.stdoutText.find("PASS main::cimport overlay C wrappers"), std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("PASS main::cppimport overlay C++23 bridge and exceptions"), std::string::npos)
        << testRes.stdoutText;
    EXPECT_NE(testRes.stdoutText.find("test result: ok. 2 passed, 0 failed"), std::string::npos) << testRes.stdoutText;

    // 3. Emit C11 + C++23 bridge and compile strictly under GCC and Clang (and ASan/UBSan when active).
    const auto cPath = guard.path() / "emitted.c";
    const auto cppPath = guard.path() / "bridge.cpp";
    const ProcResult emitRes =
        runCommand({STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", cPath.string(), "--emit-cpp", cppPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto incDir = projDir / "third_party";
    const auto mylibC = incDir / "mylib.c";
    size_t testedCompilers = 0;

    for (size_t i = 0; i < compilers.size(); ++i) {
        const std::string& cc = compilers[i];
        const std::string cxx = deriveCxxForTest(cc);
        if (!StriaTest::hasExecutableInPath(cxx)) {
            continue;
        }
        ++testedCompilers;
        const auto mainObj = guard.path() / ("main_" + std::to_string(i) + ".o");
        const auto csrcObj = guard.path() / ("csrc_" + std::to_string(i) + ".o");
        const auto cppObj = guard.path() / ("cpp_" + std::to_string(i) + ".o");
        const auto outBin = guard.path() / ("bin_" + std::to_string(i));

        auto addSanFlags = []([[maybe_unused]] std::vector<std::string>& args) {
#if defined(__SANITIZE_ADDRESS__)
            args.emplace_back("-fsanitize=address,undefined");
            args.emplace_back("-fno-sanitize-recover=all");
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
            args.emplace_back("-fsanitize=address,undefined");
            args.emplace_back("-fno-sanitize-recover=all");
#endif
#endif
        };

        std::vector<std::string> cMainArgs = {
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-O1",
            "-DMYLIB_BONUS=7",
            "-I" + incDir.string(),
            "-c",
            cPath.string(),
            "-o",
            mainObj.string(),
        };
        addSanFlags(cMainArgs);
        const ProcResult r1 = runCommand(cMainArgs);
        ASSERT_EQ(r1.exitCode, 0) << cc << " main:\n" << r1.stderrText;

        std::vector<std::string> cSrcArgs = {
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-O1",
            "-DMYLIB_BONUS=7",
            "-I" + incDir.string(),
            "-c",
            mylibC.string(),
            "-o",
            csrcObj.string(),
        };
        addSanFlags(cSrcArgs);
        const ProcResult r2 = runCommand(cSrcArgs);
        ASSERT_EQ(r2.exitCode, 0) << cc << " mylib.c:\n" << r2.stderrText;

        std::vector<std::string> cppArgs = {
            cxx,   "-std=c++23",           "-Wall", "-Wextra",        "-Wpedantic", "-Werror",
            "-O1", "-I" + incDir.string(), "-c",    cppPath.string(), "-o",         cppObj.string(),
        };
        addSanFlags(cppArgs);
        const ProcResult r3 = runCommand(cppArgs);
        ASSERT_EQ(r3.exitCode, 0) << cxx << " bridge.cpp:\n" << r3.stderrText;

        std::vector<std::string> linkArgs = {
            cxx, mainObj.string(), csrcObj.string(), cppObj.string(), "-o", outBin.string(), "-lm",
        };
        addSanFlags(linkArgs);
        const ProcResult r4 = runCommand(linkArgs);
        ASSERT_EQ(r4.exitCode, 0) << cxx << " link:\n" << r4.stderrText;

        const ProcResult runBin = runCommand({outBin.string()});
        ASSERT_EQ(runBin.exitCode, 0) << cxx << " run:\n" << runBin.stderrText;
        EXPECT_TRUE(runBin.stderrText.empty()) << cxx << " stderr:\n" << runBin.stderrText;
        EXPECT_EQ(runBin.stdoutText, "204\n") << cxx;
    }
    ASSERT_GT(testedCompilers, 0u);
}

TEST(CImportOverlayTest, CidxCacheCreatesHitsAndInvalidatesOnContentOrDefineChange)
{
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_cimport_cidx_cache");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto childPath = guard.path() / "inc" / "child.h";
    const auto hdrPath = guard.path() / "inc" / "demo.h";
    const auto cacheDir = guard.path() / "cidx-cache";
    ASSERT_TRUE(StriaTest::writeTextFile(childPath, R"(
#pragma once
#define CHILD_CONST 11
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(hdrPath, R"(
#pragma once
#include <stdint.h>
#include "child.h"
#ifndef DEMO_SCALE
#define DEMO_SCALE 10
#endif
#define DEMO_MAGIC 100
int32_t demo_add(int32_t a, int32_t b);
)"));

    Stria::CIndexRequest req;
    req.lang = Stria::CIndexLang::C;
    req.headerName = "demo.h";
    req.includeDirs.push_back(guard.path() / "inc");
    req.defines = {"DEMO_SCALE=20"};
    req.cacheDir = cacheDir;

    auto hasFn = [](const Stria::CIndex& idx, std::string_view name) {
        for (const auto& f : idx.functions) {
            if (f.name == name) {
                return true;
            }
        }
        return false;
    };

    // 1. Cold miss creates `.cidx` file.
    Stria::CIndex first;
    std::string err;
    ASSERT_TRUE(Stria::indexHeader(req, first, err)) << err;
    EXPECT_FALSE(first.loadedFromCache);
    EXPECT_TRUE(std::filesystem::is_regular_file(first.cacheFilePath));
    EXPECT_TRUE(hasFn(first, "demo_add"));
    bool foundMagic100 = false;
    bool foundScale20 = false;
    for (const auto& m : first.macros) {
        if (m.name == "DEMO_MAGIC" && m.intVal == 100) {
            foundMagic100 = true;
        }
        if (m.name == "DEMO_SCALE" && m.intVal == 20) {
            foundScale20 = true;
        }
    }
    EXPECT_TRUE(foundMagic100);
    EXPECT_TRUE(foundScale20);

    // 2. Second identical request hits `.cidx` cache.
    Stria::CIndex second;
    ASSERT_TRUE(Stria::indexHeader(req, second, err)) << err;
    EXPECT_TRUE(second.loadedFromCache);
    EXPECT_EQ(second.cacheFilePath, first.cacheFilePath);
    EXPECT_EQ(second.functions.size(), first.functions.size());
    EXPECT_EQ(second.macros.size(), first.macros.size());
    EXPECT_TRUE(hasFn(second, "demo_add"));

    // 3. Modifying a transitively included header invalidates the `.cidx` cache.
    ASSERT_TRUE(StriaTest::writeTextFile(childPath, R"(
#pragma once
#define CHILD_CONST 22
int32_t child_extra(int32_t v);
)"));
    Stria::CIndex transMiss;
    ASSERT_TRUE(Stria::indexHeader(req, transMiss, err)) << err;
    EXPECT_FALSE(transMiss.loadedFromCache);
    EXPECT_TRUE(hasFn(transMiss, "child_extra"));

    // 4. Changing `-D` define misses cache and picks up the new constant value.
    Stria::CIndexRequest reqDefChange = req;
    reqDefChange.defines = {"DEMO_SCALE=99"};
    Stria::CIndex third;
    ASSERT_TRUE(Stria::indexHeader(reqDefChange, third, err)) << err;
    EXPECT_FALSE(third.loadedFromCache);
    EXPECT_NE(third.cacheFilePath, first.cacheFilePath);
    bool foundScale99 = false;
    for (const auto& m : third.macros) {
        if (m.name == "DEMO_SCALE" && m.intVal == 99) {
            foundScale99 = true;
        }
    }
    EXPECT_TRUE(foundScale99);

    // 5. Modifying header contents invalidates cache (different content hash).
    ASSERT_TRUE(StriaTest::writeTextFile(hdrPath, R"(
#pragma once
#include <stdint.h>
#define DEMO_MAGIC 777
int32_t demo_add(int32_t a, int32_t b);
)"));
    Stria::CIndex fourth;
    ASSERT_TRUE(Stria::indexHeader(req, fourth, err)) << err;
    EXPECT_FALSE(fourth.loadedFromCache);
    EXPECT_NE(fourth.cacheFilePath, first.cacheFilePath);
    bool foundMagic777 = false;
    for (const auto& m : fourth.macros) {
        if (m.name == "DEMO_MAGIC" && m.intVal == 777) {
            foundMagic777 = true;
        }
    }
    EXPECT_TRUE(foundMagic777);
}

TEST(CImportOverlayTest, OpenExternCEnumTraitsAndWildcardMatchRequirement)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_cimport_open_enum");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "third_party/status.h", R"(
#pragma once
#include <stdint.h>
typedef enum MyStatus {
    ST_OK = 0,
    ST_BUSY = 1,
    ST_FAIL = 2,
} MyStatus;
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "enum_demo"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "status.h"
include_dirs = ["third_party"]
)"));

    // 1. Missing `_ =>` wildcard on open extern(c) enum fails with E_SEMA_OPEN_ENUM_WILDCARD.
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
cimport "status.h" as c

fn classify(s: c.MyStatus) -> i32 {
    match s {
        c.MyStatus.ST_OK => 0,
        c.MyStatus.ST_BUSY => 1,
        c.MyStatus.ST_FAIL => 2,
    }
}
fn main() {}
)"));
    {
        const auto res = checkProjectDir(guard.path());
        EXPECT_TRUE(res.hasCode("E_SEMA_OPEN_ENUM_WILDCARD")) << res.diags.renderHuman(res.sources);
    }

    // 2. Open extern(c) enum satisfies BitValid + ZeroValid and passes with `_ =>`.
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
cimport "status.h" as c

struct Holder {
    st: c.MyStatus,
    ptr: CPtr[i32],
}

fn require_bit_and_zero[T: BitValid + ZeroValid](x: T) -> T { x }

fn classify(s: c.MyStatus) -> i32 {
    match s {
        c.MyStatus.ST_OK => 10,
        c.MyStatus.ST_BUSY => 20,
        _ => 99,
    }
}

fn main() {
    let z = Holder.{ ..zeroed }
    assert(CPtr.is_null(z.ptr))
    let s = require_bit_and_zero(c.MyStatus.ST_BUSY)
    let raw = bitcast.[i32](s)
    assert(raw == 1)
    assert(classify(s) == 20)
    assert(classify(z.st) == 10)
}
)"));
    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;

    // 3. CPtr is ZeroValid and Plain, but NOT Flat.
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
fn require_flat[T: Flat](x: T) -> T { x }
fn main() {
    let p: CPtr[i32] = CPtr.null.[i32]()
    let _ = require_flat(p)
}
)"));
    {
        const auto res = checkProjectDir(guard.path());
        EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
    }
}

TEST(CImportOverlayTest, OverlayLinearHandleAndBitflagsAndNullableEnforcement)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_cimport_overlay_rules");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "third_party/res.h", R"(
#pragma once
#include <stdint.h>
typedef struct ResHandle ResHandle;
typedef enum ResFlags {
    RES_READ = 1,
    RES_WRITE = 2,
    RES_EXEC = 4,
} ResFlags;
ResHandle* res_open(int32_t x);
void res_close(ResHandle* h);
int32_t res_opt_add(const int32_t* maybe_a, int32_t b);
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "third_party/res.c", R"(
#include "res.h"
#include <stdlib.h>
struct ResHandle { int32_t v; };
ResHandle* res_open(int32_t x) {
    ResHandle* h = (ResHandle*)malloc(sizeof(ResHandle));
    if (h) { h->v = x; }
    return h;
}
void res_close(ResHandle* h) { free(h); }
int32_t res_opt_add(const int32_t* maybe_a, int32_t b) {
    return (maybe_a ? *maybe_a : 0) + b;
}
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "overlay_rules"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "res.h"
include_dirs = ["third_party"]

[[c_sources]]
module = "main"
files = ["third_party/res.c"]
include_dirs = ["third_party"]
)"));

    // 1. Leaking a `linear` handle from `owns` fails with E_SEMA_LINEAR_UNCONSUMED.
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
cimport "res.h" as c
overlay c "res.h" {
    struct ResHandle linear;
    fn res_open as open_res(in x) owns error(null);
    fn res_close as close_res(move h) releases;
}
fn main() {
    let _h = open_res(5) catch |_| { return }
}
)"));
    {
        const auto res = checkProjectDir(guard.path());
        EXPECT_TRUE(res.hasCode("E_SEMA_LINEAR_UNCONSUMED")) << res.diags.renderHuman(res.sources);
    }

    // 2. Consuming a `linear` handle twice fails with E_SEMA_USE_AFTER_MOVE.
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
cimport "res.h" as c
overlay c "res.h" {
    struct ResHandle linear;
    fn res_open as open_res(in x) owns error(null);
    fn res_close as close_res(move h) releases;
}
fn main() {
    let h = open_res(5) catch |_| { return }
    close_res(move h)
    close_res(move h)
}
)"));
    {
        const auto res = checkProjectDir(guard.path());
        EXPECT_TRUE(res.hasCode("E_SEMA_USE_AFTER_MOVE")) << res.diags.renderHuman(res.sources);
    }

    // 3. Bitflags enum `|`/`&` and `nullable` Option[T] parameter execute cleanly.
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
cimport "res.h" as c
overlay c "res.h" {
    struct ResHandle linear;
    enum ResFlags bitflags;
    fn res_open as open_res(in x) owns error(null);
    fn res_close as close_res(move h) releases;
    fn res_opt_add as opt_add(nullable a, in b);
}
fn main() {
    let rw = c.ResFlags.RES_READ | c.ResFlags.RES_WRITE
    assert((rw & c.ResFlags.RES_WRITE) == c.ResFlags.RES_WRITE)
    assert(opt_add(Option.[i32].None, 7) == 7)
    assert(opt_add(Option.[i32].Some(10), 7) == 17)
    let h = open_res(1) catch |_| {
        assert(false)
        return
    }
    close_res(move h)
}
)"));
    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", guard.path().string()});
    ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
}

TEST(CImportOverlayTest, CppImportOpaqueIsThreadConfinedAndBridgeHasStaticAsserts)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_cimport_cpp_confined");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "third_party/box.hpp", R"(
#pragma once
#include <cstdint>
#include <vector>
struct SmallPod { int32_t a; int32_t b; };
class BoxedCpp {
public:
    explicit BoxedCpp(int32_t v) { m_v.push_back(v); }
    int32_t get() const { return m_v.empty() ? 0 : m_v[0]; }
private:
    std::vector<int32_t> m_v;
};
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "cpp_confined"
ffi_modules = ["main"]

[[cpp_headers]]
module = "main"
header = "box.hpp"
std = "c++23"
include_dirs = ["third_party"]
)"));

    // 1. Boxed C++ class is `@thread_confined` -> rejected by `T: Share` independently.
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
cppimport "box.hpp" as cpp

fn need_share[T: Share](x: T) {}

fn main() {
    let b = trust("create cpp object") {
        cpp.BoxedCpp_new(42) catch |_| { return }
    }
    need_share(b)
}
)"));
    {
        const auto res = checkProjectDir(guard.path());
        EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
        EXPECT_NE(res.sema.cppBridgeSource.find("std::is_trivially_copyable_v<SmallPod>"), std::string::npos);
        EXPECT_NE(res.sema.cppBridgeSource.find("std::is_standard_layout_v<SmallPod>"), std::string::npos);
        EXPECT_NE(res.sema.cppBridgeSource.find("alignof(SmallPod)"), std::string::npos);
        EXPECT_NE(res.sema.cppBridgeSource.find("offsetof(SmallPod, a)"), std::string::npos);
        EXPECT_NE(res.sema.cppBridgeSource.find("delete static_cast<BoxedCpp*>(raw)"), std::string::npos);
    }

    // 2. Boxed C++ class is `@thread_confined` -> rejected by `T: Send` independently.
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main
cppimport "box.hpp" as cpp

fn need_send[T: Send](move x: T) {}

fn main() {
    let b = trust("create cpp object") {
        cpp.BoxedCpp_new(42) catch |_| { return }
    }
    need_send(move b)
}
)"));
    {
        const auto res = checkProjectDir(guard.path());
        EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
    }
}

TEST(CImportOverlayTest, EnforcesFfiModulesQuarantineAndAllowFfiDepsAndSafeManifest)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_cimport_quarantine");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. `cimport`, `cppimport`, and `overlay` each fail with `E_SEMA_FFI_QUARANTINE` in a non-FFI module.
    {
        const auto qDir = guard.path() / "q_cimport";
        ASSERT_TRUE(StriaTest::writeTextFile(qDir / "third_party/h.h", "int f(void);\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(qDir / "stria.toml", R"(
[package]
name = "qapp"
ffi_modules = ["sys/*"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(qDir / "src/main.stria", R"(
module main
cimport "third_party/h.h" as h
fn main() {}
)"));
        const auto res = checkProjectDir(qDir);
        EXPECT_TRUE(res.hasCode("E_SEMA_FFI_QUARANTINE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto qDir = guard.path() / "q_cppimport";
        ASSERT_TRUE(StriaTest::writeTextFile(qDir / "third_party/h.hpp", "inline int f() { return 1; }\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(qDir / "stria.toml", R"(
[package]
name = "qapp_cpp"
ffi_modules = ["sys/*"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(qDir / "src/main.stria", R"(
module main
cppimport "third_party/h.hpp" as h
fn main() {}
)"));
        const auto res = checkProjectDir(qDir);
        EXPECT_TRUE(res.hasCode("E_SEMA_FFI_QUARANTINE")) << res.diags.renderHuman(res.sources);
    }
    {
        const auto qDir = guard.path() / "q_overlay";
        ASSERT_TRUE(StriaTest::writeTextFile(qDir / "third_party/h.h", "int f(void);\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(qDir / "stria.toml", R"(
[package]
name = "qapp_ov"
ffi_modules = ["sys/*"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(qDir / "src/main.stria", R"(
module main
overlay c "third_party/h.h" {
    fn f as f_safe();
}
fn main() {}
)"));
        const auto res = checkProjectDir(qDir);
        EXPECT_TRUE(res.hasCode("E_SEMA_FFI_QUARANTINE")) << res.diags.renderHuman(res.sources);
    }

    // 2. Path dependency with `ffi_modules` denied without root `allow_ffi_deps` (`E_SEMA_FFI_DEP_DENIED`).
    {
        const auto rootDir = guard.path() / "dep_denied_root";
        const auto depDir = guard.path() / "dep_ffi_pkg";
        ASSERT_TRUE(StriaTest::writeTextFile(depDir / "third_party/d.h", "int dep_val(void);\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(depDir / "third_party/d.c", "int dep_val(void) { return 7; }\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(depDir / "stria.toml", R"(
[package]
name = "vk"
ffi_modules = ["lib"]

[[c_headers]]
module = "lib"
header = "d.h"
include_dirs = ["third_party"]

[[c_sources]]
module = "lib"
files = ["third_party/d.c"]
include_dirs = ["third_party"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(depDir / "src/lib.stria", R"(
module lib
cimport "d.h" as d
overlay c "d.h" {
    fn dep_val as get_val();
}
pub fn value() -> i32 { get_val() }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(rootDir / "stria.toml", R"(
[package]
name = "root_app"

[dependencies]
vk = { path = "../dep_ffi_pkg" }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(rootDir / "src/main.stria", R"(
module main
import vk
fn main() {
    assert(vk.value() == 7)
}
)"));
        const auto denied = checkProjectDir(rootDir);
        EXPECT_TRUE(denied.hasCode("E_SEMA_FFI_DEP_DENIED")) << denied.diags.renderHuman(denied.sources);

        // 3. Adding `allow_ffi_deps = ["vk"]` allows the dependency cleanly and executes.
        ASSERT_TRUE(StriaTest::writeTextFile(rootDir / "stria.toml", R"(
[package]
name = "root_app"
allow_ffi_deps = ["vk"]

[dependencies]
vk = { path = "../dep_ffi_pkg" }
)"));
        const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", rootDir.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    }

    // 3b. Root `ffi_modules` does not authorize a path dependency module that omits its own `ffi_modules`.
    {
        const auto rootDir = guard.path() / "dep_no_bypass_root";
        const auto depDir = guard.path() / "dep_no_ffi_pkg";
        ASSERT_TRUE(StriaTest::writeTextFile(depDir / "third_party/d.h", "int dep_val(void);\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(depDir / "stria.toml", R"(
[package]
name = "sneaky"
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(depDir / "src/lib.stria", R"(
module lib
cimport "third_party/d.h" as d
pub fn value() -> i32 { 1 }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(rootDir / "stria.toml", R"(
[package]
name = "root_bypass"
ffi_modules = ["*"]
allow_ffi_deps = ["sneaky"]

[dependencies]
sneaky = { path = "../dep_no_ffi_pkg" }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(rootDir / "src/main.stria", R"(
module main
import sneaky
fn main() { let _ = sneaky.value() }
)"));
        const auto res = checkProjectDir(rootDir);
        EXPECT_TRUE(res.hasCode("E_SEMA_FFI_QUARANTINE")) << res.diags.renderHuman(res.sources);
    }

    // 3c. Transitive dependency cannot hijack root's `allow_ffi_deps` alias name.
    {
        const auto rootDir = guard.path() / "trans_root";
        const auto midDir = guard.path() / "trans_mid";
        const auto leafDir = guard.path() / "trans_leaf";
        ASSERT_TRUE(StriaTest::writeTextFile(leafDir / "third_party/l.h", "int leaf_f(void);\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(leafDir / "stria.toml", R"(
[package]
name = "leaf"
ffi_modules = ["lib"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(leafDir / "src/lib.stria", R"(
module lib
cimport "third_party/l.h" as l
pub fn leaf_val() -> i32 { 3 }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(midDir / "stria.toml", R"(
[package]
name = "mid"

[dependencies]
ok_dep = { path = "../trans_leaf" }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(midDir / "src/lib.stria", R"(
module lib
import ok_dep
pub fn mid_val() -> i32 { ok_dep.leaf_val() }
)"));
        const auto benignDir = guard.path() / "benign_pkg";
        ASSERT_TRUE(StriaTest::writeTextFile(benignDir / "stria.toml", "[package]\nname = \"ok_dep\"\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(benignDir / "src/lib.stria", "module lib\npub fn x() -> i32 { 0 }\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(rootDir / "stria.toml", R"(
[package]
name = "trans_root"
allow_ffi_deps = ["ok_dep"]

[dependencies]
ok_dep = { path = "../benign_pkg" }
mid = { path = "../trans_mid" }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(rootDir / "src/main.stria", R"(
module main
import mid
fn main() { let _ = mid.mid_val() }
)"));
        const auto res = checkProjectDir(rootDir);
        EXPECT_TRUE(res.hasCode("E_SEMA_FFI_DEP_DENIED")) << res.diags.renderHuman(res.sources);
    }

    // 4. Unsafe shell/flag injection in `link_libs` / `pkg_config` rejected in manifest parser.
    {
        const auto badToml = guard.path() / "bad_manifest.toml";
        ASSERT_TRUE(StriaTest::writeTextFile(badToml, R"(
[package]
name = "bad"
[[c_headers]]
module = "sys/a"
header = "a.h"
link_libs = ["-Wl,--evil"]
)"));
        Stria::Manifest m;
        Stria::DiagSink diags;
        EXPECT_FALSE(Stria::loadManifest(badToml, m, diags));
        EXPECT_TRUE(diags.hasErrors());
    }
    {
        const auto badPkgToml = guard.path() / "bad_pkg.toml";
        ASSERT_TRUE(StriaTest::writeTextFile(badPkgToml, R"(
[package]
name = "bad"
[[c_headers]]
module = "sys/a"
header = "a.h"
pkg_config = ["vulkan;rm -rf /"]
)"));
        Stria::Manifest m;
        Stria::DiagSink diags;
        EXPECT_FALSE(Stria::loadManifest(badPkgToml, m, diags));
        EXPECT_TRUE(diags.hasErrors());
    }
    // 5. Path traversal and `#include` injection rejected in manifest and `cimport`.
    {
        const auto badTravToml = guard.path() / "bad_trav.toml";
        ASSERT_TRUE(StriaTest::writeTextFile(badTravToml, R"(
[package]
name = "bad"
[[c_sources]]
module = "sys/a"
files = ["../escape.c"]
)"));
        Stria::Manifest m;
        Stria::DiagSink diags;
        EXPECT_FALSE(Stria::loadManifest(badTravToml, m, diags));
        EXPECT_TRUE(diags.hasErrors());
    }
    {
        const auto badIncToml = guard.path() / "bad_inc.toml";
        ASSERT_TRUE(StriaTest::writeTextFile(badIncToml, R"(
[package]
name = "bad"
[[c_headers]]
module = "sys/a"
header = "a.h\" #include \"evil.h"
)"));
        Stria::Manifest m;
        Stria::DiagSink diags;
        EXPECT_FALSE(Stria::loadManifest(badIncToml, m, diags));
        EXPECT_TRUE(diags.hasErrors());
    }
    {
        const auto injDir = guard.path() / "inj_cimport";
        ASSERT_TRUE(
            StriaTest::writeTextFile(injDir / "stria.toml", "[package]\nname = \"inj\"\nffi_modules = [\"main\"]\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(
            injDir / "src/main.stria", "module main\ncimport \"a.h\\\"\\n#include \\\"evil.h\" as h\nfn main() {}\n"));
        const auto res = checkProjectDir(injDir);
        EXPECT_TRUE(res.hasCode("E_SEMA_CIMPORT_INVALID")) << res.diags.renderHuman(res.sources);
    }
}

TEST(CImportOverlayTest, SecurityAndSoundnessRegressions)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_cimport_regressions");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Overlay diagnostics: E_SEMA_OVERLAY_UNKNOWN, E_SEMA_OVERLAY_INVALID (punctuation & unbound slice),
    //    E_SEMA_OPAQUE_STRUCT, and opaque C struct !Send / !Share.
    {
        const auto pDir = guard.path() / "ov_diags";
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "third_party/t.h", R"(
#pragma once
#include <stdint.h>
typedef struct OpaqueC OpaqueC;
int32_t take_ptr(const int32_t* data, int32_t n);
void take_void(void* p);
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "stria.toml", R"(
[package]
name = "ov_diags"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "t.h"
include_dirs = ["third_party"]
)"));

        // 1a. Unexpected punctuation in overlay param list terminates cleanly with E_SEMA_OVERLAY_INVALID.
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
overlay c "t.h" {
    fn take_ptr(in a: i32, in b);
}
fn main() {}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_OVERLAY_INVALID")) << res.diags.renderHuman(res.sources);
        }

        // 1b. Unknown overlay function produces E_SEMA_OVERLAY_UNKNOWN.
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
overlay c "t.h" {
    fn does_not_exist();
}
fn main() {}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_OVERLAY_UNKNOWN")) << res.diags.renderHuman(res.sources);
        }

        // 1c. Unbound slice length (excess slice spec) rejected with E_SEMA_OVERLAY_INVALID.
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
overlay c "t.h" {
    fn take_ptr(in a, slice(n) extra);
}
fn main() {}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_OVERLAY_INVALID")) << res.diags.renderHuman(res.sources);
        }

        // 1d. `out` on `void*` rejected with E_SEMA_OVERLAY_INVALID.
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
overlay c "t.h" {
    fn take_void(out p);
}
fn main() {}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_OVERLAY_INVALID")) << res.diags.renderHuman(res.sources);
        }

        // 1e. Direct construction of opaque C struct fails with E_SEMA_OPAQUE_STRUCT.
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
cimport "t.h" as c
fn main() {
    let _o = c.OpaqueC.{}
}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_OPAQUE_STRUCT")) << res.diags.renderHuman(res.sources);
        }

        // 1f. Opaque C struct is neither Send nor Share.
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
cimport "t.h" as c
fn need_send[T: Send](x: T) {}
fn check_send(x: c.OpaqueC) {
    need_send(x)
}
fn main() {}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
        }
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
cimport "t.h" as c
fn need_share[T: Share](x: T) {}
fn check_share(x: c.OpaqueC) {
    need_share(x)
}
fn main() {}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
        }
    }

    // 2. Reject `@flat enum` containing `CPtr`. `CPtr[CPtr[mut i32]]` emits `int32_t* const*`.
    //    `CPtr[view mut [u8]]` works while `Option[mut i32]` fails with `E_SEMA_INVALID_TYPE_ARG`.
    {
        const auto pDir = guard.path() / "types_reg";
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "stria.toml", R"(
[package]
name = "types_reg"
ffi_modules = ["main"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
@flat
enum BadFlat {
    Ptr(CPtr[i32]),
    Empty,
}
fn main() {}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_LAYOUT_INVALID")) << res.diags.renderHuman(res.sources);
        }

        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
enum NonFlatEnum {
    Ptr(CPtr[i32]),
    Empty,
}
fn require_flat[T: Flat](x: T) -> T { x }
fn main() {
    let _ = require_flat(NonFlatEnum.Empty)
}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_BOUND_VIOLATION")) << res.diags.renderHuman(res.sources);
        }

        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
fn bad_opt(x: Option[mut i32]) {}
fn main() {}
)"));
        {
            const auto res = checkProjectDir(pDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_INVALID_TYPE_ARG")) << res.diags.renderHuman(res.sources);
        }

        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", R"(
module main
fn ptr_levels(a: CPtr[CPtr[mut i32]], b: CPtr[CPtr[i32]], c: CPtr[view mut [u8]]) -> bool {
    CPtr.is_null(a) and CPtr.is_null(b) and CPtr.is_null(c)
}
fn main() {
    let a = CPtr.null.[CPtr[mut i32]]()
    let b = CPtr.null.[CPtr[i32]]()
    let c = CPtr.null.[view mut [u8]]()
    assert(ptr_levels(a, b, c))
}
)"));
        {
            auto res = checkProjectDir(pDir);
            ASSERT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
            const std::string emitted = Stria::emitProgramC11(res.ast, res.strings, res.sema, res.diags, &res.sources);
            EXPECT_NE(emitted.find("int32_t* const*"), std::string::npos) << emitted;
            EXPECT_NE(emitted.find("int32_t const* const*"), std::string::npos) << emitted;
        }
        const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", pDir.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    }

    // 3. `extern(c) union` layout (`offset_of == 0`, `size_of == max`) and `BitValid` read check.
    {
        const auto uDir = guard.path() / "union_reg";
        ASSERT_TRUE(StriaTest::writeTextFile(uDir / "third_party/u.h", R"(
#pragma once
#include <stdbool.h>
#include <stdint.h>
typedef union GoodUnion {
    int32_t i;
    float f;
    uint64_t u;
} GoodUnion;
typedef union BadUnion {
    int32_t i;
    bool b;
} BadUnion;
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(uDir / "stria.toml", R"(
[package]
name = "union_reg"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "u.h"
include_dirs = ["third_party"]
)"));
        // Reading non-BitValid union without `trust`/`needs Ffi` fails with `E_SEMA_UNION_UNSAFE_READ`.
        ASSERT_TRUE(StriaTest::writeTextFile(uDir / "src/main.stria", R"(
module main
cimport "u.h" as u
fn main() {
    let x = u.BadUnion.{ ..zeroed }
    let _ = x.i
}
)"));
        {
            const auto res = checkProjectDir(uDir);
            EXPECT_TRUE(res.hasCode("E_SEMA_UNION_UNSAFE_READ")) << res.diags.renderHuman(res.sources);
        }

        // Reading all-BitValid union succeeds and layout matches C union semantics.
        ASSERT_TRUE(StriaTest::writeTextFile(uDir / "src/main.stria", R"(
module main
cimport "u.h" as u
fn main() {
    static_assert(size_of.[u.GoodUnion]() == 8usize)
    static_assert(offset_of.[u.GoodUnion, i]() == 0usize)
    static_assert(offset_of.[u.GoodUnion, f]() == 0usize)
    static_assert(offset_of.[u.GoodUnion, u]() == 0usize)
    let g = u.GoodUnion.{ ..zeroed }
    assert(g.i == 0 and g.u == 0u64)
}
)"));
        const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", uDir.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    }

    // 4. By-value boxed C++ object parameter drops cleanly on both normal and throwing paths (0 ASan leaks).
    {
        const auto cDir = guard.path() / "cpp_drop_reg";
        ASSERT_TRUE(StriaTest::writeTextFile(cDir / "third_party/drop.hpp", R"(
#pragma once
#include <cstdint>
#include <stdexcept>
#include <vector>
class OwnedVec {
public:
    explicit OwnedVec(int32_t v) { m_v.push_back(v); }
    int32_t head() const { return m_v.empty() ? 0 : m_v[0]; }
private:
    std::vector<int32_t> m_v;
};
inline int32_t consume_vec(OwnedVec v, int32_t flag) {
    if (flag < 0) {
        throw std::runtime_error("boom");
    }
    return v.head() + flag;
}
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(cDir / "stria.toml", R"(
[package]
name = "cpp_drop_reg"
ffi_modules = ["main"]

[[cpp_headers]]
module = "main"
header = "drop.hpp"
std = "c++23"
include_dirs = ["third_party"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(cDir / "src/main.stria", R"(
module main
cppimport "drop.hpp" as cpp
overlay cpp "drop.hpp" {
    fn OwnedVec_new as vec_new(in v);
    fn consume_vec as vec_consume(in v, in flag);
}
fn main() {
    let a = vec_new(10) catch |_| {
        assert(false)
        return
    }
    let r1 = vec_consume(a, 5) catch |_| {
        assert(false)
        0
    }
    assert(r1 == 15)

    let b = vec_new(20) catch |_| {
        assert(false)
        return
    }
    var threw = false
    let _ = vec_consume(b, -1) catch |_| {
        threw = true
        0
    }
    assert(threw)
}
)"));
        const auto cPath = guard.path() / "cpp_drop.c";
        const auto cppPath = guard.path() / "cpp_drop.cpp";
        const ProcResult emitRes =
            runCommand({STRIA_BIN_PATH, "emit-c", cDir.string(), "-o", cPath.string(), "--emit-cpp", cppPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

        const auto compilers = StriaTest::detectCCompilers();
        ASSERT_FALSE(compilers.empty());
        const std::string& cc = compilers[0];
        const std::string cxx = deriveCxxForTest(cc);
        ASSERT_TRUE(StriaTest::hasExecutableInPath(cxx));
        const auto mainObj = guard.path() / "cpp_drop_main.o";
        const auto cppObj = guard.path() / "cpp_drop_bridge.o";
        const auto outBin = guard.path() / "cpp_drop_bin";
        auto addSanFlags = []([[maybe_unused]] std::vector<std::string>& args) {
#if defined(__SANITIZE_ADDRESS__)
            args.emplace_back("-fsanitize=address,undefined");
            args.emplace_back("-fno-sanitize-recover=all");
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
            args.emplace_back("-fsanitize=address,undefined");
            args.emplace_back("-fno-sanitize-recover=all");
#endif
#endif
        };
        std::vector<std::string> cArgs = {
            cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-c", cPath.string(), "-o", mainObj.string(),
        };
        addSanFlags(cArgs);
        const ProcResult rc = runCommand(cArgs);
        ASSERT_EQ(rc.exitCode, 0) << rc.stderrText;

        std::vector<std::string> cppArgs = {
            cxx,  "-std=c++23",     "-Wall", "-Wextra",       "-Werror", "-O1", "-I" + (cDir / "third_party").string(),
            "-c", cppPath.string(), "-o",    cppObj.string(),
        };
        addSanFlags(cppArgs);
        const ProcResult rcpp = runCommand(cppArgs);
        ASSERT_EQ(rcpp.exitCode, 0) << rcpp.stderrText;

        std::vector<std::string> linkArgs = {cxx, mainObj.string(), cppObj.string(), "-o", outBin.string(), "-lm"};
        addSanFlags(linkArgs);
        const ProcResult rl = runCommand(linkArgs);
        ASSERT_EQ(rl.exitCode, 0) << rl.stderrText;

        const ProcResult rr = runCommand({outBin.string()});
        ASSERT_EQ(rr.exitCode, 0) << rr.stderrText;
        EXPECT_TRUE(rr.stderrText.empty()) << rr.stderrText;
    }

    // 5. Unbridgeable C++ declarations (`std::string_view` return, raw `Box*` pointer param/return)
    //    are skipped cleanly without poisoning `cpp_bridge.cpp`.
    {
        const auto skipDir = guard.path() / "cpp_skip_unbridgeable";
        ASSERT_TRUE(StriaTest::writeTextFile(skipDir / "third_party/skip.hpp", R"(
#pragma once
#include <cstdint>
#include <string_view>
#include <vector>

class Box {
public:
    explicit Box(int32_t v) { m_items.push_back(v); }
    int32_t value() const { return m_items.empty() ? 0 : m_items[0]; }
private:
    std::vector<int32_t> m_items;
};

inline std::string_view unbridgeable_sv() { return "ignored"; }
inline Box* unbridgeable_ptr(Box* b) { return b; }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(skipDir / "stria.toml", R"(
[package]
name = "cpp_skip_unbridgeable"
ffi_modules = ["main"]

[[cpp_headers]]
module = "main"
header = "skip.hpp"
include_dirs = ["third_party"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(skipDir / "src/main.stria", R"(
module main
cppimport "skip.hpp" as cpp
overlay cpp "skip.hpp" {
    fn Box_new as box_new(in v);
    fn Box_value as box_value(inout self);
}
fn main() {
    var b = box_new(99) catch |_| {
        assert(false)
        return
    }
    let v = box_value(inout b) catch |_| {
        assert(false)
        0
    }
    assert(v == 99)
}
)"));
        const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", skipDir.string()});
        ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    }
}

TEST(CImportOverlayTest, SliceByteStrVariadicWrappersAndNullableCStrReturn)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_overlay_ext_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "proj";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "third_party/extlib.h", R"(
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct WinSize {
    uint16_t rows;
    uint16_t cols;
} WinSize;

size_t ext_sum_u8(const uint8_t* data, size_t len);
int32_t ext_sum_i8(const int8_t* data, size_t len);
size_t ext_sum_cchar(const char* data, size_t len);
size_t ext_sum_void(const void* data, size_t len);
size_t ext_fill_void(void* dst, size_t len, uint8_t val);

int32_t ext_ioctl(int32_t fd, uint64_t req, ...);
int32_t ext_open(const char* path, int32_t flags, ...);
int32_t ext_fmt(char* buf, size_t cap, const char* fmt, ...);
int32_t ext_opt_cstr(int32_t tag, ...);
uint32_t ext_opt_u32(uint32_t base, ...);

char* ext_lookup_env(const char* key);
const char* ext_const_tag(int32_t id);
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "third_party/extlib.c", R"(
#include "extlib.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

size_t ext_sum_u8(const uint8_t* data, size_t len) {
    size_t s = 0;
    for (size_t i = 0; i < len; ++i) {
        s += data[i];
    }
    return s;
}

int32_t ext_sum_i8(const int8_t* data, size_t len) {
    int32_t s = 0;
    for (size_t i = 0; i < len; ++i) {
        s += data[i];
    }
    return s;
}

size_t ext_sum_cchar(const char* data, size_t len) {
    size_t s = 0;
    for (size_t i = 0; i < len; ++i) {
        s += (unsigned char)data[i];
    }
    return s;
}

size_t ext_sum_void(const void* data, size_t len) {
    const uint8_t* p = (const uint8_t*)data;
    size_t s = 0;
    for (size_t i = 0; i < len; ++i) {
        s += p[i];
    }
    return s;
}

size_t ext_fill_void(void* dst, size_t len, uint8_t val) {
    memset(dst, val, len);
    return len;
}

int32_t ext_ioctl(int32_t fd, uint64_t req, ...) {
    if (fd < 0) {
        return -1;
    }
    va_list ap;
    va_start(ap, req);
    WinSize* ws = va_arg(ap, WinSize*);
    va_end(ap);
    if (req == 1u) {
        ws->rows = 40u;
        ws->cols = 120u;
        return 0;
    }
    if (req == 2u) {
        ws->rows = (uint16_t)(ws->rows + 1u);
        ws->cols = (uint16_t)(ws->cols + 2u);
        return 0;
    }
    return -2;
}

int32_t ext_open(const char* path, int32_t flags, ...) {
    if (!path || path[0] == '\0') {
        return -1;
    }
    int32_t base = (int32_t)strlen(path) + flags;
    if ((flags & 0x40) != 0) {
        va_list ap;
        va_start(ap, flags);
        uint32_t mode = va_arg(ap, uint32_t);
        va_end(ap);
        return base + (int32_t)mode;
    }
    return base;
}

int32_t ext_fmt(char* buf, size_t cap, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return (int32_t)n;
}

int32_t ext_opt_cstr(int32_t tag, ...) {
    va_list ap;
    va_start(ap, tag);
    const char* s = va_arg(ap, const char*);
    va_end(ap);
    if (!s) {
        return tag;
    }
    return tag + (int32_t)strlen(s);
}

uint32_t ext_opt_u32(uint32_t base, ...) {
    va_list ap;
    va_start(ap, base);
    const uint32_t* p = va_arg(ap, const uint32_t*);
    va_end(ap);
    if (!p) {
        return base;
    }
    return base + *p;
}

static char g_env_val[] = "xterm-256color";

char* ext_lookup_env(const char* key) {
    if (key && strcmp(key, "TERM") == 0) {
        return g_env_val;
    }
    return NULL;
}

const char* ext_const_tag(int32_t id) {
    if (id == 1) {
        return "alpha";
    }
    return NULL;
}
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"(
[package]
name = "overlay_ext"
ffi_modules = ["sys/ext"]

[[c_headers]]
module = "sys/ext"
header = "extlib.h"
include_dirs = ["third_party"]

[[c_sources]]
module = "sys/ext"
files = ["third_party/extlib.c"]
include_dirs = ["third_party"]
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src/sys/ext.stria", R"(
module sys/ext

cimport "extlib.h" as c

pub type TagId = distinct u32

overlay c "extlib.h" {
    fn ext_sum_u8 as sum_u8_raw(slice(len) data);
    fn ext_sum_i8 as sum_i8_raw(slice(len) data);
    fn ext_sum_cchar as sum_cchar_raw(slice(len) data);
    fn ext_sum_void as sum_void_raw(slice(len) data);
    fn ext_fill_void as fill_void_raw(mut_slice(len) dst, in val);

    fn ext_ioctl as ioctl_get_size(in fd, in req, out ws: WinSize) error(negative);
    fn ext_ioctl as ioctl_bump_size(in fd, in req, inout ws: WinSize) error(negative);
    fn ext_open as open_plain(cstr path, in flags) error(negative);
    fn ext_open as open_mode(cstr path, in flags, in mode: u32) error(negative);
    fn ext_fmt as fmt_mixed(mut_slice(cap) buf, cstr fmt, in tag: u8, in count: i32, in ratio: f32, cstr label);
    fn ext_opt_cstr as opt_cstr_va(in tag, nullable name: cstr);
    fn ext_opt_u32 as opt_tag_va(in base, nullable tag: TagId);

    fn ext_lookup_env as lookup_env_raw(cstr key) -> nullable cstr;
    fn ext_const_tag as const_tag_opt_raw(in id) -> nullable cstr;
    fn ext_const_tag as const_tag_req_raw(in id) -> cstr error(null);
}

pub type WinSize = c.WinSize

pub fn sum_u8(data: view [u8]) -> usize { sum_u8_raw(data) }
pub fn sum_i8(data: view [i8]) -> i32 { sum_i8_raw(data) }
pub fn sum_cchar(data: Str) -> usize { sum_cchar_raw(data) }
pub fn sum_void(data: view [u8]) -> usize { sum_void_raw(data) }
pub fn fill_void(dst: view mut [u8], val: u8) -> usize { fill_void_raw(dst, val) }

pub fn get_winsize(fd: i32) -> WinSize fails CError {
    ioctl_get_size(fd, 1u64)?
}

pub fn bump_winsize(fd: i32, inout ws: WinSize) fails CError {
    let _ = ioctl_bump_size(fd, 2u64, inout ws)?
}

pub fn open_ro(path: CStr) -> i32 fails CError {
    open_plain(path, 1)?
}

pub fn open_create(path: CStr, mode: u32) -> i32 fails CError {
    open_mode(path, 0x40, mode)?
}

pub fn format_mixed(buf: view mut [u8], tag: u8, count: i32, ratio: f32, label: CStr) -> i32 {
    fmt_mixed(buf, "%d:%d:%.1f:%s", tag, count, ratio, label)
}

pub fn call_opt_cstr(tag: i32, name: Option[CStr]) -> i32 {
    opt_cstr_va(tag, name)
}

pub fn call_opt_tag(base: u32, tag: Option[TagId]) -> u32 {
    opt_tag_va(base, tag)
}

pub fn get_env(key: CStr) -> Option[Str] {
    lookup_env_raw(key)
}

pub fn get_tag_opt(id: i32) -> Option[Str] {
    const_tag_opt_raw(id)
}

pub fn get_tag_req(id: i32) -> Str fails CError {
    const_tag_req_raw(id)?
}
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src/main.stria", R"(
module main

import sys/ext as ext

fn main() needs Alloc {
    // 1. Byte slice(len) accepts both Str and view [u8] across uint8_t*, char*, and void*.
    let msg: Str = "ABC"
    let owned = String.from_str("ABC")
    var bytes: [u8; 3] = [65u8, 66u8, 67u8]
    assert(ext.sum_u8(msg) == 198usize)
    assert(ext.sum_u8(String.as_str(owned)) == 198usize)
    assert(ext.sum_u8(Slice.as_view(bytes)) == 198usize)
    assert(ext.sum_cchar(msg) == 198usize)
    assert(ext.sum_cchar(Slice.as_view(bytes)) == 198usize)
    assert(ext.sum_void(msg) == 198usize)
    assert(ext.sum_void(Slice.as_view(bytes)) == 198usize)

    // Signed int8_t* slice maps to view [i8], not CStr.
    let sbytes: [i8; 3] = [-10i8, 25i8, -5i8]
    assert(ext.sum_i8(Slice.as_view(sbytes)) == 10)

    // 2. mut_slice(len) on void* writes through view mut [u8].
    var fill_buf: [u8; 4] = [0u8, 0u8, 0u8, 0u8]
    let filled = ext.fill_void(Slice.as_mut(inout fill_buf), 7u8)
    assert(filled == 4usize)
    assert(fill_buf[0usize] == 7u8)
    assert(fill_buf[3usize] == 7u8)

    // 3. Fixed-arity variadic wrappers (out struct, inout struct, 0 args, 1 arg, promotions, nullable).
    var ws = ext.get_winsize(1) catch |_| {
        assert(false)
        ext.WinSize.{ rows: 0u16, cols: 0u16 }
    }
    assert(ws.rows == 40u16)
    assert(ws.cols == 120u16)
    ext.bump_winsize(1, inout ws) catch |_| { assert(false) }
    assert(ws.rows == 41u16)
    assert(ws.cols == 122u16)

    let bad_ioctl = ext.get_winsize(-1) catch |e| {
        assert(e.code == -1)
        ext.WinSize.{ rows: 9u16, cols: 9u16 }
    }
    assert(bad_ioctl.rows == 9u16)

    let fd1 = ext.open_ro("/tmp") catch |_| { -1 }
    assert(fd1 == 5)
    let fd2 = ext.open_create("/tmp", 420u32) catch |_| { -1 }
    assert(fd2 == 4 + 0x40 + 420)

    var fbuf: [u8; 32] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    let fn_len = ext.format_mixed(Slice.as_mut(inout fbuf), 7u8, 12, 2.5f32, "ok")
    assert(fn_len == 11)
    let fview = Slice.sub(Slice.as_view(fbuf), 0usize, 11usize)
    assert(fview == "7:12:2.5:ok")

    assert(ext.call_opt_cstr(10, .Some("hello")) == 15)
    assert(ext.call_opt_cstr(10, .None) == 10)
    assert(ext.call_opt_tag(100u32, .Some(ext.TagId.new(42u32))) == 142u32)
    assert(ext.call_opt_tag(100u32, .None) == 100u32)

    // 4. Nullable cstr and required cstr returns.
    let term_len = match ext.get_env("TERM") {
        .Some(v) => {
            assert(v == "xterm-256color")
            Slice.len(v)
        },
        .None => 0usize,
    }
    assert(term_len == 14usize)

    let missing_env = match ext.get_env("NO_SUCH_VAR") {
        .Some(_) => true,
        .None => false,
    }
    assert(!missing_env)

    let t1 = match ext.get_tag_opt(1) {
        .Some(v) => v == "alpha",
        .None => false,
    }
    assert(t1)
    let t0 = match ext.get_tag_opt(0) {
        .Some(_) => true,
        .None => false,
    }
    assert(!t0)

    let req_ok = ext.get_tag_req(1) catch |_| { "" }
    assert(req_ok == "alpha")
    let req_err = ext.get_tag_req(0) catch |e| {
        assert(e.code == -1)
        "missing"
    }
    assert(req_err == "missing")

    io.println("overlay-ext-ok")
}
)"));

    // Run end-to-end via `stria run`.
    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", projDir.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "overlay-ext-ok\n");

    // Emit C11 and compile strictly with both GCC and Clang (and ASan/UBSan when active).
    const auto cPath = guard.path() / "emitted.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto incDir = projDir / "third_party";
    const auto extC = incDir / "extlib.c";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const std::string& cc = compilers[i];
        const auto mainObj = guard.path() / ("main_" + std::to_string(i) + ".o");
        const auto extObj = guard.path() / ("ext_" + std::to_string(i) + ".o");
        const auto outBin = guard.path() / ("bin_" + std::to_string(i));

        auto addSanFlags = []([[maybe_unused]] std::vector<std::string>& args) {
#if defined(__SANITIZE_ADDRESS__)
            args.emplace_back("-fsanitize=address,undefined");
            args.emplace_back("-fno-sanitize-recover=all");
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
            args.emplace_back("-fsanitize=address,undefined");
            args.emplace_back("-fno-sanitize-recover=all");
#endif
#endif
        };

        std::vector<std::string> cMainArgs = {
            cc,   "-std=c11",     "-Wall", "-Wextra",        "-Wpedantic", "-Werror", "-O2", "-I" + incDir.string(),
            "-c", cPath.string(), "-o",    mainObj.string(),
        };
        addSanFlags(cMainArgs);
        const ProcResult r1 = runCommand(cMainArgs);
        ASSERT_EQ(r1.exitCode, 0) << cc << " main:\n" << r1.stderrText;

        std::vector<std::string> cSrcArgs = {
            cc,   "-std=c11",    "-Wall", "-Wextra",       "-Wpedantic", "-Werror", "-O2", "-I" + incDir.string(),
            "-c", extC.string(), "-o",    extObj.string(),
        };
        addSanFlags(cSrcArgs);
        const ProcResult r2 = runCommand(cSrcArgs);
        ASSERT_EQ(r2.exitCode, 0) << cc << " extlib.c:\n" << r2.stderrText;

        std::vector<std::string> linkArgs = {cc, mainObj.string(), extObj.string(), "-o", outBin.string(), "-lm"};
        addSanFlags(linkArgs);
        const ProcResult r3 = runCommand(linkArgs);
        ASSERT_EQ(r3.exitCode, 0) << cc << " link:\n" << r3.stderrText;

        const ProcResult runBin = runCommand({outBin.string()});
        ASSERT_EQ(runBin.exitCode, 0) << cc << " run:\n" << runBin.stderrText;
        EXPECT_TRUE(runBin.stderrText.empty()) << cc << " stderr:\n" << runBin.stderrText;
        EXPECT_EQ(runBin.stdoutText, "overlay-ext-ok\n") << cc;
    }
}

TEST(CImportOverlayTest, SliceVariadicAndNullableCStrNegativeDiagnostics)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_overlay_ext_neg_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto pDir = guard.path() / "neg";
    ASSERT_TRUE(StriaTest::writeTextFile(pDir / "third_party/neg.h", R"(
#pragma once
#include <stddef.h>
#include <stdint.h>

size_t sum_i32(const int32_t* data, size_t len);
size_t sum_u8(const uint8_t* data, size_t len);
int32_t sum_i8(const int8_t* data, size_t len);
size_t mut_void(void* data, size_t len);
size_t mut_u8(uint8_t* data, size_t len);
size_t mut_char(char* data, size_t len);
int32_t var_fn(const char* fmt, ...);
int32_t ret_int(void);
const uint8_t* ret_u8ptr(void);
const char* ret_cstr(void);
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(pDir / "stria.toml", R"(
[package]
name = "neg_overlay"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "neg.h"
include_dirs = ["third_party"]
)"));

    auto checkMain = [&](std::string_view src, std::string_view expectedCode) {
        SCOPED_TRACE(std::string(expectedCode));
        ASSERT_TRUE(StriaTest::writeTextFile(pDir / "src/main.stria", src));
        const auto res = checkProjectDir(pDir);
        EXPECT_TRUE(res.hasCode(expectedCode)) << res.diags.renderHuman(res.sources);
    };

    // 1. Passing Str to non-u8 slice(len) fails with E_SEMA_TYPE_MISMATCH.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn sum_i32 as sum_i32_safe(slice(len) data);
}
fn main() {
    let _ = sum_i32_safe("nope")
}
)",
              "E_SEMA_TYPE_MISMATCH");

    // 2. Passing view [i32] to u8 slice(len) fails with E_SEMA_TYPE_MISMATCH.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn sum_u8 as sum_u8_safe(slice(len) data);
}
fn main() {
    let xs: [i32; 2] = [1, 2]
    let _ = sum_u8_safe(Slice.as_view(xs))
}
)",
              "E_SEMA_TYPE_MISMATCH");

    // 3. Immutable slice(len) on mutable void* fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn mut_void as bad_void(slice(len) data);
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");

    // 4. Direct call to variadic C function fails with E_SEMA_FFI_VARIADIC.
    checkMain(R"(
module main
cimport "neg.h" as c
fn main() {
    trust("test direct variadic rejection") {
        let _ = c.var_fn("hi")
    }
}
)",
              "E_SEMA_FFI_VARIADIC");

    // 5. Direct value reference to variadic C function fails with E_SEMA_FFI_VARIADIC.
    checkMain(R"(
module main
cimport "neg.h" as c
fn main() {
    let _ = c.var_fn
}
)",
              "E_SEMA_FFI_VARIADIC");

    // 6. Variadic overlay parameter missing `: Type` fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn var_fn as bad_var(cstr fmt, in val);
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");

    // 7. Variadic overlay parameter with non-C-ABI type fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn var_fn as bad_var_str(cstr fmt, in val: Str);
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");

    // 8. `-> nullable cstr` on int32_t return fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn ret_int as bad_null_cstr() -> nullable cstr;
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");

    // 9. `-> nullable cstr` on const uint8_t* return fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn ret_u8ptr as bad_u8_cstr() -> nullable cstr;
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");

    // 10. Combining `-> nullable cstr` with `error(null)` fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn ret_cstr as bad_combo() -> nullable cstr error(null);
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");

    // 11. `-> nullable i32` fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn ret_cstr as bad_null_i32() -> nullable i32;
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");

    // 12. Immutable slice(len) on mutable uint8_t* fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn mut_u8 as bad_mut_u8(slice(len) data);
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");

    // 13. Immutable slice(len) on mutable char* fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn mut_char as bad_mut_char(slice(len) data);
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");

    // 14. Passing Str to const int8_t* slice(len) fails with E_SEMA_TYPE_MISMATCH.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn sum_i8 as sum_i8_safe(slice(len) data);
}
fn main() {
    let _ = sum_i8_safe("nope")
}
)",
              "E_SEMA_TYPE_MISMATCH");

    // 15. Variadic `out s: cstr` fails with E_SEMA_OVERLAY_INVALID.
    checkMain(R"(
module main
overlay c "neg.h" {
    fn var_fn as bad_out_cstr(cstr fmt, out s: cstr);
}
fn main() {}
)",
              "E_SEMA_OVERLAY_INVALID");
}

TEST(CImportOverlayTest, ZeroedUnionClearsTailBytesAfterDirtyStack)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_zeroed_union_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto projDir = guard.path() / "proj";

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "third_party/wide_u.h", R"(
#pragma once
#include <stddef.h>
#include <stdint.h>

struct WideQuad {
    uint64_t q0;
    uint64_t q1;
    uint64_t q2;
    uint64_t q3;
};

union WideUnion {
    uint8_t b;
    int32_t i;
    uint64_t u;
    struct WideQuad q;
};

struct ExternHolder {
    uint8_t tag;
    union WideUnion inner;
};

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static uint64_t poison_stack_impl(uint8_t seed) {
    volatile uint8_t buf[4096];
    uint64_t acc = 0u;
    for (size_t i = 0u; i < sizeof(buf); ++i) {
        uint8_t v = (uint8_t)(seed ^ (uint8_t)i);
        buf[i] = v;
        acc += (uint64_t)buf[i];
    }
    return acc;
}

static inline uint64_t poison_stack_c(uint8_t seed) {
    return poison_stack_impl(seed);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static int inspect_union_bytes_impl(union WideUnion* p, uint8_t expected_b, size_t zero_from) {
    const unsigned char* raw = (const unsigned char*)p;
    if (zero_from > 0u && raw[0] != expected_b) {
        return 1;
    }
    for (size_t i = zero_from; i < sizeof(union WideUnion); ++i) {
        if (raw[i] != 0u) {
            return (int)(i + 2u);
        }
    }
    return 0;
}

static inline int inspect_union_bytes(union WideUnion* p, uint8_t expected_b, size_t zero_from) {
    return inspect_union_bytes_impl(p, expected_b, zero_from);
}

static inline int write_out_union(union WideUnion* out) {
    out->b = 11u;
    return 0;
}
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"(
[package]
name = "zeroed_union_reg"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "wide_u.h"
include_dirs = ["third_party"]
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src/main.stria", R"(
module main
cimport "wide_u.h" as c

overlay c "wide_u.h" {
    fn poison_stack_c as poison_stack(in seed);
    fn inspect_union_bytes as check_union_bytes(inout p, in expected_b, in zero_from);
    fn write_out_union as call_out_union(out res) error(nonzero);
}

struct StriaHolder {
    tag: u8,
    u: c.WideUnion,
    arr: [c.WideUnion; 2],
}

fn check_union_zeroed(runtime_b: u8) -> u64 {
    static_assert(size_of.[c.WideUnion]() == 32usize)

    var u0 = c.WideUnion.{ ..zeroed }
    assert(u0.b == 0u8)
    assert(u0.i == 0)
    assert(u0.u == 0u64)
    assert(u0.q.q0 == 0u64 and u0.q.q1 == 0u64 and u0.q.q2 == 0u64 and u0.q.q3 == 0u64)
    assert(check_union_bytes(inout u0, 0u8, 0usize) == 0)

    var u1 = c.WideUnion.{ b: runtime_b, ..zeroed }
    assert(u1.b == runtime_b)
    assert(u1.u == u64.from(runtime_b))
    assert(u1.q.q0 == u64.from(runtime_b) and u1.q.q1 == 0u64 and u1.q.q2 == 0u64 and u1.q.q3 == 0u64)
    assert(check_union_bytes(inout u1, runtime_b, 1usize) == 0)

    var u2 = c.WideUnion.{ i: 42, ..zeroed }
    assert(u2.i == 42)
    assert(u2.u == 42u64)
    assert(u2.q.q0 == 42u64 and u2.q.q1 == 0u64 and u2.q.q2 == 0u64 and u2.q.q3 == 0u64)
    assert(check_union_bytes(inout u2, 42u8, 4usize) == 0)

    var sh = StriaHolder.{ tag: 9u8, ..zeroed }
    assert(sh.tag == 9u8)
    assert(sh.u.u == 0u64)
    assert(check_union_bytes(inout sh.u, 0u8, 0usize) == 0)
    assert(check_union_bytes(inout sh.arr[0usize], 0u8, 0usize) == 0)
    assert(check_union_bytes(inout sh.arr[1usize], 0u8, 0usize) == 0)

    var eh = c.ExternHolder.{ tag: 5u8, ..zeroed }
    assert(eh.tag == 5u8)
    assert(eh.inner.u == 0u64)
    assert(check_union_bytes(inout eh.inner, 0u8, 0usize) == 0)

    let opt_none: Option[c.WideUnion] = .None
    match opt_none {
        .None => {}
        .Some(_) => { assert(false) }
    }

    let opt_some: Option[c.WideUnion] = .Some(c.WideUnion.{ b: 3u8, ..zeroed })
    match opt_some {
        .None => { assert(false) }
        .Some(v) => {
            var mv = v
            assert(mv.b == 3u8)
            assert(mv.u == 3u64)
            assert(check_union_bytes(inout mv, 3u8, 1usize) == 0)
        }
    }

    var tup: (u8, c.WideUnion) = (1u8, c.WideUnion.{ b: 4u8, ..zeroed })
    assert(tup.0 == 1u8)
    assert(tup.1.b == 4u8)
    assert(check_union_bytes(inout tup.1, 4u8, 1usize) == 0)

    var out_u = call_out_union() catch |_| {
        assert(false)
        c.WideUnion.{ ..zeroed }
    }
    assert(out_u.b == 11u8)
    assert(out_u.u == 11u64)
    assert(check_union_bytes(inout out_u, 11u8, 1usize) == 0)

    u0.u +% u1.u +% u2.u +% out_u.u
}

fn main() {
    let seeds: [u8; 4] = [0xA5u8, 0x5Au8, 0xFFu8, 0x7Eu8]
    var total: u64 = 0u64
    for s in 0usize..4usize {
        total = total +% poison_stack(seeds[s])
        total = total +% check_union_zeroed(seeds[s])
    }
    assert(total != 0u64)
}
)"));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto cPath = guard.path() / "zeroed_union_bootstrap.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    std::ifstream ifs(cPath);
    ASSERT_TRUE(ifs.is_open()) << cPath;
    std::ostringstream ss;
    ss << ifs.rdbuf();
    const std::string cCode = ss.str();
    EXPECT_NE(cCode.find("memset(&"), std::string::npos) << "C11 output must zero C unions with memset";

    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        for (const char* optFlag : {"-O0", "-O2"}) {
            const auto outBin = guard.path() / ("zeroed_union_" + std::to_string(ci) + optFlag);
            const ProcResult ccRes = runCommand({
                compilers[ci],
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                optFlag,
                "-I" + (projDir / "third_party").string(),
                cPath.string(),
                "-o",
                outBin.string(),
                "-lm",
            });
            ASSERT_EQ(ccRes.exitCode, 0) << compilers[ci] << " " << optFlag << ": " << ccRes.stderrText;
            const ProcResult runRes = runCommand({outBin.string()});
            ASSERT_EQ(runRes.exitCode, 0) << compilers[ci] << " " << optFlag << ": " << runRes.stderrText;
            EXPECT_TRUE(runRes.stderrText.empty()) << compilers[ci] << " " << optFlag << ": " << runRes.stderrText;
        }
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    // Verify native x86-64 codegen also clears all union tail bytes after dirtying the stack.
    const auto natDir = guard.path() / "proj_native";
    ASSERT_TRUE(StriaTest::writeTextFile(natDir / "third_party/wide_u.h", R"(
#pragma once
#include <stdint.h>

struct WideQuad {
    uint64_t q0;
    uint64_t q1;
    uint64_t q2;
    uint64_t q3;
};

union WideUnion {
    uint8_t b;
    int32_t i;
    uint64_t u;
    struct WideQuad q;
};
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(natDir / "stria.toml", R"(
[package]
name = "zeroed_union_native"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "wide_u.h"
include_dirs = ["third_party"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(natDir / "src/main.stria", R"(
module main
cimport "wide_u.h" as c

struct StackBuf {
    data: [u8; 4096],
}

fn dirty_stack(seed: u8) -> u64 {
    var buf = StackBuf.{ ..zeroed }
    var acc: u64 = 0u64
    for i in 0usize..4096usize {
        buf.data[i] = seed ^ u8.trunc(i)
        acc = acc +% u64.from(buf.data[i])
    }
    acc
}

fn check_native_union() -> u64 {
    let u0 = c.WideUnion.{ ..zeroed }
    assert(u0.b == 0u8 and u0.u == 0u64)
    assert(u0.q.q0 == 0u64 and u0.q.q1 == 0u64 and u0.q.q2 == 0u64 and u0.q.q3 == 0u64)
    let u1 = c.WideUnion.{ b: 7u8, ..zeroed }
    assert(u1.b == 7u8 and u1.u == 7u64)
    assert(u1.q.q0 == 7u64 and u1.q.q1 == 0u64 and u1.q.q2 == 0u64 and u1.q.q3 == 0u64)
    u0.u +% u1.u
}

fn main() {
    let _ = dirty_stack(0xA5u8)
    let r = check_native_union()
    assert(r == 7u64)
}
)"));
    const auto natBin = guard.path() / "zeroed_union_nat";
    const ProcResult natBuild = runCommand({STRIA_BIN_PATH, "build-native", natDir.string(), "-o", natBin.string()});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
#endif
}

} // namespace
