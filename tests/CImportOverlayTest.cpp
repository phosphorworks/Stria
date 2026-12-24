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

#include <filesystem>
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
    const auto dir = StriaTest::makeUniqueTempDir("stria_cimport_cidx_cache");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto childPath = guard.path() / "inc" / "child.h";
    const auto hdrPath = guard.path() / "inc" / "demo.h";
    const auto cacheDir = guard.path() / ".stria-cache";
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

} // namespace
