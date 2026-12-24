// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Manifest.h"
#include "ModuleGraph.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

namespace {

using StriaTest::ProcResult;
using StriaTest::runCommand;

class TempProjectDir
{
public:
    TempProjectDir()
        : m_guard(StriaTest::makeUniqueTempDir("stria_modtest"))
    {
    }

    const std::filesystem::path& path() const
    {
        return m_guard.path();
    }

    std::filesystem::path writeFile(const std::string& rel, std::string_view content) const
    {
        EXPECT_FALSE(m_guard.path().empty());
        const auto full = m_guard.path() / rel;
        EXPECT_TRUE(StriaTest::writeTextFile(full, content)) << "failed to write " << full.string();
        return full;
    }

private:
    StriaTest::TempDirGuard m_guard;
};

class ScopedCwd
{
public:
    explicit ScopedCwd(const std::filesystem::path& target)
    {
        std::error_code ec;
        m_prev = std::filesystem::current_path(ec);
        if (!ec) {
            std::filesystem::current_path(target, ec);
            m_changed = !ec;
        }
    }
    ~ScopedCwd()
    {
        if (m_changed && !m_prev.empty()) {
            std::error_code ec;
            std::filesystem::current_path(m_prev, ec);
        }
    }
    ScopedCwd(const ScopedCwd&) = delete;
    ScopedCwd& operator=(const ScopedCwd&) = delete;

    bool ok() const
    {
        return m_changed;
    }

private:
    std::filesystem::path m_prev;
    bool m_changed = false;
};

bool hasDiagCode(const Stria::DiagSink& diags, std::string_view code)
{
    for (const auto& d : diags.diagnostics()) {
        if (d.code == code) {
            return true;
        }
    }
    return false;
}

bool checkProject(const std::filesystem::path& entry, Stria::SourceManager& sources, Stria::StringPool& strings,
                  Stria::DiagSink& diags)
{
    Stria::AstPool ast;
    Stria::Program program;
    if (!Stria::loadProgram(entry, sources, strings, ast, diags, program)) {
        return false;
    }
    (void)Stria::checkProgram(ast, program, strings, diags);
    return !diags.hasErrors();
}

TEST(ModuleTest, ParsesManifestWithDepsAndDepRules)
{
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    const auto manifestPath = tmp.writeFile("stria.toml", R"(
# Package metadata
[package]
name = "demo"
version = "0.2.0"
edition = "2026"
entry = "src/app.stria"

[dependencies]
mathlib = { features = ["simd", "fast"], path = "../mathlib" }
util.path = "../util"

[[dep_rules]]
from = [
    "core/**",
]
forbid_transitive = [
    "platform/**",
    "ui/gpu",
]
)");

    Stria::SourceManager sources;
    Stria::DiagSink diags;
    Stria::Manifest m;
    ASSERT_TRUE(Stria::loadManifest(manifestPath, m, diags)) << diags.renderHuman(sources);
    EXPECT_EQ(m.packageName, "demo");
    EXPECT_EQ(m.packageVersion, "0.2.0");
    EXPECT_EQ(m.edition, "2026");
    EXPECT_EQ(m.entry, "src/app.stria");
    ASSERT_EQ(m.pathDeps.size(), 2u);
    std::error_code ec;
    const auto expectedMath = std::filesystem::weakly_canonical(tmp.path().parent_path() / "mathlib", ec);
    const auto expectedUtil = std::filesystem::weakly_canonical(tmp.path().parent_path() / "util", ec);
    EXPECT_EQ(m.pathDeps[0].alias, "mathlib");
    EXPECT_EQ(m.pathDeps[0].path, expectedMath);
    EXPECT_EQ(m.pathDeps[1].alias, "util");
    EXPECT_EQ(m.pathDeps[1].path, expectedUtil);
    ASSERT_EQ(m.depRules.size(), 1u);
    ASSERT_EQ(m.depRules[0].from.size(), 1u);
    EXPECT_EQ(m.depRules[0].from[0], "core/**");
    ASSERT_EQ(m.depRules[0].forbidTransitive.size(), 2u);
    EXPECT_EQ(m.depRules[0].forbidTransitive[0], "platform/**");
    EXPECT_EQ(m.depRules[0].forbidTransitive[1], "ui/gpu");
}

TEST(ModuleTest, RejectsUnterminatedEscapedTomlStringAndInvalidPackageName)
{
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());

    {
        const auto mf = tmp.writeFile("bad_esc/stria.toml", "[package]\nname = \"foo\\\"\n");
        Stria::DiagSink diags;
        Stria::Manifest m;
        EXPECT_FALSE(Stria::loadManifest(mf, m, diags));
        EXPECT_TRUE(hasDiagCode(diags, "E_MANIFEST_PARSE"));
    }

    {
        const auto mf = tmp.writeFile("bad_traversal/stria.toml", "[package]\nname = \"../outside\"\n");
        Stria::DiagSink diags;
        Stria::Manifest m;
        EXPECT_FALSE(Stria::loadManifest(mf, m, diags));
        EXPECT_TRUE(hasDiagCode(diags, "E_MANIFEST_PARSE"));
    }

    {
        const auto mf = tmp.writeFile("bad_dash/stria.toml", "[package]\nname = \"-O2\"\n");
        Stria::DiagSink diags;
        Stria::Manifest m;
        EXPECT_FALSE(Stria::loadManifest(mf, m, diags));
        EXPECT_TRUE(hasDiagCode(diags, "E_MANIFEST_PARSE"));
    }
}

TEST(ModuleTest, MatchesModuleGlobs)
{
    EXPECT_TRUE(Stria::matchModuleGlob("math/vec2", "math/vec2"));
    EXPECT_FALSE(Stria::matchModuleGlob("math/vec2", "math/vec3"));

    EXPECT_TRUE(Stria::matchModuleGlob("math/*", "math/vec2"));
    EXPECT_FALSE(Stria::matchModuleGlob("math/*", "math/a/b"));

    EXPECT_TRUE(Stria::matchModuleGlob("math/**", "math/vec2"));
    EXPECT_TRUE(Stria::matchModuleGlob("math/**", "math/a/b/c"));
    EXPECT_TRUE(Stria::matchModuleGlob("math/**", "math"));
    EXPECT_FALSE(Stria::matchModuleGlob("math/**", "math2/vec2"));

    EXPECT_TRUE(Stria::matchModuleGlob("**/internal", "internal"));
    EXPECT_TRUE(Stria::matchModuleGlob("**/internal", "a/b/internal"));
    EXPECT_FALSE(Stria::matchModuleGlob("**/internal", "a/b/public"));

    // Repeated `**` segments must terminate quickly without exponential backtracking.
    EXPECT_FALSE(Stria::matchModuleGlob("**/**/**/**/**/**/tail", "a/b/c/d/e/f/g/h/i/j/k/miss"));
}

TEST(ModuleTest, RunsExampleProjectEndToEnd)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto projectDir = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "project";

    const ProcResult rDir = runCommand({STRIA_BIN_PATH, "run", projectDir.string()});
    ASSERT_EQ(rDir.exitCode, 0) << "stderr:\n" << rDir.stderrText;
    EXPECT_TRUE(rDir.stderrText.empty()) << rDir.stderrText;
    EXPECT_EQ(rDir.stdoutText, "40\n7\n25\n");

    const ProcResult rToml = runCommand({STRIA_BIN_PATH, "run", (projectDir / "stria.toml").string()});
    ASSERT_EQ(rToml.exitCode, 0) << "stderr:\n" << rToml.stderrText;
    EXPECT_EQ(rToml.stdoutText, "40\n7\n25\n");

    const ProcResult rCheck = runCommand({STRIA_BIN_PATH, "check", "--json", projectDir.string()});
    ASSERT_EQ(rCheck.exitCode, 0) << "stderr:\n" << rCheck.stderrText;
    EXPECT_NE(rCheck.stdoutText.find("\"ok\":true"), std::string::npos) << rCheck.stdoutText;
    EXPECT_NE(rCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << rCheck.stdoutText;
}

TEST(ModuleTest, ExampleProjectGeneratedCCompilesCleanWithStrictPedanticFlags)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    const auto projectDir = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "project";
    const auto cPath = tmp.path() / "project_demo.c";
    const auto binPath = tmp.path() / "project_demo";

    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", projectDir.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << "stderr:\n" << emitRes.stderrText;

    const ProcResult ccRes = runCommand({
        "cc",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        "-O1",
        cPath.string(),
        "-o",
        binPath.string(),
        "-lm",
    });
    ASSERT_EQ(ccRes.exitCode, 0) << "cc stderr:\n" << ccRes.stderrText;

    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "40\n7\n25\n");
}

TEST(ModuleTest, FindsManifestUpwardForBareFilenameInCwd)
{
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    tmp.writeFile("stria.toml", R"(
[package]
name = "bare_cwd"
version = "0.1.0"
[[dep_rules]]
from = "main"
forbid_transitive = ["forbidden"]
)");
    tmp.writeFile("src/forbidden.stria", "module forbidden\npub fn f() -> i32 { 1 }\n");
    tmp.writeFile("src/main.stria", "module main\nimport forbidden\nfn main() { io.println(forbidden.f()) }\n");

    const ScopedCwd cwd(tmp.path() / "src");
    ASSERT_TRUE(cwd.ok());

    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    EXPECT_FALSE(checkProject("main.stria", sources, strings, diags));
    EXPECT_TRUE(hasDiagCode(diags, "E_MOD_DEP_RULE")) << diags.renderHuman(sources);
}

TEST(ModuleTest, AllowsLocalShadowingImportAliasAndEmitsWarningFreeUnusedVars)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    tmp.writeFile("stria.toml", "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\n");
    tmp.writeFile("src/geom/point.stria", R"(
module geom/point

pub struct Point {
    x: i32,
    y: i32,
}
)");
    tmp.writeFile("src/main.stria", R"(
module main
import geom/point

fn read_x(point: point.Point, unused_param: i32) -> i32 {
    var unused_var: i32 = 9
    point.x
}

fn main() {
    let p = point.Point.{ x: 11, y: 22 }
    io.println(read_x(p, 0))
}
)");

    const auto cPath = tmp.path() / "shadow.c";
    const auto binPath = tmp.path() / "shadow_bin";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", tmp.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << "stderr:\n" << emitRes.stderrText;

    const ProcResult ccRes = runCommand({
        "cc",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        cPath.string(),
        "-o",
        binPath.string(),
        "-lm",
    });
    ASSERT_EQ(ccRes.exitCode, 0) << "cc stderr:\n" << ccRes.stderrText;

    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "11\n");
}

TEST(ModuleTest, SupportsDiamondImportsAndSharedTypes)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    tmp.writeFile("stria.toml", R"(
[package]
name = "diamond"
version = "0.1.0"
edition = "2026"
)");
    tmp.writeFile("src/shared/point.stria", R"(
module shared/point

pub struct Point {
    x: i32,
    y: i32,
}
)");
    tmp.writeFile("src/left.stria", R"(
module left
import shared/point

pub fn origin() -> point.Point {
    point.Point.{ x: 4, y: 9 }
}
)");
    tmp.writeFile("src/right.stria", R"(
module right
import shared/point as pt

pub fn sum(p: pt.Point) -> i32 {
    p.x + p.y
}
)");
    tmp.writeFile("src/main.stria", R"(
module main
import left
import right

fn main() {
    let p = left.origin()
    let s = right.sum(p)
    io.println(s)
}
)");

    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", tmp.path().string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_EQ(r.stdoutText, "13\n");
}

TEST(ModuleTest, IsolatesIdenticalSymbolNamesAcrossModules)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    tmp.writeFile("stria.toml", R"(
[package]
name = "isolation"
version = "0.1.0"
edition = "2026"
)");
    tmp.writeFile("src/a.stria", R"(
module a

pub const VAL: i32 = 10
pub struct Box { v: i32 }
pub enum Kind { One, Two(i32) }
pub table Bag { v: i32 }

pub fn compute() -> i32 {
    let b = Box.{ v: VAL }
    let k = Kind.Two(b.v)
    match k {
        Kind.One => 0,
        Kind.Two(x) => x + 1,
    }
}
)");
    tmp.writeFile("src/b.stria", R"(
module b

pub const VAL: i32 = 20
pub struct Box { v: i32 }
pub enum Kind { One, Two(i32) }
pub table Bag { v: i32 }

pub fn compute() -> i32 {
    let b = Box.{ v: VAL }
    let k = Kind.Two(b.v)
    match k {
        Kind.One => 0,
        Kind.Two(x) => x + 2,
    }
}
)");
    tmp.writeFile("src/main.stria", R"(
module main
import a
import b

fn main() {
    io.println(a.compute() + b.compute())
}
)");

    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", tmp.path().string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_EQ(r.stdoutText, "33\n");
}

TEST(ModuleTest, RejectsPrivateItemsAcrossModules)
{
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    tmp.writeFile("stria.toml", R"(
[package]
name = "vis"
version = "0.1.0"
edition = "2026"
)");
    tmp.writeFile("src/lib.stria", R"(
module lib

const SECRET: i32 = 42
struct Hidden { x: i32 }
enum SecretEnum { A }
table SecretTable { x: i32 }
type SecretAlias = i32

fn secret_fn() -> i32 {
    SECRET
}
)");
    tmp.writeFile("src/main.stria", R"(
module main
import lib

fn use_alias(x: lib.SecretAlias) -> i32 {
    x
}

fn main() {
    let a = lib.SECRET
    let b = lib.secret_fn()
    let c = lib.Hidden.{ x: 1 }
    let d = lib.SecretEnum.A
    var t = lib.SecretTable.new(2)
    let _ = use_alias(a + b + c.x)
    let _ = d
    let _ = t
}
)");

    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    EXPECT_FALSE(checkProject(tmp.path(), sources, strings, diags));

    size_t privateCount = 0;
    for (const auto& d : diags.diagnostics()) {
        if (d.code == "E_SEMA_PRIVATE_ITEM") {
            ++privateCount;
        }
    }
    EXPECT_EQ(privateCount, 6u) << diags.renderHuman(sources);
}

TEST(ModuleTest, RejectsImportCycle)
{
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    tmp.writeFile("stria.toml", R"(
[package]
name = "cycle"
version = "0.1.0"
edition = "2026"
)");
    tmp.writeFile("src/a.stria", R"(
module a
import b
pub fn fa() -> i32 { b.fb() }
)");
    tmp.writeFile("src/b.stria", R"(
module b
import a
pub fn fb() -> i32 { a.fa() }
)");
    tmp.writeFile("src/main.stria", R"(
module main
import a
fn main() { let _ = a.fa() }
)");

    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    EXPECT_FALSE(checkProject(tmp.path(), sources, strings, diags));
    EXPECT_TRUE(hasDiagCode(diags, "E_MOD_CYCLE")) << diags.renderHuman(sources);
}

TEST(ModuleTest, RejectsDuplicateImportAliasAndMissingModuleAndNameMismatch)
{
    {
        TempProjectDir tmp;
        ASSERT_FALSE(tmp.path().empty());
        tmp.writeFile("stria.toml", "[package]\nname = \"dup\"\nversion = \"0.1.0\"\n");
        tmp.writeFile("src/a/util.stria", "module a/util\npub fn f() -> i32 { 1 }\n");
        tmp.writeFile("src/b/util.stria", "module b/util\npub fn f() -> i32 { 2 }\n");
        tmp.writeFile("src/main.stria", "module main\nimport a/util\nimport b/util\nfn main() {}\n");

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        EXPECT_FALSE(checkProject(tmp.path(), sources, strings, diags));
        EXPECT_TRUE(hasDiagCode(diags, "E_MOD_DUPLICATE_ALIAS")) << diags.renderHuman(sources);
    }

    {
        TempProjectDir tmp;
        ASSERT_FALSE(tmp.path().empty());
        tmp.writeFile("stria.toml", "[package]\nname = \"miss\"\nversion = \"0.1.0\"\n");
        tmp.writeFile("src/main.stria", "module main\nimport does/not/exist\nfn main() {}\n");

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        EXPECT_FALSE(checkProject(tmp.path(), sources, strings, diags));
        EXPECT_TRUE(hasDiagCode(diags, "E_MOD_NOT_FOUND")) << diags.renderHuman(sources);
    }

    {
        TempProjectDir tmp;
        ASSERT_FALSE(tmp.path().empty());
        tmp.writeFile("stria.toml", "[package]\nname = \"mismatch\"\nversion = \"0.1.0\"\n");
        tmp.writeFile("src/math/vec.stria", "module wrong/name\npub fn f() -> i32 { 1 }\n");
        tmp.writeFile("src/main.stria", "module main\nimport math/vec\nfn main() { let _ = vec.f() }\n");

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        EXPECT_FALSE(checkProject(tmp.path(), sources, strings, diags));
        EXPECT_TRUE(hasDiagCode(diags, "E_MOD_NAME_MISMATCH")) << diags.renderHuman(sources);
    }
}

TEST(ModuleTest, EnforcesTransitiveDepRulesFirewall)
{
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    tmp.writeFile("stria.toml", R"(
[package]
name = "layers"
version = "0.1.0"
edition = "2026"

[[dep_rules]]
from = "core/**"
forbid_transitive = ["platform/**"]
)");
    tmp.writeFile("src/platform/linux.stria", R"(
module platform/linux
pub fn id() -> i32 { 7 }
)");
    tmp.writeFile("src/mid/bridge.stria", R"(
module mid/bridge
import platform/linux
pub fn bridged() -> i32 { linux.id() }
)");
    tmp.writeFile("src/core/engine.stria", R"(
module core/engine
import mid/bridge
pub fn tick() -> i32 { bridge.bridged() }
)");
    tmp.writeFile("src/main.stria", R"(
module main
import core/engine
fn main() { io.println(engine.tick()) }
)");

    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    EXPECT_FALSE(checkProject(tmp.path(), sources, strings, diags));
    EXPECT_TRUE(hasDiagCode(diags, "E_MOD_DEP_RULE")) << diags.renderHuman(sources);
}

TEST(ModuleTest, ResolvesMultiFilePathDependenciesAndLibEntryWithCustomAlias)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    TempProjectDir tmp;
    ASSERT_FALSE(tmp.path().empty());
    tmp.writeFile("mylib/stria.toml", R"(
[package]
name = "mylib"
version = "0.1.0"
edition = "2026"
)");
    tmp.writeFile("mylib/src/inner/helper.stria", R"(
module inner/helper

pub fn add_two(x: i32) -> i32 {
    x + 2
}
)");
    tmp.writeFile("mylib/src/lib.stria", R"(
module lib
import inner/helper

pub fn triple_plus_two(x: i32) -> i32 {
    helper.add_two(x * 3)
}
)");
    tmp.writeFile("app/stria.toml", R"(
[package]
name = "app"
version = "0.1.0"
edition = "2026"

[dependencies]
ml = { path = "../mylib" }
)");
    tmp.writeFile("app/src/main.stria", R"(
module main
import ml

fn main() {
    io.println(ml.triple_plus_two(14))
}
)");

    const ProcResult r = runCommand({STRIA_BIN_PATH, "run", (tmp.path() / "app").string()});
    ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
    EXPECT_EQ(r.stdoutText, "44\n");
}

TEST(ModuleTest, SupportsCrossModuleConstInitializerAndCatchesConstErrorsInSema)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    {
        TempProjectDir tmp;
        ASSERT_FALSE(tmp.path().empty());
        tmp.writeFile("stria.toml", "[package]\nname = \"consts\"\nversion = \"0.1.0\"\n");
        tmp.writeFile("src/cfg.stria", "module cfg\npub const BASE: i32 = 17\n");
        tmp.writeFile("src/main.stria", R"(
module main
import cfg

const NEG_BASE: i32 = -cfg.BASE

fn main() {
    io.println(NEG_BASE)
}
)");

        const ProcResult r = runCommand({STRIA_BIN_PATH, "run", tmp.path().string()});
        ASSERT_EQ(r.exitCode, 0) << "stderr:\n" << r.stderrText;
        EXPECT_EQ(r.stdoutText, "-17\n");
    }

    {
        TempProjectDir tmp;
        ASSERT_FALSE(tmp.path().empty());
        tmp.writeFile("stria.toml", "[package]\nname = \"constcycle\"\nversion = \"0.1.0\"\n");
        tmp.writeFile("src/main.stria", R"(
module main

const A: i32 = B
const B: i32 = A

fn main() {
    io.println(A)
}
)");

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        EXPECT_FALSE(checkProject(tmp.path(), sources, strings, diags));
        EXPECT_TRUE(hasDiagCode(diags, "E_SEMA_CONST_CYCLE")) << diags.renderHuman(sources);
    }

    {
        TempProjectDir tmp;
        ASSERT_FALSE(tmp.path().empty());
        tmp.writeFile("stria.toml", "[package]\nname = \"constoverflow\"\nversion = \"0.1.0\"\n");
        tmp.writeFile("src/main.stria", R"(
module main

const MIN32: i32 = -2147483648
const BAD: i32 = -MIN32

fn main() {
    io.println(BAD)
}
)");

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        EXPECT_FALSE(checkProject(tmp.path(), sources, strings, diags));
        EXPECT_TRUE(hasDiagCode(diags, "E_SEMA_CONST_OVERFLOW")) << diags.renderHuman(sources);
    }
}

} // namespace
