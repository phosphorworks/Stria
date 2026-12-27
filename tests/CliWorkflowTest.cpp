// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Formatter.h"
#include "Linter.h"
#include "Lockfile.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace CliWorkflowDetail {

class ScopedSetEnv
{
public:
    ScopedSetEnv(const char* name, const std::string& value)
        : m_name(name)
    {
        if (const char* cur = std::getenv(m_name.c_str()); cur != nullptr) {
            m_hadPrev = true;
            m_prevVal = cur;
        }
        ::setenv(m_name.c_str(), value.c_str(), 1);
    }
    ~ScopedSetEnv()
    {
        if (m_hadPrev) {
            ::setenv(m_name.c_str(), m_prevVal.c_str(), 1);
        } else {
            ::unsetenv(m_name.c_str());
        }
    }
    ScopedSetEnv(const ScopedSetEnv&) = delete;
    ScopedSetEnv& operator=(const ScopedSetEnv&) = delete;

private:
    std::string m_name;
    std::string m_prevVal;
    bool m_hadPrev = false;
};

std::string readText(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    std::ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

bool hasAnyStriaCacheDir(const std::filesystem::path& root)
{
    std::error_code ec;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root, ec)) {
        if (entry.path().filename() == ".stria-cache") {
            return true;
        }
    }
    return false;
}

bool dirHasAnyRegularFile(const std::filesystem::path& root)
{
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) {
        return false;
    }
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root, ec)) {
        if (entry.is_regular_file(ec)) {
            return true;
        }
    }
    return false;
}

} // namespace CliWorkflowDetail

TEST(CliWorkflowTest, OutOfTreeXdgCacheAndOverrides)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_cache");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    const auto projDir = guard.path() / "proj";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"(# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

[package]
name = "cache_demo"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["sys/tiny"]

[[c_headers]]
module = "sys/tiny"
header = "tiny.h"
include_dirs = ["inc"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "inc" / "tiny.h", R"(#pragma once
#define TINY_VAL 41
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "sys" / "tiny.stria",
                                         R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module sys/tiny

cimport "tiny.h" as c

pub fn get_val() -> i32 {
    c.TINY_VAL
}
)"));
    ASSERT_TRUE(
        StriaTest::writeTextFile(projDir / "src" / "main.stria", R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module main

import sys/tiny as tiny

fn main() -> i32 {
    io.println(tiny.get_val() + 1)
    0
}

test "tiny value works" {
    assert(tiny.get_val() == 41)
}
)"));

    const auto outBin = guard.path() / "cache_demo_bin";
    const auto checkRes = StriaTest::runCommand({STRIA_BIN_PATH, "check", projDir.string()});
    ASSERT_EQ(checkRes.exitCode, 0) << checkRes.stderrText;
    EXPECT_FALSE(hasAnyStriaCacheDir(projDir));
    EXPECT_TRUE(dirHasAnyRegularFile(xdgCache / "stria"));

    const auto buildRes = StriaTest::runCommand({STRIA_BIN_PATH, "build", projDir.string(), "-o", outBin.string()});
    ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
    EXPECT_FALSE(hasAnyStriaCacheDir(projDir));

    const auto runRes = StriaTest::runCommand({STRIA_BIN_PATH, "run", projDir.string()});
    ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "42\n");
    EXPECT_FALSE(hasAnyStriaCacheDir(projDir));

    const auto testRes = StriaTest::runCommand({STRIA_BIN_PATH, "test", projDir.string()});
    ASSERT_EQ(testRes.exitCode, 0) << testRes.stderrText;
    EXPECT_FALSE(hasAnyStriaCacheDir(projDir));

    // Verify `--cache-dir` override lands cache files in the explicit directory.
    const auto customCache = guard.path() / "custom_cache";
    const auto cliOverrideRes =
        StriaTest::runCommand({STRIA_BIN_PATH, "test", "--cache-dir", customCache.string(), projDir.string()});
    ASSERT_EQ(cliOverrideRes.exitCode, 0) << cliOverrideRes.stderrText;
    EXPECT_TRUE(dirHasAnyRegularFile(customCache));
    EXPECT_FALSE(hasAnyStriaCacheDir(projDir));

    // Verify `STRIA_CACHE_DIR` env override works.
    const auto envCache = guard.path() / "env_cache";
    {
        const ScopedSetEnv setEnvCache("STRIA_CACHE_DIR", envCache.string());
        const auto envCheckRes = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--incremental", projDir.string()});
        ASSERT_EQ(envCheckRes.exitCode, 0) << envCheckRes.stderrText;
    }
    EXPECT_TRUE(dirHasAnyRegularFile(envCache));
    EXPECT_FALSE(hasAnyStriaCacheDir(projDir));
}

TEST(CliWorkflowTest, IncrementalCheckCachesAndInvalidates)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_inc_check");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    const auto projDir = guard.path() / "proj";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"(# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

[package]
name = "inc_demo"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
)"));
    const auto helperPath = projDir / "src" / "helper.stria";
    const auto mainPath = projDir / "src" / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(helperPath, R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module helper

pub fn compute(x: i32) -> i32 {
    x + 1
}
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module main

import helper

fn main() -> i32 {
    helper.compute(10) - 11
}
)"));

    const auto r1 = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--incremental", projDir.string()});
    ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
    EXPECT_NE(r1.stdoutText.find("incremental check: 0 cached, 2 checked"), std::string::npos) << r1.stdoutText;

    const auto r2 = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--incremental", projDir.string()});
    ASSERT_EQ(r2.exitCode, 0) << r2.stderrText;
    EXPECT_NE(r2.stdoutText.find("incremental check: 2 cached, 0 checked"), std::string::npos) << r2.stdoutText;

    // Editing the imported module invalidates both helper and main.
    ASSERT_TRUE(StriaTest::writeTextFile(helperPath, R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module helper

pub fn compute(x: i32) -> i32 {
    x + 2
}
)"));
    const auto r3 = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--incremental", projDir.string()});
    ASSERT_EQ(r3.exitCode, 0) << r3.stderrText;
    EXPECT_NE(r3.stdoutText.find("incremental check: 0 cached, 2 checked"), std::string::npos) << r3.stdoutText;

    // Repeat run hits cache again.
    const auto r4 = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--incremental", projDir.string()});
    ASSERT_EQ(r4.exitCode, 0) << r4.stderrText;
    EXPECT_NE(r4.stdoutText.find("incremental check: 2 cached, 0 checked"), std::string::npos) << r4.stdoutText;

    // Semantic error invalidates cache and keeps failing on repeat runs.
    ASSERT_TRUE(StriaTest::writeTextFile(helperPath, R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module helper

pub fn compute(x: i32) -> i32 {
    "broken"
}
)"));
    const auto r5 = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--incremental", projDir.string()});
    EXPECT_NE(r5.exitCode, 0);
    const auto r6 = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--incremental", projDir.string()});
    EXPECT_NE(r6.exitCode, 0);
    EXPECT_FALSE(hasAnyStriaCacheDir(projDir));
}

TEST(CliWorkflowTest, TestSelectionSlowestFailedSeedsFuzzAndReplay)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_test_wf");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());
    const auto cacheDir = guard.path() / "custom_test_cache";

    const auto projDir = guard.path() / "proj";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"(# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

[package]
name = "test_wf"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "env_check.h"
include_dirs = ["csrc"]

[[c_sources]]
module = "main"
files = ["csrc/env_check.c"]
include_dirs = ["csrc"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "csrc" / "env_check.h", R"(#pragma once
#include <stdint.h>
int32_t env_equals(const char* key, const char* expected);
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "csrc" / "env_check.c", R"(#include "env_check.h"
#include <stdlib.h>
#include <string.h>
int32_t env_equals(const char* key, const char* expected) {
    const char* v = getenv(key);
    return (v && strcmp(v, expected) == 0) ? 1 : 0;
}
)"));

    const auto mainPath = projDir / "src" / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module main

import std/testing/prop
cimport "env_check.h" as envc

overlay c "env_check.h" {
    fn env_equals as env_equals_safe(cstr key, cstr expected);
}

test "alpha_fast" {
    assert(1 + 1 == 2)
}

test "beta_env_and_iters" {
    let iters_ok = env_equals_safe("STRIA_TEST_ITERS", "37") == 1
    var acc: i64 = 0i64
    for i in 0i64..20000i64 {
        acc = acc + i
    }
    assert(acc > 0i64)
    assert(iters_ok)
}

test "gamma_seed_sensitive" {
    var expected = prop.rng_new(3u64)
    let bad_val = prop.next_u64(inout expected)
    let actual = Rng.next_u64()
    assert(actual != bad_val)
}
)"));

    // 1. `--list` prints discovered tests without compiling or executing.
    const auto listAll =
        StriaTest::runCommand({STRIA_BIN_PATH, "test", "--list", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(listAll.exitCode, 0) << listAll.stderrText;
    EXPECT_EQ(listAll.stdoutText, "main::alpha_fast\nmain::beta_env_and_iters\nmain::gamma_seed_sensitive\n");

    const auto listFiltered = StriaTest::runCommand(
        {STRIA_BIN_PATH, "test", "--list", "--filter", "gamma", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(listFiltered.exitCode, 0) << listFiltered.stderrText;
    EXPECT_EQ(listFiltered.stdoutText, "main::gamma_seed_sensitive\n");

    // 2. Run across seeds 1..4 with `--fuzz 37` and `--slowest 2`. Seed 3 fails `gamma_seed_sensitive`.
    const auto multiSeed = StriaTest::runCommand({
        STRIA_BIN_PATH,
        "test",
        "--seed",
        "1",
        "--seeds",
        "4",
        "--fuzz",
        "37",
        "--slowest",
        "2",
        "--cache-dir",
        cacheDir.string(),
        projDir.string(),
    });
    ASSERT_NE(multiSeed.exitCode, 0) << multiSeed.stdoutText << "\nstderr:\n" << multiSeed.stderrText;
    EXPECT_NE(multiSeed.stdoutText.find("slowest tests:"), std::string::npos) << multiSeed.stdoutText << "\nstderr:\n"
                                                                              << multiSeed.stderrText;
    EXPECT_NE(multiSeed.stdoutText.find(" ms  "), std::string::npos) << multiSeed.stdoutText;
    EXPECT_NE(multiSeed.stdoutText.find("stria test --seed 3 --filter 'main::gamma_seed_sensitive'"), std::string::npos)
        << multiSeed.stdoutText;
    EXPECT_TRUE(std::filesystem::is_regular_file(cacheDir / "last-failure.json"));
    EXPECT_TRUE(std::filesystem::is_regular_file(cacheDir / "last-test-run.json"));

    // 3. `--replay last` replays seed 3 and the saved failing filter.
    const auto replayLast = StriaTest::runCommand(
        {STRIA_BIN_PATH, "test", "--replay", "last", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_NE(replayLast.exitCode, 0) << replayLast.stdoutText;
    EXPECT_NE(replayLast.stdoutText.find("FAIL main::gamma_seed_sensitive"), std::string::npos)
        << replayLast.stdoutText;
    EXPECT_EQ(replayLast.stdoutText.find("PASS main::alpha_fast"), std::string::npos) << replayLast.stdoutText;

    // 4. `--replay <path>` also replays the saved record.
    const auto replayPath =
        StriaTest::runCommand({STRIA_BIN_PATH, "test", "--replay", (cacheDir / "last-failure.json").string(),
                               "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_NE(replayPath.exitCode, 0) << replayPath.stdoutText;
    EXPECT_NE(replayPath.stdoutText.find("FAIL main::gamma_seed_sensitive"), std::string::npos)
        << replayPath.stdoutText;

    // 5. `--failed` runs only the previously failed test. With seed 1 it passes and clears the failed set.
    const auto failedRun = StriaTest::runCommand(
        {STRIA_BIN_PATH, "test", "--failed", "--seed", "1", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(failedRun.exitCode, 0) << failedRun.stdoutText << failedRun.stderrText;
    EXPECT_NE(failedRun.stdoutText.find("PASS main::gamma_seed_sensitive"), std::string::npos) << failedRun.stdoutText;
    EXPECT_EQ(failedRun.stdoutText.find("alpha_fast"), std::string::npos) << failedRun.stdoutText;

    // Next `--failed` sees 0 failed tests.
    const auto failedAfterFix =
        StriaTest::runCommand({STRIA_BIN_PATH, "test", "--failed", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(failedAfterFix.exitCode, 0) << failedAfterFix.stdoutText;
    EXPECT_NE(failedAfterFix.stdoutText.find("0 passed, 0 failed"), std::string::npos) << failedAfterFix.stdoutText;
    EXPECT_FALSE(hasAnyStriaCacheDir(projDir));
}

TEST(CliWorkflowTest, StdPropModuleTestsPass)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_prop");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    const auto propPath = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "testing" / "prop.stria";
    const auto res = StriaTest::runCommand({STRIA_BIN_PATH, "test", propPath.string()});
    ASSERT_EQ(res.exitCode, 0) << res.stdoutText << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS std/testing/prop::prop rng determinism and generators"), std::string::npos)
        << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS std/testing/prop::prop shrinking helpers converge toward zero"),
              std::string::npos)
        << res.stdoutText;
    EXPECT_NE(
        res.stdoutText.find("PASS std/testing/prop::prop drivers shrink to minimal counterexamples deterministically"),
        std::string::npos)
        << res.stdoutText;
}

TEST(CliWorkflowTest, NewScaffoldsExeAndLibAndRefusesNonEmptyDir)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_new");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    // Executable package.
    const auto appDir = guard.path() / "my-app";
    const auto newApp = StriaTest::runCommand({STRIA_BIN_PATH, "new", appDir.string()});
    ASSERT_EQ(newApp.exitCode, 0) << newApp.stderrText;
    EXPECT_TRUE(std::filesystem::is_regular_file(appDir / "stria.toml"));
    EXPECT_TRUE(std::filesystem::is_regular_file(appDir / "src" / "main.stria"));
    EXPECT_TRUE(std::filesystem::is_regular_file(appDir / ".gitignore"));

    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", appDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "test", appDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "fmt", "--check", appDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "lint", appDir.string()}).exitCode, 0);

    // Refuses non-empty target directory cleanly.
    const auto refuseApp = StriaTest::runCommand({STRIA_BIN_PATH, "new", appDir.string()});
    EXPECT_EQ(refuseApp.exitCode, 1);

    // Library package with explicit `--name`.
    const auto libDir = guard.path() / "lib-dir";
    const auto newLib = StriaTest::runCommand({STRIA_BIN_PATH, "new", libDir.string(), "--lib", "--name", "vec_math"});
    ASSERT_EQ(newLib.exitCode, 0) << newLib.stderrText;
    EXPECT_TRUE(std::filesystem::is_regular_file(libDir / "stria.toml"));
    EXPECT_TRUE(std::filesystem::is_regular_file(libDir / "src" / "lib.stria"));
    EXPECT_NE(readText(libDir / "stria.toml").find("name = \"vec_math\""), std::string::npos);

    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", libDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "test", libDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "fmt", "--check", libDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "lint", libDir.string()}).exitCode, 0);
    EXPECT_FALSE(hasAnyStriaCacheDir(appDir));
    EXPECT_FALSE(hasAnyStriaCacheDir(libDir));
}

TEST(CliWorkflowTest, FmtIdempotencyCheckAndLiteralPreservation)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_fmt");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    const auto filePath = guard.path() / "messy.stria";
    const std::string messy =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\r\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\r\n"
        "\r\n"
        "\r\n"
        "\r\n"
        "module messy   \r\n"
        "\r\n"
        "// comment with fake braces {{{ must not change indent\r\n"
        "fn demo(flag: bool) -> i32 {   \r\n"
        "\tlet msg = \"keep { braces } and\ttab\"\r\n"
        "\tlet ch = '{'\r\n"
        "\tif flag {\r\n"
        "\t\tlet _ = msg\r\n"
        "\t\tlet _ = ch\r\n"
        "\t\t1\r\n"
        "\t} else {\r\n"
        "\t\t2\r\n"
        "\t}\r\n"
        "}";
    ASSERT_TRUE(StriaTest::writeTextFile(filePath, messy));

    // `--check` exits 1 without modifying the file.
    const auto checkBefore = StriaTest::runCommand({STRIA_BIN_PATH, "fmt", "--check", filePath.string()});
    EXPECT_EQ(checkBefore.exitCode, 1);
    EXPECT_NE(checkBefore.stdoutText.find(filePath.string()), std::string::npos);
    EXPECT_EQ(readText(filePath), messy);

    // Format in place.
    const auto fmtRun = StriaTest::runCommand({STRIA_BIN_PATH, "fmt", filePath.string()});
    ASSERT_EQ(fmtRun.exitCode, 0) << fmtRun.stderrText;
    const std::string once = readText(filePath);
    EXPECT_EQ(once.find('\r'), std::string::npos);
    EXPECT_EQ(once.find("\n\n\n"), std::string::npos);
    EXPECT_FALSE(once.empty());
    EXPECT_EQ(once.back(), '\n');
    EXPECT_NE(once.find("// comment with fake braces {{{ must not change indent\n"), std::string::npos);
    EXPECT_NE(once.find("    let msg = \"keep { braces } and\ttab\"\n"), std::string::npos);
    EXPECT_NE(once.find("    let ch = '{'\n"), std::string::npos);
    EXPECT_NE(once.find("        1\n"), std::string::npos);

    // `--check` exits 0 now, and a second `fmt` run is strictly idempotent.
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "fmt", "--check", filePath.string()}).exitCode, 0);
    ASSERT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "fmt", filePath.string()}).exitCode, 0);
    EXPECT_EQ(readText(filePath), once);

    // Formatted file still passes `stria check`.
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", filePath.string()}).exitCode, 0);
}

TEST(CliWorkflowTest, LintDetectionsJsonDryRunAndAutofix)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_lint");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    const auto filePath = guard.path() / "lint_case.stria";
    const std::string dirty =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n"
        "\n"
        "module lint_case\n"
        "\n"
        "import std/core\n"
        "import std/core\n"
        "\n"
        "fn check_flags(a: bool, b: bool) -> i32 {   \n"
        "\tlet literal_tab = \"a\tb\"\n"
        "    let _ = literal_tab\n"
        "    if a == true {\n"
        "        let _ = core.min_i32(1, 2)\n"
        "    } else {}\n"
        "    if (a and b) == false {\n"
        "        return 1\n"
        "    }\n"
        "    if b == false {\n"
        "        return 2\n"
        "    }\n"
        "    0\n"
        "}\n"
        "\n"
        "test \"linted logic\" {\n"
        "    assert(check_flags(true, true) == 0)\n"
        "    assert(check_flags(false, true) == 1)\n"
        "}\n";
    ASSERT_TRUE(StriaTest::writeTextFile(filePath, dirty));

    // `--json` reports all 5 rule categories and does not flag tabs inside string literals.
    const auto jsonRes = StriaTest::runCommand({STRIA_BIN_PATH, "lint", "--json", filePath.string()});
    EXPECT_EQ(jsonRes.exitCode, 1);
    EXPECT_NE(jsonRes.stdoutText.find("W_LINT_TRAILING_WHITESPACE"), std::string::npos) << jsonRes.stdoutText;
    EXPECT_NE(jsonRes.stdoutText.find("W_LINT_HARD_TAB"), std::string::npos) << jsonRes.stdoutText;
    EXPECT_NE(jsonRes.stdoutText.find("W_LINT_REDUNDANT_BOOL_CMP"), std::string::npos) << jsonRes.stdoutText;
    EXPECT_NE(jsonRes.stdoutText.find("W_LINT_EMPTY_ELSE"), std::string::npos) << jsonRes.stdoutText;
    EXPECT_NE(jsonRes.stdoutText.find("W_LINT_DUPLICATE_IMPORT"), std::string::npos) << jsonRes.stdoutText;

    // `--dry-run --fix` previews fixes without writing to disk.
    const auto dryRes = StriaTest::runCommand({STRIA_BIN_PATH, "lint", "--dry-run", "--fix", filePath.string()});
    EXPECT_EQ(dryRes.exitCode, 1);
    EXPECT_NE(dryRes.stdoutText.find("autofix available"), std::string::npos) << dryRes.stdoutText;
    EXPECT_EQ(readText(filePath), dirty);

    // `--fix` applies all safe edits and exits 0.
    const auto fixRes = StriaTest::runCommand({STRIA_BIN_PATH, "lint", "--fix", filePath.string()});
    EXPECT_EQ(fixRes.exitCode, 0) << fixRes.stdoutText << fixRes.stderrText;

    const std::string fixed = readText(filePath);
    EXPECT_NE(fixed.find("let literal_tab = \"a\tb\""), std::string::npos) << fixed;
    EXPECT_EQ(fixed.find("== true"), std::string::npos) << fixed;
    EXPECT_EQ(fixed.find("== false"), std::string::npos) << fixed;
    EXPECT_EQ(fixed.find("else {}"), std::string::npos) << fixed;
    EXPECT_NE(fixed.find("if !(a and b)"), std::string::npos) << fixed;
    EXPECT_NE(fixed.find("if !b"), std::string::npos) << fixed;

    // Subsequent lint is completely clean, and the fixed file compiles and passes tests.
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "lint", filePath.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", filePath.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "test", filePath.string()}).exitCode, 0);
}

TEST(CliWorkflowTest, LintParenBalancingCommentsAndSyntaxErrorProtection)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_lint_parens");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    // 1. Nested parens, outer call parens, comments with `)`, and `false == ((a) and b)`.
    const auto parenFile = guard.path() / "paren_cases.stria";
    const std::string parenSrc =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n"
        "\n"
        "module paren_cases\n"
        "\n"
        "fn take_bool(v: bool) -> bool {\n"
        "    v\n"
        "}\n"
        "\n"
        "fn eval_cases(a: bool, b: bool, flag: bool) -> i32 {\n"
        "    var score = 0\n"
        "    if ((a) and b) == false {\n"
        "        score = score + 1\n"
        "    }\n"
        "    if false == ((a) and b) {\n"
        "        score = score + 2\n"
        "    }\n"
        "    if take_bool(flag // )\n"
        "        == false) {\n"
        "        score = score + 4\n"
        "    }\n"
        "    score\n"
        "}\n"
        "\n"
        "test \"paren autofix preserves syntax and semantics\" {\n"
        "    assert((true and (false)) == false)\n"
        "    assert(eval_cases(false, true, false) == 7)\n"
        "    assert(eval_cases(true, true, true) == 0)\n"
        "    assert(eval_cases(true, false, true) == 3)\n"
        "}\n";
    ASSERT_TRUE(StriaTest::writeTextFile(parenFile, parenSrc));

    const auto fixParen = StriaTest::runCommand({STRIA_BIN_PATH, "lint", "--fix", parenFile.string()});
    ASSERT_EQ(fixParen.exitCode, 0) << fixParen.stdoutText << fixParen.stderrText;

    const std::string fixedParen = readText(parenFile);
    EXPECT_NE(fixedParen.find("if !((a) and b) {"), std::string::npos) << fixedParen;
    EXPECT_NE(fixedParen.find("assert(!(true and (false)))"), std::string::npos) << fixedParen;
    EXPECT_NE(fixedParen.find("if take_bool(!flag) {"), std::string::npos) << fixedParen;
    EXPECT_EQ(fixedParen.find("== false"), std::string::npos) << fixedParen;
    EXPECT_EQ(fixedParen.find("false =="), std::string::npos) << fixedParen;

    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "lint", parenFile.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", parenFile.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "test", parenFile.string()}).exitCode, 0);

    // 2. Lex error (`"\xZZ\t"`) refuses `--fix` and never overwrites file.
    const auto lexErrFile = guard.path() / "lex_err.stria";
    const std::string lexErrSrc =
        "module lex_err\n"
        "fn f() {\n"
        "\tlet bad = \"\\xZZ\t\"\n"
        "}\n";
    ASSERT_TRUE(StriaTest::writeTextFile(lexErrFile, lexErrSrc));
    const auto lexLintRes = StriaTest::runCommand({STRIA_BIN_PATH, "lint", "--fix", lexErrFile.string()});
    EXPECT_NE(lexLintRes.exitCode, 0);
    EXPECT_EQ(readText(lexErrFile), lexErrSrc);

    // 3. Parse error (`E_PRECEDENCE_MIX`: `a | b == true`) refuses `--fix` and never overwrites file.
    const auto parseErrFile = guard.path() / "parse_err.stria";
    const std::string parseErrSrc =
        "module parse_err\n"
        "fn f(a: i32, b: i32) -> bool {\n"
        "    a | b == true\n"
        "}\n";
    ASSERT_TRUE(StriaTest::writeTextFile(parseErrFile, parseErrSrc));
    const auto parseLintRes = StriaTest::runCommand({STRIA_BIN_PATH, "lint", "--fix", parseErrFile.string()});
    EXPECT_NE(parseLintRes.exitCode, 0);
    EXPECT_EQ(readText(parseErrFile), parseErrSrc);
}

TEST(CliWorkflowTest, FmtStandaloneCrInCommentAndLexErrorNonOverwrite)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_fmt_edge");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    // Standalone `\r` inside a `//` comment must not split the comment into uncommented code.
    const auto crFile = guard.path() / "cr_comment.stria";
    const std::string crSrc =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n"
        "\n"
        "module cr_comment\n"
        "\n"
        "// hello\rworld\n"
        "fn ok() -> i32 {\n"
        "\t42\n"
        "}\n";
    ASSERT_TRUE(StriaTest::writeTextFile(crFile, crSrc));

    const auto fmtCr = StriaTest::runCommand({STRIA_BIN_PATH, "fmt", crFile.string()});
    ASSERT_EQ(fmtCr.exitCode, 0) << fmtCr.stderrText;
    const std::string formattedCr = readText(crFile);
    EXPECT_NE(formattedCr.find("// hello\rworld\n"), std::string::npos) << formattedCr;
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", crFile.string()}).exitCode, 0);

    // Lex error refuses to overwrite file and exits non-zero.
    const auto badFile = guard.path() / "bad_lex.stria";
    const std::string badSrc = "module bad_lex\nfn f() { let s = \"unterminated\n}\n";
    ASSERT_TRUE(StriaTest::writeTextFile(badFile, badSrc));
    const auto fmtBad = StriaTest::runCommand({STRIA_BIN_PATH, "fmt", badFile.string()});
    EXPECT_NE(fmtBad.exitCode, 0);
    EXPECT_EQ(readText(badFile), badSrc);
}

TEST(CliWorkflowTest, XdgFallbackNewEdgeCasesAndTestCliValidation)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_edge");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto fakeHome = guard.path() / "home";
    const ScopedSetEnv setHome("HOME", fakeHome.string());

    // 1. `stria new` handles trailing slash, rejects empty `--name`, and prefixes reserved keyword names.
    const auto slashDir = guard.path() / "my-app";
    const auto newSlash = StriaTest::runCommand({STRIA_BIN_PATH, "new", slashDir.string() + "/"});
    ASSERT_EQ(newSlash.exitCode, 0) << newSlash.stderrText;
    EXPECT_NE(readText(slashDir / "src" / "main.stria").find("module my_app\n"), std::string::npos);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", slashDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "test", slashDir.string()}).exitCode, 0);

    // `stria test --failed` with 0 prior failures exits 0 even when stria.toml sets `no_tests = "error"`.
    const auto failedZero = StriaTest::runCommand({STRIA_BIN_PATH, "test", "--failed", slashDir.string()});
    EXPECT_EQ(failedZero.exitCode, 0) << failedZero.stdoutText << failedZero.stderrText;

    // Empty `--name ""` rejected.
    EXPECT_NE(
        StriaTest::runCommand({STRIA_BIN_PATH, "new", (guard.path() / "bad_name").string(), "--name", ""}).exitCode, 0);

    // Reserved Stria keywords as package directory names produce valid prefixed module names.
    for (const char* kw : {"test", "match"}) {
        const auto kwDir = guard.path() / kw;
        const auto res = StriaTest::runCommand({STRIA_BIN_PATH, "new", kwDir.string()});
        ASSERT_EQ(res.exitCode, 0) << kw << ": " << res.stderrText;
        EXPECT_NE(readText(kwDir / "src" / "main.stria").find(std::string("module pkg_") + kw + "\n"),
                  std::string::npos)
            << kw;
        EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", kwDir.string()}).exitCode, 0) << kw;
        EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "test", kwDir.string()}).exitCode, 0) << kw;
    }

    // 2. Empty and relative `XDG_CACHE_HOME` fall back to `$HOME/.cache/stria/<hash>`.
    {
        const ScopedSetEnv setEmptyXdg("XDG_CACHE_HOME", "");
        ASSERT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", "--incremental", slashDir.string()}).exitCode, 0);
        EXPECT_TRUE(dirHasAnyRegularFile(fakeHome / ".cache" / "stria"));
    }
    {
        const ScopedSetEnv setRelXdg("XDG_CACHE_HOME", "relative/cache/dir");
        ASSERT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", "--incremental", slashDir.string()}).exitCode, 0);
        EXPECT_FALSE(std::filesystem::exists("relative/cache/dir"));
    }

    // 3. `--replay <numeric-seed>` and `--json` mode on `stria test`.
    const auto replaySeedRes =
        StriaTest::runCommand({STRIA_BIN_PATH, "test", "--replay", "42", "--json", slashDir.string()});
    ASSERT_EQ(replaySeedRes.exitCode, 0) << replaySeedRes.stdoutText << replaySeedRes.stderrText;
    EXPECT_NE(replaySeedRes.stdoutText.find("\"ok\":true"), std::string::npos) << replaySeedRes.stdoutText;
    EXPECT_NE(replaySeedRes.stdoutText.find("\"seed\":42"), std::string::npos) << replaySeedRes.stdoutText;
    EXPECT_EQ(replaySeedRes.stdoutText.find("PASS "), std::string::npos) << replaySeedRes.stdoutText;

    // 4. Invalid CLI values for `--slowest`, `--fuzz`, `--seeds`, and `--replay`.
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "test", "--slowest", "0", slashDir.string()}).exitCode, 0);
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "test", "--slowest", "-1", slashDir.string()}).exitCode, 0);
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "test", "--fuzz", "0", slashDir.string()}).exitCode, 0);
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "test", "--seeds", "0", slashDir.string()}).exitCode, 0);
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "test", "--replay", "", slashDir.string()}).exitCode, 0);
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "test", "--replay=", slashDir.string()}).exitCode, 0);
}

TEST(CliWorkflowTest, WorkspaceSharedLockAndOfflineCheck)
{
    using namespace CliWorkflowDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_cli_ws");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto cacheDir = guard.path() / "cache";
    const ScopedSetEnv setCache("STRIA_CACHE_DIR", cacheDir.string());

    const auto extDir = guard.path() / "ext_helper";
    ASSERT_TRUE(StriaTest::writeTextFile(extDir / "stria.toml", R"([package]
name = "ext_helper"
version = "0.1.0"
edition = "2026"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(extDir / "src" / "lib.stria", R"(module ext_helper

pub fn triple(x: i32) -> i32 {
    x * 3
}
)"));

    const auto wsDir = guard.path() / "ws";
    ASSERT_TRUE(StriaTest::writeTextFile(wsDir / "stria.toml", R"([workspace]
members = ["crates/liba", "crates/appb"]
)"));

    const auto libaDir = wsDir / "crates" / "liba";
    ASSERT_TRUE(StriaTest::writeTextFile(libaDir / "stria.toml", R"([package]
name = "liba"
version = "0.1.0"
edition = "2026"

[dependencies]
ext_helper = { path = "../../../ext_helper" }
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(libaDir / "src" / "lib.stria", R"(module liba

import ext_helper

pub fn compute(x: i32) -> i32 {
    ext_helper.triple(x) + 1
}
)"));

    const auto appbDir = wsDir / "crates" / "appb";
    ASSERT_TRUE(StriaTest::writeTextFile(appbDir / "stria.toml", R"([package]
name = "appb"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"

[dependencies]
liba = { path = "../liba" }
ext_helper = { path = "../../../ext_helper" }
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(appbDir / "src" / "main.stria", R"(module main

import liba

fn main() -> i32 {
    io.println(liba.compute(6))
    0
}
)"));

    const auto lockRes = StriaTest::runCommand({STRIA_BIN_PATH, "lock", wsDir.string()});
    ASSERT_EQ(lockRes.exitCode, 0) << lockRes.stderrText;
    EXPECT_TRUE(std::filesystem::exists(wsDir / "stria.lock"));
    EXPECT_FALSE(std::filesystem::exists(libaDir / "stria.lock"));
    EXPECT_FALSE(std::filesystem::exists(appbDir / "stria.lock"));

    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "lock", "--offline", wsDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "lock", "--offline", appbDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", "--offline", wsDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", "--offline", appbDir.string()}).exitCode, 0);

    // Tampering with a shared dependency causes `--offline` check to fail with E_LOCK_DIGEST_MISMATCH.
    ASSERT_TRUE(StriaTest::writeTextFile(extDir / "src" / "lib.stria", R"(module ext_helper

pub fn triple(x: i32) -> i32 {
    x * 9
}
)"));
    const auto tamperCheck = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--offline", appbDir.string()});
    EXPECT_NE(tamperCheck.exitCode, 0);
    EXPECT_NE(tamperCheck.stderrText.find("E_LOCK_DIGEST_MISMATCH"), std::string::npos) << tamperCheck.stderrText;

    // Workspace member traversal outside workspace root is rejected.
    const auto badWs = guard.path() / "bad_ws";
    ASSERT_TRUE(StriaTest::writeTextFile(badWs / "stria.toml", R"([workspace]
members = ["../ext_helper"]
)"));
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "lock", badWs.string()}).exitCode, 0);

    // Empty virtual workspace fails cleanly with "workspace has no members".
    const auto emptyWs = guard.path() / "empty_ws";
    ASSERT_TRUE(StriaTest::writeTextFile(emptyWs / "stria.toml", "[workspace]\nmembers = []\n"));
    const auto emptyCheck = StriaTest::runCommand({STRIA_BIN_PATH, "check", emptyWs.string()});
    EXPECT_NE(emptyCheck.exitCode, 0);
    EXPECT_NE(emptyCheck.stderrText.find("workspace has no members"), std::string::npos) << emptyCheck.stderrText;

    // Cache lookup must reject a locked digest when `stria.toml` specifies a different git `rev` source.
    const auto staleProj = guard.path() / "stale_cache_proj";
    const auto dummyPkg = guard.path() / "dummy_cached";
    ASSERT_TRUE(StriaTest::writeTextFile(dummyPkg / "stria.toml", "[package]\nname = \"gdep\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(dummyPkg / "src" / "lib.stria", "module gdep\npub fn x() -> i32 { 1 }\n"));
    const auto dig = Stria::computeDependencyDigest(dummyPkg);
    ASSERT_TRUE(dig.has_value());
    ASSERT_TRUE(dig->starts_with("sha256:"));
    const std::string digHex = dig->substr(7U);
    const auto cachedDir = cacheDir / "pkg" / digHex;
    ASSERT_TRUE(
        StriaTest::writeTextFile(cachedDir / "stria.toml", "[package]\nname = \"gdep\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(cachedDir / "src" / "lib.stria", "module gdep\npub fn x() -> i32 { 1 }\n"));

    const std::string oldRev = "1111111111111111111111111111111111111111";
    const std::string newRev = "2222222222222222222222222222222222222222";
    ASSERT_TRUE(StriaTest::writeTextFile(
        staleProj / "stria.toml",
        "[package]\nname = \"stale_proj\"\nversion = \"0.1.0\"\n[dependencies]\ngdep = { git = "
        "\"https://example.invalid/gdep.git\", rev = \""
            + newRev + "\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(staleProj / "src" / "main.stria",
                                         "module main\nimport gdep\nfn main() -> i32 { gdep.x() - 1 }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(
        staleProj / "stria.lock",
        "version = 1\n\n[[package]]\nname = \"gdep\"\nsource = \"git+https://example.invalid/gdep.git#" + oldRev
            + "\"\ndigest = \"" + *dig + "\"\n"));

    // Must fail even without `--offline` (cached dir belongs to oldRev, not newRev) and with `--offline`.
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "check", staleProj.string()}).exitCode, 0);
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "check", "--offline", staleProj.string()}).exitCode, 0);

    // Bootstrap parser must accept quoted dotted dependency keys written by `stria pkg add`.
    const auto dottedDepDir = guard.path() / "dotted_dep";
    ASSERT_TRUE(
        StriaTest::writeTextFile(dottedDepDir / "stria.toml", "[package]\nname = \"foo.bar\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(
        StriaTest::writeTextFile(dottedDepDir / "src" / "lib.stria", "module foo_bar\npub fn n() -> i32 { 7 }\n"));
    const auto dottedProj = guard.path() / "dotted_proj";
    ASSERT_TRUE(StriaTest::writeTextFile(dottedProj / "stria.toml",
                                         "[package]\nname = \"dotted_proj\"\nversion = \"0.1.0\"\n\n"
                                         "[dependencies]\n\"foo.bar\" = { path = \"../dotted_dep\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(dottedProj / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    const auto dottedLock = StriaTest::runCommand({STRIA_BIN_PATH, "lock", dottedProj.string()});
    ASSERT_EQ(dottedLock.exitCode, 0) << dottedLock.stderrText;
    EXPECT_NE(readText(dottedProj / "stria.lock").find("name = \"foo.bar\""), std::string::npos);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", "--offline", dottedProj.string()}).exitCode, 0);
}
