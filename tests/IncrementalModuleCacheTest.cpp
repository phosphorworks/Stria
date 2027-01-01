// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "BuildCache.h"
#include "EmitC.h"
#include "ModuleCache.h"
#include "ModuleGraph.h"
#include "SelfHostTestHelpers.h"
#include "Sema.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace IncrementalModuleCacheTestDetail {

using StriaSelfHost::readFileBytes;
using StriaTest::ProcResult;
using StriaTest::runCommand;

struct ChainProjectConfig
{
    size_t midCount = 10;
    int bodyAddend = 5;
    int constScale = 2;
    bool extraStructField = false;
    bool extraSigParam = false;
    int genericBonus = 1;
    bool addLocalInLeaf = false;
};

std::string sanitizeCompilerTag(const std::string& cc, size_t idx)
{
    std::string base = std::filesystem::path(cc).filename().string();
    for (char& ch : base) {
        const bool ok =
            (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
        if (!ok) {
            ch = '_';
        }
    }
    return base + "_" + std::to_string(idx);
}

bool writeChainProject(const std::filesystem::path& projDir, const ChainProjectConfig& cfg)
{
    if (!StriaTest::writeTextFile(projDir / "stria.toml",
                                  "# SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                  "# SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                  "[package]\n"
                                  "name = \"inc_chain_demo\"\n"
                                  "version = \"0.1.0\"\n"
                                  "edition = \"2026\"\n"
                                  "entry = \"src/main.stria\"\n")) {
        return false;
    }

    std::string leafSrc =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
        "module leaf\n\n"
        "pub const SCALE: i32 = "
        + std::to_string(cfg.constScale) + "\n\n" + "pub struct Item {\n" + "    val: i32,\n"
        + (cfg.extraStructField ? "    extra: i32,\n" : "") + "}\n\n" + "pub fn wrap[T](v: T) -> T {\n"
        + "    let _tag: i32 = " + std::to_string(cfg.genericBonus) + "\n" + "    let _ = _tag\n" + "    v\n" + "}\n\n";

    if (cfg.extraSigParam) {
        leafSrc += "pub fn compute(x: i32, bias: i32) -> i32 {\n";
        leafSrc += "    let it = Item.{ val: x + " + std::to_string(cfg.bodyAddend)
            + (cfg.extraStructField ? ", extra: 3" : "") + " }\n";
        leafSrc += "    let out = wrap.[i32](it.val) * SCALE + bias"
            + std::string(cfg.extraStructField ? " + it.extra" : "") + "\n";
        leafSrc += "    out\n}\n";
    } else {
        leafSrc += "pub fn compute(x: i32) -> i32 {\n";
        if (cfg.addLocalInLeaf) {
            leafSrc += "    let shifted: i32 = x + " + std::to_string(cfg.bodyAddend) + "\n";
            leafSrc +=
                "    let it = Item.{ val: shifted" + std::string(cfg.extraStructField ? ", extra: 3" : "") + " }\n";
        } else {
            leafSrc += "    let it = Item.{ val: x + " + std::to_string(cfg.bodyAddend)
                + (cfg.extraStructField ? ", extra: 3" : "") + " }\n";
        }
        leafSrc +=
            "    let out = wrap.[i32](it.val) * SCALE" + std::string(cfg.extraStructField ? " + it.extra" : "") + "\n";
        leafSrc += "    out\n}\n";
    }

    if (!StriaTest::writeTextFile(projDir / "src" / "leaf.stria", leafSrc)) {
        return false;
    }

    for (size_t i = 1; i <= cfg.midCount; ++i) {
        const std::string modName = "mid" + std::to_string(i);
        const std::string prevMod = (i == 1U) ? "leaf" : ("mid" + std::to_string(i - 1U));
        std::string callExpr;
        if (i == 1U && cfg.extraSigParam) {
            callExpr = prevMod + ".compute(x, 1)";
        } else {
            callExpr = prevMod + ".compute(x)";
        }
        std::string midSrc =
            "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
            "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
            "module "
            + modName + "\n\nimport " + prevMod + "\n\n" + "pub fn compute(x: i32) -> i32 {\n"
            + "    let base = " + callExpr + "\n" + "    base + 1\n" + "}\n";
        if (!StriaTest::writeTextFile(projDir / "src" / (modName + ".stria"), midSrc)) {
            return false;
        }
    }

    const std::string lastMid = "mid" + std::to_string(cfg.midCount);
    const std::string mainSrc =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
        "module main\n\nimport "
        + lastMid + "\n\nfn main() -> i32 {\n    let res = " + lastMid
        + ".compute(10)\n    io.println(res)\n    0\n}\n";
    return StriaTest::writeTextFile(projDir / "src" / "main.stria", mainSrc);
}

bool writePureNativeChainProject(const std::filesystem::path& projDir, size_t midCount, int bodyAddend,
                                 bool withPrivateHelper = false)
{
    if (!StriaTest::writeTextFile(projDir / "stria.toml",
                                  "# SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                  "# SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                  "[package]\n"
                                  "name = \"inc_native_chain\"\n"
                                  "version = \"0.1.0\"\n"
                                  "edition = \"2026\"\n"
                                  "entry = \"src/main.stria\"\n")) {
        return false;
    }

    std::string leafSrc =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
        "module leaf\n\n";
    if (withPrivateHelper) {
        leafSrc += "fn helper_bias(v: i32) -> i32 {\n"
                   "    v + "
            + std::to_string(bodyAddend)
            + "\n}\n\n"
              "pub fn compute(x: i32) -> i32 {\n"
              "    helper_bias(x)\n"
              "}\n";
    } else {
        leafSrc +=
            "pub fn compute(x: i32) -> i32 {\n"
            "    let adjusted: i32 = x + "
            + std::to_string(bodyAddend) + "\n    adjusted\n}\n";
    }
    if (!StriaTest::writeTextFile(projDir / "src" / "leaf.stria", leafSrc)) {
        return false;
    }

    for (size_t i = 1; i <= midCount; ++i) {
        const std::string modName = "mid" + std::to_string(i);
        const std::string prevMod = (i == 1U) ? "leaf" : ("mid" + std::to_string(i - 1U));
        const std::string midSrc =
            "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
            "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
            "module "
            + modName + "\n\nimport " + prevMod + "\n\npub fn compute(x: i32) -> i32 {\n    " + prevMod
            + ".compute(x) + 1\n}\n";
        if (!StriaTest::writeTextFile(projDir / "src" / (modName + ".stria"), midSrc)) {
            return false;
        }
    }

    const std::string lastMid = "mid" + std::to_string(midCount);
    const std::string mainSrc =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
        "module main\n\nimport "
        + lastMid + "\n\nfn main() -> i32 {\n    " + lastMid + ".compute(10)\n}\n";
    return StriaTest::writeTextFile(projDir / "src" / "main.stria", mainSrc);
}

std::vector<std::filesystem::path> listFilesWithExt(const std::filesystem::path& dir, std::string_view ext)
{
    std::vector<std::filesystem::path> out;
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) {
        return out;
    }
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) {
            break;
        }
        if (entry.is_regular_file(ec) && entry.path().extension() == ext) {
            out.push_back(entry.path());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::optional<std::filesystem::path> findNewlyAddedFile(const std::vector<std::filesystem::path>& before,
                                                        const std::vector<std::filesystem::path>& after)
{
    for (const auto& p : after) {
        if (std::find(before.begin(), before.end(), p) == before.end()) {
            return p;
        }
    }
    return std::nullopt;
}

bool containsNulTerminatedSymbol(std::string_view bytes, std::string_view sym)
{
    std::string needle;
    needle.reserve(sym.size() + 2U);
    needle.push_back('\0');
    needle.append(sym);
    needle.push_back('\0');
    return bytes.find(needle) != std::string_view::npos;
}

void runEarlyCutoffCheckSuite(const std::string& compilerBin, const std::filesystem::path& root,
                              const std::filesystem::path& cacheDir, bool expectEntryMainError)
{
    const auto projDir = root / "chain_proj";
    ChainProjectConfig cfg;
    ASSERT_TRUE(writeChainProject(projDir, cfg));

    // Check all 12 modules on a cold incremental run.
    const ProcResult cold =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(cold.exitCode, 0) << cold.stderrText;
    EXPECT_TRUE(cold.stderrText.empty()) << cold.stderrText;
    EXPECT_EQ(cold.stdoutText, "incremental check: 0 cached, 12 checked\n");
    const auto smodsAfterCold = listFilesWithExt(cacheDir / "modules", ".smod");
    ASSERT_EQ(smodsAfterCold.size(), 12U);

    // Hit all 12 cached modules on a warm incremental run.
    const ProcResult warm =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(warm.exitCode, 0) << warm.stderrText;
    EXPECT_TRUE(warm.stderrText.empty()) << warm.stderrText;
    EXPECT_EQ(warm.stdoutText, "incremental check: 12 cached, 0 checked\n");

    // Edit one non-generic function body in leaf and keep its signature unchanged.
    cfg.bodyAddend = 19;
    cfg.addLocalInLeaf = true;
    ASSERT_TRUE(writeChainProject(projDir, cfg));
    const ProcResult bodyEdit =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(bodyEdit.exitCode, 0) << bodyEdit.stderrText;
    EXPECT_TRUE(bodyEdit.stderrText.empty()) << bodyEdit.stderrText;
    EXPECT_EQ(bodyEdit.stdoutText, "incremental check: 11 cached, 1 checked\n");

    // Corrupt the active summary file and verify fail-closed SHA-256 recovery.
    const auto smodsNow = listFilesWithExt(cacheDir / "modules", ".smod");
    const auto activeSmod = findNewlyAddedFile(smodsAfterCold, smodsNow);
    ASSERT_TRUE(activeSmod.has_value());
    ASSERT_TRUE(StriaTest::writeTextFile(*activeSmod, "stria-smod-v1\ncorrupted-payload\n"));
    const ProcResult afterCorrupt =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(afterCorrupt.exitCode, 0) << afterCorrupt.stderrText;
    EXPECT_TRUE(afterCorrupt.stderrText.empty()) << afterCorrupt.stderrText;
    EXPECT_EQ(afterCorrupt.stdoutText, "incremental check: 11 cached, 1 checked\n");

    const ProcResult afterRecover =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(afterRecover.exitCode, 0) << afterRecover.stderrText;
    EXPECT_TRUE(afterRecover.stderrText.empty()) << afterRecover.stderrText;
    EXPECT_EQ(afterRecover.stdoutText, "incremental check: 12 cached, 0 checked\n");

    // Edit a public constant in leaf to invalidate all transitive dependents.
    cfg.constScale = 3;
    ASSERT_TRUE(writeChainProject(projDir, cfg));
    const ProcResult constEdit =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(constEdit.exitCode, 0) << constEdit.stderrText;
    EXPECT_TRUE(constEdit.stderrText.empty()) << constEdit.stderrText;
    EXPECT_EQ(constEdit.stdoutText, "incremental check: 0 cached, 12 checked\n");

    // Edit a public struct field in leaf to invalidate all transitive dependents.
    cfg.extraStructField = true;
    ASSERT_TRUE(writeChainProject(projDir, cfg));
    const ProcResult structEdit =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(structEdit.exitCode, 0) << structEdit.stderrText;
    EXPECT_TRUE(structEdit.stderrText.empty()) << structEdit.stderrText;
    EXPECT_EQ(structEdit.stdoutText, "incremental check: 0 cached, 12 checked\n");

    // Edit a generic function body in leaf to invalidate all dependents.
    cfg.genericBonus = 99;
    ASSERT_TRUE(writeChainProject(projDir, cfg));
    const ProcResult genEdit =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(genEdit.exitCode, 0) << genEdit.stderrText;
    EXPECT_TRUE(genEdit.stderrText.empty()) << genEdit.stderrText;
    EXPECT_EQ(genEdit.stdoutText, "incremental check: 0 cached, 12 checked\n");

    // Edit a public function signature in leaf to invalidate all dependents.
    cfg.extraSigParam = true;
    ASSERT_TRUE(writeChainProject(projDir, cfg));
    const ProcResult sigEdit =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(sigEdit.exitCode, 0) << sigEdit.stderrText;
    EXPECT_TRUE(sigEdit.stderrText.empty()) << sigEdit.stderrText;
    EXPECT_EQ(sigEdit.stdoutText, "incremental check: 0 cached, 12 checked\n");

    // Bypass all module caches with --no-cache and STRIA_NO_CACHE=1.
    const ProcResult noCacheFlag = runCommand(
        {compilerBin, "check", "--incremental", "--no-cache", "--cache-dir", cacheDir.string(), projDir.string()});
    ASSERT_EQ(noCacheFlag.exitCode, 0) << noCacheFlag.stderrText;
    EXPECT_TRUE(noCacheFlag.stderrText.empty()) << noCacheFlag.stderrText;
    EXPECT_EQ(noCacheFlag.stdoutText, "incremental check: 0 cached, 12 checked\n");

    {
        const StriaTest::ScopedSetEnv disableCache("STRIA_NO_CACHE", "1");
        const ProcResult noCacheEnv =
            runCommand({compilerBin, "check", "--incremental", "--cache-dir", cacheDir.string(), projDir.string()});
        ASSERT_EQ(noCacheEnv.exitCode, 0) << noCacheEnv.stderrText;
        EXPECT_TRUE(noCacheEnv.stderrText.empty()) << noCacheEnv.stderrText;
        EXPECT_EQ(noCacheEnv.stdoutText, "incremental check: 0 cached, 12 checked\n");
    }

    // Verify editing an embedded asset referenced in a pub fn contract invalidates callers.
    const auto embedProj = root / "embed_contract_proj";
    const auto embedCache = root / "embed_contract_cache";
    ASSERT_TRUE(StriaTest::writeTextFile(embedProj / "stria.toml",
                                         "# SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                         "# SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                         "[package]\n"
                                         "name = \"embed_contract_demo\"\n"
                                         "version = \"0.1.0\"\n"
                                         "edition = \"2026\"\n"
                                         "entry = \"src/main.stria\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(embedProj / "data.bin", "v1"));
    ASSERT_TRUE(StriaTest::writeTextFile(
        embedProj / "src" / "leaf.stria",
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
        "module leaf\n\n"
        "pub fn bounded_idx(x: usize) -> usize requires(x <= Slice.len(@embed_bytes(\"data.bin\"))) {\n"
        "    x\n"
        "}\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(embedProj / "src" / "main.stria",
                                         "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                         "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                         "module main\n\n"
                                         "import leaf\n\n"
                                         "fn main() -> i32 {\n"
                                         "    let n = leaf.bounded_idx(1usize)\n"
                                         "    i32.trunc(n)\n"
                                         "}\n"));
    const ProcResult embCold =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", embedCache.string(), embedProj.string()});
    ASSERT_EQ(embCold.exitCode, 0) << embCold.stderrText;
    EXPECT_TRUE(embCold.stderrText.empty()) << embCold.stderrText;
    EXPECT_EQ(embCold.stdoutText, "incremental check: 0 cached, 2 checked\n");

    const ProcResult embWarm =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", embedCache.string(), embedProj.string()});
    ASSERT_EQ(embWarm.exitCode, 0) << embWarm.stderrText;
    EXPECT_TRUE(embWarm.stderrText.empty()) << embWarm.stderrText;
    EXPECT_EQ(embWarm.stdoutText, "incremental check: 2 cached, 0 checked\n");

    ASSERT_TRUE(StriaTest::writeTextFile(embedProj / "data.bin", "v2-updated"));
    const ProcResult embChanged =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", embedCache.string(), embedProj.string()});
    ASSERT_EQ(embChanged.exitCode, 0) << embChanged.stderrText;
    EXPECT_TRUE(embChanged.stderrText.empty()) << embChanged.stderrText;
    EXPECT_EQ(embChanged.stdoutText, "incremental check: 0 cached, 2 checked\n");

    // Verify checking a module as an import does not poison entry-module validation.
    const auto entryProj = root / "entry_mode_proj";
    const auto entryCache = root / "entry_mode_cache";
    const auto fooPath = entryProj / "foo.stria";
    const auto appPath = entryProj / "app.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(fooPath,
                                         "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                         "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                         "module foo\n\n"
                                         "pub fn main(x: i32) -> i32 {\n"
                                         "    x\n"
                                         "}\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appPath,
                                         "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                         "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                         "module app\n\n"
                                         "import foo\n\n"
                                         "fn main() -> i32 {\n"
                                         "    foo.main(0)\n"
                                         "}\n"));
    const ProcResult appCheck =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", entryCache.string(), appPath.string()});
    ASSERT_EQ(appCheck.exitCode, 0) << appCheck.stderrText;
    EXPECT_TRUE(appCheck.stderrText.empty()) << appCheck.stderrText;
    EXPECT_EQ(appCheck.stdoutText, "incremental check: 0 cached, 2 checked\n");

    const ProcResult fooAsEntry =
        runCommand({compilerBin, "check", "--incremental", "--cache-dir", entryCache.string(), fooPath.string()});
    if (expectEntryMainError) {
        EXPECT_NE(fooAsEntry.exitCode, 0);
        EXPECT_NE(fooAsEntry.stderrText.find("E_SEMA_MAIN_SIGNATURE"), std::string::npos) << fooAsEntry.stderrText;
    } else {
        ASSERT_EQ(fooAsEntry.exitCode, 0) << fooAsEntry.stderrText;
        EXPECT_TRUE(fooAsEntry.stderrText.empty()) << fooAsEntry.stderrText;
        EXPECT_EQ(fooAsEntry.stdoutText, "incremental check: 0 cached, 1 checked\n");
        const ProcResult fooAsEntryWarm =
            runCommand({compilerBin, "check", "--incremental", "--cache-dir", entryCache.string(), fooPath.string()});
        ASSERT_EQ(fooAsEntryWarm.exitCode, 0) << fooAsEntryWarm.stderrText;
        EXPECT_TRUE(fooAsEntryWarm.stderrText.empty()) << fooAsEntryWarm.stderrText;
        EXPECT_EQ(fooAsEntryWarm.stdoutText, "incremental check: 1 cached, 0 checked\n");
    }
}

void runSplitC11BuildSuite(const std::string& compilerBin, const std::string& cc, const std::filesystem::path& root,
                           const std::filesystem::path& cacheDir)
{
    const auto projDir = root / "split_c_proj";
    const auto outBin = root / "out" / "chain_app";
    ChainProjectConfig cfg;
    // Initial program prints 40 from (10 + 5) * 2 + 10.
    ASSERT_TRUE(writeChainProject(projDir, cfg));

    // Compile all 13 split C11 units on a cold incremental build.
    const ProcResult cold = runCommand({compilerBin, "build", "--backend=c", "--incremental", "--cc", cc, "--cache-dir",
                                        cacheDir.string(), projDir.string(), "-o", outBin.string()});
    ASSERT_EQ(cold.exitCode, 0) << cold.stderrText;
    EXPECT_TRUE(cold.stderrText.empty()) << cold.stderrText;
    EXPECT_EQ(cold.stdoutText, "incremental build: 0 cached, 13 rebuilt\n");
    const ProcResult runCold = runCommand({outBin.string()});
    ASSERT_EQ(runCold.exitCode, 0) << runCold.stderrText;
    EXPECT_TRUE(runCold.stderrText.empty()) << runCold.stderrText;
    EXPECT_EQ(runCold.stdoutText, "40\n");

    const auto objsAfterCold = listFilesWithExt(cacheDir / "obj", ".o");
    ASSERT_EQ(objsAfterCold.size(), 13U);

    // Hit the warm build cache with zero rebuilt units.
    const ProcResult warm = runCommand({compilerBin, "build", "--backend=c", "--incremental", "--cc", cc, "--cache-dir",
                                        cacheDir.string(), projDir.string(), "-o", outBin.string()});
    ASSERT_EQ(warm.exitCode, 0) << warm.stderrText;
    EXPECT_TRUE(warm.stderrText.empty()) << warm.stderrText;
    EXPECT_EQ(warm.stdoutText, "incremental build: 12 cached, 0 rebuilt\n");

    // Edit one function body in leaf so one object rebuilds and prints 54.
    cfg.bodyAddend = 12;
    cfg.addLocalInLeaf = true;
    ASSERT_TRUE(writeChainProject(projDir, cfg));
    const ProcResult bodyRebuild =
        runCommand({compilerBin, "build", "--backend=c", "--incremental", "--cc", cc, "--cache-dir", cacheDir.string(),
                    projDir.string(), "-o", outBin.string()});
    ASSERT_EQ(bodyRebuild.exitCode, 0) << bodyRebuild.stderrText;
    EXPECT_TRUE(bodyRebuild.stderrText.empty()) << bodyRebuild.stderrText;
    EXPECT_EQ(bodyRebuild.stdoutText, "incremental build: 12 cached, 1 rebuilt\n");

    const ProcResult runBody = runCommand({outBin.string()});
    ASSERT_EQ(runBody.exitCode, 0) << runBody.stderrText;
    EXPECT_TRUE(runBody.stderrText.empty()) << runBody.stderrText;
    EXPECT_EQ(runBody.stdoutText, "54\n");

    // Corrupt the newly built object file and verify SHA-256 tamper recovery.
    std::error_code rmEc;
    ASSERT_TRUE(std::filesystem::remove(outBin, rmEc));
    const auto cachedObjs = listFilesWithExt(cacheDir / "obj", ".o");
    ASSERT_EQ(cachedObjs.size(), 14U);
    const auto activeNewObj = findNewlyAddedFile(objsAfterCold, cachedObjs);
    ASSERT_TRUE(activeNewObj.has_value());
    ASSERT_TRUE(StriaTest::writeTextFile(*activeNewObj, "corrupted-elf-object-bytes"));
    const ProcResult tamperRebuild =
        runCommand({compilerBin, "build", "--backend=c", "--incremental", "--cc", cc, "--cache-dir", cacheDir.string(),
                    projDir.string(), "-o", outBin.string()});
    ASSERT_EQ(tamperRebuild.exitCode, 0) << tamperRebuild.stderrText;
    EXPECT_TRUE(tamperRebuild.stderrText.empty()) << tamperRebuild.stderrText;
    EXPECT_EQ(tamperRebuild.stdoutText, "incremental build: 12 cached, 1 rebuilt\n");
    const ProcResult runTamper = runCommand({outBin.string()});
    ASSERT_EQ(runTamper.exitCode, 0) << runTamper.stderrText;
    EXPECT_TRUE(runTamper.stderrText.empty()) << runTamper.stderrText;
    EXPECT_EQ(runTamper.stdoutText, "54\n");

    // Edit a public struct field in leaf so all units rebuild and print 57.
    cfg.extraStructField = true;
    ASSERT_TRUE(writeChainProject(projDir, cfg));
    const ProcResult structRebuild =
        runCommand({compilerBin, "build", "--backend=c", "--incremental", "--cc", cc, "--cache-dir", cacheDir.string(),
                    projDir.string(), "-o", outBin.string()});
    ASSERT_EQ(structRebuild.exitCode, 0) << structRebuild.stderrText;
    EXPECT_TRUE(structRebuild.stderrText.empty()) << structRebuild.stderrText;
    EXPECT_EQ(structRebuild.stdoutText, "incremental build: 0 cached, 13 rebuilt\n");
    const ProcResult runStruct = runCommand({outBin.string()});
    ASSERT_EQ(runStruct.exitCode, 0) << runStruct.stderrText;
    EXPECT_TRUE(runStruct.stderrText.empty()) << runStruct.stderrText;
    EXPECT_EQ(runStruct.stdoutText, "57\n");

    // Bypass all module and object caches with --no-cache and STRIA_NO_CACHE=1.
    const ProcResult noCacheFlag =
        runCommand({compilerBin, "build", "--backend=c", "--incremental", "--no-cache", "--cc", cc, "--cache-dir",
                    cacheDir.string(), projDir.string(), "-o", outBin.string()});
    ASSERT_EQ(noCacheFlag.exitCode, 0) << noCacheFlag.stderrText;
    EXPECT_TRUE(noCacheFlag.stderrText.empty()) << noCacheFlag.stderrText;
    EXPECT_EQ(noCacheFlag.stdoutText, "incremental build: 0 cached, 13 rebuilt\n");

    {
        const StriaTest::ScopedSetEnv disableCache("STRIA_NO_CACHE", "1");
        const ProcResult noCacheEnv =
            runCommand({compilerBin, "build", "--backend=c", "--incremental", "--cc", cc, "--cache-dir",
                        cacheDir.string(), projDir.string(), "-o", outBin.string()});
        ASSERT_EQ(noCacheEnv.exitCode, 0) << noCacheEnv.stderrText;
        EXPECT_TRUE(noCacheEnv.stderrText.empty()) << noCacheEnv.stderrText;
        EXPECT_EQ(noCacheEnv.stdoutText, "incremental build: 0 cached, 13 rebuilt\n");
    }

    // Fail open without error when the cache directory is read-only.
    const auto roCache = root / "ro_cache";
    std::error_code dirEc;
    ASSERT_TRUE(std::filesystem::create_directories(roCache, dirEc));
    std::filesystem::permissions(roCache, std::filesystem::perms::owner_read | std::filesystem::perms::owner_exec,
                                 std::filesystem::perm_options::replace, dirEc);
    ASSERT_FALSE(dirEc) << dirEc.message();
    const auto roOut = root / "out" / "ro_chain_app";
    const ProcResult roBuild = runCommand({compilerBin, "build", "--backend=c", "--incremental", "--cc", cc,
                                           "--cache-dir", roCache.string(), projDir.string(), "-o", roOut.string()});
    std::filesystem::permissions(roCache, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace,
                                 dirEc);
    ASSERT_EQ(roBuild.exitCode, 0) << roBuild.stderrText;
    EXPECT_TRUE(roBuild.stderrText.empty()) << roBuild.stderrText;
    EXPECT_EQ(roBuild.stdoutText, "incremental build: 0 cached, 13 rebuilt\n");
    const ProcResult runRo = runCommand({roOut.string()});
    ASSERT_EQ(runRo.exitCode, 0) << runRo.stderrText;
    EXPECT_TRUE(runRo.stderrText.empty()) << runRo.stderrText;
    EXPECT_EQ(runRo.stdoutText, "57\n");
}

// Portable bootstrap tests that run on every supported host platform.
TEST(IncrementalModuleCacheTest, BootstrapEarlyCutoffInterfaceHashing)
{
    const StriaTest::ScopedSetEnv pinStd("STRIA_STD_DIR", std::string(STRIA_SOURCE_DIR) + "/std");
    const StriaTest::ScopedUnsetEnv unsetCache("STRIA_CACHE_DIR");
    const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const auto root = StriaTest::makeUniqueTempDir("stria_inc_boot_check");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);
    const StriaTest::ScopedSetEnv setXdgCache("XDG_CACHE_HOME", (guard.path() / "xdg_cache").string());

    runEarlyCutoffCheckSuite(STRIA_BOOTSTRAP_BIN_PATH, guard.path(), guard.path() / "cache",
                             /*expectEntryMainError=*/true);
}

TEST(IncrementalModuleCacheTest, BootstrapSplitC11ObjectCacheAndPedanticWarnings)
{
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C11 compiler found in PATH";
    }

    const StriaTest::ScopedSetEnv pinStd("STRIA_STD_DIR", std::string(STRIA_SOURCE_DIR) + "/std");
    const StriaTest::ScopedUnsetEnv unsetCache("STRIA_CACHE_DIR");
    const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const auto root = StriaTest::makeUniqueTempDir("stria_inc_boot_c11");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);
    const StriaTest::ScopedSetEnv setXdgCache("XDG_CACHE_HOME", (guard.path() / "xdg_cache").string());

    runSplitC11BuildSuite(STRIA_BOOTSTRAP_BIN_PATH, compilers[0], guard.path(), guard.path() / "cache");

    // Compile split C11 units with pedantic warnings as errors across all detected compilers.
    const auto pedDir = guard.path() / "pedantic_check";
    ChainProjectConfig cfg;
    ASSERT_TRUE(writeChainProject(pedDir, cfg));
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    Stria::Program program;
    ASSERT_TRUE(Stria::loadProgram(pedDir, sources, strings, ast, diags, program));
    const Stria::SemaResult sema = Stria::checkProgram(ast, program, strings, diags);
    ASSERT_FALSE(diags.hasErrors()) << diags.renderHuman(sources);
    const Stria::SplitCProgram split = Stria::emitProgramC11Split(ast, strings, sema, diags, &sources);
    ASSERT_FALSE(diags.hasErrors()) << diags.renderHuman(sources);
    ASSERT_EQ(split.units.size(), 13U);

    const auto emitDir = guard.path() / "pedantic_tu";
    ASSERT_TRUE(StriaTest::writeTextFile(emitDir / "stria_decls.h", split.declsHeader));
    for (const auto& u : split.units) {
        ASSERT_TRUE(StriaTest::writeTextFile(emitDir / (u.unitName + ".c"), u.cSource));
    }

    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const std::string& cc = compilers[ci];
        const std::string ccTag = sanitizeCompilerTag(cc, ci);
        std::vector<std::string> objs;
        for (const auto& u : split.units) {
            const auto cPath = emitDir / (u.unitName + ".c");
            const auto oPath = emitDir / (u.unitName + "_" + ccTag + ".o");
            const ProcResult cr = runCommand({cc, "-std=c11", "-O1", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-I",
                                              emitDir.string(), "-c", cPath.string(), "-o", oPath.string()});
            ASSERT_EQ(cr.exitCode, 0) << cc << " failed on " << u.unitName << ":\n" << cr.stderrText;
            EXPECT_TRUE(cr.stderrText.empty()) << cr.stderrText;
            objs.push_back(oPath.string());
        }
        const auto binPath = emitDir / ("pedantic_" + ccTag);
        std::vector<std::string> linkCmd = {cc};
        linkCmd.insert(linkCmd.end(), objs.begin(), objs.end());
        linkCmd.emplace_back("-o");
        linkCmd.push_back(binPath.string());
        linkCmd.emplace_back("-lm");
        const ProcResult lr = runCommand(linkCmd);
        ASSERT_EQ(lr.exitCode, 0) << lr.stderrText;
        EXPECT_TRUE(lr.stderrText.empty()) << lr.stderrText;
        const ProcResult rr = runCommand({binPath.string()});
        ASSERT_EQ(rr.exitCode, 0) << rr.stderrText;
        EXPECT_TRUE(rr.stderrText.empty()) << rr.stderrText;
        EXPECT_EQ(rr.stdoutText, "40\n");
    }
}

TEST(IncrementalModuleCacheTest, BootstrapNativeIrAndObjectCache)
{
    const StriaTest::ScopedSetEnv pinStd("STRIA_STD_DIR", std::string(STRIA_SOURCE_DIR) + "/std");
    const StriaTest::ScopedUnsetEnv unsetCache("STRIA_CACHE_DIR");
    const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const auto root = StriaTest::makeUniqueTempDir("stria_inc_boot_native");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);
    const StriaTest::ScopedSetEnv setXdgCache("XDG_CACHE_HOME", (guard.path() / "xdg_cache").string());
    const StriaTest::ScopedSetEnv emptyPath("PATH", "");

    const auto projDir = guard.path() / "nat_proj";
    const auto cacheDir = guard.path() / "cache";
    const auto objOut = guard.path() / "out" / "nat_proj.obj";
    ASSERT_TRUE(writePureNativeChainProject(projDir, 10U, 5));

    const ProcResult cold =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", "--emit-obj", "--incremental", "--target",
                    "x86_64-windows-coff", "--cache-dir", cacheDir.string(), projDir.string(), "-o", objOut.string()});
    ASSERT_EQ(cold.exitCode, 0) << cold.stderrText;
    EXPECT_TRUE(cold.stderrText.empty()) << cold.stderrText;
    EXPECT_EQ(cold.stdoutText, "incremental build: 0 cached, 12 rebuilt\n");
    const auto sirsAfterCold = listFilesWithExt(cacheDir / "ir", ".sir");
    ASSERT_EQ(sirsAfterCold.size(), 12U);
    ASSERT_EQ(listFilesWithExt(cacheDir / "nobj", ".o").size(), 1U);

    // Hit the warm build cache on an unchanged rebuild.
    const ProcResult warm =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", "--emit-obj", "--incremental", "--target",
                    "x86_64-windows-coff", "--cache-dir", cacheDir.string(), projDir.string(), "-o", objOut.string()});
    ASSERT_EQ(warm.exitCode, 0) << warm.stderrText;
    EXPECT_TRUE(warm.stderrText.empty()) << warm.stderrText;
    EXPECT_EQ(warm.stdoutText, "incremental build: 12 cached, 0 rebuilt\n");

    // Edit one function body in leaf so 11 modules stay cached.
    ASSERT_TRUE(writePureNativeChainProject(projDir, 10U, 17));
    const ProcResult editRes =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", "--emit-obj", "--incremental", "--target",
                    "x86_64-windows-coff", "--cache-dir", cacheDir.string(), projDir.string(), "-o", objOut.string()});
    ASSERT_EQ(editRes.exitCode, 0) << editRes.stderrText;
    EXPECT_TRUE(editRes.stderrText.empty()) << editRes.stderrText;
    EXPECT_EQ(editRes.stdoutText, "incremental build: 11 cached, 1 rebuilt\n");

    // Corrupt the active IR artifact and verify fail-closed recovery.
    const auto sirsNow = listFilesWithExt(cacheDir / "ir", ".sir");
    const auto activeSir = findNewlyAddedFile(sirsAfterCold, sirsNow);
    ASSERT_TRUE(activeSir.has_value());
    ASSERT_TRUE(StriaTest::writeTextFile(*activeSir, "stria-sir-v1\nbroken\n"));
    const ProcResult recover =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", "--emit-obj", "--incremental", "--target",
                    "x86_64-windows-coff", "--cache-dir", cacheDir.string(), projDir.string(), "-o", objOut.string()});
    ASSERT_EQ(recover.exitCode, 0) << recover.stderrText;
    EXPECT_TRUE(recover.stderrText.empty()) << recover.stderrText;
    EXPECT_EQ(recover.stdoutText, "incremental build: 11 cached, 1 rebuilt\n");
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(IncrementalModuleCacheTest, SelfHostEarlyCutoffInterfaceHashing)
{
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C11 compiler found in PATH";
    }

    const StriaTest::ScopedSetEnv pinStd("STRIA_STD_DIR", std::string(STRIA_SOURCE_DIR) + "/std");
    const StriaTest::ScopedUnsetEnv unsetCache("STRIA_CACHE_DIR");
    const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stria = selfHost->native.string();

    const auto root = StriaTest::makeUniqueTempDir("stria_inc_sh_check");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);
    const StriaTest::ScopedSetEnv setXdgCache("XDG_CACHE_HOME", (guard.path() / "xdg_cache").string());

    const StriaTest::ScopedSetEnv emptyPath("PATH", "");
    runEarlyCutoffCheckSuite(stria, guard.path(), guard.path() / "cache", /*expectEntryMainError=*/false);
}

TEST(IncrementalModuleCacheTest, SelfHostSplitC11ObjectCacheAndTamperRecovery)
{
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C11 compiler found in PATH";
    }

    const StriaTest::ScopedSetEnv pinStd("STRIA_STD_DIR", std::string(STRIA_SOURCE_DIR) + "/std");
    const StriaTest::ScopedUnsetEnv unsetCache("STRIA_CACHE_DIR");
    const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stria = selfHost->native.string();

    const auto root = StriaTest::makeUniqueTempDir("stria_inc_sh_c11");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);
    const StriaTest::ScopedSetEnv setXdgCache("XDG_CACHE_HOME", (guard.path() / "xdg_cache").string());

    runSplitC11BuildSuite(stria, compilers[0], guard.path(), guard.path() / "cache");
}

TEST(IncrementalModuleCacheTest, SelfHostNativeIrObjCacheAnd20ModuleLatency)
{
    const auto compilers = StriaTest::detectCCompilers();
    if (compilers.empty()) {
        GTEST_SKIP() << "no C11 compiler found in PATH";
    }

    const StriaTest::ScopedSetEnv pinStd("STRIA_STD_DIR", std::string(STRIA_SOURCE_DIR) + "/std");
    const StriaTest::ScopedUnsetEnv unsetCache("STRIA_CACHE_DIR");
    const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stria = selfHost->native.string();

    const auto root = StriaTest::makeUniqueTempDir("stria_inc_sh_native20");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);
    const StriaTest::ScopedSetEnv setXdgCache("XDG_CACHE_HOME", (guard.path() / "xdg_cache").string());

    const StriaTest::ScopedSetEnv emptyPath("PATH", "");
    const auto projDir = guard.path() / "proj20";
    const auto cacheDir = guard.path() / "cache";
    const auto exeOut = guard.path() / "out" / "proj20_bin";

    // Build a 20-module chain whose exit code is 33.
    ASSERT_TRUE(writePureNativeChainProject(projDir, 18U, 5));

    const ProcResult cold = runCommand({stria, "build-native", "--incremental", "--cache-dir", cacheDir.string(),
                                        projDir.string(), "-o", exeOut.string()});
    ASSERT_EQ(cold.exitCode, 0) << cold.stderrText;
    EXPECT_TRUE(cold.stderrText.empty()) << cold.stderrText;
    EXPECT_EQ(cold.stdoutText, "incremental build: 0 cached, 20 rebuilt\n");
    const ProcResult rCold = runCommand({exeOut.string()});
    EXPECT_EQ(rCold.exitCode, 33);
    EXPECT_TRUE(rCold.stderrText.empty()) << rCold.stderrText;

    // Verify per-module IR and ELF64 relocatable object artifacts exist on disk.
    const auto sirsAfterCold = listFilesWithExt(cacheDir / "ir", ".sir");
    ASSERT_EQ(sirsAfterCold.size(), 20U);
    const auto nObjsAfterCold = listFilesWithExt(cacheDir / "nobj", ".o");
    ASSERT_EQ(nObjsAfterCold.size(), 20U);
    std::string objBytes;
    ASSERT_TRUE(readFileBytes(nObjsAfterCold.front(), objBytes));
    ASSERT_GE(objBytes.size(), 20U);
    EXPECT_EQ(static_cast<unsigned char>(objBytes[0]), 0x7FU);
    EXPECT_EQ(objBytes[1], 'E');
    EXPECT_EQ(objBytes[2], 'L');
    EXPECT_EQ(objBytes[3], 'F');
    EXPECT_EQ(static_cast<unsigned char>(objBytes[16]), 1U);

    // Verify leaf exports a deterministic module-qualified symbol independent of helper count.
    const std::string expectedLeafSym = "stria_mod__leaf__fn__compute";
    bool foundLeafSymCold = false;
    for (const auto& p : nObjsAfterCold) {
        std::string b;
        ASSERT_TRUE(readFileBytes(p, b));
        if (containsNulTerminatedSymbol(b, expectedLeafSym)) {
            foundLeafSymCold = true;
            break;
        }
    }
    EXPECT_TRUE(foundLeafSymCold);

    // Hit all 20 cached modules on a warm rebuild.
    const ProcResult warm = runCommand({stria, "build-native", "--incremental", "--cache-dir", cacheDir.string(),
                                        projDir.string(), "-o", exeOut.string()});
    ASSERT_EQ(warm.exitCode, 0) << warm.stderrText;
    EXPECT_TRUE(warm.stderrText.empty()) << warm.stderrText;
    EXPECT_EQ(warm.stdoutText, "incremental build: 20 cached, 0 rebuilt\n");

    // Add a private helper in leaf and verify symbol stability and fast rebuild latency.
    ASSERT_TRUE(writePureNativeChainProject(projDir, 18U, 21, /*withPrivateHelper=*/true));
    const auto t0 = std::chrono::steady_clock::now();
    const ProcResult editBuild = runCommand({stria, "build-native", "--incremental", "--cache-dir", cacheDir.string(),
                                             projDir.string(), "-o", exeOut.string()});
    const auto t1 = std::chrono::steady_clock::now();
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    ASSERT_EQ(editBuild.exitCode, 0) << editBuild.stderrText;
    EXPECT_TRUE(editBuild.stderrText.empty()) << editBuild.stderrText;
    EXPECT_EQ(editBuild.stdoutText, "incremental build: 19 cached, 1 rebuilt\n");
#if defined(__FreeBSD__)
    constexpr int64_t kMaxIncrementalMs = 3000;
#else
    constexpr int64_t kMaxIncrementalMs = 1000;
#endif
    EXPECT_LT(elapsedMs, kMaxIncrementalMs)
        << "single-file 20-module native incremental rebuild took " << elapsedMs << " ms";

    const ProcResult rEdit = runCommand({exeOut.string()});
    EXPECT_EQ(rEdit.exitCode, 49);
    EXPECT_TRUE(rEdit.stderrText.empty()) << rEdit.stderrText;

    const auto nObjsAfterHelper = listFilesWithExt(cacheDir / "nobj", ".o");
    const auto newLeafObj = findNewlyAddedFile(nObjsAfterCold, nObjsAfterHelper);
    ASSERT_TRUE(newLeafObj.has_value());
    std::string newLeafObjBytes;
    ASSERT_TRUE(readFileBytes(*newLeafObj, newLeafObjBytes));
    EXPECT_TRUE(containsNulTerminatedSymbol(newLeafObjBytes, expectedLeafSym));

    // Corrupt the active IR artifact and verify fail-closed recovery.
    const auto sirsNow = listFilesWithExt(cacheDir / "ir", ".sir");
    const auto activeSir = findNewlyAddedFile(sirsAfterCold, sirsNow);
    ASSERT_TRUE(activeSir.has_value());
    ASSERT_TRUE(StriaTest::writeTextFile(*activeSir, "stria-sir-v1\ntampered\n"));
    const ProcResult sirRecover = runCommand({stria, "build-native", "--incremental", "--cache-dir", cacheDir.string(),
                                              projDir.string(), "-o", exeOut.string()});
    ASSERT_EQ(sirRecover.exitCode, 0) << sirRecover.stderrText;
    EXPECT_TRUE(sirRecover.stderrText.empty()) << sirRecover.stderrText;
    EXPECT_EQ(sirRecover.stdoutText, "incremental build: 19 cached, 1 rebuilt\n");

    // Verify incremental object emission caching and tamper recovery.
    const auto objOut = guard.path() / "out" / "proj20.o";
    const ProcResult objCold = runCommand({stria, "build-native", "--emit-obj", "--incremental", "--cache-dir",
                                           cacheDir.string(), projDir.string(), "-o", objOut.string()});
    ASSERT_EQ(objCold.exitCode, 0) << objCold.stderrText;
    EXPECT_TRUE(objCold.stderrText.empty()) << objCold.stderrText;
    EXPECT_EQ(objCold.stdoutText, "incremental build: 0 cached, 20 rebuilt\n");
    std::string origObj;
    ASSERT_TRUE(readFileBytes(objOut, origObj));
    ASSERT_GT(origObj.size(), 64U);

    // Delete the output object and serve exact bytes from the native object cache.
    std::error_code rmEc;
    ASSERT_TRUE(std::filesystem::remove(objOut, rmEc));
    const ProcResult objServe = runCommand({stria, "build-native", "--emit-obj", "--incremental", "--cache-dir",
                                            cacheDir.string(), projDir.string(), "-o", objOut.string()});
    ASSERT_EQ(objServe.exitCode, 0) << objServe.stderrText;
    EXPECT_TRUE(objServe.stderrText.empty()) << objServe.stderrText;
    EXPECT_EQ(objServe.stdoutText, "incremental build: 20 cached, 0 rebuilt\n");
    std::string servedObj;
    ASSERT_TRUE(readFileBytes(objOut, servedObj));
    EXPECT_EQ(servedObj, origObj);

    // Corrupt all cached native objects and verify rebuild produces exact bytes.
    ASSERT_TRUE(std::filesystem::remove(objOut, rmEc));
    for (const auto& p : listFilesWithExt(cacheDir / "nobj", ".o")) {
        ASSERT_TRUE(StriaTest::writeTextFile(p, "tampered-nobj"));
    }
    const ProcResult objTamper = runCommand({stria, "build-native", "--emit-obj", "--incremental", "--cache-dir",
                                             cacheDir.string(), projDir.string(), "-o", objOut.string()});
    ASSERT_EQ(objTamper.exitCode, 0) << objTamper.stderrText;
    EXPECT_TRUE(objTamper.stderrText.empty()) << objTamper.stderrText;
    std::string rebuiltObj;
    ASSERT_TRUE(readFileBytes(objOut, rebuiltObj));
    EXPECT_EQ(rebuiltObj, origObj);
}
#endif

} // namespace IncrementalModuleCacheTestDetail
