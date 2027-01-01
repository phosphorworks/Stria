// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "TestHelpers.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace StriaSelfHost {

inline bool copyDirExcludingCache(const std::filesystem::path& src, const std::filesystem::path& dst,
                                  std::string& errOut)
{
    std::error_code ec;
    std::filesystem::create_directories(dst, ec);
    if (ec) {
        errOut = ec.message();
        return false;
    }
    for (const auto& entry : std::filesystem::recursive_directory_iterator(src, ec)) {
        if (ec) {
            errOut = ec.message();
            return false;
        }
        const auto rel = std::filesystem::relative(entry.path(), src, ec);
        if (ec) {
            errOut = ec.message();
            return false;
        }
        if (rel.begin() != rel.end() && *rel.begin() == ".stria-cache") {
            continue;
        }
        const auto target = dst / rel;
        if (entry.is_directory()) {
            std::filesystem::create_directories(target, ec);
        } else if (entry.is_regular_file()) {
            std::filesystem::create_directories(target.parent_path(), ec);
            if (!ec) {
                std::filesystem::copy_file(entry.path(), target, std::filesystem::copy_options::overwrite_existing, ec);
            }
        }
        if (ec) {
            errOut = ec.message();
            return false;
        }
    }
    return true;
}

inline constexpr bool kSanitizersActive = StriaTest::kSanitizersActive;

inline constexpr const char* kSanitizerAwareOptFlag = "-O0";

inline void addActiveSanitizerFlags([[maybe_unused]] std::vector<std::string>& args)
{
    if constexpr (kSanitizersActive) {
        args.emplace_back("-fsanitize=address,undefined");
        args.emplace_back("-fno-sanitize-recover=all");
    }
}

inline std::string stdModuleImportPath(std::string_view relPath)
{
    constexpr std::string_view kSuffix = ".stria";
    if (relPath.size() > kSuffix.size() && relPath.ends_with(kSuffix)) {
        relPath.remove_suffix(kSuffix.size());
    }
    return "std/" + std::string(relPath);
}

inline std::string stdModuleFilter(std::string_view relPath)
{
    return stdModuleImportPath(relPath) + "::";
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
inline StriaTest::ProcResult runStdModuleInlineTests(const std::filesystem::path& nativeBin,
                                                     const std::filesystem::path& modPath, const std::string& modFilter)
{
    StriaTest::ProcResult res = StriaTest::runCommand(
        {nativeBin.string(), "test", "--backend=native", modPath.string(), "--filter", modFilter, "--no-tests=error"});
    if (res.exitCode != 0 && res.stdoutText.empty()
        && res.stderrText.find("error[E_EMIT_NATIVE]:") != std::string::npos) {
        res = StriaTest::runCommand(
            {STRIA_BIN_PATH, "test", modPath.string(), "--filter", modFilter, "--no-tests=error"});
    }
    return res;
}
#endif

// Runs inline tests across std modules in one invocation using a temporary symlinked std root.
// Leaves the repository std tree untouched.
inline StriaTest::ProcResult runStdModuleBatchInlineTests(const std::string& compilerBin,
                                                          const std::filesystem::path& stdDir,
                                                          const std::vector<std::string>& relModules,
                                                          const std::vector<std::string>& extraTestArgs = {},
                                                          const std::vector<StriaTest::EnvOverride>& extraEnv = {},
                                                          bool fallbackToBootstrapOnNativeError = false)
{
    StriaTest::ProcResult errRes;
    if (relModules.empty()) {
        errRes.stderrText = "runStdModuleBatchInlineTests: empty module list";
        return errRes;
    }

    std::error_code ec;
    for (const auto& mod : relModules) {
        const auto full = stdDir / mod;
        if (!std::filesystem::exists(full, ec) || ec) {
            errRes.stderrText = "missing std module: " + full.string();
            return errRes;
        }
    }

    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_std_batch_test");
    if (tmpRoot.empty()) {
        errRes.stderrText = "failed to create temporary std test directory";
        return errRes;
    }
    const StriaTest::TempDirGuard guard(tmpRoot);

    for (const auto& entry : std::filesystem::directory_iterator(stdDir, ec)) {
        if (ec) {
            errRes.stderrText = "failed to scan std dir: " + ec.message();
            return errRes;
        }
        const auto name = entry.path().filename();
        if (name == ".stria-cache") {
            continue;
        }
        const auto linkPath = guard.path() / name;
        if (entry.is_directory(ec)) {
            std::filesystem::create_directory_symlink(entry.path(), linkPath, ec);
        } else {
            std::filesystem::create_symlink(entry.path(), linkPath, ec);
        }
        if (ec) {
            errRes.stderrText = "failed to symlink std entry " + name.string() + ": " + ec.message();
            return errRes;
        }
    }

    std::string umbrella = "module _std_batch_inline_tests\n\n";
    std::string filterRegex = "^(";
    for (size_t i = 0; i < relModules.size(); ++i) {
        const std::string modImport = stdModuleImportPath(relModules[i]);
        umbrella += "import " + modImport + " as _m" + std::to_string(i) + "\n";
        if (i > 0U) {
            filterRegex += "|";
        }
        filterRegex += modImport;
    }
    filterRegex += ")::";

    const auto umbrellaPath = guard.path() / "_std_batch_inline_tests.stria";
    if (!StriaTest::writeTextFile(umbrellaPath, umbrella)) {
        errRes.stderrText = "failed to write umbrella test file: " + umbrellaPath.string();
        return errRes;
    }

    std::vector<StriaTest::EnvOverride> env = extraEnv;
    env.emplace_back("STRIA_STD_DIR", guard.path().string());

    std::vector<std::string> args = {compilerBin, "test"};
    args.insert(args.end(), extraTestArgs.begin(), extraTestArgs.end());
    args.push_back(umbrellaPath.string());
    args.emplace_back("--filter-regex");
    args.push_back(filterRegex);
    args.emplace_back("--no-tests=error");

    StriaTest::ProcResult res = StriaTest::runCommandWithEnv(args, env);
    if (fallbackToBootstrapOnNativeError && res.exitCode != 0 && res.stdoutText.empty()
        && res.stderrText.find("error[E_EMIT_NATIVE]:") != std::string::npos) {
        std::vector<StriaTest::EnvOverride> fbEnv;
        fbEnv.reserve(extraEnv.size() + 1U);
        for (const auto& ov : extraEnv) {
            if (ov.first != "PATH") {
                fbEnv.push_back(ov);
            }
        }
        if (relModules.size() > 1U) {
            fbEnv.emplace_back("STRIA_STD_DIR", stdDir.string());
            std::vector<StriaTest::EnvOverride> nativeEnv = extraEnv;
            nativeEnv.emplace_back("STRIA_STD_DIR", stdDir.string());
            StriaTest::ProcResult combined;
            combined.exitCode = 0;
            for (const auto& mod : relModules) {
                const std::string modPath = (stdDir / mod).string();
                const std::string modFilter = stdModuleFilter(mod);
                std::vector<std::string> modArgs = {compilerBin, "test"};
                modArgs.insert(modArgs.end(), extraTestArgs.begin(), extraTestArgs.end());
                modArgs.push_back(modPath);
                modArgs.emplace_back("--filter");
                modArgs.push_back(modFilter);
                modArgs.emplace_back("--no-tests=error");
                StriaTest::ProcResult modRes = StriaTest::runCommandWithEnv(modArgs, nativeEnv);
                if (modRes.exitCode != 0 && modRes.stdoutText.empty()
                    && modRes.stderrText.find("error[E_EMIT_NATIVE]:") != std::string::npos) {
                    modRes = StriaTest::runCommandWithEnv(
                        {STRIA_BIN_PATH, "test", modPath, "--filter", modFilter, "--no-tests=error"}, fbEnv);
                }
                combined.stdoutText += modRes.stdoutText;
                combined.stderrText += modRes.stderrText;
                if (modRes.exitCode != 0 && combined.exitCode == 0) {
                    combined.exitCode = modRes.exitCode;
                }
            }
            return combined;
        }
        fbEnv.emplace_back("STRIA_STD_DIR", guard.path().string());
        std::vector<std::string> fbArgs = {
            STRIA_BIN_PATH, "test", umbrellaPath.string(), "--filter-regex", filterRegex, "--no-tests=error",
        };
        res = StriaTest::runCommandWithEnv(fbArgs, fbEnv);
    }
    return res;
}

struct TargetCheckOutcome
{
    std::string target;
    StriaTest::ProcResult result;
};

struct MatrixCheckOutcome
{
    std::vector<std::string> missingModules;
    std::vector<TargetCheckOutcome> targets;
};

// Type-checks relModules across targets with one parallel umbrella file per target.
// Folds optional targetExtraModules pairs (relMod, target) into the matching target umbrella.
inline MatrixCheckOutcome
checkStdModuleMatrix(const std::string& compilerBin, const std::filesystem::path& stdDir,
                     const std::vector<std::string>& relModules, const std::vector<std::string>& targets,
                     const std::vector<std::pair<std::string, std::string>>& targetExtraModules = {},
                     size_t maxWorkers = 4U)
{
    MatrixCheckOutcome out;
    std::error_code ec;
    for (const auto& mod : relModules) {
        const auto full = stdDir / mod;
        if (!std::filesystem::exists(full, ec) || ec) {
            out.missingModules.push_back(full.string());
        }
    }
    for (const auto& [mod, tgt] : targetExtraModules) {
        const auto full = stdDir / mod;
        if (!std::filesystem::exists(full, ec) || ec) {
            out.missingModules.push_back(full.string());
        }
        if (!std::ranges::contains(targets, tgt)) {
            out.missingModules.push_back("unmatched target in targetExtraModules: " + tgt + " (" + mod + ")");
        }
    }

    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_check_matrix");
    if (tmpRoot.empty()) {
        return out;
    }
    const StriaTest::TempDirGuard guard(tmpRoot);

    out.targets.resize(targets.size());
    std::vector<std::filesystem::path> umbrellaPaths(targets.size());
    std::vector<bool> wroteOk(targets.size(), false);
    for (size_t ti = 0; ti < targets.size(); ++ti) {
        out.targets[ti].target = targets[ti];
        std::string src = "module _check_matrix_" + std::to_string(ti) + "\n\n";
        size_t aliasIdx = 0U;
        for (const auto& mod : relModules) {
            src += "import " + stdModuleImportPath(mod) + " as _m" + std::to_string(aliasIdx++) + "\n";
        }
        for (const auto& [mod, tgt] : targetExtraModules) {
            if (tgt == targets[ti]) {
                src += "import " + stdModuleImportPath(mod) + " as _m" + std::to_string(aliasIdx++) + "\n";
            }
        }
        const auto p = guard.path() / ("umbrella_" + std::to_string(ti) + ".stria");
        if (StriaTest::writeTextFile(p, src)) {
            wroteOk[ti] = true;
            umbrellaPaths[ti] = p;
        } else {
            out.targets[ti].result.stderrText = "failed to write umbrella check file: " + p.string();
        }
    }

    const std::vector<StriaTest::EnvOverride> env = {
        {"STRIA_STD_DIR", stdDir.string()},
    };
    StriaTest::runInParallel(
        targets.size(),
        [&](size_t ti) {
            if (!wroteOk[ti]) {
                return;
            }
            out.targets[ti].result = StriaTest::runCommandWithEnv(
                {compilerBin, "check", "--no-cache", "--json", "--target", targets[ti], umbrellaPaths[ti].string()},
                env);
        },
        maxWorkers);
    return out;
}

// Type-checks relModules on the host target in one invocation via an umbrella file.
inline StriaTest::ProcResult checkStdModuleBatchHost(const std::string& compilerBin,
                                                     const std::filesystem::path& stdDir,
                                                     const std::vector<std::string>& relModules,
                                                     bool setStdDirEnv = true)
{
    StriaTest::ProcResult errRes;
    std::error_code ec;
    for (const auto& mod : relModules) {
        const auto full = stdDir / mod;
        if (!std::filesystem::exists(full, ec) || ec) {
            errRes.stderrText = "missing std module: " + full.string();
            return errRes;
        }
    }
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_check_host_batch");
    if (tmpRoot.empty()) {
        errRes.stderrText = "failed to create temp dir for host check batch";
        return errRes;
    }
    const StriaTest::TempDirGuard guard(tmpRoot);

    std::string src = "module _check_host_batch\n\n";
    for (size_t i = 0; i < relModules.size(); ++i) {
        src += "import " + stdModuleImportPath(relModules[i]) + " as _m" + std::to_string(i) + "\n";
    }
    const auto p = guard.path() / "umbrella.stria";
    if (!StriaTest::writeTextFile(p, src)) {
        errRes.stderrText = "failed to write umbrella check file";
        return errRes;
    }
    const std::vector<StriaTest::EnvOverride> env = setStdDirEnv
        ? std::vector<StriaTest::EnvOverride>{{"STRIA_STD_DIR", stdDir.string()}}
        : std::vector<StriaTest::EnvOverride>{{"STRIA_STD_DIR", std::nullopt}};
    return StriaTest::runCommandWithEnv({compilerBin, "check", "--no-cache", "--json", p.string()}, env);
}

struct MultiCompilerC11Result
{
    std::string compiler;
    std::filesystem::path binPath;
    bool built = false;
    std::string buildErr;
    StriaTest::ProcResult runRes;
};

inline bool buildStandaloneProgramWithFlags(const std::filesystem::path& cPath, const std::string& cc,
                                            const std::filesystem::path& outBin,
                                            const std::vector<std::string>& extraFlags, std::string& errOut,
                                            const std::vector<std::string>& extraLinkFlags = {})
{
    std::vector<std::string> args = {
        cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-Wno-psabi", kSanitizerAwareOptFlag,
    };
    args.insert(args.end(), extraFlags.begin(), extraFlags.end());
    addActiveSanitizerFlags(args);
    args.push_back(cPath.string());
    args.emplace_back("-o");
    args.push_back(outBin.string());
    args.emplace_back("-lm");
    args.insert(args.end(), extraLinkFlags.begin(), extraLinkFlags.end());
    const StriaTest::ProcResult res = StriaTest::runCommand(args);
    if (res.exitCode != 0 || !res.stderrText.empty()) {
        errOut = res.stderrText.empty() ? res.stdoutText : res.stderrText;
        return false;
    }
    return true;
}

inline std::vector<MultiCompilerC11Result> buildAndRunStrictC11Parallel(
    const std::filesystem::path& cPath, const std::filesystem::path& workDir, const std::string& binPrefix,
    const std::vector<std::string>& compilers, const std::vector<std::string>& extraFlags = {},
    const std::vector<StriaTest::EnvOverride>& runEnv = {}, const std::vector<std::string>& extraLinkFlags = {})
{
    std::vector<MultiCompilerC11Result> results(compilers.size());
    StriaTest::runInParallel(
        compilers.size(),
        [&](size_t i) {
            results[i].compiler = compilers[i];
            results[i].binPath = workDir / (binPrefix + "_" + std::to_string(i));
            results[i].built = buildStandaloneProgramWithFlags(cPath, compilers[i], results[i].binPath, extraFlags,
                                                               results[i].buildErr, extraLinkFlags);
            if (results[i].built) {
                results[i].runRes = runEnv.empty()
                    ? StriaTest::runCommand({results[i].binPath.string()})
                    : StriaTest::runCommandWithEnv({results[i].binPath.string()}, runEnv);
            }
        },
        2U);
    return results;
}

inline uint64_t extractJsonUint(std::string_view json, std::string_view key)
{
    const std::string needle = "\"" + std::string(key) + "\":";
    const size_t pos = json.find(needle);
    if (pos == std::string_view::npos) {
        return 0;
    }
    size_t i = pos + needle.size();
    uint64_t val = 0;
    while (i < json.size() && std::isdigit(static_cast<unsigned char>(json[i]))) {
        val = (val * 10ULL) + static_cast<uint64_t>(json[i] - '0');
        ++i;
    }
    return val;
}

inline bool readFileBytes(const std::filesystem::path& path, std::string& out)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    out = oss.str();
    return in.good() || in.eof();
}

inline bool buildStandaloneProgram(const std::filesystem::path& cPath, const std::string& cc,
                                   const std::filesystem::path& outBin, std::string& errOut)
{
    return buildStandaloneProgramWithFlags(cPath, cc, outBin, {}, errOut);
}

} // namespace StriaSelfHost
