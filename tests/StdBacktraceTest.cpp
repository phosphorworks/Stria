// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdBacktraceDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::ScopedSetEnv;
using StriaTest::ScopedUnsetEnv;

constexpr std::string_view kBacktraceProbeSource = R"STRIA(module main

import std/backtrace as backtrace
import std/io as io

fn inner(v: i32) -> i32 needs Alloc {
    let bt = backtrace.capture()
    let txt = backtrace.format(in bt)
    io.print(String.as_str(txt))
    v + 1
}

fn outer(v: i32) -> i32 needs Alloc {
    inner(v * 2)
}

fn main() -> i32 needs Alloc {
    let r = outer(20)
    if r == 41 {
        return 0
    }
    1
}
)STRIA";

constexpr int kInnerCaptureLine = 7;
constexpr int kOuterCallLine = 14;
constexpr int kMainCallLine = 18;

constexpr const char* kSevenTargets[] = {
    "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
    "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
};

bool hasJsonDiagCode(std::string_view json, std::string_view code)
{
    const std::string needle = "\"code\":\"" + std::string(code) + "\"";
    return json.find(needle) != std::string_view::npos;
}

void verifyQuarantineForCompiler(const std::string& compilerBin, const std::filesystem::path& rootDir)
{
    struct SingleCase
    {
        const char* name;
        const char* src;
        const char* diagCode;
    };
    const SingleCase singleCases[] = {
        {
            "user_capture_bt",
            "module app\nfn main() -> i32 {\n"
            "    var ips: [u64; 4] = [0u64, 0u64, 0u64, 0u64]\n"
            "    var s = Slice.as_mut(inout ips)\n"
            "    let _ = Sys.capture_backtrace(inout s)\n"
            "    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "spoof_std_backtrace",
            "module std/backtrace\nfn main() -> i32 {\n"
            "    var ips: [u64; 4] = [0u64, 0u64, 0u64, 0u64]\n"
            "    var s = Slice.as_mut(inout ips)\n"
            "    let _ = Sys.capture_backtrace(inout s)\n"
            "    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
    };
    for (const auto& sc : singleCases) {
        const auto p = rootDir / (std::string(sc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(p, sc.src));
        const ProcResult chk = runCommand({compilerBin, "check", "--json", p.string()});
        EXPECT_NE(chk.exitCode, 0) << sc.name << "\nstdout:\n" << chk.stdoutText << "\nstderr:\n" << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << sc.name << " stderr:\n" << chk.stderrText;
        EXPECT_TRUE(hasJsonDiagCode(chk.stdoutText, sc.diagCode))
            << sc.name << " expected " << sc.diagCode << "\nstdout:\n"
            << chk.stdoutText;
    }

    struct ManifestCase
    {
        const char* name;
        const char* src;
        const char* diagCode;
    };
    const ManifestCase manifestCases[] = {
        {
            "bt_requires_inout",
            "module app\nfn main() -> i32 {\n"
            "    var ips: [u64; 4] = [0u64, 0u64, 0u64, 0u64]\n"
            "    let s = Slice.as_mut(inout ips)\n"
            "    let _ = Sys.capture_backtrace(s)\n"
            "    0\n}\n",
            "E_SEMA_INOUT_REQUIRED",
        },
        {
            "bt_rejects_u8_slice",
            "module app\nfn main() -> i32 {\n"
            "    var b: [u8; 4] = [0u8, 0u8, 0u8, 0u8]\n"
            "    var s = Slice.as_mut(inout b)\n"
            "    let _ = Sys.capture_backtrace(inout s)\n"
            "    0\n}\n",
            "E_SEMA_TYPE_MISMATCH",
        },
        {
            "bt_rejects_immut_u64_slice",
            "module app\nfn main() -> i32 {\n"
            "    let ips: [u64; 4] = [0u64, 0u64, 0u64, 0u64]\n"
            "    var s = Slice.as_view(ips)\n"
            "    let _ = Sys.capture_backtrace(inout s)\n"
            "    0\n}\n",
            "E_SEMA_TYPE_MISMATCH",
        },
        {
            "bt_wrong_arity",
            "module app\nfn main() -> i32 {\n"
            "    let _ = Sys.capture_backtrace()\n"
            "    0\n}\n",
            "E_SEMA_CALL_ARITY",
        },
        {
            "bt_rejects_kernel",
            "module app\n@compute\nfn k() -> usize {\n"
            "    var ips: [u64; 2] = [0u64, 0u64]\n"
            "    var s = Slice.as_mut(inout ips)\n"
            "    Sys.capture_backtrace(inout s)\n"
            "}\nfn main() -> i32 { 0 }\n",
            "E_SEMA_KERNEL_UNSUPPORTED_CALL",
        },
    };
    for (const auto& mc : manifestCases) {
        const auto mdir = rootDir / mc.name;
        const auto srcDir = mdir / "src";
        std::error_code ec;
        std::filesystem::create_directories(srcDir, ec);
        ASSERT_FALSE(ec) << srcDir;
        ASSERT_TRUE(StriaTest::writeTextFile(
            mdir / "stria.toml",
            "[package]\nname = \"bt_chk\"\nentry = \"src/main.stria\"\nffi_modules = [\"app\"]\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(srcDir / "main.stria", mc.src));
        const ProcResult chk = runCommand({compilerBin, "check", "--json", mdir.string()});
        EXPECT_NE(chk.exitCode, 0) << mc.name << "\nstdout:\n" << chk.stdoutText << "\nstderr:\n" << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << mc.name << " stderr:\n" << chk.stderrText;
        EXPECT_FALSE(hasJsonDiagCode(chk.stdoutText, "E_SEMA_FFI_QUARANTINE"))
            << mc.name << " unexpected quarantine error\nstdout:\n"
            << chk.stdoutText;
        EXPECT_TRUE(hasJsonDiagCode(chk.stdoutText, mc.diagCode))
            << mc.name << " expected " << mc.diagCode << "\nstdout:\n"
            << chk.stdoutText;
    }
}

std::string firstLineOf(std::string_view text)
{
    const size_t nl = text.find('\n');
    return std::string(nl == std::string_view::npos ? text : text.substr(0U, nl));
}

void verifySymbolizedProbeOutput(const std::string& stdoutText, const std::string& fileName)
{
    const std::string frame0 = firstLineOf(stdoutText);
    EXPECT_NE(frame0.find("#0 0x"), std::string::npos) << stdoutText;
    EXPECT_NE(frame0.find(" in inner"), std::string::npos) << stdoutText;
    EXPECT_EQ(frame0.find("capture"), std::string::npos) << stdoutText;
    EXPECT_NE(stdoutText.find(" in outer"), std::string::npos) << stdoutText;
    EXPECT_NE(stdoutText.find(" in main"), std::string::npos) << stdoutText;
    EXPECT_NE(stdoutText.find(fileName + ":" + std::to_string(kInnerCaptureLine)), std::string::npos) << stdoutText;
    EXPECT_NE(stdoutText.find(fileName + ":" + std::to_string(kOuterCallLine)), std::string::npos) << stdoutText;
    EXPECT_NE(stdoutText.find(fileName + ":" + std::to_string(kMainCallLine)), std::string::npos) << stdoutText;
}

} // namespace StdBacktraceDetail

TEST(StdBacktraceTest, SevenTargetCheckAndEmitCParity)
{
    using namespace StdBacktraceDetail;

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_bt_7targets_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto srcPath = tmpDir / "bt_probe.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kBacktraceProbeSource));

    std::vector<std::pair<std::string, std::string>> compilers = {
        {"bootstrap", STRIA_BOOTSTRAP_BIN_PATH},
    };
#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    compilers.emplace_back("selfhost", selfHost->native.string());
#else
    const ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
#endif

    for (const auto& [label, compiler] : compilers) {
        for (const char* target : kSevenTargets) {
            SCOPED_TRACE(label + " / " + target);
            const ProcResult chk = runCommand({compiler, "check", "--target", target, srcPath.string()});
            EXPECT_EQ(chk.exitCode, 0) << chk.stderrText;
            EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;

            const auto cPath = tmpDir / (label + "_" + target + ".c");
            const ProcResult emit =
                runCommand({compiler, "emit-c", "--target", target, srcPath.string(), "-o", cPath.string()});
            EXPECT_EQ(emit.exitCode, 0) << emit.stderrText;
            EXPECT_TRUE(emit.stderrText.empty()) << emit.stderrText;
            if (emit.exitCode != 0) {
                continue;
            }

            std::string cCode;
            ASSERT_TRUE(StriaSelfHost::readFileBytes(cPath, cCode));
            EXPECT_NE(cCode.find("stria_rt_capture_backtrace"), std::string::npos);
        }
    }
}

TEST(StdBacktraceTest, InlineTestsPassOnBootstrapAndSelfHost)
{
    using namespace StdBacktraceDetail;

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto& stdDir = selfHost->stdDir;
    const ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDir.string());

    const ProcResult bsRes = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "test", (stdDir / "backtrace.stria").string(),
                                         "--filter", "std/backtrace::", "--no-tests=error"});
    EXPECT_EQ(bsRes.exitCode, 0) << "stdout:\n" << bsRes.stdoutText << "\nstderr:\n" << bsRes.stderrText;
    EXPECT_TRUE(bsRes.stderrText.empty()) << bsRes.stderrText;
    EXPECT_NE(bsRes.stdoutText.find("test result: ok."), std::string::npos) << bsRes.stdoutText;
    EXPECT_NE(bsRes.stdoutText.find("0 failed"), std::string::npos) << bsRes.stdoutText;

    const ProcResult shRes =
        StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / "backtrace.stria", "std/backtrace::");
    EXPECT_EQ(shRes.exitCode, 0) << "stdout:\n" << shRes.stdoutText << "\nstderr:\n" << shRes.stderrText;
    EXPECT_TRUE(shRes.stderrText.empty()) << shRes.stderrText;
    EXPECT_NE(shRes.stdoutText.find("test result: ok."), std::string::npos) << shRes.stdoutText;
    EXPECT_NE(shRes.stdoutText.find("0 failed"), std::string::npos) << shRes.stdoutText;
#else
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const ScopedSetEnv stdEnv("STRIA_STD_DIR", stdDir.string());
    const ProcResult bsRes = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "test", (stdDir / "backtrace.stria").string(),
                                         "--filter", "std/backtrace::", "--no-tests=error"});
    EXPECT_EQ(bsRes.exitCode, 0) << "stdout:\n" << bsRes.stdoutText << "\nstderr:\n" << bsRes.stderrText;
    EXPECT_TRUE(bsRes.stderrText.empty()) << bsRes.stderrText;
    EXPECT_NE(bsRes.stdoutText.find("test result: ok."), std::string::npos) << bsRes.stdoutText;
    EXPECT_NE(bsRes.stdoutText.find("0 failed"), std::string::npos) << bsRes.stdoutText;
#endif
}

TEST(StdBacktraceTest, SysCaptureBacktraceQuarantineAndValidation)
{
    using namespace StdBacktraceDetail;

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_bt_quarantine_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto bsDir = tmpDir / "bs";
    std::error_code ec;
    std::filesystem::create_directories(bsDir, ec);
    ASSERT_FALSE(ec);
    verifyQuarantineForCompiler(STRIA_BOOTSTRAP_BIN_PATH, bsDir);

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto shDir = tmpDir / "sh";
    std::filesystem::create_directories(shDir, ec);
    ASSERT_FALSE(ec);
    verifyQuarantineForCompiler(selfHost->native.string(), shDir);
#endif
}

#if defined(__linux__) && defined(__x86_64__)

TEST(StdBacktraceTest, SelfSymbolizingNativeElf64WithDwarf5AndNonDebugFallback)
{
    using namespace StdBacktraceDetail;

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_bt_native_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto srcPath = tmpDir / "bt_probe.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kBacktraceProbeSource));

    const ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    const ScopedSetEnv xdgEnv("XDG_CACHE_HOME", (tmpDir / "cache").string());
    const ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");
    const ScopedSetEnv noCacheEnv("STRIA_NO_CACHE", "1");

    // 1. Self-hosted build-native -g under empty PATH (zero libc, zero external tools).
    const auto shDbgBin = tmpDir / "bt_probe_sh_dbg";
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes = runCommand({
            selfHost->native.string(),
            "build-native",
            "-g",
            srcPath.string(),
            "-o",
            shDbgBin.string(),
        });
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }
    const ProcResult shDbgRun = runCommand({shDbgBin.string()});
    ASSERT_EQ(shDbgRun.exitCode, 0) << shDbgRun.stderrText;
    EXPECT_TRUE(shDbgRun.stderrText.empty()) << shDbgRun.stderrText;
    verifySymbolizedProbeOutput(shDbgRun.stdoutText, "bt_probe.stria");

    // 2. Self-hosted build --backend=native -g under empty PATH.
    const auto shBuildDbgBin = tmpDir / "bt_probe_sh_build_dbg";
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes = runCommand({
            selfHost->native.string(),
            "build",
            "--backend=native",
            "-g",
            srcPath.string(),
            "-o",
            shBuildDbgBin.string(),
        });
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }
    const ProcResult shBuildDbgRun = runCommand({shBuildDbgBin.string()});
    ASSERT_EQ(shBuildDbgRun.exitCode, 0) << shBuildDbgRun.stderrText;
    EXPECT_TRUE(shBuildDbgRun.stderrText.empty()) << shBuildDbgRun.stderrText;
    verifySymbolizedProbeOutput(shBuildDbgRun.stdoutText, "bt_probe.stria");

    // 3. Self-hosted build-native without -g: runs cleanly and emits raw hex <unknown> frames.
    const auto shNoDbgBin = tmpDir / "bt_probe_sh_nodbg";
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes = runCommand({
            selfHost->native.string(),
            "build-native",
            srcPath.string(),
            "-o",
            shNoDbgBin.string(),
        });
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }
    const ProcResult shNoDbgRun = runCommand({shNoDbgBin.string()});
    ASSERT_EQ(shNoDbgRun.exitCode, 0) << shNoDbgRun.stderrText;
    EXPECT_TRUE(shNoDbgRun.stderrText.empty()) << shNoDbgRun.stderrText;
    EXPECT_NE(shNoDbgRun.stdoutText.find("#0 0x"), std::string::npos) << shNoDbgRun.stdoutText;
    EXPECT_NE(shNoDbgRun.stdoutText.find(" in <unknown>"), std::string::npos) << shNoDbgRun.stdoutText;

    // 4. Bootstrap build-native -g: verify Sys.capture_backtrace captures live non-zero RBP frames under empty PATH.
    const auto bsDir = tmpDir / "bs_native_bt";
    std::error_code ec;
    std::filesystem::create_directories(bsDir / "src", ec);
    ASSERT_FALSE(ec);
    ASSERT_TRUE(StriaTest::writeTextFile(
        bsDir / "stria.toml", "[package]\nname = \"bs_bt\"\nentry = \"src/main.stria\"\nffi_modules = [\"app\"]\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(bsDir / "src/main.stria", R"STRIA(module app

fn inner() -> usize {
    var ips: [u64; 8] = [0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64]
    var s = Slice.as_mut(inout ips)
    let n = Sys.capture_backtrace(inout s)
    if (n >= 2usize) and (ips[0usize] >= 0x400000u64) and (ips[1usize] >= 0x400000u64) {
        return n
    }
    0usize
}

fn outer() -> usize {
    inner()
}

fn main() -> i32 {
    let n = outer()
    if n >= 2usize {
        return 0
    }
    1
}
)STRIA"));
    const auto bsDbgBin = tmpDir / "bs_bt_dbg";
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bsBuild = runCommand({
            STRIA_BOOTSTRAP_BIN_PATH,
            "build-native",
            "-g",
            bsDir.string(),
            "-o",
            bsDbgBin.string(),
        });
        ASSERT_EQ(bsBuild.exitCode, 0) << bsBuild.stderrText;
        EXPECT_TRUE(bsBuild.stderrText.empty()) << bsBuild.stderrText;
    }
    const ProcResult bsRun = runCommand({bsDbgBin.string()});
    EXPECT_EQ(bsRun.exitCode, 0) << bsRun.stderrText;

    // 5. Verify native wasm32 and aarch64-linux-elf codegen handle Sys.capture_backtrace cleanly on both compilers.
    const auto wasmOutBs = tmpDir / "bs_bt.wasm";
    const auto wasmOutSh = tmpDir / "sh_bt.wasm";
    const auto a64OutBs = tmpDir / "bs_bt_a64";
    const auto a64OutSh = tmpDir / "sh_bt_a64";
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const std::pair<std::vector<std::string>, std::filesystem::path> crossBuilds[] = {
            {{STRIA_BOOTSTRAP_BIN_PATH, "build-native", "--target", "wasm32", bsDir.string(), "-o", wasmOutBs.string()},
             wasmOutBs},
            {{selfHost->native.string(), "build-native", "--target", "wasm32", bsDir.string(), "-o",
              wasmOutSh.string()},
             wasmOutSh},
            {{STRIA_BOOTSTRAP_BIN_PATH, "build-native", "--target", "aarch64-linux-elf", bsDir.string(), "-o",
              a64OutBs.string()},
             a64OutBs},
            {{selfHost->native.string(), "build-native", "--target", "aarch64-linux-elf", bsDir.string(), "-o",
              a64OutSh.string()},
             a64OutSh},
        };
        for (const auto& [cmd, outPath] : crossBuilds) {
            const ProcResult res = runCommand(cmd);
            EXPECT_EQ(res.exitCode, 0) << outPath << ":\n" << res.stderrText;
            EXPECT_TRUE(res.stderrText.empty()) << outPath << ":\n" << res.stderrText;
            std::error_code szEc;
            EXPECT_GT(std::filesystem::file_size(outPath, szEc), 0U) << outPath;
            EXPECT_FALSE(szEc) << outPath;
        }
    }
}

#endif // defined(__linux__) && defined(__x86_64__)

TEST(StdBacktraceTest, StrictC11AndSanitizersCaptureCleanly)
{
    using namespace StdBacktraceDetail;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_bt_c11_");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto srcPath = tmpDir / "bt_probe.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kBacktraceProbeSource));

    std::vector<std::pair<std::string, std::string>> striaBins = {
        {"bs", STRIA_BOOTSTRAP_BIN_PATH},
    };
#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    striaBins.emplace_back("sh", selfHost->native.string());
#else
    const ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
#endif

    for (const auto& [label, striaBin] : striaBins) {
        const auto cPath = tmpDir / ("bt_" + label + ".c");
        const ProcResult emitRes = runCommand({striaBin, "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << label << ": " << emitRes.stderrText;
        EXPECT_TRUE(emitRes.stderrText.empty()) << label << ": " << emitRes.stderrText;

        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const auto outBin = tmpDir / ("bt_" + label + "_c" + std::to_string(ci));
            std::vector<std::string> ccArgs = {
                compilers[ci], "-std=c11", "-Wall", "-Wextra",
                "-Wpedantic",  "-Werror",  "-g",    StriaSelfHost::kSanitizerAwareOptFlag,
            };
            StriaSelfHost::addActiveSanitizerFlags(ccArgs);
            ccArgs.push_back(cPath.string());
            ccArgs.emplace_back("-o");
            ccArgs.push_back(outBin.string());
            ccArgs.emplace_back("-lm");

            const ProcResult ccRes = runCommand(ccArgs);
            EXPECT_EQ(ccRes.exitCode, 0) << label << " / " << compilers[ci] << ":\n" << ccRes.stderrText;
            EXPECT_TRUE(ccRes.stderrText.empty()) << label << " / " << compilers[ci] << ":\n" << ccRes.stderrText;
            if (ccRes.exitCode != 0) {
                continue;
            }
            const ProcResult runRes = runCommand({outBin.string()});
            EXPECT_EQ(runRes.exitCode, 0) << label << " / " << compilers[ci] << ":\n" << runRes.stderrText;
            EXPECT_TRUE(runRes.stderrText.empty()) << label << " / " << compilers[ci] << ":\n" << runRes.stderrText;
#if ((defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)) && (defined(__GNUC__) || defined(__clang__)))  \
    || defined(__GLIBC__) || defined(__APPLE__) || defined(_WIN32)
            const std::string frame0 = firstLineOf(runRes.stdoutText);
            EXPECT_NE(frame0.find("#0 0x"), std::string::npos) << runRes.stdoutText;
#if defined(__linux__)
            EXPECT_NE(frame0.find("inner"), std::string::npos) << runRes.stdoutText;
            EXPECT_EQ(frame0.find("capture"), std::string::npos) << runRes.stdoutText;
#endif
#endif
        }
    }
}
