// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Lockfile.h"
#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#endif

namespace SelfHostCliWorkflowsDetail {

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

using StriaSelfHost::copyDirExcludingCache;
using StriaSelfHost::readFileBytes;
using StriaTest::ProcResult;
using StriaTest::runCommand;

class ScopedCurrentPath
{
public:
    explicit ScopedCurrentPath(const std::filesystem::path& target)
    {
        std::error_code ec;
        m_prev = std::filesystem::current_path(ec);
        if (!ec) {
            std::filesystem::current_path(target, ec);
            m_changed = !ec;
        }
    }
    ~ScopedCurrentPath()
    {
        if (m_changed) {
            std::error_code ec;
            std::filesystem::current_path(m_prev, ec);
        }
    }
    ScopedCurrentPath(const ScopedCurrentPath&) = delete;
    ScopedCurrentPath& operator=(const ScopedCurrentPath&) = delete;

    bool ok() const
    {
        return m_changed;
    }

private:
    std::filesystem::path m_prev;
    bool m_changed = false;
};

TEST(SelfHostCliWorkflowsTest, FmtParityMultiOpenerLogicChainAndLexErrorProtection)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_fmt");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string messy =
        "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\r\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\r\n"
        "\r\n"
        "\r\n"
        "module messy   \r\n"
        "\r\n"
        "// hello\rworld {{{ fake braces\r\n"
        "fn demo(a: bool, b: bool, c: bool) -> i32 {   \r\n"
        "\tlet msg = \"keep { braces } and\ttab\"\r\n"
        "\tlet ch = '{'\r\n"
        "if (a and b) or\r\n"
        "c {\r\n"
        "let _ = msg\r\n"
        "let _ = ch\r\n"
        "return inner_call(nested({\r\n"
        "1\r\n"
        "}))\r\n"
        "} else {\r\n"
        "2\r\n"
        "}\r\n"
        "}";

    const auto bootstrapFile = guard.path() / "bootstrap.stria";
    const auto nativeFile = guard.path() / "native.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(bootstrapFile, messy));
    ASSERT_TRUE(StriaTest::writeTextFile(nativeFile, messy));

    const ProcResult bootstrapFmt = runCommand({STRIA_BIN_PATH, "fmt", bootstrapFile.string()});
    ASSERT_EQ(bootstrapFmt.exitCode, 0) << bootstrapFmt.stderrText;
    std::string bootstrapExpected;
    ASSERT_TRUE(readFileBytes(bootstrapFile, bootstrapExpected));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");

        // `--check` exits non-zero without modifying the file.
        const ProcResult checkBefore = runCommand({selfHost->native.string(), "fmt", "--check", nativeFile.string()});
        EXPECT_NE(checkBefore.exitCode, 0);
        EXPECT_NE(checkBefore.stdoutText.find(nativeFile.string()), std::string::npos) << checkBefore.stdoutText;
        std::string untouched;
        ASSERT_TRUE(readFileBytes(nativeFile, untouched));
        EXPECT_EQ(untouched, messy);

        // Format in place and compare byte-for-byte with the bootstrap compiler.
        const ProcResult nativeFmt = runCommand({selfHost->native.string(), "fmt", nativeFile.string()});
        ASSERT_EQ(nativeFmt.exitCode, 0) << nativeFmt.stderrText;
        std::string nativeOut;
        ASSERT_TRUE(readFileBytes(nativeFile, nativeOut));
        EXPECT_EQ(nativeOut, bootstrapExpected);

        // `--check` exits 0 now, and a second run produces identical output.
        const ProcResult checkAfter = runCommand({selfHost->native.string(), "fmt", "--check", nativeFile.string()});
        EXPECT_EQ(checkAfter.exitCode, 0) << checkAfter.stdoutText << checkAfter.stderrText;
        const ProcResult secondFmt = runCommand({selfHost->native.string(), "fmt", nativeFile.string()});
        ASSERT_EQ(secondFmt.exitCode, 0) << secondFmt.stderrText;
        std::string nativeOut2;
        ASSERT_TRUE(readFileBytes(nativeFile, nativeOut2));
        EXPECT_EQ(nativeOut2, nativeOut);

        // Directory scan skips hidden, `build`, and `build-*` directories.
        const auto scanDir = guard.path() / "scan";
        const auto goodFile = scanDir / "src" / "good.stria";
        const auto hiddenFile = scanDir / ".hidden" / "skip.stria";
        const auto buildFile = scanDir / "build" / "skip.stria";
        const auto buildAsanFile = scanDir / "build-asan" / "skip.stria";
        const std::string unformatted = "module s\nfn f() {\nlet x = 1\n}\n";
        ASSERT_TRUE(StriaTest::writeTextFile(goodFile, unformatted));
        ASSERT_TRUE(StriaTest::writeTextFile(hiddenFile, unformatted));
        ASSERT_TRUE(StriaTest::writeTextFile(buildFile, unformatted));
        ASSERT_TRUE(StriaTest::writeTextFile(buildAsanFile, unformatted));

        const ProcResult dirFmt = runCommand({selfHost->native.string(), "fmt", scanDir.string()});
        ASSERT_EQ(dirFmt.exitCode, 0) << dirFmt.stderrText;
        std::string goodAfter;
        std::string hiddenAfter;
        std::string buildAfter;
        std::string buildAsanAfter;
        ASSERT_TRUE(readFileBytes(goodFile, goodAfter));
        ASSERT_TRUE(readFileBytes(hiddenFile, hiddenAfter));
        ASSERT_TRUE(readFileBytes(buildFile, buildAfter));
        ASSERT_TRUE(readFileBytes(buildAsanFile, buildAsanAfter));
        EXPECT_NE(goodAfter.find("    let x = 1\n"), std::string::npos) << goodAfter;
        EXPECT_EQ(hiddenAfter, unformatted);
        EXPECT_EQ(buildAfter, unformatted);
        EXPECT_EQ(buildAsanAfter, unformatted);

        // Symlink deduplication processes a target once, and a dangling symlink reports missing path.
        const auto dedupTarget = guard.path() / "dedup_target.stria";
        const auto dedupLink = guard.path() / "dedup_link.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(dedupTarget, unformatted));
        std::error_code symEc;
        std::filesystem::create_symlink(dedupTarget, dedupLink, symEc);
        ASSERT_FALSE(symEc) << symEc.message();
        const ProcResult dedupCheck =
            runCommand({selfHost->native.string(), "fmt", "--check", dedupTarget.string(), dedupLink.string()});
        EXPECT_NE(dedupCheck.exitCode, 0);
        EXPECT_EQ(dedupCheck.stdoutText, dedupTarget.string() + "\n");

        const auto danglingLink = guard.path() / "dangling.stria";
        std::filesystem::create_symlink(guard.path() / "nonexistent.stria", danglingLink, symEc);
        ASSERT_FALSE(symEc) << symEc.message();
        const ProcResult danglingRes = runCommand({selfHost->native.string(), "fmt", "--check", danglingLink.string()});
        EXPECT_NE(danglingRes.exitCode, 0);
        EXPECT_NE(danglingRes.stderrText.find("path does not exist"), std::string::npos) << danglingRes.stderrText;

        // Lex error refuses to overwrite and returns non-zero with a clear error message.
        const auto badFile = guard.path() / "bad_lex.stria";
        const std::string badSrc = "module bad\nfn f() { let s = \"unterminated\n}\n";
        ASSERT_TRUE(StriaTest::writeTextFile(badFile, badSrc));
        const ProcResult badRes = runCommand({selfHost->native.string(), "fmt", badFile.string()});
        EXPECT_NE(badRes.exitCode, 0);
        EXPECT_NE(badRes.stderrText.find("failed to format"), std::string::npos) << badRes.stderrText;
        std::string badAfter;
        ASSERT_TRUE(readFileBytes(badFile, badAfter));
        EXPECT_EQ(badAfter, badSrc);
    }
}

TEST(SelfHostCliWorkflowsTest, LintParityJsonDryRunAutofixAndSyntaxProtection)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_lint");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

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
        "    if ((a) and b) == false {\n"
        "        return 1\n"
        "    }\n"
        "    if false == ((a) and b) {\n"
        "        return 2\n"
        "    }\n"
        "    if b == false {\n"
        "        return 3\n"
        "    } else { // keep comment\n"
        "    }\n"
        "    0\n"
        "}\n";

    const auto filePath = guard.path() / "lint_case.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(filePath, dirty));

    const ProcResult bootstrapJson = runCommand({STRIA_BIN_PATH, "lint", "--json", filePath.string()});
    EXPECT_EQ(bootstrapJson.exitCode, 1);

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");

        // `--json` matches the bootstrap compiler output byte-for-byte.
        const ProcResult nativeJson = runCommand({selfHost->native.string(), "lint", "--json", filePath.string()});
        EXPECT_EQ(nativeJson.exitCode, 1);
        EXPECT_EQ(nativeJson.stdoutText, bootstrapJson.stdoutText);

        // Symlink deduplication reports each target once, and a dangling symlink reports missing path.
        const auto lintLink = guard.path() / "lint_link.stria";
        std::error_code symEc;
        std::filesystem::create_symlink(filePath, lintLink, symEc);
        ASSERT_FALSE(symEc) << symEc.message();
        const ProcResult dedupLintJson =
            runCommand({selfHost->native.string(), "lint", "--json", filePath.string(), lintLink.string()});
        EXPECT_EQ(dedupLintJson.exitCode, 1);
        EXPECT_EQ(dedupLintJson.stdoutText, bootstrapJson.stdoutText);

        const auto danglingLint = guard.path() / "dangling_lint.stria";
        std::filesystem::create_symlink(guard.path() / "missing_lint.stria", danglingLint, symEc);
        ASSERT_FALSE(symEc) << symEc.message();
        const ProcResult danglingLintRes = runCommand({selfHost->native.string(), "lint", danglingLint.string()});
        EXPECT_NE(danglingLintRes.exitCode, 0);
        EXPECT_NE(danglingLintRes.stderrText.find("path does not exist"), std::string::npos)
            << danglingLintRes.stderrText;

        // `--dry-run --fix` previews fixes without modifying the file.
        const ProcResult dryRes =
            runCommand({selfHost->native.string(), "lint", "--dry-run", "--fix", filePath.string()});
        EXPECT_EQ(dryRes.exitCode, 1);
        EXPECT_NE(dryRes.stdoutText.find("autofix available"), std::string::npos) << dryRes.stdoutText;
        std::string stillDirty;
        ASSERT_TRUE(readFileBytes(filePath, stillDirty));
        EXPECT_EQ(stillDirty, dirty);

        // Copy file for the bootstrap compiler `--fix`, then compare autofixed content byte-for-byte.
        const auto bootstrapFixFile = guard.path() / "lint_bootstrap.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(bootstrapFixFile, dirty));
        const ProcResult bootstrapFix = runCommand({STRIA_BIN_PATH, "lint", "--fix", bootstrapFixFile.string()});
        ASSERT_EQ(bootstrapFix.exitCode, 0) << bootstrapFix.stdoutText << bootstrapFix.stderrText;
        std::string bootstrapFixedText;
        ASSERT_TRUE(readFileBytes(bootstrapFixFile, bootstrapFixedText));

        const ProcResult nativeFix = runCommand({selfHost->native.string(), "lint", "--fix", filePath.string()});
        ASSERT_EQ(nativeFix.exitCode, 0) << nativeFix.stdoutText << nativeFix.stderrText;
        std::string nativeFixedText;
        ASSERT_TRUE(readFileBytes(filePath, nativeFixedText));
        EXPECT_EQ(nativeFixedText, bootstrapFixedText);

        // Verify zero lint findings after autofix.
        const ProcResult cleanLint = runCommand({selfHost->native.string(), "lint", filePath.string()});
        EXPECT_EQ(cleanLint.exitCode, 0) << cleanLint.stdoutText << cleanLint.stderrText;

        // `lint --fix` refuses a syntax-broken file without overwriting it.
        const auto brokenFile = guard.path() / "broken.stria";
        const std::string brokenSrc = "module broken\nfn f(a: i32, b: i32) -> bool {\n    a | b == true\n}\n";
        ASSERT_TRUE(StriaTest::writeTextFile(brokenFile, brokenSrc));
        const ProcResult brokenRes = runCommand({selfHost->native.string(), "lint", "--fix", brokenFile.string()});
        EXPECT_NE(brokenRes.exitCode, 0);
        EXPECT_NE(brokenRes.stdoutText.find("E_PRECEDENCE_MIX"), std::string::npos) << brokenRes.stdoutText;
        std::string brokenAfter;
        ASSERT_TRUE(readFileBytes(brokenFile, brokenAfter));
        EXPECT_EQ(brokenAfter, brokenSrc);
    }
}

TEST(SelfHostCliWorkflowsTest, NewExeLibParityAndNonEmptyRejection)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_new");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto bootstrapExeDir = guard.path() / "bootstrap" / "demo-app";
    const auto bootstrapLibDir = guard.path() / "bootstrap" / "demo-lib";
    ASSERT_EQ(runCommand({STRIA_BIN_PATH, "new", bootstrapExeDir.string()}).exitCode, 0);
    ASSERT_EQ(runCommand({STRIA_BIN_PATH, "new", "--lib", bootstrapLibDir.string()}).exitCode, 0);

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");

        const auto shExeDir = guard.path() / "sh" / "demo-app";
        const ProcResult newExe = runCommand({selfHost->native.string(), "new", shExeDir.string() + "/"});
        ASSERT_EQ(newExe.exitCode, 0) << newExe.stderrText;

        const auto shLibDir = guard.path() / "sh" / "demo-lib";
        const ProcResult newLib = runCommand({selfHost->native.string(), "new", "--lib", shLibDir.string()});
        ASSERT_EQ(newLib.exitCode, 0) << newLib.stderrText;

        // Verify exact scaffold parity with the bootstrap compiler.
        for (const char* rel : {"stria.toml", ".gitignore", "src/main.stria"}) {
            std::string a;
            std::string b;
            ASSERT_TRUE(readFileBytes(bootstrapExeDir / rel, a)) << rel;
            ASSERT_TRUE(readFileBytes(shExeDir / rel, b)) << rel;
            EXPECT_EQ(b, a) << rel;
        }
        for (const char* rel : {"stria.toml", ".gitignore", "src/lib.stria"}) {
            std::string a;
            std::string b;
            ASSERT_TRUE(readFileBytes(bootstrapLibDir / rel, a)) << rel;
            ASSERT_TRUE(readFileBytes(shLibDir / rel, b)) << rel;
            EXPECT_EQ(b, a) << rel;
        }

        // Reserved keyword directory name gets `pkg_` module prefix.
        const auto kwDir = guard.path() / "sh" / "match";
        const ProcResult newKw = runCommand({selfHost->native.string(), "new", kwDir.string()});
        ASSERT_EQ(newKw.exitCode, 0) << newKw.stderrText;
        std::string kwSrc;
        ASSERT_TRUE(readFileBytes(kwDir / "src" / "main.stria", kwSrc));
        EXPECT_NE(kwSrc.find("module pkg_match\n"), std::string::npos) << kwSrc;

        // `new` refuses a non-empty directory cleanly without touching existing files.
        const auto nonEmpty = guard.path() / "non_empty";
        ASSERT_TRUE(StriaTest::writeTextFile(nonEmpty / "keep.txt", "untouched"));
        const ProcResult refuseRes = runCommand({selfHost->native.string(), "new", nonEmpty.string()});
        EXPECT_NE(refuseRes.exitCode, 0);
        EXPECT_NE(refuseRes.stderrText.find("not empty"), std::string::npos) << refuseRes.stderrText;
        EXPECT_FALSE(std::filesystem::exists(nonEmpty / "stria.toml"));
        std::string kept;
        ASSERT_TRUE(readFileBytes(nonEmpty / "keep.txt", kept));
        EXPECT_EQ(kept, "untouched");

        // `new ""` rejects an empty target path without writing into the current working directory.
        const auto emptyCwd = guard.path() / "empty_cwd";
        std::error_code mkdirEc;
        ASSERT_TRUE(std::filesystem::create_directories(emptyCwd, mkdirEc));
        {
            const ScopedCurrentPath cdGuard(emptyCwd);
            ASSERT_TRUE(cdGuard.ok());
            const ProcResult emptyArgRes = runCommand({selfHost->native.string(), "new", ""});
            EXPECT_NE(emptyArgRes.exitCode, 0);
            EXPECT_NE(emptyArgRes.stderrText.find("expected <dir>"), std::string::npos) << emptyArgRes.stderrText;
        }
        EXPECT_TRUE(std::filesystem::is_empty(emptyCwd));

        // Newly scaffolded exe and lib build, run, and pass tests under PATH="".
        const ProcResult runExe = runCommand({selfHost->native.string(), "run", shExeDir.string()});
        ASSERT_EQ(runExe.exitCode, 0) << runExe.stderrText;
        EXPECT_EQ(runExe.stdoutText, "hello from demo-app\n");

        const ProcResult testExe = runCommand({selfHost->native.string(), "test", shExeDir.string()});
        ASSERT_EQ(testExe.exitCode, 0) << testExe.stdoutText << testExe.stderrText;
        EXPECT_NE(testExe.stdoutText.find("PASS demo_app::add works"), std::string::npos) << testExe.stdoutText;

        const ProcResult testLib = runCommand({selfHost->native.string(), "test", shLibDir.string()});
        ASSERT_EQ(testLib.exitCode, 0) << testLib.stdoutText << testLib.stderrText;
        EXPECT_NE(testLib.stdoutText.find("PASS demo_lib::add works"), std::string::npos) << testLib.stdoutText;
    }
}

TEST(SelfHostCliWorkflowsTest, BuildDefaultNativeUnderEmptyPathAndCBackend)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_build");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto projDir = guard.path() / "app";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"(# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

[package]
name = "calc_app"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "math.stria",
                                         R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module math

pub fn mul_add(a: i32, b: i32, c: i32) -> i32 {
    (a * b) + c
}
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria",
                                         R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module main

import math

fn main() -> i32 {
    io.println(math.mul_add(6, 7, 1))
    0
}
)"));

    const auto isolatedTmp = guard.path() / "tmp_build";
    std::error_code tmpEc;
    ASSERT_TRUE(std::filesystem::create_directories(isolatedTmp, tmpEc));
    const StriaTest::ScopedSetEnv pinTmp("TMPDIR", isolatedTmp.string());

    const auto nativeOut = guard.path() / "out" / "calc_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bNative =
            runCommand({selfHost->native.string(), "build", projDir.string(), "--release", "-o", nativeOut.string()});
        ASSERT_EQ(bNative.exitCode, 0) << bNative.stderrText;
        EXPECT_TRUE(bNative.stderrText.empty()) << bNative.stderrText;
        EXPECT_TRUE(std::filesystem::is_empty(isolatedTmp));

        std::string elfBytes;
        ASSERT_TRUE(readFileBytes(nativeOut, elfBytes));
        ASSERT_GE(elfBytes.size(), 4U);
        EXPECT_EQ(elfBytes.substr(0, 4),
                  std::string("\x7f"
                              "ELF",
                              4));

        const ProcResult execNative = runCommand({nativeOut.string()});
        ASSERT_EQ(execNative.exitCode, 0) << execNative.stderrText;
        EXPECT_EQ(execNative.stdoutText, "43\n");

        // Cross-compile to x86_64-freebsd-elf with empty PATH and verify FreeBSD ELF64 OS/ABI header.
        const auto freebsdOut = guard.path() / "out" / "calc_freebsd";
        const ProcResult bFreeBsd = runCommand({selfHost->native.string(), "build", projDir.string(), "--target",
                                                "x86_64-freebsd-elf", "-o", freebsdOut.string()});
        ASSERT_EQ(bFreeBsd.exitCode, 0) << bFreeBsd.stderrText;
        EXPECT_TRUE(bFreeBsd.stderrText.empty()) << bFreeBsd.stderrText;
        std::string fbsdBytes;
        ASSERT_TRUE(readFileBytes(freebsdOut, fbsdBytes));
        ASSERT_GE(fbsdBytes.size(), 64U);
        EXPECT_EQ(fbsdBytes.substr(0, 4),
                  std::string("\x7f"
                              "ELF",
                              4));
        EXPECT_EQ(static_cast<uint8_t>(fbsdBytes[7]), 9U);

        // Reject incompatible combinations of native-only and C-only flags.
        const ProcResult badTargetCc = runCommand(
            {selfHost->native.string(), "build", projDir.string(), "--target", "x86_64-linux-elf", "--cc", "cc"});
        EXPECT_NE(badTargetCc.exitCode, 0);
        EXPECT_NE(badTargetCc.stderrText.find("cannot be combined"), std::string::npos) << badTargetCc.stderrText;

        const ProcResult badTargetKeepC = runCommand(
            {selfHost->native.string(), "build", projDir.string(), "--target", "x86_64-linux-elf", "--keep-c"});
        EXPECT_NE(badTargetKeepC.exitCode, 0);
        EXPECT_NE(badTargetKeepC.stderrText.find("cannot be combined"), std::string::npos) << badTargetKeepC.stderrText;

        const ProcResult badTargetLib = runCommand(
            {selfHost->native.string(), "build", projDir.string(), "--target", "x86_64-linux-elf", "--emit-lib"});
        EXPECT_NE(badTargetLib.exitCode, 0);
        EXPECT_NE(badTargetLib.stderrText.find("cannot be combined"), std::string::npos) << badTargetLib.stderrText;

        const ProcResult badNativeKeepC =
            runCommand({selfHost->native.string(), "build", projDir.string(), "--backend=native", "--keep-c"});
        EXPECT_NE(badNativeKeepC.exitCode, 0);
        EXPECT_NE(badNativeKeepC.stderrText.find("cannot be combined"), std::string::npos) << badNativeKeepC.stderrText;

        // Native builds accept --symbols to retain ELF .symtab with full optimization enabled.
#if defined(__FreeBSD__)
        const std::string hostElfTarget = "x86_64-freebsd-elf";
#else
        const std::string hostElfTarget = "x86_64-linux-elf";
#endif
        const auto targetSymOut = guard.path() / "out" / "calc_target_sym";
        const ProcResult okTargetSym = runCommand({selfHost->native.string(), "build", projDir.string(), "--target",
                                                   hostElfTarget, "--symbols", "-o", targetSymOut.string()});
        ASSERT_EQ(okTargetSym.exitCode, 0) << okTargetSym.stderrText;
        const ProcResult execTargetSym = runCommand({targetSymOut.string()});
        ASSERT_EQ(execTargetSym.exitCode, 0) << execTargetSym.stderrText;
        EXPECT_EQ(execTargetSym.stdoutText, "43\n");

        const auto nativeSymOut = guard.path() / "out" / "calc_native_sym";
        const ProcResult okNativeSym = runCommand({selfHost->native.string(), "build", projDir.string(),
                                                   "--backend=native", "--symbols", "-o", nativeSymOut.string()});
        ASSERT_EQ(okNativeSym.exitCode, 0) << okNativeSym.stderrText;
        const ProcResult execNativeSym = runCommand({nativeSymOut.string()});
        ASSERT_EQ(execNativeSym.exitCode, 0) << execNativeSym.stderrText;
        EXPECT_EQ(execNativeSym.stdoutText, "43\n");
    }

    // `--backend=c` compiles via the detected host C compiler when PATH is intact.
    const auto compilers = StriaTest::detectCCompilers();
    if (!compilers.empty()) {
        const auto cOut = guard.path() / "out" / "calc_c";
        const ProcResult bC = runCommand({selfHost->native.string(), "build", projDir.string(), "--backend=c", "--cc",
                                          compilers[0], "-o", cOut.string()});
        ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
        EXPECT_TRUE(std::filesystem::is_empty(isolatedTmp));
        const ProcResult execC = runCommand({cOut.string()});
        ASSERT_EQ(execC.exitCode, 0) << execC.stderrText;
        EXPECT_EQ(execC.stdoutText, "43\n");

        // `--emit-lib` produces a static library archive when `ar` is available.
        if (StriaTest::hasExecutableInPath("ar")) {
            const auto libDir = guard.path() / "lib_proj";
            ASSERT_TRUE(StriaTest::writeTextFile(libDir / "stria.toml",
                                                 R"(# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

[package]
name = "tiny_lib"
version = "0.1.0"
edition = "2026"
entry = "src/lib.stria"
)"));
            ASSERT_TRUE(StriaTest::writeTextFile(libDir / "src" / "lib.stria",
                                                 R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module tiny_lib

pub fn square(x: i32) -> i32 {
    x * x
}
)"));
            const auto archiveOut = guard.path() / "out" / "libtiny.a";
            const ProcResult bLib = runCommand({selfHost->native.string(), "build", libDir.string(), "--emit-lib",
                                                "--cc", compilers[0], "-o", archiveOut.string()});
            ASSERT_EQ(bLib.exitCode, 0) << bLib.stderrText;
            EXPECT_TRUE(std::filesystem::is_empty(isolatedTmp));
            std::string arBytes;
            ASSERT_TRUE(readFileBytes(archiveOut, arBytes));
            ASSERT_GE(arBytes.size(), 8U);
            EXPECT_EQ(arBytes.substr(0, 8), "!<arch>\n");
        }
    }
}

TEST(SelfHostCliWorkflowsTest, RunForwardsCliArgsAndReturnsExitCodeUnderEmptyPath)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_run");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto progFile = guard.path() / "echo_args.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(progFile, R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module echo_args

fn main(args: view [Str]) -> i32 needs Alloc {
    let n = Slice.len(args)
    if n < 3usize {
        return 1
    }
    let line = String.fmt("{}:{}", args[1usize], args[2usize])
    io.println(String.as_str(line))
    42
}
)"));

    const auto isolatedTmp = guard.path() / "tmp_run";
    std::error_code tmpEc;
    ASSERT_TRUE(std::filesystem::create_directories(isolatedTmp, tmpEc));
    const StriaTest::ScopedSetEnv pinTmp("TMPDIR", isolatedTmp.string());

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult res = runCommand({selfHost->native.string(), "run", progFile.string(), "--", "alpha", "beta"});
        EXPECT_EQ(res.exitCode, 42) << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_EQ(res.stdoutText, "alpha:beta\n");
        EXPECT_TRUE(std::filesystem::is_empty(isolatedTmp));
    }

    const auto compilers = StriaTest::detectCCompilers();
    if (!compilers.empty()) {
        const ProcResult resC = runCommand({selfHost->native.string(), "run", progFile.string(), "--backend=c", "--cc",
                                            compilers[0], "--", "gamma", "delta"});
        EXPECT_EQ(resC.exitCode, 42) << resC.stderrText;
        EXPECT_EQ(resC.stdoutText, "gamma:delta\n");
        EXPECT_TRUE(std::filesystem::is_empty(isolatedTmp));
    }
}

TEST(SelfHostCliWorkflowsTest, TestListFilterJsonPassAndFailUnderEmptyPath)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_test");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto projDir = guard.path() / "suite";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"(# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

[package]
name = "suite_demo"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"

[test]
no_tests = "error"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "math.stria",
                                         R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module math

fn __stria_harness_test_0() -> i32 {
    0
}

fn secret_double(x: i32) -> i32 {
    x * 2 + __stria_harness_test_0()
}

pub fn inc(x: i32) -> i32 {
    x + 1
}

test "add ok" {
    assert(secret_double(21) == 42)
}

test "intentional fail" {
    assert(inc(1) == 999)
}
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria",
                                         R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module main

import math

fn main() -> i32 {
    math.inc(0) - 1
}

test "main ok" {
    assert(math.inc(4) == 5)
}
)"));

    const auto isolatedTmp = guard.path() / "tmp_test";
    std::error_code tmpEc;
    ASSERT_TRUE(std::filesystem::create_directories(isolatedTmp, tmpEc));
    const StriaTest::ScopedSetEnv pinTmp("TMPDIR", isolatedTmp.string());
    const StriaTest::ScopedSetEnv emptyPath("PATH", "");

    // `--list`
    const ProcResult listRes = runCommand({selfHost->native.string(), "test", "--list", projDir.string()});
    ASSERT_EQ(listRes.exitCode, 0) << listRes.stderrText;
    EXPECT_NE(listRes.stdoutText.find("math::add ok\n"), std::string::npos) << listRes.stdoutText;
    EXPECT_NE(listRes.stdoutText.find("math::intentional fail\n"), std::string::npos) << listRes.stdoutText;
    EXPECT_NE(listRes.stdoutText.find("main::main ok\n"), std::string::npos) << listRes.stdoutText;

    // `--list --json --filter math::`
    const ProcResult listFilterJson =
        runCommand({selfHost->native.string(), "test", "--list", "--json", "--filter", "math::", projDir.string()});
    ASSERT_EQ(listFilterJson.exitCode, 0) << listFilterJson.stderrText;
    EXPECT_NE(listFilterJson.stdoutText.find("\"ok\":true"), std::string::npos) << listFilterJson.stdoutText;
    EXPECT_NE(listFilterJson.stdoutText.find("\"math::add ok\""), std::string::npos) << listFilterJson.stdoutText;
    EXPECT_NE(listFilterJson.stdoutText.find("\"math::intentional fail\""), std::string::npos)
        << listFilterJson.stdoutText;
    EXPECT_EQ(listFilterJson.stdoutText.find("main::main ok"), std::string::npos) << listFilterJson.stdoutText;

    // `[test] no_tests = "error"` in stria.toml fails when a filter matches zero tests.
    const ProcResult noMatchRes =
        runCommand({selfHost->native.string(), "test", "--filter", "does_not_exist", projDir.string()});
    EXPECT_NE(noMatchRes.exitCode, 0);
    EXPECT_NE(noMatchRes.stderrText.find("E_TEST_NONE"), std::string::npos) << noMatchRes.stderrText;

    const ProcResult noMatchJson =
        runCommand({selfHost->native.string(), "test", "--json", "--filter", "does_not_exist", projDir.string()});
    EXPECT_NE(noMatchJson.exitCode, 0);
    EXPECT_NE(noMatchJson.stdoutText.find("\"ok\":false"), std::string::npos) << noMatchJson.stdoutText;
    EXPECT_NE(noMatchJson.stdoutText.find("E_TEST_NONE"), std::string::npos) << noMatchJson.stdoutText;

    // Reject `--backend=native` combined with `--cc`, honoring `--json` error output.
    const ProcResult badNativeCc =
        runCommand({selfHost->native.string(), "test", "--json", "--backend=native", "--cc", "cc", projDir.string()});
    EXPECT_NE(badNativeCc.exitCode, 0);
    EXPECT_NE(badNativeCc.stdoutText.find("\"ok\":false"), std::string::npos) << badNativeCc.stdoutText;
    EXPECT_NE(badNativeCc.stdoutText.find("cannot be combined"), std::string::npos) << badNativeCc.stdoutText;

    // Filtered passing run
    const ProcResult passRun = runCommand({selfHost->native.string(), "test", "--filter", "ok", projDir.string()});
    ASSERT_EQ(passRun.exitCode, 0) << passRun.stdoutText << passRun.stderrText;
    EXPECT_NE(passRun.stdoutText.find("PASS math::add ok\n"), std::string::npos) << passRun.stdoutText;
    EXPECT_NE(passRun.stdoutText.find("PASS main::main ok\n"), std::string::npos) << passRun.stdoutText;
    EXPECT_NE(passRun.stdoutText.find("2 passed, 0 failed"), std::string::npos) << passRun.stdoutText;
    EXPECT_TRUE(std::filesystem::is_empty(isolatedTmp));

    // Full run executes every test even when one traps and fails, then cleans TMPDIR.
    const ProcResult fullRun = runCommand({selfHost->native.string(), "test", projDir.string()});
    EXPECT_NE(fullRun.exitCode, 0);
    EXPECT_NE(fullRun.stdoutText.find("PASS math::add ok\n"), std::string::npos) << fullRun.stdoutText;
    EXPECT_NE(fullRun.stdoutText.find("FAIL math::intentional fail\n"), std::string::npos) << fullRun.stdoutText;
    EXPECT_NE(fullRun.stdoutText.find("PASS main::main ok\n"), std::string::npos) << fullRun.stdoutText;
    EXPECT_NE(fullRun.stdoutText.find("2 passed, 1 failed"), std::string::npos) << fullRun.stdoutText;
    EXPECT_TRUE(std::filesystem::is_empty(isolatedTmp));

    // `--json` with passing and failing cases
    const ProcResult jsonFail = runCommand({selfHost->native.string(), "test", "--json", projDir.string()});
    EXPECT_NE(jsonFail.exitCode, 0);
    EXPECT_NE(jsonFail.stdoutText.find("\"ok\":false"), std::string::npos) << jsonFail.stdoutText;
    EXPECT_NE(jsonFail.stdoutText.find("\"passed\":2"), std::string::npos) << jsonFail.stdoutText;
    EXPECT_NE(jsonFail.stdoutText.find("\"failed\":1"), std::string::npos) << jsonFail.stdoutText;
    EXPECT_NE(jsonFail.stdoutText.find("\"name\":\"math::intentional fail\",\"passed\":false"), std::string::npos)
        << jsonFail.stdoutText;
    EXPECT_TRUE(std::filesystem::is_empty(isolatedTmp));

    const ProcResult jsonPass =
        runCommand({selfHost->native.string(), "test", "--json", "--filter", "ok", projDir.string()});
    ASSERT_EQ(jsonPass.exitCode, 0) << jsonPass.stdoutText << jsonPass.stderrText;
    EXPECT_NE(jsonPass.stdoutText.find("\"ok\":true"), std::string::npos) << jsonPass.stdoutText;
    EXPECT_NE(jsonPass.stdoutText.find("\"passed\":2"), std::string::npos) << jsonPass.stdoutText;
    EXPECT_NE(jsonPass.stdoutText.find("\"failed\":0"), std::string::npos) << jsonPass.stdoutText;
    EXPECT_TRUE(std::filesystem::is_empty(isolatedTmp));
}

TEST(SelfHostCliWorkflowsTest, ThreeGenerationNativeFixedPointHoldsUnderEmptyPath)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_fp3");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto projDir = guard.path() / "compiler";
    std::string copyErr;
    ASSERT_TRUE(copyDirExcludingCache(std::filesystem::path(STRIA_SOURCE_DIR) / "compiler", projDir, copyErr))
        << copyErr;

    const auto gen3BuildPath = guard.path() / "stria_native_gen3_build";
    {
        const StriaTest::ScopedSetEnv pinStd("STRIA_STD_DIR", selfHost->stdDir.string());
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");

        const ProcResult r3Build =
            runCommand({selfHost->native.string(), "build", projDir.string(), "-o", gen3BuildPath.string()});
        ASSERT_EQ(r3Build.exitCode, 0) << r3Build.stderrText;
        EXPECT_TRUE(r3Build.stderrText.empty()) << r3Build.stderrText;
    }

    std::string gen2Bytes;
    std::string gen3BuildBytes;
    ASSERT_TRUE(readFileBytes(selfHost->native, gen2Bytes));
    ASSERT_TRUE(readFileBytes(gen3BuildPath, gen3BuildBytes));

    EXPECT_GT(gen2Bytes.size(), 100000U);
    EXPECT_EQ(gen2Bytes.size(), gen3BuildBytes.size());
    EXPECT_EQ(gen2Bytes, gen3BuildBytes);
}

namespace {

std::string makeSyntheticTar(const std::string& entryName, char typeFlag, const std::string& payload,
                             const std::string& linkName = {})
{
    std::array<char, 512> hdr{};
    std::memcpy(hdr.data(), entryName.data(), std::min(entryName.size(), size_t{99}));
    std::memcpy(hdr.data() + 100, "0000644\0", 8);
    std::memcpy(hdr.data() + 108, "0000000\0", 8);
    std::memcpy(hdr.data() + 116, "0000000\0", 8);
    char sizeBuf[12]{};
    std::snprintf(sizeBuf, sizeof(sizeBuf), "%011llo", static_cast<unsigned long long>(payload.size()));
    std::memcpy(hdr.data() + 124, sizeBuf, 11);
    std::memcpy(hdr.data() + 136, "00000000000\0", 12);
    std::memset(hdr.data() + 148, ' ', 8);
    hdr[156] = typeFlag;
    if (!linkName.empty()) {
        std::memcpy(hdr.data() + 157, linkName.data(), std::min(linkName.size(), size_t{99}));
    }
    std::memcpy(hdr.data() + 257, "ustar\0", 6);
    std::memcpy(hdr.data() + 263, "00", 2);

    unsigned int cksum = 0;
    for (char ch : hdr) {
        cksum += static_cast<unsigned char>(ch);
    }
    char cksumBuf[8]{};
    std::snprintf(cksumBuf, sizeof(cksumBuf), "%06o", cksum);
    std::memcpy(hdr.data() + 148, cksumBuf, 6);
    hdr[154] = '\0';
    hdr[155] = ' ';

    std::string out(hdr.data(), hdr.size());
    out.append(payload);
    const size_t rem = payload.size() % 512U;
    if (rem != 0U) {
        out.append(512U - rem, '\0');
    }
    out.append(1024U, '\0');
    return out;
}

bool writeBinaryFile(const std::filesystem::path& path, const std::string& bytes)
{
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return false;
    }
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return out.good();
}

std::string initGitRepoAndCommit(const std::filesystem::path& repoDir)
{
    const auto initRes = runCommand({"git", "init", "-q", repoDir.string()});
    if (initRes.exitCode != 0) {
        return {};
    }
    if (runCommand({"git", "-C", repoDir.string(), "config", "user.name", "Stria Test"}).exitCode != 0) {
        return {};
    }
    if (runCommand({"git", "-C", repoDir.string(), "config", "user.email", "test@stria.invalid"}).exitCode != 0) {
        return {};
    }
    if (runCommand({"git", "-C", repoDir.string(), "add", "."}).exitCode != 0) {
        return {};
    }
    if (runCommand({"git", "-C", repoDir.string(), "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                    "commit", "-q", "-m", "initial"})
            .exitCode
        != 0) {
        return {};
    }
    const auto revRes = runCommand({"git", "-C", repoDir.string(), "rev-parse", "HEAD"});
    if (revRes.exitCode != 0) {
        return {};
    }
    std::string sha = revRes.stdoutText;
    while (!sha.empty() && (sha.back() == '\n' || sha.back() == '\r' || sha.back() == ' ')) {
        sha.pop_back();
    }
    return sha;
}

} // namespace

TEST(SelfHostCliWorkflowsTest, LockfileParityOfflineAndDepOverride)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_lock");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto cacheDir = guard.path() / "cache";
    const StriaTest::ScopedSetEnv pinCache("STRIA_CACHE_DIR", cacheDir.string());

    const auto baseDir = guard.path() / "base";
    const auto altBaseDir = guard.path() / "alt_base";
    const auto midDir = guard.path() / "mid";
    const auto appDir = guard.path() / "app";

    ASSERT_TRUE(StriaTest::writeTextFile(baseDir / "stria.toml", R"([package]
name = "base"
version = "0.1.0"
edition = "2026"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(baseDir / "src" / "lib.stria", R"(module base

pub fn value() -> i32 {
    10
}
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(altBaseDir / "stria.toml", R"([package]
name = "base"
version = "0.2.0"
edition = "2026"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(altBaseDir / "src" / "lib.stria", R"(module base

pub fn value() -> i32 {
    99
}
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(midDir / "stria.toml", R"([package]
name = "mid"
version = "0.1.0"
edition = "2026"

[dependencies]
base = { path = "../base" }
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(midDir / "src" / "lib.stria", R"(module mid

import base

pub fn plus_two() -> i32 {
    base.value() + 2
}
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(appDir / "stria.toml", R"([package]
name = "app"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"

[dependencies]
mid = { path = "../mid" }
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(appDir / "src" / "main.stria", R"(module main

import mid

fn main() -> i32 {
    io.println(mid.plus_two())
    0
}

test "mid works" {
    assert(mid.plus_two() == 12)
}
)"));

    // 1. Byte-for-byte `stria lock` parity with bootstrap `stria-bootstrap lock`.
    const ProcResult bootLockRes = runCommand({STRIA_BIN_PATH, "lock", appDir.string()});
    ASSERT_EQ(bootLockRes.exitCode, 0) << bootLockRes.stderrText;
    std::string bootstrapLockBytes;
    ASSERT_TRUE(readFileBytes(appDir / "stria.lock", bootstrapLockBytes));

    std::error_code rmEc;
    ASSERT_TRUE(std::filesystem::remove(appDir / "stria.lock", rmEc));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult nativeLockRes = runCommand({selfHost->native.string(), "lock", appDir.string()});
        ASSERT_EQ(nativeLockRes.exitCode, 0) << nativeLockRes.stderrText;
        std::string nativeLockBytes;
        ASSERT_TRUE(readFileBytes(appDir / "stria.lock", nativeLockBytes));
        EXPECT_EQ(nativeLockBytes, bootstrapLockBytes);

        // 2. `--offline` succeeds across lock, check, emit-c, build-native, build, run, and test.
        EXPECT_EQ(runCommand({selfHost->native.string(), "lock", "--offline", appDir.string()}).exitCode, 0);
        EXPECT_EQ(runCommand({selfHost->native.string(), "pkg", "lock", "--offline", appDir.string()}).exitCode, 0);
        EXPECT_EQ(runCommand({selfHost->native.string(), "check", "--offline", appDir.string()}).exitCode, 0);

        const auto emittedC = guard.path() / "out_offline.c";
        const ProcResult emitRes =
            runCommand({selfHost->native.string(), "emit-c", "--offline", appDir.string(), "-o", emittedC.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        EXPECT_TRUE(std::filesystem::exists(emittedC));

        const auto nativeBin = guard.path() / "out_offline_native";
        const ProcResult bnRes = runCommand(
            {selfHost->native.string(), "build-native", "--offline", appDir.string(), "-o", nativeBin.string()});
        ASSERT_EQ(bnRes.exitCode, 0) << bnRes.stderrText;
        const ProcResult bnRun = runCommand({nativeBin.string()});
        EXPECT_EQ(bnRun.exitCode, 0);
        EXPECT_EQ(bnRun.stdoutText, "12\n");

        const auto builtBin = guard.path() / "out_offline_build";
        const ProcResult bRes =
            runCommand({selfHost->native.string(), "build", "--offline", appDir.string(), "-o", builtBin.string()});
        ASSERT_EQ(bRes.exitCode, 0) << bRes.stderrText;

        const ProcResult rRes = runCommand({selfHost->native.string(), "run", "--offline", appDir.string()});
        ASSERT_EQ(rRes.exitCode, 0) << rRes.stderrText;
        EXPECT_EQ(rRes.stdoutText, "12\n");

        const ProcResult tRes = runCommand({selfHost->native.string(), "test", "--offline", appDir.string()});
        ASSERT_EQ(tRes.exitCode, 0) << tRes.stdoutText << tRes.stderrText;

        // 3. `--override base=<alt_base>` redirects transitive dependency across commands (including `--offline`).
        const std::string ovArg = "base=" + altBaseDir.string();
        EXPECT_EQ(runCommand({selfHost->native.string(), "check", "--offline", "--override", ovArg, appDir.string()})
                      .exitCode,
                  0);
        const auto ovC = guard.path() / "out_ov.c";
        EXPECT_EQ(runCommand({selfHost->native.string(), "emit-c", "--offline", "--override=" + ovArg, appDir.string(),
                              "-o", ovC.string()})
                      .exitCode,
                  0);
        const auto ovBin = guard.path() / "out_ov_bin";
        ASSERT_EQ(runCommand({selfHost->native.string(), "build-native", "--offline", "--override", ovArg,
                              appDir.string(), "-o", ovBin.string()})
                      .exitCode,
                  0);
        EXPECT_EQ(runCommand({ovBin.string()}).stdoutText, "101\n");

        const auto ovBuildBin = guard.path() / "out_ov_build";
        ASSERT_EQ(runCommand({selfHost->native.string(), "build", "--offline", "--override", ovArg, appDir.string(),
                              "-o", ovBuildBin.string()})
                      .exitCode,
                  0);
        EXPECT_EQ(runCommand({ovBuildBin.string()}).stdoutText, "101\n");

        const ProcResult ovRun =
            runCommand({selfHost->native.string(), "run", "--offline", "--override", ovArg, appDir.string()});
        ASSERT_EQ(ovRun.exitCode, 0) << ovRun.stderrText;
        EXPECT_EQ(ovRun.stdoutText, "101\n");

        // Test expects 12, so overriding `base` to 99 causes test failure (proving override took effect in `test`).
        const ProcResult ovTest =
            runCommand({selfHost->native.string(), "test", "--offline", "--override", ovArg, appDir.string()});
        EXPECT_NE(ovTest.exitCode, 0);
        EXPECT_NE(ovTest.stdoutText.find("FAIL main::mid works"), std::string::npos) << ovTest.stdoutText;

        // Invalid `--override` rejected cleanly.
        EXPECT_NE(runCommand({selfHost->native.string(), "check", "--override", "no_equals", appDir.string()}).exitCode,
                  0);
        EXPECT_NE(runCommand({selfHost->native.string(), "check", "--override",
                              "base=" + (guard.path() / "nonexistent_dir").string(), appDir.string()})
                      .exitCode,
                  0);

        // 4. Tampering with a locked dependency fails `--offline` with E_LOCK_DIGEST_MISMATCH.
        ASSERT_TRUE(StriaTest::writeTextFile(baseDir / "src" / "lib.stria", R"(module base

pub fn value() -> i32 {
    777
}
)"));
        const ProcResult tamperLock = runCommand({selfHost->native.string(), "lock", "--offline", appDir.string()});
        EXPECT_NE(tamperLock.exitCode, 0);
        EXPECT_NE(tamperLock.stderrText.find("E_LOCK_DIGEST_MISMATCH"), std::string::npos) << tamperLock.stderrText;

        const ProcResult tamperCheck = runCommand({selfHost->native.string(), "check", "--offline", appDir.string()});
        EXPECT_NE(tamperCheck.exitCode, 0);
        EXPECT_NE(tamperCheck.stderrText.find("E_LOCK_DIGEST_MISMATCH"), std::string::npos) << tamperCheck.stderrText;

        // Restore original content, then test stale entry in stria.lock fails with E_LOCK_STALE_DEP.
        ASSERT_TRUE(StriaTest::writeTextFile(baseDir / "src" / "lib.stria", R"(module base

pub fn value() -> i32 {
    10
}
)"));
        const std::string staleLock = nativeLockBytes +
            "\n[[package]]\nname = \"ghost\"\nsource = \"path:../ghost\"\ndigest = "
            "\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"\n";
        ASSERT_TRUE(StriaTest::writeTextFile(appDir / "stria.lock", staleLock));
        const ProcResult staleRes = runCommand({selfHost->native.string(), "lock", "--offline", appDir.string()});
        EXPECT_NE(staleRes.exitCode, 0);
        EXPECT_NE(staleRes.stderrText.find("E_LOCK_STALE_DEP"), std::string::npos) << staleRes.stderrText;
    }
}

TEST(SelfHostCliWorkflowsTest, WorkspaceMultiMemberSharedLockCheckTestAndTree)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_ws");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto cacheDir = guard.path() / "cache";
    const StriaTest::ScopedSetEnv pinCache("STRIA_CACHE_DIR", cacheDir.string());

    const auto extUtil = guard.path() / "ext_util";
    ASSERT_TRUE(StriaTest::writeTextFile(extUtil / "stria.toml", R"([package]
name = "ext_util"
version = "0.1.0"
edition = "2026"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(extUtil / "src" / "lib.stria", R"(module ext_util

pub fn scale(x: i32) -> i32 {
    x * 3
}
)"));

    const auto wsDir = guard.path() / "ws";
    ASSERT_TRUE(StriaTest::writeTextFile(wsDir / "stria.toml", R"([workspace]
members = ["crates/corelib", "crates/app"]
)"));

    const auto coreDir = wsDir / "crates" / "corelib";
    ASSERT_TRUE(StriaTest::writeTextFile(coreDir / "stria.toml", R"([package]
name = "corelib"
version = "0.1.0"
edition = "2026"

[dependencies]
ext_util = { path = "../../../ext_util" }
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(coreDir / "src" / "lib.stria", R"(module corelib

import ext_util

pub fn compute(x: i32) -> i32 {
    ext_util.scale(x) + 1
}

test "corelib compute" {
    assert(compute(4) == 13)
}
)"));

    const auto appDir = wsDir / "crates" / "app";
    ASSERT_TRUE(StriaTest::writeTextFile(appDir / "stria.toml", R"([package]
name = "app"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"

[dependencies]
corelib = { path = "../corelib" }
ext_util = { path = "../../../ext_util" }
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(appDir / "src" / "main.stria", R"(module main

import corelib
import ext_util

fn main() -> i32 {
    io.println(corelib.compute(5) + ext_util.scale(1))
    0
}

test "app combined" {
    assert(corelib.compute(5) == 16)
}
)"));

    // 1. Bootstrap vs self-hosted workspace `stria lock` byte-for-byte parity on single root `ws/stria.lock`.
    const ProcResult bootWsLock = runCommand({STRIA_BIN_PATH, "lock", wsDir.string()});
    ASSERT_EQ(bootWsLock.exitCode, 0) << bootWsLock.stderrText;
    std::string bootWsLockBytes;
    ASSERT_TRUE(readFileBytes(wsDir / "stria.lock", bootWsLockBytes));
    std::error_code rmEc;
    ASSERT_TRUE(std::filesystem::remove(wsDir / "stria.lock", rmEc));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult shWsLock = runCommand({selfHost->native.string(), "lock", wsDir.string()});
        ASSERT_EQ(shWsLock.exitCode, 0) << shWsLock.stderrText;
        std::string shWsLockBytes;
        ASSERT_TRUE(readFileBytes(wsDir / "stria.lock", shWsLockBytes));
        EXPECT_EQ(shWsLockBytes, bootWsLockBytes);
        EXPECT_FALSE(std::filesystem::exists(appDir / "stria.lock"));
        EXPECT_FALSE(std::filesystem::exists(coreDir / "stria.lock"));

        // Locking from a member updates/verifies the shared root lockfile.
        const ProcResult memLockOff = runCommand({selfHost->native.string(), "lock", "--offline", appDir.string()});
        ASSERT_EQ(memLockOff.exitCode, 0) << memLockOff.stderrText;

        // 2. Virtual workspace `check`, `test`, and `pkg tree` + member `run --offline`.
        const ProcResult wsCheck = runCommand({selfHost->native.string(), "check", "--offline", wsDir.string()});
        ASSERT_EQ(wsCheck.exitCode, 0) << wsCheck.stderrText;

        const ProcResult wsCheckJson =
            runCommand({selfHost->native.string(), "check", "--json", "--offline", wsDir.string()});
        ASSERT_EQ(wsCheckJson.exitCode, 0) << wsCheckJson.stderrText;
        EXPECT_FALSE(wsCheckJson.stdoutText.empty());
        EXPECT_EQ(wsCheckJson.stdoutText.front(), '[') << wsCheckJson.stdoutText;
        EXPECT_NE(wsCheckJson.stdoutText.find("]\n"), std::string::npos) << wsCheckJson.stdoutText;

        const ProcResult wsTest = runCommand({selfHost->native.string(), "test", "--offline", wsDir.string()});
        ASSERT_EQ(wsTest.exitCode, 0) << wsTest.stdoutText << wsTest.stderrText;
        EXPECT_NE(wsTest.stdoutText.find("corelib compute"), std::string::npos) << wsTest.stdoutText;
        EXPECT_NE(wsTest.stdoutText.find("app combined"), std::string::npos) << wsTest.stdoutText;

        const ProcResult wsTestJson =
            runCommand({selfHost->native.string(), "test", "--json", "--offline", wsDir.string()});
        ASSERT_EQ(wsTestJson.exitCode, 0) << wsTestJson.stderrText;
        EXPECT_FALSE(wsTestJson.stdoutText.empty());
        EXPECT_EQ(wsTestJson.stdoutText.front(), '[') << wsTestJson.stdoutText;
        EXPECT_NE(wsTestJson.stdoutText.find("]\n"), std::string::npos) << wsTestJson.stdoutText;

        // Empty virtual workspace must fail cleanly with clear error in both human and JSON modes.
        const auto emptyWs = guard.path() / "empty_ws";
        ASSERT_TRUE(StriaTest::writeTextFile(emptyWs / "stria.toml", "[workspace]\nmembers = []\n"));
        const ProcResult emptyWsCheck = runCommand({selfHost->native.string(), "check", emptyWs.string()});
        EXPECT_NE(emptyWsCheck.exitCode, 0);
        EXPECT_NE(emptyWsCheck.stderrText.find("workspace has no members"), std::string::npos)
            << emptyWsCheck.stderrText;
        const ProcResult emptyWsCheckJson =
            runCommand({selfHost->native.string(), "check", "--json", emptyWs.string()});
        EXPECT_NE(emptyWsCheckJson.exitCode, 0);
        EXPECT_NE(emptyWsCheckJson.stdoutText.find("workspace has no members"), std::string::npos)
            << emptyWsCheckJson.stdoutText;

        const ProcResult memRun = runCommand({selfHost->native.string(), "run", "--offline", appDir.string()});
        ASSERT_EQ(memRun.exitCode, 0) << memRun.stderrText;
        EXPECT_EQ(memRun.stdoutText, "19\n");

        const ProcResult wsTree = runCommand({selfHost->native.string(), "pkg", "tree", wsDir.string()});
        ASSERT_EQ(wsTree.exitCode, 0) << wsTree.stderrText;
        EXPECT_NE(wsTree.stdoutText.find("[workspace]"), std::string::npos) << wsTree.stdoutText;
        EXPECT_NE(wsTree.stdoutText.find("corelib"), std::string::npos) << wsTree.stdoutText;
        EXPECT_NE(wsTree.stdoutText.find("ext_util"), std::string::npos) << wsTree.stdoutText;

        // 3. Reject path traversal in `[workspace] members`.
        const auto badWs = guard.path() / "bad_ws";
        ASSERT_TRUE(StriaTest::writeTextFile(badWs / "stria.toml", R"([workspace]
members = ["../ext_util"]
)"));
        const ProcResult badWsRes = runCommand({selfHost->native.string(), "lock", badWs.string()});
        EXPECT_NE(badWsRes.exitCode, 0);

        // 4. Reject conflicting shared dependency paths across workspace members.
        const auto altUtil = guard.path() / "alt_util";
        ASSERT_TRUE(StriaTest::writeTextFile(altUtil / "stria.toml", R"([package]
name = "alt_util"
version = "0.2.0"
edition = "2026"
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(altUtil / "src" / "lib.stria", "module alt_util\n"));

        const auto conflictWs = guard.path() / "conflict_ws";
        ASSERT_TRUE(StriaTest::writeTextFile(conflictWs / "stria.toml", R"([workspace]
members = ["a", "b"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(conflictWs / "a" / "stria.toml", R"([package]
name = "a"
version = "0.1.0"
[dependencies]
shared = { path = "../../ext_util" }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(conflictWs / "a" / "src" / "lib.stria", "module a\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(conflictWs / "b" / "stria.toml", R"([package]
name = "b"
version = "0.1.0"
[dependencies]
shared = { path = "../../alt_util" }
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(conflictWs / "b" / "src" / "lib.stria", "module b\n"));

        const ProcResult conflictRes = runCommand({selfHost->native.string(), "lock", conflictWs.string()});
        EXPECT_NE(conflictRes.exitCode, 0);
        EXPECT_NE(conflictRes.stderrText.find("E_LOCK_CONFLICT"), std::string::npos) << conflictRes.stderrText;
    }
}

TEST(SelfHostCliWorkflowsTest, RemoteArchiveGitAndRegistryFetchAndTamperRejection)
{
    if (!StriaTest::hasExecutableInPath("tar") || !StriaTest::hasExecutableInPath("git")) {
        GTEST_SKIP() << "tar and git are required for remote archive, git, and registry fetch tests";
    }
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_remote");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto fakeHome = guard.path() / "home";
    std::error_code homeEc;
    std::filesystem::create_directories(fakeHome, homeEc);
    const StriaTest::ScopedSetEnv pinHome("HOME", fakeHome.string());
    const StriaTest::ScopedSetEnv pinGitGlobal("GIT_CONFIG_GLOBAL", "/dev/null");
    const StriaTest::ScopedSetEnv pinGitNoSys("GIT_CONFIG_NOSYSTEM", "1");

    const auto cacheDir = guard.path() / "cache";
    const StriaTest::ScopedSetEnv pinCache("STRIA_CACHE_DIR", cacheDir.string());

    // 1. Build a real local `.tar.gz` package archive and compute its exact SHA-256.
    const auto archStaging = guard.path() / "arch_stage";
    ASSERT_TRUE(StriaTest::writeTextFile(archStaging / "archlib-1.0.0" / "stria.toml", R"([package]
name = "archlib"
version = "1.0.0"
edition = "2026"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(archStaging / "archlib-1.0.0" / "src" / "lib.stria", R"(module archlib

pub fn magic() -> i32 {
    40
}
)"));
    const auto archivePath = guard.path() / "archlib-1.0.0.tar.gz";
    const ProcResult tarRes =
        runCommand({"tar", "-czf", archivePath.string(), "-C", archStaging.string(), "archlib-1.0.0"});
    ASSERT_EQ(tarRes.exitCode, 0) << tarRes.stderrText;
    std::string archiveBytes;
    ASSERT_TRUE(readFileBytes(archivePath, archiveBytes));
    const std::string archiveSha = Stria::sha256Hex(archiveBytes);
    const std::string archiveUrl = "file://" + archivePath.string();

    const auto appUrlDir = guard.path() / "app_url";
    ASSERT_TRUE(StriaTest::writeTextFile(
        appUrlDir / "stria.toml",
        "[package]\nname = \"app_url\"\nversion = \"0.1.0\"\nedition = \"2026\"\nentry = \"src/main.stria\"\n\n"
        "[dependencies]\narchlib = { url = \""
            + archiveUrl + "\", sha256 = \"" + archiveSha + "\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appUrlDir / "src" / "main.stria", R"(module main

import archlib

fn main() -> i32 {
    io.println(archlib.magic() + 2)
    0
}
)"));

    // `--offline` before cache population must fail cleanly.
    EXPECT_NE(runCommand({selfHost->native.string(), "check", "--offline", appUrlDir.string()}).exitCode, 0);

    // Fetch, verify SHA-256, extract to `STRIA_CACHE_DIR/pkg/<sha256>/`, and lock.
    const ProcResult urlLockRes = runCommand({selfHost->native.string(), "lock", appUrlDir.string()});
    ASSERT_EQ(urlLockRes.exitCode, 0) << urlLockRes.stderrText;
    EXPECT_TRUE(std::filesystem::exists(cacheDir / "pkg" / archiveSha / "stria.toml"));

    // Subsequent `--offline` run succeeds with empty PATH (zero network / zero subprocesses).
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult urlRunOff = runCommand({selfHost->native.string(), "run", "--offline", appUrlDir.string()});
        ASSERT_EQ(urlRunOff.exitCode, 0) << urlRunOff.stderrText;
        EXPECT_EQ(urlRunOff.stdoutText, "42\n");
    }

    // 2. Tampered archive MUST fail with SHA-256 mismatch and MUST NOT populate cache.
    const auto tamperedPath = guard.path() / "tampered.tar.gz";
    std::string tamperedBytes = archiveBytes;
    tamperedBytes.back() = static_cast<char>(tamperedBytes.back() ^ 0x55);
    ASSERT_TRUE(writeBinaryFile(tamperedPath, tamperedBytes));
    const std::string fakeExpectedSha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const auto appTamperDir = guard.path() / "app_tamper";
    ASSERT_TRUE(StriaTest::writeTextFile(appTamperDir / "stria.toml",
                                         "[package]\nname = \"app_tamper\"\nversion = \"0.1.0\"\n\n"
                                         "[dependencies]\nbad = { url = \"file://"
                                             + tamperedPath.string() + "\", sha256 = \"" + fakeExpectedSha + "\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appTamperDir / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));

    const ProcResult tamperRes = runCommand({selfHost->native.string(), "lock", appTamperDir.string()});
    EXPECT_NE(tamperRes.exitCode, 0);
    EXPECT_NE(tamperRes.stderrText.find("E_PKG_SHA256_MISMATCH"), std::string::npos) << tamperRes.stderrText;
    EXPECT_FALSE(std::filesystem::exists(cacheDir / "pkg" / fakeExpectedSha));

    // 3. Tar path traversal (`..`) and symlink escape rejected cleanly even with matching SHA-256.
    const std::string travTarBytes = makeSyntheticTar("../escape.stria", '0', "module evil\n");
    const auto travTarPath = guard.path() / "traversal.tar";
    ASSERT_TRUE(writeBinaryFile(travTarPath, travTarBytes));
    const std::string travSha = Stria::sha256Hex(travTarBytes);
    const auto appTravDir = guard.path() / "app_trav";
    ASSERT_TRUE(StriaTest::writeTextFile(appTravDir / "stria.toml",
                                         "[package]\nname = \"app_trav\"\nversion = \"0.1.0\"\n\n"
                                         "[dependencies]\nevil = { url = \"file://"
                                             + travTarPath.string() + "\", sha256 = \"" + travSha + "\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appTravDir / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    const ProcResult travRes = runCommand({selfHost->native.string(), "lock", appTravDir.string()});
    EXPECT_NE(travRes.exitCode, 0);
    EXPECT_NE(travRes.stderrText.find("E_PKG_ARCHIVE_UNSAFE"), std::string::npos) << travRes.stderrText;
    EXPECT_FALSE(std::filesystem::exists(cacheDir / "pkg" / travSha));

    const std::string symTarBytes = makeSyntheticTar("pkg/link", '2', "", "/etc/passwd");
    const auto symTarPath = guard.path() / "symlink.tar";
    ASSERT_TRUE(writeBinaryFile(symTarPath, symTarBytes));
    const std::string symSha = Stria::sha256Hex(symTarBytes);
    const auto appSymDir = guard.path() / "app_sym";
    ASSERT_TRUE(StriaTest::writeTextFile(appSymDir / "stria.toml",
                                         "[package]\nname = \"app_sym\"\nversion = \"0.1.0\"\n\n"
                                         "[dependencies]\nevil = { url = \"file://"
                                             + symTarPath.string() + "\", sha256 = \"" + symSha + "\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appSymDir / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    const ProcResult symRes = runCommand({selfHost->native.string(), "lock", appSymDir.string()});
    EXPECT_NE(symRes.exitCode, 0);
    EXPECT_NE(symRes.stderrText.find("E_PKG_ARCHIVE_UNSAFE"), std::string::npos) << symRes.stderrText;
    EXPECT_FALSE(std::filesystem::exists(cacheDir / "pkg" / symSha));

    // Malformed PAX header (short record length & overflowing size) fails cleanly without crash.
    for (const std::string& badPax : {std::string("1 x\n"), std::string("30 size=999999999999999999999\n")}) {
        const std::string paxTarBytes = makeSyntheticTar("PaxHeaders/bad", 'x', badPax);
        const auto paxTarPath = guard.path() / ("pax_bad_" + std::to_string(badPax.size()) + ".tar");
        ASSERT_TRUE(writeBinaryFile(paxTarPath, paxTarBytes));
        const std::string paxSha = Stria::sha256Hex(paxTarBytes);
        const auto appPaxDir = guard.path() / ("app_pax_" + std::to_string(badPax.size()));
        ASSERT_TRUE(StriaTest::writeTextFile(appPaxDir / "stria.toml",
                                             "[package]\nname = \"app_pax\"\nversion = \"0.1.0\"\n\n"
                                             "[dependencies]\nevil = { url = \"file://"
                                                 + paxTarPath.string() + "\", sha256 = \"" + paxSha + "\" }\n"));
        ASSERT_TRUE(
            StriaTest::writeTextFile(appPaxDir / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
        const ProcResult paxRes = runCommand({selfHost->native.string(), "lock", appPaxDir.string()});
        EXPECT_NE(paxRes.exitCode, 0);
        EXPECT_NE(paxRes.stderrText.find("E_PKG_ARCHIVE"), std::string::npos) << paxRes.stderrText;
        EXPECT_FALSE(std::filesystem::exists(cacheDir / "pkg" / paxSha));
    }

    // 4. Local git repo with pinned 40-hex `rev` fetch + `--offline` + unpinned/injection rejection.
    const auto gitRepoDir = guard.path() / "gitlib_repo";
    ASSERT_TRUE(StriaTest::writeTextFile(gitRepoDir / "stria.toml", R"([package]
name = "gitlib"
version = "0.2.0"
edition = "2026"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(gitRepoDir / "src" / "lib.stria", R"(module gitlib

pub fn offset() -> i32 {
    7
}
)"));
    const std::string gitRev = initGitRepoAndCommit(gitRepoDir);
    ASSERT_EQ(gitRev.size(), 40U);
    const std::string gitUrl = "file://" + gitRepoDir.string();

    const auto appGitDir = guard.path() / "app_git";
    ASSERT_TRUE(StriaTest::writeTextFile(
        appGitDir / "stria.toml",
        "[package]\nname = \"app_git\"\nversion = \"0.1.0\"\nedition = \"2026\"\nentry = \"src/main.stria\"\n\n"
        "[dependencies]\ngitlib = { git = \""
            + gitUrl + "\", rev = \"" + gitRev + "\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appGitDir / "src" / "main.stria", R"(module main

import gitlib

fn main() -> i32 {
    io.println(gitlib.offset() + 3)
    0
}
)"));

    const ProcResult gitLockRes = runCommand({selfHost->native.string(), "lock", appGitDir.string()});
    ASSERT_EQ(gitLockRes.exitCode, 0) << gitLockRes.stderrText;
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult gitRunOff = runCommand({selfHost->native.string(), "run", "--offline", appGitDir.string()});
        ASSERT_EQ(gitRunOff.exitCode, 0) << gitRunOff.stderrText;
        EXPECT_EQ(gitRunOff.stdoutText, "10\n");
    }

    // Unpinned git dep and option-injected `--` URL rejected.
    const auto badGitUnpinned = guard.path() / "bad_git_unpinned";
    ASSERT_TRUE(
        StriaTest::writeTextFile(badGitUnpinned / "stria.toml",
                                 "[package]\nname = \"bad\"\n[dependencies]\ng = { git = \"" + gitUrl + "\" }\n"));
    EXPECT_NE(runCommand({selfHost->native.string(), "lock", badGitUnpinned.string()}).exitCode, 0);

    const auto badGitFlag = guard.path() / "bad_git_flag";
    ASSERT_TRUE(StriaTest::writeTextFile(badGitFlag / "stria.toml",
                                         "[package]\nname = \"bad\"\n[dependencies]\ng = { git = "
                                         "\"--upload-pack=sh\", rev = \""
                                             + gitRev + "\" }\n"));
    EXPECT_NE(runCommand({selfHost->native.string(), "lock", badGitFlag.string()}).exitCode, 0);

    // 5. Local git-index `[registries]` SemVer resolution locking exact digests.
    const auto regIndexDir = guard.path() / "reg_index";
    ASSERT_TRUE(StriaTest::writeTextFile(regIndexDir / "index" / "archlib.toml",
                                         "[versions.\"1.0.0\"]\nurl = \"" + archiveUrl + "\"\nsha256 = \"" + archiveSha
                                             + "\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(regIndexDir / "index" / "gitlib.toml",
                                         "[versions.\"0.2.0\"]\ngit = \"" + gitUrl + "\"\nrev = \"" + gitRev + "\"\n"));
    const std::string regRev = initGitRepoAndCommit(regIndexDir);
    ASSERT_EQ(regRev.size(), 40U);

    const auto appRegDir = guard.path() / "app_reg";
    ASSERT_TRUE(StriaTest::writeTextFile(
        appRegDir / "stria.toml",
        "[package]\nname = \"app_reg\"\nversion = \"0.1.0\"\nedition = \"2026\"\nentry = \"src/main.stria\"\n\n"
        "[registries]\nlocal = { index = \"file://"
            + regIndexDir.string()
            + "\" }\n\n"
              "[dependencies]\n"
              "archlib = { registry = \"local\", version = \"1.0.0\" }\n"
              "gitlib = { registry = \"local\", version = \"0.2.0\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appRegDir / "src" / "main.stria", R"(module main

import archlib
import gitlib

fn main() -> i32 {
    io.println(archlib.magic() + gitlib.offset())
    0
}
)"));

    const ProcResult regLockRes = runCommand({selfHost->native.string(), "lock", appRegDir.string()});
    ASSERT_EQ(regLockRes.exitCode, 0) << regLockRes.stderrText;
    std::string regLockText;
    ASSERT_TRUE(readFileBytes(appRegDir / "stria.lock", regLockText));
    EXPECT_NE(regLockText.find("registry+local:archlib@1.0.0+url+"), std::string::npos) << regLockText;
    EXPECT_NE(regLockText.find("registry+local:gitlib@0.2.0+git+"), std::string::npos) << regLockText;

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult regRunOff = runCommand({selfHost->native.string(), "run", "--offline", appRegDir.string()});
        ASSERT_EQ(regRunOff.exitCode, 0) << regRunOff.stderrText;
        EXPECT_EQ(regRunOff.stdoutText, "47\n");
    }

    // 6. Registry index symlink escape is rejected fail-closed with E_PKG_REGISTRY_UNSAFE.
    const auto symRegDir = guard.path() / "sym_reg";
    const auto outsideToml = guard.path() / "outside_secret.toml";
    ASSERT_TRUE(StriaTest::writeTextFile(
        outsideToml, "[versions.\"1.0.0\"]\nurl = \"" + archiveUrl + "\"\nsha256 = \"" + archiveSha + "\"\n"));
    std::error_code symRegEc;
    std::filesystem::create_directories(symRegDir / "index", symRegEc);
    ASSERT_FALSE(symRegEc);
    std::filesystem::create_symlink(outsideToml, symRegDir / "index" / "escaped.toml", symRegEc);
    ASSERT_FALSE(symRegEc);

    const auto appSymReg = guard.path() / "app_sym_reg";
    ASSERT_TRUE(
        StriaTest::writeTextFile(appSymReg / "stria.toml",
                                 "[package]\nname = \"app_sym_reg\"\nversion = \"0.1.0\"\n\n"
                                 "[registries]\nsym = { path = \""
                                     + symRegDir.string()
                                     + "\" }\n\n"
                                       "[dependencies]\nescaped = { registry = \"sym\", version = \"1.0.0\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appSymReg / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    const ProcResult symRegRes = runCommand({selfHost->native.string(), "lock", appSymReg.string()});
    EXPECT_NE(symRegRes.exitCode, 0);
    EXPECT_NE(symRegRes.stderrText.find("E_PKG_REGISTRY_UNSAFE"), std::string::npos) << symRegRes.stderrText;

    // 7. Vendor directory symlink escape is rejected fail-closed in `--offline` mode.
    const auto appVendorSym = guard.path() / "app_vendor_sym";
    const auto outsideDep = guard.path() / "outside_dep";
    ASSERT_TRUE(
        StriaTest::writeTextFile(outsideDep / "stria.toml", "[package]\nname = \"vdep\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(outsideDep / "src" / "lib.stria", "module vdep\npub fn x() -> i32 { 1 }\n"));
    std::filesystem::create_directories(appVendorSym / "vendor", symRegEc);
    ASSERT_FALSE(symRegEc);
    std::filesystem::create_symlink(outsideDep, appVendorSym / "vendor" / "vdep", symRegEc);
    ASSERT_FALSE(symRegEc);
    ASSERT_TRUE(StriaTest::writeTextFile(
        appVendorSym / "stria.toml",
        "[package]\nname = \"app_vendor_sym\"\nversion = \"0.1.0\"\n[vendor]\ndir = \"vendor\"\n"
        "[dependencies]\nvdep = { url = \"https://example.invalid/vdep.tar.gz\", sha256 = \""
            + archiveSha + "\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appVendorSym / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    const auto vdepDig = Stria::computeDependencyDigest(outsideDep);
    ASSERT_TRUE(vdepDig.has_value());
    ASSERT_TRUE(StriaTest::writeTextFile(
        appVendorSym / "stria.lock",
        "version = 1\n\n[[package]]\nname = \"vdep\"\nsource = \"url+https://example.invalid/vdep.tar.gz#sha256:"
            + archiveSha + "\"\ndigest = \"" + *vdepDig + "\"\n"));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        EXPECT_NE(runCommand({selfHost->native.string(), "check", "--offline", appVendorSym.string()}).exitCode, 0);
        EXPECT_NE(runCommand({STRIA_BIN_PATH, "check", "--offline", appVendorSym.string()}).exitCode, 0);
    }
}

TEST(SelfHostCliWorkflowsTest, PkgWorkflowAddRemoveUpdateTreeVendorAndAirgappedOffline)
{
    if (!StriaTest::hasExecutableInPath("tar") || !StriaTest::hasExecutableInPath("git")) {
        GTEST_SKIP() << "tar and git are required for package workflow tests";
    }
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_pkg");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto fakeHome = guard.path() / "home";
    std::error_code homeEc;
    std::filesystem::create_directories(fakeHome, homeEc);
    const StriaTest::ScopedSetEnv pinHome("HOME", fakeHome.string());
    const StriaTest::ScopedSetEnv pinGitGlobal("GIT_CONFIG_GLOBAL", "/dev/null");
    const StriaTest::ScopedSetEnv pinGitNoSys("GIT_CONFIG_NOSYSTEM", "1");

    const auto cacheDir = guard.path() / "cache";
    const StriaTest::ScopedSetEnv pinCache("STRIA_CACHE_DIR", cacheDir.string());

    // Set up path dep, tar.gz dep, git dep, and registry dep.
    const auto locDir = guard.path() / "locdep";
    ASSERT_TRUE(StriaTest::writeTextFile(locDir / "stria.toml", "[package]\nname = \"locdep\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(locDir / "src" / "lib.stria", "module locdep\npub fn a() -> i32 { 1 }\n"));

    const auto urlStage = guard.path() / "url_stage";
    ASSERT_TRUE(StriaTest::writeTextFile(urlStage / "urldep" / "stria.toml",
                                         "[package]\nname = \"urldep\"\nversion = \"1.0.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(urlStage / "urldep" / "src" / "lib.stria",
                                         "module urldep\npub fn b() -> i32 { 20 }\n"));
    const auto urlArchive = guard.path() / "urldep.tar.gz";
    ASSERT_EQ(runCommand({"tar", "-czf", urlArchive.string(), "-C", urlStage.string(), "urldep"}).exitCode, 0);
    std::string urlArchiveBytes;
    ASSERT_TRUE(readFileBytes(urlArchive, urlArchiveBytes));
    const std::string urlSha = Stria::sha256Hex(urlArchiveBytes);

    const auto gitDir = guard.path() / "gitdep_repo";
    ASSERT_TRUE(StriaTest::writeTextFile(gitDir / "stria.toml", "[package]\nname = \"gitdep\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(gitDir / "src" / "lib.stria", "module gitdep\npub fn c() -> i32 { 300 }\n"));
    const std::string gitSha = initGitRepoAndCommit(gitDir);
    ASSERT_EQ(gitSha.size(), 40U);

    const auto regStage = guard.path() / "reg_stage";
    ASSERT_TRUE(StriaTest::writeTextFile(regStage / "regdep" / "stria.toml",
                                         "[package]\nname = \"regdep\"\nversion = \"1.2.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(regStage / "regdep" / "src" / "lib.stria",
                                         "module regdep\npub fn d() -> i32 { 4000 }\n"));
    const auto regArchive = guard.path() / "regdep.tar.gz";
    ASSERT_EQ(runCommand({"tar", "-czf", regArchive.string(), "-C", regStage.string(), "regdep"}).exitCode, 0);
    std::string regArchiveBytes;
    ASSERT_TRUE(readFileBytes(regArchive, regArchiveBytes));
    const std::string regArchiveSha = Stria::sha256Hex(regArchiveBytes);

    const auto regIndex = guard.path() / "reg_index";
    ASSERT_TRUE(StriaTest::writeTextFile(regIndex / "index" / "regdep.toml",
                                         "[versions.\"1.2.0\"]\nurl = \"file://" + regArchive.string()
                                             + "\"\nsha256 = \"" + regArchiveSha + "\"\n"));
    ASSERT_EQ(initGitRepoAndCommit(regIndex).size(), 40U);

    const auto appDir = guard.path() / "pkgapp";
    ASSERT_TRUE(StriaTest::writeTextFile(
        appDir / "stria.toml",
        "[package]\nname = \"pkgapp\"\nversion = \"0.1.0\"\nedition = \"2026\"\nentry = \"src/main.stria\"\n\n"
        "[registries]\nlocal = { index = \"file://"
            + regIndex.string() + "\" }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(appDir / "src" / "main.stria", R"(module main

import locdep
import urldep
import gitdep
import regdep

fn main() -> i32 {
    io.println(locdep.a() + urldep.b() + gitdep.c() + regdep.d())
    0
}

test "sum matches" {
    assert(locdep.a() + urldep.b() + gitdep.c() + regdep.d() == 4321)
}
)"));

    // 1. `stria pkg add` for path, url, git, and registry (run from inside appDir).
    {
        const ScopedCurrentPath cwd(appDir);
        ASSERT_TRUE(cwd.ok());

        ASSERT_EQ(runCommand({selfHost->native.string(), "pkg", "add", "locdep", "--path", "../locdep"}).exitCode, 0);
        ASSERT_EQ(runCommand({selfHost->native.string(), "pkg", "add", "urldep", "--url",
                              "file://" + urlArchive.string(), "--sha256", urlSha})
                      .exitCode,
                  0);
        ASSERT_EQ(runCommand({selfHost->native.string(), "pkg", "add", "gitdep", "--git", "file://" + gitDir.string(),
                              "--rev", gitSha})
                      .exitCode,
                  0);
        ASSERT_EQ(
            runCommand({selfHost->native.string(), "pkg", "add", "regdep", "--registry", "local", "--version", "1.2.0"})
                .exitCode,
            0);

        // Failed `pkg add` with bad SHA-256 rolls back `stria.toml` atomically.
        std::string beforeBadAdd;
        ASSERT_TRUE(readFileBytes(appDir / "stria.toml", beforeBadAdd));
        const ProcResult badAdd =
            runCommand({selfHost->native.string(), "pkg", "add", "broken", "--url", "file://" + urlArchive.string(),
                        "--sha256", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"});
        EXPECT_NE(badAdd.exitCode, 0);
        std::string afterBadAdd;
        ASSERT_TRUE(readFileBytes(appDir / "stria.toml", afterBadAdd));
        EXPECT_EQ(afterBadAdd, beforeBadAdd);

        // 2. `stria pkg tree` and `stria pkg update`.
        const ProcResult treeRes = runCommand({selfHost->native.string(), "pkg", "tree"});
        ASSERT_EQ(treeRes.exitCode, 0) << treeRes.stderrText;
        EXPECT_NE(treeRes.stdoutText.find("locdep"), std::string::npos) << treeRes.stdoutText;
        EXPECT_NE(treeRes.stdoutText.find("urldep"), std::string::npos) << treeRes.stdoutText;
        EXPECT_NE(treeRes.stdoutText.find("gitdep"), std::string::npos) << treeRes.stdoutText;
        EXPECT_NE(treeRes.stdoutText.find("regdep"), std::string::npos) << treeRes.stdoutText;

        ASSERT_EQ(runCommand({selfHost->native.string(), "pkg", "update"}).exitCode, 0);
        ASSERT_EQ(runCommand({selfHost->native.string(), "pkg", "update", "urldep", "--offline"}).exitCode, 0);
        EXPECT_NE(runCommand({selfHost->native.string(), "pkg", "update", "unknown_pkg", "--offline"}).exitCode, 0);

        // 3. `stria pkg vendor` populates `vendor/` and updates `[vendor]` in `stria.toml`.
        const ProcResult vendorRes = runCommand({selfHost->native.string(), "pkg", "vendor"});
        ASSERT_EQ(vendorRes.exitCode, 0) << vendorRes.stderrText;
        EXPECT_TRUE(std::filesystem::exists(appDir / "vendor" / "locdep" / "stria.toml"));
        EXPECT_TRUE(std::filesystem::exists(appDir / "vendor" / "urldep" / "stria.toml"));
        EXPECT_TRUE(std::filesystem::exists(appDir / "vendor" / "gitdep" / "stria.toml"));
        EXPECT_TRUE(std::filesystem::exists(appDir / "vendor" / "regdep" / "stria.toml"));
        std::string tomlAfterVendor;
        ASSERT_TRUE(readFileBytes(appDir / "stria.toml", tomlAfterVendor));
        EXPECT_NE(tomlAfterVendor.find("[vendor]"), std::string::npos) << tomlAfterVendor;
    }

    // 4. Remove cache and all external sources to verify air-gapped `--offline` builds.
    std::error_code rmEc;
    std::filesystem::remove_all(cacheDir, rmEc);
    std::filesystem::remove_all(locDir, rmEc);
    std::filesystem::remove(urlArchive, rmEc);
    std::filesystem::remove_all(gitDir, rmEc);
    std::filesystem::remove(regArchive, rmEc);
    std::filesystem::remove_all(regIndex, rmEc);

    const auto emptyCache = guard.path() / "empty_airgap_cache";
    {
        const StriaTest::ScopedSetEnv airgapCache("STRIA_CACHE_DIR", emptyCache.string());
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");

        ASSERT_EQ(runCommand({selfHost->native.string(), "pkg", "lock", "--offline", appDir.string()}).exitCode, 0);
        ASSERT_EQ(runCommand({selfHost->native.string(), "check", "--offline", appDir.string()}).exitCode, 0);
        const auto airgapBin = guard.path() / "airgap_bin";
        ASSERT_EQ(
            runCommand({selfHost->native.string(), "build", "--offline", appDir.string(), "-o", airgapBin.string()})
                .exitCode,
            0);
        EXPECT_EQ(runCommand({airgapBin.string()}).stdoutText, "4321\n");

        const ProcResult airgapRun = runCommand({selfHost->native.string(), "run", "--offline", appDir.string()});
        ASSERT_EQ(airgapRun.exitCode, 0) << airgapRun.stderrText;
        EXPECT_EQ(airgapRun.stdoutText, "4321\n");

        const ProcResult airgapTest = runCommand({selfHost->native.string(), "test", "--offline", appDir.string()});
        ASSERT_EQ(airgapTest.exitCode, 0) << airgapTest.stdoutText << airgapTest.stderrText;

        const ProcResult vendoredTree = runCommand({selfHost->native.string(), "pkg", "tree", appDir.string()});
        ASSERT_EQ(vendoredTree.exitCode, 0) << vendoredTree.stderrText;
        EXPECT_NE(vendoredTree.stdoutText.find("[vendored]"), std::string::npos) << vendoredTree.stdoutText;

        // 5. `stria pkg remove` removes dependency from `stria.toml` and refreshes `stria.lock`.
        const ScopedCurrentPath cwd(appDir);
        ASSERT_TRUE(cwd.ok());
        ASSERT_EQ(runCommand({selfHost->native.string(), "pkg", "remove", "gitdep"}).exitCode, 0);
        std::string tomlAfterRm;
        std::string lockAfterRm;
        ASSERT_TRUE(readFileBytes(appDir / "stria.toml", tomlAfterRm));
        ASSERT_TRUE(readFileBytes(appDir / "stria.lock", lockAfterRm));
        EXPECT_EQ(tomlAfterRm.find("gitdep"), std::string::npos) << tomlAfterRm;
        EXPECT_EQ(lockAfterRm.find("name = \"gitdep\""), std::string::npos) << lockAfterRm;

        // 6. `stria pkg tree` detects and reports dependency cycles cleanly.
        const auto cycA = guard.path() / "cyc_a";
        const auto cycB = guard.path() / "cyc_b";
        ASSERT_TRUE(StriaTest::writeTextFile(cycA / "stria.toml",
                                             "[package]\nname = \"cyc_a\"\nversion = \"0.1.0\"\n"
                                             "[dependencies]\ncyc_b = { path = \"../cyc_b\" }\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(cycA / "src" / "lib.stria", "module cyc_a\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(cycB / "stria.toml",
                                             "[package]\nname = \"cyc_b\"\nversion = \"0.1.0\"\n"
                                             "[dependencies]\ncyc_a = { path = \"../cyc_a\" }\n"));
        ASSERT_TRUE(StriaTest::writeTextFile(cycB / "src" / "lib.stria", "module cyc_b\n"));

        const ProcResult cycTree = runCommand({selfHost->native.string(), "pkg", "tree", cycA.string()});
        ASSERT_EQ(cycTree.exitCode, 0) << cycTree.stderrText;
        EXPECT_NE(cycTree.stdoutText.find("[cycle]"), std::string::npos) << cycTree.stdoutText;
    }
}

TEST(SelfHostCliWorkflowsTest, TestFilterRegexDelimiterAndLiteralBackwardsCompatibility)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_test_regex");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto projDir = guard.path() / "regex_proj";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"([package]
name = "regex_proj"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria", R"stria(module main

fn main() -> i32 {
    0
}

test "math_add" {
    assert(1 + 2 == 3)
}

test "math_mul" {
    assert(2 * 3 == 6)
}

test "math_sub" {
    assert(5 - 2 == 3)
}

test "other.case (v1)" {
    assert(true)
}

test "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
    assert(true)
}
)stria"));

    const auto cacheDir = guard.path() / "cache";
    const StriaTest::ScopedSetEnv pinCache("STRIA_CACHE_DIR", cacheDir.string());

    auto verifyTestRegex = [&](const std::string& binPath, std::string_view label) {
        SCOPED_TRACE(std::string(label));

        // 1. Explicit `--filter-regex` selects exact anchored alternation.
        const ProcResult listRe = runCommand(
            {binPath, "test", "--list", "--json", "--filter-regex", "^main::math_(add|mul)$", projDir.string()});
        ASSERT_EQ(listRe.exitCode, 0) << listRe.stdoutText << "\n" << listRe.stderrText;
        EXPECT_NE(listRe.stdoutText.find("\"ok\":true"), std::string::npos) << listRe.stdoutText;
        EXPECT_NE(listRe.stdoutText.find("\"main::math_add\""), std::string::npos) << listRe.stdoutText;
        EXPECT_NE(listRe.stdoutText.find("\"main::math_mul\""), std::string::npos) << listRe.stdoutText;
        EXPECT_EQ(listRe.stdoutText.find("math_sub"), std::string::npos) << listRe.stdoutText;
        EXPECT_EQ(listRe.stdoutText.find("other.case"), std::string::npos) << listRe.stdoutText;

        const ProcResult runRe =
            runCommand({binPath, "test", "--filter-regex=^main::math_(add|mul)$", projDir.string()});
        ASSERT_EQ(runRe.exitCode, 0) << runRe.stdoutText << "\n" << runRe.stderrText;
        EXPECT_NE(runRe.stdoutText.find("PASS main::math_add"), std::string::npos) << runRe.stdoutText;
        EXPECT_NE(runRe.stdoutText.find("PASS main::math_mul"), std::string::npos) << runRe.stdoutText;
        EXPECT_EQ(runRe.stdoutText.find("math_sub"), std::string::npos) << runRe.stdoutText;
        EXPECT_NE(runRe.stdoutText.find("2 passed, 0 failed"), std::string::npos) << runRe.stdoutText;

        // 2. `/pattern/` syntax in `--filter` selects all matching tests.
        const ProcResult runSlash = runCommand({binPath, "test", "--filter", "/^main::math_/", projDir.string()});
        ASSERT_EQ(runSlash.exitCode, 0) << runSlash.stdoutText << "\n" << runSlash.stderrText;
        EXPECT_NE(runSlash.stdoutText.find("PASS main::math_add"), std::string::npos) << runSlash.stdoutText;
        EXPECT_NE(runSlash.stdoutText.find("PASS main::math_mul"), std::string::npos) << runSlash.stdoutText;
        EXPECT_NE(runSlash.stdoutText.find("PASS main::math_sub"), std::string::npos) << runSlash.stdoutText;
        EXPECT_EQ(runSlash.stdoutText.find("other.case"), std::string::npos) << runSlash.stdoutText;
        EXPECT_NE(runSlash.stdoutText.find("3 passed, 0 failed"), std::string::npos) << runSlash.stdoutText;

        // 3. Literal `--filter` stays 100% backwards-compatible (`.` and `(` are literal, not regex).
        const ProcResult litMatch =
            runCommand({binPath, "test", "--list", "--filter", "other.case (v1)", projDir.string()});
        ASSERT_EQ(litMatch.exitCode, 0) << litMatch.stderrText;
        EXPECT_EQ(litMatch.stdoutText, "main::other.case (v1)\n");

        const ProcResult litNoWildcard =
            runCommand({binPath, "test", "--list", "--filter", "otherXcase", projDir.string()});
        ASSERT_EQ(litNoWildcard.exitCode, 0) << litNoWildcard.stderrText;
        EXPECT_TRUE(litNoWildcard.stdoutText.empty()) << litNoWildcard.stdoutText;

        // 4. Invalid regex fails with exit 1 in both human and JSON modes.
        const ProcResult badHuman =
            runCommand({binPath, "test", "--list", "--filter-regex", "[unclosed", projDir.string()});
        EXPECT_EQ(badHuman.exitCode, 1);
        EXPECT_NE(badHuman.stderrText.find("invalid regex filter"), std::string::npos) << badHuman.stderrText;

        const ProcResult badJson =
            runCommand({binPath, "test", "--list", "--json", "--filter", "/(unclosed/", projDir.string()});
        EXPECT_EQ(badJson.exitCode, 1);
        EXPECT_NE(badJson.stdoutText.find("\"ok\":false"), std::string::npos) << badJson.stdoutText;
        EXPECT_NE(badJson.stdoutText.find("invalid regex filter"), std::string::npos) << badJson.stdoutText;

        // 5. Combining `--filter` and `--filter-regex` fails with exit 1.
        const ProcResult conflict =
            runCommand({binPath, "test", "--list", "--filter", "math", "--filter-regex", "math", projDir.string()});
        EXPECT_EQ(conflict.exitCode, 1);

        // 6. ReDoS-safe linear-time evaluation against 31-'a' test name.
        const ProcResult redos =
            runCommand({binPath, "test", "--list", "--filter-regex", "^(a+)+b$", projDir.string()});
        ASSERT_EQ(redos.exitCode, 0) << redos.stderrText;
        EXPECT_TRUE(redos.stdoutText.empty()) << redos.stdoutText;
    };

    verifyTestRegex(STRIA_BOOTSTRAP_BIN_PATH, "stria-bootstrap");
    verifyTestRegex(selfHost->native.string(), "self-hosted stria");
}

TEST(SelfHostCliWorkflowsTest, JobsFlagAndEnvParityDeterminismAndForwarding)
{
    const std::filesystem::path sourceRoot(STRIA_SOURCE_DIR);
    const std::string stdDir = (sourceRoot / "std").string();
    const StriaTest::ScopedSetEnv pinStd("STRIA_STD_DIR", stdDir);
    const StriaTest::ScopedUnsetEnv unsetJobs("STRIA_JOBS");

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_cli_jobs");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto cacheDir = guard.path() / "cache";
    const StriaTest::ScopedSetEnv pinCache("STRIA_CACHE_DIR", cacheDir.string());

    // Build a multi-module package with 36 functions (above all parallel worker thresholds),
    // a compute shader, an inline test, and CLI arg printing.
    const auto pkgDir = guard.path() / "jobs_pkg";
    ASSERT_TRUE(StriaTest::writeTextFile(
        pkgDir / "stria.toml",
        "[package]\nname = \"jobs_pkg\"\nversion = \"0.1.0\"\nedition = \"2026\"\nentry = \"src/main.stria\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "helper_a.stria", R"(module helper_a
pub fn mix_a(v: i32) -> i32 {
    (v *% 3) +% 7
}
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "helper_b.stria", R"(module helper_b
import helper_a
pub fn mix_b(v: i32) -> i32 {
    helper_a.mix_a(v) ^ 19
}
)"));

    std::string mainSrc = R"(module main
import helper_a
import helper_b

@flat @layout(std430)
struct Push {
    scale: f32,
}

@compute(wg = (4, 1, 1), fp = .exact)
fn k_job(gid: u32, p: Push, src: view [f32], dst: view mut [f32]) {
    dst[gid] = src[gid] * p.scale
}
)";
    for (int i = 0; i < 36; ++i) {
        const std::string idx = std::to_string(i);
        mainSrc += "fn f_" + idx + "(x: i32) -> i32 {\n"
                   "    var acc = helper_b.mix_b(x +% " + idx + ")\n"
                   "    for k in 0i32..4i32 { acc = acc +% k }\n"
                   "    acc +% helper_a.mix_a(" + idx + ")\n"
                   "}\n";
    }
    mainSrc += "fn total_sum() -> i32 {\n    var acc: i32 = 0\n";
    for (int i = 0; i < 36; ++i) {
        const std::string idx = std::to_string(i);
        mainSrc += "    acc = acc +% f_" + idx + "(" + idx + ")\n";
    }
    mainSrc += R"(    acc
}

fn main(args: view [Str]) -> i32 needs Alloc {
    if Slice.len(args) >= 3usize {
        let line = String.fmt("{}:{}", args[1usize], args[2usize])
        io.println(String.as_str(line))
        return 0
    }
    io.println(total_sum())
    0
}

test "total sum is nonzero" {
    assert(total_sum() != 0)
}
)";
    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "src" / "main.stria", mainSrc));

    auto verifyCli = [&](const std::string& binPath, std::string_view label, bool isSelfHost) {
        SCOPED_TRACE(std::string(label));

        // 1. Valid CLI forms and STRIA_JOBS across check, emit-spirv, build, run (with `-- -j 0`), test.
        EXPECT_EQ(runCommand({binPath, "check", "--no-cache", "-j", "1", pkgDir.string()}).exitCode, 0);
        EXPECT_EQ(runCommand({binPath, "check", "--no-cache", "-j2", pkgDir.string()}).exitCode, 0);
        EXPECT_EQ(runCommand({binPath, "check", "--no-cache", "--jobs", "4", pkgDir.string()}).exitCode, 0);
        EXPECT_EQ(runCommand({binPath, "check", "--no-cache", "--jobs=8", pkgDir.string()}).exitCode, 0);
        EXPECT_EQ(runCommand({binPath, "check", "--no-cache", "-j", "2", "-j", "4", pkgDir.string()}).exitCode, 0);

        const ProcResult envCheck = StriaTest::runCommandWithEnv({binPath, "check", "--no-cache", pkgDir.string()},
                                                                 {{"STRIA_JOBS", std::string("2")}});
        EXPECT_EQ(envCheck.exitCode, 0) << envCheck.stderrText;

        const ProcResult envEmpty = StriaTest::runCommandWithEnv({binPath, "check", "--no-cache", pkgDir.string()},
                                                                 {{"STRIA_JOBS", std::string("")}});
        EXPECT_EQ(envEmpty.exitCode, 0) << envEmpty.stderrText;

        const ProcResult cliOverridesEnv = StriaTest::runCommandWithEnv(
            {binPath, "check", "--no-cache", "-j", "2", pkgDir.string()}, {{"STRIA_JOBS", std::string("0")}});
        EXPECT_EQ(cliOverridesEnv.exitCode, 0) << cliOverridesEnv.stderrText;

        const auto spvPath = guard.path() / (std::string(label) + "_k_job.spv");
        const ProcResult spvRes =
            runCommand({binPath, "emit-spirv", "--jobs=2", pkgDir.string(), "-o", spvPath.string()});
        ASSERT_EQ(spvRes.exitCode, 0) << spvRes.stderrText;

        const auto buildBin = guard.path() / (std::string(label) + "_build_bin");
        const ProcResult buildRes =
            runCommand({binPath, "build", "--no-cache", "-j", "2", pkgDir.string(), "-o", buildBin.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;

        const ProcResult runFwd =
            runCommand({binPath, "run", "--no-cache", "--jobs=2", pkgDir.string(), "--", "-j", "0"});
        ASSERT_EQ(runFwd.exitCode, 0) << runFwd.stderrText;
        EXPECT_EQ(runFwd.stdoutText, "-j:0\n");

        const ProcResult testRes = runCommand({binPath, "test", "-j2", pkgDir.string()});
        ASSERT_EQ(testRes.exitCode, 0) << testRes.stdoutText << testRes.stderrText;

        // 2. Byte-for-byte identical emit-c across -j 1, -j 2, -j 3, -j 4, -j 8.
        std::string refC;
        for (const char* jVal : {"1", "2", "3", "4", "8"}) {
            const auto cPath = guard.path() / (std::string(label) + "_emit_j" + jVal + ".c");
            const ProcResult emitRes =
                runCommand({binPath, "emit-c", "-j", jVal, pkgDir.string(), "-o", cPath.string()});
            ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
            std::string cBytes;
            ASSERT_TRUE(readFileBytes(cPath, cBytes));
            ASSERT_GT(cBytes.size(), 1000U);
            if (refC.empty()) {
                refC = std::move(cBytes);
            } else {
                EXPECT_EQ(cBytes, refC) << "emit-c differed between -j 1 and -j " << jVal;
            }
        }

        // 3. build-native -j 1, -j 3, and -j 4 under empty PATH produce identical runtime output.
        if (isSelfHost) {
            const std::vector<StriaTest::EnvOverride> emptyPathEnv = {
                {"PATH", std::string("")},
                {"STRIA_STD_DIR", stdDir},
                {"STRIA_CACHE_DIR", cacheDir.string()},
            };
            const auto natJ1 = guard.path() / "nat_j1";
            const auto natJ3 = guard.path() / "nat_j3";
            const auto natJ4 = guard.path() / "nat_j4";
            const ProcResult b1 = StriaTest::runCommandWithEnv(
                {binPath, "build-native", "--no-cache", "-j", "1", pkgDir.string(), "-o", natJ1.string()},
                emptyPathEnv);
            const ProcResult b3 = StriaTest::runCommandWithEnv(
                {binPath, "build-native", "--no-cache", "-j3", pkgDir.string(), "-o", natJ3.string()}, emptyPathEnv);
            const ProcResult b4 = StriaTest::runCommandWithEnv(
                {binPath, "build-native", "--no-cache", "--jobs=4", pkgDir.string(), "-o", natJ4.string()},
                emptyPathEnv);
            ASSERT_EQ(b1.exitCode, 0) << b1.stderrText;
            ASSERT_EQ(b3.exitCode, 0) << b3.stderrText;
            ASSERT_EQ(b4.exitCode, 0) << b4.stderrText;
            const ProcResult r1 = runCommand({natJ1.string()});
            const ProcResult r3 = runCommand({natJ3.string()});
            const ProcResult r4 = runCommand({natJ4.string()});
            ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
            ASSERT_EQ(r3.exitCode, 0) << r3.stderrText;
            ASSERT_EQ(r4.exitCode, 0) << r4.stderrText;
            EXPECT_FALSE(r1.stdoutText.empty());
            EXPECT_EQ(r1.stdoutText, r3.stdoutText);
            EXPECT_EQ(r1.stdoutText, r4.stdoutText);
        } else {
            const auto bootTinySrc = guard.path() / "boot_nat_tiny.stria";
            ASSERT_TRUE(StriaTest::writeTextFile(bootTinySrc, "module boot_nat\nfn main() -> i32 { 0 }\n"));
            const auto natBoot = guard.path() / "nat_boot_j2";
            const ProcResult bBoot = runCommand(
                {binPath, "build-native", "--no-cache", "-j", "2", bootTinySrc.string(), "-o", natBoot.string()});
            ASSERT_EQ(bBoot.exitCode, 0) << bBoot.stderrText;
        }

        // 4. Reject invalid CLI flags and STRIA_JOBS values cleanly.
        const std::vector<std::vector<std::string>> badCalls = {
            {binPath, "check", "-j", "0", pkgDir.string()},
            {binPath, "check", "-j", "abc", pkgDir.string()},
            {binPath, "check", "-j", "4294967296", pkgDir.string()},
            {binPath, "check", "--jobs=0", pkgDir.string()},
            {binPath, "check", pkgDir.string(), "--jobs"},
            {binPath, "emit-c", "-j0", pkgDir.string()},
            {binPath, "emit-spirv", "--jobs=0", pkgDir.string()},
            {binPath, "build-native", "-j", "0", pkgDir.string(), "-o", (guard.path() / "bad_nat").string()},
            {binPath, "build", "--jobs=abc", pkgDir.string()},
            {binPath, "run", "-j", "0", pkgDir.string()},
            {binPath, "test", "--jobs=0", pkgDir.string()},
        };
        for (const auto& cmd : badCalls) {
            const ProcResult res = runCommand(cmd);
            EXPECT_NE(res.exitCode, 0);
            const std::string combined = res.stderrText + res.stdoutText;
            EXPECT_TRUE(combined.find("positive integer") != std::string::npos
                        || combined.find("missing value") != std::string::npos)
                << combined;
        }

        const ProcResult badEnv0 = StriaTest::runCommandWithEnv({binPath, "check", "--no-cache", pkgDir.string()},
                                                                {{"STRIA_JOBS", std::string("0")}});
        EXPECT_NE(badEnv0.exitCode, 0);
        EXPECT_NE(badEnv0.stderrText.find("STRIA_JOBS"), std::string::npos) << badEnv0.stderrText;

        const ProcResult badEnvBad = StriaTest::runCommandWithEnv({binPath, "build", "--no-cache", pkgDir.string()},
                                                                  {{"STRIA_JOBS", std::string("bad")}});
        EXPECT_NE(badEnvBad.exitCode, 0);
        EXPECT_NE(badEnvBad.stderrText.find("STRIA_JOBS"), std::string::npos) << badEnvBad.stderrText;

        const ProcResult badCheckJson = runCommand({binPath, "check", "--json", "-j", "0", pkgDir.string()});
        EXPECT_NE(badCheckJson.exitCode, 0);
        EXPECT_NE(badCheckJson.stdoutText.find("\"ok\":false"), std::string::npos) << badCheckJson.stdoutText;
        EXPECT_NE(badCheckJson.stdoutText.find("E_CLI_INVALID_VALUE"), std::string::npos) << badCheckJson.stdoutText;

        const ProcResult missCheckJson = runCommand({binPath, "check", "--json", pkgDir.string(), "--jobs"});
        EXPECT_NE(missCheckJson.exitCode, 0);
        EXPECT_NE(missCheckJson.stdoutText.find("\"ok\":false"), std::string::npos) << missCheckJson.stdoutText;
        EXPECT_NE(missCheckJson.stdoutText.find("E_CLI_MISSING_VALUE"), std::string::npos) << missCheckJson.stdoutText;

        // `-j --json` consumes `--json` as the value of `-j` and reports human error on stderr.
        const ProcResult checkValJson = runCommand({binPath, "check", "-j", "--json", pkgDir.string()});
        EXPECT_NE(checkValJson.exitCode, 0);
        EXPECT_TRUE(checkValJson.stdoutText.empty()) << checkValJson.stdoutText;
        EXPECT_NE(checkValJson.stderrText.find("positive integer"), std::string::npos) << checkValJson.stderrText;

        const ProcResult testValJson = runCommand({binPath, "test", "-j", "--json", pkgDir.string()});
        EXPECT_NE(testValJson.exitCode, 0);
        EXPECT_TRUE(testValJson.stdoutText.empty()) << testValJson.stdoutText;
        EXPECT_NE(testValJson.stderrText.find("positive integer"), std::string::npos) << testValJson.stderrText;

        const ProcResult badTestJson = runCommand({binPath, "test", "--json", "--jobs=0", pkgDir.string()});
        EXPECT_NE(badTestJson.exitCode, 0);
        EXPECT_NE(badTestJson.stdoutText.find("\"ok\":false"), std::string::npos) << badTestJson.stdoutText;

        const ProcResult badEnvCheckJson = StriaTest::runCommandWithEnv(
            {binPath, "check", "--json", "--no-cache", pkgDir.string()}, {{"STRIA_JOBS", std::string("0")}});
        EXPECT_NE(badEnvCheckJson.exitCode, 0);
        EXPECT_NE(badEnvCheckJson.stdoutText.find("\"ok\":false"), std::string::npos) << badEnvCheckJson.stdoutText;
        EXPECT_NE(badEnvCheckJson.stdoutText.find("STRIA_JOBS"), std::string::npos) << badEnvCheckJson.stdoutText;

        const ProcResult badEnvTestJson = StriaTest::runCommandWithEnv({binPath, "test", "--json", pkgDir.string()},
                                                                       {{"STRIA_JOBS", std::string("0")}});
        EXPECT_NE(badEnvTestJson.exitCode, 0);
        EXPECT_NE(badEnvTestJson.stdoutText.find("\"ok\":false"), std::string::npos) << badEnvTestJson.stdoutText;
        EXPECT_NE(badEnvTestJson.stdoutText.find("STRIA_JOBS"), std::string::npos) << badEnvTestJson.stdoutText;
    };

    ASSERT_NO_FATAL_FAILURE(verifyCli(STRIA_BOOTSTRAP_BIN_PATH, "bootstrap", false));
    ASSERT_NO_FATAL_FAILURE(verifyCli(selfHost->native.string(), "selfhost", true));
}

#endif // (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

} // namespace SelfHostCliWorkflowsDetail
