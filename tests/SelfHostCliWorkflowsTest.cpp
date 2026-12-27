// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#if defined(__linux__) && defined(__x86_64__)
#include <filesystem>
#include <string>
#include <system_error>
#endif

namespace SelfHostCliWorkflowsDetail {

#if defined(__linux__) && defined(__x86_64__)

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

        const ProcResult badTargetSym = runCommand(
            {selfHost->native.string(), "build", projDir.string(), "--target", "x86_64-linux-elf", "--symbols"});
        EXPECT_NE(badTargetSym.exitCode, 0);
        EXPECT_NE(badTargetSym.stderrText.find("cannot be combined"), std::string::npos) << badTargetSym.stderrText;

        const ProcResult badTargetLib = runCommand(
            {selfHost->native.string(), "build", projDir.string(), "--target", "x86_64-linux-elf", "--emit-lib"});
        EXPECT_NE(badTargetLib.exitCode, 0);
        EXPECT_NE(badTargetLib.stderrText.find("cannot be combined"), std::string::npos) << badTargetLib.stderrText;

        const ProcResult badNativeSym =
            runCommand({selfHost->native.string(), "build", projDir.string(), "--backend=native", "--symbols"});
        EXPECT_NE(badNativeSym.exitCode, 0);
        EXPECT_NE(badNativeSym.stderrText.find("cannot be combined"), std::string::npos) << badNativeSym.stderrText;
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

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace SelfHostCliWorkflowsDetail
