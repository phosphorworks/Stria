// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "BuildCache.h"
#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <sys/stat.h>

#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

namespace BuildCacheTestDetail {

using StriaSelfHost::readFileBytes;
using StriaTest::ProcResult;
using StriaTest::runCommand;

bool backdateFile(const std::filesystem::path& path)
{
    std::error_code ec;
    const auto now = std::filesystem::file_time_type::clock::now();
    std::filesystem::last_write_time(path, now - std::chrono::seconds(10), ec);
    return !ec;
}

std::filesystem::file_time_type getMtime(const std::filesystem::path& path)
{
    std::error_code ec;
    const auto t = std::filesystem::last_write_time(path, ec);
    EXPECT_FALSE(ec) << ec.message();
    return t;
}

ino_t getInode(const std::filesystem::path& path)
{
    struct stat st{};
    EXPECT_EQ(::stat(path.c_str(), &st), 0);
    return st.st_ino;
}

std::optional<std::filesystem::path> findFirstFileWithExt(const std::filesystem::path& dir, std::string_view ext)
{
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) {
        return std::nullopt;
    }
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) {
            return std::nullopt;
        }
        if (entry.is_regular_file(ec) && entry.path().extension() == ext) {
            return entry.path();
        }
    }
    return std::nullopt;
}

bool writeMultiModuleProject(const std::filesystem::path& projDir, const std::string& pkgName, int addend)
{
    return StriaTest::writeTextFile(projDir / "stria.toml",
                                    "# SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "# SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "[package]\n"
                                    "name = \""
                                        + pkgName
                                        + "\"\n"
                                          "version = \"0.1.0\"\n"
                                          "edition = \"2026\"\n"
                                          "entry = \"src/main.stria\"\n")
        && StriaTest::writeTextFile(projDir / "src" / "helper.stria",
                                    "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "module helper\n\n"
                                    "pub fn compute(x: i32) -> i32 {\n"
                                    "    x + "
                                        + std::to_string(addend)
                                        + "\n"
                                          "}\n")
        && StriaTest::writeTextFile(projDir / "src" / "main.stria",
                                    "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "module main\n\n"
                                    "import helper\n\n"
                                    "fn main() -> i32 {\n"
                                    "    io.println(helper.compute(40))\n"
                                    "    0\n"
                                    "}\n");
}

bool writePureReturnProject(const std::filesystem::path& projDir, int addend)
{
    return StriaTest::writeTextFile(projDir / "stria.toml",
                                    "# SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "# SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "[package]\n"
                                    "name = \"pure_target_demo\"\n"
                                    "version = \"0.1.0\"\n"
                                    "edition = \"2026\"\n"
                                    "entry = \"src/main.stria\"\n")
        && StriaTest::writeTextFile(projDir / "src" / "helper.stria",
                                    "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "module helper\n\n"
                                    "pub fn compute(x: i32) -> i32 {\n"
                                    "    x + "
                                        + std::to_string(addend)
                                        + "\n"
                                          "}\n")
        && StriaTest::writeTextFile(projDir / "src" / "main.stria",
                                    "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "module main\n\n"
                                    "import helper\n\n"
                                    "fn main() -> i32 {\n"
                                    "    helper.compute(40)\n"
                                    "}\n");
}

bool writeLibProject(const std::filesystem::path& projDir, int factor)
{
    return StriaTest::writeTextFile(projDir / "stria.toml",
                                    "# SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "# SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "[package]\n"
                                    "name = \"cached_lib\"\n"
                                    "version = \"0.1.0\"\n"
                                    "edition = \"2026\"\n"
                                    "entry = \"src/lib.stria\"\n")
        && StriaTest::writeTextFile(projDir / "src" / "lib.stria",
                                    "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "module cached_lib\n\n"
                                    "@export\n"
                                    "pub fn scale(x: i32) -> i32 {\n"
                                    "    x * "
                                        + std::to_string(factor)
                                        + "\n"
                                          "}\n");
}

bool writeCHeaderProject(const std::filesystem::path& projDir, int headerVal)
{
    return StriaTest::writeTextFile(projDir / "stria.toml",
                                    "# SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "# SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "[package]\n"
                                    "name = \"ffi_cache_demo\"\n"
                                    "version = \"0.1.0\"\n"
                                    "edition = \"2026\"\n"
                                    "entry = \"src/main.stria\"\n"
                                    "ffi_modules = [\"sys/tiny\"]\n\n"
                                    "[[c_headers]]\n"
                                    "module = \"sys/tiny\"\n"
                                    "header = \"tiny.h\"\n"
                                    "include_dirs = [\"inc\"]\n")
        && StriaTest::writeTextFile(projDir / "inc" / "tiny.h",
                                    "#pragma once\n"
                                    "#define TINY_NUM "
                                        + std::to_string(headerVal) + "\n")
        && StriaTest::writeTextFile(projDir / "src" / "sys" / "tiny.stria",
                                    "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "module sys/tiny\n\n"
                                    "cimport \"tiny.h\" as c\n\n"
                                    "pub fn val() -> i32 {\n"
                                    "    c.TINY_NUM\n"
                                    "}\n")
        && StriaTest::writeTextFile(projDir / "src" / "main.stria",
                                    "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                    "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
                                    "module main\n\n"
                                    "import sys/tiny as tiny\n\n"
                                    "fn main() -> i32 {\n"
                                    "    io.println(tiny.val())\n"
                                    "    0\n"
                                    "}\n");
}

TEST(BuildCacheTest, StampRoundtripValidationAndCompilerFingerprint)
{
    const auto fp = Stria::runningCompilerFingerprint();
    ASSERT_TRUE(fp.has_value());
    EXPECT_EQ(fp->size(), 64U);

    // Invalid hashes are rejected by runCachedBinPath and runCachedStampPath.
    EXPECT_TRUE(Stria::runCachedBinPath("/tmp/cache", "../escape").empty());
    EXPECT_TRUE(Stria::runCachedStampPath("/tmp/cache", "not-a-hex-digest").empty());
    EXPECT_FALSE(Stria::runCachedBinPath("/tmp/cache", *fp).empty());
    EXPECT_FALSE(Stria::runCachedStampPath("/tmp/cache", *fp).empty());

    Stria::BuildCacheStamp stamp;
    stamp.inputHash = *fp;
    stamp.outputHash = std::string(64U, 'a');
    stamp.headerHash = std::string(64U, 'b');

    const std::string encoded = Stria::formatBuildStamp(stamp);
    const auto parsed = Stria::parseBuildStamp(encoded);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->inputHash, stamp.inputHash);
    EXPECT_EQ(parsed->outputHash, stamp.outputHash);
    EXPECT_EQ(parsed->headerHash, stamp.headerHash);

    EXPECT_FALSE(Stria::parseBuildStamp("bad-schema\ninput_hash=0\noutput_hash=0\nheader_hash=\n").has_value());
    EXPECT_FALSE(
        Stria::parseBuildStamp("stria-build-cache-v1\ninput_hash=ZZZZ\noutput_hash=0000\nheader_hash=\n").has_value());
}

TEST(BuildCacheTest, BootstrapBuildNativeRunCheckInvalidationNoCacheReadOnlyAndFfiBypass)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCache("STRIA_CACHE_DIR");
    const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const auto root = StriaTest::makeUniqueTempDir("stria_bcache_boot");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto cacheDir = guard.path() / "cache";
    const auto outDir = guard.path() / "out";
    std::error_code outDirEc;
    ASSERT_TRUE(std::filesystem::create_directories(outDir, outDirEc));
    const auto projDir = guard.path() / "proj";
    ASSERT_TRUE(writeMultiModuleProject(projDir, "boot_demo", 2));

    // 1. Cold build -> warm build hits cache (mtime and inode preserved).
    const auto outBin = outDir / "boot_app";
    const ProcResult b1 = runCommand(
        {STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
    ASSERT_EQ(b1.exitCode, 0) << b1.stderrText;
    const ProcResult r1 = runCommand({outBin.string()});
    ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
    EXPECT_EQ(r1.stdoutText, "42\n");

    ASSERT_TRUE(backdateFile(outBin));
    const auto mtimeCold = getMtime(outBin);
    const ino_t inoCold = getInode(outBin);

    const ProcResult b2 = runCommand(
        {STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
    ASSERT_EQ(b2.exitCode, 0) << b2.stderrText;
    EXPECT_EQ(getMtime(outBin), mtimeCold);
    EXPECT_EQ(getInode(outBin), inoCold);

    // 2. Editing an imported module invalidates cache and produces updated output.
    ASSERT_TRUE(writeMultiModuleProject(projDir, "boot_demo", 7));
    const ProcResult b3 = runCommand(
        {STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
    ASSERT_EQ(b3.exitCode, 0) << b3.stderrText;
    EXPECT_GT(getMtime(outBin), mtimeCold);
    const ProcResult r3 = runCommand({outBin.string()});
    ASSERT_EQ(r3.exitCode, 0) << r3.stderrText;
    EXPECT_EQ(r3.stdoutText, "47\n");

    // 3. Editing stria.toml invalidates cache.
    ASSERT_TRUE(backdateFile(outBin));
    const auto mtimeBeforeToml = getMtime(outBin);
    ASSERT_TRUE(writeMultiModuleProject(projDir, "boot_demo_renamed", 7));
    const ProcResult bToml = runCommand(
        {STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
    ASSERT_EQ(bToml.exitCode, 0) << bToml.stderrText;
    EXPECT_GT(getMtime(outBin), mtimeBeforeToml);

    // 4. Changing flags (--symbols) invalidates cache.
    ASSERT_TRUE(backdateFile(outBin));
    const auto mtimeBeforeSym = getMtime(outBin);
    const ProcResult bSym = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--symbols", "--cache-dir",
                                        cacheDir.string(), "-o", outBin.string()});
    ASSERT_EQ(bSym.exitCode, 0) << bSym.stderrText;
    EXPECT_GT(getMtime(outBin), mtimeBeforeSym);

    // 5. Mutating or deleting output binary invalidates cache and rebuilds cleanly.
    ASSERT_TRUE(StriaTest::writeTextFile(outBin, "corrupted-binary"));
    const ProcResult bMut = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--symbols", "--cache-dir",
                                        cacheDir.string(), "-o", outBin.string()});
    ASSERT_EQ(bMut.exitCode, 0) << bMut.stderrText;
    const ProcResult rMut = runCommand({outBin.string()});
    ASSERT_EQ(rMut.exitCode, 0) << rMut.stderrText;
    EXPECT_EQ(rMut.stdoutText, "47\n");

    std::error_code rmEc;
    ASSERT_TRUE(std::filesystem::remove(outBin, rmEc));
    const ProcResult bDel = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--symbols", "--cache-dir",
                                        cacheDir.string(), "-o", outBin.string()});
    ASSERT_EQ(bDel.exitCode, 0) << bDel.stderrText;
    const ProcResult rDel = runCommand({outBin.string()});
    ASSERT_EQ(rDel.exitCode, 0) << rDel.stderrText;
    EXPECT_EQ(rDel.stdoutText, "47\n");

    // 6. --no-cache and STRIA_NO_CACHE=1 force a full rebuild.
    ASSERT_TRUE(backdateFile(outBin));
    const auto mtimeBeforeNoCache = getMtime(outBin);
    const ProcResult bNoCache = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--symbols",
                                            "--no-cache", "--cache-dir", cacheDir.string(), "-o", outBin.string()});
    ASSERT_EQ(bNoCache.exitCode, 0) << bNoCache.stderrText;
    EXPECT_GT(getMtime(outBin), mtimeBeforeNoCache);

    ASSERT_TRUE(backdateFile(outBin));
    const auto mtimeBeforeEnvNoCache = getMtime(outBin);
    {
        const StriaTest::ScopedSetEnv disableCache("STRIA_NO_CACHE", "1");
        const ProcResult bEnvNoCache = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--symbols",
                                                   "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(bEnvNoCache.exitCode, 0) << bEnvNoCache.stderrText;
    }
    EXPECT_GT(getMtime(outBin), mtimeBeforeEnvNoCache);

    // 7. build-native caches, invalidates on --target change, and caches non-executable --emit-obj outputs.
    const auto pureProjDir = guard.path() / "pure_proj";
    ASSERT_TRUE(writePureReturnProject(pureProjDir, 2));
    const auto natOut = outDir / "boot_native";
    const ProcResult bn1 = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", pureProjDir.string(), "--cache-dir",
                                       cacheDir.string(), "-o", natOut.string()});
    ASSERT_EQ(bn1.exitCode, 0) << bn1.stderrText;
    ASSERT_TRUE(backdateFile(natOut));
    const auto natMtime = getMtime(natOut);
    const ProcResult bn2 = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", pureProjDir.string(), "--cache-dir",
                                       cacheDir.string(), "-o", natOut.string()});
    ASSERT_EQ(bn2.exitCode, 0) << bn2.stderrText;
    EXPECT_EQ(getMtime(natOut), natMtime);

    const ProcResult bnWasm = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", pureProjDir.string(), "--target",
                                          "wasm32", "--cache-dir", cacheDir.string(), "-o", natOut.string()});
    ASSERT_EQ(bnWasm.exitCode, 0) << bnWasm.stderrText;
    EXPECT_GT(getMtime(natOut), natMtime);
    std::string wasmBytes;
    ASSERT_TRUE(readFileBytes(natOut, wasmBytes));
    ASSERT_GE(wasmBytes.size(), 4U);
    EXPECT_EQ(wasmBytes.substr(0, 4), std::string("\0asm", 4));

    const auto objOut = outDir / "boot_pure.obj";
    const ProcResult bnObj1 =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", pureProjDir.string(), "--target", "x86_64-windows-coff",
                    "--emit-obj", "--cache-dir", cacheDir.string(), "-o", objOut.string()});
    ASSERT_EQ(bnObj1.exitCode, 0) << bnObj1.stderrText;
    ASSERT_TRUE(backdateFile(objOut));
    const auto objMtime = getMtime(objOut);
    const ino_t objIno = getInode(objOut);
    const ProcResult bnObj2 =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", pureProjDir.string(), "--target", "x86_64-windows-coff",
                    "--emit-obj", "--cache-dir", cacheDir.string(), "-o", objOut.string()});
    ASSERT_EQ(bnObj2.exitCode, 0) << bnObj2.stderrText;
    EXPECT_EQ(getMtime(objOut), objMtime);
    EXPECT_EQ(getInode(objOut), objIno);

    // 8. `stria run` caches binary (mtime/inode preserved on hit) and rebuilds if cached binary is tampered.
    const ProcResult runCold =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "run", projDir.string(), "--cache-dir", cacheDir.string()});
    ASSERT_EQ(runCold.exitCode, 0) << runCold.stderrText;
    EXPECT_EQ(runCold.stdoutText, "47\n");
    const auto cachedRunBin = findFirstFileWithExt(cacheDir / "run", ".bin");
    ASSERT_TRUE(cachedRunBin.has_value());
    ASSERT_TRUE(backdateFile(*cachedRunBin));
    const auto runBinMtime = getMtime(*cachedRunBin);
    const ino_t runBinIno = getInode(*cachedRunBin);

    const ProcResult runWarm =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "run", projDir.string(), "--cache-dir", cacheDir.string()});
    ASSERT_EQ(runWarm.exitCode, 0) << runWarm.stderrText;
    EXPECT_EQ(runWarm.stdoutText, "47\n");
    EXPECT_EQ(getMtime(*cachedRunBin), runBinMtime);
    EXPECT_EQ(getInode(*cachedRunBin), runBinIno);

    ASSERT_TRUE(StriaTest::writeTextFile(*cachedRunBin, "tampered-run-bin"));
    const ProcResult runRecover =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "run", projDir.string(), "--cache-dir", cacheDir.string()});
    ASSERT_EQ(runRecover.exitCode, 0) << runRecover.stderrText;
    EXPECT_EQ(runRecover.stdoutText, "47\n");
    EXPECT_GT(getMtime(*cachedRunBin), runBinMtime);

    // 9. `stria check` caches (stamp mtime/inode preserved on hit) and invalidates on source edit.
    const ProcResult chk1 =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", projDir.string(), "--cache-dir", cacheDir.string()});
    ASSERT_EQ(chk1.exitCode, 0) << chk1.stderrText;
    const auto chkStamp = findFirstFileWithExt(cacheDir / "check", ".stamp");
    ASSERT_TRUE(chkStamp.has_value());
    ASSERT_TRUE(backdateFile(*chkStamp));
    const auto chkMtime = getMtime(*chkStamp);
    const ino_t chkIno = getInode(*chkStamp);

    const ProcResult chk2 =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", projDir.string(), "--cache-dir", cacheDir.string()});
    ASSERT_EQ(chk2.exitCode, 0) << chk2.stderrText;
    EXPECT_EQ(getMtime(*chkStamp), chkMtime);
    EXPECT_EQ(getInode(*chkStamp), chkIno);

    ASSERT_TRUE(writeMultiModuleProject(projDir, "boot_demo_renamed", 8));
    const ProcResult chk3 =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", projDir.string(), "--cache-dir", cacheDir.string()});
    ASSERT_EQ(chk3.exitCode, 0) << chk3.stderrText;
    EXPECT_GT(getMtime(*chkStamp), chkMtime);

    // 10. `--emit staticlib --emit-header` caches and invalidates when header is tampered or deleted.
    if (StriaTest::hasExecutableInPath("ar")) {
        const auto libProj = guard.path() / "lib_proj";
        ASSERT_TRUE(writeLibProject(libProj, 3));
        const auto libOut = outDir / "libcached.a";
        const auto hdrOut = outDir / "cached_lib.h";
        const ProcResult lb1 =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build", libProj.string(), "--emit", "staticlib", "--emit-header",
                        hdrOut.string(), "--cache-dir", cacheDir.string(), "-o", libOut.string()});
        ASSERT_EQ(lb1.exitCode, 0) << lb1.stderrText;
        std::string origHdr;
        ASSERT_TRUE(readFileBytes(hdrOut, origHdr));
        ASSERT_FALSE(origHdr.empty());

        ASSERT_TRUE(backdateFile(libOut));
        ASSERT_TRUE(backdateFile(hdrOut));
        const auto libMtime = getMtime(libOut);
        const auto hdrMtime = getMtime(hdrOut);
        const ProcResult lb2 =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build", libProj.string(), "--emit", "staticlib", "--emit-header",
                        hdrOut.string(), "--cache-dir", cacheDir.string(), "-o", libOut.string()});
        ASSERT_EQ(lb2.exitCode, 0) << lb2.stderrText;
        EXPECT_EQ(getMtime(libOut), libMtime);
        EXPECT_EQ(getMtime(hdrOut), hdrMtime);

        ASSERT_TRUE(StriaTest::writeTextFile(hdrOut, "/* tampered */"));
        const ProcResult lbTamper =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build", libProj.string(), "--emit", "staticlib", "--emit-header",
                        hdrOut.string(), "--cache-dir", cacheDir.string(), "-o", libOut.string()});
        ASSERT_EQ(lbTamper.exitCode, 0) << lbTamper.stderrText;
        std::string rebuiltHdr;
        ASSERT_TRUE(readFileBytes(hdrOut, rebuiltHdr));
        EXPECT_EQ(rebuiltHdr, origHdr);

        ASSERT_TRUE(std::filesystem::remove(hdrOut, rmEc));
        const ProcResult lbDel =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build", libProj.string(), "--emit", "staticlib", "--emit-header",
                        hdrOut.string(), "--cache-dir", cacheDir.string(), "-o", libOut.string()});
        ASSERT_EQ(lbDel.exitCode, 0) << lbDel.stderrText;
        rebuiltHdr.clear();
        ASSERT_TRUE(readFileBytes(hdrOut, rebuiltHdr));
        EXPECT_EQ(rebuiltHdr, origHdr);
    }

    // 11. Read-only cache directory does not fail build, build-native, or run.
    const auto roCache = guard.path() / "ro_cache";
    std::error_code dirEc;
    ASSERT_TRUE(std::filesystem::create_directories(roCache, dirEc));
    std::filesystem::permissions(roCache, std::filesystem::perms::owner_read | std::filesystem::perms::owner_exec,
                                 std::filesystem::perm_options::replace, dirEc);
    ASSERT_FALSE(dirEc) << dirEc.message();
    const auto roOut = outDir / "ro_app";
    const auto roNatOut = outDir / "ro_native";
    const ProcResult bRo = runCommand(
        {STRIA_BOOTSTRAP_BIN_PATH, "build", projDir.string(), "--cache-dir", roCache.string(), "-o", roOut.string()});
    const ProcResult bnRo = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", pureProjDir.string(), "--cache-dir",
                                        roCache.string(), "-o", roNatOut.string()});
    const ProcResult rRo =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "run", projDir.string(), "--cache-dir", roCache.string()});
    std::filesystem::permissions(roCache, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace,
                                 dirEc);
    ASSERT_EQ(bRo.exitCode, 0) << bRo.stderrText;
    ASSERT_EQ(bnRo.exitCode, 0) << bnRo.stderrText;
    ASSERT_EQ(rRo.exitCode, 0) << rRo.stderrText;
    EXPECT_EQ(rRo.stdoutText, "48\n");

    // 12. Projects with c_headers never serve stale cache hits when the C header changes.
    const auto ffiProj = guard.path() / "ffi_proj";
    const auto ffiOut = outDir / "ffi_app";
    ASSERT_TRUE(writeCHeaderProject(ffiProj, 101));
    const ProcResult ffiB1 = runCommand(
        {STRIA_BOOTSTRAP_BIN_PATH, "build", ffiProj.string(), "--cache-dir", cacheDir.string(), "-o", ffiOut.string()});
    ASSERT_EQ(ffiB1.exitCode, 0) << ffiB1.stderrText;
    const ProcResult ffiR1 = runCommand({ffiOut.string()});
    ASSERT_EQ(ffiR1.exitCode, 0) << ffiR1.stderrText;
    EXPECT_EQ(ffiR1.stdoutText, "101\n");

    ASSERT_TRUE(writeCHeaderProject(ffiProj, 202));
    const ProcResult ffiB2 = runCommand(
        {STRIA_BOOTSTRAP_BIN_PATH, "build", ffiProj.string(), "--cache-dir", cacheDir.string(), "-o", ffiOut.string()});
    ASSERT_EQ(ffiB2.exitCode, 0) << ffiB2.stderrText;
    const ProcResult ffiR2 = runCommand({ffiOut.string()});
    ASSERT_EQ(ffiR2.exitCode, 0) << ffiR2.stderrText;
    EXPECT_EQ(ffiR2.stdoutText, "202\n");
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(BuildCacheTest, SelfHostBuildNativeRunCheckInvalidationNoCacheReadOnlyAndFfiBypass)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCache("STRIA_CACHE_DIR");
    const StriaTest::ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string stria = selfHost->native.string();

    const auto root = StriaTest::makeUniqueTempDir("stria_bcache_selfhost");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto cacheDir = guard.path() / "cache";
    const auto projDir = guard.path() / "proj";
    ASSERT_TRUE(writeMultiModuleProject(projDir, "sh_demo", 2));

    // 1. Cold build -> warm build hits cache (mtime and inode unchanged under PATH="").
    const auto outBin = guard.path() / "out" / "sh_app";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult b1 =
            runCommand({stria, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(b1.exitCode, 0) << b1.stderrText;
        const ProcResult r1 = runCommand({outBin.string()});
        ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
        EXPECT_EQ(r1.stdoutText, "42\n");

        ASSERT_TRUE(backdateFile(outBin));
        const auto mtimeCold = getMtime(outBin);
        const ino_t inoCold = getInode(outBin);

        const ProcResult b2 =
            runCommand({stria, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(b2.exitCode, 0) << b2.stderrText;
        EXPECT_EQ(getMtime(outBin), mtimeCold);
        EXPECT_EQ(getInode(outBin), inoCold);

        // 2. Editing an imported module invalidates cache and updates output.
        ASSERT_TRUE(writeMultiModuleProject(projDir, "sh_demo", 9));
        const ProcResult b3 =
            runCommand({stria, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(b3.exitCode, 0) << b3.stderrText;
        EXPECT_GT(getMtime(outBin), mtimeCold);
        const ProcResult r3 = runCommand({outBin.string()});
        ASSERT_EQ(r3.exitCode, 0) << r3.stderrText;
        EXPECT_EQ(r3.stdoutText, "49\n");

        // 3. Editing stria.toml invalidates cache.
        ASSERT_TRUE(backdateFile(outBin));
        const auto mtimeBeforeToml = getMtime(outBin);
        ASSERT_TRUE(writeMultiModuleProject(projDir, "sh_demo_v2", 9));
        const ProcResult bToml =
            runCommand({stria, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(bToml.exitCode, 0) << bToml.stderrText;
        EXPECT_GT(getMtime(outBin), mtimeBeforeToml);

        // 4. Changing --release and --target invalidates cache, and --emit-obj hits cache.
        ASSERT_TRUE(backdateFile(outBin));
        const auto mtimeBeforeRel = getMtime(outBin);
        const ProcResult bRel = runCommand(
            {stria, "build", projDir.string(), "--release", "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(bRel.exitCode, 0) << bRel.stderrText;
        EXPECT_GT(getMtime(outBin), mtimeBeforeRel);

        const auto pureProj = guard.path() / "pure_proj";
        ASSERT_TRUE(writePureReturnProject(pureProj, 3));
        const auto targetOut = guard.path() / "out" / "sh_target";
        const ProcResult bX64 = runCommand({stria, "build", pureProj.string(), "--target", "x86_64-linux-elf",
                                            "--cache-dir", cacheDir.string(), "-o", targetOut.string()});
        ASSERT_EQ(bX64.exitCode, 0) << bX64.stderrText;
        ASSERT_TRUE(backdateFile(targetOut));
        const auto mtimeBeforeTarget = getMtime(targetOut);
        const ProcResult bWasm = runCommand({stria, "build", pureProj.string(), "--target", "wasm32", "--cache-dir",
                                             cacheDir.string(), "-o", targetOut.string()});
        ASSERT_EQ(bWasm.exitCode, 0) << bWasm.stderrText;
        EXPECT_GT(getMtime(targetOut), mtimeBeforeTarget);
        std::string wasmBytes;
        ASSERT_TRUE(readFileBytes(targetOut, wasmBytes));
        ASSERT_GE(wasmBytes.size(), 4U);
        EXPECT_EQ(wasmBytes.substr(0, 4), std::string("\0asm", 4));

        const auto objOut = guard.path() / "out" / "sh_pure.obj";
        const ProcResult bObj1 =
            runCommand({stria, "build-native", pureProj.string(), "--target", "x86_64-windows-coff", "--emit-obj",
                        "--cache-dir", cacheDir.string(), "-o", objOut.string()});
        ASSERT_EQ(bObj1.exitCode, 0) << bObj1.stderrText;
        ASSERT_TRUE(backdateFile(objOut));
        const auto objMtime = getMtime(objOut);
        const ino_t objIno = getInode(objOut);
        const ProcResult bObj2 =
            runCommand({stria, "build-native", pureProj.string(), "--target", "x86_64-windows-coff", "--emit-obj",
                        "--cache-dir", cacheDir.string(), "-o", objOut.string()});
        ASSERT_EQ(bObj2.exitCode, 0) << bObj2.stderrText;
        EXPECT_EQ(getMtime(objOut), objMtime);
        EXPECT_EQ(getInode(objOut), objIno);

        // Rebuild native exe, then mutate and delete it to verify output verification.
        const ProcResult bNat =
            runCommand({stria, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;

        ASSERT_TRUE(StriaTest::writeTextFile(outBin, "tampered"));
        const ProcResult bTamper =
            runCommand({stria, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(bTamper.exitCode, 0) << bTamper.stderrText;
        const ProcResult rTamper = runCommand({outBin.string()});
        ASSERT_EQ(rTamper.exitCode, 0) << rTamper.stderrText;
        EXPECT_EQ(rTamper.stdoutText, "49\n");

        std::error_code rmEc;
        ASSERT_TRUE(std::filesystem::remove(outBin, rmEc));
        const ProcResult bDel =
            runCommand({stria, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(bDel.exitCode, 0) << bDel.stderrText;
        const ProcResult rDel = runCommand({outBin.string()});
        ASSERT_EQ(rDel.exitCode, 0) << rDel.stderrText;
        EXPECT_EQ(rDel.stdoutText, "49\n");

        // 5. --no-cache and STRIA_NO_CACHE=1 force full rebuild.
        ASSERT_TRUE(backdateFile(outBin));
        const auto mtimeBeforeNoCache = getMtime(outBin);
        const ProcResult bNoCache = runCommand(
            {stria, "build", projDir.string(), "--no-cache", "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(bNoCache.exitCode, 0) << bNoCache.stderrText;
        EXPECT_GT(getMtime(outBin), mtimeBeforeNoCache);

        ASSERT_TRUE(backdateFile(outBin));
        const auto mtimeBeforeEnv = getMtime(outBin);
        {
            const StriaTest::ScopedSetEnv envDisable("STRIA_NO_CACHE", "1");
            const ProcResult bEnv =
                runCommand({stria, "build", projDir.string(), "--cache-dir", cacheDir.string(), "-o", outBin.string()});
            ASSERT_EQ(bEnv.exitCode, 0) << bEnv.stderrText;
        }
        EXPECT_GT(getMtime(outBin), mtimeBeforeEnv);

        // 6. build-native caches and hits.
        const auto bnOut = guard.path() / "out" / "sh_bn";
        const ProcResult bn1 = runCommand(
            {stria, "build-native", projDir.string(), "--cache-dir", cacheDir.string(), "-o", bnOut.string()});
        ASSERT_EQ(bn1.exitCode, 0) << bn1.stderrText;
        ASSERT_TRUE(backdateFile(bnOut));
        const auto bnMtime = getMtime(bnOut);
        const ProcResult bn2 = runCommand(
            {stria, "build-native", projDir.string(), "--cache-dir", cacheDir.string(), "-o", bnOut.string()});
        ASSERT_EQ(bn2.exitCode, 0) << bn2.stderrText;
        EXPECT_EQ(getMtime(bnOut), bnMtime);

        // 7. `stria run` caches binary (mtime/inode preserved on hit) and recovers if tampered under PATH="".
        const ProcResult runCold = runCommand({stria, "run", projDir.string(), "--cache-dir", cacheDir.string()});
        ASSERT_EQ(runCold.exitCode, 0) << runCold.stderrText;
        EXPECT_EQ(runCold.stdoutText, "49\n");
        const auto cachedRunBin = findFirstFileWithExt(cacheDir / "run", ".bin");
        ASSERT_TRUE(cachedRunBin.has_value());
        ASSERT_TRUE(backdateFile(*cachedRunBin));
        const auto runBinMtime = getMtime(*cachedRunBin);
        const ino_t runBinIno = getInode(*cachedRunBin);

        const ProcResult runWarm = runCommand({stria, "run", projDir.string(), "--cache-dir", cacheDir.string()});
        ASSERT_EQ(runWarm.exitCode, 0) << runWarm.stderrText;
        EXPECT_EQ(runWarm.stdoutText, "49\n");
        EXPECT_EQ(getMtime(*cachedRunBin), runBinMtime);
        EXPECT_EQ(getInode(*cachedRunBin), runBinIno);

        ASSERT_TRUE(StriaTest::writeTextFile(*cachedRunBin, "tampered-sh-run-bin"));
        const ProcResult runRecover = runCommand({stria, "run", projDir.string(), "--cache-dir", cacheDir.string()});
        ASSERT_EQ(runRecover.exitCode, 0) << runRecover.stderrText;
        EXPECT_EQ(runRecover.stdoutText, "49\n");
        EXPECT_GT(getMtime(*cachedRunBin), runBinMtime);

        // 8. `stria check` cache hit preserves exact stamp mtime/inode, human stdout, and JSON output.
        const ProcResult chk1 = runCommand({stria, "check", projDir.string(), "--cache-dir", cacheDir.string()});
        ASSERT_EQ(chk1.exitCode, 0) << chk1.stderrText;
        const auto chkStamp = findFirstFileWithExt(cacheDir / "check", ".stamp");
        ASSERT_TRUE(chkStamp.has_value());
        ASSERT_TRUE(backdateFile(*chkStamp));
        const auto chkMtime = getMtime(*chkStamp);
        const ino_t chkIno = getInode(*chkStamp);

        const ProcResult chk2 = runCommand({stria, "check", projDir.string(), "--cache-dir", cacheDir.string()});
        ASSERT_EQ(chk2.exitCode, 0) << chk2.stderrText;
        EXPECT_EQ(chk1.stdoutText, chk2.stdoutText);
        EXPECT_EQ(getMtime(*chkStamp), chkMtime);
        EXPECT_EQ(getInode(*chkStamp), chkIno);

        const ProcResult chkJson1 =
            runCommand({stria, "check", "--json", "--no-cache", projDir.string(), "--cache-dir", cacheDir.string()});
        const ProcResult chkJson2 =
            runCommand({stria, "check", "--json", projDir.string(), "--cache-dir", cacheDir.string()});
        ASSERT_EQ(chkJson1.exitCode, 0);
        ASSERT_EQ(chkJson2.exitCode, 0);
        EXPECT_EQ(chkJson1.stdoutText, chkJson2.stdoutText);

        // 9. Read-only cache directory does not fail build, build-native, or run.
        const auto roCache = guard.path() / "ro_cache";
        std::error_code dirEc;
        ASSERT_TRUE(std::filesystem::create_directories(roCache, dirEc));
        std::filesystem::permissions(roCache, std::filesystem::perms::owner_read | std::filesystem::perms::owner_exec,
                                     std::filesystem::perm_options::replace, dirEc);
        ASSERT_FALSE(dirEc) << dirEc.message();
        const auto roOut = guard.path() / "out" / "sh_ro";
        const auto roBnOut = guard.path() / "out" / "sh_ro_bn";
        const ProcResult bRo =
            runCommand({stria, "build", projDir.string(), "--cache-dir", roCache.string(), "-o", roOut.string()});
        const ProcResult bnRo = runCommand(
            {stria, "build-native", projDir.string(), "--cache-dir", roCache.string(), "-o", roBnOut.string()});
        const ProcResult rRo = runCommand({stria, "run", projDir.string(), "--cache-dir", roCache.string()});
        std::filesystem::permissions(roCache, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace,
                                     dirEc);
        ASSERT_EQ(bRo.exitCode, 0) << bRo.stderrText;
        ASSERT_EQ(bnRo.exitCode, 0) << bnRo.stderrText;
        ASSERT_EQ(rRo.exitCode, 0) << rRo.stderrText;
        EXPECT_EQ(rRo.stdoutText, "49\n");
    }

    // 10. Switching --backend=native -> --backend=c invalidates cache, --emit staticlib --emit-header verifies
    //     header hashes, and C header FFI projects never serve stale hits.
    const auto compilers = StriaTest::detectCCompilers();
    if (!compilers.empty()) {
        ASSERT_TRUE(backdateFile(outBin));
        const auto mtimeBeforeC = getMtime(outBin);
        const ProcResult bC = runCommand({stria, "build", projDir.string(), "--backend=c", "--cc", compilers[0],
                                          "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(bC.exitCode, 0) << bC.stderrText;
        EXPECT_GT(getMtime(outBin), mtimeBeforeC);
        const ProcResult rC = runCommand({outBin.string()});
        ASSERT_EQ(rC.exitCode, 0) << rC.stderrText;
        EXPECT_EQ(rC.stdoutText, "49\n");

        // Warm C backend build hits cache.
        ASSERT_TRUE(backdateFile(outBin));
        const auto mtimeC = getMtime(outBin);
        const ProcResult bCWarm = runCommand({stria, "build", projDir.string(), "--backend=c", "--cc", compilers[0],
                                              "--cache-dir", cacheDir.string(), "-o", outBin.string()});
        ASSERT_EQ(bCWarm.exitCode, 0) << bCWarm.stderrText;
        EXPECT_EQ(getMtime(outBin), mtimeC);

        // `--emit staticlib --emit-header` caches and invalidates on header tamper/deletion.
        if (StriaTest::hasExecutableInPath("ar")) {
            const auto libProj = guard.path() / "sh_lib_proj";
            ASSERT_TRUE(writeLibProject(libProj, 5));
            const auto libOut = guard.path() / "out" / "libshcached.a";
            const auto hdrOut = guard.path() / "out" / "sh_cached_lib.h";
            const ProcResult lb1 =
                runCommand({stria, "build", libProj.string(), "--emit", "staticlib", "--emit-header", hdrOut.string(),
                            "--cc", compilers[0], "--cache-dir", cacheDir.string(), "-o", libOut.string()});
            ASSERT_EQ(lb1.exitCode, 0) << lb1.stderrText;
            std::string origHdr;
            ASSERT_TRUE(readFileBytes(hdrOut, origHdr));
            ASSERT_FALSE(origHdr.empty());

            ASSERT_TRUE(backdateFile(libOut));
            ASSERT_TRUE(backdateFile(hdrOut));
            const auto libMtime = getMtime(libOut);
            const auto hdrMtime = getMtime(hdrOut);
            const ProcResult lb2 =
                runCommand({stria, "build", libProj.string(), "--emit", "staticlib", "--emit-header", hdrOut.string(),
                            "--cc", compilers[0], "--cache-dir", cacheDir.string(), "-o", libOut.string()});
            ASSERT_EQ(lb2.exitCode, 0) << lb2.stderrText;
            EXPECT_EQ(getMtime(libOut), libMtime);
            EXPECT_EQ(getMtime(hdrOut), hdrMtime);

            ASSERT_TRUE(StriaTest::writeTextFile(hdrOut, "/* tampered */"));
            const ProcResult lbTamper =
                runCommand({stria, "build", libProj.string(), "--emit", "staticlib", "--emit-header", hdrOut.string(),
                            "--cc", compilers[0], "--cache-dir", cacheDir.string(), "-o", libOut.string()});
            ASSERT_EQ(lbTamper.exitCode, 0) << lbTamper.stderrText;
            std::string rebuiltHdr;
            ASSERT_TRUE(readFileBytes(hdrOut, rebuiltHdr));
            EXPECT_EQ(rebuiltHdr, origHdr);

            std::error_code rmEc;
            ASSERT_TRUE(std::filesystem::remove(hdrOut, rmEc));
            const ProcResult lbDel =
                runCommand({stria, "build", libProj.string(), "--emit", "staticlib", "--emit-header", hdrOut.string(),
                            "--cc", compilers[0], "--cache-dir", cacheDir.string(), "-o", libOut.string()});
            ASSERT_EQ(lbDel.exitCode, 0) << lbDel.stderrText;
            rebuiltHdr.clear();
            ASSERT_TRUE(readFileBytes(hdrOut, rebuiltHdr));
            EXPECT_EQ(rebuiltHdr, origHdr);
        }

        // FFI project with c_headers bypasses cache so C header edits always take effect.
        const auto ffiProj = guard.path() / "ffi_proj";
        const auto ffiOut = guard.path() / "out" / "sh_ffi_app";
        ASSERT_TRUE(writeCHeaderProject(ffiProj, 303));
        const ProcResult ffiB1 = runCommand({stria, "build", ffiProj.string(), "--cc", compilers[0], "--cache-dir",
                                             cacheDir.string(), "-o", ffiOut.string()});
        ASSERT_EQ(ffiB1.exitCode, 0) << ffiB1.stderrText;
        const ProcResult ffiR1 = runCommand({ffiOut.string()});
        ASSERT_EQ(ffiR1.exitCode, 0) << ffiR1.stderrText;
        EXPECT_EQ(ffiR1.stdoutText, "303\n");

        ASSERT_TRUE(writeCHeaderProject(ffiProj, 404));
        const ProcResult ffiB2 = runCommand({stria, "build", ffiProj.string(), "--cc", compilers[0], "--cache-dir",
                                             cacheDir.string(), "-o", ffiOut.string()});
        ASSERT_EQ(ffiB2.exitCode, 0) << ffiB2.stderrText;
        const ProcResult ffiR2 = runCommand({ffiOut.string()});
        ASSERT_EQ(ffiR2.exitCode, 0) << ffiR2.stderrText;
        EXPECT_EQ(ffiR2.stdoutText, "404\n");
    }
}
#endif

} // namespace BuildCacheTestDetail
