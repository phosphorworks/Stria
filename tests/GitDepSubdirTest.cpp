// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lockfile.h"
#include "Manifest.h"
#include "ModuleGraph.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace GitDepSubdirTestDetail {

using StriaTest::hasExecutableInPath;
using StriaTest::makeUniqueTempDir;
using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::ScopedSetEnv;
using StriaTest::TempDirGuard;
using StriaTest::writeTextFile;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

bool readFileBytes(const std::filesystem::path& filePath, std::string& out)
{
    std::ifstream in(filePath, std::ios::binary);
    if (!in.good()) {
        return false;
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    out = oss.str();
    return !in.bad();
}

size_t countSubstrings(std::string_view haystack, std::string_view needle)
{
    if (needle.empty()) {
        return 0U;
    }
    size_t count = 0U;
    size_t pos = 0U;
    while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
        ++count;
        pos += needle.size();
    }
    return count;
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
std::string initBareUmbrellaRepo(const std::filesystem::path& workDir, const std::filesystem::path& bareDir)
{
    if (runCommand({"git", "init", "--bare", bareDir.string()}).exitCode != 0) {
        return {};
    }
    if (runCommand({"git", "-C", workDir.string(), "init"}).exitCode != 0) {
        return {};
    }
    if (runCommand({"git", "-C", workDir.string(), "config", "user.email", "test@phosphorworks.invalid"}).exitCode
        != 0) {
        return {};
    }
    if (runCommand({"git", "-C", workDir.string(), "config", "user.name", "Stria Test"}).exitCode != 0) {
        return {};
    }
    if (runCommand({"git", "-C", workDir.string(), "add", "."}).exitCode != 0) {
        return {};
    }
    if (runCommand({"git", "-C", workDir.string(), "commit", "-m", "init"}).exitCode != 0) {
        return {};
    }
    const ProcResult rev = runCommand({"git", "-C", workDir.string(), "rev-parse", "HEAD"});
    if (rev.exitCode != 0) {
        return {};
    }
    if (runCommand({"git", "-C", workDir.string(), "push", bareDir.string(), "HEAD:refs/heads/main"}).exitCode != 0) {
        return {};
    }
    std::string sha = rev.stdoutText;
    while (!sha.empty() && (sha.back() == '\n' || sha.back() == '\r' || sha.back() == ' ')) {
        sha.pop_back();
    }
    return sha;
}
#endif

} // namespace GitDepSubdirTestDetail

TEST(GitDepSubdirTest, ManifestParsesAndRejectsGitDepSubdir)
{
    using namespace GitDepSubdirTestDetail;

    const auto root = makeUniqueTempDir("stria_git_subdir_mf");
    ASSERT_FALSE(root.empty());
    const TempDirGuard guard(root);

    const std::string validRev = "0123456789abcdef0123456789abcdef01234567";
    const auto goodMf = guard.path() / "good" / "stria.toml";
    ASSERT_TRUE(writeTextFile(goodMf,
                              "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\n"
                              "wayland = { git = \"https://github.com/phosphorworks/stria-libs\", rev = \""
                                  + validRev
                                  + "\", subdir = \"stria-wayland\" }\n\n"
                                    "[dependencies.vulkan]\n"
                                    "git = \"https://github.com/phosphorworks/stria-libs\"\n"
                                    "rev = \""
                                  + validRev
                                  + "\"\n"
                                    "subdir = \"packages/stria-vulkan\"\n"));

    Stria::Manifest mf;
    Stria::DiagSink diags;
    ASSERT_TRUE(Stria::loadManifest(goodMf, mf, diags)) << diags.diagnostics().size();
    ASSERT_EQ(mf.deps.size(), 2U);
    EXPECT_EQ(mf.deps[0].alias, "wayland");
    EXPECT_EQ(mf.deps[0].kind, Stria::DepKind::Git);
    EXPECT_EQ(mf.deps[0].subdir, "stria-wayland");
    EXPECT_EQ(mf.deps[1].alias, "vulkan");
    EXPECT_EQ(mf.deps[1].kind, Stria::DepKind::Git);
    EXPECT_EQ(mf.deps[1].subdir, "packages/stria-vulkan");

    const std::vector<std::string> badManifests = {
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev + "\", subdir = \"\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"../escape\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"a/../b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"/abs\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"a\\\\b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev + "\", subdir = \".\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"a/./b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"./a\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"a/\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"a//b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"C:foo\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"-flag\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"a b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \" a\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"a\\tb\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev
            + "\", subdir = \"a\\u0000b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + validRev + "\", subdir = 123 }\n",
        "[dependencies]\np = { path = \"../local\", subdir = \"sub\" }\n",
        "[dependencies]\nu = { url = \"https://example.invalid/a.tar.gz\", sha256 = "
        "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\", subdir = \"sub\" }\n",
        "[dependencies]\nr = { registry = \"corp\", version = \"1.0.0\", subdir = \"sub\" }\n",
    };

    for (size_t i = 0; i < badManifests.size(); ++i) {
        const auto badMf = guard.path() / ("bad_" + std::to_string(i)) / "stria.toml";
        ASSERT_TRUE(writeTextFile(badMf, badManifests[i]));
        Stria::Manifest out;
        Stria::DiagSink badDiags;
        EXPECT_FALSE(Stria::loadManifest(badMf, out, badDiags)) << "case " << i << ": " << badManifests[i];
        EXPECT_TRUE(badDiags.hasErrors()) << "case " << i;
    }
}

TEST(GitDepSubdirTest, LockfileRoundtripCacheReuseIntraWorkspaceAndSecurityBootstrap)
{
    using namespace GitDepSubdirTestDetail;

    const auto root = makeUniqueTempDir("stria_git_subdir_boot");
    ASSERT_FALSE(root.empty());
    const TempDirGuard guard(root);

    const auto fakeHome = guard.path() / "home";
    const auto xdgCache = guard.path() / "xdg_cache";
    const auto cacheDir = guard.path() / "cache";
    std::error_code mkEc;
    std::filesystem::create_directories(fakeHome, mkEc);
    ASSERT_FALSE(mkEc);

    const ScopedSetEnv pinStd("STRIA_STD_DIR", stdDirStr());
    const ScopedSetEnv pinHome("HOME", fakeHome.string());
    const ScopedSetEnv pinXdg("XDG_CACHE_HOME", xdgCache.string());
    const ScopedSetEnv pinCache("STRIA_CACHE_DIR", cacheDir.string());

    // 1. Check lockfile roundtrip and backward compatibility without subdir.
    const std::string rev = "abcdef0123456789abcdef0123456789abcdef01";
    const std::string url = "https://github.com/phosphorworks/stria-libs";
    const std::string digA = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const std::string digB = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    const std::string digLegacy = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

    Stria::Lockfile lf;
    lf.packages.push_back(Stria::LockPackage{"vulkan", "git+" + url + "#" + rev, digB, "stria-vulkan"});
    lf.packages.push_back(Stria::LockPackage{"wayland", "git+" + url + "#" + rev, digA, "stria-wayland"});
    lf.packages.push_back(Stria::LockPackage{"legacy", "git+https://example.invalid/legacy#" + rev, digLegacy, ""});

    const std::string formatted = Stria::formatLockfile(lf);
    EXPECT_NE(formatted.find("subdir = \"stria-wayland\"\n"), std::string::npos);
    EXPECT_NE(formatted.find("subdir = \"stria-vulkan\"\n"), std::string::npos);
    const auto parsed = Stria::parseLockfile(formatted, "stria.lock");
    ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
    ASSERT_EQ(parsed->packages.size(), 3U);
    EXPECT_EQ(parsed->packages[0].name, "legacy");
    EXPECT_TRUE(parsed->packages[0].subdir.empty());
    EXPECT_EQ(parsed->packages[1].name, "vulkan");
    EXPECT_EQ(parsed->packages[1].subdir, "stria-vulkan");
    EXPECT_EQ(parsed->packages[2].name, "wayland");
    EXPECT_EQ(parsed->packages[2].subdir, "stria-wayland");

    // Reject invalid subdir inside stria.lock.
    const std::string badLockText = "version = 1\n\n[[package]]\nname = \"bad\"\nsource = \"git+" + url + "#" + rev
        + "\"\nsubdir = \"../escape\"\ndigest = \"" + digA + "\"\n";
    EXPECT_FALSE(Stria::parseLockfile(badLockText, "stria.lock").has_value());

    // 2. Populate one shared cached repo directory with three subpackages.
    const std::string repoKey = Stria::gitRepoCacheKey(url, rev);
    const auto cachedRepo = cacheDir / "pkg" / "git" / repoKey;

    ASSERT_TRUE(writeTextFile(cachedRepo / "stria-wayland" / "stria.toml",
                              "[package]\nname = \"wayland\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(writeTextFile(cachedRepo / "stria-wayland" / "src" / "lib.stria",
                              "module wayland\npub fn wl_id() -> i32 { 100 }\n"));

    ASSERT_TRUE(writeTextFile(cachedRepo / "stria-shared" / "stria.toml",
                              "[package]\nname = \"shared\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(writeTextFile(cachedRepo / "stria-shared" / "src" / "lib.stria",
                              "module shared\npub fn sh_id() -> i32 { 5 }\n"));

    ASSERT_TRUE(writeTextFile(cachedRepo / "stria-vulkan" / "stria.toml",
                              "[package]\nname = \"vulkan\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\n"
                              "wayland = { path = \"../stria-wayland\" }\n"
                              "shared = { path = \"../stria-shared\" }\n"));
    ASSERT_TRUE(writeTextFile(cachedRepo / "stria-vulkan" / "src" / "lib.stria",
                              "module vulkan\nimport wayland\nimport shared\n"
                              "pub fn vk_val() -> i32 { wayland.wl_id() + shared.sh_id() + 20 }\n"));

    const auto appDir = guard.path() / "app";
    ASSERT_TRUE(writeTextFile(appDir / "stria.toml",
                              "[package]\nname = \"app\"\nversion = \"0.1.0\"\nentry = \"src/main.stria\"\n\n"
                              "[dependencies]\n"
                              "wayland = { git = \""
                                  + url + "\", rev = \"" + rev
                                  + "\", subdir = \"stria-wayland\" }\n"
                                    "vulkan = { git = \""
                                  + url + "\", rev = \"" + rev + "\", subdir = \"stria-vulkan\" }\n"));
    ASSERT_TRUE(writeTextFile(appDir / "src" / "main.stria",
                              "module main\nimport wayland\nimport vulkan\n"
                              "fn main() -> i32 { wayland.wl_id() + vulkan.vk_val() }\n"));

    Stria::Manifest appMf;
    Stria::DiagSink mfDiags;
    ASSERT_TRUE(Stria::loadManifest(appDir / "stria.toml", appMf, mfDiags));

    const auto builtLock = Stria::buildLockfile(appMf);
    ASSERT_TRUE(builtLock.has_value()) << builtLock.error().message;
    ASSERT_EQ(builtLock->packages.size(), 3U);
    EXPECT_EQ(builtLock->packages[0].name, "shared");
    EXPECT_EQ(builtLock->packages[0].subdir, "stria-shared");
    EXPECT_EQ(builtLock->packages[1].name, "vulkan");
    EXPECT_EQ(builtLock->packages[1].subdir, "stria-vulkan");
    EXPECT_EQ(builtLock->packages[2].name, "wayland");
    EXPECT_EQ(builtLock->packages[2].subdir, "stria-wayland");
    EXPECT_NE(builtLock->packages[1].digest, builtLock->packages[2].digest);

    ASSERT_TRUE(Stria::writeLockfileAtomic(appDir / "stria.lock", *builtLock).has_value());
    ASSERT_TRUE(Stria::verifyLockfileOffline(appMf).has_value());

    // Module graph loads and deduplicates wayland to one LoadedModule instance.
    {
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::AstPool ast;
        Stria::DiagSink diags;
        Stria::Program prog;
        Stria::LoadOptions opts;
        opts.offline = true;
        ASSERT_TRUE(Stria::loadProgram(appDir, sources, strings, ast, diags, prog, opts));
        EXPECT_FALSE(diags.hasErrors());
        EXPECT_EQ(prog.modules.size(), 4U); // main, wayland (deduplicated), vulkan, shared
    }

    // Bootstrap CLI check --offline passes with empty PATH.
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult chk = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", "--offline", appDir.string()});
        EXPECT_EQ(chk.exitCode, 0) << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;
    }

    // Verify --offline --override replaces a subdir git dep with a local checkout.
    const auto overrideWl = guard.path() / "local_wayland";
    ASSERT_TRUE(writeTextFile(overrideWl / "stria.toml", "[package]\nname = \"wayland\"\nversion = \"0.2.0\"\n"));
    ASSERT_TRUE(writeTextFile(overrideWl / "src" / "lib.stria", "module wayland\npub fn wl_id() -> i32 { 777 }\n"));
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult ovChk = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", "--offline", "--override",
                                             "wayland=" + overrideWl.string(), appDir.string()});
        EXPECT_EQ(ovChk.exitCode, 0) << ovChk.stderrText;
        EXPECT_TRUE(ovChk.stderrText.empty()) << ovChk.stderrText;
    }

    // Verify tampering in one cached subdir fails --offline without affecting sibling digest.
    {
        const auto vkDigestBefore = Stria::computeDependencyDigest(cachedRepo / "stria-vulkan");
        ASSERT_TRUE(vkDigestBefore.has_value()) << vkDigestBefore.error().message;
        const auto wlSrc = cachedRepo / "stria-wayland" / "src" / "lib.stria";
        std::string origWl;
        ASSERT_TRUE(readFileBytes(wlSrc, origWl));
        ASSERT_TRUE(writeTextFile(wlSrc, "module wayland\npub fn wl_id() -> i32 { 999 }\n"));
        const auto tamperRes = Stria::verifyLockfileOffline(appMf);
        ASSERT_FALSE(tamperRes.has_value());
        EXPECT_EQ(tamperRes.error().code, "E_LOCK_DIGEST_MISMATCH");
        const auto vkDigestAfter = Stria::computeDependencyDigest(cachedRepo / "stria-vulkan");
        ASSERT_TRUE(vkDigestAfter.has_value()) << vkDigestAfter.error().message;
        EXPECT_EQ(*vkDigestAfter, *vkDigestBefore);
        ASSERT_TRUE(writeTextFile(wlSrc, origWl));
        ASSERT_TRUE(Stria::verifyLockfileOffline(appMf).has_value());
    }

    // Verify conflicting subdir values for the same alias fail with E_LOCK_CONFLICT.
    {
        const auto conflictApp = guard.path() / "app_conflict";
        ASSERT_TRUE(writeTextFile(conflictApp / "stria.toml",
                                  "[package]\nname = \"conflict\"\nversion = \"0.1.0\"\n\n"
                                  "[dependencies]\n"
                                  "wayland = { git = \""
                                      + url + "\", rev = \"" + rev
                                      + "\", subdir = \"stria-shared\" }\n"
                                        "vulkan = { git = \""
                                      + url + "\", rev = \"" + rev + "\", subdir = \"stria-vulkan\" }\n"));
        ASSERT_TRUE(writeTextFile(conflictApp / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
        Stria::Manifest conflictMf;
        Stria::DiagSink cd;
        ASSERT_TRUE(Stria::loadManifest(conflictApp / "stria.toml", conflictMf, cd));
        const auto conflictRes = Stria::buildLockfile(conflictMf);
        ASSERT_FALSE(conflictRes.has_value());
        EXPECT_EQ(conflictRes.error().code, "E_LOCK_CONFLICT");
        EXPECT_NE(conflictRes.error().message.find(":stria-shared"), std::string::npos) << conflictRes.error().message;
        EXPECT_NE(conflictRes.error().message.find(":stria-wayland"), std::string::npos) << conflictRes.error().message;
    }

    // 3. Reject missing stria.toml in subdir.
    ASSERT_TRUE(writeTextFile(cachedRepo / "no_manifest" / "README.txt", "no stria.toml here\n"));
    const auto missingMfApp = guard.path() / "app_missing_mf";
    ASSERT_TRUE(writeTextFile(missingMfApp / "stria.toml",
                              "[package]\nname = \"bad\"\n[dependencies]\nnm = { git = \"" + url + "\", rev = \"" + rev
                                  + "\", subdir = \"no_manifest\" }\n"));
    ASSERT_TRUE(writeTextFile(missingMfApp / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    {
        Stria::Manifest badMf;
        Stria::DiagSink d;
        ASSERT_TRUE(Stria::loadManifest(missingMfApp / "stria.toml", badMf, d));
        const auto res = Stria::buildLockfile(badMf);
        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code, "E_PKG_GIT_SUBDIR");
    }

    // 4. Reject intra-workspace path escaping cloned git repository root (`../../escape`).
    const auto outsidePkg = guard.path() / "outside_pkg";
    ASSERT_TRUE(writeTextFile(outsidePkg / "stria.toml", "[package]\nname = \"outside\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(writeTextFile(outsidePkg / "src" / "lib.stria", "module outside\npub fn x() -> i32 { 1 }\n"));
    ASSERT_TRUE(writeTextFile(cachedRepo / "bad_escape" / "stria.toml",
                              "[package]\nname = \"bad_escape\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\noutside = { path = \"../../outside_pkg\" }\n"));
    ASSERT_TRUE(
        writeTextFile(cachedRepo / "bad_escape" / "src" / "lib.stria", "module bad_escape\npub fn x() -> i32 { 0 }\n"));
    const auto escApp = guard.path() / "app_esc";
    ASSERT_TRUE(writeTextFile(escApp / "stria.toml",
                              "[package]\nname = \"esc\"\n[dependencies]\nbad_escape = { git = \"" + url
                                  + "\", rev = \"" + rev + "\", subdir = \"bad_escape\" }\n"));
    ASSERT_TRUE(writeTextFile(escApp / "src" / "main.stria",
                              "module main\nimport bad_escape\nfn main() -> i32 { bad_escape.x() }\n"));
    {
        Stria::Manifest badMf;
        Stria::DiagSink d;
        ASSERT_TRUE(Stria::loadManifest(escApp / "stria.toml", badMf, d));
        const auto res = Stria::buildLockfile(badMf);
        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code, "E_PKG_GIT_UNSAFE");

        const ProcResult chk = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", escApp.string()});
        EXPECT_NE(chk.exitCode, 0);
        EXPECT_NE(chk.stderrText.find("E_PKG_GIT_UNSAFE"), std::string::npos) << chk.stderrText;
    }

    // 5. Reject escaping OS symlink inside cached git repo.
    std::error_code symEc;
    std::filesystem::create_symlink(outsidePkg, cachedRepo / "sym_escape", symEc);
    ASSERT_FALSE(symEc);
    const auto symApp = guard.path() / "app_sym";
    ASSERT_TRUE(writeTextFile(symApp / "stria.toml",
                              "[package]\nname = \"sym\"\n[dependencies]\nsym_escape = { git = \"" + url
                                  + "\", rev = \"" + rev + "\", subdir = \"sym_escape\" }\n"));
    ASSERT_TRUE(writeTextFile(symApp / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    {
        Stria::Manifest badMf;
        Stria::DiagSink d;
        ASSERT_TRUE(Stria::loadManifest(symApp / "stria.toml", badMf, d));
        const auto res = Stria::buildLockfile(badMf);
        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code, "E_PKG_GIT_UNSAFE");
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

TEST(GitDepSubdirTest, MultiSubdirUmbrellaBareGitRepoCacheReuseIntraWorkspaceVendorOverrideTree)
{
    using namespace GitDepSubdirTestDetail;

    if (!hasExecutableInPath("git")) {
        GTEST_SKIP() << "git is required for git dependency subdir tests";
    }
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = makeUniqueTempDir("stria_git_subdir_sh");
    ASSERT_FALSE(root.empty());
    const TempDirGuard guard(root);

    const auto fakeHome = guard.path() / "home";
    const auto xdgCache = guard.path() / "xdg_cache";
    const auto cacheDir = guard.path() / "cache";
    std::error_code mkEc;
    std::filesystem::create_directories(fakeHome, mkEc);
    ASSERT_FALSE(mkEc);

    const ScopedSetEnv pinStd("STRIA_STD_DIR", stdDirStr());
    const ScopedSetEnv pinHome("HOME", fakeHome.string());
    const ScopedSetEnv pinXdg("XDG_CACHE_HOME", xdgCache.string());
    const ScopedSetEnv pinCache("STRIA_CACHE_DIR", cacheDir.string());
    const ScopedSetEnv pinGitGlobal("GIT_CONFIG_GLOBAL", "/dev/null");
    const ScopedSetEnv pinGitNoSys("GIT_CONFIG_NOSYSTEM", "1");

    // Build a multi-package umbrella local bare git repository (stria-libs).
    const auto umbrellaWork = guard.path() / "umbrella_work";
    const auto umbrellaBare = guard.path() / "stria-libs.git";

    ASSERT_TRUE(writeTextFile(umbrellaWork / "stria-wayland" / "stria.toml",
                              "[package]\nname = \"wayland\"\nversion = \"0.1.0\"\nedition = \"2026\"\n"));
    ASSERT_TRUE(writeTextFile(umbrellaWork / "stria-wayland" / "src" / "lib.stria",
                              "module wayland\n\npub fn wl_id() -> i32 {\n    100\n}\n"));

    ASSERT_TRUE(writeTextFile(umbrellaWork / "stria-shared" / "stria.toml",
                              "[package]\nname = \"shared\"\nversion = \"0.1.0\"\nedition = \"2026\"\n"));
    ASSERT_TRUE(writeTextFile(umbrellaWork / "stria-shared" / "src" / "lib.stria",
                              "module shared\n\npub fn sh_id() -> i32 {\n    5\n}\n"));

    ASSERT_TRUE(writeTextFile(umbrellaWork / "stria-vulkan" / "stria.toml",
                              "[package]\nname = \"vulkan\"\nversion = \"0.1.0\"\nedition = \"2026\"\n\n"
                              "[dependencies]\n"
                              "wayland = { path = \"../stria-wayland\" }\n"
                              "shared = { path = \"../stria-shared\" }\n"));
    ASSERT_TRUE(writeTextFile(umbrellaWork / "stria-vulkan" / "src" / "lib.stria",
                              "module vulkan\n\nimport wayland\nimport shared\n\n"
                              "pub fn vk_val() -> i32 {\n    wayland.wl_id() + shared.sh_id() + 20\n}\n"));

    const std::string umbrellaRev = initBareUmbrellaRepo(umbrellaWork, umbrellaBare);
    ASSERT_EQ(umbrellaRev.size(), 40U);
    const std::string umbrellaUrl = "file://" + umbrellaBare.string();
    const std::string shortRev = umbrellaRev.substr(0U, 8U);

    // Consumer app starts without dependencies. Add them with stria pkg add.
    const auto appDir = guard.path() / "consumer_app";
    ASSERT_TRUE(writeTextFile(appDir / "stria.toml",
                              "[package]\nname = \"consumer_app\"\nversion = \"0.1.0\"\nedition = \"2026\"\n"
                              "entry = \"src/main.stria\"\n"));
    ASSERT_TRUE(writeTextFile(appDir / "src" / "main.stria",
                              "module main\n\nimport wayland\nimport vulkan\n\n"
                              "fn main() -> i32 {\n"
                              "    io.println(wayland.wl_id() + vulkan.vk_val())\n"
                              "    0\n"
                              "}\n"));

    // Reject --subdir on --path in stria pkg add.
    const ProcResult badAdd = runCommand({selfHost->native.string(), "pkg", "add", "bad", "--path", "../x", "--subdir",
                                          "sub", "--project", appDir.string()});
    EXPECT_NE(badAdd.exitCode, 0);
    EXPECT_NE(badAdd.stderrText.find("'--subdir' is supported only for '--git'"), std::string::npos)
        << badAdd.stderrText;

    // Add both wayland and vulkan from the same umbrella bare repo.
    const ProcResult addWl =
        runCommand({selfHost->native.string(), "pkg", "add", "wayland", "--git", umbrellaUrl, "--rev", umbrellaRev,
                    "--subdir", "stria-wayland", "--project", appDir.string()});
    ASSERT_EQ(addWl.exitCode, 0) << addWl.stderrText;
    EXPECT_TRUE(addWl.stderrText.empty()) << addWl.stderrText;

    const ProcResult addVk =
        runCommand({selfHost->native.string(), "pkg", "add", "vulkan", "--git", umbrellaUrl, "--rev", umbrellaRev,
                    "--subdir", "stria-vulkan", "--project", appDir.string()});
    ASSERT_EQ(addVk.exitCode, 0) << addVk.stderrText;
    EXPECT_TRUE(addVk.stderrText.empty()) << addVk.stderrText;

    // Verify one shared clone cache directory under <cache>/pkg/git/.
    const auto gitCacheDir = cacheDir / "pkg" / "git";
    ASSERT_TRUE(std::filesystem::is_directory(gitCacheDir));
    size_t gitCacheEntries = 0U;
    for (const auto& entry : std::filesystem::directory_iterator(gitCacheDir)) {
        (void)entry;
        ++gitCacheEntries;
    }
    EXPECT_EQ(gitCacheEntries, 1U);
    const auto sharedCachedRepo = gitCacheDir / Stria::gitRepoCacheKey(umbrellaUrl, umbrellaRev);
    EXPECT_TRUE(std::filesystem::is_directory(sharedCachedRepo));

    // Verify stria.lock carries subdir for each package and deduplicates wayland.
    std::string lockText;
    ASSERT_TRUE(readFileBytes(appDir / "stria.lock", lockText));
    EXPECT_EQ(countSubstrings(lockText, "name = \"wayland\"\n"), 1U) << lockText;
    EXPECT_EQ(countSubstrings(lockText, "name = \"vulkan\"\n"), 1U) << lockText;
    EXPECT_EQ(countSubstrings(lockText, "name = \"shared\"\n"), 1U) << lockText;
    EXPECT_NE(lockText.find("subdir = \"stria-wayland\"\n"), std::string::npos) << lockText;
    EXPECT_NE(lockText.find("subdir = \"stria-vulkan\"\n"), std::string::npos) << lockText;
    EXPECT_NE(lockText.find("subdir = \"stria-shared\"\n"), std::string::npos) << lockText;

    // Verify stria pkg update preserves subdir entries in stria.lock.
    {
        const ProcResult updRes =
            runCommand({selfHost->native.string(), "pkg", "update", "--project", appDir.string()});
        ASSERT_EQ(updRes.exitCode, 0) << updRes.stderrText;
        EXPECT_TRUE(updRes.stderrText.empty()) << updRes.stderrText;
        std::string updatedLock;
        ASSERT_TRUE(readFileBytes(appDir / "stria.lock", updatedLock));
        EXPECT_NE(updatedLock.find("subdir = \"stria-wayland\"\n"), std::string::npos) << updatedLock;
        EXPECT_NE(updatedLock.find("subdir = \"stria-vulkan\"\n"), std::string::npos) << updatedLock;
        EXPECT_NE(updatedLock.find("subdir = \"stria-shared\"\n"), std::string::npos) << updatedLock;
    }

    // Verify stria pkg tree displays @<short_rev>:<subdir> offline with empty PATH.
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult treeRes = runCommand({selfHost->native.string(), "pkg", "tree", appDir.string()});
        ASSERT_EQ(treeRes.exitCode, 0) << treeRes.stderrText;
        EXPECT_TRUE(treeRes.stderrText.empty()) << treeRes.stderrText;
        EXPECT_NE(treeRes.stdoutText.find("@" + shortRev + ":stria-wayland"), std::string::npos) << treeRes.stdoutText;
        EXPECT_NE(treeRes.stdoutText.find("@" + shortRev + ":stria-vulkan"), std::string::npos) << treeRes.stdoutText;
        EXPECT_NE(treeRes.stdoutText.find("@" + shortRev + ":stria-shared"), std::string::npos) << treeRes.stdoutText;
    }

    // Verify --offline run and bootstrap offline checks pass with empty PATH.
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult runOff = runCommand({selfHost->native.string(), "run", "--offline", appDir.string()});
        ASSERT_EQ(runOff.exitCode, 0) << runOff.stderrText;
        EXPECT_TRUE(runOff.stderrText.empty()) << runOff.stderrText;
        EXPECT_EQ(runOff.stdoutText, "225\n");

        const ProcResult bootLockOff = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "lock", "--offline", appDir.string()});
        EXPECT_EQ(bootLockOff.exitCode, 0) << bootLockOff.stderrText;
        EXPECT_TRUE(bootLockOff.stderrText.empty()) << bootLockOff.stderrText;

        const ProcResult bootCheckOff = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", "--offline", appDir.string()});
        EXPECT_EQ(bootCheckOff.exitCode, 0) << bootCheckOff.stderrText;
        EXPECT_TRUE(bootCheckOff.stderrText.empty()) << bootCheckOff.stderrText;
    }

    // Verify tampering in cached stria-wayland fails --offline without changing stria-vulkan digest.
    {
        const auto vkDigestBefore = Stria::computeDependencyDigest(sharedCachedRepo / "stria-vulkan");
        ASSERT_TRUE(vkDigestBefore.has_value()) << vkDigestBefore.error().message;
        const auto wlSrc = sharedCachedRepo / "stria-wayland" / "src" / "lib.stria";
        std::string origWl;
        ASSERT_TRUE(readFileBytes(wlSrc, origWl));
        ASSERT_TRUE(writeTextFile(wlSrc, "module wayland\n\npub fn wl_id() -> i32 {\n    999\n}\n"));
        {
            const ScopedSetEnv emptyPath("PATH", "");
            const ProcResult tamperRun = runCommand({selfHost->native.string(), "run", "--offline", appDir.string()});
            EXPECT_NE(tamperRun.exitCode, 0);
            EXPECT_NE(tamperRun.stderrText.find("E_LOCK_DIGEST_MISMATCH"), std::string::npos) << tamperRun.stderrText;
        }
        const auto vkDigestAfter = Stria::computeDependencyDigest(sharedCachedRepo / "stria-vulkan");
        ASSERT_TRUE(vkDigestAfter.has_value()) << vkDigestAfter.error().message;
        EXPECT_EQ(*vkDigestAfter, *vkDigestBefore);
        ASSERT_TRUE(writeTextFile(wlSrc, origWl));
    }

    // Verify --offline --override replaces wayland for both consumer and intra-repo vulkan.
    const auto localWl = guard.path() / "local_stria_wayland";
    ASSERT_TRUE(writeTextFile(localWl / "stria.toml", "[package]\nname = \"wayland\"\nversion = \"0.2.0\"\n"));
    ASSERT_TRUE(writeTextFile(localWl / "src" / "lib.stria", "module wayland\npub fn wl_id() -> i32 { 1000 }\n"));
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult runOv = runCommand({selfHost->native.string(), "run", "--offline", "--override",
                                             "wayland=" + localWl.string(), appDir.string()});
        ASSERT_EQ(runOv.exitCode, 0) << runOv.stderrText;
        EXPECT_TRUE(runOv.stderrText.empty()) << runOv.stderrText;
        EXPECT_EQ(runOv.stdoutText, "2025\n"); // 1000 + (1000 + 5 + 20)

        const ProcResult bootOv = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", "--offline", "--override",
                                              "wayland=" + localWl.string(), appDir.string()});
        EXPECT_EQ(bootOv.exitCode, 0) << bootOv.stderrText;
        EXPECT_TRUE(bootOv.stderrText.empty()) << bootOv.stderrText;
    }

    // Verify stria pkg vendor and air-gapped --offline execution after cache removal.
    const ProcResult vendorRes = runCommand({selfHost->native.string(), "pkg", "vendor", "--project", appDir.string()});
    ASSERT_EQ(vendorRes.exitCode, 0) << vendorRes.stderrText;
    EXPECT_TRUE(vendorRes.stderrText.empty()) << vendorRes.stderrText;
    EXPECT_TRUE(std::filesystem::exists(appDir / "vendor" / "wayland" / "stria.toml"));
    EXPECT_TRUE(std::filesystem::exists(appDir / "vendor" / "vulkan" / "stria.toml"));
    EXPECT_TRUE(std::filesystem::exists(appDir / "vendor" / "shared" / "stria.toml"));

    std::error_code rmEc;
    std::filesystem::remove_all(cacheDir, rmEc);
    ASSERT_FALSE(rmEc);

    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult airgappedRun = runCommand({selfHost->native.string(), "run", "--offline", appDir.string()});
        ASSERT_EQ(airgappedRun.exitCode, 0) << airgappedRun.stderrText;
        EXPECT_TRUE(airgappedRun.stderrText.empty()) << airgappedRun.stderrText;
        EXPECT_EQ(airgappedRun.stdoutText, "225\n");

        const ProcResult airgappedTree =
            runCommand({selfHost->native.string(), "pkg", "tree", "--offline", appDir.string()});
        ASSERT_EQ(airgappedTree.exitCode, 0) << airgappedTree.stderrText;
        EXPECT_TRUE(airgappedTree.stderrText.empty()) << airgappedTree.stderrText;
        EXPECT_NE(airgappedTree.stdoutText.find("[vendored]"), std::string::npos) << airgappedTree.stdoutText;

        const ProcResult airgappedBoot = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", "--offline", appDir.string()});
        EXPECT_EQ(airgappedBoot.exitCode, 0) << airgappedBoot.stderrText;
        EXPECT_TRUE(airgappedBoot.stderrText.empty()) << airgappedBoot.stderrText;
    }

    // Verify --override works on a fresh project without cache or git access.
    const auto localVk = guard.path() / "local_stria_vulkan";
    ASSERT_TRUE(writeTextFile(localVk / "stria.toml",
                              "[package]\nname = \"vulkan\"\nversion = \"0.2.0\"\n"
                              "[dependencies]\nwayland = { path = \"../local_stria_wayland\" }\n"));
    ASSERT_TRUE(writeTextFile(localVk / "src" / "lib.stria",
                              "module vulkan\nimport wayland\npub fn vk_val() -> i32 { wayland.wl_id() + 7 }\n"));
    const auto freshApp = guard.path() / "fresh_override_app";
    ASSERT_TRUE(writeTextFile(freshApp / "stria.toml",
                              "[package]\nname = \"fresh\"\nversion = \"0.1.0\"\nentry = \"src/main.stria\"\n\n"
                              "[dependencies]\n"
                              "wayland = { git = \"https://offline.invalid/stria-libs\", rev = \""
                                  + umbrellaRev
                                  + "\", subdir = \"stria-wayland\" }\n"
                                    "vulkan = { git = \"https://offline.invalid/stria-libs\", rev = \""
                                  + umbrellaRev + "\", subdir = \"stria-vulkan\" }\n"));
    ASSERT_TRUE(writeTextFile(freshApp / "src" / "main.stria",
                              "module main\nimport wayland\nimport vulkan\n"
                              "fn main() -> i32 {\n    io.println(wayland.wl_id() + vulkan.vk_val())\n    0\n}\n"));
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult freshOvRun =
            runCommand({selfHost->native.string(), "run", "--override", "wayland=" + localWl.string(), "--override",
                        "vulkan=" + localVk.string(), freshApp.string()});
        ASSERT_EQ(freshOvRun.exitCode, 0) << freshOvRun.stderrText;
        EXPECT_TRUE(freshOvRun.stderrText.empty()) << freshOvRun.stderrText;
        EXPECT_EQ(freshOvRun.stdoutText, "2007\n");
    }
}

TEST(GitDepSubdirTest, SelfHostSecurityAndValidationRejections)
{
    using namespace GitDepSubdirTestDetail;

    if (!hasExecutableInPath("git")) {
        GTEST_SKIP() << "git is required for git dependency subdir security tests";
    }
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto root = makeUniqueTempDir("stria_git_subdir_sec");
    ASSERT_FALSE(root.empty());
    const TempDirGuard guard(root);

    const auto fakeHome = guard.path() / "home";
    const auto xdgCache = guard.path() / "xdg_cache";
    const auto cacheDir = guard.path() / "cache";
    std::error_code mkEc;
    std::filesystem::create_directories(fakeHome, mkEc);
    ASSERT_FALSE(mkEc);

    const ScopedSetEnv pinStd("STRIA_STD_DIR", stdDirStr());
    const ScopedSetEnv pinHome("HOME", fakeHome.string());
    const ScopedSetEnv pinXdg("XDG_CACHE_HOME", xdgCache.string());
    const ScopedSetEnv pinCache("STRIA_CACHE_DIR", cacheDir.string());
    const ScopedSetEnv pinGitGlobal("GIT_CONFIG_GLOBAL", "/dev/null");
    const ScopedSetEnv pinGitNoSys("GIT_CONFIG_NOSYSTEM", "1");

    const std::string dummyRev = "0123456789abcdef0123456789abcdef01234567";

    // 1. Reject invalid manifest subdir specs in the self-hosted compiler.
    const std::vector<std::string> badManifests = {
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev + "\", subdir = \"\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"../escape\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"/abs\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"a\\\\b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev + "\", subdir = \".\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"a/./b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"a/\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"a//b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"C:foo\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"-flag\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"a b\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \" a\" }\n",
        "[dependencies]\nw = { git = \"https://example.invalid/r.git\", rev = \"" + dummyRev
            + "\", subdir = \"a\\tb\" }\n",
        "[dependencies]\np = { path = \"../local\", subdir = \"sub\" }\n",
    };
    {
        const ScopedSetEnv emptyPath("PATH", "");
        for (size_t i = 0; i < badManifests.size(); ++i) {
            const auto badDir = guard.path() / ("sh_bad_" + std::to_string(i));
            ASSERT_TRUE(writeTextFile(badDir / "stria.toml", "[package]\nname = \"bad\"\n" + badManifests[i]));
            ASSERT_TRUE(writeTextFile(badDir / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
            const ProcResult lockRes = runCommand({selfHost->native.string(), "lock", badDir.string()});
            EXPECT_NE(lockRes.exitCode, 0) << "case " << i << ": " << badManifests[i];
            EXPECT_NE(lockRes.stderrText.find("E_MANIFEST_PARSE"), std::string::npos)
                << "case " << i << ": " << lockRes.stderrText;
        }
    }

    // 2. Reject a committed escaping symlink with E_PKG_GIT_UNSAFE.
    const auto outsideTarget = guard.path() / "outside_secret";
    ASSERT_TRUE(writeTextFile(outsideTarget / "stria.toml", "[package]\nname = \"secret\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(writeTextFile(outsideTarget / "src" / "lib.stria", "module secret\npub fn leaked() -> i32 { 999 }\n"));

    const auto symRepoWork = guard.path() / "sym_repo_work";
    const auto symRepoBare = guard.path() / "sym_repo.git";
    std::filesystem::create_directories(symRepoWork, mkEc);
    ASSERT_FALSE(mkEc);
    std::filesystem::create_symlink(outsideTarget, symRepoWork / "escape_sub", mkEc);
    ASSERT_FALSE(mkEc);
    const std::string symRev = initBareUmbrellaRepo(symRepoWork, symRepoBare);
    ASSERT_EQ(symRev.size(), 40U);

    const auto symApp = guard.path() / "app_git_sym";
    ASSERT_TRUE(writeTextFile(symApp / "stria.toml",
                              "[package]\nname = \"app_git_sym\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\nsecret = { git = \"file://"
                                  + symRepoBare.string() + "\", rev = \"" + symRev
                                  + "\", subdir = \"escape_sub\" }\n"));
    ASSERT_TRUE(writeTextFile(symApp / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    const ProcResult symLock = runCommand({selfHost->native.string(), "lock", symApp.string()});
    EXPECT_NE(symLock.exitCode, 0);
    EXPECT_NE(symLock.stderrText.find("E_PKG_GIT_UNSAFE"), std::string::npos) << symLock.stderrText;

    // 3. Reject a git subdir without stria.toml with E_PKG_GIT_SUBDIR.
    const auto noMfWork = guard.path() / "nomf_repo_work";
    const auto noMfBare = guard.path() / "nomf_repo.git";
    ASSERT_TRUE(writeTextFile(noMfWork / "empty_sub" / "README.txt", "no manifest\n"));
    const std::string noMfRev = initBareUmbrellaRepo(noMfWork, noMfBare);
    ASSERT_EQ(noMfRev.size(), 40U);

    const auto noMfApp = guard.path() / "app_nomf";
    ASSERT_TRUE(writeTextFile(noMfApp / "stria.toml",
                              "[package]\nname = \"app_nomf\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\nempty = { git = \"file://"
                                  + noMfBare.string() + "\", rev = \"" + noMfRev + "\", subdir = \"empty_sub\" }\n"));
    ASSERT_TRUE(writeTextFile(noMfApp / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    const ProcResult noMfLock = runCommand({selfHost->native.string(), "lock", noMfApp.string()});
    EXPECT_NE(noMfLock.exitCode, 0);
    EXPECT_NE(noMfLock.stderrText.find("E_PKG_GIT_SUBDIR"), std::string::npos) << noMfLock.stderrText;

    // 4. Reject an intra-workspace path escaping the cloned repo root.
    const auto escWork = guard.path() / "esc_repo_work";
    const auto escBare = guard.path() / "esc_repo.git";
    ASSERT_TRUE(writeTextFile(escWork / "pkg_a" / "stria.toml",
                              "[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\nesc = { path = \"../../outside_secret\" }\n"));
    ASSERT_TRUE(writeTextFile(escWork / "pkg_a" / "src" / "lib.stria", "module pkg_a\npub fn x() -> i32 { 1 }\n"));
    const std::string escRev = initBareUmbrellaRepo(escWork, escBare);
    ASSERT_EQ(escRev.size(), 40U);

    const auto escApp = guard.path() / "app_intra_esc";
    ASSERT_TRUE(writeTextFile(escApp / "stria.toml",
                              "[package]\nname = \"app_intra_esc\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\npkg_a = { git = \"file://"
                                  + escBare.string() + "\", rev = \"" + escRev + "\", subdir = \"pkg_a\" }\n"));
    ASSERT_TRUE(
        writeTextFile(escApp / "src" / "main.stria", "module main\nimport pkg_a\nfn main() -> i32 { pkg_a.x() }\n"));

    const ProcResult escLock = runCommand({selfHost->native.string(), "lock", escApp.string()});
    EXPECT_NE(escLock.exitCode, 0);
    EXPECT_NE(escLock.stderrText.find("E_PKG_GIT_UNSAFE"), std::string::npos) << escLock.stderrText;

    const ProcResult escCheck = runCommand({selfHost->native.string(), "check", escApp.string()});
    EXPECT_NE(escCheck.exitCode, 0);
    EXPECT_NE(escCheck.stderrText.find("E_PKG_GIT_UNSAFE"), std::string::npos) << escCheck.stderrText;

    // 5. Reject an OS symlink injected into a cached git repo in both compilers.
    const std::string cachedSymUrl = "https://cached.invalid/stria-libs";
    const std::string cachedSymRev = "1111111111111111111111111111111111111111";
    const auto cachedSymRepo = cacheDir / "pkg" / "git" / Stria::gitRepoCacheKey(cachedSymUrl, cachedSymRev);
    std::filesystem::create_directories(cachedSymRepo, mkEc);
    ASSERT_FALSE(mkEc);
    std::filesystem::create_symlink(outsideTarget, cachedSymRepo / "sym_link", mkEc);
    ASSERT_FALSE(mkEc);
    const auto cachedSymApp = guard.path() / "app_cached_sym";
    ASSERT_TRUE(writeTextFile(cachedSymApp / "stria.toml",
                              "[package]\nname = \"app_cached_sym\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\nsecret = { git = \""
                                  + cachedSymUrl + "\", rev = \"" + cachedSymRev + "\", subdir = \"sym_link\" }\n"));
    ASSERT_TRUE(writeTextFile(cachedSymApp / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult shCachedSym = runCommand({selfHost->native.string(), "check", cachedSymApp.string()});
        EXPECT_NE(shCachedSym.exitCode, 0);
        EXPECT_NE(shCachedSym.stderrText.find("E_PKG_GIT_UNSAFE"), std::string::npos) << shCachedSym.stderrText;
        const ProcResult bootCachedSym = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "check", cachedSymApp.string()});
        EXPECT_NE(bootCachedSym.exitCode, 0);
        EXPECT_NE(bootCachedSym.stderrText.find("E_PKG_GIT_UNSAFE"), std::string::npos) << bootCachedSym.stderrText;
    }

    // 6. Reject conflicting subdir values for the same alias with E_LOCK_CONFLICT.
    const std::string conflictUrl = "https://conflict.invalid/stria-libs";
    const std::string conflictRev = "2222222222222222222222222222222222222222";
    const auto conflictRepo = cacheDir / "pkg" / "git" / Stria::gitRepoCacheKey(conflictUrl, conflictRev);
    ASSERT_TRUE(writeTextFile(conflictRepo / "stria-wayland" / "stria.toml",
                              "[package]\nname = \"wayland\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(writeTextFile(conflictRepo / "stria-wayland" / "src" / "lib.stria",
                              "module wayland\npub fn wl_id() -> i32 { 1 }\n"));
    ASSERT_TRUE(writeTextFile(conflictRepo / "stria-shared" / "stria.toml",
                              "[package]\nname = \"shared\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(writeTextFile(conflictRepo / "stria-shared" / "src" / "lib.stria",
                              "module shared\npub fn sh_id() -> i32 { 2 }\n"));
    ASSERT_TRUE(writeTextFile(conflictRepo / "stria-vulkan" / "stria.toml",
                              "[package]\nname = \"vulkan\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\nwayland = { path = \"../stria-wayland\" }\n"));
    ASSERT_TRUE(writeTextFile(conflictRepo / "stria-vulkan" / "src" / "lib.stria",
                              "module vulkan\nimport wayland\npub fn vk_val() -> i32 { wayland.wl_id() }\n"));
    const auto conflictApp = guard.path() / "sh_conflict_app";
    ASSERT_TRUE(writeTextFile(conflictApp / "stria.toml",
                              "[package]\nname = \"sh_conflict\"\nversion = \"0.1.0\"\n\n"
                              "[dependencies]\n"
                              "wayland = { git = \""
                                  + conflictUrl + "\", rev = \"" + conflictRev
                                  + "\", subdir = \"stria-shared\" }\n"
                                    "vulkan = { git = \""
                                  + conflictUrl + "\", rev = \"" + conflictRev + "\", subdir = \"stria-vulkan\" }\n"));
    ASSERT_TRUE(writeTextFile(conflictApp / "src" / "main.stria", "module main\nfn main() -> i32 { 0 }\n"));
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ProcResult shConflict = runCommand({selfHost->native.string(), "lock", conflictApp.string()});
        EXPECT_NE(shConflict.exitCode, 0);
        EXPECT_NE(shConflict.stderrText.find("E_LOCK_CONFLICT"), std::string::npos) << shConflict.stderrText;
        EXPECT_NE(shConflict.stderrText.find(":stria-shared"), std::string::npos) << shConflict.stderrText;
        EXPECT_NE(shConflict.stderrText.find(":stria-wayland"), std::string::npos) << shConflict.stderrText;
    }
}

#endif
