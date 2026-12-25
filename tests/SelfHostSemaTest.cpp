// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cctype>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace SelfHostSemaDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

void copyDirExcludingCache(const std::filesystem::path& src, const std::filesystem::path& dst)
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

void addActiveSanitizerFlags([[maybe_unused]] std::vector<std::string>& args)
{
#if defined(__SANITIZE_ADDRESS__)
    args.emplace_back("-fsanitize=address,undefined");
    args.emplace_back("-fno-sanitize-recover=all");
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
    args.emplace_back("-fsanitize=address,undefined");
    args.emplace_back("-fno-sanitize-recover=all");
#endif
#endif
}

class JsonValidator
{
public:
    explicit JsonValidator(std::string_view input)
        : m_s(input)
    {
    }

    bool parseAll()
    {
        skipWs();
        if (!parseValue()) {
            return false;
        }
        skipWs();
        return m_pos == m_s.size();
    }

private:
    std::string_view m_s;
    size_t m_pos = 0;

    void skipWs()
    {
        while (m_pos < m_s.size()
               && (m_s[m_pos] == ' ' || m_s[m_pos] == '\t' || m_s[m_pos] == '\n' || m_s[m_pos] == '\r')) {
            ++m_pos;
        }
    }

    bool consume(char ch)
    {
        skipWs();
        if (m_pos < m_s.size() && m_s[m_pos] == ch) {
            ++m_pos;
            return true;
        }
        return false;
    }

    bool consumeLiteral(std::string_view lit)
    {
        if (m_s.substr(m_pos, lit.size()) == lit) {
            m_pos += lit.size();
            return true;
        }
        return false;
    }

    bool parseString()
    {
        if (m_pos >= m_s.size() || m_s[m_pos] != '"') {
            return false;
        }
        ++m_pos;
        while (m_pos < m_s.size()) {
            const unsigned char c = static_cast<unsigned char>(m_s[m_pos++]);
            if (c == '"') {
                return true;
            }
            if (c < 0x20U) {
                return false;
            }
            if (c == '\\') {
                if (m_pos >= m_s.size()) {
                    return false;
                }
                const char esc = m_s[m_pos++];
                if (esc == 'u') {
                    for (int i = 0; i < 4; ++i) {
                        if (m_pos >= m_s.size() || !std::isxdigit(static_cast<unsigned char>(m_s[m_pos++]))) {
                            return false;
                        }
                    }
                } else if (esc != '"' && esc != '\\' && esc != '/' && esc != 'b' && esc != 'f' && esc != 'n'
                           && esc != 'r' && esc != 't') {
                    return false;
                }
            }
        }
        return false;
    }

    bool parseNumber()
    {
        if (m_pos < m_s.size() && m_s[m_pos] == '-') {
            ++m_pos;
        }
        if (m_pos >= m_s.size() || !std::isdigit(static_cast<unsigned char>(m_s[m_pos]))) {
            return false;
        }
        if (m_s[m_pos] == '0') {
            ++m_pos;
        } else {
            while (m_pos < m_s.size() && std::isdigit(static_cast<unsigned char>(m_s[m_pos]))) {
                ++m_pos;
            }
        }
        if (m_pos < m_s.size() && m_s[m_pos] == '.') {
            ++m_pos;
            if (m_pos >= m_s.size() || !std::isdigit(static_cast<unsigned char>(m_s[m_pos]))) {
                return false;
            }
            while (m_pos < m_s.size() && std::isdigit(static_cast<unsigned char>(m_s[m_pos]))) {
                ++m_pos;
            }
        }
        if (m_pos < m_s.size() && (m_s[m_pos] == 'e' || m_s[m_pos] == 'E')) {
            ++m_pos;
            if (m_pos < m_s.size() && (m_s[m_pos] == '+' || m_s[m_pos] == '-')) {
                ++m_pos;
            }
            if (m_pos >= m_s.size() || !std::isdigit(static_cast<unsigned char>(m_s[m_pos]))) {
                return false;
            }
            while (m_pos < m_s.size() && std::isdigit(static_cast<unsigned char>(m_s[m_pos]))) {
                ++m_pos;
            }
        }
        return true;
    }

    bool parseArray()
    {
        if (!consume('[')) {
            return false;
        }
        skipWs();
        if (consume(']')) {
            return true;
        }
        while (true) {
            if (!parseValue()) {
                return false;
            }
            skipWs();
            if (consume(']')) {
                return true;
            }
            if (!consume(',')) {
                return false;
            }
        }
    }

    bool parseObject()
    {
        if (!consume('{')) {
            return false;
        }
        skipWs();
        if (consume('}')) {
            return true;
        }
        while (true) {
            skipWs();
            if (!parseString() || !consume(':') || !parseValue()) {
                return false;
            }
            skipWs();
            if (consume('}')) {
                return true;
            }
            if (!consume(',')) {
                return false;
            }
        }
    }

    bool parseValue()
    {
        skipWs();
        if (m_pos >= m_s.size()) {
            return false;
        }
        const char c = m_s[m_pos];
        if (c == '{') {
            return parseObject();
        }
        if (c == '[') {
            return parseArray();
        }
        if (c == '"') {
            return parseString();
        }
        if (c == 't') {
            return consumeLiteral("true");
        }
        if (c == 'f') {
            return consumeLiteral("false");
        }
        if (c == 'n') {
            return consumeLiteral("null");
        }
        return parseNumber();
    }
};

bool isValidJson(std::string_view text)
{
    JsonValidator validator(text);
    return validator.parseAll();
}

uint64_t extractJsonUint(std::string_view json, std::string_view key)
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

bool buildSelfHostBinary(const std::filesystem::path& compilerDir, const std::filesystem::path& cPath,
                         const std::string& cc, const std::filesystem::path& outBin, std::string& errOut)
{
    const auto bridgeDir = compilerDir / "src" / "sys";
    const auto bridgeC = bridgeDir / "os_bridge.c";
    std::vector<std::string> args = {
        cc,
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        "-O2",
        "-I" + bridgeDir.string(),
        cPath.string(),
        bridgeC.string(),
        "-o",
        outBin.string(),
    };
    addActiveSanitizerFlags(args);
    const ProcResult r = runCommand(args);
    if (r.exitCode != 0) {
        errOut = r.stderrText;
        return false;
    }
    return true;
}

TEST(SelfHostSemaTest, InlineUnitTestsPassCleanly)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_sema_unit");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "compiler";
    ASSERT_NO_FATAL_FAILURE(copyDirExcludingCache(std::filesystem::path(STRIA_SOURCE_DIR) / "compiler", projDir));

    const ProcResult res = runCommand({STRIA_BIN_PATH, "test", projDir.string()});
    ASSERT_EQ(res.exitCode, 0) << "stderr:\n" << res.stderrText << "\nstdout:\n" << res.stdoutText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS intern::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS source::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS diag::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS lexer::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS parser::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS ast::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS sys/os::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS manifest::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS modules::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS types::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS sema::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("PASS main::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
}

TEST(SelfHostSemaTest, SelfChecksCompilerPackageAndRepoExamplesWithStrictC11AndAsan)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_sema_check");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "compiler";
    ASSERT_NO_FATAL_FAILURE(copyDirExcludingCache(std::filesystem::path(STRIA_SOURCE_DIR) / "compiler", projDir));

    const auto cPath = guard.path() / "stria_selfhost.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    ASSERT_TRUE(std::filesystem::exists(cPath));

    const auto root = std::filesystem::path(STRIA_SOURCE_DIR);
    const std::vector<std::filesystem::path> targets = {
        projDir,
        root / "examples" / "hello.stria",
        root / "examples" / "particles.stria",
        root / "examples" / "containers_arena.stria",
    };

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    for (size_t i = 0; i < compilers.size(); ++i) {
        const std::string& cc = compilers[i];
        const auto binPath = guard.path() / ("stria_selfhost_" + std::to_string(i));
        std::string buildErr;
        if (!buildSelfHostBinary(projDir, cPath, cc, binPath, buildErr)) {
            ADD_FAILURE() << cc << ":\n" << buildErr;
            continue;
        }

        for (size_t ti = 0; ti < targets.size(); ++ti) {
            const ProcResult checkRes = runCommand({binPath.string(), "check", targets[ti].string(), "--json"});
            EXPECT_EQ(checkRes.exitCode, 0) << cc << " target=" << targets[ti] << "\nstdout:\n"
                                            << checkRes.stdoutText << "\nstderr:\n"
                                            << checkRes.stderrText;
            EXPECT_TRUE(checkRes.stderrText.empty()) << cc << " stderr:\n" << checkRes.stderrText;
            if (!isValidJson(checkRes.stdoutText)) {
                ADD_FAILURE() << cc << " invalid JSON for " << targets[ti] << ":\n" << checkRes.stdoutText;
                continue;
            }
            EXPECT_NE(checkRes.stdoutText.find("\"ok\":true"), std::string::npos) << checkRes.stdoutText;
            EXPECT_NE(checkRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << checkRes.stdoutText;
            EXPECT_GT(extractJsonUint(checkRes.stdoutText, "modules"), 0ULL) << checkRes.stdoutText;
            EXPECT_GT(extractJsonUint(checkRes.stdoutText, "types"), 0ULL) << checkRes.stdoutText;
            EXPECT_GT(extractJsonUint(checkRes.stdoutText, "fns"), 0ULL) << checkRes.stdoutText;
            if (ti == 0) {
                EXPECT_GE(extractJsonUint(checkRes.stdoutText, "modules"), 12ULL) << checkRes.stdoutText;
                EXPECT_GT(extractJsonUint(checkRes.stdoutText, "fns"), 100ULL) << checkRes.stdoutText;
            }
        }
    }
}

TEST(SelfHostSemaTest, RejectsSemanticOwnershipCapabilityAndQuarantineErrors)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_sema_neg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto projDir = guard.path() / "compiler";
    ASSERT_NO_FATAL_FAILURE(copyDirExcludingCache(std::filesystem::path(STRIA_SOURCE_DIR) / "compiler", projDir));

    const auto cPath = guard.path() / "stria_selfhost.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto binPath = guard.path() / "stria_selfhost";
    std::string buildErr;
    ASSERT_TRUE(buildSelfHostBinary(projDir, cPath, compilers[0], binPath, buildErr)) << buildErr;

    struct NegCase
    {
        const char* name;
        const char* source;
        const char* expectedCode;
    };

    const NegCase cases[] = {
        {"type_mismatch.stria", "module bad\nfn f() -> i32 { true }\n", "E_SEMA_TYPE_MISMATCH"},
        {"imm_assign.stria", "module bad\nfn f() {\n    let x = 1\n    x = 2\n}\n", "E_SEMA_IMMUTABLE_ASSIGN"},
        {"use_after_move.stria",
         "module bad\nfn eat(move s: String) {}\nfn f() needs Alloc {\n    let s = String.from_str(\"hi\")\n"
         "    eat(move s)\n    let _ = String.len(s)\n}\n",
         "E_SEMA_USE_AFTER_MOVE"},
        {"alias_conflict.stria",
         "module bad\nstruct Box { v: Vec[u8] }\nfn clash(in a: Box, inout b: Box) -> usize {\n"
         "    Vec.len(a.v) + Vec.len(b.v)\n}\nfn f() needs Alloc {\n    var b = Box.{ v: Vec.[u8].new() }\n"
         "    let _ = clash(b, inout b)\n}\n",
         "E_SEMA_ALIAS_CONFLICT"},
        {"missing_alloc.stria", "module bad\nfn f() {\n    let _ = String.from_str(\"no alloc\")\n}\n",
         "E_SEMA_MISSING_CAP"},
        {"view_escape.stria",
         "module bad\nfn bad() -> Str needs Alloc {\n    let s = String.from_str(\"local\")\n"
         "    String.as_str(s)\n}\n",
         "E_SEMA_VIEW_ESCAPE"},
        {"static_assert.stria", "module bad\nstatic_assert(1 + 1 == 3)\n", "E_SEMA_STATIC_ASSERT"},
        {"unknown_ident.stria", "module bad\nfn f() -> i32 { missing_var }\n", "E_SEMA_UNKNOWN_IDENT"},
        {"missing_mod.stria", "module bad\nimport does_not_exist\nfn main() {}\n", "E_MOD_NOT_FOUND"},
        {"if_view_escape.stria",
         "module bad\nfn f(p: Str, cond: bool) -> Str needs Alloc {\n"
         "    let s = String.from_str(\"local\")\n    if cond { p } else { String.as_str(s) }\n}\n",
         "E_SEMA_VIEW_ESCAPE"},
        {"block_double_move.stria",
         "module bad\nfn f() needs Alloc {\n    let s = String.from_str(\"a\")\n"
         "    let _x = { s }\n    let _ = String.len(s)\n}\n",
         "E_SEMA_USE_AFTER_MOVE"},
        {"lambda_ret_mismatch.stria", "module bad\nfn f() {\n    let _g = |x: i32| -> i32 { true }\n}\n",
         "E_SEMA_TYPE_MISMATCH"},
        {"tail_linear_discard.stria", "module bad\nlinear struct Token { x: i32 }\nfn f() {\n    Token.{ x: 1 }\n}\n",
         "E_SEMA_LINEAR_DISCARD"},
        {"loop_backedge_move.stria",
         "module bad\nfn eat(move s: String) {}\nfn f() needs Alloc {\n    let s = String.from_str(\"loop\")\n"
         "    for _ in 0..2 {\n        eat(move s)\n    }\n}\n",
         "E_SEMA_USE_AFTER_MOVE"},
        {"post_mut_view_inv.stria",
         "module bad\nfn f() -> usize needs Alloc {\n    var s = String.from_str(\"abc\")\n"
         "    let v = String.as_str(s)\n    String.push_str(inout s, \"d\")\n    Slice.len(v)\n}\n",
         "E_SEMA_ALIAS_CONFLICT"},
        {"int_range.stria", "module bad\nfn f() -> u8 { 256u8 }\n", "E_SEMA_INT_RANGE"},
        {"neg_int_range.stria", "module bad\nfn f() -> i8 { -129i8 }\n", "E_SEMA_INT_RANGE"},
        {"alias_cycle.stria", "module bad\ntype A = B\ntype B = A\nfn f() {}\n", "E_SEMA_CYCLIC_TYPE"},
    };

    for (const auto& tc : cases) {
        const auto filePath = guard.path() / tc.name;
        if (!StriaTest::writeTextFile(filePath, tc.source)) {
            ADD_FAILURE() << "failed to write " << filePath;
            continue;
        }
        const ProcResult r = runCommand({binPath.string(), "check", filePath.string(), "--json"});
        EXPECT_NE(r.exitCode, 0) << tc.name << " stdout:\n" << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << tc.name << " stderr:\n" << r.stderrText;
        if (!isValidJson(r.stdoutText)) {
            ADD_FAILURE() << tc.name << " invalid JSON:\n" << r.stdoutText;
            continue;
        }
        EXPECT_NE(r.stdoutText.find("\"ok\":false"), std::string::npos) << r.stdoutText;
        EXPECT_NE(r.stdoutText.find(std::string("\"code\":\"") + tc.expectedCode + "\""), std::string::npos)
            << tc.name << " stdout:\n"
            << r.stdoutText;
    }

    // Verify positive regressions accepted cleanly by self-hosted Sema.
    struct PosCase
    {
        const char* name;
        const char* source;
    };
    const PosCase posCases[] = {
        {"nested_field_move.stria",
         "module ok\n@flat struct Inner { b: i32 }\n@flat struct Outer { a: Inner }\n"
         "fn make(move s: String) -> Outer {\n    let _ = String.len(s)\n    Outer.{ a: Inner.{ b: 7 } }\n}\n"
         "fn main() -> i32 needs Alloc {\n    let s = String.from_str(\"x\")\n    make(move s).a.b\n}\n"},
        {"generic_single_eval.stria",
         "module ok\nfn consume(move s: String) -> usize { String.len(s) }\nfn id[T](x: T) -> T { x }\n"
         "fn main() -> usize needs Alloc {\n    let s = String.from_str(\"abc\")\n    id(consume(move s))\n}\n"},
        {"reinit_moved_var.stria",
         "module ok\nfn eat(move s: String) {}\nfn main() -> usize needs Alloc {\n"
         "    var s = String.from_str(\"a\")\n    eat(move s)\n    s = String.from_str(\"b\")\n    String.len(s)\n}\n"},
        {"defer_move_read.stria",
         "module ok\nfn eat(move s: String) {}\nfn main() -> usize needs Alloc {\n"
         "    let s = String.from_str(\"defer\")\n    defer eat(move s)\n    String.len(s)\n}\n"},
        {"forward_alias_and_huge_exp.stria",
         "module ok\ntype A = B\ntype B = i32\nfn f(x: A) -> B { x }\nfn big() -> f64 { 1.0e9999999999 }\n"},
        {"negated_min_int_literals.stria",
         "module ok\nfn mins() {\n    let _a: i8 = -128i8\n    let _b: i16 = -32768i16\n"
         "    let _c: i32 = -2147483648i32\n    let _d: i64 = -9223372036854775808i64\n}\n"},
    };
    for (const auto& tc : posCases) {
        const auto filePath = guard.path() / tc.name;
        if (!StriaTest::writeTextFile(filePath, tc.source)) {
            ADD_FAILURE() << "failed to write " << filePath;
            continue;
        }
        const ProcResult r = runCommand({binPath.string(), "check", filePath.string(), "--json"});
        EXPECT_EQ(r.exitCode, 0) << tc.name << " stdout:\n" << r.stdoutText << "\nstderr:\n" << r.stderrText;
        EXPECT_TRUE(r.stderrText.empty()) << tc.name << " stderr:\n" << r.stderrText;
        if (!isValidJson(r.stdoutText)) {
            ADD_FAILURE() << tc.name << " invalid JSON:\n" << r.stdoutText;
            continue;
        }
        EXPECT_NE(r.stdoutText.find("\"ok\":true"), std::string::npos) << tc.name << " stdout:\n" << r.stdoutText;
    }

    // Verify ffi_modules quarantine violation inside a manifest package.
    {
        const auto qDir = guard.path() / "quarantine_pkg";
        const bool wroteManifest = StriaTest::writeTextFile(
            qDir / "stria.toml",
            "[package]\nname = \"qpkg\"\nentry = \"src/main.stria\"\nffi_modules = [\"sys/ffi\"]\n");
        const bool wroteMain = StriaTest::writeTextFile(qDir / "src" / "main.stria",
                                                        "module main\nfn main() {\n    trust(\"not allowed\") {}\n}\n");
        if (wroteManifest && wroteMain) {
            const ProcResult r = runCommand({binPath.string(), "check", qDir.string(), "--json"});
            EXPECT_NE(r.exitCode, 0) << r.stdoutText;
            EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
            if (isValidJson(r.stdoutText)) {
                EXPECT_NE(r.stdoutText.find("\"ok\":false"), std::string::npos) << r.stdoutText;
                EXPECT_NE(r.stdoutText.find("\"code\":\"E_SEMA_FFI_QUARANTINE\""), std::string::npos) << r.stdoutText;
            } else {
                ADD_FAILURE() << "invalid JSON for quarantine_pkg:\n" << r.stdoutText;
            }
        } else {
            ADD_FAILURE() << "failed to write quarantine_pkg fixtures";
        }
    }

    // Verify cyclic module import detection.
    {
        const auto cDir = guard.path() / "cycle_pkg";
        const bool wroteA = StriaTest::writeTextFile(cDir / "a.stria", "module a\nimport b\nfn main() {}\n");
        const bool wroteB = StriaTest::writeTextFile(cDir / "b.stria", "module b\nimport a\n");
        if (wroteA && wroteB) {
            const ProcResult r = runCommand({binPath.string(), "check", (cDir / "a.stria").string(), "--json"});
            EXPECT_NE(r.exitCode, 0) << r.stdoutText;
            EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
            if (isValidJson(r.stdoutText)) {
                EXPECT_NE(r.stdoutText.find("\"ok\":false"), std::string::npos) << r.stdoutText;
                EXPECT_NE(r.stdoutText.find("\"code\":\"E_MOD_CYCLE\""), std::string::npos) << r.stdoutText;
            } else {
                ADD_FAILURE() << "invalid JSON for cycle_pkg:\n" << r.stdoutText;
            }
        } else {
            ADD_FAILURE() << "failed to write cycle_pkg fixtures";
        }
    }
}

} // namespace SelfHostSemaDetail
