// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "Sema.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace {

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

std::vector<std::filesystem::path> collectStriaFiles(const std::filesystem::path& dir)
{
    std::vector<std::filesystem::path> out;
    std::error_code ec;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dir, ec)) {
        if (ec) {
            break;
        }
        if (entry.is_regular_file() && entry.path().extension() == ".stria") {
            out.push_back(entry.path());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

// Validates strict RFC 8259 JSON syntax for self-hosted CLI responses.
class JsonSyntaxChecker
{
public:
    explicit JsonSyntaxChecker(std::string_view input)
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
    JsonSyntaxChecker checker(text);
    return checker.parseAll();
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

TEST(SelfHostFrontendTest, InlineUnitTestsPassCleanly)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_unit");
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
    EXPECT_NE(res.stdoutText.find("PASS main::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
}

TEST(SelfHostFrontendTest, StrictGccAndClangBuildAndParseAllRepoStriaFiles)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_corpus");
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
    const auto compilerFiles = collectStriaFiles(root / "compiler" / "src");
    const auto exampleFiles = collectStriaFiles(root / "examples");
    const auto stdFiles = collectStriaFiles(root / "std");
    ASSERT_FALSE(compilerFiles.empty());
    ASSERT_FALSE(exampleFiles.empty());
    ASSERT_FALSE(stdFiles.empty());

    std::vector<std::filesystem::path> allFiles;
    allFiles.insert(allFiles.end(), compilerFiles.begin(), compilerFiles.end());
    allFiles.insert(allFiles.end(), exampleFiles.begin(), exampleFiles.end());
    allFiles.insert(allFiles.end(), stdFiles.begin(), stdFiles.end());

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

        std::vector<std::string> checkArgs = {binPath.string(), "check-syntax", "--json"};
        for (const auto& f : allFiles) {
            checkArgs.push_back(f.string());
        }
        const ProcResult checkRes = runCommand(checkArgs);
        EXPECT_EQ(checkRes.exitCode, 0) << cc << " stdout:\n"
                                        << checkRes.stdoutText << "\nstderr:\n"
                                        << checkRes.stderrText;
        EXPECT_TRUE(checkRes.stderrText.empty()) << cc << " stderr:\n" << checkRes.stderrText;
        if (isValidJson(checkRes.stdoutText)) {
            EXPECT_NE(checkRes.stdoutText.find("\"ok\":true"), std::string::npos) << checkRes.stdoutText;
            EXPECT_NE(checkRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << checkRes.stdoutText;
            EXPECT_EQ(extractJsonUint(checkRes.stdoutText, "files"), allFiles.size()) << checkRes.stdoutText;
            EXPECT_GT(extractJsonUint(checkRes.stdoutText, "tokens"), 1000ULL) << checkRes.stdoutText;
            EXPECT_GT(extractJsonUint(checkRes.stdoutText, "nodes"), 1000ULL) << checkRes.stdoutText;
            EXPECT_GT(extractJsonUint(checkRes.stdoutText, "decls"), 50ULL) << checkRes.stdoutText;
        } else {
            ADD_FAILURE() << cc << " invalid JSON:\n" << checkRes.stdoutText;
        }

        const auto parserFile = root / "compiler" / "src" / "parser.stria";
        const ProcResult lexRes = runCommand({binPath.string(), "lex", parserFile.string(), "--json"});
        EXPECT_EQ(lexRes.exitCode, 0) << cc << " stderr:\n" << lexRes.stderrText;
        if (isValidJson(lexRes.stdoutText)) {
            EXPECT_NE(lexRes.stdoutText.find("\"ok\":true"), std::string::npos) << lexRes.stdoutText;
            EXPECT_GT(extractJsonUint(lexRes.stdoutText, "tokens"), 1000ULL) << lexRes.stdoutText;
        } else {
            ADD_FAILURE() << cc << " invalid lex JSON:\n" << lexRes.stdoutText;
        }

        const ProcResult parseRes = runCommand({binPath.string(), "parse", parserFile.string(), "--json"});
        EXPECT_EQ(parseRes.exitCode, 0) << cc << " stderr:\n" << parseRes.stderrText;
        if (isValidJson(parseRes.stdoutText)) {
            EXPECT_NE(parseRes.stdoutText.find("\"ok\":true"), std::string::npos) << parseRes.stdoutText;
            EXPECT_GT(extractJsonUint(parseRes.stdoutText, "nodes"), 1000ULL) << parseRes.stdoutText;
        } else {
            ADD_FAILURE() << cc << " invalid parse JSON:\n" << parseRes.stdoutText;
        }
    }
}

TEST(SelfHostFrontendTest, RejectsMalformedInputsWithStructuredJsonDiagnostics)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_neg");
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

    struct BadCase
    {
        const char* name;
        const char* source;
        const char* expectedCode;
    };
    const BadCase cases[] = {
        {"lifetime.stria", "module bad\nfn f(x: 'a) {}\n", "E_PRIOR_RUST_LIFETIME"},
        {"prec.stria", "module bad\nfn f(a: u32, b: u32, c: u32) -> bool { a & b == c }\n", "E_PRECEDENCE_MIX"},
        {"unterm.stria", "module bad\nconst S: Str = \"unterminated\n", "E_LEX_UNTERMINATED_STRING"},
        {"escape.stria", "module bad\nconst S: Str = \"\\xZZ\"\n", "E_LEX_INVALID_ESCAPE"},
        {"logic_and.stria", "module bad\nfn f(a: bool, b: bool) -> bool { a && b }\n", "E_PRIOR_LOGICAL_AND"},
        {"logic_or.stria", "module bad\nfn f(a: bool, b: bool) -> bool { a || b }\n", "E_PRIOR_LOGICAL_OR"},
        {"param_comma.stria", "module bad\nfn f(a: i32 b: i32) {}\n", "E_PARSE_EXPECTED"},
        {"syntax.stria", "fn missing_module_header() {\n", "E_PARSE_EXPECTED_MODULE"},
    };

    for (const auto& tc : cases) {
        const auto filePath = guard.path() / tc.name;
        ASSERT_TRUE(StriaTest::writeTextFile(filePath, tc.source));
        const ProcResult r = runCommand({binPath.string(), "parse", filePath.string(), "--json"});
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
        EXPECT_NE(r.stdoutText.find("\"severity\":\"error\""), std::string::npos) << r.stdoutText;
        EXPECT_NE(r.stdoutText.find("\"span\":{"), std::string::npos) << r.stdoutText;
    }

    // Verify mixed `&&` and `||` reports all three diagnostics.
    {
        const auto mixPath = guard.path() / "logic_mix.stria";
        ASSERT_TRUE(
            StriaTest::writeTextFile(mixPath, "module bad\nfn f(a: bool, b: bool, c: bool) -> bool { a && b || c }\n"));
        const ProcResult r = runCommand({binPath.string(), "parse", mixPath.string(), "--json"});
        EXPECT_NE(r.exitCode, 0) << "stdout:\n" << r.stdoutText << "\nstderr:\n" << r.stderrText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        if (isValidJson(r.stdoutText)) {
            EXPECT_NE(r.stdoutText.find("\"code\":\"E_PRIOR_LOGICAL_AND\""), std::string::npos) << r.stdoutText;
            EXPECT_NE(r.stdoutText.find("\"code\":\"E_PRIOR_LOGICAL_OR\""), std::string::npos) << r.stdoutText;
            EXPECT_NE(r.stdoutText.find("\"code\":\"E_PRECEDENCE_MIX\""), std::string::npos) << r.stdoutText;
        } else {
            ADD_FAILURE() << "logic_mix invalid JSON:\n" << r.stdoutText;
        }
    }

    const ProcResult missingRes =
        runCommand({binPath.string(), "parse", (guard.path() / "does_not_exist.stria").string(), "--json"});
    EXPECT_NE(missingRes.exitCode, 0) << "stdout:\n" << missingRes.stdoutText << "\nstderr:\n" << missingRes.stderrText;
    EXPECT_TRUE(missingRes.stderrText.empty()) << missingRes.stderrText;
    if (isValidJson(missingRes.stdoutText)) {
        EXPECT_NE(missingRes.stdoutText.find("\"code\":\"E_IO_READ\""), std::string::npos) << missingRes.stdoutText;
    } else {
        ADD_FAILURE() << "missing file invalid JSON:\n" << missingRes.stdoutText;
    }
}

TEST(SelfHostFrontendTest, InBorrowViewReturnAndTrigraphEmissionRegressions)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_in_borrow_reg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Explicit `in` borrows owning structs by const pointer, returns sub-sliced views, and coerces ABI-equal fn types.
    // This test also covers generic `in` parameters, cap methods, and C11 trigraph sequences.
    const auto okSrc = guard.path() / "ok.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(okSrc, R"stria(
module ok_reg

struct Store {
    data: Vec[u8],
}

cap Measurer {
    fn measure(in s: String) -> usize
}

fn measure_impl(in s: String) -> usize {
    String.len(s)
}

fn measure_via_cap(in s: String) -> usize needs Measurer {
    Measurer.measure(s)
}

fn peek[T](in x: T) -> usize {
    1usize
}

fn add_one(in x: i32) -> i32 {
    x + 1
}

fn apply_i32(f: fn(i32) -> i32, v: i32) -> i32 {
    f(v)
}

fn slice_head(in st: Store, n: usize) -> Str {
    let all = Vec.as_slice(st.data)
    Slice.sub(all, 0usize, n)
}

fn check_len(in st: Store) -> usize {
    Vec.len(st.data)
}

fn append_and_read(inout st: Store, extra: Str) -> usize needs Alloc {
    let before = check_len(st)
    Vec.extend_from_slice(inout st.data, extra)
    before + check_len(st)
}

fn main() -> i32 needs Alloc {
    var st = Store.{ data: Vec.[u8].new() }
    let sum = append_and_read(inout st, "'??'??=??/")
    assert(sum == 10usize)
    let head = slice_head(st, 4usize)
    assert(head == "'??'")
    assert(Slice.len(head) == 4usize)
    assert(check_len(st) == 10usize)

    let s = String.from_str("hello")
    assert(peek(s) == 1usize)
    assert(String.len(s) == 5usize)
    with Measurer = Measurer.{ measure: measure_impl } {
        assert(measure_via_cap(s) == 5usize)
    }
    assert(String.len(s) == 5usize)

    let fn_explicit: fn(in i32) -> i32 = add_one
    let fn_plain: fn(i32) -> i32 = fn_explicit
    assert(apply_i32(fn_plain, 41) == 42)
    0
}
)stria"));

    const auto cOut = guard.path() / "ok.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", okSrc.string(), "-o", cOut.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto bin = guard.path() / ("ok_bin_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall",       "-Wextra", "-Wpedantic",
            "-Werror",    "-O2",      cOut.string(), "-o",      bin.string(),
        };
        addActiveSanitizerFlags(ccArgs);
        const ProcResult ccRes = runCommand(ccArgs);
        EXPECT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        if (ccRes.exitCode != 0) {
            continue;
        }
        const ProcResult runRes = runCommand({bin.string()});
        EXPECT_EQ(runRes.exitCode, 0) << compilers[i] << ":\n" << runRes.stderrText;
    }

    // Verify Sema rejects invalid moves, aliasing, and temporary view borrows on `in` parameters.
    auto checkHasCode = [](std::string_view src, std::string_view expectedCode) {
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        Stria::AstPool ast;
        const auto fid = sources.addFile("neg.stria", std::string(src));
        const auto toks = Stria::lexFile(fid, sources, strings, diags);
        const auto root = Stria::parseFile(toks, sources, strings, ast, diags);
        if (!diags.hasErrors()) {
            (void)Stria::checkModule(ast, root, strings, diags);
        }
        bool found = false;
        for (const auto& d : diags.diagnostics()) {
            if (d.code == expectedCode) {
                found = true;
                break;
            }
        }
        EXPECT_TRUE(found) << "expected " << expectedCode << ", got:\n" << diags.renderHuman(sources);
    };

    checkHasCode(R"stria(
module t
struct Box { v: Vec[u8] }
fn read_box(in b: Box) -> usize { Vec.len(b.v) }
fn main() needs Alloc {
    let b = Box.{ v: Vec.[u8].new() }
    let _ = read_box(move b)
}
)stria",
                 "E_SEMA_MOVE_INTO_IN");

    checkHasCode(R"stria(
module t
struct Box { v: Vec[u8] }
fn consume_box(move b: Box) { let _ = Vec.len(b.v) }
fn bad(in b: Box) {
    consume_box(move b)
}
)stria",
                 "E_SEMA_MOVE_FROM_IN");

    checkHasCode(R"stria(
module t
fn as_view(in s: String) -> Str { String.as_str(s) }
fn main() needs Alloc {
    let _ = as_view(String.from_str("hello"))
}
)stria",
                 "E_SEMA_TEMP_TABLE_SLICE");

    checkHasCode(R"stria(
module t
fn peek_str[T](in x: T) -> Str { "ok" }
fn main() needs Alloc {
    let _ = peek_str(String.from_str("hello"))
}
)stria",
                 "E_SEMA_TEMP_TABLE_SLICE");

    checkHasCode(R"stria(
module t
fn peek[T](in x: T) -> usize { 1usize }
fn main() needs Alloc {
    let s = String.from_str("hello")
    let _ = peek(move s)
}
)stria",
                 "E_SEMA_MOVE_INTO_IN");

    checkHasCode(R"stria(
module t
struct Box { v: Vec[u8] }
fn bad_alias(in a: Box, inout b: Box) -> usize { Vec.len(a.v) + Vec.len(b.v) }
fn main() needs Alloc {
    var b = Box.{ v: Vec.[u8].new() }
    let _ = bad_alias(b, inout b)
}
)stria",
                 "E_SEMA_ALIAS_CONFLICT");

    checkHasCode(R"stria(
module t
fn bad_mut_slice_alias(inout v: view mut [u8]) {
    let ro = Slice.as_view(v)
    let _ = Slice.copy(inout v, ro)
}
)stria",
                 "E_SEMA_ALIAS_CONFLICT");
}

} // namespace
