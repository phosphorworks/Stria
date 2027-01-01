// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cctype>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace SelfHostSemaDetail {

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

using StriaSelfHost::extractJsonUint;
using StriaTest::ProcResult;
using StriaTest::runCommand;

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

// Strict GCC, Clang, and ASan gen1/gen2 C11 builds are verified in SelfHostBootstrapTest.
TEST(SelfHostSemaTest, SelfChecksCompilerPackageAndRepoExamples)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const auto root = std::filesystem::path(STRIA_SOURCE_DIR);
    const std::vector<std::filesystem::path> targets = {
        root / "compiler",
        root / "examples" / "hello.stria",
        root / "examples" / "particles.stria",
        root / "examples" / "containers_arena.stria",
    };

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& binPath = selfHost->native;

    for (size_t ti = 0; ti < targets.size(); ++ti) {
        const ProcResult checkRes = runCommand({binPath.string(), "check", targets[ti].string(), "--json"});
        EXPECT_EQ(checkRes.exitCode, 0) << "target=" << targets[ti] << "\nstdout:\n"
                                        << checkRes.stdoutText << "\nstderr:\n"
                                        << checkRes.stderrText;
        EXPECT_TRUE(checkRes.stderrText.empty()) << "stderr:\n" << checkRes.stderrText;
        if (!isValidJson(checkRes.stdoutText)) {
            ADD_FAILURE() << "invalid JSON for " << targets[ti] << ":\n" << checkRes.stdoutText;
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

TEST(SelfHostSemaTest, RejectsSemanticOwnershipCapabilityAndQuarantineErrors)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_sema_neg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& binPath = selfHost->native;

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
        {"forward_shader_handle_struct.stria",
         "module bad\nstruct Outer { inner: Inner }\nstruct Inner { tex: Sampler2D }\n"
         "fn bad_cpu(in o: Outer) {}\nfn main() {}\n",
         "E_SEMA_GPU_STAGE"},
        {"bad_match_partial_move.stria",
         "module bad_mpm\n"
         "struct Tracked { buf: Vec[u8] }\n"
         "enum Runtime { Live(Tracked), Null }\n"
         "struct System { runtime: Runtime }\n"
         "fn bad(in self: System) -> usize {\n"
         "    match self.runtime {\n"
         "        .Live(t) => Vec.len(t.buf),\n"
         "        .Null => 0usize,\n"
         "    }\n"
         "}\n",
         "E_SEMA_PARTIAL_MOVE"},
        {"bad_match_move_from_in.stria",
         "module bad_mmi\n"
         "struct Tracked { buf: Vec[u8] }\n"
         "enum Runtime { Live(Tracked), Null }\n"
         "fn bad(in r: Runtime) -> usize {\n"
         "    match r {\n"
         "        .Live(t) => Vec.len(t.buf),\n"
         "        .Null => 0usize,\n"
         "    }\n"
         "}\n",
         "E_SEMA_MOVE_FROM_IN"},
        {"bad_match_move_from_inout.stria",
         "module bad_mmio\n"
         "struct Tracked { buf: Vec[u8] }\n"
         "enum Runtime { Live(Tracked), Null }\n"
         "fn bad(inout r: Runtime) -> usize {\n"
         "    match r {\n"
         "        .Live(t) => Vec.len(t.buf),\n"
         "        .Null => 0usize,\n"
         "    }\n"
         "}\n",
         "E_SEMA_MOVE_FROM_INOUT"},
        {"bad_match_uam_after_owning.stria",
         "module bad_muam\n"
         "struct Tracked { buf: Vec[u8] }\n"
         "enum Runtime { Live(Tracked), Null }\n"
         "fn bad() -> bool needs Alloc {\n"
         "    let r = Runtime.Live(Tracked.{ buf: Vec.[u8].new() })\n"
         "    let _ = match r {\n"
         "        .Live(t) => Vec.len(t.buf),\n"
         "        .Null => 0usize,\n"
         "    }\n"
         "    match r {\n"
         "        .Live(_) => true,\n"
         "        .Null => false,\n"
         "    }\n"
         "}\n",
         "E_SEMA_USE_AFTER_MOVE"},
        {"bad_match_linear_move_wild.stria",
         "module bad_mlmw\n"
         "linear struct Tok { id: i32 }\n"
         "linear enum LinJob { Active(Tok), Idle }\n"
         "fn bad(move j: LinJob) -> bool {\n"
         "    match move j {\n"
         "        .Active(_) => true,\n"
         "        .Idle => false,\n"
         "    }\n"
         "}\n",
         "E_SEMA_LINEAR_DISCARD"},
        {"bad_match_borrow_after_move.stria",
         "module bad_mbam\n"
         "struct Tracked { buf: Vec[u8] }\n"
         "enum Runtime { Live(Tracked), Null }\n"
         "fn bad() -> bool needs Alloc {\n"
         "    let r = Runtime.Live(Tracked.{ buf: Vec.[u8].new() })\n"
         "    let _ = move r\n"
         "    match r {\n"
         "        .Live(_) => true,\n"
         "        .Null => false,\n"
         "    }\n"
         "}\n",
         "E_SEMA_USE_AFTER_MOVE"},
        {"bad_match_guard_mutate_scrut.stria",
         "module bad_mgms\n"
         "struct Tracked { buf: Vec[u8] }\n"
         "enum Runtime { Live(Tracked), Null }\n"
         "fn bad() -> bool needs Alloc {\n"
         "    var r = Runtime.Live(Tracked.{ buf: Vec.[u8].new() })\n"
         "    match r {\n"
         "        .Live(_) if {\n"
         "            r = Runtime.Null\n"
         "            true\n"
         "        } => true,\n"
         "        _ => false,\n"
         "    }\n"
         "}\n",
         "E_SEMA_ALIAS_CONFLICT"},
        {"bad_match_guard_mutate_vec.stria",
         "module bad_mgmv\n"
         "struct Tracked { buf: Vec[u8] }\n"
         "enum Runtime { Live(Tracked), Null }\n"
         "fn bad() -> bool needs Alloc {\n"
         "    var v = Vec.[Runtime].new()\n"
         "    Vec.push(inout v, Runtime.Live(Tracked.{ buf: Vec.[u8].new() }))\n"
         "    match v[0usize] {\n"
         "        .Live(_) if {\n"
         "            Vec.push(inout v, Runtime.Null)\n"
         "            true\n"
         "        } => true,\n"
         "        _ => false,\n"
         "    }\n"
         "}\n",
         "E_SEMA_ALIAS_CONFLICT"},
        {"bad_match_guard_mutate_slice_owner.stria",
         "module bad_mgmso\n"
         "struct Tracked { buf: Vec[u8] }\n"
         "enum Runtime { Live(Tracked), Null }\n"
         "fn bad() -> bool needs Alloc {\n"
         "    var v = Vec.[Runtime].new()\n"
         "    Vec.push(inout v, Runtime.Live(Tracked.{ buf: Vec.[u8].new() }))\n"
         "    let s = Vec.as_slice(v)\n"
         "    match s[0usize] {\n"
         "        .Live(_) if {\n"
         "            Vec.push(inout v, Runtime.Null)\n"
         "            true\n"
         "        } => true,\n"
         "        _ => false,\n"
         "    }\n"
         "}\n",
         "E_SEMA_ALIAS_CONFLICT"},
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

TEST(SelfHostSemaTest, PreservesPerFunctionLocalStateAndTypePropCacheAcrossFunctions)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_sema_perf_reg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& binPath = selfHost->native;

    struct NegCase
    {
        const char* name;
        const char* source;
        const char* expectedCode;
        const char* secondExpectedCode;
    };

    const NegCase negCases[] = {
        {"bad_linear_branch.stria",
         "module t\n"
         "linear struct Token { id: i32 }\n"
         "fn consume(move tok: Token) {\n"
         "    let _ = Token.unpack(move tok)\n"
         "}\n"
         "fn warmup1() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    let c = 3i32\n"
         "    let d = 4i32\n"
         "    a + b + c + d\n"
         "}\n"
         "fn warmup2(x: i32) -> i32 {\n"
         "    if x > 0i32 and x < 10i32 {\n"
         "        let y = x + 1i32\n"
         "        y\n"
         "    } else {\n"
         "        let z = x - 1i32\n"
         "        z\n"
         "    }\n"
         "}\n"
         "fn bad_linear_branch(cond: bool) {\n"
         "    let tok = Token.{ id: 7i32 }\n"
         "    if cond {\n"
         "        consume(move tok)\n"
         "    }\n"
         "    consume(move tok)\n"
         "}\n",
         "E_SEMA_LINEAR_BRANCH_MISMATCH", nullptr},
        {"bad_loop_move.stria",
         "module t\n"
         "struct Boxed { v: i32 }\n"
         "fn take(move b: Boxed) { let _ = b.v }\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_loop_move() {\n"
         "    let b = Boxed.{ v: 1i32 }\n"
         "    for _ in 0i32..3i32 {\n"
         "        take(move b)\n"
         "    }\n"
         "}\n",
         "E_SEMA_USE_AFTER_MOVE", nullptr},
        {"bad_branch_borrow.stria",
         "module t\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_branch_borrow(cond: bool) needs Alloc {\n"
         "    var xs = Vec.[i32].new()\n"
         "    Vec.push(inout xs, 1i32)\n"
         "    let view_xs = Vec.as_slice(xs)\n"
         "    if cond {\n"
         "        Vec.push(inout xs, 2i32)\n"
         "    }\n"
         "    let _ = view_xs[0usize]\n"
         "}\n",
         "E_SEMA_ALIAS_CONFLICT", nullptr},
        {"bad_errdefer_after_move.stria",
         "module t\n"
         "struct Err { code: i32 }\n"
         "linear struct Token { id: i32 }\n"
         "fn consume(move tok: Token) {\n"
         "    let _ = Token.unpack(move tok)\n"
         "}\n"
         "fn step() fails Err {\n"
         "    fail Err.{ code: 1i32 }\n"
         "}\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_errdefer_after_move() fails Err {\n"
         "    let tok = Token.{ id: 9i32 }\n"
         "    errdefer consume(move tok)\n"
         "    consume(move tok)\n"
         "    step()?\n"
         "}\n",
         "E_SEMA_DEFER_USE_AFTER_MOVE", nullptr},
        {"bad_defer_invalidated_borrow.stria",
         "module t\n"
         "fn use_slice(s: view [i32]) -> usize { Slice.len(s) }\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_defer_invalidated_borrow() needs Alloc {\n"
         "    var xs = Vec.[i32].new()\n"
         "    Vec.push(inout xs, 1i32)\n"
         "    let view_xs = Vec.as_slice(xs)\n"
         "    defer { let _ = use_slice(view_xs) }\n"
         "    Vec.push(inout xs, 2i32)\n"
         "}\n",
         "E_SEMA_ALIAS_CONFLICT", nullptr},
        {"bad_closure_move.stria",
         "module t\n"
         "struct Boxed { v: i32 }\n"
         "fn take(move b: Boxed) { let _ = b.v }\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_closure_move() {\n"
         "    let b = Boxed.{ v: 5i32 }\n"
         "    let f: par fn once() = par || { take(move b) }\n"
         "    let _ = b.v\n"
         "    f()\n"
         "}\n",
         "E_SEMA_USE_AFTER_MOVE", nullptr},
        {"flat_enum_forward_cache.stria",
         "module t\n"
         "@flat\n"
         "enum Tag { Hold(Outer) }\n"
         "@flat\n"
         "struct Outer { inner: Inner }\n"
         "struct Inner { items: Vec[i32] }\n"
         "fn main() {}\n",
         "E_SEMA_LAYOUT_INVALID", "E_SEMA_NOT_PLAIN"},
        {"flat_enum_non_flat_payload.stria",
         "module t\n"
         "struct Inner { items: Vec[i32] }\n"
         "@flat\n"
         "enum Tag { Hold(Inner) }\n"
         "fn main() {}\n",
         "E_SEMA_LAYOUT_INVALID", nullptr},
        {"bad_return_defer_borrow.stria",
         "module t\n"
         "fn use_slice(s: view [i32]) -> usize { Slice.len(s) }\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_return_defer_borrow() needs Alloc {\n"
         "    var xs = Vec.[i32].new()\n"
         "    Vec.push(inout xs, 1i32)\n"
         "    let view_xs = Vec.as_slice(xs)\n"
         "    defer { let _ = use_slice(view_xs) }\n"
         "    Vec.push(inout xs, 2i32)\n"
         "    return\n"
         "}\n",
         "E_SEMA_ALIAS_CONFLICT", nullptr},
        {"bad_break_defer_uam.stria",
         "module t\n"
         "fn eat(move s: String) { let _ = String.len(s) }\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_break_defer_uam() needs Alloc {\n"
         "    let s = String.from_str(\"abc\")\n"
         "    for _ in 0i32..3i32 {\n"
         "        defer { let _ = String.len(s) }\n"
         "        eat(move s)\n"
         "        break\n"
         "    }\n"
         "}\n",
         "E_SEMA_DEFER_USE_AFTER_MOVE", nullptr},
        {"bad_double_errdefer_move.stria",
         "module t\n"
         "struct Err { code: i32 }\n"
         "linear struct Token { id: i32 }\n"
         "fn consume(move tok: Token) {\n"
         "    let _ = Token.unpack(move tok)\n"
         "}\n"
         "fn step() fails Err {\n"
         "    fail Err.{ code: 1i32 }\n"
         "}\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_double_errdefer_move() fails Err {\n"
         "    let tok = Token.{ id: 9i32 }\n"
         "    errdefer consume(move tok)\n"
         "    errdefer consume(move tok)\n"
         "    step()?\n"
         "    consume(move tok)\n"
         "}\n",
         "E_SEMA_DEFER_USE_AFTER_MOVE", nullptr},
        {"bad_defer_read_after_move.stria",
         "module t\n"
         "fn eat(move s: String) { let _ = String.len(s) }\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_defer_read_after_move() needs Alloc {\n"
         "    let s = String.from_str(\"abc\")\n"
         "    defer { let _ = String.len(s) }\n"
         "    eat(move s)\n"
         "}\n",
         "E_SEMA_DEFER_USE_AFTER_MOVE", nullptr},
        {"bad_nested_defer_inner_local_uam.stria",
         "module t\n"
         "fn eat(move s: String) { let _ = String.len(s) }\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn bad_nested_defer_inner_local_uam() needs Alloc {\n"
         "    defer {\n"
         "        let s = String.from_str(\"x\")\n"
         "        defer eat(move s)\n"
         "        eat(move s)\n"
         "    }\n"
         "}\n",
         "E_SEMA_DEFER_USE_AFTER_MOVE", nullptr},
        {"flat_struct_forward_cache_inv.stria",
         "module t\n"
         "@flat\n"
         "struct Outer { inner: Inner }\n"
         "@flat\n"
         "struct Inner { items: Vec[i32] }\n"
         "fn take(move o: Outer) { let _ = Vec.len(o.inner.items) }\n"
         "fn main() needs Alloc {\n"
         "    let o = Outer.{ inner: Inner.{ items: Vec.[i32].new() } }\n"
         "    take(move o)\n"
         "    let _ = Vec.len(o.inner.items)\n"
         "}\n",
         "E_SEMA_NOT_PLAIN", "E_SEMA_USE_AFTER_MOVE"},
        {"generic_holder_uam.stria",
         "module t\n"
         "struct Box[T] { val: T }\n"
         "struct Holder[T] { first: Box[T], second: Vec[T] }\n"
         "fn take(move h: Holder[i32]) { let _ = h.first.val }\n"
         "fn main() needs Alloc {\n"
         "    let h = Holder.[i32].{ first: Box.[i32].{ val: 1i32 }, second: Vec.[i32].new() }\n"
         "    take(move h)\n"
         "    let _ = h.first.val\n"
         "}\n",
         "E_SEMA_USE_AFTER_MOVE", nullptr},
    };

    for (const auto& tc : negCases) {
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
        EXPECT_NE(r.stdoutText.find("\"ok\":false"), std::string::npos) << tc.name << " stdout:\n" << r.stdoutText;
        EXPECT_NE(r.stdoutText.find(std::string("\"code\":\"") + tc.expectedCode + "\""), std::string::npos)
            << tc.name << " stdout:\n"
            << r.stdoutText;
        if (tc.secondExpectedCode != nullptr) {
            EXPECT_NE(r.stdoutText.find(std::string("\"code\":\"") + tc.secondExpectedCode + "\""), std::string::npos)
                << tc.name << " stdout:\n"
                << r.stdoutText;
        }
    }

    struct PosCase
    {
        const char* name;
        const char* source;
    };

    const PosCase posCases[] = {
        {"defer_consumes_linear.stria",
         "module t\n"
         "linear struct Token { id: i32 }\n"
         "fn consume(move tok: Token) {\n"
         "    let _ = Token.unpack(move tok)\n"
         "}\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn defer_consumes_linear() {\n"
         "    let tok = Token.{ id: 9i32 }\n"
         "    defer consume(move tok)\n"
         "}\n"},
        {"generic_holder_ok.stria",
         "module t\n"
         "struct Box[T] { val: T }\n"
         "struct Holder[T] { first: Box[T], second: Vec[T] }\n"
         "fn take(move h: Holder[i32]) { let _ = h.first.val }\n"
         "fn main() needs Alloc {\n"
         "    let h = Holder.[i32].{ first: Box.[i32].{ val: 1i32 }, second: Vec.[i32].new() }\n"
         "    take(move h)\n"
         "}\n"},
        {"lambda_inside_outer_errdefer_ok.stria",
         "module t\n"
         "struct Err { code: i32 }\n"
         "linear struct Token { id: i32 }\n"
         "fn consume(move tok: Token) {\n"
         "    let _ = Token.unpack(move tok)\n"
         "}\n"
         "fn step() fails Err {\n"
         "    fail Err.{ code: 1i32 }\n"
         "}\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn ok_lambda_with_outer_errdefer() fails Err {\n"
         "    let tok = Token.{ id: 9i32 }\n"
         "    errdefer consume(move tok)\n"
         "    consume(move tok)\n"
         "    let f: fn() fails Err = || fails Err {\n"
         "        step()?\n"
         "    }\n"
         "    let _ = f\n"
         "}\n"},
        {"nested_defer_in_errdefer_ok.stria",
         "module t\n"
         "struct Err { code: i32 }\n"
         "fn use_slice(s: view [i32]) -> usize { Slice.len(s) }\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn ok_nested_defer_in_errdefer() needs Alloc fails Err {\n"
         "    var xs = Vec.[i32].new()\n"
         "    Vec.push(inout xs, 1i32)\n"
         "    let view_xs = Vec.as_slice(xs)\n"
         "    errdefer {\n"
         "        defer { let _ = use_slice(view_xs) }\n"
         "    }\n"
         "    Vec.push(inout xs, 2i32)\n"
         "}\n"},
        {"nested_defer_consumes_inner_linear_ok.stria",
         "module t\n"
         "linear struct Token { id: i32 }\n"
         "fn consume(move tok: Token) {\n"
         "    let _ = Token.unpack(move tok)\n"
         "}\n"
         "fn filler() -> i32 {\n"
         "    let a = 1i32\n"
         "    let b = 2i32\n"
         "    a + b\n"
         "}\n"
         "fn ok_nested_defer_consumes_inner_linear() {\n"
         "    defer {\n"
         "        let tok = Token.{ id: 1i32 }\n"
         "        defer consume(move tok)\n"
         "    }\n"
         "}\n"},
        {"ok_match_borrow_enum_and_linear.stria",
         "module ok_mbel\n"
         "struct Tracked { buf: Vec[u8] }\n"
         "enum Runtime { Live(Tracked, u32), Null }\n"
         "struct Inner { runtime: Runtime }\n"
         "struct System { runtime: Runtime, inner: Inner }\n"
         "linear struct Tok { id: i32 }\n"
         "linear enum LinJob { Active(Tok), Idle }\n"
         "fn is_live(in self: System) -> bool {\n"
         "    match self.runtime {\n"
         "        .Live(_, _) => true,\n"
         "        _ => false,\n"
         "    }\n"
         "}\n"
         "fn live_id(in self: System) -> u32 {\n"
         "    match self.runtime {\n"
         "        .Live(_, id) if id > 0u32 => id,\n"
         "        _ => 0u32,\n"
         "    }\n"
         "}\n"
         "fn is_live_inout(inout self: System) -> bool {\n"
         "    match self.runtime {\n"
         "        .Live(_, _) => true,\n"
         "        _ => false,\n"
         "    }\n"
         "}\n"
         "fn is_inner_live(in self: System) -> bool {\n"
         "    match self.inner.runtime {\n"
         "        .Live(_, _) => true,\n"
         "        _ => false,\n"
         "    }\n"
         "}\n"
         "fn check_local_still_live() -> bool needs Alloc {\n"
         "    let r = Runtime.Live(Tracked.{ buf: Vec.[u8].new() }, 7u32)\n"
         "    let ok = match r {\n"
         "        .Live(_, id) => id == 7u32,\n"
         "        .Null => false,\n"
         "    }\n"
         "    let again = match r {\n"
         "        .Live(_, _) => true,\n"
         "        .Null => false,\n"
         "    }\n"
         "    ok and again\n"
         "}\n"
         "fn is_job_active(in j: LinJob) -> bool {\n"
         "    match j {\n"
         "        .Active(_) => true,\n"
         "        .Idle => false,\n"
         "    }\n"
         "}\n"},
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
}

TEST(SelfHostSemaTest, TempViewBorrowRejectionAndPlaceParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::string binPath = selfHost->native.string();
    const std::string bootBin = STRIA_BOOTSTRAP_BIN_PATH;

    const auto dir = StriaTest::makeUniqueTempDir("stria_selfhost_temp_view_");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    struct NegCase
    {
        const char* name;
        const char* source;
    };
    const std::vector<NegCase> negCases = {
        {"string_as_str_temp.stria",
         "module t\n"
         "fn make_s() -> String needs Alloc { String.from_str(\"hi\") }\n"
         "fn f() -> usize needs Alloc { Slice.len(String.as_str(make_s())) }\n"},
        {"string_as_bytes_temp.stria",
         "module t\n"
         "fn make_s() -> String needs Alloc { String.from_str(\"hi\") }\n"
         "fn f() -> usize needs Alloc { Slice.len(String.as_bytes(make_s())) }\n"},
        {"string_as_str_temp_field.stria",
         "module t\n"
         "struct Holder { s: String }\n"
         "fn make_h() -> Holder needs Alloc { Holder.{ s: String.from_str(\"hi\") } }\n"
         "fn f() -> usize needs Alloc { Slice.len(String.as_str(make_h().s)) }\n"},
        {"vec_as_slice_temp.stria",
         "module t\n"
         "fn make_v() -> Vec[u32] needs Alloc {\n"
         "    var v = Vec.[u32].new()\n"
         "    Vec.push(inout v, 1u32)\n"
         "    v\n"
         "}\n"
         "fn f() -> usize needs Alloc { Slice.len(Vec.as_slice(make_v())) }\n"},
        {"slice_as_view_temp_array.stria",
         "module t\n"
         "fn f() -> usize { Slice.len(Slice.as_view([1u32, 2u32])) }\n"},
    };

    const std::vector<std::string> compilers = {bootBin, binPath};
    for (const auto& tc : negCases) {
        const auto filePath = guard.path() / tc.name;
        ASSERT_TRUE(StriaTest::writeTextFile(filePath, tc.source));
        for (const auto& compiler : compilers) {
            const ProcResult r = runCommand({compiler, "check", filePath.string(), "--json"});
            EXPECT_NE(r.exitCode, 0) << tc.name << " (" << compiler << ")";
            EXPECT_NE(r.stdoutText.find("E_SEMA_TEMP_TABLE_SLICE"), std::string::npos)
                << tc.name << " (" << compiler << ") stdout:\n"
                << r.stdoutText;
        }
    }

    const std::vector<NegCase> posCases = {
        {"view_slice_index_string_as_str_ok.stria",
         "module t\n"
         "fn f(inout names: Vec[String]) -> usize {\n"
         "    let s = Vec.as_slice(names)\n"
         "    Slice.len(String.as_str(s[0usize]))\n"
         "}\n"},
        {"inout_vec_field_as_slice_ok.stria",
         "module t\n"
         "struct Item { pixels: Vec[u8] }\n"
         "fn f(inout items: Vec[Item]) -> usize {\n"
         "    Slice.len(Vec.as_slice(items[0usize].pixels))\n"
         "}\n"},
        {"const_array_as_view_ok.stria",
         "module t\n"
         "const ARR: [u32; 2] = [1u32, 2u32]\n"
         "fn f() -> usize { Slice.len(Slice.as_view(ARR)) }\n"},
    };

    for (const auto& tc : posCases) {
        const auto filePath = guard.path() / tc.name;
        ASSERT_TRUE(StriaTest::writeTextFile(filePath, tc.source));
        for (const auto& compiler : compilers) {
            const ProcResult r = runCommand({compiler, "check", filePath.string(), "--json"});
            EXPECT_EQ(r.exitCode, 0) << tc.name << " (" << compiler << ") stdout:\n"
                                     << r.stdoutText << "\nstderr:\n"
                                     << r.stderrText;
            EXPECT_NE(r.stdoutText.find("\"ok\":true"), std::string::npos) << tc.name << " (" << compiler << ")";
        }
    }
}

#endif

} // namespace SelfHostSemaDetail
