// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Formatter.h"
#include "Lexer.h"
#include "Linter.h"
#include "LspServer.h"
#include "ModuleGraph.h"
#include "Parser.h"
#include "SelfHostTestHelpers.h"
#include "Sema.h"
#include "Source.h"
#include "TargetInfo.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace TargetDispatchTestDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

struct ModuleCheckResult
{
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    Stria::NodeId root = Stria::kInvalidNode;
    Stria::SemaResult sema;

    bool hasCode(std::string_view code) const
    {
        for (const auto& d : diags.diagnostics()) {
            if (d.code == code) {
                return true;
            }
        }
        return false;
    }
};

ModuleCheckResult checkModuleForTarget(std::string_view src, Stria::TargetInfo target)
{
    ModuleCheckResult out;
    const Stria::FileId fid = out.sources.addFile("test.stria", std::string(src));
    const auto toks = Stria::lexFile(fid, out.sources, out.strings, out.diags);
    out.root = Stria::parseFile(toks, out.sources, out.strings, out.ast, out.diags);
    if (!out.diags.hasErrors()) {
        out.sema = Stria::checkModule(out.ast, out.root, out.strings, out.diags, target);
    }
    return out;
}

std::string frameLspMessage(std::string_view json)
{
    return "Content-Length: " + std::to_string(json.size()) + "\r\n\r\n" + std::string(json);
}

TEST(TargetDispatchTest, ConstEvaluationAndStaticAssertAcrossTargets)
{
    const char* src = R"(
module target_const

const IS_LINUX: bool = target.os == .Linux
const IS_LINUX_IF: bool = if target.os == .Linux { true } else { false }
const IS_LINUX_MATCH: bool = match target.os {
    .Linux => true,
    _ => false,
}
const IS_WIN: bool = target.os == TargetOs.Windows
const IS_POSIX: bool = (target.os == .Linux) or (target.os == .FreeBSD) or (target.os == .MacOS)
const NOT_WIN: bool = target.os != .Windows
const IS_X64: bool = target.arch == .X86_64
const IS_ARM64: bool = target.arch == TargetArch.Aarch64
const IS_WASM32: bool = target.arch == .Wasm32

@target(os = .Linux, arch = .X86_64)
static_assert(IS_LINUX and IS_LINUX_IF and IS_LINUX_MATCH and IS_POSIX and NOT_WIN and (!IS_WIN) and IS_X64)

@target(os = .FreeBSD, arch = .X86_64)
static_assert((!IS_LINUX) and (!IS_LINUX_IF) and (!IS_LINUX_MATCH) and IS_POSIX and NOT_WIN and IS_X64)

@target(os = .MacOS, arch = .Aarch64)
static_assert((!IS_LINUX) and IS_POSIX and IS_ARM64 and (!IS_X64))

@target(os = .Windows, arch = .X86_64)
static_assert(IS_WIN and (!IS_POSIX) and (!NOT_WIN) and IS_X64)

@target(os = .Wasi, arch = .Wasm32)
static_assert((!IS_POSIX) and (!IS_WIN) and IS_WASM32)

fn use_pruned_consts() -> i32 {
    let a = if IS_LINUX_IF { 1 } else { 2 }
    let b = if IS_LINUX_MATCH { 3 } else { 4 }
    if IS_LINUX_IF {
        a + b
    } else {
        let _ = if !IS_LINUX_MATCH { 5 } else { nonexistent_const_branch() }
        a + b
    }
}

fn main() -> i32 {
    let os_id: i32 = match target.os {
        .Linux => 1,
        .FreeBSD => 2,
        .MacOS => 3,
        .Windows => 4,
        .Wasi => 5,
    }
    let arch_id: i32 = match target.arch {
        .X86_64 => 10,
        .Aarch64 => 20,
        .Wasm32 => 30,
        .Wasm64 => 40,
    }
    os_id + arch_id + use_pruned_consts()
}
)";

    const char* triples[] = {
        "x86_64-linux-elf", "x86_64-freebsd-elf", "aarch64-macos-macho", "x86_64-windows-pe", "wasm32-unknown-unknown",
    };
    for (const char* triple : triples) {
        SCOPED_TRACE(triple);
        const auto parsed = Stria::parseTargetTriple(triple);
        ASSERT_TRUE(parsed.has_value()) << parsed.error();
        const auto res = checkModuleForTarget(src, *parsed);
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
    }
}

TEST(TargetDispatchTest, DeadBranchPruningSkipsUntakenForeignSymbols)
{
    const char* src = R"(
module prune_demo

const LINUX_VIA_IF: bool = if target.os == .Linux { true } else { false }
const LINUX_VIA_MATCH: bool = match target.os {
    .Linux => true,
    _ => false,
}

@target(os = .Linux | .FreeBSD)
fn posix_only() -> i32 {
    10
}

@target(os = .Windows)
fn windows_only() -> i32 {
    20
}

@target(os = .MacOS)
fn macos_only() -> i32 {
    30
}

@target(os = .Wasi)
fn wasi_only() -> i32 {
    40
}

fn dispatch_if() -> i32 {
    if target.os == .Windows {
        windows_only() + nonexistent_win_symbol()
    } else if target.os == .MacOS {
        macos_only() + nonexistent_mac_symbol()
    } else if (target.os == .Linux) or (target.os == .FreeBSD) {
        posix_only()
    } else {
        wasi_only()
    }
}

fn dispatch_match() -> i32 {
    match target.os {
        .Linux => posix_only(),
        .FreeBSD => posix_only() + 1,
        .MacOS => macos_only() + missing_mac_only(),
        .Windows => windows_only() + missing_win_only(),
        .Wasi => wasi_only() + 2,
    }
}

fn dispatch_const_alias() -> i32 {
    if LINUX_VIA_IF and LINUX_VIA_MATCH {
        posix_only()
    } else if target.os == .FreeBSD {
        posix_only()
    } else {
        wasi_only()
    }
}

fn shadowed_target(target: i32) -> i32 {
    if target == 1 { 7 } else { 8 }
}

fn main() -> i32 {
    dispatch_if() + dispatch_match() + dispatch_const_alias() + shadowed_target(1)
}
)";

    struct PruneCase
    {
        const char* triple;
        const char* activeSym;
        const char* excludedSym;
    };
    const PruneCase cases[] = {
        {"x86_64-linux-elf", "posix_only", "nonexistent_win_symbol"},
        {"x86_64-freebsd-elf", "posix_only", "nonexistent_mac_symbol"},
        {"wasm32-unknown-unknown", "wasi_only", "posix_only"},
    };
    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.triple);
        const auto parsed = Stria::parseTargetTriple(tc.triple);
        ASSERT_TRUE(parsed.has_value()) << parsed.error();
        const auto res = checkModuleForTarget(src, *parsed);
        EXPECT_FALSE(res.diags.hasErrors()) << res.diags.renderHuman(res.sources);
        Stria::DiagSink emitDiags;
        const std::string cCode = Stria::emitProgramC11(res.ast, res.strings, res.sema, emitDiags);
        EXPECT_FALSE(emitDiags.hasErrors());
        EXPECT_FALSE(cCode.empty());
        EXPECT_NE(cCode.find(tc.activeSym), std::string::npos);
        EXPECT_EQ(cCode.find(tc.excludedSym), std::string::npos);
    }
}

TEST(TargetDispatchTest, FormatterLinterAndLspHandleTargetAttributesAndCompletions)
{
    const char* src = R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module target_tool

@target(os = .Linux)
import std/time/duration as dur_lin

@target(os = .Windows)
import std/time/duration as dur_win

@target(os = .Linux)
const LINUX_TAG: i32 = 1

@target(os = .Linux)
static_assert(LINUX_TAG == 1)

struct Boxed {
    v: i32,
}

impl Boxed {
    @target(os = .Linux | .FreeBSD)
    pub fn get(in self: Self) -> i32 {
        self.v
    }
}

@target(os = .Linux | .FreeBSD)
fn helper() -> i32 {
    if target.os == .Linux { 1 } else { 2 }
}

@target(os = .Linux)
test "linux only test" {
    assert(helper() == 1)
}

fn main() -> i32 {
    if (target.os == .Linux) or (target.os == .FreeBSD) {
        let b = Boxed.{ v: helper() }
        let _ = dur_lin.Duration.from_millis(1u64)
        Boxed.get(in b)
    } else {
        0
    }
}
)";

    // Formatter keeps all @target attributes intact and idempotent.
    std::string formatted;
    std::string fmtErr;
    ASSERT_TRUE(Stria::formatStriaSource(src, formatted, fmtErr)) << fmtErr;
    std::string formatted2;
    ASSERT_TRUE(Stria::formatStriaSource(formatted, formatted2, fmtErr)) << fmtErr;
    EXPECT_EQ(formatted, formatted2);
    EXPECT_NE(formatted.find("@target(os = .Linux)"), std::string::npos);
    EXPECT_NE(formatted.find("@target(os = .Windows)"), std::string::npos);
    EXPECT_NE(formatted.find("@target(os = .Linux | .FreeBSD)"), std::string::npos);

    // Linter ignores inactive @target imports of the same module path, while flagging two active duplicates.
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_lint");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto srcPath = guard.path() / "target_tool.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, formatted));

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    Stria::TargetInfo linuxTarget{Stria::TargetOs::Linux, Stria::TargetArch::X86_64};
    const Stria::LintFileResult lintRes = Stria::lintStriaSource(srcPath.string(), formatted, false, linuxTarget);
    EXPECT_FALSE(lintRes.hasSyntaxErrors);
    for (const auto& f : lintRes.diagnostics) {
        EXPECT_NE(f.code, "W_LINT_DUPLICATE_IMPORT") << f.message;
    }

    // Positive control: two active imports of the exact same module path must emit W_LINT_DUPLICATE_IMPORT.
    const char* dupSrc = R"(// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

module dup_control

import std/time/duration as d1
import std/time/duration as d2

fn main() -> i32 {
    0
}
)";
    const auto dupPath = guard.path() / "dup_control.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(dupPath, dupSrc));
    const Stria::LintFileResult dupRes = Stria::lintStriaSource(dupPath.string(), dupSrc, false, linuxTarget);
    bool sawDupImport = false;
    for (const auto& f : dupRes.diagnostics) {
        if (f.code == "W_LINT_DUPLICATE_IMPORT") {
            sawDupImport = true;
        }
    }
    EXPECT_TRUE(sawDupImport);

    // LSP returns target.os / target.arch and TargetOs / TargetArch variant completions,
    // and hover inside a pruned target branch resolves cleanly without orphaned span conflicts.
    const std::string lspUri = "file://" + (guard.path() / "lsp_probe.stria").string();
    const std::string lspDoc =
        "module lsp_probe\nfn f() {\n    let a = target.\n    let b = TargetOs.\n    let c = TargetArch.\n}\n";
    const std::string hoverUri = "file://" + (guard.path() / "hover_probe.stria").string();
    const std::string hoverDoc =
        "module hover_probe\nfn f() -> i32 {\n    let val: i32 = 42\n    if target.os == .Linux { val } else { 0 "
        "}\n}\n";
    auto escapeJson = [](std::string_view s) {
        std::string out;
        out.reserve(s.size() + 16);
        for (char ch : s) {
            if (ch == '\\') {
                out += "\\\\";
            } else if (ch == '"') {
                out += "\\\"";
            } else if (ch == '\n') {
                out += "\\n";
            } else {
                out.push_back(ch);
            }
        }
        return out;
    };

    std::string reqs;
    reqs += frameLspMessage(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
    reqs += frameLspMessage(
        "{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{\"textDocument\":{\"uri\":\"" + lspUri
        + "\",\"languageId\":\"stria\",\"version\":1,\"text\":\"" + escapeJson(lspDoc) + "\"}}}");
    reqs += frameLspMessage(
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"textDocument/completion\",\"params\":{\"textDocument\":{\"uri\":\""
        + lspUri + "\"},\"position\":{\"line\":2,\"character\":19}}}");
    reqs += frameLspMessage(
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"textDocument/completion\",\"params\":{\"textDocument\":{\"uri\":\""
        + lspUri + "\"},\"position\":{\"line\":3,\"character\":21}}}");
    reqs += frameLspMessage(
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"textDocument/completion\",\"params\":{\"textDocument\":{\"uri\":\""
        + lspUri + "\"},\"position\":{\"line\":4,\"character\":23}}}");
    reqs += frameLspMessage(
        "{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{\"textDocument\":{\"uri\":\"" + hoverUri
        + "\",\"languageId\":\"stria\",\"version\":1,\"text\":\"" + escapeJson(hoverDoc) + "\"}}}");
    reqs += frameLspMessage(
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"textDocument/hover\",\"params\":{\"textDocument\":{\"uri\":\""
        + hoverUri + "\"},\"position\":{\"line\":3,\"character\":30}}}");
    reqs += frameLspMessage(R"({"jsonrpc":"2.0","id":6,"method":"shutdown","params":null})");
    reqs += frameLspMessage(R"({"jsonrpc":"2.0","method":"exit","params":null})");

    std::istringstream in(reqs);
    std::ostringstream out;
    EXPECT_EQ(Stria::runLspServer(in, out, linuxTarget), 0);
    const std::string lspOut = out.str();
    EXPECT_NE(lspOut.find("\"label\":\"os\""), std::string::npos) << lspOut;
    EXPECT_NE(lspOut.find("\"label\":\"arch\""), std::string::npos) << lspOut;
    EXPECT_NE(lspOut.find("\"label\":\"FreeBSD\""), std::string::npos) << lspOut;
    EXPECT_NE(lspOut.find("\"label\":\"Aarch64\""), std::string::npos) << lspOut;
    EXPECT_NE(lspOut.find("i32"), std::string::npos) << lspOut;
}

TEST(TargetDispatchTest, CrossOsStdFacadesEmitCleanC11ForAllTargets)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_std_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const char* src = R"(
module portable_app

import std/env/vars as env
import std/os as os_facade
import std/sys/cpu as cpu
import std/sys/dirs as dirs
import std/time/duration as duration
import std/time/instant as instant

fn main() -> i32 needs Alloc {
    let t0 = instant.Instant.now()
    instant.sleep(duration.Duration.from_millis(1u64))
    let _ = instant.Instant.elapsed(t0)
    let _ = instant.unix_epoch_ns()
    let _ = env.temp_dir()
    let _ = env.split_paths("a:b;c")
    let _ = dirs.home_dir()
    let _ = cpu.detect()
    let _ = os_facade.os_name()
    let _ = os_facade.arch_name()
    let _ = os_facade.logical_cores()
    0
}
)";
    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    struct TargetCheck
    {
        const char* triple;
        const char* expectedToken;
        const char* forbiddenToken;
    };
    const TargetCheck checks[] = {
        {"x86_64-linux-elf", "/proc/cpuinfo", "QueryPerformanceCounter"},
        {"x86_64-freebsd-elf", "_fn_sysctl(", "/proc/cpuinfo"},
        {"aarch64-macos-macho", "mach_absolute_time", "/proc/cpuinfo"},
        {"x86_64-windows-pe", "QueryPerformanceCounter", "/proc/cpuinfo"},
        {"wasm32-unknown-unknown", "\"wasi\"", "/proc/cpuinfo"},
    };

    for (const auto& tc : checks) {
        SCOPED_TRACE(tc.triple);
        const auto cPath = guard.path() / (std::string(tc.triple) + ".c");
        const ProcResult emitRes = runCommand({
            STRIA_BOOTSTRAP_BIN_PATH,
            "emit-c",
            "--target",
            tc.triple,
            srcPath.string(),
            "-o",
            cPath.string(),
        });
        ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        std::string cCode;
        ASSERT_TRUE(StriaSelfHost::readFileBytes(cPath, cCode));
        EXPECT_NE(cCode.find(tc.expectedToken), std::string::npos);
        EXPECT_EQ(cCode.find(tc.forbiddenToken), std::string::npos);
    }
}

#if defined(__linux__) && defined(__x86_64__)

TEST(TargetDispatchTest, DualCompilerNegativeSemaDiagnosticsMatch)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_neg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    struct NegCase
    {
        const char* name;
        const char* src;
        const char* expectedCode;
        const char* targetArg;
    };
    const NegCase cases[] = {
        {
            "invalid_target_os_variant",
            "module m\nfn f() -> bool { target.os == .BogusOs }\n",
            "E_SEMA_UNKNOWN_VARIANT",
            "x86_64-linux-elf",
        },
        {
            "invalid_target_field",
            "module m\nfn f() -> bool { target.bogus == 1 }\n",
            "E_SEMA_NO_FIELD",
            "x86_64-linux-elf",
        },
        {
            "non_const_target_attr",
            "module m\n@target(os = 123)\nfn f() -> i32 { 0 }\n",
            "E_SEMA_TARGET_ATTR",
            "x86_64-linux-elf",
        },
        {
            "empty_target_attr",
            "module m\n@target()\nfn f() -> i32 { 0 }\n",
            "E_SEMA_TARGET_ATTR",
            "x86_64-linux-elf",
        },
        {
            "duplicate_os_target_attr",
            "module m\n@target(os = .Linux, os = .FreeBSD)\nfn f() -> i32 { 0 }\n",
            "E_SEMA_TARGET_ATTR",
            "x86_64-linux-elf",
        },
        {
            "unknown_target_attr_selector",
            "module m\n@target(abi = .Linux)\nfn f() -> i32 { 0 }\n",
            "E_SEMA_TARGET_ATTR",
            "x86_64-linux-elf",
        },
        {
            "unknown_target_attr_variant",
            "module m\n@target(os = .Plan9)\nfn f() -> i32 { 0 }\n",
            "E_SEMA_TARGET_ATTR",
            "x86_64-linux-elf",
        },
        {
            "call_excluded_target_fn",
            "module m\n@target(os = .Windows)\nfn win_only() -> i32 { 1 }\nfn main() -> i32 { win_only() }\n",
            "E_SEMA_UNKNOWN_FN",
            "x86_64-linux-elf",
        },
        {
            "multi_target_attr_and_excludes",
            "module m\n@target(os = .Linux)\n@target(arch = .Aarch64)\nfn arm_lin() -> i32 { 1 }\nfn main() -> i32 { "
            "arm_lin() }\n",
            "E_SEMA_UNKNOWN_FN",
            "x86_64-linux-elf",
        },
        {
            "excluded_impl_method",
            "module m\nstruct S { x: i32 }\nimpl S {\n    @target(os = .Windows)\n    fn win_m(in self: Self) -> i32 { "
            "self.x }\n}\nfn main() -> i32 { let s = S.{ x: 1 }\n S.win_m(in s) }\n",
            "E_SEMA_UNKNOWN_METHOD",
            "x86_64-linux-elf",
        },
        {
            "excluded_const_decl",
            "module m\n@target(os = .Windows)\nconst WIN_C: i32 = 1\nfn main() -> i32 { WIN_C }\n",
            "E_SEMA_UNKNOWN_IDENT",
            "x86_64-linux-elf",
        },
        {
            "non_exhaustive_match_target_os",
            "module m\nfn f() -> i32 { match target.os { .Linux => 1, .FreeBSD => 2 } }\n",
            "E_SEMA_NON_EXHAUSTIVE_MATCH",
            "x86_64-linux-elf",
        },
        {
            "invalid_match_target_os_literal_pattern",
            "module m\nfn f() { match target.os { 42 => {} } }\n",
            "E_SEMA_PATTERN_MISMATCH",
            "x86_64-linux-elf",
        },
        {
            "if_without_else_does_not_leak_value",
            "module m\nfn f() -> i32 {\n    let x: i32 = if target.os == .Linux { 42 }\n    x\n}\n",
            "E_SEMA_TYPE_MISMATCH",
            "x86_64-linux-elf",
        },
        {
            "ordinary_if_false_not_pruned",
            "module m\nfn f() -> i32 {\n    if false { nonexistent_ordinary_fn() } else { 0 }\n}\n",
            "E_SEMA_UNKNOWN_FN",
            "x86_64-linux-elf",
        },
        {
            "shadowed_struct_target_not_pruned",
            "module m\nstruct S { os: TargetOs }\nfn f(target: S) -> i32 {\n    if target.os == .Linux { "
            "nonexistent_shadow_fn() } else { 0 }\n}\n",
            "E_SEMA_UNKNOWN_FN",
            "x86_64-linux-elf",
        },
        {
            "invalid_target_triple_flag",
            "module m\nfn main() -> i32 { 0 }\n",
            "E_TARGET_UNSUPPORTED",
            "sparc64-solaris-elf",
        },
    };

    const std::string compilers[] = {
        std::string(STRIA_BOOTSTRAP_BIN_PATH),
        selfHost->native.string(),
    };

    for (const auto& nc : cases) {
        const auto filePath = guard.path() / (std::string(nc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(filePath, nc.src));

        for (const auto& bin : compilers) {
            SCOPED_TRACE(std::string(nc.name) + " @ " + bin);
            const ProcResult res = runCommand({
                bin,
                "check",
                "--no-cache",
                "--json",
                "--target",
                nc.targetArg,
                filePath.string(),
            });
            EXPECT_NE(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
            const std::string codeNeedle = std::string("\"code\":\"") + nc.expectedCode + "\"";
            EXPECT_NE(res.stdoutText.find("\"ok\":false"), std::string::npos) << res.stdoutText;
            EXPECT_NE(res.stdoutText.find(codeNeedle), std::string::npos) << res.stdoutText;
        }
    }
}

TEST(TargetDispatchTest, RuntimeTargetValuesAndCacheIsolationAcrossTargets)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_rt_cache");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const char* rtSrc = R"(
module rt_target

fn os_code(o: TargetOs) -> i32 {
    match o {
        .Linux => 11,
        .FreeBSD => 22,
        .MacOS => 33,
        .Windows => 44,
        .Wasi => 55,
    }
}

fn arch_code(a: TargetArch) -> i32 {
    match a {
        .X86_64 => 100,
        .Aarch64 => 200,
        .Wasm32 => 300,
        .Wasm64 => 400,
    }
}

fn main() -> i32 {
    let o: TargetOs = target.os
    let a: TargetArch = target.arch
    let code = os_code(o) + arch_code(a)
    if code != 111 {
        return 1
    }
    0
}
)";
    const auto rtPath = guard.path() / "rt.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(rtPath, rtSrc));

    // Verify runtime TargetOs/TargetArch value passing in strict C11 and native x86-64.
    const auto cPath = guard.path() / "rt.c";
    const ProcResult emitC = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", rtPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText;
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto cBin = guard.path() / "rt_c_bin";
    std::string ccErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers[0], cBin, ccErr)) << ccErr;
    const ProcResult runC = runCommand({cBin.string()});
    ASSERT_EQ(runC.exitCode, 0) << runC.stderrText;

    const auto natBin = guard.path() / "rt_nat_bin";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildNat = runCommand({
            selfHost->native.string(),
            "build-native",
            "--no-cache",
            rtPath.string(),
            "-o",
            natBin.string(),
        });
        ASSERT_EQ(buildNat.exitCode, 0) << buildNat.stderrText;
    }
    const ProcResult runNat = runCommand({natBin.string()});
    ASSERT_EQ(runNat.exitCode, 0) << runNat.stderrText;

    // Verify incremental check cache isolates distinct --target values (without --no-cache).
    const char* cacheSrc = R"(
module cache_target_iso

@target(os = .Linux)
fn only_linux() -> i32 {
    1
}

fn main() -> i32 {
    only_linux()
}
)";
    const auto cacheSrcPath = guard.path() / "cache_iso.stria";
    const auto cacheDir = guard.path() / "cache";
    ASSERT_TRUE(StriaTest::writeTextFile(cacheSrcPath, cacheSrc));

    const std::string bins[] = {
        std::string(STRIA_BOOTSTRAP_BIN_PATH),
        selfHost->native.string(),
    };
    for (size_t bi = 0; bi < 2; ++bi) {
        const auto perBinCache = cacheDir / ("b" + std::to_string(bi));
        // First check for Linux populates cache and succeeds.
        const ProcResult okLinux = runCommand({
            bins[bi],
            "check",
            "--cache-dir",
            perBinCache.string(),
            "--target",
            "x86_64-linux-elf",
            cacheSrcPath.string(),
        });
        ASSERT_EQ(okLinux.exitCode, 0) << okLinux.stderrText;

        // Second check for Windows with the SAME cache dir must NOT hit the Linux stamp.
        const ProcResult failWin = runCommand({
            bins[bi],
            "check",
            "--json",
            "--cache-dir",
            perBinCache.string(),
            "--target",
            "x86_64-windows-pe",
            cacheSrcPath.string(),
        });
        EXPECT_NE(failWin.exitCode, 0) << failWin.stdoutText;
        EXPECT_NE(failWin.stdoutText.find("\"code\":\"E_SEMA_UNKNOWN_FN\""), std::string::npos) << failWin.stdoutText;
    }
}

TEST(TargetDispatchTest, SelfHostNativeCrossTargetEmitAndLinuxExecution)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_target_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const char* src = R"(
module native_portable

import std/env/vars as env
import std/os as os_facade
import std/sys/cpu as cpu
import std/time/duration as duration
import std/time/instant as instant

@target(os = .Wasi)
fn wasi_only_helper() -> i32 {
    does_not_exist_on_posix()
}

fn main() -> i32 needs Alloc {
    let t0 = instant.Instant.now()
    instant.sleep(duration.Duration.from_millis(1u64))
    let d = instant.Instant.elapsed(t0)
    if duration.Duration.as_nanos(d) == 0u64 {
        return 2
    }
    let tmp = env.temp_dir()
    if String.len(tmp) == 0usize {
        return 3
    }
    let parts = env.split_paths("a:b")
    if target.os == .Linux {
        if Vec.len(parts) != 2usize {
            return 4
        }
        let info = cpu.detect()
        if (info.logical_cores < 1u32) or (os_facade.logical_cores() < 1u32) {
            return 5
        }
        io.println(os_facade.os_name())
        io.println(os_facade.arch_name())
        return 0
    }
    if target.os == .FreeBSD {
        io.println(os_facade.os_name())
        return 0
    }
    if target.os == .Wasi {
        return wasi_only_helper()
    }
    0
}
)";
    const auto srcPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, src));

    // Verify self-hosted emit-c across Linux, FreeBSD, macOS, and Windows.
    const std::pair<const char*, const char*> cTargets[] = {
        {"x86_64-linux-elf", "/proc/cpuinfo"},
        {"x86_64-freebsd-elf", "_fn_sysctl("},
        {"aarch64-macos-macho", "mach_absolute_time"},
        {"x86_64-windows-pe", "QueryPerformanceCounter"},
    };
    for (const auto& [triple, expectedSym] : cTargets) {
        SCOPED_TRACE(triple);
        const auto cOut = guard.path() / (std::string("sh_") + triple + ".c");
        const ProcResult emitRes = runCommand({
            selfHost->native.string(),
            "emit-c",
            "--target",
            triple,
            srcPath.string(),
            "-o",
            cOut.string(),
        });
        ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        std::string cCode;
        ASSERT_TRUE(StriaSelfHost::readFileBytes(cOut, cCode));
        EXPECT_NE(cCode.find(expectedSym), std::string::npos);
        EXPECT_EQ(cCode.find("does_not_exist_on_posix"), std::string::npos);
    }

    // Native Linux x86-64 build with PATH="" (zero external toolchain) and live execution.
    const auto linuxBin = guard.path() / "portable_linux";
    const auto freebsdBin = guard.path() / "portable_freebsd";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildLinux = runCommand({
            selfHost->native.string(),
            "build-native",
            "--no-cache",
            srcPath.string(),
            "-o",
            linuxBin.string(),
        });
        ASSERT_EQ(buildLinux.exitCode, 0) << buildLinux.stderrText;

        const ProcResult buildFreeBsd = runCommand({
            selfHost->native.string(),
            "build-native",
            "--no-cache",
            "--target=x86_64-freebsd-elf",
            srcPath.string(),
            "-o",
            freebsdBin.string(),
        });
        ASSERT_EQ(buildFreeBsd.exitCode, 0) << buildFreeBsd.stderrText;
    }

    const ProcResult runLinux = runCommand({linuxBin.string()});
    ASSERT_EQ(runLinux.exitCode, 0) << runLinux.stderrText;
    EXPECT_EQ(runLinux.stdoutText, "linux\nx86_64\n");

    // Verify FreeBSD ELF64 header magic and ELFOSABI_FREEBSD (9).
    std::string fbBytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(freebsdBin, fbBytes));
    ASSERT_GE(fbBytes.size(), 16U);
    EXPECT_EQ(fbBytes[0], '\x7f');
    EXPECT_EQ(fbBytes[1], 'E');
    EXPECT_EQ(fbBytes[2], 'L');
    EXPECT_EQ(fbBytes[3], 'F');
    EXPECT_EQ(static_cast<unsigned char>(fbBytes[7]), 9U);
}

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace TargetDispatchTestDetail
