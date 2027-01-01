// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace NamedCapHandlerTestDetail {

using StriaTest::EnvOverride;
using StriaTest::makeUniqueTempDir;
using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::runCommandWithEnv;
using StriaTest::ScopedSetEnv;
using StriaTest::TempDirGuard;

std::string readFileBytes(const std::filesystem::path& path)
{
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        return {};
    }
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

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

void collectCompilerBinaries(std::vector<std::string>& outBins)
{
    outBins.clear();
    outBins.emplace_back(STRIA_BOOTSTRAP_BIN_PATH);
#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    outBins.push_back(selfHost->native.string());
#else
    if (std::filesystem::exists(STRIA_SELFHOST_BIN_PATH)) {
        outBins.emplace_back(STRIA_SELFHOST_BIN_PATH);
    }
#endif
}

const std::string kHandlersModSrc = R"STRIA(module handlers

pub cap Audit {
    fn tag() -> Str
    mut fn record(val: i32)
}

pub par cap Metrics {
    fn sample(v: u64) -> u64
}

fn silent_tag() -> Str {
    "silent"
}

fn silent_record(val: i32) {
    let _ = val
}

pub const SILENT_AUDIT: Audit = Audit.{
    tag: silent_tag,
    record: silent_record,
}

fn fixed_clock_fn() -> u64 {
    12345u64
}

fn fixed_rng_fn() -> u64 {
    98765u64
}

pub const FIXED_CLOCK: Clock = Clock.{ now_ns: fixed_clock_fn }
pub const FIXED_RNG: Rng = Rng.{ next_u64: fixed_rng_fn }

pub impl Audit as Silent {
    fn tag() -> Str {
        "named_silent"
    }
    mut fn record(val: i32) {
        let _ = val
    }
}

pub impl Audit as Counter(inout sum: i32, prefix: Str) {
    fn tag() -> Str {
        prefix
    }
    mut fn record(val: i32) {
        sum = sum + val
    }
}

pub impl Metrics as Offset(base: u64) {
    par fn sample(v: u64) -> u64 {
        base + v
    }
}

pub impl Clock as Fixed(now: u64) {
    par fn now_ns() -> u64 {
        now
    }
}

impl Audit as PrivateOnly {
    fn tag() -> Str {
        "private"
    }
    mut fn record(val: i32) {
        let _ = val
    }
}
)STRIA";

const std::string kEndToEndMainSrc = R"STRIA(module main

import handlers
import std/mem as mem

enum StepErr {
    Boom,
}

cap Store {
    fn read() -> i32
    mut fn write(v: i32)
}

cap ReadOnly {
    fn fetch() -> Str
}

cap OwnedPrefix {
    fn format_num(n: i32) -> String
}

cap LogAlloc {
    mut fn push_line(msg: Str)
}

cap TwoOwned {
    fn join() -> String
}

cap InnerCap {
    fn get() -> i32
}

cap OuterCap {
    fn run() -> i32
}

impl InnerCap as Seven {
    fn get() -> i32 {
        7
    }
}

const OUTER_H: OuterCap = OuterCap.{
    run: || -> i32 {
        with InnerCap.Seven {
            InnerCap.get()
        }
    },
}

impl Store as Mem(inout cell: i32) {
    fn read() -> i32 {
        cell
    }
    mut fn write(v: i32) {
        cell = v
    }
}

impl ReadOnly as FromLock(in lock: WeakLock[i32]) {
    fn fetch() -> Str {
        var got: i32 = 0
        weak_section(lock) {
        } upgrade |inout x| {
            got = x
        }
        if got == 77 {
            "lock77"
        } else {
            "other"
        }
    }
}

impl ReadOnly as BorrowStr(in s: String) {
    fn fetch() -> Str {
        String.as_str(s)
    }
}

impl ReadOnly as Static {
    fn fetch() -> Str {
        "static_ok"
    }
}

impl OwnedPrefix as Owned(move pref: String) needs Alloc {
    fn format_num(n: i32) -> String {
        String.fmt("{}:{}", String.as_str(pref), n)
    }
}

impl LogAlloc as IntoVec(inout lines: Vec[String]) needs Alloc {
    mut fn push_line(msg: Str) {
        Vec.push(inout lines, String.from_str(msg))
    }
}

impl TwoOwned as OwnedAndInt(move a: String, n: i32) needs Alloc {
    fn join() -> String {
        String.fmt("{}:{}", String.as_str(a), n)
    }
}

fn inner_stateless_rebind() -> Str needs Alloc {
    let local = String.from_str("outer_local")
    with ReadOnly.BorrowStr(in local) {
        with ReadOnly.Static {
            ReadOnly.fetch()
        }
    }
}

fn diverge_in_with_arg() -> i32 needs Alloc {
    with TwoOwned.OwnedAndInt(move String.from_str("first"), { return 42 }) {
        let _ = TwoOwned.join()
        0
    }
}

fn owned_early_return(inout seen: i32) -> String needs Alloc {
    with OwnedPrefix.Owned(move String.from_str("ret")) {
        defer {
            let tmp = OwnedPrefix.format_num(9)
            if String.len(tmp) > 0usize {
                seen = seen + 1
            }
        }
        return OwnedPrefix.format_num(1)
    }
}

fn owned_fail_path(inout seen: i32) -> String needs Alloc fails StepErr {
    with OwnedPrefix.Owned(move String.from_str("err")) {
        errdefer {
            let tmp = OwnedPrefix.format_num(8)
            if String.len(tmp) > 0usize {
                seen = seen + 10
            }
        }
        let _ = OwnedPrefix.format_num(2)
        fail StepErr.Boom
    }
}

fn use_audit(x: i32) -> Str needs handlers.Audit {
    handlers.Audit.record(x)
    handlers.Audit.tag()
}

fn use_store() -> i32 needs Store {
    let a = Store.read()
    Store.write(a + 10)
    Store.read()
}

fn bump_once(inout evals: i32) -> u64 {
    evals = evals + 1
    500u64
}

fn run_early_return(inout cell: i32) -> i32 {
    with Store.Mem(inout cell) {
        defer Store.write(Store.read() + 1)
        Store.write(40)
        if Store.read() == 40 {
            return Store.read()
        }
        0
    }
}

fn run_fail_path(inout cell: i32, do_fail: bool) -> i32 fails StepErr {
    with Store.Mem(inout cell) {
        errdefer Store.write(Store.read() + 100)
        Store.write(5)
        if do_fail {
            fail StepErr.Boom
        }
        Store.read()
    }
}

fn run_generic[T](x: T, now: u64) -> (T, u64) {
    let t = {
        with handlers.Clock.Fixed(now) {
            Clock.now_ns()
        }
    }
    (move x, t)
}

fn verify_alloc_handlers() needs Alloc {
    var lines = Vec.[String].new()
    with LogAlloc.IntoVec(inout lines) {
        LogAlloc.push_line("alpha")
        LogAlloc.push_line("beta")
    }
    assert(Vec.len(lines) == 2usize)
    assert(String.as_str(lines[0usize]) == "alpha")
    assert(String.as_str(lines[1usize]) == "beta")

    let owned_p = String.from_str("pref")
    let formatted = {
        with OwnedPrefix.Owned(move owned_p) {
            let a = OwnedPrefix.format_num(1)
            let b = OwnedPrefix.format_num(2)
            String.fmt("{}|{}", String.as_str(a), String.as_str(b))
        }
    }
    assert(String.as_str(formatted) == "pref:1|pref:2")

    let held = String.from_str("borrowed_ok")
    let got_place = {
        with ReadOnly.BorrowStr(in held) {
            ReadOnly.fetch()
        }
    }
    assert(got_place == "borrowed_ok")
    assert(String.as_str(held) == "borrowed_ok")

    with ReadOnly.BorrowStr(in String.from_str("rval_ok")) {
        assert(ReadOnly.fetch() == "rval_ok")
    }

    let wlock = WeakLock.new(77)
    let got_lock = {
        with ReadOnly.FromLock(in wlock) {
            ReadOnly.fetch()
        }
    }
    assert(got_lock == "lock77")

    assert(inner_stateless_rebind() == "static_ok")
    assert(diverge_in_with_arg() == 42)

    var seen_cleanup: i32 = 0
    let ret_s = owned_early_return(inout seen_cleanup)
    assert((String.as_str(ret_s) == "ret:1") and (seen_cleanup == 1))

    let fail_s = owned_fail_path(inout seen_cleanup) catch |_| {
        String.from_str("caught")
    }
    assert((String.as_str(fail_s) == "caught") and (seen_cleanup == 11))

    var loop_hits: i32 = 0
    var li: i32 = 0
    loop {
        if li >= 4 {
            break
        }
        li = li + 1
        with OwnedPrefix.Owned(move String.from_str("lp")) {
            defer {
                let d = OwnedPrefix.format_num(li)
                if String.len(d) > 0usize {
                    loop_hits = loop_hits + 1
                }
            }
            if li == 2 {
                continue
            }
            let _ = OwnedPrefix.format_num(li)
            if li == 3 {
                break
            }
        }
    }
    assert(loop_hits == 3)
}

fn main() needs Alloc {
    // Const capability handlers for user and built-in record caps.
    var const_tag: Str = ""
    var const_t: u64 = 0u64
    var const_r: u64 = 0u64
    with handlers.Audit = handlers.SILENT_AUDIT, Clock = handlers.FIXED_CLOCK, Rng = handlers.FIXED_RNG {
        const_tag = use_audit(5)
        const_t = Clock.now_ns()
        const_r = Rng.next_u64()
    }
    let const_line = String.fmt("const={}:{}:{}", const_tag, const_t, const_r)
    io.println(String.as_str(const_line))

    // Stateless cross-module handler, value-parameterized once-only eval, and mixed with clause.
    var evals: i32 = 0
    var sum: i32 = 3
    with handlers.Audit.Counter(inout sum, "cnt"),
        handlers.Clock.Fixed(bump_once(inout evals)) {
        let t1 = Clock.now_ns()
        let t2 = Clock.now_ns()
        let tg = use_audit(7)
        assert(tg == "cnt")
        assert(t1 == 500u64)
        assert(t2 == 500u64)
    }
    assert(evals == 1)
    assert(sum == 10)

    let silent_t = {
        with handlers.Audit.Silent {
            use_audit(99)
        }
    }
    let named_line = String.fmt("named={}:{}:{}", sum, evals, silent_t)
    io.println(String.as_str(named_line))

    // Mixed inline, const, and named handlers plus loop break/continue, return, defer, errdefer.
    var cell: i32 = 2
    let sres = {
        with Store.Mem(inout cell), Clock = handlers.FIXED_CLOCK {
            assert(Clock.now_ns() == 12345u64)
            use_store()
        }
    }
    assert((sres == 12) and (cell == 12))

    var ret_cell: i32 = 0
    let rval = run_early_return(inout ret_cell)
    assert((rval == 40) and (ret_cell == 41))

    var err_cell: i32 = 0
    let ferr = run_fail_path(inout err_cell, true) catch |_| { -1 }
    assert((ferr == -1) and (err_cell == 105))

    var loop_acc: i32 = 0
    var i: i32 = 0
    loop {
        if i >= 5 {
            break
        }
        i = i + 1
        with Store.Mem(inout loop_acc) {
            if i == 2 {
                continue
            }
            Store.write(Store.read() + i)
            if i == 4 {
                break
            }
        }
    }
    assert(loop_acc == 8)

    let (gval, gnow) = run_generic.[i32](99, 888u64)
    assert((gval == 99) and (gnow == 888u64))

    let outer_v = {
        with OuterCap = OUTER_H {
            OuterCap.run()
        }
    }
    assert(outer_v == 7)

    // Leak-checked heap handler allocations and move parameter drop on with exit.
    var ta = mem.TestingAllocator.with_capacity(65536usize, 1024usize)
    with Alloc = ta {
        verify_alloc_handlers()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| { assert(false) })

    let ctrl_line = String.fmt("ctrl={}:{}:{}:{}:{}", sres, ret_cell, err_cell, loop_acc, gnow)
    io.println(String.as_str(ctrl_line))
}
)STRIA";

const std::string kStdDogfoodSrc = R"STRIA(module dogfood

import std/fs/vfs as vfs
import std/log as log
import std/mem as mem
import std/os/memfs as memfs

fn run_dogfood() needs Alloc {
    // Log const and named handlers.
    with log.Log = log.DISCARD {
        log.emit_error("app", "ignored_const")
    }
    with log.Log.Discard {
        log.emit_error("app", "ignored_named")
    }
    var lg = log.Logger.with_capture(log.Level.Info)
    with log.Log.Capture(inout lg) {
        log.emit_debug("app", "filtered")
        log.emit_info("app", "ready")
    }
    assert(log.Logger.captured_len(in lg) == 1usize)

    // VFS const and named DenyAll handlers.
    with vfs.Fs = vfs.DENY_ALL {
        assert(!vfs.exists("/nope"))
        let got = vfs.read_to_string("/nope") catch |e| {
            assert(vfs.FsError.eq(in e, in vfs.FsError.PermissionDenied))
            String.from_str("denied_const")
        }
        assert(String.as_str(got) == "denied_const")
    }
    with vfs.Fs.DenyAll {
        assert(!vfs.is_file("/nope"))
        let got = vfs.read_to_string("/nope") catch |e| {
            assert(vfs.FsError.eq(in e, in vfs.FsError.PermissionDenied))
            String.from_str("denied_named")
        }
        assert(String.as_str(got) == "denied_named")
    }

    // MemFs named handler bound directly via memfs.Fs.Mem.
    let shared = WeakLock.new(memfs.MemFs.new())
    with memfs.Fs.Mem(in shared) {
        let _ = (vfs.mkdir_all("/etc/app") catch |_| { assert(false) })
        let _ = (vfs.write_file("/etc/app/cfg.txt", "hello") catch |_| { assert(false) })
        let _ = (vfs.append_file("/etc/app/cfg.txt", "_mem") catch |_| { assert(false) })
        let body = vfs.read_to_string("/etc/app/cfg.txt") catch |_| {
            assert(false)
            String.new()
        }
        assert(String.as_str(body) == "hello_mem")
    }
}

fn main() needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(262144usize, 4096usize)
    with Alloc = ta {
        run_dogfood()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| { assert(false) })
    io.println("dogfood_ok")
}
)STRIA";

void verifyCompileAndRunAllBackends(const std::filesystem::path& srcPath, const std::filesystem::path& scratchDir,
                                    const std::string& tag, const std::string& expectedStdout,
                                    [[maybe_unused]] bool runNative = true)
{
    const std::string stdDirStr = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const ScopedSetEnv pinStd("STRIA_STD_DIR", stdDirStr);

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    for (size_t bi = 0; bi < bins.size(); ++bi) {
        const std::string& bin = bins[bi];
        SCOPED_TRACE(tag + " compiler=" + bin);

        const ProcResult chk = runCommand({bin, "check", "--no-cache", srcPath.string()});
        ASSERT_EQ(chk.exitCode, 0) << chk.stderrText << chk.stdoutText;

        const auto cPath = scratchDir / (tag + "_" + std::to_string(bi) + ".c");
        const ProcResult emitC = runCommand({bin, "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText << emitC.stdoutText;

        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            SCOPED_TRACE(tag + " cc=" + cc);
            const auto exePath = scratchDir / (tag + "_c_" + std::to_string(bi) + "_" + std::to_string(ci));
            const ProcResult ccRes = runCommand({cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
                                                 cPath.string(), "-o", exePath.string(), "-lm", "-pthread"});
            ASSERT_EQ(ccRes.exitCode, 0) << ccRes.stderrText << ccRes.stdoutText;

            const ProcResult runRes = runCommand({exePath.string()});
            ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText << runRes.stdoutText;
            EXPECT_EQ(runRes.stdoutText, expectedStdout);
        }
    }

#if defined(__linux__) && defined(__x86_64__)
    if (runNative) {
        const auto selfHost = StriaTest::ensureSelfHostNative();
        ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
        const std::vector<EnvOverride> emptyPathEnv = {
            {"PATH", std::string("")},
            {"STRIA_STD_DIR", stdDirStr},
        };
        const std::vector<EnvOverride> stdEnv = {
            {"STRIA_STD_DIR", stdDirStr},
        };

        const auto natBin1 = scratchDir / (tag + "_native_1");
        const auto natBin2 = scratchDir / (tag + "_native_2");
        const ProcResult bn1 = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin1.string()},
            emptyPathEnv);
        ASSERT_EQ(bn1.exitCode, 0) << bn1.stderrText << bn1.stdoutText;

        const ProcResult bn2 = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natBin2.string()},
            emptyPathEnv);
        ASSERT_EQ(bn2.exitCode, 0) << bn2.stderrText << bn2.stdoutText;
        EXPECT_EQ(readFileBytes(natBin1), readFileBytes(natBin2));

        const ProcResult runN1 = runCommand({natBin1.string()});
        ASSERT_EQ(runN1.exitCode, 0) << runN1.stderrText << runN1.stdoutText;
        EXPECT_EQ(runN1.stdoutText, expectedStdout);

        const auto dbgBin = scratchDir / (tag + "_native_dbg");
        const ProcResult bnDbg = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", "-g", srcPath.string(), "-o", dbgBin.string()},
            emptyPathEnv);
        ASSERT_EQ(bnDbg.exitCode, 0) << bnDbg.stderrText << bnDbg.stdoutText;
        const ProcResult runDbg = runCommand({dbgBin.string()});
        ASSERT_EQ(runDbg.exitCode, 0) << runDbg.stderrText << runDbg.stdoutText;
        EXPECT_EQ(runDbg.stdoutText, expectedStdout);

        const auto dynBin = scratchDir / (tag + "_native_dyn");
        const ProcResult bnDyn = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache", "--link",
                                                    "c", srcPath.string(), "-o", dynBin.string()},
                                                   stdEnv);
        ASSERT_EQ(bnDyn.exitCode, 0) << bnDyn.stderrText << bnDyn.stdoutText;
        const ProcResult runDyn = runCommand({dynBin.string()});
        ASSERT_EQ(runDyn.exitCode, 0) << runDyn.stderrText << runDyn.stdoutText;
        EXPECT_EQ(runDyn.stdoutText, expectedStdout);
    }
#endif
}

TEST(NamedCapHandlerTest, ConstAndNamedHandlersEndToEndParity)
{
    const TempDirGuard tmp(makeUniqueTempDir("stria_named_cap_e2e"));
    ASSERT_FALSE(tmp.path().empty());

    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "handlers.stria", kHandlersModSrc));
    const auto mainPath = tmp.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kEndToEndMainSrc));

    const std::string expected =
        "const=silent:12345:98765\n"
        "named=10:1:named_silent\n"
        "ctrl=12:41:105:8:888\n";
    ASSERT_NO_FATAL_FAILURE(verifyCompileAndRunAllBackends(mainPath, tmp.path(), "e2e", expected));

    // Verify user par cap named handler across C11 and single-threaded native x86-64.
    const auto parPath = tmp.path() / "par_cap.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(parPath, R"STRIA(module par_cap
import handlers
fn main() {
    var got: u64 = 0u64
    with handlers.Metrics.Offset(100u64), handlers.Clock.Fixed(42u64) {
        got = handlers.Metrics.sample(23u64) + Clock.now_ns()
    }
    io.println(got)
}
)STRIA"));
    ASSERT_NO_FATAL_FAILURE(verifyCompileAndRunAllBackends(parPath, tmp.path(), "par_cap", "165\n"));
}

TEST(NamedCapHandlerTest, DogfoodedStdlibAndExampleRunCleanly)
{
    const TempDirGuard tmp(makeUniqueTempDir("stria_named_cap_dogfood"));
    ASSERT_FALSE(tmp.path().empty());

    const auto dogfoodPath = tmp.path() / "dogfood.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(dogfoodPath, kStdDogfoodSrc));
    ASSERT_NO_FATAL_FAILURE(verifyCompileAndRunAllBackends(dogfoodPath, tmp.path(), "dogfood", "dogfood_ok\n"));

    // Example asserts C11 ErrorTrace depth (length 2); verify bootstrap and self-hosted C11 execution.
    const auto examplePath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "errors_caps_linear.stria";
    const std::string expectedExample = "submitting\n107\ndiscarded\n3\n";
    ASSERT_NO_FATAL_FAILURE(
        verifyCompileAndRunAllBackends(examplePath, tmp.path(), "example", expectedExample, /*runNative=*/false));
}

TEST(NamedCapHandlerTest, DiagnosticParityBootstrapAndSelfHost)
{
    const std::string stdDirStr = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const ScopedSetEnv pinStd("STRIA_STD_DIR", stdDirStr);

    const TempDirGuard tmp(makeUniqueTempDir("stria_named_cap_diag"));
    ASSERT_FALSE(tmp.path().empty());
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "handlers.stria", kHandlersModSrc));

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    struct NegCase
    {
        const char* name;
        const char* expectedCode;
        const char* src;
    };

    const std::vector<NegCase> cases = {
        {
            "missing_method",
            "E_SEMA_MISSING_FIELD",
            R"STRIA(module neg
cap C { fn a() fn b() }
impl C as H { fn a() {} }
fn main() {}
)STRIA",
        },
        {
            "extra_method",
            "E_SEMA_UNKNOWN_FIELD",
            R"STRIA(module neg
cap C { fn a() }
impl C as H { fn a() {} fn extra() {} }
fn main() {}
)STRIA",
        },
        {
            "duplicate_method",
            "E_SEMA_DUPLICATE_FIELD_INIT",
            R"STRIA(module neg
cap C { fn a() }
impl C as H { fn a() {} fn a() {} }
fn main() {}
)STRIA",
        },
        {
            "sig_mismatch",
            "E_SEMA_CAP_HANDLER_SIG",
            R"STRIA(module neg
cap C { fn a(x: i32) -> i32 }
impl C as H { fn a(x: i64) -> i64 { x } }
fn main() {}
)STRIA",
        },
        {
            "mut_mismatch",
            "E_SEMA_CAP_HANDLER_SIG",
            R"STRIA(module neg
cap C { mut fn a() }
impl C as H { fn a() {} }
fn main() {}
)STRIA",
        },
        {
            "par_mismatch",
            "E_SEMA_CAP_HANDLER_SIG",
            R"STRIA(module neg
cap C { fn a() -> i32 }
impl C as H { par fn a() -> i32 { 1 } }
fn main() {}
)STRIA",
        },
        {
            "par_cap_mut_mismatch",
            "E_SEMA_CAP_HANDLER_SIG",
            R"STRIA(module neg
par cap C { fn a() -> i32 }
impl C as H { mut fn a() -> i32 { 1 } }
fn main() {}
)STRIA",
        },
        {
            "method_level_needs_forbidden",
            "E_SEMA_CAP_HANDLER_NEEDS",
            R"STRIA(module neg
cap C { fn a() }
impl C as H { fn a() needs Alloc {} }
fn main() {}
)STRIA",
        },
        {
            "missing_handler_needs_at_with",
            "E_SEMA_MISSING_CAP",
            R"STRIA(module neg
cap C { fn a() }
impl C as H needs Alloc { fn a() {} }
fn pure_fn() {
    with C.H { C.a() }
}
fn main() {}
)STRIA",
        },
        {
            "pinned_inout_alias_conflict",
            "E_SEMA_ALIAS_CONFLICT",
            R"STRIA(module neg
cap C { mut fn bump() }
impl C as H(inout x: i32) { mut fn bump() { x = x + 1 } }
fn main() {
    var v: i32 = 0
    with C.H(inout v) {
        v = 9
        C.bump()
    }
}
)STRIA",
        },
        {
            "view_escape_from_with",
            "E_SEMA_VIEW_ESCAPE",
            R"STRIA(module neg
cap C { fn get() -> Str }
impl C as H(in s: String) { fn get() -> Str { String.as_str(s) } }
fn leak() -> Str needs Alloc {
    let local = String.from_str("hi")
    with C.H(in local) {
        C.get()
    }
}
fn main() {}
)STRIA",
        },
        {
            "private_handler",
            "E_SEMA_PRIVATE_ITEM",
            R"STRIA(module neg
import handlers
fn main() {
    with handlers.Audit.PrivateOnly {
        let _ = handlers.Audit.tag()
    }
}
)STRIA",
        },
        {
            "unknown_handler",
            "E_SEMA_UNKNOWN_CAP_HANDLER",
            R"STRIA(module neg
cap C { fn a() }
fn main() {
    with C.NoSuch { C.a() }
}
)STRIA",
        },
        {
            "wrong_arity",
            "E_SEMA_CALL_ARITY",
            R"STRIA(module neg
cap C { fn a() -> i32 }
impl C as H(x: i32) { fn a() -> i32 { x } }
fn main() {
    with C.H() { let _ = C.a() }
}
)STRIA",
        },
        {
            "inout_required",
            "E_SEMA_INOUT_REQUIRED",
            R"STRIA(module neg
cap C { mut fn a() }
impl C as H(inout x: i32) { mut fn a() { x = x + 1 } }
fn main() {
    var v: i32 = 0
    with C.H(v) { C.a() }
}
)STRIA",
        },
        {
            "arg_mode_mismatch",
            "E_SEMA_ARG_MODE",
            R"STRIA(module neg
cap C { fn a() -> i32 }
impl C as H(in x: i32) { fn a() -> i32 { x } }
fn main() {
    var v: i32 = 1
    with C.H(inout v) { let _ = C.a() }
}
)STRIA",
        },
        {
            "move_required",
            "E_SEMA_MOVE_REQUIRED",
            R"STRIA(module neg
cap C { fn a() -> Str }
impl C as H(move s: String) { fn a() -> Str { String.as_str(s) } }
fn main() {
    let s = String.from_str("hi")
    with C.H(s) { let _ = C.a() }
}
)STRIA",
        },
        {
            "duplicate_handler_name",
            "E_SEMA_DUPLICATE_DECL",
            R"STRIA(module neg
cap C { fn a() }
impl C as H { fn a() {} }
impl C as H { fn a() {} }
fn main() {}
)STRIA",
        },
        {
            "builtin_non_record_cap_alloc_rejected",
            "E_SEMA_UNKNOWN_TYPE",
            R"STRIA(module neg
const BAD: Alloc = Alloc.{}
fn main() {}
)STRIA",
        },
        {
            "rval_with_view_escape",
            "E_SEMA_VIEW_ESCAPE",
            R"STRIA(module neg
cap C { fn get() -> Str }
impl C as H(in s: String) { fn get() -> Str { String.as_str(s) } }
fn main() {
    let bad = {
        with C.H(in String.from_str("tmp")) {
            C.get()
        }
    }
    let _ = bad
}
)STRIA",
        },
        {
            "builtin_non_record_cap_impl_rejected",
            "E_SEMA_UNKNOWN_TYPE",
            R"STRIA(module neg
impl Scratch as Bad {}
fn main() {}
)STRIA",
        },
        {
            "multi_arg_shortest_origin_escape",
            "E_SEMA_VIEW_ESCAPE",
            R"STRIA(module neg
cap C { fn get() -> Str }
impl C as Two(move a: String, in b: String) {
    fn get() -> Str {
        let _ = b
        String.as_str(a)
    }
}
fn main() needs Alloc {
    let outer = String.from_str("outer")
    let bad = {
        with C.Two(move String.from_str("short"), in outer) {
            C.get()
        }
    }
    let _ = bad
}
)STRIA",
        },
        {
            "break_val_view_escape",
            "E_SEMA_VIEW_ESCAPE",
            R"STRIA(module neg
cap C { fn get() -> Str }
impl C as H(in s: String) { fn get() -> Str { String.as_str(s) } }
fn main() needs Alloc {
    let dangling: Str = loop {
        with C.H(in String.from_str("tmp")) {
            break C.get()
        }
    }
    let _ = dangling
}
)STRIA",
        },
        {
            "same_bind_inout_inout_alias",
            "E_SEMA_ALIAS_CONFLICT",
            R"STRIA(module neg
cap C { fn read() -> i32 }
impl C as Pair(inout a: i32, inout b: i32) { fn read() -> i32 { a + b } }
fn main() {
    var x: i32 = 1
    with C.Pair(inout x, inout x) {
        let _ = C.read()
    }
}
)STRIA",
        },
        {
            "same_bind_inout_in_alias",
            "E_SEMA_ALIAS_CONFLICT",
            R"STRIA(module neg
cap C { fn read() -> i32 }
impl C as Pair(inout a: i32, in b: i32) { fn read() -> i32 { a + b } }
fn main() {
    var x: i32 = 1
    with C.Pair(inout x, in x) {
        let _ = C.read()
    }
}
)STRIA",
        },
        {
            "par_cap_plain_fn_rejected",
            "E_SEMA_CAP_HANDLER_SIG",
            R"STRIA(module neg
par cap C { fn a() -> i32 }
impl C as H { fn a() -> i32 { 1 } }
fn main() {}
)STRIA",
        },
        {
            "par_cap_inout_param",
            "E_SEMA_CAP_HANDLER_SIG",
            R"STRIA(module neg
par cap C { fn a() -> i32 }
impl C as H(inout x: i32) { par fn a() -> i32 { x } }
fn main() {}
)STRIA",
        },
        {
            "par_cap_view_param",
            "E_SEMA_NOT_SEND",
            R"STRIA(module neg
par cap C { fn a() -> Str }
impl C as H(s: Str) { par fn a() -> Str { s } }
fn main() {}
)STRIA",
        },
        {
            "par_cap_non_par_needs",
            "E_SEMA_PAR_CAP_VIOLATION",
            R"STRIA(module neg
par cap C { fn a() -> u64 }
impl C as H needs Rng { par fn a() -> u64 { Rng.next_u64() } }
fn main() {}
)STRIA",
        },
        {
            "move_param_view_escape",
            "E_SEMA_VIEW_ESCAPE",
            R"STRIA(module neg
cap C { fn get() -> Str }
impl C as H(move s: String) { fn get() -> Str { String.as_str(s) } }
fn main() needs Alloc {
    let bad = {
        with C.H(move String.from_str("owned")) {
            C.get()
        }
    }
    let _ = bad
}
)STRIA",
        },
    };

    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.name);
        const auto filePath = tmp.path() / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(filePath, tc.src));

        for (const auto& bin : bins) {
            SCOPED_TRACE(bin);
            const ProcResult res = runCommand({bin, "check", "--no-cache", filePath.string()});
            EXPECT_NE(res.exitCode, 0) << "expected failure for " << tc.name;
            const std::string combined = res.stderrText + res.stdoutText;
            EXPECT_NE(combined.find(tc.expectedCode), std::string::npos)
                << "missing " << tc.expectedCode << " in output:\n"
                << combined;
        }
    }
}

TEST(NamedCapHandlerTest, ToolingQueryFormatTargetsAndCacheInvalidation)
{
    const std::string stdDirStr = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const ScopedSetEnv pinStd("STRIA_STD_DIR", stdDirStr);

    const TempDirGuard tmp(makeUniqueTempDir("stria_named_cap_tooling"));
    ASSERT_FALSE(tmp.path().empty());

    const auto handlersPath = tmp.path() / "handlers.stria";
    const auto mainPath = tmp.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(handlersPath, kHandlersModSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kEndToEndMainSrc));

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    // Verify stria query JSON parity, cap_handlers listing, and synthetic helper hiding.
    auto extractCapHandlers = [](const std::string& json) -> std::string {
        std::string acc;
        size_t pos = 0;
        const std::string key = "\"cap_handlers\":[";
        while ((pos = json.find(key, pos)) != std::string::npos) {
            int depth = 0;
            size_t end = pos + key.size() - 1;
            for (; end < json.size(); ++end) {
                if (json[end] == '[') {
                    ++depth;
                } else if (json[end] == ']') {
                    --depth;
                    if (depth == 0) {
                        ++end;
                        break;
                    }
                }
            }
            std::string chunk = json.substr(pos, end - pos);
            size_t p = 0;
            while ((p = chunk.find("\"type\":\"str\"", p)) != std::string::npos) {
                chunk.replace(p, 12, "\"type\":\"Str\"");
                p += 12;
            }
            acc += chunk;
            acc.push_back('\n');
            pos = end;
        }
        return acc;
    };
    std::string baselineHandlers;
    for (const auto& bin : bins) {
        SCOPED_TRACE("query " + bin);
        const ProcResult q = runCommand({bin, "query", "symbols", "--json", mainPath.string()});
        ASSERT_EQ(q.exitCode, 0) << q.stderrText << q.stdoutText;
        EXPECT_NE(q.stdoutText.find("\"cap_handlers\":["), std::string::npos) << q.stdoutText;
        EXPECT_NE(q.stdoutText.find("\"name\":\"Counter\""), std::string::npos) << q.stdoutText;
        EXPECT_NE(q.stdoutText.find("\"cap\":\"Audit\""), std::string::npos) << q.stdoutText;
        EXPECT_NE(q.stdoutText.find("\"name\":\"IntoVec\""), std::string::npos) << q.stdoutText;
        EXPECT_NE(q.stdoutText.find("\"needs\":[\"Alloc\"]"), std::string::npos) << q.stdoutText;
        EXPECT_EQ(q.stdoutText.find("__stria_caph_"), std::string::npos) << q.stdoutText;
        const std::string handlersJson = extractCapHandlers(q.stdoutText);
        EXPECT_FALSE(handlersJson.empty());
        if (baselineHandlers.empty()) {
            baselineHandlers = handlersJson;
        } else {
            EXPECT_EQ(handlersJson, baselineHandlers);
        }
    }

    // Verify query symbols --filter parity for Cap.HandlerName.
    std::string baselineFiltered;
    for (const auto& bin : bins) {
        SCOPED_TRACE("query --filter Audit.Counter " + bin);
        const ProcResult qf =
            runCommand({bin, "query", "symbols", "--json", "--filter", "Audit.Counter", mainPath.string()});
        ASSERT_EQ(qf.exitCode, 0) << qf.stderrText << qf.stdoutText;
        EXPECT_NE(qf.stdoutText.find("\"name\":\"Counter\""), std::string::npos) << qf.stdoutText;
        EXPECT_NE(qf.stdoutText.find("\"cap\":\"Audit\""), std::string::npos) << qf.stdoutText;
        EXPECT_EQ(qf.stdoutText.find("\"name\":\"Silent\""), std::string::npos) << qf.stdoutText;
        EXPECT_EQ(qf.stdoutText.find("\"name\":\"IntoVec\""), std::string::npos) << qf.stdoutText;
        const std::string filteredJson = extractCapHandlers(qf.stdoutText);
        EXPECT_FALSE(filteredJson.empty());
        if (baselineFiltered.empty()) {
            baselineFiltered = filteredJson;
        } else {
            EXPECT_EQ(filteredJson, baselineFiltered);
        }
    }

    // Verify stria fmt round-trip idempotence on named handler syntax.
    const auto fmtPath = tmp.path() / "fmt_sample.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(fmtPath, kHandlersModSrc));
    const ProcResult fmtWrite = runCommand({bins[0], "fmt", fmtPath.string()});
    ASSERT_EQ(fmtWrite.exitCode, 0) << fmtWrite.stderrText << fmtWrite.stdoutText;
    for (const auto& bin : bins) {
        const ProcResult fmtChk = runCommand({bin, "fmt", "--check", fmtPath.string()});
        EXPECT_EQ(fmtChk.exitCode, 0) << bin << ": " << fmtChk.stderrText << fmtChk.stdoutText;
    }

    // Verify 7-target check parity.
    const std::vector<std::string> targets = {
        "x86_64-linux-gnu",    "aarch64-linux-gnu", "x86_64-macos", "aarch64-macos",
        "x86_64-windows-msvc", "x86_64-freebsd",    "wasm32-wasi",
    };
    for (const auto& tgt : targets) {
        for (const auto& bin : bins) {
            SCOPED_TRACE(bin + " target=" + tgt);
            const ProcResult res = runCommand({bin, "check", "--no-cache", "--target", tgt, mainPath.string()});
            EXPECT_EQ(res.exitCode, 0) << res.stderrText << res.stdoutText;
        }
    }

    // Verify AArch64 ELF64 and Wasm32 codegen behavior on named and const capability handlers.
    const auto targetDeclPath = tmp.path() / "target_cap_decl.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(targetDeclPath, R"STRIA(module target_cap_decl
pub cap Counter { fn get() -> i32 }
fn zero_get() -> i32 { 0 }
fn fixed_clock() -> u64 { 7u64 }
pub const ZERO: Counter = Counter.{ get: zero_get }
pub const FIXED_CLOCK: Clock = Clock.{ now_ns: fixed_clock }
pub impl Counter as Fixed(v: i32) { fn get() -> i32 { v } }
pub impl Clock as FixedClock(now: u64) { par fn now_ns() -> u64 { now } }
fn compute(x: i32) -> i32 { x * 3 + 1 }
fn main() -> i32 { compute(13) }
)STRIA"));

    const auto targetNamedCallPath = tmp.path() / "target_cap_named_call.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(targetNamedCallPath, R"STRIA(module target_cap_named_call
cap Counter { fn get() -> i32 }
impl Counter as Fixed(v: i32) { fn get() -> i32 { v } }
fn main() -> i32 {
    with Counter.Fixed(7) { Counter.get() }
}
)STRIA"));

    const auto targetConstCallPath = tmp.path() / "target_cap_const_call.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(targetConstCallPath, R"STRIA(module target_cap_const_call
cap Counter { fn get() -> i32 }
fn zero_get() -> i32 { 0 }
const ZERO: Counter = Counter.{ get: zero_get }
fn main() -> i32 {
    with Counter = ZERO { Counter.get() }
}
)STRIA"));

    for (size_t bi = 0; bi < bins.size(); ++bi) {
        const std::string& bin = bins[bi];
        SCOPED_TRACE("cross-target " + bin);

        const auto a64Out = tmp.path() / ("cap_decl_" + std::to_string(bi) + ".a64.elf");
        const ProcResult a64Decl = runCommand({bin, "build-native", "--no-cache", "--target", "aarch64-linux-elf",
                                               targetDeclPath.string(), "-o", a64Out.string()});
        ASSERT_EQ(a64Decl.exitCode, 0) << a64Decl.stderrText << a64Decl.stdoutText;
        const std::string a64Bytes = readFileBytes(a64Out);
        ASSERT_GE(a64Bytes.size(), 64U);
        EXPECT_EQ(a64Bytes.substr(0, 4),
                  std::string("\x7f"
                              "ELF",
                              4));
        const uint16_t a64Machine = static_cast<uint16_t>(static_cast<unsigned char>(a64Bytes[18]))
            | static_cast<uint16_t>(static_cast<uint16_t>(static_cast<unsigned char>(a64Bytes[19])) << 8U);
        EXPECT_EQ(a64Machine, 183U);

        const auto wasmOut = tmp.path() / ("cap_decl_" + std::to_string(bi) + ".wasm");
        const ProcResult wasmDecl = runCommand(
            {bin, "build-native", "--no-cache", "--target", "wasm32", targetDeclPath.string(), "-o", wasmOut.string()});
        ASSERT_EQ(wasmDecl.exitCode, 0) << wasmDecl.stderrText << wasmDecl.stdoutText;
        const std::string wasmBytes = readFileBytes(wasmOut);
        ASSERT_GE(wasmBytes.size(), 8U);
        EXPECT_EQ(wasmBytes.substr(0, 4), std::string("\0asm", 4));

        // Self-hosted AArch64 LIR lowers record capability dispatch. Bootstrap AArch64 and Wasm32 reject it.
        const auto unusedOut = tmp.path() / ("cap_call_" + std::to_string(bi) + ".out");
        for (const auto& callSrc : {targetNamedCallPath, targetConstCallPath}) {
            const ProcResult a64Call = runCommand({bin, "build-native", "--no-cache", "--target", "aarch64-linux-elf",
                                                   callSrc.string(), "-o", unusedOut.string()});
            if (bi == 0U) {
                EXPECT_NE(a64Call.exitCode, 0);
                EXPECT_NE((a64Call.stderrText + a64Call.stdoutText).find("E_EMIT_AARCH64"), std::string::npos)
                    << a64Call.stderrText << a64Call.stdoutText;
            } else {
                ASSERT_EQ(a64Call.exitCode, 0) << a64Call.stderrText << a64Call.stdoutText;
                const std::string callBytes = readFileBytes(unusedOut);
                ASSERT_GE(callBytes.size(), 64U);
                EXPECT_EQ(callBytes.substr(0, 4),
                          std::string("\x7f"
                                      "ELF",
                                      4));
                const uint16_t callMachine = static_cast<uint16_t>(static_cast<unsigned char>(callBytes[18]))
                    | static_cast<uint16_t>(static_cast<uint16_t>(static_cast<unsigned char>(callBytes[19])) << 8U);
                EXPECT_EQ(callMachine, 183U);
            }

            const ProcResult wasmCall = runCommand(
                {bin, "build-native", "--no-cache", "--target", "wasm32", callSrc.string(), "-o", unusedOut.string()});
            EXPECT_NE(wasmCall.exitCode, 0);
            EXPECT_NE((wasmCall.stderrText + wasmCall.stdoutText).find("E_EMIT_WASM32"), std::string::npos)
                << wasmCall.stderrText << wasmCall.stdoutText;
        }
    }

    // Verify isolated ModuleCache hit/miss/early-cutoff and signature invalidation.
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const std::string& cc = compilers[0];

    for (size_t bi = 0; bi < bins.size(); ++bi) {
        const std::string& bin = bins[bi];
        SCOPED_TRACE("module-cache " + bin);
        const auto workDir = tmp.path() / ("cache_run_" + std::to_string(bi));
        std::filesystem::create_directories(workDir);
        const auto cacheDir = workDir / "cache";
        const auto modPath = workDir / "provider.stria";
        const auto appPath = workDir / "app.stria";

        const std::string appSrc = R"STRIA(module app
import provider
fn main() {
    let v = {
        with provider.Val.Const { provider.Val.get() }
    }
    io.println(v)
}
)STRIA";
        const std::string provV1 = R"STRIA(module provider
pub cap Val { fn get() -> i32 }
pub impl Val as Const { fn get() -> i32 { 11 } }
)STRIA";
        const std::string provV2Body = R"STRIA(module provider
pub cap Val { fn get() -> i32 }
pub impl Val as Const { fn get() -> i32 { 22 } }
)STRIA";
        const std::string provV3Sig = R"STRIA(module provider
pub cap Val { fn get() -> i32 }
pub impl Val as Const(x: i32) { fn get() -> i32 { x } }
)STRIA";
        ASSERT_TRUE(StriaTest::writeTextFile(appPath, appSrc));
        ASSERT_TRUE(StriaTest::writeTextFile(modPath, provV1));

        // Cold incremental check checks both modules.
        const ProcResult cCold =
            runCommand({bin, "check", "--incremental", "--cache-dir", cacheDir.string(), appPath.string()});
        ASSERT_EQ(cCold.exitCode, 0) << cCold.stderrText << cCold.stdoutText;
        EXPECT_EQ(cCold.stdoutText, "incremental check: 0 cached, 2 checked\n");

        // Warm incremental check hits both modules from cache.
        const ProcResult cWarm =
            runCommand({bin, "check", "--incremental", "--cache-dir", cacheDir.string(), appPath.string()});
        ASSERT_EQ(cWarm.exitCode, 0) << cWarm.stderrText << cWarm.stdoutText;
        EXPECT_EQ(cWarm.stdoutText, "incremental check: 2 cached, 0 checked\n");

        const auto cOut1 = workDir / "out_v1.c";
        const auto exeOut1 = workDir / "out_v1";
        const ProcResult emit1 = runCommand({bin, "emit-c", appPath.string(), "-o", cOut1.string()});
        ASSERT_EQ(emit1.exitCode, 0) << emit1.stderrText << emit1.stdoutText;
        const ProcResult cc1 = runCommand({cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
                                           cOut1.string(), "-o", exeOut1.string(), "-lm", "-pthread"});
        ASSERT_EQ(cc1.exitCode, 0) << cc1.stderrText << cc1.stdoutText;
        const ProcResult run1 = runCommand({exeOut1.string()});
        ASSERT_EQ(run1.exitCode, 0) << run1.stderrText << run1.stdoutText;
        EXPECT_EQ(run1.stdoutText, "11\n");

        // Body-only edit triggers early cutoff (1 cached, 1 checked) and updates emitted execution.
        ASSERT_TRUE(StriaTest::writeTextFile(modPath, provV2Body));
        const ProcResult cBody =
            runCommand({bin, "check", "--incremental", "--cache-dir", cacheDir.string(), appPath.string()});
        ASSERT_EQ(cBody.exitCode, 0) << cBody.stderrText << cBody.stdoutText;
        EXPECT_EQ(cBody.stdoutText, "incremental check: 1 cached, 1 checked\n");

        const auto cOut2 = workDir / "out_v2.c";
        const auto exeOut2 = workDir / "out_v2";
        const ProcResult emit2 = runCommand({bin, "emit-c", appPath.string(), "-o", cOut2.string()});
        ASSERT_EQ(emit2.exitCode, 0) << emit2.stderrText << emit2.stdoutText;
        const ProcResult cc2 = runCommand({cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
                                           cOut2.string(), "-o", exeOut2.string(), "-lm", "-pthread"});
        ASSERT_EQ(cc2.exitCode, 0) << cc2.stderrText << cc2.stdoutText;
        const ProcResult run2 = runCommand({exeOut2.string()});
        ASSERT_EQ(run2.exitCode, 0) << run2.stderrText << run2.stdoutText;
        EXPECT_EQ(run2.stdoutText, "22\n");

        // Signature edit invalidates interface hash and fails arity check.
        ASSERT_TRUE(StriaTest::writeTextFile(modPath, provV3Sig));
        const ProcResult cSig =
            runCommand({bin, "check", "--incremental", "--cache-dir", cacheDir.string(), appPath.string()});
        EXPECT_NE(cSig.exitCode, 0) << "expected cache invalidation on handler signature edit";
        const std::string comb3 = cSig.stderrText + cSig.stdoutText;
        EXPECT_NE(comb3.find("E_SEMA_CALL_ARITY"), std::string::npos) << comb3;
    }

#if defined(__linux__) && defined(__x86_64__)
    // Verify isolated BuildCache invalidation on named handler body and @embed_str edits.
    {
        const auto selfHost = StriaTest::ensureSelfHostNative();
        ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
        const auto bcDir = tmp.path() / "build_cache_native";
        std::filesystem::create_directories(bcDir);
        const auto bcCache = bcDir / "bcache";
        const auto tagAsset = bcDir / "tag.txt";
        const auto provPath = bcDir / "provider.stria";
        const auto appPath = bcDir / "app.stria";
        const auto outBin = bcDir / "app_bin";

        const std::string bcAppSrc = R"STRIA(module app
import provider
fn main() needs Alloc {
    let line = {
        with provider.Val.Const {
            String.fmt("{}:{}", provider.Val.get(), provider.Val.tag())
        }
    }
    io.println(String.as_str(line))
}
)STRIA";
        const std::string bcProvV1 = R"STRIA(module provider
pub cap Val {
    fn get() -> i32
    fn tag() -> Str
}
pub impl Val as Const {
    fn get() -> i32 { 11 }
    fn tag() -> Str { @embed_str("tag.txt") }
}
)STRIA";
        const std::string bcProvV2 = R"STRIA(module provider
pub cap Val {
    fn get() -> i32
    fn tag() -> Str
}
pub impl Val as Const {
    fn get() -> i32 { 22 }
    fn tag() -> Str { @embed_str("tag.txt") }
}
)STRIA";

        ASSERT_TRUE(StriaTest::writeTextFile(tagAsset, "tag_v1"));
        ASSERT_TRUE(StriaTest::writeTextFile(provPath, bcProvV1));
        ASSERT_TRUE(StriaTest::writeTextFile(appPath, bcAppSrc));

        const std::vector<EnvOverride> emptyPathEnv = {
            {"PATH", std::string("")},
            {"STRIA_STD_DIR", stdDirStr},
        };

        const ProcResult bn1 = runCommandWithEnv({selfHost->native.string(), "build-native", "--cache-dir",
                                                  bcCache.string(), appPath.string(), "-o", outBin.string()},
                                                 emptyPathEnv);
        ASSERT_EQ(bn1.exitCode, 0) << bn1.stderrText << bn1.stdoutText;
        const ProcResult r1 = runCommand({outBin.string()});
        ASSERT_EQ(r1.exitCode, 0) << r1.stderrText << r1.stdoutText;
        EXPECT_EQ(r1.stdoutText, "11:tag_v1\n");

        // Warm build hits BuildCache without rewriting output binary.
        ASSERT_TRUE(backdateFile(outBin));
        const auto mtimeWarm = getMtime(outBin);
        const ProcResult bnWarm = runCommandWithEnv({selfHost->native.string(), "build-native", "--cache-dir",
                                                     bcCache.string(), appPath.string(), "-o", outBin.string()},
                                                    emptyPathEnv);
        ASSERT_EQ(bnWarm.exitCode, 0) << bnWarm.stderrText << bnWarm.stdoutText;
        EXPECT_EQ(getMtime(outBin), mtimeWarm);

        // Named handler body edit invalidates BuildCache and updates output.
        ASSERT_TRUE(StriaTest::writeTextFile(provPath, bcProvV2));
        const ProcResult bnBody = runCommandWithEnv({selfHost->native.string(), "build-native", "--cache-dir",
                                                     bcCache.string(), appPath.string(), "-o", outBin.string()},
                                                    emptyPathEnv);
        ASSERT_EQ(bnBody.exitCode, 0) << bnBody.stderrText << bnBody.stdoutText;
        EXPECT_GT(getMtime(outBin), mtimeWarm);
        const ProcResult r2 = runCommand({outBin.string()});
        ASSERT_EQ(r2.exitCode, 0) << r2.stderrText << r2.stdoutText;
        EXPECT_EQ(r2.stdoutText, "22:tag_v1\n");

        // Editing @embed_str asset referenced inside named handler invalidates BuildCache.
        ASSERT_TRUE(backdateFile(outBin));
        const auto mtimeBeforeAsset = getMtime(outBin);
        ASSERT_TRUE(StriaTest::writeTextFile(tagAsset, "tag_v2"));
        const ProcResult bnAsset = runCommandWithEnv({selfHost->native.string(), "build-native", "--cache-dir",
                                                      bcCache.string(), appPath.string(), "-o", outBin.string()},
                                                     emptyPathEnv);
        ASSERT_EQ(bnAsset.exitCode, 0) << bnAsset.stderrText << bnAsset.stdoutText;
        EXPECT_GT(getMtime(outBin), mtimeBeforeAsset);
        const ProcResult r3 = runCommand({outBin.string()});
        ASSERT_EQ(r3.exitCode, 0) << r3.stderrText << r3.stdoutText;
        EXPECT_EQ(r3.stdoutText, "22:tag_v2\n");
    }
#endif
}

} // namespace NamedCapHandlerTestDetail
