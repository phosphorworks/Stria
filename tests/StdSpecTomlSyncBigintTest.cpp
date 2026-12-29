// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdSpecTomlSyncBigintTestDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

const std::vector<const char*>& crossOsTargets()
{
    static const std::vector<const char*> kTargets = {
        "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
        "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
    };
    return kTargets;
}

const std::vector<const char*>& checkMatrixModules()
{
    static const std::vector<const char*> kModules = {
        "toml.stria",
        "bigint.stria",
    };
    return kModules;
}

void verifySingleCheck(const std::string& compilerBin, const std::filesystem::path& modPath, const char* relMod,
                       const char* target)
{
    SCOPED_TRACE(std::string(relMod) + " @ " + target);
    const ProcResult res = runCommand({
        compilerBin,
        "check",
        "--no-cache",
        "--json",
        "--target",
        target,
        modPath.string(),
    });
    EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << res.stdoutText;
}

void verifyCheckMatrix(const std::string& compilerBin)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const std::filesystem::path stdRoot = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    for (const char* relMod : checkMatrixModules()) {
        const auto modPath = stdRoot / relMod;
        EXPECT_TRUE(std::filesystem::exists(modPath)) << modPath.string();
        if (!std::filesystem::exists(modPath)) {
            continue;
        }
        for (const char* target : crossOsTargets()) {
            verifySingleCheck(compilerBin, modPath, relMod, target);
        }
    }

    // Verify aarch64-linux-gnu on std/sync/thread.stria for AArch64 prctl dispatch.
    // StdCrossOsFsIoSyncTest already checks std/sync/* across the other 6 targets.
    const auto threadMod = stdRoot / "sync/thread.stria";
    EXPECT_TRUE(std::filesystem::exists(threadMod)) << threadMod.string();
    if (std::filesystem::exists(threadMod)) {
        verifySingleCheck(compilerBin, threadMod, "sync/thread.stria", "aarch64-linux-gnu");
    }
}

void compileAndRunStrictC11Threaded(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                                    const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i],
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            StriaSelfHost::kSanitizerAwareOptFlag,
            "-pthread",
        };
        StriaSelfHost::addActiveSanitizerFlags(ccArgs);
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(outBin.string());
        ccArgs.emplace_back("-lm");

        const ProcResult ccRes = runCommand(ccArgs);
        EXPECT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        if (ccRes.exitCode != 0) {
            continue;
        }
        const ProcResult runRes = runCommand({outBin.string()});
        EXPECT_EQ(runRes.exitCode, 0) << compilers[i] << ":\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << compilers[i] << ":\n" << runRes.stderrText;
    }
}

const char* endToEndSpecSource()
{
    return R"(
module std_spec_toml_sync_bigint_e2e

import std/bigint as bigint
import std/io/stream as stream
import std/mem as mem
import std/sync/atomic as atomic
import std/sync/mutex as mutex
import std/sync/thread as thread
import std/toml as toml

struct BuilderWorker {
    out_tid: ArcBox[Atomic[u64]],
    out_name_ok: ArcBox[Atomic[u32]],
}

impl thread.RunnableAlloc for BuilderWorker {
    fn run(inout self: Self) needs Alloc {
        let tid = thread.current_tid()
        let _ = ArcBox.with_ref(in self.out_tid, |in a| {
            Atomic.store(a, tid, .release)
            tid
        })
        let actual = thread.get_current_name()
        let ok: u32 = match target.os {
            .Linux => if String.as_str(actual) == "spec-worker" { 1u32 } else { 0u32 },
            _ => 1u32,
        }
        let _ = ArcBox.with_ref(in self.out_name_ok, |in a| {
            Atomic.store(a, ok, .release)
            ok
        })
    }
}

fn check_toml_and_bigint_leak_free() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(1048576usize, 8192usize)
    with Alloc = ta {
        // 1. TOML v1.0.0 Date/Time parsing, formatting, streaming write_doc, and round-trip.
        var src = String.new()
        String.push_str(inout src, "odt_z = 1979-05-27T07:32:00Z\n")
        String.push_str(inout src, "odt_off = 1979-05-27 00:32:00.999999999999-07:00\n")
        String.push_str(inout src, "odt_neg0 = 1979-05-27t07:32:00-00:00\n")
        String.push_str(inout src, "ldt = 2024-02-29 23:59:59.5\n")
        String.push_str(inout src, "ld = 2000-02-29\n")
        String.push_str(inout src, "lt = 07:32:00.123456\n")
        String.push_str(inout src, "arr = [2026-12-29, 05:07:47, 2026-12-29T05:07:47+05:30]\n")
        String.push_str(inout src, "tbl = { d = 2026-12-29, t = 05:07:47 }\n")

        let doc = toml.parse(String.as_str(src)) catch |_| {
            return 10
        }
        match toml.get_offset_date_time_path(in doc, "odt_off") {
            .Some(dt) => {
                if (dt.nanosecond != 999999999u32) or (dt.offset_minutes != -420i16) {
                    return 11
                }
            }
            .None => {
                return 12
            }
        }
        match toml.get_offset_date_time_path(in doc, "odt_neg0") {
            .Some(dt) => {
                let f = toml.TomlDateTime.format(dt)
                if String.as_str(f) != "1979-05-27T07:32:00-00:00" {
                    return 13
                }
            }
            .None => {
                return 14
            }
        }
        match toml.get_local_date_time_path(in doc, "ldt") {
            .Some(dt) => {
                if (dt.year != 2024u16) or (dt.month != 2u8) or (dt.day != 29u8) or (dt.nanosecond != 500000000u32) {
                    return 15
                }
            }
            .None => {
                return 16
            }
        }
        match toml.get_local_date_path(in doc, "ld") {
            .Some(dt) => {
                if (dt.year != 2000u16) or (dt.month != 2u8) or (dt.day != 29u8) {
                    return 17
                }
            }
            .None => {
                return 18
            }
        }
        match toml.get_local_time_path(in doc, "lt") {
            .Some(dt) => {
                if (dt.hour != 7u8) or (dt.minute != 32u8) or (dt.nanosecond != 123456000u32) {
                    return 19
                }
            }
            .None => {
                return 20
            }
        }

        let formatted = toml.format_doc(in doc)
        var cur = stream.Cursor.new()
        let _ = (toml.write_doc(inout cur, in doc) catch |_| {
            return 21
        })
        if stream.Cursor.as_str(in cur) != String.as_str(formatted) {
            return 22
        }
        let reparsed = toml.parse(String.as_str(formatted)) catch |_| {
            return 23
        }
        if !toml.doc_equals(in doc, in reparsed) {
            return 24
        }

        var rejected_non_leap = false
        let _ = toml.parse("d = 1900-02-29\n") catch |_| {
            rejected_non_leap = true
            toml.TomlDoc.new()
        }
        if !rejected_non_leap {
            return 25
        }

        // 2. RSA-2048 BigUint bytes, mod_pow, to_be_bytes_padded, isqrt, mod_inv, radix, and DER BigInt.
        var mod_bytes = Vec.[u8].new()
        Vec.resize(inout mod_bytes, 256usize, 0u8)
        mod_bytes[0usize] = 0xC1u8
        for i in 1usize..255usize {
            mod_bytes[i] = u8.trunc(((i * 37usize) + 13usize) & 0xFFusize)
        }
        mod_bytes[255usize] = 0x9Fu8
        let rsa_n = bigint.BigUint.from_be_bytes(Vec.as_slice(mod_bytes))
        if bigint.BigUint.bit_len(in rsa_n) != 2048usize {
            return 30
        }
        if !bigint.BigUint.bit(in rsa_n, 2047usize) or !bigint.BigUint.bit(in rsa_n, 0usize) {
            return 31
        }
        let rsa_e = bigint.BigUint.from_u64(65537u64)
        var msg_bytes = Vec.[u8].new()
        Vec.resize(inout msg_bytes, 256usize, 0u8)
        msg_bytes[0usize] = 0x00u8
        msg_bytes[1usize] = 0x02u8
        for i in 2usize..256usize {
            msg_bytes[i] = u8.trunc(((i * 17usize) + 5usize) & 0xFFusize)
        }
        let rsa_m = bigint.BigUint.from_be_bytes(Vec.as_slice(msg_bytes))
        let rsa_c = bigint.BigUint.mod_pow(in rsa_m, in rsa_e, in rsa_n) catch |_| {
            return 32
        }
        match bigint.BigUint.to_be_bytes_padded(in rsa_c, 256usize) {
            .Some(padded) => {
                if Vec.len(padded) != 256usize {
                    return 33
                }
                let rt = bigint.BigUint.from_be_bytes(Vec.as_slice(padded))
                if !bigint.BigUint.eq(in rt, in rsa_c) {
                    return 34
                }
            }
            .None => {
                return 35
            }
        }

        // Exact 512-bit integer square root check.
        let one = bigint.BigUint.one()
        let sq_base = bigint.BigUint.from_str_radix("123456789abcdef0fedcba9876543210aabbccddeeff00112233445566778899", 16u32) catch |_| {
            return 36
        }
        let sq_val = bigint.BigUint.mul(in sq_base, in sq_base)
        let sq_plus = bigint.BigUint.add(in sq_val, in sq_base)
        let r_exact = bigint.BigUint.isqrt(in sq_plus)
        if !bigint.BigUint.eq(in r_exact, in sq_base) {
            return 37
        }

        // Verify that (a * inv) % m == 1.
        let inv_m = bigint.BigUint.from_str_radix("fffffffffffffffffffffffffffffffefffffc2f", 16u32) catch |_| {
            return 38
        }
        let inv_a = bigint.BigUint.from_str_radix("79be667ef9dcbbac55a06295ce870b07", 16u32) catch |_| {
            return 39
        }
        match bigint.BigUint.mod_inv(in inv_a, in inv_m) {
            .Some(inv) => {
                let prod = bigint.BigUint.mul(in inv_a, in inv)
                let (_, rem) = bigint.BigUint.div_rem(in prod, in inv_m) catch |_| {
                    return 40
                }
                if !bigint.BigUint.eq(in rem, in one) {
                    return 41
                }
            }
            .None => {
                return 42
            }
        }

        // Signed BigInt ASN.1 DER two's-complement round-trip.
        let neg_big = bigint.BigInt.from_str_radix("-80000000000000000000000000000001", 16u32) catch |_| {
            return 43
        }
        let der = bigint.BigInt.to_be_bytes_signed(in neg_big)
        if (Vec.len(der) != 17usize) or (der[0usize] != 0xFFu8) {
            return 44
        }
        let der_rt = bigint.BigInt.from_be_bytes_signed(Vec.as_slice(der))
        if !bigint.BigInt.eq(in der_rt, in neg_big) {
            return 45
        }
        let pos_128 = bigint.BigInt.from_i64(128i64)
        let der_128 = bigint.BigInt.to_be_bytes_signed(in pos_128)
        if (Vec.len(der_128) != 2usize) or (der_128[0usize] != 0x00u8) or (der_128[1usize] != 0x80u8) {
            return 46
        }
    }
    let st = mem.TestingAllocator.stats(in ta)
    if (st.alloc_count == 0usize) or (st.live_allocs != 0usize) or (st.live_bytes != 0usize) {
        return 49
    }
    0
}

fn main() -> i32 needs Threads, Alloc {
    let rc = check_toml_and_bigint_leak_free()
    if rc != 0 {
        return rc
    }

    // 3. Atomic explicit ordering methods.
    let a64 = atomic.AtomicU64.new(10u64)
    atomic.AtomicU64.store_ord(in a64, 20u64, atomic.Ordering.Release)
    if atomic.AtomicU64.load_ord(in a64, atomic.Ordering.Acquire) != 20u64 {
        return 50
    }
    if atomic.AtomicU64.fetch_add_ord(in a64, 5u64, atomic.Ordering.AcqRel) != 20u64 {
        return 51
    }
    if !atomic.AtomicU64.compare_exchange_ord(in a64, 25u64, 40u64, atomic.Ordering.SeqCst, atomic.Ordering.Acquire) {
        return 52
    }
    if atomic.AtomicU64.load_ord(in a64, atomic.Ordering.Relaxed) != 40u64 {
        return 53
    }
    let ab = atomic.AtomicBool.new(false)
    if atomic.AtomicBool.fetch_or_ord(in ab, true, atomic.Ordering.SeqCst) {
        return 54
    }
    if !atomic.AtomicBool.load_ord(in ab, atomic.Ordering.Acquire) {
        return 55
    }

    // 4. Mutex try_lock contention across dedicated threads.
    let shared_m = ArcBox.[mutex.Mutex[i64]].new(mutex.Mutex.[i64].new(100i64))
    let entered = ArcBox.[Atomic[u32]].new(Atomic.[u32].new(0u32))
    let probed = ArcBox.[Atomic[u32]].new(Atomic.[u32].new(0u32))
    let m_worker = ArcBox.clone(in shared_m)
    let e_worker = ArcBox.clone(in entered)
    let p_worker = ArcBox.clone(in probed)
    let holder = Thread.spawn(own || -> i64 {
        ArcBox.with_ref(in m_worker, |in mx| {
            mutex.Mutex.with_lock.[i64](in mx, |inout v| {
                let _ = ArcBox.with_ref(in e_worker, |in f| {
                    Atomic.store(f, 1u32, .release)
                    1u32
                })
                loop {
                    let done = ArcBox.with_ref(in p_worker, |in f| Atomic.load(f, .acquire))
                    if done != 0u32 {
                        break
                    }
                    thread.yield_now()
                }
                v = v + 23i64
                v
            })
        })
    })
    loop {
        if ArcBox.with_ref(in entered, |in f| Atomic.load(f, .acquire)) != 0u32 {
            break
        }
        thread.yield_now()
    }
    let busy = ArcBox.with_ref(in shared_m, |in mx| {
        let locked = mutex.Mutex.is_locked(in mx)
        let none = match mutex.Mutex.try_lock.[i64](in mx, |inout v| v) {
            .None => true,
            .Some(_) => false,
        }
        if locked and none { 1u32 } else { 0u32 }
    })
    let _ = ArcBox.with_ref(in probed, |in f| {
        Atomic.store(f, 1u32, .release)
        1u32
    })
    let holder_res = JoinHandle.join(move holder)
    if (busy != 1u32) or (holder_res != 123i64) {
        return 60
    }
    let after_try = ArcBox.with_ref(in shared_m, |in mx| {
        match mutex.Mutex.try_with_lock.[i64](in mx, |inout v| v) {
            .Some(v) => v,
            .None => -1i64,
        }
    })
    if after_try != 123i64 {
        return 61
    }

    // 5. Thread Builder.spawn_alloc execution and Linux thread naming.
    let main_tid = thread.current_tid()
    let tid_slot = ArcBox.[Atomic[u64]].new(Atomic.[u64].new(0u64))
    let name_slot = ArcBox.[Atomic[u32]].new(Atomic.[u32].new(0u32))
    let worker = BuilderWorker.{
        out_tid: ArcBox.clone(in tid_slot),
        out_name_ok: ArcBox.clone(in name_slot),
    }
    let hb = thread.Builder.spawn_alloc.[BuilderWorker](
        thread.Builder.stack_size(thread.Builder.name(thread.Builder.new(), "spec-worker"), 131072usize),
        move worker,
    ) catch |_| {
        return 70
    }
    JoinHandle.join(move hb)
    let child_tid = ArcBox.with_ref(in tid_slot, |in a| Atomic.load(a, .acquire))
    let name_ok = ArcBox.with_ref(in name_slot, |in a| Atomic.load(a, .acquire))
    if (child_tid == 0u64) or (child_tid == main_tid) or (name_ok != 1u32) {
        return 71
    }
    0
}
)";
}

TEST(StdSpecTomlSyncBigintTest, BootstrapCrossTargetChecksAllModifiedModules)
{
    verifyCheckMatrix(STRIA_BOOTSTRAP_BIN_PATH);
}

TEST(StdSpecTomlSyncBigintTest, BootstrapC11EndToEndTomlDateTimeSyncAndBigint2048)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_toml_sync_bigint_boot");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "spec_e2e.stria";
    const auto cPath = guard.path() / "spec_e2e.c";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, endToEndSpecSource()));

    const ProcResult emitRes = runCommand({
        STRIA_BOOTSTRAP_BIN_PATH,
        "emit-c",
        srcPath.string(),
        "-o",
        cPath.string(),
    });
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11Threaded(cPath, guard.path(), "boot_spec_e2e");
}

#if defined(__linux__) && defined(__x86_64__)

std::string moduleFilterForRelPath(std::string_view relPath)
{
    constexpr std::string_view kSuffix = ".stria";
    if (relPath.size() > kSuffix.size() && relPath.ends_with(kSuffix)) {
        relPath.remove_suffix(kSuffix.size());
    }
    return "std/" + std::string(relPath) + "::";
}

const std::vector<const char*>& syncInlineTestModules()
{
    static const std::vector<const char*> kModules = {
        "sync/thread.stria",
        "sync/atomic.stria",
        "sync/mutex.stria",
        "sync.stria",
    };
    return kModules;
}

TEST(StdSpecTomlSyncBigintTest, SelfHostNativeCrossTargetChecksAllModifiedModules)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifyCheckMatrix(selfHost->native.string());
}

TEST(StdSpecTomlSyncBigintTest, SelfHostInlineTestsPassForTomlSyncAndBigint)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const std::filesystem::path stdRoot = std::filesystem::path(STRIA_SOURCE_DIR) / "std";

    // toml.stria and bigint.stria inline tests already run under selfHost->native in StdUnicodeTomlBigintTest.
    for (const char* relMod : syncInlineTestModules()) {
        SCOPED_TRACE(relMod);
        const auto modPath = stdRoot / relMod;
        const std::string filter = moduleFilterForRelPath(relMod);
        const ProcResult res = StriaSelfHost::runStdModuleInlineTests(selfHost->native, modPath, filter);
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + filter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find(", 0 failed"), std::string::npos) << res.stdoutText;
    }
}

TEST(StdSpecTomlSyncBigintTest, SelfHostC11AndNativeElf64EndToEndTomlDateTimeSyncAndBigint2048)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_toml_sync_bigint_sh");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "spec_e2e.stria";
    const auto cPath = guard.path() / "spec_e2e_sh.c";
    const auto nativeBin = guard.path() / "spec_e2e_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, endToEndSpecSource()));

    const ProcResult emitRes = runCommand({
        selfHost->native.string(),
        "emit-c",
        srcPath.string(),
        "-o",
        cPath.string(),
    });
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11Threaded(cPath, guard.path(), "sh_spec_e2e");

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes = runCommand({
            selfHost->native.string(),
            "build-native",
            "--no-cache",
            srcPath.string(),
            "-o",
            nativeBin.string(),
        });
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }

    const ProcResult runRes = runCommand({nativeBin.string()});
    EXPECT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
}

#endif

} // namespace StdSpecTomlSyncBigintTestDetail
