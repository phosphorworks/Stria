// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
#include "SelfHostTestHelpers.h"
#include <fstream>
#include <sys/stat.h>
#endif

namespace NativeX86BackendDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;
using ScopedEnvValue = StriaTest::ScopedSetEnv;

bool hasJsonDiagCode(std::string_view json, std::string_view code)
{
    const std::string needle = "\"code\":\"" + std::string(code) + "\"";
    return json.find(needle) != std::string_view::npos;
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

using StriaSelfHost::copyDirExcludingCache;
using StriaSelfHost::readFileBytes;

uint16_t readLe16(std::string_view bytes, size_t off)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(bytes[off])
                                 | (static_cast<uint16_t>(static_cast<uint8_t>(bytes[off + 1])) << 8U));
}

uint32_t readLe32(std::string_view bytes, size_t off)
{
    return static_cast<uint32_t>(static_cast<uint8_t>(bytes[off]))
        | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 1])) << 8U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 2])) << 16U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 3])) << 24U);
}

uint64_t readLe64(std::string_view bytes, size_t off)
{
    return static_cast<uint64_t>(readLe32(bytes, off)) | (static_cast<uint64_t>(readLe32(bytes, off + 4)) << 32U);
}

void verifyStaticX86_64Elf64(const std::filesystem::path& exePath, std::string& bytesOut)
{
    ASSERT_TRUE(readFileBytes(exePath, bytesOut)) << "cannot read " << exePath;
    ASSERT_GE(bytesOut.size(), 64U + 56U);

    EXPECT_EQ(static_cast<uint8_t>(bytesOut[0]), 0x7FU);
    EXPECT_EQ(bytesOut[1], 'E');
    EXPECT_EQ(bytesOut[2], 'L');
    EXPECT_EQ(bytesOut[3], 'F');
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[4]), 2U); // ELFCLASS64
    EXPECT_EQ(static_cast<uint8_t>(bytesOut[5]), 1U); // ELFDATA2LSB
    EXPECT_EQ(readLe16(bytesOut, 16), 2U); // ET_EXEC
    EXPECT_EQ(readLe16(bytesOut, 18), 62U); // EM_X86_64

    const uint64_t eEntry = readLe64(bytesOut, 24);
    const uint64_t phoff = readLe64(bytesOut, 32);
    const uint16_t phentsize = readLe16(bytesOut, 54);
    const uint16_t phnum = readLe16(bytesOut, 56);
    EXPECT_EQ(phoff, 64ULL);
    EXPECT_EQ(phentsize, 56U);
    ASSERT_GE(phnum, 1U);
    ASSERT_GE(bytesOut.size(), phoff + (static_cast<uint64_t>(phnum) * phentsize));

    uint32_t loadCount = 0;
    bool entryCovered = false;
    for (uint16_t i = 0; i < phnum; ++i) {
        const size_t base = static_cast<size_t>(phoff) + (static_cast<size_t>(i) * phentsize);
        const uint32_t pType = readLe32(bytesOut, base);
        const uint32_t pFlags = readLe32(bytesOut, base + 4);
        const uint64_t pOffset = readLe64(bytesOut, base + 8);
        const uint64_t pVaddr = readLe64(bytesOut, base + 16);
        const uint64_t pFilesz = readLe64(bytesOut, base + 32);
        const uint64_t pMemsz = readLe64(bytesOut, base + 40);
        EXPECT_NE(pType, 2U) << "unexpected PT_DYNAMIC segment";
        EXPECT_NE(pType, 3U) << "unexpected PT_INTERP segment";
        if (pType == 1U) {
            ++loadCount;
            EXPECT_EQ(pOffset % 4096ULL, pVaddr % 4096ULL);
            EXPECT_GE(pMemsz, pFilesz);
            EXPECT_LE(pOffset, bytesOut.size());
            if (pOffset <= bytesOut.size()) {
                EXPECT_LE(pFilesz, bytesOut.size() - pOffset);
            }
            if ((pFlags & 1U) != 0U && eEntry >= pVaddr && (eEntry - pVaddr) < pMemsz) {
                entryCovered = true;
            }
        }
    }
    EXPECT_GE(loadCount, 1U);
    EXPECT_TRUE(entryCovered) << "entry point " << eEntry << " is outside executable PT_LOAD segments";

    struct stat st{};
    ASSERT_EQ(::stat(exePath.c_str(), &st), 0);
    EXPECT_NE(st.st_mode & S_IXUSR, 0U) << "native output must be directly executable";
}

#endif

void verifySysSemaChecks(const std::string& compilerBin, const std::filesystem::path& rootDir)
{
    struct SingleFileCase
    {
        const char* name;
        const char* src;
        const char* diagCode;
    };
    const SingleFileCase singleCases[] = {
        {
            "bad_sys_syscall0",
            "module bad_sys_syscall0\nfn main() -> i32 {\n    let _ = Sys.syscall0(39i64)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_slice_ptr",
            "module bad_sys_slice_ptr\nfn main() -> i32 {\n    let _ = Sys.slice_ptr(\"hi\")\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_mut_slice_ptr",
            "module bad_sys_mut_slice_ptr\nfn main() -> i32 {\n"
            "    var b = [1u8, 2u8]\n    let _ = Sys.mut_slice_ptr(Slice.as_mut(inout b))\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_cstr_ptr",
            "module bad_sys_cstr_ptr\nfn main() -> i32 {\n    let p: CStr = \"x\"\n"
            "    let _ = Sys.cstr_ptr(p)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "spoof_std_linux",
            "module std/os/linux\nfn main() -> i32 {\n    let _ = Sys.syscall0(39i64)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_atomic_load",
            "module bad_sys_atomic_load\nfn main() -> i32 {\n    let _ = Sys.atomic_load_u32_acq(4u64)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_atomic_store",
            "module bad_sys_atomic_store\nfn main() -> i32 {\n    Sys.atomic_store_u32_rel(4u64, 1u32)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_raw_copy_from",
            "module bad_sys_raw_copy_from\nfn main() -> i32 {\n"
            "    var b = [0u8, 0u8]\n    var s = Slice.as_mut(inout b)\n"
            "    let _ = Sys.raw_copy_from(inout s, 4u64, 1usize)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_raw_copy_to",
            "module bad_sys_raw_copy_to\nfn main() -> i32 {\n"
            "    let _ = Sys.raw_copy_to(4u64, \"a\", 1usize)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_sig_install",
            "module bad_sys_sig_install\nfn main() -> i32 {\n    let _ = Sys.signal_flag_install(10)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_sig_check",
            "module bad_sys_sig_check\nfn main() -> i32 {\n    let _ = Sys.signal_flag_check(10)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_sig_take",
            "module bad_sys_sig_take\nfn main() -> i32 {\n    let _ = Sys.signal_flag_take(10)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
        {
            "bad_sys_sig_restore",
            "module bad_sys_sig_restore\nfn main() -> i32 {\n    let _ = Sys.signal_flag_restore(10)\n    0\n}\n",
            "E_SEMA_FFI_QUARANTINE",
        },
    };
    for (const auto& sc : singleCases) {
        const auto p = rootDir / (std::string(sc.name) + ".stria");
        if (!StriaTest::writeTextFile(p, sc.src)) {
            ADD_FAILURE() << "cannot write " << p;
            continue;
        }
        const ProcResult chk = runCommand({compilerBin, "check", "--json", p.string()});
        EXPECT_NE(chk.exitCode, 0) << sc.name << "\nstdout:\n" << chk.stdoutText << "\nstderr:\n" << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << sc.name << " stderr:\n" << chk.stderrText;
        EXPECT_TRUE(hasJsonDiagCode(chk.stdoutText, sc.diagCode))
            << sc.name << " expected " << sc.diagCode << "\nstdout:\n"
            << chk.stdoutText << "\nstderr:\n"
            << chk.stderrText;
    }

    // Verify Sys argument validation inside a manifest-allowed ffi module.
    struct ManifestCase
    {
        const char* name;
        const char* src;
        const char* diagCode;
    };
    const ManifestCase manifestCases[] = {
        {
            "mut_slice_rejects_immut",
            "module app\nfn main() -> i32 {\n    let _ = Sys.mut_slice_ptr(\"readonly\")\n    0\n}\n",
            "E_SEMA_TYPE_MISMATCH",
        },
        {
            "sys_rejects_inout",
            "module app\nfn main() -> i32 {\n    var nr: i64 = 39i64\n"
            "    let _ = Sys.syscall0(inout nr)\n    0\n}\n",
            "E_SEMA_INOUT_UNEXPECTED",
        },
        {
            "sys_rejects_kernel",
            "module app\n@compute\nfn k() -> i64 {\n    Sys.syscall0(39i64)\n}\n"
            "fn main() -> i32 {\n    0\n}\n",
            "E_SEMA_KERNEL_UNSUPPORTED_CALL",
        },
        {
            "raw_copy_from_requires_inout",
            "module app\nfn main() -> i32 {\n"
            "    var b = [0u8, 0u8]\n    let s = Slice.as_mut(inout b)\n"
            "    let _ = Sys.raw_copy_from(s, 4u64, 1usize)\n    0\n}\n",
            "E_SEMA_INOUT_REQUIRED",
        },
        {
            "raw_copy_from_rejects_immut_slice",
            "module app\nfn main() -> i32 {\n"
            "    var s: Str = \"ab\"\n"
            "    let _ = Sys.raw_copy_from(inout s, 4u64, 1usize)\n    0\n}\n",
            "E_SEMA_TYPE_MISMATCH",
        },
        {
            "raw_copy_to_rejects_inout",
            "module app\nfn main() -> i32 {\n"
            "    var dst: u64 = 4u64\n"
            "    let _ = Sys.raw_copy_to(inout dst, \"a\", 1usize)\n    0\n}\n",
            "E_SEMA_INOUT_UNEXPECTED",
        },
        {
            "sys_atomic_load_rejects_kernel",
            "module app\n@compute\nfn k() -> u32 {\n    Sys.atomic_load_u32_acq(4u64)\n}\n"
            "fn main() -> i32 {\n    0\n}\n",
            "E_SEMA_KERNEL_UNSUPPORTED_CALL",
        },
    };
    for (const auto& mc : manifestCases) {
        const auto mdir = rootDir / mc.name;
        const auto srcDir = mdir / "src";
        std::error_code ec;
        std::filesystem::create_directories(srcDir, ec);
        if (ec) {
            ADD_FAILURE() << "cannot create " << srcDir;
            continue;
        }
        if (!StriaTest::writeTextFile(mdir / "stria.toml",
                                      "name = \"sys_check\"\nentry = \"app\"\nffi_modules = [\"app\"]\n")
            || !StriaTest::writeTextFile(srcDir / "main.stria", mc.src)) {
            ADD_FAILURE() << "cannot write manifest fixture " << mc.name;
            continue;
        }
        const ProcResult chk = runCommand({compilerBin, "check", "--json", mdir.string()});
        EXPECT_NE(chk.exitCode, 0) << mc.name << "\nstdout:\n" << chk.stdoutText << "\nstderr:\n" << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << mc.name << " stderr:\n" << chk.stderrText;
        EXPECT_TRUE(hasJsonDiagCode(chk.stdoutText, mc.diagCode))
            << mc.name << " expected " << mc.diagCode << "\nstdout:\n"
            << chk.stdoutText << "\nstderr:\n"
            << chk.stderrText;
    }

    // Verify another std module cannot call Sys intrinsics even under a project manifest.
    const auto stdProbeDir = rootDir / "std_quarantine_probe";
    const auto fakeStdDir = stdProbeDir / "std";
    const auto projDir = stdProbeDir / "proj";
    std::error_code ec;
    std::filesystem::create_directories(fakeStdDir / "os", ec);
    std::filesystem::create_directories(projDir / "src", ec);
    ASSERT_FALSE(ec);
    ASSERT_TRUE(StriaTest::writeTextFile(fakeStdDir / "os" / "other.stria",
                                         "module std/os/other\npub fn pid() -> i64 { Sys.syscall0(39i64) }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml",
                                         "name = \"std_probe\"\nentry = \"app\"\nffi_modules = [\"app\"]\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria",
                                         "module app\nimport std/os/other as other\n"
                                         "fn main() -> i32 { i32.trunc(other.pid()) }\n"));
    {
        const ScopedEnvValue customStd("STRIA_STD_DIR", fakeStdDir.c_str());
        const ProcResult chk = runCommand({compilerBin, "check", "--json", projDir.string()});
        EXPECT_NE(chk.exitCode, 0) << "stdout:\n" << chk.stdoutText << "\nstderr:\n" << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;
        EXPECT_TRUE(hasJsonDiagCode(chk.stdoutText, "E_SEMA_FFI_QUARANTINE")) << "stdout:\n"
                                                                              << chk.stdoutText << "\nstderr:\n"
                                                                              << chk.stderrText;
    }
}

TEST(NativeX86BackendTest, SysIntrinsicsQuarantinedAndStdLinuxPassesUnderC11)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_sys_quarantine");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    verifySysSemaChecks(STRIA_BIN_PATH, guard.path());

#if defined(__linux__) && defined(__x86_64__)
    // Verify std/os/linux.stria inline unit test passes under the C11 backend as well.
    const auto stdLinux = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "os" / "linux.stria";
    const ProcResult linuxTest = runCommand({STRIA_BIN_PATH, "test", stdLinux.string()});
    EXPECT_EQ(linuxTest.exitCode, 0) << "stderr:\n" << linuxTest.stderrText << "\nstdout:\n" << linuxTest.stdoutText;
    EXPECT_TRUE(linuxTest.stderrText.empty()) << linuxTest.stderrText;
    EXPECT_NE(linuxTest.stdoutText.find("PASS std/os/linux::"), std::string::npos) << linuxTest.stdoutText;
#endif
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

TEST(NativeX86BackendTest, StandaloneNativeElf64ProgramsTrapsSyscallsAndDeterminism)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_native_x86_64");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& selfHostBin = selfHost->native;

    // 1. Verify self-hosted compiler enforces all Sys quarantine and Sema checks.
    const auto selfCheckDir = guard.path() / "self_sys_checks";
    std::error_code ec;
    std::filesystem::create_directories(selfCheckDir, ec);
    ASSERT_FALSE(ec);
    verifySysSemaChecks(selfHostBin.string(), selfCheckDir);

    // 2. Compile and execute examples/hello.stria natively with PATH cleared, and check determinism.
    const auto helloSrc = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "hello.stria";
    const auto helloExe1 = guard.path() / "hello_native_1";
    const auto helloExe2 = guard.path() / "hello_native_2";
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult b1 =
            runCommand({selfHostBin.string(), "build-native", helloSrc.string(), "-o", helloExe1.string()});
        ASSERT_EQ(b1.exitCode, 0) << "hello build-native stderr:\n" << b1.stderrText;
        EXPECT_TRUE(b1.stderrText.empty()) << b1.stderrText;

        const ProcResult b2 =
            runCommand({selfHostBin.string(), "build-native", helloSrc.string(), "-o", helloExe2.string()});
        ASSERT_EQ(b2.exitCode, 0) << "hello second build-native stderr:\n" << b2.stderrText;
    }

    std::string helloBytes1;
    std::string helloBytes2;
    ASSERT_NO_FATAL_FAILURE(verifyStaticX86_64Elf64(helloExe1, helloBytes1));
    ASSERT_NO_FATAL_FAILURE(verifyStaticX86_64Elf64(helloExe2, helloBytes2));
    EXPECT_EQ(helloBytes1, helloBytes2);

    const ProcResult helloDefault = runCommand({helloExe1.string()});
    EXPECT_EQ(helloDefault.exitCode, 0) << helloDefault.stderrText;
    EXPECT_TRUE(helloDefault.stderrText.empty()) << helloDefault.stderrText;
    EXPECT_EQ(helloDefault.stdoutText, "hello from Stria\n35\n");

    const ProcResult helloCustom = runCommand({helloExe1.string(), "Stria"});
    EXPECT_EQ(helloCustom.exitCode, 0) << helloCustom.stderrText;
    EXPECT_TRUE(helloCustom.stderrText.empty()) << helloCustom.stderrText;
    EXPECT_EQ(helloCustom.stdoutText, "Stria\n35\n");

    // 3. Verify build-native CLI rejects invalid arguments cleanly.
    const ProcResult cliNoOut = runCommand({selfHostBin.string(), "build-native", helloSrc.string()});
    EXPECT_NE(cliNoOut.exitCode, 0);
    EXPECT_FALSE(cliNoOut.stderrText.empty());

    const ProcResult cliNoTarget = runCommand({selfHostBin.string(), "build-native", "-o", helloExe1.string()});
    EXPECT_NE(cliNoTarget.exitCode, 0);
    EXPECT_FALSE(cliNoTarget.stderrText.empty());

    const ProcResult cliExtraArg = runCommand(
        {selfHostBin.string(), "build-native", helloSrc.string(), helloSrc.string(), "-o", helloExe1.string()});
    EXPECT_NE(cliExtraArg.exitCode, 0);
    EXPECT_FALSE(cliExtraArg.stderrText.empty());

    const ProcResult cliUnknownFlag =
        runCommand({selfHostBin.string(), "build-native", "--bogus", helloSrc.string(), "-o", helloExe1.string()});
    EXPECT_NE(cliUnknownFlag.exitCode, 0);
    EXPECT_FALSE(cliUnknownFlag.stderrText.empty());

    // 4. Verify native backend reports E_EMIT_NATIVE on unsupported constructs.
    struct UnsupportedCase
    {
        const char* name;
        const char* src;
    };
    const UnsupportedCase unsupportedCases[] = {
        {
            "unsup_bit_uint",
            "module unsup_bit_uint\nfn main() -> i32 {\n    let x: u7 = 5u7\n    i32.from(x)\n}\n",
        },
        {
            "unsup_packed_struct",
            "module unsup_packed\n@packed\nstruct P { a: u8, b: u32 }\n"
            "fn main() -> i32 {\n    let p = P.{ a: 1u8, b: 2u32 }\n    i32.trunc(p.b)\n}\n",
        },
        {
            "unsup_float_match_pat",
            "module unsup_fmatch\nfn main() -> i32 {\n    let x: f64 = 1.0\n"
            "    match x {\n        1.0 => 1,\n        _ => 0,\n    }\n}\n",
        },
        {
            "unsup_table_bit_uint",
            "module unsup_table_u7\ntable BadTbl { x: u7 }\n"
            "fn main() -> i32 needs Alloc {\n    var t = BadTbl.new(2usize)\n"
            "    let _ = Table.insert(inout t, BadTbl.{ x: 3u7 })\n    0\n}\n",
        },
        {
            "unsup_std140_strided_array",
            "module unsup_std140\n@flat @layout(std140)\nstruct BadStd140 { a: [f32; 2] }\n"
            "fn main() -> i32 {\n    let s = BadStd140.{ a: [1.0f32, 2.0f32] }\n    i32.trunc(s.a[0])\n}\n",
        },
        {
            "unsup_deep_repeat_bad_type",
            "module unsup_deep_repeat\n"
            "struct L14 { bad: u7 }\n"
            "struct L13 { f: L14 }\nstruct L12 { f: L13 }\nstruct L11 { f: L12 }\n"
            "struct L10 { f: L11 }\nstruct L9 { f: L10 }\nstruct L8 { f: L9 }\nstruct L7 { f: L8 }\n"
            "struct L6 { f: L7 }\nstruct L5 { f: L6 }\nstruct L4 { f: L5 }\nstruct L3 { f: L4 }\n"
            "struct L2 { f: L3 }\nstruct L1 { f: L2 }\nstruct L0 { f: L1 }\n"
            "fn touch_deep(x: Option[L0]) -> i32 {\n    let _ = x\n    0\n}\n"
            "fn touch_leaf(y: Option[L14]) -> i32 {\n    let _ = y\n    0\n}\n"
            "fn main() -> i32 {\n"
            "    let _ = touch_deep(Option.[L0].None)\n"
            "    touch_leaf(Option.[L14].None)\n"
            "}\n",
        },
    };
    for (const auto& uc : unsupportedCases) {
        const auto up = guard.path() / (std::string(uc.name) + ".stria");
        const auto ue = guard.path() / uc.name;
        if (!StriaTest::writeTextFile(up, uc.src)) {
            ADD_FAILURE() << "cannot write " << uc.name;
            continue;
        }
        ProcResult bu;
        {
            const ScopedEnvValue emptyPath("PATH", "");
            bu = runCommand({selfHostBin.string(), "build-native", up.string(), "-o", ue.string()});
        }
        EXPECT_NE(bu.exitCode, 0) << uc.name << " expected E_EMIT_NATIVE failure";
        EXPECT_NE(bu.stderrText.find("E_EMIT_NATIVE"), std::string::npos) << uc.name << " stderr:\n" << bu.stderrText;
    }

    // 5. Compile and execute a comprehensive native program covering features and regression fixes.
    constexpr std::string_view kFullSrc = R"(module full_native

const WEIGHTS: [i32; 4] = [3, 5, 7, 11]

@flat
struct Pair {
    a: i32,
    b: i32,
}

@flat
struct Big48 {
    a: i64,
    b: i64,
    c: i64,
    d: i64,
    e: i64,
    f: i64,
}

@flat
@zero_pad
struct PaddedEq {
    tag: u8,
    val: i64,
    score: f64,
}

struct NamedBox {
    name: String,
    id: i32,
}

@flat
struct FmtBuf {
    data: [u8; 64],
}

enum Op {
    Zero,
    Add(i32, i32),
    Scale(i32),
}

fn fib(n: i32) -> i32 {
    if n <= 1 {
        n
    } else {
        fib(n - 1) + fib(n - 2)
    }
}

fn sum_big48(x: Big48, k: i64) -> i64 {
    x.a + x.b + x.c + x.d + x.e + x.f + k
}

fn eval_op(op: Op, base: i32) -> i32 {
    match op {
        .Zero => 0,
        .Add(0, y) => y + 100,
        .Add(x, y) if x > y => (x + y) * 2,
        .Add(x, y) => x + y,
        .Scale(k) => base * k,
    }
}

fn classify_opt(o: Option[i32]) -> i32 {
    match o {
        .Some(0) => 100,
        .Some(x) => x,
        .None => -1,
    }
}

fn classify_pair(p: (i32, i32)) -> i32 {
    match p {
        (1, y) => y + 50,
        (x, 2) => x + 70,
        (x, y) => x + y,
    }
}

fn bump_pair(inout p: Pair, d: i32) {
    p.a = p.a + d
    p.b = p.b - d
}

fn run_defer(inout log: String) needs Alloc {
    defer String.push_str(inout log, "1")
    defer String.push_str(inout log, "2")
    String.push_str(inout log, "0")
}

table EarlyRetItems {
    val: i32,
    tag: i32,
}

fn check_table_each_early_return() -> i32 needs Alloc {
    var tbl = EarlyRetItems.new(4usize)
    let note = String.from_str("alive")
    var kept = Vec.[i32].new()
    let _ = Table.insert(inout tbl, EarlyRetItems.{ val: 10, tag: 1 })
    let _ = Table.insert(inout tbl, EarlyRetItems.{ val: 20, tag: 2 })
    let _ = Table.insert(inout tbl, EarlyRetItems.{ val: 30, tag: 3 })
    let _ = Table.insert(inout tbl, EarlyRetItems.{ val: 40, tag: 4 })
    Table.each(in tbl.col.val, |_, v| {
        let scratch = String.from_str("row")
        assert(String.len(scratch) == 3usize)
        if v == 20 {
            return
        }
        Vec.push(inout kept, v)
    })
    assert(String.as_str(note) == "alive")
    assert(Table.len(tbl) == 4usize)
    assert(Vec.len(kept) == 3usize)
    assert(kept[0usize] == 10)
    assert(kept[1usize] == 30)
    assert(kept[2usize] == 40)
    kept[0usize] + kept[1usize] + kept[2usize]
}

fn main(args: view [Str]) -> i32 needs Alloc {
    assert(check_table_each_early_return() == 80)
    // Recursion and >32-byte first aggregate parameter.
    assert(fib(10) == 55)
    let big = Big48.{ a: 1i64, b: 2i64, c: 3i64, d: 4i64, e: 5i64, f: 6i64 }
    assert(sum_big48(big, 100i64) == 121i64)

    // Checked, wrapping, saturating, div_or, and rem_or arithmetic.
    let wrap_u8: u8 = 250u8 +% 10u8
    assert(wrap_u8 == 4u8)
    let sat_hi: u8 = 220u8 +| 80u8
    let sat_lo: u8 = 10u8 -| 40u8
    assert(sat_hi == 255u8)
    assert(sat_lo == 0u8)
    let sat_i32_hi: i32 = 2147483640 +| 100
    let sat_i32_lo: i32 = -2147483640 -| 100
    assert(sat_i32_hi == 2147483647)
    assert(sat_i32_lo == -2147483648)
    assert(div_or(100, 0, 77) == 77)
    assert(rem_or(100, 0, 13) == 13)
    assert(div_or(100, 4, 0) == 25)

    // Scalar f32 and f64 SSE2 math, sqrt, to_i64_sat, NaN-aware min/max, and u64 >= 2^63 casts.
    let r32 = f32.sqrt(16.0f32) + 2.5f32
    assert(f32.to_i32_sat(r32 * 2.0f32) == 13)
    assert(f32.to_i64_sat(1234.0f32) == 1234i64)
    assert(f32.to_i64_sat(1.0e30f32) == 9223372036854775807i64)
    assert(f32.to_i64_sat(-1.0e30f32) == -9223372036854775807i64 - 1i64)
    let nan64 = 0.0 / 0.0
    let nan32 = 0.0f32 / 0.0f32
    assert(f32.to_i64_sat(nan32) == 0i64)
    assert(f64.min(nan64, 5.0) == 5.0)
    assert(f64.min(5.0, nan64) == 5.0)
    assert(f64.max(nan64, -2.0) == -2.0)
    assert(f32.min(nan32, 3.0f32) == 3.0f32)
    assert(f32.max(3.0f32, nan32) == 3.0f32)
    let r64 = f64.sqrt(25.0) * 3.0 - 1.0
    assert(f64.to_i32_sat(r64) == 14)

    let hi_u64: u64 = 0xC000000000000000u64
    let hi_f64: f64 = f64.from(hi_u64)
    assert(hi_f64 > 0.0)
    assert(u64.trunc(hi_f64) == hi_u64)
    let half_u64: u64 = 0x8000000000000000u64
    let half_f32: f32 = f32.trunc(half_u64)
    assert(u64.trunc(half_f32) == half_u64)

    // SSE2 128-bit u8x16 saturating add and sub.
    var raw = [
        200u8, 250u8, 10u8, 0u8, 50u8, 100u8, 150u8, 255u8,
        1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8,
    ]
    let va = u8x16.load(Slice.as_view(raw), 0usize)
    let vb = u8x16.splat(20u8)
    let v_add = va +| vb
    let v_sub = va -| vb
    var out_add = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    var out_sub = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    u8x16.store(Slice.as_mut(inout out_add), 0usize, v_add)
    u8x16.store(Slice.as_mut(inout out_sub), 0usize, v_sub)
    assert(out_add[0usize] == 220u8)
    assert(out_add[1usize] == 255u8)
    assert(out_sub[2usize] == 0u8)
    assert(out_sub[5usize] == 80u8)

    // Structs, zeroed init, field equality with padding and floats, enums, Option, and nested match.
    var p = Pair.{ a: 10, ..zeroed }
    bump_pair(inout p, 3)
    assert((p.a == 13) and (p.b == -3))
    let pe1 = PaddedEq.{ tag: 7u8, val: 99i64, score: -0.0 }
    let pe2 = PaddedEq.{ tag: 7u8, val: 99i64, score: 0.0 }
    let pe_nan = PaddedEq.{ tag: 7u8, val: 99i64, score: nan64 }
    assert(pe1 == pe2)
    assert(pe_nan != pe_nan)
    assert(eval_op(Op.Zero, 5) == 0)
    assert(eval_op(Op.Add(0, 12), 5) == 112)
    assert(eval_op(Op.Add(9, 4), 5) == 26)
    assert(eval_op(Op.Add(2, 7), 5) == 9)
    assert(eval_op(Op.Scale(6), 5) == 30)
    assert(classify_opt(Option.Some(0)) == 100)
    assert(classify_opt(Option.Some(17)) == 17)
    assert(classify_opt(Option.[i32].None) == -1)
    assert(classify_pair((1, 8)) == 58)
    assert(classify_pair((9, 2)) == 79)
    assert(classify_pair((3, 4)) == 7)

    let opt_some: Option[i32] = Option.Some(42)
    let opt_none: Option[i32] = Option.[i32].None
    assert((opt_some ?? 9) == 42)
    assert((opt_none ?? 9) == 9)

    // Discarded owning field place expression must not double-free on scope exit.
    let nb = NamedBox.{ name: String.from_str("alive"), id: 1 }
    nb.name
    assert(String.as_str(nb.name) == "alive")

    // Temporary String equality and Vec[String].clear.
    assert(String.fmt("v={}", 42) == String.from_str("v=42"))
    var words = Vec.[String].new()
    Vec.push(inout words, String.from_str("alpha"))
    Vec.push(inout words, String.from_str("beta"))
    Vec.clear(inout words)
    assert(Vec.len(words) == 0usize)
    Vec.push(inout words, String.from_str("gamma"))
    assert(String.as_str(words[0usize]) == "gamma")

    // Const array in .rodata and inclusive/exclusive for loops.
    var wsum: i32 = 0
    for i in 0usize..4usize {
        wsum = wsum + WEIGHTS[i]
    }
    assert(wsum == 26)
    var inc_sum: i32 = 0
    for k in 1..=5 {
        inc_sum = inc_sum + k
    }
    assert(inc_sum == 15)

    // Value-bearing loop break.
    var idx: i32 = 0
    let found: i32 = loop {
        idx = idx + 1
        if idx == 6 {
            break idx * 7
        }
    }
    assert(found == 42)

    // Defer LIFO ordering with String.
    var dlog = String.new()
    run_defer(inout dlog)
    assert(String.as_str(dlog) == "021")

    // Vec[i64], BumpArena, TempVec, TempStr, and fmt.to.
    var nums = Vec.[i64].with_capacity(4usize)
    for j in 0i64..6i64 {
        Vec.push(inout nums, j * 10i64)
    }
    assert(Vec.len(nums) == 6usize)
    assert(nums[5usize] == 50i64)
    let popped = Vec.pop(inout nums)
    assert((popped ?? -1i64) == 50i64)

    var arena = BumpArena.new(4096usize)
    var scratch_sum: i64 = 0i64
    with Scratch = inout arena {
        var tv = TempVec.[i64].with_capacity(4usize)
        for v in Vec.as_slice(nums) {
            TempVec.push(inout tv, v + 1i64)
        }
        for v in TempVec.as_slice(tv) {
            scratch_sum = scratch_sum + v
        }
        var ts = TempStr.from_str("sum=")
        let msg = TempStr.fmt("{}{}", TempStr.as_str(ts), scratch_sum)
        assert(TempStr.as_str(msg) == "sum=105")
    }
    assert(scratch_sum == 105i64)

    var fbuf = FmtBuf.{ ..zeroed }
    var fslice = Slice.as_mut(inout fbuf.data)
    let arg_tag = if Slice.len(args) > 1usize { args[1usize] } else { "none" }
    let written = fmt.to(inout fslice, "tag={} fib={} sum={}", arg_tag, fib(8), scratch_sum)
    match written {
        .Some(n) => io.println(Slice.sub(Slice.as_view(fbuf.data), 0usize, n)),
        .None => assert(false),
    }
    0
}
)";
    const auto fullPath = guard.path() / "full_native.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(fullPath, kFullSrc));
    const auto fullExe = guard.path() / "full_native";
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bf =
            runCommand({selfHostBin.string(), "build-native", fullPath.string(), "-o", fullExe.string()});
        ASSERT_EQ(bf.exitCode, 0) << "full_native build-native stderr:\n" << bf.stderrText;
        EXPECT_TRUE(bf.stderrText.empty()) << bf.stderrText;
    }
    std::string fullBytes;
    ASSERT_NO_FATAL_FAILURE(verifyStaticX86_64Elf64(fullExe, fullBytes));
    const ProcResult fullRun = runCommand({fullExe.string(), "ok"});
    EXPECT_EQ(fullRun.exitCode, 0) << fullRun.stderrText;
    EXPECT_TRUE(fullRun.stderrText.empty()) << fullRun.stderrText;
    EXPECT_EQ(fullRun.stdoutText, "tag=ok fib=21 sum=105\n");

#if defined(__linux__)
    // 6. Execute a direct std/os/linux syscall program using openat_cstr, write, read, close, and clock_monotonic_ns.
    const auto roundtripFile = guard.path() / "syscall_io.txt";
    const std::string linuxSrc =
        "module linux_direct\n"
        "import std/os/linux as linux\n"
        "fn main() -> i32 {\n"
        "    let t0 = linux.clock_monotonic_ns()\n"
        "    let path: CStr = \"" + roundtripFile.string() + "\"\n"
        "    let wfd = linux.openat_cstr(linux.AT_FDCWD, path, linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC, 420u32)\n"
        "    assert(wfd >= 0)\n"
        "    let payload = \"direct-linux-syscall\"\n"
        "    let nw = linux.write(wfd, payload)\n"
        "    assert(nw == 20i64)\n"
        "    assert(linux.close(wfd) == 0)\n"
        "    let rfd = linux.openat_cstr(linux.AT_FDCWD, path, linux.O_RDONLY, 0u32)\n"
        "    assert(rfd >= 0)\n"
        "    var buf = [\n"
        "        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,\n"
        "        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,\n"
        "        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,\n"
        "    ]\n"
        "    let nr = linux.read(rfd, Slice.as_mut(inout buf))\n"
        "    assert(nr == 20i64)\n"
        "    assert(linux.close(rfd) == 0)\n"
        "    let got = Slice.sub(Slice.as_view(buf), 0usize, usize.trunc(nr))\n"
        "    assert(got == payload)\n"
        "    let t1 = linux.clock_monotonic_ns()\n"
        "    assert(t0 > 0i64)\n"
        "    assert(t1 >= t0)\n"
        "    let _ = linux.write(1, got)\n"
        "    let _ = linux.write(1, \"\\n\")\n"
        "    0\n"
        "}\n";
    const auto linuxPath = guard.path() / "linux_direct.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(linuxPath, linuxSrc));
    const auto linuxExe = guard.path() / "linux_direct";
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bl =
            runCommand({selfHostBin.string(), "build-native", linuxPath.string(), "-o", linuxExe.string()});
        ASSERT_EQ(bl.exitCode, 0) << "linux_direct build-native stderr:\n" << bl.stderrText;
        EXPECT_TRUE(bl.stderrText.empty()) << bl.stderrText;
    }
    std::string linuxBytes;
    ASSERT_NO_FATAL_FAILURE(verifyStaticX86_64Elf64(linuxExe, linuxBytes));
    const ProcResult linuxRun = runCommand({linuxExe.string()});
    EXPECT_EQ(linuxRun.exitCode, 0) << linuxRun.stderrText;
    EXPECT_TRUE(linuxRun.stderrText.empty()) << linuxRun.stderrText;
    EXPECT_EQ(linuxRun.stdoutText, "direct-linux-syscall\n");
#endif

    // 7. Verify native runtime traps for bounds, overflow, division by zero, and signed minimum division.
    struct TrapCase
    {
        const char* name;
        const char* src;
        const char* expectedErr;
    };
    const TrapCase trapCases[] = {
        {
            "trap_oob",
            "module trap_oob\nfn read_at(xs: view [i32], i: usize) -> i32 { xs[i] }\n"
            "fn main() -> i32 {\n    let arr = [1, 2, 3]\n    read_at(Slice.as_view(arr), 5usize)\n}\n",
            "index out of bounds",
        },
        {
            "trap_overflow",
            "module trap_ovf\nfn add_checked(a: i32, b: i32) -> i32 { a + b }\n"
            "fn main() -> i32 {\n    add_checked(2147483647, 1)\n}\n",
            "integer overflow",
        },
        {
            "trap_div0",
            "module trap_div0\nfn div_checked(a: i32, b: i32) -> i32 { a / b }\n"
            "fn main() -> i32 {\n    div_checked(42, 0)\n}\n",
            "division by zero",
        },
        {
            "trap_div_min",
            "module trap_div_min\nfn div_checked(a: i32, b: i32) -> i32 { a / b }\n"
            "fn main() -> i32 {\n    div_checked(-2147483647 - 1, -1)\n}\n",
            "integer overflow",
        },
    };
    for (const auto& tc : trapCases) {
        const auto tp = guard.path() / (std::string(tc.name) + ".stria");
        const auto te = guard.path() / tc.name;
        if (!StriaTest::writeTextFile(tp, tc.src)) {
            ADD_FAILURE() << "cannot write " << tc.name;
            continue;
        }
        ProcResult bt;
        {
            const ScopedEnvValue emptyPath("PATH", "");
            bt = runCommand({selfHostBin.string(), "build-native", tp.string(), "-o", te.string()});
        }
        EXPECT_EQ(bt.exitCode, 0) << tc.name << " stderr:\n" << bt.stderrText;
        if (bt.exitCode != 0) {
            continue;
        }
        const ProcResult tr = runCommand({te.string()});
        EXPECT_NE(tr.exitCode, 0) << tc.name << " expected non-zero trap exit";
        EXPECT_NE(tr.stderrText.find(tc.expectedErr), std::string::npos) << tc.name << " stderr:\n" << tr.stderrText;
    }
}

TEST(NativeX86BackendTest, NativeSelfHostingFixedPointAndExamples)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_native_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcRoot = std::filesystem::path(STRIA_SOURCE_DIR);
    const auto projDir = guard.path() / "compiler";
    const auto stdDir = guard.path() / "std";
    std::string copyErr;
    ASSERT_TRUE(copyDirExcludingCache(srcRoot / "compiler", projDir, copyErr)) << copyErr;
    ASSERT_TRUE(copyDirExcludingCache(srcRoot / "std", stdDir, copyErr)) << copyErr;

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& selfHostBin = selfHost->native;

    const auto native1 = guard.path() / "stria_native1";
    const auto native2 = guard.path() / "stria_native2";
    const auto native3 = guard.path() / "stria_native3";
    {
        const ScopedEnvValue emptyPath("PATH", "");

        const ProcResult r1 =
            runCommand({selfHostBin.string(), "build-native", projDir.string(), "-o", native1.string()});
        ASSERT_EQ(r1.exitCode, 0) << "stria_native1 build-native stderr:\n" << r1.stderrText;
        EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;

        const ProcResult r2 = runCommand({native1.string(), "build-native", projDir.string(), "-o", native2.string()});
        ASSERT_EQ(r2.exitCode, 0) << "stria_native2 build-native stderr:\n" << r2.stderrText;
        EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;

        const ProcResult r3 = runCommand({native2.string(), "build-native", projDir.string(), "-o", native3.string()});
        ASSERT_EQ(r3.exitCode, 0) << "stria_native3 build-native stderr:\n" << r3.stderrText;
        EXPECT_TRUE(r3.stderrText.empty()) << r3.stderrText;
    }

    std::string bytes0;
    std::string bytes1;
    std::string bytes2;
    std::string bytes3;
    ASSERT_NO_FATAL_FAILURE(verifyStaticX86_64Elf64(selfHostBin, bytes0));
    ASSERT_NO_FATAL_FAILURE(verifyStaticX86_64Elf64(native1, bytes1));
    ASSERT_NO_FATAL_FAILURE(verifyStaticX86_64Elf64(native2, bytes2));
    ASSERT_NO_FATAL_FAILURE(verifyStaticX86_64Elf64(native3, bytes3));
    EXPECT_EQ(bytes0.size(), bytes1.size());
    EXPECT_EQ(bytes0, bytes1) << "C11-built stria_native and stria_native1 differ";
    EXPECT_EQ(bytes1.size(), bytes2.size());
    EXPECT_EQ(bytes1, bytes2) << "stria_native1 and stria_native2 differ";
    EXPECT_EQ(bytes2.size(), bytes3.size());
    EXPECT_EQ(bytes2, bytes3) << "stria_native2 and stria_native3 differ";

    // Run native compiler self-check in JSON mode on its own sources.
    const ProcResult chk = runCommand({native2.string(), "check", "--json", projDir.string()});
    EXPECT_EQ(chk.exitCode, 0) << "stdout:\n" << chk.stdoutText << "\nstderr:\n" << chk.stderrText;
    EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;
    EXPECT_NE(chk.stdoutText.find("\"ok\":true"), std::string::npos) << chk.stdoutText;
    EXPECT_NE(chk.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << chk.stdoutText;

    // Build and execute repo examples natively with PATH cleared.
    struct ExampleCase
    {
        const char* relPath;
        const char* outName;
        std::vector<std::string> args;
        const char* expectedStdout;
    };
    const ExampleCase examples[] = {
        {"hello.stria", "ex_hello", {}, "hello from Stria\n35\n"},
        {"particles.stria", "ex_particles", {}, "18\n16\n4\n255\n0\n"},
        {"containers_arena.stria", "ex_containers_arena", {"native"}, "cooled=8,23\n[job-native: count=3 total=55]\n"},
    };
    for (const auto& ex : examples) {
        const auto exSrc = srcRoot / "examples" / ex.relPath;
        const auto exBin = guard.path() / ex.outName;
        ProcResult b;
        {
            const ScopedEnvValue emptyPath("PATH", "");
            b = runCommand({native2.string(), "build-native", exSrc.string(), "-o", exBin.string()});
        }
        EXPECT_EQ(b.exitCode, 0) << ex.relPath << " stderr:\n" << b.stderrText;
        EXPECT_TRUE(b.stderrText.empty()) << ex.relPath << " stderr:\n" << b.stderrText;
        if (b.exitCode != 0) {
            continue;
        }
        std::string exBytes;
        verifyStaticX86_64Elf64(exBin, exBytes);
        if (HasFatalFailure()) {
            continue;
        }
        std::vector<std::string> cmd = {exBin.string()};
        cmd.insert(cmd.end(), ex.args.begin(), ex.args.end());
        const ProcResult run = runCommand(cmd);
        EXPECT_EQ(run.exitCode, 0) << ex.relPath << " stderr:\n" << run.stderrText;
        EXPECT_TRUE(run.stderrText.empty()) << ex.relPath << " stderr:\n" << run.stderrText;
        EXPECT_EQ(run.stdoutText, ex.expectedStdout) << ex.relPath;
    }
}

#if defined(__linux__)
TEST(NativeX86BackendTest, SysAtomicsRawCopyAndSignalFlagsC11AndNative)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_sys_intrinsics_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto okProj = guard.path() / "ok_proj";
    ASSERT_TRUE(StriaTest::writeTextFile(okProj / "stria.toml", R"(
[package]
name = "sys_intrinsics_ok"
entry = "src/main.stria"
ffi_modules = ["app"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(okProj / "src/main.stria", R"(
module app

import std/os/linux as linux

@flat @align(8)
struct AlignedBuf {
    bytes: [u8; 32],
}

fn main() {
    var backing = AlignedBuf.{ ..zeroed }
    let base_i64 = Sys.mut_slice_ptr(Slice.as_mut(inout backing.bytes))
    let base = bitcast.[u64](base_i64)
    assert((base != 0u64) and ((base & 3u64) == 0u64))

    // 1. Acquire/release raw-address u32 atomics.
    Sys.atomic_store_u32_rel(base, 0x1234_5678u32)
    assert(Sys.atomic_load_u32_acq(base) == 0x1234_5678u32)
    Sys.atomic_store_u32_rel(base +% 4u64, 0xDEAD_BEEFu32)
    assert(Sys.atomic_load_u32_acq(base +% 4u64) == 0xDEAD_BEEFu32)

    // 2. Userspace raw_copy_to and raw_copy_from plus boundary rejections.
    assert(Sys.raw_copy_to(base +% 8u64, "hello-sys!", 10usize) == 10usize)
    var out = AlignedBuf.{ ..zeroed }
    var out_s = Slice.sub(Slice.as_mut(inout out.bytes), 0usize, 10usize)
    assert(Sys.raw_copy_from(inout out_s, base +% 8u64, 10usize) == 10usize)
    assert(Slice.sub(Slice.as_view(out.bytes), 0usize, 10usize) == "hello-sys!")

    // Overlapping copy inside the same buffer (dst > src).
    assert(Sys.raw_copy_to(base +% 10u64, Slice.sub(Slice.as_view(backing.bytes), 8usize, 14usize), 6usize) == 6usize)
    var ov = AlignedBuf.{ ..zeroed }
    var ov_s = Slice.sub(Slice.as_mut(inout ov.bytes), 0usize, 6usize)
    assert(Sys.raw_copy_from(inout ov_s, base +% 10u64, 6usize) == 6usize)
    assert(Slice.sub(Slice.as_view(ov.bytes), 0usize, 6usize) == "hello-")

    // Zero length, null address, OOB length, and address wraparound return 0 without faulting.
    var out_s2 = Slice.sub(Slice.as_mut(inout out.bytes), 0usize, 10usize)
    assert(Sys.raw_copy_from(inout out_s2, 0u64, 0usize) == 0usize)
    assert(Sys.raw_copy_to(0u64, "abc", 0usize) == 0usize)
    assert(Sys.raw_copy_from(inout out_s2, 0u64, 4usize) == 0usize)
    assert(Sys.raw_copy_to(0u64, "abc", 3usize) == 0usize)
    assert(Sys.raw_copy_from(inout out_s2, base, 11usize) == 0usize)
    assert(Sys.raw_copy_to(base, "abc", 4usize) == 0usize)
    assert(Sys.raw_copy_from(inout out_s2, 0xFFFF_FFFF_FFFF_FFFEu64, 4usize) == 0usize)
    assert(Sys.raw_copy_to(0xFFFF_FFFF_FFFF_FFFEu64, "abcd", 4usize) == 0usize)

    // 3. Signed/narrow Atomic.swap sign-extension and 1/2-byte seq_cst store/swap.
    let ai32 = Atomic.new(-1i32)
    let prev32: i32 = Atomic.swap(ai32, 7i32, .acq_rel)
    assert(prev32 == -1i32)
    assert(i64.from(prev32) == -1i64)
    assert(Atomic.load(ai32, .acquire) == 7i32)

    let ai8 = Atomic.new(-5i8)
    let prev8: i8 = Atomic.swap(ai8, 12i8, .acq_rel)
    assert(prev8 == -5i8)
    assert(i64.from(prev8) == -5i64)
    Atomic.store(ai8, -120i8, .seq_cst)
    assert(Atomic.load(ai8, .acquire) == -120i8)

    let ai16 = Atomic.new(-1000i16)
    let prev16: i16 = Atomic.swap(ai16, 42i16, .acq_rel)
    assert(prev16 == -1000i16)
    assert(i64.from(prev16) == -1000i64)
    Atomic.store(ai16, -2000i16, .seq_cst)
    assert(Atomic.load(ai16, .acquire) == -2000i16)

    // 4. Signal flag intrinsics: invalid rejection, EBUSY duplicate ownership, kill, check, take, restore.
    assert(Sys.signal_flag_install(0) == -22)
    assert(Sys.signal_flag_install(9) == -22)
    assert(Sys.signal_flag_install(19) == -22)
    assert(Sys.signal_flag_install(64) == -22)
    assert(!Sys.signal_flag_check(0))
    assert(!Sys.signal_flag_take(64))
    assert(Sys.signal_flag_restore(9) == -22)

    assert(Sys.signal_flag_install(linux.SIGUSR1) == 0)
    assert(!Sys.signal_flag_check(linux.SIGUSR1))
    assert(linux.kill(linux.getpid(), linux.SIGUSR1) == 0)
    assert(Sys.signal_flag_check(linux.SIGUSR1))
    // Duplicate install while active returns -EBUSY (-16) without clearing pending flag.
    assert(Sys.signal_flag_install(linux.SIGUSR1) == -16)
    assert(Sys.signal_flag_check(linux.SIGUSR1))
    assert(Sys.signal_flag_take(linux.SIGUSR1))
    assert(!Sys.signal_flag_check(linux.SIGUSR1))
    assert(Sys.signal_flag_restore(linux.SIGUSR1) == 0)
    // Re-install succeeds after restore releases ownership.
    assert(Sys.signal_flag_install(linux.SIGUSR1) == 0)
    assert(Sys.signal_flag_restore(linux.SIGUSR1) == 0)

    io.println("sys-intrinsics-ok")
}
)"));

    const auto c11Bin = guard.path() / "sys_ok_c11";
    const ProcResult bC11 = runCommand({STRIA_BIN_PATH, "build", okProj.string(), "-o", c11Bin.string()});
    ASSERT_EQ(bC11.exitCode, 0) << bC11.stderrText;
    EXPECT_TRUE(bC11.stderrText.empty()) << bC11.stderrText;
    const ProcResult rC11 = runCommand({c11Bin.string()});
    ASSERT_EQ(rC11.exitCode, 0) << rC11.stderrText;
    EXPECT_TRUE(rC11.stderrText.empty()) << rC11.stderrText;
    EXPECT_EQ(rC11.stdoutText, "sys-intrinsics-ok\n");

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto nativeBin = guard.path() / "sys_ok_native";
    {
        const ScopedEnvValue customStd("STRIA_STD_DIR", selfHost->stdDir.c_str());
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult bNat =
            runCommand({selfHost->native.string(), "build-native", okProj.string(), "-o", nativeBin.string()});
        ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
        EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;
    }
    const ProcResult rNat = runCommand({nativeBin.string()});
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, "sys-intrinsics-ok\n");

    // Verify null and unaligned addresses trap cleanly in both C11 and native x86-64.
    struct TrapCase
    {
        const char* name;
        const char* body;
    };
    const TrapCase trapCases[] = {
        {"trap_load_null", "let _ = Sys.atomic_load_u32_acq(0u64)"},
        {"trap_load_unaligned", "let _ = Sys.atomic_load_u32_acq(base +% 1u64)"},
        {"trap_store_null", "Sys.atomic_store_u32_rel(0u64, 1u32)"},
        {"trap_store_unaligned", "Sys.atomic_store_u32_rel(base +% 2u64, 1u32)"},
    };
    for (const auto& tc : trapCases) {
        SCOPED_TRACE(tc.name);
        const auto tProj = guard.path() / tc.name;
        const bool wroteToml = StriaTest::writeTextFile(tProj / "stria.toml", R"(
[package]
name = "sys_trap"
entry = "src/main.stria"
ffi_modules = ["app"]
)");
        EXPECT_TRUE(wroteToml);
        if (!wroteToml) {
            continue;
        }
        const std::string src = std::string(R"(
module app
@flat @align(8)
struct Buf { bytes: [u8; 16], }
fn main() {
    var b = Buf.{ ..zeroed }
    let base = bitcast.[u64](Sys.mut_slice_ptr(Slice.as_mut(inout b.bytes)))
    )") + tc.body
            + "\n}\n";
        const bool wroteSrc = StriaTest::writeTextFile(tProj / "src/main.stria", src);
        EXPECT_TRUE(wroteSrc);
        if (!wroteSrc) {
            continue;
        }

        const auto tcC11 = guard.path() / (std::string(tc.name) + "_c11");
        const ProcResult bc = runCommand({STRIA_BIN_PATH, "build", tProj.string(), "-o", tcC11.string()});
        EXPECT_EQ(bc.exitCode, 0) << bc.stderrText;
        EXPECT_TRUE(bc.stderrText.empty()) << bc.stderrText;
        if (bc.exitCode == 0) {
            const ProcResult rc = runCommand({tcC11.string()});
            EXPECT_NE(rc.exitCode, 0) << tc.name << " expected C11 trap";
            EXPECT_NE(rc.stderrText.find("stria trap:"), std::string::npos) << rc.stderrText;
        }

        const auto tcNat = guard.path() / (std::string(tc.name) + "_native");
        ProcResult bn;
        {
            const ScopedEnvValue customStd("STRIA_STD_DIR", selfHost->stdDir.c_str());
            const ScopedEnvValue emptyPath("PATH", "");
            bn = runCommand({selfHost->native.string(), "build-native", tProj.string(), "-o", tcNat.string()});
        }
        EXPECT_EQ(bn.exitCode, 0) << bn.stderrText;
        EXPECT_TRUE(bn.stderrText.empty()) << bn.stderrText;
        if (bn.exitCode == 0) {
            const ProcResult rn = runCommand({tcNat.string()});
            EXPECT_NE(rn.exitCode, 0) << tc.name << " expected native trap";
            EXPECT_NE(rn.stderrText.find("stria trap:"), std::string::npos) << rn.stderrText;
        }
    }
}

#endif // defined(__linux__)

TEST(NativeX86BackendTest, ScalarFloatFmaMatchesC11AcrossHardwareAndSoftwarePaths)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_scalar_fma");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    constexpr std::string_view kFmaSrc = R"(module scalar_fma_test
import std/io as io

fn fma_loop_f32(n: usize) -> u32 {
    var acc: f32 = 0.25f32
    var keep_a: u64 = 17u64
    var keep_b: u64 = 31u64
    for i in 0usize..n {
        let x = 1.0000001f32 + (f32.from(i) * 0.0001f32)
        let y = 1.0000001f32 - (f32.from(i) * 0.00005f32)
        acc = f32.fma(x, y, acc - 1.0f32)
        keep_a = keep_a +% u64.from(i)
        keep_b = keep_b ^ (keep_a *% 3u64)
    }
    bitcast.[u32](acc) ^ u32.trunc(keep_a +% keep_b)
}

fn fma_loop_f64(n: usize) -> u64 {
    var acc: f64 = 0.125
    var keep_a: u64 = 19u64
    var keep_b: u64 = 43u64
    for i in 0usize..n {
        let x = 1.0000000000000002 + (f64.from(i) * 0.00001)
        let y = 1.0000000000000002 - (f64.from(i) * 0.000005)
        acc = f64.fma(x, y, acc - 1.0)
        keep_a = keep_a +% u64.from(i)
        keep_b = keep_b ^ (keep_a *% 5u64)
    }
    bitcast.[u64](acc) ^ (keep_a +% keep_b)
}

fn main() -> i32 {
    io.println(bitcast.[u32](f32.fma(1.0000001f32, 1.0000001f32, -1.0f32)))
    io.println(bitcast.[u32](f32.fma(2.5f32, -4.25f32, 0.125f32)))
    io.println(bitcast.[u32](f32.fma(1.0e-20f32, 1.0e-20f32, 1.0e-40f32)))
    io.println(bitcast.[u32](f32.fma(-0.0f32, 1.0f32, -0.0f32)))
    io.println(fma_loop_f32(16usize))

    io.println(bitcast.[u64](f64.fma(1.0000000000000002, 1.0000000000000002, -1.0)))
    io.println(bitcast.[u64](f64.fma(1.0e154, 1.0e154, -1.0e308)))
    io.println(bitcast.[u64](f64.fma(-0.0, 1.0, -0.0)))
    let nan_val = f64.fma(0.0, 1.0 / 0.0, 1.0)
    io.println(nan_val != nan_val)
    io.println(fma_loop_f64(16usize))
    0
}
)";

    const auto srcPath = guard.path() / "scalar_fma.stria";
    const auto natBin = guard.path() / "scalar_fma_nat";
    const auto softBin = guard.path() / "scalar_fma_soft";
    const auto cBin = guard.path() / "scalar_fma_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kFmaSrc));

    const ScopedEnvValue pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    {
        const ScopedEnvValue emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        EXPECT_NE(disRes.stdoutText.find("\tvfmadd231ss "), std::string::npos);
        EXPECT_NE(disRes.stdoutText.find("\tvfmadd231sd "), std::string::npos);
    }

    // Force the software FMA fallback by patching the CPUID AVX2/FMA store in _start from 1 to 0.
    std::ifstream inFile(natBin, std::ios::binary);
    ASSERT_TRUE(inFile.is_open());
    std::string elfBytes((std::istreambuf_iterator<char>(inFile)), std::istreambuf_iterator<char>());
    inFile.close();
    const std::string kCpuidStore("\x41\xC6\x81\x80\x00\x00\x00\x01", 8U);
    const size_t patchPos = elfBytes.find(kCpuidStore);
    ASSERT_NE(patchPos, std::string::npos) << "expected CPUID AVX2/FMA flag store in _start";
    EXPECT_EQ(elfBytes.find(kCpuidStore, patchPos + 1U), std::string::npos);
    elfBytes[patchPos + 7U] = '\x00';
    {
        std::ofstream outFile(softBin, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(outFile.is_open());
        outFile.write(elfBytes.data(), static_cast<std::streamsize>(elfBytes.size()));
        ASSERT_TRUE(outFile.good());
    }
    std::filesystem::permissions(softBin,
                                 std::filesystem::perms::owner_read | std::filesystem::perms::owner_write
                                     | std::filesystem::perms::owner_exec);

    const ProcResult softRun = runCommand({softBin.string()});
    ASSERT_EQ(softRun.exitCode, 0) << softRun.stderrText;
    EXPECT_EQ(softRun.stdoutText, cRun.stdoutText);
}

TEST(NativeX86BackendTest, AstMatrixStringAndAggregateRegClobberParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_ast_gp_clobber");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module ast_gp_clobber_parity
import std/io as io

fn mat2_diag_at(i: usize, vals: view [f32]) -> f32 {
    let m = mat2.diag(vals[i])
    m[0u32].x + m[1u32].y
}

fn mat3_diag_at(i: usize, vals: view [f32]) -> f32 {
    let m = mat3.diag(vals[i])
    m[0u32].x + m[1u32].y + m[2u32].z
}

fn mat2_new_at(i: usize, cols: view [f32x2], c1: f32x2) -> f32 {
    let m = mat2.new(cols[i], c1)
    m[0u32].x + m[0u32].y * 2.0f32 + m[1u32].x * 3.0f32 + m[1u32].y * 4.0f32
}

fn mat4_new_at(i: usize, cols: view [f32x4], c1: f32x4, c2: f32x4, c3: f32x4) -> f32 {
    let m = mat4.new(cols[i], c1, c2, c3)
    m[0u32].x + m[1u32].y + m[2u32].z + m[3u32].w
}

fn from_utf8_at(i: usize, b0: Vec[u8], b1: Vec[u8]) -> usize needs Alloc {
    match String.from_utf8(if i == 0usize { move b0 } else { move b1 }) {
        .Some(s) => String.len(s),
        .None => 999usize,
    }
}

fn mat_scale_lr_at(i: usize, mats: view [mat2], scales: view [f32]) -> f32 {
    let a = mats[i] * scales[i]
    let b = scales[i] * mats[i]
    a[0u32].x + a[1u32].y + b[0u32].y * 2.0f32 + b[1u32].x * 3.0f32
}

fn mat_add_mul_at(i: usize, a: mat2, mats: view [mat2]) -> f32 {
    let s = a + mats[i]
    let p = a * mats[i]
    s[0u32].x + s[1u32].y + p[0u32].x * 2.0f32 + p[1u32].y * 3.0f32
}

fn mat_vec_at(i: usize, mats: view [mat2], vecs: view [f32x2]) -> f32 {
    let u = mats[i] * vecs[i]
    let v = vecs[i] * mats[i]
    u.x + u.y * 2.0f32 + v.x * 3.0f32 + v.y * 4.0f32
}

fn neg_mat_at(i: usize, mats: view [mat2]) -> f32 {
    let n = -mats[i]
    n[0u32].x + n[0u32].y * 2.0f32 + n[1u32].x * 3.0f32 + n[1u32].y * 4.0f32
}

fn bool_vec_at(i: usize, a: boolx4, bs: view [boolx4]) -> u32 {
    let c: boolx4 = a and bs[i]
    let d: boolx4 = a or bs[i]
    let eq_all: bool = a == bs[i]
    let sc = gpu.select(c, u32x4.splat(1u32), u32x4.splat(0u32))
    let sd = gpu.select(d, u32x4.splat(10u32), u32x4.splat(0u32))
    sc.x +% sc.y +% sc.z +% sc.w +% sd.x +% sd.y +% sd.z +% sd.w +% (if eq_all { 100u32 } else { 0u32 })
}

fn agg_vec_cmp_at(i: usize, a: f32x2, bs: view [f32x2]) -> u32 {
    let lt: boolx2 = a < bs[i]
    let sel = gpu.select(lt, u32x2.splat(7u32), u32x2.splat(1u32))
    sel.x +% (sel.y *% 3u32)
}

fn eq_string_nonplace_at(i: usize, arr: view [String], s: String) -> bool {
    ({ move s }) == arr[i]
}

fn ne_string_nonplace_at(i: usize, arr: view [String], s: String) -> bool {
    ({ move s }) != arr[i]
}

fn make_bytes(s: Str) -> Vec[u8] needs Alloc {
    var v = Vec.[u8].with_capacity(Slice.len(s))
    for i in 0usize..Slice.len(s) {
        Vec.push(inout v, s[i])
    }
    v
}

fn main() -> i32 needs Alloc {
    var vals: [f32; 6] = [1.5f32, 2.5f32, 3.5f32, 4.5f32, 5.5f32, 6.5f32]
    var cols2: [f32x2; 4] = [
        f32x2.new(1.0f32, 2.0f32),
        f32x2.new(3.0f32, 4.0f32),
        f32x2.new(5.0f32, 6.0f32),
        f32x2.new(7.0f32, 8.0f32),
    ]
    io.println(bitcast.[u32](mat2_diag_at(2usize, Slice.as_view(vals))))
    io.println(bitcast.[u32](mat3_diag_at(3usize, Slice.as_view(vals))))
    io.println(bitcast.[u32](mat2_new_at(1usize, Slice.as_view(cols2), f32x2.new(9.0f32, 10.0f32))))

    var cols4: [f32x4; 5] = [
        f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32),
        f32x4.new(5.0f32, 6.0f32, 7.0f32, 8.0f32),
        f32x4.new(9.0f32, 10.0f32, 11.0f32, 12.0f32),
        f32x4.new(13.0f32, 14.0f32, 15.0f32, 16.0f32),
        f32x4.new(17.0f32, 18.0f32, 19.0f32, 20.0f32),
    ]
    io.println(bitcast.[u32](mat4_new_at(1usize, Slice.as_view(cols4), cols4[2usize], cols4[3usize], cols4[4usize])))

    io.println(from_utf8_at(0usize, make_bytes("hi"), make_bytes("phosphor")))
    io.println(from_utf8_at(1usize, make_bytes("hi"), make_bytes("phosphor")))

    var mats: [mat2; 3] = [
        mat2.new(f32x2.new(1.0f32, 2.0f32), f32x2.new(3.0f32, 4.0f32)),
        mat2.new(f32x2.new(2.0f32, 3.0f32), f32x2.new(5.0f32, 7.0f32)),
        mat2.new(f32x2.new(4.0f32, 1.0f32), f32x2.new(2.0f32, 6.0f32)),
    ]
    var scales: [f32; 3] = [2.0f32, 3.0f32, 4.0f32]
    var vecs: [f32x2; 3] = [
        f32x2.new(1.0f32, 2.0f32),
        f32x2.new(3.0f32, 4.0f32),
        f32x2.new(5.0f32, 6.0f32),
    ]
    io.println(bitcast.[u32](mat_scale_lr_at(1usize, Slice.as_view(mats), Slice.as_view(scales))))
    io.println(bitcast.[u32](mat_add_mul_at(2usize, mats[0usize], Slice.as_view(mats))))
    io.println(bitcast.[u32](mat_vec_at(1usize, Slice.as_view(mats), Slice.as_view(vecs))))
    io.println(bitcast.[u32](neg_mat_at(2usize, Slice.as_view(mats))))

    let v4a = f32x4.new(1.0f32, 3.0f32, 2.0f32, 4.0f32)
    let ba: boolx4 = v4a > f32x4.splat(2.5f32)
    var bs: [boolx4; 3] = [
        f32x4.new(0.0f32, 0.0f32, 0.0f32, 0.0f32) > f32x4.splat(1.0f32),
        f32x4.new(1.0f32, 4.0f32, 1.0f32, 5.0f32) > f32x4.splat(2.5f32),
        f32x4.new(3.0f32, 3.0f32, 3.0f32, 1.0f32) > f32x4.splat(2.5f32),
    ]
    io.println(bool_vec_at(1usize, ba, Slice.as_view(bs)))
    io.println(bool_vec_at(2usize, ba, Slice.as_view(bs)))
    io.println(agg_vec_cmp_at(1usize, f32x2.new(2.0f32, 5.0f32), Slice.as_view(vecs)))

    var smalls: [String; 3] = [
        String.from_str("zero"),
        String.from_str("match"),
        String.from_str("two"),
    ]
    for k in 0usize..3usize {
        io.println(eq_string_nonplace_at(k, Slice.as_view(smalls), String.from_str("match")))
        io.println(ne_string_nonplace_at(k, Slice.as_view(smalls), String.from_str("match")))
    }
    0
}
)";

    const auto srcPath = guard.path() / "ast_gp_clobber.stria";
    const auto natBin = guard.path() / "ast_gp_clobber_nat";
    const auto cBin = guard.path() / "ast_gp_clobber_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const std::string stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const ProcResult natBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

    const ProcResult cBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build", "--backend=c", srcPath.string(), "-o", cBin.string()},
        {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_FALSE(cRun.stdoutText.empty());
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    // Also verify structural aggregate > 64B non-place needs_drop == in native ELF64 (rt.memcpy path).
    constexpr std::string_view kLargeAggSrc = R"(module ast_large_agg_eq
import std/io as io

struct LargeOwned {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    e: u64,
    f: u64,
    g: u64,
    h: u64,
    text: String,
}

fn eq_large_nonplace_at(i: usize, j: usize, arr: view [LargeOwned], s: LargeOwned) -> u64 {
    let eq = ({ move s }) == arr[i]
    (if eq { 1000u64 } else { 0u64 }) +% u64.from(j)
}

fn main() -> i32 needs Alloc {
    var larges: [LargeOwned; 3] = [
        LargeOwned.{ a: 1u64, b: 2u64, c: 3u64, d: 4u64, e: 5u64, f: 6u64, g: 7u64, h: 8u64, text: String.from_str("L0") },
        LargeOwned.{ a: 10u64, b: 20u64, c: 30u64, d: 40u64, e: 50u64, f: 60u64, g: 70u64, h: 80u64, text: String.from_str("L1") },
        LargeOwned.{ a: 11u64, b: 22u64, c: 33u64, d: 44u64, e: 55u64, f: 66u64, g: 77u64, h: 88u64, text: String.from_str("L2") },
    ]
    for k in 0usize..3usize {
        let probe = LargeOwned.{ a: 10u64, b: 20u64, c: 30u64, d: 40u64, e: 50u64, f: 60u64, g: 70u64, h: 80u64, text: String.from_str("L1") }
        io.println(eq_large_nonplace_at(k, k +% 4usize, Slice.as_view(larges), move probe))
    }
    0
}
)";
    const auto largeSrcPath = guard.path() / "ast_large_agg_eq.stria";
    const auto largeNatBin = guard.path() / "ast_large_agg_eq_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(largeSrcPath, kLargeAggSrc));
    const ProcResult largeBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", largeSrcPath.string(), "-o", largeNatBin.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(largeBuild.exitCode, 0) << largeBuild.stderrText;
    const ProcResult largeRun = runCommand({largeNatBin.string()});
    ASSERT_EQ(largeRun.exitCode, 0) << largeRun.stderrText;
    EXPECT_TRUE(largeRun.stderrText.empty()) << largeRun.stderrText;
    EXPECT_EQ(largeRun.stdoutText, "4\n1005\n6\n");
}

#if defined(__linux__)
TEST(NativeX86BackendTest, AstConcurrencyAndArcAllocPreservesLiveXmmParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_ast_xmm_clobber");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module ast_xmm_clobber_parity
import std/io as io
import std/mem as mem

struct XmmClobberAlloc {
    inner: mem.FixedBufferAllocator,
    sink: f64,
    alloc_count: usize,
    free_count: usize,
}

fn clobber_xmm(seed: f64) -> f64 {
    if seed == -9999.0 { return clobber_xmm(1.0) }
    var x0: f64 = seed + 1.0
    var x1: f64 = seed + 2.0
    var x2: f64 = seed + 3.0
    var x3: f64 = seed + 4.0
    var x4: f64 = seed + 5.0
    var x5: f64 = seed + 6.0
    var x6: f64 = seed + 7.0
    var x7: f64 = seed + 8.0
    var x8: f64 = seed + 9.0
    var x9: f64 = seed + 10.0
    var x10: f64 = seed + 11.0
    var x11: f64 = seed + 12.0
    var x12: f64 = seed + 13.0
    var x13: f64 = seed + 14.0
    for _ in 0u64..4u64 {
        x0 = x0 * 1.01 + x13 * 0.01
        x1 = x1 * 1.02 + x0 * 0.01
        x2 = x2 * 1.03 + x1 * 0.01
        x3 = x3 * 1.04 + x2 * 0.01
        x4 = x4 * 1.05 + x3 * 0.01
        x5 = x5 * 1.06 + x4 * 0.01
        x6 = x6 * 1.07 + x5 * 0.01
        x7 = x7 * 1.08 + x6 * 0.01
        x8 = x8 * 1.09 + x7 * 0.01
        x9 = x9 * 1.10 + x8 * 0.01
        x10 = x10 * 1.11 + x9 * 0.01
        x11 = x11 * 1.12 + x10 * 0.01
        x12 = x12 * 1.13 + x11 * 0.01
        x13 = x13 * 1.14 + x12 * 0.01
    }
    x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7 + x8 + x9 + x10 + x11 + x12 + x13
}

impl XmmClobberAlloc {
    pub fn new(byte_cap: usize) -> XmmClobberAlloc needs Alloc {
        XmmClobberAlloc.{
            inner: mem.FixedBufferAllocator.new(byte_cap),
            sink: 1.0,
            alloc_count: 0usize,
            free_count: 0usize,
        }
    }
}

impl mem.Allocator for XmmClobberAlloc {
    pub fn alloc(inout self: Self, size: usize, align: usize) -> mem.AllocBlock fails mem.AllocError {
        self.sink = clobber_xmm(self.sink + f64.from(size))
        self.alloc_count = self.alloc_count + 1usize
        mem.FixedBufferAllocator.alloc(inout self.inner, size, align)?
    }

    pub fn realloc(
        inout self: Self,
        block: mem.AllocBlock,
        new_size: usize,
        new_align: usize,
    ) -> mem.AllocBlock fails mem.AllocError {
        self.sink = clobber_xmm(self.sink + f64.from(new_size))
        mem.FixedBufferAllocator.realloc(inout self.inner, block, new_size, new_align)?
    }

    pub fn free(inout self: Self, block: mem.AllocBlock) fails mem.AllocError {
        self.sink = clobber_xmm(self.sink + 3.5)
        self.free_count = self.free_count + 1usize
        mem.FixedBufferAllocator.free(inout self.inner, block)?
    }

    pub fn read_bytes(in self: Self, block: mem.AllocBlock, offset: usize, inout dst: view mut [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.read_bytes(in self.inner, block, offset, inout dst)?
    }

    pub fn write_bytes(inout self: Self, block: mem.AllocBlock, offset: usize, src: view [u8]) fails mem.AllocError {
        mem.FixedBufferAllocator.write_bytes(inout self.inner, block, offset, src)?
    }
}

fn test_arc_box_xmm(x: f64, y: f64, z: f64) -> u64 needs Alloc {
    var acc1: f64 = x
    var acc2: f64 = y
    var acc3: f64 = z
    for _ in 0u64..4u64 {
        acc1 = acc1 * 1.5 + 0.25
        acc2 = acc2 * 1.25 + 0.5
        acc3 = acc3 * 1.75 + 0.125
    }
    let ab = ArcBox.new(42i64)
    for _ in 0u64..4u64 {
        acc1 = acc1 + 0.5
        acc2 = acc2 + 0.25
        acc3 = acc3 + 0.125
    }
    let unwrapped = ArcBox.try_unwrap(move ab)
    let v: i64 = match unwrapped {
        .Some(n) => n,
        .None => 0i64,
    }
    for _ in 0u64..4u64 {
        acc1 = acc1 + 0.125
        acc2 = acc2 + 0.0625
        acc3 = acc3 + 0.03125
    }
    bitcast.[u64](acc1 + acc2 + acc3 + f64.from(v))
}

fn test_weak_lock_xmm(x: f64, y: f64, z: f64) -> u64 needs Alloc {
    var acc1: f64 = x
    var acc2: f64 = y
    var acc3: f64 = z
    for _ in 0u64..4u64 {
        acc1 = acc1 * 1.25 + 0.125
        acc2 = acc2 * 1.5 + 0.25
        acc3 = acc3 * 1.75 + 0.5
    }
    let wl = WeakLock.new(99i64)
    var got: i64 = 0i64
    weak_section(wl) {} upgrade |inout val| {
        got = val + 1i64
    }
    for _ in 0u64..4u64 {
        acc1 = acc1 + 0.25
        acc2 = acc2 + 0.5
        acc3 = acc3 + 0.75
    }
    bitcast.[u64](acc1 + acc2 + acc3 + f64.from(got))
}

fn test_scope_spawn_xmm(tag: u64, x: f64, y: f64, z: f64) -> u64 needs Alloc, Tasks {
    if tag == 0x7171_7171u64 { return 0u64 }
    var acc1: f64 = x
    var acc2: f64 = y
    var acc3: f64 = z
    for _ in 0u64..4u64 {
        acc1 = acc1 * 1.5 + 0.5
        acc2 = acc2 * 1.25 + 0.25
        acc3 = acc3 * 1.75 + 0.125
    }
    let cap_v: i64 = 17i64
    var r1: i64 = 0i64
    var r2: i64 = 0i64
    scope |s| {
        let t1 = Scope.spawn(inout s, par || -> i64 { cap_v * 2i64 })
        let indirect_fn: par fn() -> i64 = par || -> i64 { cap_v + 5i64 }
        let t2 = Scope.spawn(inout s, indirect_fn)
        r1 = Task.join(move t1)
        r2 = Task.join(move t2)
    }
    for _ in 0u64..4u64 {
        acc1 = acc1 + 0.5
        acc2 = acc2 + 0.25
        acc3 = acc3 + 0.125
    }
    if tag == 0x7272_7272u64 { return 1u64 }
    bitcast.[u64](acc1 + acc2 + acc3 + f64.from(r1 + r2))
}

fn test_thread_spawn_join_xmm(tag: u64, x: f64, y: f64, z: f64) -> u64 needs Alloc, Threads {
    if tag == 0x7373_7373u64 { return 0u64 }
    var acc1: f64 = x
    var acc2: f64 = y
    var acc3: f64 = z
    for _ in 0u64..4u64 {
        acc1 = acc1 * 1.5 + 0.25
        acc2 = acc2 * 1.25 + 0.5
        acc3 = acc3 * 1.75 + 0.75
    }
    let cap_n: i64 = 23i64
    let h = Thread.spawn(own || -> i64 { cap_n * 3i64 })
    for _ in 0u64..4u64 {
        acc1 = acc1 + 0.125
        acc2 = acc2 + 0.25
        acc3 = acc3 + 0.375
    }
    let joined: i64 = JoinHandle.join(move h)
    for _ in 0u64..4u64 {
        acc1 = acc1 + 0.5
        acc2 = acc2 + 0.25
        acc3 = acc3 + 0.125
    }
    if tag == 0x7474_7474u64 { return 1u64 }
    bitcast.[u64](acc1 + acc2 + acc3 + f64.from(joined))
}

fn main() -> i32 needs Alloc, Tasks, Threads {
    var xa = XmmClobberAlloc.new(262144usize)
    var r_arc: u64 = 0u64
    var r_wl: u64 = 0u64
    with Alloc = xa {
        r_arc = test_arc_box_xmm(1.5, 2.25, 3.75)
        r_wl = test_weak_lock_xmm(4.5, 5.25, 6.75)
    }
    let r_sc = test_scope_spawn_xmm(1u64, 7.5, 8.25, 9.75)
    let r_th = test_thread_spawn_join_xmm(1u64, 2.5, 3.5, 4.5)
    io.println(r_arc)
    io.println(r_wl)
    io.println(r_sc)
    io.println(r_th)
    0
}
)";

    const auto srcPath = guard.path() / "ast_xmm_clobber.stria";
    const auto natBin = guard.path() / "ast_xmm_clobber_nat";
    const auto cBin = guard.path() / "ast_xmm_clobber_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    const std::string stdDir = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const ProcResult natBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

    const ProcResult cBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build", "--backend=c", srcPath.string(), "-o", cBin.string()},
        {{"STRIA_STD_DIR", stdDir}});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_FALSE(cRun.stdoutText.empty());
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        auto countOccurrences = [](std::string_view hay, std::string_view needle) {
            size_t cnt = 0U;
            size_t pos = 0U;
            while ((pos = hay.find(needle, pos)) != std::string_view::npos) {
                ++cnt;
                pos += needle.size();
            }
            return cnt;
        };

        // Verify direct and indirect Scope.spawn calls preserve the live f64 accumulators across runtime calls.
        const size_t scStart = disRes.stdoutText.find("0x71717171");
        const size_t scEnd = disRes.stdoutText.find("0x72727272", scStart == std::string::npos ? 0U : scStart);
        ASSERT_NE(scStart, std::string::npos);
        ASSERT_NE(scEnd, std::string::npos);
        const std::string_view scWin(disRes.stdoutText.data() + scStart, scEnd - scStart);
        const size_t scSaves =
            countOccurrences(scWin, "movdqu XMMWORD PTR [rbp-") + countOccurrences(scWin, "movsd  QWORD PTR [rbp-");
        const size_t scLoads = countOccurrences(scWin, "movdqu xmm") + countOccurrences(scWin, "movsd  xmm");
        EXPECT_GE(scSaves, 3U) << scWin;
        EXPECT_GE(scLoads, 3U) << scWin;

        // Verify Thread.spawn and JoinHandle.join preserve the live f64 accumulators across runtime calls.
        const size_t thStart = disRes.stdoutText.find("0x73737373");
        const size_t thEnd = disRes.stdoutText.find("0x74747474", thStart == std::string::npos ? 0U : thStart);
        ASSERT_NE(thStart, std::string::npos);
        ASSERT_NE(thEnd, std::string::npos);
        const std::string_view thWin(disRes.stdoutText.data() + thStart, thEnd - thStart);
        const size_t thSaves =
            countOccurrences(thWin, "movdqu XMMWORD PTR [rbp-") + countOccurrences(thWin, "movsd  QWORD PTR [rbp-");
        const size_t thLoads = countOccurrences(thWin, "movdqu xmm") + countOccurrences(thWin, "movsd  xmm");
        EXPECT_GE(thSaves, 6U) << thWin;
        EXPECT_GE(thLoads, 6U) << thWin;
    }
}
#endif // defined(__linux__)

#endif

} // namespace NativeX86BackendDetail
