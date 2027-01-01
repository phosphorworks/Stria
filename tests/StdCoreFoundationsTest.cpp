// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdCoreFoundationsDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i],
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            StriaSelfHost::kSanitizerAwareOptFlag,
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
        const ProcResult ccRun = runCommand({outBin.string()});
        EXPECT_EQ(ccRun.exitCode, 0) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_TRUE(ccRun.stderrText.empty()) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_EQ(ccRun.stdoutText, expectedStdout) << compilers[i];
    }
}

TEST(StdCoreFoundationsTest, NewStdModulesPassStriaTest)
{
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto& stdDir = selfHost->stdDir;
#else
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
#endif

    const char* portableModules[] = {
        "text/strconv.stria",
        "traits.stria",
        "io/stream.stria",
        "fmt.stria",
        "hash/fnv.stria",
        "hash/wyhash.stria",
        "hash/crc32.stria",
        "hash/sha256.stria",
        "rand/pcg32.stria",
        "rand/xoshiro256.stria",
        "rand/entropy.stria",
        "collections/hash_seed.stria",
        "collections/u64_map.stria",
        "collections/u64_set.stria",
        "collections/str_map.stria",
        "collections/str_set.stria",
        "collections/hash_map.stria",
        "collections/hash_set.stria",
        "collections/ring_buf.stria",
        "collections/bit_set.stria",
        "collections/sparse_set.stria",
        "slice.stria",
        "algo.stria",
        "text/utf8.stria",
        "text/str.stria",
        "text/parse.stria",
        "encoding/hex.stria",
        "encoding/base64.stria",
        "encoding/bin.stria",
        "json/doc.stria",
        "json/parse.stria",
        "json/format.stria",
    };
    for (const char* mod : portableModules) {
        SCOPED_TRACE(mod);
        std::string stem(mod);
        if (stem.size() > 6 && stem.compare(stem.size() - 6, 6, ".stria") == 0) {
            stem.resize(stem.size() - 6);
        }
        const std::string modFilter = "std/" + stem + "::";
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
        const ProcResult res = StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / mod, modFilter);
#else
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
#endif
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const char* osIoModules[] = {
#if defined(__linux__)
        "os/linux.stria",
#elif defined(__FreeBSD__)
        "os/freebsd.stria",
#endif
        "io/fd.stria",
        "io/buf_reader.stria",
        "io/buf_writer.stria",
    };
    for (const char* mod : osIoModules) {
        SCOPED_TRACE(mod);
        std::string stem(mod);
        if (stem.size() > 6 && stem.compare(stem.size() - 6, 6, ".stria") == 0) {
            stem.resize(stem.size() - 6);
        }
        const std::string modFilter = "std/" + stem + "::";
        const ProcResult res = StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / mod, modFilter);
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
#endif
}

TEST(StdCoreFoundationsTest, MultiModuleCompositionRunsCleanlyUnderStrictC11AndSanitizers)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_core_compose");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "stdcompose"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/algo as algo
import std/collections/bit_set as bit_set
import std/collections/ring_buf as ring_buf
import std/collections/sparse_set as sparse_set
import std/collections/str_map as str_map
import std/collections/u64_set as u64_set
import std/encoding/base64 as b64enc
import std/encoding/bin as bin
import std/encoding/hex as hex
import std/hash/sha256 as sha256
import std/json/doc as jdoc
import std/json/format as jfmt
import std/json/parse as jparse
import std/rand/xoshiro256 as xoshiro
import std/slice as slice
import std/text/parse as tparse
import std/text/str as str
import std/text/utf8 as utf8

fn main() needs Alloc {
    // Seed PRNG deterministically, generate values, sort them, and verify binary search.
    var rng = xoshiro.Xoshiro256.from_seed(2026u64)
    var nums = Vec.[u64].with_capacity(16usize)
    var seen = u64_set.U64Set.new()
    var i: usize = 0usize
    loop {
        if i >= 16usize {
            break
        }
        let v = xoshiro.Xoshiro256.range_u64(inout rng, 1000u64)
        if u64_set.U64Set.insert(inout seen, v) {
            Vec.push(inout nums, v)
            i = i + 1usize
        }
    }
    var ms = Vec.as_mut_slice(inout nums)
    algo.sort(inout ms)
    let target = nums[7usize]
    let sr = slice.binary_search(Vec.as_slice(nums), target)
    assert(sr.found and (sr.index == 7usize))

    // Store sorted numbers into a StrMap, BitSet, SparseSet, and RingBuf.
    var sm = str_map.StrMap.[u64].new()
    var bits = bit_set.BitSet.with_bits(1024usize)
    var sparse = sparse_set.SparseSet.[u64].new()
    var ring = ring_buf.RingBuf.[u64].new()
    for j in 0usize..16usize {
        let key = String.fmt("k{}", j)
        let _ = str_map.StrMap.insert(inout sm, String.as_str(key), nums[j])
        bit_set.BitSet.set(inout bits, usize.trunc(nums[j]))
        let _ = sparse_set.SparseSet.insert(inout sparse, u32.trunc(j), nums[j])
        ring_buf.RingBuf.push_back(inout ring, nums[j])
    }
    assert(bit_set.BitSet.count_ones(bits) == 16usize)
    assert(sparse_set.SparseSet.len(sparse) == 16usize)
    assert(ring_buf.RingBuf.len(ring) == 16usize)

    // Serialize a binary frame, encode it with Base64URL and Hex, hash with SHA-256, and embed in JSON.
    var bw = bin.BinWriter.new()
    bin.BinWriter.write_u32_be(inout bw, 16u32)
    bin.BinWriter.write_u64_le(inout bw, target)
    let frame = bin.BinWriter.to_vec(bw)

    let b64 = b64enc.encode_url(Vec.as_slice(frame))
    let decoded = b64enc.decode_url(String.as_str(b64)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    var br = bin.BinReader.new(Vec.as_slice(decoded))
    let got_count = bin.BinReader.read_u32_be(inout br) catch |_| {
        assert(false)
        0u32
    }
    let got_target = bin.BinReader.read_u64_le(inout br) catch |_| {
        assert(false)
        0u64
    }
    assert((got_count == 16u32) and (got_target == target))

    let digest = sha256.hash_bytes(Vec.as_slice(frame))
    let digest_hex = hex.encode(Slice.as_view(digest))
    assert(utf8.is_valid_utf8(String.as_str(digest_hex)))

    let parsed_cnt = tparse.parse_u64("16") catch |_| {
        assert(false)
        0u64
    }
    assert(parsed_cnt == 16u64)

    var doc = jdoc.JsonDoc.new()
    let obj = jdoc.JsonDoc.add_object(inout doc)
    let j_b64 = jdoc.JsonDoc.add_string(inout doc, String.as_str(b64))
    let j_sha = jdoc.JsonDoc.add_string(inout doc, String.as_str(digest_hex))
    let j_cnt = jdoc.JsonDoc.add_number(inout doc, 16.0)
    jdoc.JsonDoc.object_set(inout doc, obj, "frame", j_b64)
    jdoc.JsonDoc.object_set(inout doc, obj, "sha256", j_sha)
    jdoc.JsonDoc.object_set(inout doc, obj, "count", j_cnt)
    jdoc.JsonDoc.set_root(inout doc, obj)

    let text = jfmt.to_string(doc)
    let trimmed = str.trim(String.as_str(text))
    let parsed = jparse.parse(trimmed) catch |_| {
        assert(false)
        jdoc.JsonDoc.new()
    }
    match jdoc.JsonDoc.object_get(parsed, jdoc.JsonDoc.root(parsed), "sha256") {
        .Some(id) => match jdoc.JsonDoc.as_str(parsed, id) {
            .Some(s) => assert(str.eq_ignore_ascii_case(s, String.as_str(digest_hex))),
            .None => assert(false),
        },
        .None => assert(false),
    }
    io.println("compose ok")
}
)"));

    const auto cPath = guard.path() / "stdcompose.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    compileAndRunStrictC11(cPath, guard.path(), "compose ok\n", "stdcompose_cc");
}

constexpr std::string_view kPositiveViewInoutAndLambdaSrc = R"(
module pos_reg

view struct Cursor[T: Plain] {
    data: view [T],
    pos: usize,
}

fn step[T: Plain](inout c: Cursor[T]) -> usize {
    c.pos = c.pos + 1usize
    c.pos
}

fn apply[A, B](f: fn(A) -> B) -> i32 {
    let _ = f
    1
}

fn apply_mut[A, B](f: fn mut(A) -> B) -> i32 {
    let _ = f
    2
}

fn main() needs Alloc {
    var owner = Vec.[u8].new()
    Vec.push(inout owner, 1u8)
    Vec.push(inout owner, 2u8)
    var cur = Cursor.[u8].{ data: Vec.as_slice(owner), pos: 0usize }
    assert(step(inout cur) == 1usize)
    assert(step(inout cur) == 2usize)

    assert(apply(|x: i32| x + 1) == 1)
    var acc = 10
    assert(apply_mut(|x: i32| {
        acc = acc + x
        acc
    }) == 2)
}
)";

constexpr std::string_view kNegativeAliasForwardSrc = R"(
module neg_fwd

view struct Reader {
    data: view [u8],
    pos: usize,
}

fn touch(inout r: Reader, in owner: Vec[u8]) -> usize {
    r.pos + Vec.len(owner)
}

fn main() needs Alloc {
    var owner = Vec.[u8].new()
    Vec.push(inout owner, 1u8)
    var r = Reader.{ data: Vec.as_slice(owner), pos: 0usize }
    let _ = touch(inout r, owner)
}
)";

constexpr std::string_view kNegativeAliasReverseSrc = R"(
module neg_rev

view struct Reader {
    data: view [u8],
    pos: usize,
}

fn touch_rev(in owner: Vec[u8], inout r: Reader) -> usize {
    r.pos + Vec.len(owner)
}

fn main() needs Alloc {
    var owner = Vec.[u8].new()
    Vec.push(inout owner, 1u8)
    var r = Reader.{ data: Vec.as_slice(owner), pos: 0usize }
    let _ = touch_rev(owner, inout r)
}
)";

void checkSemaRegressionsWithCompiler(const std::string& compilerBin, const std::filesystem::path& workDir,
                                      std::string_view label)
{
    SCOPED_TRACE(std::string(label));
    const auto posFile = workDir / "pos_reg.stria";
    const auto negFwdFile = workDir / "neg_fwd.stria";
    const auto negRevFile = workDir / "neg_rev.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(posFile, kPositiveViewInoutAndLambdaSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(negFwdFile, kNegativeAliasForwardSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(negRevFile, kNegativeAliasReverseSrc));

    const ProcResult posRes = runCommand({compilerBin, "check", "--json", posFile.string()});
    EXPECT_EQ(posRes.exitCode, 0) << posRes.stdoutText << "\n" << posRes.stderrText;
    EXPECT_NE(posRes.stdoutText.find("\"ok\":true"), std::string::npos) << posRes.stdoutText;
    EXPECT_NE(posRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << posRes.stdoutText;

    const ProcResult negFwd = runCommand({compilerBin, "check", "--json", negFwdFile.string()});
    EXPECT_NE(negFwd.exitCode, 0) << negFwd.stdoutText;
    EXPECT_NE(negFwd.stdoutText.find("E_SEMA_ALIAS_CONFLICT"), std::string::npos) << negFwd.stdoutText;

    const ProcResult negRev = runCommand({compilerBin, "check", "--json", negRevFile.string()});
    EXPECT_NE(negRev.exitCode, 0) << negRev.stdoutText;
    EXPECT_NE(negRev.stdoutText.find("E_SEMA_ALIAS_CONFLICT"), std::string::npos) << negRev.stdoutText;
}

TEST(StdCoreFoundationsTest, ViewStructInoutAndGenericLambdaSemaRegressions)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_sema_regs");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    checkSemaRegressionsWithCompiler(STRIA_BIN_PATH, guard.path(), "cpp-compiler");

    const ProcResult runPos = runCommand({STRIA_BIN_PATH, "run", (guard.path() / "pos_reg.stria").string()});
    EXPECT_EQ(runPos.exitCode, 0) << runPos.stderrText;
    EXPECT_TRUE(runPos.stderrText.empty()) << runPos.stderrText;
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdCoreFoundationsTest, SelfHostNativeTypechecksAllNewStdModules)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_selfhost_check");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const std::filesystem::path& selfHostBin = selfHost->native;
    const std::filesystem::path& stdDir = selfHost->stdDir;

    const char* modules[] = {
        "os/linux.stria",
        "text/strconv.stria",
        "traits.stria",
        "io/stream.stria",
        "io/fd.stria",
        "io/buf_reader.stria",
        "io/buf_writer.stria",
        "fmt.stria",
        "hash/fnv.stria",
        "hash/wyhash.stria",
        "hash/crc32.stria",
        "hash/sha256.stria",
        "rand/pcg32.stria",
        "rand/xoshiro256.stria",
        "rand/entropy.stria",
        "collections/hash_seed.stria",
        "collections/u64_map.stria",
        "collections/u64_set.stria",
        "collections/str_map.stria",
        "collections/str_set.stria",
        "collections/hash_map.stria",
        "collections/hash_set.stria",
        "collections/ring_buf.stria",
        "collections/bit_set.stria",
        "collections/sparse_set.stria",
        "slice.stria",
        "algo.stria",
        "text/utf8.stria",
        "text/str.stria",
        "text/parse.stria",
        "encoding/hex.stria",
        "encoding/base64.stria",
        "encoding/bin.stria",
        "json/doc.stria",
        "json/parse.stria",
        "json/format.stria",
    };
    for (const char* mod : modules) {
        SCOPED_TRACE(mod);
        const auto modPath = stdDir / mod;
        const ProcResult res = runCommand({selfHostBin.string(), "check", "--json", modPath.string()});
        EXPECT_EQ(res.exitCode, 0) << mod << " stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << mod << " stderr:\n" << res.stderrText;
        EXPECT_NE(res.stdoutText.find("\"ok\":true"), std::string::npos) << mod << ":\n" << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << mod << ":\n" << res.stdoutText;
    }

    checkSemaRegressionsWithCompiler(selfHostBin.string(), guard.path() / "sema_regs", "selfhost-native");
}

TEST(StdCoreFoundationsTest, HashCollectionsDefaultSeededAndWithSeedDeterministicAcrossBackends)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_seeded_hash");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "seededhash"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/collections/hash_map as hash_map
import std/collections/hash_set as hash_set
import std/collections/str_map as str_map
import std/collections/str_set as str_set
import std/collections/u64_map as u64_map
import std/collections/u64_set as u64_set

fn main() needs Alloc {
    var hm1 = hash_map.HashMap.[i32, i32].new()
    var hm2 = hash_map.HashMap.[i32, i32].new()
    assert(hash_map.HashMap.seed(hm1) != hash_map.HashMap.seed(hm2))

    var hs1 = hash_set.HashSet.[u64].new()
    var hs2 = hash_set.HashSet.[u64].new()
    assert(hash_set.HashSet.seed(hs1) != hash_set.HashSet.seed(hs2))

    var sm1 = str_map.StrMap.[i32].new()
    var sm2 = str_map.StrMap.[i32].new()
    assert(str_map.StrMap.seed(sm1) != str_map.StrMap.seed(sm2))

    var ss1 = str_set.StrSet.new()
    var ss2 = str_set.StrSet.new()
    assert(str_set.StrSet.seed(ss1) != str_set.StrSet.seed(ss2))

    var um1 = u64_map.U64Map.[i32].new()
    var um2 = u64_map.U64Map.[i32].new()
    assert(u64_map.U64Map.seed(um1) != u64_map.U64Map.seed(um2))

    var us1 = u64_set.U64Set.new()
    var us2 = u64_set.U64Set.new()
    assert(u64_set.U64Set.seed(us1) != u64_set.U64Set.seed(us2))

    for i in 0..32 {
        let _ = hash_map.HashMap.insert(inout hm1, i, i * 2)
        assert(hash_set.HashSet.insert(inout hs1, u64.from(i)))
        let k = String.fmt("k_{}", i)
        let _ = str_map.StrMap.insert(inout sm1, String.as_str(k), i)
        assert(str_set.StrSet.insert(inout ss1, String.as_str(k)))
        let _ = u64_map.U64Map.insert(inout um1, u64.from(i), i * 3)
        assert(u64_set.U64Set.insert(inout us1, u64.from(i)))
    }
    assert(hash_map.HashMap.len(hm1) == 32usize)
    assert(hash_set.HashSet.len(hs1) == 32usize)
    assert(str_map.StrMap.len(sm1) == 32usize)
    assert(str_set.StrSet.len(ss1) == 32usize)
    assert(u64_map.U64Map.len(um1) == 32usize)
    assert(u64_set.U64Set.len(us1) == 32usize)

    // Deterministic with_seed constructors retain the exact seed across growth and clear.
    var dhm = hash_map.HashMap.[i32, i32].with_seed(0u64)
    var dhs = hash_set.HashSet.[u64].with_capacity_and_seed(8usize, 0u64)
    var dsm = str_map.StrMap.[i32].with_seed(0u64)
    var dss = str_set.StrSet.with_capacity_and_seed(8usize, 0u64)
    var dum = u64_map.U64Map.[i32].with_seed(0u64)
    var dus = u64_set.U64Set.with_capacity_and_seed(8usize, 0u64)
    assert(hash_map.HashMap.seed(dhm) == 0u64)
    assert(hash_set.HashSet.seed(dhs) == 0u64)
    assert(str_map.StrMap.seed(dsm) == 0u64)
    assert(str_set.StrSet.seed(dss) == 0u64)
    assert(u64_map.U64Map.seed(dum) == 0u64)
    assert(u64_set.U64Set.seed(dus) == 0u64)

    for i in 0..24 {
        let _ = hash_map.HashMap.insert(inout dhm, i, i)
        assert(hash_set.HashSet.insert(inout dhs, u64.from(i)))
        let k = String.fmt("det_{}", i)
        let _ = str_map.StrMap.insert(inout dsm, String.as_str(k), i)
        assert(str_set.StrSet.insert(inout dss, String.as_str(k)))
        let _ = u64_map.U64Map.insert(inout dum, u64.from(i), i)
        assert(u64_set.U64Set.insert(inout dus, u64.from(i)))
    }
    hash_map.HashMap.clear(inout dhm)
    hash_set.HashSet.clear(inout dhs)
    str_map.StrMap.clear(inout dsm)
    str_set.StrSet.clear(inout dss)
    u64_map.U64Map.clear(inout dum)
    u64_set.U64Set.clear(inout dus)
    assert(hash_map.HashMap.seed(dhm) == 0u64)
    assert(hash_set.HashSet.seed(dhs) == 0u64)
    assert(str_map.StrMap.seed(dsm) == 0u64)
    assert(str_set.StrSet.seed(dss) == 0u64)
    assert(u64_map.U64Map.seed(dum) == 0u64)
    assert(u64_set.U64Set.seed(dus) == 0u64)

    let out = String.fmt(
        "seeds:{}:{}:{}:{}:{}:{}",
        hash_map.HashMap.seed(hm1),
        hash_set.HashSet.seed(hs1),
        str_map.StrMap.seed(sm1),
        str_set.StrSet.seed(ss1),
        u64_map.U64Map.seed(um1),
        u64_set.U64Set.seed(us1),
    )
    io.println(String.as_str(out))
}
)"));

    const auto splitSeedFields = [](std::string_view line) -> std::vector<std::string> {
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
            line.remove_suffix(1);
        }
        std::vector<std::string> fields;
        if (line.rfind("seeds:", 0) != 0) {
            return fields;
        }
        line.remove_prefix(6);
        while (true) {
            const size_t sep = line.find(':');
            if (sep == std::string_view::npos) {
                fields.emplace_back(line);
                break;
            }
            fields.emplace_back(line.substr(0, sep));
            line.remove_prefix(sep + 1);
        }
        return fields;
    };

    const auto verifyTwoRunsDiffer = [&splitSeedFields](const std::filesystem::path& binPath, std::string_view label) {
        SCOPED_TRACE(std::string(label));
        const ProcResult r1 = runCommand({binPath.string()});
        ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
        EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;
        const auto f1 = splitSeedFields(r1.stdoutText);
        ASSERT_EQ(f1.size(), 6u) << r1.stdoutText;

        const ProcResult r2 = runCommand({binPath.string()});
        ASSERT_EQ(r2.exitCode, 0) << r2.stderrText;
        EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
        const auto f2 = splitSeedFields(r2.stdoutText);
        ASSERT_EQ(f2.size(), 6u) << r2.stdoutText;

        for (size_t i = 0; i < 6u; ++i) {
            EXPECT_FALSE(f1[i].empty()) << "empty seed field " << i;
            EXPECT_FALSE(f2[i].empty()) << "empty seed field " << i;
            EXPECT_NE(f1[i], f2[i]) << "expected distinct OS entropy seed across processes for collection " << i;
        }
    };

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    // 1. Bootstrap C11 backend.
    const auto bootCPath = guard.path() / "seeded_boot.c";
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", bootCPath.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    const auto bootBin = guard.path() / "seeded_boot";
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(bootCPath, compilers[0], bootBin, buildErr)) << buildErr;
    verifyTwoRunsDiffer(bootBin, "bootstrap-c11");

    // 2. Self-hosted C11 backend.
    const auto selfHostNative = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHostNative.has_value()) << selfHostNative.error();
    const auto selfCPath = guard.path() / "seeded_self.c";
    const ProcResult selfEmit =
        runCommand({selfHostNative->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
    const auto selfCBin = guard.path() / "seeded_self_c";
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(selfCPath, compilers[0], selfCBin, buildErr)) << buildErr;
    verifyTwoRunsDiffer(selfCBin, "selfhost-c11");

    // 3. Self-hosted native x86-64 backend.
    const auto nativeBin = guard.path() / "seeded_native";
    const ProcResult nativeBuild = runCommand({
        selfHostNative->native.string(),
        "build",
        guard.path().string(),
        "--backend=native",
        "-o",
        nativeBin.string(),
    });
    ASSERT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                       << nativeBuild.stdoutText << "\nstderr:\n"
                                       << nativeBuild.stderrText;
    verifyTwoRunsDiffer(nativeBin, "selfhost-native-x86_64");
}
#endif

TEST(StdCoreFoundationsTest, CoreTraitsStreamsAndFormattingDualCompilerParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_io_traits_fmt");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "iotraitsfmt"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/fmt as fmt
import std/hash/fnv as fnv
import std/io/stream as stream
import std/mem as mem
import std/text/strconv as strconv
import std/traits as traits

@flat
struct SmallBuf8 {
    bytes: [u8; 8],
}

struct ZeroWriter {
    dummy: u8,
}

impl stream.Write for ZeroWriter {
    fn write(inout self: Self, src: view [u8]) -> usize needs Alloc fails stream.IoError {
        let _ = self.dummy
        let _ = Slice.len(src)
        0usize
    }

    fn flush(inout self: Self) needs Alloc fails stream.IoError {
        let _ = self.dummy
    }
}

fn assert_str_eq(s: String, expected: Str) {
    assert(String.as_str(s) == expected)
}

fn check_all() needs Alloc {
    // Protocol traits: Default, Clone, Display, Debug, Hasher.
    assert(traits.default_of.[i32]() == 0)
    let orig = String.from_str("stria")
    let dup = traits.clone_of(in orig)
    assert(String.as_str(orig) == "stria")
    assert(String.as_str(dup) == "stria")
    assert_str_eq(traits.to_display_string(0.25), "0.25")
    let ab = String.from_str("a\nb")
    assert_str_eq(traits.to_debug_string(in ab), "\"a\\nb\"")

    var h = fnv.Fnv1aHasher.default()
    fnv.Fnv1aHasher.write_bytes(inout h, "foo")
    fnv.Fnv1aHasher.write_bytes(inout h, "bar")
    assert(fnv.Fnv1aHasher.finish(in h) == fnv.hash_bytes("foobar"))

    // Generic streams: Cursor, Take, Chain, BufStreamReader, BufStreamWriter, Sink, Empty.
    var empty_r = stream.Empty.default()
    var eb = SmallBuf8.{ ..zeroed }
    var edst = Slice.as_mut(inout eb.bytes)
    assert((stream.Empty.read(inout empty_r, inout edst) catch |_| 99usize) == 0usize)

    let c1 = stream.Cursor.from_str("hello ")
    let c2 = stream.Cursor.from_str("world!\nline2")
    let t1 = stream.Take.[stream.Cursor].new(move c1, 6u64)
    let ch = stream.Chain.[stream.Take[stream.Cursor], stream.Cursor].new(move t1, move c2)
    var br = stream.BufStreamReader.[stream.Chain[stream.Take[stream.Cursor], stream.Cursor]].with_capacity(move ch, 4usize)

    var line1 = String.new()
    let n1 = stream.read_line(inout br, inout line1) catch |_| 0usize
    assert((n1 == 13usize) and (String.as_str(line1) == "hello world!\n"))

    var bw = stream.BufStreamWriter.[stream.Cursor].with_capacity(stream.Cursor.new(), 3usize)
    let copied = stream.copy(inout br, inout bw) catch |_| 0u64
    assert(copied == 5u64)
    let out_cur = stream.BufStreamWriter.[stream.Cursor].into_inner(move bw) catch |_| stream.Cursor.new()
    assert(stream.Cursor.as_str(in out_cur) == "line2")

    var sink = stream.Sink.default()
    var seek_cur = stream.Cursor.from_str("0123456789")
    let pos = stream.Cursor.seek(inout seek_cur, stream.SeekFrom.End(-4i64)) catch |_| 0u64
    assert(pos == 6u64)
    let discarded = stream.copy(inout seek_cur, inout sink) catch |_| 0u64
    assert((discarded == 4u64) and (stream.Sink.bytes_written(in sink) == 4u64))

    // Stream error paths: UnexpectedEof, WriteZero, invalid seek, invalid UTF-8 read_to_string.
    var short_cur = stream.Cursor.from_str("ab")
    var dst8 = Slice.as_mut(inout eb.bytes)
    var saw_eof = false
    let _ = (stream.read_exact(inout short_cur, inout dst8) catch |e| {
        saw_eof = stream.IoError.eq(e, stream.IoError.UnexpectedEof)
    })
    assert(saw_eof)

    var zw = ZeroWriter.{ dummy: 0u8 }
    var saw_wz = false
    let _ = (stream.write_all(inout zw, "x") catch |e| {
        saw_wz = stream.IoError.eq(e, stream.IoError.WriteZero)
    })
    assert(saw_wz)

    var saw_bad_seek = false
    let _ = (stream.Cursor.seek(inout short_cur, stream.SeekFrom.Current(-50i64)) catch |e| {
        saw_bad_seek = stream.IoError.eq(e, stream.IoError.InvalidInput)
        0u64
    })
    assert(saw_bad_seek)

    var bad_utf8 = Vec.[u8].new()
    Vec.push(inout bad_utf8, 0xFFu8)
    Vec.push(inout bad_utf8, 0xFEu8)
    var bad_cur = stream.Cursor.from_vec(move bad_utf8)
    var bad_str = String.new()
    var saw_bad_utf8 = false
    let _ = (stream.read_to_string(inout bad_cur, inout bad_str) catch |e| {
        saw_bad_utf8 = stream.IoError.eq(e, stream.IoError.InvalidData)
        0usize
    })
    assert(saw_bad_utf8)

    // Rich formatting, radix parsing + overflow, extreme floats, and negative zero-pad.
    assert_str_eq(fmt.format_hex_lower(0xCAFEu64, 10usize, true, true), "0x0000cafe")
    assert_str_eq(fmt.format_bin(10u64, 8usize, true, true), "0b001010")
    assert((fmt.parse_i64_radix("-8000000000000000", 16u32) catch |_| 0i64) == -9223372036854775808i64)
    let i_ovf = fmt.parse_i64_radix("8000000000000000", 16u32) catch |e| match e {
        .Overflow => -7i64,
        _ => 0i64,
    }
    assert(i_ovf == -7i64)
    let u_ovf = fmt.parse_u64_radix("10000000000000000", 16u32) catch |e| match e {
        .Overflow => 9u64,
        _ => 0u64,
    }
    assert(u_ovf == 9u64)

    let neg_zero = bitcast.[f64](0x8000000000000000u64)
    let pos_inf = bitcast.[f64](0x7FF0000000000000u64)
    let neg_inf = bitcast.[f64](0xFFF0000000000000u64)
    let quiet_nan = bitcast.[f64](0x7FF8000000000000u64)
    assert_str_eq(strconv.format_f64_general(0.1), "0.1")
    assert_str_eq(strconv.format_f64_general(bitcast.[f64](1u64)), "5e-324")
    assert_str_eq(strconv.format_f64_general(bitcast.[f64](0x7FEFFFFFFFFFFFFFu64)), "1.7976931348623157e+308")
    assert_str_eq(strconv.format_f64_general(neg_zero), "-0")
    assert_str_eq(strconv.format_f64_general(pos_inf), "inf")
    assert_str_eq(strconv.format_f64_general(neg_inf), "-inf")
    assert_str_eq(strconv.format_f64_general(quiet_nan), "NaN")
    assert_str_eq(fmt.format_f64_fixed(2.5, 0u32), "2")
    assert_str_eq(fmt.format_f64_fixed(9.999, 2u32), "10.00")
    assert_str_eq(fmt.format_f64_exp(1234.5, 2u32, false), "1.23e+03")
    assert_str_eq(fmt.format_f32_fixed(1.25f32, 2u32), "1.25")

    match fmt.format_spec("05d") {
        .Some(sp) => assert_str_eq(fmt.format_i64_spec(-5i64, in sp), "-0005"),
        .None => assert(false),
    }

    var out_w = stream.Cursor.new()
    match fmt.format_spec("#08x") {
        .Some(sp) => {
            let _ = (fmt.fmt_write_u64_spec(inout out_w, 0x2Au64, in sp) catch |_| assert(false))
        }
        .None => assert(false),
    }
    let _ = (fmt.fmt_write_str(inout out_w, ":") catch |_| assert(false))
    let _ = (fmt.fmt_write_f64(inout out_w, 3.141592653589793) catch |_| assert(false))
    assert(stream.Cursor.as_str(in out_w) == "0x00002a:3.141592653589793")

    let args: [Str; 2] = ["ok", "7"]
    let rendered = fmt.format_with("{0:*^6}:{1:0>3}", Slice.as_view(args)) catch |_| String.new()
    assert(String.as_str(rendered) == "**ok**:007")
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.new()
    with Alloc = ta {
        check_all()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count > 0usize)
    assert(st.free_count == st.alloc_count)
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    io.println("io-traits-fmt-ok")
    0
}
)"));

    // 1. Bootstrap C11 backend under strict -Wall -Wextra -Wpedantic -Werror.
    const auto bootCPath = guard.path() / "iotraitsfmt_boot.c";
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", bootCPath.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << "stdout:\n" << bootEmit.stdoutText << "\nstderr:\n" << bootEmit.stderrText;
    compileAndRunStrictC11(bootCPath, guard.path(), "io-traits-fmt-ok\n", "iotraitsfmt_boot");

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    // 2. Self-hosted C11 backend under strict -Wall -Wextra -Wpedantic -Werror.
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto selfCPath = guard.path() / "iotraitsfmt_self.c";
    const ProcResult selfEmit =
        runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", selfCPath.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << "stdout:\n" << selfEmit.stdoutText << "\nstderr:\n" << selfEmit.stderrText;
    compileAndRunStrictC11(selfCPath, guard.path(), "io-traits-fmt-ok\n", "iotraitsfmt_self");

    // 3. Self-hosted native x86-64 ELF64 backend with PATH="".
    const auto nativeBin = guard.path() / "iotraitsfmt_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult nativeBuild = runCommand({
            selfHost->native.string(),
            "build",
            guard.path().string(),
            "--backend=native",
            "-o",
            nativeBin.string(),
        });
        ASSERT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                           << nativeBuild.stdoutText << "\nstderr:\n"
                                           << nativeBuild.stderrText;
    }
    const ProcResult nativeRun = runCommand({nativeBin.string()});
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "io-traits-fmt-ok\n");
#endif
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdCoreFoundationsTest, LogAndFdDefaultNativeBuildNeedsNoFfiUnderEmptyPath)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_log_fd_no_ffi");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "logfdnofii"
version = "0.1.0"
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/io/fd as io_fd
import std/log as log

fn main() -> i32 needs Alloc {
    var logger = log.Logger.new(log.Level.Info)
    log.Logger.info(inout logger, "probe", "stderr-from-log")
    io_fd.eprintln("stderr-from-fd")
    io.println("stdout-ok")
    0
}
)"));

    // Default `stria build` (no --backend=native) under PATH="" proves std/log + std/io/fd keep program_uses_ffi()
    // false.
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto outBin = guard.path() / "log_fd_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes = runCommand({
            selfHost->native.string(),
            "build",
            guard.path().string(),
            "-o",
            outBin.string(),
        });
        ASSERT_EQ(buildRes.exitCode, 0) << "stdout:\n" << buildRes.stdoutText << "\nstderr:\n" << buildRes.stderrText;
    }
    const ProcResult runRes = runCommand({outBin.string()});
    EXPECT_EQ(runRes.exitCode, 0) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "stdout-ok\n");
    EXPECT_NE(runRes.stderrText.find("[INFO] probe: stderr-from-log\n"), std::string::npos) << runRes.stderrText;
    EXPECT_NE(runRes.stderrText.find("stderr-from-fd\n"), std::string::npos) << runRes.stderrText;
}
#endif

} // namespace StdCoreFoundationsDetail
