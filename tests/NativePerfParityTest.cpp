// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#if defined(__linux__) && defined(__x86_64__)
#include "SelfHostTestHelpers.h"

#include <sys/stat.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#endif

namespace NativePerfParityDetail {

#if defined(__linux__) && defined(__x86_64__)

using StriaSelfHost::readFileBytes;
using StriaTest::ProcResult;
using StriaTest::runCommand;

bool writeFileBytes(const std::filesystem::path& path, std::string_view data)
{
    std::ofstream out(path, std::ios::binary);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    return out.good();
}

uint32_t countRbpMemoryAccesses(std::string_view disasm)
{
    uint32_t count = 0U;
    size_t pos = 0U;
    while (pos < disasm.size()) {
        const size_t nl = disasm.find('\n', pos);
        const std::string_view line =
            (nl == std::string_view::npos) ? disasm.substr(pos) : disasm.substr(pos, nl - pos);
        const bool isLea =
            (line.find("lea ") != std::string_view::npos) || (line.find("lea\t") != std::string_view::npos);
        if (!isLea && (line.find("[rbp-") != std::string_view::npos || line.find("(%rbp)") != std::string_view::npos)) {
            ++count;
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1U;
    }
    return count;
}

TEST(NativePerfParityTest, SroaLicmSibBceAndSimdCorrectness)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_correct");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Positive correctness: SROA slice/struct/ref-view, inlined rotate, branchless cmov,
    //    diff-alias Slice.sub, len-alias deduplication, 3-byte coalescing, SIMD u8x16, and wildcard countdown.
    constexpr std::string_view kPositiveSrc = R"(module perf_pos

@flat @zero_pad
struct PrngState {
    s0: u64,
    s1: u64,
    s2: u64,
    s3: u64,
}

@flat @zero_pad
struct Entry {
    text: [u8; 16],
    len: usize,
}

const PIX: [u8; 3] = [0xe2u8, 0x96u8, 0x80u8]

fn rotl64(x: u64, k: u32) -> u64 {
    (x << k) | (x >> (64 - k))
}

fn next_rng(inout r: PrngState) -> u64 {
    let res = rotl64(r.s0 +% r.s3, 23) +% r.s0
    let t = r.s1 << 17
    r.s2 = r.s2 ^ r.s0
    r.s3 = r.s3 ^ r.s1
    r.s1 = r.s1 ^ r.s2
    r.s0 = r.s0 ^ r.s3
    r.s2 = r.s2 ^ t
    r.s3 = rotl64(r.s3, 45)
    res
}

fn step_scalar(buf: view mut [u8], width: usize, height: usize, inout rng: PrngState) {
    var f = buf
    assert((width *% height) <= Slice.len(f))
    var rstate = rng
    for x in 0..width {
        var idx = x
        for _ in 0..height {
            let px = f[idx]
            if (px == 0) and (idx >= width) {
                f[idx -% width] = 0
                idx = idx +% width
                continue
            }
            let r = usize.from((next_rng(inout rstate) & 0xff) >> 6)
            let dst = if idx >= (r +% 1) { idx -% r +% 1 } else { idx }
            if dst >= width {
                let decay = u8.trunc(r & 1)
                f[dst -% width] = px -| decay
            }
            idx = idx +% width
        }
    }
    rng = rstate
}

fn step_simd(buf: view mut [u8], width: usize, height: usize, inout rng: PrngState) {
    var f = buf
    let flen = Slice.len(f)
    assert((width *% height) <= flen)
    var rstate = rng
    let limit = width - 17
    for y in 1..height {
        let src_row = y *% width
        let dst_row = (y - 1) *% width
        var x: usize = 2
        loop {
            if x > limit { break }
            let r0 = next_rng(inout rstate)
            let r1 = next_rng(inout rstate)
            let d0 = r0 & 0x0101010101010101
            let d1 = r1 & 0x0101010101010101
            let decay = bitcast.[u8x16]([d0, d1])
            let wind = usize.from((r0 >> 57) & 3)
            let s = src_row +% x
            let d = dst_row +% x +% 1 -% wind
            if (flen < 16) or (s > (flen - 16)) or (d > (flen - 16)) { break }
            let heat = u8x16.load(f, s)
            let cooled = heat -| decay
            u8x16.store(inout f, d, cooled)
            x = x +% 16
        }
    }
    rng = rstate
}

fn encode_strip(out: view mut [u8], grid: view [u8], width: usize, height: usize, tbl: view [Entry]) -> usize {
    var dst = out
    let out_len = Slice.len(dst)
    var pos: usize = 0
    var prev: u8 = 255
    var y: usize = 0
    loop {
        if y >= height { break }
        let hi_off = y *% width
        let lo_off = hi_off +% width
        let hi_row = Slice.sub(grid, hi_off, lo_off)
        let lo_row = Slice.sub(grid, lo_off, lo_off +% width)
        for x in 0..width {
            let hi = hi_row[x]
            let lo = lo_row[x]
            if lo != prev {
                if (out_len < 16) or (pos > (out_len - 16)) { break }
                let e = tbl[usize.from(lo & 3u8)]
                u8x16.store(inout dst, pos, u8x16.load(Slice.as_view(e.text), 0usize))
                pos = pos +% e.len
                prev = lo
            }
            if (out_len < 3) or (pos > (out_len - 3)) { break }
            dst[pos] = PIX[0usize]
            dst[pos +% 1usize] = PIX[1usize]
            dst[pos +% 2usize] = PIX[2usize]
            pos = pos +% 3
        }
        y = y +% 2
    }
    pos
}

fn main() -> i32 needs Alloc {
    var rng = PrngState.{ s0: 0x123456789abcdef0u64, s1: 0xfedcba9876543210u64, s2: 0x0f1e2d3c4b5a6978u64, s3: 0x8796a5b4c3d2e1f0u64 }
    var grid = Vec.[u8].with_capacity(640usize)
    Vec.resize(inout grid, 640usize, 0u8)
    for i in 600usize..640usize {
        grid[i] = 25u8
    }
    // Edge case: zero-trip calls must not trap.
    step_scalar(Vec.as_mut_slice(inout grid), 0usize, 0usize, inout rng)
    for _ in 0u32..4u32 {
        step_scalar(Vec.as_mut_slice(inout grid), 40usize, 16usize, inout rng)
    }
    for _ in 0u32..4u32 {
        step_simd(Vec.as_mut_slice(inout grid), 40usize, 16usize, inout rng)
    }
    var tbl: [Entry; 4] = [
        Entry.{ text: [65u8, 66u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8], len: 2usize },
        Entry.{ text: [67u8, 68u8, 69u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8], len: 3usize },
        Entry.{ text: [70u8, 71u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8], len: 2usize },
        Entry.{ text: [72u8, 73u8, 74u8, 75u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8], len: 4usize },
    ]
    var out = Vec.[u8].with_capacity(4096usize)
    Vec.resize(inout out, 4096usize, 0u8)
    let n = encode_strip(Vec.as_mut_slice(inout out), Vec.as_slice(grid), 40usize, 16usize, Slice.as_view(tbl))
    var hash: u64 = 14695981039346656037u64
    for i in 0usize..n {
        hash = (hash ^ u64.from(out[i])) *% 1099511628211u64
    }
    io.println(n)
    io.println(hash)
    io.println(rng.s0 ^ rng.s1 ^ rng.s2 ^ rng.s3)
    0
}
)";

    const auto posSrc = guard.path() / "pos.stria";
    const auto posNat = guard.path() / "pos_native";
    const auto posC = guard.path() / "pos_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(posSrc, kPositiveSrc));

    const ProcResult natBuild =
        runCommand({selfHost->native.string(), "build-native", posSrc.string(), "-o", posNat.string()});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", posSrc.string(), "-o", posC.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({posNat.string()});
    const ProcResult cRun = runCommand({posC.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText) << "native output diverged from C11 reference";

    // 2. Negative fail-closed trap cases: BCE must never elide unsafe accesses.
    struct TrapCase
    {
        const char* name;
        std::string_view src;
        const char* expectedErrSubstr;
    };
    const TrapCase trapCases[] = {
        {
            "window_past_limit",
            R"(module trap_win
fn write_too_far(out: view mut [u8], pos: usize) {
    var dst = out
    let n = Slice.len(dst)
    if (n < 3) or (pos > (n - 3)) { return }
    dst[pos] = 1u8
    dst[pos +% 1usize] = 2u8
    dst[pos +% 2usize] = 3u8
    // Index pos+3 is outside window 3 and must trap.
    dst[pos +% 3usize] = 4u8
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout v, 4usize, 0u8)
    write_too_far(Vec.as_mut_slice(inout v), 1usize)
    0
}
)",
            "bounds",
        },
        {
            "mutated_index_invalidates_bce",
            R"(module trap_mut
fn mutate_then_oob(buf: view mut [u8]) {
    var f = buf
    var idx: usize = 0
    let _ = f[idx]
    idx = idx +% 100
    f[idx] = 9u8
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout v, 4usize, 0u8)
    mutate_then_oob(Vec.as_mut_slice(inout v))
    0
}
)",
            "bounds",
        },
        {
            "unsigned_sub_underflow_unguarded",
            R"(module trap_underflow
fn bad_sub(s: view [u8]) -> usize {
    let n = Slice.len(s)
    n - 16usize
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout v, 4usize, 0u8)
    io.println(bad_sub(Vec.as_slice(v)))
    0
}
)",
            "overflow",
        },
        {
            "slice_sub_wrap_traps",
            R"(module trap_sub_wrap
fn bad_slice(s: view [u8], w: usize) -> usize {
    let start: usize = 0xFFFFFFFFFFFFFFF8usize
    let end = start +% w
    let sub = Slice.sub(s, start, end)
    Slice.len(sub)
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(8usize)
    Vec.resize(inout v, 8usize, 0u8)
    io.println(bad_slice(Vec.as_slice(v), 16usize))
    0
}
)",
            "range",
        },
        {
            "bce_invalidated_by_vec_clear",
            R"(module trap_vec_clear
fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(8usize)
    Vec.resize(inout v, 8usize, 42u8)
    let i: usize = 0usize
    if i < Vec.len(v) {
        Vec.clear(inout v)
        io.println(v[i])
    }
    0
}
)",
            "bounds",
        },
        {
            "bce_invalidated_by_match_arm",
            R"(module trap_match_bce
fn mutate_in_match(buf: view mut [u8], flag: bool) -> u8 {
    var f = buf
    var idx: usize = 0usize
    if idx < Slice.len(f) {
        match flag {
            true => { idx = 100usize }
            false => {}
        }
        return f[idx]
    }
    0u8
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout v, 4usize, 7u8)
    io.println(mutate_in_match(Vec.as_mut_slice(inout v), true))
    0
}
)",
            "bounds",
        },
        {
            "bce_invalidated_by_and_rhs_mutation",
            R"(module trap_and_rhs
fn bump(inout x: usize) -> bool {
    x = 100usize
    true
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout v, 4usize, 3u8)
    var f = Vec.as_mut_slice(inout v)
    var idx: usize = 0usize
    if (idx < Slice.len(f)) and bump(inout idx) {
        io.println(f[idx])
    }
    0
}
)",
            "bounds",
        },
        {
            "rotl_checked_sub_underflow",
            R"(module trap_rotl_sub
fn rotl64(x: u64, k: u32) -> u64 {
    (x << k) | (x >> (64u32 - k))
}
fn main() -> i32 {
    io.println(rotl64(0x123456789abcdef0u64, 65u32))
    0
}
)",
            "overflow",
        },
        {
            "const_zeroed_array_oob",
            R"(module trap_zeroed_oob
const Z: [u8; 4] = [0u8, 0u8, 0u8, 0u8]
fn main() -> i32 {
    io.println(Z[9usize])
    0
}
)",
            "bounds",
        },
    };

    for (const auto& tc : trapCases) {
        const auto srcPath = guard.path() / (std::string(tc.name) + ".stria");
        const auto binPath = guard.path() / tc.name;
        if (!StriaTest::writeTextFile(srcPath, tc.src)) {
            ADD_FAILURE() << "failed to write source for " << tc.name;
            continue;
        }
        const ProcResult bRes =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", binPath.string()});
        EXPECT_EQ(bRes.exitCode, 0) << tc.name << ": " << bRes.stderrText;
        if (bRes.exitCode != 0) {
            continue;
        }
        const ProcResult rRes = runCommand({binPath.string()});
        EXPECT_NE(rRes.exitCode, 0) << tc.name << " failed to trap";
        EXPECT_NE(rRes.stderrText.find(tc.expectedErrSubstr), std::string::npos)
            << tc.name << " stderr: " << rRes.stderrText;
    }
}

TEST(NativePerfParityTest, SoundnessRegressionsForSubSroaAndCallerSavedRegs)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_sound");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSoundSrc = R"(module sound_reg

@flat @zero_pad
struct Entry24 {
    text: [u8; 16],
    len: usize,
}

@flat @zero_pad
struct Quad {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
}

fn inc_u64(inout x: u64) {
    x = x +% 1u64
}

fn clobber_call(seed: usize) -> u8 {
    var acc: u64 = u64.from(seed) *% 6364136223846793005u64 +% 1u64
    for i in 0u64..8u64 {
        acc = (acc ^ (acc >> 13)) *% (i +% 3u64)
    }
    u8.trunc(acc & 0xFFu64)
}

fn test_sub_24b(s: view [Entry24]) -> usize {
    let sub1 = Slice.sub(s, 1usize, 3usize)
    let sub2 = Slice.sub(Slice.sub(s, 0usize, 3usize), 1usize, 3usize)
    sub1[0usize].len + sub1[1usize].len + usize.from(sub1[0usize].text[0usize]) +
        sub2[0usize].len + sub2[1usize].len
}

fn test_sroa_struct_inout_and_copy() -> u64 {
    var q = Quad.{ a: 10u64, b: 20u64, c: 30u64, d: 40u64 }
    inc_u64(inout q.b)
    let copy = q
    q.b = 999u64
    copy.a + copy.b + copy.c + copy.d + q.b
}

fn make_entry(tag: u8, n: usize) -> Entry24 {
    var e = Entry24.{ ..zeroed }
    e.text[0usize] = tag
    e.len = n
    e
}

fn test_ref_view_mutation_and_realloc() -> usize needs Alloc {
    var arr: [Entry24; 2] = [make_entry(11u8, 5usize), make_entry(22u8, 7usize)]
    let snap_arr = Slice.as_view(arr)[0usize]
    arr[0usize].len = 999usize

    var v = Vec.[Entry24].with_capacity(1usize)
    Vec.push(inout v, make_entry(33u8, 13usize))
    let s = Vec.as_slice(v)
    let snap_vec = s[0usize]
    for _ in 0u32..32u32 {
        Vec.push(inout v, make_entry(44u8, 19usize))
    }
    snap_arr.len + snap_vec.len + usize.from(snap_vec.text[0usize])
}

fn test_caller_saved_rhs_clobber(buf: view mut [u8]) -> u64 {
    var s = buf
    var total: u64 = 0u64
    let n = Slice.len(s)
    var i: usize = 0usize
    loop {
        if i >= n { break }
        s[i] = clobber_call(i)
        if i == usize.from(clobber_call(i)) {
            total = total +% 100u64
        }
        total = total +% u64.from(s[i])
        i = i +% 1usize
    }
    total
}

fn clobber_idx(seed: usize, limit: usize) -> usize {
    var acc: u64 = u64.from(seed) *% 2862933555777941757u64 +% 3037000493u64
    for i in 0u64..8u64 {
        acc = (acc ^ (acc >> 11)) *% (i +% 5u64)
    }
    usize.trunc(acc % u64.from(limit))
}

fn bump_start_ret_end(inout st: usize) -> usize {
    st = 5usize
    3usize
}

fn test_spilled_len_alias_rhs(s: view [u8], x: usize) -> usize {
    let n = Slice.len(s)
    // Pin all 5 callee-saved GP registers with high-weight loop-carried locals across calls so s.len spills.
    var k0: usize = x +% 1usize
    var k1: usize = x +% 2usize
    var k2: usize = x +% 3usize
    var k3: usize = x +% 4usize
    var k4: usize = x +% 5usize
    var k5: usize = x +% 6usize
    for i in 0usize..6usize {
        let c = usize.from(clobber_call(i))
        k0 = k0 +% c
        k1 = k1 ^ (c +% 1usize)
        k2 = k2 +% (c +% 2usize)
        k3 = k3 ^ (c +% 3usize)
        k4 = k4 +% (c +% 4usize)
        k5 = k5 ^ (c +% 5usize)
    }
    let cmp_val: usize = if (x +% 1usize) < n { 100usize } else { 0usize }
    let add_val = (x +% 3usize) +% n
    cmp_val +% add_val +% k0 +% k1 +% k2 +% k3 +% k4 +% k5
}

fn test_last_use_sroa_slice_read(buf: view [u8]) -> u8 {
    let s = buf
    s[clobber_idx(7usize, 16usize)]
}

fn test_last_use_sroa_slice_write(buf: view mut [u8]) {
    var s = buf
    s[clobber_idx(11usize, 16usize)] = 0u8
}

fn test_slice_sub_clobber_and_start_mut(buf: view [u8]) -> usize {
    let s = buf
    var start: usize = 1usize
    let sub1 = Slice.sub(s, start, bump_start_ret_end(inout start))
    let sub2 = Slice.sub(s, 0usize, clobber_idx(5usize, 15usize) +% 1usize)
    Slice.len(sub1) +% usize.from(sub1[0usize]) +% Slice.len(sub2) +% start
}

fn main() -> i32 needs Alloc {
    var entries: [Entry24; 3] = [make_entry(1u8, 10usize), make_entry(2u8, 20usize), make_entry(3u8, 30usize)]
    let r1 = test_sub_24b(Slice.as_view(entries))
    let r2 = test_sroa_struct_inout_and_copy()
    let r3 = test_ref_view_mutation_and_realloc()
    var buf = Vec.[u8].with_capacity(16usize)
    Vec.resize(inout buf, 16usize, 0u8)
    let r4 = test_caller_saved_rhs_clobber(Vec.as_mut_slice(inout buf))
    let r5 = test_spilled_len_alias_rhs(Vec.as_slice(buf), 4usize)
    let r6 = test_last_use_sroa_slice_read(Vec.as_slice(buf))
    test_last_use_sroa_slice_write(Vec.as_mut_slice(inout buf))
    let r7 = test_slice_sub_clobber_and_start_mut(Vec.as_slice(buf))
    io.println(r1)
    io.println(r2)
    io.println(r3)
    io.println(r4)
    io.println(r5)
    io.println(r6)
    io.println(r7)
    io.println(buf[clobber_idx(11usize, 16usize)])
    0
}
)";

    const auto srcPath = guard.path() / "sound.stria";
    const auto natBin = guard.path() / "sound_nat";
    const auto cBin = guard.path() / "sound_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSoundSrc));

    const ProcResult natBuild =
        runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);
}

TEST(NativePerfParityTest, DeadFunctionStrippingShrinksBinaryAndOmitsUnreachableCode)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_strip");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    // Minimal program importing std/os/linux plus an unreachable function with a unique sentinel string.
    constexpr std::string_view kMinimalSrc = R"(module strip_min
import std/os/linux as linux

fn unused_heavy_helper() -> i32 needs Alloc {
    io.println("UNREACHABLE_STRIPPED_SENTINEL_9941")
    let _ = linux.read_env("HOME")
    let _ = linux.stat_kind("/tmp")
    42
}

fn main() -> i32 {
    let pid = linux.getpid()
    if pid > 0 { 0 } else { 1 }
}
)";

    // Same program, but calling the helper so its code and sentinel string ARE reachable.
    constexpr std::string_view kReachableSrc = R"(module strip_reach
import std/os/linux as linux

fn used_heavy_helper() -> i32 needs Alloc {
    io.println("UNREACHABLE_STRIPPED_SENTINEL_9941")
    let _ = linux.read_env("HOME")
    let _ = linux.stat_kind("/tmp")
    42
}

fn main() -> i32 needs Alloc {
    let pid = linux.getpid()
    let v = used_heavy_helper()
    if (pid > 0) and (v == 42) { 0 } else { 1 }
}
)";

    const auto minSrc = guard.path() / "min.stria";
    const auto minBin = guard.path() / "min_bin";
    const auto reachSrc = guard.path() / "reach.stria";
    const auto reachBin = guard.path() / "reach_bin";
    ASSERT_TRUE(StriaTest::writeTextFile(minSrc, kMinimalSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(reachSrc, kReachableSrc));

    const ProcResult minBuild =
        runCommand({selfHost->native.string(), "build-native", minSrc.string(), "-o", minBin.string()});
    ASSERT_EQ(minBuild.exitCode, 0) << minBuild.stderrText;
    const ProcResult reachBuild =
        runCommand({selfHost->native.string(), "build-native", reachSrc.string(), "-o", reachBin.string()});
    ASSERT_EQ(reachBuild.exitCode, 0) << reachBuild.stderrText;

    const ProcResult minRun = runCommand({minBin.string()});
    ASSERT_EQ(minRun.exitCode, 0) << minRun.stderrText;

    std::string minBytes;
    std::string reachBytes;
    ASSERT_TRUE(readFileBytes(minBin, minBytes));
    ASSERT_TRUE(readFileBytes(reachBin, reachBytes));

    // Unreachable function and its .rodata literal must be absent from the stripped binary.
    EXPECT_EQ(minBytes.find("UNREACHABLE_STRIPPED_SENTINEL_9941"), std::string::npos);
    EXPECT_NE(reachBytes.find("UNREACHABLE_STRIPPED_SENTINEL_9941"), std::string::npos);
    // Stripped binary importing std/os/linux stays small (< 32 KiB) and smaller than the unstripped caller.
    EXPECT_LT(minBytes.size(), 32768U);
    EXPECT_LT(minBytes.size(), reachBytes.size());
}

TEST(NativePerfParityTest, LinuxVdsoClockAndAuxvAndSyscallFallback)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_vdso");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    constexpr std::string_view kVdsoToml = R"([package]
name = "vdso_check"
version = "0.1.0"
ffi_modules = ["main"]
)";

    constexpr std::string_view kVdsoSrc = R"(module main
import std/os/linux as linux

@flat @zero_pad
struct TimevalBuf {
    data: [u8; 16],
}

@flat @zero_pad
struct CpuBuf {
    data: [u8; 8],
}

fn read_i64_le(buf: view [u8], off: usize) -> i64 {
    var acc: u64 = 0u64
    for i in 0usize..8usize {
        acc = acc | (u64.from(buf[off + i]) << u64.from(i * 8usize))
    }
    bitcast.[i64](acc)
}

fn read_u32_le(buf: view [u8], off: usize) -> u32 {
    var acc: u32 = 0u32
    for i in 0usize..4usize {
        acc = acc | (u32.from(buf[off + i]) << u32.from(i * 8usize))
    }
    acc
}

fn main() -> i32 {
    let m0 = linux.clock_monotonic_ns()
    if m0 <= 0i64 { return 10 }
    var prev = m0
    for _ in 0u32..32u32 {
        let cur = linux.clock_monotonic_ns()
        if cur < prev { return 11 }
        prev = cur
    }
    let _ = linux.nanosleep_ns(2000000i64)
    let m1 = linux.clock_monotonic_ns()
    if m1 <= m0 { return 12 }

    let rt = linux.clock_realtime_ns()
    if rt < 1700000000000000000i64 { return 13 }

    // Direct gettimeofday (nr 96) and getcpu (nr 309) dispatch via vDSO with raw-syscall fallback.
    var tv = TimevalBuf.{ ..zeroed }
    let tv_ptr = Sys.mut_slice_ptr(Slice.as_mut(inout tv.data))
    let rc_tv = Sys.syscall2(96i64, tv_ptr, 0i64)
    if rc_tv != 0i64 { return 14 }
    let tv_sec = read_i64_le(Slice.as_view(tv.data), 0usize)
    if tv_sec < 1700000000i64 { return 15 }

    var cb = CpuBuf.{ ..zeroed }
    let cpu_ptr = Sys.mut_slice_ptr(Slice.as_mut(inout cb.data))
    let rc_cpu = Sys.syscall3(309i64, cpu_ptr, cpu_ptr + 4i64, 0i64)
    if rc_cpu != 0i64 { return 16 }
    let cpu_id = read_u32_le(Slice.as_view(cb.data), 0usize)
    if cpu_id >= 16384u32 { return 17 }

    // Invalid clock id must sign-extend -EINVAL (-22) to -22i64 on both vDSO and raw-syscall paths.
    let rc_einval = Sys.syscall2(228i64, 999999i64, tv_ptr)
    if rc_einval != -22i64 { return 18 }

    io.println("vdso_ok")
    0
}
)";

    const auto projDir = guard.path() / "vdso_proj";
    const auto binPath = guard.path() / "vdso_check";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", kVdsoToml));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria", kVdsoSrc));

    const ProcResult buildRes =
        runCommand({selfHost->native.string(), "build-native", projDir.string(), "-o", binPath.string()});
    ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;

    // Verify indirect vDSO call dispatch (call r11) is emitted in the native binary.
    if (StriaTest::hasExecutableInPath("objdump")) {
        const ProcResult disRes = runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                                              "--adjust-vma=0x400000", binPath.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        const bool hasCallR11 = (disRes.stdoutText.find("call   r11") != std::string::npos)
            || (disRes.stdoutText.find("call\tr11") != std::string::npos);
        EXPECT_TRUE(hasCallR11) << "expected indirect vDSO call r11 in native binary";
    }

    // 1. Live vDSO fast path.
    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "vdso run stderr: " << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "vdso_ok\n");

    // 2. Fallback path: replace all vDSO symbol names in a copy of the binary so vDSO resolution
    //    leaves function pointers null and dispatches cleanly through raw Linux syscalls.
    std::string binBytes;
    ASSERT_TRUE(readFileBytes(binPath, binBytes));
    const std::pair<std::string_view, std::string_view> symPatches[] = {
        {"__vdso_clock_gettime", "__vdso_clock_noexist"},
        {"__vdso_gettimeofday", "__vdso_gtod_noexist"},
        {"__vdso_getcpu", "__vdso_no_cpu"},
    };
    size_t patchedCount = 0U;
    for (const auto& [fromSym, toSym] : symPatches) {
        ASSERT_EQ(fromSym.size(), toSym.size());
        const size_t pos = binBytes.find(fromSym);
        if (pos != std::string::npos) {
            binBytes.replace(pos, fromSym.size(), toSym);
            ++patchedCount;
        }
    }
    ASSERT_EQ(patchedCount, 3U) << "expected vDSO symbol names in native binary .rodata";

    const auto fallbackBin = guard.path() / "vdso_fallback";
    ASSERT_TRUE(writeFileBytes(fallbackBin, binBytes));
    ASSERT_EQ(::chmod(fallbackBin.c_str(), 0755), 0);

    const ProcResult fbRun = runCommand({fallbackBin.string()});
    ASSERT_EQ(fbRun.exitCode, 0) << "fallback run stderr: " << fbRun.stderrText;
    EXPECT_EQ(fbRun.stdoutText, "vdso_ok\n");

    // 3. When strace is available and ptrace is allowed, confirm the live vDSO binary issues zero
    //    raw clock_gettime/gettimeofday/getcpu syscalls while the fallback binary issues them.
    if (StriaTest::hasExecutableInPath("strace")) {
        const ProcResult liveTrace =
            runCommand({"strace", "-e", "trace=clock_gettime,gettimeofday,getcpu", binPath.string()});
        const ProcResult fbTrace =
            runCommand({"strace", "-e", "trace=clock_gettime,gettimeofday,getcpu", fallbackBin.string()});
        if (liveTrace.exitCode == 0 && fbTrace.exitCode == 0 && liveTrace.stdoutText == "vdso_ok\n"
            && fbTrace.stdoutText == "vdso_ok\n") {
            EXPECT_EQ(liveTrace.stderrText.find("CLOCK_MONOTONIC"), std::string::npos)
                << "live vDSO binary fell back to raw CLOCK_MONOTONIC:\n"
                << liveTrace.stderrText;
            EXPECT_EQ(liveTrace.stderrText.find("CLOCK_REALTIME"), std::string::npos)
                << "live vDSO binary fell back to raw CLOCK_REALTIME:\n"
                << liveTrace.stderrText;
            EXPECT_EQ(liveTrace.stderrText.find("gettimeofday("), std::string::npos)
                << "live vDSO binary fell back to raw gettimeofday:\n"
                << liveTrace.stderrText;
            EXPECT_EQ(liveTrace.stderrText.find("getcpu("), std::string::npos)
                << "live vDSO binary fell back to raw getcpu:\n"
                << liveTrace.stderrText;
            EXPECT_NE(fbTrace.stderrText.find("CLOCK_MONOTONIC"), std::string::npos)
                << "fallback binary did not issue raw CLOCK_MONOTONIC:\n"
                << fbTrace.stderrText;
        }
    }
}

TEST(NativePerfParityTest, HotKernelDisassemblyHasNoStackTempSpillStorm)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    if (!StriaTest::hasExecutableInPath("objdump")) {
        GTEST_SKIP() << "objdump not available in PATH";
    }

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_disasm");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kKernelSrc = R"(module hot_kernel

const PIX: [u8; 3] = [0xe2u8, 0x96u8, 0x80u8]

fn encode_pixels(out: view mut [u8], hi_row: view [u8], lo_row: view [u8], width: usize) -> usize {
    var dst = out
    let out_len = Slice.len(dst)
    var pos: usize = 0
    for x in 0..width {
        let a = hi_row[x]
        let b = lo_row[x]
        if (out_len < 3) or (pos > (out_len - 3)) { break }
        dst[pos] = PIX[0usize]
        dst[pos +% 1usize] = PIX[1usize]
        dst[pos +% 2usize] = PIX[2usize]
        pos = pos +% 3 +% usize.from((a ^ b) & 0u8)
    }
    pos
}

fn main() -> i32 needs Alloc {
    var out = Vec.[u8].with_capacity(64usize)
    Vec.resize(inout out, 64usize, 0u8)
    var grid = Vec.[u8].with_capacity(32usize)
    Vec.resize(inout grid, 32usize, 7u8)
    let hi = Slice.sub(Vec.as_slice(grid), 0usize, 16usize)
    let lo = Slice.sub(Vec.as_slice(grid), 16usize, 32usize)
    let n = encode_pixels(Vec.as_mut_slice(inout out), hi, lo, 16usize)
    if n == 48usize { 0 } else { 1 }
}
)";

    const auto srcPath = guard.path() / "hot_kernel.stria";
    const auto binPath = guard.path() / "hot_kernel";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kKernelSrc));

    const ProcResult buildRes =
        runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", binPath.string()});
    ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;

    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText;

    const ProcResult disRes = runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                                          "--adjust-vma=0x400000", binPath.string()});
    ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;

    // Verify coalesced 2-byte + 1-byte immediate pixel store (0x96e2 + 0x80) is emitted in the hot loop.
    const size_t pixPos = disRes.stdoutText.find("0x96e2");
    ASSERT_NE(pixPos, std::string::npos) << "expected coalesced 16-bit constant pixel store 0x96e2";
    const size_t winStart = (pixPos > 600U) ? (pixPos - 600U) : 0U;
    const size_t winLen = std::min<size_t>(1000U, disRes.stdoutText.size() - winStart);
    const std::string_view hotWindow(disRes.stdoutText.data() + winStart, winLen);
    EXPECT_NE(hotWindow.find("0x80"), std::string_view::npos);
    // Hot pixel loop keeps slice pointers, length, index, and pos in GP registers without a stack-temp spill storm.
    EXPECT_LE(countRbpMemoryAccesses(hotWindow), 8U) << "hot loop window:\n" << hotWindow;
}

TEST(NativePerfParityTest, ClosureCallTailcallAndCapturedCallbackSoundness)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_closure_tco");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kPosSrc = R"(module closure_tco_pos

fn choose_first(seed: i64) -> bool {
    (seed & 1i64) == 0i64
}

fn run_cb(inout cb: fn mut()) {
    cb()
}

// Exercises TGT_CLOSURE_CALL callee evaluation before last-use argument evaluation.
fn test_closure_call_order(seed: i64) -> i64 {
    let a = seed + 1i64
    let b = seed + 2i64
    let c = seed + 3i64
    let d = seed + 4i64
    let e = seed + 5i64
    let f = seed + 6i64
    let last_arg = a + b + c + d + e + f
    let cb1: fn(i64) -> i64 = |x: i64| x + 7i64
    let cb2: fn(i64) -> i64 = |x: i64| x * 3i64 + 1i64
    let r1 = (if choose_first(seed) { cb1 } else { cb2 })(last_arg)
    let local_cb: fn(i64) -> i64 = |x: i64| x + 19i64
    let last_arg2 = seed * 5i64 + 2i64
    let r2 = local_cb(last_arg2)
    r1 + r2 + a + b + c + d + e + f
}

// Exercises @tailcall self-TCO with a last-use local in arg 1 after a scalar arg 0.
@tailcall
fn tco_accum(n: i64, acc: i64, s1: i64, s2: i64, s3: i64, s4: i64, s5: i64) -> i64 {
    if n <= 0i64 {
        return acc + s1 + s2 + s3 + s4 + s5
    }
    let next_n = n - 1i64
    let next_acc = acc + s1 * 2i64 + s2 + s3 + s4 + s5
    tco_accum(next_n, next_acc, s2, s3, s4, s5, s1 + 1i64)
}

// Exercises a direct TGT_FN helper invoking a closure that mutates captured locals in a loop.
fn test_callback_mutation_in_loop() -> usize needs Alloc {
    var v = Vec.[u8].with_capacity(8usize)
    Vec.resize(inout v, 6usize, 5u8)
    var idx: usize = 0usize
    var total: usize = 0usize
    for _ in 0usize..4usize {
        if idx < Vec.len(v) {
            total = total + usize.from(v[idx])
        }
        var mutator: fn mut() = || {
            idx = idx + 1usize
            if Vec.len(v) > 1usize {
                let _ = Vec.pop(inout v)
            }
        }
        run_cb(inout mutator)
    }
    total + idx * 10usize + Vec.len(v)
}

fn main() -> i32 needs Alloc {
    io.println(test_closure_call_order(11i64))
    io.println(tco_accum(12i64, 0i64, 1i64, 2i64, 3i64, 4i64, 5i64))
    io.println(test_callback_mutation_in_loop())
    0
}
)";

    const auto posSrc = guard.path() / "closure_tco_pos.stria";
    const auto posNat = guard.path() / "closure_tco_pos_nat";
    const auto posC = guard.path() / "closure_tco_pos_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(posSrc, kPosSrc));

    const ProcResult natBuild =
        runCommand({selfHost->native.string(), "build-native", posSrc.string(), "-o", posNat.string()});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", posSrc.string(), "-o", posC.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({posNat.string()});
    const ProcResult cRun = runCommand({posC.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText) << "closure/tailcall native output diverged from C11";

    struct TrapCase
    {
        const char* name;
        std::string_view src;
    };
    const TrapCase trapCases[] = {
        {
            "callback_clears_captured_vec_in_for_loop",
            R"(module trap_cb_vec_loop
fn run_cb(inout cb: fn mut()) {
    cb()
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout v, 4usize, 7u8)
    for i in 0usize..Vec.len(v) {
        var clearer: fn mut() = || {
            Vec.clear(inout v)
        }
        run_cb(inout clearer)
        io.println(v[i])
    }
    0
}
)",
        },
        {
            "callback_bumps_captured_index_after_if_guard",
            R"(module trap_cb_idx_if
fn run_cb(inout cb: fn mut()) {
    cb()
}
fn main() -> i32 needs Alloc {
    var v = Vec.[u8].with_capacity(4usize)
    Vec.resize(inout v, 4usize, 9u8)
    var idx: usize = 0usize
    if idx < Vec.len(v) {
        var bumper: fn mut() = || {
            idx = 100usize
        }
        run_cb(inout bumper)
        io.println(v[idx])
    }
    0
}
)",
        },
    };

    for (const auto& tc : trapCases) {
        const auto tSrc = guard.path() / (std::string(tc.name) + ".stria");
        const auto tBin = guard.path() / (std::string(tc.name) + "_bin");
        if (!StriaTest::writeTextFile(tSrc, tc.src)) {
            ADD_FAILURE() << tc.name << ": failed to write source file";
            continue;
        }
        const ProcResult tb =
            runCommand({selfHost->native.string(), "build-native", tSrc.string(), "-o", tBin.string()});
        EXPECT_EQ(tb.exitCode, 0) << tc.name << ": " << tb.stderrText;
        if (tb.exitCode != 0) {
            continue;
        }
        const ProcResult tr = runCommand({tBin.string()});
        EXPECT_NE(tr.exitCode, 0) << tc.name << " did not trap (stdout: " << tr.stdoutText << ")";
        EXPECT_NE(tr.stderrText.find("bounds"), std::string::npos) << tc.name << " stderr: " << tr.stderrText;
    }
}

TEST(NativePerfParityTest, MultiLevelTraceInliningAndDisassembly)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_multilevel_inline");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kInlineSrc = R"(module multilevel_inline

// Leaf helper (depth 1) with an early return to verify inner return-label isolation.
fn leaf_step(x: u64, k: u64) -> u64 {
    let t = (x ^ k) +% 17u64
    if (t & 7u64) == 0u64 {
        return t +% 101u64
    }
    t +% (x >> 3u64)
}

// Mid helper (depth 2) calling leaf_step twice (including nested arg leaf_step(leaf_step(...))).
fn mid_step(a: u64, b: u64) -> u64 {
    let u = leaf_step(a, b)
    if (u & 31u64) == 5u64 {
        return u ^ 0x55u64
    }
    leaf_step(u, a +% 3u64)
}

// Top helper (depth 3) calling mid_step.
fn top_step(a: u64, b: u64) -> u64 {
    let m = mid_step(a, b)
    m +% (b ^ 0x13u64)
}

// Single-caller private helper (~48 AST nodes > multi-caller cap, <= single-caller cap 64).
fn single_caller_mix(x: u64, y: u64) -> u64 {
    let a0 = x ^ 0x111u64
    let a1 = y +% 0x222u64
    let a2 = (a0 +% a1) ^ (a0 >> 2u64)
    let a3 = (a2 *% 3u64) +% (a1 << 1u64)
    let a4 = a3 ^ (a2 >> 3u64)
    let a5 = (a4 +% a0) ^ (a1 +% 7u64)
    let a6 = a5 +% (a3 & 0xFFu64)
    a6 ^ a4
}

// The inliner must stop at mutual recursion cycles.
fn ping_small(n: u64, acc: u64) -> u64 {
    if n == 0u64 {
        return acc
    }
    pong_small(n - 1u64, acc +% n)
}

fn pong_small(n: u64, acc: u64) -> u64 {
    if n == 0u64 {
        return acc +% 1u64
    }
    ping_small(n - 1u64, acc +% (n *% 2u64))
}

fn hot_inline_loop(n: u64) -> u64 {
    var acc: u64 = 0x51a7c3u64
    for i in 0u64..n {
        let v = top_step(acc, i)
        let w = single_caller_mix(v, i +% 1u64)
        acc = (acc +% w) ^ 0x51a7c3u64
    }
    acc
}

fn main() -> i32 {
    io.println(hot_inline_loop(256u64))
    io.println(leaf_step(leaf_step(19u64, 5u64), 11u64))
    io.println(ping_small(40u64, 0u64))
    io.println(pong_small(41u64, 0u64))
    0
}
)";

    const auto srcPath = guard.path() / "multilevel_inline.stria";
    const auto natBin = guard.path() / "multilevel_inline_nat";
    const auto cBin = guard.path() / "multilevel_inline_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kInlineSrc));

    const ProcResult natBuild =
        runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasExecutableInPath("objdump")) {
        const ProcResult disRes = runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                                              "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        // Locate the hot_inline_loop body between the first and second 0x51a7c3 sentinel immediates.
        const size_t firstMark = disRes.stdoutText.find("0x51a7c3");
        ASSERT_NE(firstMark, std::string::npos) << "expected sentinel 0x51a7c3 in hot_inline_loop";
        const size_t secondMark = disRes.stdoutText.find("0x51a7c3", firstMark + 8U);
        ASSERT_NE(secondMark, std::string::npos) << "expected loop-body sentinel 0x51a7c3 in hot_inline_loop";
        const std::string_view loopWindow(disRes.stdoutText.data() + firstMark, secondMark - firstMark);
        EXPECT_EQ(loopWindow.find("\tcall"), std::string_view::npos)
            << "expected zero call instructions inside hot_inline_loop after 3-level + single-caller inlining:\n"
            << loopWindow;
        EXPECT_EQ(loopWindow.find(" call "), std::string_view::npos) << "loop window:\n" << loopWindow;
    }
}

TEST(NativePerfParityTest, LoopWeightedRegallocAndConstantRematerialization)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_loop_regalloc");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kRegallocSrc = R"(module loop_regalloc

fn pressure_kernel(seed: u64, iters: u64) -> u64 {
    // 12 outer cold locals live across the inner loop.
    let o0 = seed +% 1u64
    let o1 = seed +% 2u64
    let o2 = seed +% 3u64
    let o3 = seed +% 4u64
    let o4 = seed +% 5u64
    let o5 = seed +% 6u64
    let o6 = seed +% 7u64
    let o7 = seed +% 8u64
    let o8 = seed +% 9u64
    let o9 = seed +% 10u64
    let o10 = seed +% 11u64
    let o11 = seed +% 12u64

    // Immutable small integer constants eligible for rematerialization (must not burn registers).
    let k_zero = 0u64
    let k_add = 13u64
    let k_xor = 0x3377a5u64
    let k_shift = 3u64

    var a = seed ^ k_zero
    var b = seed +% k_add
    var c = seed +% 29u64
    for i in 0u64..iters {
        let t = a
        a = (t +% b +% k_add) ^ k_xor
        b = (b +% c +% i) ^ (a >> k_shift)
        c = c +% (b & 0xFFu64) +% k_add
    }

    a +% b +% c +% o0 +% o1 +% o2 +% o3 +% o4 +% o5 +% o6 +% o7 +% o8 +% o9 +% o10 +% o11
}

fn main() -> i32 {
    io.println(pressure_kernel(12345u64, 512u64))
    io.println(pressure_kernel(987654321u64, 1024u64))
    0
}
)";

    const auto srcPath = guard.path() / "loop_regalloc.stria";
    const auto natBin = guard.path() / "loop_regalloc_nat";
    const auto cBin = guard.path() / "loop_regalloc_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kRegallocSrc));

    const ProcResult natBuild =
        runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasExecutableInPath("objdump")) {
        const ProcResult disRes = runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                                              "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        const size_t markPos = disRes.stdoutText.find("0x3377a5");
        ASSERT_NE(markPos, std::string::npos) << "expected rematerialized constant 0x3377a5 in inner loop";
        const size_t winStart = (markPos > 200U) ? (markPos - 200U) : 0U;
        const size_t winLen = std::min<size_t>(650U, disRes.stdoutText.size() - winStart);
        const std::string_view hotWindow(disRes.stdoutText.data() + winStart, winLen);
        // Inner-loop variables (a, b, c, i) stay in registers while cold outer locals (o0..o11) spill cleanly.
        EXPECT_LE(countRbpMemoryAccesses(hotWindow), 4U) << "inner loop window:\n" << hotWindow;
    }
}

TEST(NativePerfParityTest, ColdPathTrapOutliningFastPathAndTraps)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_cold_traps");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kFastSrc = R"(module cold_trap_fast

fn checked_sum(xs: view [u64], limit: usize) -> u64 {
    var total: u64 = 0u64
    var i: usize = 0usize
    loop {
        if i >= limit { break }
        let v = xs[i]
        total = total + v + 0x29b1du64
        i = i + 1usize
    }
    let sub = Slice.sub(xs, 1usize, limit)
    assert(Slice.len(sub) == (limit - 1usize))
    total + sub[0usize]
}

fn main() -> i32 {
    let arr: [u64; 6] = [10u64, 20u64, 30u64, 40u64, 50u64, 60u64]
    io.println(checked_sum(Slice.as_view(arr), 6usize))
    0
}
)";

    const auto fastSrc = guard.path() / "cold_fast.stria";
    const auto fastNat = guard.path() / "cold_fast_nat";
    const auto fastC = guard.path() / "cold_fast_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(fastSrc, kFastSrc));

    const ProcResult natBuild =
        runCommand({selfHost->native.string(), "build-native", fastSrc.string(), "-o", fastNat.string()});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", fastSrc.string(), "-o", fastC.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({fastNat.string()});
    const ProcResult cRun = runCommand({fastC.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasExecutableInPath("objdump")) {
        const ProcResult disRes = runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                                              "--adjust-vma=0x400000", fastNat.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        const size_t markPos = disRes.stdoutText.find("0x29b1d");
        ASSERT_NE(markPos, std::string::npos) << "expected sentinel 0x29b1d in checked_sum loop";
        const size_t winStart = (markPos > 220U) ? (markPos - 220U) : 0U;
        const size_t winLen = std::min<size_t>(420U, disRes.stdoutText.size() - winStart);
        const std::string_view hotWindow(disRes.stdoutText.data() + winStart, winLen);
        // Check that no inline trap-message setup or call sits inside the hot loop body.
        EXPECT_EQ(hotWindow.find("lea    rdi,[rip+"), std::string_view::npos) << "hot loop:\n" << hotWindow;
        EXPECT_EQ(hotWindow.find("\tcall"), std::string_view::npos) << "hot loop:\n" << hotWindow;
        // Check that an outlined cold-trap stub follows checked_sum's epilogue ret.
        const size_t retPos = disRes.stdoutText.find("\tret", markPos);
        ASSERT_NE(retPos, std::string::npos) << "expected ret after checked_sum loop";
        const size_t coldLen = std::min<size_t>(600U, disRes.stdoutText.size() - retPos);
        const std::string_view coldWindow(disRes.stdoutText.data() + retPos, coldLen);
        EXPECT_NE(coldWindow.find("lea    rdi,[rip+"), std::string_view::npos)
            << "expected outlined cold-trap stub after checked_sum ret:\n"
            << coldWindow;
    }

    struct OutlinedTrapCase
    {
        const char* name;
        std::string_view src;
        std::string_view expectedMsg;
    };
    const OutlinedTrapCase trapCases[] = {
        {
            "cold_oob",
            R"(module trap_cold_oob
fn read_at(xs: view [u64], idx: usize) -> u64 { xs[idx] }
fn main() -> i32 {
    let arr: [u64; 3] = [1u64, 2u64, 3u64]
    io.println(read_at(Slice.as_view(arr), 5usize))
    0
}
)",
            "stria trap: index out of bounds",
        },
        {
            "cold_overflow",
            R"(module trap_cold_ovf
fn add_checked(a: i64, b: i64) -> i64 { a + b }
fn main() -> i32 {
    io.println(add_checked(9223372036854775807i64, 1i64))
    0
}
)",
            "stria trap: integer overflow",
        },
        {
            "cold_div0",
            R"(module trap_cold_div0
fn div_i8(a: i8, b: i8) -> i8 { a / b }
fn main() -> i32 {
    io.println(div_i8(10i8, 0i8))
    0
}
)",
            "stria trap: division by zero",
        },
        {
            "cold_range",
            R"(module trap_cold_range
fn bad_sub(xs: view [u64], a: usize, b: usize) -> usize { Slice.len(Slice.sub(xs, a, b)) }
fn main() -> i32 {
    let arr: [u64; 3] = [1u64, 2u64, 3u64]
    io.println(bad_sub(Slice.as_view(arr), 2usize, 1usize))
    0
}
)",
            "stria trap: slice range invalid",
        },
        {
            "cold_assert",
            R"(module trap_cold_assert
fn check_pos(x: i64) -> i64 {
    assert(x > 0i64)
    x
}
fn main() -> i32 {
    io.println(check_pos(-1i64))
    0
}
)",
            "stria trap: assertion failed",
        },
    };

    for (const auto& tc : trapCases) {
        const auto tSrc = guard.path() / (std::string(tc.name) + ".stria");
        const auto tBin = guard.path() / (std::string(tc.name) + "_bin");
        if (!StriaTest::writeTextFile(tSrc, tc.src)) {
            ADD_FAILURE() << tc.name << ": failed to write source file";
            continue;
        }
        const ProcResult tb =
            runCommand({selfHost->native.string(), "build-native", tSrc.string(), "-o", tBin.string()});
        EXPECT_EQ(tb.exitCode, 0) << tc.name << ": " << tb.stderrText;
        if (tb.exitCode != 0) {
            continue;
        }
        const ProcResult tr = runCommand({tBin.string()});
        EXPECT_NE(tr.exitCode, 0) << tc.name << " did not trap";
        EXPECT_NE(tr.stderrText.find(tc.expectedMsg), std::string::npos) << tc.name << " stderr: " << tr.stderrText;
    }
}

TEST(NativePerfParityTest, SiblingTailCallMutualRecursionAndStackSafety)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_sibling_tco");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Deep 500,000-depth mutual tail recursion (even <-> odd and 3-way 4-arg cycle) in O(1) stack space.
    constexpr std::string_view kDeepMutualSrc = R"(module sibling_tco_deep

fn is_even_tail(n: u64) -> u64 {
    if n == 0u64 {
        return 0x55aa7711u64
    }
    return is_odd_tail(n - 1u64)
}

fn is_odd_tail(n: u64) -> u64 {
    if n == 0u64 {
        return 0u64
    }
    return is_even_tail(n - 1u64)
}

fn cycle_a(n: u64, x: u64, y: u64, z: u64) -> u64 {
    if n == 0u64 {
        return x +% y +% z
    }
    cycle_b(n - 1u64, y, z, x +% 1u64)
}

fn cycle_b(n: u64, x: u64, y: u64, z: u64) -> u64 {
    if n == 0u64 {
        return x +% y +% z
    }
    cycle_c(n - 1u64, z, x, y +% 2u64)
}

fn cycle_c(n: u64, x: u64, y: u64, z: u64) -> u64 {
    if n == 0u64 {
        return x +% y +% z
    }
    cycle_a(n - 1u64, y +% 3u64, z, x)
}

fn main() -> i32 {
    io.println(is_even_tail(500000u64))
    io.println(is_odd_tail(500000u64))
    io.println(is_even_tail(500001u64))
    io.println(is_odd_tail(500001u64))
    io.println(cycle_a(300000u64, 1u64, 2u64, 3u64))
    0
}
)";

    const auto deepSrc = guard.path() / "sibling_tco_deep.stria";
    const auto deepBin = guard.path() / "sibling_tco_deep_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(deepSrc, kDeepMutualSrc));

    const ProcResult deepBuild =
        runCommand({selfHost->native.string(), "build-native", deepSrc.string(), "-o", deepBin.string()});
    ASSERT_EQ(deepBuild.exitCode, 0) << deepBuild.stderrText;

    const ProcResult deepRun = runCommand({deepBin.string()});
    ASSERT_EQ(deepRun.exitCode, 0) << "500k mutual tail-call failed: " << deepRun.stderrText;
    // Expect 0x55aa7711 (1437234961) for even checks and 600006 for cycle_a(300000, 1, 2, 3).
    EXPECT_EQ(deepRun.stdoutText, "1437234961\n0\n0\n1437234961\n600006\n");

    if (StriaTest::hasExecutableInPath("objdump")) {
        const ProcResult disRes = runCommand({"objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                                              "--adjust-vma=0x400000", deepBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        const size_t markPos = disRes.stdoutText.find("0x55aa7711");
        ASSERT_NE(markPos, std::string::npos) << "expected sentinel 0x55aa7711 in is_even_tail";
        const size_t winLen = std::min<size_t>(500U, disRes.stdoutText.size() - markPos);
        const std::string_view fnWindow(disRes.stdoutText.data() + markPos, winLen);
        const bool hasJmp =
            (fnWindow.find("\tjmp") != std::string_view::npos) || (fnWindow.find(" jmp ") != std::string_view::npos);
        EXPECT_TRUE(hasJmp) << "expected direct sibling tail-call jmp in is_even_tail:\n" << fnWindow;
        EXPECT_EQ(fnWindow.find("\tcall"), std::string_view::npos) << "expected no call instruction in is_even_tail:\n"
                                                                   << fnWindow;
    }

    // Verify C11 parity and stack safety for inout locals, local array views, and pending defers.
    // These calls must stay normal calls so the callee never reads a freed caller frame.
    constexpr std::string_view kSafetySrc = R"(module sibling_tco_safety

fn clobber_and_read_inout(inout x: u64) -> u64 {
    // Allocate a large local array to overwrite any prematurely freed caller stack frame.
    var scratch: [u64; 32] = [
        1u64, 2u64, 3u64, 4u64, 5u64, 6u64, 7u64, 8u64,
        9u64, 10u64, 11u64, 12u64, 13u64, 14u64, 15u64, 16u64,
        17u64, 18u64, 19u64, 20u64, 21u64, 22u64, 23u64, 24u64,
        25u64, 26u64, 27u64, 28u64, 29u64, 30u64, 31u64, 32u64,
    ]
    x = x +% scratch[15usize]
    x
}

fn caller_with_inout_tail(seed: u64) -> u64 {
    var local_x: u64 = seed +% 100u64
    return clobber_and_read_inout(inout local_x)
}

fn clobber_and_sum_view(xs: view [u64]) -> u64 {
    var scratch: [u64; 32] = [
        99u64, 99u64, 99u64, 99u64, 99u64, 99u64, 99u64, 99u64,
        99u64, 99u64, 99u64, 99u64, 99u64, 99u64, 99u64, 99u64,
        99u64, 99u64, 99u64, 99u64, 99u64, 99u64, 99u64, 99u64,
        99u64, 99u64, 99u64, 99u64, 99u64, 99u64, 99u64, 99u64,
    ]
    var sum: u64 = 0u64
    for i in 0usize..Slice.len(xs) {
        sum = sum +% xs[i] +% (scratch[i] & 0u64)
    }
    sum
}

fn caller_with_view_tail(a: u64, b: u64) -> u64 {
    let arr: [u64; 4] = [a, b, a +% b, (a *% 3u64) +% b]
    return clobber_and_sum_view(Slice.as_view(arr))
}

fn add_seven(x: u64) -> u64 {
    if x == 999999u64 {
        return 0u64
    }
    var dummy: [u64; 8] = [1u64, 2u64, 3u64, 4u64, 5u64, 6u64, 7u64, 8u64]
    x +% dummy[6usize]
}

fn caller_with_defer_tail(x: u64) -> u64 {
    defer {
        io.println("defer_ran")
    }
    return add_seven(x)
}

fn even_small(n: u64) -> u64 {
    if n == 0u64 { 1u64 } else { odd_small(n - 1u64) }
}

fn odd_small(n: u64) -> u64 {
    if n == 0u64 { 0u64 } else { even_small(n - 1u64) }
}

fn main() -> i32 {
    io.println(caller_with_inout_tail(42u64))
    io.println(caller_with_view_tail(10u64, 25u64))
    io.println(caller_with_defer_tail(35u64))
    io.println(even_small(400u64))
    io.println(odd_small(400u64))
    0
}
)";

    const auto safeSrc = guard.path() / "sibling_tco_safety.stria";
    const auto safeNat = guard.path() / "sibling_tco_safety_nat";
    const auto safeC = guard.path() / "sibling_tco_safety_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(safeSrc, kSafetySrc));

    const ProcResult safeNatBuild =
        runCommand({selfHost->native.string(), "build-native", safeSrc.string(), "-o", safeNat.string()});
    ASSERT_EQ(safeNatBuild.exitCode, 0) << safeNatBuild.stderrText;
    const ProcResult safeCBuild = runCommand({STRIA_BIN_PATH, "build", safeSrc.string(), "-o", safeC.string()});
    ASSERT_EQ(safeCBuild.exitCode, 0) << safeCBuild.stderrText;

    const ProcResult safeNatRun = runCommand({safeNat.string()});
    const ProcResult safeCRun = runCommand({safeC.string()});
    ASSERT_EQ(safeNatRun.exitCode, 0) << safeNatRun.stderrText;
    ASSERT_EQ(safeCRun.exitCode, 0) << safeCRun.stderrText;
    EXPECT_EQ(safeNatRun.stdoutText, safeCRun.stdoutText);
    EXPECT_NE(safeNatRun.stdoutText.find("defer_ran\n"), std::string::npos);
}

TEST(NativePerfParityTest, TailPosLoopUnitConstInlineXmmAndInoutForwardingRegressions)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_regressions");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Verify loop tail-position isolation, unit/const inline register safety, XMM tail calls, and 3-level inout
    // forwarding.
    constexpr std::string_view kRegSrc = R"(module native_tail_inline_regressions

const CONST_STR_ARR: [Str; 3] = ["alpha", "beta", "gamma"]
const CONST_LABEL: Str = "stria_const_str"

@flat
struct Pair2 {
    a: u64,
    b: u64,
}

fn emit_item(v: u64) {
    io.println(v)
}

fn run_all_slice(xs: view [u64]) {
    for x in xs {
        emit_item(x)
    }
}

fn run_all_array(xs: [u64; 4]) {
    for x in xs {
        emit_item(x)
    }
}

fn unit_local_inline_helper(x: u64, y: u64, z: u64) -> u64 {
    let u: () = ()
    var u2: () = u
    u2 = ()
    let _ = u2
    (x +% y) ^ (z +% 19u64)
}

fn const_len_helper(x: u64, y: u64) -> u64 {
    let n_arr = u64.from(Slice.len(CONST_STR_ARR))
    let n_str = u64.from(Slice.len(CONST_LABEL))
    (x +% n_arr) ^ (y +% n_str)
}

fn caller_reg_preservation(seed: u64) -> u64 {
    var r0 = seed +% 1u64
    var r1 = seed +% 2u64
    var r2 = seed +% 3u64
    var r3 = seed +% 4u64
    var r4 = seed +% 5u64
    var r5 = seed +% 6u64
    for i in 0u64..16u64 {
        let a = unit_local_inline_helper(r0 +% i, r1 ^ i, r2 +% 7u64)
        let b = const_len_helper(r3 +% a, r4 ^ r5)
        r0 = r0 +% a
        r1 = r1 ^ b
        r2 = r2 +% (r3 & 0xFFu64)
        r3 = r3 +% (r4 & 0xFFu64)
        r4 = r4 +% (r5 & 0xFFu64)
        r5 = r5 ^ (a +% b)
    }
    r0 +% r1 +% r2 +% r3 +% r4 +% r5
}

fn fwd_leaf(inout p: Pair2, inout acc: u64, k: u64) -> u64 {
    p.a = p.a +% k
    p.b = p.b ^ (k +% 3u64)
    acc = acc +% p.a +% p.b
    p.a ^ p.b
}

fn fwd_mid(inout p: Pair2, inout acc: u64, k: u64) -> u64 {
    let t = fwd_leaf(inout p, inout acc, k +% 1u64)
    p.a = p.a +% 2u64
    t +% p.b
}

fn fwd_top(inout p: Pair2, inout acc: u64, k: u64) -> u64 {
    let m = fwd_mid(inout p, inout acc, k +% 5u64)
    acc = acc +% m
    m
}

fn test_three_level_inout() -> u64 {
    var p = Pair2.{ a: 10u64, b: 20u64 }
    var acc: u64 = 3u64
    var sum: u64 = 0u64
    for i in 0u64..12u64 {
        sum = sum +% fwd_top(inout p, inout acc, i)
    }
    sum +% acc +% p.a +% p.b
}

fn ping_f64(n: u64, a: f64, b: f64) -> f64 {
    if n == 0u64 {
        return a + b
    }
    pong_f64(n - 1u64, b, a + 0.5)
}

fn pong_f64(n: u64, a: f64, b: f64) -> f64 {
    if n == 0u64 {
        return a + b
    }
    ping_f64(n - 1u64, b, a + 0.25)
}

fn ping_simd(n: u64, a: u8x16, b: u8x16) -> u8x16 {
    if n == 0u64 {
        return a +% b
    }
    pong_simd(n - 1u64, b, a +% u8x16.splat(1u8))
}

fn pong_simd(n: u64, a: u8x16, b: u8x16) -> u8x16 {
    if n == 0u64 {
        return a +% b
    }
    ping_simd(n - 1u64, b, a +% u8x16.splat(2u8))
}

fn main() -> i32 {
    let arr: [u64; 4] = [11u64, 22u64, 33u64, 44u64]
    run_all_slice(Slice.as_view(arr))
    run_all_array(arr)
    io.println(caller_reg_preservation(77u64))
    io.println(test_three_level_inout())
    io.println(i64.trunc(ping_f64(400u64, 1.0, 2.0) * 4.0))
    let sv = ping_simd(400u64, u8x16.splat(3u8), u8x16.splat(5u8))
    var out_buf: [u8; 16] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    var out_sl = Slice.as_mut(inout out_buf)
    u8x16.store(inout out_sl, 0usize, sv)
    io.println(u64.from(out_buf[0usize]))
    io.println(u64.from(out_buf[15usize]))
    0
}
)";

    const auto regSrc = guard.path() / "regressions.stria";
    const auto regNat = guard.path() / "regressions_nat";
    const auto regC = guard.path() / "regressions_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(regSrc, kRegSrc));

    const ProcResult regNatBuild =
        runCommand({selfHost->native.string(), "build-native", regSrc.string(), "-o", regNat.string()});
    ASSERT_EQ(regNatBuild.exitCode, 0) << regNatBuild.stderrText;
    const ProcResult regCBuild = runCommand({STRIA_BIN_PATH, "build", regSrc.string(), "-o", regC.string()});
    ASSERT_EQ(regCBuild.exitCode, 0) << regCBuild.stderrText;

    const ProcResult regNatRun = runCommand({regNat.string()});
    const ProcResult regCRun = runCommand({regC.string()});
    ASSERT_EQ(regNatRun.exitCode, 0) << regNatRun.stderrText;
    ASSERT_EQ(regCRun.exitCode, 0) << regCRun.stderrText;
    EXPECT_EQ(regNatRun.stdoutText, regCRun.stdoutText);
    EXPECT_NE(regNatRun.stdoutText.find("11\n22\n33\n44\n11\n22\n33\n44\n"), std::string::npos);

    // Verify deep 200,000-depth f64 and u8x16 mutual tail recursion runs in constant stack space.
    constexpr std::string_view kDeepXmmSrc = R"(module deep_xmm_tco

fn ping_f64(n: u64, a: f64, b: f64) -> f64 {
    if n == 0u64 {
        return a + b
    }
    pong_f64(n - 1u64, b, a + 0.5)
}

fn pong_f64(n: u64, a: f64, b: f64) -> f64 {
    if n == 0u64 {
        return a + b
    }
    ping_f64(n - 1u64, b, a + 0.25)
}

fn ping_simd(n: u64, a: u8x16, b: u8x16) -> u8x16 {
    if n == 0u64 {
        return a +% b
    }
    pong_simd(n - 1u64, b, a +% u8x16.splat(1u8))
}

fn pong_simd(n: u64, a: u8x16, b: u8x16) -> u8x16 {
    if n == 0u64 {
        return a +% b
    }
    ping_simd(n - 1u64, b, a +% u8x16.splat(2u8))
}

fn main() -> i32 {
    io.println(i64.trunc(ping_f64(200000u64, 1.0, 2.0) * 4.0))
    let sv = ping_simd(200000u64, u8x16.splat(3u8), u8x16.splat(5u8))
    var out_buf: [u8; 16] = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    ]
    var out_sl = Slice.as_mut(inout out_buf)
    u8x16.store(inout out_sl, 0usize, sv)
    io.println(u64.from(out_buf[0usize]))
    io.println(u64.from(out_buf[15usize]))
    0
}
)";

    const auto xmmSrc = guard.path() / "deep_xmm_tco.stria";
    const auto xmmBin = guard.path() / "deep_xmm_tco_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(xmmSrc, kDeepXmmSrc));
    const ProcResult xmmBuild =
        runCommand({selfHost->native.string(), "build-native", xmmSrc.string(), "-o", xmmBin.string()});
    ASSERT_EQ(xmmBuild.exitCode, 0) << xmmBuild.stderrText;
    const ProcResult xmmRun = runCommand({xmmBin.string()});
    ASSERT_EQ(xmmRun.exitCode, 0) << "deep XMM mutual tail-call failed: " << xmmRun.stderrText;
    // Expect 75003.0 * 4 = 300012 for ping_f64 and lane value (8 + 300000) mod 256 = 232 in lanes 0 and 15.
    EXPECT_EQ(xmmRun.stdoutText, "300012\n232\n232\n");
}

#endif

} // namespace NativePerfParityDetail
