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
        EXPECT_TRUE(StriaTest::writeTextFile(tSrc, tc.src)) << tc.name;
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

#endif

} // namespace NativePerfParityDetail
