// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
#include "SelfHostTestHelpers.h"

#if defined(__linux__)
#include <sched.h>
#endif
#include <sys/stat.h>

#include <algorithm>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#endif

namespace NativePerfParityDetail {

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

using StriaSelfHost::readFileBytes;
using StriaTest::ProcResult;
using StriaTest::runCommand;

bool writeFileBytes(const std::filesystem::path& path, std::string_view data)
{
    std::ofstream out(path, std::ios::binary);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    return out.good();
}

#if defined(__linux__)
int findFirstAllowedCpu()
{
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) != 0) {
        return -1;
    }
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (CPU_ISSET(cpu, &set)) {
            return cpu;
        }
    }
    return -1;
}
#endif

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

#if defined(__linux__)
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

TEST(NativePerfParityTest, DeadConcurrencyAndAllocRuntimeStubsAreStrippedWhenUnreachable)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_dce_rt_gates");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    constexpr std::string_view kBaselineSrc = R"(module dce_rt_base
import std/os/linux as linux

fn main() -> i32 {
    let pid = linux.getpid()
    if pid > 0 { 0 } else { 1 }
}
)";

    constexpr std::string_view kDeadHeavySrc = R"(module dce_rt_dead
import std/mem as mem
import std/os/linux as linux

table DeadRow {
    v: i32,
}

struct DeadSync {
    lk: WeakLock[i32],
    arc: ArcBox[i32],
    wk: WeakBox[i32],
}

fn dead_concurrency_and_alloc() -> i32 needs Alloc, Threads, Tasks {
    let lk = WeakLock.new(1)
    weak_section(lk) {} upgrade |inout g| { g = 2 }
    let a = ArcBox.new(3)
    let w = ArcBox.downgrade(in a)
    let h = Thread.spawn(own || -> i32 { 4 })
    let j = JoinHandle.join(move h)
    var v = Vec.[i32].new()
    let _ = Vec.try_push(inout v, j)
    var tab = Table.[DeadRow].new(4usize)
    let _ = Table.push(inout tab, DeadRow.{ v: 5 })
    Table.par_each(inout tab.col.v, par |idx, inout x| { x = x + 1 })
    scope |s| {
        let t = Scope.spawn(inout s, par || -> i32 { 6 })
        let _ = Task.join(move t)
    }
    var arr: [i32; 4] = [1, 2, 3, 4]
    independent for inout x in arr {
        x = x + 1
    }
    var ta = mem.TestingAllocator.new()
    with Alloc = ta {
        var tmp = Vec.[i32].new()
        Vec.push(inout tmp, 7)
    }
    if WeakBox.strong_count(in w) > 0usize { arr[0usize] } else { 0 }
}

fn main() -> i32 {
    let pid = linux.getpid()
    if pid > 0 { 0 } else { 1 }
}
)";

    const auto baseSrc = guard.path() / "base.stria";
    const auto baseBin = guard.path() / "base_bin";
    const auto deadSrc = guard.path() / "dead.stria";
    const auto deadBin = guard.path() / "dead_bin";
    ASSERT_TRUE(StriaTest::writeTextFile(baseSrc, kBaselineSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(deadSrc, kDeadHeavySrc));

    const auto baseBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", baseSrc.string(), "-o", baseBin.string()},
        {{"PATH", ""}, {"STRIA_STD_DIR", stdDir.string()}});
    ASSERT_EQ(baseBuild.exitCode, 0) << baseBuild.stderrText;
    const auto deadBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", deadSrc.string(), "-o", deadBin.string()},
        {{"PATH", ""}, {"STRIA_STD_DIR", stdDir.string()}});
    ASSERT_EQ(deadBuild.exitCode, 0) << deadBuild.stderrText;

    const ProcResult deadRun = runCommand({deadBin.string()});
    ASSERT_EQ(deadRun.exitCode, 0) << deadRun.stderrText;
    EXPECT_TRUE(deadRun.stderrText.empty()) << deadRun.stderrText;

    std::string baseBytes;
    std::string deadBytes;
    ASSERT_TRUE(readFileBytes(baseBin, baseBytes));
    ASSERT_TRUE(readFileBytes(deadBin, deadBytes));
    ASSERT_GE(baseBytes.size(), 64U);
    ASSERT_GE(deadBytes.size(), 64U);

    const auto readU16Le = [](const std::string& bytes, size_t off) -> uint16_t {
        return static_cast<uint16_t>(static_cast<uint8_t>(bytes[off])
                                     | (static_cast<uint16_t>(static_cast<uint8_t>(bytes[off + 1])) << 8U));
    };
    const auto readU32Le = [](const std::string& bytes, size_t off) -> uint32_t {
        return static_cast<uint32_t>(static_cast<uint8_t>(bytes[off]))
            | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 1])) << 8U)
            | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 2])) << 16U)
            | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 3])) << 24U);
    };
    const auto readU64Le = [&](const std::string& bytes, size_t off) -> uint64_t {
        return static_cast<uint64_t>(readU32Le(bytes, off)) | (static_cast<uint64_t>(readU32Le(bytes, off + 4)) << 32U);
    };
    const auto elfBssBytes = [&](const std::string& bytes) -> uint64_t {
        if (bytes.size() < 64U)
            return 0U;
        const uint64_t phoff = readU64Le(bytes, 32U);
        const uint16_t phentsize = readU16Le(bytes, 54U);
        const uint16_t phnum = readU16Le(bytes, 56U);
        if (phentsize < 56U || phoff > bytes.size())
            return 0U;
        uint64_t totalBss = 0U;
        for (uint16_t i = 0; i < phnum; ++i) {
            const uint64_t stride = static_cast<uint64_t>(i) * phentsize;
            if (stride > bytes.size() || phoff > bytes.size() - stride)
                break;
            const size_t off = static_cast<size_t>(phoff + stride);
            if (bytes.size() - off < 56U)
                break;
            if (readU32Le(bytes, off) == 1U) {
                const uint64_t filesz = readU64Le(bytes, off + 32U);
                const uint64_t memsz = readU64Le(bytes, off + 40U);
                if (memsz > filesz)
                    totalBss += memsz - filesz;
            }
        }
        return totalBss;
    };

    // Unreachable concurrency, allocator hook, and try_push stubs must stay absent from both .text and .bss.
    EXPECT_EQ(deadBytes.find("stria trap: concurrency runtime error"), std::string::npos);
    EXPECT_EQ(deadBytes.size(), baseBytes.size());
    EXPECT_EQ(elfBssBytes(deadBytes), elfBssBytes(baseBytes));
}

TEST(NativePerfParityTest, ReachableDropOnlyConcurrencyTypesAndWithAllocRetainRuntimeStubs)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_dce_rt_live");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    // Drop-only program holds composite concurrency types without calling their constructors or Thread.spawn.
    constexpr std::string_view kDropOnlySrc = R"(module dce_rt_drop_only
struct DropBag {
    wk: Option[WeakBox[i32]],
    arc: Option[ArcBox[i32]],
    lk: Option[WeakLock[i32]],
    hs: Vec[JoinHandle[i32]],
}

fn drop_bag(bag: DropBag) -> i32 {
    if Vec.len(in bag.hs) == 0usize { 17 } else { 1 }
}

fn main() -> i32 needs Alloc {
    let bag = DropBag.{
        wk: .None,
        arc: .None,
        lk: .None,
        hs: Vec.[JoinHandle[i32]].new(),
    }
    let v = drop_bag(move bag)
    let msg = String.fmt("drop_only={}", v)
    io.println(String.as_str(msg))
    if v == 17 { 0 } else { 1 }
}
)";

    // Live helper program exercises WeakLock, ArcBox/WeakBox, Thread.spawn, with Alloc, and Vec.try_push.
    constexpr std::string_view kLiveHelpersSrc = R"(module dce_rt_live_helpers
import std/mem as mem

fn run_concurrency() -> i32 needs Alloc, Threads {
    let lk = WeakLock.new(10)
    weak_section(lk) {} upgrade |inout g| { g = g + 5 }
    let a = ArcBox.new(20)
    let w = ArcBox.downgrade(in a)
    let h = Thread.spawn(own || -> i32 { 7 })
    let j = JoinHandle.join(move h)
    var out: i32 = j
    weak_section(lk) {} upgrade |inout g| { out = out + g }
    match WeakBox.upgrade(in w) {
        .Some(a2) => {
            ArcBox.with_ref(in a2, |x| { out = out + x })
        }
        .None => {}
    }
    out
}

fn run_alloc_and_try_push() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.new()
    var sum: i32 = 0
    with Alloc = ta {
        var v = Vec.[i32].new()
        let ok = Vec.try_push(inout v, 11)
        if ok and (Vec.len(in v) == 1usize) {
            sum = v[0usize]
        }
    }
    if mem.TestingAllocator.live_count(in ta) == 0usize { sum } else { -1 }
}

fn main() -> i32 needs Alloc, Threads {
    let c = run_concurrency()
    let a = run_alloc_and_try_push()
    let msg = String.fmt("live={} {}", c, a)
    io.println(String.as_str(msg))
    if (c == 42) and (a == 11) { 0 } else { 1 }
}
)";

    const auto dropSrc = guard.path() / "drop_only.stria";
    const auto dropC = guard.path() / "drop_only_c";
    const auto dropN = guard.path() / "drop_only_n";
    const auto liveSrc = guard.path() / "live_helpers.stria";
    const auto liveC = guard.path() / "live_helpers_c";
    const auto liveN = guard.path() / "live_helpers_n";
    ASSERT_TRUE(StriaTest::writeTextFile(dropSrc, kDropOnlySrc));
    ASSERT_TRUE(StriaTest::writeTextFile(liveSrc, kLiveHelpersSrc));

    const ProcResult dropCBuild =
        runCommand({selfHost->native.string(), "build", "--backend=c", dropSrc.string(), "-o", dropC.string()});
    ASSERT_EQ(dropCBuild.exitCode, 0) << dropCBuild.stderrText;
    const auto dropNBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", dropSrc.string(), "-o", dropN.string()},
        {{"PATH", ""}, {"STRIA_STD_DIR", stdDir.string()}});
    ASSERT_EQ(dropNBuild.exitCode, 0) << dropNBuild.stderrText;
    const ProcResult dropCRun = runCommand({dropC.string()});
    const ProcResult dropNRun = runCommand({dropN.string()});
    ASSERT_EQ(dropCRun.exitCode, 0) << dropCRun.stderrText;
    ASSERT_EQ(dropNRun.exitCode, 0) << dropNRun.stderrText;
    EXPECT_TRUE(dropCRun.stderrText.empty()) << dropCRun.stderrText;
    EXPECT_TRUE(dropNRun.stderrText.empty()) << dropNRun.stderrText;
    EXPECT_EQ(dropNRun.stdoutText, dropCRun.stdoutText);

    const ProcResult liveCBuild =
        runCommand({selfHost->native.string(), "build", "--backend=c", liveSrc.string(), "-o", liveC.string()});
    ASSERT_EQ(liveCBuild.exitCode, 0) << liveCBuild.stderrText;
    const auto liveNBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", liveSrc.string(), "-o", liveN.string()},
        {{"PATH", ""}, {"STRIA_STD_DIR", stdDir.string()}});
    ASSERT_EQ(liveNBuild.exitCode, 0) << liveNBuild.stderrText;
    const ProcResult liveCRun = runCommand({liveC.string()});
    const ProcResult liveNRun = runCommand({liveN.string()});
    ASSERT_EQ(liveCRun.exitCode, 0) << liveCRun.stderrText;
    ASSERT_EQ(liveNRun.exitCode, 0) << liveNRun.stderrText;
    EXPECT_TRUE(liveCRun.stderrText.empty()) << liveCRun.stderrText;
    EXPECT_TRUE(liveNRun.stderrText.empty()) << liveNRun.stderrText;
    EXPECT_EQ(liveNRun.stdoutText, liveCRun.stdoutText);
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
    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", binPath.string()});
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

#endif // defined(__linux__)

TEST(NativePerfParityTest, HotKernelDisassemblyHasNoStackTempSpillStorm)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    if (!StriaTest::hasGnuObjdump()) {
        GTEST_SKIP() << "objdump not available in PATH";
    }

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_disasm");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kKernelSrc = R"(module hot_kernel

const PIX: [u8; 3] = [0xe2u8, 0x96u8, 0x80u8]

fn encode_pixels(out: view mut [u8], hi_row: view [u8], lo_row: view [u8], width: usize) -> usize {
    if width == 0x5151_5151usize { return 0usize }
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
    if width == 0x5252_5252usize { return 1usize }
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

    const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64", "-M",
                                          "intel", "--adjust-vma=0x400000", binPath.string()});
    ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;

    // Verify hot pixel loop keeps slice pointers, length, index, and pos in GP registers without a stack-temp spill
    // storm. Locate encode_pixels via its explicit entry and exit sentinel immediates.
    const size_t startMark = disRes.stdoutText.find("0x51515151");
    ASSERT_NE(startMark, std::string::npos) << "missing encode_pixels entry sentinel";
    const size_t endMark = disRes.stdoutText.find("0x52525252", startMark + 10U);
    ASSERT_NE(endMark, std::string::npos) << "missing encode_pixels exit sentinel";
    const std::string_view hotWindow(disRes.stdoutText.data() + startMark, endMark - startMark);
    const bool hasFusedPixelStores =
        (hotWindow.find("0x96e2") != std::string_view::npos) && (hotWindow.find("0x80") != std::string_view::npos);
    const bool hasExplicitBytePixelStores = (hotWindow.find("BYTE PTR [") != std::string_view::npos)
        && ((hotWindow.find("0xe2") != std::string_view::npos && hotWindow.find("0x96") != std::string_view::npos
             && hotWindow.find("0x80") != std::string_view::npos)
            || (hotWindow.find("movzx") != std::string_view::npos));
    EXPECT_TRUE(hasFusedPixelStores || hasExplicitBytePixelStores) << "hot loop window:\n" << hotWindow;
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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", fastNat.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        const size_t markPos = disRes.stdoutText.find("0x29b1d");
        ASSERT_NE(markPos, std::string::npos) << "expected sentinel 0x29b1d in checked_sum loop";
        const size_t winStart = (markPos > 220U) ? (markPos - 220U) : 0U;
        const size_t winLen = std::min<size_t>(420U, disRes.stdoutText.size() - winStart);
        const std::string_view hotWindow(disRes.stdoutText.data() + winStart, winLen);
        // Check that no inline trap-message setup or call sits inside the hot loop body.
        EXPECT_EQ(hotWindow.find("lea    rdi,[rip+"), std::string_view::npos) << "hot loop:\n" << hotWindow;
        EXPECT_EQ(hotWindow.find("\tcall"), std::string_view::npos) << "hot loop:\n" << hotWindow;
        // Check that traps jump out-of-line to shared runtime stubs without per-function stub copies after ret.
        EXPECT_NE(hotWindow.find("\tjb "), std::string_view::npos)
            << "expected out-of-line cold-trap jump in hot loop:\n"
            << hotWindow;
        const size_t retPos = disRes.stdoutText.find("\tret", markPos);
        ASSERT_NE(retPos, std::string::npos) << "expected ret after checked_sum loop";
        const size_t postLen = std::min<size_t>(120U, disRes.stdoutText.size() - retPos);
        const std::string_view postWindow(disRes.stdoutText.data() + retPos, postLen);
        EXPECT_EQ(postWindow.find("lea    rdi,[rip+"), std::string_view::npos)
            << "expected no duplicate per-function cold-trap stub right after checked_sum ret:\n"
            << postWindow;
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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", deepBin.string()});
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

TEST(NativePerfParityTest, IvStrengthReductionAndCountedLoopUnrolling)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_iv_unroll");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kIvUnrollSrc = R"(module iv_unroll_parity

@flat
struct Vec3 {
    x: u64,
    y: u64,
    z: u64,
}

// Non-SIB 24-byte stride loop exercising IV pointer strength reduction and 4x unrolling.
fn sum_vec3_stride24(xs: view [Vec3]) -> u64 {
    var acc: u64 = 0x41b7c9u64
    let n = Slice.len(xs)
    for i in 0usize..n {
        acc = acc +% xs[i].x +% (xs[i].y *% 3u64) +% xs[i].z
    }
    acc ^ 0x41b7c9u64
}

// Counted while-style loop (`loop { if i >= end { break } ... i = i + 1 }`) with 4x unrolling.
fn while_counted_mix(xs: view [u64], limit: usize) -> u64 {
    var acc: u64 = 17u64
    var i: usize = 0usize
    loop {
        if i >= limit { break }
        acc = (acc +% xs[i]) ^ u64.from(i)
        i = i + 1usize
    }
    acc
}

// Slice element iteration (`for v in xs`) with running pointer stepping.
fn iter_vec3_slice(xs: view [Vec3]) -> u64 {
    var total: u64 = 0u64
    for v in xs {
        total = total +% v.x +% v.y +% v.z
    }
    total
}

@flat
struct Big6 {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    e: u64,
    f: u64,
}

// Counted while-style loop assigning a 48-byte struct (> 32B memcpy helper) must stay sound.
fn while_big_struct_copy(dst: view mut [Big6], src: view [Big6], n: usize) -> u64 {
    var i: usize = 0usize
    loop {
        if i >= n { break }
        dst[i] = src[i]
        i = i + 1usize
    }
    var sum: u64 = 0u64
    for k in 0usize..n {
        sum = sum +% dst[k].a +% dst[k].f
    }
    sum
}

// Loop declaring a local sub-slice inside the body must not hoist that local as a pre-loop IV pointer.
fn loop_inner_slice_decl(xs: view [Vec3], n: usize) -> u64 {
    var acc: u64 = 0u64
    for i in 0usize..n {
        let sub = Slice.sub(xs, i, n)
        acc = acc +% sub[0usize].x +% sub[0usize].z
    }
    acc
}

// Signed negative-to-positive and empty/reversed ranges verify trip-count overflow safety.
fn signed_range_sum(lo: i64, hi: i64) -> i64 {
    var sum: i64 = 0i64
    for i in lo..hi {
        sum = sum +% (i *% 3i64) +% 1i64
    }
    sum
}

fn signed_i8_range_sum(lo: i8, hi: i8) -> i64 {
    var sum: i64 = 0i64
    for i in lo..hi {
        sum = sum +% i64.from(i)
    }
    sum
}

fn main() -> i32 needs Alloc {
    var v3 = Vec.[Vec3].with_capacity(1000usize)
    var u64s = Vec.[u64].with_capacity(1000usize)
    for k in 0usize..1000usize {
        let ku = u64.from(k)
        Vec.push(inout v3, Vec3.{ x: ku +% 1u64, y: (ku *% 5u64) +% 2u64, z: ku ^ 0x5Au64 })
        Vec.push(inout u64s, (ku *% 11u64) +% 7u64)
    }
    let v3_all = Vec.as_slice(v3)
    let u64_all = Vec.as_slice(u64s)

    let lengths: [usize; 15] = [
        0usize, 1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 8usize,
        15usize, 16usize, 17usize, 63usize, 64usize, 65usize, 1000usize,
    ]
    for li in 0usize..15usize {
        let n = lengths[li]
        let sv3 = Slice.sub(v3_all, 0usize, n)
        let su64 = Slice.sub(u64_all, 0usize, n)
        io.println(sum_vec3_stride24(sv3))
        io.println(while_counted_mix(su64, n))
        io.println(iter_vec3_slice(sv3))
    }

    io.println(signed_range_sum(-17i64, 19i64))
    io.println(signed_range_sum(-5i64, -5i64))
    io.println(signed_range_sum(10i64, 5i64))
    io.println(signed_range_sum(-100i64, -99i64))
    io.println(signed_i8_range_sum(-128i8, 127i8))
    io.println(signed_i8_range_sum(-3i8, 5i8))

    var big_src = Vec.[Big6].with_capacity(12usize)
    var big_dst = Vec.[Big6].with_capacity(12usize)
    for k in 0usize..12usize {
        let ku = u64.from(k)
        Vec.push(inout big_src, Big6.{ a: ku +% 1u64, b: ku +% 2u64, c: ku +% 3u64, d: ku +% 4u64, e: ku +% 5u64, f: ku +% 6u64 })
        Vec.push(inout big_dst, Big6.{ a: 0u64, b: 0u64, c: 0u64, d: 0u64, e: 0u64, f: 0u64 })
    }
    io.println(while_big_struct_copy(Vec.as_mut_slice(inout big_dst), Vec.as_slice(big_src), 12usize))
    io.println(loop_inner_slice_decl(Slice.sub(v3_all, 0usize, 16usize), 16usize))
    0
}
)";

    const auto srcPath = guard.path() / "iv_unroll.stria";
    const auto natBin = guard.path() / "iv_unroll_nat";
    const auto cBin = guard.path() / "iv_unroll_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kIvUnrollSrc));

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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        // Locate sum_vec3_stride24 from its entry 0x41b7c9 sentinel through its epilogue ret.
        const size_t firstMark = disRes.stdoutText.find("0x41b7c9");
        ASSERT_NE(firstMark, std::string::npos) << "expected sentinel 0x41b7c9 in sum_vec3_stride24";
        const size_t fnRet = disRes.stdoutText.find("\tret", firstMark + 8U);
        ASSERT_NE(fnRet, std::string::npos) << "expected epilogue ret in sum_vec3_stride24";
        const std::string_view fnWindow(disRes.stdoutText.data() + firstMark, fnRet - firstMark);
        // Verify stride-24 struct slice loop strength-reduces addressing with zero per-iteration imul, calls, or
        // spills.
        auto hasAddStep = [](std::string_view win, std::string_view imm) -> bool {
            size_t pos = 0U;
            while (pos < win.size()) {
                const size_t nl = win.find('\n', pos);
                const size_t end = (nl == std::string_view::npos) ? win.size() : nl;
                const std::string_view line = win.substr(pos, end - pos);
                const bool isAdd =
                    (line.find("\tadd ") != std::string_view::npos) || (line.find(" add ") != std::string_view::npos);
                if (isAdd && (line.find(imm) != std::string_view::npos)) {
                    return true;
                }
                if (nl == std::string_view::npos) {
                    break;
                }
                pos = nl + 1U;
            }
            return false;
        };
        const bool hasPtrStep96 = hasAddStep(fnWindow, ",0x60");
        const bool hasPtrStep24 = hasAddStep(fnWindow, ",0x18");
        const bool hasLeaStride24 = (fnWindow.find("*2]") != std::string_view::npos)
            && (fnWindow.find("*8]") != std::string_view::npos) && (fnWindow.find("+0x10]") != std::string_view::npos);
        EXPECT_EQ(fnWindow.find("imul"), std::string_view::npos)
            << "expected zero imul in strength-reduced stride-24 loop:\n"
            << fnWindow;
        EXPECT_EQ(fnWindow.find("\tcall "), std::string_view::npos) << fnWindow;
        EXPECT_EQ(fnWindow.find("[rbp-"), std::string_view::npos) << fnWindow;
        EXPECT_TRUE((hasPtrStep96 && hasPtrStep24) || hasLeaStride24)
            << "expected stride-24 pointer step or two-LEA stride decomposition in sum_vec3_stride24:\n"
            << fnWindow;
    }
}

TEST(NativePerfParityTest, AutoVectorizationAvx2DispatchAndAliasFallback)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_autovec_avx2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kVecSrc = R"(module autovec_avx2_parity

table Particle {
    a: i32,
    b: i32,
    out: i32,
    fx: f64,
    fy: f64,
    fout: f64,
}

fn u8_stencil_sat(dst: view mut [u8], src: view [u8], decay: view [u8], n: usize) {
    for i in 0usize..n {
        dst[i] = src[i +% 1usize] -| decay[i]
    }
}

fn u8_add_wrap_scalar(dst: view mut [u8], src: view [u8], k: u8, n: usize) {
    for i in 0usize..n {
        dst[i] = src[i] +% k
    }
}

fn i32_affine_map(dst: view mut [i32], a: view [i32], b: view [i32], k: i32, n: usize) {
    for i in 0usize..n {
        dst[i] = (a[i] *% k) +% b[i]
    }
}

fn i32_add_map(dst: view mut [i32], a: view [i32], b: view [i32], n: usize) {
    for i in 0usize..n {
        dst[i] = a[i] +% b[i]
    }
}

fn i32_reduce_sum(a: view [i32], n: usize) -> i32 {
    var s: i32 = 13
    for i in 0usize..n {
        s = s +% a[i]
    }
    s
}

fn u64_reduce_xor(a: view [u64], n: usize) -> u64 {
    var acc: u64 = 0x12345678u64
    for i in 0usize..n {
        acc = acc ^ a[i]
    }
    acc
}

fn u8_reduce_sum_u64(a: view [u8], n: usize) -> u64 {
    var acc: u64 = 5u64
    for i in 0usize..n {
        acc = acc +% u64.from(a[i])
    }
    acc
}

fn f32_affine_map(dst: view mut [f32], a: view [f32], b: view [f32], k: f32, n: usize) {
    for i in 0usize..n {
        dst[i] = (a[i] * k) + b[i]
    }
}

fn f64_sub_map(dst: view mut [f64], a: view [f64], b: view [f64], n: usize) {
    for i in 0usize..n {
        dst[i] = a[i] - b[i]
    }
}

// Verify loop-carried recurrence `buf[i + 1] = buf[i] +% 1` fails alias check and falls back to scalar.
fn aliased_self_recurrence(buf: view mut [i32], n: usize) {
    for i in 0usize..n {
        buf[i +% 1usize] = buf[i] +% 1
    }
}

// Verify pointer-backed `for inout` accumulator stays scalar and updates every output element.
fn reduce_into_inout_elem(out: view mut [i32], mat: view [i32], n: usize) {
    for inout acc in out {
        for i in 0usize..n {
            acc = acc +% mat[i]
        }
    }
}

fn side_effect_tick(inout hits: u64, i: usize) -> u64 {
    hits = hits +% u64.from(i) +% 1u64
    hits
}

// Verify two-statement loops with an unused side-effecting let or local sub-slice never drop the let.
fn two_stmt_side_effect_and_subslice(
    dst: view mut [i32],
    a: view [i32],
    b: view [i32],
    inout hits: u64,
    n: usize,
) {
    for i in 0usize..n {
        let unused_side = side_effect_tick(inout hits, i)
        dst[i] = a[i] +% b[i]
    }
    for i in 0usize..n {
        let sub = Slice.sub(a, i, n)
        dst[i] = dst[i] +% sub[0usize]
    }
}

fn main() -> i32 needs Alloc {
    var u8_src = Vec.[u8].with_capacity(140usize)
    var u8_dec = Vec.[u8].with_capacity(140usize)
    var u8_dst = Vec.[u8].with_capacity(140usize)
    var i32_a = Vec.[i32].with_capacity(140usize)
    var i32_b = Vec.[i32].with_capacity(140usize)
    var i32_dst = Vec.[i32].with_capacity(140usize)
    var u64_a = Vec.[u64].with_capacity(140usize)
    var f32_a = Vec.[f32].with_capacity(140usize)
    var f32_b = Vec.[f32].with_capacity(140usize)
    var f32_dst = Vec.[f32].with_capacity(140usize)
    var f64_a = Vec.[f64].with_capacity(140usize)
    var f64_b = Vec.[f64].with_capacity(140usize)
    var f64_dst = Vec.[f64].with_capacity(140usize)

    for i in 0usize..140usize {
        let iu = u64.from(i)
        Vec.push(inout u8_src, u8.trunc((iu *% 13u64 +% 7u64) & 255u64))
        Vec.push(inout u8_dec, u8.trunc((iu *% 5u64) & 31u64))
        Vec.push(inout u8_dst, 0u8)
        Vec.push(inout i32_a, i32.trunc(iu) *% 7 -% 50)
        Vec.push(inout i32_b, i32.trunc(iu) *% 3 +% 11)
        Vec.push(inout i32_dst, 0)
        Vec.push(inout u64_a, (iu *% 0x9E3779B97F4A7C15u64) ^ (iu << 3u64))
        Vec.push(inout f32_a, f32.trunc(f64.from(iu) * 0.25 - 5.5))
        Vec.push(inout f32_b, f32.trunc(f64.from(iu) * 0.125 + 1.75))
        Vec.push(inout f32_dst, 0.0f32)
        Vec.push(inout f64_a, f64.from(iu) * 0.375 - 10.25)
        Vec.push(inout f64_b, f64.from(iu) * 0.125 + 2.5)
        Vec.push(inout f64_dst, 0.0)
    }

    // Sweep every tail length 0..35 plus larger sizes 63, 64, 65, 131.
    var test_lens = Vec.[usize].with_capacity(40usize)
    for n in 0usize..36usize {
        Vec.push(inout test_lens, n)
    }
    Vec.push(inout test_lens, 63usize)
    Vec.push(inout test_lens, 64usize)
    Vec.push(inout test_lens, 65usize)
    Vec.push(inout test_lens, 131usize)

    var checksum: u64 = 0u64
    for ti in 0usize..Vec.len(test_lens) {
        let n = test_lens[ti]
        u8_stencil_sat(Vec.as_mut_slice(inout u8_dst), Vec.as_slice(u8_src), Vec.as_slice(u8_dec), n)
        for j in 0usize..n {
            checksum = (checksum *% 31u64) +% u64.from(u8_dst[j])
        }
        u8_add_wrap_scalar(Vec.as_mut_slice(inout u8_dst), Vec.as_slice(u8_src), 19u8, n)
        for j in 0usize..n {
            checksum = (checksum *% 31u64) ^ u64.from(u8_dst[j])
        }

        i32_affine_map(Vec.as_mut_slice(inout i32_dst), Vec.as_slice(i32_a), Vec.as_slice(i32_b), -3, n)
        for j in 0usize..n {
            checksum = checksum +% u64.from(bitcast.[u32](i32_dst[j]))
        }
        i32_add_map(Vec.as_mut_slice(inout i32_dst), Vec.as_slice(i32_a), Vec.as_slice(i32_b), n)
        for j in 0usize..n {
            checksum = checksum ^ u64.from(bitcast.[u32](i32_dst[j]))
        }
        checksum = checksum +% u64.from(bitcast.[u32](i32_reduce_sum(Vec.as_slice(i32_a), n)))
        checksum = checksum ^ u64_reduce_xor(Vec.as_slice(u64_a), n)
        checksum = checksum +% u8_reduce_sum_u64(Vec.as_slice(u8_src), n)

        f32_affine_map(Vec.as_mut_slice(inout f32_dst), Vec.as_slice(f32_a), Vec.as_slice(f32_b), 1.5f32, n)
        for j in 0usize..n {
            checksum = (checksum *% 17u64) ^ u64.from(bitcast.[u32](f32_dst[j]))
        }
        f64_sub_map(Vec.as_mut_slice(inout f64_dst), Vec.as_slice(f64_a), Vec.as_slice(f64_b), n)
        for j in 0usize..n {
            checksum = (checksum *% 13u64) ^ bitcast.[u64](f64_dst[j])
        }
    }
    io.println(checksum)

    // Verify loop-carried recurrence `buf[i + 1] = buf[i] +% 1` preserves sequential semantics.
    var abuf: [i32; 70] = [
        1, 3, 5, 7, 9, 11, 13, 15, 17, 19,
        21, 23, 25, 27, 29, 31, 33, 35, 37, 39,
        41, 43, 45, 47, 49, 51, 53, 55, 57, 59,
        61, 63, 65, 67, 69, 71, 73, 75, 77, 79,
        81, 83, 85, 87, 89, 91, 93, 95, 97, 99,
        101, 103, 105, 107, 109, 111, 113, 115, 117, 119,
        121, 123, 125, 127, 129, 131, 133, 135, 137, 139,
    ]
    aliased_self_recurrence(Slice.as_mut(inout abuf), 64usize)
    io.println(abuf[0usize])
    io.println(abuf[32usize])
    io.println(abuf[64usize])

    // Verify pointer-backed `for inout` accumulator and two-statement let guards match C11.
    var red_out: [i32; 4] = [1, 2, 3, 4]
    reduce_into_inout_elem(Slice.as_mut(inout red_out), Vec.as_slice(i32_a), 64usize)
    io.println(red_out[0usize])
    io.println(red_out[3usize])
    var hits: u64 = 0u64
    two_stmt_side_effect_and_subslice(
        Vec.as_mut_slice(inout i32_dst), Vec.as_slice(i32_a), Vec.as_slice(i32_b), inout hits, 40usize,
    )
    io.println(hits)
    io.println(i32_dst[0usize])
    io.println(i32_dst[39usize])

    // SoA Table.each dense auto-vectorization + sparse (post-remove) fallback.
    var tbl = Particle.new(67usize)
    var remove_id = Id.[Particle].NULL
    for i in 0usize..67usize {
        let id = Table.insert(inout tbl, Particle.{
            a: i32.trunc(i) *% 3 +% 1,
            b: i32.trunc(i) *% 2 -% 5,
            out: 0,
            fx: f64.from(u64.from(i)) * 0.5,
            fy: f64.from(u64.from(i)) * 0.25 + 1.0,
            fout: 0.0,
        })
        if i == 17usize {
            remove_id = id
        }
    }
    Table.each(in tbl.col.a, in tbl.col.b, inout tbl.col.out, |_, a, b, inout o| {
        o = a +% b
    })
    Table.each(in tbl.col.fx, inout tbl.col.fout, |_, fx, inout fo| {
        fo = fx * 2.5
    })
    Table.each(in tbl.col.fx, in tbl.col.fy, inout tbl.col.fout, |_, fx, fy, inout fo| {
        fo = fx + (-fy)
    })
    var tbl_sum: i32 = 0
    Table.each(in tbl.col.out, |_, o| {
        tbl_sum = tbl_sum +% o
    })
    io.println(tbl_sum)

    // Remove one row to make table sparse and verify exact fallback parity.
    let _ = Table.remove(inout tbl, remove_id)
    Table.each(in tbl.col.a, in tbl.col.b, inout tbl.col.out, |_, a, b, inout o| {
        o = a -% b
    })
    var sparse_sum: i32 = 0
    Table.each(in tbl.col.out, |_, o| {
        sparse_sum = sparse_sum +% o
    })
    io.println(sparse_sum)
    var fsum_bits: u64 = 0u64
    Table.each(in tbl.col.fout, |_, fo| {
        fsum_bits = fsum_bits ^ bitcast.[u64](fo)
    })
    io.println(fsum_bits)
    0
}
)";

    const auto srcPath = guard.path() / "autovec_avx2.stria";
    const auto natBin = guard.path() / "autovec_avx2_nat";
    const auto cBin = guard.path() / "autovec_avx2_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kVecSrc));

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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        EXPECT_NE(disRes.stdoutText.find("cpuid"), std::string::npos) << "expected cpuid probe in _start";
        EXPECT_NE(disRes.stdoutText.find("xgetbv"), std::string::npos) << "expected xgetbv probe in _start";
        EXPECT_NE(disRes.stdoutText.find("vmovdqu"), std::string::npos) << "expected AVX2 vmovdqu in vectorized loop";
        EXPECT_NE(disRes.stdoutText.find("vpaddd"), std::string::npos) << "expected AVX2 vpaddd in vectorized loop";
        EXPECT_NE(disRes.stdoutText.find("vpsubusb"), std::string::npos) << "expected AVX2 vpsubusb in u8 stencil";
        EXPECT_NE(disRes.stdoutText.find("vmovups"), std::string::npos) << "expected AVX2 vmovups in f32 map";
        EXPECT_NE(disRes.stdoutText.find("vmulps"), std::string::npos) << "expected AVX2 vmulps in f32 affine map";
        EXPECT_NE(disRes.stdoutText.find("vsubpd"), std::string::npos) << "expected AVX2 vsubpd in f64 map";
        EXPECT_NE(disRes.stdoutText.find("vzeroupper"), std::string::npos) << "expected vzeroupper on AVX2 exit";
    }
}

TEST(NativePerfParityTest, CrossBlockGvnAndDeadStoreElimination)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_gvn_dse");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kGvnDseSrc = R"(module gvn_dse_parity

@flat
struct Pair {
    a: u64,
    b: u64,
}

@flat
struct BigVal {
    x0: u64,
    x1: u64,
    x2: u64,
    x3: u64,
    x4: u64,
    x5: u64,
}

fn bump_counter(inout cnt: u64, delta: u64) -> u64 {
    cnt = cnt +% delta
    cnt *% 3u64
}

// Cross-block GVN across diamond branches (including commutative reuse and mutation isolation).
fn gvn_diamond(a: u64, b: u64, flag: bool) -> u64 {
    var x = a
    let base = x *% b
    var res: u64 = 0u64
    if flag {
        // Reuses commutative b *% x from dominating parent block, then mutates x.
        res = (b *% x) +% 11u64
        x = x +% 5u64
        res = res +% (x *% b)
    } else {
        // Must still see dominating parent x *% b cleanly (unaffected by then-branch mutation).
        res = (b *% x) +% 29u64
    }
    // Post-merge must recompute x *% b because then-branch mutated x.
    res +% base +% (x *% b)
}

// Reuse preheader invariant arithmetic and slice length across the loop body.
fn gvn_loop_preheader(xs: view [u64], a: u64, b: u64) -> u64 {
    let inv = a *% b
    let n = Slice.len(xs)
    var acc: u64 = 0x53c9e7u64
    for i in 0usize..n {
        acc = acc +% xs[i] +% (b *% a) +% u64.from(Slice.len(xs))
    }
    (acc ^ 0x53c9e7u64) +% inv
}

// Eliminate dead stores on scalar locals, SROA struct fields, and diamond overwrites.
fn dse_positive_cases(a: u64, b: u64, cond: bool) -> u64 {
    var x: u64 = 0x112233u64
    x = 0x445566u64
    x = a +% b

    var p = Pair.{ a: 1u64, b: b }
    p.a = 0x778899u64
    p.a = a *% 5u64

    var y: u64 = 0x55aa55u64
    if cond {
        y = a ^ 7u64
    } else {
        y = b ^ 13u64
    }
    x +% p.a +% p.b +% y
}

// Keep evaluating a side-effecting RHS even when the store to x is dead.
fn dse_side_effect_rhs(inout cnt: u64, k: u64) -> u64 {
    var x: u64 = 1u64
    x = bump_counter(inout cnt, k)
    x = 42u64
    x +% cnt
}

// Keep inout parameter stores that execute before an early return.
fn dse_inout_early_return(inout out: u64, flag: bool) -> u64 {
    out = 101u64
    if flag {
        return out
    }
    out = 202u64
    out
}

// Keep local stores that remain visible on an early return or trap path.
fn dse_early_return_visible(a: u64, d: u64, flag: bool) -> u64 {
    var x: u64 = a +% 10u64
    if flag {
        return x
    }
    let q = 1000u64 / d
    x = q +% 1u64
    x
}

// Invalidate memory-dependent GVN loads after slice and struct stores.
fn gvn_mem_store_invalidation(xs: view mut [u64], inout p: Pair) -> u64 {
    let v1 = xs[0usize]
    xs[0usize] = v1 +% 77u64
    let v2 = xs[0usize]

    let f1 = p.a
    p.a = f1 +% 33u64
    let f2 = p.a
    v1 +% v2 +% f1 +% f2
}

// Keep slice element stores intact during local dead-store elimination.
fn dse_slice_store_preserved(dst: view mut [u64]) -> u64 {
    dst[0usize] = 55u64
    let mid = dst[0usize]
    dst[0usize] = 88u64
    mid +% dst[0usize]
}

// Prevent rotated loop headers from caching loop-mutated fields across iterations.
fn gvn_rotated_loop_field_mutation(inout p: Pair) -> u64 {
    var steps: u64 = 0u64
    loop {
        if p.a == 0u64 {
            break
        }
        if p.a == 2u64 {
            p.b = p.b +% 100u64
        }
        p.a = p.a - 1u64
        steps = steps +% 1u64
    }
    steps +% p.b
}

// Invalidate cached slice loads after a SIMD vector store to the same buffer.
fn gvn_simd_store_invalidation(seed: u8) -> u64 {
    var buf: [u8; 16] = [
        seed, 1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8,
        8u8, 9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8,
    ]
    let before = buf[0usize]
    var sl = Slice.as_mut(inout buf)
    u8x16.store(inout sl, 0usize, u8x16.splat(seed +% 40u8))
    let after = buf[0usize]
    u64.from(before) +% (u64.from(after) *% 256u64)
}

// Invalidate GVN register holders across wildcard loops, match bindings, and tuple destructuring.
fn gvn_wildcard_match_tuple_invalidation(a: u64, b: u64, opt: Option[u64]) -> u64 {
    let k1 = a +% b
    var acc: u64 = k1
    for _ in 0usize..5usize {
        acc = acc +% (a +% b)
    }
    let mval = match opt {
        .Some(v) => v +% (a +% b),
        .None => a +% b,
    }
    let (p, q) = (a *% 2u64, b *% 3u64)
    acc +% mval +% p +% q +% (a +% b)
}

// Invalidate caller-saved GVN register holders across if branches using Str equality or >32B struct copies.
fn gvn_if_aggregate_eq_and_copy(a: u64, b: u64, s1: Str, s2: Str, big: BigVal, flag: bool) -> u64 {
    let c0 = a +% 1u64
    let c1 = a +% 2u64
    let c2 = a +% 3u64
    let c3 = a +% 4u64
    let c4 = a +% 5u64
    let prod = a *% b
    var extra: u64 = 0u64
    if flag {
        if s1 == s2 {
            extra = extra +% 10u64
        }
    }
    let after_eq = (b *% a) +% extra
    var copy_sum: u64 = 0u64
    if flag {
        let copy = big
        copy_sum = copy.x0 +% copy.x5
    }
    prod +% after_eq +% copy_sum +% (b *% a) +% c0 +% c1 +% c2 +% c3 +% c4
}

fn main() -> i32 {
    io.println(gvn_diamond(13u64, 7u64, true))
    io.println(gvn_diamond(13u64, 7u64, false))

    let arr: [u64; 6] = [10u64, 20u64, 30u64, 40u64, 50u64, 60u64]
    io.println(gvn_loop_preheader(Slice.as_view(arr), 9u64, 11u64))

    io.println(dse_positive_cases(17u64, 23u64, true))
    io.println(dse_positive_cases(17u64, 23u64, false))

    var cnt: u64 = 10u64
    io.println(dse_side_effect_rhs(inout cnt, 5u64))
    io.println(cnt)

    var io_val: u64 = 0u64
    io.println(dse_inout_early_return(inout io_val, true))
    io.println(io_val)
    io.println(dse_inout_early_return(inout io_val, false))
    io.println(io_val)

    io.println(dse_early_return_visible(5u64, 4u64, true))
    io.println(dse_early_return_visible(5u64, 4u64, false))

    var m_arr: [u64; 2] = [12u64, 34u64]
    var mp = Pair.{ a: 5u64, b: 9u64 }
    io.println(gvn_mem_store_invalidation(Slice.as_mut(inout m_arr), inout mp))

    var a_arr: [u64; 2] = [1u64, 2u64]
    io.println(dse_slice_store_preserved(Slice.as_mut(inout a_arr)))

    var rp = Pair.{ a: 6u64, b: 3u64 }
    io.println(gvn_rotated_loop_field_mutation(inout rp))

    io.println(gvn_simd_store_invalidation(7u8))
    io.println(gvn_wildcard_match_tuple_invalidation(11u64, 19u64, Option.[u64].Some(42u64)))
    io.println(gvn_wildcard_match_tuple_invalidation(11u64, 19u64, Option.[u64].None))

    let bv = BigVal.{ x0: 100u64, x1: 200u64, x2: 300u64, x3: 400u64, x4: 500u64, x5: 600u64 }
    io.println(gvn_if_aggregate_eq_and_copy(7u64, 13u64, "alpha", "alpha", bv, true))
    io.println(gvn_if_aggregate_eq_and_copy(7u64, 13u64, "alpha", "beta", bv, true))
    io.println(gvn_if_aggregate_eq_and_copy(7u64, 13u64, "alpha", "alpha", bv, false))
    0
}
)";

    const auto srcPath = guard.path() / "gvn_dse.stria";
    const auto natBin = guard.path() / "gvn_dse_nat";
    const auto cBin = guard.path() / "gvn_dse_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kGvnDseSrc));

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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        // Verify GVN eliminated redundant `b *% a` multiplication inside `gvn_loop_preheader`.
        const size_t gvnMark1 = disRes.stdoutText.find("0x53c9e7");
        ASSERT_NE(gvnMark1, std::string::npos) << "expected entry sentinel 0x53c9e7 in gvn_loop_preheader";
        const size_t gvnMark2 = disRes.stdoutText.find("0x53c9e7", gvnMark1 + 8U);
        ASSERT_NE(gvnMark2, std::string::npos) << "expected exit sentinel 0x53c9e7 in gvn_loop_preheader";
        const std::string_view gvnLoopWindow(disRes.stdoutText.data() + gvnMark1, gvnMark2 - gvnMark1);
        EXPECT_EQ(gvnLoopWindow.find("imul"), std::string_view::npos)
            << "expected zero imul inside gvn_loop_preheader loop after GVN reuse:\n"
            << gvnLoopWindow;

        // Verify DSE eliminates dead pure initializers 0x112233, 0x445566, 0x778899, and 0x55aa55.
        EXPECT_EQ(disRes.stdoutText.find("0x112233"), std::string::npos)
            << "expected dead store 0x112233 to be eliminated";
        EXPECT_EQ(disRes.stdoutText.find("0x445566"), std::string::npos)
            << "expected dead store 0x445566 to be eliminated";
        EXPECT_EQ(disRes.stdoutText.find("0x778899"), std::string::npos)
            << "expected SROA field dead store 0x778899 to be eliminated";
        EXPECT_EQ(disRes.stdoutText.find("0x55aa55"), std::string::npos)
            << "expected diamond dead store 0x55aa55 to be eliminated";
    }
}

TEST(NativePerfParityTest, BranchlessCmovSelectAndNegativeSoundness)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_cmov");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kCmovSrc = R"(module cmov_parity

fn min_i8(a: i8, b: i8) -> i8 { if a < b { a } else { b } }
fn max_i8(a: i8, b: i8) -> i8 { if a > b { a } else { b } }
fn clamp_i8(x: i8, lo: i8, hi: i8) -> i8 { if x < lo { lo } else if x > hi { hi } else { x } }

fn min_u8(a: u8, b: u8) -> u8 { if a < b { a } else { b } }
fn max_u8(a: u8, b: u8) -> u8 { if a > b { a } else { b } }
fn clamp_u8(x: u8, lo: u8, hi: u8) -> u8 { if x < lo { lo } else if x > hi { hi } else { x } }

fn min_i16(a: i16, b: i16) -> i16 { if a < b { a } else { b } }
fn max_u16(a: u16, b: u16) -> u16 { if a > b { a } else { b } }
fn clamp_i32(x: i32, lo: i32, hi: i32) -> i32 { if x < lo { lo } else if x > hi { hi } else { x } }
fn clamp_u32(x: u32, lo: u32, hi: u32) -> u32 { if x < lo { lo } else if x > hi { hi } else { x } }

fn clamp_i64_marked(x: i64, lo: i64, hi: i64) -> i64 {
    if x == 0x51a7c3i64 { return 0i64 }
    let r = if x < lo { lo } else if x > hi { hi } else { x }
    if hi == 0x51a7c3i64 { return 1i64 }
    r
}

fn clamp_u64(x: u64, lo: u64, hi: u64) -> u64 {
    if x < lo { lo } else if x > hi { hi } else { x }
}

fn select_bool_and_ord(flag: bool, a: i64, b: i64) -> i64 {
    let s0 = if flag { a } else { b }
    let s1 = if !flag { 0i64 } else { 1i64 }
    let s1b = if flag { 1i64 } else { 0i64 }
    let s2 = if a < b { -1i64 } else if a > b { 1i64 } else { 0i64 }
    let s3 = if a == b { 0i64 } else { 99i64 }
    let s4 = if a != b { 77i64 } else { 0i64 }
    let s5 = if !(a < b) { a } else { b }
    let n_u8: u8 = if flag { 1u8 } else { 0u8 }
    let n_i32: i32 = if a < b { 0 } else { 1 }
    s0 +% s1 +% s1b +% s2 +% s3 +% s4 +% s5 +% i64.from(n_u8) +% i64.from(n_i32)
}

fn side_flag(inout hits: i64, a: i64) -> bool {
    hits = hits +% 1i64
    a > 0i64
}

fn select_call_cond(inout hits: i64, a: i64, b: i64) -> i64 {
    if side_flag(inout hits, a) { a +% 3i64 } else { b -% 5i64 }
}

// Block condition mutates a scalar local read by compound arms. Evaluate the condition first.
fn select_mutating_block_cond(init_x: i64, thresh: i64) -> i64 {
    var x: i64 = init_x
    let r = if {
        x = x +% 10i64
        x > thresh
    } {
        x +% 1i64
    } else {
        x +% 2i64
    }
    r +% (x *% 100i64)
}

fn clobber_regs(v: i64) -> i64 {
    var acc = v *% 3i64 +% 7i64
    for i in 0i64..6i64 {
        acc = (acc ^ (acc >> 5)) +% i
    }
    acc
}

// Verify spilled locals still lower cleanly to branchless cmov with exact parity.
fn spilled_select(a: i64, b: i64, lo: i64, hi: i64) -> i64 {
    var p0 = clobber_regs(a)
    var p1 = clobber_regs(b)
    var p2 = clobber_regs(lo)
    var p3 = clobber_regs(hi)
    var p4 = clobber_regs(a +% b)
    var p5 = clobber_regs(lo +% hi)
    let c = if a < b { a +% 3i64 } else { b -% 5i64 }
    let d = if a < lo { lo } else if a > hi { hi } else { a }
    c +% d +% p0 +% p1 +% p2 +% p3 +% p4 +% p5
}

// Trapping arms stay branchy and never execute speculatively.
fn safe_index(xs: view [u64], i: usize) -> u64 {
    if i < Slice.len(xs) { xs[i] } else { 0u64 }
}

fn safe_div(x: i64, d: i64) -> i64 {
    if d != 0i64 { x / d } else { -1i64 }
}

fn safe_checked_add(a: i32, b: i32) -> i32 {
    if a < 1000 { a + b } else { 0 }
}

fn safe_checked_neg(x: i64) -> i64 {
    if x > -9223372036854775807i64 { -x } else { 0i64 }
}

fn main() -> i32 {
    io.println(min_i8(-128i8, 127i8))
    io.println(min_i8(127i8, -128i8))
    io.println(max_i8(-128i8, 127i8))
    io.println(max_i8(127i8, -128i8))
    io.println(clamp_i8(-100i8, -50i8, 50i8))
    io.println(clamp_i8(100i8, -50i8, 50i8))
    io.println(clamp_i8(7i8, -50i8, 50i8))

    io.println(min_u8(200u8, 40u8))
    io.println(min_u8(40u8, 200u8))
    io.println(max_u8(200u8, 40u8))
    io.println(max_u8(40u8, 200u8))
    io.println(clamp_u8(10u8, 20u8, 200u8))
    io.println(clamp_u8(250u8, 20u8, 200u8))
    io.println(clamp_u8(99u8, 20u8, 200u8))

    io.println(min_i16(-32768i16, 32767i16))
    io.println(min_i16(32767i16, -32768i16))
    io.println(max_u16(65535u16, 12u16))
    io.println(max_u16(12u16, 65535u16))
    io.println(clamp_i32(-2147483648, -100, 100))
    io.println(clamp_i32(2147483647, -100, 100))
    io.println(clamp_i32(19, -100, 100))
    io.println(clamp_u32(0x80000000u32, 10u32, 0x7FFFFFFFu32))
    io.println(clamp_u32(5u32, 10u32, 0xFFFFFFFFu32))
    io.println(clamp_u32(77u32, 10u32, 0x7FFFFFFFu32))

    io.println(clamp_i64_marked(-9000000000000i64, -1000i64, 1000i64))
    io.println(clamp_i64_marked(9000000000000i64, -1000i64, 1000i64))
    io.println(clamp_i64_marked(42i64, -1000i64, 1000i64))
    io.println(clamp_u64(0xFFFFFFFFFFFFFFFFu64, 10u64, 0x8000000000000000u64))
    io.println(clamp_u64(5u64, 10u64, 0x8000000000000000u64))
    io.println(clamp_u64(12345u64, 10u64, 0x8000000000000000u64))

    io.println(select_bool_and_ord(true, 10i64, 20i64))
    io.println(select_bool_and_ord(false, 20i64, 10i64))
    io.println(select_bool_and_ord(true, 15i64, 15i64))
    io.println(spilled_select(10i64, 20i64, 5i64, 15i64))
    io.println(spilled_select(30i64, 5i64, 10i64, 25i64))

    var hits: i64 = 0i64
    io.println(select_call_cond(inout hits, 5i64, 10i64))
    io.println(select_call_cond(inout hits, -5i64, 10i64))
    io.println(hits)
    io.println(select_mutating_block_cond(1i64, 5i64))
    io.println(select_mutating_block_cond(1i64, 20i64))

    let arr: [u64; 3] = [11u64, 22u64, 33u64]
    io.println(safe_index(Slice.as_view(arr), 1usize))
    io.println(safe_index(Slice.as_view(arr), 3usize))
    io.println(safe_index(Slice.as_view(arr), 999999usize))
    io.println(safe_div(100i64, 4i64))
    io.println(safe_div(100i64, 0i64))
    io.println(safe_checked_add(10, 20))
    io.println(safe_checked_add(2147483647, 10))
    io.println(safe_checked_neg(42i64))
    io.println(safe_checked_neg(-9223372036854775808i64))
    0
}
)";

    const auto srcPath = guard.path() / "cmov.stria";
    const auto natBin = guard.path() / "cmov_nat";
    const auto cBin = guard.path() / "cmov_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kCmovSrc));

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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        const size_t m1 = disRes.stdoutText.find("0x51a7c3");
        ASSERT_NE(m1, std::string::npos) << "expected entry sentinel 0x51a7c3 in clamp_i64_marked";
        const size_t m2 = disRes.stdoutText.find("0x51a7c3", m1 + 8U);
        ASSERT_NE(m2, std::string::npos) << "expected exit sentinel 0x51a7c3 in clamp_i64_marked";
        const std::string_view fnWin(disRes.stdoutText.data() + m1, m2 - m1);
        EXPECT_NE(fnWin.find("cmov"), std::string_view::npos)
            << "expected branchless cmov instructions in clamp_i64_marked:\n"
            << fnWin;
    }
}

TEST(NativePerfParityTest, PeepholeRflagsSafetyLoopAlignmentAndCompactFrame)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_peephole");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kPeepSrc = R"(module peephole_align_frame

fn rflags_zero_safety(a: i64, b: i64, u: u64) -> u64 {
    let c0 = if a < b { 0i64 } else { 123i64 }
    let c1 = if a < b { 456i64 } else { 0i64 }
    let c2 = if a == b { 0i64 } else { 789i64 }
    let c3 = if a != b { 0i64 } else { 321i64 }
    let sat_hi = u +| 10u64
    let sat_lo = u -| 10u64
    bitcast.[u64](c0 +% c1 +% c2 +% c3) ^ sat_hi ^ sat_lo
}

fn lea_affine_marked(x: u64, y: u64) -> u64 {
    if x == 0x62c4e1u64 { return 0u64 }
    let t2 = (x *% 2u64) +% 7u64
    let t3 = (x *% 3u64) +% 11u64
    let t4 = (x *% 4u64) -% 5u64
    let t5 = (x *% 5u64) +% 13u64
    let t8 = (x *% 8u64) +% 19u64
    let t9 = (x *% 9u64) -% 3u64
    let sh1 = (x << 1u64) +% 5u64
    let sh2 = (x << 2u64) -% 9u64
    let sh3 = (x << 3u64) +% 17u64
    let s1 = (x +% y) +% 23u64
    let s2 = (x *% 4u64) +% y
    let s3 = y +% (x *% 8u64)
    if y == 0x62c4e1u64 { return 1u64 }
    t2 ^ t3 ^ t4 ^ t5 ^ t8 ^ t9 ^ sh1 ^ sh2 ^ sh3 ^ s1 ^ s2 ^ s3
}

fn lea_signed_edge_cases(x: i64, y: i64) -> i64 {
    let a = (x *% 3i64) +% 7i64
    let b = (x *% 5i64) -% -2147483648i64
    let c = (x +% y) -% -2147483648i64
    let d = (x << 2i64) +% 31i64
    a +% b +% c +% d
}

@flat @zero_pad
struct ColdBuf96 {
    data: [u8; 96],
}

fn bump_u64(inout acc: u64, d: u64) {
    acc = acc +% d
}

// Exercises inout hot local, 16-byte-aligned hot SIMD local with odd callee-saved regs, and cold buffers.
fn hot_inout_and_simd16_packing(xs: view [u64], inout out_acc: u64, n: usize) -> u64 {
    var cold_a = ColdBuf96.{ ..zeroed }
    cold_a.data[0usize] = 7u8
    var vhot = u8x16.splat(3u8)
    var k0: u64 = 1u64
    var k1: u64 = 2u64
    var k2: u64 = 3u64
    for i in 0usize..n {
        let x = xs[i]
        let v = (x *% 1103515245u64) +% 12345u64
        k0 = k0 +% v
        k1 = k1 ^ v
        k2 = k2 +% (v >> 4)
        vhot = vhot +% u8x16.splat(u8.trunc(v & 7u64))
        bump_u64(inout out_acc, v & 0xFFu64)
    }
    let lanes = bitcast.[[u64; 2]](vhot)
    out_acc +% k0 +% k1 +% k2 +% lanes[0usize] +% lanes[1usize] +% u64.from(cold_a.data[0usize])
}

// Exercises unused parameter skipping across >6 GP, >8 XMM, float, and SIMD128 ABI slots.
fn unused_param_abi_parity(
    u0: u64,
    used_gp1: u64,
    u2: u64,
    u3: u64,
    u4: u64,
    u5: u64,
    u6_stk: u64,
    used_gp7_stk: u64,
    f0: f64,
    used_f1: f64,
    f2: f32,
    f3: f64,
    f4: f64,
    f5: f64,
    f6: f64,
    f7: f64,
    f8_stk: f64,
    used_f9_stk: f64,
    v_unused_stk: u8x16,
    used_gp_tail: u64,
) -> u64 {
    let fsum = i64.trunc(used_f1 + used_f9_stk)
    used_gp1 +% used_gp7_stk +% used_gp_tail +% bitcast.[u64](fsum)
}

// Large cold buffers before a hot loop must not push hot spilled locals past [rbp - 0x80].
fn hot_loop_compact_frame(xs: view [u64], n: usize) -> u64 {
    var cold_a = ColdBuf96.{ ..zeroed }
    var cold_b = ColdBuf96.{ ..zeroed }
    cold_a.data[0usize] = 3u8
    cold_b.data[0usize] = 5u8

    var k0: u64 = 1u64
    var k1: u64 = 2u64
    var k2: u64 = 3u64
    var k3: u64 = 4u64
    var k4: u64 = 5u64
    var hot_prev: u8 = 255u8
    var hot_acc: u64 = 0x73d2a9u64
    var i: usize = 0usize
    loop {
        if (i >= n) or (hot_acc == 0u64) {
            break
        }
        let x = xs[i]
        let v = (x *% 1103515245u64) +% 12345u64
        let s3 = v >> 3
        let s5 = v >> 5
        let s7 = v >> 7
        let s9 = v >> 9
        k0 = k0 +% v
        k1 = k1 ^ s3
        k2 = k2 +% s5
        k3 = k3 ^ s7
        k4 = k4 +% s9
        let b = u8.trunc(v & 0xFFu64)
        if b != hot_prev {
            let bu = u64.from(b)
            hot_acc = hot_acc +% bu
            hot_prev = b
        }
        i = i +% 1usize
    }
    (hot_acc ^ 0x73d2a9u64) +% k0 +% k1 +% k2 +% k3 +% k4 +% u64.from(cold_a.data[0usize]) +% u64.from(cold_b.data[0usize])
}

fn main() -> i32 {
    io.println(rflags_zero_safety(1i64, 5i64, 0u64))
    io.println(rflags_zero_safety(5i64, 1i64, 0xFFFFFFFFFFFFFFFCu64))
    io.println(rflags_zero_safety(5i64, 5i64, 50u64))
    io.println(lea_affine_marked(17u64, 29u64))
    io.println(lea_affine_marked(0x123456u64, 0x789ABCu64))
    io.println(lea_signed_edge_cases(-9223372036854775808i64, 9223372036854775807i64))
    io.println(lea_signed_edge_cases(123456789i64, -987654321i64))
    let arr: [u64; 8] = [10u64, 20u64, 30u64, 40u64, 50u64, 60u64, 70u64, 80u64]
    io.println(hot_loop_compact_frame(Slice.as_view(arr), 8usize))
    var out_acc: u64 = 11u64
    io.println(hot_inout_and_simd16_packing(Slice.as_view(arr), inout out_acc, 8usize))
    io.println(out_acc)
    io.println(unused_param_abi_parity(
        1u64, 100u64, 2u64, 3u64, 4u64, 5u64, 6u64, 200u64,
        1.0, 12.5, 2.0f32, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 30.5,
        u8x16.splat(9u8), 300u64,
    ))
    0
}
)";

    const auto srcPath = guard.path() / "peephole.stria";
    const auto natBin = guard.path() / "peephole_nat";
    const auto cBin = guard.path() / "peephole_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kPeepSrc));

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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;

        // 1. Verify LEA folding and absence of 10-byte movabs for small constants in lea_affine_marked.
        const size_t l1 = disRes.stdoutText.find("0x62c4e1");
        ASSERT_NE(l1, std::string::npos) << "expected entry sentinel 0x62c4e1 in lea_affine_marked";
        const size_t l2 = disRes.stdoutText.find("0x62c4e1", l1 + 8U);
        ASSERT_NE(l2, std::string::npos) << "expected exit sentinel 0x62c4e1 in lea_affine_marked";
        const std::string_view leaWin(disRes.stdoutText.data() + l1, l2 - l1);
        EXPECT_NE(leaWin.find("lea"), std::string_view::npos) << "expected LEA affine folding in lea_affine_marked";
        EXPECT_EQ(leaWin.find("movabs"), std::string_view::npos)
            << "expected no 10-byte movabs for small constants in lea_affine_marked:\n"
            << leaWin;

        // 2. Verify hot loop header 32-byte alignment and disp8 [rbp-0x..] hot spill packing.
        const size_t h1 = disRes.stdoutText.find("0x73d2a9");
        ASSERT_NE(h1, std::string::npos) << "expected entry sentinel 0x73d2a9 in hot_loop_compact_frame";
        const size_t h2 = disRes.stdoutText.find("0x73d2a9", h1 + 8U);
        ASSERT_NE(h2, std::string::npos) << "expected exit sentinel 0x73d2a9 in hot_loop_compact_frame";
        const std::string_view hotWin(disRes.stdoutText.data() + h1, h2 - h1);

        auto parseHex = [](std::string_view s) -> uint64_t {
            uint64_t v = 0U;
            for (const char ch : s) {
                if (ch >= '0' && ch <= '9') {
                    v = (v << 4U) | static_cast<uint64_t>(ch - '0');
                } else if (ch >= 'a' && ch <= 'f') {
                    v = (v << 4U) | static_cast<uint64_t>(10 + (ch - 'a'));
                } else if (ch >= 'A' && ch <= 'F') {
                    v = (v << 4U) | static_cast<uint64_t>(10 + (ch - 'A'));
                } else {
                    break;
                }
            }
            return v;
        };

        bool foundAlignedLoopTarget = false;
        bool foundDisp8HotSpill = false;
        bool foundDisp32InHotLoop = false;
        bool hotAccExitLoadIsDisp8 = false;
        std::string_view prevLine;
        size_t pos = 0U;
        while (pos < hotWin.size()) {
            const size_t nl = hotWin.find('\n', pos);
            const size_t end = (nl == std::string_view::npos) ? hotWin.size() : nl;
            const std::string_view line = hotWin.substr(pos, end - pos);
            // Check for a backward branch (`jb`/`jne`/`jl`/`jmp`) targeting a 32-byte aligned address.
            const size_t colon = line.find(':');
            if (colon != std::string_view::npos) {
                size_t aStart = 0U;
                while (aStart < colon && line[aStart] == ' ') {
                    ++aStart;
                }
                const uint64_t curAddr = parseHex(line.substr(aStart, colon - aStart));
                const size_t target0x = line.find("0x4");
                if (target0x != std::string_view::npos
                    && (line.find("\tjb ") != std::string_view::npos || line.find("\tjne ") != std::string_view::npos
                        || line.find("\tjl ") != std::string_view::npos
                        || line.find("\tjmp ") != std::string_view::npos)) {
                    const uint64_t tgtAddr = parseHex(line.substr(target0x + 2U));
                    if (tgtAddr > 0x400000U && tgtAddr < curAddr && ((tgtAddr & 0x1FU) == 0U)) {
                        foundAlignedLoopTarget = true;
                    }
                }
            }
            // Check that hot spilled locals inside the loop stay in disp8 and never spill past -0x80.
            const size_t rbpIdx = line.find("[rbp-0x");
            if (rbpIdx != std::string_view::npos) {
                const uint64_t disp = parseHex(line.substr(rbpIdx + 7U));
                if (disp > 0U && disp <= 0x80U) {
                    foundDisp8HotSpill = true;
                } else if (disp > 0x80U) {
                    foundDisp32InHotLoop = true;
                }
            }
            if (nl == std::string_view::npos) {
                const size_t prevRbp = prevLine.find("[rbp-0x");
                if (prevRbp != std::string_view::npos) {
                    const uint64_t disp = parseHex(prevLine.substr(prevRbp + 7U));
                    if (disp > 0U && disp <= 0x80U) {
                        hotAccExitLoadIsDisp8 = true;
                    }
                }
                break;
            }
            prevLine = line;
            pos = nl + 1U;
        }
        // Scan the complete enclosing function window from h1 to epilogue ret or next push rbp.
        const size_t hEnd = std::min<size_t>(disRes.stdoutText.size(), h2 + 4000U);
        const std::string_view fullHotWin(disRes.stdoutText.data() + h1, hEnd - h1);
        size_t fpos = 0U;
        while (fpos < fullHotWin.size()) {
            const size_t nl = fullHotWin.find('\n', fpos);
            const size_t end = (nl == std::string_view::npos) ? fullHotWin.size() : nl;
            const std::string_view line = fullHotWin.substr(fpos, end - fpos);
            if (fpos > 0U && line.find("push   rbp") != std::string_view::npos) {
                break;
            }
            const size_t colon = line.find(':');
            if (!foundAlignedLoopTarget && colon != std::string_view::npos) {
                size_t aStart = 0U;
                while (aStart < colon && line[aStart] == ' ') {
                    ++aStart;
                }
                const uint64_t curAddr = parseHex(line.substr(aStart, colon - aStart));
                const size_t target0x = line.find("0x4");
                if (target0x != std::string_view::npos
                    && (line.find("\tjb ") != std::string_view::npos || line.find("\tjne ") != std::string_view::npos
                        || line.find("\tjl ") != std::string_view::npos
                        || line.find("\tjmp ") != std::string_view::npos)) {
                    const uint64_t tgtAddr = parseHex(line.substr(target0x + 2U));
                    if (tgtAddr > 0x400000U && tgtAddr < curAddr && ((tgtAddr & 0x1FU) == 0U)) {
                        foundAlignedLoopTarget = true;
                    }
                }
            }
            const size_t rbpIdx = line.find("[rbp-0x");
            if (rbpIdx != std::string_view::npos) {
                const uint64_t disp = parseHex(line.substr(rbpIdx + 7U));
                if (disp > 0U && disp <= 0x80U) {
                    foundDisp8HotSpill = true;
                } else if (disp > 0x80U) {
                    foundDisp32InHotLoop = true;
                }
            }
            if (line.find("\tret") != std::string_view::npos) {
                break;
            }
            if (nl == std::string_view::npos) {
                break;
            }
            fpos = nl + 1U;
        }
        const bool hotAccInReg = (prevLine.find("[rbp-") == std::string_view::npos);
        EXPECT_TRUE(foundAlignedLoopTarget)
            << "expected 32-byte aligned hot loop header target in hot_loop_compact_frame:\n"
            << fullHotWin;
        EXPECT_TRUE(foundDisp8HotSpill)
            << "expected hot spilled locals inside [-0x80, -1] disp8 in hot_loop_compact_frame:\n"
            << fullHotWin;
        EXPECT_TRUE(hotAccExitLoadIsDisp8 || hotAccInReg)
            << "expected hot_acc declared after cold buffers to stay in a register or disp8 before exit xor:\n"
            << hotWin;
        EXPECT_FALSE(foundDisp32InHotLoop)
            << "expected zero disp32 (> 0x80) stack spills across hot_loop_compact_frame:\n"
            << fullHotWin;
    }
}

TEST(NativePerfParityTest, DirectClosureSpecializationAndInlining)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_closure");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kClosSrc = R"(module closure_spec_parity

fn apply_i64(f: fn(i64) -> i64, x: i64) -> i64 {
    f(x)
}

fn apply_with_unused(_u: i64, f: fn(i64) -> i64, x: i64) -> i64 {
    f(x)
}

fn apply_pair(f: fn(i64, i64) -> i64, a: i64, b: i64) -> i64 {
    f(a, b)
}

fn call_mut_fn(inout f: fn mut(i64) -> i64, x: i64) -> i64 {
    f(x)
}

fn direct_closures_marked(a: i64, b: i64) -> i64 {
    let mark0: i64 = a ^ 0x49e2b5i64
    let f = |x: i64| -> i64 { (x *% 3i64) +% 5i64 }
    let r0 = f(a)
    let k: i64 = b +% 17i64
    let g = |x: i64| -> i64 { x +% k }
    let r1 = g(a)
    let h = g
    let r2 = h(a +% 2i64)
    var acc: i64 = 10i64
    var bump = |d: i64| { acc = acc +% d }
    bump(3i64)
    bump(7i64)
    let r3 = apply_i64(|x: i64| -> i64 { (x *% 2i64) +% 1i64 }, a)
    let r4 = apply_i64(g, b)
    let r5 = (|x: i64| -> i64 { x +% k })(a)
    let r6 = apply_i64(|x: i64| -> i64 { x +% k }, b)
    let r7 = apply_with_unused(99i64, f, a)
    let wild_lam: fn(i64, i64) -> i64 = |_, y| { y +% 4i64 }
    let r8 = wild_lam(123i64, b) +% apply_pair(|_, y| { y +% 6i64 }, 456i64, a)
    (r0 +% r1 +% r2 +% acc +% r3 +% r4 +% r5 +% r6 +% r7 +% r8 +% mark0) ^ 0x49e2b5i64
}

fn dynamic_closure_fallback(flag: bool, x: i64) -> i64 {
    let f1 = |v: i64| -> i64 { v +% 100i64 }
    let f2 = |v: i64| -> i64 { v *% 7i64 }
    let chosen = if flag { f1 } else { f2 }
    var mut_f = |v: i64| -> i64 { v +% 1i64 }
    if flag {
        mut_f = |v: i64| -> i64 { v *% 11i64 }
    }
    // Reassign a var closure inside a nested capturing lambda and inside a defer block.
    var lam_reassigned = |v: i64| -> i64 { v +% 2i64 }
    var setter = || {
        lam_reassigned = |v: i64| -> i64 { v *% 5i64 }
    }
    if flag {
        setter()
    }
    var defer_reassigned = |v: i64| -> i64 { v +% 3i64 }
    {
        defer {
            if flag {
                defer_reassigned = |v: i64| -> i64 { v *% 13i64 }
            }
        }
    }
    // Helper with an inout fn mut parameter must not be mis-specialized as a by-value helper.
    var state: i64 = 1i64
    var stateful: fn mut(i64) -> i64 = |v: i64| -> i64 {
        state = state +% v
        state
    }
    let m0 = call_mut_fn(inout stateful, x)
    let m1 = call_mut_fn(inout stateful, 2i64)
    chosen(x) +% mut_f(x) +% lam_reassigned(x) +% defer_reassigned(x) +% m0 +% m1
}

fn main() -> i32 {
    io.println(direct_closures_marked(11i64, 23i64))
    io.println(direct_closures_marked(-7i64, 41i64))
    io.println(dynamic_closure_fallback(true, 9i64))
    io.println(dynamic_closure_fallback(false, 9i64))
    0
}
)";

    const auto srcPath = guard.path() / "closure.stria";
    const auto natBin = guard.path() / "closure_nat";
    const auto cBin = guard.path() / "closure_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kClosSrc));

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

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        const size_t c1 = disRes.stdoutText.find("0x49e2b5");
        ASSERT_NE(c1, std::string::npos) << "expected entry sentinel 0x49e2b5 in direct_closures_marked";
        const size_t c2 = disRes.stdoutText.find("0x49e2b5", c1 + 8U);
        ASSERT_NE(c2, std::string::npos) << "expected exit sentinel 0x49e2b5 in direct_closures_marked";
        const std::string_view closWin(disRes.stdoutText.data() + c1, c2 - c1);
        // Known local and helper-passed closures must never emit indirect register calls (`call r11`/`call rax`).
        EXPECT_EQ(closWin.find("call   r"), std::string_view::npos)
            << "expected zero indirect register calls in direct_closures_marked:\n"
            << closWin;
        EXPECT_EQ(closWin.find("call\tr"), std::string_view::npos)
            << "expected zero indirect register calls in direct_closures_marked:\n"
            << closWin;
    }
}

TEST(NativePerfParityTest, EscapeAnalysisStackPromotionZeroHeapAndSoundness)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    const auto dir = StriaTest::makeUniqueTempDir("stria_escape_stack_promo");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Full behavioral, heap spill, unwind, droppable element, boundary, and closure parity suite.
    constexpr std::string_view kFullSrc = R"(module escape_parity

struct Holder {
    v: Vec[i64],
}

@flat @align(16)
struct Align16 {
    a: u64,
    b: u64,
}

@flat
struct Trio24 {
    a: i64,
    b: i64,
    c: i64,
}

enum MyErr {
    Boom(i32),
}

fn peek_vec(in v: Vec[i64]) -> i64 {
    var acc: i64 = 0i64
    let n = Vec.len(v)
    for i in 0usize..n {
        acc = acc +% v[i]
    }
    acc
}

fn mut_vec_user(inout v: Vec[i64], count: i64) needs Alloc {
    for i in 0i64..count {
        Vec.push(inout v, i *% 3i64)
    }
}

fn consume_vec(v: Vec[i64]) -> usize {
    Vec.len(v)
}

fn stack_within_cap(n: i64) -> i64 needs Alloc {
    var v = Vec.[i64].new()
    for i in 0i64..n {
        Vec.push(inout v, i *% 10i64)
    }
    v[2usize] = 777i64
    let extra: [i64; 3] = [1i64, 2i64, 3i64]
    Vec.extend_from_slice(inout v, Slice.as_view(extra))
    let popped = match Vec.pop(inout v) {
        .Some(x) => x,
        .None => -1i64,
    }
    var b = Vec.[u8].with_capacity(64usize)
    Vec.resize(inout b, 12usize, 5u8)
    var s = String.from_str("hello")
    String.push_str(inout s, "_stack")
    var s2 = String.with_capacity(32usize)
    String.push_str(inout s2, "hello_stack")
    let eq = if s == s2 { 1i64 } else { 0i64 }
    let sum = peek_vec(in v)
    let sl = Vec.as_slice(v)
    let out = sum +% popped +% i64.trunc(Slice.len(sl)) +% i64.trunc(Vec.len(b)) +% i64.from(b[11usize]) +%
        i64.trunc(String.len(s)) +% eq
    Vec.clear(inout v)
    String.clear(inout s)
    out +% i64.trunc(Vec.len(v)) +% i64.trunc(String.len(s))
}

fn seamless_heap_spill() -> i64 needs Alloc {
    // Vec[i64] starts on the 256-byte stack buffer and spills past element 32.
    var v = Vec.[i64].new()
    for i in 0i64..500i64 {
        Vec.push(inout v, (i *% 7i64) +% 3i64)
    }
    // String starts on the 256-byte stack buffer and spills past 256 bytes.
    var s = String.from_str("seed:")
    for _ in 0i32..100i32 {
        String.push_str(inout s, "0123456789")
    }
    // Initial with_capacity above 256 bytes allocates on the heap immediately.
    var big_cap = Vec.[i64].with_capacity(128usize)
    for i in 0i64..80i64 {
        Vec.push(inout big_cap, i)
    }
    // Initial from_str above 256 bytes allocates on the heap immediately.
    let big_str = String.from_str(String.as_str(s))
    v[0usize] +% v[31usize] +% v[32usize] +% v[499usize] +% i64.trunc(String.len(s)) +%
        i64.trunc(String.len(big_str)) +% big_cap[79usize]
}

fn maybe_fail(flag: bool) -> i64 fails MyErr {
    if flag {
        fail MyErr.Boom(19)
    }
    11i64
}

fn control_flow_and_drops(trigger_err: bool, spill_early: bool, inout log: i64) -> i64 needs Alloc fails MyErr {
    var s = String.from_str("outer_promoted")
    if spill_early {
        for _ in 0i32..40i32 {
            String.push_str(inout s, "abcdefghij")
        }
    }
    defer { log = log +% i64.trunc(String.len(s)) }

    var acc: i64 = 0i64
    for i in 0i64..10i64 {
        var lv = Vec.[i64].new()
        var ls = String.new()
        let count = if (i % 2i64) == 0i64 { 6i64 } else { 80i64 }
        for j in 0i64..count {
            Vec.push(inout lv, i +% j)
            String.push_str(inout ls, "xy")
        }
        if i == 3i64 {
            acc = acc +% lv[50usize]
            continue
        }
        if i == 7i64 {
            acc = acc +% lv[79usize] +% i64.trunc(String.len(ls))
            break
        }
        acc = acc +% lv[0usize] +% i64.trunc(Vec.len(lv))
    }

    // The outer Vec stays on the 256-byte stack buffer while each inner String drops on exit.
    var vs = Vec.[String].new()
    for _ in 0i32..6i32 {
        var elem = String.from_str("inner_str_")
        String.push_str(inout elem, "payload_that_owns_heap_bytes")
        Vec.push(inout vs, move elem)
    }
    acc = acc +% i64.trunc(Vec.len(vs)) +% i64.trunc(String.len(vs[5usize]))

    let k = maybe_fail(trigger_err)?
    if !spill_early {
        return acc +% k +% i64.trunc(String.len(s))
    }
    acc +% k +% i64.trunc(String.len(s)) +% 5i64
}

fn boundary_and_gvn_cases() -> i64 needs Alloc {
    var a16 = Vec.[Align16].new()
    for i in 0u64..20u64 {
        Vec.push(inout a16, Align16.{ a: i, b: i *% 2u64 })
    }
    let r_a16 = i64.trunc(a16[0usize].a +% a16[15usize].b +% a16[16usize].a +% a16[19usize].b)

    var v24 = Vec.[Trio24].new()
    for i in 0i64..10i64 {
        Vec.push(inout v24, Trio24.{ a: i, b: i +% 1i64, c: i +% 2i64 })
    }
    assert(Vec.len(v24) == 10usize)
    for i in 10i64..13i64 {
        Vec.push(inout v24, Trio24.{ a: i, b: i +% 1i64, c: i +% 2i64 })
    }
    let r_v24 = v24[0usize].a +% v24[9usize].c +% v24[10usize].a +% v24[12usize].c

    let k256 = "0123456701234567012345670123456701234567012345670123456701234567012345670123456701234567012345670123456701234567012345670123456701234567012345670123456701234567012345670123456701234567012345670123456701234567012345670123456701234567012345670123456701234567"
    var s256 = String.from_str(k256)
    assert(String.len(s256) == 256usize)
    String.push_str(inout s256, "Z")
    let sv256 = String.as_str(s256)
    let r_s256 = i64.trunc(String.len(s256)) +% i64.from(sv256[0usize]) +% i64.from(sv256[255usize]) +%
        i64.from(sv256[256usize])

    var arr: [i64; 2] = [10i64, 20i64]
    let before = arr[0usize]
    var vc = Vec.[i64].with_capacity({
        arr[0usize] = 99i64
        40usize
    })
    let cap_exact = Vec.capacity(vc)
    assert(cap_exact == 40usize)
    let after = arr[0usize]
    let r_cap = before +% i64.trunc(cap_exact) +% after

    r_a16 +% r_v24 +% r_s256 +% r_cap
}

fn escape_return_vec() -> Vec[i64] needs Alloc {
    var ret_v = Vec.[i64].new()
    Vec.push(inout ret_v, 41i64)
    Vec.push(inout ret_v, 59i64)
    ret_v
}

fn escape_return_str() -> String needs Alloc {
    var ret_s = String.from_str("returned")
    String.push_str(inout ret_s, "_string")
    ret_s
}

fn negative_soundness() -> i64 needs Alloc {
    let rv = escape_return_vec()
    let rs = escape_return_str()

    var moved_into_struct = Vec.[i64].new()
    Vec.push(inout moved_into_struct, 12i64)
    let h = Holder.{ v: move moved_into_struct }

    var passed_inout = Vec.[i64].new()
    mut_vec_user(inout passed_inout, 64i64)

    var passed_byval = Vec.[i64].new()
    Vec.push(inout passed_byval, 9i64)
    let c_len = consume_vec(move passed_byval)

    var reassigned_v = Vec.[i64].new()
    Vec.push(inout reassigned_v, 1i64)
    reassigned_v = Vec.[i64].with_capacity(40usize)
    Vec.push(inout reassigned_v, 22i64)

    var captured_v = Vec.[i64].new()
    Vec.push(inout captured_v, 88i64)
    let lam: fn() -> i64 = || -> i64 { captured_v[0usize] +% i64.trunc(Vec.len(captured_v)) }

    rv[0usize] +% rv[1usize] +% i64.trunc(String.len(rs)) +% h.v[0usize] +% passed_inout[63usize] +%
        i64.trunc(c_len) +% reassigned_v[0usize] +% lam()
}

fn capturing_closures_test(base: i64) -> i64 {
    var acc: i64 = base
    let mult: i64 = 3i64
    var step: fn mut(i64) -> i64 = |d: i64| -> i64 {
        acc = acc +% (d *% mult)
        acc
    }
    let a = step(4i64)
    let b = step(5i64)
    a +% b +% acc
}

fn main() -> i32 needs Alloc {
    io.println(stack_within_cap(20i64))
    io.println(seamless_heap_spill())
    var log1: i64 = 0i64
    let r1 = control_flow_and_drops(false, false, inout log1) catch |e| {
        match e { .Boom(code) => -i64.from(code) }
    }
    io.println(r1)
    io.println(log1)
    var log2: i64 = 0i64
    let r2 = control_flow_and_drops(true, true, inout log2) catch |e| {
        match e { .Boom(code) => -i64.from(code) }
    }
    io.println(r2)
    io.println(log2)
    io.println(negative_soundness())
    io.println(capturing_closures_test(10i64))
    io.println(boundary_and_gvn_cases())
    0
}
)";
    constexpr std::string_view kExpectedStdout = "2714\n6035\n570\n14\n-19\n414\n428\n96\n718\n";

    const auto fullSrc = guard.path() / "escape_full.stria";
    const auto bootC = guard.path() / "escape_boot.c";
    const auto selfC = guard.path() / "escape_self.c";
    const auto natBin = guard.path() / "escape_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(fullSrc, kFullSrc));

    // Emit C11 from both compilers and native ELF64 from the self-hosted compiler.
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", fullSrc.string(), "-o", bootC.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    const ProcResult selfEmit =
        runCommand({selfHost->native.string(), "emit-c", fullSrc.string(), "-o", selfC.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << selfEmit.stderrText;
    const ProcResult natBuild =
        runCommand({selfHost->native.string(), "build-native", fullSrc.string(), "-o", natBin.string()});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;

    // Verify that emitted C11 uses stack helpers at call sites for promoted locals and never for escaping locals.
    for (const auto& cPath : {bootC, selfC}) {
        std::string cBytes;
        ASSERT_TRUE(readFileBytes(cPath, cBytes)) << cPath;
        const std::string_view src(cBytes);
        EXPECT_NE(src.find("_push_stack(&("), std::string_view::npos) << cPath;
        EXPECT_NE(src.find("stria_string_push_bytes_stack(&("), std::string_view::npos) << cPath;
        EXPECT_NE(src.find("stria_string_drop_stack(&"), std::string_view::npos) << cPath;
        EXPECT_NE(src.find("_v_sbuf["), std::string_view::npos) << cPath;
        EXPECT_NE(src.find("_s_sbuf["), std::string_view::npos) << cPath;
        EXPECT_EQ(src.find("ret_v_sbuf"), std::string_view::npos) << cPath;
        EXPECT_EQ(src.find("ret_s_sbuf"), std::string_view::npos) << cPath;
        EXPECT_EQ(src.find("moved_into_struct_sbuf"), std::string_view::npos) << cPath;
        EXPECT_EQ(src.find("passed_inout_sbuf"), std::string_view::npos) << cPath;
        EXPECT_EQ(src.find("passed_byval_sbuf"), std::string_view::npos) << cPath;
        EXPECT_EQ(src.find("reassigned_v_sbuf"), std::string_view::npos) << cPath;
        EXPECT_EQ(src.find("captured_v_sbuf"), std::string_view::npos) << cPath;
    }

    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, kExpectedStdout);

    // Compile both C11 outputs with every detected compiler and verify parity with native ELF64.
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const std::string& cc = compilers[ci];
        for (const auto& [tag, cPath] :
             std::vector<std::pair<std::string, std::filesystem::path>>{{"boot", bootC}, {"self", selfC}}) {
            const auto binPath = guard.path() / ("escape_" + tag + "_" + std::to_string(ci));
            const ProcResult ccRes = runCommand({cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", cPath.string(),
                                                 "-o", binPath.string(), "-lm", "-pthread"});
            ASSERT_EQ(ccRes.exitCode, 0) << cc << " " << tag << ":\n" << ccRes.stderrText;
            const ProcResult runRes = runCommand({binPath.string()});
            ASSERT_EQ(runRes.exitCode, 0) << cc << " " << tag << ":\n" << runRes.stderrText;
            EXPECT_EQ(runRes.stdoutText, kExpectedStdout) << cc << " " << tag;

            // Run both C11 outputs under ASan and UBSan to catch invalid frees and leaks.
            const auto asanBin = guard.path() / ("escape_" + tag + "_asan_" + std::to_string(ci));
            const ProcResult ccAsan =
                runCommand({cc, "-std=c11", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                            "-fno-omit-frame-pointer", cPath.string(), "-o", asanBin.string(), "-lm", "-pthread"});
            if (ccAsan.exitCode == 0) {
                const ProcResult asanRun = runCommand({asanBin.string()});
                ASSERT_EQ(asanRun.exitCode, 0) << cc << " " << tag << ":\n" << asanRun.stderrText;
                EXPECT_TRUE(asanRun.stderrText.empty()) << cc << " " << tag << ":\n" << asanRun.stderrText;
                EXPECT_EQ(asanRun.stdoutText, kExpectedStdout) << cc << " " << tag;
            }
        }
    }

    // Verify errdefer unwind with promoted String locals under both C11 emitters.
    constexpr std::string_view kErrDeferSrc = R"(module errdefer_promo

enum E { Fail }

fn trip(flag: bool) -> i64 fails E {
    if flag { fail E.Fail }
    7i64
}

fn run_errdefer(flag: bool, spill: bool, inout log: i64) -> i64 needs Alloc fails E {
    var s = String.from_str("errdefer_test")
    if spill {
        for _ in 0i32..40i32 { String.push_str(inout s, "0123456789") }
    }
    errdefer { log = log +% i64.trunc(String.len(s)) +% 1000i64 }
    let v = trip(flag)?
    v +% i64.trunc(String.len(s))
}

fn main() -> i32 needs Alloc {
    var l1: i64 = 0i64
    let r1 = run_errdefer(true, false, inout l1) catch |_| { -1i64 }
    var l2: i64 = 0i64
    let r2 = run_errdefer(true, true, inout l2) catch |_| { -2i64 }
    var l3: i64 = 0i64
    let r3 = run_errdefer(false, false, inout l3) catch |_| { -3i64 }
    if (r1 == -1i64) and (l1 == 1013i64) and (r2 == -2i64) and (l2 == 1413i64) and (r3 == 20i64) and (l3 == 0i64) {
        0
    } else {
        1
    }
}
)";
    const auto edSrc = guard.path() / "errdefer_promo.stria";
    const auto edBootC = guard.path() / "ed_boot.c";
    const auto edSelfC = guard.path() / "ed_self.c";
    ASSERT_TRUE(StriaTest::writeTextFile(edSrc, kErrDeferSrc));
    ASSERT_EQ(runCommand({STRIA_BIN_PATH, "emit-c", edSrc.string(), "-o", edBootC.string()}).exitCode, 0);
    ASSERT_EQ(runCommand({selfHost->native.string(), "emit-c", edSrc.string(), "-o", edSelfC.string()}).exitCode, 0);
    for (const auto& cPath : {edBootC, edSelfC}) {
        std::string cBytes;
        ASSERT_TRUE(readFileBytes(cPath, cBytes)) << cPath;
        const std::string_view src(cBytes);
        EXPECT_NE(src.find("_s_sbuf["), std::string_view::npos) << cPath;
        EXPECT_NE(src.find("stria_string_drop_stack(&"), std::string_view::npos) << cPath;
    }
    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const std::string& cc = compilers[ci];
        for (const auto& [idx, cPath] :
             std::vector<std::pair<int, std::filesystem::path>>{{0, edBootC}, {1, edSelfC}}) {
            const auto edBin = guard.path() / ("ed_bin_" + std::to_string(ci) + "_" + std::to_string(idx));
            const ProcResult ccEd = runCommand({cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", cPath.string(),
                                                "-o", edBin.string(), "-lm", "-pthread"});
            ASSERT_EQ(ccEd.exitCode, 0) << cc << ":\n" << ccEd.stderrText;
            const ProcResult edRun = runCommand({edBin.string()});
            ASSERT_EQ(edRun.exitCode, 0) << cc << ":\n" << edRun.stderrText;

            const auto edAsanBin = guard.path() / ("ed_asan_" + std::to_string(ci) + "_" + std::to_string(idx));
            const ProcResult ccEdAsan =
                runCommand({cc, "-std=c11", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                            "-fno-omit-frame-pointer", cPath.string(), "-o", edAsanBin.string(), "-lm", "-pthread"});
            if (ccEdAsan.exitCode == 0) {
                const ProcResult edAsanRun = runCommand({edAsanBin.string()});
                ASSERT_EQ(edAsanRun.exitCode, 0) << cc << ":\n" << edAsanRun.stderrText;
                EXPECT_TRUE(edAsanRun.stderrText.empty()) << cc << ":\n" << edAsanRun.stderrText;
            }
        }
    }

    // Prove zero heap allocations across 10,000 loop iterations for both C11 emitters and native x86-64.
    constexpr std::string_view kZeroHeapSrc = R"(module zero_heap_proof

fn escape_control(flag: bool) -> i64 needs Alloc {
    var emark: i64 = 0x6b82d4i64
    var ev = Vec.[i64].new()
    if flag {
        Vec.push(inout ev, 7i64)
        ev = Vec.[i64].new()
        emark = emark +% 1i64
    }
    let out = i64.trunc(Vec.len(ev)) +% emark
    out -% 0x6b82d4i64 -% (if flag { 1i64 } else { 0i64 })
}

fn main() -> i32 needs Alloc {
    var acc: i64 = 0x5a71c3i64
    for i in 0i64..10000i64 {
        var v = Vec.[i64].new()
        for j in 0i64..16i64 {
            Vec.push(inout v, i +% j)
        }
        var s = String.from_str("zero_")
        String.push_str(inout s, "heap_alloc")
        acc = acc +% v[0usize] +% v[15usize] +% i64.trunc(String.len(s))
    }
    acc = (acc -% 0x5a71c3i64) +% escape_control(false)
    if acc == 100290000i64 { 0 } else { 1 }
}
)";
    constexpr std::string_view kSpillWrapSrc = R"(module spill_wrap_control

fn main() -> i32 needs Alloc {
    var v = Vec.[i64].new()
    for i in 0i64..50i64 {
        Vec.push(inout v, i)
    }
    if Vec.len(v) == 50usize { 0 } else { 1 }
}
)";
    constexpr std::string_view kAllocWrapC = R"(
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
void* __real_malloc(size_t n);
void* __real_calloc(size_t a, size_t b);
void* __real_realloc(void* p, size_t n);
void __real_free(void* p);
static size_t g_alloc_calls = 0;
void* __wrap_malloc(size_t n) { ++g_alloc_calls; return __real_malloc(n); }
void* __wrap_calloc(size_t a, size_t b) { ++g_alloc_calls; return __real_calloc(a, b); }
void* __wrap_realloc(void* p, size_t n) { ++g_alloc_calls; return __real_realloc(p, n); }
void __wrap_free(void* p) { if (p) ++g_alloc_calls; __real_free(p); }
__attribute__((destructor)) static void check_zero_allocs(void) {
    if (g_alloc_calls != 0) {
        fprintf(stderr, "unexpected heap allocations: %zu\n", g_alloc_calls);
        _Exit(99);
    }
}
)";
    const auto zhSrc = guard.path() / "zero_heap.stria";
    const auto spSrc = guard.path() / "spill_wrap.stria";
    const auto wrapC = guard.path() / "alloc_wrap.c";
    const auto zhBootC = guard.path() / "zh_boot.c";
    const auto zhSelfC = guard.path() / "zh_self.c";
    const auto spBootC = guard.path() / "sp_boot.c";
    const auto zhNatBin = guard.path() / "zh_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(zhSrc, kZeroHeapSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(spSrc, kSpillWrapSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(wrapC, kAllocWrapC));

    ASSERT_EQ(runCommand({STRIA_BIN_PATH, "emit-c", zhSrc.string(), "-o", zhBootC.string()}).exitCode, 0);
    ASSERT_EQ(runCommand({selfHost->native.string(), "emit-c", zhSrc.string(), "-o", zhSelfC.string()}).exitCode, 0);
    ASSERT_EQ(runCommand({STRIA_BIN_PATH, "emit-c", spSrc.string(), "-o", spBootC.string()}).exitCode, 0);
    ASSERT_EQ(runCommand({selfHost->native.string(), "build-native", zhSrc.string(), "-o", zhNatBin.string()}).exitCode,
              0);

    for (size_t ci = 0; ci < compilers.size(); ++ci) {
        const std::string& cc = compilers[ci];
        for (const auto& [tag, cIn] :
             std::vector<std::pair<std::string, std::filesystem::path>>{{"boot", zhBootC}, {"self", zhSelfC}}) {
            const auto binOut = guard.path() / ("zh_" + tag + "_" + std::to_string(ci));
            const ProcResult ccWrap =
                runCommand({cc, "-std=c11", "-O2", "-fno-builtin-malloc", "-fno-builtin-calloc", "-fno-builtin-realloc",
                            "-fno-builtin-free", cIn.string(), wrapC.string(), "-Wl,--wrap=malloc", "-Wl,--wrap=calloc",
                            "-Wl,--wrap=realloc", "-Wl,--wrap=free", "-o", binOut.string(), "-lm", "-pthread"});
            ASSERT_EQ(ccWrap.exitCode, 0) << cc << " " << tag << ":\n" << ccWrap.stderrText;
            const ProcResult zhRun = runCommand({binOut.string()});
            ASSERT_EQ(zhRun.exitCode, 0) << cc << " " << tag << ":\n" << zhRun.stderrText;
        }
        // Negative control proves that --wrap intercepts heap allocations when a promoted Vec spills.
        const auto spBin = guard.path() / ("sp_ctrl_" + std::to_string(ci));
        const ProcResult ccSpill =
            runCommand({cc, "-std=c11", "-O2", "-fno-builtin-malloc", "-fno-builtin-calloc", "-fno-builtin-realloc",
                        "-fno-builtin-free", spBootC.string(), wrapC.string(), "-Wl,--wrap=malloc", "-Wl,--wrap=calloc",
                        "-Wl,--wrap=realloc", "-Wl,--wrap=free", "-o", spBin.string(), "-lm", "-pthread"});
        ASSERT_EQ(ccSpill.exitCode, 0) << cc << ":\n" << ccSpill.stderrText;
        const ProcResult spRun = runCommand({spBin.string()});
        EXPECT_EQ(spRun.exitCode, 99) << cc << ":\n" << spRun.stderrText;
    }

    const ProcResult zhNatRun = runCommand({zhNatBin.string()});
    ASSERT_EQ(zhNatRun.exitCode, 0) << zhNatRun.stderrText;
    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", zhNatBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        auto hasAdjacentStackDrop = [](std::string_view win) -> bool {
            std::vector<std::string_view> lines;
            size_t pos = 0U;
            while (pos < win.size()) {
                const size_t nl = win.find('\n', pos);
                lines.push_back((nl == std::string_view::npos) ? win.substr(pos) : win.substr(pos, nl - pos));
                if (nl == std::string_view::npos) {
                    break;
                }
                pos = nl + 1U;
            }
            for (size_t i = 0; i + 2U < lines.size(); ++i) {
                if (lines[i].find("lea    rdi,[rbp-") != std::string_view::npos
                    && lines[i + 1U].find("lea    rsi,[rbp-") != std::string_view::npos
                    && lines[i + 2U].find("call   ") != std::string_view::npos) {
                    return true;
                }
            }
            return false;
        };

        const size_t p1 = disRes.stdoutText.find("0x5a71c3");
        ASSERT_NE(p1, std::string::npos) << "expected entry sentinel 0x5a71c3 in zero_heap_proof";
        const size_t p2 = disRes.stdoutText.rfind("0x5a71c3");
        ASSERT_NE(p2, std::string::npos) << "expected exit sentinel 0x5a71c3 in zero_heap_proof";
        ASSERT_GT(p2, p1) << "expected distinct entry and exit sentinels 0x5a71c3 in zero_heap_proof";
        const std::string_view promoWin(disRes.stdoutText.data() + p1, p2 - p1);
        EXPECT_NE(promoWin.find("lea    rdx,[rbp-"), std::string_view::npos)
            << "expected stack_buf_ptr in rdx for rt.vec_push_slot_stack:\n"
            << promoWin;
        EXPECT_TRUE(hasAdjacentStackDrop(promoWin)) << "expected adjacent lea rdi/lea rsi/call for rt.drop_buf_stack:\n"
                                                    << promoWin;

        const size_t e1 = disRes.stdoutText.find("0x6b82d4");
        ASSERT_NE(e1, std::string::npos) << "expected entry sentinel 0x6b82d4 in escape_control";
        const size_t e2 = disRes.stdoutText.rfind("0x6b82d4");
        ASSERT_NE(e2, std::string::npos) << "expected exit sentinel 0x6b82d4 in escape_control";
        ASSERT_GT(e2, e1) << "expected distinct entry and exit sentinels 0x6b82d4 in escape_control";
        const std::string_view escWin(disRes.stdoutText.data() + e1, e2 - e1);
        EXPECT_EQ(escWin.find("lea    rdx,[rbp-"), std::string_view::npos)
            << "escaping Vec must not pass a stack buffer to vec_push_slot_stack:\n"
            << escWin;
        EXPECT_FALSE(hasAdjacentStackDrop(escWin)) << "escaping Vec must not pass a stack buffer to drop_buf_stack:\n"
                                                   << escWin;
    }
    if (StriaTest::hasExecutableInPath("strace")) {
        const ProcResult traceRes = runCommand({"strace", "-e", "trace=mmap,munmap", zhNatBin.string()});
        if (traceRes.exitCode == 0 && traceRes.stderrText.find("exited with 0") != std::string::npos) {
            EXPECT_EQ(traceRes.stderrText.find("mmap("), std::string::npos)
                << "expected zero mmap heap allocations in native zero_heap_proof:\n"
                << traceRes.stderrText;
        }
    }
}

#if defined(__linux__)
TEST(NativePerfParityTest, IndependentForAndTableParEachWorkstealingParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_par_ws");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kParSrc = R"(module par_ws_test

table Particle {
    px: f32,
    vx: f32,
    energy: u64,
}

fn mix_u64(x: u64, salt: u64) -> u64 {
    var v = x ^ salt
    v = (v ^ (v >> 30u64)) *% 0xbf58476d1ce4e5b9u64
    v = (v ^ (v >> 27u64)) *% 0x94d049bb133111ebu64
    v ^ (v >> 31u64)
}

fn transform_row(inout row: Vec[u64], salt: u64) {
    var row_sl = Vec.as_mut_slice(inout row)
    independent for inout cell in row_sl {
        cell = mix_u64(cell, salt)
    }
}

fn sroa_len_capture_helper(
    s0: view [u64],
    s1: view [u64],
    s2: view [f32],
    inout out_v: Vec[u64],
) -> u64 {
    let n0 = Slice.len(s0)
    let n1 = Slice.len(s1)
    let n2 = Slice.len(s2)
    let k0 = u64.from(n0) +% 11u64
    let k1 = u64.from(n1) +% 23u64
    let k2 = u64.from(n2) +% 37u64
    let k3 = k0 ^ k1
    let k4 = k1 ^ k2
    let k5 = k2 ^ k0
    let k6 = k3 +% k4
    let k7 = k4 +% k5
    var out_sl = Vec.as_mut_slice(inout out_v)
    independent for inout x in out_sl {
        x = x ^ u64.from(n0) ^ u64.from(n1) ^ u64.from(n2) ^ k0 ^ k1 ^ k2 ^ k3 ^ k4 ^ k5 ^ k6 ^ k7
    }
    u64.from(n0 + n1 + n2) ^ k6 ^ k7
}

fn fnv_u64(xs: view [u64]) -> u64 {
    var h: u64 = 14695981039346656037u64
    for i in 0usize..Slice.len(xs) {
        h = (h ^ xs[i]) *% 1099511628211u64
    }
    h
}

fn fnv_f32(xs: view [f32]) -> u64 {
    var h: u64 = 14695981039346656037u64
    for i in 0usize..Slice.len(xs) {
        let bits = bitcast.[u32](xs[i])
        h = (h ^ u64.from(bits)) *% 1099511628211u64
    }
    h
}

fn main() -> i32 needs Alloc, Tasks {
    // 1. Large float slice transform with captured scalars, inner loop, and continue.
    let n: usize = 32768usize
    var dst_f = Vec.[f32].with_capacity(n)
    Vec.resize(inout dst_f, n, 0.0f32)
    for i in 0usize..n {
        dst_f[i] = f32.from(i32.trunc(i % 997usize)) * 0.25f32 - 50.0f32
    }
    let alpha: f32 = 1.75f32
    let beta: f32 = 12.5f32
    var dst_m1 = Vec.as_mut_slice(inout dst_f)
    independent for inout x in dst_m1 {
        if x < -45.0f32 {
            x = x + 1.0f32
            continue
        }
        var acc = x * alpha + beta
        for _ in 0u32..4u32 {
            acc = acc * 0.995f32 + 0.125f32
        }
        x = acc
    }

    // 2. Slice `independent for inout` wrap-around (same shape as boids).
    let world_w: f32 = 100.0f32
    var dst_m2 = Vec.as_mut_slice(inout dst_f)
    independent for inout x in dst_m2 {
        if x < 0.0f32 {
            x = x + world_w
            if x >= world_w {
                x = 0.0f32
            }
        } else if x >= world_w {
            x = x - world_w
            if x >= world_w {
                x = 0.0f32
            }
        }
    }

    // 3. Large integer Vec transform calling a pure Stria helper.
    var ints = Vec.[u64].with_capacity(n)
    Vec.resize(inout ints, n, 0u64)
    for i in 0usize..n {
        ints[i] = u64.from(i)
    }
    let salt: u64 = 0x9e3779b97f4a7c15u64
    var ints_m1 = Vec.as_mut_slice(inout ints)
    independent for inout v in ints_m1 {
        v = mix_u64(v, salt)
    }

    // 4. Nested 2D `independent for` runs the inner loop serially without deadlock.
    let rows: usize = 32usize
    let cols: usize = 128usize
    var grid = Vec.[Vec[u64]].with_capacity(rows)
    for r in 0usize..rows {
        var row_v = Vec.[u64].with_capacity(cols)
        Vec.resize(inout row_v, cols, 0u64)
        for c in 0usize..cols {
            row_v[c] = u64.from(r * 1000usize + c)
        }
        Vec.push(inout grid, move row_v)
    }
    let grid_salt: u64 = 0x12345678u64
    var grid_sl = Vec.as_mut_slice(inout grid)
    independent for inout row in grid_sl {
        transform_row(inout row, grid_salt)
    }
    var grid_hash: u64 = 14695981039346656037u64
    for r in 0usize..rows {
        for c in 0usize..cols {
            grid_hash = (grid_hash ^ grid[r][c]) *% 1099511628211u64
        }
    }

    // 5. Edge cases cover tiny loops, empty ranges, single elements, and signed or offset ranges.
    var tiny = [10u64, 20u64, 30u64, 40u64]
    let k_mul: u64 = 3u64
    independent for inout v in tiny {
        v = v * k_mul
    }
    var single_arr = [42u64]
    independent for inout v in single_arr {
        v = v + 8u64
    }
    var ro_buf = Vec.[u64].with_capacity(512usize)
    Vec.resize(inout ro_buf, 512usize, 0u64)
    for i in 0usize..256usize {
        ro_buf[i] = u64.from(i) + 72u64
    }
    for i in 300usize..500usize {
        ro_buf[i] = u64.from(i * 3usize + 1usize)
    }
    let ro_v = Vec.as_slice(ro_buf)
    let empty_a: usize = 10usize
    let empty_b: usize = 10usize
    let empty_lo: usize = 5usize
    independent for _ in empty_a..empty_b {
        assert(false)
    }
    independent for _ in empty_a..empty_lo {
        assert(false)
    }
    let neg_hi: i64 = -2i64
    let neg_lo: i64 = -10i64
    independent for _ in neg_hi..neg_lo {
        assert(false)
    }
    // Single-element inclusive range.
    let single_ran = Atomic.new(0u32)
    independent for i in 7usize..=7usize {
        assert(i == 7usize)
        Atomic.store(single_ran, 1u32, .release)
    }
    assert(Atomic.load(single_ran, .acquire) == 1u32)
    // Verify negative inclusive range -128..=127 against ro_v.
    let neg_ran = Atomic.new(0u32)
    independent for v in -128i64..=127i64 {
        let slot = usize.from(v + 128i64)
        assert(ro_v[slot] == u64.from(v + 200i64))
        if v == 127i64 {
            Atomic.store(neg_ran, 1u32, .release)
        }
    }
    assert(Atomic.load(neg_ran, .acquire) == 1u32)
    // Verify non-zero start exclusive range 300..500 against ro_v.
    let nz_ran = Atomic.new(0u32)
    independent for i in 300usize..500usize {
        assert(ro_v[i] == u64.from(i * 3usize + 1usize))
        if i == 499usize {
            Atomic.store(nz_ran, 1u32, .release)
        }
    }
    assert(Atomic.load(nz_ran, .acquire) == 1u32)

    // 6. Table.par_each with sparse tombstones, captured scalar, and early lambda return.
    let tn: usize = 4096usize
    var tbl = Particle.new(tn)
    var ids = Vec.[Id[Particle]].with_capacity(tn)
    for i in 0usize..tn {
        let id = Table.insert(inout tbl, Particle.{
            px: f32.from(i32.trunc(i % 251usize)),
            vx: 1.5f32,
            energy: u64.from(i + 1usize),
        })
        Vec.push(inout ids, id)
    }
    for i in 0usize..tn {
        if (i % 7usize) == 0usize {
            let _ = Table.remove(inout tbl, ids[i])
        }
    }
    let dt: f32 = 0.5f32
    Table.par_each(inout tbl.col.px, in tbl.col.vx, inout tbl.col.energy, par |idx, inout p, v, inout e| {
        if (idx % 13usize) == 0usize {
            return
        }
        p = p + (v * dt)
        e = mix_u64(e, u64.from(idx))
    })
    var tbl_hash: u64 = 14695981039346656037u64
    Table.each(in tbl.col.px, in tbl.col.energy, |idx, p, e| {
        let pb = u64.from(bitcast.[u32](p))
        tbl_hash = (tbl_hash ^ (u64.from(idx) ^ pb ^ e)) *% 1099511628211u64
    })

    // 7. Sequential reuse of the same worker pool across another parallel loop.
    let salt2: u64 = 0x517cc1b727220a95u64
    var ints_m2 = Vec.as_mut_slice(inout ints)
    independent for inout v in ints_m2 {
        v = mix_u64(v, salt2)
    }

    // 8. Capture virtual SROA Slice.len aliases under high register pressure inside independent for.
    let sroa_len_hash = sroa_len_capture_helper(
        Vec.as_slice(ro_buf),
        Slice.as_view(tiny),
        Vec.as_slice(dst_f),
        inout ints,
    )

    io.println(fnv_f32(Vec.as_slice(dst_f)))
    io.println(fnv_u64(Vec.as_slice(ints)))
    io.println(grid_hash)
    io.println(tiny[0usize] + tiny[1usize] + tiny[2usize] + tiny[3usize] + single_arr[0usize])
    io.println(tbl_hash)
    io.println(sroa_len_hash)
    0
}
)";

    const auto srcPath = guard.path() / "par_ws.stria";
    const auto natBin = guard.path() / "par_ws_native";
    const auto cBin = guard.path() / "par_ws_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kParSrc));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;
    EXPECT_TRUE(cBuild.stderrText.empty()) << cBuild.stderrText;

    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText) << "multi-core native output diverged from C11 reference";

    const int allowedCpu = findFirstAllowedCpu();
    if (allowedCpu >= 0 && StriaTest::hasExecutableInPath("taskset")) {
        const ProcResult singleCoreRun = runCommand({"taskset", "-c", std::to_string(allowedCpu), natBin.string()});
        ASSERT_EQ(singleCoreRun.exitCode, 0) << singleCoreRun.stderrText;
        EXPECT_TRUE(singleCoreRun.stderrText.empty()) << singleCoreRun.stderrText;
        EXPECT_EQ(singleCoreRun.stdoutText, cRun.stdoutText) << "single-core taskset native output diverged from C11";
    }

    // Verify the parallel binary emits lock xadd work-stealing and a non-parallel binary omits the pool entirely.
    constexpr std::string_view kPlainSrc = R"(module plain_no_par
fn main() -> i32 {
    var acc: i32 = 0
    for i in 0..100 {
        acc = acc + i
    }
    if acc == 4950 { 0 } else { 1 }
}
)";
    const auto plainSrc = guard.path() / "plain.stria";
    const auto plainBin = guard.path() / "plain_native";
    ASSERT_TRUE(StriaTest::writeTextFile(plainSrc, kPlainSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult plainBuild =
            runCommand({selfHost->native.string(), "build-native", plainSrc.string(), "-o", plainBin.string()});
        ASSERT_EQ(plainBuild.exitCode, 0) << plainBuild.stderrText;
        EXPECT_TRUE(plainBuild.stderrText.empty()) << plainBuild.stderrText;
    }

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult parDis = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(parDis.exitCode, 0) << parDis.stderrText;
        EXPECT_NE(parDis.stdoutText.find("lock xadd QWORD PTR"), std::string::npos)
            << "expected 64-bit lock xadd work-stealing in parallel native binary";
        EXPECT_NE(parDis.stdoutText.find("0xd0f00"), std::string::npos)
            << "expected Linux clone thread flags with CLONE_SETTLS in parallel native binary";

        const ProcResult plainDis = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                                "-M", "intel", "--adjust-vma=0x400000", plainBin.string()});
        ASSERT_EQ(plainDis.exitCode, 0) << plainDis.stderrText;
        EXPECT_EQ(plainDis.stdoutText.find("0x50f00"), std::string::npos)
            << "non-parallel binary must not emit Linux worker pool runtime";
        EXPECT_EQ(plainDis.stdoutText.find("0xd0f00"), std::string::npos)
            << "non-parallel binary must not emit Linux worker pool runtime with CLONE_SETTLS";
        EXPECT_EQ(plainDis.stdoutText.find("lock xadd QWORD PTR"), std::string::npos)
            << "non-parallel binary must not emit work-stealing lock xadd";
    }
}

#endif // defined(__linux__)

TEST(NativePerfParityTest, FreeBsdParallelLoopsFallbackSeriallyWithoutLinuxClone)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_fbsd_par_fallback");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kFbsdParSrc = R"(module fbsd_par

table Item {
    val: i64,
}

fn main() -> i32 needs Alloc, Tasks {
    var xs = Vec.[i64].with_capacity(256usize)
    Vec.resize(inout xs, 256usize, 1i64)
    var sl = Vec.as_mut_slice(inout xs)
    independent for i in 0usize..256usize {
        sl[i] = i64.from(i) * 2i64
    }
    independent for inout x in sl {
        x = x + 1i64
    }
    var tbl = Item.new(128usize)
    for i in 0usize..128usize {
        let _ = Table.push(inout tbl, Item.{ val: i64.from(i) })
    }
    Table.par_each(inout tbl.col.val, par |_, inout v| {
        v = v * 3i64
    })
    var sum: i64 = 0i64
    Table.each(in tbl.col.val, |_, v| {
        sum = sum + v
    })
    if (sl[10usize] == 21i64) and (sum == 24384i64) { 0 } else { 1 }
}
)";
    const auto srcPath = guard.path() / "fbsd_par.stria";
    const auto outPath = guard.path() / "fbsd_par.elf";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kFbsdParSrc));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes =
            runCommand({selfHost->native.string(), "build-native", "--target=x86_64-freebsd-elf", srcPath.string(),
                        "-o", outPath.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << buildRes.stderrText;
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;
    }

    std::string elfBytes;
    ASSERT_TRUE(readFileBytes(outPath, elfBytes));
    ASSERT_GE(elfBytes.size(), 64U);
    EXPECT_EQ(static_cast<unsigned char>(elfBytes[0]), 0x7FU);
    EXPECT_EQ(elfBytes[1], 'E');
    EXPECT_EQ(elfBytes[2], 'L');
    EXPECT_EQ(elfBytes[3], 'F');
    EXPECT_EQ(static_cast<unsigned char>(elfBytes[7]), 9U) << "expected ELFOSABI_FREEBSD (9)";

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", outPath.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        EXPECT_EQ(disRes.stdoutText.find("0x50f00"), std::string::npos)
            << "FreeBSD ELF must never emit Linux CLONE_THREAD flags";
        EXPECT_EQ(disRes.stdoutText.find("0xd0f00"), std::string::npos)
            << "FreeBSD ELF must never emit Linux CLONE_THREAD | CLONE_SETTLS flags";
        EXPECT_EQ(disRes.stdoutText.find("lock xadd QWORD PTR"), std::string::npos)
            << "FreeBSD ELF must fall back serially without Linux work-stealing runtime";
    }
}

#if defined(__linux__)
TEST(NativePerfParityTest, ParallelLoopRejectsUnsafeDropAndWithAllocCallees)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_par_unsafe_callee");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    constexpr std::string_view kUnsafeCalleeSrc = R"(module par_unsafe_callee

import std/mem as mem

fn use_with_alloc_indirect(inout fba: mem.FixedBufferAllocator) {
    with Alloc = fba {
        var tmp = Vec.[u64].with_capacity(8usize)
        Vec.push(inout tmp, 42u64)
        Vec.push(inout tmp, 99u64)
    }
}

fn wrap_with_alloc(inout fba: mem.FixedBufferAllocator) {
    use_with_alloc_indirect(inout fba)
}

fn mutate_and_drop_vec(inout row: Vec[u64]) {
    let _ = Vec.pop(inout row)
    Vec.clear(inout row)
}

fn local_drop_helper(inout v: u64) {
    var empty_v = Vec.[u64].new()
    var empty_s = String.new()
    v = v + u64.from(Vec.len(empty_v)) + u64.from(String.len(empty_s)) + 1u64
}

fn main() -> i32 needs Alloc {
    let n: usize = 128usize
    var allocs = Vec.[mem.FixedBufferAllocator].with_capacity(n)
    for _ in 0usize..n {
        Vec.push(inout allocs, mem.FixedBufferAllocator.new(4096usize))
    }
    var alloc_sl = Vec.as_mut_slice(inout allocs)
    independent for inout fba in alloc_sl {
        wrap_with_alloc(inout fba)
    }

    var rows = Vec.[Vec[u64]].with_capacity(n)
    for i in 0usize..n {
        var r = Vec.[u64].with_capacity(4usize)
        Vec.push(inout r, u64.from(i))
        Vec.push(inout r, u64.from(i + 1usize))
        Vec.push(inout rows, move r)
    }
    var rows_sl = Vec.as_mut_slice(inout rows)
    independent for inout row in rows_sl {
        mutate_and_drop_vec(inout row)
    }

    var nums = Vec.[u64].with_capacity(n)
    Vec.resize(inout nums, n, 10u64)
    var nums_sl = Vec.as_mut_slice(inout nums)
    independent for inout x in nums_sl {
        local_drop_helper(inout x)
    }

    var total: u64 = 0u64
    for i in 0usize..n {
        total = total + nums[i] + u64.from(Vec.len(rows[i]))
    }
    io.println(total)
    0
}
)";

    const auto srcPath = guard.path() / "unsafe_callee.stria";
    const auto natBin = guard.path() / "unsafe_callee_native";
    const auto cBin = guard.path() / "unsafe_callee_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kUnsafeCalleeSrc));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;
    EXPECT_TRUE(cBuild.stderrText.empty()) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        EXPECT_EQ(disRes.stdoutText.find("0x50f00"), std::string::npos)
            << "unsafe callees must fall back serially and omit the worker pool";
        EXPECT_EQ(disRes.stdoutText.find("0xd0f00"), std::string::npos)
            << "unsafe callees must fall back serially and omit the worker pool with CLONE_SETTLS";
        EXPECT_EQ(disRes.stdoutText.find("lock xadd QWORD PTR"), std::string::npos)
            << "unsafe callees must fall back serially and omit work-stealing";
    }
}

#endif // defined(__linux__)

TEST(NativePerfParityTest, DeadFunctionStrippingPreservesAllLiveRootsAndObjectExports)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_dce_roots");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kExecSrc = R"(module dce_roots

const DEAD_CONST_TABLE: [u8; 16] = [
    'D', 'E', 'A', 'D', '_', 'C', 'O', 'N',
    'S', 'T', '_', '8', '8', '2', '2', '!',
]

const LIVE_CONST_TABLE: [u8; 16] = [
    'L', 'I', 'V', 'E', '_', 'C', 'O', 'N',
    'S', 'T', '_', '7', '7', '1', '1', '!',
]

view struct CallbackHolder {
    cb: fn(i32) -> i32,
}

struct Item {
    base: i32,
}

trait Scorer {
    fn score(in self: Self, bonus: i32) -> i32
}

impl Scorer for Item {
    fn score(in self: Self, bonus: i32) -> i32 {
        let s = "LIVE_TRAIT_6606"
        self.base + bonus + i32.trunc(Slice.len(s)) + i32.from(s[0usize])
    }
}

fn dead_private_helper(x: i32) -> i32 {
    let s = "DEAD_FN_SENTINEL_7711"
    x + dead_generic.[i32](1) + i32.trunc(Slice.len(s)) + i32.from(DEAD_CONST_TABLE[0usize])
}

fn dead_generic[T](x: T) -> T {
    let _ = "DEAD_GENERIC_SENTINEL_9900"
    x
}

fn direct_live(x: i32) -> i32 {
    let s = "LIVE_DIRECT_1101"
    x + i32.trunc(Slice.len(s)) + i32.from(s[0usize]) + i32.from(LIVE_CONST_TABLE[0usize])
}

fn fnptr_live(x: i32) -> i32 {
    let s = "LIVE_FNPTR_2202"
    x + i32.trunc(Slice.len(s)) + i32.from(s[0usize])
}

fn fnptr_field_live(x: i32) -> i32 {
    let s = "LIVE_FIELD_FNPTR_3303"
    x + i32.trunc(Slice.len(s)) + i32.from(s[0usize])
}

fn closure_target(x: i32) -> i32 {
    let s = "LIVE_CLOSURE_4404"
    x + i32.trunc(Slice.len(s)) + i32.from(s[0usize])
}

fn generic_live[T](x: T, tag: i32) -> (T, i32) {
    let s = "LIVE_GENERIC_5505"
    (x, tag + i32.trunc(Slice.len(s)) + i32.from(s[0usize]))
}

fn apply_scorer[S: Scorer](in s: S, bonus: i32) -> i32 {
    S.score(in s, bonus)
}

fn main() -> i32 {
    let a = direct_live(10)
    let fp: fn(i32) -> i32 = fnptr_live
    let b = fp(20)
    let holder = CallbackHolder.{ cb: fnptr_field_live }
    let c = (holder.cb)(30)
    let bias = 5
    let clos = |v: i32| -> i32 { closure_target(v + bias) }
    let d = clos(40)
    let (_, e) = generic_live.[i64](99i64, 50)
    let it = Item.{ base: 60 }
    let f = apply_scorer(in it, 7)
    io.println(a + b + c + d + e + f)
    0
}
)";

    constexpr std::string_view kTinySrc = R"(module tiny_exec
fn main() -> i32 {
    0
}
)";

    constexpr std::string_view kLibSrc = R"(module dce_obj_lib

fn dead_obj_helper() -> i32 {
    let s = "DEAD_OBJ_PRIV_9933"
    i32.trunc(Slice.len(s))
}

fn live_obj_helper(x: i32) -> i32 {
    let s = "LIVE_OBJ_PRIV_4411"
    x + i32.trunc(Slice.len(s)) + (i32.from(s[0usize]) & 1)
}

pub fn api_add(a: i32, b: i32) -> i32 {
    live_obj_helper(a) + b
}

pub fn api_mul(a: i32, b: i32) -> i32 {
    a * b
}
)";

    const auto execSrc = guard.path() / "dce_roots.stria";
    const auto execNat = guard.path() / "dce_roots_nat";
    const auto execC = guard.path() / "dce_roots_c";
    const auto tinySrc = guard.path() / "tiny.stria";
    const auto tinyNat = guard.path() / "tiny_nat";
    const auto libSrc = guard.path() / "dce_obj_lib.stria";
    const auto libObj = guard.path() / "dce_obj_lib.o";
    const auto libAr = guard.path() / "libdce_obj_lib.a";
    ASSERT_TRUE(StriaTest::writeTextFile(execSrc, kExecSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tinySrc, kTinySrc));
    ASSERT_TRUE(StriaTest::writeTextFile(libSrc, kLibSrc));

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult execBuild =
            runCommand({selfHost->native.string(), "build-native", execSrc.string(), "-o", execNat.string()});
        ASSERT_EQ(execBuild.exitCode, 0) << execBuild.stderrText;
        EXPECT_TRUE(execBuild.stderrText.empty()) << execBuild.stderrText;

        const ProcResult tinyBuild =
            runCommand({selfHost->native.string(), "build-native", tinySrc.string(), "-o", tinyNat.string()});
        ASSERT_EQ(tinyBuild.exitCode, 0) << tinyBuild.stderrText;
        EXPECT_TRUE(tinyBuild.stderrText.empty()) << tinyBuild.stderrText;

        const ProcResult objBuild = runCommand(
            {selfHost->native.string(), "build-native", libSrc.string(), "--emit-obj", "-o", libObj.string()});
        ASSERT_EQ(objBuild.exitCode, 0) << objBuild.stderrText;
        EXPECT_TRUE(objBuild.stderrText.empty()) << objBuild.stderrText;

        const ProcResult arBuild = runCommand(
            {selfHost->native.string(), "build-native", libSrc.string(), "--emit-staticlib", "-o", libAr.string()});
        ASSERT_EQ(arBuild.exitCode, 0) << arBuild.stderrText;
        EXPECT_TRUE(arBuild.stderrText.empty()) << arBuild.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", execSrc.string(), "-o", execC.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;
    const ProcResult natRun = runCommand({execNat.string()});
    const ProcResult cRun = runCommand({execC.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_EQ(natRun.exitCode, cRun.exitCode);
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    std::string execBytes;
    ASSERT_TRUE(readFileBytes(execNat, execBytes));
    EXPECT_EQ(execBytes.find("DEAD_FN_SENTINEL_7711"), std::string::npos);
    EXPECT_EQ(execBytes.find("DEAD_CONST_8822!"), std::string::npos);
    EXPECT_EQ(execBytes.find("DEAD_GENERIC_SENTINEL_9900"), std::string::npos);
    EXPECT_NE(execBytes.find("LIVE_CONST_7711!"), std::string::npos);
    EXPECT_NE(execBytes.find("LIVE_DIRECT_1101"), std::string::npos);
    EXPECT_NE(execBytes.find("LIVE_FNPTR_2202"), std::string::npos);
    EXPECT_NE(execBytes.find("LIVE_FIELD_FNPTR_3303"), std::string::npos);
    EXPECT_NE(execBytes.find("LIVE_CLOSURE_4404"), std::string::npos);
    EXPECT_NE(execBytes.find("LIVE_GENERIC_5505"), std::string::npos);
    EXPECT_NE(execBytes.find("LIVE_TRAIT_6606"), std::string::npos);

    // A minimal executable stays compact with dead functions stripped.
    const ProcResult tinyRun = runCommand({tinyNat.string()});
    ASSERT_EQ(tinyRun.exitCode, 0) << tinyRun.stderrText;
    std::string tinyBytes;
    ASSERT_TRUE(readFileBytes(tinyNat, tinyBytes));
    EXPECT_LE(tinyBytes.size(), 16384U);

    // Object and staticlib outputs strip dead private helpers while preserving all pub APIs.
    std::string objBytes;
    std::string arBytes;
    ASSERT_TRUE(readFileBytes(libObj, objBytes));
    ASSERT_TRUE(readFileBytes(libAr, arBytes));
    EXPECT_EQ(objBytes.find("DEAD_OBJ_PRIV_9933"), std::string::npos);
    EXPECT_EQ(arBytes.find("DEAD_OBJ_PRIV_9933"), std::string::npos);
    EXPECT_NE(objBytes.find("LIVE_OBJ_PRIV_4411"), std::string::npos);
    EXPECT_NE(arBytes.find("LIVE_OBJ_PRIV_4411"), std::string::npos);

    const auto compilers = StriaTest::detectCCompilers();
    if (!compilers.empty()) {
        constexpr std::string_view kDriverC = R"(
#include <stdio.h>
extern int api_add(int a, int b);
extern int api_mul(int a, int b);
int main(void) {
    int r1 = api_add(10, 5);
    int r2 = api_mul(6, 7);
    if (r1 != 33 || r2 != 42) {
        fprintf(stderr, "unexpected results: %d %d\n", r1, r2);
        return 1;
    }
    return 0;
}
)";
        const auto driverPath = guard.path() / "driver.c";
        const auto linkedObj = guard.path() / "linked_obj";
        const auto linkedAr = guard.path() / "linked_ar";
        ASSERT_TRUE(StriaTest::writeTextFile(driverPath, kDriverC));
        const std::string& cc = compilers.front();

        const ProcResult linkObjRes =
            runCommand({cc, "-std=c11", driverPath.string(), libObj.string(), "-o", linkedObj.string()});
        ASSERT_EQ(linkObjRes.exitCode, 0) << linkObjRes.stderrText;
        const ProcResult runObjRes = runCommand({linkedObj.string()});
        ASSERT_EQ(runObjRes.exitCode, 0) << runObjRes.stderrText;

        const ProcResult linkArRes =
            runCommand({cc, "-std=c11", driverPath.string(), libAr.string(), "-o", linkedAr.string()});
        ASSERT_EQ(linkArRes.exitCode, 0) << linkArRes.stderrText;
        const ProcResult runArRes = runCommand({linkedAr.string()});
        ASSERT_EQ(runArRes.exitCode, 0) << runArRes.stderrText;
    }
}

TEST(NativePerfParityTest, SmallHelperInliningParityAffineDropsAndEvalOrder)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_inline_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kInlineParitySrc = R"(module inline_parity
import std/mem as mem

@flat
struct SpanLike {
    file: u32,
    off: u32,
    len: u32,
}

struct Bag {
    kinds: Vec[u8],
    vals: Vec[u32],
    tag: String,
}

struct Counter {
    ticks: i32,
    total: i32,
}

fn bag_len(in b: Bag) -> usize {
    Vec.len(b.vals)
}

fn bag_kind_of(in b: Bag, idx: u32) -> u8 {
    let i = usize.from(idx)
    if i >= Vec.len(b.kinds) {
        return 0u8
    }
    b.kinds[i]
}

fn bag_val_of(in b: Bag, idx: u32) -> u32 {
    let i = usize.from(idx)
    if i >= Vec.len(b.vals) {
        return 0u32
    }
    b.vals[i]
}

fn bag_span(in b: Bag, idx: u32) -> SpanLike {
    let i = usize.from(idx)
    if i >= Vec.len(b.vals) {
        return SpanLike.{ file: 0u32, off: 0u32, len: 0u32 }
    }
    SpanLike.{ file: 1u32, off: b.vals[i], len: u32.from(b.kinds[i]) }
}

fn bag_tag_str(in b: Bag) -> Str {
    String.as_str(b.tag)
}

fn bag_push_item(inout b: Bag, k: u8, v: u32) needs Alloc {
    Vec.push(inout b.kinds, k)
    Vec.push(inout b.vals, v)
}

fn bump_counter(inout c: Counter, delta: i32) -> i32 {
    c.ticks = c.ticks + 1
    c.total = c.total + delta
    c.ticks * 100 + delta
}

fn combine_twice(x: i32, y: i32) -> i32 {
    (x * 3 + x) + (y * 5 + y)
}

fn take_owned_string_len(s: String, early: bool) -> usize {
    if early {
        return String.len(s) + 100usize
    }
    String.len(s)
}

fn take_owned_vec_first(v: Vec[u32]) -> u32 {
    if Vec.len(v) == 0usize {
        return 777u32
    }
    v[0usize] + u32.trunc(Vec.len(v))
}

fn fact_rec(n: u64) -> u64 {
    if n <= 1u64 {
        return 1u64
    }
    n * fact_rec(n - 1u64)
}

fn is_even_rec(n: u32) -> bool {
    if n == 0u32 {
        return true
    }
    is_odd_rec(n - 1u32)
}

fn is_odd_rec(n: u32) -> bool {
    if n == 0u32 {
        return false
    }
    is_even_rec(n - 1u32)
}

fn hot_bag_scan(in b: Bag) -> u64 {
    var acc: u64 = 0x51a9d1u64
    let n = bag_len(in b)
    for i in 0usize..n {
        let k = bag_kind_of(in b, u32.trunc(i))
        let v = bag_val_of(in b, u32.trunc(i))
        acc = acc +% (u64.from(v) *% (u64.from(k) +% 1u64))
    }
    acc ^ 0x51a9d1u64
}

fn hot_span_scan(in b: Bag) -> u64 {
    var acc: u64 = 0x63b7e2u64
    for j in 0u32..2u32 {
        let idx = if j == 0u32 { 4u32 } else { 99u32 }
        let sp = bag_span(in b, idx)
        acc = acc +% u64.from(sp.file + sp.off + sp.len)
    }
    acc ^ 0x63b7e2u64
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.new()
    var sum_all: u64 = 0u64
    with Alloc = ta {
        var b = Bag.{
            kinds: Vec.[u8].new(),
            vals: Vec.[u32].new(),
            tag: String.from_str("inline_tag_ok"),
        }
        for i in 0u32..16u32 {
            bag_push_item(inout b, u8.trunc((i % 5u32) + 1u32), i * 10u32 + 3u32)
        }
        sum_all = sum_all +% hot_bag_scan(in b)
        sum_all = sum_all +% hot_span_scan(in b)
        sum_all = sum_all +% u64.from(Slice.len(bag_tag_str(in b)))

        // Side-effecting argument evaluation order must evaluate each argument once, left to right.
        var ctr = Counter.{ ticks: 0, total: 0 }
        let eval_res = combine_twice(bump_counter(inout ctr, 10), bump_counter(inout ctr, 20))
        assert(ctr.ticks == 2)
        assert(ctr.total == 30)
        sum_all = sum_all +% u64.from(eval_res)

        // By-value affine String and Vec helpers inline in loops and drop cleanly on normal and early returns.
        for iter in 0u32..2u32 {
            let is_early = iter == 1u32
            let s_owned = if is_early {
                String.from_str("hello_affine_early")
            } else {
                String.from_str("hello_affine_normal")
            }
            let slen = take_owned_string_len(move s_owned, is_early)
            var v_owned = Vec.[u32].new()
            if !is_early {
                Vec.push(inout v_owned, 11u32)
                Vec.push(inout v_owned, 22u32)
            }
            let v_res = take_owned_vec_first(move v_owned)
            sum_all = sum_all +% u64.from(slen) +% u64.from(v_res)
        }

        // Recursive and mutually-recursive calls remain cycle-safe.
        sum_all = sum_all +% fact_rec(10u64)
        if is_even_rec(18u32) and (!is_even_rec(19u32)) and is_odd_rec(17u32) {
            sum_all = sum_all +% 1u64
        }
    }

    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count > 0usize)
    assert(st.alloc_count == st.free_count)
    assert(st.live_allocs == 0usize)
    assert(st.live_bytes == 0usize)
    assert(st.peak_bytes > 0usize)
    assert(st.failed_allocs == 0usize)
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)

    io.println(sum_all)
    io.println(st.alloc_count)
    io.println(st.free_count)
    io.println(st.live_allocs)
    io.println(st.live_bytes)
    io.println(st.failed_allocs)
    io.println(mem.TestingAllocator.double_free_count(in ta))
    io.println(mem.TestingAllocator.invalid_free_count(in ta))
    0
}
)";

    const auto srcPath = guard.path() / "inline_parity.stria";
    const auto natBin = guard.path() / "inline_parity_nat";
    const auto cBin = guard.path() / "inline_parity_c";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kInlineParitySrc));

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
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
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_EQ(natRun.exitCode, cRun.exitCode);
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        const size_t p1 = disRes.stdoutText.find("0x51a9d1");
        ASSERT_NE(p1, std::string::npos) << "expected entry sentinel 0x51a9d1 in hot_bag_scan";
        const size_t p2 = disRes.stdoutText.find("0x51a9d1", p1 + 8U);
        ASSERT_NE(p2, std::string::npos) << "expected exit sentinel 0x51a9d1 in hot_bag_scan";
        const std::string_view scanWin(disRes.stdoutText.data() + p1, p2 - p1);
        EXPECT_EQ(scanWin.find("\tcall "), std::string_view::npos)
            << "expected hot_bag_scan getters (bag_len, bag_kind_of, bag_val_of) to inline without call:\n"
            << scanWin;
        EXPECT_EQ(scanWin.find("call   "), std::string_view::npos)
            << "expected hot_bag_scan getters (bag_len, bag_kind_of, bag_val_of) to inline without call:\n"
            << scanWin;
        const size_t s1 = disRes.stdoutText.find("0x63b7e2");
        ASSERT_NE(s1, std::string::npos) << "expected entry sentinel 0x63b7e2 in hot_span_scan";
        const size_t s2 = disRes.stdoutText.find("0x63b7e2", s1 + 8U);
        ASSERT_NE(s2, std::string::npos) << "expected exit sentinel 0x63b7e2 in hot_span_scan";
        const std::string_view spanWin(disRes.stdoutText.data() + s1, s2 - s1);
        EXPECT_EQ(spanWin.find("\tcall "), std::string_view::npos)
            << "expected hot_span_scan to inline bag_span without call:\n"
            << spanWin;
        EXPECT_EQ(spanWin.find("call   "), std::string_view::npos)
            << "expected hot_span_scan to inline bag_span without call:\n"
            << spanWin;
    }
}

TEST(NativePerfParityTest, NativeDceAndInliningSoundnessRegressions)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_dce_inline_regressions");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Multi-file package exercising cross-module deferred DCE, lambda capture reset in std/algo.sort_vec_by,
    // Table.each, match-pattern consts, requires/ensures, and every inliner regalloc/aliasing/drop edge case.
    const auto pkgDir = guard.path() / "reg_pkg";
    const auto pkgSrcDir = pkgDir / "src";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(pkgSrcDir, ec)) << ec.message();

    constexpr std::string_view kManifest = R"(name = "reg_pkg"
version = "0.1.0"
edition = "2026"
)";

    constexpr std::string_view kModHelpers = R"(module helpers

pub const LIVE_MATCH_KEY: u32 = 77u32

pub const LIVE_IMPORTED_CONST: [u8; 16] = [
    'L', 'I', 'V', 'E', '_', 'M', 'O', 'D',
    '_', 'C', 'N', 'S', 'T', '_', '2', '!',
]

pub const DEAD_IMPORTED_CONST: [u8; 16] = [
    'D', 'E', 'A', 'D', '_', 'M', 'O', 'D',
    '_', 'C', 'N', 'S', 'T', '_', '1', '!',
]

pub fn dead_imported_fn() -> u32 {
    let s = "DEAD_IMPORTED_FN_8899"
    u32.trunc(Slice.len(s)) + u32.from(DEAD_IMPORTED_CONST[0usize])
}

// Fully inlined across modules so its out-of-line body is omitted by demand-driven fixup DCE.
pub fn tiny_imported_add(a: u64, b: u64) -> u64 {
    a +% b +% 1u64
}

pub fn contract_guard_check(x: u32) -> bool {
    let s = "LIVE_CONTRACT_FN_3344"
    x < u32.trunc(Slice.len(s)) + 1000u32 + u32.from(s[usize.from(x & 3u32)])
}

pub fn table_each_worker(x: u32) -> u32 {
    let s = "LIVE_TABLE_WORKER_5566"
    x + u32.trunc(Slice.len(s)) + u32.from(s[usize.from(x & 3u32)])
}
)";

    constexpr std::string_view kModMain = R"(module main
import helpers
import std/algo as algo
import std/mem as mem

@flat
@zero_pad
struct Pair2 {
    a: u64,
    b: u64,
}

@flat
@align(64)
struct Aligned64 {
    x: u64,
    y: u64,
}

@flat
struct VecPair {
    first: u64,
    second: u64,
}

struct Bag2 {
    items: Vec[Pair2],
}

table Row {
    val: u32,
    out: u32,
}

enum RegErr {
    Boom,
}

// Extended helper taking a by-value aggregate argument and a scalar argument.
fn sum_pair_and_k(p: Pair2, k: u64) -> u64 {
    p.a +% p.b +% k
}

// Borrowed struct argument followed by a side-effecting argument.
fn bag_item_a(in b: Bag2, idx: usize) -> u64 {
    if idx >= Vec.len(b.items) {
        return 0u64
    }
    b.items[idx].a
}

fn side_idx(inout ticks: u32, raw: usize) -> usize {
    ticks = ticks + 1u32
    raw
}

// Scalar argument followed by Str equality (calls rt.str_eq and clobbers R8/R9).
fn select_on_eq(v: u64, eq: bool) -> u64 {
    if eq {
        v +% 100u64
    } else {
        v +% 7u64
    }
}

// By-value affine String argument followed by a diverging try argument.
fn consume_str_and_num(s: String, n: u64) -> u64 {
    u64.from(String.len(s)) +% n
}

fn may_fail(flag: bool) -> u64 fails RegErr {
    if flag {
        fail .Boom
    }
    19u64
}

fn call_with_diverging_arg(flag: bool) -> u64 needs Alloc fails RegErr {
    let owned = String.from_str("must_drop_on_try_fail_1234567890")
    consume_str_and_num(move owned, may_fail(flag)?)
}

// Aggregate return value compared against a mutating and reallocating RHS.
fn get_pair_elem(in b: Bag2, idx: usize) -> Pair2 {
    b.items[idx]
}

fn push_realloc_and_get(inout b: Bag2, n: u64) -> Pair2 needs Alloc {
    for i in 0u64..16u64 {
        Vec.push(inout b.items, Pair2.{ a: n +% i, b: i })
    }
    Pair2.{ a: 10u64, b: 20u64 }
}

// Over-aligned struct keeps call-clobber recording intact.
fn bump_aligned64(v: Aligned64, delta: u64) -> Aligned64 {
    Aligned64.{ x: v.x +% delta, y: v.y +% delta }
}

// Nested inout use inside tuple and struct literal expressions in an extended helper.
fn bump_u64_inout(inout x: u64, d: u64) -> u64 {
    x = x +% d
    x
}

fn helper_nested_inout(in b: Bag2, seed: u64) -> u64 {
    var local_v = seed
    let t = (bump_u64_inout(inout local_v, 5u64), b.items[0usize].a)
    let vp = VecPair.{ first: bump_u64_inout(inout local_v, 3u64), second: t.0 +% t.1 }
    vp.first +% vp.second +% local_v
}

fn checked_contract_fn(x: u32) -> u32 requires(helpers.contract_guard_check(x)) {
    x + 1u32
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.new()
    var total: u64 = 0u64
    with Alloc = ta {
        // Sorts 75 Strings via deferred imported std/algo.sort_vec and its closure.
        let digits = "0123456789"
        var names = Vec.[String].with_capacity(75usize)
        for i in 0u32..75u32 {
            var s = String.from_str("file_")
            let code = usize.from((i * 37u32 + 13u32) % 75u32)
            let d1 = code / 10usize
            let d2 = code % 10usize
            String.push_str(inout s, Slice.sub(digits, d1, d1 + 1usize))
            String.push_str(inout s, Slice.sub(digits, d2, d2 + 1usize))
            Vec.push(inout names, move s)
        }
        algo.sort_vec.[String](inout names)
        for i in 1usize..Vec.len(names) {
            let a = String.as_str(names[i - 1usize])
            let b = String.as_str(names[i])
            assert((a[5usize] < b[5usize]) or ((a[5usize] == b[5usize]) and (a[6usize] <= b[6usize])))
        }
        total = total +% u64.from(Slice.len(String.as_str(names[0usize]))) +% u64.from(String.as_str(names[74usize])[5usize])

        // Cross-module tiny helper, requires contract, match-pattern const, and Table.each.
        total = total +% helpers.tiny_imported_add(10u64, 20u64)
        total = total +% u64.from(checked_contract_fn(41u32))
        let mk: u32 = 77u32
        let mres = match mk {
            v if v == helpers.LIVE_MATCH_KEY => 55u64 +% u64.from(helpers.LIVE_IMPORTED_CONST[0usize]),
            _ => 0u64,
        }
        total = total +% mres

        var rows = Row.new(4usize)
        let r0 = Table.insert(inout rows, Row.{ val: 10u32, out: 0u32 })
        let r1 = Table.insert(inout rows, Row.{ val: 25u32, out: 0u32 })
        Table.each(in rows.col.val, inout rows.col.out, |_, v, inout o| {
            o = helpers.table_each_worker(v)
        })
        let o0 = match Table.get(in rows, r0) {
            .Some(row) => row.out,
            .None => 0u32,
        }
        let o1 = match Table.get(in rows, r1) {
            .Some(row) => row.out,
            .None => 0u32,
        }
        total = total +% u64.from(o0 + o1)

        // Aggregate arg 0 with a live register scalar arg 1 inside a loop.
        var reg_k: u64 = 11u64
        for i in 0u64..8u64 {
            let p = Pair2.{ a: i +% 1u64, b: i *% 3u64 }
            let r = sum_pair_and_k(p, reg_k)
            reg_k = reg_k +% 2u64
            total = total +% r +% reg_k
        }

        // Borrowed struct arg 0 with an impure call as arg 1.
        var bag = Bag2.{ items: Vec.[Pair2].with_capacity(2usize) }
        Vec.push(inout bag.items, Pair2.{ a: 10u64, b: 20u64 })
        Vec.push(inout bag.items, Pair2.{ a: 30u64, b: 40u64 })
        var ticks: u32 = 0u32
        for i in 0usize..2usize {
            total = total +% bag_item_a(in bag, side_idx(inout ticks, i))
        }
        assert(ticks == 2u32)

        // Scalar arg 0 with Str equality as arg 1 inside a loop.
        let s_lhs = String.from_str("alpha_beta")
        let s_rhs = String.from_str("alpha_beta")
        var keep_v: u64 = 50u64
        for i in 0u64..4u64 {
            let v_arg = keep_v +% i
            total = total +% select_on_eq(v_arg, String.as_str(s_lhs) == String.as_str(s_rhs))
            keep_v = keep_v +% 1u64
        }

        // Affine arg 0 drops cleanly when arg 1 diverges via try.
        for i in 0u32..2u32 {
            let r_val = call_with_diverging_arg(i == 0u32) catch |_| { 5u64 }
            total = total +% r_val
        }

        // Aggregate return value survives RHS reallocation during == comparison.
        let eq_ok = get_pair_elem(in bag, 0usize) == push_realloc_and_get(inout bag, 100u64)
        assert(eq_ok)
        if eq_ok {
            total = total +% 1u64
        }

        // Over-aligned struct inside a loop with live scalar locals.
        var a64 = Aligned64.{ x: 3u64, y: 9u64 }
        var live_a: u64 = 17u64
        var live_b: u64 = 29u64
        for i in 0u64..4u64 {
            a64 = bump_aligned64(a64, i +% 1u64)
            live_a = live_a +% 3u64
            live_b = live_b +% 5u64
        }
        total = total +% a64.x +% a64.y +% live_a +% live_b

        // Nested inout inside tuple and struct expressions in an extended helper.
        for i in 0u64..3u64 {
            total = total +% helper_nested_inout(in bag, i +% 4u64)
        }
    }

    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count > 0usize)
    assert(st.alloc_count == st.free_count)
    assert(st.live_allocs == 0usize)
    assert(st.live_bytes == 0usize)
    assert(st.failed_allocs == 0usize)
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)

    io.println(total)
    io.println(st.live_allocs)
    io.println(st.live_bytes)
    io.println(mem.TestingAllocator.double_free_count(in ta))
    io.println(mem.TestingAllocator.invalid_free_count(in ta))
    0
}
)";

    ASSERT_TRUE(StriaTest::writeTextFile(pkgDir / "stria.toml", kManifest));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgSrcDir / "helpers.stria", kModHelpers));
    ASSERT_TRUE(StriaTest::writeTextFile(pkgSrcDir / "main.stria", kModMain));

    const auto natBin = guard.path() / "reg_pkg_nat";
    const auto cBin = guard.path() / "reg_pkg_c";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", pkgDir.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

        // Also run native `stria lint` on the multi-file package (exercises sort_vec_by in lint).
        const ProcResult lintRes = runCommand({selfHost->native.string(), "lint", pkgDir.string()});
        ASSERT_EQ(lintRes.exitCode, 0) << lintRes.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", pkgDir.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_EQ(natRun.exitCode, cRun.exitCode);
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    std::string natBytes;
    ASSERT_TRUE(readFileBytes(natBin, natBytes));
    EXPECT_EQ(natBytes.find("DEAD_IMPORTED_FN_8899"), std::string::npos);
    EXPECT_EQ(natBytes.find("DEAD_MOD_CNST_1!"), std::string::npos);
    EXPECT_NE(natBytes.find("LIVE_MOD_CNST_2!"), std::string::npos);
    EXPECT_NE(natBytes.find("LIVE_CONTRACT_FN_3344"), std::string::npos);
    EXPECT_NE(natBytes.find("LIVE_TABLE_WORKER_5566"), std::string::npos);
}

TEST(NativePerfParityTest, StructVecOuterRegBorrowingAndCountedForVersioningSoundnessAndDisasm)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_struct_vec_borrow_for");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    constexpr std::string_view kOkSrc = R"(module struct_vec_opt_ok
import std/io as io

struct Columns {
    next_idx: Vec[i32],
    a: Vec[f32],
    b: Vec[f32],
    c: Vec[f32],
    d: Vec[f32],
    marks: Vec[u32],
    flags: Vec[u8],
    tags: Vec[u64],
}

fn fill_and_clear(inout cols: Columns, n: usize, seed: u32) -> u64 {
    for i in 0usize..n {
        cols.marks[i] = 0x13579BDFu32
        cols.flags[i] = 7u8
        cols.tags[i] = 0u64
    }
    var acc: u64 = 0u64
    for i in 0usize..n {
        let v = seed +% u32.trunc(i)
        cols.marks[i] = v
        cols.flags[i] = u8.trunc(v & 0xFFu32)
        cols.tags[i] = u64.from(v) *% 3u64
        acc = acc +% cols.tags[i] +% u64.from(cols.flags[i])
    }
    acc
}

// Saturates outer GP registers around a rotated inner loop with boolean short-circuiting and early break.
fn walk_with_pressure(in cols: Columns, heads: view [i32], limit: u32) -> u64 {
    var total: u64 = 0u64
    var o1: u64 = 11u64
    var o2: u64 = 23u64
    var o3: u64 = 37u64
    var o4: u64 = 53u64
    var o5: u64 = 71u64
    var o6: u64 = 89u64
    let hn = Slice.len(heads)
    for hi in 0usize..hn {
        var cur = heads[hi]
        var seen: u32 = 0u32
        var sum_a: f32 = 0.0f32
        var sum_b: f32 = 0.0f32
        loop {
            if (cur < 0) or (seen >= limit) {
                break
            }
            let j = usize.from(cur)
            cur = cols.next_idx[j]
            let x = cols.a[j] + cols.b[j]
            let y = cols.c[j] - cols.d[j]
            if (x > 0.25f32) and (y < 100.0f32) {
                sum_a = sum_a + x
                sum_b = sum_b + y
                seen = seen + 1u32
                if u64.from(seen) == u64.from(hn) {
                    o1 = o1 +% u64.from(hn)
                }
                if seen == 5u32 {
                    break
                }
            }
        }
        o1 = o1 +% u64.from(seen) +% u64.from(hi)
        o2 = o2 ^ (o1 *% 3u64)
        o3 = o3 +% (o2 >> 1u64)
        o4 = o4 ^ o3
        o5 = o5 +% o4
        o6 = o6 ^ o5
        total = total +% u64.from(bitcast.[u32](sum_a)) +% u64.from(bitcast.[u32](sum_b)) +% o6
    }
    total +% o1 +% o2 +% o3 +% o4 +% o5 +% o6
}

fn main() -> i32 needs Alloc {
    let n: usize = 32usize
    var cols = Columns.{
        next_idx: Vec.[i32].with_capacity(n),
        a: Vec.[f32].with_capacity(n),
        b: Vec.[f32].with_capacity(n),
        c: Vec.[f32].with_capacity(n),
        d: Vec.[f32].with_capacity(n),
        marks: Vec.[u32].with_capacity(n),
        flags: Vec.[u8].with_capacity(n),
        tags: Vec.[u64].with_capacity(n),
    }
    for i in 0usize..n {
        let nxt = if i == 0usize { -1 } else { i32.trunc(i - 1usize) }
        Vec.push(inout cols.next_idx, nxt)
        Vec.push(inout cols.a, f32.from(i) * 0.5f32 + 0.1f32)
        Vec.push(inout cols.b, f32.from(i) * 0.25f32 + 0.2f32)
        Vec.push(inout cols.c, f32.from(i) * 1.5f32)
        Vec.push(inout cols.d, f32.from(i) * 0.125f32)
        Vec.push(inout cols.marks, 0u32)
        Vec.push(inout cols.flags, 0u8)
        Vec.push(inout cols.tags, 0u64)
    }
    io.println(fill_and_clear(inout cols, n, 42u32))
    let heads: [i32; 4] = [31, 15, 7, 3]
    io.println(walk_with_pressure(in cols, Slice.as_view(heads), 4u32))
    io.println(walk_with_pressure(in cols, Slice.as_view(heads), 10u32))
    0
}
)";

    const auto okSrc = guard.path() / "sv_ok.stria";
    const auto okNat = guard.path() / "sv_ok_nat";
    const auto okC = guard.path() / "sv_ok_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(okSrc, kOkSrc));

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", okSrc.string(), "-o", okNat.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;
    }
    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", okSrc.string(), "-o", okC.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({okNat.string()});
    const ProcResult cRun = runCommand({okC.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", okNat.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;
        // Verify versioned counted `for` struct-Vec loop emits direct SIB stores, zero bounds traps, and a 2-byte jne.
        const size_t markPos = disRes.stdoutText.find("0x13579bdf");
        ASSERT_NE(markPos, std::string::npos) << "expected sentinel 0x13579bdf in fill_and_clear";
        const size_t jnePos = disRes.stdoutText.find("\tjne ", markPos);
        ASSERT_NE(jnePos, std::string::npos) << "expected jne back-edge after 0x13579bdf";
        ASSERT_LT(jnePos - markPos, 1800U) << "expected compact fast loop before jne back-edge";
        const size_t fillLen = std::min<size_t>((jnePos - markPos) + 32U, disRes.stdoutText.size() - markPos);
        const std::string_view fillWindow(disRes.stdoutText.data() + markPos, fillLen);
        EXPECT_NE(fillWindow.find("BYTE PTR ["), std::string_view::npos) << fillWindow;
        EXPECT_NE(fillWindow.find("QWORD PTR ["), std::string_view::npos) << fillWindow;
        EXPECT_EQ(fillWindow.find("\tjae "), std::string_view::npos)
            << "expected zero bounds traps inside versioned counted for loop:\n"
            << fillWindow;
        const size_t jneLineStart = disRes.stdoutText.rfind('\n', jnePos);
        ASSERT_NE(jneLineStart, std::string_view::npos);
        const size_t jneLineOff = jneLineStart + 1U;
        const size_t jneLineLen =
            std::min<size_t>((jnePos - jneLineStart) + 16U, disRes.stdoutText.size() - jneLineOff);
        const std::string_view jneLine(disRes.stdoutText.data() + jneLineOff, jneLineLen);
        EXPECT_NE(jneLine.find("\t75 "), std::string_view::npos) << "expected 2-byte rel8 jne back-edge:\n" << jneLine;
    }

    // Regression: counted `for` fallback loop with repeated GVN expression must not read fast-path GVN slots.
    constexpr std::string_view kFallbackGvnSrc = R"(module struct_vec_fallback_gvn
import std/io as io
struct Cols {
    a: Vec[u32],
    b: Vec[u32],
}
fn sum_fallback_gvn(inout c: Cols, n: usize, k: u64) -> u64 {
    var acc: u64 = 0u64
    for i in 0usize..n {
        let g1 = (k *% 7u64) +% 13u64
        let g2 = (k *% 7u64) +% 13u64
        c.a[i] = u32.trunc(g1 +% g2 +% u64.from(i))
        acc = acc +% u64.from(c.a[i])
        if (i + 1usize) == 4usize {
            break
        }
        c.b[i] = c.a[i]
    }
    acc
}
fn main() -> i32 needs Alloc {
    var c = Cols.{ a: Vec.[u32].with_capacity(8usize), b: Vec.[u32].with_capacity(4usize) }
    Vec.resize(inout c.a, 8usize, 0u32)
    Vec.resize(inout c.b, 4usize, 0u32)
    io.println(sum_fallback_gvn(inout c, 8usize, 29u64))
    0
}
)";
    const auto fbGvnSrc = guard.path() / "sv_fb_gvn.stria";
    const auto fbGvnNat = guard.path() / "sv_fb_gvn_nat";
    const auto fbGvnC = guard.path() / "sv_fb_gvn_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(fbGvnSrc, kFallbackGvnSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult b =
            runCommand({selfHost->native.string(), "build-native", fbGvnSrc.string(), "-o", fbGvnNat.string()});
        ASSERT_EQ(b.exitCode, 0) << b.stderrText;
    }
    const ProcResult bFbC = runCommand({STRIA_BIN_PATH, "build", fbGvnSrc.string(), "-o", fbGvnC.string()});
    ASSERT_EQ(bFbC.exitCode, 0) << bFbC.stderrText;
    const ProcResult rFbNat = runCommand({fbGvnNat.string()});
    const ProcResult rFbC = runCommand({fbGvnC.string()});
    ASSERT_EQ(rFbNat.exitCode, 0) << rFbNat.stderrText;
    ASSERT_EQ(rFbC.exitCode, 0) << rFbC.stderrText;
    EXPECT_EQ(rFbNat.stdoutText, rFbC.stdoutText);

    // Fail-closed OOB test: shorter column in counted `for` must fall back to checked loop and trap.
    constexpr std::string_view kShortForSrc = R"(module struct_vec_short_for
struct Cols {
    a: Vec[u32],
    b: Vec[u8],
}
fn zero_both(inout c: Cols, n: usize) {
    for i in 0usize..n {
        c.a[i] = 1u32
        c.b[i] = 2u8
    }
}
fn main() -> i32 needs Alloc {
    var c = Cols.{ a: Vec.[u32].with_capacity(8usize), b: Vec.[u8].with_capacity(4usize) }
    Vec.resize(inout c.a, 8usize, 0u32)
    Vec.resize(inout c.b, 4usize, 0u8)
    zero_both(inout c, 8usize)
    0
}
)";
    const auto shortForSrc = guard.path() / "sv_short_for.stria";
    const auto shortForNat = guard.path() / "sv_short_for_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(shortForSrc, kShortForSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult b =
            runCommand({selfHost->native.string(), "build-native", shortForSrc.string(), "-o", shortForNat.string()});
        ASSERT_EQ(b.exitCode, 0) << b.stderrText;
    }
    const ProcResult rShortFor = runCommand({shortForNat.string()});
    EXPECT_NE(rShortFor.exitCode, 0);
    EXPECT_NE(rShortFor.stderrText.find("stria trap: index out of bounds"), std::string::npos) << rShortFor.stderrText;

    // Fail-closed OOB test: shorter sibling Vec in rotated inner `loop` must fall back to checked loop and trap.
    constexpr std::string_view kShortLoopSrc = R"(module struct_vec_short_loop
struct Cols {
    next_idx: Vec[i32],
    a: Vec[f32],
    b: Vec[f32],
}
fn sum_chain(in c: Cols, start: i32) -> f32 {
    var cur = start
    var acc: f32 = 0.0f32
    var seen: u32 = 0u32
    loop {
        if (cur < 0) or (seen >= 10u32) { break }
        let j = usize.from(cur)
        cur = c.next_idx[j]
        acc = acc + c.a[j] + c.b[j]
        seen = seen + 1u32
    }
    acc
}
fn main() -> i32 needs Alloc {
    var c = Cols.{
        next_idx: Vec.[i32].with_capacity(4usize),
        a: Vec.[f32].with_capacity(4usize),
        b: Vec.[f32].with_capacity(2usize),
    }
    Vec.push(inout c.next_idx, -1)
    Vec.push(inout c.next_idx, 0)
    Vec.push(inout c.next_idx, 1)
    Vec.push(inout c.next_idx, 2)
    Vec.resize(inout c.a, 4usize, 1.0f32)
    Vec.resize(inout c.b, 2usize, 1.0f32)
    let _ = sum_chain(in c, 3)
    0
}
)";
    const auto shortLoopSrc = guard.path() / "sv_short_loop.stria";
    const auto shortLoopNat = guard.path() / "sv_short_loop_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(shortLoopSrc, kShortLoopSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult b =
            runCommand({selfHost->native.string(), "build-native", shortLoopSrc.string(), "-o", shortLoopNat.string()});
        ASSERT_EQ(b.exitCode, 0) << b.stderrText;
    }
    const ProcResult rShortLoop = runCommand({shortLoopNat.string()});
    EXPECT_NE(rShortLoop.exitCode, 0);
    EXPECT_NE(rShortLoop.stderrText.find("stria trap: index out of bounds"), std::string::npos)
        << rShortLoop.stderrText;
}

TEST(NativePerfParityTest, DirectSretInliningConstStrArrayAndOuterLoopHoistingRegressions)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_sret_stlf_hoist");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kParitySrc = R"(module sret_stlf_hoist_parity
import std/io as io

@flat
struct Span {
    file_id: u32,
    off: u32,
    len: u32,
}

@flat
struct WideVal {
    tag: u8,
    a: u64,
    b: u64,
    c: u64,
    flag: u8,
}

view struct OuterSpan {
    span: Span,
    name: Str,
}

struct Holder {
    spans: Vec[Span],
}

const KEYWORDS: [Str; 5] = ["fn", "let", "var", "loop", "match"]

fn span_new(file_id: u32, off: u32, len: u32) -> Span {
    Span.{ file_id: file_id, off: off, len: len }
}

fn span_invalid() -> Span {
    Span.{ file_id: 0u32, off: 0u32, len: 0u32 }
}

fn span_of(in h: Holder, idx: u32) -> Span {
    let i = usize.from(idx)
    if i >= Vec.len(h.spans) {
        return span_invalid()
    }
    let s = h.spans[i]
    span_new(s.file_id, s.off, s.len)
}

fn swap_span(s: Span) -> Span {
    span_new(s.len, s.file_id, s.off)
}

fn pick_wide(k: u32) -> WideVal {
    match k {
        0u32 => WideVal.{ tag: 1u8, a: 10u64, b: 20u64, c: 30u64, flag: 0u8 },
        1u32 => WideVal.{ tag: 2u8, a: 40u64, b: 50u64, c: 60u64, flag: 1u8 },
        _ => WideVal.{ tag: 3u8, a: 70u64, b: 80u64, c: 90u64, flag: 0u8 },
    }
}

fn kw_at(i: usize) -> Str {
    KEYWORDS[i]
}

fn apply_fn(f: fn(u32, u32) -> Span, a: u32, b: u32) -> Span {
    f(a, b)
}

fn mk_pair(a: u32, b: u32) -> Span {
    span_new(a, b, a +% b)
}

fn clamp_cell(v: f32, limit: usize) -> usize {
    if (limit == 0usize) or (!(v >= 0.0f32)) {
        return 0usize
    }
    let mf = f32.from(limit)
    if !(v < mf) {
        return limit - 1usize
    }
    let ci = usize.from(i32.trunc(v))
    if ci >= limit { limit - 1usize } else { ci }
}

struct GridSim {
    next: Vec[i32],
    px: Vec[f32],
    py: Vec[f32],
    vx: Vec[f32],
    vy: Vec[f32],
    head: Vec[i32],
}

fn run_outer_hoist(inout sim: GridSim, n: usize, cols: usize, rows: usize) -> u64 {
    var acc: u64 = 0u64
    for i in 0usize..n {
        let xi = sim.px[i]
        let yi = sim.py[i]
        let cx = clamp_cell(xi, cols)
        let cy = clamp_cell(yi, rows)
        var sum: f32 = 0.0f32
        var seen: u32 = 0u32
        for ry in 0usize..3usize {
            let ny = if ry == 0usize {
                if cy == 0usize { rows - 1usize } else { cy - 1usize }
            } else if ry == 1usize {
                cy
            } else {
                if (cy + 1usize) == rows { 0usize } else { cy + 1usize }
            }
            let row_base = ny * cols
            for rx in 0usize..3usize {
                let nx = if rx == 0usize {
                    if cx == 0usize { cols - 1usize } else { cx - 1usize }
                } else if rx == 1usize {
                    cx
                } else {
                    if (cx + 1usize) == cols { 0usize } else { cx + 1usize }
                }
                var cur = sim.head[row_base + nx]
                loop {
                    if (cur < 0) or (seen >= 8u32) {
                        break
                    }
                    let j = usize.from(cur)
                    cur = sim.next[j]
                    if j == i {
                        continue
                    }
                    let dx = sim.px[j] - xi
                    let dy = sim.py[j] - yi
                    sum = sum + dx + dy + sim.vx[j] + sim.vy[j]
                    seen = seen + 1u32
                }
            }
        }
        let mag = f32.sqrt((sum * sum) + 1.0f32)
        acc = acc +% u64.from(bitcast.[u32](mag)) +% u64.from(seen)
    }
    acc
}

// Negative hoisting test: mutating Vec via push/reassign inside outer loop must inhibit hoisting.
fn run_mutating_outer(inout sim: GridSim) -> u64 needs Alloc {
    var acc: u64 = 0u64
    for step in 0usize..4usize {
        var cur = sim.head[0usize]
        var seen: u32 = 0u32
        loop {
            if (cur < 0) or (seen >= 4u32) {
                break
            }
            let j = usize.from(cur)
            cur = sim.next[j]
            acc = acc +% u64.from(bitcast.[u32](sim.px[j] + sim.py[j]))
            seen = seen + 1u32
        }
        let new_idx = i32.trunc(Vec.len(sim.next))
        let prev_head = sim.head[0usize]
        Vec.push(inout sim.next, prev_head)
        Vec.push(inout sim.px, f32.from(step) + 10.0f32)
        Vec.push(inout sim.py, f32.from(step) + 20.0f32)
        Vec.push(inout sim.vx, 1.0f32)
        Vec.push(inout sim.vy, 2.0f32)
        sim.head[0usize] = new_idx
    }
    acc
}

// Negative unroll test: break/continue in tiny constant-bound loop must preserve exact semantics.
fn tiny_for_exits() -> u32 {
    var total: u32 = 0u32
    for k in 0u32..3u32 {
        if k == 1u32 {
            continue
        }
        total = total +% (k *% 10u32) +% 1u32
    }
    for k in 0u32..3u32 {
        if k == 2u32 {
            break
        }
        total = total +% (k +% 5u32)
    }
    total
}

// Regression: unary `!` on constant comparison inside tiny unrolled `for` loop.
fn tiny_for_neg_cond() -> u64 {
    var acc: u64 = 0u64
    for ui in 0u64..3u64 {
        if !(ui == 1u64) {
            acc = acc +% (ui +% 10u64)
        }
    }
    acc
}

fn add_one_u32(x: u32) -> u32 {
    x +% 1u32
}

// Regression: break/continue inside indirect call callee expression must inhibit tiny unroll.
fn tiny_for_callee_exit() -> u32 {
    let inc_fn: fn(u32) -> u32 = add_one_u32
    var acc: u32 = 0u32
    for k in 0u32..3u32 {
        acc = acc +% ({
            if k == 1u32 {
                break
            }
            inc_fn
        })(k)
    }
    for k in 0u32..3u32 {
        acc = acc +% ({
            if k == 1u32 {
                continue
            }
            inc_fn
        })(k)
    }
    acc
}

// Regression: small helper calling TGT_SIMD_OP (vec.floor) preserves promoted scalar GP args.
fn simd_floor_helper(a: u64, b: u64, v: f32x4) -> u64 {
    let fl = vec.floor(v)
    let lane0 = bitcast.[u32](fl.x)
    (a *% 3u64) +% b +% u64.from(lane0)
}

struct BigDrop {
    items: Vec[u64],
    f0: u64,
    f1: u64,
    f2: u64,
    f3: u64,
    f4: u64,
    f5: u64,
    f6: u64,
    f7: u64,
}

// Regression: promoted scalar GP arg before >64B droppable move arg.
fn take_gp_and_big(tag: u64, move big: BigDrop) -> u64 {
    tag +% big.f0 +% big.f7 +% u64.from(Vec.len(big.items))
}

// Regression: promoted scalar GP arg before aggregate bitcast arg.
fn take_gp_and_bitcast(tag: u64, arr: [u32; 4]) -> u64 {
    tag +% u64.from(arr[0usize]) +% u64.from(arr[3usize])
}

// Classic 1-expression inline helper calling TGT_SIMD_OP for outer-hoist clobber regression.
fn floor_lane0(v: f32x4) -> f32 {
    vec.floor(v).x
}

// Regression: outer-loop Vec hoisting must handle classic inline SIMD floor without corrupting hoisted regs.
fn run_outer_hoist_clobbers(inout sim: GridSim, n: usize) -> u64 {
    var acc: u64 = 0u64
    for i in 0usize..n {
        let fl = floor_lane0(f32x4.new(sim.px[i] + 0.75f32, 1.5f32, 2.5f32, 3.5f32))
        var cur = sim.head[i % Vec.len(sim.head)]
        var seen: u32 = 0u32
        var sum: f32 = fl
        loop {
            if (cur < 0) or (seen >= 4u32) {
                break
            }
            let j = usize.from(cur)
            cur = sim.next[j]
            sum = sum + sim.px[j] + sim.py[j] + sim.vx[j] + sim.vy[j]
            seen = seen + 1u32
        }
        acc = acc +% u64.from(bitcast.[u32](sum))
    }
    for i in 0usize..n {
        let _ = u32.checked_div(u32.trunc(i) +% 10u32, 3u32)
        let _ = i128.checked_add(i128.from(i), 7i128)
        var cur = sim.head[i % Vec.len(sim.head)]
        var seen: u32 = 0u32
        var sum: f32 = 0.0f32
        loop {
            if (cur < 0) or (seen >= 4u32) {
                break
            }
            let j = usize.from(cur)
            cur = sim.next[j]
            sum = sum + sim.px[j] + sim.py[j] + sim.vx[j] + sim.vy[j]
            seen = seen + 1u32
        }
        acc = acc +% u64.from(bitcast.[u32](sum))
    }
    acc
}

fn main() -> i32 needs Alloc {
    var h = Holder.{ spans: Vec.[Span].new() }
    Vec.push(inout h.spans, span_new(1u32, 10u32, 5u32))
    Vec.push(inout h.spans, span_new(2u32, 20u32, 8u32))

    // Direct sret + aliasing self-assignment + nested struct literal + Option/match/Vec.pop.
    var s = span_of(in h, 0u32)
    s = swap_span(s)
    s = Span.{ file_id: s.len, off: s.file_id, len: s.off }
    let inv = span_of(in h, 99u32)
    let outer = OuterSpan.{ span: span_of(in h, 1u32), name: kw_at(3usize) }
    io.println(s.file_id)
    io.println(s.off)
    io.println(s.len)
    io.println(inv.file_id +% inv.off +% inv.len)
    io.println(outer.span.file_id +% outer.span.off +% outer.span.len)
    io.println(outer.name)

    // Wide 40-byte struct returned through match direct-to-sret.
    let w0 = pick_wide(0u32)
    let w1 = pick_wide(1u32)
    let w2 = pick_wide(2u32)
    io.println(u64.from(w0.tag) +% w0.a +% w1.b +% w2.c +% u64.from(w1.flag))

    // Indirect fn pointer and capturing closure returning Span.
    let fp: fn(u32, u32) -> Span = mk_pair
    let fs = apply_fn(fp, 7u32, 9u32)
    let bias: u32 = 100u32
    let clo = |x: u32, y: u32| -> Span { span_new(x +% bias, y, x +% y) }
    let cs = apply_fn(clo, 3u32, 4u32)
    io.println(fs.file_id +% fs.off +% fs.len)
    io.println(cs.file_id +% cs.off +% cs.len)

    // Vec.pop into match direct-to-dest + const [Str; N] comparisons.
    var nums = Vec.[u32].new()
    Vec.push(inout nums, 11u32)
    Vec.push(inout nums, 22u32)
    var pop_sum: u32 = 0u32
    loop {
        match Vec.pop(inout nums) {
            .Some(v) => { pop_sum = pop_sum +% v }
            .None => { break }
        }
    }
    io.println(pop_sum)
    var kw_hits: u32 = 0u32
    for ki in 0usize..5usize {
        if (KEYWORDS[ki] == "loop") or (KEYWORDS[ki] == "match") {
            kw_hits = kw_hits +% u32.trunc(ki) +% 1u32
        }
    }
    io.println(kw_hits)

    // Outer-loop Vec hoisting positive & negative tests + tiny-for exit semantics.
    var sim = GridSim.{
        next: Vec.[i32].new(),
        px: Vec.[f32].new(),
        py: Vec.[f32].new(),
        vx: Vec.[f32].new(),
        vy: Vec.[f32].new(),
        head: Vec.[i32].new(),
    }
    Vec.resize(inout sim.head, 9usize, -1)
    for i in 0usize..6usize {
        let cell = i % 9usize
        let prev_cell = sim.head[cell]
        Vec.push(inout sim.next, prev_cell)
        sim.head[cell] = i32.trunc(i)
        Vec.push(inout sim.px, f32.from(i % 3usize) + 0.5f32)
        Vec.push(inout sim.py, f32.from(i / 3usize) + 0.5f32)
        Vec.push(inout sim.vx, 0.25f32 * f32.from(i))
        Vec.push(inout sim.vy, -0.125f32 * f32.from(i))
    }
    io.println(run_outer_hoist(inout sim, 6usize, 3usize, 3usize))
    io.println(run_outer_hoist_clobbers(inout sim, 6usize))
    io.println(run_mutating_outer(inout sim))
    io.println(tiny_for_exits())
    io.println(tiny_for_neg_cond())
    io.println(tiny_for_callee_exit())

    // Promoted scalar GP arg regressions (SIMD floor helper, >64B droppable move, aggregate bitcast).
    let a_gp: u64 = 17u64
    let b_gp: u64 = 29u64
    io.println(simd_floor_helper(a_gp, b_gp, f32x4.new(3.9f32, 1.2f32, -0.5f32, 4.1f32)))
    var big = BigDrop.{
        items: Vec.[u64].new(),
        f0: 100u64,
        f1: 1u64,
        f2: 2u64,
        f3: 3u64,
        f4: 4u64,
        f5: 5u64,
        f6: 6u64,
        f7: 200u64,
    }
    Vec.push(inout big.items, 99u64)
    io.println(take_gp_and_big(a_gp +% 5u64, move big))
    io.println(take_gp_and_bitcast(b_gp +% 7u64, bitcast.[[u32; 4]](f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32))))
    0
}
)";

    const auto srcPath = guard.path() / "sret_hoist.stria";
    const auto natPath = guard.path() / "sret_hoist_nat";
    const auto dbgPath = guard.path() / "sret_hoist_dbg";
    const auto cPath = guard.path() / "sret_hoist_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kParitySrc));

    const auto hasDwarfSections = [](const std::filesystem::path& binPath) {
        std::string raw;
        if (!readFileBytes(binPath, raw)) {
            return false;
        }
        return raw.find(".debug_info") != std::string::npos && raw.find(".debug_line") != std::string::npos;
    };

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natPath.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

        const ProcResult dbgBuild =
            runCommand({selfHost->native.string(), "build-native", "-g", srcPath.string(), "-o", dbgPath.string()});
        ASSERT_EQ(dbgBuild.exitCode, 0) << dbgBuild.stderrText;
        EXPECT_TRUE(dbgBuild.stderrText.empty()) << dbgBuild.stderrText;
    }
    EXPECT_TRUE(hasDwarfSections(dbgPath)) << "expected .debug_info and .debug_line in self-host -g binary";

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natPath.string()});
    const ProcResult dbgRun = runCommand({dbgPath.string()});
    const ProcResult cRun = runCommand({cPath.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(dbgRun.exitCode, 0) << dbgRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_TRUE(dbgRun.stderrText.empty()) << dbgRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    ASSERT_FALSE(cRun.stdoutText.empty());
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);
    EXPECT_EQ(dbgRun.stdoutText, cRun.stdoutText);
    EXPECT_NE(cRun.stdoutText.find("10\n5\n1\n0\n30\nloop\n"), std::string::npos) << cRun.stdoutText;
    EXPECT_NE(cRun.stdoutText.find("\n33\n9\n"), std::string::npos) << cRun.stdoutText;
    EXPECT_NE(cRun.stdoutText.find("\n33\n22\n5\n"), std::string::npos) << cRun.stdoutText;
    EXPECT_NE(cRun.stdoutText.find("\n323\n"), std::string::npos) << cRun.stdoutText;

    // Bootstrap C++ EmitNative direct-to-sret parity (both without and with `-g` DWARF v5).
    constexpr std::string_view kBootstrapDirectSretSrc = R"(module boot_sret_parity

@flat
struct Span {
    file_id: u32,
    off: u32,
    len: u32,
}

@flat
struct PairSpan {
    first: Span,
    second: Span,
}

fn span_new(file_id: u32, off: u32, len: u32) -> Span {
    Span.{ file_id: file_id, off: off, len: len }
}

fn swap_span(s: Span) -> Span {
    span_new(s.len, s.file_id, s.off)
}

fn pick_span(flag: bool, a: u32, b: u32) -> Span {
    if flag {
        return Span.{ file_id: a, off: b, len: a +% b }
    }
    span_new(b, a, a *% 2u32)
}

fn make_pair(a: u32, b: u32) -> PairSpan {
    PairSpan.{ first: pick_span(true, a, b), second: pick_span(false, a, b) }
}

fn main() -> i32 {
    var s = span_new(1u32, 10u32, 5u32)
    s = swap_span(s)
    s = Span.{ file_id: s.len, off: s.file_id, len: s.off }
    let p = make_pair(3u32, 7u32)
    if (s.file_id == 10u32) and (s.off == 5u32) and (s.len == 1u32) and
        (p.first.file_id == 3u32) and (p.first.off == 7u32) and (p.first.len == 10u32) and
        (p.second.file_id == 7u32) and (p.second.off == 3u32) and (p.second.len == 6u32) {
        io.println("sret_ok")
        return 0
    }
    io.println("sret_mismatch")
    1
}
)";
    const auto bootSrc = guard.path() / "boot_sret.stria";
    const auto bootNat = guard.path() / "boot_sret_nat";
    const auto bootDbg = guard.path() / "boot_sret_dbg";
    const auto bootSelf = guard.path() / "boot_sret_self";
    const auto bootC = guard.path() / "boot_sret_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(bootSrc, kBootstrapDirectSretSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bootBuild =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", bootSrc.string(), "-o", bootNat.string()});
        ASSERT_EQ(bootBuild.exitCode, 0) << bootBuild.stderrText;
        EXPECT_TRUE(bootBuild.stderrText.empty()) << bootBuild.stderrText;

        const ProcResult bootDbgBuild =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", "-g", bootSrc.string(), "-o", bootDbg.string()});
        ASSERT_EQ(bootDbgBuild.exitCode, 0) << bootDbgBuild.stderrText;
        EXPECT_TRUE(bootDbgBuild.stderrText.empty()) << bootDbgBuild.stderrText;

        const ProcResult selfBootBuild =
            runCommand({selfHost->native.string(), "build-native", bootSrc.string(), "-o", bootSelf.string()});
        ASSERT_EQ(selfBootBuild.exitCode, 0) << selfBootBuild.stderrText;
        EXPECT_TRUE(selfBootBuild.stderrText.empty()) << selfBootBuild.stderrText;
    }
    EXPECT_TRUE(hasDwarfSections(bootDbg)) << "expected .debug_info and .debug_line in bootstrap -g binary";

    const ProcResult bootCBuild = runCommand({STRIA_BIN_PATH, "build", bootSrc.string(), "-o", bootC.string()});
    ASSERT_EQ(bootCBuild.exitCode, 0) << bootCBuild.stderrText;

    const ProcResult bootRun = runCommand({bootNat.string()});
    const ProcResult bootDbgRun = runCommand({bootDbg.string()});
    const ProcResult bootSelfRun = runCommand({bootSelf.string()});
    const ProcResult bootCRun = runCommand({bootC.string()});
    ASSERT_EQ(bootRun.exitCode, 0) << bootRun.stderrText;
    ASSERT_EQ(bootDbgRun.exitCode, 0) << bootDbgRun.stderrText;
    ASSERT_EQ(bootSelfRun.exitCode, 0) << bootSelfRun.stderrText;
    ASSERT_EQ(bootCRun.exitCode, 0) << bootCRun.stderrText;
    EXPECT_TRUE(bootRun.stderrText.empty()) << bootRun.stderrText;
    EXPECT_TRUE(bootDbgRun.stderrText.empty()) << bootDbgRun.stderrText;
    EXPECT_TRUE(bootSelfRun.stderrText.empty()) << bootSelfRun.stderrText;
    EXPECT_TRUE(bootCRun.stderrText.empty()) << bootCRun.stderrText;
    EXPECT_EQ(bootCRun.stdoutText, "sret_ok\n");
    EXPECT_EQ(bootRun.stdoutText, bootCRun.stdoutText);
    EXPECT_EQ(bootDbgRun.stdoutText, bootCRun.stdoutText);
    EXPECT_EQ(bootSelfRun.stdoutText, bootCRun.stdoutText);

    // Negative OOB test: mutating an outer index inside a tiny unrolled `for` loop must invalidate pre-loop BCE.
    constexpr std::string_view kUnrollBceOobSrc = R"(module unroll_bce_oob
fn run(xs: view [u32]) -> u32 {
    var idx: usize = 0usize
    var acc: u32 = 0u32
    for k in 0usize..3usize {
        if k == 0usize {
            acc = acc +% 1u32
        }
        acc = acc +% xs[idx]
        idx = idx + 1usize
    }
    acc
}
fn main() -> i32 {
    let arr: [u32; 2] = [10u32, 20u32]
    i32.trunc(run(Slice.as_view(arr)))
}
)";
    const auto bceOobSrc = guard.path() / "unroll_bce_oob.stria";
    const auto bceOobNat = guard.path() / "unroll_bce_oob_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(bceOobSrc, kUnrollBceOobSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult b =
            runCommand({selfHost->native.string(), "build-native", bceOobSrc.string(), "-o", bceOobNat.string()});
        ASSERT_EQ(b.exitCode, 0) << b.stderrText;
        EXPECT_TRUE(b.stderrText.empty()) << b.stderrText;
    }
    const ProcResult bceOobRun = runCommand({bceOobNat.string()});
    EXPECT_NE(bceOobRun.exitCode, 0);
    EXPECT_NE(bceOobRun.stderrText.find("stria trap: index out of bounds"), std::string::npos) << bceOobRun.stderrText;

    // Negative OOB test: const [Str; N] PIC .rodata table lookup still traps on out-of-bounds index.
    constexpr std::string_view kConstStrOobSrc = R"(module const_str_arr_oob
const KWS: [Str; 3] = ["a", "bb", "ccc"]
fn get_kw(i: usize) -> Str { KWS[i] }
fn main() -> i32 {
    let s = get_kw(3usize)
    if s == "a" { 1 } else { 0 }
}
)";
    const auto oobSrc = guard.path() / "const_str_oob.stria";
    const auto oobNat = guard.path() / "const_str_oob_nat";
    ASSERT_TRUE(StriaTest::writeTextFile(oobSrc, kConstStrOobSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult b =
            runCommand({selfHost->native.string(), "build-native", oobSrc.string(), "-o", oobNat.string()});
        ASSERT_EQ(b.exitCode, 0) << b.stderrText;
        EXPECT_TRUE(b.stderrText.empty()) << b.stderrText;
    }
    const ProcResult oobRun = runCommand({oobNat.string()});
    EXPECT_NE(oobRun.exitCode, 0);
    EXPECT_NE(oobRun.stderrText.find("stria trap: index out of bounds"), std::string::npos) << oobRun.stderrText;
}

TEST(NativePerfParityTest, ZeroCopyInParamTryArrayBitcastAndFloatIf)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_inparam_try");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // Verify self-hosted native x86-64 parity against C11, DWARF v5 debug output, and TestingAllocator leak checks.
    // Cover zero-copy `in` @flat aggregate parameters (24 B, 40 B, 64 B, and 640 B), indirect FnType calls, and
    // closures. Exercise tail-call self-recursion, zero-copy try/catch, array destination forwarding, register-direct
    // bitcast, and float if.
    constexpr std::string_view kInParamTrySrc = R"(module native_perf_inparam_try

import std/mem as mem

@flat
struct Triple24 {
    a: i64,
    b: i64,
    c: i64,
}

@flat
struct Edge40 {
    x0: f32,
    y0: f32,
    cx: f32,
    cy: f32,
    x1: f32,
    y1: f32,
    min_x: f32,
    max_x: f32,
    tag: u32,
    flags: u32,
}

@flat
struct Block64 {
    lanes: [u64; 8],
}

@flat
struct Big640 {
    blocks: [Block64; 10],
}

@flat
struct EdgeHolder {
    id: u32,
    edge: Edge40,
}

@flat
struct RawTok {
    kind: u8,
    start: u32,
    end: u32,
    line: u32,
    col: u32,
    hash: u64,
}

struct OwnedPayload {
    data: Vec[u8],
    tag: u32,
}

struct OwnedErr {
    msg: String,
    code: u32,
}

enum SmallErr {
    Eof,
    BadByte,
}

fn make_edge(seed: u32) -> Edge40 {
    let f = f32.from(seed)
    Edge40.{
        x0: f + 1.0f32,
        y0: f + 2.0f32,
        cx: f + 3.0f32,
        cy: f + 4.0f32,
        x1: f + 5.0f32,
        y1: f + 6.0f32,
        min_x: f - 1.0f32,
        max_x: f + 9.0f32,
        tag: seed *% 17u32,
        flags: seed ^ 0x5Au32,
    }
}

fn score_edge_in(in e: Edge40, px: f32, py: f32, orient: f32) -> f32 {
    let dx = (e.x1 - e.x0) * px + (e.cx - e.min_x) * orient
    let dy = (e.y1 - e.y0) * py + (e.cy - e.max_x)
    dx + dy + f32.from(e.tag & 0xFFu32) + f32.from(e.flags & 0xFFu32)
}

fn score_edge_val(e: Edge40, px: f32, py: f32, orient: f32) -> f32 {
    score_edge_in(in e, px, py, orient)
}

fn score_edge_copy_val(e: Edge40, px: f32, py: f32, orient: f32) -> f32 {
    var local_copy = e
    local_copy.x0 = local_copy.x0 + 100.0f32
    local_copy.tag = local_copy.tag +% 7u32
    score_edge_in(in local_copy, px, py, orient)
}

fn forward_edge_mid(in e: Edge40, px: f32, py: f32, orient: f32) -> f32 {
    score_edge_in(in e, px + 0.25f32, py - 0.5f32, orient)
}

fn forward_edge_top(in e: Edge40, px: f32, py: f32, orient: f32) -> f32 {
    forward_edge_mid(in e, px, py, orient) + f32.from(e.tag & 15u32)
}

fn transform_from_in(in src: Edge40) -> Edge40 {
    Edge40.{
        x0: src.x1,
        y0: src.y1,
        cx: src.cy,
        cy: src.cx,
        x1: src.x0,
        y1: src.y0,
        min_x: src.max_x,
        max_x: src.min_x,
        tag: src.flags,
        flags: src.tag,
    }
}

fn alias_byval_and_inout(snap: Edge40, inout dst: Edge40) -> u32 {
    dst.tag = 999999u32
    dst.flags = 888888u32
    dst.x0 = -123.0f32
    // `snap` arrives as a separate `PARAM_IN` value alongside `inout dst`, so mutating `dst` leaves `snap` intact.
    snap.tag +% snap.flags
}

fn sum_block64(in b: Block64, k: u64) -> u64 {
    var acc: u64 = 0u64
    for i in 0usize..8usize {
        acc = acc +% (b.lanes[i] *% (u64.from(i) +% k))
    }
    acc
}

fn sum_big640(in b: Big640) -> u64 {
    var acc: u64 = 0u64
    for bi in 0usize..10usize {
        acc = acc +% sum_block64(in b.blocks[bi], u64.from(bi) +% 1u64)
    }
    acc
}

@tailcall
fn tco_passthrough(in e: Edge40, n: u32, acc: u64) -> u64 {
    if n == 0u32 {
        return acc +% u64.from(e.tag)
    }
    return tco_passthrough(in e, n - 1u32, acc +% u64.from(e.flags))
}

@tailcall
fn tco_local_step(in e: Edge40, n: u32) -> u32 {
    if n == 0u32 {
        return e.tag ^ e.flags
    }
    let next = Edge40.{
        x0: e.x1,
        y0: e.y1,
        cx: e.cx,
        cy: e.cy,
        x1: e.x0,
        y1: e.y0,
        min_x: e.min_x,
        max_x: e.max_x,
        tag: e.flags +% 3u32,
        flags: e.tag +% 5u32,
    }
    return tco_local_step(in next, n - 1u32)
}

@tailcall
fn tco_fib_big(n: u32, in prev: Block64, in cur: Block64) -> u64 {
    if n == 0u32 {
        return cur.lanes[0usize] +% cur.lanes[7usize]
    }
    let nxt = Block64.{
        lanes: [
            prev.lanes[0usize] +% cur.lanes[0usize],
            prev.lanes[1usize] +% cur.lanes[1usize],
            prev.lanes[2usize] +% cur.lanes[2usize],
            prev.lanes[3usize] +% cur.lanes[3usize],
            prev.lanes[4usize] +% cur.lanes[4usize],
            prev.lanes[5usize] +% cur.lanes[5usize],
            prev.lanes[6usize] +% cur.lanes[6usize],
            prev.lanes[7usize] +% cur.lanes[7usize],
        ],
    }
    return tco_fib_big(n - 1u32, in cur, in nxt)
}

@tailcall
fn tco_swap_in(n: u32, in a: Edge40, in b: Edge40) -> u32 {
    if n == 0u32 {
        return (a.tag *% 1000u32) +% b.tag
    }
    return tco_swap_in(n - 1u32, in b, in a)
}

@tailcall
fn tco_big640_with_live_scalar(in b: Big640, n: u32, acc: u64) -> u64 {
    if n == 0u32 {
        return acc +% b.blocks[0usize].lanes[0usize]
    }
    let live_s1 = (acc *% 3u64) +% u64.from(n)
    let live_s2 = (b.blocks[9usize].lanes[7usize] ^ live_s1) +% 7u64
    var next_b = b
    next_b.blocks[0usize].lanes[0usize] = b.blocks[0usize].lanes[0usize] +% 1u64
    return tco_big640_with_live_scalar(in next_b, n - 1u32, acc +% live_s1 +% live_s2)
}

fn score_triple_in(in t: Triple24, k: i64) -> i64 {
    (t.a *% 3i64) +% (t.b *% 5i64) +% (t.c *% 7i64) +% k
}

fn test_sroa_triple_closure(seed: i64) -> i64 {
    // Keep `t` eligible for SROA_STRUCT in this caller except for passing `in t` to a closure and FnType.
    let t = Triple24.{ a: seed +% 1i64, b: seed +% 2i64, c: seed +% 3i64 }
    let extra: i64 = seed *% 2i64
    let clos = |in x: Triple24, m: i64| -> i64 {
        (x.a *% m) +% x.b +% x.c +% extra
    }
    let fp: fn(in Triple24, i64) -> i64 = score_triple_in
    let r1 = clos(in t, 4i64)
    let r2 = fp(in t, 11i64)
    r1 +% r2 +% t.a +% t.b +% t.c
}

fn apply_fn_in(f: fn(in Edge40, f32, f32, f32) -> f32, in e: Edge40) -> f32 {
    f(in e, 1.5f32, 2.5f32, 0.5f32)
}

fn apply_fn_val(f: fn(Edge40, f32, f32, f32) -> f32, e: Edge40) -> f32 {
    f(e, 1.5f32, 2.5f32, 0.5f32)
}

fn fallible_u32(x: u32) -> u32 fails SmallErr {
    if x == 0u32 {
        fail SmallErr.Eof
    }
    if x == 99u32 {
        fail SmallErr.BadByte
    }
    x *% 3u32 +% 1u32
}

fn fallible_f32(x: u32) -> f32 fails SmallErr {
    if x == 0u32 {
        fail SmallErr.Eof
    }
    f32.from(x) * 0.5f32
}

fn fallible_tok(x: u32) -> RawTok fails SmallErr {
    if x == 0u32 {
        fail SmallErr.Eof
    }
    if x == 1u32 {
        return RawTok.{
            kind: 7u8,
            start: 10u32,
            end: 20u32,
            line: 2u32,
            col: 5u32,
            hash: 0x12345678u64,
        }
    }
    RawTok.{
        kind: u8.trunc(x & 0x7Fu32),
        start: x,
        end: x +% 4u32,
        line: x +% 1u32,
        col: x +% 2u32,
        hash: u64.from(x) *% 131u64,
    }
}

fn chain_try_scalar(a: u32, b: u32) -> u32 fails SmallErr {
    let x = fallible_u32(a)?
    let y = fallible_u32(b)?
    let z = fallible_f32(a)?
    x +% y +% u32.trunc(z * 2.0f32)
}

fn chain_try_tok(x: u32) -> RawTok fails SmallErr {
    let t = fallible_tok(x)?
    return RawTok.{
        kind: t.kind,
        start: t.start +% 1u32,
        end: t.end +% 1u32,
        line: t.line,
        col: t.col,
        hash: t.hash ^ 0x55u64,
    }
}

fn forward_try_tok(x: u32) -> RawTok fails SmallErr {
    return fallible_tok(x)?
}

fn make_owned_result(ok: bool, tag: u32) -> OwnedPayload needs Alloc fails OwnedErr {
    if !ok {
        fail OwnedErr.{ msg: String.from_str("owned_err_payload"), code: tag }
    }
    var v = Vec.[u8].with_capacity(16usize)
    Vec.push(inout v, u8.trunc(tag & 0xFFu32))
    Vec.push(inout v, 42u8)
    Vec.push(inout v, 99u8)
    OwnedPayload.{ data: move v, tag: tag }
}

fn inspect_owned_in(in p: OwnedPayload) -> u32 {
    p.tag +% u32.from(Vec.len(p.data)) +% u32.from(p.data[1usize])
}

fn use_owned_try(ok1: bool, ok2: bool, tag: u32) -> u32 needs Alloc fails OwnedErr {
    let guard_s = String.from_str("guard_must_drop_on_err")
    let p = make_owned_result(ok1, tag)?
    let s2 = inspect_owned_in(in make_owned_result(ok2, tag +% 1u32)?)
    u32.from(Slice.len(String.as_str(in guard_s))) +% inspect_owned_in(in p) +% s2
}

fn make_arr4(a: u32, b: u32) -> [u32; 4] {
    [a, b, a +% b, a ^ b]
}

fn make_nested_arr(x: u32) -> [[u32; 3]; 2] {
    [[x, x +% 1u32, x +% 2u32], [x +% 10u32, x +% 11u32, x +% 12u32]]
}

fn clobber_xmm(v: f32) -> f32 {
    (v * 3.0f32) + 1.25f32
}

fn float_if_chain_f32(sel: i32, a: f32, b: f32) -> f32 needs Alloc {
    let base: f32 = if sel == 0 {
        let s = String.from_str("branch_then_drop")
        defer {
            let _ = Slice.len(String.as_str(in s))
        }
        clobber_xmm(a) + f32.from(u32.trunc(Slice.len(String.as_str(in s))))
    } else if sel == 1 {
        let s = String.from_str("branch_elif")
        b * 2.0f32 + f32.from(u32.trunc(Slice.len(String.as_str(in s))))
    } else {
        a - b
    }
    if base > 0.0f32 { base + 0.5f32 } else { base - 0.5f32 }
}

fn float_if_f64(flag: bool, x: f64, y: f64) -> f64 needs Alloc {
    if flag {
        let s = String.from_str("f64_drop_then")
        x * 1.5 + f64.from(u32.trunc(Slice.len(String.as_str(in s))))
    } else {
        y * 0.25 + 3.5
    }
}

fn main() -> i32 needs Alloc {
    // Pass 40 B @flat structs as `in` from locals, fields, arrays, slices, Vecs, and rvalues.
    var e = make_edge(5u32)
    let holder = EdgeHolder.{ id: 1u32, edge: make_edge(7u32) }
    let earr: [Edge40; 3] = [make_edge(2u32), make_edge(3u32), make_edge(4u32)]
    let esl = Slice.as_view(earr)
    var evec = Vec.[Edge40].with_capacity(3usize)
    Vec.push(inout evec, make_edge(8u32))
    Vec.push(inout evec, make_edge(9u32))

    var fsum: f32 = 0.0f32
    fsum = fsum + score_edge_in(in e, 1.0f32, 2.0f32, 0.5f32)
    fsum = fsum + score_edge_in(in holder.edge, 1.0f32, 2.0f32, 0.5f32)
    fsum = fsum + score_edge_in(in earr[1usize], 1.0f32, 2.0f32, 0.5f32)
    fsum = fsum + score_edge_in(in esl[2usize], 1.0f32, 2.0f32, 0.5f32)
    fsum = fsum + score_edge_in(in evec[1usize], 1.0f32, 2.0f32, 0.5f32)
    fsum = fsum + score_edge_in(in make_edge(11u32), 1.0f32, 2.0f32, 0.5f32)
    fsum = fsum + score_edge_in(in Edge40.{
        x0: 1.0f32, y0: 2.0f32, cx: 3.0f32, cy: 4.0f32,
        x1: 5.0f32, y1: 6.0f32, min_x: 0.0f32, max_x: 7.0f32,
        tag: 13u32, flags: 19u32,
    }, 1.0f32, 2.0f32, 0.5f32)
    fsum = fsum + forward_edge_top(in e, 1.0f32, 2.0f32, 0.5f32)

    // Verify indirect FnType calls across same-mode and cross-mode In/InBorrow bindings.
    let fp_in: fn(in Edge40, f32, f32, f32) -> f32 = score_edge_in
    let fp_cross_val: fn(Edge40, f32, f32, f32) -> f32 = score_edge_in
    let fp_cross_in: fn(in Edge40, f32, f32, f32) -> f32 = score_edge_val
    let fp_cross_copy: fn(in Edge40, f32, f32, f32) -> f32 = score_edge_copy_val
    let tag_before = e.tag
    fsum = fsum + apply_fn_in(fp_in, in e)
    fsum = fsum + apply_fn_val(fp_cross_val, e)
    fsum = fsum + apply_fn_in(fp_cross_in, in e)
    fsum = fsum + apply_fn_in(fp_cross_copy, in e)
    assert(e.tag == tag_before)

    // Call a capturing closure with an `in Edge40` parameter.
    let bias: f32 = 4.25f32
    let clos = |in ce: Edge40, s: f32| -> f32 {
        (ce.x0 + ce.y1) * s + bias
    }
    fsum = fsum + clos(in e, 2.0f32)

    // Pass an SROA_STRUCT-eligible 24 B struct as `in` to both a closure and an indirect FnType.
    let sroa_clos = test_sroa_triple_closure(10i64)
    assert(sroa_clos == 320i64)

    // Reassign an aggregate from `in` of itself without corrupting source fields.
    var e_alias = make_edge(6u32)
    let orig_x0 = e_alias.x0
    let orig_x1 = e_alias.x1
    let orig_tag = e_alias.tag
    let orig_flags = e_alias.flags
    e_alias = transform_from_in(in e_alias)
    assert(e_alias.x0 == orig_x1)
    assert(e_alias.x1 == orig_x0)
    assert(e_alias.tag == orig_flags)
    assert(e_alias.flags == orig_tag)

    // Pass a separate `PARAM_IN` snapshot alongside `inout` of the mutated struct.
    var e_val_alias = make_edge(12u32)
    let e_val_snap = e_val_alias
    let expected_sum = e_val_alias.tag +% e_val_alias.flags
    let got_sum = alias_byval_and_inout(e_val_snap, inout e_val_alias)
    assert(got_sum == expected_sum)
    assert(e_val_alias.tag == 999999u32)

    // Exercise 64 B and 640 B `in` parameters and tail-call self-recursion cases.
    let b64 = Block64.{ lanes: [1u64, 2u64, 3u64, 4u64, 5u64, 6u64, 7u64, 8u64] }
    let b64_zero = Block64.{ lanes: [0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64] }
    var b640 = Big640.{
        blocks: [b64, b64, b64, b64, b64, b64, b64, b64, b64, b64],
    }
    for bi in 0usize..10usize {
        b640.blocks[bi].lanes[0usize] = u64.from(bi) +% 10u64
    }
    let big_res = sum_block64(in b64, 3u64) +% sum_big640(in b640)
    let tco_p = tco_passthrough(in e, 200u32, 0u64)
    let tco_l = tco_local_step(in e, 200u32)
    let tco_fib = tco_fib_big(10u32, in b64_zero, in b64)
    let e_swap_a = make_edge(2u32)
    let e_swap_b = make_edge(3u32)
    let tco_sw_odd = tco_swap_in(7u32, in e_swap_a, in e_swap_b)
    let tco_sw_even = tco_swap_in(8u32, in e_swap_a, in e_swap_b)
    let tco_big = tco_big640_with_live_scalar(in b640, 12u32, 5u64)
    assert(tco_fib == 801u64)
    assert(tco_sw_odd == 51034u32)
    assert(tco_sw_even == 34051u32)

    // Exercise zero-copy `?` and `catch` on scalar, aggregate, and Affine Results.
    let ts_ok = chain_try_scalar(4u32, 7u32) catch |_| 0u32
    let ts_err = chain_try_scalar(4u32, 99u32) catch |_| 777u32
    let tok1 = chain_try_tok(1u32) catch |_| RawTok.{ kind: 0u8, start: 0u32, end: 0u32, line: 0u32, col: 0u32, hash: 0u64 }
    let tok2 = forward_try_tok(9u32) catch |_| RawTok.{ kind: 0u8, start: 0u32, end: 0u32, line: 0u32, col: 0u32, hash: 0u64 }
    let tok_err = forward_try_tok(0u32) catch |_| RawTok.{ kind: 99u8, start: 1u32, end: 2u32, line: 3u32, col: 4u32, hash: 5u64 }
    assert(tok1.kind == 7u8)
    assert(tok1.start == 11u32)
    assert(tok2.start == 9u32)
    assert(tok_err.kind == 99u8)

    var ta = mem.TestingAllocator.new()
    var owned_sum: u32 = 0u32
    with Alloc = ta {
        let r_ok = use_owned_try(true, true, 10u32) catch |oe| oe.code
        let r_err2 = use_owned_try(true, false, 15u32) catch |oe| oe.code +% u32.trunc(Slice.len(String.as_str(in oe.msg)))
        let r_err = use_owned_try(false, false, 20u32) catch |oe| oe.code +% u32.trunc(Slice.len(String.as_str(in oe.msg)))
        let r_discard = use_owned_try(false, false, 30u32) catch |_| 555u32
        owned_sum = r_ok +% r_err2 +% r_err +% r_discard
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert(st.alloc_count > 0usize)
    assert(st.alloc_count == st.free_count)
    assert(st.live_allocs == 0usize)
    assert(st.live_bytes == 0usize)
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)

    // Verify array literal destination forwarding and self-aliasing assignment.
    var a4 = make_arr4(10u32, 23u32)
    a4 = [a4[3usize], a4[2usize], a4[1usize], a4[0usize]]
    let nested = make_nested_arr(5u32)
    assert((a4[0usize] == (10u32 ^ 23u32)) and (a4[1usize] == 33u32) and (a4[2usize] == 23u32) and (a4[3usize] == 10u32))
    assert((nested[0usize][2usize] == 7u32) and (nested[1usize][1usize] == 16u32))

    // Verify register-direct scalar bitcasts and scalar float if-expressions in XMM0.
    let bc_f32_neg_u32 = bitcast.[u32](-1.0f32)
    let bc_f32_neg_i32 = bitcast.[i32](-1.0f32)
    let bc_neg0_u32 = bitcast.[u32](-0.0f32)
    let bc_nan_f32 = bitcast.[f32](0x7FC12345u32)
    let bc_nan_rt = bitcast.[u32](bc_nan_f32)
    assert(bc_f32_neg_u32 == 0xBF800000u32)
    assert(bc_f32_neg_i32 == -1082130432i32)
    assert(bc_f32_neg_i32 < 0i32)
    assert(i64.from(bc_f32_neg_i32) == -1082130432i64)
    assert(bc_neg0_u32 == 0x80000000u32)
    assert(bc_nan_rt == 0x7FC12345u32)
    assert(bitcast.[f32](bc_f32_neg_i32) == -1.0f32)

    let bc_f64_u64 = bitcast.[u64](-1.5)
    let bc_f64_i64 = bitcast.[i64](-1.5)
    assert(bc_f64_u64 == 0xBFF8000000000000u64)
    assert(bc_f64_i64 < 0i64)
    assert(bitcast.[f64](bc_f64_u64) == -1.5)
    assert(bitcast.[f64](bc_f64_i64) == -1.5)

    assert(bitcast.[i32](0xFFFFFFFFu32) == -1i32)
    assert(bitcast.[u32](-1i32) == 0xFFFFFFFFu32)
    assert(bitcast.[i8](0xFFu8) == -1i8)
    assert(bitcast.[u8](-1i8) == 0xFFu8)
    assert(bitcast.[i16](0xFFFFu16) == -1i16)
    assert(bitcast.[u16](-1i16) == 0xFFFFu16)
    assert(bitcast.[i64](0xFFFFFFFFFFFFFFFFu64) == -1i64)
    assert(bitcast.[u64](-1i64) == 0xFFFFFFFFFFFFFFFFu64)

    let fi0 = float_if_chain_f32(0, 2.0f32, 3.0f32)
    let fi1 = float_if_chain_f32(1, 2.0f32, 3.0f32)
    let fi2 = float_if_chain_f32(2, 2.0f32, 3.0f32)
    let fd0 = float_if_f64(true, 4.0, 8.0)
    let fd1 = float_if_f64(false, 4.0, 8.0)

    io.println(bitcast.[u32](fsum))
    io.println(sroa_clos)
    io.println(big_res)
    io.println(tco_p)
    io.println(tco_l)
    io.println(tco_fib)
    io.println(tco_sw_odd)
    io.println(tco_sw_even)
    io.println(tco_big)
    io.println(ts_ok)
    io.println(ts_err)
    io.println(tok1.hash)
    io.println(tok2.hash)
    io.println(owned_sum)
    io.println(a4[0usize] +% nested[1usize][2usize])
    io.println(bitcast.[u32](fi0))
    io.println(bitcast.[u32](fi1))
    io.println(bitcast.[u32](fi2))
    io.println(bitcast.[u64](fd0))
    io.println(bitcast.[u64](fd1))
    0
}
)";

    const auto srcPath = guard.path() / "inparam_try.stria";
    const auto natBin = guard.path() / "inparam_try_nat";
    const auto dbgBin = guard.path() / "inparam_try_dbg";
    const auto cBin = guard.path() / "inparam_try_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kInParamTrySrc));

    const auto hasDwarfSections = [](const std::filesystem::path& binPath) {
        std::string raw;
        if (!readFileBytes(binPath, raw)) {
            return false;
        }
        return raw.find(".debug_info") != std::string::npos && raw.find(".debug_line") != std::string::npos;
    };

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

        const ProcResult dbgBuild =
            runCommand({selfHost->native.string(), "build-native", "-g", srcPath.string(), "-o", dbgBin.string()});
        ASSERT_EQ(dbgBuild.exitCode, 0) << dbgBuild.stderrText;
        EXPECT_TRUE(dbgBuild.stderrText.empty()) << dbgBuild.stderrText;
    }
    EXPECT_TRUE(hasDwarfSections(dbgBin)) << "expected .debug_info and .debug_line in -g binary";

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult dbgRun = runCommand({dbgBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(dbgRun.exitCode, 0) << dbgRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_TRUE(dbgRun.stderrText.empty()) << dbgRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    ASSERT_FALSE(cRun.stdoutText.empty());
    EXPECT_NE(cRun.stdoutText.find("\n320\n"), std::string::npos) << cRun.stdoutText;
    EXPECT_NE(cRun.stdoutText.find("\n801\n51034\n34051\n"), std::string::npos) << cRun.stdoutText;
    EXPECT_NE(cRun.stdoutText.find("\n39\n777\n305419821\n1179\n"), std::string::npos) << cRun.stdoutText;
    EXPECT_NE(cRun.stdoutText.find("\n46\n"), std::string::npos) << cRun.stdoutText;
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);
    EXPECT_EQ(dbgRun.stdoutText, cRun.stdoutText);

    // Verify bootstrap EmitNative.cpp parity for array literal destination forwarding and scalar bitcast narrowing.
    constexpr std::string_view kBootArrBitcastSrc = R"(module boot_arr_bitcast

@flat
struct Pair2 {
    a: u32,
    b: u32,
}

fn make_arr(x: u32) -> [u32; 4] {
    [x, x +% 1u32, x +% 2u32, x +% 3u32]
}

fn make_pairs(x: u32) -> [Pair2; 2] {
    [Pair2.{ a: x, b: x +% 1u32 }, Pair2.{ a: x +% 2u32, b: x +% 3u32 }]
}

fn main() -> i32 {
    var a = make_arr(10u32)
    a = [a[3usize], a[2usize], a[1usize], a[0usize]]
    let ps = make_pairs(4u32)
    let neg_i32 = bitcast.[i32](-1.0f32)
    let neg_from_u32 = bitcast.[i32](0xFFFFFFFFu32)
    let neg_u32 = bitcast.[u32](-1i32)
    if (a[0usize] == 13u32) and (a[3usize] == 10u32) and (ps[0usize].a == 4u32) and (ps[1usize].b == 7u32) and
        (neg_i32 == -1082130432i32) and (neg_i32 < 0i32) and (neg_from_u32 == -1i32) and
        (neg_u32 == 0xFFFFFFFFu32) {
        io.println("boot_arr_bitcast_ok")
        return 0
    }
    io.println("boot_arr_bitcast_mismatch")
    1
}
)";
    const auto bootSrc = guard.path() / "boot_arr_bitcast.stria";
    const auto bootNat = guard.path() / "boot_arr_bitcast_nat";
    const auto bootSelf = guard.path() / "boot_arr_bitcast_self";
    const auto bootC = guard.path() / "boot_arr_bitcast_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(bootSrc, kBootArrBitcastSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult b1 =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", bootSrc.string(), "-o", bootNat.string()});
        ASSERT_EQ(b1.exitCode, 0) << b1.stderrText;
        EXPECT_TRUE(b1.stderrText.empty()) << b1.stderrText;
        const ProcResult b2 =
            runCommand({selfHost->native.string(), "build-native", bootSrc.string(), "-o", bootSelf.string()});
        ASSERT_EQ(b2.exitCode, 0) << b2.stderrText;
        EXPECT_TRUE(b2.stderrText.empty()) << b2.stderrText;
    }
    const ProcResult bc = runCommand({STRIA_BIN_PATH, "build", bootSrc.string(), "-o", bootC.string()});
    ASSERT_EQ(bc.exitCode, 0) << bc.stderrText;
    const ProcResult r1 = runCommand({bootNat.string()});
    const ProcResult r2 = runCommand({bootSelf.string()});
    const ProcResult rc = runCommand({bootC.string()});
    ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
    ASSERT_EQ(r2.exitCode, 0) << r2.stderrText;
    ASSERT_EQ(rc.exitCode, 0) << rc.stderrText;
    EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;
    EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
    EXPECT_TRUE(rc.stderrText.empty()) << rc.stderrText;
    EXPECT_EQ(rc.stdoutText, "boot_arr_bitcast_ok\n");
    EXPECT_EQ(r1.stdoutText, rc.stdoutText);
    EXPECT_EQ(r2.stdoutText, rc.stdoutText);
}

TEST(NativePerfParityTest, InoutSliceSroaZeroSpillIndexAssignColdVecPushAndMul2)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_sroa_index_regalloc");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kMainSrc = R"(module sroa_index_regalloc

@flat
enum PushErr {
    Limit,
}

@flat
struct GridBox {
    arr: [u32; 16],
    stride: usize,
}

@flat
struct PairU16 {
    lo: u16,
    hi: u16,
}

const ZERO_U8_64: [u8; 64] = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
]

const ZERO_U8_16: [u8; 16] = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
]

const ZERO_U32_16: [u32; 16] = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
]

const LUT_U8: [u8; 16] = [
    3u8, 7u8, 11u8, 13u8, 17u8, 19u8, 23u8, 29u8,
    31u8, 37u8, 41u8, 43u8, 47u8, 53u8, 59u8, 61u8,
]

fn side_effect_val(x: usize) -> u32 {
    u32.trunc((x *% 17usize) +% 5usize)
}

fn float_call_clobber(x: f64) -> f64 {
    var acc: f64 = x
    for i in 0usize..4usize {
        acc = acc + (f64.from(i) * 0.25)
    }
    acc
}

const FOLDED_U32: u32 = (17u32 * 9u32) + 5u32
const FOLDED_F64: f64 = 2.5 + 1.5
const EPS_F64: f64 = f64.EPSILON

// 1. Positive inout view mut [f32] SROA + float assign + unsigned checked * 2.
fn butterfly_inout(spec: view [f32], inout buf: view mut [f32], inout out: view mut [f32], n4: usize) {
    let n2 = n4 * 2usize
    for k in 0usize..n4 {
        let re = spec[k * 2usize]
        let im = spec[n2 - 1usize - (k * 2usize)]
        let dst = 2usize * k
        buf[dst] = re + im
        buf[dst + 1usize] = re - im
    }
    for k in 0usize..n4 {
        let idx = k * 2usize
        let ur = buf[idx]
        let ui = buf[idx + 1usize]
        let tr = ur * 0.5f32
        let ti = ui * 0.25f32
        buf[idx] = ur + tr
        buf[idx + 1usize] = ui + ti
        out[idx] = buf[idx]
        out[idx + 1usize] = -buf[idx + 1usize]
    }
}

// 2. Positive inout view mut [u8] SROA with Slice.sub / fill / copy and TK_ARRAY arithmetic index.
fn copy_blocks_inout(inout dst: view mut [u8], inout aux: view mut [u8]) -> u64 {
    var blk: [u8; 64] = ZERO_U8_64
    for y in 0usize..4usize {
        let row = y * 16usize
        for k in 0usize..16usize {
            blk[row + k] = u8.trunc((row + k) ^ usize.from(LUT_U8[(k + y) & 15usize]))
        }
    }
    for y in 0usize..4usize {
        let s_off = y * 16usize
        let d_off = y * 16usize
        for k in 0usize..16usize {
            dst[d_off + k] = blk[s_off + k]
        }
    }
    Slice.fill(inout aux, 0x5Au8)
    let sub = Slice.sub(Slice.as_view(dst), 8usize, 24usize)
    Slice.copy(inout aux, sub)
    var acc: u64 = 0u64
    for i in 0usize..Slice.len(aux) {
        acc = (acc *% 131u64) +% u64.from(aux[i])
    }
    acc
}

// 3. Negative SROA: direct reassignment of inout slice parameter must update caller descriptor.
fn advance_view_direct(inout s: view [u32]) {
    s = Slice.sub(s, 1usize, Slice.len(s))
}

// 4. Negative SROA: re-borrowing inout slice parameter to a helper that reassigns its descriptor,
//    plus re-borrowing inout view mut [T] to a helper that mutates elements.
fn rebind_via_helper(inout s: view [u32]) -> u32 {
    let before = s[0usize]
    advance_view_direct(inout s)
    before +% s[0usize] +% u32.trunc(Slice.len(s))
}

fn mutate_mut_slice_direct(inout s: view mut [u32]) {
    s[0usize] = s[0usize] +% 10u32
    s[1usize] = s[1usize] +% 20u32
}

fn reborrow_mut_via_helper(inout s: view mut [u32]) -> u32 {
    mutate_mut_slice_direct(inout s)
    s[0usize] +% s[1usize]
}

// 5. Negative SROA: closure capturing inout view mut [T].
fn capture_inout_slice(inout s: view mut [u32]) -> u32 {
    var bump = |idx: usize, add: u32| -> u32 {
        s[idx] = s[idx] +% add
        s[idx]
    }
    bump(0usize, 7u32) +% bump(1usize, 9u32)
}

// 6. Zero-spill index & assign: self-aliasing, nested index, struct field array, narrow types, and call RHS.
fn index_assign_mix(inout box: GridBox, inout v: Vec[u32], inout pairs: view mut [PairU16]) -> u64 {
    for r in 0usize..4usize {
        for c in 0usize..4usize {
            box.arr[(r * box.stride) + c] = u32.trunc(((r * 4usize) + c) +% 1usize)
        }
    }
    var idx_map: [usize; 8] = [3usize, 1usize, 4usize, 0usize, 7usize, 2usize, 6usize, 5usize]
    for i in 0usize..8usize {
        let j = idx_map[i]
        v[i] = box.arr[j + 1usize] +% u32.from(LUT_U8[i + 2usize])
        v[i] = v[i] +% v[j]
        v[i] = v[i] +% side_effect_val(i)
    }
    for i in 0usize..Slice.len(pairs) {
        pairs[i] = PairU16.{ lo: u16.trunc(v[i] & 0xFFFFu32), hi: u16.trunc((v[i] >> 1u32) & 0xFFFFu32) }
    }
    var sum: u64 = 0u64
    for i in 0usize..8usize {
        sum = (sum *% 31u64) +% u64.from(v[idx_map[i]]) +% u64.from(pairs[i].lo) +% u64.from(pairs[i].hi)
    }
    sum
}

// 7. Cold Vec.push grow regalloc separation under high register pressure, wildcard countdown, floats, and fallible error path.
fn push_grow_pressure(src: view [u8], rounds: usize, fail_at: usize) -> (u64, u32) needs Alloc fails PushErr {
    var out = Vec.[u8].new()
    let slen = Slice.len(src)
    var s0: u64 = 11u64
    var s1: u64 = 23u64
    var s2: u64 = 37u64
    var s3: u64 = 53u64
    var s4: u64 = 71u64
    var f_acc: f32 = 1.25f32
    var ip: usize = 0usize

    for r in 0usize..rounds {
        if r == fail_at {
            fail PushErr.Limit
        }
        // A real call in the outer loop forces outer locals into callee-saved registers. The inner loop calls only Vec.push.
        let mix = side_effect_val(r)
        s0 = s0 ^ u64.from(mix)
        var ref_pos: usize = 0usize
        let burst: usize = 32usize + (r & 15usize)
        for _ in 0usize..burst {
            let b = if ref_pos < slen {
                src[ref_pos]
            } else {
                out[ref_pos - slen]
            }
            let out_b = u8.trunc((usize.from(b) +% ref_pos +% usize.from(mix & 7u32)) & 255usize)
            Vec.push(inout out, out_b)
            ref_pos = ref_pos + 1usize
            s1 = s1 +% u64.from(out_b)
            s2 = s2 ^ (s1 << 1u64)
            s3 = s3 +% (u64.from(out_b) *% 3u64)
            s4 = s4 ^ (s3 >> 1u64)
        }
        f_acc = f_acc + f32.from(out[Vec.len(out) - 1usize]) * 0.0625f32
        ip = ip + burst
    }
    var h: u64 = s0 ^ s1 ^ s2 ^ s3 ^ s4 ^ u64.from(ip) ^ u64.from(Vec.len(out))
    for i in 0usize..Vec.len(out) {
        h = (h *% 1099511628211u64) ^ u64.from(out[i])
    }
    (h, bitcast.[u32](f_acc))
}

// 8. Cold Vec.push grow on an inout Vec parameter (inline fast path) and stack-promoted local Vec.
fn push_grow_inout_u64(inout out: Vec[u64], count: usize) -> u64 needs Alloc {
    var a0: u64 = 17u64
    var a1: u64 = 31u64
    var a2: u64 = 61u64
    var a3: u64 = 127u64
    for i in 0usize..count {
        let v = (u64.from(i) *% 13u64) ^ a0 ^ a1
        Vec.push(inout out, v)
        a0 = a0 +% (v & 255u64) +% 1u64
        a1 = (a1 *% 3u64) ^ (v >> 2u64)
        a2 = a2 +% (a0 ^ a1)
        a3 = a3 ^ (a2 >> 1u64)
    }
    a0 ^ a1 ^ a2 ^ a3 ^ u64.from(Vec.len(out))
}

fn push_grow_stack_promo(count: usize) -> u64 needs Alloc {
    var pv = Vec.[u32].new()
    var s0: u64 = 5u64
    var s1: u64 = 9u64
    var s2: u64 = 15u64
    for i in 0usize..count {
        let e = u32.trunc((i *% 7usize) +% 3usize)
        Vec.push(inout pv, e)
        s0 = s0 +% u64.from(e)
        s1 = s1 ^ (s0 << 1u64)
        s2 = s2 +% (s1 & 1023u64)
    }
    var h: u64 = s0 ^ s1 ^ s2 ^ u64.from(Vec.len(pv))
    for i in 0usize..Vec.len(pv) {
        h = (h *% 131u64) +% u64.from(pv[i])
    }
    h
}

// 9. Borrowed in-slice parameters use slice SROA for element reads and Slice.len.
fn sum_in_borrow_slice(in s: view [f32]) -> u64 {
    let n = Slice.len(s)
    var acc: u64 = 0u64
    for i in 0usize..n {
        let v = s[i] + s[n - 1usize - i]
        acc = (acc *% 131u64) +% u64.from(bitcast.[u32](v))
    }
    acc
}

// 10. Folded constants and clobbering call expressions assigned into indexed slices and fixed arrays.
fn assign_consts_and_calls(inout dst_u: view mut [u32], inout dst_f: view mut [f64]) -> u64 {
    var arr_u: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    var arr_f: [f64; 4] = [0.0, 0.0, 0.0, 0.0]
    for i in 0usize..3usize {
        dst_u[i + 1usize] = FOLDED_U32 +% u32.trunc(i)
        dst_f[i + 1usize] = FOLDED_F64 + EPS_F64
        arr_u[i + 1usize] = side_effect_val(i + 2usize)
        arr_f[i + 1usize] = float_call_clobber(f64.from(i) + 1.5)
    }
    for i in 0usize..3usize {
        dst_u[i + 1usize] = dst_u[i + 1usize] +% side_effect_val(i + 5usize)
        dst_f[i + 1usize] = dst_f[i + 1usize] + float_call_clobber(f64.from(i) + 0.5)
    }
    var h: u64 = 0u64
    for i in 0usize..4usize {
        h = (h *% 131u64) +% u64.from(dst_u[i]) +% u64.from(arr_u[i]) +%
            bitcast.[u64](dst_f[i]) +% bitcast.[u64](arr_f[i])
    }
    h
}

fn mul2_all_unsigned(a8: u8, a16: u16, a32: u32, a64: u64, aus: usize) -> u64 {
    let r8a = a8 * 2u8
    let r8b = 2u8 * a8
    let r16a = a16 * 2u16
    let r16b = 2u16 * a16
    let r32a = a32 * 2u32
    let r32b = 2u32 * a32
    let r64a = a64 * 2u64
    let r64b = 2u64 * a64
    let rusa = aus * 2usize
    let rusb = 2usize * aus
    u64.from(r8a) +% u64.from(r8b) +% u64.from(r16a) +% u64.from(r16b) +%
        u64.from(r32a) +% u64.from(r32b) +% r64a +% r64b +% u64.from(rusa) +% u64.from(rusb)
}

fn main() -> i32 needs Alloc {
    var spec_arr: [f32; 8] = [1.0f32, -2.0f32, 3.5f32, 0.25f32, -1.5f32, 4.0f32, 2.25f32, -0.75f32]
    var buf_arr: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    var out_arr: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    var buf_sl = Slice.as_mut(inout buf_arr)
    var out_sl = Slice.as_mut(inout out_arr)
    butterfly_inout(Slice.as_view(spec_arr), inout buf_sl, inout out_sl, 4usize)
    var fhash: u64 = 0u64
    for i in 0usize..8usize {
        fhash = (fhash *% 131u64) +% u64.from(bitcast.[u32](out_arr[i]))
    }

    var dst64: [u8; 64] = ZERO_U8_64
    var aux16: [u8; 16] = ZERO_U8_16
    var dst_sl = Slice.as_mut(inout dst64)
    var aux_sl = Slice.as_mut(inout aux16)
    let copy_h = copy_blocks_inout(inout dst_sl, inout aux_sl)

    var s_a: [u32; 4] = [100u32, 200u32, 300u32, 400u32]
    var sl_view = Slice.as_view(s_a)
    let rebind_v = rebind_via_helper(inout sl_view)
    let view_len_after = u64.from(Slice.len(sl_view))
    let view_head_after = sl_view[0usize]
    var sl_mut = Slice.as_mut(inout s_a)
    let reborrow_v = reborrow_mut_via_helper(inout sl_mut)
    let cap_v = capture_inout_slice(inout sl_mut)

    var gbox = GridBox.{ arr: ZERO_U32_16, stride: 4usize }
    var gv = Vec.[u32].new()
    Vec.resize(inout gv, 8usize, 1u32)
    let zp = PairU16.{ lo: 0u16, hi: 0u16 }
    var pairs_arr: [PairU16; 8] = [zp, zp, zp, zp, zp, zp, zp, zp]
    var pairs_sl = Slice.as_mut(inout pairs_arr)
    let idx_sum = index_assign_mix(inout gbox, inout gv, inout pairs_sl)

    var seed: [u8; 16] = [1u8, 3u8, 5u8, 7u8, 9u8, 11u8, 13u8, 15u8, 2u8, 4u8, 6u8, 8u8, 10u8, 12u8, 14u8, 16u8]
    let (push_h, push_fbits) = push_grow_pressure(Slice.as_view(seed), 64usize, 999usize) catch |_| {
        return 11
    }
    var push_err_seen: u32 = 0u32
    let _ = push_grow_pressure(Slice.as_view(seed), 64usize, 12usize) catch |_| {
        push_err_seen = 1u32
        (0u64, 0u32)
    }

    let m0 = mul2_all_unsigned(0u8, 0u16, 0u32, 0u64, 0usize)
    let m_max = mul2_all_unsigned(127u8, 32767u16, 0x7FFFFFFFu32, 0x7FFFFFFFFFFFFFFFu64, 0x7FFFFFFFFFFFFFFFusize)

    var inout_v = Vec.[u64].new()
    let inout_push_h = push_grow_inout_u64(inout inout_v, 192usize)
    let promo_push_h = push_grow_stack_promo(128usize)
    let out_view = Slice.as_view(out_arr)
    let in_borrow_h = sum_in_borrow_slice(out_view)
    var uf_u: [u32; 4] = [1u32, 2u32, 3u32, 4u32]
    var uf_f: [f64; 4] = [0.5, 1.5, 2.5, 3.5]
    var uf_u_sl = Slice.as_mut(inout uf_u)
    var uf_f_sl = Slice.as_mut(inout uf_f)
    let const_call_h = assign_consts_and_calls(inout uf_u_sl, inout uf_f_sl)

    io.println(fhash)
    io.println(copy_h)
    io.println(rebind_v)
    io.println(view_len_after)
    io.println(view_head_after)
    io.println(reborrow_v)
    io.println(s_a[0usize])
    io.println(s_a[1usize])
    io.println(cap_v)
    io.println(idx_sum)
    io.println(push_h)
    io.println(push_fbits)
    io.println(push_err_seen)
    io.println(m0)
    io.println(m_max)
    io.println(inout_push_h)
    io.println(promo_push_h)
    io.println(in_borrow_h)
    io.println(const_call_h)
    0
}
)";

    const auto srcPath = guard.path() / "sroa_index_regalloc.stria";
    const auto natBin = guard.path() / "sroa_index_regalloc_nat";
    const auto dbgBin = guard.path() / "sroa_index_regalloc_dbg";
    const auto cBin = guard.path() / "sroa_index_regalloc_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kMainSrc));

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

        const ProcResult dbgBuild =
            runCommand({selfHost->native.string(), "build-native", "-g", srcPath.string(), "-o", dbgBin.string()});
        ASSERT_EQ(dbgBuild.exitCode, 0) << dbgBuild.stderrText;
        EXPECT_TRUE(dbgBuild.stderrText.empty()) << dbgBuild.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult dbgRun = runCommand({dbgBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(dbgRun.exitCode, 0) << dbgRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_TRUE(dbgRun.stderrText.empty()) << dbgRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    ASSERT_FALSE(cRun.stdoutText.empty());
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);
    EXPECT_EQ(dbgRun.stdoutText, cRun.stdoutText);
    // Verify that negative SROA tests observe descriptor rebinding, re-borrowed mut helpers, and closure capture.
    EXPECT_NE(cRun.stdoutText.find("\n303\n3\n200\n330\n117\n229\n346\n"), std::string::npos) << cRun.stdoutText;

    // Verify dual-compiler parity on bootstrap and self-host for unsigned and signed checked * 2.
    constexpr std::string_view kMul2SafeSrc = R"(module mul2_safe

fn check_mul2(a8: u8, a16: u16, a32: u32, a64: u64, aus: usize) -> i32 {
    if ((a8 * 2u8) != 254u8) or ((2u8 * a8) != 254u8) { return 1 }
    if ((a16 * 2u16) != 65534u16) or ((2u16 * a16) != 65534u16) { return 2 }
    if ((a32 * 2u32) != 0xFFFFFFFEu32) or ((2u32 * a32) != 0xFFFFFFFEu32) { return 3 }
    if ((a64 * 2u64) != 0xFFFFFFFFFFFFFFFEu64) or ((2u64 * a64) != 0xFFFFFFFFFFFFFFFEu64) { return 4 }
    if ((aus * 2usize) != 0xFFFFFFFFFFFFFFFEusize) or ((2usize * aus) != 0xFFFFFFFFFFFFFFFEusize) { return 5 }
    if ((0u8 * 2u8) != 0u8) or ((2u16 * 0u16) != 0u16) or ((0u32 * 2u32) != 0u32) or ((2u64 * 0u64) != 0u64) { return 6 }
    0
}

fn check_signed_mul2_pos(p8: i8, p16: i16, p32: i32, p64: i64) -> i32 {
    if ((p8 * 2i8) != 126i8) or ((2i8 * p8) != 126i8) { return 11 }
    if ((p16 * 2i16) != 32766i16) or ((2i16 * p16) != 32766i16) { return 13 }
    if ((p32 * 2i32) != 2147483646i32) or ((2i32 * p32) != 2147483646i32) { return 15 }
    if ((p64 * 2i64) != 9223372036854775806i64) or ((2i64 * p64) != 9223372036854775806i64) { return 17 }
    0
}

fn check_signed_mul2_neg(n8: i8, n16: i16, n32: i32, n64: i64) -> i32 {
    if ((n8 * 2i8) != -128i8) or ((2i8 * n8) != -128i8) { return 12 }
    if ((n16 * 2i16) != -32768i16) or ((2i16 * n16) != -32768i16) { return 14 }
    if ((n32 * 2i32) != -2147483648i32) or ((2i32 * n32) != -2147483648i32) { return 16 }
    if ((n64 * 2i64) != (-4611686018427387904i64 - 4611686018427387904i64)) or
        ((2i64 * n64) != (-4611686018427387904i64 - 4611686018427387904i64)) {
        return 18
    }
    0
}

fn main() -> i32 {
    let rc1 = check_mul2(127u8, 32767u16, 0x7FFFFFFFu32, 0x7FFFFFFFFFFFFFFFu64, 0x7FFFFFFFFFFFFFFFusize)
    if rc1 != 0 { return rc1 }
    let rc2 = check_signed_mul2_pos(63i8, 16383i16, 1073741823i32, 4611686018427387903i64)
    if rc2 != 0 { return rc2 }
    let rc3 = check_signed_mul2_neg(-64i8, -16384i16, -1073741824i32, -4611686018427387904i64)
    if rc3 == 0 {
        io.println("mul2_safe_ok")
    }
    rc3
}
)";
    const auto mSafeSrc = guard.path() / "mul2_safe.stria";
    const auto mSafeBoot = guard.path() / "mul2_safe_boot";
    const auto mSafeSelf = guard.path() / "mul2_safe_self";
    ASSERT_TRUE(StriaTest::writeTextFile(mSafeSrc, kMul2SafeSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bSafeBoot =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", mSafeSrc.string(), "-o", mSafeBoot.string()});
        ASSERT_EQ(bSafeBoot.exitCode, 0) << bSafeBoot.stderrText;
        EXPECT_TRUE(bSafeBoot.stderrText.empty()) << bSafeBoot.stderrText;
        const ProcResult bSafeSelf =
            runCommand({selfHost->native.string(), "build-native", mSafeSrc.string(), "-o", mSafeSelf.string()});
        ASSERT_EQ(bSafeSelf.exitCode, 0) << bSafeSelf.stderrText;
        EXPECT_TRUE(bSafeSelf.stderrText.empty()) << bSafeSelf.stderrText;
    }
    const ProcResult rBoot = runCommand({mSafeBoot.string()});
    const ProcResult rSelf = runCommand({mSafeSelf.string()});
    ASSERT_EQ(rBoot.exitCode, 0) << rBoot.stderrText;
    ASSERT_EQ(rSelf.exitCode, 0) << rSelf.stderrText;
    EXPECT_EQ(rBoot.stdoutText, "mul2_safe_ok\n");
    EXPECT_EQ(rSelf.stdoutText, "mul2_safe_ok\n");

    // Verify overflow traps trigger for every unsigned and signed width in both operand orders.
    // Also verify bounds traps trigger on TK_ARRAY and inout view mut slices with arithmetic indices.
    struct TrapCase
    {
        const char* name;
        const char* body;
        bool checkBootstrap;
        const char* expectedErrSubstr;
    };
    const TrapCase trapCases[] = {
        {"u8_rhs_ovf", "fn f(x: u8) -> u8 { x * 2u8 }\nfn main() -> i32 { let _ = f(128u8)\n 0 }\n", true, "overflow"},
        {"u8_lhs_ovf", "fn f(x: u8) -> u8 { 2u8 * x }\nfn main() -> i32 { let _ = f(255u8)\n 0 }\n", true, "overflow"},
        {"u16_rhs_ovf", "fn f(x: u16) -> u16 { x * 2u16 }\nfn main() -> i32 { let _ = f(32768u16)\n 0 }\n", true,
         "overflow"},
        {"u16_lhs_ovf", "fn f(x: u16) -> u16 { 2u16 * x }\nfn main() -> i32 { let _ = f(65535u16)\n 0 }\n", true,
         "overflow"},
        {"u32_rhs_ovf", "fn f(x: u32) -> u32 { x * 2u32 }\nfn main() -> i32 { let _ = f(0x80000000u32)\n 0 }\n", true,
         "overflow"},
        {"u32_lhs_ovf", "fn f(x: u32) -> u32 { 2u32 * x }\nfn main() -> i32 { let _ = f(0xFFFFFFFFu32)\n 0 }\n", true,
         "overflow"},
        {"u64_rhs_ovf", "fn f(x: u64) -> u64 { x * 2u64 }\nfn main() -> i32 { let _ = f(0x8000000000000000u64)\n 0 }\n",
         true, "overflow"},
        {"u64_lhs_ovf", "fn f(x: u64) -> u64 { 2u64 * x }\nfn main() -> i32 { let _ = f(0xFFFFFFFFFFFFFFFFu64)\n 0 }\n",
         true, "overflow"},
        {"usize_rhs_ovf",
         "fn f(x: usize) -> usize { x * 2usize }\nfn main() -> i32 { let _ = f(0x8000000000000000usize)\n 0 }\n", true,
         "overflow"},
        {"usize_lhs_ovf",
         "fn f(x: usize) -> usize { 2usize * x }\nfn main() -> i32 { let _ = f(0xFFFFFFFFFFFFFFFFusize)\n 0 }\n", true,
         "overflow"},
        {"i8_pos_ovf", "fn f(x: i8) -> i8 { x * 2i8 }\nfn main() -> i32 { let _ = f(64i8)\n 0 }\n", true, "overflow"},
        {"i8_neg_ovf", "fn f(x: i8) -> i8 { 2i8 * x }\nfn main() -> i32 { let _ = f(-65i8)\n 0 }\n", true, "overflow"},
        {"i16_pos_ovf", "fn f(x: i16) -> i16 { x * 2i16 }\nfn main() -> i32 { let _ = f(16384i16)\n 0 }\n", true,
         "overflow"},
        {"i16_neg_ovf", "fn f(x: i16) -> i16 { 2i16 * x }\nfn main() -> i32 { let _ = f(-16385i16)\n 0 }\n", true,
         "overflow"},
        {"i32_pos_ovf", "fn f(x: i32) -> i32 { x * 2i32 }\nfn main() -> i32 { let _ = f(1073741824i32)\n 0 }\n", true,
         "overflow"},
        {"i32_neg_ovf", "fn f(x: i32) -> i32 { 2i32 * x }\nfn main() -> i32 { let _ = f(-1073741825i32)\n 0 }\n", true,
         "overflow"},
        {"i64_pos_ovf",
         "fn f(x: i64) -> i64 { x * 2i64 }\nfn main() -> i32 { let _ = f(4611686018427387904i64)\n 0 }\n", true,
         "overflow"},
        {"i64_neg_ovf",
         "fn f(x: i64) -> i64 { 2i64 * x }\nfn main() -> i32 { let _ = f(-4611686018427387905i64)\n 0 }\n", true,
         "overflow"},
        {"arr_arith_oob",
         "fn read_arr(i: usize) -> u8 {\n    var a: [u8; 4] = [1u8, 2u8, 3u8, 4u8]\n    a[i + 1usize]\n}\n"
         "fn main() -> i32 { let _ = read_arr(3usize)\n 0 }\n",
         false, "bounds"},
        {"inout_slice_arith_oob",
         "fn write_sl(inout s: view mut [u8], i: usize) {\n    s[i + 1usize] = 9u8\n}\n"
         "fn main() -> i32 {\n    var a: [u8; 4] = [0u8, 0u8, 0u8, 0u8]\n    var sl = Slice.as_mut(inout a)\n"
         "    write_sl(inout sl, 3usize)\n    0\n}\n",
         false, "bounds"},
    };
    for (const auto& tc : trapCases) {
        const auto tSrc = guard.path() / (std::string(tc.name) + ".stria");
        const auto tSelf = guard.path() / (std::string(tc.name) + "_self");
        if (!StriaTest::writeTextFile(tSrc, std::string("module ") + tc.name + "\n\n" + tc.body)) {
            ADD_FAILURE() << "failed to write " << tc.name;
            continue;
        }
        bool selfBuilt = false;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            const ProcResult bSelf =
                runCommand({selfHost->native.string(), "build-native", tSrc.string(), "-o", tSelf.string()});
            EXPECT_EQ(bSelf.exitCode, 0) << tc.name << ": " << bSelf.stderrText;
            selfBuilt = (bSelf.exitCode == 0);
            if (tc.checkBootstrap) {
                const auto tBoot = guard.path() / (std::string(tc.name) + "_boot");
                const ProcResult bBoot =
                    runCommand({STRIA_BOOTSTRAP_BIN_PATH, "build-native", tSrc.string(), "-o", tBoot.string()});
                EXPECT_EQ(bBoot.exitCode, 0) << tc.name << ": " << bBoot.stderrText;
                if (bBoot.exitCode == 0) {
                    const ProcResult rB = runCommand({tBoot.string()});
                    EXPECT_EQ(rB.exitCode, 128 + SIGILL) << "bootstrap did not trap with SIGILL on " << tc.name;
                }
            }
        }
        if (selfBuilt) {
            const ProcResult rS = runCommand({tSelf.string()});
            EXPECT_NE(rS.exitCode, 0) << "self-host did not trap on " << tc.name;
            EXPECT_NE(rS.stderrText.find(tc.expectedErrSubstr), std::string::npos)
                << tc.name << " stderr: " << rS.stderrText;
        }
    }
}

TEST(NativePerfParityTest, RegisterReturnAbiPairAndFallibleParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_regret_abi");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module regret_abi_parity

@flat
enum SmallErr {
    Eof,
    BadTag,
    Overflow,
}

@flat
enum ExtraErr {
    Denied,
}

@flat
struct Vec2F32 {
    x: f32,
    y: f32,
}

@flat
struct Vec2F64 {
    x: f64,
    y: f64,
}

@flat
struct PairU64 {
    lo: u64,
    hi: u64,
}

@flat @zero_pad
struct PaddedPair {
    tag: u8,
    val: u64,
}

table ItemRow {
    val: u64,
}

cap Marker {}

// Large enough to stay non-inlined so direct register-return ABI paths run.
fn make_f32_pair(a: f32, b: f32, mode: i32, inout log: i64) -> (f32, f32) {
    defer { log = log +% 1i64 }
    var x = a * 1.5f32 + b * 0.25f32
    var y = b * 2.5f32 - a * 0.5f32
    for i in 0i32..6i32 {
        let fi = f32.from(i) * 0.125f32
        x = x + fi
        y = y - fi * 0.5f32
    }
    if mode == 1i32 {
        return (x + 1.0f32, y - 1.0f32)
    }
    if mode == 2i32 {
        (y, x)
    } else {
        (x, y)
    }
}

fn make_f64_pair(a: f64, b: f64, flag: bool) -> (f64, f64) {
    var x = a * 1.25 + b * 0.5
    var y = b * 1.75 - a * 0.25
    for i in 0i32..5i32 {
        x = x + f64.from(i) * 0.1
        y = y + f64.from(i) * 0.2
    }
    if flag {
        return (x * 2.0, y * 3.0)
    }
    (x, y)
}

fn make_mixed_f32_f64(a: f32, b: f64) -> (f32, f64) {
    var x = a + 1.5f32
    var y = b * 2.25
    for i in 0i32..5i32 {
        x = x + f32.from(i) * 0.25f32
        y = y + f64.from(i) * 0.5
    }
    (x, y)
}

fn make_padded_pair(tag: u8, val: u64) -> PaddedPair {
    var v = val
    for i in 0u64..5u64 {
        v = (v *% 3u64) +% i
    }
    PaddedPair.{ tag: tag, val: v }
}

fn consume_padded_pair(p: PaddedPair) -> u64 {
    let raw = bitcast.[[u8; 16]](p)
    var pad_or: u64 = 0u64
    for i in 9usize..16usize {
        pad_or = pad_or | u64.from(raw[i])
    }
    assert(pad_or == 0u64)
    u64.from(p.tag) *% 1000u64 +% p.val
}

// Exercises RET_ABI_GP2 and RET_ABI_XMM2 functions whose tail is a with block with defer cleanup.
fn defer_scope_gp2(a: u64, b: u64, inout log: i64) -> (u64, u64) {
    defer { log = log +% 5i64 }
    with Marker = Marker.{} {
        var x = a +% 10u64
        var y = b +% 20u64
        for i in 0u64..4u64 {
            x = x +% i
            y = y ^ (x +% 1u64)
        }
        (x, y)
    }
}

fn defer_scope_xmm2(a: f32, b: f32, inout log: i64) -> (f32, f32) {
    defer { log = log +% 6i64 }
    with Marker = Marker.{} {
        var x = a * 2.0f32
        var y = b * 3.0f32
        for i in 0i32..4i32 {
            x = x + f32.from(i) * 0.5f32
            y = y - f32.from(i) * 0.25f32
        }
        (x, y)
    }
}

fn bump_gp(inout log: i64, x: u64) -> u64 {
    for i in 0u64..4u64 {
        log = log *% 3i64 +% i64.trunc(i +% 1u64)
    }
    x +% u64.trunc(log & 255i64)
}

fn bump_f32(inout log: i64, x: f32) -> f32 {
    for i in 0i32..4i32 {
        log = log *% 5i64 +% i64.from(i + 2i32)
    }
    x + f32.from(log & 63i64) * 0.25f32
}

// Exercises out-of-order struct literal source evaluation order and live register preservation.
fn make_swapped_pair_a(x: u64, y: u64, inout log: i64) -> PairU64 {
    let keep_y = y +% 7u64
    let keep_x = x +% 3u64
    PairU64.{ hi: keep_y, lo: bump_gp(inout log, keep_x) }
}

fn make_swapped_pair_b(x: u64, y: u64, inout log: i64) -> PairU64 {
    let keep_y = y +% 11u64
    let keep_x = x +% 5u64
    PairU64.{ hi: bump_gp(inout log, keep_x), lo: keep_y }
}

fn make_swapped_vec_a(x: f32, y: f32, inout log: i64) -> Vec2F32 {
    let keep_y = y + 2.5f32
    let keep_x = x + 1.5f32
    Vec2F32.{ y: keep_y, x: bump_f32(inout log, keep_x) }
}

fn make_swapped_vec_b(x: f32, y: f32, inout log: i64) -> Vec2F32 {
    let keep_y = y + 3.5f32
    let keep_x = x + 4.5f32
    Vec2F32.{ y: bump_f32(inout log, keep_x), x: keep_y }
}

// Exercises errdefer GVN isolation so expressions cached on the untaken error path do not leak.
fn errdefer_gvn_probe(s: view [u64], idx: usize, ok_arg: u64, inout log: i64) -> u64 fails SmallErr {
    errdefer {
        let e_val = s[idx] +% 13u64
        log = log +% i64.trunc(e_val)
    }
    let ok_v = fallible_u64(ok_arg, inout log)?
    let after_v = s[idx] +% 13u64
    ok_v +% after_v
}

// Exercises early return inside Table.each within a fallible function.
fn table_each_in_fallible(fail_after: bool, inout log: i64) -> u64 needs Alloc fails SmallErr {
    var tbl = Table.[ItemRow].new(4usize)
    let _ = Table.insert(inout tbl, ItemRow.{ val: 10u64 })
    let _ = Table.insert(inout tbl, ItemRow.{ val: 20u64 })
    let _ = Table.insert(inout tbl, ItemRow.{ val: 30u64 })
    var sum: u64 = 0u64
    Table.each(in tbl.col.val, |_, v| {
        if v == 20u64 {
            return
        }
        sum = sum +% v
    })
    let extra = fallible_u64(if fail_after { 0u64 } else { 5u64 }, inout log)?
    sum +% extra
}

// Dedicated non-inlined register-return probes with distinct sentinels for disassembly verification.
fn ret_xmm2_probe(a: f32, b: f32) -> (f32, f32) {
    var acc_a = a
    var acc_b = b
    var tag: u32 = 0x5a5a1111u32
    for i in 0u32..5u32 {
        acc_a = acc_a + f32.from(i) * 0.5f32
        acc_b = acc_b + f32.from(i) * 0.25f32
        tag = tag ^ i
    }
    (acc_a + f32.from(tag & 3u32), acc_b + 1.0f32)
}

fn ret_gp2_probe(a: u64, b: u64) -> (u64, u64) {
    var x = a ^ 0x5a5a2222u64
    var y = b +% 0x1357u64
    for i in 0u64..5u64 {
        x = (x *% 3u64) +% i
        y = y ^ (x >> 1u64)
    }
    (x, y)
}

fn make_vec2_f32(a: f32, b: f32, inout log: i64) -> Vec2F32 {
    defer { log = log +% 2i64 }
    var x = a + 0.5f32
    var y = b - 0.5f32
    for i in 0i32..5i32 {
        x = x + f32.from(i) * 0.25f32
        y = y + f32.from(i) * 0.75f32
    }
    Vec2F32.{ x: x, y: y }
}

fn make_vec2_f64(a: f64, b: f64) -> Vec2F64 {
    var x = a * 2.0
    var y = b * 3.0
    for i in 0i32..5i32 {
        x = x + f64.from(i)
        y = y - f64.from(i) * 0.5
    }
    Vec2F64.{ x: x, y: y }
}

fn consume_vec2_f32(v: Vec2F32) -> i64 {
    i64.trunc((v.x * 100.0f32) + (v.y * 10.0f32))
}

fn make_gp_pair(a: u64, b: u64, inout log: i64) -> (u64, u64) {
    defer { log = log +% 3i64 }
    var x = a ^ 0x1234u64
    var y = b +% 0x5678u64
    for i in 0u64..6u64 {
        x = (x *% 3u64) ^ (i +% y)
        y = y +% (x >> 2u64)
    }
    (x, y)
}

fn make_narrow_pair(a: i32, b: u8) -> (i32, u8) {
    var x = a
    var y = b
    for i in 0i32..4i32 {
        x = x - i - 10i32
        y = y +% u8.trunc(i + 50i32)
    }
    (x, y)
}

fn make_pair_struct(a: u64, b: u64) -> PairU64 {
    var lo = a
    var hi = b
    for i in 0u64..5u64 {
        lo = lo +% (i *% 7u64)
        hi = hi ^ (lo +% 11u64)
    }
    PairU64.{ lo: lo, hi: hi }
}

fn pick_str(flag: bool) -> Str {
    for _ in 0i32..3i32 {
    }
    if flag {
        return "alpha_pair"
    }
    "beta_slice_val"
}

fn sub_view(s: view [u8], off: usize, len: usize) -> view [u8] {
    for _ in 0i32..3i32 {
    }
    Slice.sub(s, off, off + len)
}

fn make_temp_vec(n: usize) -> Vec[u8] needs Alloc {
    var v = Vec.[u8].with_capacity(n)
    for i in 0usize..n {
        Vec.push(inout v, u8.trunc(i + 1usize))
    }
    move v
}

// Takes an owned temporary by pointer so post-call drops must preserve return registers.
fn pair_with_temp_drop(in v: Vec[u8], scale: f32) -> (f32, f32) {
    var sum: u64 = 0u64
    for i in 0usize..Vec.len(v) {
        sum = sum +% u64.from(v[i])
    }
    let f = f32.from(sum)
    (f * scale, f * (scale + 1.0f32))
}

fn gp2_with_temp_drop(in v: Vec[u8], salt: u64) -> (u64, u64) {
    var sum: u64 = 0u64
    for i in 0usize..Vec.len(v) {
        sum = sum +% u64.from(v[i])
    }
    (sum +% salt, (sum ^ salt) +% 17u64)
}

fn res_gp_with_temp_drop(in v: Vec[u8], fail_flag: bool) -> u64 fails SmallErr {
    var sum: u64 = 0u64
    for i in 0usize..Vec.len(v) {
        sum = sum +% u64.from(v[i])
    }
    if fail_flag {
        fail SmallErr.BadTag
    }
    sum +% 100u64
}

fn res_f32_with_temp_drop(in v: Vec[u8], fail_flag: bool) -> f32 fails SmallErr {
    var sum: u64 = 0u64
    for i in 0usize..Vec.len(v) {
        sum = sum +% u64.from(v[i])
    }
    if fail_flag {
        fail SmallErr.Overflow
    }
    f32.from(sum) * 0.5f32
}

fn fallible_u64(x: u64, inout log: i64) -> u64 fails SmallErr {
    defer { log = log +% 10i64 }
    errdefer { log = log +% 100i64 }
    var acc = x
    for i in 0u64..4u64 {
        acc = acc +% i
    }
    if x == 0u64 {
        fail SmallErr.Eof
    }
    if x == 99u64 {
        return acc +% 500u64
    }
    acc
}

fn fallible_f64(x: f64, do_fail: bool, inout log: i64) -> f64 fails SmallErr {
    defer { log = log +% 20i64 }
    errdefer { log = log +% 200i64 }
    var acc = x * 2.0
    for i in 0i32..4i32 {
        acc = acc + f64.from(i) * 0.5
    }
    if do_fail {
        fail SmallErr.Overflow
    }
    acc
}

fn fallible_unit(ok: bool, inout log: i64) fails SmallErr {
    defer { log = log +% 30i64 }
    errdefer { log = log +% 300i64 }
    for _ in 0i32..3i32 {
    }
    if !ok {
        fail SmallErr.BadTag
    }
}

fn nested_try_caller(a: u64, b: f64, fail_unit: bool, fail_f64: bool, inout log: i64) -> i64 fails SmallErr | ExtraErr {
    defer { log = log +% 1000i64 }
    errdefer { log = log +% 10000i64 }
    let v1 = fallible_u64(a, inout log)?
    fallible_unit(!fail_unit, inout log)?
    let v2 = fallible_f64(b, fail_f64, inout log)?
    if a == 77u64 {
        fail ExtraErr.Denied
    }
    i64.trunc(v1) + i64.trunc(v2 * 10.0)
}

// Address-taken functions must keep standard ABI for both direct and indirect calls.
fn addr_pair_f32(a: f32, b: f32) -> (f32, f32) {
    var x = a + 1.0f32
    var y = b + 2.0f32
    for i in 0i32..4i32 {
        x = x + f32.from(i) * 0.5f32
        y = y - f32.from(i) * 0.25f32
    }
    (x, y)
}

fn addr_pair_u64(a: u64, b: u64) -> (u64, u64) {
    var x = a
    var y = b
    for i in 0u64..4u64 {
        x = x +% i +% 3u64
        y = y ^ (x +% 1u64)
    }
    (x, y)
}

fn addr_fallible_i32(x: i32) -> i32 fails SmallErr {
    for _ in 0i32..3i32 {
    }
    if x < 0i32 {
        fail SmallErr.BadTag
    }
    x * 7i32 + 3i32
}

fn addr_fallible_f64(x: f64) -> f64 fails SmallErr {
    for _ in 0i32..3i32 {
    }
    if x < 0.0 {
        fail SmallErr.Eof
    }
    x * 4.0 + 1.5
}

@tailcall
fn tco_pair_u64(n: u64, a: u64, b: u64) -> (u64, u64) {
    if n == 0u64 {
        return (a, b)
    }
    tco_pair_u64(n - 1u64, a +% n, b ^ (a +% n))
}

@tailcall
fn tco_pair_f32(n: u32, a: f32, b: f32) -> (f32, f32) {
    if n == 0u32 {
        return (a, b)
    }
    tco_pair_f32(n - 1u32, a + 0.5f32, b - 0.25f32)
}

fn rec_fallible_u64(n: u64, acc: u64, bad_at: u64) -> u64 fails SmallErr {
    if n == bad_at {
        fail SmallErr.Overflow
    }
    if n == 0u64 {
        return acc
    }
    rec_fallible_u64(n - 1u64, acc +% n, bad_at)?
}

// High register pressure keeps 10 GP and 8 XMM locals live across register-returned calls.
fn high_pressure_check(seed: u64, fseed: f32, inout log: i64) -> i64 {
    let g0 = seed +% 1u64
    let g1 = seed +% 2u64
    let g2 = seed +% 3u64
    let g3 = seed +% 4u64
    let g4 = seed +% 5u64
    let g5 = seed +% 6u64
    let g6 = seed +% 7u64
    let g7 = seed +% 8u64
    let g8 = seed +% 9u64
    let g9 = seed +% 10u64
    let x0 = fseed + 0.5f32
    let x1 = fseed + 1.0f32
    let x2 = fseed + 1.5f32
    let x3 = fseed + 2.0f32
    let x4 = fseed + 2.5f32
    let x5 = fseed + 3.0f32
    let x6 = fseed + 3.5f32
    let x7 = fseed + 4.0f32

    let (fl, fr) = make_f32_pair(x0, x7, 0i32, inout log)
    let (gl, gh) = make_gp_pair(g0, g9, inout log)
    let ok_u = fallible_u64(g5, inout log) catch |_| 999u64
    let fsum = x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7 + fl + fr
    let gsum = g0 +% g1 +% g2 +% g3 +% g4 +% g5 +% g6 +% g7 +% g8 +% g9 +% gl +% gh +% ok_u
    i64.trunc(gsum & 0xFFFFu64) + i64.trunc(fsum * 10.0f32)
}

fn main() -> i32 needs Alloc {
    var log: i64 = 0i64
    let (f0, f1) = make_f32_pair(1.5f32, 2.5f32, 0i32, inout log)
    let (_, f1_m1) = make_f32_pair(1.5f32, 2.5f32, 1i32, inout log)
    let f_m2_0 = make_f32_pair(1.5f32, 2.5f32, 2i32, inout log).0
    let f_m2_1 = make_f32_pair(1.5f32, 2.5f32, 2i32, inout log).1
    io.println(i64.trunc((f0 + f1 + f1_m1 + f_m2_0 + f_m2_1) * 100.0f32))

    let (d0, d1) = make_f64_pair(2.0, 3.0, false)
    let (d2, d3) = make_f64_pair(2.0, 3.0, true)
    io.println(i64.trunc((d0 + d1 + d2 + d3) * 100.0))

    let v2 = make_vec2_f32(3.0f32, 4.0f32, inout log)
    let v2x = make_vec2_f32(1.0f32, 2.0f32, inout log).x
    let v2y = make_vec2_f32(1.0f32, 2.0f32, inout log).y
    io.println(consume_vec2_f32(v2) + consume_vec2_f32(make_vec2_f32(2.0f32, 5.0f32, inout log)) + i64.trunc((v2x + v2y) * 10.0f32))

    let v2d = make_vec2_f64(4.0, 5.0)
    io.println(i64.trunc((v2d.x + v2d.y) * 10.0))

    let (g0, g1) = make_gp_pair(10u64, 20u64, inout log)
    let g_idx1 = make_gp_pair(10u64, 20u64, inout log).1
    io.println(g0 ^ g1 ^ g_idx1)

    let (ni, nb) = make_narrow_pair(-5i32, 220u8)
    io.println(i64.from(ni) * 1000i64 + i64.from(nb))

    var ps = make_pair_struct(13u64, 29u64)
    let ps_hi = make_pair_struct(13u64, 29u64).hi
    io.println(ps.lo ^ ps.hi ^ ps_hi)

    let s1 = pick_str(true)
    let s2 = pick_str(false)
    io.println(Slice.len(s1) * 100usize + Slice.len(s2) + usize.from(s1[0usize]) + usize.from(s2[1usize]))

    var raw: [u8; 8] = [10u8, 20u8, 30u8, 40u8, 50u8, 60u8, 70u8, 80u8]
    let sv = sub_view(Slice.as_view(raw), 2usize, 4usize)
    io.println(Slice.len(sv) * 1000usize + usize.from(sv[0usize]) + usize.from(sv[3usize]))

    let (td0, td1) = pair_with_temp_drop(in make_temp_vec(5usize), 2.0f32)
    let (tdg0, tdg1) = gp2_with_temp_drop(in make_temp_vec(7usize), 31u64)
    let td_gp_ok = res_gp_with_temp_drop(in make_temp_vec(6usize), false) catch |_| 0u64
    let td_gp_err = res_gp_with_temp_drop(in make_temp_vec(6usize), true) catch |e| {
        if e == SmallErr.BadTag { 777u64 } else { 1u64 }
    }
    let td_f_ok = res_f32_with_temp_drop(in make_temp_vec(4usize), false) catch |_| -1.0f32
    let td_f_err = res_f32_with_temp_drop(in make_temp_vec(4usize), true) catch |e| {
        if e == SmallErr.Overflow { 99.0f32 } else { 0.0f32 }
    }
    io.println(i64.trunc((td0 + td1 + td_f_ok + td_f_err) * 10.0f32) + i64.trunc(td_gp_ok + td_gp_err + tdg0 + tdg1))

    let (mx0, mx1) = make_mixed_f32_f64(2.25f32, 3.5)
    let pp = make_padded_pair(7u8, 41u64)
    io.println(i64.trunc(f64.from(mx0) * 100.0 + mx1 * 100.0) + i64.trunc(consume_padded_pair(pp)))

    let (dsg0, dsg1) = defer_scope_gp2(9u64, 15u64, inout log)
    let (dsx0, dsx1) = defer_scope_xmm2(1.5f32, 2.5f32, inout log)
    let swa = make_swapped_pair_a(11u64, 22u64, inout log)
    let swb = make_swapped_pair_b(13u64, 24u64, inout log)
    let swva = make_swapped_vec_a(1.0f32, 2.0f32, inout log)
    let swvb = make_swapped_vec_b(3.0f32, 4.0f32, inout log)
    io.println((dsg0 ^ dsg1 ^ swa.lo ^ swa.hi ^ swb.lo ^ swb.hi) +% u64.trunc((dsx0 + dsx1 + swva.x + swva.y + swvb.x + swvb.y) * 10.0f32))

    var gvn_arr: [u64; 4] = [101u64, 202u64, 303u64, 404u64]
    let gvn_ok = errdefer_gvn_probe(Slice.as_view(gvn_arr), 2usize, 8u64, inout log) catch |_| 0u64
    let gvn_err = errdefer_gvn_probe(Slice.as_view(gvn_arr), 1usize, 0u64, inout log) catch |_| 555u64
    let te_ok = table_each_in_fallible(false, inout log) catch |_| 0u64
    let te_err = table_each_in_fallible(true, inout log) catch |_| 777u64
    io.println(gvn_ok +% gvn_err +% te_ok +% te_err)

    let (px0, px1) = ret_xmm2_probe(1.25f32, 2.75f32)
    let (pg0, pg1) = ret_gp2_probe(17u64, 23u64)
    io.println(i64.trunc((px0 + px1) * 100.0f32) + i64.trunc(pg0 ^ pg1))

    let r_ok = nested_try_caller(12u64, 3.0, false, false, inout log) catch |_| -1i64
    let r_e1 = nested_try_caller(0u64, 3.0, false, false, inout log) catch |_| -2i64
    let r_e2 = nested_try_caller(12u64, 3.0, true, false, inout log) catch |_| -3i64
    let r_e3 = nested_try_caller(12u64, 3.0, false, true, inout log) catch |_| -4i64
    let r_e4 = nested_try_caller(77u64, 3.0, false, false, inout log) catch |_| -5i64
    let r_ret = fallible_u64(99u64, inout log) catch |_| 0u64
    io.println(r_ok + r_e1 + r_e2 + r_e3 + r_e4 + i64.trunc(r_ret))

    // Compare direct and indirect FnValue calls of the exact same address-taken functions.
    let fp_f32: fn(f32, f32) -> (f32, f32) = addr_pair_f32
    let fp_u64: fn(u64, u64) -> (u64, u64) = addr_pair_u64
    let fp_i32: fn(i32) -> i32 fails SmallErr = addr_fallible_i32
    let fp_f64: fn(f64) -> f64 fails SmallErr = addr_fallible_f64
    let (df0, df1) = addr_pair_f32(2.0f32, 3.0f32)
    let (if0, if1) = fp_f32(2.0f32, 3.0f32)
    let (du0, du1) = addr_pair_u64(7u64, 11u64)
    let (iu0, iu1) = fp_u64(7u64, 11u64)
    let di_ok = addr_fallible_i32(5i32) catch |_| -99i32
    let ii_ok = fp_i32(5i32) catch |_| -99i32
    let di_err = addr_fallible_i32(-2i32) catch |e| if e == SmallErr.BadTag { 42i32 } else { 0i32 }
    let ii_err = fp_i32(-2i32) catch |e| if e == SmallErr.BadTag { 42i32 } else { 0i32 }
    let dd_ok = addr_fallible_f64(2.5) catch |_| -1.0
    let id_ok = fp_f64(2.5) catch |_| -1.0
    let dd_err = addr_fallible_f64(-1.0) catch |e| if e == SmallErr.Eof { 8.0 } else { 0.0 }
    let id_err = fp_f64(-1.0) catch |e| if e == SmallErr.Eof { 8.0 } else { 0.0 }
    assert((df0 == if0) and (df1 == if1))
    assert((du0 == iu0) and (du1 == iu1))
    assert((di_ok == ii_ok) and (di_err == ii_err))
    assert((dd_ok == id_ok) and (dd_err == id_err))
    io.println(i64.trunc((if0 + if1) * 100.0f32) + i64.trunc(iu0 ^ iu1) + i64.from(ii_ok + ii_err) + i64.trunc((id_ok + id_err) * 10.0))

    let (tp0, tp1) = tco_pair_u64(50u64, 1u64, 2u64)
    let (tf0, tf1) = tco_pair_f32(20u32, 1.0f32, 10.0f32)
    let tf_ok = rec_fallible_u64(40u64, 0u64, 999u64) catch |_| 0u64
    let tf_err = rec_fallible_u64(40u64, 0u64, 17u64) catch |e| if e == SmallErr.Overflow { 555u64 } else { 0u64 }
    io.println((tp0 ^ tp1) +% tf_ok +% tf_err +% u64.trunc((tf0 + tf1) * 100.0f32))

    io.println(high_pressure_check(19u64, 1.25f32, inout log))
    io.println(log)
    0
}
)";

    const auto srcPath = guard.path() / "regret_abi.stria";
    const auto natBin = guard.path() / "regret_abi_nat";
    const auto dbgBin = guard.path() / "regret_abi_dbg";
    const auto cBin = guard.path() / "regret_abi_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

        const ProcResult dbgBuild =
            runCommand({selfHost->native.string(), "build-native", "-g", srcPath.string(), "-o", dbgBin.string()});
        ASSERT_EQ(dbgBuild.exitCode, 0) << dbgBuild.stderrText;
        EXPECT_TRUE(dbgBuild.stderrText.empty()) << dbgBuild.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult dbgRun = runCommand({dbgBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(dbgRun.exitCode, 0) << dbgRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_TRUE(dbgRun.stderrText.empty()) << dbgRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    ASSERT_FALSE(cRun.stdoutText.empty());
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);
    EXPECT_EQ(dbgRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;

        // Verify ret_xmm2_probe returns in xmm0 and xmm1 without a hidden sret store through rdi.
        const size_t xmmMark = disRes.stdoutText.find("0x5a5a1111");
        ASSERT_NE(xmmMark, std::string::npos) << "expected sentinel 0x5a5a1111 in ret_xmm2_probe";
        const size_t xmmRet = disRes.stdoutText.find("\tret", xmmMark);
        ASSERT_NE(xmmRet, std::string::npos);
        const std::string_view xmmWindow(disRes.stdoutText.data() + xmmMark, xmmRet - xmmMark);
        EXPECT_NE(xmmWindow.find("xmm0"), std::string_view::npos) << "ret_xmm2_probe window:\n" << xmmWindow;
        EXPECT_NE(xmmWindow.find("xmm1"), std::string_view::npos) << "ret_xmm2_probe window:\n" << xmmWindow;
        EXPECT_EQ(xmmWindow.find("[rdi"), std::string_view::npos) << "unexpected sret store:\n" << xmmWindow;

        // Verify ret_gp2_probe returns in rax and rdx without a hidden sret store through rdi.
        const size_t gpMark = disRes.stdoutText.find("0x5a5a2222");
        ASSERT_NE(gpMark, std::string::npos) << "expected sentinel 0x5a5a2222 in ret_gp2_probe";
        const size_t gpRet = disRes.stdoutText.find("\tret", gpMark);
        ASSERT_NE(gpRet, std::string::npos);
        const std::string_view gpWindow(disRes.stdoutText.data() + gpMark, gpRet - gpMark);
        EXPECT_NE(gpWindow.find("rax"), std::string_view::npos) << "ret_gp2_probe window:\n" << gpWindow;
        EXPECT_NE(gpWindow.find("rdx"), std::string_view::npos) << "ret_gp2_probe window:\n" << gpWindow;
        EXPECT_EQ(gpWindow.find("PTR [rdi"), std::string_view::npos) << "unexpected sret store:\n" << gpWindow;
    }
}

TEST(NativePerfParityTest, HotLoopInliningAtomicLoadTryAndInoutStructParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_perf_hot_inline");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module hot_inline_parity

@flat
enum StreamErr {
    Eof,
    BadBit,
}

@flat
enum OuterErr {
    Extra,
}

struct SampleSlab {
    samples: Vec[Atomic[u32]],
}

impl SampleSlab {
    pub fn load_sample(in self: SampleSlab, idx: usize) -> f32 {
        bitcast.[f32](Atomic.load(self.samples[idx], .relaxed))
    }

    pub fn load_acquire(in self: SampleSlab, idx: usize) -> u32 {
        Atomic.load(self.samples[idx], .acquire)
    }
}

view struct BitReader {
    data: view [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl BitReader {
    pub fn read_u8(inout self: BitReader) -> u8 fails StreamErr {
        if self.pos >= Slice.len(self.data) {
            fail StreamErr.Eof
        }
        let b = self.data[self.pos]
        self.pos = self.pos + 1usize
        b
    }

    pub fn read_bit(inout self: BitReader) -> u32 fails StreamErr {
        if self.bits == 0u32 {
            let b = BitReader.read_u8(inout self)?
            self.buf = u64.from(b)
            self.bits = 8u32
        }
        let out = u32.trunc(self.buf & 1u64)
        self.buf = self.buf >> 1u64
        self.bits = self.bits - 1u32
        out
    }

    pub fn read_2bits(inout self: BitReader) -> u32 fails StreamErr {
        let b0 = BitReader.read_bit(inout self)?
        let b1 = BitReader.read_bit(inout self)?
        b0 | (b1 << 1u32)
    }

    // Contains defer/errdefer so it must stay non-inlined and still run its own cleanups.
    pub fn read_checked_with_defer(inout self: BitReader, inout trace: i64) -> u8 fails StreamErr {
        defer { trace = trace +% 1i64 }
        errdefer { trace = trace +% 10i64 }
        if self.pos >= Slice.len(self.data) {
            fail StreamErr.Eof
        }
        let b = self.data[self.pos]
        self.pos = self.pos + 1usize
        b
    }
}

@flat
struct Bit128 {
    lo: u64,
    hi: u64,
    pos: u32,
}

impl Bit128 {
    // Larger inout flat-struct reader (~90 AST nodes) that inlines inside hot loops.
    pub fn read(inout self: Bit128, n: u32) -> u32 {
        if n == 0u32 {
            return 0u32
        }
        let p = self.pos
        self.pos = p + n
        let mask = (1u64 << u64.from(n)) - 1u64
        if p < 64u32 {
            let rem = 64u32 - p
            if n <= rem {
                return u32.trunc((self.lo >> u64.from(p)) & mask)
            }
            let lo_part = self.lo >> u64.from(p)
            let hi_part = self.hi << u64.from(rem)
            return u32.trunc((lo_part | hi_part) & mask)
        }
        let hp = p - 64u32
        u32.trunc((self.hi >> u64.from(hp)) & mask)
    }
}

view struct RangeDec {
    data: view [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl RangeDec {
    // Multi-inout hot-loop mutator (~115 AST nodes) matching range decoder shape.
    pub fn decode_bit(inout self: RangeDec, inout probs: view mut [u16], idx: usize) -> u32 {
        let prob = u32.from(probs[idx])
        let bound = (self.range >> 11u32) * prob
        if self.code < bound {
            self.range = bound
            probs[idx] = u16.trunc(prob + ((2048u32 - prob) >> 5u32))
            if self.range < 0x0100_0000u32 {
                self.range = self.range << 8u32
                self.code = (self.code << 8u32) | u32.from(self.data[self.pos])
                self.pos = self.pos + 1usize
            }
            return 0u32
        }
        self.range = self.range - bound
        self.code = self.code - bound
        probs[idx] = u16.trunc(prob - (prob >> 5u32))
        if self.range < 0x0100_0000u32 {
            self.range = self.range << 8u32
            self.code = (self.code << 8u32) | u32.from(self.data[self.pos])
            self.pos = self.pos + 1usize
        }
        1u32
    }
}

@flat
struct RangeEnc {
    low: u64,
    range: u32,
    cache: u8,
}

impl RangeEnc {
    pub fn flush_byte(inout self: RangeEnc, inout out: Vec[u8]) needs Alloc {
        Vec.push(inout out, u8.trunc((self.low >> 24u64) & 0xFFu64) ^ self.cache)
        self.cache = u8.trunc(self.low & 0xFFu64)
        self.low = (self.low & 0x00FF_FFFFu64) << 8u64
    }

    // Inout flat-struct mutator that calls a cold non-inlined flush helper.
    pub fn encode_bit(inout self: RangeEnc, inout out: Vec[u8], inout probs: view mut [u16], idx: usize, bit: u32) needs Alloc {
        let prob = u32.from(probs[idx])
        let bound = (self.range >> 11u32) * prob
        if bit == 0u32 {
            self.range = bound
            probs[idx] = u16.trunc(prob + ((2048u32 - prob) >> 5u32))
        } else {
            self.low = self.low + u64.from(bound)
            self.range = self.range - bound
            probs[idx] = u16.trunc(prob - (prob >> 5u32))
        }
        if self.range < 0x0100_0000u32 {
            self.range = self.range << 8u32
            RangeEnc.flush_byte(inout self, inout out)
        }
    }
}

fn swap_two_inout(inout a: u32, inout b: u32) {
    let t = a + 3u32
    a = b + 5u32
    b = t
}

fn decode_try_loop(data: view [u8], count: usize, inout trace: i64) -> u64 fails StreamErr | OuterErr {
    defer { trace = trace +% 100i64 }
    errdefer { trace = trace +% 1000i64 }
    var br = BitReader.{ data: data, pos: 0usize, buf: 0u64, bits: 0u32 }
    var acc: u64 = 0x51a72222u64
    for i in 0usize..count {
        let b2 = BitReader.read_2bits(inout br)?
        acc = (acc *% 5u64) +% u64.from(b2) +% u64.from(i)
        if i == 999usize {
            fail OuterErr.Extra
        }
    }
    acc ^ 0x51a72222u64
}

fn make_small_vec(n: usize) -> Vec[u8] needs Alloc {
    var v = Vec.[u8].with_capacity(n)
    for i in 0usize..n {
        Vec.push(inout v, u8.trunc(i *% 3usize +% 7usize))
    }
    move v
}

// Small fallible helper taking an in-borrowed Vec[u8] so temporary arguments register cleanup drops.
fn check_temp_vec_byte(in v: Vec[u8], idx: usize) -> u8 fails StreamErr {
    if idx >= Vec.len(v) {
        fail StreamErr.Eof
    }
    v[idx]
}

fn try_temp_drop_loop(rounds: usize, fail_at: usize, inout trace: i64) -> u64 needs Alloc fails StreamErr {
    defer { trace = trace +% 10000i64 }
    errdefer { trace = trace +% 100000i64 }
    var acc: u64 = 0u64
    for i in 0usize..rounds {
        let idx = if i == fail_at { 10usize } else { i & 3usize }
        let b = check_temp_vec_byte(in make_small_vec(4usize), idx)?
        acc = acc *% 17u64 +% u64.from(b)
    }
    acc
}

fn run_atomic_slab_loop(in slab: SampleSlab) -> (f32, u64) {
    var sum_f: f32 = 0.0f32
    var sum_u: u64 = 0x51a71111u64
    for i in 0usize..8usize {
        sum_f = sum_f + SampleSlab.load_sample(in slab, i)
        sum_u = sum_u +% u64.from(SampleSlab.load_acquire(in slab, i) & 0xFFFFu32)
    }
    (sum_f, sum_u ^ 0x51a71111u64)
}

fn run_bit128_loop(lo: u64, hi: u64) -> u64 {
    var b128 = Bit128.{ lo: lo, hi: hi, pos: 0u32 }
    var b_acc: u64 = 0x51a73333u64
    for i in 0u32..16u32 {
        let width = (i & 3u32) + 4u32
        let v = Bit128.read(inout b128, width)
        b_acc = (b_acc *% 31u64) ^ u64.from(v)
    }
    (b_acc ^ 0x51a73333u64) ^ u64.from(b128.pos)
}

fn run_rangedec_loop(stream: view [u8], inout psl: view mut [u16]) -> (u64, u64) {
    var dec = RangeDec.{ data: stream, pos: 0usize, range: 0xFFFF_FFFFu32, code: 0x1234_5678u32 }
    var d_bits: u64 = 0x51a74444u64
    for i in 0usize..24usize {
        let bit = RangeDec.decode_bit(inout dec, inout psl, i & 15usize)
        d_bits = (d_bits << 1u64) | u64.from(bit)
    }
    (d_bits ^ 0x51a74444u64, u64.from(dec.pos) ^ u64.from(dec.range))
}

fn run_rangeenc_loop(d_bits: u64, inout psl: view mut [u16]) -> u64 needs Alloc {
    var enc = RangeEnc.{ low: 0u64, range: 0xFFFF_FFFFu32, cache: 0u8 }
    var out = Vec.[u8].with_capacity(32usize)
    for i in 0usize..24usize {
        let bit = u32.trunc((d_bits >> u64.from(23usize - i)) & 1u64)
        RangeEnc.encode_bit(inout enc, inout out, inout psl, i & 15usize, bit)
    }
    var h: u64 = enc.low ^ u64.from(Vec.len(out))
    for i in 0usize..Vec.len(out) {
        h = (h *% 131u64) ^ u64.from(out[i])
    }
    h
}

fn main() -> i32 needs Alloc {
    // 1. Atomic.load inline helper inside loop with intervening mutations.
    var slab = SampleSlab.{ samples: Vec.[Atomic[u32]].with_capacity(8usize) }
    for i in 0usize..8usize {
        Vec.push(inout slab.samples, Atomic.new(bitcast.[u32](f32.from(i) * 1.5f32 + 0.25f32)))
    }
    var sum_f: f32 = 0.0f32
    var sum_u: u64 = 0u64
    for round in 0usize..4usize {
        let (rf, ru) = run_atomic_slab_loop(in slab)
        sum_f = sum_f + rf
        sum_u = sum_u +% ru
        Atomic.store(slab.samples[round], bitcast.[u32](f32.from(round + 10usize) * 0.5f32), .relaxed)
    }
    io.println(i64.trunc(sum_f * 100.0f32))
    io.println(sum_u)

    // 2. Inlined try (?) helpers on Ok, Err, temp-drop, defer/errdefer, catch, and callee-defer cases.
    var bytes: [u8; 4] = [0xA5u8, 0x3Cu8, 0xF0u8, 0x19u8]
    var trace: i64 = 0i64
    let ok_val = decode_try_loop(Slice.as_view(bytes), 16usize, inout trace) catch |_| 99999u64
    let err_val = decode_try_loop(Slice.as_view(bytes), 17usize, inout trace) catch |_| 88888u64
    let td_ok = try_temp_drop_loop(6usize, 99usize, inout trace) catch |_| 77777u64
    let td_err = try_temp_drop_loop(6usize, 3usize, inout trace) catch |_| 66666u64
    var br_catch = BitReader.{ data: Slice.as_view(bytes), pos: 4usize, buf: 0u64, bits: 0u32 }
    let c_val = BitReader.read_bit(inout br_catch) catch |e| if e == StreamErr.Eof { 77u32 } else { 0u32 }
    var br_def = BitReader.{ data: Slice.as_view(bytes), pos: 3usize, buf: 0u64, bits: 0u32 }
    let d_ok = BitReader.read_checked_with_defer(inout br_def, inout trace) catch |_| 0u8
    let d_err = BitReader.read_checked_with_defer(inout br_def, inout trace) catch |_| 255u8
    io.println(ok_val ^ td_ok)
    io.println(err_val ^ td_err)
    io.println(u64.from(c_val) * 1000u64 + u64.from(d_ok) * 10u64 + u64.from(d_err))
    io.println(trace)

    // 3. Hot-loop Bit128 inout flat-struct reader.
    io.println(run_bit128_loop(0xF1E2_D3C4_B5A6_9788u64, 0x1234_5678_9ABC_DEF0u64))

    // 4. Hot-loop RangeDec and RangeEnc multi-inout helpers + two-inout scalar mutator.
    var stream: [u8; 32] = [
        0x12u8, 0x34u8, 0x56u8, 0x78u8, 0x9Au8, 0xBCu8, 0xDEu8, 0xF1u8,
        0x23u8, 0x45u8, 0x67u8, 0x89u8, 0xABu8, 0xCDu8, 0xEFu8, 0x01u8,
        0x55u8, 0xAAu8, 0x33u8, 0xCCu8, 0x0Fu8, 0xF0u8, 0x11u8, 0x22u8,
        0x33u8, 0x44u8, 0x55u8, 0x66u8, 0x77u8, 0x88u8, 0x99u8, 0xAAu8,
    ]
    var probs: [u16; 16] = [
        1024u16, 1024u16, 1024u16, 1024u16, 1024u16, 1024u16, 1024u16, 1024u16,
        1024u16, 1024u16, 1024u16, 1024u16, 1024u16, 1024u16, 1024u16, 1024u16,
    ]
    var psl = Slice.as_mut(inout probs)
    let (d_bits, dec_state) = run_rangedec_loop(Slice.as_view(stream), inout psl)
    let enc_hash = run_rangeenc_loop(d_bits, inout psl)
    var x: u32 = 10u32
    var y: u32 = 20u32
    for _ in 0u32..5u32 {
        swap_two_inout(inout x, inout y)
    }
    io.println(d_bits)
    io.println((dec_state ^ enc_hash) ^ u64.from(x * 100u32 + y))
    0
}
)";

    const auto srcPath = guard.path() / "hot_inline.stria";
    const auto natBin = guard.path() / "hot_inline_nat";
    const auto dbgBin = guard.path() / "hot_inline_dbg";
    const auto cBin = guard.path() / "hot_inline_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

        const ProcResult dbgBuild =
            runCommand({selfHost->native.string(), "build-native", "-g", srcPath.string(), "-o", dbgBin.string()});
        ASSERT_EQ(dbgBuild.exitCode, 0) << dbgBuild.stderrText;
        EXPECT_TRUE(dbgBuild.stderrText.empty()) << dbgBuild.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult dbgRun = runCommand({dbgBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(dbgRun.exitCode, 0) << dbgRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    EXPECT_TRUE(dbgRun.stderrText.empty()) << dbgRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    ASSERT_FALSE(cRun.stdoutText.empty());
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);
    EXPECT_EQ(dbgRun.stdoutText, cRun.stdoutText);

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;

        const std::pair<const char*, const char*> loopSentinels[] = {
            {"run_atomic_slab_loop", "0x51a71111"},
            {"decode_try_loop", "0x51a72222"},
            {"run_bit128_loop", "0x51a73333"},
            {"run_rangedec_loop", "0x51a74444"},
        };
        for (const auto& [fnName, marker] : loopSentinels) {
            const size_t firstMark = disRes.stdoutText.find(marker);
            ASSERT_NE(firstMark, std::string::npos) << "expected sentinel " << marker << " in " << fnName;
            const size_t secondMark = disRes.stdoutText.find(marker, firstMark + 10U);
            ASSERT_NE(secondMark, std::string::npos) << "expected closing sentinel " << marker << " in " << fnName;
            const std::string_view loopWindow(disRes.stdoutText.data() + firstMark, secondMark - firstMark);
            EXPECT_EQ(loopWindow.find("\tcall"), std::string_view::npos)
                << "expected zero calls inside inlined " << fnName << ":\n"
                << loopWindow;
            EXPECT_EQ(loopWindow.find(" call "), std::string_view::npos)
                << "expected zero calls inside inlined " << fnName << ":\n"
                << loopWindow;
        }
    }
}

TEST(NativePerfParityTest, ZeroSpillCleanupsAndInlineRegallocParity)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_inline_regalloc");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module inline_regalloc_test

import std/io as io

@flat @zero_pad
struct WideItem {
    a: u64,
    b: u64,
    c: u64,
}

@flat @zero_pad
struct Box2d {
    x0: f64,
    y0: f64,
    x1: f64,
    y1: f64,
}

@flat @zero_pad
struct PairState {
    x: i64,
    y: i64,
}

struct VecHolder {
    out: Vec[u32],
}

fn clamp_axis(v: f64, lo: f64, hi: f64) -> f64 {
    if v < lo {
        return lo - v
    }
    if v > hi {
        return v - hi
    }
    0.0
}

fn box_dist_sq(px: f64, py: f64, in b: Box2d) -> f64 {
    let dx = clamp_axis(px, b.x0, b.x1)
    let dy = clamp_axis(py, b.y0, b.y1)
    dx * dx + dy * dy
}

fn run_inline_float_loop(boxes: view [Box2d], px: f64, py: f64) -> f64 {
    var acc = 0.0
    var mark: u64 = u64.from(Slice.len(boxes)) ^ 0x51a7a111u64
    for i in 0usize..Slice.len(boxes) {
        let d = box_dist_sq(px + f64.from(i) * 0.25, py - f64.from(i) * 0.125, in boxes[i])
        acc = acc + d
    }
    mark = (mark ^ u64.from(Slice.len(boxes))) ^ 0x51a7a111u64
    acc + f64.from(mark)
}

fn mut_and_read_struct(inout st: PairState, old_x: i64, k: i64) -> i64 {
    st.x = st.x + k
    st.y = st.y + old_x
    old_x * 100i64 + st.x
}

fn mut_and_read_scalar(inout a: i64, old_a: i64) -> i64 {
    a = a + 7i64
    old_a * 10i64 + a
}

fn run_inout_alias_checks() -> i64 {
    var st = PairState.{ x: 5i64, y: 10i64 }
    var total: i64 = 0i64
    for _ in 0usize..4usize {
        let old_x = st.x
        total = total + mut_and_read_struct(inout st, old_x, 3i64)
    }
    var v: i64 = 4i64
    for _ in 0usize..3usize {
        let old_v = v
        total = total + mut_and_read_scalar(inout v, old_v)
    }
    total + st.x + st.y + v
}

fn ext_helper_const_and_float(inout st: PairState, scale: i64, bias: f64) -> f64 {
    let prev = st.x
    let next_v = prev * scale + 1i64
    st.x = next_v
    let f = f64.from(next_v) + bias
    f * 0.5
}

fn run_ext_helper_loop() -> i64 {
    var st = PairState.{ x: 2i64, y: 0i64 }
    var acc = 0.0
    for i in 0usize..5usize {
        let b = f64.from(i) * 1.5
        acc = acc + ext_helper_const_and_float(inout st, 3i64, b)
    }
    i64.trunc(acc * 10.0) + st.x
}

fn sink_slice_sum(s: view [u8]) -> u64 {
    var acc: u64 = 0u64
    for i in 0usize..Slice.len(s) {
        acc = acc +% u64.from(s[i]) *% (u64.from(i) +% 1u64)
    }
    for _ in 0usize..1usize {
        if Slice.len(s) > 1000usize {
            acc = acc ^ 1u64
        }
    }
    acc
}

fn sroa_slice_call_wrapper(a: view [u8], b: view [u8]) -> u64 {
    let r0 = sink_slice_sum(a)
    let r1 = sink_slice_sum(b)
    var s: u64 = 0u64
    for i in 0usize..Slice.len(a) {
        s = s +% u64.from(a[i])
    }
    r0 +% r1 +% s
}

fn float_cycle_target(a: f64, b: f64, c: f64, d: f64, e: f64, f: f64, g: f64, h: f64, extra: f64) -> f64 {
    var acc = a * 1.0 + b * 2.0 + c * 3.0 + d * 4.0 + e * 5.0 + f * 6.0 + g * 7.0 + h * 8.0 + extra * 9.0
    for _ in 0usize..2usize {
        acc = acc + 0.125
    }
    acc
}

fn float_f32_target(a: f32, b: f32, c: f32, d: f32) -> f32 {
    var acc = a * 1.0f32 + b * 2.0f32 + c * 3.0f32 + d * 4.0f32
    for _ in 0usize..2usize {
        acc = acc + 0.25f32
    }
    acc
}

fn test_direct_xmm_marshal(a: f64, b: f64, c: f64, d: f64, e: f64, f: f64, g: f64, h: f64, k: f64) -> i64 {
    // Pass permuted register arguments, constants, and a stack-passed 9th float argument.
    let r0 = float_cycle_target(b, a, d, c, f, e, h, g, k)
    let r1 = float_cycle_target(h, g, f, e, d, c, b, a, 2.5)
    let r2 = float_cycle_target(a, 0.0, c, -1.5, e, f, a + b, g, h)
    let f0 = float_f32_target(1.5f32, -2.0f32, 0.0f32, 3.25f32)
    i64.trunc((r0 + r1 + r2) * 8.0) + i64.trunc(f0 * 16.0f32)
}

fn high_pressure_inline_caller(seed: i64, fseed: f64) -> i64 {
    let g0 = seed + 1i64
    let g1 = seed + 2i64
    let g2 = seed + 3i64
    let g3 = seed + 4i64
    let g4 = seed + 5i64
    let g5 = seed + 6i64
    let g6 = seed + 7i64
    let g7 = seed + 8i64
    let g8 = seed + 9i64
    let g9 = seed + 10i64
    let g10 = seed + 11i64
    let g11 = seed + 12i64
    let x0 = fseed + 1.0
    let x1 = fseed + 2.0
    let x2 = fseed + 3.0
    let x3 = fseed + 4.0
    let x4 = fseed + 5.0
    let x5 = fseed + 6.0
    let x6 = fseed + 7.0
    let x7 = fseed + 8.0
    let x8 = fseed + 9.0
    let x9 = fseed + 10.0
    let x10 = fseed + 11.0
    let x11 = fseed + 12.0
    let x12 = fseed + 13.0
    let x13 = fseed + 14.0
    let b = Box2d.{ x0: 1.0, y0: 2.0, x1: 5.0, y1: 6.0 }
    let d0 = box_dist_sq(x0, x1, in b) + box_dist_sq(x12, x13, in b)
    let gsum = g0 + g1 + g2 + g3 + g4 + g5 + g6 + g7 + g8 + g9 + g10 + g11
    let xsum = x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7 + x8 + x9 + x10 + x11 + x12 + x13 + d0
    gsum + i64.trunc(xsum * 4.0)
}

fn check_branch_stack_rhs_and_const_lhs(
    a8: i8,
    b8: i8,
    u8a: u8,
    u8b: u8,
    a16: i16,
    b16: i16,
    u16a: u16,
    u16b: u16,
    a32: i32,
    b32: i32,
    u32a: u32,
    u32b: u32,
    a64: i64,
    b64: i64,
    u64a: u64,
    u64b: u64,
    inout io_lim: i64,
) -> u64 {
    var bits: u64 = 0u64
    if a8 < b8 { bits = bits | 1u64 }
    if u8a >= u8b { bits = bits | 2u64 }
    if a16 <= b16 { bits = bits | 4u64 }
    if u16a > u16b { bits = bits | 8u64 }
    if a32 < b32 { bits = bits | 16u64 }
    if u32a > u32b { bits = bits | 32u64 }
    if a64 < b64 { bits = bits | 64u64 }
    if u64a >= u64b { bits = bits | 128u64 }
    if a64 < io_lim { bits = bits | 256u64 }
    if io_lim >= b64 { bits = bits | 512u64 }

    // Constant LHS binary expressions: commutative and non-commutative.
    let c_add = 4096u64 +% (u64a & 255u64)
    let c_sub = 10000u64 -% (u64b & 255u64)
    let c_mul = 3u64 *% (u64a & 15u64)
    let c_shl = 1u64 << (u64a & 7u64)
    let c_shr = 0x80000000u64 >> (u64b & 7u64)
    let c_and = 0xFF00u64 & u64a
    let c_or = 0x0055u64 | (u64b & 0xFFu64)
    let c_xor = 0xAAAAu64 ^ (u64a & 0xFFFFu64)
    let c_cmp: u64 = if (-10i32 < a32) and (100u32 >= u32b) { 1u64 } else { 0u64 }
    let c_sat = 250u8 +| u8a
    let c_ssub = 5u8 -| u8b
    let c_div = 1000u64 / ((u64a & 7u64) + 1u64)
    let c_rem = 1000u64 % ((u64b & 7u64) + 1u64)
    io_lim = io_lim + 1i64
    bits ^ c_add ^ c_sub ^ c_mul ^ c_shl ^ c_shr ^ c_and ^ c_or ^ c_xor ^ c_cmp ^ u64.from(c_sat) ^ u64.from(c_ssub) ^ c_div ^ c_rem
}

fn simd_floor_gp_helper(a: u64, b: u64, c: u64, v: f32x4) -> u64 {
    let fl = vec.floor(v)
    let lane0 = bitcast.[u32](fl.x)
    (a *% 5u64) +% (b *% 3u64) +% c +% u64.from(lane0)
}

fn simd_round_f64_gp_helper(a: u64, b: u64, v: f64x2) -> u64 {
    let rd = vec.round(v)
    let lane0 = bitcast.[u64](rd.x)
    (a ^ (b *% 7u64)) +% lane0
}

fn run_simd_round_inline_loop(n: u64) -> u64 {
    var acc: u64 = 0u64
    var live_a: u64 = 0x123456789ABCDEF0u64
    var live_b: u64 = 0x0FEDCBA987654321u64
    var live_c: u64 = 0x13579BDF2468ACE0u64
    for i in 0u64..n {
        let vf = f32x4.new(f32.from(i) + 0.75f32, -1.25f32, 2.5f32, 3.9f32)
        let vd = f64x2.new(f64.from(i) + 0.6, -2.4)
        let r0 = simd_floor_gp_helper(live_a +% i, live_b ^ i, live_c +% 11u64, vf)
        let r1 = simd_round_f64_gp_helper(live_a ^ r0, live_b +% i, vd)
        acc = acc +% r0 +% r1 +% live_a +% live_b +% live_c
        live_a = live_a +% 17u64
        live_b = live_b +% 29u64
        live_c = live_c +% 43u64
    }
    acc
}

fn classic_five_param_with_struct(a: i64, b: i64, c: i64, d: i64, s: PairState) -> i64 {
    (a *% 3i64) +% (b *% 5i64) +% (c *% 7i64) +% (d *% 11i64) +% s.x +% (s.y *% 13i64)
}

fn run_five_param_struct_inline_loop(n: i64) -> i64 {
    var acc: i64 = 0i64
    var st = PairState.{ x: 19i64, y: -23i64 }
    for i in 0i64..n {
        st.x = st.x +% i
        st.y = st.y -% 3i64
        acc = acc +% classic_five_param_with_struct(i +% 1i64, i *% 2i64 +% 3i64, i *% 3i64 +% 5i64, i *% 4i64 +% 7i64, st)
        acc = acc +% classic_five_param_with_struct(i +% 9i64, i +% 13i64, i +% 17i64, i +% 21i64, PairState.{ x: i +% 2i64, y: i *% 5i64 })
    }
    acc
}

fn vec_push_helper(x: u32) -> u32 {
    var r = x *% 3u32 +% 7u32
    for _ in 0usize..2usize {
        r = r ^ 0x5Au32
    }
    r
}

fn test_vec_push_and_iv(sib_src: view [u32], wide_src: view [WideItem], limit: usize) -> u64 needs Alloc {
    var out = Vec.[u32].with_capacity(16usize)
    var holder = VecHolder.{ out: Vec.[u32].with_capacity(16usize) }
    var acc: u64 = 0u64

    // Unproven SIB loop must not allocate or update a stack-spilled IV pointer.
    acc = 0x51a7b222u64
    for i in 0usize..limit {
        acc = acc +% u64.from(sib_src[i])
    }
    acc = acc -% 0x51a7b222u64

    for i in 0usize..limit {
        let v = sib_src[i]
        Vec.push(inout out, v +% 1u32)
        Vec.push(inout holder.out, vec_push_helper(v))
        Vec.push(inout out, u32.trunc(Vec.len(holder.out)))
    }

    // Proven non-SIB 24-byte struct loop.
    for i in 0usize..Slice.len(wide_src) {
        acc = acc +% wide_src[i].a +% wide_src[i].b +% wide_src[i].c
    }

    // Repeated field load and reg+imm GVN expressions.
    var st = PairState.{ x: 11i64, y: 29i64 }
    for i in 0usize..Vec.len(out) {
        let fsum = st.x + st.x + st.y + st.y
        let idx_p = (i +% 1usize) ^ (i +% 1usize)
        acc = acc +% u64.from(out[i]) +% bitcast.[u64](fsum) +% u64.from(idx_p)
    }
    for i in 0usize..Vec.len(holder.out) {
        acc = acc +% u64.from(holder.out[i])
    }
    acc
}

fn main() -> i32 needs Alloc {
    var boxes: [Box2d; 4] = [
        Box2d.{ x0: 0.0, y0: 0.0, x1: 2.0, y1: 2.0 },
        Box2d.{ x0: -3.0, y0: 1.0, x1: -1.0, y1: 4.0 },
        Box2d.{ x0: 5.0, y0: -2.0, x1: 8.0, y1: 1.0 },
        Box2d.{ x0: -1.0, y0: -5.0, x1: 3.0, y1: -2.0 },
    ]
    io.println(i64.trunc(run_inline_float_loop(Slice.as_view(boxes), 1.5, -0.5) * 100.0))
    io.println(run_inout_alias_checks())
    io.println(run_ext_helper_loop())

    var b0: [u8; 6] = [10u8, 20u8, 30u8, 40u8, 50u8, 60u8]
    var b1: [u8; 4] = [7u8, 8u8, 9u8, 10u8]
    io.println(sroa_slice_call_wrapper(Slice.as_view(b0), Slice.as_view(b1)))
    io.println(test_direct_xmm_marshal(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.5))
    io.println(high_pressure_inline_caller(17i64, 2.25))

    var lim: i64 = -5i64
    let r_b0 = check_branch_stack_rhs_and_const_lhs(
        -128i8, 127i8, 250u8, 10u8,
        -30000i16, 1234i16, 65000u16, 100u16,
        -50i32, 40i32, 0x80000005u32, 99u32,
        -100i64, -20i64, 0x8000000000000005u64, 0x7FFFFFFFFFFFFFFFu64,
        inout lim,
    )
    io.println(r_b0)
    io.println(lim)

    var sib_arr: [u32; 5] = [3u32, 9u32, 27u32, 81u32, 243u32]
    var wide_arr: [WideItem; 3] = [
        WideItem.{ a: 1u64, b: 2u64, c: 3u64 },
        WideItem.{ a: 10u64, b: 20u64, c: 30u64 },
        WideItem.{ a: 100u64, b: 200u64, c: 300u64 },
    ]
    io.println(test_vec_push_and_iv(Slice.as_view(sib_arr), Slice.as_view(wide_arr), 5usize))
    io.println(run_simd_round_inline_loop(6u64))
    io.println(run_five_param_struct_inline_loop(6i64))
    0
}
)";

    const auto srcPath = guard.path() / "inline_regalloc.stria";
    const auto natBin = guard.path() / "inline_regalloc_nat";
    const auto dbgBin = guard.path() / "inline_regalloc_dbg";
    const auto cBin = guard.path() / "inline_regalloc_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

        const ProcResult dbgBuild =
            runCommand({selfHost->native.string(), "build-native", "-g", srcPath.string(), "-o", dbgBin.string()});
        ASSERT_EQ(dbgBuild.exitCode, 0) << dbgBuild.stderrText;
        EXPECT_TRUE(dbgBuild.stderrText.empty()) << dbgBuild.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult dbgRun = runCommand({dbgBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(dbgRun.exitCode, 0) << dbgRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    ASSERT_FALSE(cRun.stdoutText.empty());
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);
    EXPECT_EQ(dbgRun.stdoutText, cRun.stdoutText);

    // Verify constant-LHS checked overflow still traps identically to C11.
    constexpr std::string_view kOvfSrc = R"(module const_lhs_ovf
fn main() -> i32 {
    var x: i64 = 1i64
    x = x + 0i64
    let y = 9223372036854775807i64 + x
    i32.trunc(y)
}
)";
    const auto ovfSrc = guard.path() / "const_lhs_ovf.stria";
    const auto ovfBin = guard.path() / "const_lhs_ovf_nat";
    const auto ovfCBin = guard.path() / "const_lhs_ovf_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(ovfSrc, kOvfSrc));
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult ovfBuild =
            runCommand({selfHost->native.string(), "build-native", ovfSrc.string(), "-o", ovfBin.string()});
        ASSERT_EQ(ovfBuild.exitCode, 0) << ovfBuild.stderrText;
        EXPECT_TRUE(ovfBuild.stderrText.empty()) << ovfBuild.stderrText;
    }
    const ProcResult ovfCBuild = runCommand({STRIA_BIN_PATH, "build", ovfSrc.string(), "-o", ovfCBin.string()});
    ASSERT_EQ(ovfCBuild.exitCode, 0) << ovfCBuild.stderrText;

    const ProcResult ovfRun = runCommand({ovfBin.string()});
    const ProcResult ovfCRun = runCommand({ovfCBin.string()});
    EXPECT_NE(ovfRun.exitCode, 0);
    EXPECT_NE(ovfRun.stderrText.find("overflow"), std::string::npos) << ovfRun.stderrText;
    EXPECT_NE(ovfCRun.exitCode, 0);
    EXPECT_NE(ovfCRun.stderrText.find("overflow"), std::string::npos) << ovfCRun.stderrText;

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;

        // Verify nested float inline loop emits zero calls and zero float spills or reloads to [rbp-...].
        const size_t fStart = disRes.stdoutText.find("0x51a7a111");
        ASSERT_NE(fStart, std::string::npos);
        const size_t fEnd = disRes.stdoutText.find("0x51a7a111", fStart + 10U);
        ASSERT_NE(fEnd, std::string::npos);
        const std::string_view floatLoop(disRes.stdoutText.data() + fStart, fEnd - fStart);
        EXPECT_EQ(floatLoop.find("\tcall"), std::string_view::npos) << floatLoop;
        EXPECT_EQ(floatLoop.find(" call "), std::string_view::npos) << floatLoop;
        size_t linePos = 0U;
        while (linePos < floatLoop.size()) {
            const size_t nl = floatLoop.find('\n', linePos);
            const std::string_view line =
                (nl == std::string_view::npos) ? floatLoop.substr(linePos) : floatLoop.substr(linePos, nl - linePos);
            const bool hasFloatMove =
                (line.find("movsd") != std::string_view::npos) || (line.find("movss") != std::string_view::npos);
            if (hasFloatMove) {
                EXPECT_EQ(line.find("[rbp-"), std::string_view::npos) << "unexpected float spill or reload: " << line;
            }
            if (nl == std::string_view::npos) {
                break;
            }
            linePos = nl + 1U;
        }
        const bool usesHighXmm = (floatLoop.find("xmm8") != std::string_view::npos)
            || (floatLoop.find("xmm9") != std::string_view::npos) || (floatLoop.find("xmm10") != std::string_view::npos)
            || (floatLoop.find("xmm11") != std::string_view::npos)
            || (floatLoop.find("xmm12") != std::string_view::npos)
            || (floatLoop.find("xmm13") != std::string_view::npos)
            || (floatLoop.find("xmm14") != std::string_view::npos)
            || (floatLoop.find("xmm15") != std::string_view::npos);
        EXPECT_TRUE(usesHighXmm) << floatLoop;

        // Verify unproven SIB loop emits no dead stack-spilled IV pointer update.
        const size_t ivStart = disRes.stdoutText.find("0x51a7b222");
        ASSERT_NE(ivStart, std::string::npos);
        const size_t ivEnd = disRes.stdoutText.find("0x51a7b222", ivStart + 10U);
        ASSERT_NE(ivEnd, std::string::npos);
        const std::string_view ivLoop(disRes.stdoutText.data() + ivStart, ivEnd - ivStart);
        EXPECT_EQ(ivLoop.find("add    QWORD PTR [rbp-"), std::string_view::npos) << ivLoop;
        EXPECT_EQ(ivLoop.find(",0x4\n"), std::string_view::npos) << ivLoop;
    }
}

TEST(NativePerfParityTest, ConstantUnsignedDivRemMagicAndFloatAbsSseParity)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());

    const auto dir = StriaTest::makeUniqueTempDir("stria_native_div_abs");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    constexpr std::string_view kSrc = R"(module div_abs_test

import std/io as io
import std/traits as traits

fn check_div_u32(x: u32, d: u32, q: u32, r: u32) -> u64 {
    let eq = x / d
    let er = x % d
    if (q != eq) or (r != er) {
        return 1u64
    }
    0u64
}

fn magic_div_rem_u32_window(x: u32, tag: u64) -> u64 {
    let m0 = tag ^ 0x51a7d333u64
    let q3 = x / 3u32
    let r3 = x % 3u32
    let q7 = x / 7u32
    let r7 = x % 7u32
    let qh = x / 0x80000001u32
    let rh = x % 0x80000001u32
    ((u64.from(q3) +% u64.from(r3) +% u64.from(q7) +% u64.from(r7) +% u64.from(qh) +% u64.from(rh)) +% m0) ^ 0x51a7d333u64
}

fn verify_u32_all_divisors(x: u32) -> u64 {
    var bad: u64 = 0u64
    bad = bad + check_div_u32(x, 3u32, x / 3u32, x % 3u32)
    bad = bad + check_div_u32(x, 5u32, x / 5u32, x % 5u32)
    bad = bad + check_div_u32(x, 7u32, x / 7u32, x % 7u32)
    bad = bad + check_div_u32(x, 9u32, x / 9u32, x % 9u32)
    bad = bad + check_div_u32(x, 10u32, x / 10u32, x % 10u32)
    bad = bad + check_div_u32(x, 11u32, x / 11u32, x % 11u32)
    bad = bad + check_div_u32(x, 13u32, x / 13u32, x % 13u32)
    bad = bad + check_div_u32(x, 17u32, x / 17u32, x % 17u32)
    bad = bad + check_div_u32(x, 19u32, x / 19u32, x % 19u32)
    bad = bad + check_div_u32(x, 100u32, x / 100u32, x % 100u32)
    bad = bad + check_div_u32(x, 255u32, x / 255u32, x % 255u32)
    bad = bad + check_div_u32(x, 65535u32, x / 65535u32, x % 65535u32)
    bad = bad + check_div_u32(x, 0x7FFFFFFFu32, x / 0x7FFFFFFFu32, x % 0x7FFFFFFFu32)
    bad = bad + check_div_u32(x, 0x80000001u32, x / 0x80000001u32, x % 0x80000001u32)
    bad = bad + check_div_u32(x, 0xFFFFFFFEu32, x / 0xFFFFFFFEu32, x % 0xFFFFFFFEu32)
    bad = bad + check_div_u32(x, 0xFFFFFFFFu32, x / 0xFFFFFFFFu32, x % 0xFFFFFFFFu32)
    bad
}

fn verify_narrow_div_rem() -> u64 {
    var bad: u64 = 0u64
    var dyn3_8: u8 = 3u8
    var dyn7_8: u8 = 7u8
    var dyn10_16: u16 = 10u16
    var dyn255_16: u16 = 255u16
    dyn3_8 = dyn3_8 +% 0u8
    dyn7_8 = dyn7_8 +% 0u8
    dyn10_16 = dyn10_16 +% 0u16
    dyn255_16 = dyn255_16 +% 0u16
    for i in 0u32..256u32 {
        let b = u8.trunc(i)
        if ((b / 3u8) != (b / dyn3_8)) or ((b % 3u8) != (b % dyn3_8)) { bad = bad + 1u64 }
        if ((b / 7u8) != (b / dyn7_8)) or ((b % 7u8) != (b % dyn7_8)) { bad = bad + 1u64 }
    }
    var w_vals: [u16; 8] = [0u16, 1u16, 9u16, 10u16, 254u16, 255u16, 65534u16, 65535u16]
    for i in 0usize..8usize {
        let w = w_vals[i]
        if ((w / 10u16) != (w / dyn10_16)) or ((w % 10u16) != (w % dyn10_16)) { bad = bad + 1u64 }
        if ((w / 255u16) != (w / dyn255_16)) or ((w % 255u16) != (w % dyn255_16)) { bad = bad + 1u64 }
    }
    bad
}

fn sse_abs_f32_window(x: f32, tag: u64) -> f32 {
    if tag == 0x51a7e444u64 { return 0.0f32 }
    let a0 = bitcast.[f32](bitcast.[u32](x) & 0x7FFFFFFFu32)
    let a1 = bitcast.[f32](0x7FFFFFFFu32 & bitcast.[u32](x))
    let a2 = f32.from_bits(f32.to_bits(x) & 0x7FFFFFFFu32)
    let a3 = f32.abs(x)
    let s = a0 + a1 + a2 + a3
    if (tag +% 1u64) == 0x51a7e444u64 { return 1.0f32 }
    s
}

fn sse_abs_f64_window(x: f64, tag: u64) -> f64 {
    if tag == 0x51a7f555u64 { return 0.0 }
    let a0 = bitcast.[f64](bitcast.[u64](x) & 0x7FFFFFFFFFFFFFFFu64)
    let a1 = bitcast.[f64](0x7FFFFFFFFFFFFFFFu64 & bitcast.[u64](x))
    let a2 = f64.from_bits(f64.to_bits(x) & 0x7FFFFFFFFFFFFFFFu64)
    let a3 = f64.abs(x)
    let s = a0 + a1 + a2 + a3
    if (tag +% 1u64) == 0x51a7f555u64 { return 1.0 }
    s
}

fn check_f32_abs_bits(raw: u32) -> u32 {
    let x = bitcast.[f32](raw)
    let r0 = bitcast.[u32](bitcast.[f32](bitcast.[u32](x) & 0x7FFFFFFFu32))
    let r1 = bitcast.[u32](bitcast.[f32](0x7FFFFFFFu32 & bitcast.[u32](x)))
    let r2 = f32.to_bits(f32.from_bits(f32.to_bits(x) & 0x7FFFFFFFu32))
    let r3 = f32.to_bits(f32.abs(x))
    let rn = bitcast.[u32](bitcast.[f32](bitcast.[u32](x) ^ 0x80000000u32))
    let ru = bitcast.[u32](-x)
    let exp_abs = raw & 0x7FFFFFFFu32
    let exp_neg = raw ^ 0x80000000u32
    if (r0 != exp_abs) or (r1 != exp_abs) or (r2 != exp_abs) or (r3 != exp_abs) or (rn != exp_neg) or (ru != exp_neg) {
        return 1u32
    }
    0u32
}

fn check_f64_abs_bits(raw: u64) -> u64 {
    let x = bitcast.[f64](raw)
    let r0 = bitcast.[u64](bitcast.[f64](bitcast.[u64](x) & 0x7FFFFFFFFFFFFFFFu64))
    let r1 = bitcast.[u64](bitcast.[f64](0x7FFFFFFFFFFFFFFFu64 & bitcast.[u64](x)))
    let r2 = f64.to_bits(f64.from_bits(f64.to_bits(x) & 0x7FFFFFFFFFFFFFFFu64))
    let r3 = f64.to_bits(f64.abs(x))
    let rn = bitcast.[u64](bitcast.[f64](bitcast.[u64](x) ^ 0x8000000000000000u64))
    let ru = bitcast.[u64](-x)
    let exp_abs = raw & 0x7FFFFFFFFFFFFFFFu64
    let exp_neg = raw ^ 0x8000000000000000u64
    if (r0 != exp_abs) or (r1 != exp_abs) or (r2 != exp_abs) or (r3 != exp_abs) or (rn != exp_neg) or (ru != exp_neg) {
        return 1u64
    }
    0u64
}

fn main() -> i32 {
    var xs: [u32; 28] = [
        0u32, 1u32, 2u32, 3u32, 4u32, 6u32, 7u32, 8u32,
        9u32, 10u32, 11u32, 18u32, 19u32, 20u32, 254u32, 255u32,
        256u32, 65534u32, 65535u32, 65536u32, 0x7FFFFFFEu32, 0x7FFFFFFFu32,
        0x80000000u32, 0x80000001u32, 0x80000002u32, 0xFFFFFFFDu32, 0xFFFFFFFEu32, 0xFFFFFFFFu32,
    ]
    var bad: u64 = verify_narrow_div_rem()
    var sum: u64 = 0u64
    for i in 0usize..28usize {
        let x = xs[i]
        bad = bad + verify_u32_all_divisors(x)
        sum = sum +% magic_div_rem_u32_window(x, bad)
    }
    // Check tightest remainder points near 2^32 for d=7 (4294967291 = 7*613566755 + 6) and d=3.
    bad = bad + verify_u32_all_divisors(4294967290u32)
    bad = bad + verify_u32_all_divisors(4294967291u32)
    bad = bad + verify_u32_all_divisors(4294967292u32)

    var f32_cases: [u32; 8] = [
        0x00000000u32, 0x80000000u32, 0xBFC00000u32, 0x3FC00000u32,
        0xFF800000u32, 0x7F800000u32, 0x80000001u32, 0xFFC01234u32,
    ]
    for i in 0usize..8usize {
        bad = bad + u64.from(check_f32_abs_bits(f32_cases[i]))
    }
    var f64_cases: [u64; 8] = [
        0x0000000000000000u64, 0x8000000000000000u64, 0xBFF8000000000000u64, 0x3FF8000000000000u64,
        0xFFF0000000000000u64, 0x7FF0000000000000u64, 0x8000000000000001u64, 0xFFF8000012345678u64,
    ]
    for i in 0usize..8usize {
        bad = bad + check_f64_abs_bits(f64_cases[i])
    }

    let w32 = sse_abs_f32_window(-1.5f32 + f32.from(bad), bad)
    let w64 = sse_abs_f64_window(-2.25 + f64.from(bad), bad)
    io.println(bad)
    io.println(sum)
    io.println(i64.trunc(w32 * 4.0f32))
    io.println(i64.trunc(w64 * 4.0))
    0
}
)";

    const auto srcPath = guard.path() / "div_abs.stria";
    const auto natBin = guard.path() / "div_abs_nat";
    const auto dbgBin = guard.path() / "div_abs_dbg";
    const auto cBin = guard.path() / "div_abs_c11";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kSrc));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult natBuild =
            runCommand({selfHost->native.string(), "build-native", srcPath.string(), "-o", natBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;

        const ProcResult dbgBuild =
            runCommand({selfHost->native.string(), "build-native", "-g", srcPath.string(), "-o", dbgBin.string()});
        ASSERT_EQ(dbgBuild.exitCode, 0) << dbgBuild.stderrText;
        EXPECT_TRUE(dbgBuild.stderrText.empty()) << dbgBuild.stderrText;
    }

    const ProcResult cBuild = runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", cBin.string()});
    ASSERT_EQ(cBuild.exitCode, 0) << cBuild.stderrText;

    const ProcResult natRun = runCommand({natBin.string()});
    const ProcResult dbgRun = runCommand({dbgBin.string()});
    const ProcResult cRun = runCommand({cBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    ASSERT_EQ(dbgRun.exitCode, 0) << dbgRun.stderrText;
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    ASSERT_FALSE(cRun.stdoutText.empty());
    EXPECT_EQ(natRun.stdoutText, cRun.stdoutText);
    EXPECT_EQ(dbgRun.stdoutText, cRun.stdoutText);
    EXPECT_EQ(natRun.stdoutText.rfind("0\n", 0U), 0U) << natRun.stdoutText;

    if (StriaTest::hasGnuObjdump()) {
        const ProcResult disRes = runCommand({StriaTest::findGnuObjdump(), "-D", "-b", "binary", "-m", "i386:x86-64",
                                              "-M", "intel", "--adjust-vma=0x400000", natBin.string()});
        ASSERT_EQ(disRes.exitCode, 0) << disRes.stderrText;

        // Constant unsigned 32-bit div/rem must emit zero div instructions.
        const size_t dStart = disRes.stdoutText.find("0x51a7d333");
        ASSERT_NE(dStart, std::string::npos);
        const size_t dEnd = disRes.stdoutText.find("0x51a7d333", dStart + 10U);
        ASSERT_NE(dEnd, std::string::npos);
        const std::string_view divWin(disRes.stdoutText.data() + dStart, dEnd - dStart);
        EXPECT_EQ(divWin.find("\tdiv"), std::string_view::npos) << divWin;
        EXPECT_EQ(divWin.find(" div "), std::string_view::npos) << divWin;
        EXPECT_EQ(divWin.find("\tcall"), std::string_view::npos) << divWin;
        EXPECT_EQ(divWin.find(" call "), std::string_view::npos) << divWin;

        // Float abs must emit andps/andpd directly without movd/movq domain crossings.
        const size_t a32Start = disRes.stdoutText.find("0x51a7e444");
        ASSERT_NE(a32Start, std::string::npos);
        const size_t a32End = disRes.stdoutText.find("0x51a7e444", a32Start + 10U);
        ASSERT_NE(a32End, std::string::npos);
        const std::string_view abs32Win(disRes.stdoutText.data() + a32Start, a32End - a32Start);
        EXPECT_NE(abs32Win.find("andps"), std::string_view::npos) << abs32Win;
        EXPECT_EQ(abs32Win.find("movd "), std::string_view::npos) << abs32Win;
        EXPECT_EQ(abs32Win.find("\tcall"), std::string_view::npos) << abs32Win;
        EXPECT_EQ(abs32Win.find(" call "), std::string_view::npos) << abs32Win;

        const size_t a64Start = disRes.stdoutText.find("0x51a7f555");
        ASSERT_NE(a64Start, std::string::npos);
        const size_t a64End = disRes.stdoutText.find("0x51a7f555", a64Start + 10U);
        ASSERT_NE(a64End, std::string::npos);
        const std::string_view abs64Win(disRes.stdoutText.data() + a64Start, a64End - a64Start);
        EXPECT_NE(abs64Win.find("andpd"), std::string_view::npos) << abs64Win;
        EXPECT_EQ(abs64Win.find("movq "), std::string_view::npos) << abs64Win;
        EXPECT_EQ(abs64Win.find("\tcall"), std::string_view::npos) << abs64Win;
        EXPECT_EQ(abs64Win.find(" call "), std::string_view::npos) << abs64Win;
    }
}

#endif

} // namespace NativePerfParityDetail
