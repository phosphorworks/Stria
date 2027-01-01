// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace BuiltinsCompletenessDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, std::string_view expectedStderrPrefix, bool exactStderr,
                            const std::string& binPrefix)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1", "-pthread",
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
        EXPECT_EQ(ccRun.stdoutText, expectedStdout) << compilers[i];
        if (exactStderr) {
            EXPECT_EQ(ccRun.stderrText, expectedStderrPrefix) << compilers[i];
        } else {
            EXPECT_TRUE(ccRun.stderrText.starts_with(expectedStderrPrefix)) << compilers[i] << " stderr:\n"
                                                                            << ccRun.stderrText;
        }
    }
}

constexpr std::string_view kCapabilitiesIoScopeProgram = R"stria(
module main

import std/rand as rand

@flat
struct FailErr {
    code: i32,
}

@flat
struct Bytes19 {
    b: [u8; 19],
}

fn always_fail() -> i32 fails FailErr {
    fail FailErr.{ code: 7 }
}

fn helper_early_return_scope() -> i32 needs Tasks {
    scope |early| {
        Scope.cancel(early)
        assert(Scope.cancelled(early))
        return 11
    }
    0
}

fn helper_inner_scope_checks_parent(in outer: ScopeHandle) needs Tasks {
    scope |inner| {
        assert(!Scope.cancelled(inner))
        let r = helper_early_return_scope()
        assert(r == 11)
        assert(!Scope.cancelled(inner))
        Scope.cancel(outer)
        assert(Scope.cancelled(outer))
        assert(Scope.cancelled(inner))
    }
}

fn helper_noop_gp(x: i64) -> i64 {
    x + 1i64
}

fn helper_scope_live_gp_regs(a: i64, b: i64, c: i64, d: i64) -> i64 needs Tasks {
    // Non-leaf function with many live GP locals across a call-free scope block so regalloc uses volatile GP regs.
    let v0 = a + 1i64
    let v1 = b + 2i64
    let v2 = c + 3i64
    let v3 = d + 4i64
    let v4 = v0 + v1
    let v5 = v2 + v3
    let v6 = v4 - v2
    let v7 = v5 - v0
    let v8 = v6 + v7
    var acc = 0i64
    scope |s| {
        if !Scope.cancelled(s) {
            acc = v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8
        }
    }
    let post = acc + v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8
    helper_noop_gp(post)
}

fn main() needs Alloc, Clock, Rng, Tasks {
    // 1. io.eprint and io.eprintln write to stderr.
    io.eprint("err-part:")
    io.eprintln(42)
    io.eprintln("err-line")

    // 2. Scope.cancel and Scope.cancelled (including nested and cross-function parent propagation).
    scope |outer| {
        assert(!Scope.cancelled(outer))
        helper_inner_scope_checks_parent(in outer)
        assert(Scope.cancelled(outer))
        scope |after| {
            assert(Scope.cancelled(after))
        }
    }
    scope |fresh| {
        assert(!Scope.cancelled(fresh))
    }
    // v0=11, v1=22, v2=33, v3=44, v4=33, v5=77, v6=0, v7=66, v8=66; sum=352, post=704, +1=705.
    assert(helper_scope_live_gp_regs(10i64, 20i64, 30i64, 40i64) == 705i64)

    // 3. Default Clock.now_ns and scoped with Clock handler.
    let t0 = Clock.now_ns()
    assert(t0 > 0u64)
    with Clock = Clock.{
        now_ns: par || -> u64 { 123456u64 },
    } {
        assert(Clock.now_ns() == 123456u64)
    }

    // 4. Default Rng built-in helpers.
    let d_u = Rng.range_u64(100u64)
    assert(d_u < 100u64)
    let d_r = Rng.uniform_u64(10u64, 20u64)
    assert((d_r >= 10u64) and (d_r < 20u64))
    let d_i = Rng.uniform_i64(-10i64, 10i64)
    assert((d_i >= -10i64) and (d_i < 10i64))
    let d_f = Rng.next_f64()
    assert((d_f >= 0.0) and (d_f < 1.0))
    let _ = Rng.next_bool()

    // 5. Deterministic with Rng handler works across Rng.* and std/rand.cap_*.
    var seq = 1u64
    with Rng = Rng.{
        next_u64: || -> u64 {
            seq = (seq *% 6364136223846793005u64) +% 1442695040888963407u64
            seq
        },
    } {
        let w = Rng.next_u64()
        assert(w != 0u64)
        let r0 = Rng.range_u64(6u64)
        assert(r0 < 6u64)
        let r1 = Rng.uniform_u64(50u64, 60u64)
        assert((r1 >= 50u64) and (r1 < 60u64))
        let r2 = Rng.uniform_i64(-20i64, -10i64)
        assert((r2 >= -20i64) and (r2 < -10i64))
        let f0 = Rng.next_f64()
        assert((f0 >= 0.0) and (f0 < 1.0))
        let _ = Rng.next_bool()

        var bytes = Bytes19.{ ..zeroed }
        {
            var bm = Slice.as_mut(inout bytes.b)
            Rng.fill_bytes(inout bm)
        }
        var nz = false
        for i in 0usize..19usize {
            if bytes.b[i] != 0u8 {
                nz = true
            }
        }
        assert(nz)

        let cw = rand.cap_next_u64()
        assert(cw != 0u64)
        assert(rand.cap_range_u64(13u64) < 13u64)
        let cu = rand.cap_uniform_range_u64(100u64, 110u64)
        assert((cu >= 100u64) and (cu < 110u64))
        let ci = rand.cap_uniform_range_i64(-3i64, 4i64)
        assert((ci >= -3i64) and (ci < 4i64))
        let cf = rand.cap_uniform_f64()
        assert((cf >= 0.0) and (cf < 1.0))
        let cfr = rand.cap_uniform_range_f64(2.0, 5.0)
        assert((cfr >= 2.0) and (cfr < 5.0))
        assert(rand.cap_bernoulli(1.0))
        assert(!rand.cap_bernoulli(0.0))

        var xs = [1u32, 2u32, 3u32, 4u32, 5u32]
        {
            var xm = Slice.as_mut(inout xs)
            rand.cap_shuffle(inout xm)
        }
        match rand.cap_choose(Slice.as_view(xs)) {
            .Some(v) => assert((v >= 1u32) and (v <= 5u32)),
            .None => assert(false),
        }
    }

    // 6. ErrorTrace.len and ErrorTrace.print.
    let caught = always_fail() catch |e, tr| {
        let _ = ErrorTrace.len(tr)
        ErrorTrace.print(tr)
        e.code
    }
    assert(caught == 7)

    io.println("capabilities-io-scope-ok")
}
)stria";

constexpr std::string_view kContainersArenaTableProgram = R"stria(
module main

table Entity {
    id: u32,
    hp: i32,
    name: String,
}

fn main() needs Alloc {
    // 1. BumpArena inspection and TempVec full parity with Vec.
    var arena = BumpArena.new(8192usize)
    assert(BumpArena.capacity(in arena) == 8192usize)
    assert(BumpArena.used_bytes(in arena) == 0usize)
    assert(BumpArena.remaining(in arena) == 8192usize)

    with Scratch = inout arena {
        var tv = TempVec.[i32].new()
        assert(TempVec.is_empty(tv))
        assert(TempVec.len(tv) == 0usize)
        assert(TempVec.capacity(tv) == 0usize)
        match TempVec.first(tv) {
            .Some(_) => assert(false),
            .None => {},
        }
        match TempVec.last(tv) {
            .Some(_) => assert(false),
            .None => {},
        }
        match TempVec.pop(inout tv) {
            .Some(_) => assert(false),
            .None => {},
        }

        TempVec.reserve(inout tv, 8usize)
        assert(TempVec.capacity(tv) >= 8usize)
        assert(TempVec.is_empty(tv))

        TempVec.push(inout tv, 10)
        TempVec.push(inout tv, 20)
        TempVec.push(inout tv, 30)
        assert(!TempVec.is_empty(tv))
        assert(TempVec.len(tv) == 3usize)
        match TempVec.first(tv) {
            .Some(v) => assert(v == 10),
            .None => assert(false),
        }
        match TempVec.last(tv) {
            .Some(v) => assert(v == 30),
            .None => assert(false),
        }
        match TempVec.get(tv, 1usize) {
            .Some(v) => assert(v == 20),
            .None => assert(false),
        }
        match TempVec.get(tv, 9usize) {
            .Some(_) => assert(false),
            .None => {},
        }

        TempVec.insert(inout tv, 1usize, 15)
        assert(TempVec.len(tv) == 4usize)
        assert((tv[0usize] == 10) and (tv[1usize] == 15) and (tv[2usize] == 20) and (tv[3usize] == 30))

        let rem = TempVec.remove(inout tv, 1usize)
        assert(rem == 15)
        assert(TempVec.len(tv) == 3usize)
        assert((tv[0usize] == 10) and (tv[1usize] == 20) and (tv[2usize] == 30))

        let sw = TempVec.swap_remove(inout tv, 0usize)
        assert(sw == 10)
        assert(TempVec.len(tv) == 2usize)
        assert((tv[0usize] == 30) and (tv[1usize] == 20))

        let extra = [1, 2, 3, 4]
        TempVec.extend_from_slice(inout tv, Slice.as_view(extra))
        assert(TempVec.len(tv) == 6usize)

        TempVec.retain(inout tv, |x: i32| -> bool { (x % 2) == 0 })
        // Remaining even elements: 30, 20, 2, 4
        assert(TempVec.len(tv) == 4usize)
        assert((tv[0usize] == 30) and (tv[1usize] == 20) and (tv[2usize] == 2) and (tv[3usize] == 4))

        TempVec.resize(inout tv, 6usize, 99)
        assert(TempVec.len(tv) == 6usize)
        assert((tv[4usize] == 99) and (tv[5usize] == 99))

        TempVec.truncate(inout tv, 3usize)
        assert(TempVec.len(tv) == 3usize)
        match TempVec.pop(inout tv) {
            .Some(v) => assert(v == 2),
            .None => assert(false),
        }
        assert(TempVec.len(tv) == 2usize)

        TempVec.clear(inout tv)
        assert(TempVec.is_empty(tv))
        assert(TempVec.len(tv) == 0usize)
    }

    // Outside with Scratch, arena restores the mark on scope exit. Test explicit reset and used_bytes.
    with Scratch = inout arena {
        var tv2 = TempVec.[u64].with_capacity(16usize)
        TempVec.push(inout tv2, 777u64)
        assert(TempVec.len(tv2) == 1usize)
    }
    BumpArena.reset(inout arena)
    assert(BumpArena.used_bytes(in arena) == 0usize)
    assert(BumpArena.remaining(in arena) == BumpArena.capacity(in arena))

    // 2. Table[T] with_capacity, reserve, capacity, is_empty, clear.
    var tbl = Table.[Entity].with_capacity(8usize)
    assert(Table.is_empty(in tbl))
    assert(Table.len(in tbl) == 0usize)
    assert(Table.capacity(in tbl) >= 8usize)

    Table.reserve(inout tbl, 32usize)
    assert(Table.capacity(in tbl) >= 32usize)
    assert(Table.is_empty(in tbl))

    let id1 = Table.insert(inout tbl, Entity.{ id: 1u32, hp: 100, name: String.from_str("alpha") })
    let id2 = Table.insert(inout tbl, Entity.{ id: 2u32, hp: 50, name: String.from_str("beta") })
    assert(!Table.is_empty(in tbl))
    assert(Table.len(in tbl) == 2usize)
    assert(Table.is_alive(in tbl, id1) and Table.is_alive(in tbl, id2))

    Table.clear(inout tbl)
    assert(Table.is_empty(in tbl))
    assert(Table.len(in tbl) == 0usize)
    assert(!Table.is_alive(in tbl, id1))
    assert(!Table.is_alive(in tbl, id2))

    let id3 = Table.insert(inout tbl, Entity.{ id: 3u32, hp: 75, name: String.from_str("gamma") })
    let id4 = Table.insert(inout tbl, Entity.{ id: 4u32, hp: 80, name: String.from_str("delta") })
    assert(Table.len(in tbl) == 2usize)
    assert(Table.is_alive(in tbl, id3))
    assert(Table.is_alive(in tbl, id4))
    assert(!Table.is_alive(in tbl, id1))
    assert(!Table.is_alive(in tbl, id2))

    io.println("containers-arena-table-ok")
}
)stria";

constexpr std::string_view kFfiCptrCstrProgram = R"stria(
module main

import std/ffi/cstr as cstr
import std/mem as mem

fn main() needs Alloc, Ffi {
    // 1. CPtr arithmetic, cast, read, write on a live FixedBufferAllocator block.
    var fba = mem.FixedBufferAllocator.new(256usize)
    let blk = mem.alloc_aligned.[mem.FixedBufferAllocator](inout fba, 64usize, 8usize) catch |_| {
        assert(false)
        mem.AllocBlock.empty()
    }
    let base_addr = u64.from(blk.ptr)
    assert(base_addr != 0u64)

    let p0 = CPtr.from_addr_mut.[u32](base_addr)
    assert(!CPtr.is_null(p0))
    assert(CPtr.to_addr(p0) == base_addr)

    let p1 = CPtr.add(p0, 1usize)
    let p2 = CPtr.offset(p0, 2isize)
    assert(CPtr.to_addr(p1) == (base_addr + 4u64))
    assert(CPtr.to_addr(p2) == (base_addr + 8u64))
    assert(CPtr.to_addr(CPtr.sub(p2, 1usize)) == CPtr.to_addr(p1))
    assert(CPtr.to_addr(CPtr.offset(p2, -2isize)) == base_addr)

    let np = CPtr.null.[u32]()
    assert(CPtr.is_null(CPtr.offset(np, 0isize)))
    assert(CPtr.is_null(CPtr.add(np, 0usize)))
    assert(CPtr.is_null(CPtr.sub(np, 0usize)))

    CPtr.write(p0, 0x11223344u32)
    CPtr.write(p1, 0x55667788u32)
    CPtr.write(p2, 0x99AABBCCu32)
    assert(CPtr.read(p0) == 0x11223344u32)
    assert(CPtr.read(p1) == 0x55667788u32)
    assert(CPtr.read(p2) == 0x99AABBCCu32)

    let bp = CPtr.cast.[u8](p0)
    assert(CPtr.read(bp) == 0x44u8)
    let bmp = CPtr.cast_mut.[u8](p0)
    CPtr.write(bmp, 0x41u8) // 'A'
    CPtr.write(CPtr.add(bmp, 1usize), 0x42u8) // 'B'
    CPtr.write(CPtr.add(bmp, 2usize), 0x43u8) // 'C'
    CPtr.write(CPtr.add(bmp, 3usize), 0u8)

    let raw_cs = CPtr.as_cstr(bp)
    assert(CStr.len(raw_cs) == 3usize)
    let rb = CStr.as_bytes(raw_cs)
    let rbn = CStr.as_bytes_with_nul(raw_cs)
    assert((Slice.len(rb) == 3usize) and (rb[0usize] == 65u8) and (rb[2usize] == 67u8))
    assert((Slice.len(rbn) == 4usize) and (rbn[3usize] == 0u8))
    match CStr.to_str(raw_cs) {
        .Some(s) => assert(s == "ABC"),
        .None => assert(false),
    }

    // Invalid UTF-8 bytes must return None from CStr.to_str and fail InvalidUtf8 from cstr.to_str.
    CPtr.write(bmp, 0xFFu8)
    CPtr.write(CPtr.add(bmp, 1usize), 0xFEu8)
    CPtr.write(CPtr.add(bmp, 2usize), 0u8)
    match CStr.to_str(raw_cs) {
        .Some(_) => assert(false),
        .None => {},
    }
    var saw_bad_utf8 = false
    let _ = cstr.to_str(raw_cs) catch |_| {
        saw_bad_utf8 = true
        ""
    }
    assert(saw_bad_utf8)

    // 2. std/ffi/cstr.with_cstr and with_cstr_scratch.
    let slen = cstr.with_cstr("hello-ffi", |cs: CStr| -> usize {
        let s = cstr.to_str(cs) catch |_| {
            assert(false)
            ""
        }
        assert(s == "hello-ffi")
        CStr.len(cs)
    }) catch |_| {
        assert(false)
        0usize
    }
    assert(slen == 9usize)

    var long_s = String.with_capacity(280usize)
    for _ in 0usize..280usize {
        String.push_str(inout long_s, "z")
    }
    var arena = BumpArena.new(4096usize)
    with Scratch = inout arena {
        let llen = cstr.with_cstr_scratch(String.as_str(long_s), |cs: CStr| -> usize {
            CStr.len(cs)
        }) catch |_| {
            assert(false)
            0usize
        }
        assert(llen == 280usize)
    }

    var saw_nul = false
    let _ = cstr.with_cstr("x\0y", |cs: CStr| -> usize { CStr.len(cs) }) catch |_| {
        saw_nul = true
        0usize
    }
    assert(saw_nul)

    io.println("ffi-cptr-cstr-ok")
}
)stria";

constexpr std::string_view kSimdCompletenessProgram = R"stria(
module main

fn leaf_gp_across_simd(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> i64 {
    let k0 = a + b
    let k1 = c * 3i64
    let k2 = d - e
    let k3 = f + 7i64
    let vf = vec.[f32, 4].new(1.7f32, -1.7f32, 2.3f32, -2.3f32)
    let fl = vec.floor(vf)
    let ce = vec.ceil(vf)
    let tr = vec.trunc(vf)
    let rd = vec.round(vf)
    let ins = vec.insert(fl, 2usize, 9.0f32)
    let ex = vec.extract(ins, 2usize) + vec.extract(ce, 0usize) + vec.extract(tr, 0usize) + vec.extract(rd, 0usize)
    let vd4 = vec.[f64, 4].new(1.8, -1.2, 3.4, -0.6)
    let vd4_fl = vec.floor(vd4)
    let vd4_ins = vec.insert(vd4_fl, 3usize, 5.0)
    let dex = vec.extract(vd4_ins, 3usize) + vec.extract(vd4_ins, 0usize)
    k0 + k1 + k2 + k3 + i64.trunc(ex) + i64.trunc(dex) + a + b + c + d + e + f
}

fn main() {
    // 1. 128-bit f32x4 and i32x4.
    let vf = vec.[f32, 4].new(1.25f32, -2.75f32, 4.0f32, 9.0f32)
    assert(vec.extract(vf, 0usize) == 1.25f32)
    assert(vec.extract(vf, 3usize) == 9.0f32)
    let vf2 = vec.insert(vf, 1usize, 16.0f32)
    assert(vec.extract(vf2, 1usize) == 16.0f32)
    assert(vec.reduce_min(vf) == -2.75f32)
    assert(vec.reduce_max(vf) == 9.0f32)

    let vsq = vec.sqrt(vec.[f32, 4].new(4.0f32, 9.0f32, 16.0f32, 25.0f32))
    assert((vec.extract(vsq, 0usize) == 2.0f32) and (vec.extract(vsq, 3usize) == 5.0f32))

    let vr = vec.[f32, 4].new(1.7f32, -1.7f32, 2.3f32, -2.3f32)
    let vfl = vec.floor(vr)
    let vce = vec.ceil(vr)
    let vtr = vec.trunc(vr)
    let vrd = vec.round(vr)
    assert((vec.extract(vfl, 0usize) == 1.0f32) and (vec.extract(vfl, 1usize) == -2.0f32))
    assert((vec.extract(vce, 0usize) == 2.0f32) and (vec.extract(vce, 1usize) == -1.0f32))
    assert((vec.extract(vtr, 0usize) == 1.0f32) and (vec.extract(vtr, 1usize) == -1.0f32))
    assert((vec.extract(vrd, 0usize) == 2.0f32) and (vec.extract(vrd, 1usize) == -2.0f32))

    let vi = vec.[i32, 4].new(10, -5, 42, 3)
    assert(vec.extract(vi, 2usize) == 42)
    let vi2 = vec.insert(vi, 0usize, 100)
    assert(vec.extract(vi2, 0usize) == 100)
    assert(vec.reduce_min(vi) == -5)
    assert(vec.reduce_max(vi) == 42)

    let m_none = vec.[u32, 4].splat(0u32)
    let m_some = vec.insert(m_none, 2usize, 0xFFFF_FFFFu32)
    let m_all = vec.[u32, 4].splat(0xFFFF_FFFFu32)
    assert((!vec.any(m_none)) and (!vec.all(m_none)))
    assert(vec.any(m_some) and (!vec.all(m_some)))
    assert(vec.any(m_all) and vec.all(m_all))

    // Verify vec.store returns unit and stores lanes cleanly.
    var out4 = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    {
        var out4_s = Slice.as_mut(inout out4)
        let u_res: () = vec.store(inout out4_s, 0usize, vsq)
        let _ = u_res
    }
    assert((out4[0usize] == 2.0f32) and (out4[3usize] == 5.0f32))

    // 2. 128-bit f64x2.
    let vd = vec.[f64, 2].new(9.0, 2.7)
    let vdsq = vec.sqrt(vec.[f64, 2].new(9.0, 16.0))
    assert((vec.extract(vdsq, 0usize) == 3.0) and (vec.extract(vdsq, 1usize) == 4.0))
    assert(vec.extract(vec.floor(vd), 1usize) == 2.0)
    assert(vec.extract(vec.ceil(vd), 1usize) == 3.0)
    assert(vec.reduce_min(vd) == 2.7)
    assert(vec.reduce_max(vd) == 9.0)

    // 3. 256-bit f64x4 and i32x8.
    let v8 = vec.[i32, 8].new(3, -9, 7, 15, 0, 2, -1, 11)
    assert(vec.extract(v8, 3usize) == 15)
    let v8b = vec.insert(v8, 7usize, 99)
    assert(vec.extract(v8b, 7usize) == 99)
    assert(vec.reduce_min(v8) == -9)
    assert(vec.reduce_max(v8b) == 99)

    let vd4 = vec.[f64, 4].new(4.0, 9.0, 16.0, 25.0)
    let vd4sq = vec.sqrt(vd4)
    assert((vec.extract(vd4sq, 0usize) == 2.0) and (vec.extract(vd4sq, 3usize) == 5.0))
    let vd4r = vec.floor(vec.[f64, 4].new(1.9, -1.1, 3.5, -0.2))
    assert((vec.extract(vd4r, 0usize) == 1.0) and (vec.extract(vd4r, 1usize) == -2.0))
    let m8 = vec.insert(vec.[u32, 8].splat(0u32), 5usize, 1u32)
    assert(vec.any(m8) and (!vec.all(m8)))

    // 4. 64-bit f32x2.
    let v2 = vec.[f32, 2].new(4.0f32, 9.0f32)
    let v2sq = vec.sqrt(v2)
    assert((vec.extract(v2sq, 0usize) == 2.0f32) and (vec.extract(v2sq, 1usize) == 3.0f32))
    let v2i = vec.insert(v2, 0usize, 1.8f32)
    assert(vec.extract(vec.floor(v2i), 0usize) == 1.0f32)
    assert(vec.reduce_max(v2) == 9.0f32)

    // 5. NaN parity for float reduce_min and reduce_max (matching C11 fmin/fmax).
    let nan32 = 0.0f32 / 0.0f32
    let nan64 = 0.0 / 0.0
    let vf_nan0 = vec.[f32, 4].new(nan32, 5.0f32, -2.0f32, 3.0f32)
    let vf_nan2 = vec.[f32, 4].new(4.0f32, 1.0f32, nan32, 7.0f32)
    assert(vec.reduce_min(vf_nan0) == -2.0f32)
    assert(vec.reduce_max(vf_nan0) == 5.0f32)
    assert(vec.reduce_min(vf_nan2) == 1.0f32)
    assert(vec.reduce_max(vf_nan2) == 7.0f32)

    let vd2_nan0 = vec.[f64, 2].new(nan64, -4.5)
    assert(vec.reduce_min(vd2_nan0) == -4.5)
    assert(vec.reduce_max(vd2_nan0) == -4.5)

    let vd4_nan0 = vec.[f64, 4].new(nan64, 12.0, nan64, -8.5)
    assert(vec.reduce_min(vd4_nan0) == -8.5)
    assert(vec.reduce_max(vd4_nan0) == 12.0)

    // 6. Leaf function holding live GP locals across rounding, extract, and insert.
    let gp_sum = leaf_gp_across_simd(10i64, 20i64, 30i64, 40i64, 50i64, 60i64)
    // k0=30, k1=90, k2=-10, k3=67, ex=9+2+1+2=14, dex=5+1=6, sum(a..f)=210 => total=407.
    assert(gp_sum == 407i64)

    io.println("simd-completeness-ok")
}
)stria";

struct NegCase
{
    const char* name;
    std::string_view expectedCode;
    std::string_view altCode;
    std::string_view src;
};

void runNegativeSuite(const std::string& compilerBin, const std::filesystem::path& workDir)
{
    std::error_code ec;
    std::filesystem::create_directories(workDir, ec);
    const NegCase cases[] = {
        {"clock_bogus_method", "E_SEMA_UNKNOWN_FN", "",
         "module main\nfn main() needs Clock {\n    let _ = Clock.bogus()\n}\n"},
        {"clock_now_ns_arity", "E_SEMA_CALL_ARITY", "",
         "module main\nfn main() needs Clock {\n    let _ = Clock.now_ns(1u64)\n}\n"},
        {"rng_bogus_method", "E_SEMA_UNKNOWN_FN", "",
         "module main\nfn main() needs Rng {\n    let _ = Rng.bogus()\n}\n"},
        {"rng_next_u64_arity", "E_SEMA_CALL_ARITY", "",
         "module main\nfn main() needs Rng {\n    let _ = Rng.next_u64(1u64)\n}\n"},
        {"rng_range_u64_arity", "E_SEMA_CALL_ARITY", "",
         "module main\nfn main() needs Rng {\n    let _ = Rng.range_u64()\n}\n"},
        {"error_trace_bogus_method", "E_SEMA_UNKNOWN_METHOD", "",
         "module main\n@flat struct E {}\nfn f() -> i32 fails E { fail E.{} }\n"
         "fn main() {\n    let _ = f() catch |_, tr| {\n        ErrorTrace.bogus(tr)\n        0\n    }\n}\n"},
        {"io_bogus_method", "E_SEMA_UNKNOWN_METHOD", "", "module main\nfn main() {\n    io.bogus(\"x\")\n}\n"},
        {"io_eprint_arity_zero", "E_SEMA_CALL_ARITY", "", "module main\nfn main() {\n    io.eprint()\n}\n"},
        {"io_eprintln_arity_two", "E_SEMA_CALL_ARITY", "", "module main\nfn main() {\n    io.eprintln(1, 2)\n}\n"},
        {"cptr_read_requires_ffi_or_trust", "E_SEMA_MISSING_CAP", "",
         "module main\nfn bad(p: CPtr[u32]) -> u32 {\n    CPtr.read(p)\n}\nfn main() {}\n"},
        {"cptr_write_requires_mut", "E_SEMA_IMMUTABLE", "",
         "module main\nfn bad(p: CPtr[u32]) needs Ffi {\n    CPtr.write(p, 1u32)\n}\nfn main() {}\n"},
        {"cptr_cast_mut_from_immut", "E_SEMA_IMMUTABLE", "",
         "module main\nfn bad(p: CPtr[u32]) -> CPtr[mut u8] {\n    CPtr.cast_mut.[u8](p)\n}\nfn main() {}\n"},
        {"cptr_cast_mut_flag_from_immut", "E_SEMA_IMMUTABLE", "",
         "module main\nfn bad(p: CPtr[u32]) -> CPtr[mut u8] {\n    CPtr.cast.[mut u8](p)\n}\nfn main() {}\n"},
        {"cptr_cast_no_expected_upgrade", "E_SEMA_TYPE_MISMATCH", "",
         "module main\nfn bad(p: CPtr[u32]) {\n    let m: CPtr[mut u8] = CPtr.cast.[u8](p)\n    let _ = m\n}\nfn "
         "main() {}\n"},
        {"cptr_cast_drops_mutability", "E_SEMA_TYPE_MISMATCH", "",
         "module main\nfn bad(p: CPtr[mut u32]) {\n    let m: CPtr[mut u8] = CPtr.cast.[u8](p)\n    let _ = m\n}\nfn "
         "main() {}\n"},
        {"with_cstr_rejects_returning_cstr", "E_SEMA_BOUND_VIOLATION", "",
         "module main\nimport std/ffi/cstr as cstr\nfn main() needs Alloc {\n"
         "    let _ = cstr.with_cstr(\"abc\", |cs: CStr| -> CStr { cs }) catch |_| { CPtr.as_cstr(CPtr.null.[u8]()) "
         "}\n}\n"},
        {"with_cstr_rejects_returning_str", "E_SEMA_BOUND_VIOLATION", "",
         "module main\nimport std/ffi/cstr as cstr\nfn main() needs Alloc {\n"
         "    let _ = cstr.with_cstr(\"abc\", |cs: CStr| -> Str { CStr.as_bytes(cs) }) catch |_| { \"\" }\n}\n"},
        {"table_with_capacity_requires_alloc", "E_SEMA_MISSING_CAP", "",
         "module main\ntable Row { x: i32 }\nfn main() {\n    let _ = Table.[Row].with_capacity(4usize)\n}\n"},
        {"temp_vec_reserve_arity", "E_SEMA_CALL_ARITY", "",
         "module main\nfn main() needs Alloc {\n    var a = BumpArena.new(1024usize)\n"
         "    with Scratch = inout a {\n        var tv = TempVec.[i32].new()\n        TempVec.reserve(inout tv)\n    "
         "}\n}\n"},
        {"temp_vec_retain_capture_alias", "E_SEMA_ALIAS_CONFLICT", "",
         "module main\nfn main() needs Alloc {\n    var a = BumpArena.new(1024usize)\n"
         "    with Scratch = inout a {\n        var tv = TempVec.[i32].new()\n"
         "        TempVec.retain(inout tv, |x: i32| -> bool { (x > 0) and (TempVec.len(tv) > 0usize) })\n    }\n}\n"},
        {"vec_retain_capture_alias", "E_SEMA_ALIAS_CONFLICT", "",
         "module main\nfn main() needs Alloc {\n    var v = Vec.[i32].new()\n"
         "    Vec.retain(inout v, |x: i32| -> bool { (x > 0) and (Vec.len(v) > 0usize) })\n}\n"},
        {"table_reserve_arity", "E_SEMA_CALL_ARITY", "",
         "module main\ntable Row { x: i32 }\nfn main() needs Alloc {\n"
         "    var t = Table.[Row].with_capacity(4usize)\n    Table.reserve(inout t)\n}\n"},
        {"rng_range_unexpected_inout", "E_SEMA_INOUT_UNEXPECTED", "",
         "module main\nfn main() needs Rng {\n    var b = 10u64\n    let _ = Rng.range_u64(inout b)\n}\n"},
        {"vec_extract_unexpected_inout", "E_SEMA_INOUT_UNEXPECTED", "",
         "module main\nfn main() {\n    var v = vec.[f32, 4].splat(1.0f32)\n    let _ = vec.extract(inout v, "
         "0usize)\n}\n"},
        {"vec_lane_removed", "E_SEMA_NOT_A_VALUE", "E_SEMA_UNKNOWN_IDENT",
         "module main\nfn main() {\n    let v = vec.[f32, 4].splat(1.0f32)\n    let _ = vec.lane(v, 0usize)\n}\n"},
        {"vec_store_returns_unit", "E_SEMA_TYPE_MISMATCH", "",
         "module main\nfn main() {\n    var a = [0.0f32, 0.0f32, 0.0f32, 0.0f32]\n    var s = Slice.as_mut(inout a)\n"
         "    let v = vec.[f32, 4].splat(1.0f32)\n    let x: i32 = vec.store(inout s, 0usize, v)\n    let _ = x\n}\n"},
    };
    for (const auto& nc : cases) {
        SCOPED_TRACE(nc.name);
        const auto srcPath = workDir / (std::string(nc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, nc.src));
        const ProcResult res = runCommand({compilerBin, "check", "--json", srcPath.string()});
        EXPECT_EQ(res.exitCode, 1) << "expected check error for " << nc.name << "\nstdout:\n"
                                   << res.stdoutText << "\nstderr:\n"
                                   << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << nc.name << " unexpected stderr:\n" << res.stderrText;
        const std::string needle = std::string("\"code\":\"") + std::string(nc.expectedCode) + "\"";
        bool matched = res.stdoutText.find(needle) != std::string::npos;
        if (!matched && !nc.altCode.empty()) {
            const std::string altNeedle = std::string("\"code\":\"") + std::string(nc.altCode) + "\"";
            matched = res.stdoutText.find(altNeedle) != std::string::npos;
        }
        EXPECT_TRUE(matched) << nc.name << " expected " << needle << " in:\n" << res.stdoutText;
    }
}

struct ProgCase
{
    const char* name;
    std::string_view src;
    std::string_view expectedStdout;
    std::string_view expectedStderr;
    bool exactStderr;
};

constexpr std::string_view kScopeSpawnC11Program = R"stria(
module main

import std/rand as rand

@flat
struct TaskErr {
    code: i32,
}

fn main() needs Alloc, Tasks {
    let flag = Atomic.[u32].new(0u32)
    let unjoined_ran = Atomic.[u32].new(0u32)
    let owned_msg = String.from_str("captured-owned-payload")
    scope |sc| {
        let t_unit = Scope.spawn(inout sc, par || {
            let _ = Atomic.store(in flag, 77u32, .release)
        })
        let t_val = Scope.spawn(inout sc, par || -> i32 {
            var p = rand.Pcg32.new(42u64, 1u64)
            let _ = rand.Pcg32.next_u32(inout p)
            123
        })
        let t_err = Scope.spawn(inout sc, par || -> i32 fails TaskErr {
            fail TaskErr.{ code: 9 }
        })
        let _unjoined = Scope.spawn(inout sc, par || {
            let _ = Atomic.store(in unjoined_ran, 1u32, .release)
        })
        let _unjoined_owned = Scope.spawn(inout sc, par || -> String needs Alloc {
            let local_msg = move owned_msg
            String.fmt("{}:done", String.as_str(local_msg))
        })
        Task.join(move t_unit)
        assert(Atomic.load(in flag, .acquire) == 77u32)
        assert(Task.join(move t_val) == 123)
        let got = Task.join(move t_err) catch |e| { e.code }
        assert(got == 9)
    }
    // Scope exit must join any unjoined tasks before returning.
    assert(Atomic.load(in unjoined_ran, .acquire) == 1u32)
    io.println("scope-spawn-c11-ok")
}
)stria";

const ProgCase kCompletenessPrograms[] = {
    {"capabilities_io_scope", kCapabilitiesIoScopeProgram, "capabilities-io-scope-ok\n", "err-part:42\nerr-line\n",
     false},
    {"containers_arena_table", kContainersArenaTableProgram, "containers-arena-table-ok\n", "", true},
    {"ffi_cptr_cstr", kFfiCptrCstrProgram, "ffi-cptr-cstr-ok\n", "", true},
    {"simd_completeness", kSimdCompletenessProgram, "simd-completeness-ok\n", "", true},
};

TEST(BuiltinsCompletenessTest, BootstrapCompilerParity)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_complete_boot");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const auto& pc : kCompletenessPrograms) {
        SCOPED_TRACE(pc.name);
        const auto srcPath = guard.path() / (std::string(pc.name) + ".stria");
        const auto cPath = guard.path() / (std::string(pc.name) + "_boot.c");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, pc.src));

        const ProcResult emitRes =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
        EXPECT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), pc.expectedStdout, pc.expectedStderr, pc.exactStderr,
                               std::string("boot_") + pc.name);
    }

    {
        SCOPED_TRACE("scope_spawn_c11");
        const auto srcPath = guard.path() / "scope_spawn_c11.stria";
        const auto cPath = guard.path() / "scope_spawn_boot.c";
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kScopeSpawnC11Program));
        const ProcResult emitRes =
            runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), "scope-spawn-c11-ok\n", "", true, "boot_scope_spawn");
    }

    runNegativeSuite(STRIA_BOOTSTRAP_BIN_PATH, guard.path() / "neg_boot");
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

TEST(BuiltinsCompletenessTest, SelfHostC11Parity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto bins = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(bins.has_value()) << bins.error();

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_complete_selfhost_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const auto& pc : kCompletenessPrograms) {
        SCOPED_TRACE(pc.name);
        const auto srcPath = guard.path() / (std::string(pc.name) + ".stria");
        const auto cPath = guard.path() / (std::string(pc.name) + "_selfhost.c");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, pc.src));

        const ProcResult emitRes =
            runCommand({bins->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        EXPECT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), pc.expectedStdout, pc.expectedStderr, pc.exactStderr,
                               std::string("selfhost_") + pc.name);
    }

    {
        SCOPED_TRACE("scope_spawn_c11");
        const auto srcPath = guard.path() / "scope_spawn_c11.stria";
        const auto cPath = guard.path() / "scope_spawn_selfhost.c";
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kScopeSpawnC11Program));
        const ProcResult emitRes =
            runCommand({bins->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), "scope-spawn-c11-ok\n", "", true, "selfhost_scope_spawn");
    }

    runNegativeSuite(bins->native.string(), guard.path() / "neg_selfhost");
}

TEST(BuiltinsCompletenessTest, SelfHostNativeBackendParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto bins = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(bins.has_value()) << bins.error();

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_complete_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const auto& pc : kCompletenessPrograms) {
        SCOPED_TRACE(pc.name);
        const auto srcPath = guard.path() / (std::string(pc.name) + ".stria");
        const auto binPath = guard.path() / (std::string(pc.name) + "_native");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, pc.src));

        ProcResult buildRes;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            buildRes = runCommand({bins->native.string(), "build-native", srcPath.string(), "-o", binPath.string()});
        }
        EXPECT_EQ(buildRes.exitCode, 0) << "stdout:\n" << buildRes.stdoutText << "\nstderr:\n" << buildRes.stderrText;
        if (buildRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

        const ProcResult runRes = runCommand({binPath.string()});
        EXPECT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
        if (runRes.exitCode != 0) {
            continue;
        }
        EXPECT_EQ(runRes.stdoutText, pc.expectedStdout);
        if (pc.exactStderr) {
            EXPECT_EQ(runRes.stderrText, pc.expectedStderr);
        } else {
            EXPECT_TRUE(runRes.stderrText.starts_with(pc.expectedStderr)) << "stderr:\n" << runRes.stderrText;
        }
    }
}

#endif // (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

} // namespace BuiltinsCompletenessDetail
