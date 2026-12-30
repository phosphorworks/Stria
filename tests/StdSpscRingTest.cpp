// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdSpscRingDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::ScopedSetEnv;

constexpr const char* kSevenTargets[] = {
    "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
    "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
};

constexpr const char* kCheckedModules[] = {
    "sync/spsc.stria",
    "sync.stria",
};

constexpr std::string_view kStressProgram = R"stria(
module spsc_e2e_stress

import std/mem as mem
import std/sync as sync
import std/sync/spsc as spsc

@flat @zero_pad
struct StereoFrame {
    left: f32,
    right: f32,
}

impl spsc.SpscElem for StereoFrame {
    @no_drop_alloc
    pub fn slot_words() -> usize {
        1usize
    }

    @no_drop_alloc
    pub fn write_slot(val: Self, in slots: Vec[Atomic[u64]], base: usize) {
        spsc.store_word(in slots, base, bitcast.[u64](val))
    }

    @no_drop_alloc
    pub fn read_slot(in slots: Vec[Atomic[u64]], base: usize) -> Self {
        bitcast.[StereoFrame](spsc.load_word(in slots, base))
    }
}

@no_drop_alloc
fn rt_hot_path_exercise(
    inout p: spsc.SpscProducer[f32],
    inout c: spsc.SpscConsumer[f32],
    src: view [f32],
    inout dst: view mut [f32],
) -> usize {
    assert(spsc.SpscProducer.capacity(in p) == 8usize)
    assert(spsc.SpscConsumer.capacity(in c) == 8usize)
    assert(spsc.SpscProducer.is_empty(in p))
    assert(!spsc.SpscProducer.is_full(in p))
    assert(spsc.SpscProducer.free_space(in p) == 8usize)
    assert(!spsc.SpscProducer.is_abandoned(in p))
    assert(!spsc.SpscConsumer.is_abandoned(in c))

    assert(spsc.SpscProducer.try_push(inout p, 0.5f32))
    assert(spsc.SpscProducer.try_push(inout p, -0.5f32))
    assert(spsc.SpscConsumer.len(in c) == 2usize)
    match spsc.SpscConsumer.peek(in c) {
        .Some(v) => assert(v == 0.5f32),
        .None => assert(false),
    }
    assert(spsc.SpscConsumer.discard(inout c, 1usize) == 1usize)
    match spsc.SpscConsumer.try_pop(inout c) {
        .Some(v) => assert(v == -0.5f32),
        .None => assert(false),
    }
    assert(spsc.SpscConsumer.is_empty(in c))

    let pushed = spsc.SpscProducer.push_slice(inout p, src)
    assert(pushed == Slice.len(src))
    assert(spsc.SpscProducer.len(in p) == pushed)
    assert(spsc.SpscProducer.free_space(in p) == (8usize - pushed))
    let popped = spsc.SpscConsumer.pop_slice(inout c, inout dst)
    assert(popped == pushed)
    assert(spsc.SpscConsumer.is_empty(in c))
    popped
}

fn verify_single_thread_and_leaks() needs Alloc {
    // Verify capacity rounding for 0, 1, 2, 3, and 5 plus facade re-exports.
    let (p0_raw, c0_raw) = sync.SpscRing.[u64].channel(0usize)
    var p0: sync.SpscProducer[u64] = move p0_raw
    var c0: sync.SpscConsumer[u64] = move c0_raw
    assert(sync.SpscProducer.[u64].capacity(in p0) == 1usize)
    assert(sync.SpscConsumer.[u64].free_space(in c0) == 1usize)
    assert(!sync.SpscConsumer.[u64].is_full(in c0))
    assert(sync.SpscProducer.[u64].try_push(inout p0, 42u64))
    assert(sync.SpscProducer.[u64].is_full(in p0))
    assert(sync.SpscConsumer.[u64].is_full(in c0))
    assert(sync.SpscConsumer.[u64].free_space(in c0) == 0usize)
    assert(!sync.SpscProducer.[u64].try_push(inout p0, 43u64))
    match sync.SpscConsumer.[u64].try_pop(inout c0) {
        .Some(v) => assert(v == 42u64),
        .None => assert(false),
    }
    assert(sync.SpscConsumer.[u64].is_empty(in c0))
    assert(sync.SpscConsumer.[u64].free_space(in c0) == 1usize)
    sync.SpscProducer.[u64].close(move p0)
    assert(sync.SpscConsumer.[u64].is_abandoned(in c0))
    sync.SpscConsumer.[u64].close(move c0)

    // Verify min_capacity == 1 rounds to 1 slot.
    let (p1_raw, c1_raw) = spsc.channel.[u64](1usize)
    var p1 = move p1_raw
    var c1 = move c1_raw
    assert(spsc.SpscProducer.capacity(in p1) == 1usize)
    assert(spsc.SpscProducer.try_push(inout p1, 17u64))
    assert(spsc.SpscConsumer.is_full(in c1))
    match spsc.SpscConsumer.try_pop(inout c1) {
        .Some(v) => assert(v == 17u64),
        .None => assert(false),
    }

    // Verify min_capacity == 2 and multi-lap wrap-around splits.
    let (p2_raw, c2_raw) = spsc.channel.[u64](2usize)
    var p2 = move p2_raw
    var c2 = move c2_raw
    assert(spsc.SpscProducer.capacity(in p2) == 2usize)
    for lap in 0u64..16u64 {
        let base = lap * 2u64
        assert(spsc.SpscProducer.try_push(inout p2, base))
        assert(spsc.SpscProducer.try_push(inout p2, base + 1u64))
        assert(spsc.SpscProducer.is_full(in p2))
        assert(spsc.SpscConsumer.is_full(in c2))
        assert(spsc.SpscConsumer.free_space(in c2) == 0usize)
        assert(!spsc.SpscProducer.try_push(inout p2, 999u64))
        match spsc.SpscConsumer.try_pop(inout c2) {
            .Some(v) => assert(v == base),
            .None => assert(false),
        }
        match spsc.SpscConsumer.try_pop(inout c2) {
            .Some(v) => assert(v == (base + 1u64)),
            .None => assert(false),
        }
        assert(spsc.SpscConsumer.is_empty(in c2))
        assert(spsc.SpscConsumer.free_space(in c2) == 2usize)
    }

    // Verify non-power-of-two rounding (3 -> 4) and wrap-around slice split.
    let (p3_raw, c3_raw) = spsc.channel.[u32](3usize)
    var p3 = move p3_raw
    var c3 = move c3_raw
    assert(spsc.SpscProducer.capacity(in p3) == 4usize)
    assert(spsc.SpscProducer.try_push(inout p3, 1u32))
    assert(spsc.SpscProducer.try_push(inout p3, 2u32))
    assert(spsc.SpscProducer.try_push(inout p3, 3u32))
    assert(spsc.SpscConsumer.discard(inout c3, 3usize) == 3usize)
    let in_slice: [u32; 4] = [10u32, 20u32, 30u32, 40u32]
    assert(spsc.SpscProducer.push_slice(inout p3, Slice.as_view(in_slice)) == 4usize)
    var out_slice: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    {
        var dst = Slice.as_mut(inout out_slice)
        assert(spsc.SpscConsumer.pop_slice(inout c3, inout dst) == 4usize)
    }
    assert((out_slice[0usize] == 10u32) and (out_slice[1usize] == 20u32))
    assert((out_slice[2usize] == 30u32) and (out_slice[3usize] == 40u32))

    // Verify drop-before-peer abandonment in both directions with live queued elements.
    let (pa_raw, ca_raw) = spsc.channel.[u64](4usize)
    var pa = move pa_raw
    var ca = move ca_raw
    assert(spsc.SpscProducer.try_push(inout pa, 777u64))
    {
        let drop_p = move pa
        let _ = move drop_p
    }
    assert(spsc.SpscConsumer.is_abandoned(in ca))
    match spsc.SpscConsumer.try_pop(inout ca) {
        .Some(v) => assert(v == 777u64),
        .None => assert(false),
    }

    let (pb_raw, cb_raw) = spsc.channel.[u64](4usize)
    var pb = move pb_raw
    var cb = move cb_raw
    assert(spsc.SpscProducer.try_push(inout pb, 888u64))
    {
        let drop_c = move cb
        let _ = move drop_c
    }
    assert(spsc.SpscProducer.is_abandoned(in pb))

    // Verify SpscRing direct slice/clear/status methods and split into producer and consumer handles.
    var ring = spsc.SpscRing.[StereoFrame].with_capacity(5usize)
    assert(spsc.SpscRing.capacity(in ring) == 8usize)
    assert(spsc.SpscRing.is_empty(in ring))
    assert(!spsc.SpscRing.is_full(in ring))
    assert(spsc.SpscRing.free_space(in ring) == 8usize)
    let fill8: [StereoFrame; 8] = [
        StereoFrame.{ left: 1.0f32, right: -1.0f32 },
        StereoFrame.{ left: 2.0f32, right: -2.0f32 },
        StereoFrame.{ left: 3.0f32, right: -3.0f32 },
        StereoFrame.{ left: 4.0f32, right: -4.0f32 },
        StereoFrame.{ left: 5.0f32, right: -5.0f32 },
        StereoFrame.{ left: 6.0f32, right: -6.0f32 },
        StereoFrame.{ left: 7.0f32, right: -7.0f32 },
        StereoFrame.{ left: 8.0f32, right: -8.0f32 },
    ]
    assert(spsc.SpscRing.push_slice(inout ring, Slice.as_view(fill8)) == 8usize)
    assert(spsc.SpscRing.is_full(in ring))
    assert(!spsc.SpscRing.is_empty(in ring))
    assert(spsc.SpscRing.free_space(in ring) == 0usize)
    var drained2: [StereoFrame; 2] = [
        StereoFrame.{ left: 0.0f32, right: 0.0f32 },
        StereoFrame.{ left: 0.0f32, right: 0.0f32 },
    ]
    {
        var d2 = Slice.as_mut(inout drained2)
        assert(spsc.SpscRing.pop_slice(inout ring, inout d2) == 2usize)
    }
    assert((drained2[0usize].left == 1.0f32) and (drained2[1usize].right == -2.0f32))
    assert(spsc.SpscRing.free_space(in ring) == 2usize)
    spsc.SpscRing.clear(inout ring)
    assert(spsc.SpscRing.is_empty(in ring))
    assert(spsc.SpscRing.free_space(in ring) == 8usize)

    assert(spsc.SpscRing.try_push(inout ring, StereoFrame.{ left: 1.0f32, right: -1.0f32 }))
    assert(spsc.SpscRing.try_push(inout ring, StereoFrame.{ left: 0.25f32, right: 0.75f32 }))
    let (ps_raw, cs_raw) = spsc.SpscRing.split(move ring)
    var ps = move ps_raw
    var cs = move cs_raw
    assert(spsc.SpscProducer.try_push(inout ps, StereoFrame.{ left: -0.5f32, right: 0.5f32 }))
    match spsc.SpscConsumer.try_pop(inout cs) {
        .Some(f) => assert((f.left == 1.0f32) and (f.right == -1.0f32)),
        .None => assert(false),
    }
    assert(spsc.SpscConsumer.discard(inout cs, 1usize) == 1usize)
    match spsc.SpscConsumer.try_pop(inout cs) {
        .Some(f) => assert((f.left == -0.5f32) and (f.right == 0.5f32)),
        .None => assert(false),
    }

    // Verify all remaining scalar, float bit-exact, 128-bit, and SIMD SpscElem roundtrips.
    var r_u8 = spsc.SpscRing.[u8].with_capacity(2usize)
    assert(spsc.SpscRing.try_push(inout r_u8, 0xCAu8))
    match spsc.SpscRing.try_pop(inout r_u8) {
        .Some(v) => assert(v == 0xCAu8),
        .None => assert(false),
    }
    var r_u16 = spsc.SpscRing.[u16].with_capacity(2usize)
    assert(spsc.SpscRing.try_push(inout r_u16, 0xCAFEu16))
    match spsc.SpscRing.try_pop(inout r_u16) {
        .Some(v) => assert(v == 0xCAFEu16),
        .None => assert(false),
    }
    var r_i64 = spsc.SpscRing.[i64].with_capacity(2usize)
    assert(spsc.SpscRing.try_push(inout r_i64, i64.MIN))
    match spsc.SpscRing.try_pop(inout r_i64) {
        .Some(v) => assert(v == i64.MIN),
        .None => assert(false),
    }
    var r_usz = spsc.SpscRing.[usize].with_capacity(2usize)
    assert(spsc.SpscRing.try_push(inout r_usz, usize.MAX - 3usize))
    match spsc.SpscRing.try_pop(inout r_usz) {
        .Some(v) => assert(v == (usize.MAX - 3usize)),
        .None => assert(false),
    }
    var r_i128 = spsc.SpscRing.[i128].with_capacity(2usize)
    assert(spsc.SpscRing.try_push(inout r_i128, i128.MIN))
    match spsc.SpscRing.try_pop(inout r_i128) {
        .Some(v) => assert(v == i128.MIN),
        .None => assert(false),
    }
    var r_f32_special = spsc.SpscRing.[f32].with_capacity(4usize)
    assert(spsc.SpscRing.try_push(inout r_f32_special, bitcast.[f32](0x80000000u32)))
    assert(spsc.SpscRing.try_push(inout r_f32_special, bitcast.[f32](0x7FC0BEEFu32)))
    assert(spsc.SpscRing.try_push(inout r_f32_special, bitcast.[f32](0x7F800000u32)))
    assert(spsc.SpscRing.try_push(inout r_f32_special, bitcast.[f32](0xFF800000u32)))
    match spsc.SpscRing.try_pop(inout r_f32_special) {
        .Some(v) => assert(bitcast.[u32](v) == 0x80000000u32),
        .None => assert(false),
    }
    match spsc.SpscRing.try_pop(inout r_f32_special) {
        .Some(v) => assert(bitcast.[u32](v) == 0x7FC0BEEFu32),
        .None => assert(false),
    }
    match spsc.SpscRing.try_pop(inout r_f32_special) {
        .Some(v) => assert(bitcast.[u32](v) == 0x7F800000u32),
        .None => assert(false),
    }
    match spsc.SpscRing.try_pop(inout r_f32_special) {
        .Some(v) => assert(bitcast.[u32](v) == 0xFF800000u32),
        .None => assert(false),
    }
    var r_f64_special = spsc.SpscRing.[f64].with_capacity(4usize)
    assert(spsc.SpscRing.try_push(inout r_f64_special, bitcast.[f64](0x8000000000000000u64)))
    assert(spsc.SpscRing.try_push(inout r_f64_special, bitcast.[f64](0x7FF80000CAFEBABEu64)))
    assert(spsc.SpscRing.try_push(inout r_f64_special, bitcast.[f64](0x7FF0000000000000u64)))
    assert(spsc.SpscRing.try_push(inout r_f64_special, bitcast.[f64](0xFFF0000000000000u64)))
    match spsc.SpscRing.try_pop(inout r_f64_special) {
        .Some(v) => assert(bitcast.[u64](v) == 0x8000000000000000u64),
        .None => assert(false),
    }
    match spsc.SpscRing.try_pop(inout r_f64_special) {
        .Some(v) => assert(bitcast.[u64](v) == 0x7FF80000CAFEBABEu64),
        .None => assert(false),
    }
    match spsc.SpscRing.try_pop(inout r_f64_special) {
        .Some(v) => assert(bitcast.[u64](v) == 0x7FF0000000000000u64),
        .None => assert(false),
    }
    match spsc.SpscRing.try_pop(inout r_f64_special) {
        .Some(v) => assert(bitcast.[u64](v) == 0xFFF0000000000000u64),
        .None => assert(false),
    }
    var r_simd = spsc.SpscRing.[f64x2].with_capacity(2usize)
    let simd_val = f64x2.new(1.5, -2.5)
    assert(spsc.SpscRing.try_push(inout r_simd, simd_val))
    match spsc.SpscRing.try_pop(inout r_simd) {
        .Some(v) => assert(v == simd_val),
        .None => assert(false),
    }

    // Verify @no_drop_alloc hot path on f32 audio ring.
    let (pf_raw, cf_raw) = spsc.channel.[f32](8usize)
    var pf = move pf_raw
    var cf = move cf_raw
    let audio_src: [f32; 6] = [0.125f32, -0.25f32, 0.375f32, -0.5f32, 0.625f32, -0.75f32]
    var audio_dst: [f32; 6] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    {
        var dst = Slice.as_mut(inout audio_dst)
        assert(rt_hot_path_exercise(inout pf, inout cf, Slice.as_view(audio_src), inout dst) == 6usize)
    }
    for i in 0usize..6usize {
        assert(audio_dst[i] == audio_src[i])
    }
}

fn verify_multithread_stress() needs Alloc, Threads {
    // 1. 100,000 sequential u64 items across producer and consumer OS threads.
    let (p_raw, c_raw) = spsc.channel.[u64](256usize)
    var prod = move p_raw
    var cons = move c_raw
    let total_items: u64 = 100000u64

    let prod_handle = Thread.spawn(own || -> u64 {
        var i: u64 = 0u64
        loop {
            if i >= total_items {
                break
            }
            if spsc.SpscProducer.try_push(inout prod, i) {
                i = i + 1u64
            } else {
                Atomic.spin_loop_hint()
            }
        }
        i
    })

    var expected: u64 = 0u64
    var checksum: u64 = 0u64
    loop {
        match spsc.SpscConsumer.try_pop(inout cons) {
            .Some(v) => {
                assert(v == expected)
                checksum = checksum +% (v ^ 0xA5A55A5Au64)
                expected = expected + 1u64
            }
            .None => {
                if spsc.SpscConsumer.is_abandoned(in cons) and spsc.SpscConsumer.is_empty(in cons) {
                    break
                }
                Atomic.spin_loop_hint()
            }
        }
    }

    assert(JoinHandle.join(move prod_handle) == total_items)
    assert(expected == total_items)
    var expected_checksum: u64 = 0u64
    for i in 0u64..total_items {
        expected_checksum = expected_checksum +% (i ^ 0xA5A55A5Au64)
    }
    assert(checksum == expected_checksum)

    // 2. 32,768 f32 audio samples via push_slice / pop_slice with prime-mismatched chunk sizes.
    let (ap_raw, ac_raw) = spsc.channel.[f32](128usize)
    var aprod = move ap_raw
    var acons = move ac_raw
    let total_samples: usize = 32768usize

    let audio_handle = Thread.spawn(own || -> usize {
        var sent: usize = 0usize
        var tx: [f32; 32] = [
            0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
            0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
            0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
            0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
        ]
        loop {
            if sent >= total_samples {
                break
            }
            for k in 0usize..32usize {
                tx[k] = f32.from(sent + k)
            }
            var off: usize = 0usize
            loop {
                if off >= 32usize {
                    break
                }
                let rem = Slice.sub(Slice.as_view(tx), off, 32usize)
                let n = spsc.SpscProducer.push_slice(inout aprod, rem)
                if n > 0usize {
                    off = off + n
                } else {
                    Atomic.spin_loop_hint()
                }
            }
            sent = sent + 32usize
        }
        sent
    })

    var recvd: usize = 0usize
    var rx: [f32; 19] = [
        0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
        0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
        0.0f32, 0.0f32, 0.0f32,
    ]
    loop {
        var dst = Slice.as_mut(inout rx)
        let n = spsc.SpscConsumer.pop_slice(inout acons, inout dst)
        if n > 0usize {
            for k in 0usize..n {
                assert(rx[k] == f32.from(recvd + k))
            }
            recvd = recvd + n
        } else if spsc.SpscConsumer.is_abandoned(in acons) and spsc.SpscConsumer.is_empty(in acons) {
            break
        } else {
            Atomic.spin_loop_hint()
        }
    }
    assert(JoinHandle.join(move audio_handle) == total_samples)
    assert(recvd == total_samples)

    // 3. 20,000 multi-word u128 items across threads with explicit producer close (catches cross-word tearing).
    let (up_raw, uc_raw) = spsc.channel.[u128](64usize)
    var uprod = move up_raw
    var ucons = move uc_raw
    let u128_total: u64 = 20000u64

    let u128_cons_handle = Thread.spawn(own || -> u64 {
        var got: u64 = 0u64
        loop {
            match spsc.SpscConsumer.try_pop(inout ucons) {
                .Some(v) => {
                    let exp_hi = got ^ 0x5A5A5A5Au64
                    let exp_lo = (got *% 2654435761u64) ^ 0xA5A5A5A5u64
                    let exp = (u128.from(exp_hi) << 64u128) | u128.from(exp_lo)
                    assert(v == exp)
                    got = got + 1u64
                }
                .None => {
                    if spsc.SpscConsumer.is_abandoned(in ucons) and spsc.SpscConsumer.is_empty(in ucons) {
                        break
                    }
                    Atomic.spin_loop_hint()
                }
            }
        }
        assert(spsc.SpscConsumer.is_abandoned(in ucons))
        got
    })

    var sent_u128: u64 = 0u64
    loop {
        if sent_u128 >= u128_total {
            break
        }
        let hi = sent_u128 ^ 0x5A5A5A5Au64
        let lo = (sent_u128 *% 2654435761u64) ^ 0xA5A5A5A5u64
        let packed = (u128.from(hi) << 64u128) | u128.from(lo)
        if spsc.SpscProducer.try_push(inout uprod, packed) {
            sent_u128 = sent_u128 + 1u64
        } else {
            Atomic.spin_loop_hint()
        }
    }
    spsc.SpscProducer.close(move uprod)
    assert(JoinHandle.join(move u128_cons_handle) == u128_total)
}

fn main() needs Alloc, Threads {
    var ta = mem.TestingAllocator.with_capacity(262144usize, 2048usize)
    with Alloc = ta {
        verify_single_thread_and_leaks()
    }
    assert(!mem.TestingAllocator.has_leaks(in ta))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)

    verify_multithread_stress()
    io.println("spsc_ring_ok")
}
)stria";

std::filesystem::path stdDirPath()
{
    return std::filesystem::path(STRIA_SOURCE_DIR) / "std";
}

void verifyCheckMatrix(const std::string& compilerBin)
{
    const auto stdDir = stdDirPath();
    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    for (const char* relMod : kCheckedModules) {
        const auto modPath = stdDir / relMod;
        ASSERT_TRUE(std::filesystem::exists(modPath)) << modPath.string();
        for (const char* target : kSevenTargets) {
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
    }
}

void verifyInlineTests(const std::string& compilerBin)
{
    const auto stdDir = stdDirPath();
    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());

    const auto modPath = stdDir / "sync/spsc.stria";
    const ProcResult res = runCommand({
        compilerBin,
        "test",
        modPath.string(),
        "--filter",
        "std/sync/spsc::",
        "--no-tests=error",
    });
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS std/sync/spsc::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find(", 0 failed"), std::string::npos) << res.stdoutText;
}

void verifySemaRejections(const std::string& compilerBin)
{
    struct NegCase
    {
        const char* label;
        const char* expectedCode;
        const char* src;
    };
    const NegCase cases[] = {
        {
            "producer_use_after_close",
            "E_SEMA_USE_AFTER_MOVE",
            R"stria(
module neg_uam_prod
import std/sync/spsc as spsc
fn main() needs Alloc {
    let (p0, c0) = spsc.channel.[u64](4usize)
    var p = move p0
    let _ = move c0
    spsc.SpscProducer.close(move p)
    let _ = spsc.SpscProducer.try_push(inout p, 1u64)
}
)stria",
        },
        {
            "consumer_use_after_move",
            "E_SEMA_USE_AFTER_MOVE",
            R"stria(
module neg_uam_cons
import std/sync/spsc as spsc
fn main() needs Alloc {
    let (p0, c0) = spsc.channel.[u64](4usize)
    let _ = move p0
    var c = move c0
    let c2 = move c
    let _ = move c2
    let _ = spsc.SpscConsumer.try_pop(inout c)
}
)stria",
        },
        {
            "non_plain_string_rejected",
            "E_SEMA_BOUND_VIOLATION",
            R"stria(
module neg_string
import std/sync/spsc as spsc
fn main() needs Alloc {
    let _ = spsc.channel.[String](4usize)
}
)stria",
        },
        {
            "non_send_view_rejected",
            "E_SEMA_BOUND_VIOLATION",
            R"stria(
module neg_view
import std/sync/spsc as spsc
fn main() needs Alloc {
    let _ = spsc.channel.[view [u8]](4usize)
}
)stria",
        },
    };

    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDirPath().string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spsc_neg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.label);
        const auto srcPath = guard.path() / (std::string(tc.label) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, tc.src));

        const ProcResult res = runCommand({compilerBin, "check", "--no-cache", "--json", srcPath.string()});
        EXPECT_NE(res.exitCode, 0) << "expected failure for " << tc.label << "\nstdout:\n"
                                   << res.stdoutText << "\nstderr:\n"
                                   << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        const std::string needle = std::string("\"code\":\"") + tc.expectedCode + "\"";
        EXPECT_NE(res.stdoutText.find(needle), std::string::npos) << "missing " << tc.expectedCode << " in JSON:\n"
                                                                  << res.stdoutText;
    }
}

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            const std::vector<std::string>& compilers, std::string_view expectedStdout,
                            const std::string& binPrefix)
{
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto outBin = workDir / (binPrefix + "_" + std::to_string(i));
        std::vector<std::string> ccArgs = {
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-Wno-psabi", "-O1", "-pthread",
        };
        StriaSelfHost::addActiveSanitizerFlags(ccArgs);
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(outBin.string());
        ccArgs.emplace_back("-lm");

        const ProcResult ccRes = runCommand(ccArgs);
        EXPECT_EQ(ccRes.exitCode, 0) << compilers[i] << ":\n" << ccRes.stderrText;
        EXPECT_TRUE(ccRes.stderrText.empty()) << compilers[i] << ":\n" << ccRes.stderrText;
        if (ccRes.exitCode != 0) {
            continue;
        }
        const ProcResult ccRun = runCommand({outBin.string()});
        EXPECT_EQ(ccRun.exitCode, 0) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_TRUE(ccRun.stderrText.empty()) << compilers[i] << ":\n" << ccRun.stderrText;
        EXPECT_EQ(ccRun.stdoutText, expectedStdout) << compilers[i];
    }
}

TEST(StdSpscRingTest, BootstrapChecksSpscAndSyncAcrossAllSevenTargets)
{
    verifyCheckMatrix(STRIA_BOOTSTRAP_BIN_PATH);
}

TEST(StdSpscRingTest, BootstrapInlineTestsPass)
{
    verifyInlineTests(STRIA_BOOTSTRAP_BIN_PATH);
}

TEST(StdSpscRingTest, BootstrapSemaRejectsMoveAfterCloseAndInvalidElemTypes)
{
    verifySemaRejections(STRIA_BOOTSTRAP_BIN_PATH);
}

TEST(StdSpscRingTest, BootstrapC11EndToEndAndMultiThreadStress)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDirPath().string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spsc_boot_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    const auto cPath = guard.path() / "main_boot.c";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kStressProgram));

    const ProcResult emitRes = runCommand({
        STRIA_BOOTSTRAP_BIN_PATH,
        "emit-c",
        srcPath.string(),
        "-o",
        cPath.string(),
    });
    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunStrictC11(cPath, guard.path(), compilers, "spsc_ring_ok\n", "spsc_boot_c11");
}

#if defined(__linux__) && defined(__x86_64__)

TEST(StdSpscRingTest, SelfHostChecksSpscAndSyncAcrossAllSevenTargets)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifyCheckMatrix(selfHost->native.string());
}

TEST(StdSpscRingTest, SelfHostInlineTestsPass)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifyInlineTests(selfHost->native.string());
}

TEST(StdSpscRingTest, SelfHostSemaRejectsMoveAfterCloseAndInvalidElemTypes)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifySemaRejections(selfHost->native.string());
}

TEST(StdSpscRingTest, SelfHostC11EndToEndAndMultiThreadStress)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDirPath().string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spsc_selfhost_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    const auto cPath = guard.path() / "main_selfhost.c";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kStressProgram));

    const ProcResult emitRes = runCommand({
        selfHost->native.string(),
        "emit-c",
        srcPath.string(),
        "-o",
        cPath.string(),
    });
    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    compileAndRunStrictC11(cPath, guard.path(), compilers, "spsc_ring_ok\n", "spsc_sh_c11");
}

TEST(StdSpscRingTest, SelfHostNativeX86_64EndToEndAndMultiThreadStress)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const ScopedSetEnv setStd("STRIA_STD_DIR", stdDirPath().string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spsc_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "main.stria";
    const auto binPath = guard.path() / "main_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, kStressProgram));

    ProcResult buildRes;
    {
        const ScopedSetEnv emptyPath("PATH", "");
        const ScopedSetEnv noCache("STRIA_NO_CACHE", "1");
        buildRes = runCommand({
            selfHost->native.string(),
            "build-native",
            srcPath.string(),
            "-o",
            binPath.string(),
        });
    }
    ASSERT_EQ(buildRes.exitCode, 0) << "stdout:\n" << buildRes.stdoutText << "\nstderr:\n" << buildRes.stderrText;
    EXPECT_TRUE(buildRes.stderrText.empty()) << buildRes.stderrText;

    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "spsc_ring_ok\n");
}

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace StdSpscRingDetail
