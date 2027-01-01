// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace BuiltinsNumericParityDetail {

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
            compilers[i], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1",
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

constexpr std::string_view kNumericConstsAndTryFromProgram = R"stria(
module main

import std/traits as traits

const C_I8_MIN: i8 = i8.MIN
const C_I8_MAX: i8 = i8.MAX
const C_U32_MAX: u32 = u32.MAX
const C_U64_MAX: u64 = u64.MAX
const C_I64_MIN: i64 = i64.MIN
const C_U128_MAX: u128 = u128.MAX
const C_I128_MIN: i128 = i128.MIN
const C_F32_EPS: f32 = f32.EPSILON
const C_F64_INF: f64 = f64.INFINITY

static_assert(i8.BITS == 8u32)
static_assert(i16.BITS == 16u32)
static_assert(i32.BITS == 32u32)
static_assert(i64.BITS == 64u32)
static_assert(i128.BITS == 128u32)
static_assert(u8.BITS == 8u32)
static_assert(u16.BITS == 16u32)
static_assert(u32.BITS == 32u32)
static_assert(u64.BITS == 64u32)
static_assert(u128.BITS == 128u32)
static_assert(isize.BITS == 64u32)
static_assert(usize.BITS == 64u32)
static_assert(f32.BITS == 32u32)
static_assert(f64.BITS == 64u32)
static_assert(i8.MIN == -128i8)
static_assert(i8.MAX == 127i8)
static_assert(u8.MIN == 0u8)
static_assert(u8.MAX == 255u8)
static_assert(i32.MAX == 2147483647i32)
static_assert(u32.MAX == 4294967295u32)
static_assert(u128.MIN == 0u128)
static_assert(f32.EPSILON > 0.0f32)
static_assert(f32.MIN < 0.0f32)
static_assert(f32.MAX > 0.0f32)
static_assert(f64.EPSILON > 0.0)
static_assert(f64.MAX > 0.0)
static_assert(f64.INFINITY > f64.MAX)
static_assert(f64.NEG_INFINITY < f64.MIN)

fn leaf_u128_to_float_live_regs(a: u64, b: u64, c: u64, d: u64, u: u128) -> u64 {
    let x1 = a + 1u64
    let x2 = b + 2u64
    let x3 = c + 3u64
    let x4 = d + 4u64
    let x5 = x1 ^ x2
    let x6 = x3 ^ x4
    let f = f64.from(u)
    let f2 = f32.from(u)
    let ok = if (f > 0.0) and (f2 > 0.0f32) { 1u64 } else { 0u64 }
    x1 + x2 + x3 + x4 + x5 + x6 + ok
}

fn check_try_from() {
    // Signed to unsigned
    match u8.try_from(-1i32) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u8.try_from(256i32) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u8.try_from(255i32) {
        .Some(v) => assert(v == 255u8),
        .None => assert(false)
    }

    // Unsigned to signed
    match i8.try_from(128u32) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i8.try_from(127u32) {
        .Some(v) => assert(v == 127i8),
        .None => assert(false)
    }
    match i64.try_from(u64.MAX) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i64.try_from(9223372036854775807u64) {
        .Some(v) => assert(v == i64.MAX),
        .None => assert(false)
    }

    // Signed narrowing
    match i8.try_from(-129i32) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i8.try_from(-128i32) {
        .Some(v) => assert(v == i8.MIN),
        .None => assert(false)
    }

    // 128-bit try_from
    let big_u128: u128 = u128.from(u64.MAX) + 1u128
    match u64.try_from(big_u128) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u64.try_from(u128.from(u64.MAX)) {
        .Some(v) => assert(v == u64.MAX),
        .None => assert(false)
    }
    match u64.try_from(-1i128) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i64.try_from(i128.from(i64.MIN)) {
        .Some(v) => assert(v == i64.MIN),
        .None => assert(false)
    }
    match i64.try_from(i128.from(i64.MIN) - 1i128) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i128.try_from(u128.MAX) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u128.try_from(-5i128) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u128.try_from(42i128) {
        .Some(v) => assert(v == 42u128),
        .None => assert(false)
    }
}

fn check_i128_u128_traits() {
    let a: i128 = i128.from(i64.MIN) - 10i128
    let b: i128 = i128.from(i64.MAX) + 10i128
    assert(traits.equals(a, a))
    assert(!traits.equals(a, b))
    assert(traits.compare(a, b) == -1)
    assert(traits.compare(b, a) == 1)
    assert(traits.min_ord(a, b) == a)
    assert(traits.max_ord(a, b) == b)
    assert(traits.hash_value(a) == i128.hash(a))
    assert(traits.hash_value(a) != traits.hash_value(b))
    assert(traits.mul_add(3i128, 4i128, 5i128) == 17i128)
    assert(traits.default_of.[i128]() == 0i128)

    let u1: u128 = u64.mul_wide(u64.MAX, 3u64)
    let u2: u128 = u1 + 1u128
    assert(traits.equals(u1, u1))
    assert(!traits.equals(u1, u2))
    assert(traits.compare(u1, u2) == -1)
    assert(traits.compare(u2, u1) == 1)
    assert(traits.hash_value(u1) == u128.hash(u1))
    assert(traits.hash_value(u1) != traits.hash_value(u2))
    assert(traits.mul_add(5u128, 6u128, 7u128) == 37u128)
    assert(traits.default_of.[u128]() == 0u128)
}

fn main() -> i32 {
    assert(C_I8_MIN == -128i8)
    assert(C_I8_MAX == 127i8)
    assert(i16.MIN == -32768i16)
    assert(i16.MAX == 32767i16)
    assert(i32.MIN == -2147483647i32 - 1i32)
    assert(i32.MAX == 2147483647i32)
    assert(C_I64_MIN == -9223372036854775807i64 - 1i64)
    assert(i64.MAX == 9223372036854775807i64)
    assert(isize.MIN == -9223372036854775807isize - 1isize)
    assert(isize.MAX == 9223372036854775807isize)
    assert(u8.MIN == 0u8)
    assert(u8.MAX == 255u8)
    assert(u16.MAX == 65535u16)
    assert(C_U32_MAX == 4294967295u32)
    assert(C_U64_MAX == 18446744073709551615u64)
    assert(usize.MAX == 18446744073709551615usize)
    assert(u128.MIN == 0u128)
    assert(C_U128_MAX > u128.from(u64.MAX))
    assert(C_I128_MIN < 0i128)
    assert(i128.MAX > 0i128)
    assert((C_I128_MIN +% i128.MAX) == -1i128)

    assert(f32.is_infinite(f32.INFINITY) and (f32.INFINITY > f32.MAX))
    assert(f32.is_infinite(f32.NEG_INFINITY) and (f32.NEG_INFINITY < f32.MIN))
    assert(f32.is_nan(f32.NAN) and (!f32.is_finite(f32.NAN)))
    assert((C_F32_EPS > 0.0f32) and ((1.0f32 + C_F32_EPS) > 1.0f32))
    assert((f32.MIN < 0.0f32) and (f32.MAX > 0.0f32))

    assert(f64.is_infinite(C_F64_INF) and (C_F64_INF > f64.MAX))
    assert(f64.is_infinite(f64.NEG_INFINITY) and (f64.NEG_INFINITY < f64.MIN))
    assert(f64.is_nan(f64.NAN) and (!f64.is_finite(f64.NAN)))
    assert((f64.EPSILON > 0.0) and ((1.0 + f64.EPSILON) > 1.0))
    assert((f64.MIN < 0.0) and (f64.MAX > 0.0))

    // Wide float <-> i128/u128 truncation and register preservation across call-free leaf cast
    let big_pos_u128 = u128.trunc(1e25)
    assert(big_pos_u128 == 10000000000000000905969664u128)
    let big_neg_i128 = i128.trunc(-1e25)
    assert(big_neg_i128 == -10000000000000000905969664i128)
    let big_pos_i128 = i128.trunc(1e25)
    assert(big_pos_i128 == 10000000000000000905969664i128)
    assert(u128.trunc(1e19) == 10000000000000000000u128)
    assert(i128.trunc(-1e19) == -10000000000000000000i128)
    assert(u128.trunc(0.9) == 0u128)
    assert(i128.trunc(-0.9) == 0i128)
    let min_i128_f64 = f64.from_bits(0xC7E0_0000_0000_0000u64) // -2^127
    assert(i128.trunc(min_i128_f64) == i128.MIN)
    let hi_bit_u128: u128 = (1u128 << 127u128) | (1u128 << 63u128) | 7u128
    assert(leaf_u128_to_float_live_regs(10u64, 20u64, 30u64, 40u64, hi_bit_u128) == (11u64 + 22u64 + 33u64 + 44u64 + (11u64 ^ 22u64) + (33u64 ^ 44u64) + 1u64))

    check_try_from()
    check_i128_u128_traits()
    io.println("consts-tryfrom-ok")
    0
}
)stria";

constexpr std::string_view kBitCheckedDivMulWideFloatProgram = R"stria(
module main

fn check_bit_ops() {
    // Zero edge behavior
    assert(u8.clz(0u8) == 8u32)
    assert(u8.ctz(0u8) == 8u32)
    assert(u8.popcnt(0u8) == 0u32)
    assert(u16.clz(0u16) == 16u32)
    assert(u16.ctz(0u16) == 16u32)
    assert(u32.clz(0u32) == 32u32)
    assert(u32.ctz(0u32) == 32u32)
    assert(u64.clz(0u64) == 64u32)
    assert(u64.ctz(0u64) == 64u32)
    assert(u128.clz(0u128) == 128u32)
    assert(u128.ctz(0u128) == 128u32)
    assert(i32.clz(0i32) == 32u32)
    assert(i32.ctz(0i32) == 32u32)
    assert(i64.popcnt(0i64) == 0u32)

    // Nonzero clz / ctz / popcnt
    assert(u8.clz(0x10u8) == 3u32)
    assert(u8.ctz(0x10u8) == 4u32)
    assert(u8.popcnt(0xADu8) == 5u32)
    assert(u16.clz(0x00FFu16) == 8u32)
    assert(u16.ctz(0x0F00u16) == 8u32)
    assert(u16.popcnt(0xF0F0u16) == 8u32)
    assert(u32.clz(0x0001_0000u32) == 15u32)
    assert(u32.ctz(0x0001_0000u32) == 16u32)
    assert(u32.popcnt(0x5555_5555u32) == 16u32)
    assert(u64.clz(1u64) == 63u32)
    assert(u64.ctz(0x8000_0000_0000_0000u64) == 63u32)
    assert(u64.popcnt(0xF0F0_F0F0_F0F0_F0F0u64) == 32u32)
    assert(i32.clz(-1i32) == 0u32)
    assert(i32.popcnt(-1i32) == 32u32)

    // 128-bit bit ops
    let hi_one: u128 = 1u128 << 64u128
    assert(u128.clz(hi_one) == 63u32)
    assert(u128.ctz(hi_one) == 64u32)
    assert(u128.clz(1u128) == 127u32)
    assert(u128.ctz(1u128) == 0u32)
    assert(u128.popcnt(hi_one | 0xFFu128) == 9u32)
    assert(u128.ilog2(hi_one) == 64u32)
    assert(u128.next_power_of_two(hi_one + 1u128) == (1u128 << 65u128))
    let r128 = u128.rotl(1u128, 64u32)
    assert(r128 == hi_one)
    assert(u128.rotr(r128, 64u32) == 1u128)
    assert(u128.bswap(u128.bswap(hi_one | 0x01020304u128)) == (hi_one | 0x01020304u128))
    assert(u128.reverse_bits(1u128) == (1u128 << 127u128))

    // rotl / rotr
    assert(u8.rotl(0x81u8, 1u32) == 0x03u8)
    assert(u8.rotr(0x81u8, 1u32) == 0xC0u8)
    assert(u8.rotl(0xA5u8, 8u32) == 0xA5u8)
    assert(u16.rotl(0x1234u16, 4u32) == 0x2341u16)
    assert(u16.rotr(0x1234u16, 4u32) == 0x4123u16)
    assert(u32.rotl(0x1234_5678u32, 8u32) == 0x3456_7812u32)
    assert(u32.rotr(0x1234_5678u32, 8u32) == 0x7812_3456u32)
    assert(u32.rotl(0x1234_5678u32, 0u32) == 0x1234_5678u32)
    assert(u32.rotl(0x1234_5678u32, 40u32) == 0x3456_7812u32)
    assert(u64.rotl(0x0123_4567_89AB_CDEFu64, 16u32) == 0x4567_89AB_CDEF_0123u64)
    assert(u64.rotr(0x0123_4567_89AB_CDEFu64, 16u32) == 0xCDEF_0123_4567_89ABu64)

    // bswap / reverse_bits
    assert(u8.bswap(0xABu8) == 0xABu8)
    assert(u16.bswap(0x1234u16) == 0x3412u16)
    assert(u32.bswap(0x1234_5678u32) == 0x7856_3412u32)
    assert(u64.bswap(0x0102_0304_0506_0708u64) == 0x0807_0605_0403_0201u64)
    assert(u8.reverse_bits(0x80u8) == 0x01u8)
    assert(u8.reverse_bits(0xB4u8) == 0x2Du8)
    assert(u16.reverse_bits(0x0001u16) == 0x8000u16)
    assert(u32.reverse_bits(0x8000_0001u32) == 0x8000_0001u32)
    assert(u32.reverse_bits(0x1234_5678u32) == 0x1E6A_2C48u32)
    assert(u64.reverse_bits(1u64) == 0x8000_0000_0000_0000u64)

    // next_power_of_two / ilog2
    assert(u32.next_power_of_two(0u32) == 1u32)
    assert(u32.next_power_of_two(1u32) == 1u32)
    assert(u32.next_power_of_two(2u32) == 2u32)
    assert(u32.next_power_of_two(17u32) == 32u32)
    assert(u64.next_power_of_two(1000u64) == 1024u64)
    assert(u8.next_power_of_two(128u8) == 128u8)
    assert(u32.ilog2(1u32) == 0u32)
    assert(u32.ilog2(255u32) == 7u32)
    assert(u32.ilog2(256u32) == 8u32)
    assert(u64.ilog2(u64.MAX) == 63u32)
    assert(i32.ilog2(64i32) == 6u32)
}

fn check_checked_div_mul_wide() {
    // checked_add / sub / mul / div / rem
    match u8.checked_add(250u8, 5u8) {
        .Some(v) => assert(v == 255u8),
        .None => assert(false)
    }
    match u8.checked_add(250u8, 6u8) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u8.checked_sub(5u8, 6u8) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i32.checked_add(i32.MAX, 1i32) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i32.checked_sub(i32.MIN, 1i32) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i64.checked_mul(i64.MAX, 2i64) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i64.checked_mul(1000000i64, -3000i64) {
        .Some(v) => assert(v == -3000000000i64),
        .None => assert(false)
    }
    match i32.checked_div(10i32, 0i32) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i32.checked_div(i32.MIN, -1i32) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i32.checked_rem(i32.MIN, -1i32) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i32.checked_div(-7i32, 2i32) {
        .Some(v) => assert(v == -3i32),
        .None => assert(false)
    }
    match i32.checked_rem(-7i32, 2i32) {
        .Some(v) => assert(v == -1i32),
        .None => assert(false)
    }

    // 128-bit checked ops
    match u128.checked_add(u128.MAX, 1u128) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u128.checked_sub(0u128, 1u128) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u128.checked_mul(1u128 << 64u128, 1u128 << 64u128) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u128.checked_mul(1u128 << 63u128, 2u128) {
        .Some(v) => assert(v == (1u128 << 64u128)),
        .None => assert(false)
    }
    match i128.checked_div(i128.MIN, -1i128) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i128.checked_mul(i128.MAX, 2i128) {
        .Some(_) => assert(false),
        .None => {}
    }

    // div_ceil / div_euclid / rem_euclid
    assert(u32.div_ceil(0u32, 5u32) == 0u32)
    assert(u32.div_ceil(10u32, 5u32) == 2u32)
    assert(u32.div_ceil(11u32, 5u32) == 3u32)
    assert(u64.div_ceil(u64.MAX, 2u64) == 9223372036854775808u64)
    assert(i32.div_ceil(7i32, 3i32) == 3i32)
    assert(i32.div_ceil(-7i32, 3i32) == -2i32)
    assert(i32.div_ceil(7i32, -3i32) == -2i32)
    assert(i32.div_ceil(-7i32, -3i32) == 3i32)
    assert(i32.div_euclid(7i32, 4i32) == 1i32)
    assert(i32.rem_euclid(7i32, 4i32) == 3i32)
    assert(i32.div_euclid(-7i32, 4i32) == -2i32)
    assert(i32.rem_euclid(-7i32, 4i32) == 1i32)
    assert(i32.div_euclid(7i32, -4i32) == -1i32)
    assert(i32.rem_euclid(7i32, -4i32) == 3i32)
    assert(i32.div_euclid(-7i32, -4i32) == 2i32)
    assert(i32.rem_euclid(-7i32, -4i32) == 1i32)
    assert(i64.rem_euclid(i64.MIN, -1i64) == 0i64)
    assert(i128.div_euclid(-7i128, 4i128) == -2i128)
    assert(i128.rem_euclid(-7i128, 4i128) == 1i128)
    assert(i128.rem_euclid(i128.MIN, -1i128) == 0i128)
    let neg_big: i128 = -100000000000000000000i128
    assert(neg_big < i128.from(i64.MIN))
    assert(u128.div_ceil(11u128, 5u128) == 3u128)

    // Narrow integer (u8/i8/u16/i16) div_ceil / div_euclid / rem_euclid / checked_* boundaries
    assert(u8.div_ceil(255u8, 2u8) == 128u8)
    assert(u8.div_euclid(255u8, 10u8) == 25u8)
    assert(u8.rem_euclid(255u8, 10u8) == 5u8)
    assert(i8.div_ceil(7i8, 3i8) == 3i8)
    assert(i8.div_ceil(-7i8, 3i8) == -2i8)
    assert(i8.div_euclid(-7i8, 4i8) == -2i8)
    assert(i8.rem_euclid(-7i8, 4i8) == 1i8)
    assert(i8.rem_euclid(i8.MIN, -1i8) == 0i8)
    match i8.checked_div(i8.MIN, -1i8) {
        .Some(_) => assert(false),
        .None => {}
    }
    match i8.checked_mul(16i8, 8i8) {
        .Some(_) => assert(false),
        .None => {}
    }
    assert(u16.div_ceil(65535u16, 2u16) == 32768u16)
    assert(i16.div_ceil(-32767i16, 2i16) == -16383i16)
    assert(i16.div_euclid(-7i16, -4i16) == 2i16)
    assert(i16.rem_euclid(-7i16, -4i16) == 1i16)
    assert(i16.rem_euclid(i16.MIN, -1i16) == 0i16)
    match i16.checked_sub(i16.MIN, 1i16) {
        .Some(_) => assert(false),
        .None => {}
    }
    match u16.checked_mul(256u16, 256u16) {
        .Some(_) => assert(false),
        .None => {}
    }

    // mul_wide
    assert(u8.mul_wide(255u8, 255u8) == 65025u16)
    assert(u16.mul_wide(65535u16, 65535u16) == 4294836225u32)
    assert(u32.mul_wide(u32.MAX, u32.MAX) == 18446744065119617025u64)
    assert(i32.mul_wide(i32.MIN, i32.MIN) == 4611686018427387904i64)
    assert(i32.mul_wide(i32.MIN, 2i32) == -4294967296i64)
    let w_u128 = u64.mul_wide(u64.MAX, u64.MAX)
    assert(u64.trunc(w_u128) == 1u64)
    assert(u64.trunc(w_u128 >> 64u128) == (u64.MAX - 1u64))
    let w_i128 = i64.mul_wide(i64.MIN, -2i64)
    assert(w_i128 == (1i128 << 64i128))
}

fn check_float_ops() {
    // to_bits / from_bits
    assert(f32.to_bits(1.0f32) == 0x3F80_0000u32)
    assert(f32.from_bits(0x3F80_0000u32) == 1.0f32)
    assert(f64.to_bits(-2.0) == 0xC000_0000_0000_0000u64)
    assert(f64.from_bits(0xC000_0000_0000_0000u64) == -2.0)

    // classify
    assert(f32.is_finite(1.5f32) and (!f32.is_nan(1.5f32)) and (!f32.is_infinite(1.5f32)))
    assert(f32.is_infinite(f32.INFINITY) and f32.is_infinite(f32.NEG_INFINITY) and (!f32.is_finite(f32.INFINITY)))
    assert(f32.is_nan(f32.NAN) and (!f32.is_infinite(f32.NAN)) and (!f32.is_finite(f32.NAN)))
    assert(f64.is_finite(-0.0) and (!f64.is_nan(-0.0)) and (!f64.is_infinite(-0.0)))
    assert(f64.is_infinite(f64.INFINITY) and f64.is_infinite(f64.NEG_INFINITY))
    assert(f64.is_nan(f64.NAN) and (!f64.is_finite(f64.NAN)))

    // floor / ceil / round / trunc (f32 and f64)
    assert(f32.floor(2.9f32) == 2.0f32)
    assert(f32.floor(-2.1f32) == -3.0f32)
    assert(f32.ceil(2.1f32) == 3.0f32)
    assert(f32.ceil(-2.9f32) == -2.0f32)
    assert(f32.trunc(2.9f32) == 2.0f32)
    assert(f32.trunc(-2.9f32) == -2.0f32)
    assert(f32.round(2.5f32) == 3.0f32)
    assert(f32.round(-2.5f32) == -3.0f32)
    assert(f32.round(2.4f32) == 2.0f32)
    assert(f32.round(-2.4f32) == -2.0f32)
    assert(f32.round(f32.from_bits(0x3EFF_FFFFu32)) == 0.0f32)

    assert(f64.floor(2.9) == 2.0)
    assert(f64.floor(-2.1) == -3.0)
    assert(f64.ceil(2.1) == 3.0)
    assert(f64.ceil(-2.9) == -2.0)
    assert(f64.trunc(2.9) == 2.0)
    assert(f64.trunc(-2.9) == -2.0)
    assert(f64.round(2.5) == 3.0)
    assert(f64.round(-2.5) == -3.0)
    assert(f64.round(2.4) == 2.0)
    assert(f64.round(-2.4) == -2.0)
    assert(f64.round(f64.from_bits(0x3FDF_FFFF_FFFF_FFFFu64)) == 0.0)
    assert(f64.is_nan(f64.floor(f64.NAN)))
    assert(f64.is_infinite(f64.ceil(f64.INFINITY)))
    // Preserve cross-type narrowing f32.trunc(f64)
    assert(f32.trunc(1.5) == 1.5f32)

    // -0.0 sign bit preservation, subnormals, and large values (>= 2^23 / >= 2^52)
    let neg_zero_f32 = f32.from_bits(0x8000_0000u32)
    assert(f32.to_bits(f32.floor(neg_zero_f32)) == 0x8000_0000u32)
    assert(f32.to_bits(f32.ceil(neg_zero_f32)) == 0x8000_0000u32)
    assert(f32.to_bits(f32.round(neg_zero_f32)) == 0x8000_0000u32)
    assert(f32.to_bits(f32.trunc(neg_zero_f32)) == 0x8000_0000u32)
    assert(f32.to_bits(f32.ceil(-0.5f32)) == 0x8000_0000u32)
    assert(f32.to_bits(f32.trunc(-0.5f32)) == 0x8000_0000u32)
    assert(f32.to_bits(f32.round(-0.4f32)) == 0x8000_0000u32)
    let pos_sub_f32 = f32.from_bits(1u32)
    let neg_sub_f32 = f32.from_bits(0x8000_0001u32)
    assert(f32.floor(pos_sub_f32) == 0.0f32)
    assert(f32.ceil(pos_sub_f32) == 1.0f32)
    assert(f32.round(pos_sub_f32) == 0.0f32)
    assert(f32.trunc(pos_sub_f32) == 0.0f32)
    assert(f32.floor(neg_sub_f32) == -1.0f32)
    assert(f32.to_bits(f32.ceil(neg_sub_f32)) == 0x8000_0000u32)
    assert(f32.to_bits(f32.round(neg_sub_f32)) == 0x8000_0000u32)
    assert(f32.to_bits(f32.trunc(neg_sub_f32)) == 0x8000_0000u32)
    let big_f32 = 16777216.0f32
    assert(f32.floor(big_f32) == big_f32)
    assert(f32.ceil(big_f32) == big_f32)
    assert(f32.round(big_f32) == big_f32)
    assert(f32.trunc(-big_f32) == -big_f32)

    let neg_zero_f64 = f64.from_bits(0x8000_0000_0000_0000u64)
    assert(f64.to_bits(f64.floor(neg_zero_f64)) == 0x8000_0000_0000_0000u64)
    assert(f64.to_bits(f64.ceil(neg_zero_f64)) == 0x8000_0000_0000_0000u64)
    assert(f64.to_bits(f64.round(neg_zero_f64)) == 0x8000_0000_0000_0000u64)
    assert(f64.to_bits(f64.trunc(neg_zero_f64)) == 0x8000_0000_0000_0000u64)
    assert(f64.to_bits(f64.ceil(-0.5)) == 0x8000_0000_0000_0000u64)
    assert(f64.to_bits(f64.trunc(-0.5)) == 0x8000_0000_0000_0000u64)
    assert(f64.to_bits(f64.round(-0.4)) == 0x8000_0000_0000_0000u64)
    let pos_sub_f64 = f64.from_bits(1u64)
    let neg_sub_f64 = f64.from_bits(0x8000_0000_0000_0001u64)
    assert(f64.floor(pos_sub_f64) == 0.0)
    assert(f64.ceil(pos_sub_f64) == 1.0)
    assert(f64.round(pos_sub_f64) == 0.0)
    assert(f64.trunc(pos_sub_f64) == 0.0)
    assert(f64.floor(neg_sub_f64) == -1.0)
    assert(f64.to_bits(f64.ceil(neg_sub_f64)) == 0x8000_0000_0000_0000u64)
    assert(f64.to_bits(f64.round(neg_sub_f64)) == 0x8000_0000_0000_0000u64)
    assert(f64.to_bits(f64.trunc(neg_sub_f64)) == 0x8000_0000_0000_0000u64)
    let big_f64 = 9007199254740992.0
    assert(f64.floor(big_f64) == big_f64)
    assert(f64.ceil(big_f64) == big_f64)
    assert(f64.round(big_f64) == big_f64)
    assert(f64.trunc(-big_f64) == -big_f64)
}

fn main() -> i32 {
    check_bit_ops()
    check_checked_div_mul_wide()
    check_float_ops()
    io.println("numeric-builtins-ok")
    0
}
)stria";

constexpr std::string_view kContainersAndAffineProgram = R"stria(
module main

import std/core as core
import std/mem as mem

fn check_slice_ops() {
    var arr: [i32; 6] = [10, 20, 30, 40, 50, 60]
    let v = Slice.as_view(arr)
    assert(!Slice.is_empty(v))
    assert(Slice.is_empty(Slice.sub(v, 2usize, 2usize)))
    match Slice.first(v) {
        .Some(x) => assert(x == 10),
        .None => assert(false)
    }
    match Slice.last(v) {
        .Some(x) => assert(x == 60),
        .None => assert(false)
    }
    match Slice.get(v, 3usize) {
        .Some(x) => assert(x == 40),
        .None => assert(false)
    }
    match Slice.get(v, 6usize) {
        .Some(_) => assert(false),
        .None => {}
    }
    match Slice.first(Slice.sub(v, 0usize, 0usize)) {
        .Some(_) => assert(false),
        .None => {}
    }

    let (left, right) = Slice.split_at(v, 2usize)
    assert((Slice.len(left) == 2usize) and (left[0usize] == 10) and (left[1usize] == 20))
    assert((Slice.len(right) == 4usize) and (right[0usize] == 30) and (right[3usize] == 60))

    let (s_l, s_r) = Slice.split_at("abcdef", 3usize)
    assert((s_l == "abc") and (s_r == "def"))

    var mv = Slice.as_mut(inout arr)
    let (ml, mr) = Slice.split_at_mut(inout mv, 3usize)
    ml[0usize] = 11
    mr[2usize] = 66
    core.swap(inout ml[0usize], inout mr[0usize])
    assert((arr[0usize] == 40) and (arr[3usize] == 11) and (arr[5usize] == 66))

    // Overlapping copy_within forward (src < dst)
    var buf: [i32; 6] = [1, 2, 3, 4, 5, 6]
    var mbuf = Slice.as_mut(inout buf)
    Slice.copy_within(inout mbuf, 0usize, 4usize, 2usize)
    assert((buf[0usize] == 1) and (buf[1usize] == 2) and (buf[2usize] == 1) and (buf[3usize] == 2) and (buf[4usize] == 3) and (buf[5usize] == 4))

    // Overlapping copy_within backward (src > dst)
    var buf2: [i32; 6] = [1, 2, 3, 4, 5, 6]
    var mbuf2 = Slice.as_mut(inout buf2)
    Slice.copy_within(inout mbuf2, 2usize, 6usize, 0usize)
    assert((buf2[0usize] == 3) and (buf2[1usize] == 4) and (buf2[2usize] == 5) and (buf2[3usize] == 6) and (buf2[4usize] == 5) and (buf2[5usize] == 6))
}

fn check_vec_plain_and_affine() needs Alloc {
    // Plain Vec
    var vi = Vec.[i32].with_capacity(16usize)
    assert(Vec.capacity(vi) >= 16usize)
    match Vec.first(vi) {
        .Some(_) => assert(false),
        .None => {}
    }
    Vec.push(inout vi, 10)
    Vec.push(inout vi, 30)
    Vec.insert(inout vi, 1usize, 20)
    Vec.insert(inout vi, 0usize, 5)
    Vec.insert(inout vi, 4usize, 40)
    assert(Vec.len(vi) == 5usize)
    match Vec.first(vi) {
        .Some(x) => assert(x == 5),
        .None => assert(false)
    }
    match Vec.last(vi) {
        .Some(x) => assert(x == 40),
        .None => assert(false)
    }
    match Vec.get(vi, 2usize) {
        .Some(x) => assert(x == 20),
        .None => assert(false)
    }
    match Vec.get(vi, 9usize) {
        .Some(_) => assert(false),
        .None => {}
    }
    assert(Vec.remove(inout vi, 1usize) == 10)
    assert(Vec.swap_remove(inout vi, 0usize) == 5)
    // Remaining: [40, 20, 30]
    assert((Vec.len(vi) == 3usize) and (vi[0usize] == 40) and (vi[1usize] == 20) and (vi[2usize] == 30))
    Vec.retain(inout vi, |in x| x >= 25)
    assert((Vec.len(vi) == 2usize) and (vi[0usize] == 40) and (vi[1usize] == 30))
    Vec.truncate(inout vi, 1usize)
    assert((Vec.len(vi) == 1usize) and (vi[0usize] == 40))
    Vec.shrink_to_fit(inout vi)
    assert(Vec.capacity(vi) == 1usize)
    Vec.truncate(inout vi, 0usize)
    Vec.shrink_to_fit(inout vi)
    assert(Vec.capacity(vi) == 0usize)

    // Affine Vec[String]: insert, remove, swap_remove, truncate, retain, shrink_to_fit
    var vs = Vec.[String].with_capacity(8usize)
    Vec.push(inout vs, String.from_str("b-long-string-alloc"))
    Vec.push(inout vs, String.from_str("d-long-string-alloc"))
    Vec.insert(inout vs, 0usize, String.from_str("a-long-string-alloc"))
    Vec.insert(inout vs, 2usize, String.from_str("c-long-string-alloc"))
    Vec.insert(inout vs, 4usize, String.from_str("e-long-string-alloc"))
    assert(Vec.len(vs) == 5usize)
    let rem_c = Vec.remove(inout vs, 2usize)
    assert(String.as_str(rem_c) == "c-long-string-alloc")
    let sw_a = Vec.swap_remove(inout vs, 0usize)
    assert(String.as_str(sw_a) == "a-long-string-alloc")
    // Now: ["e-long-string-alloc", "b-long-string-alloc", "d-long-string-alloc"]
    assert(String.as_str(vs[0usize]) == "e-long-string-alloc")
    Vec.retain(inout vs, |in s| String.as_bytes(s)[0usize] != 'b')
    assert((Vec.len(vs) == 2usize) and (String.as_str(vs[0usize]) == "e-long-string-alloc") and (String.as_str(vs[1usize]) == "d-long-string-alloc"))
    Vec.truncate(inout vs, 1usize)
    assert((Vec.len(vs) == 1usize) and (String.as_str(vs[0usize]) == "e-long-string-alloc"))
    Vec.shrink_to_fit(inout vs)
    assert(Vec.capacity(vs) == 1usize)
}

fn check_string_and_temp_str() needs Alloc {
    var s = String.new()
    String.reserve(inout s, 32usize)
    assert(String.capacity(s) >= 32usize)
    String.push_char(inout s, 0x41u32)
    String.push_char(inout s, 0xE9u32)
    String.push_char(inout s, 0x20ACu32)
    String.push_char(inout s, 0x1F600u32)
    // 1 + 2 + 3 + 4 = 10 bytes
    assert(String.len(s) == 10usize)
    match String.pop(inout s) {
        .Some(cp) => assert(cp == 0x1F600u32),
        .None => assert(false)
    }
    assert(String.len(s) == 6usize)
    String.truncate(inout s, 3usize)
    assert(String.len(s) == 3usize)
    match String.pop(inout s) {
        .Some(cp) => assert(cp == 0xE9u32),
        .None => assert(false)
    }
    match String.pop(inout s) {
        .Some(cp) => assert(cp == 0x41u32),
        .None => assert(false)
    }
    match String.pop(inout s) {
        .Some(_) => assert(false),
        .None => {}
    }
    String.push_str(inout s, "hello")
    String.shrink_to_fit(inout s)
    assert(String.capacity(s) == 5usize)

    // into_bytes -> from_utf8 round-trip
    let bytes = String.into_bytes(move s)
    assert((Vec.len(bytes) == 5usize) and (bytes[0usize] == 'h') and (bytes[4usize] == 'o'))
    match String.from_utf8(move bytes) {
        .Some(s2) => assert(String.as_str(s2) == "hello"),
        .None => assert(false)
    }

    // Invalid UTF-8 sequences must return None and free bytes with zero leak
    var bad1 = Vec.[u8].new()
    Vec.push(inout bad1, 0xFFu8)
    Vec.push(inout bad1, 0xFEu8)
    match String.from_utf8(move bad1) {
        .Some(_) => assert(false),
        .None => {}
    }
    var bad2 = Vec.[u8].new()
    Vec.push(inout bad2, 0xEDu8)
    Vec.push(inout bad2, 0xA0u8)
    Vec.push(inout bad2, 0x80u8)
    match String.from_utf8(move bad2) {
        .Some(_) => assert(false),
        .None => {}
    }

    // TempStr parity
    var arena = BumpArena.new(4096usize)
    with Scratch = inout arena {
        var ts = TempStr.new()
        assert(TempStr.is_empty(ts))
        TempStr.push_char(inout ts, 0x41u32)
        TempStr.push_char(inout ts, 0x20ACu32)
        assert((!TempStr.is_empty(ts)) and (TempStr.capacity(ts) >= 4usize))
        let tb = TempStr.as_bytes(ts)
        assert((Slice.len(tb) == 4usize) and (tb[0usize] == 0x41u8))
        TempStr.truncate(inout ts, 1usize)
        assert(TempStr.as_str(ts) == "A")
        match TempStr.pop(inout ts) {
            .Some(cp) => assert(cp == 0x41u32),
            .None => assert(false)
        }
        assert(TempStr.is_empty(ts))
        TempStr.push_str(inout ts, "xyz")
        TempStr.clear(inout ts)
        assert(TempStr.is_empty(ts))
    }
}

fn check_option_and_core_affine() needs Alloc {
    var opt: Option[String] = Option.[String].Some(String.from_str("alpha"))
    let prev = Option.replace(inout opt, String.from_str("beta"))
    let prev_s = core.unwrap(move prev)
    assert(String.as_str(prev_s) == "alpha")
    let taken = Option.take(inout opt)
    let taken_s = core.unwrap(move taken)
    assert(String.as_str(taken_s) == "beta")
    let taken_none = Option.take(inout opt)
    match taken_none {
        .Some(_) => assert(false),
        .None => {}
    }
    match opt {
        .Some(_) => assert(false),
        .None => {}
    }

    var a = String.from_str("left-val")
    var b = String.from_str("right-val")
    core.swap(inout a, inout b)
    assert((String.as_str(a) == "right-val") and (String.as_str(b) == "left-val"))
    let old_a = core.replace(inout a, String.from_str("fresh"))
    assert((String.as_str(old_a) == "right-val") and (String.as_str(a) == "fresh"))
    let tk_a = core.take(inout a)
    assert((String.as_str(tk_a) == "fresh") and String.is_empty(a))
}

fn check_try_push_oom_affine() needs Alloc {
    // First alloc succeeds for the owned String. Second alloc fails inside Vec.try_push.
    // On OOM, try_push returns false and drops the live heap-allocated String with zero leak.
    var s = String.from_str("heap-owned-dropped-on-oom")
    var v = Vec.[String].new()
    let ok = Vec.try_push(inout v, move s)
    assert(!ok)
    assert(Vec.is_empty(v))
}

fn main() -> i32 needs Alloc {
    check_slice_ops()

    var ta = mem.TestingAllocator.with_capacity(65536usize, 512usize)
    with Alloc = ta {
        check_vec_plain_and_affine()
        check_string_and_temp_str()
        check_option_and_core_affine()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)

    // OOM fallible try_push leak check under deterministic TestingAllocator failure injection
    var tight = mem.TestingAllocator.with_capacity(4096usize, 64usize)
    mem.TestingAllocator.fail_after(inout tight, 1usize)
    with Alloc = tight {
        check_try_push_oom_affine()
    }
    let st2 = mem.TestingAllocator.stats(in tight)
    assert((st2.alloc_count == 1usize) and (st2.free_count == 1usize))
    assert((st2.live_allocs == 0usize) and (st2.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in tight) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in tight) == 0usize)

    io.println("containers-affine-ok")
    0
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
    const NegCase cases[] = {
        {"no_unchecked_string_push_byte", "E_SEMA_UNKNOWN_METHOD", "",
         "module main\nfn main() needs Alloc {\n    var s = String.new()\n    String.push_byte(inout s, 0xFFu8)\n}\n"},
        {"no_vec_first_affine", "E_SEMA_NOT_PLAIN", "",
         "module main\nfn main() needs Alloc {\n    var v = Vec.[String].new()\n    let _ = Vec.first(v)\n}\n"},
        {"no_slice_first_affine", "E_SEMA_NOT_PLAIN", "",
         "module main\nfn f(s: view [String]) {\n    let _ = Slice.first(s)\n}\nfn main() {}\n"},
        {"no_int_infinity", "E_SEMA_NO_FIELD", "", "module main\nfn main() {\n    let _ = u32.INFINITY\n}\n"},
        {"no_signed_next_pow2", "E_SEMA_UNKNOWN_METHOD", "",
         "module main\nfn main() {\n    let _ = i32.next_power_of_two(4i32)\n}\n"},
        {"no_u128_mul_wide", "E_SEMA_UNKNOWN_METHOD", "",
         "module main\nfn main() {\n    let _ = u128.mul_wide(1u128, 2u128)\n}\n"},
        {"no_f64_try_from", "E_SEMA_UNKNOWN_METHOD", "", "module main\nfn main() {\n    let _ = f64.try_from(42)\n}\n"},
        {"mem_swap_same_local", "E_SEMA_ALIAS_CONFLICT", "",
         "module main\nfn main() {\n    var x: i32 = 1\n    mem_swap(inout x, inout x)\n}\n"},
        {"mem_swap_slice_alias", "E_SEMA_ALIAS_CONFLICT", "",
         "module main\nfn main() {\n    var arr: [i32; 4] = [1, 2, 3, 4]\n    var s = Slice.as_mut(inout arr)\n    "
         "mem_swap(inout s[0usize], inout arr[0usize])\n}\n"},
        {"nested_split_at_mut_parent_inval", "E_SEMA_ALIAS_CONFLICT", "",
         "module main\nfn main() {\n    var arr: [i32; 4] = [1, 2, 3, 4]\n    let (a0, b) = Slice.split_at_mut(inout "
         "arr, 2usize)\n    var a = a0\n    let (a1, a2) = Slice.split_at_mut(inout a, 1usize)\n    a1[0usize] = 1\n   "
         " "
         "a[0usize] = 2\n    let _ = (a2[0usize], b[0usize])\n}\n"},
        {"escape_temp_str_as_bytes", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nfn main() needs Alloc {\n    var arena = BumpArena.new(4096usize)\n    let empty: [u8; 1] = "
         "[0u8]\n    var out: view [u8] = Slice.as_view(empty)\n    with Scratch = inout arena {\n        var ts = "
         "TempStr.from_str(\"hi\")\n        out = TempStr.as_bytes(ts)\n    }\n    let _ = out\n}\n"},
        {"escape_option_take", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nfn main() needs Alloc {\n    var arena = BumpArena.new(4096usize)\n    var out: Option[Str] = "
         "Option.[Str].None\n    with Scratch = inout arena {\n        var ts = TempStr.from_str(\"hi\")\n        var "
         "inner: Option[Str] = Option.[Str].Some(TempStr.as_str(ts))\n        out = Option.take(inout inner)\n    }\n  "
         "  let _ = out\n}\n"},
        {"escape_core_replace", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nimport std/core as core\nfn main() needs Alloc {\n    var arena = BumpArena.new(4096usize)\n    "
         "var out: Str = \"init\"\n    with Scratch = inout arena {\n        var ts = TempStr.from_str(\"hi\")\n       "
         " let _ = core.replace(inout out, TempStr.as_str(ts))\n    }\n    let _ = out\n}\n"},
        {"escape_core_swap", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nimport std/core as core\nfn main() needs Alloc {\n    var arena = BumpArena.new(4096usize)\n    "
         "var out: Str = \"init\"\n    with Scratch = inout arena {\n        var ts = TempStr.from_str(\"hi\")\n       "
         " var s: Str = TempStr.as_str(ts)\n        core.swap(inout out, inout s)\n    }\n    let _ = out\n}\n"},
        {"escape_core_swap_mut_slice", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nimport std/core as core\nfn main() {\n    var outer_arr: [i32; 2] = [1, 2]\n    var outer_ms = "
         "Slice.as_mut(inout outer_arr)\n    {\n        var inner_arr: [i32; 2] = [3, 4]\n        var inner_ms = "
         "Slice.as_mut(inout inner_arr)\n        core.swap(inout outer_ms, inout inner_ms)\n    }\n    let _ = "
         "outer_ms[0usize]\n}\n"},
        {"escape_generic_swap_mut_slice", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nfn swap_any[T: Any](inout a: T, inout b: T) {\n    mem_swap(inout a, inout b)\n}\nfn main() {\n "
         "   var outer_arr: [i32; 2] = [1, 2]\n    var outer_ms = Slice.as_mut(inout outer_arr)\n    {\n        var "
         "inner_arr: [i32; 2] = [3, 4]\n        var inner_ms = Slice.as_mut(inout inner_arr)\n        swap_any(inout "
         "outer_ms, inout inner_ms)\n    }\n    let _ = outer_ms[0usize]\n}\n"},
        {"escape_closure_inout_mut_slice", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nfn main() {\n    var outer_arr: [i32; 2] = [1, 2]\n    var outer_ms = Slice.as_mut(inout "
         "outer_arr)\n    let f = |inout a: view mut [i32], b: view mut [i32]| {\n        a = b\n    }\n    {\n       "
         " var inner_arr: [i32; 2] = [3, 4]\n        var inner_ms = Slice.as_mut(inout inner_arr)\n        f(inout "
         "outer_ms, inner_ms)\n    }\n    let _ = outer_ms[0usize]\n}\n"},
        {"escape_concrete_smuggle_mut_slice", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nfn smuggle(inout a: view mut [i32], b: view mut [i32]) {\n    a = b\n}\nfn main() {}\n"},
        {"escape_concrete_swap_mut_slice", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nimport std/core as core\nfn swap_mut(inout a: view mut [i32], inout b: view mut [i32]) {\n    "
         "core.swap(inout a, inout b)\n}\nfn main() {}\n"},
        {"escape_concrete_lambda_smuggle_mut_slice", "E_SEMA_VIEW_ESCAPE", "",
         "module main\nimport std/core as core\nfn smuggle_lambda(inout a: view mut [i32], inout b: view mut [i32]) "
         "{\n    var f = || {\n        core.swap(inout a, inout b)\n    }\n    f()\n}\nfn main() {}\n"},
        {"no_vec_retain_fallible", "E_SEMA_TYPE_MISMATCH", "",
         "module main\nfn bad_pred(in x: i32) -> bool fails i32 { x > 0 }\nfn main() needs Alloc {\n    var v = "
         "Vec.[i32].new()\n    Vec.retain(inout v, bad_pred)\n}\n"},
        {"no_vec_retain_fn_once", "E_SEMA_TYPE_MISMATCH", "",
         "module main\nfn bad_once(inout v: Vec[i32], move p: par fn once(in i32) -> bool) {\n    Vec.retain(inout v, "
         "move p)\n}\nfn main() {}\n"},
        {"no_vec_retain_own_fn", "E_SEMA_TYPE_MISMATCH", "E_SEMA_UNSUPPORTED",
         "module main\nfn bad_own(inout v: Vec[i32], p: own fn(in i32) -> bool) {\n    Vec.retain(inout v, p)\n}\nfn "
         "main() {}\n"},
        {"no_vec_retain_cap_pred", "E_SEMA_TYPE_MISMATCH", "",
         "module main\nfn main() needs Alloc {\n    var v = Vec.[i32].new()\n    Vec.retain(inout v, |in x| -> bool "
         "needs Alloc {\n        let _ = String.new()\n        x > 0\n    })\n}\n"},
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
    std::string_view expected;
};

const ProgCase kParityPrograms[] = {
    {"consts_tryfrom", kNumericConstsAndTryFromProgram, "consts-tryfrom-ok\n"},
    {"numeric_builtins", kBitCheckedDivMulWideFloatProgram, "numeric-builtins-ok\n"},
    {"containers_affine", kContainersAndAffineProgram, "containers-affine-ok\n"},
};

TEST(BuiltinsNumericParityTest, BootstrapCompilerParity)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_builtins_boot");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const auto& pc : kParityPrograms) {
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
        compileAndRunStrictC11(cPath, guard.path(), pc.expected, std::string("boot_") + pc.name);
    }

    runNegativeSuite(STRIA_BOOTSTRAP_BIN_PATH, guard.path() / "neg_boot");
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

TEST(BuiltinsNumericParityTest, SelfHostC11Parity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto bins = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(bins.has_value()) << bins.error();

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_builtins_selfhost_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const auto& pc : kParityPrograms) {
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
        compileAndRunStrictC11(cPath, guard.path(), pc.expected, std::string("selfhost_") + pc.name);
    }

    runNegativeSuite(bins->native.string(), guard.path() / "neg_selfhost");
}

TEST(BuiltinsNumericParityTest, SelfHostNativeBackendParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto bins = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(bins.has_value()) << bins.error();

    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_builtins_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const auto& pc : kParityPrograms) {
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
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, pc.expected);
    }
}

#endif // (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

} // namespace BuiltinsNumericParityDetail
