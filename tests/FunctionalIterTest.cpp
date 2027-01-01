// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace FunctionalIterDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

bool hasJsonDiagCode(std::string_view json, std::string_view code)
{
    const std::string needle = "\"code\":\"" + std::string(code) + "\"";
    return json.find(needle) != std::string_view::npos;
}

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

constexpr std::string_view kPipeProgram = R"stria(
module main

enum PipeErr {
    ZeroDiv,
}

@flat
struct Scale {
    factor: i32,
}

impl Scale {
    pub fn apply(v: i32, factor: i32) -> i32 {
        v * factor
    }
}

fn add(a: i32, b: i32) -> i32 {
    a + b
}

fn sub(a: i32, b: i32) -> i32 {
    a - b
}

fn double_val(x: i32) -> i32 {
    x * 2
}

fn id[T](x: T) -> T {
    x
}

fn checked_div(a: i32, b: i32) -> i32 fails PipeErr {
    if b == 0 {
        fail PipeErr.ZeroDiv
    }
    a / b
}

fn run_fallible_pipe(x: i32, d: i32) -> i32 fails PipeErr {
    x
        |> add(6)
        |> checked_div(d)?
        |> add(1)
}

fn main() {
    // Bare ident, multi-arg first-slot, generic apply, type-qualified method, and lambda targets.
    let v1 = 5
        |> double_val
        |> add(3)
        |> id.[i32]
        |> Scale.apply(2)
        |> (|n| n + 4)
    assert(v1 == 30)

    // Single placeholder in first or later slot.
    let v2 = 10 |> sub(_, 3)
    let v3 = 3 |> sub(10, _)
    assert(v2 == 7)
    assert(v3 == 7)

    // Piped fallible call with trailing ?.
    let ok_val = run_fallible_pipe(18, 4) catch |_| {
        assert(false)
        -1
    }
    assert(ok_val == 7)

    let err_hit = run_fallible_pipe(18, 0) catch |e| {
        match e {
            .ZeroDiv => 99,
        }
    }
    assert(err_hit == 99)

    // Parenthesized function identifier and conditional callee act as bare callees.
    let p_fn0 = 5 |> (double_val)
    assert(p_fn0 == 10)
    let p_fn1 = 5 |> (if true { |x: i32| x * 2 } else { |x: i32| x + 1 })
    assert(p_fn1 == 10)

    // Immediately-invoked mutating and fallible lambdas inside pipes.
    var acc = 10
    let mut_res = 5 |> (|n| {
        acc = acc + n
        acc
    })
    assert((mut_res == 15) and (acc == 15))

    let fall_ok = (5 |> (|n| -> i32 fails PipeErr {
        if n < 0 {
            fail PipeErr.ZeroDiv
        }
        n * 3
    })) catch |_| {
        assert(false)
        -1
    }
    assert(fall_ok == 15)

    let fall_err = (-2 |> (|n| -> i32 fails PipeErr {
        if n < 0 {
            fail PipeErr.ZeroDiv
        }
        n * 3
    })) catch |e| {
        match e {
            .ZeroDiv => 77,
        }
    }
    assert(fall_err == 77)

    io.println("pipe-ok")
}
)stria";

constexpr std::string_view kPatternsProgram = R"stria(
module main

@flat
struct Point {
    x: i32,
    y: i32,
}

enum Node {
    Empty,
    Leaf(i32),
    Pair((i32, i32), Point),
    OptWrap(Option[i32]),
}

enum Tag {
    A(i32),
    B(i32),
    C,
}

struct Bag {
    tag: i32,
    items: Vec[i32],
}

enum OwnedErr {
    Msg(String),
}

enum AltOwnedErr {
    Note(String),
}

enum GuardErr {
    Stop,
}

fn maybe_fail_guard(flag: bool) -> bool fails GuardErr {
    if flag {
        fail GuardErr.Stop
    }
    false
}

fn guard_early_exit_owned(flag: bool) -> i32 needs Alloc fails GuardErr {
    let owned = (String.from_str("hello"), 7)
    match move owned {
        (s, n) if maybe_fail_guard(flag)? => i32.trunc(String.len(s)) + n,
        (s, n) => i32.trunc(String.len(s)) + n,
    }
}

fn make_owned_err(fail_now: bool) -> i32 needs Alloc fails OwnedErr {
    if fail_now {
        fail OwnedErr.Msg(String.from_str("drop-me"))
    }
    1
}

fn make_owned_err_union(which: i32) -> i32 needs Alloc fails OwnedErr | AltOwnedErr {
    if which == 1 {
        fail OwnedErr.Msg(String.from_str("drop-eu-1"))
    }
    if which == 2 {
        fail AltOwnedErr.Note(String.from_str("drop-eu-2"))
    }
    3
}

fn match_str_with_many_regs(opt: Option[Str], a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> i64 {
    let base = match opt {
        .Some("alpha") => 10i64,
        .Some("beta") => 20i64,
        .Some(_) => 30i64,
        .None => 40i64,
    }
    base + a + b + c + d + e + f
}

fn classify_nested(opt: Option[Option[i32]]) -> i32 {
    match opt {
        .Some(.Some(v)) if v > 10 => v * 2,
        .Some(.Some(v)) => v,
        .Some(.None) => -1,
        .None => -2,
    }
}

fn eval_node(n: Node) -> i32 {
    match n {
        .Empty => 0,
        .Leaf(1 | 2 | 3) => 100,
        .Leaf(v) if v < 0 => -v,
        .Leaf(v) => v,
        .Pair((a, b), Point { x, y: py }) if (a + b) == x => py,
        .Pair((a, _), Point { x, .. }) => a + x,
        .OptWrap(.Some(v)) => v + 5,
        .OptWrap(.None) => 5,
    }
}

fn eval_or_binding(t: Tag) -> i32 {
    match t {
        Tag.A(v) | Tag.B(v) if v > 50 => v + 1,
        Tag.A(v) | Tag.B(v) => v,
        Tag.C => 0,
    }
}

fn main() needs Alloc {
    // Struct destructuring in let (full and with ..).
    let pt = Point.{ x: 11, y: 22 }
    let Point { x, y: py } = pt
    assert((x == 11) and (py == 22))
    let Point { y, .. } = pt
    assert(y == 22)

    assert(classify_nested(Option.[Option[i32]].Some(Option.[i32].Some(20))) == 40)
    assert(classify_nested(Option.[Option[i32]].Some(Option.[i32].Some(7))) == 7)
    assert(classify_nested(Option.[Option[i32]].Some(Option.[i32].None)) == -1)
    assert(classify_nested(Option.[Option[i32]].None) == -2)

    assert(eval_node(Node.Empty) == 0)
    assert(eval_node(Node.Leaf(2)) == 100)
    assert(eval_node(Node.Leaf(-9)) == 9)
    assert(eval_node(Node.Leaf(42)) == 42)
    assert(eval_node(Node.Pair((3, 4), Point.{ x: 7, y: 88 })) == 88)
    assert(eval_node(Node.Pair((3, 4), Point.{ x: 10, y: 88 })) == 13)
    assert(eval_node(Node.OptWrap(Option.[i32].Some(6))) == 11)
    assert(eval_node(Node.OptWrap(Option.[i32].None)) == 5)

    assert(eval_or_binding(Tag.A(60)) == 61)
    assert(eval_or_binding(Tag.B(12)) == 12)
    assert(eval_or_binding(Tag.C) == 0)

    // Nested or-pattern inside Option.
    let nested_or: Option[Tag] = .Some(Tag.B(33))
    let r = match nested_or {
        .Some(Tag.A(v) | Tag.B(v)) => v,
        .Some(Tag.C) | .None => -1,
    }
    assert(r == 33)

    // Guarded affine struct match must not double-drop when first guard fails.
    var v = Vec.[i32].new()
    Vec.push(inout v, 10)
    Vec.push(inout v, 20)
    let bag = Bag.{ tag: 5, items: move v }
    let bag_res = match move bag {
        Bag { tag, items } if tag > 100 => i32.trunc(Vec.len(items)) + 999,
        Bag { tag, items } => tag + items[0usize] + items[1usize],
    }
    assert(bag_res == 35)

    // Product or-pattern with owned Strings drops only discarded subfields.
    let pair_a = (String.from_str("keep-a"), String.from_str("drop-a"), 1)
    let kept_a = match move pair_a {
        (s, _, 1) | (_, s, 2) => i32.trunc(String.len(s)),
        (_, _, _) => -1,
    }
    assert(kept_a == 6)

    let pair_b = (String.from_str("drop-b"), String.from_str("keep-bb"), 2)
    let kept_b = match move pair_b {
        (s, _, 1) | (_, s, 2) => i32.trunc(String.len(s)),
        (_, _, _) => -1,
    }
    assert(kept_b == 7)

    // Guard early exit via '?' drops the owned scrutinee cleanly.
    let g_err = guard_early_exit_owned(true) catch |e| {
        match e { .Stop => 55 }
    }
    assert(g_err == 55)
    let g_ok = guard_early_exit_owned(false) catch |_| {
        assert(false)
        -1
    }
    assert(g_ok == 12)

    // String pattern match preserves 6+ live scalar registers across rt.str_eq.
    assert(match_str_with_many_regs(Option.[Str].Some("beta"), 1i64, 2i64, 3i64, 4i64, 5i64, 6i64) == 41i64)
    assert(match_str_with_many_regs(Option.[Str].Some("other"), 1i64, 2i64, 3i64, 4i64, 5i64, 6i64) == 51i64)

    // Ignored owned error and error union in catch |_| drop cleanly, as does a [String; 2] array.
    let ig_err = make_owned_err(true) catch |_| 42
    assert(ig_err == 42)
    let ig_eu1 = make_owned_err_union(1) catch |_| 51
    let ig_eu2 = make_owned_err_union(2) catch |_| 52
    assert((ig_eu1 == 51) and (ig_eu2 == 52))
    let owned_arr: [String; 2] = [String.from_str("arr-a"), String.from_str("arr-bb")]
    assert((String.len(owned_arr[0usize]) == 5usize) and (String.len(owned_arr[1usize]) == 6usize))

    io.println("patterns-ok")
}
)stria";

constexpr std::string_view kTailCallProgram = R"stria(
module main

@tailcall
fn sum_down(n: i64, acc: i64) -> i64 {
    if n <= 0i64 {
        acc
    } else {
        sum_down(n - 1i64, acc + n)
    }
}

@tailcall
fn gcd(a: i64, b: i64) -> i64 {
    if b == 0i64 {
        a
    } else {
        gcd(b, a % b)
    }
}

@tailcall
fn fib_acc(n: i64, a: i64, b: i64) -> i64 {
    if n == 0i64 {
        a
    } else {
        fib_acc(n - 1i64, b, a + b)
    }
}

@flat
struct Big40 {
    a: i64,
    b: i64,
    c: i64,
    d: i64,
    e: i64,
}

@tailcall
fn many_params_and_agg(
    n: i64,
    a: i64,
    b: i64,
    c: i64,
    d: i64,
    e: i64,
    f: i64,
    g: i64,
    big: Big40,
) -> i64 {
    if n <= 0i64 {
        a + b + c + d + e + f + g + big.a + big.b + big.c + big.d + big.e
    } else {
        let next_big = Big40.{
            a: big.b,
            b: big.c,
            c: big.d,
            d: big.e,
            e: big.a + 1i64,
        }
        many_params_and_agg(n - 1i64, b, c, d, e, f, g, a + 1i64, next_big)
    }
}

@tailcall
fn count_in_string(n: i32, in s: String, acc: i64) -> i64 {
    if n <= 0 {
        acc
    } else {
        count_in_string(n - 1, in s, acc + i64.from(String.len(s)))
    }
}

@tailcall
fn consume_owned_in_string(n: i32, s: String, acc: i64) -> i64 needs Alloc {
    let cur = acc + i64.from(String.len(s))
    if n <= 0 {
        cur
    } else {
        consume_owned_in_string(n - 1, String.from_str("loop"), cur)
    }
}

@tailcall
fn count_with_defer_and_drop(n: i32, inout ticks: i32) -> i32 needs Alloc {
    var tmp = Vec.[i32].new()
    Vec.push(inout tmp, n)
    defer {
        ticks = ticks + 1
    }
    if n <= 0 {
        return ticks
    }
    count_with_defer_and_drop(n - 1, inout ticks)
}

fn main() needs Alloc {
    // 10_000_000 recursive steps prove O(1) stack depth.
    let big = sum_down(10_000_000i64, 0i64)
    assert(big == 50_000_005_000_000i64)

    // Parameter-swap aliasing tests.
    assert(gcd(1071i64, 462i64) == 21i64)
    assert(gcd(48i64, 18i64) == 6i64)
    assert(fib_acc(50i64, 0i64, 1i64) == 12_586_269_025i64)

    // Defer and affine local drop run before every tail jump and final return.
    var ticks: i32 = 0
    let before_final_defer = count_with_defer_and_drop(100, inout ticks)
    assert(before_final_defer == 100)
    assert(ticks == 101)

    // Tail call with 7 scalar params and a 40-byte aggregate param.
    let b0 = Big40.{ a: 1i64, b: 2i64, c: 3i64, d: 4i64, e: 5i64 }
    let mp = many_params_and_agg(10i64, 1i64, 2i64, 3i64, 4i64, 5i64, 6i64, 7i64, b0)
    assert(mp == 63i64)

    // Tail call re-borrowing an immutable in String parameter and consuming a by-value String parameter.
    let s = String.from_str("stria")
    let sl = count_in_string(20, in s, 0i64)
    assert(sl == 100i64)
    let owned_sl = consume_owned_in_string(5, String.from_str("init"), 0i64)
    assert(owned_sl == 24i64)

    io.println("tailcall-ok")
}
)stria";

constexpr std::string_view kEffectPolyAndIterProgram = R"stria(
module main

import std/iter as iter

enum CustomErr {
    BadItem(i32),
}

@flat
struct Runner {
    tag: i32,
}

impl Runner {
    pub fn run_twice[T: Plain](x: T, move f: fn mut(T) -> T needs .. fails ..) -> T needs .. fails .. {
        let mid = f(x)?
        f(mid)?
    }
}

fn apply_twice[T: Plain](x: T, move f: fn mut(T) -> T needs .. fails ..) -> T needs .. fails .. {
    let mid = f(x)?
    f(mid)?
}

// Pure function with NO Alloc and NO fails proves zero-alloc effect-poly combinators stay pure.
fn pure_pipeline(xs: view [i32]) -> i32 {
    let doubled_twice = 3 |> apply_twice(|v| v * 2)
    let total = xs |> iter.fold(0, |acc, x| acc + x)
    let s = xs |> iter.sum()
    let mn = xs |> iter.min_val() |> iter.opt_unwrap_or(0)
    let mx = xs |> iter.max_val() |> iter.opt_unwrap_or(0)
    let found = xs |> iter.find(|x| x > 3) |> iter.opt_unwrap_or(0)
    let pos = xs |> iter.position(|x| x > 3) |> iter.opt_unwrap_or(99usize)
    let has_even = xs |> iter.any(|x| (x % 2) == 0)
    let all_pos = xs |> iter.all(|x| x > 0)
    let cnt = xs |> iter.count(|x| x >= 3)
    assert(doubled_twice == 12)
    assert(total == s)
    assert((mn == 1) and (mx == 5))
    assert((found == 4) and (pos == 3usize))
    assert(has_even and all_pos and (cnt == 3usize))
    let opt_res = Option.[i32].Some(10)
        |> iter.opt_map(|v| v + 5)
        |> iter.opt_filter(|v| v > 10)
        |> iter.opt_and_then(|v| Option.[i32].Some(v * 2))
        |> iter.opt_unwrap_or(0)
    assert(opt_res == 30)
    total + doubled_twice + opt_res
}

fn alloc_step(x: i32) -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, x)
    Vec.push(inout v, x + 1)
    v[0usize] + v[1usize]
}

fn fallible_step(x: i32) -> i32 fails CustomErr {
    if x < 0 {
        fail CustomErr.BadItem(x)
    }
    x + 10
}

fn both_step(x: i32) -> i32 needs Alloc fails CustomErr {
    if x < 0 {
        fail CustomErr.BadItem(x)
    }
    var v = Vec.[i32].new()
    Vec.push(inout v, x)
    v[0usize] * 2
}

fn main() needs Alloc {
    let arr: [i32; 5] = [1, 2, 3, 4, 5]
    let xs = Slice.as_view(arr)
    assert(pure_pipeline(xs) == 57)

    // Forward needs Alloc through an effect-polymorphic helper.
    let alloc_res = 4 |> apply_twice(alloc_step)
    assert(alloc_res == 19)

    // Forward fails CustomErr through both a named function and a lambda.
    let ok_f = (5 |> apply_twice(fallible_step)) catch |_| {
        assert(false)
        -1
    }
    assert(ok_f == 25)
    let err_f = (-3 |> apply_twice(|v| -> i32 fails CustomErr {
        if v < 0 { fail CustomErr.BadItem(v) }
        v + 1
    })) catch |e| {
        match e { .BadItem(v) => v }
    }
    assert(err_f == -3)

    // Forward both needs Alloc and fails CustomErr together.
    let both_ok = (3 |> apply_twice(both_step)) catch |_| {
        assert(false)
        -1
    }
    assert(both_ok == 12)
    let both_err = (-2 |> apply_twice(both_step)) catch |e| {
        match e { .BadItem(v) => v }
    }
    assert(both_err == -2)

    // Exercise effect polymorphism on an impl method with pure, Alloc, and fails callbacks.
    assert((3 |> Runner.run_twice(|v| v + 4)) == 11)
    assert((4 |> Runner.run_twice(alloc_step)) == 19)
    let impl_err = (-4 |> Runner.run_twice(fallible_step)) catch |e| {
        match e { .BadItem(v) => v }
    }
    assert(impl_err == -4)

    // Allocating std/iter pipelines with |>.
    let mapped = xs |> iter.map(|x| x * 10)
    let filtered = Vec.as_slice(mapped) |> iter.filter(|x| x >= 30)
    assert((Vec.as_slice(filtered) |> iter.sum()) == 120)

    let scanned = xs |> iter.scan(0, |s, x| s + x)
    assert(scanned[4usize] == 15)

    let (evens, odds) = xs |> iter.partition(|x| (x % 2) == 0)
    assert((Vec.len(evens) == 2usize) and (Vec.len(odds) == 3usize))

    // Exercise extended slice combinators including filter_map, try_fold, try_for_each, find_map,
    // rposition, rev_each, take, skip, chunks_each, windows_each, group_by_each, min/max, product, unzip, and intersperse.
    let fm_vals = xs |> iter.filter_map(|in x| if (x % 2) == 1 { Option.[i32].Some(x * 10) } else { Option.[i32].None })
    assert((Vec.len(fm_vals) == 3usize) and ((Vec.as_slice(fm_vals) |> iter.sum()) == 90))
    let fm_folded = xs |> iter.filter_map_fold(
        0,
        |in x| if x >= 3 { Option.[i32].Some(x) } else { Option.[i32].None },
        |acc, v| acc + v,
    )
    assert(fm_folded == 12)
    let found_m = xs |> iter.find_map(|in x| if x > 3 { Option.[i32].Some(x * 2) } else { Option.[i32].None })
    assert((found_m |> iter.opt_unwrap_or(0)) == 8)
    assert((xs |> iter.rposition(|in x| x <= 4) |> iter.opt_unwrap_or(99usize)) == 3usize)

    var rev_num = 0
    xs |> iter.rev_each(|in x| { rev_num = (rev_num * 10) + x })
    assert(rev_num == 54321)

    let tf_err = (xs |> iter.try_fold(0, |acc, in x| -> i32 fails CustomErr {
        if x == 4 { fail CustomErr.BadItem(x) }
        acc + x
    })) catch |e| {
        match e { .BadItem(v) => v }
    }
    assert(tf_err == 4)

    var tfe_seen = 0
    var saw_tfe_err = false
    let _ = (xs |> iter.try_for_each(|in x| fails CustomErr {
        if x == 3 { fail CustomErr.BadItem(x) }
        tfe_seen = tfe_seen + 1
    })) catch |e| {
        match e {
            .BadItem(v) => {
                assert(v == 3)
                saw_tfe_err = true
            }
        }
    }
    assert(saw_tfe_err)
    assert(tfe_seen == 2)

    assert((xs |> iter.skip(1usize) |> iter.take(3usize) |> iter.product()) == 24)
    assert((xs |> iter.take_while(|in x| x < 4) |> iter.sum()) == 6)
    assert((xs |> iter.skip_while(|in x| x < 4) |> iter.sum()) == 9)

    var chunk_total: usize = 0usize
    xs |> iter.chunks_each(2usize, |c| { chunk_total = chunk_total + Slice.len(c) })
    assert(chunk_total == 5usize)
    var win_cnt: usize = 0usize
    xs |> iter.windows_each(3usize, |_| { win_cnt = win_cnt + 1usize })
    assert(win_cnt == 3usize)

    let grp_arr: [i32; 6] = [1, 1, 2, 2, 2, 3]
    var grp_cnt: usize = 0usize
    Slice.as_view(grp_arr) |> iter.group_by_each(|in a, in b| a == b, |_| { grp_cnt = grp_cnt + 1usize })
    assert(grp_cnt == 3usize)

    assert((xs |> iter.min_by(|in a, in b| i32.cmp(in a, in b)) |> iter.opt_unwrap_or(0)) == 1)
    assert((xs |> iter.max_by(|in a, in b| i32.cmp(in a, in b)) |> iter.opt_unwrap_or(0)) == 5)
    assert((xs |> iter.min_by_key(|in x| (x - 3) * (x - 3)) |> iter.opt_unwrap_or(0)) == 3)
    assert((xs |> iter.max_by_key(|in x| x * 2) |> iter.opt_unwrap_or(0)) == 5)

    let stepped = xs |> iter.step_by(2usize)
    assert((Vec.len(stepped) == 3usize) and (stepped[2usize] == 5))
    let chained = iter.chain(xs, Vec.as_slice(stepped))
    assert(Vec.len(chained) == 8usize)
    let inter = xs |> iter.intersperse(0)
    assert((Vec.len(inter) == 9usize) and (inter[1usize] == 0))
    let zipped_p = iter.zip(xs, Vec.as_slice(stepped))
    let (uz_a, uz_b) = Vec.as_slice(zipped_p) |> iter.unzip()
    assert((Vec.len(uz_a) == 3usize) and (Vec.len(uz_b) == 3usize) and (uz_b[1usize] == 3))

    io.println("effect-iter-ok")
}
)stria";

constexpr std::string_view kTailCallAtomicProgram = R"stria(
module main

@tailcall
fn spin_atomic(n: i32, in a: Atomic[i32]) -> i32 {
    let cur = Atomic.load(in a, .relaxed)
    if n <= 0 {
        cur
    } else {
        let _ = Atomic.fetch_add(in a, 1, .relaxed)
        spin_atomic(n - 1, in a)
    }
}

fn main() {
    // Tail call re-borrowing an InteriorMut Atomic parameter (non-const C pointer).
    let a = Atomic.[i32].new(0)
    let v = spin_atomic(50, in a)
    assert(v == 50)
    io.println("tailcall-atomic-ok")
}
)stria";

struct ProgCase
{
    const char* name;
    std::string_view src;
    std::string_view expected;
};

constexpr ProgCase kPrograms[] = {
    {"pipe", kPipeProgram, "pipe-ok\n"},
    {"patterns", kPatternsProgram, "patterns-ok\n"},
    {"tailcall", kTailCallProgram, "tailcall-ok\n"},
    {"effect_iter", kEffectPolyAndIterProgram, "effect-iter-ok\n"},
};

void runNegativeSuite(const std::string& compilerBin, const std::filesystem::path& workDir)
{
    struct NegCase
    {
        const char* name;
        const char* code;
        const char* src;
    };
    const NegCase cases[] = {
        {
            "pipe_multi_placeholder",
            "E_PARSE_PIPE_MULTI_PLACEHOLDER",
            R"stria(
module m
fn f(a: i32, b: i32) -> i32 { a + b }
fn main() -> i32 { 1 |> f(_, _) }
)stria",
        },
        {
            "pipe_inout_placeholder",
            "E_PARSE_PIPE_INOUT_PLACEHOLDER",
            R"stria(
module m
fn inc(inout x: i32) { x = x + 1 }
fn main() {
    var a = 1
    a |> inc(inout _)
}
)stria",
        },
        {
            "pipe_into_inout_param",
            "E_SEMA_INOUT_REQUIRED",
            R"stria(
module m
fn inc(inout x: i32) -> i32 {
    x = x + 1
    x
}
fn main() -> i32 {
    var a = 1
    a |> inc
}
)stria",
        },
        {
            "or_pattern_bind_mismatch",
            "E_SEMA_OR_PATTERN_BIND_MISMATCH",
            R"stria(
module m
enum E { A(i32), B }
fn f(e: E) -> i32 {
    match e {
        E.A(x) | E.B => x,
    }
}
)stria",
        },
        {
            "or_pattern_type_mismatch",
            "E_SEMA_OR_PATTERN_TYPE_MISMATCH",
            R"stria(
module m
enum E { A(i32), B(bool) }
fn f(e: E) -> i32 {
    match e {
        E.A(x) | E.B(x) => 1,
    }
}
)stria",
        },
        {
            "match_guard_non_bool",
            "E_SEMA_TYPE_MISMATCH",
            R"stria(
module m
fn f(x: i32) -> i32 {
    match x {
        v if v => v,
        _ => 0,
    }
}
)stria",
        },
        {
            "match_guard_non_exhaustive",
            "E_SEMA_NON_EXHAUSTIVE_MATCH",
            R"stria(
module m
fn f(b: bool) -> i32 {
    match b {
        true if b => 1,
        false => 0,
    }
}
)stria",
        },
        {
            "nested_option_non_exhaustive",
            "E_SEMA_NON_EXHAUSTIVE_MATCH",
            R"stria(
module m
fn f(o: Option[Option[i32]]) -> i32 {
    match o {
        .Some(.Some(v)) => v,
        .None => 0,
    }
}
)stria",
        },
        {
            "tailcall_not_in_tail_pos",
            "E_SEMA_TAILCALL_NOT_IN_TAIL_POS",
            R"stria(
module m
@tailcall
fn bad(n: i32) -> i32 {
    if n <= 0 { 0 } else { 1 + bad(n - 1) }
}
)stria",
        },
        {
            "tailcall_inside_try",
            "E_SEMA_TAILCALL_NOT_IN_TAIL_POS",
            R"stria(
module m
enum Err { Bad }
@tailcall
fn bad(n: i32) -> i32 fails Err {
    if n <= 0 { 0 } else { bad(n - 1)? }
}
)stria",
        },
        {
            "tailcall_not_recursive",
            "E_SEMA_TAILCALL_NOT_RECURSIVE",
            R"stria(
module m
@tailcall
fn not_rec(n: i32) -> i32 {
    n + 1
}
)stria",
        },
        {
            "effect_poly_missing_cap",
            "E_SEMA_MISSING_CAP",
            R"stria(
module m
fn run[T: Plain](x: T, move f: fn mut(T) -> T needs .. fails ..) -> T needs .. fails .. {
    f(x)?
}
fn alloc_id(x: i32) -> i32 needs Alloc {
    var v = Vec.[i32].new()
    Vec.push(inout v, x)
    v[0usize]
}
fn pure_caller() -> i32 {
    run(1, alloc_id)
}
)stria",
        },
        {
            "effect_poly_unhandled_error",
            "E_SEMA_UNHANDLED_FAIL",
            R"stria(
module m
enum MyErr { Boom }
fn run[T: Plain](x: T, move f: fn mut(T) -> T needs .. fails ..) -> T needs .. fails .. {
    f(x)?
}
fn fail_fn(x: i32) -> i32 fails MyErr {
    if x == 0 { fail MyErr.Boom }
    x
}
fn caller() -> i32 {
    run(1, fail_fn)
}
)stria",
        },
        {
            "tailcall_borrow_move_param",
            "E_SEMA_TAILCALL_LOCAL_BORROW",
            R"stria(
module m
@tailcall
fn bad(n: i32, move s: String, v: Str) -> usize needs Alloc {
    if n <= 0 {
        Slice.len(v)
    } else {
        bad(n - 1, String.from_str("next"), String.as_str(s))
    }
}
)stria",
        },
        {
            "tailcall_borrow_rvalue_temp",
            "E_SEMA_TAILCALL_LOCAL_BORROW",
            R"stria(
module m
@tailcall
fn bad(n: i32, in s: String) -> usize needs Alloc {
    if n <= 0 {
        String.len(s)
    } else {
        bad(n - 1, in String.from_str("temp"))
    }
}
)stria",
        },
        {
            "tailcall_invalid_extern",
            "E_SEMA_TAILCALL_INVALID",
            R"stria(
module m
@tailcall
@extern("C")
fn bad_ext(n: i32) -> i32
)stria",
        },
        {
            "pipe_placeholder_bad_pos",
            "E_PARSE_PIPE_PLACEHOLDER_POS",
            R"stria(
module m
@flat
struct Boxed { val: i32 }
fn make(x: i32) -> Boxed { Boxed.{ val: x } }
fn main() -> i32 { 1 |> make(_).val }
)stria",
        },
        {
            "pipe_rhs_precedence_mix",
            "E_PRECEDENCE_MIX",
            R"stria(
module m
fn inc(x: i32) -> i32 { x + 1 }
fn main() -> i32 { 1 |> inc + 2 }
)stria",
        },
        {
            "move_in_match_guard",
            "E_SEMA_MOVE_IN_GUARD",
            R"stria(
module m
fn take(move s: String) -> bool {
    String.len(s) > 0usize
}
fn bad() -> i32 needs Alloc {
    let s = String.from_str("hi")
    match 1 {
        1 if take(move s) => 1,
        _ => 0,
    }
}
)stria",
        },
        {
            "error_union_non_exhaustive",
            "E_SEMA_NON_EXHAUSTIVE_MATCH",
            R"stria(
module m
enum E1 { A }
enum E2 { B }
fn may_fail(flag: bool) -> i32 fails E1 | E2 {
    if flag { fail E1.A }
    fail E2.B
}
fn caller(flag: bool) -> i32 {
    may_fail(flag) catch |e| {
        match e {
            E1(_) => 1,
        }
    }
}
)stria",
        },
        {
            "struct_rest_linear_discard",
            "E_SEMA_LINEAR_DISCARD",
            R"stria(
module m
linear struct Tok { id: i32 }
linear struct Wrap { tag: i32, tok: Tok }
fn bad(move w: Wrap) -> i32 {
    let Wrap { tag, .. } = move w
    tag
}
)stria",
        },
        {
            "match_wild_linear_discard",
            "E_SEMA_LINEAR_DISCARD",
            R"stria(
module m
linear struct Tok { id: i32 }
fn bad(move t: Tok) -> i32 {
    match move t {
        _ => 0,
    }
}
)stria",
        },
        {
            "poly_fails_unrelated_pure_try",
            "E_SEMA_TRY_NON_FALLIBLE",
            R"stria(
module m
fn pure_inc(x: i32) -> i32 { x + 1 }
fn bad[T: Plain](x: T, move f: fn mut(T) -> T needs .. fails ..) -> T needs .. fails .. {
    let _ = pure_inc(1)?
    f(x)?
}
fn main() -> i32 {
    bad(5, |v| v * 2)
}
)stria",
        },
        {
            "poly_infallible_try_in_normal_fn",
            "E_SEMA_TRY_NON_FALLIBLE",
            R"stria(
module m
fn apply_twice[T: Plain](x: T, move f: fn mut(T) -> T needs .. fails ..) -> T needs .. fails .. {
    let mid = f(x)?
    f(mid)?
}
fn main() -> i32 {
    apply_twice(3, |v| v * 2)?
}
)stria",
        },
        {
            "tailcall_borrow_by_value_array_param",
            "E_SEMA_TAILCALL_LOCAL_BORROW",
            R"stria(
module m
@tailcall
fn bad(n: i32, a: [i32; 4], s: view [i32]) -> i32 {
    if n <= 0 {
        s[0usize]
    } else {
        let other: [i32; 4] = [9, 8, 7, 6]
        bad(n - 1, other, Slice.as_view(a))
    }
}
)stria",
        },
        {
            "pipe_paren_call_is_callee",
            "E_SEMA_UNSUPPORTED_CALL",
            R"stria(
module m
fn make_num(a: i32) -> i32 { a }
fn main() -> i32 { 5 |> (make_num(10)) }
)stria",
        },
        {
            "iife_fallible_lambda_unhandled",
            "E_SEMA_UNHANDLED_FAIL",
            R"stria(
module m
enum Err { Bad }
fn main() -> i32 {
    5 |> (|v| -> i32 fails Err {
        if v < 0 { fail Err.Bad }
        v
    })
}
)stria",
        },
    };

    std::error_code ec;
    std::filesystem::create_directories(workDir, ec);
    for (const auto& nc : cases) {
        SCOPED_TRACE(nc.name);
        const auto srcPath = workDir / (std::string(nc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, nc.src));
        const ProcResult res = runCommand({compilerBin, "check", "--json", srcPath.string()});
        EXPECT_EQ(res.exitCode, 1) << "expected exit code 1 for " << nc.name << "\nstdout:\n"
                                   << res.stdoutText << "\nstderr:\n"
                                   << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << "unexpected stderr for " << nc.name << ":\n" << res.stderrText;
        EXPECT_TRUE(hasJsonDiagCode(res.stdoutText, nc.code))
            << "expected code " << nc.code << " for " << nc.name << ", got:\n"
            << res.stdoutText;
    }
}

TEST(FunctionalIterTest, StdIterUnitTestsPass)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdIter = std::filesystem::path(STRIA_SOURCE_DIR) / "std" / "iter.stria";
    const ProcResult res =
        runCommand({STRIA_BIN_PATH, "test", stdIter.string(), "--filter", "std/iter::", "--no-tests=error"});
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS std/iter::"), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
}

TEST(FunctionalIterTest, CppCompilerPositiveAndStrictC11)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_func_cpp");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    auto runOne = [&](const ProgCase& pc) {
        SCOPED_TRACE(pc.name);
        const auto srcPath = guard.path() / (std::string(pc.name) + ".stria");
        const auto cPath = guard.path() / (std::string(pc.name) + ".c");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, pc.src));

        const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
        EXPECT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            return;
        }
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), pc.expected, std::string("cpp_") + pc.name);
    };
    for (const auto& pc : kPrograms) {
        runOne(pc);
    }
    runOne({"tailcall_atomic", kTailCallAtomicProgram, "tailcall-atomic-ok\n"});
}

TEST(FunctionalIterTest, CppCompilerNegativeDiagnostics)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_func_neg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    runNegativeSuite(STRIA_BIN_PATH, guard.path());
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

TEST(FunctionalIterTest, SelfHostC11PositiveAndNegativeParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto bins = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(bins.has_value()) << bins.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", bins->stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_func_gen2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    auto runOne = [&](const ProgCase& pc) {
        SCOPED_TRACE(pc.name);
        const auto srcPath = guard.path() / (std::string(pc.name) + ".stria");
        const auto cPath = guard.path() / (std::string(pc.name) + "_gen2.c");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, pc.src));

        const ProcResult emitRes =
            runCommand({bins->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        EXPECT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            return;
        }
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), pc.expected, std::string("gen2_") + pc.name);
    };
    for (const auto& pc : kPrograms) {
        runOne(pc);
    }
    runOne({"tailcall_atomic", kTailCallAtomicProgram, "tailcall-atomic-ok\n"});

    runNegativeSuite(bins->native.string(), guard.path() / "neg");
}

TEST(FunctionalIterTest, SelfHostNativeBackendParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto bins = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(bins.has_value()) << bins.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", bins->stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_func_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    for (const auto& pc : kPrograms) {
        SCOPED_TRACE(pc.name);
        const auto srcPath = guard.path() / (std::string(pc.name) + ".stria");
        const auto binPath = guard.path() / (std::string(pc.name) + "_native");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, pc.src));

        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult buildRes =
            runCommand({bins->native.string(), "build-native", srcPath.string(), "-o", binPath.string()});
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

    // Verify std/iter inline tests pass under self-hosted native (PATH="") and self-hosted C backend.
    const auto stdIter = bins->stdDir / "iter.stria";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult nativeIterRes =
            runCommand({bins->native.string(), "test", stdIter.string(), "--filter", "std/iter::", "--no-tests=error"});
        EXPECT_EQ(nativeIterRes.exitCode, 0) << nativeIterRes.stdoutText << "\n" << nativeIterRes.stderrText;
        EXPECT_TRUE(nativeIterRes.stderrText.empty()) << nativeIterRes.stderrText;
        EXPECT_NE(nativeIterRes.stdoutText.find("PASS std/iter::"), std::string::npos) << nativeIterRes.stdoutText;
        EXPECT_NE(nativeIterRes.stdoutText.find("0 failed"), std::string::npos) << nativeIterRes.stdoutText;
    }
    const ProcResult cIterRes = runCommand(
        {bins->native.string(), "test", "--backend=c", stdIter.string(), "--filter", "std/iter::", "--no-tests=error"});
    EXPECT_EQ(cIterRes.exitCode, 0) << cIterRes.stdoutText << "\n" << cIterRes.stderrText;
    EXPECT_TRUE(cIterRes.stderrText.empty()) << cIterRes.stderrText;
    EXPECT_NE(cIterRes.stdoutText.find("PASS std/iter::"), std::string::npos) << cIterRes.stdoutText;
    EXPECT_NE(cIterRes.stdoutText.find("0 failed"), std::string::npos) << cIterRes.stdoutText;
}

#endif // (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

} // namespace FunctionalIterDetail
