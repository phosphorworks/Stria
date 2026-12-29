// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace TraitsImplDetail {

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

constexpr std::string_view kInherentAndGenericImplProgram = R"stria(
module main


enum MathErr {
    Underflow,
}

@flat
struct Counter {
    val: i32,
}

impl Counter {
    pub fn new(start: i32) -> Self {
        Self.{ val: start }
    }

    pub fn get(in self: Self) -> i32 {
        self.val
    }

    pub fn add_slice(inout self: Self, xs: view [i32]) -> i32 {
        for i in 0usize..Slice.len(xs) {
            self.val = self.val + xs[i]
        }
        self.val
    }

    pub fn add(inout self: Self, delta: i32) -> i32 {
        self.val = self.val + delta
        self.val
    }

    pub fn add_twice(inout self: Self, delta: i32) -> i32 {
        let _ = Self.add(inout self, delta)
        Self.add(inout self, delta)
    }

    pub fn sub_checked(inout self: Self, delta: i32) -> i32 fails MathErr {
        if self.val < delta {
            fail MathErr.Underflow
        }
        self.val = self.val - delta
        self.val
    }
}

struct Holder {
    items: Vec[i32],
}

impl Holder {
    pub fn with_pair(a: i32, b: i32) -> Self needs Alloc {
        var v = Vec.[i32].new()
        Vec.push(inout v, a)
        Vec.push(inout v, b)
        Self.{ items: move v }
    }

    pub fn sum(in self: Self) -> i32 {
        var acc: i32 = 0
        for i in 0usize..Vec.len(self.items) {
            acc = acc + self.items[i]
        }
        acc
    }
}

@flat
struct FixedArray[T: Plain + ZeroValid, const N: usize] {
    data: [T; N],
}

impl[T: Plain + ZeroValid, const N: usize] FixedArray[T, N] {
    pub fn filled(v: T) -> Self {
        var out = Self.{ ..zeroed }
        for i in 0usize..N {
            out.data[i] = v
        }
        out
    }

    pub fn get_at(in self: Self, idx: usize) -> T {
        self.data[idx]
    }

    pub fn set_at(inout self: Self, idx: usize, v: T) {
        self.data[idx] = v
    }

    pub fn first_pair[U: Plain](in self: Self, tag: U) -> U {
        let _ = self.data[0usize]
        tag
    }
}

fn main() -> i32 needs Alloc {
    var c = Counter.new(10)
    let a = Counter.add_twice(inout c, 4)
    let b = Counter.sub_checked(inout c, 5) catch |_| {
        assert(false)
        -1
    }
    var underflowed = false
    let _ = Counter.sub_checked(inout c, 99) catch |_| {
        underflowed = true
        0
    }
    assert(a == 18)
    assert(b == 13)
    assert(Counter.get(in c) == 13)
    let bonus = [2, 3]
    assert(Counter.add_slice(inout c, Slice.as_view(bonus)) == 18)
    assert(underflowed)

    let h = Holder.with_pair(20, 22)
    assert(Holder.sum(in h) == 42)

    var arr = FixedArray.[i32, 4usize].filled(7)
    FixedArray.set_at(inout arr, 2usize, 30)
    assert(FixedArray.get_at(in arr, 0usize) == 7)
    assert(FixedArray.get_at(in arr, 2usize) == 30)
    let tag = FixedArray.first_pair.[i64](in arr, 99i64)
    assert(tag == 99i64)

    io.println("inherent-ok")
    0
}
)stria";

constexpr std::string_view kTraitsAndBoundsProgram = R"stria(
module main


enum ParseErr {
    Negative,
}

trait Eq {
    fn eq(in a: Self, in b: Self) -> bool
}

trait Hash {
    fn hash(in a: Self) -> u64
}

trait Accum {
    fn add_to(inout self: Self, delta: i32) -> i32
    fn add_view(inout self: Self, xs: view [i32]) -> i32
    fn read_val(in self: Self) -> i32
}

trait CheckedLoad {
    fn load(v: i32) -> Self fails ParseErr
    fn clone_tag(in self: Self) -> String needs Alloc
}

@flat
struct Score {
    pts: i32,
}

impl Eq for Score {
    fn eq(in a: Self, in b: Self) -> bool {
        a.pts == b.pts
    }
}

impl Hash for Score {
    fn hash(in a: Self) -> u64 {
        u64.from(a.pts) * 2654435761u64
    }
}

impl Accum for Score {
    fn add_to(inout self: Self, delta: i32) -> i32 {
        self.pts = self.pts + delta
        self.pts
    }

    fn add_view(inout self: Self, xs: view [i32]) -> i32 {
        for i in 0usize..Slice.len(xs) {
            self.pts = self.pts + xs[i]
        }
        self.pts
    }

    fn read_val(in self: Self) -> i32 {
        self.pts
    }
}

impl CheckedLoad for Score {
    fn load(v: i32) -> Self fails ParseErr {
        if v < 0 {
            fail ParseErr.Negative
        }
        Self.{ pts: v }
    }

    fn clone_tag(in self: Self) -> String needs Alloc {
        if self.pts > 0 {
            String.from_str("pos")
        } else {
            String.from_str("zero")
        }
    }
}

@flat
struct Boxed[T: Plain] {
    inner: T,
}

impl[T: Plain + Eq] Eq for Boxed[T] {
    fn eq(in a: Self, in b: Self) -> bool {
        T.eq(in a.inner, in b.inner)
    }
}

@flat
struct BoundPair[T: Plain + Eq] {
    left: T,
    right: T,
}

enum BoundOpt[T: Plain + Eq] {
    Empty,
    Some(T),
}

fn same_and_hash[T: Plain + Hash + Eq](in a: T, in b: T) -> u64 {
    if T.eq(in a, in b) {
        T.hash(in a)
    } else {
        0u64
    }
}

fn bump_twice[T: Plain + Accum](inout x: T, d: i32, extra: view [i32]) -> i32 {
    let _ = T.add_to(inout x, d)
    let _ = T.add_to(inout x, d)
    let _ = T.add_view(inout x, extra)
    T.read_val(in x)
}

fn load_and_tag[T: CheckedLoad](v: i32) -> String needs Alloc fails ParseErr {
    let item = T.load(v)?
    T.clone_tag(in item)
}

fn pair_matches[T: Plain + Eq](in p: BoundPair[T]) -> bool {
    T.eq(in p.left, in p.right)
}

fn main() -> i32 needs Alloc {
    let s1 = Score.{ pts: 15 }
    let s2 = Score.{ pts: 15 }
    let s3 = Score.{ pts: 20 }
    assert(same_and_hash.[Score](in s1, in s2) == Score.hash(in s1))
    assert(same_and_hash.[Score](in s1, in s3) == 0u64)

    var s4 = Score.{ pts: 3 }
    let extras = [1, 2]
    assert(bump_twice.[Score](inout s4, 5, Slice.as_view(extras)) == 16)

    let tag = load_and_tag.[Score](7) catch |_| {
        assert(false)
        String.from_str("err")
    }
    assert(String.as_str(tag) == "pos")

    var failed = false
    let _ = load_and_tag.[Score](-4) catch |_| {
        failed = true
        String.from_str("caught")
    }
    assert(failed)

    let b1 = Boxed.[Score].{ inner: s1 }
    let b2 = Boxed.[Score].{ inner: s2 }
    assert(Boxed.[Score].eq(in b1, in b2))

    let bp = BoundPair.[Score].{ left: s1, right: s2 }
    assert(pair_matches.[Score](in bp))

    let bo = BoundOpt.[Score].Some(s1)
    let has_some = match bo {
        BoundOpt.Empty => false,
        BoundOpt.Some(_) => true,
    }
    assert(has_some)

    io.println("traits-ok")
    0
}
)stria";

constexpr std::string_view kStdlibAdoptionProgram = R"stria(
module main

import std/traits as traits
import std/collections/hash_map as hash_map
import std/collections/hash_set as hash_set
import std/collections/btree_map as btree_map
import std/math/vec as vec
import std/math/mat as mat
import std/math/scalar as scalar
import std/time/duration as duration
import std/net/addr as addr
import std/bigint as bigint

@flat
struct UserKey {
    id: u32,
    gen: u32,
}

impl traits.Eq for UserKey {
    pub fn eq(in a: Self, in b: Self) -> bool {
        (a.id == b.id) and (a.gen == b.gen)
    }
}

impl traits.Hash for UserKey {
    pub fn hash(in a: Self) -> u64 {
        (u64.from(a.id) << 32u64) | u64.from(a.gen)
    }
}

impl traits.Ord for UserKey {
    pub fn cmp(in a: Self, in b: Self) -> i32 {
        if a.id < b.id {
            -1
        } else if a.id > b.id {
            1
        } else if a.gen < b.gen {
            -1
        } else if a.gen > b.gen {
            1
        } else {
            0
        }
    }
}

fn main() -> i32 needs Alloc {
    // std/traits primitives and String.
    assert(i32.eq(7, 7))
    assert(!i32.eq(7, 8))
    assert(i32.cmp(3, 9) < 0)
    let sa = String.from_str("alpha")
    let sb = String.from_str("alpha")
    let sc = String.from_str("beta")
    assert(String.eq(in sa, in sb))
    assert(String.hash(in sa) == String.hash(in sb))
    assert(String.cmp(in sa, in sc) < 0)

    // std/collections/hash_map with custom trait key.
    var hm = hash_map.HashMap.[UserKey, i32].new()
    let k1 = UserKey.{ id: 1u32, gen: 2u32 }
    let k2 = UserKey.{ id: 3u32, gen: 4u32 }
    let _ = hash_map.HashMap.insert(inout hm, k1, 100)
    let _ = hash_map.HashMap.insert(inout hm, k2, 200)
    assert(hash_map.HashMap.len(hm) == 2usize)
    match hash_map.HashMap.get(hm, k1) {
        .Some(v1) => assert(v1 == 100),
        .None => assert(false),
    }
    match hash_map.HashMap.remove(inout hm, k1) {
        .Some(v1) => assert(v1 == 100),
        .None => assert(false),
    }
    assert(!hash_map.HashMap.contains(hm, k1))

    // std/collections/hash_set with custom trait key.
    var hs = hash_set.HashSet.[UserKey].new()
    assert(hash_set.HashSet.insert(inout hs, k1))
    assert(!hash_set.HashSet.insert(inout hs, k1))
    assert(hash_set.HashSet.contains(hs, k1))
    assert(hash_set.HashSet.remove(inout hs, k1))
    assert(hash_set.HashSet.is_empty(hs))

    // std/collections/btree_map with custom traits.Ord key.
    var bt = btree_map.BTreeMap.[UserKey, i32].new()
    let _ = btree_map.BTreeMap.insert(inout bt, k2, 20)
    let _ = btree_map.BTreeMap.insert(inout bt, k1, 10)
    assert(btree_map.BTreeMap.len(bt) == 2usize)
    match btree_map.BTreeMap.get(bt, k1) {
        .Some(bv) => assert(bv == 10),
        .None => assert(false),
    }
    match btree_map.BTreeMap.remove(inout bt, k2) {
        .Some(removed) => assert(removed == 20),
        .None => assert(false),
    }
    assert(!btree_map.BTreeMap.contains(bt, k2))

    // std/math generic Vec/Mat impls, Eq/Hash impls, and trait-bounded scalar helpers.
    let v2 = vec.Vec2.add(vec.Vec2.[f32].new(1.0f32, 2.0f32), vec.Vec2.[f32].new(3.0f32, 4.0f32))
    assert(scalar.approx_eq.[f32](vec.Vec2.dot(v2, vec.Vec2.[f32].new(1.0f32, 1.0f32)), 10.0f32, 1.0e-5f32))
    let v2d = vec.Vec2d.add(vec.Vec2d.new(1.5, 2.5), vec.Vec2d.new(0.5, 1.5))
    assert(vec.Vec2d.eq(in v2d, in vec.Vec2d.new(2.0, 4.0)))
    let v2i = vec.Vec2i.add(vec.Vec2i.new(3, 4), vec.Vec2i.new(-1, 6))
    assert(vec.Vec2i.eq(in v2i, in vec.Vec2i.new(2, 10)))
    assert(vec.Vec2i.hash(in v2i) == vec.Vec2i.hash(in vec.Vec2i.new(2, 10)))
    var vn = vec.VecN.[f64, 3usize].filled(2.0)
    vec.VecN.set(inout vn, 1usize, 5.0)
    assert(scalar.approx_eq.[f64](vec.VecN.dot(vn, vec.VecN.[f64, 3usize].filled(1.0)), 9.0, 1.0e-12))

    let c3 = vec.Vec3.cross(vec.Vec3.[f32].new(1.0f32, 0.0f32, 0.0f32), vec.Vec3.[f32].new(0.0f32, 1.0f32, 0.0f32))
    assert(scalar.approx_eq.[f32](c3.z, 1.0f32, 1.0e-5f32))
    let m4 = mat.Mat4.mul(mat.Mat4.[f32].identity(), mat.Mat4.[f32].translate(vec.Vec3.[f32].new(5.0f32, -2.0f32, 1.0f32)))
    let p4 = mat.Mat4.mul_vec(m4, vec.Vec4.[f32].new(1.0f32, 2.0f32, 3.0f32, 1.0f32))
    assert(scalar.approx_eq.[f32](p4.x, 6.0f32, 1.0e-5f32))
    assert(scalar.approx_eq.[f32](p4.y, 0.0f32, 1.0e-5f32))
    assert(scalar.approx_eq.[f32](p4.z, 4.0f32, 1.0e-5f32))
    let m4d = mat.Mat4d.translate(vec.Vec3d.new(10.0, 20.0, 30.0))
    assert(mat.Mat4d.eq(in m4d, in mat.Mat4d.mul(mat.Mat4d.identity(), m4d)))

    var mg = mat.Mat.[f64, 2usize, 2usize].{ ..zeroed }
    mat.Mat.set(inout mg, 0usize, 1usize, 9.5)
    assert(scalar.approx_eq.[f64](mat.Mat.get(mg, 0usize, 1usize), 9.5, 1.0e-12))

    assert(scalar.approx_eq.[f64](scalar.lerp.[f64](10.0, 20.0, 0.25), 12.5, 1.0e-12))
    assert(scalar.clamp_ord.[i32](15, 0, 10) == 10)
    assert(scalar.approx_eq.[f32](scalar.hypot.[f32](3.0f32, 4.0f32), 5.0f32, 1.0e-5f32))

    // std/time/duration, std/net/addr, and std/bigint trait impls.
    let d1 = duration.Duration.from_millis(250u64)
    let d2 = duration.Duration.from_secs(1u64)
    assert(duration.Duration.cmp(in d1, in d2) < 0)
    assert(duration.Duration.eq(in d1, in duration.Duration.from_micros(250000u64)))
    let sa1 = addr.SocketAddrV4.localhost(8080u16)
    let sa2 = addr.SocketAddrV4.new(addr.IpV4.loopback(), 8080u16)
    assert(addr.SocketAddrV4.eq(in sa1, in sa2))
    assert(addr.SocketAddrV4.hash(in sa1) == addr.SocketAddrV4.hash(in sa2))
    let bi1 = bigint.BigInt.from_i64(-15i64)
    let bi2 = bigint.BigInt.from_i64(27i64)
    assert(bigint.BigInt.cmp(in bi1, in bi2) < 0)
    assert(bigint.BigInt.eq(in bigint.BigInt.add(in bi1, in bi2), in bigint.BigInt.from_i64(12i64)))

    io.println("stdlib-ok")
    0
}
)stria";

constexpr std::string_view kEdgeCaseImplProgram = R"stria(
module main

// Contextual `Self` struct outside `impl` remains valid.
@flat
struct Self[T: Plain] {
    inner: T,
}

enum Color {
    Red,
    Rgb(u8, u8, u8),
}

impl Color {
    pub fn red_channel(self: Self) -> u8 {
        match self {
            Self.Red => 255u8,
            Self.Rgb(r, _, _) => r,
        }
    }
}

trait CustomBuild {
    fn make_empty() -> Self needs Alloc
}

impl[T: Plain] CustomBuild for Vec[T] {
    fn make_empty() -> Self needs Alloc {
        var v = Self.new()
        Vec.reserve(inout v, 4usize)
        v
    }
}

trait ScratchTag {
    fn tag_val(in self: Self) -> i32
}

impl[T: Plain] ScratchTag for TempVec[T] {
    fn tag_val(in self: Self) -> i32 {
        i32.trunc(TempVec.len(self)) + 10
    }
}

@flat
struct Boxed[T: Plain] {
    val: T,
}

impl[T: Plain] Boxed[T] {
    pub fn unwrap_or(opt: Option[Self], fallback: Self) -> Self {
        match opt {
            .Some(v) => v,
            .None => fallback,
        }
    }
}

impl Boxed[i32] {
    pub fn kind_id(in self: Self) -> i32 {
        let _ = self.val
        1
    }
}

impl Boxed[f64] {
    pub fn kind_id(in self: Self) -> i32 {
        let _ = self.val
        2
    }
}

table Row {
    x: i32,
}

impl[T: Plain] Option[T] {
    pub fn make_none() -> Self {
        Self.None
    }
}

impl Id[Row] {
    pub fn make_null() -> Self {
        Self.NULL
    }
}

enum SampleErr {
    Boom,
}

trait FnKind {
    fn kind_tag(in self: Self) -> i32
}

type PlainFn = fn() -> i32
type ErrFn = fn() -> i32 fails SampleErr

impl FnKind for fn() -> i32 {
    fn kind_tag(in self: Self) -> i32 {
        10
    }
}

impl[E] FnKind for fn() -> i32 fails E {
    fn kind_tag(in self: Self) -> i32 {
        20
    }
}

fn plain_cb() -> i32 { 1 }
fn err_cb() -> i32 fails SampleErr { 2 }

fn main() -> i32 needs Alloc {
    let sx = Self.[i32].{ inner: 11 }
    assert(sx.inner == 11)

    let c1 = Color.Red
    let c2 = Color.Rgb(42u8, 1u8, 2u8)
    assert(Color.red_channel(move c1) == 255u8)
    assert(Color.red_channel(move c2) == 42u8)

    let v = Vec.[i32].make_empty()
    assert(Vec.len(v) == 0usize)

    var arena = BumpArena.new(256usize)
    with Scratch = inout arena {
        var tv = TempVec.[i32].new()
        TempVec.push(inout tv, 5)
        TempVec.push(inout tv, 6)
        assert(TempVec.[i32].tag_val(in tv) == 12)
    }

    let bi = Boxed.[i32].{ val: 9 }
    let bf = Boxed.[f64].{ val: 1.5 }
    assert(Boxed.kind_id(in bi) == 1)
    assert(Boxed.kind_id(in bf) == 2)
    let got = Boxed.unwrap_or(Option.[Boxed[i32]].Some(bi), Boxed.[i32].{ val: 0 })
    assert(got.val == 9)

    let none_i32 = Option.[i32].make_none()
    match none_i32 {
        .None => {}
        .Some(_) => { assert(false) }
    }
    let null_row = Id.[Row].make_null()
    assert(null_row == Id.[Row].NULL)

    let f_ok: PlainFn = plain_cb
    let f_err: ErrFn = err_cb
    assert(PlainFn.kind_tag(in f_ok) == 10)
    assert(ErrFn.kind_tag(in f_err) == 20)

    io.println("edge-ok")
    0
}
)stria";

bool writeCrossModuleProject(const std::filesystem::path& projDir)
{
    if (!StriaTest::writeTextFile(projDir / "stria.toml", "name = \"cross_traits\"\nentry = \"main\"\n")) {
        return false;
    }
    if (!StriaTest::writeTextFile(projDir / "src" / "iface.stria", R"stria(
module iface

pub trait Scorable {
    pub fn score(in self: Self) -> i32
}

@flat
pub struct Meter {
    raw: i32,
}

impl Meter {
    pub fn make(v: i32) -> Self {
        Self.{ raw: v }
    }

    pub fn double_val(in self: Self) -> i32 {
        self.raw * 2
    }
}

impl Scorable for Meter {
    pub fn score(in self: Self) -> i32 {
        Self.double_val(in self)
    }
}

@flat
pub struct Wrapper[T: Plain] {
    item: T,
}

impl[T: Plain] Wrapper[T] {
    pub fn wrap(v: T) -> Self {
        Self.{ item: v }
    }

    pub fn unwrap(in self: Self) -> T {
        self.item
    }
}
)stria")) {
        return false;
    }
    if (!StriaTest::writeTextFile(projDir / "src" / "main.stria", R"stria(
module main

import iface as iface

@flat
struct LocalItem {
    n: i32,
}

impl iface.Scorable for LocalItem {
    pub fn score(in self: Self) -> i32 {
        self.n + 100
    }
}

fn sum_scores[T: Plain + iface.Scorable](in a: T, in b: T) -> i32 {
    T.score(in a) + T.score(in b)
}

fn main() -> i32 {
    let m1 = iface.Meter.make(7)
    let m2 = iface.Meter.make(8)
    assert(iface.Meter.double_val(in m1) == 14)
    assert(sum_scores.[iface.Meter](in m1, in m2) == 30)

    let l1 = LocalItem.{ n: 5 }
    let l2 = LocalItem.{ n: 9 }
    assert(sum_scores.[LocalItem](in l1, in l2) == 214)

    let w = iface.Wrapper.[i32].wrap(55)
    assert(iface.Wrapper.unwrap(in w) == 55)

    io.println("cross-mod-ok")
    0
}
)stria")) {
        return false;
    }
    return true;
}

struct NegativeCase
{
    const char* name;
    const char* src;
    const char* diagCode;
    const char* altDiagCode = nullptr;
};

void runNegativeSuite(const std::string& compilerBin, const std::filesystem::path& workRoot)
{
    const NegativeCase cases[] = {
        {
            "missing_trait_method",
            R"stria(
module main
trait PairOps {
    fn first(in self: Self) -> i32
    fn second(in self: Self) -> i32
}
@flat
struct S { x: i32 }
impl PairOps for S {
    fn first(in self: Self) -> i32 { self.x }
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_MISSING_METHOD",
        },
        {
            "extra_trait_method",
            R"stria(
module main
trait Single {
    fn one(in self: Self) -> i32
}
@flat
struct S { x: i32 }
impl Single for S {
    fn one(in self: Self) -> i32 { self.x }
    fn two(in self: Self) -> i32 { self.x }
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_EXTRA_METHOD",
        },
        {
            "sig_mismatch_arity",
            R"stria(
module main
trait T {
    fn f(in self: Self, x: i32) -> i32
}
@flat
struct S { a: i32 }
impl T for S {
    fn f(in self: Self) -> i32 { self.a }
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_SIG_MISMATCH",
        },
        {
            "sig_mismatch_param_type",
            R"stria(
module main
trait T {
    fn f(in self: Self, x: i32) -> i32
}
@flat
struct S { a: i32 }
impl T for S {
    fn f(in self: Self, x: i64) -> i32 { let _ = x
        self.a }
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_SIG_MISMATCH",
        },
        {
            "sig_mismatch_param_mode",
            R"stria(
module main
trait T {
    fn f(inout self: Self) -> i32
}
@flat
struct S { a: i32 }
impl T for S {
    fn f(in self: Self) -> i32 { self.a }
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_SIG_MISMATCH",
        },
        {
            "sig_mismatch_return_type",
            R"stria(
module main
trait T {
    fn f(in self: Self) -> i32
}
@flat
struct S { a: i32 }
impl T for S {
    fn f(in self: Self) -> i64 { i64.from(self.a) }
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_SIG_MISMATCH",
        },
        {
            "sig_mismatch_needs",
            R"stria(
module main
trait T {
    fn f(in self: Self) -> i32
}
@flat
struct S { a: i32 }
impl T for S {
    fn f(in self: Self) -> i32 needs Alloc { self.a }
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_SIG_MISMATCH",
        },
        {
            "sig_mismatch_fails",
            R"stria(
module main
enum E { Bad }
trait T {
    fn f(in self: Self) -> i32
}
@flat
struct S { a: i32 }
impl T for S {
    fn f(in self: Self) -> i32 fails E { self.a }
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_SIG_MISMATCH",
        },
        {
            "duplicate_concrete_trait_impl",
            R"stria(
module main
trait T { fn f(in self: Self) -> i32 }
@flat
struct S { a: i32 }
impl T for S { fn f(in self: Self) -> i32 { self.a } }
impl T for S { fn f(in self: Self) -> i32 { self.a + 1 } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_OVERLAPPING_IMPL",
        },
        {
            "overlapping_generic_and_specialized_impl",
            R"stria(
module main
trait T { fn f(in self: Self) -> i32 }
@flat
struct Boxed[X: Plain] { v: X }
impl[X: Plain] T for Boxed[X] { fn f(in self: Self) -> i32 { 1 } }
impl T for Boxed[i32] { fn f(in self: Self) -> i32 { 2 } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_OVERLAPPING_IMPL",
        },
        {
            "duplicate_inherent_method",
            R"stria(
module main
@flat
struct S { a: i32 }
impl S { fn f(in self: Self) -> i32 { self.a } }
impl S { fn f(in self: Self) -> i32 { self.a + 1 } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_DUPLICATE_METHOD",
        },
        {
            "blanket_impl_rejected",
            R"stria(
module main
trait T { fn f(in self: Self) -> i32 }
impl[X] T for X { fn f(in self: Self) -> i32 { 0 } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_BLANKET_IMPL",
        },
        {
            "unsatisfied_fn_bound",
            R"stria(
module main
trait T { fn f(in self: Self) -> i32 }
@flat
struct NoImpl { a: i32 }
fn use_t[X: Plain + T](in x: X) -> i32 { X.f(in x) }
fn main() -> i32 {
    let n = NoImpl.{ a: 1 }
    use_t.[NoImpl](in n)
}
)stria",
            "E_SEMA_BOUND_VIOLATION",
        },
        {
            "unsatisfied_struct_bound",
            R"stria(
module main
trait T { fn f(in self: Self) -> i32 }
@flat
struct NoImpl { a: i32 }
@flat
struct Wrap[X: Plain + T] { v: X }
fn main() -> i32 {
    let _ = Wrap.[NoImpl].{ v: NoImpl.{ a: 1 } }
    0
}
)stria",
            "E_SEMA_BOUND_VIOLATION",
        },
        {
            "unsatisfied_conditional_impl_bound",
            R"stria(
module main
trait T { fn f(in self: Self) -> i32 }
@flat
struct NoImpl { a: i32 }
@flat
struct Boxed[X: Plain] { v: X }
impl[X: Plain + T] T for Boxed[X] { fn f(in self: Self) -> i32 { X.f(in self.v) } }
fn call_t[Y: Plain + T](in y: Y) -> i32 { Y.f(in y) }
fn main() -> i32 {
    let b = Boxed.[NoImpl].{ v: NoImpl.{ a: 1 } }
    call_t.[Boxed[NoImpl]](in b)
}
)stria",
            "E_SEMA_BOUND_VIOLATION",
        },
        {
            "unknown_bound_method_uninstantiated",
            R"stria(
module main
trait T { fn f(in self: Self) -> i32 }
fn bad_generic[X: Plain + T](in x: X) -> i32 {
    X.missing(in x)
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_UNKNOWN_BOUND_METHOD",
        },
        {
            "unknown_bound_method_even_if_concrete_has_it",
            R"stria(
module main
trait T { fn f(in self: Self) -> i32 }
@flat
struct S { a: i32 }
impl T for S { fn f(in self: Self) -> i32 { self.a } }
impl S { fn extra(in self: Self) -> i32 { self.a } }
fn bad_generic[X: Plain + T](in x: X) -> i32 {
    X.extra(in x)
}
fn main() -> i32 {
    let s = S.{ a: 1 }
    bad_generic.[S](in s)
}
)stria",
            "E_SEMA_UNKNOWN_BOUND_METHOD",
        },
        {
            "value_dot_method_rejected",
            R"stria(
module main
@flat
struct S { a: i32 }
impl S { fn inc(inout self: Self) -> i32 { self.a = self.a + 1
    self.a } }
fn main() -> i32 {
    var s = S.{ a: 1 }
    s.inc()
}
)stria",
            "E_SEMA_UNKNOWN_FIELD",
            "E_SEMA_NO_FIELD",
        },
        {
            "ambiguous_multi_bound_call",
            R"stria(
module main
trait A { fn foo(in self: Self) -> i32 }
trait B { fn foo(in self: Self) -> i32 }
fn run[T: Plain + A + B](in x: T) -> i32 { T.foo(in x) }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_AMBIGUOUS_TRAIT_METHOD",
        },
        {
            "ambiguous_concrete_trait_call",
            R"stria(
module main
trait A { fn foo(in self: Self) -> i32 }
trait B { fn foo(in self: Self) -> i32 }
@flat
struct S { v: i32 }
impl A for S { fn foo(in self: Self) -> i32 { self.v } }
impl B for S { fn foo(in self: Self) -> i32 { self.v + 1 } }
fn main() -> i32 {
    let s = S.{ v: 1 }
    S.foo(in s)
}
)stria",
            "E_SEMA_AMBIGUOUS_TRAIT_METHOD",
        },
        {
            "ambiguous_generic_trait_call",
            R"stria(
module main
trait A { fn foo(in self: Self) -> i32 }
trait B { fn foo(in self: Self) -> i32 }
@flat
struct Box[T: Plain] { v: T }
impl[T: Plain] A for Box[T] { fn foo(in self: Self) -> i32 { 1 } }
impl[T: Plain] B for Box[T] { fn foo(in self: Self) -> i32 { 2 } }
fn main() -> i32 {
    let b = Box.[i32].{ v: 1 }
    Box.foo(in b)
}
)stria",
            "E_SEMA_AMBIGUOUS_TRAIT_METHOD",
        },
        {
            "overlapping_inherent_impl",
            R"stria(
module main
@flat
struct Box[T: Plain] { v: T }
impl[T: Plain] Box[T] { fn tag(in self: Self) -> i32 { 1 } }
impl Box[i32] { fn tag(in self: Self) -> i32 { 2 } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_DUPLICATE_METHOD",
        },
        {
            "unconstrained_impl_param",
            R"stria(
module main
@flat
struct S { v: i32 }
impl[T: Plain] S { fn f(in self: Self) -> i32 { self.v } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_UNCONSTRAINED_IMPL_PARAM",
        },
        {
            "duplicate_method_in_trait",
            R"stria(
module main
trait Bad {
    fn f(in self: Self) -> i32
    fn f(in self: Self) -> i32
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_DUPLICATE_METHOD",
        },
        {
            "duplicate_method_in_same_impl",
            R"stria(
module main
@flat
struct S { v: i32 }
impl S {
    fn f(in self: Self) -> i32 { self.v }
    fn f(in self: Self) -> i32 { self.v }
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_DUPLICATE_METHOD",
        },
        {
            "generic_method_in_trait",
            R"stria(
module main
trait Bad {
    fn f[U: Plain](in self: Self, u: U) -> i32
}
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_GENERIC_METHOD",
        },
        {
            "uninstantiated_bound_inout_required",
            R"stria(
module main
trait Mut { fn bump(inout self: Self) -> i32 }
fn bad[T: Plain + Mut](x: T) -> i32 { T.bump(x) }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_INOUT_REQUIRED",
        },
        {
            "uninstantiated_bound_arity_mismatch",
            R"stria(
module main
trait Two { fn add(in self: Self, d: i32) -> i32 }
fn bad[T: Plain + Two](in x: T) -> i32 { T.add(in x) }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_CALL_ARITY",
        },
        {
            "uninstantiated_bound_missing_cap",
            R"stria(
module main
trait AllocOp { fn make(in self: Self) -> String needs Alloc }
fn bad[T: Plain + AllocOp](in x: T) -> String { T.make(in x) }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_MISSING_CAP",
        },
        {
            "uninstantiated_bound_unhandled_fail",
            R"stria(
module main
enum E { Bad }
trait Fallible { fn run(in self: Self) -> i32 fails E }
fn bad[T: Plain + Fallible](in x: T) -> i32 { T.run(in x) }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_UNHANDLED_FAIL",
        },
        {
            "uninstantiated_bound_generic_apply",
            R"stria(
module main
trait Op { fn run(in self: Self) -> i32 }
fn bad[T: Plain + Op](in x: T) -> i32 { T.run.[i32](in x) }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_GENERIC_ARITY",
        },
        {
            "uninstantiated_bound_move_into_in",
            R"stria(
module main
trait Read { fn read(in self: Self) -> i32 }
fn bad[T: Read](x: T) -> i32 { T.read(move x) }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_MOVE_INTO_IN",
        },
        {
            "alias_identity_blanket_impl",
            R"stria(
module main
type Identity[T] = T
trait Tr { fn f(in self: Self) -> i32 }
impl[T] Tr for Identity[T] { fn f(in self: Self) -> i32 { 0 } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_BLANKET_IMPL",
        },
        {
            "alias_box_coherence_overlap",
            R"stria(
module main
@flat
struct Box[T: Plain] { v: T }
type AliasBox[T: Plain] = Box[T]
trait Tr { fn f(in self: Self) -> i32 }
impl[T: Plain] Tr for Box[T] { fn f(in self: Self) -> i32 { 1 } }
impl[T: Plain] Tr for AliasBox[T] { fn f(in self: Self) -> i32 { 2 } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_OVERLAPPING_IMPL",
        },
        {
            "fn_type_sig_fallible_mismatch",
            R"stria(
module main
enum E { Bad }
trait Tr { fn apply(in self: Self, cb: fn(i32) -> i32) -> i32 }
@flat
struct S { v: i32 }
impl Tr for S { fn apply(in self: Self, cb: fn(i32) -> i32 fails E) -> i32 { let _ = cb
    self.v } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_TRAIT_SIG_MISMATCH",
        },
        {
            "polymorphic_recursion_cap",
            R"stria(
module main
@flat
struct Wrap[T: Plain] { v: T }
impl[T: Plain] Wrap[T] {
    fn spin(in self: Self) -> i32 {
        let next = Wrap.[Wrap[T]].{ v: self }
        Wrap.[Wrap[T]].spin(in next)
    }
}
fn main() -> i32 {
    let w = Wrap.[i32].{ v: 1 }
    Wrap.[i32].spin(in w)
}
)stria",
            "E_SEMA_GENERIC_RECURSION",
        },
        {
            "self_some_view_escape",
            R"stria(
module main
impl Option[Str] {
    fn leak() -> Self needs Alloc {
        let s = String.from_str("local")
        Self.Some(String.as_str(s))
    }
}
fn main() -> i32 needs Alloc {
    let _ = Option.[Str].leak()
    0
}
)stria",
            "E_SEMA_VIEW_ESCAPE",
        },
        {
            "alias_slice_of_u8_str_coherence",
            R"stria(
module main
type SliceOf[T] = view [T]
trait Tr { fn tag(in self: Self) -> i32 }
impl Tr for Str { fn tag(in self: Self) -> i32 { let _ = self
    1 } }
impl Tr for SliceOf[u8] { fn tag(in self: Self) -> i32 { let _ = self
    2 } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_OVERLAPPING_IMPL",
        },
        {
            "error_union_fn_coherence",
            R"stria(
module main
enum E1 { A }
enum E2 { B }
trait Tr { fn tag(in self: Self) -> i32 }
impl Tr for fn() fails E1 | E2 { fn tag(in self: Self) -> i32 { let _ = self
    1 } }
impl[E] Tr for fn() fails E1 | E { fn tag(in self: Self) -> i32 { let _ = self
    2 } }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_OVERLAPPING_IMPL",
        },
        {
            "uninstantiated_bound_try_without_fails",
            R"stria(
module main
enum ParseErr { Bad }
trait Parse { fn parse(s: Str) -> Self fails ParseErr }
fn bad[T: Parse](s: Str) -> T { T.parse(s)? }
fn main() -> i32 { 0 }
)stria",
            "E_SEMA_UNHANDLED_ERROR",
        },
        {
            "self_unknown_enum_variant",
            R"stria(
module main
enum Color { Red, Blue }
impl Color {
    fn bad() -> Self { Self.NoSuchVariant }
}
fn main() -> i32 {
    let _ = Color.bad()
    0
}
)stria",
            "E_SEMA_UNKNOWN_VARIANT",
        },
    };

    for (const auto& tc : cases) {
        const auto filePath = workRoot / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(filePath, tc.src)) << tc.name;
        const ProcResult chk = runCommand({compilerBin, "check", "--json", filePath.string()});
        EXPECT_NE(chk.exitCode, 0) << tc.name << " (" << compilerBin << ")\nstdout:\n"
                                   << chk.stdoutText << "\nstderr:\n"
                                   << chk.stderrText;
        EXPECT_TRUE(chk.stderrText.empty()) << tc.name << " stderr:\n" << chk.stderrText;
        const bool matchedDiag = hasJsonDiagCode(chk.stdoutText, tc.diagCode)
            || (tc.altDiagCode != nullptr && hasJsonDiagCode(chk.stdoutText, tc.altDiagCode));
        EXPECT_TRUE(matchedDiag) << tc.name << " expected " << tc.diagCode << "\nstdout:\n" << chk.stdoutText;
    }

    // Cross-module private inherent method and private trait rejection.
    const auto privMethodDir = workRoot / "priv_method";
    ASSERT_TRUE(StriaTest::writeTextFile(privMethodDir / "stria.toml", "name = \"pm\"\nentry = \"main\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(privMethodDir / "src" / "lib.stria", R"stria(
module lib
@flat
pub struct Box { v: i32 }
impl Box {
    fn secret(in self: Self) -> i32 { self.v }
}
)stria"));
    ASSERT_TRUE(StriaTest::writeTextFile(privMethodDir / "src" / "main.stria", R"stria(
module main
import lib as lib
fn main() -> i32 {
    let b = lib.Box.{ v: 1 }
    lib.Box.secret(in b)
}
)stria"));
    {
        const ProcResult chk = runCommand({compilerBin, "check", "--json", privMethodDir.string()});
        EXPECT_NE(chk.exitCode, 0) << "priv_method stdout:\n" << chk.stdoutText;
        EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;
        EXPECT_TRUE(hasJsonDiagCode(chk.stdoutText, "E_SEMA_PRIVATE_ITEM")) << chk.stdoutText;
    }

    const auto privTraitDir = workRoot / "priv_trait";
    ASSERT_TRUE(StriaTest::writeTextFile(privTraitDir / "stria.toml", "name = \"pt\"\nentry = \"main\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(privTraitDir / "src" / "lib.stria", R"stria(
module lib
trait Hidden {
    fn ping(in self: Self) -> i32
}
)stria"));
    ASSERT_TRUE(StriaTest::writeTextFile(privTraitDir / "src" / "main.stria", R"stria(
module main
import lib as lib
@flat
struct S { v: i32 }
impl lib.Hidden for S {
    fn ping(in self: Self) -> i32 { self.v }
}
fn main() -> i32 { 0 }
)stria"));
    {
        const ProcResult chk = runCommand({compilerBin, "check", "--json", privTraitDir.string()});
        EXPECT_NE(chk.exitCode, 0) << "priv_trait stdout:\n" << chk.stdoutText;
        EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;
        EXPECT_TRUE(hasJsonDiagCode(chk.stdoutText, "E_SEMA_PRIVATE_ITEM")) << chk.stdoutText;
    }

    // Cross-module coherence conflict: two modules implementing the same trait for the same type.
    const auto crossOverlapDir = workRoot / "cross_overlap";
    ASSERT_TRUE(StriaTest::writeTextFile(crossOverlapDir / "stria.toml", "name = \"co\"\nentry = \"main\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(crossOverlapDir / "src" / "lib.stria", R"stria(
module lib
pub trait Marker {
    pub fn id(in self: Self) -> i32
}
@flat
pub struct Thing { v: i32 }
impl Marker for Thing {
    pub fn id(in self: Self) -> i32 { self.v }
}
)stria"));
    ASSERT_TRUE(StriaTest::writeTextFile(crossOverlapDir / "src" / "main.stria", R"stria(
module main
import lib as lib
impl lib.Marker for lib.Thing {
    pub fn id(in self: Self) -> i32 { 99 }
}
fn main() -> i32 { 0 }
)stria"));
    {
        const ProcResult chk = runCommand({compilerBin, "check", "--json", crossOverlapDir.string()});
        EXPECT_NE(chk.exitCode, 0) << "cross_overlap stdout:\n" << chk.stdoutText;
        EXPECT_TRUE(chk.stderrText.empty()) << chk.stderrText;
        EXPECT_TRUE(hasJsonDiagCode(chk.stdoutText, "E_SEMA_OVERLAPPING_IMPL")) << chk.stdoutText;
    }
}

TEST(TraitsImplTest, StdTraitsUnitTestsPass)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const char* stdModules[] = {
        "traits.stria",
        "collections/hash_map.stria",
        "collections/hash_set.stria",
        "collections/btree_map.stria",
        "collections/btree_set.stria",
        "collections/binary_heap.stria",
        "math/scalar.stria",
        "math/trig.stria",
        "math/vec.stria",
        "math/quat.stria",
        "math/geom.stria",
        "math/mat.stria",
        "time/duration.stria",
        "net/addr.stria",
        "bigint.stria",
        "url.stria",
    };
    for (const char* mod : stdModules) {
        SCOPED_TRACE(mod);
        std::string stem(mod);
        if (stem.size() > 6 && stem.compare(stem.size() - 6, 6, ".stria") == 0) {
            stem.resize(stem.size() - 6);
        }
        const std::string modFilter = "std/" + stem + "::";
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        if (res.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
}

TEST(TraitsImplTest, CppCompilerPositiveAndStrictC11)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_traits_cpp_pos");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    struct ProgCase
    {
        const char* name;
        std::string_view src;
        std::string_view expected;
    };
    const ProgCase progs[] = {
        {"inherent", kInherentAndGenericImplProgram, "inherent-ok\n"},
        {"traits", kTraitsAndBoundsProgram, "traits-ok\n"},
        {"stdlib", kStdlibAdoptionProgram, "stdlib-ok\n"},
        {"edge", kEdgeCaseImplProgram, "edge-ok\n"},
    };
    for (const auto& pc : progs) {
        SCOPED_TRACE(pc.name);
        const auto srcPath = guard.path() / (std::string(pc.name) + ".stria");
        const auto cPath = guard.path() / (std::string(pc.name) + ".c");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, pc.src));

        const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", srcPath.string()});
        EXPECT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
        if (runRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
        EXPECT_EQ(runRes.stdoutText, pc.expected);

        const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
        EXPECT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), pc.expected, std::string("cpp_") + pc.name);
    }

    const auto crossDir = guard.path() / "cross_mod";
    ASSERT_TRUE(writeCrossModuleProject(crossDir));
    const ProcResult crossRun = runCommand({STRIA_BIN_PATH, "run", crossDir.string()});
    ASSERT_EQ(crossRun.exitCode, 0) << "stdout:\n" << crossRun.stdoutText << "\nstderr:\n" << crossRun.stderrText;
    EXPECT_TRUE(crossRun.stderrText.empty()) << crossRun.stderrText;
    EXPECT_EQ(crossRun.stdoutText, "cross-mod-ok\n");

    const auto crossC = guard.path() / "cross_mod.c";
    const ProcResult crossEmit = runCommand({STRIA_BIN_PATH, "emit-c", crossDir.string(), "-o", crossC.string()});
    ASSERT_EQ(crossEmit.exitCode, 0) << crossEmit.stderrText;
    EXPECT_TRUE(crossEmit.stderrText.empty()) << crossEmit.stderrText;
    compileAndRunStrictC11(crossC, guard.path(), "cross-mod-ok\n", "cpp_cross");
}

TEST(TraitsImplTest, CppCompilerNegativeCoherenceAndBounds)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_traits_cpp_neg");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);
    runNegativeSuite(STRIA_BIN_PATH, guard.path());
}

#if defined(__linux__) && defined(__x86_64__)

constexpr std::string_view kNativeTraitsAndImplProgram = R"stria(
module main

trait Eq {
    fn eq(in a: Self, in b: Self) -> bool
}

trait Hash {
    fn hash(in a: Self) -> u64
}

trait Accum {
    fn add_to(inout self: Self, delta: i32) -> i32
    fn add_view(inout self: Self, xs: view [i32]) -> i32
    fn read_val(in self: Self) -> i32
}

@flat
struct Counter {
    val: i32,
}

impl Counter {
    pub fn new(start: i32) -> Self {
        Self.{ val: start }
    }

    pub fn add(inout self: Self, delta: i32) -> i32 {
        self.val = self.val + delta
        self.val
    }

    pub fn add_twice(inout self: Self, delta: i32) -> i32 {
        let _ = Self.add(inout self, delta)
        Self.add(inout self, delta)
    }
}

impl Eq for Counter {
    fn eq(in a: Self, in b: Self) -> bool {
        a.val == b.val
    }
}

impl Hash for Counter {
    fn hash(in a: Self) -> u64 {
        u64.from(a.val) * 2654435761u64
    }
}

impl Accum for Counter {
    fn add_to(inout self: Self, delta: i32) -> i32 {
        Self.add(inout self, delta)
    }

    fn add_view(inout self: Self, xs: view [i32]) -> i32 {
        for i in 0usize..Slice.len(xs) {
            self.val = self.val + xs[i]
        }
        self.val
    }

    fn read_val(in self: Self) -> i32 {
        self.val
    }
}

@flat
struct FixedArray[T: Plain + ZeroValid, const N: usize] {
    data: [T; N],
}

impl[T: Plain + ZeroValid, const N: usize] FixedArray[T, N] {
    pub fn filled(v: T) -> Self {
        var out = Self.{ ..zeroed }
        for i in 0usize..N {
            out.data[i] = v
        }
        out
    }

    pub fn get_at(in self: Self, idx: usize) -> T {
        self.data[idx]
    }

    pub fn set_at(inout self: Self, idx: usize, v: T) {
        self.data[idx] = v
    }

    pub fn first_pair[U: Plain](in self: Self, tag: U) -> U {
        let _ = self.data[0usize]
        tag
    }
}

@flat
struct Boxed[T: Plain] {
    inner: T,
}

impl[T: Plain + Eq] Eq for Boxed[T] {
    fn eq(in a: Self, in b: Self) -> bool {
        T.eq(in a.inner, in b.inner)
    }
}

@flat
struct BoundPair[T: Plain + Eq] {
    left: T,
    right: T,
}

fn same_and_hash[T: Plain + Hash + Eq](in a: T, in b: T) -> u64 {
    if T.eq(in a, in b) {
        T.hash(in a)
    } else {
        0u64
    }
}

fn bump_all[T: Plain + Accum](inout x: T, d: i32, extra: view [i32]) -> i32 {
    let _ = T.add_to(inout x, d)
    let _ = T.add_view(inout x, extra)
    T.read_val(in x)
}

fn pair_matches[T: Plain + Eq](in p: BoundPair[T]) -> bool {
    T.eq(in p.left, in p.right)
}

fn main() -> i32 {
    var c1 = Counter.new(10)
    assert(Counter.add_twice(inout c1, 3) == 16)
    let extras = [2, 4]
    assert(bump_all.[Counter](inout c1, 5, Slice.as_view(extras)) == 27)

    let c2 = Counter.new(27)
    let c3 = Counter.new(99)
    assert(same_and_hash.[Counter](in c1, in c2) == Counter.hash(in c2))
    assert(same_and_hash.[Counter](in c1, in c3) == 0u64)

    let b1 = Boxed.[Counter].{ inner: c1 }
    let b2 = Boxed.[Counter].{ inner: c2 }
    assert(Boxed.[Counter].eq(in b1, in b2))

    let bp = BoundPair.[Counter].{ left: c1, right: c2 }
    assert(pair_matches.[Counter](in bp))

    var arr = FixedArray.[i32, 4usize].filled(7)
    FixedArray.set_at(inout arr, 2usize, 30)
    assert(FixedArray.get_at(in arr, 0usize) == 7)
    assert(FixedArray.get_at(in arr, 2usize) == 30)
    assert(FixedArray.first_pair.[i64](in arr, 99i64) == 99i64)

    io.println("native-traits-ok")
    0
}
)stria";

constexpr std::string_view kNativeStdlibProgram = R"stria(
module main

import std/traits as traits
import std/math/vec as vec
import std/math/mat as mat
import std/math/scalar as scalar
import std/time/duration as duration
import std/net/addr as addr

@flat
struct UserKey {
    id: u32,
    gen: u32,
}

impl traits.Eq for UserKey {
    pub fn eq(in a: Self, in b: Self) -> bool {
        (a.id == b.id) and (a.gen == b.gen)
    }
}

impl traits.Hash for UserKey {
    pub fn hash(in a: Self) -> u64 {
        (u64.from(a.id) << 32u64) | u64.from(a.gen)
    }
}

impl traits.Ord for UserKey {
    pub fn cmp(in a: Self, in b: Self) -> i32 {
        if a.id < b.id {
            -1
        } else if a.id > b.id {
            1
        } else if a.gen < b.gen {
            -1
        } else if a.gen > b.gen {
            1
        } else {
            0
        }
    }
}

fn keys_equal[T: Plain + traits.Eq](in a: T, in b: T) -> bool {
    T.eq(in a, in b)
}

fn main() -> i32 needs Alloc {
    assert(i32.eq(7, 7))
    assert(!i32.eq(7, 8))
    assert(i32.cmp(3, 9) < 0)
    let sa = String.from_str("alpha")
    let sb = String.from_str("alpha")
    let sc = String.from_str("beta")
    assert(String.eq(in sa, in sb))
    assert(String.hash(in sa) == String.hash(in sb))
    assert(String.cmp(in sa, in sc) < 0)

    let k1 = UserKey.{ id: 1u32, gen: 2u32 }
    let k2 = UserKey.{ id: 1u32, gen: 2u32 }
    let k3 = UserKey.{ id: 2u32, gen: 0u32 }
    assert(keys_equal.[UserKey](in k1, in k2))
    assert(UserKey.hash(in k1) == UserKey.hash(in k2))
    assert(UserKey.cmp(in k1, in k3) < 0)

    let v2 = vec.Vec2.add(vec.Vec2.[f32].new(1.0f32, 2.0f32), vec.Vec2.[f32].new(3.0f32, 4.0f32))
    assert(scalar.approx_eq.[f32](vec.Vec2.dot(v2, vec.Vec2.[f32].new(1.0f32, 1.0f32)), 10.0f32, 1.0e-5f32))
    let v2i = vec.Vec2i.add(vec.Vec2i.new(3, 4), vec.Vec2i.new(-1, 6))
    assert(vec.Vec2i.eq(in v2i, in vec.Vec2i.new(2, 10)))
    let c3 = vec.Vec3.cross(vec.Vec3.[f32].new(1.0f32, 0.0f32, 0.0f32), vec.Vec3.[f32].new(0.0f32, 1.0f32, 0.0f32))
    assert(scalar.approx_eq.[f32](c3.z, 1.0f32, 1.0e-5f32))
    let m4 = mat.Mat4.mul(mat.Mat4.[f32].identity(), mat.Mat4.[f32].translate(vec.Vec3.[f32].new(5.0f32, -2.0f32, 1.0f32)))
    let p4 = mat.Mat4.mul_vec(m4, vec.Vec4.[f32].new(1.0f32, 2.0f32, 3.0f32, 1.0f32))
    assert(scalar.approx_eq.[f32](p4.x, 6.0f32, 1.0e-5f32))
    assert(scalar.approx_eq.[f32](p4.y, 0.0f32, 1.0e-5f32))
    assert(scalar.approx_eq.[f32](p4.z, 4.0f32, 1.0e-5f32))

    var mg = mat.Mat.[f64, 2usize, 2usize].{ ..zeroed }
    mat.Mat.set(inout mg, 0usize, 1usize, 9.5)
    assert(scalar.approx_eq.[f64](mat.Mat.get(mg, 0usize, 1usize), 9.5, 1.0e-12))

    assert(scalar.approx_eq.[f64](scalar.lerp.[f64](10.0, 20.0, 0.25), 12.5, 1.0e-12))
    assert(scalar.clamp_ord.[i32](15, 0, 10) == 10)
    assert(scalar.approx_eq.[f32](scalar.hypot.[f32](3.0f32, 4.0f32), 5.0f32, 1.0e-5f32))
    assert(duration.Duration.cmp(in duration.Duration.from_millis(50u64), in duration.Duration.from_secs(1u64)) < 0)
    assert(addr.SocketAddrV4.eq(in addr.SocketAddrV4.localhost(80u16), in addr.SocketAddrV4.new(addr.IpV4.loopback(), 80u16)))

    io.println("native-stdlib-ok")
    0
}
)stria";

TEST(TraitsImplTest, SelfHostC11PositiveAndNegativeParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto bins = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(bins.has_value()) << bins.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", bins->stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_traits_gen2");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    struct ProgCase
    {
        const char* name;
        std::string_view src;
        std::string_view expected;
    };
    const ProgCase progs[] = {
        {"inherent", kInherentAndGenericImplProgram, "inherent-ok\n"},
        {"traits", kTraitsAndBoundsProgram, "traits-ok\n"},
        {"stdlib", kStdlibAdoptionProgram, "stdlib-ok\n"},
        {"edge", kEdgeCaseImplProgram, "edge-ok\n"},
    };
    for (const auto& pc : progs) {
        SCOPED_TRACE(pc.name);
        const auto srcPath = guard.path() / (std::string(pc.name) + ".stria");
        const auto cPath = guard.path() / (std::string(pc.name) + "_gen2.c");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, pc.src));

        const ProcResult emitRes =
            runCommand({bins->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
        EXPECT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
        if (emitRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
        compileAndRunStrictC11(cPath, guard.path(), pc.expected, std::string("gen2_") + pc.name);
    }

    const auto crossDir = guard.path() / "cross_mod";
    ASSERT_TRUE(writeCrossModuleProject(crossDir));
    const auto crossC = guard.path() / "cross_gen2.c";
    const ProcResult crossEmit =
        runCommand({bins->native.string(), "emit-c", crossDir.string(), "-o", crossC.string()});
    ASSERT_EQ(crossEmit.exitCode, 0) << "stdout:\n" << crossEmit.stdoutText << "\nstderr:\n" << crossEmit.stderrText;
    EXPECT_TRUE(crossEmit.stderrText.empty()) << crossEmit.stderrText;
    compileAndRunStrictC11(crossC, guard.path(), "cross-mod-ok\n", "gen2_cross");

    runNegativeSuite(bins->native.string(), guard.path() / "neg");
}

TEST(TraitsImplTest, SelfHostNativeBackendParity)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto bins = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(bins.has_value()) << bins.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", bins->stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_traits_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    struct ProgCase
    {
        const char* name;
        std::string_view src;
        std::string_view expected;
    };
    const ProgCase progs[] = {
        {"native_traits", kNativeTraitsAndImplProgram, "native-traits-ok\n"},
        {"native_stdlib", kNativeStdlibProgram, "native-stdlib-ok\n"},
    };
    for (const auto& pc : progs) {
        SCOPED_TRACE(pc.name);
        const auto srcPath = guard.path() / (std::string(pc.name) + ".stria");
        const auto binPath = guard.path() / (std::string(pc.name) + "_native");
        ASSERT_TRUE(StriaTest::writeTextFile(srcPath, pc.src));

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

    const auto crossDir = guard.path() / "cross_mod";
    ASSERT_TRUE(writeCrossModuleProject(crossDir));
    const auto crossBin = guard.path() / "cross_native";
    const ProcResult crossBuild =
        runCommand({bins->native.string(), "build-native", crossDir.string(), "-o", crossBin.string()});
    ASSERT_EQ(crossBuild.exitCode, 0) << "stdout:\n" << crossBuild.stdoutText << "\nstderr:\n" << crossBuild.stderrText;
    EXPECT_TRUE(crossBuild.stderrText.empty()) << crossBuild.stderrText;

    const ProcResult crossRun = runCommand({crossBin.string()});
    ASSERT_EQ(crossRun.exitCode, 0) << "stdout:\n" << crossRun.stdoutText << "\nstderr:\n" << crossRun.stderrText;
    EXPECT_TRUE(crossRun.stderrText.empty()) << crossRun.stderrText;
    EXPECT_EQ(crossRun.stdoutText, "cross-mod-ok\n");
}

#endif // defined(__linux__) && defined(__x86_64__)

} // namespace TraitsImplDetail
