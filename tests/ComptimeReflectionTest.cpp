// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace ComptimeReflectionTestDetail {

using StriaTest::EnvOverride;
using StriaTest::makeUniqueTempDir;
using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::runCommandWithEnv;
using StriaTest::ScopedSetEnv;
using StriaTest::TempDirGuard;

std::string readFileBytes(const std::filesystem::path& path)
{
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        return {};
    }
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

void collectCompilerBinaries(std::vector<std::string>& outBins)
{
    outBins.clear();
    outBins.emplace_back(STRIA_BOOTSTRAP_BIN_PATH);
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    outBins.push_back(selfHost->native.string());
#else
    if (std::filesystem::exists(STRIA_SELFHOST_BIN_PATH)) {
        outBins.emplace_back(STRIA_SELFHOST_BIN_PATH);
    }
#endif
}

const std::string kAttrsSrc = R"STRIA(module attrs

@attr
pub struct Skip {}

@attr
pub struct Tag {
    label: Str,
}

pub enum Severity {
    Low,
    High,
}

@flat
pub struct Vec2i {
    x: i32,
    y: i32,
}

@attr
pub struct Meta {
    name: Str,
    weight: i32 = 7,
    sev: Severity = Severity.Low,
    offset: Vec2i = Vec2i.{ x: 1, y: 2 },
    embedded: Str = "",
}

@attr
struct PrivateOnly {
    code: u32,
}
)STRIA";

const std::string kModASrc = R"STRIA(module mod_a

pub struct Item {
    x: i32,
}
)STRIA";

const std::string kModBSrc = R"STRIA(module mod_b

pub struct Item {
    x: i32,
}
)STRIA";

const std::string kReflectMainSrc = R"STRIA(module main

import attrs
import mod_a
import mod_b

type TagAlias = attrs.Tag

@attrs.Tag(label = "user_a")
@attrs.Tag(label = "user_b")
@attrs.Meta(name = "user_rec", sev = attrs.Severity.High, offset = attrs.Vec2i.{ x: 3, y: 4 }, embedded = @embed_str("embedded.txt"))
pub struct User {
    @attrs.Tag(label = "f_flag")
    flag: u8,
    @attrs.Skip
    @attrs.Skip()
    id: u64,
    count: i32,
    @attrs.Meta(name = "f_title", weight = 99)
    title: String,
}

@attrs.Skip
@attrs.Skip()
@attrs.Meta(name = "zeroed_meta", offset = attrs.Vec2i.{ x: 5, ..zeroed })
pub struct MultiSkipped {
    v: i32,
}

pub struct Empty {}

pub struct PairHolder {
    a: Vec[mod_a.Item],
    b: Vec[mod_b.Item],
}

struct Secret {
    code: i32,
    enabled: bool,
}

@attrs.Tag(label = "generic_box")
pub struct Box[T] {
    @attrs.Tag(label = "inner_val")
    val: T,
}

@attrs.Tag(label = "entities_tbl")
pub table Entities {
    @attrs.Tag(label = "col_hp")
    hp: i32,
    cold score: f64,
}

@attrs.Tag(label = "msg_enum")
pub enum Message {
    @attrs.Tag(label = "var_quit")
    Quit,
    @attrs.Skip
    Move(i32, i32),
    Write(String),
}

pub enum Color {
    Red,
    Green,
    Blue,
}

@attrs.Tag(label = "gen_choice")
pub enum Choice[T] {
    @attrs.Tag(label = "choice_empty")
    Empty,
    Full(T),
}

const USER_HAS_TAG: bool = has_attr.[User, attrs.Tag]()
const SECRET_HAS_TAG: bool = has_attr.[Secret, attrs.Tag]()
const ENTITIES_HAS_TAG: bool = has_attr.[Entities, attrs.Tag]()
const MSG_HAS_TAG: bool = has_attr.[Message, attrs.Tag]()
const COLOR_HAS_TAG: bool = has_attr.[Color, attrs.Tag]()
const BOX_HAS_TAG: bool = has_attr.[Box[i32], attrs.Tag]()
const CHOICE_HAS_TAG: bool = has_attr.[Choice[i64], attrs.Tag]()
const ALIAS_HAS_TAG: bool = has_attr.[User, TagAlias]()
const USER_TAG_COUNT: usize = Slice.len(attrs_of.[User, attrs.Tag]())
const ID_SKIP_COUNT: usize = Slice.len(field_attrs_of.[User, attrs.Skip]("id"))
const QUIT_TAG_COUNT: usize = Slice.len(variant_attrs_of.[Message, attrs.Tag]("Quit"))
const TITLE_FIELD: Str = "title"

static_assert(USER_HAS_TAG)
static_assert(!SECRET_HAS_TAG)
static_assert(ENTITIES_HAS_TAG)
static_assert(MSG_HAS_TAG)
static_assert(!COLOR_HAS_TAG)
static_assert(BOX_HAS_TAG)
static_assert(CHOICE_HAS_TAG)
static_assert(ALIAS_HAS_TAG)
static_assert(USER_TAG_COUNT == 2usize)
static_assert(ID_SKIP_COUNT == 2usize)
static_assert(QUIT_TAG_COUNT == 1usize)
static_assert(has_attr.[User, attrs.Meta]())
static_assert(!has_attr.[User, attrs.Skip]())
static_assert(has_attr.[Box[i32], attrs.Tag]())
static_assert(Slice.len(fields_of.[User]()) == 4usize)
static_assert(Slice.len(fields_of.[Empty]()) == 0usize)
static_assert(Slice.len(fields_of.[Entities]()) == 2usize)
static_assert(Slice.len(variants_of.[Message]()) == 3usize)
static_assert(Slice.len(attrs_of.[User, attrs.Tag]()) == 2usize)
static_assert(Slice.len(field_attrs_of.[User, attrs.Skip]("id")) == 2usize)
static_assert(Slice.len(variant_attrs_of.[Message, attrs.Tag]("Quit")) == 1usize)

fn pure_has_tag() -> i32 {
    if has_attr.[User, attrs.Tag]() and (!has_attr.[Secret, attrs.Tag]()) {
        11
    } else {
        0
    }
}

fn pure_field_metrics() -> usize {
    let fs = fields_of.[User]()
    Slice.len(fs) + fs[1usize].size + fs[2usize].align
}

fn describe[T]() -> String needs Alloc {
    var out = String.new()
    let has_t = has_attr.[T, attrs.Tag]()
    if has_t {
        let tags = attrs_of.[T, attrs.Tag]()
        String.push_str(inout out, "tags=")
        let tn = Slice.len(tags)
        for i in 0usize..tn {
            if i > 0usize {
                String.push_str(inout out, ",")
            }
            String.push_str(inout out, tags[i].label)
        }
    } else {
        String.push_str(inout out, "tags=none")
    }
    String.push_str(inout out, "|fields=")
    let fs: view [FieldInfo] = fields_of.[T]()
    let fn_len = Slice.len(fs)
    for i in 0usize..fn_len {
        let f: FieldInfo = fs[i]
        if i > 0usize {
            String.push_str(inout out, ";")
        }
        let entry = String.fmt(
            "{}:{}:{}:{}:{}:{}",
            f.name,
            f.type_name,
            f.offset,
            f.size,
            f.align,
            if f.is_pub { "pub" } else { "priv" },
        )
        String.push_str(inout out, String.as_str(entry))
    }
    out
}

fn format_variants[T]() -> String needs Alloc {
    var out = String.new()
    let vs: view [VariantInfo] = variants_of.[T]()
    let vn = Slice.len(vs)
    for i in 0usize..vn {
        let v: VariantInfo = vs[i]
        if i > 0usize {
            String.push_str(inout out, ";")
        }
        let entry = String.fmt(
            "{}:{}:{}:{}:{}",
            v.name,
            v.tag,
            v.payload_type_name,
            v.payload_size,
            if v.has_payload { "pay" } else { "unit" },
        )
        String.push_str(inout out, String.as_str(entry))
    }
    out
}

fn main() -> i32 needs Alloc {
    // Verify for-in iteration and struct-pattern destructuring over fields_of.[User]().
    var field_count: usize = 0usize
    var off_sum: usize = 0usize
    for FieldInfo { name, offset, size, .. } in fields_of.[User]() {
        assert(Slice.len(name) > 0usize)
        assert(size > 0usize)
        off_sum = off_sum + offset
        field_count = field_count + 1usize
    }
    assert(field_count == 4usize)
    assert(off_sum > 0usize)

    // Verify empty struct reflection table.
    let efs = fields_of.[Empty]()
    assert(Slice.len(efs) == 0usize)
    for _ in fields_of.[Empty]() {
        assert(false)
    }

    // Verify recursive canonical type_id distinguishes Vec[mod_a.Item] from Vec[mod_b.Item].
    let pfs = fields_of.[PairHolder]()
    assert(Slice.len(pfs) == 2usize)
    assert(pfs[0usize].type_id != pfs[1usize].type_id)

    let ufs = fields_of.[User]()
    assert(ufs[0usize].offset == offset_of.[User, flag]())
    assert(ufs[1usize].offset == offset_of.[User, id]())
    assert(ufs[2usize].offset == offset_of.[User, count]())
    assert(ufs[3usize].offset == offset_of.[User, title]())
    assert(ufs[0usize].size == size_of.[u8]())
    assert(ufs[1usize].size == size_of.[u64]())
    assert(ufs[1usize].align == align_of.[u64]())
    assert(ufs[0usize].type_id != 0u64)
    assert(ufs[0usize].type_id != ufs[1usize].type_id)

    let bi32_fs = fields_of.[Box[i32]]()
    let bf64_fs = fields_of.[Box[f64]]()
    assert(bi32_fs[0usize].type_id == ufs[2usize].type_id)
    assert(bi32_fs[0usize].type_id != bf64_fs[0usize].type_id)

    let d_user = describe.[User]()
    let d_secret = describe.[Secret]()
    let d_box = describe.[Box[f64]]()
    let d_ent = describe.[Entities]()
    io.println(String.as_str(d_user))
    io.println(String.as_str(d_secret))
    io.println(String.as_str(d_box))
    io.println(String.as_str(d_ent))

    let v_msg = format_variants.[Message]()
    let v_color = format_variants.[Color]()
    let v_choice = format_variants.[Choice[i64]]()
    io.println(String.as_str(v_msg))
    io.println(String.as_str(v_color))
    io.println(String.as_str(v_choice))

    // Verify attrs_of, field_attrs_of, and variant_attrs_of payloads.
    let metas = attrs_of.[User, attrs.Meta]()
    assert(Slice.len(metas) == 1usize)
    let m0 = metas[0usize]
    let meta_line = String.fmt(
        "meta={}:{}:{}:{}:{}",
        m0.name,
        m0.weight,
        m0.offset.x,
        m0.offset.y,
        m0.embedded,
    )
    io.println(String.as_str(meta_line))
    let sev_ok = match m0.sev {
        .High => true,
        .Low => false,
    }
    assert(sev_ok)

    let zmetas = attrs_of.[MultiSkipped, attrs.Meta]()
    assert(Slice.len(zmetas) == 1usize)
    assert(zmetas[0usize].offset.x == 5)
    assert(zmetas[0usize].offset.y == 0)
    let mskips = attrs_of.[MultiSkipped, attrs.Skip]()
    assert(Slice.len(mskips) == 2usize)

    let skip_empty = attrs_of.[User, attrs.Skip]()
    assert(Slice.len(skip_empty) == 0usize)
    let count_empty = field_attrs_of.[User, attrs.Tag]("count")
    assert(Slice.len(count_empty) == 0usize)
    let write_empty = variant_attrs_of.[Message, attrs.Tag]("Write")
    assert(Slice.len(write_empty) == 0usize)

    let id_skips = field_attrs_of.[User, attrs.Skip]("id")
    assert(Slice.len(id_skips) == 2usize)

    let title_metas = field_attrs_of.[User, attrs.Meta](TITLE_FIELD)
    assert(Slice.len(title_metas) == 1usize)
    assert(title_metas[0usize].weight == 99)
    assert(title_metas[0usize].offset.x == 1)

    let hp_tags = field_attrs_of.[Entities, attrs.Tag]("hp")
    assert(Slice.len(hp_tags) == 1usize)
    let box_field_tags = field_attrs_of.[Box[i32], attrs.Tag]("val")
    assert(Slice.len(box_field_tags) == 1usize)

    let quit_tags = variant_attrs_of.[Message, attrs.Tag]("Quit")
    assert(Slice.len(quit_tags) == 1usize)
    let move_skips = variant_attrs_of.[Message, attrs.Skip]("Move")
    assert(Slice.len(move_skips) == 1usize)
    let choice_tags = variant_attrs_of.[Choice[i64], attrs.Tag]("Empty")
    assert(Slice.len(choice_tags) == 1usize)

    let pure_line = String.fmt(
        "pure={}:{}:{}:{}:{}",
        pure_has_tag(),
        pure_field_metrics(),
        USER_TAG_COUNT,
        ID_SKIP_COUNT,
        QUIT_TAG_COUNT,
    )
    io.println(String.as_str(pure_line))

    let summary = String.fmt(
        "extra={}:{}:{}:{}:{}:{}:{}",
        hp_tags[0usize].label,
        box_field_tags[0usize].label,
        quit_tags[0usize].label,
        choice_tags[0usize].label,
        Slice.len(id_skips),
        Slice.len(move_skips),
        if USER_HAS_TAG and (!SECRET_HAS_TAG) { "ok" } else { "bad" },
    )
    io.println(String.as_str(summary))
    0
}
)STRIA";

TEST(ComptimeReflectionTest, FieldsVariantsAttrsAndGenericDescribeParity)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_comptime_reflect"));
    ASSERT_FALSE(tmp.path().empty());

    const auto attrsPath = tmp.path() / "attrs.stria";
    const auto mainPath = tmp.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(attrsPath, kAttrsSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "mod_a.stria", kModASrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "mod_b.stria", kModBSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "embedded.txt", "embed_ok"));
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kReflectMainSrc));

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    std::string expectedStdout;

    for (size_t bi = 0; bi < bins.size(); ++bi) {
        const std::string& bin = bins[bi];
        SCOPED_TRACE("emit_c compiler=" + bin);

        const ProcResult chk = runCommand({bin, "check", "--no-cache", mainPath.string()});
        ASSERT_EQ(chk.exitCode, 0) << chk.stderrText << chk.stdoutText;

        const auto cPath = tmp.path() / ("reflect_" + std::to_string(bi) + ".c");
        const ProcResult emitC = runCommand({bin, "emit-c", mainPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << emitC.stderrText << emitC.stdoutText;

        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            SCOPED_TRACE("cc=" + cc);
            const auto exePath = tmp.path() / ("reflect_c_" + std::to_string(bi) + "_" + std::to_string(ci));
            const ProcResult ccRes = runCommand({cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
                                                 cPath.string(), "-o", exePath.string(), "-lm"});
            ASSERT_EQ(ccRes.exitCode, 0) << ccRes.stderrText << ccRes.stdoutText;

            const ProcResult runRes = runCommand({exePath.string()});
            ASSERT_EQ(runRes.exitCode, 0) << runRes.stderrText << runRes.stdoutText;
            if (expectedStdout.empty()) {
                expectedStdout = runRes.stdoutText;
            } else {
                EXPECT_EQ(runRes.stdoutText, expectedStdout);
            }
        }
    }

    EXPECT_NE(expectedStdout.find("tags=user_a,user_b|fields=flag:u8:"), std::string::npos) << expectedStdout;
    EXPECT_NE(expectedStdout.find("tags=none|fields=code:i32:"), std::string::npos) << expectedStdout;
    EXPECT_NE(expectedStdout.find("tags=generic_box|fields=val:f64:0:8:8:pub"), std::string::npos) << expectedStdout;
    EXPECT_NE(expectedStdout.find("tags=entities_tbl|fields=hp:i32:0:4:4:pub;score:f64:0:8:8:pub"), std::string::npos)
        << expectedStdout;
    EXPECT_NE(expectedStdout.find("Quit:0::0:unit;Move:1:(i32, i32):8:pay;Write:2:String:24:pay"), std::string::npos)
        << expectedStdout;
    EXPECT_NE(expectedStdout.find("Red:0::0:unit;Green:1::0:unit;Blue:2::0:unit"), std::string::npos) << expectedStdout;
    EXPECT_NE(expectedStdout.find("Empty:0::0:unit;Full:1:i64:8:pay"), std::string::npos) << expectedStdout;
    EXPECT_NE(expectedStdout.find("meta=user_rec:7:3:4:embed_ok"), std::string::npos) << expectedStdout;
    EXPECT_NE(expectedStdout.find("pure=11:16:2:2:1"), std::string::npos) << expectedStdout;
    EXPECT_NE(expectedStdout.find("extra=col_hp:inner_val:var_quit:choice_empty:2:1:ok"), std::string::npos)
        << expectedStdout;

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    {
        const auto selfHost = StriaTest::ensureSelfHostNative();
        ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
        const std::string stdDirStr = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
        const std::vector<EnvOverride> emptyPathEnv = {
            {"PATH", std::string("")},
            {"STRIA_STD_DIR", stdDirStr},
        };

        // Verify static ELF64 build-native under empty PATH and repeated-run byte determinism.
        const auto natBin1 = tmp.path() / "reflect_native_1";
        const auto natBin2 = tmp.path() / "reflect_native_2";
        const ProcResult bn1 = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", mainPath.string(), "-o", natBin1.string()},
            emptyPathEnv);
        ASSERT_EQ(bn1.exitCode, 0) << bn1.stderrText << bn1.stdoutText;
        const ProcResult bn2 = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", mainPath.string(), "-o", natBin2.string()},
            emptyPathEnv);
        ASSERT_EQ(bn2.exitCode, 0) << bn2.stderrText << bn2.stdoutText;
        EXPECT_EQ(readFileBytes(natBin1), readFileBytes(natBin2));

        const ProcResult runN1 = runCommand({natBin1.string()});
        ASSERT_EQ(runN1.exitCode, 0) << runN1.stderrText << runN1.stdoutText;
        EXPECT_EQ(runN1.stdoutText, expectedStdout);

        // Verify -g debug static ELF64 build-native execution.
        const auto dbgBin = tmp.path() / "reflect_native_dbg";
        const ProcResult bnDbg = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", "-g", mainPath.string(), "-o", dbgBin.string()},
            emptyPathEnv);
        ASSERT_EQ(bnDbg.exitCode, 0) << bnDbg.stderrText << bnDbg.stdoutText;
        const ProcResult runDbg = runCommand({dbgBin.string()});
        ASSERT_EQ(runDbg.exitCode, 0) << runDbg.stderrText << runDbg.stdoutText;
        EXPECT_EQ(runDbg.stdoutText, expectedStdout);

        // Verify --link c dynamic ELF64 build-native execution (patches rodata_ptr_relocs in dynamic image).
        const auto dynBin = tmp.path() / "reflect_native_dyn";
        const ProcResult bnDyn = runCommand({selfHost->native.string(), "build-native", "--no-cache", "--link", "c",
                                             mainPath.string(), "-o", dynBin.string()});
        ASSERT_EQ(bnDyn.exitCode, 0) << bnDyn.stderrText << bnDyn.stdoutText;
        const ProcResult runDyn = runCommand({dynBin.string()});
        ASSERT_EQ(runDyn.exitCode, 0) << runDyn.stderrText << runDyn.stdoutText;
        EXPECT_EQ(runDyn.stdoutText, expectedStdout);
    }
#endif
}

TEST(ComptimeReflectionTest, NegativeDiagnosticsParity)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_comptime_reflect_neg"));
    ASSERT_FALSE(tmp.path().empty());

    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "attrs.stria", kAttrsSrc));

    struct NegCase
    {
        const char* name;
        const char* expectedCode;
        const char* source;
    };

    const std::vector<NegCase> cases = {
        {"fields_of_i32", "E_SEMA_REFLECT_TARGET", "module neg\nfn main() -> i32 { let _ = fields_of.[i32]()\n 0 }\n"},
        {"fields_of_enum", "E_SEMA_REFLECT_TARGET",
         "module neg\nenum E { A }\nfn main() -> i32 { let _ = fields_of.[E]()\n 0 }\n"},
        {"fields_of_str", "E_SEMA_REFLECT_TARGET", "module neg\nfn main() -> i32 { let _ = fields_of.[Str]()\n 0 }\n"},
        {"fields_of_opaque", "E_SEMA_REFLECT_TARGET",
         "module neg\n@opaque struct Oq { x: i32 }\nfn main() -> i32 { let _ = fields_of.[Oq]()\n 0 }\n"},
        {"fields_of_packed_bitfield", "E_SEMA_REFLECT_TARGET",
         "module neg\n@packed struct Pkt { a: u4, b: u4 }\nfn main() -> i32 { let _ = fields_of.[Pkt]()\n 0 }\n"},
        {"variants_of_struct", "E_SEMA_REFLECT_TARGET",
         "module neg\nstruct S { x: i32 }\nfn main() -> i32 { let _ = variants_of.[S]()\n 0 }\n"},
        {"variants_of_i32", "E_SEMA_REFLECT_TARGET",
         "module neg\nfn main() -> i32 { let _ = variants_of.[i32]()\n 0 }\n"},
        {"attrs_of_i32", "E_SEMA_REFLECT_TARGET",
         "module neg\n@attr struct Tag { s: Str }\nfn main() -> i32 { let _ = attrs_of.[i32, Tag]()\n 0 }\n"},
        {"attrs_of_non_attr", "E_SEMA_NOT_ATTR_STRUCT",
         "module neg\nstruct Plain { s: Str }\nstruct S { x: i32 }\nfn main() -> i32 { let _ = attrs_of.[S, Plain]()\n "
         "0 }\n"},
        {"has_attr_i32", "E_SEMA_REFLECT_TARGET",
         "module neg\n@attr struct Tag { s: Str }\nfn main() -> i32 { let _ = has_attr.[i32, Tag]()\n 0 }\n"},
        {"has_attr_non_attr", "E_SEMA_NOT_ATTR_STRUCT",
         "module neg\nstruct Plain { s: Str }\nstruct S { x: i32 }\nfn main() -> i32 { let _ = has_attr.[S, Plain]()\n "
         "0 }\n"},
        {"field_attrs_of_non_attr", "E_SEMA_NOT_ATTR_STRUCT",
         "module neg\nstruct Plain { s: Str }\nstruct S { x: i32 }\nfn main() -> i32 { let _ = field_attrs_of.[S, "
         "Plain](\"x\")\n 0 }\n"},
        {"field_attrs_of_enum", "E_SEMA_REFLECT_TARGET",
         "module neg\n@attr struct Tag { s: Str }\nenum E { A }\nfn main() -> i32 { let _ = field_attrs_of.[E, "
         "Tag](\"A\")\n 0 }\n"},
        {"field_attrs_of_unknown_field", "E_SEMA_UNKNOWN_FIELD",
         "module neg\n@attr struct Tag { s: Str }\nstruct S { x: i32 }\nfn main() -> i32 { let _ = field_attrs_of.[S, "
         "Tag](\"missing\")\n 0 }\n"},
        {"field_attrs_of_non_const_name", "E_SEMA_CONST_EXPR",
         "module neg\n@attr struct Tag { s: Str }\nstruct S { x: i32 }\nfn rt() -> Str { \"x\" }\nfn main() -> i32 { "
         "let _ = field_attrs_of.[S, Tag](rt())\n 0 }\n"},
        {"field_attrs_of_wrong_arg_type", "E_SEMA_TYPE_MISMATCH",
         "module neg\n@attr struct Tag { s: Str }\nstruct S { x: i32 }\nfn main() -> i32 { let _ = field_attrs_of.[S, "
         "Tag](123)\n 0 }\n"},
        {"variant_attrs_of_struct", "E_SEMA_REFLECT_TARGET",
         "module neg\n@attr struct Tag { s: Str }\nstruct S { x: i32 }\nfn main() -> i32 { let _ = "
         "variant_attrs_of.[S, Tag](\"x\")\n 0 }\n"},
        {"variant_attrs_of_unknown_variant", "E_SEMA_UNKNOWN_VARIANT",
         "module neg\n@attr struct Tag { s: Str }\nenum E { A }\nfn main() -> i32 { let _ = variant_attrs_of.[E, "
         "Tag](\"B\")\n 0 }\n"},
        {"variant_attrs_of_non_const_name", "E_SEMA_CONST_EXPR",
         "module neg\n@attr struct Tag { s: Str }\nenum E { A }\nfn rt() -> Str { \"A\" }\nfn main() -> i32 { let _ = "
         "variant_attrs_of.[E, Tag](rt())\n 0 }\n"},
        {"fields_of_arity_gen", "E_SEMA_GENERIC_ARITY",
         "module neg\nstruct S { x: i32 }\nfn main() -> i32 { let _ = fields_of.[S, S]()\n 0 }\n"},
        {"attrs_of_arity_gen", "E_SEMA_GENERIC_ARITY",
         "module neg\nstruct S { x: i32 }\nfn main() -> i32 { let _ = attrs_of.[S]()\n 0 }\n"},
        {"has_attr_arity_gen", "E_SEMA_GENERIC_ARITY",
         "module neg\nstruct S { x: i32 }\nfn main() -> i32 { let _ = has_attr.[S]()\n 0 }\n"},
        {"fields_of_arity_call", "E_SEMA_CALL_ARITY",
         "module neg\nstruct S { x: i32 }\nfn main() -> i32 { let _ = fields_of.[S](1)\n 0 }\n"},
        {"field_attrs_of_arity_call", "E_SEMA_CALL_ARITY",
         "module neg\n@attr struct Tag { s: Str }\nstruct S { x: i32 }\nfn main() -> i32 { let _ = field_attrs_of.[S, "
         "Tag]()\n 0 }\n"},
        {"private_cross_module_attr", "E_SEMA_PRIVATE",
         "module neg\nimport attrs\nstruct S { x: i32 }\nfn main() -> i32 { let _ = attrs_of.[S, "
         "attrs.PrivateOnly]()\n 0 }\n"},
        {"packed_attr_struct", "E_SEMA_ATTR_INVALID",
         "module neg\n@packed\n@attr\nstruct BadPacked { x: u8 }\nfn main() -> i32 { 0 }\n"},
        {"nested_packed_in_attr_struct", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\n@packed\nstruct InnerPkt { x: u8 }\n@attr\nstruct BadWrap { p: InnerPkt }\nfn main() -> i32 { "
         "0 }\n"},
        {"field_attrs_of_opaque", "E_SEMA_REFLECT_TARGET",
         "module neg\n@attr struct Tag { s: Str }\n@opaque struct Oq { x: i32 }\nfn main() -> i32 { let _ = "
         "field_attrs_of.[Oq, Tag](\"x\")\n 0 }\n"},
        {"static_assert_has_attr_i32", "E_SEMA_REFLECT_TARGET",
         "module neg\n@attr struct Tag { s: Str }\nstatic_assert(has_attr.[i32, Tag]())\nfn main() -> i32 { 0 }\n"},
        {"static_assert_has_attr_non_attr", "E_SEMA_NOT_ATTR_STRUCT",
         "module neg\nstruct Plain { s: Str }\nstruct S { x: i32 }\nstatic_assert(has_attr.[S, Plain]())\nfn main() "
         "-> i32 { 0 }\n"},
        {"static_assert_fields_of_packed_bitfield", "E_SEMA_REFLECT_TARGET",
         "module neg\n@packed struct Pkt { a: u4, b: u4 }\nstatic_assert(Slice.len(fields_of.[Pkt]()) == 2usize)\nfn "
         "main() -> i32 { 0 }\n"},
    };

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    for (const auto& tc : cases) {
        const auto filePath = tmp.path() / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(filePath, tc.source));
        for (const auto& bin : bins) {
            SCOPED_TRACE(std::string(tc.name) + " compiler=" + bin);
            const ProcResult res = runCommand({bin, "check", "--no-cache", "--json", filePath.string()});
            EXPECT_NE(res.exitCode, 0) << "expected failure for " << tc.name << "\n" << res.stdoutText;
            const std::string combined = res.stdoutText + "\n" + res.stderrText;
            EXPECT_NE(combined.find(tc.expectedCode), std::string::npos)
                << "expected code " << tc.expectedCode << ", got:\n"
                << combined;
        }
    }

    // Verify variant_attrs_of rejects open extern C enums imported via cimport.
    {
        const auto cProj = tmp.path() / "open_c_enum_proj";
        ASSERT_TRUE(StriaTest::writeTextFile(cProj / "stria.toml", R"([package]
name = "open_c_enum_proj"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]

[[c_headers]]
module = "main"
header = "open_enum.h"
include_dirs = ["csrc"]
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(cProj / "csrc" / "open_enum.h", R"(#pragma once
enum OpenC {
    OC_A = 1,
    OC_B = 2
};
)"));
        ASSERT_TRUE(StriaTest::writeTextFile(cProj / "src" / "main.stria", R"STRIA(module main

cimport "open_enum.h" as ce

@attr
struct Tag {
    s: Str,
}

fn main() -> i32 {
    let _ = variant_attrs_of.[ce.OpenC, Tag]("OC_A")
    0
}
)STRIA"));
        for (const auto& bin : bins) {
            SCOPED_TRACE("variant_attrs_of_open_extern_c compiler=" + bin);
            const ProcResult res = runCommand({bin, "check", "--no-cache", "--json", cProj.string()});
            EXPECT_NE(res.exitCode, 0) << res.stdoutText << res.stderrText;
            const std::string combined = res.stdoutText + "\n" + res.stderrText;
            EXPECT_NE(combined.find("E_SEMA_REFLECT_TARGET"), std::string::npos) << combined;
        }
    }
}

TEST(ComptimeReflectionTest, SevenTargetCheckParity)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_comptime_reflect_targets"));
    ASSERT_FALSE(tmp.path().empty());

    const auto mainPath = tmp.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "attrs.stria", kAttrsSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "mod_a.stria", kModASrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "mod_b.stria", kModBSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "embedded.txt", "embed_ok"));
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kReflectMainSrc));

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    const std::vector<std::string> targets = {
        "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
        "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
    };
    for (const auto& bin : bins) {
        for (const auto& target : targets) {
            SCOPED_TRACE("compiler=" + bin + " target=" + target);
            const ProcResult res = runCommand({bin, "check", "--no-cache", "--target", target, mainPath.string()});
            EXPECT_EQ(res.exitCode, 0) << res.stderrText << res.stdoutText;
        }
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(ComptimeReflectionTest, ParallelNativeEmissionDeterminism)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_comptime_reflect_par"));
    ASSERT_FALSE(tmp.path().empty());

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "attrs.stria", kAttrsSrc));

    std::string parSrc = R"STRIA(module main

import attrs

@attrs.Tag(label = "par_rec")
pub struct Rec {
    @attrs.Tag(label = "rec_a")
    a: i32,
    b: u64,
    c: bool,
}

@attrs.Tag(label = "par_kind")
pub enum Kind {
    @attrs.Tag(label = "kind_x")
    X,
    Y(i32),
}

)STRIA";
    for (int i = 0; i < 24; ++i) {
        parSrc += "fn worker_" + std::to_string(i) + "() -> usize {\n";
        parSrc += "    let fs = fields_of.[Rec]()\n";
        parSrc += "    let vs = variants_of.[Kind]()\n";
        parSrc += "    let ts = attrs_of.[Rec, attrs.Tag]()\n";
        parSrc += "    let fts = field_attrs_of.[Rec, attrs.Tag](\"a\")\n";
        parSrc += "    let vts = variant_attrs_of.[Kind, attrs.Tag](\"X\")\n";
        parSrc += "    let bonus: usize = if has_attr.[Rec, attrs.Tag]() { 1usize } else { 0usize }\n";
        parSrc +=
            "    Slice.len(fs) + Slice.len(vs) + Slice.len(ts) + Slice.len(fts) + Slice.len(vts) + bonus + "
            "Slice.len(ts[0usize].label) + "
            + std::to_string(i) + "usize\n";
        parSrc += "}\n\n";
    }
    parSrc += "fn main() -> i32 needs Alloc {\n";
    parSrc += "    var total: usize = 0usize\n";
    for (int i = 0; i < 24; ++i) {
        parSrc += "    total = total + worker_" + std::to_string(i) + "()\n";
    }
    parSrc += "    let line = String.fmt(\"par_total={}\", total)\n";
    parSrc += "    io.println(String.as_str(line))\n";
    parSrc += "    0\n";
    parSrc += "}\n";

    const auto parMain = tmp.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(parMain, parSrc));

    const std::string stdDirStr = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const std::vector<EnvOverride> emptyPathEnv = {
        {"PATH", std::string("")},
        {"STRIA_STD_DIR", stdDirStr},
    };

    const auto binJ1 = tmp.path() / "par_j1";
    const auto binJ4A = tmp.path() / "par_j4_a";
    const auto binJ4B = tmp.path() / "par_j4_b";

    const ProcResult rJ1 = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "-j", "1", parMain.string(), "-o", binJ1.string()},
        emptyPathEnv);
    ASSERT_EQ(rJ1.exitCode, 0) << rJ1.stderrText << rJ1.stdoutText;

    const ProcResult rJ4A = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "-j", "4", parMain.string(), "-o", binJ4A.string()},
        emptyPathEnv);
    ASSERT_EQ(rJ4A.exitCode, 0) << rJ4A.stderrText << rJ4A.stdoutText;

    const ProcResult rJ4B = runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", "-j", "4", parMain.string(), "-o", binJ4B.string()},
        emptyPathEnv);
    ASSERT_EQ(rJ4B.exitCode, 0) << rJ4B.stderrText << rJ4B.stdoutText;

    EXPECT_EQ(readFileBytes(binJ4A), readFileBytes(binJ4B));

    const ProcResult runJ1 = runCommand({binJ1.string()});
    ASSERT_EQ(runJ1.exitCode, 0) << runJ1.stderrText << runJ1.stdoutText;
    const ProcResult runJ4 = runCommand({binJ4A.string()});
    ASSERT_EQ(runJ4.exitCode, 0) << runJ4.stderrText << runJ4.stdoutText;
    EXPECT_EQ(runJ1.stdoutText, runJ4.stdoutText);
    EXPECT_EQ(runJ4.stdoutText, "par_total=660\n");
}
#endif

TEST(ComptimeReflectionTest, ModuleCacheAndBuildCacheInvalidation)
{
    const std::string stdDirStr = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    const TempDirGuard tmp(makeUniqueTempDir("stria_comptime_reflect_cache"));
    ASSERT_FALSE(tmp.path().empty());

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    for (size_t bi = 0; bi < bins.size(); ++bi) {
        const std::string& bin = bins[bi];
        SCOPED_TRACE("cache compiler=" + bin);

        const auto projDir = tmp.path() / ("proj_" + std::to_string(bi));
        const auto cacheDir = tmp.path() / ("cache_" + std::to_string(bi));
        const auto xdgDir = tmp.path() / ("xdg_" + std::to_string(bi));
        std::filesystem::create_directories(projDir);
        std::filesystem::create_directories(cacheDir);
        std::filesystem::create_directories(xdgDir);

        const std::vector<EnvOverride> cacheEnv = {
            {"STRIA_STD_DIR", stdDirStr},
            {"XDG_CACHE_HOME", xdgDir.string()},
            {"STRIA_CACHE_DIR", std::nullopt},
            {"STRIA_NO_CACHE", std::nullopt},
        };

        auto writeAttrs = [&](int defWeight) {
            return StriaTest::writeTextFile(projDir / "attrs.stria",
                                            "module attrs\n\n@attr\npub struct Info {\n    label: Str,\n    weight: "
                                            "i32 = "
                                                + std::to_string(defWeight) + ",\n    blob: Str = \"\",\n}\n");
        };
        auto writeMain = [&](const std::string& tagLabel, bool includeExtraField, int expectedFields) {
            std::string src = "module main\n\nimport attrs\n\n";
            src += "@attrs.Info(label = \"" + tagLabel + "\", blob = @embed_str(\"blob.txt\"))\n";
            src += "pub struct Rec {\n    a: i32,\n";
            if (includeExtraField) {
                src += "    b: u64,\n";
            }
            src += "}\n\n";
            src += "static_assert(Slice.len(fields_of.[Rec]()) == " + std::to_string(expectedFields) + "usize)\n\n";
            src += "fn main() -> i32 needs Alloc {\n";
            src += "    let fs = fields_of.[Rec]()\n";
            src += "    let infos = attrs_of.[Rec, attrs.Info]()\n";
            src += "    assert(Slice.len(fs) == " + std::to_string(expectedFields) + "usize)\n";
            src +=
                "    let line = String.fmt(\"{}:{}:{}:{}\", Slice.len(fs), infos[0usize].label, "
                "infos[0usize].weight, infos[0usize].blob)\n";
            src += "    io.println(String.as_str(line))\n";
            src += "    0\n";
            src += "}\n";
            return StriaTest::writeTextFile(projDir / "main.stria", src);
        };

        const auto mainPath = projDir / "main.stria";
        ASSERT_TRUE(writeAttrs(10));
        ASSERT_TRUE(StriaTest::writeTextFile(projDir / "blob.txt", "blob_v1"));
        ASSERT_TRUE(writeMain("v1", false, 1));

        // Warm ModuleCache (--incremental) and verify cache hit.
        const ProcResult c1 = runCommandWithEnv(
            {bin, "check", "--incremental", "--cache-dir", cacheDir.string(), mainPath.string()}, cacheEnv);
        ASSERT_EQ(c1.exitCode, 0) << c1.stderrText << c1.stdoutText;
        const ProcResult c1Warm = runCommandWithEnv(
            {bin, "check", "--incremental", "--cache-dir", cacheDir.string(), mainPath.string()}, cacheEnv);
        ASSERT_EQ(c1Warm.exitCode, 0) << c1Warm.stderrText << c1Warm.stdoutText;

        // Mutate reflected field (breaks static_assert if invalidated properly).
        ASSERT_TRUE(writeMain("v1", true, 1));
        const ProcResult cFieldFail = runCommandWithEnv(
            {bin, "check", "--incremental", "--cache-dir", cacheDir.string(), mainPath.string()}, cacheEnv);
        EXPECT_NE(cFieldFail.exitCode, 0) << "expected stale field count failure after adding field";

        // Update static_assert and mutate attr label, @attr default weight, and @embed_str file.
        ASSERT_TRUE(writeAttrs(42));
        ASSERT_TRUE(StriaTest::writeTextFile(projDir / "blob.txt", "blob_v2"));
        ASSERT_TRUE(writeMain("v2", true, 2));
        const ProcResult c2 = runCommandWithEnv(
            {bin, "check", "--incremental", "--cache-dir", cacheDir.string(), mainPath.string()}, cacheEnv);
        ASSERT_EQ(c2.exitCode, 0) << c2.stderrText << c2.stdoutText;

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
        if (bi > 0U) {
            const auto outBin = tmp.path() / ("cache_native_" + std::to_string(bi));
            const ProcResult b1 = runCommandWithEnv(
                {bin, "build-native", "--cache-dir", cacheDir.string(), mainPath.string(), "-o", outBin.string()},
                cacheEnv);
            ASSERT_EQ(b1.exitCode, 0) << b1.stderrText << b1.stdoutText;
            const ProcResult r1 = runCommand({outBin.string()});
            ASSERT_EQ(r1.exitCode, 0) << r1.stderrText << r1.stdoutText;
            EXPECT_EQ(r1.stdoutText, "2:v2:42:blob_v2\n");

            // Mutate only attrs.stria without touching main.stria or blob.txt.
            ASSERT_TRUE(writeAttrs(77));
            const ProcResult b2 = runCommandWithEnv(
                {bin, "build-native", "--cache-dir", cacheDir.string(), mainPath.string(), "-o", outBin.string()},
                cacheEnv);
            ASSERT_EQ(b2.exitCode, 0) << b2.stderrText << b2.stdoutText;
            const ProcResult r2 = runCommand({outBin.string()});
            ASSERT_EQ(r2.exitCode, 0) << r2.stderrText << r2.stdoutText;
            EXPECT_EQ(r2.stdoutText, "2:v2:77:blob_v2\n");

            // Mutate only blob.txt without touching main.stria or attrs.stria.
            ASSERT_TRUE(StriaTest::writeTextFile(projDir / "blob.txt", "blob_v3"));
            const ProcResult b3 = runCommandWithEnv(
                {bin, "build-native", "--cache-dir", cacheDir.string(), mainPath.string(), "-o", outBin.string()},
                cacheEnv);
            ASSERT_EQ(b3.exitCode, 0) << b3.stderrText << b3.stdoutText;
            const ProcResult r3 = runCommand({outBin.string()});
            ASSERT_EQ(r3.exitCode, 0) << r3.stderrText << r3.stdoutText;
            EXPECT_EQ(r3.stdoutText, "2:v2:77:blob_v3\n");
        }
#endif
    }
}

TEST(ComptimeReflectionTest, Wasm32AndAarch64BackendHandling)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_comptime_reflect_backends"));
    ASSERT_FALSE(tmp.path().empty());

    const auto hasAttrPath = tmp.path() / "has_attr_only.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(hasAttrPath, R"STRIA(module main

@attr
struct Marker {}

@Marker
struct Tagged {
    x: i32,
}

fn main() -> i32 {
    if has_attr.[Tagged, Marker]() {
        0
    } else {
        1
    }
}
)STRIA"));

    const auto slicePath = tmp.path() / "fields_slice.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(slicePath, R"STRIA(module main

struct Point {
    x: i32,
    y: i32,
}

fn main() -> i32 {
    let fs = fields_of.[Point]()
    i32.trunc(Slice.len(fs))
}
)STRIA"));

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    for (size_t bi = 0; bi < bins.size(); ++bi) {
        const std::string& bin = bins[bi];
        SCOPED_TRACE("backend compiler=" + bin);

        // Verify has_attr folds cleanly under wasm32.
        const auto wasmOk = tmp.path() / ("has_attr_" + std::to_string(bi) + ".wasm");
        const ProcResult rWasmOk = runCommand(
            {bin, "build-native", "--no-cache", "--target", "wasm32", hasAttrPath.string(), "-o", wasmOk.string()});
        ASSERT_EQ(rWasmOk.exitCode, 0) << rWasmOk.stderrText << rWasmOk.stdoutText;
        const std::string wasmBytes = readFileBytes(wasmOk);
        ASSERT_GE(wasmBytes.size(), 4U);
        EXPECT_EQ(wasmBytes.substr(0, 4), std::string("\x00\x61\x73\x6D", 4));

        // Clean non-zero diagnostic for slice reflection on wasm32.
        const auto wasmBad = tmp.path() / ("fields_" + std::to_string(bi) + ".wasm");
        const ProcResult rWasmBad = runCommand(
            {bin, "build-native", "--no-cache", "--target", "wasm32", slicePath.string(), "-o", wasmBad.string()});
        EXPECT_NE(rWasmBad.exitCode, 0) << rWasmBad.stdoutText << rWasmBad.stderrText;
        EXPECT_FALSE((rWasmBad.stdoutText + rWasmBad.stderrText).empty());

        // Slice reflection on aarch64-linux-elf succeeds in self-hosted LIR and stays fail-closed in bootstrap.
        const auto a64Out = tmp.path() / ("fields_" + std::to_string(bi) + "_a64");
        const ProcResult rA64 = runCommand({bin, "build-native", "--no-cache", "--target", "aarch64-linux-elf",
                                            slicePath.string(), "-o", a64Out.string()});
        if (bi == 0U) {
            EXPECT_NE(rA64.exitCode, 0) << rA64.stdoutText << rA64.stderrText;
            EXPECT_FALSE((rA64.stdoutText + rA64.stderrText).empty());
        } else {
            ASSERT_EQ(rA64.exitCode, 0) << rA64.stderrText << rA64.stdoutText;
            const std::string elfBytes = readFileBytes(a64Out);
            ASSERT_GE(elfBytes.size(), 20U);
            EXPECT_EQ(elfBytes.substr(0, 4),
                      std::string("\x7F"
                                  "ELF",
                                  4));
            EXPECT_EQ(static_cast<unsigned char>(elfBytes[18]), 183U);
            EXPECT_EQ(static_cast<unsigned char>(elfBytes[19]), 0U);
            const auto a64Obj = tmp.path() / ("fields_" + std::to_string(bi) + "_a64.o");
            const ProcResult rA64Obj = runCommand({bin, "build-native", "--no-cache", "--target", "aarch64-linux-elf",
                                                   "--emit-obj", slicePath.string(), "-o", a64Obj.string()});
            EXPECT_NE(rA64Obj.exitCode, 0) << rA64Obj.stdoutText << rA64Obj.stderrText;
            EXPECT_FALSE((rA64Obj.stdoutText + rA64Obj.stderrText).empty());
        }
    }
}

TEST(ComptimeReflectionTest, FmtAndLintParity)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_comptime_reflect_fmt"));
    ASSERT_FALSE(tmp.path().empty());

    const auto attrsPath = tmp.path() / "attrs.stria";
    const auto mainPath = tmp.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(attrsPath, kAttrsSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "mod_a.stria", kModASrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "mod_b.stria", kModBSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "embedded.txt", "embed_ok"));
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kReflectMainSrc));

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    std::string refFmt;
    for (const auto& bin : bins) {
        SCOPED_TRACE("fmt compiler=" + bin);
        const auto fmtCopy = tmp.path() / "fmt_main.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(fmtCopy, kReflectMainSrc));
        const ProcResult r1 = runCommand({bin, "fmt", fmtCopy.string()});
        ASSERT_EQ(r1.exitCode, 0) << r1.stderrText << r1.stdoutText;
        const std::string once = readFileBytes(fmtCopy);
        const ProcResult r2 = runCommand({bin, "fmt", "--check", fmtCopy.string()});
        EXPECT_EQ(r2.exitCode, 0) << r2.stderrText << r2.stdoutText;
        if (refFmt.empty()) {
            refFmt = once;
        } else {
            EXPECT_EQ(once, refFmt);
        }

        const ProcResult lintRes = runCommand({bin, "lint", mainPath.string()});
        EXPECT_EQ(lintRes.exitCode, 0) << lintRes.stderrText << lintRes.stdoutText;
    }
}

} // namespace ComptimeReflectionTestDetail
