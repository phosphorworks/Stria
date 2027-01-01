// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "McpServer.h"
#include "ModuleCache.h"
#include "ModuleGraph.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace CustomAttrTestDetail {

using Stria::JsonValue;
using Stria::parseJson;
using StriaTest::EnvOverride;
using StriaTest::makeUniqueTempDir;
using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::runCommandWithEnv;
using StriaTest::ScopedSetEnv;
using StriaTest::TempDirGuard;

std::string readTextFile(const std::filesystem::path& path)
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

const JsonValue* findByName(const JsonValue& arr, std::string_view name)
{
    if (arr.kind != JsonValue::Kind::Array) {
        return nullptr;
    }
    for (const auto& item : arr.arrVal) {
        if (item.kind != JsonValue::Kind::Object) {
            continue;
        }
        const JsonValue* nm = item.find("name");
        if (nm != nullptr && nm->kind == JsonValue::Kind::String && nm->strVal == name) {
            return &item;
        }
    }
    return nullptr;
}

void requireField(const JsonValue& obj, std::string_view key, JsonValue::Kind expectedKind, const JsonValue*& out)
{
    out = nullptr;
    ASSERT_EQ(obj.kind, JsonValue::Kind::Object) << "expected JSON object when reading key '" << key << "'";
    const JsonValue* v = obj.find(key);
    ASSERT_NE(v, nullptr) << "missing JSON key '" << key << "'";
    ASSERT_EQ(v->kind, expectedKind) << "unexpected JSON kind for key '" << key << "'";
    out = v;
}

void requireArrayElem(const JsonValue& arr, size_t idx, JsonValue::Kind expectedKind, const JsonValue*& out)
{
    out = nullptr;
    ASSERT_EQ(arr.kind, JsonValue::Kind::Array);
    ASSERT_LT(idx, arr.arrVal.size()) << "array index " << idx << " out of bounds (size=" << arr.arrVal.size() << ")";
    ASSERT_EQ(arr.arrVal[idx].kind, expectedKind) << "unexpected JSON kind at array index " << idx;
    out = &arr.arrVal[idx];
}

void expectStringField(const JsonValue& obj, std::string_view key, std::string_view expected)
{
    const JsonValue* v = nullptr;
    ASSERT_NO_FATAL_FAILURE(requireField(obj, key, JsonValue::Kind::String, v));
    EXPECT_EQ(v->strVal, expected) << "key='" << key << "'";
}

void expectBoolField(const JsonValue& obj, std::string_view key, bool expected)
{
    const JsonValue* v = nullptr;
    ASSERT_NO_FATAL_FAILURE(requireField(obj, key, JsonValue::Kind::Bool, v));
    EXPECT_EQ(v->boolVal, expected) << "key='" << key << "'";
}

void expectIntField(const JsonValue& obj, std::string_view key, int64_t expected)
{
    ASSERT_EQ(obj.kind, JsonValue::Kind::Object) << "key='" << key << "'";
    const JsonValue* v = obj.find(key);
    ASSERT_NE(v, nullptr) << "missing JSON key '" << key << "'";
    if (v->kind == JsonValue::Kind::Int) {
        EXPECT_EQ(v->intVal, expected) << "key='" << key << "'";
    } else if (v->kind == JsonValue::Kind::Uint && expected >= 0) {
        EXPECT_EQ(v->uintVal, static_cast<uint64_t>(expected)) << "key='" << key << "'";
    } else {
        ADD_FAILURE() << "expected integer for key '" << key << "'";
    }
}

void expectUintField(const JsonValue& obj, std::string_view key, uint64_t expected)
{
    ASSERT_EQ(obj.kind, JsonValue::Kind::Object) << "key='" << key << "'";
    const JsonValue* v = obj.find(key);
    ASSERT_NE(v, nullptr) << "missing JSON key '" << key << "'";
    if (v->kind == JsonValue::Kind::Uint) {
        EXPECT_EQ(v->uintVal, expected) << "key='" << key << "'";
    } else if (v->kind == JsonValue::Kind::Int && v->intVal >= 0) {
        EXPECT_EQ(static_cast<uint64_t>(v->intVal), expected) << "key='" << key << "'";
    } else {
        ADD_FAILURE() << "expected unsigned integer for key '" << key << "'";
    }
}

void expectDoubleField(const JsonValue& obj, std::string_view key, double expected)
{
    ASSERT_EQ(obj.kind, JsonValue::Kind::Object) << "key='" << key << "'";
    const JsonValue* v = obj.find(key);
    ASSERT_NE(v, nullptr) << "missing JSON key '" << key << "'";
    if (v->kind == JsonValue::Kind::Double) {
        EXPECT_DOUBLE_EQ(v->doubleVal, expected) << "key='" << key << "'";
    } else if (v->kind == JsonValue::Kind::Int) {
        EXPECT_DOUBLE_EQ(static_cast<double>(v->intVal), expected) << "key='" << key << "'";
    } else if (v->kind == JsonValue::Kind::Uint) {
        EXPECT_DOUBLE_EQ(static_cast<double>(v->uintVal), expected) << "key='" << key << "'";
    } else {
        ADD_FAILURE() << "expected numeric value for key '" << key << "'";
    }
}

const std::string kAttrsModuleSrc = R"STRIA(module attrs

@attr
pub struct Skip {}

@attr
pub struct JsonName {
    name: Str,
    skip_empty: bool = false,
    weight: i32 = 10,
    scale: f64 = 1.5,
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

@flat
pub struct OuterVec {
    inner: Vec2i,
}

pub const MY_CONST: Vec2i = Vec2i.{ x: 11, y: 22 }
pub const NESTED_CONST: OuterVec = OuterVec.{ inner: Vec2i.{ x: 33, y: 44 } }

@attr
pub struct Meta {
    sev: Severity,
    offset: Vec2i,
    tag: Str = "default",
}

@attr
pub struct Tag {
    label: Str,
}

@attr
struct PrivateOnly {
    code: u32,
}
)STRIA";

const std::string kMainAnnotatedSrc = R"STRIA(module main

import attrs

@attr
struct LocalNote {
    note: Str = "ok",
}

trait Show {
    fn tag_id(in self: Self) -> u32
}

@attrs.JsonName(name = "user_record")
@attrs.Tag(label = "a")
@attrs.Tag(label = "b")
pub struct User {
    @attrs.JsonName(name = "user_id", skip_empty = true, weight = -5, scale = 0.25)
    id: u32,
    @attrs.Skip
    @attrs.Skip()
    internal: i32,
    @attrs.Meta(sev = attrs.Severity.High, offset = attrs.Vec2i.{ x: 3, y: 4 })
    pos: i32,
}

@attrs.Tag(label = "entities")
pub table Entities {
    @attrs.JsonName(name = "col_hp")
    hp: i32,
    @attrs.Skip
    cold scratch: i32,
}

@attrs.Tag(label = "status_enum")
pub enum Status {
    @attrs.JsonName(name = "ok_var")
    Ok,
    @attrs.Skip
    Err(i32),
}

@attrs.Tag(label = "user_impl")
impl User {
    @attrs.JsonName(name = "get_id")
    pub fn get_id(in self: Self) -> u32 {
        self.id
    }
}

@attrs.Tag(label = "trait_impl")
impl Show for User {
    @attrs.Skip
    fn tag_id(in self: Self) -> u32 {
        self.id + 1u32
    }
}

@LocalNote()
@attrs.Tag(label = "entry")
pub fn compute(x: i32) -> i32 {
    let u = User.{ id: 41u32, internal: x, pos: 7 }
    let s = Status.Ok
    let extra = match s {
        .Ok => 1,
        .Err(e) => e,
    }
    i32.trunc(User.get_id(u)) + extra + u.internal + u.pos
}

fn main() -> i32 needs Alloc {
    let msg = String.fmt("res={}", compute(5))
    io.println(String.as_str(msg))
    0
}
)STRIA";

const std::string kMainUnannotatedWithImportSrc = R"STRIA(module main

import attrs

@attr
struct LocalNote {
    note: Str = "ok",
}

trait Show {
    fn tag_id(in self: Self) -> u32
}

pub struct User {
    id: u32,
    internal: i32,
    pos: i32,
}

pub table Entities {
    hp: i32,
    cold scratch: i32,
}

pub enum Status {
    Ok,
    Err(i32),
}

impl User {
    pub fn get_id(in self: Self) -> u32 {
        self.id
    }
}

impl Show for User {
    fn tag_id(in self: Self) -> u32 {
        self.id + 1u32
    }
}

pub fn compute(x: i32) -> i32 {
    let u = User.{ id: 41u32, internal: x, pos: 7 }
    let s = Status.Ok
    let extra = match s {
        .Ok => 1,
        .Err(e) => e,
    }
    i32.trunc(User.get_id(u)) + extra + u.internal + u.pos
}

fn main() -> i32 needs Alloc {
    let msg = String.fmt("res={}", compute(5))
    io.println(String.as_str(msg))
    0
}
)STRIA";

std::string computeInterfaceHashForSource(const std::filesystem::path& filePath)
{
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    Stria::Program prog;
    if (!Stria::loadProgram(filePath, sources, strings, ast, diags, prog) || diags.hasErrors()) {
        return {};
    }
    const auto fps =
        Stria::computeProgramModuleFingerprints(prog, ast, sources, strings, "check", false, filePath.parent_path());
    if (!fps.has_value() || fps->empty()) {
        return {};
    }
    return (*fps)[prog.entryModuleId].interfaceHash;
}

TEST(CustomAttrTest, AllSevenTargetsDefaultsNestedCrossModuleAndQueryParity)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_custom_attr_all"));
    ASSERT_FALSE(tmp.path().empty());

    const auto attrsPath = tmp.path() / "attrs.stria";
    const auto mainPath = tmp.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(attrsPath, kAttrsModuleSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kMainAnnotatedSrc));

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    std::string refMainModSubstr;
    std::string refUserJson;
    std::string refEntJson;
    std::string refStatusJson;
    std::string refComputeJson;

    for (const auto& bin : bins) {
        SCOPED_TRACE("compiler=" + bin);

        const ProcResult chk = runCommand({bin, "check", "--no-cache", mainPath.string()});
        EXPECT_EQ(chk.exitCode, 0) << chk.stderrText << chk.stdoutText;

        const ProcResult qSym = runCommand({bin, "query", "symbols", "--json", mainPath.string()});
        ASSERT_EQ(qSym.exitCode, 0) << qSym.stderrText << qSym.stdoutText;
        const size_t mainModPos = qSym.stdoutText.find("{\"module\":\"main\"");
        ASSERT_NE(mainModPos, std::string::npos) << qSym.stdoutText;
        const std::string mainModTail = qSym.stdoutText.substr(mainModPos);
        if (refMainModSubstr.empty()) {
            refMainModSubstr = mainModTail;
        } else {
            EXPECT_EQ(mainModTail, refMainModSubstr);
        }

        JsonValue symRoot;
        std::string jerr;
        ASSERT_TRUE(parseJson(qSym.stdoutText, symRoot, jerr)) << jerr << "\n" << qSym.stdoutText;
        const JsonValue* mods = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(symRoot, "modules", JsonValue::Kind::Array, mods));

        const JsonValue* attrsMod = nullptr;
        const JsonValue* mainMod = nullptr;
        for (const auto& m : mods->arrVal) {
            const JsonValue* mn = m.find("module");
            if (mn != nullptr && mn->kind == JsonValue::Kind::String) {
                if (mn->strVal == "attrs") {
                    attrsMod = &m;
                } else if (mn->strVal == "main") {
                    mainMod = &m;
                }
            }
        }
        ASSERT_NE(attrsMod, nullptr);
        ASSERT_NE(mainMod, nullptr);

        // Verify @attr marker appears in attributes list of @attr structs.
        const JsonValue* attrTypes = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*attrsMod, "types", JsonValue::Kind::Array, attrTypes));
        const JsonValue* jsonNameDef = findByName(*attrTypes, "JsonName");
        ASSERT_NE(jsonNameDef, nullptr);
        const JsonValue* jnAttrs = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*jsonNameDef, "attributes", JsonValue::Kind::Array, jnAttrs));
        bool sawAtAttr = false;
        for (const auto& a : jnAttrs->arrVal) {
            if (a.kind == JsonValue::Kind::String && a.strVal == "@attr") {
                sawAtAttr = true;
            }
        }
        EXPECT_TRUE(sawAtAttr);

        // Verify symbols query exposes custom_attributes on struct, table, enum, fn, and impls.
        const JsonValue* mainTypes = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*mainMod, "types", JsonValue::Kind::Array, mainTypes));
        const JsonValue* userSym = findByName(*mainTypes, "User");
        ASSERT_NE(userSym, nullptr);
        const JsonValue* userCAttrs = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*userSym, "custom_attributes", JsonValue::Kind::Array, userCAttrs));
        ASSERT_EQ(userCAttrs->arrVal.size(), 3U);

        const JsonValue* uAttr0 = nullptr;
        const JsonValue* uAttr1 = nullptr;
        const JsonValue* uAttr2 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*userCAttrs, 0U, JsonValue::Kind::Object, uAttr0));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*userCAttrs, 1U, JsonValue::Kind::Object, uAttr1));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*userCAttrs, 2U, JsonValue::Kind::Object, uAttr2));
        expectStringField(*uAttr0, "name", "JsonName");
        expectStringField(*uAttr0, "module", "attrs");
        const JsonValue* uFields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*uAttr0, "fields", JsonValue::Kind::Object, uFields));
        expectStringField(*uFields, "name", "user_record");
        expectBoolField(*uFields, "skip_empty", false);
        expectIntField(*uFields, "weight", 10);
        expectDoubleField(*uFields, "scale", 1.5);
        const JsonValue* uFields1 = nullptr;
        const JsonValue* uFields2 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*uAttr1, "fields", JsonValue::Kind::Object, uFields1));
        ASSERT_NO_FATAL_FAILURE(requireField(*uAttr2, "fields", JsonValue::Kind::Object, uFields2));
        expectStringField(*uFields1, "label", "a");
        expectStringField(*uFields2, "label", "b");

        const JsonValue* mainFns = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*mainMod, "functions", JsonValue::Kind::Array, mainFns));
        const JsonValue* computeSym = findByName(*mainFns, "compute");
        ASSERT_NE(computeSym, nullptr);
        const JsonValue* compCAttrs = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*computeSym, "custom_attributes", JsonValue::Kind::Array, compCAttrs));
        ASSERT_EQ(compCAttrs->arrVal.size(), 2U);
        const JsonValue* cAttr0 = nullptr;
        const JsonValue* cAttr1 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*compCAttrs, 0U, JsonValue::Kind::Object, cAttr0));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*compCAttrs, 1U, JsonValue::Kind::Object, cAttr1));
        expectStringField(*cAttr0, "name", "LocalNote");
        const JsonValue* cFields0 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*cAttr0, "fields", JsonValue::Kind::Object, cFields0));
        expectStringField(*cFields0, "note", "ok");
        expectStringField(*cAttr1, "name", "Tag");
        const JsonValue* cFields1 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*cAttr1, "fields", JsonValue::Kind::Object, cFields1));
        expectStringField(*cFields1, "label", "entry");

        const JsonValue* mainImpls = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*mainMod, "impls", JsonValue::Kind::Array, mainImpls));
        ASSERT_EQ(mainImpls->arrVal.size(), 2U);

        const JsonValue* imp0 = nullptr;
        const JsonValue* imp1 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*mainImpls, 0U, JsonValue::Kind::Object, imp0));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*mainImpls, 1U, JsonValue::Kind::Object, imp1));

        const JsonValue* imp0Attrs = nullptr;
        const JsonValue* imp0Attr0 = nullptr;
        const JsonValue* imp0Attr0Fields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*imp0, "custom_attributes", JsonValue::Kind::Array, imp0Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*imp0Attrs, 0U, JsonValue::Kind::Object, imp0Attr0));
        ASSERT_NO_FATAL_FAILURE(requireField(*imp0Attr0, "fields", JsonValue::Kind::Object, imp0Attr0Fields));
        expectStringField(*imp0Attr0Fields, "label", "user_impl");

        const JsonValue* imp0Methods = nullptr;
        const JsonValue* imp0Method0 = nullptr;
        const JsonValue* imp0M0Attrs = nullptr;
        const JsonValue* imp0M0Attr0 = nullptr;
        const JsonValue* imp0M0Fields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*imp0, "methods", JsonValue::Kind::Array, imp0Methods));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*imp0Methods, 0U, JsonValue::Kind::Object, imp0Method0));
        ASSERT_NO_FATAL_FAILURE(requireField(*imp0Method0, "custom_attributes", JsonValue::Kind::Array, imp0M0Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*imp0M0Attrs, 0U, JsonValue::Kind::Object, imp0M0Attr0));
        ASSERT_NO_FATAL_FAILURE(requireField(*imp0M0Attr0, "fields", JsonValue::Kind::Object, imp0M0Fields));
        expectStringField(*imp0M0Fields, "name", "get_id");

        expectStringField(*imp1, "trait", "Show");
        const JsonValue* imp1Attrs = nullptr;
        const JsonValue* imp1Attr0 = nullptr;
        const JsonValue* imp1Attr0Fields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*imp1, "custom_attributes", JsonValue::Kind::Array, imp1Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*imp1Attrs, 0U, JsonValue::Kind::Object, imp1Attr0));
        ASSERT_NO_FATAL_FAILURE(requireField(*imp1Attr0, "fields", JsonValue::Kind::Object, imp1Attr0Fields));
        expectStringField(*imp1Attr0Fields, "label", "trait_impl");

        const JsonValue* imp1Methods = nullptr;
        const JsonValue* imp1Method0 = nullptr;
        const JsonValue* imp1M0Attrs = nullptr;
        const JsonValue* imp1M0Attr0 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*imp1, "methods", JsonValue::Kind::Array, imp1Methods));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*imp1Methods, 0U, JsonValue::Kind::Object, imp1Method0));
        ASSERT_NO_FATAL_FAILURE(requireField(*imp1Method0, "custom_attributes", JsonValue::Kind::Array, imp1M0Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*imp1M0Attrs, 0U, JsonValue::Kind::Object, imp1M0Attr0));
        expectStringField(*imp1M0Attr0, "name", "Skip");

        // Verify query type JSON for User, Entities, Status, and compute.
        // Confirm exact JSON parity between bootstrap and self-hosted compilers.
        const ProcResult qUser = runCommand({bin, "query", "type", "--json", mainPath.string(), "User"});
        ASSERT_EQ(qUser.exitCode, 0) << qUser.stderrText << qUser.stdoutText;
        if (refUserJson.empty()) {
            refUserJson = qUser.stdoutText;
        } else {
            EXPECT_EQ(qUser.stdoutText, refUserJson);
        }
        JsonValue userObj;
        ASSERT_TRUE(parseJson(qUser.stdoutText, userObj, jerr)) << jerr;
        const JsonValue* userTopAttrs = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(userObj, "custom_attributes", JsonValue::Kind::Array, userTopAttrs));
        ASSERT_EQ(userTopAttrs->arrVal.size(), 3U);
        const JsonValue* userTopAttr0 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*userTopAttrs, 0U, JsonValue::Kind::Object, userTopAttr0));
        expectStringField(*userTopAttr0, "name", "JsonName");

        const JsonValue* fArr = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(userObj, "fields", JsonValue::Kind::Array, fArr));
        ASSERT_EQ(fArr->arrVal.size(), 3U);

        const JsonValue* field0 = nullptr;
        const JsonValue* field0Attrs = nullptr;
        const JsonValue* idAttr = nullptr;
        const JsonValue* idFields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*fArr, 0U, JsonValue::Kind::Object, field0));
        ASSERT_NO_FATAL_FAILURE(requireField(*field0, "custom_attributes", JsonValue::Kind::Array, field0Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*field0Attrs, 0U, JsonValue::Kind::Object, idAttr));
        ASSERT_NO_FATAL_FAILURE(requireField(*idAttr, "fields", JsonValue::Kind::Object, idFields));
        expectStringField(*idFields, "name", "user_id");
        expectBoolField(*idFields, "skip_empty", true);
        expectIntField(*idFields, "weight", -5);
        expectDoubleField(*idFields, "scale", 0.25);

        const JsonValue* field1 = nullptr;
        const JsonValue* field1Attrs = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*fArr, 1U, JsonValue::Kind::Object, field1));
        ASSERT_NO_FATAL_FAILURE(requireField(*field1, "custom_attributes", JsonValue::Kind::Array, field1Attrs));
        EXPECT_EQ(field1Attrs->arrVal.size(), 2U);

        const JsonValue* field2 = nullptr;
        const JsonValue* field2Attrs = nullptr;
        const JsonValue* metaAttr = nullptr;
        const JsonValue* metaFields = nullptr;
        const JsonValue* offsetObj = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*fArr, 2U, JsonValue::Kind::Object, field2));
        ASSERT_NO_FATAL_FAILURE(requireField(*field2, "custom_attributes", JsonValue::Kind::Array, field2Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*field2Attrs, 0U, JsonValue::Kind::Object, metaAttr));
        ASSERT_NO_FATAL_FAILURE(requireField(*metaAttr, "fields", JsonValue::Kind::Object, metaFields));
        expectStringField(*metaFields, "sev", "Severity.High");
        expectStringField(*metaFields, "tag", "default");
        ASSERT_NO_FATAL_FAILURE(requireField(*metaFields, "offset", JsonValue::Kind::Object, offsetObj));
        expectIntField(*offsetObj, "x", 3);
        expectIntField(*offsetObj, "y", 4);

        const JsonValue* userImpls = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(userObj, "impls", JsonValue::Kind::Array, userImpls));
        EXPECT_EQ(userImpls->arrVal.size(), 2U);

        const ProcResult qEnt = runCommand({bin, "query", "type", "--json", mainPath.string(), "Entities"});
        ASSERT_EQ(qEnt.exitCode, 0) << qEnt.stderrText << qEnt.stdoutText;
        const size_t entAttrsPos = qEnt.stdoutText.find("\"custom_attributes\":");
        ASSERT_NE(entAttrsPos, std::string::npos) << qEnt.stdoutText;
        const std::string entAttrsTail = qEnt.stdoutText.substr(entAttrsPos);
        if (refEntJson.empty()) {
            refEntJson = entAttrsTail;
        } else {
            EXPECT_EQ(entAttrsTail, refEntJson);
        }
        JsonValue entObj;
        ASSERT_TRUE(parseJson(qEnt.stdoutText, entObj, jerr)) << jerr;
        const JsonValue* entAttrs = nullptr;
        const JsonValue* entAttr0 = nullptr;
        const JsonValue* entAttr0Fields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(entObj, "custom_attributes", JsonValue::Kind::Array, entAttrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*entAttrs, 0U, JsonValue::Kind::Object, entAttr0));
        ASSERT_NO_FATAL_FAILURE(requireField(*entAttr0, "fields", JsonValue::Kind::Object, entAttr0Fields));
        expectStringField(*entAttr0Fields, "label", "entities");

        const JsonValue* cols = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(entObj, "columns", JsonValue::Kind::Array, cols));
        ASSERT_EQ(cols->arrVal.size(), 2U);
        const JsonValue* col0 = nullptr;
        const JsonValue* col0Attrs = nullptr;
        const JsonValue* col0Attr0 = nullptr;
        const JsonValue* col0Fields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*cols, 0U, JsonValue::Kind::Object, col0));
        ASSERT_NO_FATAL_FAILURE(requireField(*col0, "custom_attributes", JsonValue::Kind::Array, col0Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*col0Attrs, 0U, JsonValue::Kind::Object, col0Attr0));
        ASSERT_NO_FATAL_FAILURE(requireField(*col0Attr0, "fields", JsonValue::Kind::Object, col0Fields));
        expectStringField(*col0Fields, "name", "col_hp");

        const JsonValue* col1 = nullptr;
        const JsonValue* col1Attrs = nullptr;
        const JsonValue* col1Attr0 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*cols, 1U, JsonValue::Kind::Object, col1));
        ASSERT_NO_FATAL_FAILURE(requireField(*col1, "custom_attributes", JsonValue::Kind::Array, col1Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*col1Attrs, 0U, JsonValue::Kind::Object, col1Attr0));
        expectStringField(*col1Attr0, "name", "Skip");

        const ProcResult qStat = runCommand({bin, "query", "type", "--json", mainPath.string(), "Status"});
        ASSERT_EQ(qStat.exitCode, 0) << qStat.stderrText << qStat.stdoutText;
        if (refStatusJson.empty()) {
            refStatusJson = qStat.stdoutText;
        } else {
            EXPECT_EQ(qStat.stdoutText, refStatusJson);
        }
        JsonValue statObj;
        ASSERT_TRUE(parseJson(qStat.stdoutText, statObj, jerr)) << jerr;
        const JsonValue* statAttrs = nullptr;
        const JsonValue* statAttr0 = nullptr;
        const JsonValue* statAttr0Fields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(statObj, "custom_attributes", JsonValue::Kind::Array, statAttrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*statAttrs, 0U, JsonValue::Kind::Object, statAttr0));
        ASSERT_NO_FATAL_FAILURE(requireField(*statAttr0, "fields", JsonValue::Kind::Object, statAttr0Fields));
        expectStringField(*statAttr0Fields, "label", "status_enum");

        const JsonValue* vars = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(statObj, "variants", JsonValue::Kind::Array, vars));
        ASSERT_EQ(vars->arrVal.size(), 2U);
        const JsonValue* var0 = nullptr;
        const JsonValue* var0Attrs = nullptr;
        const JsonValue* var0Attr0 = nullptr;
        const JsonValue* var0Fields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*vars, 0U, JsonValue::Kind::Object, var0));
        ASSERT_NO_FATAL_FAILURE(requireField(*var0, "custom_attributes", JsonValue::Kind::Array, var0Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*var0Attrs, 0U, JsonValue::Kind::Object, var0Attr0));
        ASSERT_NO_FATAL_FAILURE(requireField(*var0Attr0, "fields", JsonValue::Kind::Object, var0Fields));
        expectStringField(*var0Fields, "name", "ok_var");

        const JsonValue* var1 = nullptr;
        const JsonValue* var1Attrs = nullptr;
        const JsonValue* var1Attr0 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*vars, 1U, JsonValue::Kind::Object, var1));
        ASSERT_NO_FATAL_FAILURE(requireField(*var1, "custom_attributes", JsonValue::Kind::Array, var1Attrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*var1Attrs, 0U, JsonValue::Kind::Object, var1Attr0));
        expectStringField(*var1Attr0, "name", "Skip");

        const ProcResult qComp = runCommand({bin, "query", "type", "--json", mainPath.string(), "compute"});
        ASSERT_EQ(qComp.exitCode, 0) << qComp.stderrText << qComp.stdoutText;
        if (refComputeJson.empty()) {
            refComputeJson = qComp.stdoutText;
        } else {
            EXPECT_EQ(qComp.stdoutText, refComputeJson);
        }
        JsonValue compObj;
        ASSERT_TRUE(parseJson(qComp.stdoutText, compObj, jerr)) << jerr;
        const JsonValue* qCompAttrs = nullptr;
        const JsonValue* qCompAttr0 = nullptr;
        const JsonValue* qCompAttr1 = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(compObj, "custom_attributes", JsonValue::Kind::Array, qCompAttrs));
        ASSERT_EQ(qCompAttrs->arrVal.size(), 2U);
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*qCompAttrs, 0U, JsonValue::Kind::Object, qCompAttr0));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*qCompAttrs, 1U, JsonValue::Kind::Object, qCompAttr1));
        expectStringField(*qCompAttr0, "name", "LocalNote");
        expectStringField(*qCompAttr1, "name", "Tag");
    }
}

TEST(CustomAttrTest, ConstEvalFloatEmbedGenericSizeofAndTargetParity)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_custom_attr_edge"));
    ASSERT_FALSE(tmp.path().empty());

    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "attrs.stria", kAttrsModuleSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "embedded.txt", "hello \"embed\"\nline2"));

    const std::string edgeSrc = R"STRIA(module edge

import attrs

struct Box[T] {
    v: T,
}

@attr
struct EdgeValues {
    escaped: Str,
    pi: f64,
    big_f: f64,
    tiny_f: f64,
    neg_zero: f64,
    single_f: f32,
    min_i64: i64,
    max_i64: i64,
    max_u64: u64,
    inv_u8: u8,
    partial_vec: attrs.Vec2i,
    embedded: Str,
    cross_x: i32,
    chained_x: i32,
    sz_i32: usize = size_of.[Box[i32]](),
    sz_i64: usize,
}

@EdgeValues(
    escaped = "q=\"a\\b\"\n\tend",
    pi = 3.14159265,
    big_f = 1000000.5,
    tiny_f = 1e-7,
    neg_zero = -0.0,
    single_f = 0.1f32,
    min_i64 = i64.MIN,
    max_i64 = i64.MAX,
    max_u64 = u64.MAX,
    inv_u8 = ~0u8,
    partial_vec = attrs.Vec2i.{ x: 3, ..zeroed },
    embedded = @embed_str("embedded.txt"),
    cross_x = attrs.MY_CONST.x,
    chained_x = attrs.NESTED_CONST.inner.x,
    sz_i64 = size_of.[Box[i64]](),
)
pub struct Probe {
    x: i32,
}

impl[T] Box[T] {
    @target(os = .Wasi)
    @WasiOnlyUnknownAttr(flag = true)
    pub fn wasi_only(in self: Self) -> i32 {
        0
    }
}

fn main() -> i32 {
    0
}
)STRIA";

    const auto edgePath = tmp.path() / "edge.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(edgePath, edgeSrc));

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    std::string refProbeJson;
    for (const auto& bin : bins) {
        SCOPED_TRACE("compiler=" + bin);
        const ProcResult chkEdge = runCommand({bin, "check", "--no-cache", edgePath.string()});
        ASSERT_EQ(chkEdge.exitCode, 0) << chkEdge.stderrText << chkEdge.stdoutText;
        const ProcResult qProbe = runCommand({bin, "query", "type", "--json", edgePath.string(), "Probe"});
        ASSERT_EQ(qProbe.exitCode, 0) << qProbe.stderrText << qProbe.stdoutText;
        if (refProbeJson.empty()) {
            refProbeJson = qProbe.stdoutText;
        } else {
            EXPECT_EQ(qProbe.stdoutText, refProbeJson);
        }

        // Verify raw float serialization matches shortest round-trip format without %.6g truncation.
        EXPECT_NE(qProbe.stdoutText.find("\"pi\":3.14159265"), std::string::npos) << qProbe.stdoutText;
        EXPECT_NE(qProbe.stdoutText.find("\"big_f\":1000000.5"), std::string::npos) << qProbe.stdoutText;
        EXPECT_NE(qProbe.stdoutText.find("\"tiny_f\":1e-7"), std::string::npos) << qProbe.stdoutText;
        EXPECT_NE(qProbe.stdoutText.find("\"neg_zero\":0,"), std::string::npos) << qProbe.stdoutText;
        EXPECT_NE(qProbe.stdoutText.find("\"single_f\":0.1"), std::string::npos) << qProbe.stdoutText;

        JsonValue probeObj;
        std::string jerr;
        ASSERT_TRUE(parseJson(qProbe.stdoutText, probeObj, jerr)) << jerr << "\n" << qProbe.stdoutText;
        const JsonValue* cattrs = nullptr;
        const JsonValue* attr0 = nullptr;
        const JsonValue* fields = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(probeObj, "custom_attributes", JsonValue::Kind::Array, cattrs));
        ASSERT_NO_FATAL_FAILURE(requireArrayElem(*cattrs, 0U, JsonValue::Kind::Object, attr0));
        ASSERT_NO_FATAL_FAILURE(requireField(*attr0, "fields", JsonValue::Kind::Object, fields));

        expectStringField(*fields, "escaped", "q=\"a\\b\"\n\tend");
        expectDoubleField(*fields, "pi", 3.14159265);
        expectDoubleField(*fields, "big_f", 1000000.5);
        expectDoubleField(*fields, "tiny_f", 1e-7);
        expectDoubleField(*fields, "neg_zero", 0.0);
        expectDoubleField(*fields, "single_f", 0.1);
        expectIntField(*fields, "min_i64", std::numeric_limits<int64_t>::min());
        expectIntField(*fields, "max_i64", std::numeric_limits<int64_t>::max());
        expectUintField(*fields, "max_u64", std::numeric_limits<uint64_t>::max());
        expectUintField(*fields, "inv_u8", 255U);
        expectStringField(*fields, "embedded", "hello \"embed\"\nline2");
        expectIntField(*fields, "cross_x", 11);
        expectIntField(*fields, "chained_x", 33);
        expectUintField(*fields, "sz_i32", 4U);
        expectUintField(*fields, "sz_i64", 8U);

        const JsonValue* partialVec = nullptr;
        ASSERT_NO_FATAL_FAILURE(requireField(*fields, "partial_vec", JsonValue::Kind::Object, partialVec));
        expectIntField(*partialVec, "x", 3);
        expectIntField(*partialVec, "y", 0);
    }
}

TEST(CustomAttrTest, NegativeDiagnosticsParity)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_custom_attr_neg"));
    ASSERT_FALSE(tmp.path().empty());

    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "attrs.stria", kAttrsModuleSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(tmp.path() / "c_union.h", "typedef union RawU { int a; float b; } RawU;\n"));

    struct NegCase
    {
        const char* name;
        const char* expectedCode;
        const char* source;
    };

    const std::vector<NegCase> cases = {
        {"non_const_vec_field", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\n@attr struct Bad { data: Vec[u8] }\nfn main() -> i32 { 0 }\n"},
        {"non_const_string_field", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\n@attr struct Bad { data: String }\nfn main() -> i32 { 0 }\n"},
        {"non_const_fn_field", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\n@attr struct Bad { cb: fn(i32) -> i32 }\nfn main() -> i32 { 0 }\n"},
        {"payload_enum_field", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\nenum Pay { A(i32), B }\n@attr struct Bad { p: Pay }\nfn main() -> i32 { 0 }\n"},
        {"direct_cyclic_attr_struct", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\n@attr struct SelfCyc { next: SelfCyc }\nfn main() -> i32 { 0 }\n"},
        {"mutual_cyclic_attr_struct", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\nstruct CycA { b: CycB }\nstruct CycB { a: CycA }\n@attr struct Bad { a: CycA }\nfn main() -> "
         "i32 { 0 }\n"},
        {"nested_view_field", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\nview struct V { s: Str }\n@attr struct Bad { v: V }\nfn main() -> i32 { 0 }\n"},
        {"nested_linear_field", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\nlinear struct L { x: i32 }\n@attr struct Bad { l: L }\nfn main() -> i32 { 0 }\n"},
        {"nested_opaque_field", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\n@opaque struct Oq { x: i32 }\n@attr struct Bad { o: Oq }\nfn main() -> i32 { 0 }\n"},
        {"nested_union_field", "E_SEMA_ATTR_FIELD_TYPE",
         "module neg\ncimport \"c_union.h\" as cu\n@attr struct Bad { u: cu.RawU }\nfn main() -> i32 { 0 }\n"},
        {"attr_on_view_struct", "E_SEMA_ATTR_INVALID",
         "module neg\n@attr view struct BadView { s: Str }\nfn main() -> i32 { 0 }\n"},
        {"attr_on_linear_struct", "E_SEMA_ATTR_INVALID",
         "module neg\n@attr linear struct BadLin { x: i32 }\nfn main() -> i32 { 0 }\n"},
        {"attr_on_fn", "E_SEMA_ATTR_INVALID", "module neg\n@attr fn f() {}\nfn main() -> i32 { 0 }\n"},
        {"attr_on_impl_method", "E_SEMA_ATTR_INVALID",
         "module neg\nstruct S { x: i32 }\nimpl S { @attr fn f(in self: Self) -> i32 { self.x } }\nfn main() -> i32 "
         "{ 0 }\n"},
        {"attr_on_enum", "E_SEMA_ATTR_INVALID", "module neg\n@attr enum E { A }\nfn main() -> i32 { 0 }\n"},
        {"attr_on_table", "E_SEMA_ATTR_INVALID", "module neg\n@attr table T { x: i32 }\nfn main() -> i32 { 0 }\n"},
        {"attr_on_const", "E_SEMA_ATTR_INVALID", "module neg\n@attr const C: i32 = 1\nfn main() -> i32 { 0 }\n"},
        {"attr_on_impl", "E_SEMA_ATTR_INVALID",
         "module neg\nstruct S { x: i32 }\n@attr impl S { fn f(in self: Self) -> i32 { self.x } }\nfn main() -> i32 { "
         "0 }\n"},
        {"attr_with_args", "E_SEMA_ATTR_INVALID",
         "module neg\n@attr(a = 1) struct S { x: i32 }\nfn main() -> i32 { 0 }\n"},
        {"generic_attr_struct", "E_SEMA_ATTR_INVALID",
         "module neg\n@attr struct G[T] { x: i32 }\nfn main() -> i32 { 0 }\n"},
        {"default_on_non_attr_struct", "E_SEMA_ATTR_INVALID",
         "module neg\nstruct Normal { x: i32 = 1 }\nfn main() -> i32 { 0 }\n"},
        {"reserved_attr_name", "E_SEMA_ATTR_RESERVED",
         "module neg\n@attr struct flat { x: i32 }\nfn main() -> i32 { 0 }\n"},
        {"flat_on_wrong_target", "E_SEMA_UNKNOWN_ATTR", "module neg\n@flat fn f() {}\nfn main() -> i32 { 0 }\n"},
        {"non_attr_struct_applied", "E_SEMA_NOT_ATTR_STRUCT",
         "module neg\nstruct Plain { x: i32 }\n@Plain(x = 1)\nfn main() -> i32 { 0 }\n"},
        {"unknown_attr_name", "E_SEMA_UNKNOWN_ATTR", "module neg\n@NoSuchAttr\nfn main() -> i32 { 0 }\n"},
        {"unknown_field", "E_SEMA_ATTR_UNKNOWN_FIELD",
         "module neg\n@attr struct Tag { label: Str }\n@Tag(nope = \"a\")\nfn main() -> i32 { 0 }\n"},
        {"duplicate_field", "E_SEMA_ATTR_DUPLICATE_FIELD",
         "module neg\n@attr struct Tag { label: Str }\n@Tag(label = \"a\", label = \"b\")\nfn main() -> i32 { 0 }\n"},
        {"missing_required_field", "E_SEMA_ATTR_MISSING_FIELD",
         "module neg\n@attr struct Tag { label: Str }\n@Tag\nfn main() -> i32 { 0 }\n"},
        {"positional_arg", "E_SEMA_ATTR_ARG",
         "module neg\n@attr struct Tag { label: Str }\n@Tag(\"a\")\nfn main() -> i32 { 0 }\n"},
        {"type_mismatch", "E_SEMA_TYPE_MISMATCH",
         "module neg\n@attr struct Tag { label: Str }\n@Tag(label = 123)\nfn main() -> i32 { 0 }\n"},
        {"non_const_runtime_call", "E_SEMA_CONST_EXPR",
         "module neg\n@attr struct Num { v: i32 }\nfn runtime_val() -> i32 { 7 }\n@Num(v = runtime_val())\nfn main() "
         "-> i32 { 0 }\n"},
        {"non_const_default_expr", "E_SEMA_CONST_EXPR",
         "module neg\nfn runtime_val() -> i32 { 7 }\n@attr struct BadDef { v: i32 = runtime_val() }\nfn main() -> i32 "
         "{ 0 }\n"},
        {"spec_const_in_attr_arg", "E_SEMA_CONST_EXPR",
         "module neg\n@spec_const(id = 0) const SC: u32 = 4u32\n@attr struct Num { v: u32 }\n@Num(v = SC)\nfn main() "
         "-> i32 { 0 }\n"},
        {"spec_const_in_attr_default", "E_SEMA_CONST_EXPR",
         "module neg\n@spec_const(id = 0) const SC: u32 = 4u32\n@attr struct Num { v: u32 = SC }\nfn main() -> i32 { "
         "0 }\n"},
        {"packed_const_struct_literal", "E_SEMA_CONST_EXPR",
         "module neg\n@packed struct Pkt { a: u8, b: u8 }\n@attr struct Wrap { p: Pkt }\n@Wrap(p = Pkt.{ a: 1u8, b: "
         "2u8 })\nfn main() -> i32 { 0 }\n"},
        {"negate_i8_min_overflow", "E_SEMA_CONST_OVERFLOW",
         "module neg\n@attr struct Small { v: i8 }\n@Small(v = -i8.MIN)\nfn main() -> i32 { 0 }\n"},
        {"private_cross_module_attr", "E_SEMA_PRIVATE",
         "module neg\nimport attrs\n@attrs.PrivateOnly(code = 1u32)\nfn main() -> i32 { 0 }\n"},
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
}

TEST(CustomAttrTest, FmtLintModuleCacheAndZeroCodegenImpactParity)
{
    const ScopedSetEnv pinStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const TempDirGuard tmp(makeUniqueTempDir("stria_custom_attr_tools"));
    ASSERT_FALSE(tmp.path().empty());

    const auto attrsPath = tmp.path() / "attrs.stria";
    const auto mainPath = tmp.path() / "main.stria";
    const auto unannotPath = tmp.path() / "unannot.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(attrsPath, kAttrsModuleSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kMainAnnotatedSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(unannotPath, kMainUnannotatedWithImportSrc));

    std::vector<std::string> bins;
    ASSERT_NO_FATAL_FAILURE(collectCompilerBinaries(bins));
    ASSERT_GE(bins.size(), 1U);

    // 1. Formatter idempotence and parity on both attrs.stria and main.stria.
    for (const auto& [label, src] :
         std::vector<std::pair<std::string, std::string>>{{"attrs", kAttrsModuleSrc}, {"main", kMainAnnotatedSrc}}) {
        std::string refFmt;
        for (const auto& bin : bins) {
            SCOPED_TRACE("fmt " + label + " compiler=" + bin);
            const auto fmtCopy = tmp.path() / ("fmt_" + label + ".stria");
            ASSERT_TRUE(StriaTest::writeTextFile(fmtCopy, src));
            const ProcResult r1 = runCommand({bin, "fmt", fmtCopy.string()});
            ASSERT_EQ(r1.exitCode, 0) << r1.stderrText << r1.stdoutText;
            const std::string once = readTextFile(fmtCopy);
            const ProcResult r2 = runCommand({bin, "fmt", "--check", fmtCopy.string()});
            EXPECT_EQ(r2.exitCode, 0) << r2.stderrText << r2.stdoutText;
            if (refFmt.empty()) {
                refFmt = once;
            } else {
                EXPECT_EQ(once, refFmt);
            }
        }
    }

    // 2. Lint passes cleanly on both attrs.stria and main.stria.
    for (const auto& bin : bins) {
        SCOPED_TRACE("lint compiler=" + bin);
        const ProcResult lintAttrs = runCommand({bin, "lint", attrsPath.string()});
        EXPECT_EQ(lintAttrs.exitCode, 0) << lintAttrs.stderrText << lintAttrs.stdoutText;
        const ProcResult lintMain = runCommand({bin, "lint", mainPath.string()});
        EXPECT_EQ(lintMain.exitCode, 0) << lintMain.stderrText << lintMain.stdoutText;
    }

    // 3. Module interface hash changes when custom annotations or @attr defaults change.
    const auto cacheProbeDir = tmp.path() / "cache_probe";
    const auto modA = cacheProbeDir / "m.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(cacheProbeDir / "attrs.stria", kAttrsModuleSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(
        modA, "module m\nimport attrs\npub struct S {\n    @attrs.Tag(label = \"v1\")\n    x: i32,\n}\n"));
    const std::string h1 = computeInterfaceHashForSource(modA);
    ASSERT_FALSE(h1.empty());
    ASSERT_TRUE(StriaTest::writeTextFile(
        modA, "module m\nimport attrs\npub struct S {\n    @attrs.Tag(label = \"v2\")\n    x: i32,\n}\n"));
    const std::string h2 = computeInterfaceHashForSource(modA);
    ASSERT_FALSE(h2.empty());
    EXPECT_NE(h1, h2);

    ASSERT_TRUE(StriaTest::writeTextFile(
        modA, "module m\nimport attrs\npub table T {\n    @attrs.Tag(label = \"c1\")\n    x: i32,\n}\n"));
    const std::string th1 = computeInterfaceHashForSource(modA);
    ASSERT_FALSE(th1.empty());
    ASSERT_TRUE(StriaTest::writeTextFile(
        modA, "module m\nimport attrs\npub table T {\n    @attrs.Tag(label = \"c2\")\n    x: i32,\n}\n"));
    const std::string th2 = computeInterfaceHashForSource(modA);
    ASSERT_FALSE(th2.empty());
    EXPECT_NE(th1, th2);

    ASSERT_TRUE(StriaTest::writeTextFile(
        modA, "module m\nimport attrs\npub enum E {\n    @attrs.Tag(label = \"e1\")\n    A,\n}\n"));
    const std::string eh1 = computeInterfaceHashForSource(modA);
    ASSERT_FALSE(eh1.empty());
    ASSERT_TRUE(StriaTest::writeTextFile(
        modA, "module m\nimport attrs\npub enum E {\n    @attrs.Tag(label = \"e2\")\n    A,\n}\n"));
    const std::string eh2 = computeInterfaceHashForSource(modA);
    ASSERT_FALSE(eh2.empty());
    EXPECT_NE(eh1, eh2);

    ASSERT_TRUE(StriaTest::writeTextFile(modA, "module m\n@attr pub struct Opt { v: i32 = 1 }\n"));
    const std::string dh1 = computeInterfaceHashForSource(modA);
    ASSERT_FALSE(dh1.empty());
    ASSERT_TRUE(StriaTest::writeTextFile(modA, "module m\n@attr pub struct Opt { v: i32 = 2 }\n"));
    const std::string dh2 = computeInterfaceHashForSource(modA);
    ASSERT_FALSE(dh2.empty());
    EXPECT_NE(dh1, dh2);

    // 4. Isolated CLI ModuleCache (--incremental) and BuildCache invalidation on both compilers.
    const std::string stdDirStr = (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
    for (size_t bi = 0; bi < bins.size(); ++bi) {
        const std::string& bin = bins[bi];
        SCOPED_TRACE("cli_cache compiler=" + bin);
        const auto cliWork = tmp.path() / ("cli_cache_" + std::to_string(bi));
        const auto cliCache = cliWork / "cache";
        const auto xdgCache = cliWork / "xdg_cache";
        const auto cliAttrs = cliWork / "attrs.stria";
        const auto cliMain = cliWork / "entry.stria";
        const std::vector<EnvOverride> cacheEnv = {
            {"XDG_CACHE_HOME", xdgCache.string()},
            {"STRIA_CACHE_DIR", std::nullopt},
            {"STRIA_NO_CACHE", std::nullopt},
            {"STRIA_STD_DIR", stdDirStr},
        };

        for (const bool useIncremental : {true, false}) {
            const auto runCheck = [&]() {
                if (useIncremental) {
                    return runCommandWithEnv(
                        {bin, "check", "--incremental", "--cache-dir", cliCache.string(), cliMain.string()}, cacheEnv);
                }
                return runCommandWithEnv({bin, "check", "--cache-dir", cliCache.string(), cliMain.string()}, cacheEnv);
            };

            ASSERT_TRUE(StriaTest::writeTextFile(cliAttrs, "module attrs\n@attr pub struct Opt { v: i32 = 1 }\n"));
            ASSERT_TRUE(StriaTest::writeTextFile(
                cliMain,
                "module entry\nimport attrs\n@attrs.Opt()\npub fn f() -> i32 { 0 }\nfn main() -> i32 { f() }\n"));
            const ProcResult ok1 = runCheck();
            ASSERT_EQ(ok1.exitCode, 0) << ok1.stderrText << ok1.stdoutText;

            // Mutate the @attr default in attrs.stria to an invalid expression so the cache invalidates.
            ASSERT_TRUE(StriaTest::writeTextFile(
                cliAttrs, "module attrs\nfn rt() -> i32 { 1 }\n@attr pub struct Opt { v: i32 = rt() }\n"));
            const ProcResult badDef = runCheck();
            EXPECT_NE(badDef.exitCode, 0) << "expected cache invalidation on @attr default edit";

            // Restore valid attrs.stria, then mutate custom attr application in entry.stria to invalid field.
            ASSERT_TRUE(StriaTest::writeTextFile(cliAttrs, "module attrs\n@attr pub struct Opt { v: i32 = 2 }\n"));
            const ProcResult ok2 = runCheck();
            ASSERT_EQ(ok2.exitCode, 0) << ok2.stderrText << ok2.stdoutText;

            ASSERT_TRUE(StriaTest::writeTextFile(cliMain,
                                                 "module entry\nimport attrs\n@attrs.Opt(bad = 1)\npub fn f() -> i32 { "
                                                 "0 }\nfn main() -> i32 { f() }\n"));
            const ProcResult badApp = runCheck();
            EXPECT_NE(badApp.exitCode, 0) << "expected cache invalidation on custom attr edit";
        }
    }

    // 5. Byte-identical C11 emission and strict C11/native runtime parity across all compilers.
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    for (size_t bi = 0; bi < bins.size(); ++bi) {
        const std::string& bin = bins[bi];
        SCOPED_TRACE("emit_c compiler=" + bin);
        const auto cAnnot = tmp.path() / ("annotated_" + std::to_string(bi) + ".c");
        const auto cUnannot = tmp.path() / ("unannot_" + std::to_string(bi) + ".c");

        const ProcResult emitAnnot = runCommand({bin, "emit-c", mainPath.string(), "-o", cAnnot.string()});
        ASSERT_EQ(emitAnnot.exitCode, 0) << emitAnnot.stderrText << emitAnnot.stdoutText;
        const ProcResult emitUnannot = runCommand({bin, "emit-c", unannotPath.string(), "-o", cUnannot.string()});
        ASSERT_EQ(emitUnannot.exitCode, 0) << emitUnannot.stderrText << emitUnannot.stdoutText;

        EXPECT_EQ(readTextFile(cAnnot), readTextFile(cUnannot))
            << "custom annotations must have zero impact on emitted C11";

        for (size_t ci = 0; ci < compilers.size(); ++ci) {
            const std::string& cc = compilers[ci];
            SCOPED_TRACE("cc=" + cc);
            const auto binAnnotC = tmp.path() / ("annotated_c_" + std::to_string(bi) + "_" + std::to_string(ci));
            const ProcResult ccRes = runCommand({cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2",
                                                 cAnnot.string(), "-o", binAnnotC.string(), "-lm"});
            ASSERT_EQ(ccRes.exitCode, 0) << ccRes.stderrText << ccRes.stdoutText;
            const ProcResult runAnnotC = runCommand({binAnnotC.string()});
            EXPECT_EQ(runAnnotC.exitCode, 0) << runAnnotC.stderrText;
            EXPECT_EQ(runAnnotC.stdoutText, "res=54\n");
        }
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    {
        const auto selfHost = StriaTest::ensureSelfHostNative();
        ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
        const auto binAnnotNative = tmp.path() / "annotated_native_bin";
        const auto binUnannotNative = tmp.path() / "unannot_native_bin";
        const std::vector<EnvOverride> emptyPathEnv = {
            {"PATH", std::string("")},
            {"STRIA_STD_DIR", stdDirStr},
        };
        const ProcResult bn1 = runCommandWithEnv(
            {selfHost->native.string(), "build-native", "--no-cache", mainPath.string(), "-o", binAnnotNative.string()},
            emptyPathEnv);
        ASSERT_EQ(bn1.exitCode, 0) << bn1.stderrText << bn1.stdoutText;
        const ProcResult bn2 = runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                  unannotPath.string(), "-o", binUnannotNative.string()},
                                                 emptyPathEnv);
        ASSERT_EQ(bn2.exitCode, 0) << bn2.stderrText << bn2.stdoutText;

        const ProcResult runAnnotN = runCommand({binAnnotNative.string()});
        const ProcResult runUnannotN = runCommand({binUnannotNative.string()});
        EXPECT_EQ(runAnnotN.exitCode, 0) << runAnnotN.stderrText;
        EXPECT_EQ(runUnannotN.exitCode, 0) << runUnannotN.stderrText;
        EXPECT_EQ(runAnnotN.stdoutText, "res=54\n");
        EXPECT_EQ(runUnannotN.stdoutText, "res=54\n");
    }
#endif
}

} // namespace CustomAttrTestDetail
