// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Lexer.h"
#include "LspServer.h"
#include "McpServer.h"
#include "Query.h"
#include "Source.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <charconv>
#include <cstdint>
#include <initializer_list>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace LspServerTestDetail {

using Stria::JsonValue;
using Stria::parseJson;

std::string frameLsp(std::string_view json)
{
    return "Content-Length: " + std::to_string(json.size()) + "\r\n\r\n" + std::string(json);
}

std::string makeJsonStr(std::string_view s)
{
    std::string out;
    Stria::appendJsonString(out, s);
    return out;
}

bool decodeLspFrames(std::string_view wire, std::vector<JsonValue>& outMsgs, std::string& errOut)
{
    outMsgs.clear();
    size_t pos = 0;
    while (pos < wire.size()) {
        const size_t hdrEnd = wire.find("\r\n\r\n", pos);
        if (hdrEnd == std::string_view::npos) {
            errOut = "missing CRLF header terminator in LSP output";
            return false;
        }
        const std::string_view hdr = wire.substr(pos, hdrEnd - pos);
        if (!hdr.starts_with("Content-Length: ")) {
            errOut = "unexpected header prefix in LSP output: " + std::string(hdr);
            return false;
        }
        const std::string_view lenSv = hdr.substr(16);
        size_t len = 0;
        const auto [ptr, ec] = std::from_chars(lenSv.data(), lenSv.data() + lenSv.size(), len);
        if (ec != std::errc{} || ptr != lenSv.data() + lenSv.size()) {
            errOut = "invalid Content-Length in LSP output";
            return false;
        }
        const size_t bodyStart = hdrEnd + 4U;
        if (bodyStart + len > wire.size()) {
            errOut = "truncated LSP body";
            return false;
        }
        const std::string_view body = wire.substr(bodyStart, len);
        JsonValue val;
        if (!parseJson(body, val, errOut, Stria::kLspMaxMessageBytes)) {
            return false;
        }
        outMsgs.push_back(std::move(val));
        pos = bodyStart + len;
    }
    return true;
}

const JsonValue* findPath(const JsonValue* root, std::initializer_list<std::string_view> keys)
{
    const JsonValue* cur = root;
    for (std::string_view k : keys) {
        if (cur == nullptr || cur->kind != JsonValue::Kind::Object) {
            return nullptr;
        }
        cur = cur->find(k);
    }
    return cur;
}

const JsonValue* findResponseById(const std::vector<JsonValue>& msgs, int64_t id)
{
    for (const auto& m : msgs) {
        const JsonValue* idVal = m.find("id");
        if (idVal != nullptr && idVal->kind == JsonValue::Kind::Int && idVal->intVal == id) {
            return &m;
        }
    }
    return nullptr;
}

const JsonValue* findCompletionItems(const std::vector<JsonValue>& msgs, int64_t id)
{
    const JsonValue* items = findPath(findResponseById(msgs, id), {"result", "items"});
    if (items == nullptr || items->kind != JsonValue::Kind::Array) {
        return nullptr;
    }
    return items;
}

const JsonValue* findCompletionItem(const std::vector<JsonValue>& msgs, int64_t id, std::string_view label)
{
    const JsonValue* items = findCompletionItems(msgs, id);
    if (items == nullptr) {
        return nullptr;
    }
    for (const auto& item : items->arrVal) {
        const JsonValue* lbl = findPath(&item, {"label"});
        if (lbl != nullptr && lbl->kind == JsonValue::Kind::String && lbl->strVal == label) {
            return &item;
        }
    }
    return nullptr;
}

bool hasCompletionLabel(const std::vector<JsonValue>& msgs, int64_t id, std::string_view label)
{
    return findCompletionItem(msgs, id, label) != nullptr;
}

void expectItemKind(const JsonValue* item, int64_t expectedKind, std::string_view context)
{
    EXPECT_NE(item, nullptr) << context;
    if (item == nullptr) {
        return;
    }
    const JsonValue* kindVal = findPath(item, {"kind"});
    EXPECT_NE(kindVal, nullptr) << context;
    if (kindVal == nullptr) {
        return;
    }
    EXPECT_EQ(kindVal->kind, JsonValue::Kind::Int) << context;
    if (kindVal->kind == JsonValue::Kind::Int) {
        EXPECT_EQ(kindVal->intVal, expectedKind) << context;
    }
}

void expectNonEmptyDetail(const JsonValue* item, std::string_view context)
{
    EXPECT_NE(item, nullptr) << context;
    if (item == nullptr) {
        return;
    }
    const JsonValue* detVal = findPath(item, {"detail"});
    EXPECT_NE(detVal, nullptr) << context;
    if (detVal == nullptr) {
        return;
    }
    EXPECT_EQ(detVal->kind, JsonValue::Kind::String) << context;
    if (detVal->kind == JsonValue::Kind::String) {
        EXPECT_FALSE(detVal->strVal.empty()) << context;
    }
}

uint32_t findZeroBasedLine(std::string_view src, std::string_view needle)
{
    const size_t pos = src.find(needle);
    if (pos == std::string_view::npos) {
        return UINT32_MAX;
    }
    uint32_t line = 0;
    for (size_t i = 0; i < pos; ++i) {
        if (src[i] == '\n') {
            ++line;
        }
    }
    return line;
}

std::string makeInitFrame(int64_t id = 1)
{
    return frameLsp(R"({"jsonrpc":"2.0","id":)" + std::to_string(id) + R"(,"method":"initialize","params":{}})");
}

std::string makeDidOpenFrame(std::string_view uri, std::string_view text, int64_t version = 1)
{
    return frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                    + makeJsonStr(uri) + R"(,"languageId":"stria","version":)" + std::to_string(version) + R"(,"text":)"
                    + makeJsonStr(text) + R"(}}})");
}

std::string makeDidChangeFrame(std::string_view uri, std::string_view text, int64_t version)
{
    return frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                    + makeJsonStr(uri) + R"(,"version":)" + std::to_string(version) + R"(},"contentChanges":[{"text":)"
                    + makeJsonStr(text) + R"(}]}})");
}

std::string makeDidSaveFrame(std::string_view uri, std::string_view text)
{
    return frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didSave","params":{"textDocument":{"uri":)"
                    + makeJsonStr(uri) + R"(},"text":)" + makeJsonStr(text) + R"(}})");
}

std::string makeDidCloseFrame(std::string_view uri)
{
    return frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":)"
                    + makeJsonStr(uri) + R"(}}})");
}

std::string makeCompletionFrame(int64_t id, std::string_view uri, uint32_t line, uint32_t character)
{
    return frameLsp(R"({"jsonrpc":"2.0","id":)" + std::to_string(id)
                    + R"(,"method":"textDocument/completion","params":{"textDocument":{"uri":)" + makeJsonStr(uri)
                    + R"(},"position":{"line":)" + std::to_string(line) + R"(,"character":)" + std::to_string(character)
                    + R"(}}})");
}

std::string makeHoverFrame(int64_t id, std::string_view uri, uint32_t line, uint32_t character)
{
    return frameLsp(R"({"jsonrpc":"2.0","id":)" + std::to_string(id)
                    + R"(,"method":"textDocument/hover","params":{"textDocument":{"uri":)" + makeJsonStr(uri)
                    + R"(},"position":{"line":)" + std::to_string(line) + R"(,"character":)" + std::to_string(character)
                    + R"(}}})");
}

std::string makeDefinitionFrame(int64_t id, std::string_view uri, uint32_t line, uint32_t character)
{
    return frameLsp(R"({"jsonrpc":"2.0","id":)" + std::to_string(id)
                    + R"(,"method":"textDocument/definition","params":{"textDocument":{"uri":)" + makeJsonStr(uri)
                    + R"(},"position":{"line":)" + std::to_string(line) + R"(,"character":)" + std::to_string(character)
                    + R"(}}})");
}

std::string makeDocSymbolFrame(int64_t id, std::string_view uri)
{
    return frameLsp(R"({"jsonrpc":"2.0","id":)" + std::to_string(id)
                    + R"(,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":)" + makeJsonStr(uri)
                    + R"(}}})");
}

std::string makeShutdownExitFrames(int64_t shutdownId)
{
    return frameLsp(R"({"jsonrpc":"2.0","id":)" + std::to_string(shutdownId) + R"(,"method":"shutdown"})")
        + frameLsp(R"({"jsonrpc":"2.0","method":"exit"})");
}

} // namespace LspServerTestDetail

TEST(LspServerTest, BuiltinTypeReceiverAndImplDotCompletions)
{
    using namespace LspServerTestDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_lsp_dot_comp");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto docFile = guard.path() / "dot_methods.stria";
    const std::string docUri = Stria::encodeFileUri(docFile);

    // Baseline document covering std/traits, structs, impl blocks, nested fields, SIMD, and tables.
    const std::string cleanSrc =
        "module dot_methods\n"
        "\n"
        "import std/traits as traits\n"
        "\n"
        "struct Point {\n"
        "    x: i32,\n"
        "    y: i32,\n"
        "}\n"
        "\n"
        "struct Mid {\n"
        "    pt: Point,\n"
        "}\n"
        "\n"
        "struct Outer {\n"
        "    mid: Mid,\n"
        "}\n"
        "\n"
        "impl Point {\n"
        "    pub fn origin() -> Self {\n"
        "        Point.{ x: 0, y: 0 }\n"
        "    }\n"
        "    pub fn manhattan(self: Self) -> i32 {\n"
        "        self.x + self.y\n"
        "    }\n"
        "}\n"
        "\n"
        "impl traits.Eq for Point {\n"
        "    pub fn eq(in a: Self, in b: Self) -> bool {\n"
        "        (a.x == b.x) and (a.y == b.y)\n"
        "    }\n"
        "}\n"
        "\n"
        "enum Result[T, E] {\n"
        "    Ok(T),\n"
        "    Err(E),\n"
        "}\n"
        "\n"
        "impl[T, E] Result[T, E] {\n"
        "    pub fn is_ok(in r: Self) -> bool {\n"
        "        match r {\n"
        "            .Ok(_) => true,\n"
        "            .Err(_) => false,\n"
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        "table Units {\n"
        "    hp: i32,\n"
        "}\n"
        "\n"
        "fn main() -> i32 needs Alloc {\n"
        "    let pos: Point = Point.origin()\n"
        "    let outer: Outer = Outer.{ mid: Mid.{ pt: pos } }\n"
        "    var nums: Vec[i32] = Vec.[i32].new()\n"
        "    Vec.push(inout nums, 1)\n"
        "    let s: Str = \"hello\"\n"
        "    var owned: String = String.from_str(s)\n"
        "    let sl: view [i32] = Vec.as_slice(nums)\n"
        "    let tbl: Units = Units.new(4usize)\n"
        "    let v4: f32x4 = f32x4.splat(1.0f32)\n"
        "    let _n: usize = Slice.len(sl) + String.len(owned) + Table.len(tbl)\n"
        "    let _v: f32 = v4.x\n"
        "    outer.mid.pt.x\n"
        "}\n";

    const std::string marker = "    outer.mid.pt.x\n";
    const uint32_t probeLine = findZeroBasedLine(cleanSrc, marker);
    ASSERT_NE(probeLine, UINT32_MAX);

    auto makeEdited = [&](std::string_view probeLineText) {
        std::string out = cleanSrc;
        const size_t at = out.find(marker);
        EXPECT_NE(at, std::string::npos);
        if (at != std::string::npos) {
            out.replace(at, marker.size(), "    " + std::string(probeLineText) + "\n" + marker);
        }
        return out;
    };

    std::string wire;
    wire += makeInitFrame(1);
    wire += makeDidOpenFrame(docUri, cleanSrc, 1);

    struct ProbeCase
    {
        int64_t id;
        std::string line;
    };
    const std::vector<ProbeCase> probes = {
        {10, "Vec."},     {11, "Vec.pu"},        {12, "Vec.[i32].pu"},
        {13, "Slice."},   {14, "Str."},          {15, "String."},
        {16, "TempVec."}, {17, "TempStr."},      {18, "BumpArena."},
        {19, "Option."},  {20, "Sys."},          {21, "fmt."},
        {22, "Table."},   {23, "Point."},        {24, "Result."},
        {25, "pos."},     {26, "nums."},         {27, "s."},
        {28, "owned."},   {29, "sl."},           {30, "tbl."},
        {31, "tbl.col."}, {32, "v4."},           {33, "f32x4."},
        {34, "Kernel."},  {35, "outer.mid.pt."}, {36, "outer.mid.nope."},
        {37, "nums[0]."},
    };

    int64_t ver = 2;
    for (const auto& p : probes) {
        wire += makeDidChangeFrame(docUri, makeEdited(p.line), ver++);
        wire += makeCompletionFrame(p.id, docUri, probeLine, static_cast<uint32_t>(4U + p.line.size()));
    }
    wire += makeShutdownExitFrames(99);

    std::istringstream iss(wire);
    std::ostringstream oss;
    ASSERT_EQ(Stria::runLspServer(iss, oss), 0);

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeLspFrames(oss.str(), msgs, decodeErr)) << decodeErr;

    // Verify all 13 Vec built-in methods from Sema.cpp.
    for (std::string_view m : {"new", "with_capacity", "push", "pop", "len", "capacity", "is_empty", "clear", "reserve",
                               "resize", "extend_from_slice", "as_slice", "as_mut_slice"}) {
        const JsonValue* item = findCompletionItem(msgs, 10, m);
        EXPECT_NE(item, nullptr) << "Vec. missing method: " << m;
        if (item == nullptr) {
            continue;
        }
        expectItemKind(item, 2, m);
        expectNonEmptyDetail(item, m);
    }

    // Verify prefix filtering on `Vec.pu` and generic receiver `Vec.[i32].pu`.
    EXPECT_TRUE(hasCompletionLabel(msgs, 11, "push"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 11, "pop"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 11, "len"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 12, "push"));

    // Verify Slice built-in methods.
    for (std::string_view m : {"len", "as_view", "as_mut", "sub", "copy", "copy_at", "fill"}) {
        EXPECT_TRUE(hasCompletionLabel(msgs, 13, m)) << "Slice. missing: " << m;
    }

    // Verify trait impl methods on Str from std/traits.
    EXPECT_TRUE(hasCompletionLabel(msgs, 14, "eq"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 14, "cmp"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 14, "hash"));

    // Verify String built-in methods.
    for (std::string_view m :
         {"new", "with_capacity", "from_str", "fmt", "push_str", "as_str", "as_bytes", "len", "is_empty", "clear"}) {
        EXPECT_TRUE(hasCompletionLabel(msgs, 15, m)) << "String. missing: " << m;
    }

    // Verify TempVec, TempStr, BumpArena, Option, Sys, fmt, and Table namespaces.
    for (std::string_view m : {"new", "with_capacity", "push", "len", "as_slice", "as_mut_slice"}) {
        EXPECT_TRUE(hasCompletionLabel(msgs, 16, m)) << "TempVec. missing: " << m;
    }
    for (std::string_view m : {"new", "from_str", "fmt", "push_str", "as_str", "len"}) {
        EXPECT_TRUE(hasCompletionLabel(msgs, 17, m)) << "TempStr. missing: " << m;
    }
    EXPECT_TRUE(hasCompletionLabel(msgs, 18, "new"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 18, "reset"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 19, "Some"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 19, "None"));
    for (std::string_view m : {"syscall0", "syscall1", "syscall2", "syscall3", "syscall4", "syscall5", "syscall6",
                               "slice_ptr", "mut_slice_ptr", "cstr_ptr"}) {
        EXPECT_TRUE(hasCompletionLabel(msgs, 20, m)) << "Sys. missing: " << m;
    }
    EXPECT_TRUE(hasCompletionLabel(msgs, 21, "to"));
    for (std::string_view m : {"len", "push", "insert", "remove", "is_alive", "get", "each", "par_each"}) {
        EXPECT_TRUE(hasCompletionLabel(msgs, 22, m)) << "Table. missing: " << m;
    }

    // Verify type receivers expose inherent impl methods, trait impl methods, and enum variants.
    EXPECT_TRUE(hasCompletionLabel(msgs, 23, "origin"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 23, "manhattan"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 23, "eq"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 24, "Ok"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 24, "Err"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 24, "is_ok"));

    // Verify struct value receiver suggests only fields and never type-qualified impl methods.
    expectItemKind(findCompletionItem(msgs, 25, "x"), 5, "pos.x");
    expectItemKind(findCompletionItem(msgs, 25, "y"), 5, "pos.y");
    EXPECT_FALSE(hasCompletionLabel(msgs, 25, "manhattan"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 25, "origin"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 25, "eq"));

    // Verify Stria rejects value dot-methods on Vec, Str, String, and slices.
    EXPECT_FALSE(hasCompletionLabel(msgs, 26, "push"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 26, "len"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 27, "len"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 27, "eq"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 28, "push_str"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 29, "len"));

    // Verify table value receiver suggests only `.col`, and `tbl.col.` suggests column names.
    EXPECT_TRUE(hasCompletionLabel(msgs, 30, "col"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 30, "hp"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 30, "push"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 31, "hp"));

    // Verify SIMD value receiver suggests lanes only, while SIMD type receiver suggests constructors.
    for (std::string_view lane : {"x", "y", "z", "w"}) {
        expectItemKind(findCompletionItem(msgs, 32, lane), 5, lane);
    }
    EXPECT_FALSE(hasCompletionLabel(msgs, 32, "splat"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 32, "min"));
    for (std::string_view m : {"new", "splat", "load", "store"}) {
        EXPECT_TRUE(hasCompletionLabel(msgs, 33, m)) << "f32x4. missing: " << m;
    }

    // Verify Kernel namespace includes Push alongside dispatch_cpu and spirv.
    EXPECT_TRUE(hasCompletionLabel(msgs, 34, "dispatch_cpu"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 34, "spirv"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 34, "Push"));

    // Verify 3-segment field chains resolve nested fields and bail out on unknown segments.
    EXPECT_TRUE(hasCompletionLabel(msgs, 35, "x"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 35, "y"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 36, "x"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 36, "y"));

    // Verify indexing `nums[0].` does not strip `[0]` to suggest Vec methods.
    EXPECT_FALSE(hasCompletionLabel(msgs, 37, "push"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 37, "len"));
}

TEST(LspServerTest, UnfinishedLinesPreserveLocalsWithoutLeakingSiblingBlocks)
{
    using namespace LspServerTestDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_lsp_unfinished");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string snapUri = Stria::encodeFileUri(guard.path() / "snap.stria");
    const std::string freshUri = Stria::encodeFileUri(guard.path() / "never_clean.stria");

    // Clean snapshot with sibling blocks, loops, scope, and catch blocks.
    const std::string cleanSnap =
        "module snap\n"
        "\n"
        "enum MyErr { Fail }\n"
        "\n"
        "fn may_fail(flag: bool) -> i32 fails MyErr {\n"
        "    if flag { fail MyErr.Fail }\n"
        "    1\n"
        "}\n"
        "\n"
        "fn other_fn(other_param: i32) -> i32 {\n"
        "    let other_local: i32 = other_param + 1\n"
        "    other_local\n"
        "}\n"
        "\n"
        "fn work(alpha: i32, inout pos: usize) -> usize needs Tasks {\n"
        "    if alpha > 0 {\n"
        "        let sibling_secret: i32 = 99\n"
        "        let _u: i32 = sibling_secret\n"
        "    }\n"
        "    for loop_idx in 0usize..3usize {\n"
        "        let loop_inner: usize = loop_idx\n"
        "        let _k: usize = loop_inner\n"
        "    }\n"
        "    scope |sh_handle| {\n"
        "        let _s: bool = Scope.cancelled(sh_handle)\n"
        "    }\n"
        "    let _c: i32 = may_fail(false) catch |err_val, trace_val| {\n"
        "        let _tl: usize = ErrorTrace.len(trace_val)\n"
        "        match err_val { .Fail => 0 }\n"
        "    }\n"
        "    let poster: usize = pos + 1usize\n"
        "    poster\n"
        "}\n";

    const std::string cleanMarker = "    poster\n";
    const uint32_t cleanProbeLine = findZeroBasedLine(cleanSnap, cleanMarker);
    ASSERT_NE(cleanProbeLine, UINT32_MAX);

    auto insertBeforePoster = [&](std::string_view snippet) {
        std::string out = cleanSnap;
        const size_t at = out.find(cleanMarker);
        EXPECT_NE(at, std::string::npos);
        if (at != std::string::npos) {
            out.replace(at, cleanMarker.size(), std::string(snippet) + cleanMarker);
        }
        return out;
    };

    const std::string brokenIfPo = insertBeforePoster("    if po\n");
    const std::string brokenLetRhs = insertBeforePoster("    let unfinished_var = alpha + \n");
    const std::string multilineEq = insertBeforePoster("    let multi_eq =\n        po\n");
    const std::string multilinePlus = insertBeforePoster("    let multi_plus = alpha +\n        po\n");

    // Brand-new buffer with syntax errors and a closed sibling block.
    const std::string neverClean =
        "module never_clean\n"
        "struct Point {\n"
        "    x: i32,\n"
        "    y: i32,\n"
        "}\n"
        "fn fresh(inout pos: usize) -> usize {\n"
        "    if pos > 0usize {\n"
        "        let closed_only = 42\n"
        "    }\n"
        "    let pt = Point.{ x: 3, y: 4 }\n"
        "    if po\n";

    const std::string neverCleanDotPt =
        "module never_clean\n"
        "struct Point {\n"
        "    x: i32,\n"
        "    y: i32,\n"
        "}\n"
        "fn fresh(inout pos: usize) -> usize {\n"
        "    let pt = Point.{ x: 3, y: 4 }\n"
        "    pt.\n";

    std::string wire;
    wire += makeInitFrame(1);
    wire += makeDidOpenFrame(snapUri, cleanSnap, 1);
    // Clean-file completion verifies closed for, scope, and catch header bindings do not leak.
    wire += makeCompletionFrame(9, snapUri, cleanProbeLine, 4);

    wire += makeDidChangeFrame(snapUri, brokenIfPo, 2);
    wire += makeCompletionFrame(10, snapUri, cleanProbeLine, 9);
    wire += makeCompletionFrame(11, snapUri, cleanProbeLine, 4);

    wire += makeDidChangeFrame(snapUri, brokenLetRhs, 3);
    wire += makeCompletionFrame(12, snapUri, cleanProbeLine, 33);

    wire += makeDidChangeFrame(snapUri, multilineEq, 4);
    wire += makeCompletionFrame(13, snapUri, cleanProbeLine + 1U, 10);

    wire += makeDidChangeFrame(snapUri, multilinePlus, 5);
    wire += makeCompletionFrame(14, snapUri, cleanProbeLine + 1U, 10);

    // Never-clean file checks.
    const uint32_t freshIfLine = findZeroBasedLine(neverClean, "    if po\n");
    ASSERT_NE(freshIfLine, UINT32_MAX);
    const uint32_t freshDotLine = findZeroBasedLine(neverCleanDotPt, "    pt.\n");
    ASSERT_NE(freshDotLine, UINT32_MAX);

    wire += makeDidOpenFrame(freshUri, neverClean, 1);
    wire += makeCompletionFrame(20, freshUri, freshIfLine, 9);
    wire += makeCompletionFrame(21, freshUri, freshIfLine, 4);
    wire += makeDidChangeFrame(freshUri, neverCleanDotPt, 2);
    wire += makeCompletionFrame(22, freshUri, freshDotLine, 7);
    wire += makeShutdownExitFrames(99);

    std::istringstream iss(wire);
    std::ostringstream oss;
    ASSERT_EQ(Stria::runLspServer(iss, oss), 0);

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeLspFrames(oss.str(), msgs, decodeErr)) << decodeErr;

    // Clean-file check excludes closed for, scope, and catch header bindings.
    EXPECT_TRUE(hasCompletionLabel(msgs, 9, "alpha"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 9, "pos"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 9, "poster"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 9, "sibling_secret"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 9, "loop_idx"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 9, "loop_inner"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 9, "sh_handle"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 9, "err_val"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 9, "trace_val"));

    // Unfinished `if po` suggests `pos` and `poster` without sibling leakage.
    EXPECT_TRUE(hasCompletionLabel(msgs, 10, "pos"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 10, "poster"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 11, "alpha"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 11, "pos"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 11, "poster"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 11, "sibling_secret"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 11, "loop_idx"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 11, "sh_handle"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 11, "err_val"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 11, "other_param"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 11, "other_local"));

    // Unfinished single-line and multiline `let` initializers exclude the binding itself.
    EXPECT_TRUE(hasCompletionLabel(msgs, 12, "alpha"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 12, "pos"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 12, "unfinished_var"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 13, "pos"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 13, "multi_eq"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 14, "pos"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 14, "multi_plus"));

    // Never-clean buffer sees `pos` and `pt`, drops `closed_only`, and resolves `pt.` fields.
    EXPECT_TRUE(hasCompletionLabel(msgs, 20, "pos"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 21, "pos"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 21, "pt"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 21, "closed_only"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 22, "x"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 22, "y"));
}

TEST(LspServerTest, KeywordsStaySynchronizedWithLexer)
{
    using namespace LspServerTestDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_lsp_keywords");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string docUri = Stria::encodeFileUri(guard.path() / "kw.stria");
    const std::string src =
        "module kw\n"
        "\n"
        "fn main() -> i32 {\n"
        "    0\n"
        "}\n";

    std::string wire;
    wire += makeInitFrame(1);
    wire += makeDidOpenFrame(docUri, src, 1);
    wire += makeCompletionFrame(10, docUri, 3, 4);
    wire += makeShutdownExitFrames(99);

    std::istringstream iss(wire);
    std::ostringstream oss;
    ASSERT_EQ(Stria::runLspServer(iss, oss), 0);

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeLspFrames(oss.str(), msgs, decodeErr)) << decodeErr;

    // Verify previously missing keywords `impl`, `trait`, and `race`.
    for (std::string_view mustHave : {"impl", "trait", "race"}) {
        const JsonValue* item = findCompletionItem(msgs, 10, mustHave);
        EXPECT_NE(item, nullptr) << "missing keyword: " << mustHave;
        if (item == nullptr) {
            continue;
        }
        expectItemKind(item, 14, mustHave);
    }

    // Verify every keyword in `Stria::allKeywords()` appears in completions and lexes as a keyword.
    const auto keywords = Stria::allKeywords();
    EXPECT_GE(keywords.size(), 60U);

    Stria::SourceManager sm;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    std::string allKwSource;
    for (std::string_view kw : keywords) {
        const JsonValue* item = findCompletionItem(msgs, 10, kw);
        EXPECT_NE(item, nullptr) << "LSP completion missing lexer keyword: " << kw;
        if (item != nullptr) {
            expectItemKind(item, 14, kw);
        }
        allKwSource += kw;
        allKwSource.push_back(' ');
    }

    const Stria::FileId fid = sm.addFile("all_keywords.stria", allKwSource);
    const Stria::TokenPool toks = Stria::lexFile(fid, sm, strings, diags);
    EXPECT_FALSE(diags.hasErrors());
    ASSERT_EQ(toks.count(), static_cast<uint32_t>(keywords.size()) + 1U);
    for (size_t i = 0; i < keywords.size(); ++i) {
        const Stria::TokenKind tk = toks.kinds[static_cast<uint32_t>(i + 1U)];
        EXPECT_NE(tk, Stria::TokenKind::Ident) << "keyword lexed as Ident: " << keywords[i];
        EXPECT_NE(tk, Stria::TokenKind::Invalid) << "keyword lexed as Invalid: " << keywords[i];
    }
}

TEST(LspServerTest, CommentsStringsUtf16AndOverlayLifecycle)
{
    using namespace LspServerTestDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_lsp_overlay");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto helperFile = guard.path() / "helper.stria";
    const auto mainFile = guard.path() / "main.stria";
    const std::string helperUri = Stria::encodeFileUri(helperFile);
    const std::string mainUri = Stria::encodeFileUri(mainFile);

    const std::string helperDisk =
        "module helper\n"
        "pub fn orig_fn() -> i32 { 1 }\n";
    const std::string helperOverlay =
        "module helper\n"
        "pub fn orig_fn() -> i32 { 1 }\n"
        "pub fn added_fn() -> i32 { 2 }\n";
    ASSERT_TRUE(StriaTest::writeTextFile(helperFile, helperDisk));

    // Line 5 places a UTF-16 surrogate pair (`😀`, 2 units) before `Vec.len(v)`.
    // `    let _p = ("` = 15 units, `😀` = 2 units, `", Vec.le` puts `Vec.le` end at col 26.
    const std::string mainSrc =
        "module main\n"
        "import helper\n"
        "fn main() -> i32 {\n"
        "    // Vec.\n"
        "    let v: Vec[i32] = Vec.[i32].new()\n"
        "    let _p = (\"😀\", Vec.len(v))\n"
        "    let _t: Str = \"Vec.\"\n"
        "    helper.orig_fn()\n"
        "}\n";
    ASSERT_TRUE(StriaTest::writeTextFile(mainFile, mainSrc));

    std::string wire;
    wire += makeInitFrame(1);
    wire += makeDidOpenFrame(mainUri, mainSrc, 1);
    // Suppress completion inside a line comment and inside a string literal.
    wire += makeCompletionFrame(10, mainUri, 3, 11);
    wire += makeCompletionFrame(11, mainUri, 6, 23);
    // Complete `Vec.le` after a UTF-16 surrogate pair on the same line.
    wire += makeCompletionFrame(12, mainUri, 5, 26);
    // Complete `helper.` against the on-disk file before opening an overlay.
    wire += makeCompletionFrame(13, mainUri, 7, 11);

    // Open `helper.stria` overlay with `added_fn` and confirm `main.stria` invalidates its cache.
    wire += makeDidOpenFrame(helperUri, helperOverlay, 1);
    wire += makeCompletionFrame(14, mainUri, 7, 11);

    // Close `helper.stria` overlay and confirm `main.stria` reverts to the on-disk file.
    wire += makeDidCloseFrame(helperUri);
    wire += makeCompletionFrame(15, mainUri, 7, 11);
    wire += makeShutdownExitFrames(99);

    std::istringstream iss(wire);
    std::ostringstream oss;
    ASSERT_EQ(Stria::runLspServer(iss, oss), 0);

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeLspFrames(oss.str(), msgs, decodeErr)) << decodeErr;

    const JsonValue* commentItems = findCompletionItems(msgs, 10);
    ASSERT_NE(commentItems, nullptr);
    EXPECT_TRUE(commentItems->arrVal.empty());

    const JsonValue* strItems = findCompletionItems(msgs, 11);
    ASSERT_NE(strItems, nullptr);
    EXPECT_TRUE(strItems->arrVal.empty());

    EXPECT_TRUE(hasCompletionLabel(msgs, 12, "len"));

    EXPECT_TRUE(hasCompletionLabel(msgs, 13, "orig_fn"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 13, "added_fn"));

    EXPECT_TRUE(hasCompletionLabel(msgs, 14, "orig_fn"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 14, "added_fn"));

    EXPECT_TRUE(hasCompletionLabel(msgs, 15, "orig_fn"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 15, "added_fn"));
}

TEST(LspServerTest, DocumentCacheAndLargeFileDidChangeCompletionAndDidSave)
{
    using namespace LspServerTestDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_lsp_large_cache");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto largeFile = guard.path() / "large.stria";
    const std::string largeUri = Stria::encodeFileUri(largeFile);

    // Build a valid file over 2,000 lines to exercise the large-file fast path.
    std::string largeBase =
        "module large\n"
        "\n"
        "struct Point {\n"
        "    x: i32,\n"
        "    y: i32,\n"
        "}\n"
        "\n"
        "impl Point {\n"
        "    pub fn sum(self: Self) -> i32 {\n"
        "        self.x + self.y\n"
        "    }\n"
        "}\n\n";

    uint32_t lineCount = 13U;
    for (int i = 0; i < 760; ++i) {
        largeBase += "fn helper_" + std::to_string(i) + "(v: i32) -> i32 {\n"
                                                        "    v + 1\n"
                                                        "}\n";
        lineCount += 3U;
    }

    const uint32_t tailStartLine = lineCount;
    const std::string cleanTail =
        "fn target(pos: Point) -> i32 needs Alloc {\n"
        "    var items: Vec[i32] = Vec.[i32].new()\n"
        "    Vec.push(inout items, pos.x)\n"
        "    let total: i32 = helper_0(Point.sum(pos))\n"
        "    total\n"
        "}\n";

    const std::string dirtyTailUnfinished =
        "fn target(pos: Point) -> i32 needs Alloc {\n"
        "    var items: Vec[i32] = Vec.[i32].new()\n"
        "    Vec.push(inout items, pos.x)\n"
        "    let total: i32 = helper_0(Point.sum(pos))\n"
        "    if po\n"
        "    total\n"
        "}\n"
        "fn added_outline_fn() -> i32 {\n"
        "    0\n"
        "}\n";

    const std::string dirtyTailVecDot =
        "fn target(pos: Point) -> i32 needs Alloc {\n"
        "    var items: Vec[i32] = Vec.[i32].new()\n"
        "    Vec.push(inout items, pos.x)\n"
        "    let total: i32 = helper_0(Point.sum(pos))\n"
        "    Vec.pu\n"
        "    total\n"
        "}\n";

    const std::string dirtyTailPosDot =
        "fn target(pos: Point) -> i32 needs Alloc {\n"
        "    var items: Vec[i32] = Vec.[i32].new()\n"
        "    Vec.push(inout items, pos.x)\n"
        "    let total: i32 = helper_0(Point.sum(pos))\n"
        "    pos.\n"
        "    total\n"
        "}\n";

    const std::string savedBrokenTail =
        "fn target(pos: Point) -> i32 needs Alloc {\n"
        "    let bad: i32 = true\n"
        "    bad\n"
        "}\n";

    const std::string cleanLarge = largeBase + cleanTail;
    ASSERT_TRUE(StriaTest::writeTextFile(largeFile, cleanLarge));

    std::string wire;
    wire += makeInitFrame(1);
    wire += makeDidOpenFrame(largeUri, cleanLarge, 1);
    // Repeated queries on the identical buffer hit the document cache.
    wire += makeHoverFrame(10, largeUri, tailStartLine + 3U, 23);
    wire += makeDefinitionFrame(11, largeUri, tailStartLine + 3U, 23);
    wire += makeDocSymbolFrame(12, largeUri);
    wire += makeCompletionFrame(13, largeUri, tailStartLine + 4U, 4);

    // Keystroke edits on the large file defer full diagnostics while serving completions and outlines.
    wire += makeDidChangeFrame(largeUri, largeBase + dirtyTailUnfinished, 2);
    wire += makeCompletionFrame(20, largeUri, tailStartLine + 4U, 9);
    wire += makeDocSymbolFrame(23, largeUri);
    wire += makeDidChangeFrame(largeUri, largeBase + dirtyTailVecDot, 3);
    wire += makeCompletionFrame(21, largeUri, tailStartLine + 4U, 10);
    wire += makeDidChangeFrame(largeUri, largeBase + dirtyTailPosDot, 4);
    wire += makeCompletionFrame(22, largeUri, tailStartLine + 4U, 8);

    // Saving a broken buffer triggers a full Sema pass and publishes diagnostics.
    wire += makeDidSaveFrame(largeUri, largeBase + savedBrokenTail);
    wire += makeShutdownExitFrames(99);

    std::istringstream iss(wire);
    std::ostringstream oss;
    ASSERT_EQ(Stria::runLspServer(iss, oss), 0);

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeLspFrames(oss.str(), msgs, decodeErr)) << decodeErr;

    // Expect two diagnostic notifications, one from didOpen and one from didSave.
    std::vector<const JsonValue*> diagNotifs;
    for (const auto& m : msgs) {
        const JsonValue* meth = findPath(&m, {"method"});
        if (meth != nullptr && meth->kind == JsonValue::Kind::String
            && meth->strVal == "textDocument/publishDiagnostics") {
            diagNotifs.push_back(&m);
        }
    }
    ASSERT_EQ(diagNotifs.size(), 2U);

    const JsonValue* openDiags = findPath(diagNotifs[0], {"params", "diagnostics"});
    ASSERT_NE(openDiags, nullptr);
    ASSERT_EQ(openDiags->kind, JsonValue::Kind::Array);
    EXPECT_TRUE(openDiags->arrVal.empty());

    const JsonValue* saveDiags = findPath(diagNotifs[1], {"params", "diagnostics"});
    ASSERT_NE(saveDiags, nullptr);
    ASSERT_EQ(saveDiags->kind, JsonValue::Kind::Array);
    EXPECT_FALSE(saveDiags->arrVal.empty());

    // Verify cached hover, definition, documentSymbol, and clean completion responses.
    const JsonValue* hoverVal = findPath(findResponseById(msgs, 10), {"result", "contents", "value"});
    ASSERT_NE(hoverVal, nullptr);
    ASSERT_EQ(hoverVal->kind, JsonValue::Kind::String);
    EXPECT_NE(hoverVal->strVal.find("fn helper_0(v: i32) -> i32"), std::string::npos) << hoverVal->strVal;

    const JsonValue* defLine = findPath(findResponseById(msgs, 11), {"result", "range", "start", "line"});
    ASSERT_NE(defLine, nullptr);
    ASSERT_EQ(defLine->kind, JsonValue::Kind::Int);
    EXPECT_EQ(defLine->intVal, 13);

    const JsonValue* syms = findPath(findResponseById(msgs, 12), {"result"});
    ASSERT_NE(syms, nullptr);
    ASSERT_EQ(syms->kind, JsonValue::Kind::Array);
    EXPECT_GT(syms->arrVal.size(), 700U);

    EXPECT_TRUE(hasCompletionLabel(msgs, 13, "pos"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 13, "total"));

    // Verify dirty large-file completions and single-file parse outline refresh.
    EXPECT_TRUE(hasCompletionLabel(msgs, 20, "pos"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 21, "push"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 22, "x"));
    EXPECT_TRUE(hasCompletionLabel(msgs, 22, "y"));
    EXPECT_FALSE(hasCompletionLabel(msgs, 22, "sum"));

    const JsonValue* dirtySyms = findPath(findResponseById(msgs, 23), {"result"});
    ASSERT_NE(dirtySyms, nullptr);
    ASSERT_EQ(dirtySyms->kind, JsonValue::Kind::Array);
    bool foundAddedOutline = false;
    for (const auto& s : dirtySyms->arrVal) {
        const JsonValue* nm = findPath(&s, {"name"});
        if (nm != nullptr && nm->kind == JsonValue::Kind::String && nm->strVal == "added_outline_fn") {
            foundAddedOutline = true;
            break;
        }
    }
    EXPECT_TRUE(foundAddedOutline);
}
