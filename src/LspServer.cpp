// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "LspServer.h"

#include "Ast.h"
#include "Diag.h"
#include "Formatter.h"
#include "Lexer.h"
#include "McpServer.h"
#include "ModuleGraph.h"
#include "Parser.h"
#include "Query.h"
#include "Sema.h"
#include "Source.h"
#include "Types.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <istream>
#include <limits>
#include <optional>
#include <ostream>
#include <sstream>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#ifndef STRIA_VERSION
#define STRIA_VERSION "0.1.0"
#endif

namespace Stria {

namespace LspDetail {

struct LspPosition
{
    uint32_t line = 0;
    uint32_t character = 0;
};

struct LspRange
{
    LspPosition start{};
    LspPosition end{};
};

int hexDigitVal(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

bool isIdentChar(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

bool startsWithCaseInsensitive(std::string_view s, std::string_view prefix)
{
    if (s.size() < prefix.size()) {
        return false;
    }
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(s[i])) != std::tolower(static_cast<unsigned char>(prefix[i]))) {
            return false;
        }
    }
    return true;
}

std::filesystem::path canonicalOrSelf(const std::filesystem::path& p)
{
    std::error_code ec;
    const auto c = std::filesystem::weakly_canonical(p, ec);
    return ec ? p : c;
}

void appendJsonId(std::string& out, const JsonValue* id)
{
    if (id == nullptr || id->kind == JsonValue::Kind::Null) {
        out += "null";
    } else if (id->kind == JsonValue::Kind::Int) {
        out += std::to_string(id->intVal);
    } else if (id->kind == JsonValue::Kind::Uint) {
        out += std::to_string(id->uintVal);
    } else if (id->kind == JsonValue::Kind::String) {
        appendJsonString(out, id->strVal);
    } else {
        out += "null";
    }
}

bool isValidJsonRpcId(const JsonValue* id)
{
    if (id == nullptr) {
        return true;
    }
    return id->kind == JsonValue::Kind::Null || id->kind == JsonValue::Kind::Int || id->kind == JsonValue::Kind::Uint
        || id->kind == JsonValue::Kind::String;
}

std::string makeJsonRpcError(const JsonValue* id, int code, std::string_view message)
{
    std::string out = "{\"jsonrpc\":\"2.0\",\"id\":";
    appendJsonId(out, id);
    out += ",\"error\":{\"code\":" + std::to_string(code) + ",\"message\":";
    appendJsonString(out, message);
    out += "}}";
    return out;
}

std::string makeJsonRpcResult(const JsonValue* id, std::string_view resultJson)
{
    std::string out = "{\"jsonrpc\":\"2.0\",\"id\":";
    appendJsonId(out, id);
    out += ",\"result\":";
    out += resultJson;
    out.push_back('}');
    return out;
}

std::string makeJsonRpcNotification(std::string_view method, std::string_view paramsJson)
{
    std::string out = "{\"jsonrpc\":\"2.0\",\"method\":";
    appendJsonString(out, method);
    out += ",\"params\":";
    out += paramsJson;
    out.push_back('}');
    return out;
}

void appendPositionJson(std::string& out, LspPosition pos)
{
    out += "{\"line\":" + std::to_string(pos.line) + ",\"character\":" + std::to_string(pos.character) + "}";
}

void appendRangeJson(std::string& out, LspRange range)
{
    out += "{\"start\":";
    appendPositionJson(out, range.start);
    out += ",\"end\":";
    appendPositionJson(out, range.end);
    out.push_back('}');
}

uint32_t utf16UnitsInSlice(std::string_view slice)
{
    uint32_t units = 0;
    size_t i = 0;
    while (i < slice.size()) {
        const unsigned char b = static_cast<unsigned char>(slice[i]);
        if (b < 0x80U) {
            units += 1U;
            i += 1U;
        } else if ((b & 0xE0U) == 0xC0U) {
            units += 1U;
            i += std::min<size_t>(2U, slice.size() - i);
        } else if ((b & 0xF0U) == 0xE0U) {
            units += 1U;
            i += std::min<size_t>(3U, slice.size() - i);
        } else if ((b & 0xF8U) == 0xF0U) {
            units += 2U;
            i += std::min<size_t>(4U, slice.size() - i);
        } else {
            units += 1U;
            i += 1U;
        }
    }
    return units;
}

uint32_t utf8CharLen(unsigned char lead)
{
    if (lead < 0x80U) {
        return 1U;
    }
    if ((lead & 0xE0U) == 0xC0U) {
        return 2U;
    }
    if ((lead & 0xF0U) == 0xE0U) {
        return 3U;
    }
    if ((lead & 0xF8U) == 0xF0U) {
        return 4U;
    }
    return 1U;
}

LspPosition offsetToPosition(const SourceFile& sf, uint32_t byteOffset)
{
    if (sf.lineStarts.empty()) {
        return LspPosition{0, 0};
    }
    const uint32_t clamped = std::min<uint32_t>(byteOffset, static_cast<uint32_t>(sf.content.size()));
    auto it = std::upper_bound(sf.lineStarts.begin(), sf.lineStarts.end(), clamped);
    if (it != sf.lineStarts.begin()) {
        --it;
    }
    const auto lineIdx = static_cast<uint32_t>(it - sf.lineStarts.begin());
    const uint32_t lineStart = *it;
    const std::string_view linePrefix(sf.content.data() + lineStart, clamped - lineStart);
    return LspPosition{lineIdx, utf16UnitsInSlice(linePrefix)};
}

uint32_t positionToOffset(const SourceFile& sf, uint32_t line0, uint32_t char0)
{
    if (sf.lineStarts.empty()) {
        return 0;
    }
    if (line0 >= sf.lineStarts.size()) {
        return static_cast<uint32_t>(sf.content.size());
    }
    const uint32_t start = sf.lineStarts[line0];
    uint32_t end =
        (line0 + 1U < sf.lineStarts.size()) ? sf.lineStarts[line0 + 1U] : static_cast<uint32_t>(sf.content.size());
    while (end > start && (sf.content[end - 1U] == '\n' || sf.content[end - 1U] == '\r')) {
        --end;
    }
    uint32_t cur = start;
    uint32_t units = 0;
    while (cur < end && units < char0) {
        const unsigned char b = static_cast<unsigned char>(sf.content[cur]);
        if (b < 0x80U) {
            cur += 1U;
            units += 1U;
        } else if ((b & 0xE0U) == 0xC0U) {
            cur = std::min<uint32_t>(end, cur + 2U);
            units += 1U;
        } else if ((b & 0xF0U) == 0xE0U) {
            cur = std::min<uint32_t>(end, cur + 3U);
            units += 1U;
        } else if ((b & 0xF8U) == 0xF0U) {
            cur = std::min<uint32_t>(end, cur + 4U);
            units += 2U;
        } else {
            cur += 1U;
            units += 1U;
        }
    }
    return cur;
}

LspRange spanToRange(const SourceManager& sources, Span sp)
{
    if (sp.file == kInvalidFile || sp.file > sources.fileCount()) {
        return LspRange{LspPosition{0, 0}, LspPosition{0, 0}};
    }
    const auto& sf = sources.file(sp.file);
    const uint32_t contentSize = static_cast<uint32_t>(sf.content.size());
    const uint32_t startOff = std::min<uint32_t>(sp.offset, contentSize);
    const uint32_t avail = contentSize - startOff;
    uint32_t endOff = startOff;
    if (sp.length > 0U) {
        endOff = startOff + std::min<uint32_t>(avail, sp.length);
    } else if (avail > 0U && sf.content[startOff] != '\n') {
        const uint32_t step = utf8CharLen(static_cast<unsigned char>(sf.content[startOff]));
        endOff = startOff + std::min<uint32_t>(avail, step);
    }
    return LspRange{offsetToPosition(sf, startOff), offsetToPosition(sf, endOff)};
}

LspPosition endOfTextPosition(std::string_view text)
{
    uint32_t line = 0;
    size_t lineStart = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\n') {
            ++line;
            lineStart = i + 1U;
        }
    }
    const std::string_view tail = text.substr(lineStart);
    return LspPosition{line, utf16UnitsInSlice(tail)};
}

Span findNameSpanInDecl(const SourceFile& sf, Span declSpan, std::string_view name)
{
    if (declSpan.file == kInvalidFile || declSpan.offset >= sf.content.size()) {
        return declSpan;
    }
    const uint32_t avail = static_cast<uint32_t>(sf.content.size()) - declSpan.offset;
    const uint32_t spanLen = std::min<uint32_t>(declSpan.length, avail);
    const std::string_view slice(sf.content.data() + declSpan.offset, spanLen);

    if (!name.empty()) {
        size_t searchPos = 0;
        while (searchPos < slice.size()) {
            const size_t found = slice.find(name, searchPos);
            if (found == std::string_view::npos) {
                break;
            }
            const bool leftOk = (found == 0U) || !isIdentChar(slice[found - 1U]);
            const bool rightOk = (found + name.size() >= slice.size()) || !isIdentChar(slice[found + name.size()]);
            if (leftOk && rightOk) {
                return Span{declSpan.file, declSpan.offset + static_cast<uint32_t>(found),
                            static_cast<uint32_t>(name.size())};
            }
            searchPos = found + 1U;
        }
    }

    // Clamp to the first line of declSpan so range encloses selectionRange.
    const size_t nl = slice.find('\n');
    const uint32_t firstLineLen = (nl == std::string_view::npos) ? spanLen : static_cast<uint32_t>(nl);
    return Span{declSpan.file, declSpan.offset, firstLineLen};
}

bool extractTextDocUri(const JsonValue& params, std::string& uriOut)
{
    const JsonValue* td = params.find("textDocument");
    if (td == nullptr || td->kind != JsonValue::Kind::Object) {
        return false;
    }
    const JsonValue* uri = td->find("uri");
    if (uri == nullptr || uri->kind != JsonValue::Kind::String || uri->strVal.empty()) {
        return false;
    }
    uriOut = uri->strVal;
    return true;
}

bool extractPosition(const JsonValue& params, uint32_t& lineOut, uint32_t& charOut)
{
    const JsonValue* pos = params.find("position");
    if (pos == nullptr || pos->kind != JsonValue::Kind::Object) {
        return false;
    }
    const JsonValue* lineVal = pos->find("line");
    const JsonValue* charVal = pos->find("character");
    if (lineVal == nullptr || charVal == nullptr) {
        return false;
    }
    auto toU32 = [](const JsonValue* v, uint32_t& dst) -> bool {
        if (v->kind == JsonValue::Kind::Int && v->intVal >= 0
            && v->intVal <= static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
            dst = static_cast<uint32_t>(v->intVal);
            return true;
        }
        if (v->kind == JsonValue::Kind::Uint
            && v->uintVal <= static_cast<uint64_t>(std::numeric_limits<uint32_t>::max())) {
            dst = static_cast<uint32_t>(v->uintVal);
            return true;
        }
        return false;
    };
    return toU32(lineVal, lineOut) && toU32(charVal, charOut);
}

std::string formatFnSig(const FnDeclInfo& fn, const SemaResult& sema, const StringPool& strings)
{
    std::string sig;
    if (fn.isPub) {
        sig += "pub ";
    }
    sig += "fn ";
    sig += strings.view(fn.name);
    sig += "(";
    for (size_t i = 0; i < fn.params.size(); ++i) {
        if (i > 0U) {
            sig += ", ";
        }
        const auto& p = fn.params[i];
        if (p.mode == ParamMode::Inout) {
            sig += "inout ";
        } else if (p.mode == ParamMode::Move) {
            sig += "move ";
        } else if (p.mode == ParamMode::InBorrow) {
            sig += "in ";
        }
        if (p.name != kInvalidSym) {
            sig += strings.view(p.name);
            sig += ": ";
        }
        sig += sema.types.format(p.type, strings);
    }
    sig += ")";
    if (fn.returnType != kUnitType) {
        sig += " -> ";
        sig += sema.types.format(fn.returnType, strings);
    }
    if (!fn.needsCaps.empty()) {
        sig += " needs ";
        for (size_t i = 0; i < fn.needsCaps.size(); ++i) {
            if (i > 0U) {
                sig += ", ";
            }
            const CapId cid = fn.needsCaps[i];
            if (cid < sema.caps.size()) {
                sig += sema.caps[cid].nameStr;
            }
        }
    }
    if (!fn.failTypes.empty()) {
        sig += " fails ";
        for (size_t i = 0; i < fn.failTypes.size(); ++i) {
            if (i > 0U) {
                sig += " | ";
            }
            sig += sema.types.format(fn.failTypes[i], strings);
        }
    }
    return sig;
}

std::string formatTypeHover(TypeId tid, const SemaResult& sema, const StringPool& strings)
{
    if (tid == kErrorType) {
        return {};
    }
    const TypeKind kind = sema.types.kindOf(tid);
    if (kind == TypeKind::Struct) {
        const auto& si = sema.types.structInfo(tid);
        std::string out;
        if (si.isPub) {
            out += "pub ";
        }
        out += "struct ";
        out += strings.view(si.name);
        if (si.fields.empty()) {
            out += " {}";
        } else {
            out += " {\n";
            for (const auto& f : si.fields) {
                out += "    ";
                out += strings.view(f.name);
                out += ": ";
                out += sema.types.format(f.type, strings);
                out += ",\n";
            }
            out += "}";
        }
        return out;
    }
    if (kind == TypeKind::Enum) {
        const auto& ei = sema.types.enumInfo(tid);
        std::string out;
        if (ei.isPub) {
            out += "pub ";
        }
        out += "enum ";
        out += strings.view(ei.name);
        if (ei.variants.empty()) {
            out += " {}";
        } else {
            out += " {\n";
            for (const auto& v : ei.variants) {
                out += "    ";
                out += strings.view(v.name);
                if (!v.payloads.empty()) {
                    out += "(";
                    for (size_t i = 0; i < v.payloads.size(); ++i) {
                        if (i > 0U) {
                            out += ", ";
                        }
                        out += sema.types.format(v.payloads[i], strings);
                    }
                    out += ")";
                }
                out += ",\n";
            }
            out += "}";
        }
        return out;
    }
    if (kind == TypeKind::Table) {
        const auto& ti = sema.types.tableInfo(tid);
        std::string out;
        if (ti.isPub) {
            out += "pub ";
        }
        out += "table ";
        out += strings.view(ti.name);
        if (ti.cols.empty()) {
            out += " {}";
        } else {
            out += " {\n";
            for (const auto& col : ti.cols) {
                out += "    ";
                out += strings.view(col.name);
                out += ": ";
                out += sema.types.format(col.type, strings);
                out += ",\n";
            }
            out += "}";
        }
        return out;
    }
    if (kind == TypeKind::Distinct) {
        const auto& di = sema.types.distinctInfo(tid);
        std::string out;
        if (di.isPub) {
            out += "pub ";
        }
        out += "distinct type ";
        out += strings.view(di.name);
        out += " = ";
        out += sema.types.format(di.underlying, strings);
        return out;
    }
    return sema.types.format(tid, strings);
}

NodeId declNodeForType(TypeId tid, const SemaResult& sema)
{
    if (tid == kErrorType) {
        return kInvalidNode;
    }
    switch (sema.types.kindOf(tid)) {
    case TypeKind::Struct:
        return sema.types.structInfo(tid).declNode;
    case TypeKind::Enum:
        return sema.types.enumInfo(tid).declNode;
    case TypeKind::Table:
        return sema.types.tableInfo(tid).declNode;
    case TypeKind::Distinct:
        return sema.types.distinctInfo(tid).declNode;
    default:
        return kInvalidNode;
    }
}

SymId nameSymForType(TypeId tid, const SemaResult& sema)
{
    if (tid == kErrorType) {
        return kInvalidSym;
    }
    switch (sema.types.kindOf(tid)) {
    case TypeKind::Struct:
        return sema.types.structInfo(tid).name;
    case TypeKind::Enum:
        return sema.types.enumInfo(tid).name;
    case TypeKind::Table:
        return sema.types.tableInfo(tid).name;
    case TypeKind::Distinct:
        return sema.types.distinctInfo(tid).name;
    default:
        return kInvalidSym;
    }
}

int nodePriority(NodeKind k)
{
    switch (k) {
    case NodeKind::IdentExpr:
    case NodeKind::TypePath:
    case NodeKind::FieldExpr:
    case NodeKind::PatternPath:
    case NodeKind::PatternStruct:
    case NodeKind::PatternField:
        return 30;
    case NodeKind::Param:
    case NodeKind::FieldDecl:
    case NodeKind::ColDecl:
    case NodeKind::Variant:
    case NodeKind::StructLitExpr:
        return 25;
    case NodeKind::FnDecl:
    case NodeKind::StructDecl:
    case NodeKind::EnumDecl:
    case NodeKind::TableDecl:
    case NodeKind::TypeDecl:
    case NodeKind::CapDecl:
    case NodeKind::CapsetDecl:
    case NodeKind::TraitDecl:
    case NodeKind::ImplDecl:
    case NodeKind::ConstDecl:
    case NodeKind::VarStmt:
    case NodeKind::LetStmt:
    case NodeKind::ImportDecl:
        return 20;
    case NodeKind::CallExpr:
        return 10;
    default:
        return 5;
    }
}

struct AnalyzedDoc
{
    SourceManager sources;
    StringPool strings;
    AstPool ast;
    DiagSink diags;
    Program program;
    SemaResult sema;
    FileId targetFileId = kInvalidFile;
    NodeId targetFileRoot = kInvalidNode;
    uint32_t targetModuleId = std::numeric_limits<uint32_t>::max();
    bool hasSema = false;
};

struct ResolvedSymbol
{
    std::string hoverMarkdown;
    Span hoverRange{};
    Span defSpan{};
    bool hasHover = false;
    bool hasDef = false;
};

class LspSession
{
public:
    bool exitRequested() const
    {
        return m_exitRequested;
    }

    int exitCode() const
    {
        return m_exitCode;
    }

    void handleMessage(std::string_view payload, std::vector<std::string>& outMessages)
    {
        JsonValue req;
        std::string parseErr;
        if (!parseJson(payload, req, parseErr, kLspMaxMessageBytes)) {
            outMessages.push_back(makeJsonRpcError(nullptr, -32700, "Parse error: " + parseErr));
            return;
        }
        if (req.kind != JsonValue::Kind::Object) {
            outMessages.push_back(makeJsonRpcError(nullptr, -32600, "Invalid Request: expected JSON object"));
            return;
        }

        const JsonValue* idVal = req.find("id");
        if (!isValidJsonRpcId(idVal)) {
            outMessages.push_back(makeJsonRpcError(nullptr, -32600, "Invalid Request: invalid 'id' type"));
            return;
        }

        const JsonValue* jsonrpcVal = req.find("jsonrpc");
        if (jsonrpcVal == nullptr || jsonrpcVal->kind != JsonValue::Kind::String || jsonrpcVal->strVal != "2.0") {
            if (idVal != nullptr) {
                outMessages.push_back(
                    makeJsonRpcError(idVal, -32600, "Invalid Request: missing or unsupported 'jsonrpc' version"));
            }
            return;
        }

        const JsonValue* methodVal = req.find("method");
        if (methodVal == nullptr || methodVal->kind != JsonValue::Kind::String || methodVal->strVal.empty()) {
            if (idVal != nullptr) {
                outMessages.push_back(makeJsonRpcError(idVal, -32600, "Invalid Request: missing 'method'"));
            }
            return;
        }

        const std::string& method = methodVal->strVal;
        const bool isNotification = (idVal == nullptr);
        const JsonValue* params = req.find("params");

        if (method == "exit") {
            m_exitRequested = true;
            m_exitCode = m_shutdownRequested ? 0 : 1;
            return;
        }

        if (m_shutdownRequested) {
            if (!isNotification) {
                outMessages.push_back(makeJsonRpcError(idVal, -32600, "Invalid Request: server is shutting down"));
            }
            return;
        }

        if (!m_initialized) {
            if (isNotification) {
                return;
            }
            if (method != "initialize") {
                outMessages.push_back(makeJsonRpcError(idVal, -32002, "Server not initialized"));
                return;
            }
        }

        if (isNotification) {
            if (method == "initialized" || method == "$/cancelRequest" || method == "$/setTrace") {
                return;
            }
            if (params == nullptr || params->kind != JsonValue::Kind::Object) {
                return;
            }
            if (method == "textDocument/didOpen") {
                handleDidOpen(*params, outMessages);
            } else if (method == "textDocument/didChange") {
                handleDidChange(*params, outMessages);
            } else if (method == "textDocument/didSave") {
                handleDidSave(*params, outMessages);
            } else if (method == "textDocument/didClose") {
                handleDidClose(*params, outMessages);
            }
            return;
        }

        if (method == "initialize") {
            if (m_initialized) {
                outMessages.push_back(
                    makeJsonRpcError(idVal, -32600, "Invalid Request: server is already initialized"));
                return;
            }
            m_initialized = true;
            std::string res = R"({"capabilities":{)"
                              R"("textDocumentSync":1,)"
                              R"("hoverProvider":true,)"
                              R"("definitionProvider":true,)"
                              R"("documentSymbolProvider":true,)"
                              R"("completionProvider":{"triggerCharacters":[".","/"]},)"
                              R"("documentFormattingProvider":true)"
                              R"(},"serverInfo":{"name":"stria-lsp","version":)";
            appendJsonString(res, STRIA_VERSION);
            res += "}}";
            outMessages.push_back(makeJsonRpcResult(idVal, res));
            return;
        }

        if (method == "shutdown") {
            m_shutdownRequested = true;
            outMessages.push_back(makeJsonRpcResult(idVal, "null"));
            return;
        }

        if (params == nullptr || params->kind != JsonValue::Kind::Object) {
            if (method == "textDocument/hover" || method == "textDocument/definition"
                || method == "textDocument/documentSymbol" || method == "textDocument/completion"
                || method == "textDocument/formatting") {
                outMessages.push_back(makeJsonRpcError(idVal, -32602, "Invalid params: expected 'params' object"));
                return;
            }
            outMessages.push_back(makeJsonRpcError(idVal, -32601, "Method not found: " + method));
            return;
        }

        if (method == "textDocument/hover") {
            outMessages.push_back(handleHover(idVal, *params));
            return;
        }
        if (method == "textDocument/definition") {
            outMessages.push_back(handleDefinition(idVal, *params));
            return;
        }
        if (method == "textDocument/documentSymbol") {
            outMessages.push_back(handleDocumentSymbol(idVal, *params));
            return;
        }
        if (method == "textDocument/completion") {
            outMessages.push_back(handleCompletion(idVal, *params));
            return;
        }
        if (method == "textDocument/formatting") {
            outMessages.push_back(handleFormatting(idVal, *params));
            return;
        }

        outMessages.push_back(makeJsonRpcError(idVal, -32601, "Method not found: " + method));
    }

private:
    bool m_initialized = false;
    bool m_shutdownRequested = false;
    bool m_exitRequested = false;
    int m_exitCode = 0;
    std::unordered_map<std::string, std::string> m_overlays;
    std::unordered_map<std::string, std::string> m_uriToCanonPath;

    std::optional<std::filesystem::path> decodeCanonicalUri(std::string_view uri)
    {
        auto decoded = decodeFileUri(uri);
        if (!decoded) {
            return std::nullopt;
        }
        return canonicalOrSelf(*decoded);
    }

    bool loadTextForUri(const std::string& uri, std::string& outText)
    {
        if (const auto it = m_overlays.find(uri); it != m_overlays.end()) {
            outText = it->second;
            return true;
        }
        auto decoded = decodeFileUri(uri);
        if (!decoded) {
            return false;
        }
        std::error_code ec;
        if (!std::filesystem::is_regular_file(*decoded, ec) || ec) {
            return false;
        }
        std::ifstream in(*decoded, std::ios::binary);
        if (!in.is_open()) {
            return false;
        }
        std::ostringstream oss;
        oss << in.rdbuf();
        if (in.bad()) {
            return false;
        }
        outText = oss.str();
        return true;
    }

    AnalyzedDoc analyzeUri(const std::string& uri, const std::filesystem::path& targetPath)
    {
        AnalyzedDoc doc;
        const std::string canonTarget = targetPath.string();

        LoadOptions loadOpts;
        for (const auto& [ovUri, ovText] : m_overlays) {
            const auto pathIt = m_uriToCanonPath.find(ovUri);
            if (pathIt != m_uriToCanonPath.end() && !pathIt->second.empty()) {
                loadOpts.fileOverlays.emplace(pathIt->second, ovText);
            }
        }

        const bool loaded =
            loadProgram(targetPath, doc.sources, doc.strings, doc.ast, doc.diags, doc.program, loadOpts);
        if (loaded && doc.program.entryModuleId < doc.program.modules.size()) {
            const auto& entryMod = doc.program.modules[doc.program.entryModuleId];
            doc.targetFileId = entryMod.fileId;
            doc.targetFileRoot = entryMod.fileRoot;
            doc.targetModuleId = doc.program.entryModuleId;
            doc.sema = checkProgram(doc.ast, doc.program, doc.strings, doc.diags);
            doc.hasSema = true;
            return doc;
        }

        // Locate the target file in SourceManager if loadProgram added it before failing.
        for (FileId fid = 1U; fid <= doc.sources.fileCount(); ++fid) {
            if (canonicalOrSelf(doc.sources.file(fid).path).string() == canonTarget) {
                doc.targetFileId = fid;
                break;
            }
        }
        if (doc.targetFileId == kInvalidFile) {
            std::string text;
            if (loadTextForUri(uri, text)) {
                doc.targetFileId = doc.sources.addFile(canonTarget, std::move(text));
                const auto toks = lexFile(doc.targetFileId, doc.sources, doc.strings, doc.diags);
                doc.targetFileRoot = parseFile(toks, doc.sources, doc.strings, doc.ast, doc.diags);
            }
        } else if (doc.targetFileRoot == kInvalidNode) {
            for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
                if (doc.ast.kinds[nid] == NodeKind::File && doc.ast.spans[nid].file == doc.targetFileId) {
                    doc.targetFileRoot = nid;
                    break;
                }
            }
            if (doc.targetFileRoot == kInvalidNode) {
                DiagSink scratchDiags;
                const auto toks = lexFile(doc.targetFileId, doc.sources, doc.strings, scratchDiags);
                doc.targetFileRoot = parseFile(toks, doc.sources, doc.strings, doc.ast, scratchDiags);
            }
        }
        return doc;
    }

    std::string buildPublishDiagnosticsNotification(const std::string& uri, const AnalyzedDoc& doc)
    {
        std::string params = "{\"uri\":";
        appendJsonString(params, uri);
        params += ",\"diagnostics\":[";
        bool first = true;
        for (const auto& d : doc.diags.diagnostics()) {
            // Only publish diagnostics belonging to the target document or project-wide (invalid file).
            if (d.span.file != kInvalidFile && doc.targetFileId != kInvalidFile && d.span.file != doc.targetFileId) {
                continue;
            }
            if (!first) {
                params.push_back(',');
            }
            first = false;

            const LspRange range = (d.span.file != kInvalidFile) ? spanToRange(doc.sources, d.span)
                                                                 : LspRange{LspPosition{0, 0}, LspPosition{0, 0}};
            int severity = 1;
            if (d.severity == Severity::Warning) {
                severity = 2;
            } else if (d.severity == Severity::Note) {
                severity = 3;
            }
            params += "{\"range\":";
            appendRangeJson(params, range);
            params += ",\"severity\":" + std::to_string(severity);
            if (!d.code.empty()) {
                params += ",\"code\":";
                appendJsonString(params, d.code);
            }
            params += ",\"source\":\"stria\",\"message\":";
            appendJsonString(params, d.message);
            params.push_back('}');
        }
        params += "]}";
        return makeJsonRpcNotification("textDocument/publishDiagnostics", params);
    }

    std::string buildEmptyDiagnosticsNotification(const std::string& uri)
    {
        std::string params = "{\"uri\":";
        appendJsonString(params, uri);
        params += ",\"diagnostics\":[]}";
        return makeJsonRpcNotification("textDocument/publishDiagnostics", params);
    }

    void handleDidOpen(const JsonValue& params, std::vector<std::string>& outMessages)
    {
        const JsonValue* td = params.find("textDocument");
        if (td == nullptr || td->kind != JsonValue::Kind::Object) {
            return;
        }
        const JsonValue* uriVal = td->find("uri");
        const JsonValue* textVal = td->find("text");
        if (uriVal == nullptr || uriVal->kind != JsonValue::Kind::String || uriVal->strVal.empty() || textVal == nullptr
            || textVal->kind != JsonValue::Kind::String) {
            return;
        }
        const std::string& uri = uriVal->strVal;
        const auto targetPath = decodeCanonicalUri(uri);
        if (!targetPath) {
            return;
        }
        m_overlays[uri] = textVal->strVal;
        m_uriToCanonPath[uri] = targetPath->string();
        const AnalyzedDoc doc = analyzeUri(uri, *targetPath);
        outMessages.push_back(buildPublishDiagnosticsNotification(uri, doc));
    }

    void handleDidChange(const JsonValue& params, std::vector<std::string>& outMessages)
    {
        std::string uri;
        if (!extractTextDocUri(params, uri)) {
            return;
        }
        const auto targetPath = decodeCanonicalUri(uri);
        if (!targetPath) {
            return;
        }
        const JsonValue* changes = params.find("contentChanges");
        if (changes == nullptr || changes->kind != JsonValue::Kind::Array || changes->arrVal.empty()) {
            return;
        }
        for (const auto& change : changes->arrVal) {
            if (change.kind != JsonValue::Kind::Object) {
                continue;
            }
            const JsonValue* textVal = change.find("text");
            if (textVal == nullptr || textVal->kind != JsonValue::Kind::String) {
                continue;
            }
            // Replace the full document text for textDocumentSync mode 1.
            m_overlays[uri] = textVal->strVal;
        }
        m_uriToCanonPath[uri] = targetPath->string();
        const AnalyzedDoc doc = analyzeUri(uri, *targetPath);
        outMessages.push_back(buildPublishDiagnosticsNotification(uri, doc));
    }

    void handleDidSave(const JsonValue& params, std::vector<std::string>& outMessages)
    {
        std::string uri;
        if (!extractTextDocUri(params, uri)) {
            return;
        }
        const auto targetPath = decodeCanonicalUri(uri);
        if (!targetPath) {
            return;
        }
        const JsonValue* textVal = params.find("text");
        if (textVal != nullptr && textVal->kind == JsonValue::Kind::String) {
            m_overlays[uri] = textVal->strVal;
            m_uriToCanonPath[uri] = targetPath->string();
        }
        const AnalyzedDoc doc = analyzeUri(uri, *targetPath);
        outMessages.push_back(buildPublishDiagnosticsNotification(uri, doc));
    }

    void handleDidClose(const JsonValue& params, std::vector<std::string>& outMessages)
    {
        std::string uri;
        if (!extractTextDocUri(params, uri)) {
            return;
        }
        if (!decodeCanonicalUri(uri)) {
            return;
        }
        m_overlays.erase(uri);
        m_uriToCanonPath.erase(uri);
        outMessages.push_back(buildEmptyDiagnosticsNotification(uri));
    }

    NodeId findBestNodeAtOffset(const AnalyzedDoc& doc, uint32_t offset) const
    {
        if (doc.targetFileId == kInvalidFile) {
            return kInvalidNode;
        }
        NodeId best = kInvalidNode;
        uint32_t bestLen = std::numeric_limits<uint32_t>::max();
        int bestPrio = -1;

        for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
            const Span sp = doc.ast.spans[nid];
            if (sp.file != doc.targetFileId || sp.length == 0U) {
                continue;
            }
            const uint32_t end = sp.offset + sp.length;
            if (offset < sp.offset || offset > end) {
                continue;
            }
            // Prefer nodes strictly containing `offset` over end-boundary touches when both exist.
            const bool strictInside = (offset < end);
            const int prio = nodePriority(doc.ast.kinds[nid]) + (strictInside ? 100 : 0);
            if (sp.length < bestLen || (sp.length == bestLen && prio > bestPrio)) {
                best = nid;
                bestLen = sp.length;
                bestPrio = prio;
            }
        }
        return best;
    }

    Span declNameSpan(const AnalyzedDoc& doc, NodeId declNode, std::string_view name) const
    {
        if (declNode == kInvalidNode || declNode >= doc.ast.spans.size()) {
            return Span{};
        }
        const Span sp = doc.ast.spans[declNode];
        if (sp.file == kInvalidFile || sp.file > doc.sources.fileCount()) {
            return sp;
        }
        return findNameSpanInDecl(doc.sources.file(sp.file), sp, name);
    }

    ResolvedSymbol resolveAtPosition(const AnalyzedDoc& doc, uint32_t line0, uint32_t char0) const
    {
        ResolvedSymbol out;
        if (!doc.hasSema || doc.targetFileId == kInvalidFile || doc.targetFileId > doc.sources.fileCount()) {
            return out;
        }
        const auto& sf = doc.sources.file(doc.targetFileId);
        const uint32_t offset = positionToOffset(sf, line0, char0);
        const NodeId nid = findBestNodeAtOffset(doc, offset);
        if (nid == kInvalidNode) {
            return out;
        }

        const auto setMarkdown = [&](std::string_view codeBlock, Span range) {
            if (!codeBlock.empty()) {
                out.hoverMarkdown = "```stria\n" + std::string(codeBlock) + "\n```";
                out.hoverRange = range;
                out.hasHover = true;
            }
        };

        const NodeKind kind = doc.ast.kinds[nid];
        const Span nodeSpan = doc.ast.spans[nid];
        const TargetKind tk =
            (nid < doc.sema.nodeTargetKinds.size()) ? doc.sema.nodeTargetKinds[nid] : TargetKind::None;
        const uint32_t target = (nid < doc.sema.nodeTargets.size()) ? doc.sema.nodeTargets[nid] : 0U;
        const TypeId nodeTy = (nid < doc.sema.nodeTypes.size()) ? doc.sema.nodeTypes[nid] : kErrorType;

        if (tk == TargetKind::Fn || tk == TargetKind::FnValue) {
            if (target < doc.sema.fns.size()) {
                const auto& fn = doc.sema.fns[target];
                setMarkdown(formatFnSig(fn, doc.sema, doc.strings), nodeSpan);
                if (fn.declNode != kInvalidNode) {
                    out.defSpan = declNameSpan(doc, fn.declNode, doc.strings.view(fn.name));
                    out.hasDef = (out.defSpan.file != kInvalidFile);
                }
                return out;
            }
        }

        if (tk == TargetKind::Local) {
            if (target < doc.sema.locals.size()) {
                const auto& loc = doc.sema.locals[target];
                std::string label;
                if (loc.isParam) {
                    label = loc.isInoutParam ? "inout " : "in ";
                } else {
                    label = loc.isMut ? "var " : "let ";
                }
                label += std::string(doc.strings.view(loc.name)) + ": " + doc.sema.types.format(loc.type, doc.strings);
                setMarkdown(label, nodeSpan);
                if (loc.span.file != kInvalidFile) {
                    out.defSpan = loc.span;
                    out.hasDef = true;
                }
                return out;
            }
        }

        if (tk == TargetKind::Const) {
            if (target < doc.sema.consts.size()) {
                const auto& ci = doc.sema.consts[target];
                std::string label = (ci.isPub ? "pub const " : "const ") + std::string(doc.strings.view(ci.name)) + ": "
                    + doc.sema.types.format(ci.type, doc.strings);
                setMarkdown(label, nodeSpan);
                if (ci.declNode != kInvalidNode) {
                    out.defSpan = declNameSpan(doc, ci.declNode, doc.strings.view(ci.name));
                    out.hasDef = (out.defSpan.file != kInvalidFile);
                }
                return out;
            }
        }

        if (tk == TargetKind::ModuleAlias) {
            if (target < doc.program.modules.size()) {
                const auto& mod = doc.program.modules[target];
                setMarkdown("module " + mod.pathStr, nodeSpan);
                if (mod.fileRoot != kInvalidNode && mod.fileRoot < doc.ast.spans.size()) {
                    const Span modSp = doc.ast.spans[mod.fileRoot];
                    out.defSpan = Span{modSp.file, 0U, 0U};
                    out.hasDef = (modSp.file != kInvalidFile);
                }
                return out;
            }
        }

        if (tk == TargetKind::TypeName || kind == NodeKind::TypePath || kind == NodeKind::StructLitExpr) {
            if (nodeTy != kErrorType) {
                setMarkdown(formatTypeHover(nodeTy, doc.sema, doc.strings), nodeSpan);
                const NodeId dNode = declNodeForType(nodeTy, doc.sema);
                if (dNode != kInvalidNode) {
                    const SymId sym = nameSymForType(nodeTy, doc.sema);
                    out.defSpan = declNameSpan(doc, dNode, sym != kInvalidSym ? doc.strings.view(sym) : "");
                    out.hasDef = (out.defSpan.file != kInvalidFile);
                }
                return out;
            }
        }

        if (kind == NodeKind::FieldExpr) {
            const NodeId recv = doc.ast.a[nid];
            const SymId fieldSym = doc.ast.names[nid];
            const std::string_view fieldName = (fieldSym != kInvalidSym) ? doc.strings.view(fieldSym) : "";
            if (recv < doc.sema.nodeTypes.size()) {
                const TypeId recvTy = doc.sema.nodeTypes[recv];
                if (recvTy != kErrorType && doc.sema.types.kindOf(recvTy) == TypeKind::Struct) {
                    const auto& si = doc.sema.types.structInfo(recvTy);
                    const std::string ownerName(doc.strings.view(si.name));
                    setMarkdown(ownerName + "." + std::string(fieldName) + ": "
                                    + doc.sema.types.format(nodeTy, doc.strings),
                                findNameSpanInDecl(sf, nodeSpan, fieldName));
                    if (si.declNode != kInvalidNode) {
                        const uint32_t s = doc.ast.a[si.declNode];
                        const uint32_t c = doc.ast.b[si.declNode];
                        for (uint32_t i = 0; i < c; ++i) {
                            const uint64_t pos = static_cast<uint64_t>(s) + static_cast<uint64_t>(i);
                            if (pos >= doc.ast.listPool.size()) {
                                break;
                            }
                            const NodeId fd = doc.ast.listPool[static_cast<size_t>(pos)];
                            if (fd < doc.ast.kinds.size() && doc.ast.kinds[fd] == NodeKind::FieldDecl
                                && doc.ast.names[fd] == fieldSym) {
                                out.defSpan = declNameSpan(doc, fd, fieldName);
                                out.hasDef = (out.defSpan.file != kInvalidFile);
                                break;
                            }
                        }
                    }
                    return out;
                }
            }
        }

        if (kind == NodeKind::FnDecl) {
            for (const auto& fn : doc.sema.fns) {
                if (fn.declNode == nid) {
                    const std::string_view fnName = doc.strings.view(fn.name);
                    const Span nameSp = declNameSpan(doc, nid, fnName);
                    setMarkdown(formatFnSig(fn, doc.sema, doc.strings), nameSp);
                    out.defSpan = nameSp;
                    out.hasDef = (nameSp.file != kInvalidFile);
                    return out;
                }
            }
        }

        if (kind == NodeKind::StructDecl || kind == NodeKind::EnumDecl || kind == NodeKind::TableDecl
            || kind == NodeKind::TypeDecl) {
            auto tryList = [&](const std::vector<TypeId>& list) -> bool {
                for (TypeId tid : list) {
                    if (declNodeForType(tid, doc.sema) == nid) {
                        const SymId sym = nameSymForType(tid, doc.sema);
                        const Span nameSp = declNameSpan(doc, nid, sym != kInvalidSym ? doc.strings.view(sym) : "");
                        setMarkdown(formatTypeHover(tid, doc.sema, doc.strings), nameSp);
                        out.defSpan = nameSp;
                        out.hasDef = (nameSp.file != kInvalidFile);
                        return true;
                    }
                }
                return false;
            };
            if (tryList(doc.sema.types.allStructTypes()) || tryList(doc.sema.types.allEnumTypes())
                || tryList(doc.sema.types.allTableTypes()) || tryList(doc.sema.types.allDistinctTypes())) {
                return out;
            }
            for (const auto& ta : doc.sema.typeAliases) {
                if (ta.declNode == nid) {
                    const std::string_view nm = doc.strings.view(ta.name);
                    const Span nameSp = declNameSpan(doc, nid, nm);
                    setMarkdown((ta.isPub ? "pub type " : "type ") + std::string(nm) + " = "
                                    + doc.sema.types.format(ta.target, doc.strings),
                                nameSp);
                    out.defSpan = nameSp;
                    out.hasDef = (nameSp.file != kInvalidFile);
                    return out;
                }
            }
        }

        if (kind == NodeKind::TraitDecl) {
            for (const auto& tr : doc.sema.traits) {
                if (tr.declNode == nid) {
                    const Span nameSp = declNameSpan(doc, nid, tr.nameStr);
                    setMarkdown((tr.isPub ? "pub trait " : "trait ") + tr.nameStr, nameSp);
                    out.defSpan = nameSp;
                    out.hasDef = (nameSp.file != kInvalidFile);
                    return out;
                }
            }
        }

        if (kind == NodeKind::ConstDecl) {
            for (const auto& ci : doc.sema.consts) {
                if (ci.declNode == nid) {
                    const std::string_view nm = doc.strings.view(ci.name);
                    const Span nameSp = declNameSpan(doc, nid, nm);
                    setMarkdown((ci.isPub ? "pub const " : "const ") + std::string(nm) + ": "
                                    + doc.sema.types.format(ci.type, doc.strings),
                                nameSp);
                    out.defSpan = nameSp;
                    out.hasDef = (nameSp.file != kInvalidFile);
                    return out;
                }
            }
        }

        if (tk == TargetKind::EnumVariant && nodeTy != kErrorType && doc.sema.types.kindOf(nodeTy) == TypeKind::Enum) {
            const auto& ei = doc.sema.types.enumInfo(nodeTy);
            std::string label = std::string(doc.strings.view(ei.name));
            if (target < ei.variants.size()) {
                const std::string_view vName = doc.strings.view(ei.variants[target].name);
                label += "." + std::string(vName);
                setMarkdown(label, nodeSpan);
                if (ei.declNode != kInvalidNode) {
                    const uint32_t s = doc.ast.a[ei.declNode];
                    const uint32_t c = doc.ast.b[ei.declNode];
                    for (uint32_t i = 0; i < c; ++i) {
                        const uint64_t pos = static_cast<uint64_t>(s) + static_cast<uint64_t>(i);
                        if (pos >= doc.ast.listPool.size()) {
                            break;
                        }
                        const NodeId vn = doc.ast.listPool[static_cast<size_t>(pos)];
                        if (vn < doc.ast.kinds.size() && doc.ast.kinds[vn] == NodeKind::Variant
                            && doc.ast.names[vn] == ei.variants[target].name) {
                            out.defSpan = declNameSpan(doc, vn, vName);
                            out.hasDef = (out.defSpan.file != kInvalidFile);
                            break;
                        }
                    }
                    if (!out.hasDef) {
                        out.defSpan = declNameSpan(doc, ei.declNode, doc.strings.view(ei.name));
                        out.hasDef = (out.defSpan.file != kInvalidFile);
                    }
                }
                return out;
            }
        }

        if (tk == TargetKind::Local
            && (kind == NodeKind::Param || kind == NodeKind::VarStmt || kind == NodeKind::PatternPath)) {
            if (target > 0U && target < doc.sema.locals.size()) {
                const auto& loc = doc.sema.locals[target];
                std::string prefix =
                    loc.isParam ? (loc.isInoutParam ? "inout " : "in ") : (loc.isMut ? "var " : "let ");
                setMarkdown(prefix + std::string(doc.strings.view(loc.name)) + ": "
                                + doc.sema.types.format(loc.type, doc.strings),
                            nodeSpan);
                if (loc.span.file != kInvalidFile) {
                    out.defSpan = loc.span;
                    out.hasDef = true;
                }
                return out;
            }
        }

        if (kind == NodeKind::ImportDecl && doc.targetModuleId < doc.program.modules.size()) {
            const auto& curMod = doc.program.modules[doc.targetModuleId];
            for (const auto& imp : curMod.imports) {
                if (imp.span.file == nodeSpan.file && imp.span.offset == nodeSpan.offset
                    && imp.targetModuleId < doc.program.modules.size()) {
                    const auto& tgt = doc.program.modules[imp.targetModuleId];
                    setMarkdown("module " + tgt.pathStr, nodeSpan);
                    if (tgt.fileId != kInvalidFile) {
                        out.defSpan = Span{tgt.fileId, 0U, 0U};
                        out.hasDef = true;
                    }
                    return out;
                }
            }
        }

        if (nodeTy != kErrorType && nodeTy != kUnitType) {
            setMarkdown(doc.sema.types.format(nodeTy, doc.strings), nodeSpan);
        }
        return out;
    }

    std::string handleHover(const JsonValue* idVal, const JsonValue& params)
    {
        std::string uri;
        uint32_t line0 = 0;
        uint32_t char0 = 0;
        if (!extractTextDocUri(params, uri) || !extractPosition(params, line0, char0)) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: expected textDocument.uri and position");
        }
        const auto targetPath = decodeCanonicalUri(uri);
        if (!targetPath) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: invalid file URI");
        }
        const AnalyzedDoc doc = analyzeUri(uri, *targetPath);
        const ResolvedSymbol sym = resolveAtPosition(doc, line0, char0);
        if (!sym.hasHover) {
            return makeJsonRpcResult(idVal, "null");
        }
        std::string res = "{\"contents\":{\"kind\":\"markdown\",\"value\":";
        appendJsonString(res, sym.hoverMarkdown);
        res += "}";
        if (sym.hoverRange.file != kInvalidFile) {
            res += ",\"range\":";
            appendRangeJson(res, spanToRange(doc.sources, sym.hoverRange));
        }
        res.push_back('}');
        return makeJsonRpcResult(idVal, res);
    }

    std::string handleDefinition(const JsonValue* idVal, const JsonValue& params)
    {
        std::string uri;
        uint32_t line0 = 0;
        uint32_t char0 = 0;
        if (!extractTextDocUri(params, uri) || !extractPosition(params, line0, char0)) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: expected textDocument.uri and position");
        }
        const auto targetPath = decodeCanonicalUri(uri);
        if (!targetPath) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: invalid file URI");
        }
        const AnalyzedDoc doc = analyzeUri(uri, *targetPath);
        const ResolvedSymbol sym = resolveAtPosition(doc, line0, char0);
        if (!sym.hasDef || sym.defSpan.file == kInvalidFile || sym.defSpan.file > doc.sources.fileCount()) {
            return makeJsonRpcResult(idVal, "null");
        }
        const std::string& defPath = doc.sources.file(sym.defSpan.file).path;
        const std::string defUri = encodeFileUri(defPath);
        const LspRange defRange = spanToRange(doc.sources, sym.defSpan);

        std::string res = "{\"uri\":";
        appendJsonString(res, defUri);
        res += ",\"range\":";
        appendRangeJson(res, defRange);
        res.push_back('}');
        return makeJsonRpcResult(idVal, res);
    }

    std::string handleDocumentSymbol(const JsonValue* idVal, const JsonValue& params)
    {
        std::string uri;
        if (!extractTextDocUri(params, uri)) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: expected textDocument.uri");
        }
        const auto targetPath = decodeCanonicalUri(uri);
        if (!targetPath) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: invalid file URI");
        }
        const AnalyzedDoc doc = analyzeUri(uri, *targetPath);
        if (doc.targetFileRoot == kInvalidNode || doc.targetFileRoot >= doc.ast.kinds.size()
            || doc.ast.kinds[doc.targetFileRoot] != NodeKind::File || doc.targetFileId == kInvalidFile) {
            return makeJsonRpcResult(idVal, "[]");
        }

        const uint32_t s = doc.ast.a[doc.targetFileRoot];
        const uint32_t c = doc.ast.b[doc.targetFileRoot];
        std::string res = "[";
        bool first = true;

        auto appendChildList = [&](NodeId parentDecl, NodeKind childKind, int lspChildKind, std::string& dst) {
            const uint32_t cs = doc.ast.a[parentDecl];
            const uint32_t cc = doc.ast.b[parentDecl];
            std::string children;
            bool firstChild = true;
            for (uint32_t i = 0; i < cc; ++i) {
                const uint64_t pos = static_cast<uint64_t>(cs) + static_cast<uint64_t>(i);
                if (pos >= doc.ast.listPool.size()) {
                    break;
                }
                const NodeId ch = doc.ast.listPool[static_cast<size_t>(pos)];
                if (ch >= doc.ast.kinds.size() || doc.ast.kinds[ch] != childKind) {
                    continue;
                }
                const SymId chSym = doc.ast.names[ch];
                if (chSym == kInvalidSym) {
                    continue;
                }
                const std::string_view chName = doc.strings.view(chSym);
                if (!firstChild) {
                    children.push_back(',');
                }
                firstChild = false;
                children += "{\"name\":";
                appendJsonString(children, chName);
                children += ",\"kind\":" + std::to_string(lspChildKind);
                children += ",\"range\":";
                appendRangeJson(children, spanToRange(doc.sources, doc.ast.spans[ch]));
                children += ",\"selectionRange\":";
                appendRangeJson(children, spanToRange(doc.sources, declNameSpan(doc, ch, chName)));
                children.push_back('}');
            }
            if (!children.empty()) {
                dst += ",\"children\":[" + children + "]";
            }
        };

        for (uint32_t i = 0; i < c; ++i) {
            const uint64_t pos = static_cast<uint64_t>(s) + static_cast<uint64_t>(i);
            if (pos >= doc.ast.listPool.size()) {
                break;
            }
            const NodeId decl = doc.ast.listPool[static_cast<size_t>(pos)];
            if (decl >= doc.ast.kinds.size()) {
                continue;
            }
            const NodeKind dk = doc.ast.kinds[decl];
            int lspKind = 0;
            std::string name;
            std::string detail;
            bool hasChildren = false;
            NodeKind childKind = NodeKind::Invalid;
            int childLspKind = 0;

            if (dk == NodeKind::FnDecl) {
                lspKind = 12; // Function
                if (doc.ast.names[decl] != kInvalidSym) {
                    name = std::string(doc.strings.view(doc.ast.names[decl]));
                }
                if (doc.hasSema) {
                    for (const auto& fn : doc.sema.fns) {
                        if (fn.declNode == decl) {
                            detail = formatFnSig(fn, doc.sema, doc.strings);
                            break;
                        }
                    }
                }
            } else if (dk == NodeKind::StructDecl) {
                lspKind = 23; // Struct
                if (doc.ast.names[decl] != kInvalidSym) {
                    name = std::string(doc.strings.view(doc.ast.names[decl]));
                }
                hasChildren = true;
                childKind = NodeKind::FieldDecl;
                childLspKind = 8; // Field
            } else if (dk == NodeKind::EnumDecl) {
                lspKind = 10; // Enum
                if (doc.ast.names[decl] != kInvalidSym) {
                    name = std::string(doc.strings.view(doc.ast.names[decl]));
                }
                hasChildren = true;
                childKind = NodeKind::Variant;
                childLspKind = 22; // EnumMember
            } else if (dk == NodeKind::TableDecl) {
                lspKind = 23; // Struct
                if (doc.ast.names[decl] != kInvalidSym) {
                    name = std::string(doc.strings.view(doc.ast.names[decl]));
                }
                hasChildren = true;
                childKind = NodeKind::ColDecl;
                childLspKind = 8; // Field
            } else if (dk == NodeKind::TypeDecl) {
                lspKind = 26; // TypeParameter / Type
                if (doc.ast.names[decl] != kInvalidSym) {
                    name = std::string(doc.strings.view(doc.ast.names[decl]));
                }
            } else if (dk == NodeKind::CapDecl || dk == NodeKind::CapsetDecl) {
                lspKind = 11; // Interface
                if (doc.ast.names[decl] != kInvalidSym) {
                    name = std::string(doc.strings.view(doc.ast.names[decl]));
                }
            } else if (dk == NodeKind::TraitDecl) {
                lspKind = 11; // Interface
                if (doc.ast.names[decl] != kInvalidSym) {
                    name = std::string(doc.strings.view(doc.ast.names[decl]));
                }
                hasChildren = true;
                childKind = NodeKind::FnDecl;
                childLspKind = 6; // Method
            } else if (dk == NodeKind::ImplDecl) {
                lspKind = 23; // Struct
                const NodeId targetNode = doc.ast.c[decl];
                const NodeId traitNode = doc.ast.d[decl];
                const std::string targetName = (targetNode != kInvalidNode && doc.ast.names[targetNode] != kInvalidSym)
                    ? std::string(doc.strings.view(doc.ast.names[targetNode]))
                    : std::string("type");
                if (traitNode != kInvalidNode && doc.ast.names[traitNode] != kInvalidSym) {
                    name = "impl " + std::string(doc.strings.view(doc.ast.names[traitNode])) + " for " + targetName;
                } else {
                    name = "impl " + targetName;
                }
                hasChildren = true;
                childKind = NodeKind::FnDecl;
                childLspKind = 6; // Method
            } else if (dk == NodeKind::ConstDecl) {
                lspKind = 14; // Constant
                if (doc.ast.names[decl] != kInvalidSym) {
                    name = std::string(doc.strings.view(doc.ast.names[decl]));
                }
                if (doc.hasSema) {
                    for (const auto& ci : doc.sema.consts) {
                        if (ci.declNode == decl) {
                            detail = doc.sema.types.format(ci.type, doc.strings);
                            break;
                        }
                    }
                }
            } else if (dk == NodeKind::TestDecl) {
                lspKind = 12; // Function
                std::string rawTestName;
                if (doc.ast.names[decl] != kInvalidSym) {
                    if (!unquoteStringLit(doc.strings.view(doc.ast.names[decl]), rawTestName)) {
                        rawTestName = std::string(doc.strings.view(doc.ast.names[decl]));
                    }
                }
                name = "test \"" + rawTestName + "\"";
            } else {
                continue;
            }

            if (name.empty()) {
                continue;
            }

            if (!first) {
                res.push_back(',');
            }
            first = false;
            res += "{\"name\":";
            appendJsonString(res, name);
            if (!detail.empty()) {
                res += ",\"detail\":";
                appendJsonString(res, detail);
            }
            res += ",\"kind\":" + std::to_string(lspKind);
            res += ",\"range\":";
            appendRangeJson(res, spanToRange(doc.sources, doc.ast.spans[decl]));
            res += ",\"selectionRange\":";
            appendRangeJson(res, spanToRange(doc.sources, declNameSpan(doc, decl, name)));
            if (hasChildren) {
                appendChildList(decl, childKind, childLspKind, res);
            }
            res.push_back('}');
        }

        res.push_back(']');
        return makeJsonRpcResult(idVal, res);
    }

    std::optional<Span> findEnclosingBodySpan(const AnalyzedDoc& doc, uint32_t offset) const
    {
        if (doc.targetFileId == kInvalidFile) {
            return std::nullopt;
        }
        std::optional<Span> bestFn;
        std::optional<Span> bestLam;
        for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
            const NodeKind k = doc.ast.kinds[nid];
            if (k != NodeKind::FnDecl && k != NodeKind::TestDecl && k != NodeKind::LambdaExpr) {
                continue;
            }
            const Span sp = doc.ast.spans[nid];
            if (sp.file != doc.targetFileId || sp.length == 0U) {
                continue;
            }
            if (offset >= sp.offset && offset <= sp.offset + sp.length) {
                if (k == NodeKind::LambdaExpr) {
                    if (!bestLam.has_value() || sp.length < bestLam->length) {
                        bestLam = sp;
                    }
                } else if (!bestFn.has_value() || sp.length < bestFn->length) {
                    bestFn = sp;
                }
            }
        }
        return bestFn.has_value() ? bestFn : bestLam;
    }

    std::string handleCompletion(const JsonValue* idVal, const JsonValue& params)
    {
        std::string uri;
        uint32_t line0 = 0;
        uint32_t char0 = 0;
        if (!extractTextDocUri(params, uri) || !extractPosition(params, line0, char0)) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: expected textDocument.uri and position");
        }
        const auto targetPath = decodeCanonicalUri(uri);
        if (!targetPath) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: invalid file URI");
        }

        const AnalyzedDoc doc = analyzeUri(uri, *targetPath);

        struct CompletionCandidate
        {
            std::string label;
            int kind = 1;
            std::string detail;
        };
        std::vector<CompletionCandidate> items;
        std::unordered_set<std::string> seen;

        std::string prefix;
        std::string dotBase;
        uint32_t offset = 0;

        if (doc.targetFileId != kInvalidFile && doc.targetFileId <= doc.sources.fileCount()) {
            const auto& sf = doc.sources.file(doc.targetFileId);
            offset = positionToOffset(sf, line0, char0);
            uint32_t pStart = offset;
            while (pStart > 0U && isIdentChar(sf.content[pStart - 1U])) {
                --pStart;
            }
            prefix = sf.content.substr(pStart, offset - pStart);
            if (pStart > 0U && sf.content[pStart - 1U] == '.') {
                uint32_t bEnd = pStart - 1U;
                uint32_t bStart = bEnd;
                while (bStart > 0U && isIdentChar(sf.content[bStart - 1U])) {
                    --bStart;
                }
                dotBase = sf.content.substr(bStart, bEnd - bStart);
            }
        }

        auto addItem = [&](std::string label, int kind, std::string detail = {}) {
            if (label.empty()) {
                return;
            }
            if (!prefix.empty() && !label.starts_with(prefix)) {
                return;
            }
            if (!seen.insert(label).second) {
                return;
            }
            items.push_back(CompletionCandidate{std::move(label), kind, std::move(detail)});
        };

        if (!dotBase.empty()) {
            // 1. Imported module alias members (`alias.<item>`).
            if (doc.hasSema && doc.targetModuleId < doc.program.modules.size()) {
                const auto& curMod = doc.program.modules[doc.targetModuleId];
                for (const auto& imp : curMod.imports) {
                    if (doc.strings.view(imp.alias) == dotBase) {
                        const uint32_t tgtMod = imp.targetModuleId;
                        for (const auto& fn : doc.sema.fns) {
                            if (fn.moduleId == tgtMod && fn.isPub && !fn.isGenericInst && !fn.isImplMethod) {
                                addItem(std::string(doc.strings.view(fn.name)), 3,
                                        formatFnSig(fn, doc.sema, doc.strings));
                            }
                        }
                        for (const auto& ci : doc.sema.consts) {
                            if (ci.moduleId == tgtMod && ci.isPub) {
                                addItem(std::string(doc.strings.view(ci.name)), 21,
                                        doc.sema.types.format(ci.type, doc.strings));
                            }
                        }
                        for (TypeId tid : doc.sema.types.allStructTypes()) {
                            const auto& si = doc.sema.types.structInfo(tid);
                            if (si.moduleId == tgtMod && si.isPub && !si.isGenericInst) {
                                addItem(std::string(doc.strings.view(si.name)), 22, "struct");
                            }
                        }
                        for (TypeId tid : doc.sema.types.allEnumTypes()) {
                            const auto& ei = doc.sema.types.enumInfo(tid);
                            if (ei.moduleId == tgtMod && ei.isPub && !ei.isGenericInst) {
                                addItem(std::string(doc.strings.view(ei.name)), 13, "enum");
                            }
                        }
                        for (TypeId tid : doc.sema.types.allTableTypes()) {
                            const auto& ti = doc.sema.types.tableInfo(tid);
                            if (ti.moduleId == tgtMod && ti.isPub) {
                                addItem(std::string(doc.strings.view(ti.name)), 22, "table");
                            }
                        }
                    }
                }
                // 2. Local variable of struct/table type (`v.<field>`).
                const auto enclosingBody = findEnclosingBodySpan(doc, offset);
                if (enclosingBody.has_value()) {
                    const uint32_t bodyStart = enclosingBody->offset;
                    const uint32_t bodyEnd = enclosingBody->offset + enclosingBody->length;
                    for (size_t li = 1U; li < doc.sema.locals.size(); ++li) {
                        const auto& loc = doc.sema.locals[li];
                        if (loc.span.file == doc.targetFileId && loc.span.offset >= bodyStart
                            && loc.span.offset <= bodyEnd && loc.span.offset <= offset
                            && doc.strings.view(loc.name) == dotBase && loc.type != kErrorType) {
                            if (doc.sema.types.kindOf(loc.type) == TypeKind::Struct) {
                                for (const auto& f : doc.sema.types.structInfo(loc.type).fields) {
                                    addItem(std::string(doc.strings.view(f.name)), 5,
                                            doc.sema.types.format(f.type, doc.strings));
                                }
                            } else if (doc.sema.types.kindOf(loc.type) == TypeKind::Table) {
                                for (const auto& col : doc.sema.types.tableInfo(loc.type).cols) {
                                    addItem(std::string(doc.strings.view(col.name)), 5,
                                            doc.sema.types.format(col.type, doc.strings));
                                }
                            }
                        }
                    }
                }
            }
            if (dotBase == "io") {
                addItem("println", 3, "builtin");
                addItem("print", 3, "builtin");
            }
        } else {
            // In-scope locals defined before cursor in the enclosing function, test, or lambda.
            if (doc.hasSema) {
                const auto enclosingBody = findEnclosingBodySpan(doc, offset);
                if (enclosingBody.has_value()) {
                    const uint32_t bodyStart = enclosingBody->offset;
                    const uint32_t bodyEnd = enclosingBody->offset + enclosingBody->length;
                    for (size_t li = 1U; li < doc.sema.locals.size(); ++li) {
                        const auto& loc = doc.sema.locals[li];
                        if (loc.span.file == doc.targetFileId && loc.span.offset >= bodyStart
                            && loc.span.offset <= bodyEnd && loc.span.offset <= offset && loc.name != kInvalidSym) {
                            addItem(std::string(doc.strings.view(loc.name)), 6,
                                    doc.sema.types.format(loc.type, doc.strings));
                        }
                    }
                }
                // Current module items from sema.
                if (doc.targetModuleId < doc.program.modules.size()) {
                    const auto& curMod = doc.program.modules[doc.targetModuleId];
                    for (const auto& imp : curMod.imports) {
                        if (imp.alias != kInvalidSym && imp.targetModuleId < doc.program.modules.size()) {
                            addItem(std::string(doc.strings.view(imp.alias)), 9,
                                    "module " + doc.program.modules[imp.targetModuleId].pathStr);
                        }
                    }
                    for (const auto& fn : doc.sema.fns) {
                        if (fn.moduleId == doc.targetModuleId && !fn.isGenericInst && !fn.isImplMethod
                            && fn.name != kInvalidSym) {
                            addItem(std::string(doc.strings.view(fn.name)), 3, formatFnSig(fn, doc.sema, doc.strings));
                        }
                    }
                    for (const auto& ci : doc.sema.consts) {
                        if (ci.moduleId == doc.targetModuleId && ci.name != kInvalidSym) {
                            addItem(std::string(doc.strings.view(ci.name)), 21,
                                    doc.sema.types.format(ci.type, doc.strings));
                        }
                    }
                    for (TypeId tid : doc.sema.types.allStructTypes()) {
                        const auto& si = doc.sema.types.structInfo(tid);
                        if (si.moduleId == doc.targetModuleId && !si.isGenericInst && si.name != kInvalidSym) {
                            addItem(std::string(doc.strings.view(si.name)), 22, "struct");
                        }
                    }
                    for (TypeId tid : doc.sema.types.allEnumTypes()) {
                        const auto& ei = doc.sema.types.enumInfo(tid);
                        if (ei.moduleId == doc.targetModuleId && !ei.isGenericInst && ei.name != kInvalidSym) {
                            addItem(std::string(doc.strings.view(ei.name)), 13, "enum");
                        }
                    }
                    for (TypeId tid : doc.sema.types.allTableTypes()) {
                        const auto& ti = doc.sema.types.tableInfo(tid);
                        if (ti.moduleId == doc.targetModuleId && ti.name != kInvalidSym) {
                            addItem(std::string(doc.strings.view(ti.name)), 22, "table");
                        }
                    }
                    for (const auto& cap : doc.sema.caps) {
                        if (cap.isBuiltin || cap.moduleId == doc.targetModuleId) {
                            addItem(cap.nameStr, 8, "cap");
                        }
                    }
                }
            } else if (doc.targetFileRoot != kInvalidNode && doc.targetFileRoot < doc.ast.kinds.size()
                       && doc.ast.kinds[doc.targetFileRoot] == NodeKind::File) {
                // Fall back to top-level AST declaration names when sema fails.
                const uint32_t s = doc.ast.a[doc.targetFileRoot];
                const uint32_t c = doc.ast.b[doc.targetFileRoot];
                for (uint32_t i = 0; i < c; ++i) {
                    const uint64_t pos = static_cast<uint64_t>(s) + static_cast<uint64_t>(i);
                    if (pos >= doc.ast.listPool.size()) {
                        break;
                    }
                    const NodeId decl = doc.ast.listPool[static_cast<size_t>(pos)];
                    if (decl >= doc.ast.kinds.size() || doc.ast.names[decl] == kInvalidSym) {
                        continue;
                    }
                    const NodeKind dk = doc.ast.kinds[decl];
                    if (dk == NodeKind::FnDecl) {
                        addItem(std::string(doc.strings.view(doc.ast.names[decl])), 3, "fn");
                    } else if (dk == NodeKind::StructDecl || dk == NodeKind::TableDecl) {
                        addItem(std::string(doc.strings.view(doc.ast.names[decl])), 22, "struct");
                    } else if (dk == NodeKind::EnumDecl) {
                        addItem(std::string(doc.strings.view(doc.ast.names[decl])), 13, "enum");
                    } else if (dk == NodeKind::ConstDecl) {
                        addItem(std::string(doc.strings.view(doc.ast.names[decl])), 21, "const");
                    }
                }
            }

            // Built-in primitive types and keywords.
            static constexpr const char* kTypes[] = {
                "bool", "i8",  "i16",   "i32",   "i64", "u8",     "u16", "u32",    "u64",
                "f32",  "f64", "isize", "usize", "str", "Option", "Vec", "String", "Id",
            };
            for (const char* t : kTypes) {
                addItem(t, 25, "type");
            }
            static constexpr const char* kKeywords[] = {
                "module",       "import",   "cimport", "cppimport", "as",    "pub",      "fn",          "struct",
                "table",        "enum",     "type",    "distinct",  "cap",   "capset",   "const",       "test",
                "overlay",      "view",     "linear",  "cold",      "in",    "inout",    "move",        "mut",
                "par",          "own",      "once",    "err",       "needs", "fails",    "requires",    "ensures",
                "let",          "var",      "if",      "else",      "match", "for",      "independent", "loop",
                "break",        "continue", "return",  "fail",      "defer", "errdefer", "with",        "scope",
                "weak_section", "upgrade",  "trust",   "catch",     "and",   "or",       "true",        "false",
                "zeroed",       "assert",
            };
            for (const char* kw : kKeywords) {
                addItem(kw, 14, "keyword");
            }
        }

        std::string res = "{\"isIncomplete\":false,\"items\":[";
        for (size_t i = 0; i < items.size(); ++i) {
            if (i > 0U) {
                res.push_back(',');
            }
            res += "{\"label\":";
            appendJsonString(res, items[i].label);
            res += ",\"kind\":" + std::to_string(items[i].kind);
            if (!items[i].detail.empty()) {
                res += ",\"detail\":";
                appendJsonString(res, items[i].detail);
            }
            res.push_back('}');
        }
        res += "]}";
        return makeJsonRpcResult(idVal, res);
    }

    std::string handleFormatting(const JsonValue* idVal, const JsonValue& params)
    {
        std::string uri;
        if (!extractTextDocUri(params, uri)) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: expected textDocument.uri");
        }
        if (!decodeCanonicalUri(uri)) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: invalid file URI");
        }
        std::string original;
        if (!loadTextForUri(uri, original)) {
            return makeJsonRpcResult(idVal, "[]");
        }
        std::string formatted;
        std::string fmtErr;
        if (!formatStriaSource(original, formatted, fmtErr) || formatted == original) {
            return makeJsonRpcResult(idVal, "[]");
        }
        const LspRange fullRange{LspPosition{0, 0}, endOfTextPosition(original)};
        std::string res = "[{\"range\":";
        appendRangeJson(res, fullRange);
        res += ",\"newText\":";
        appendJsonString(res, formatted);
        res += "}]";
        return makeJsonRpcResult(idVal, res);
    }
};

bool readHeaderLine(std::istream& in, std::string& out, size_t maxBytes, bool& exceeded)
{
    out.clear();
    exceeded = false;
    int ch = in.get();
    if (ch == std::char_traits<char>::eof()) {
        return false;
    }
    while (ch != std::char_traits<char>::eof() && ch != '\n') {
        if (out.size() < maxBytes) {
            out.push_back(static_cast<char>(ch));
        } else {
            exceeded = true;
        }
        ch = in.get();
    }
    if (!out.empty() && out.back() == '\r') {
        out.pop_back();
    }
    return true;
}

void emitLspFrame(std::ostream& out, std::string_view payload)
{
    out << "Content-Length: " << payload.size() << "\r\n\r\n" << payload;
    out.flush();
}

} // namespace LspDetail

std::expected<std::filesystem::path, std::string> decodeFileUri(std::string_view uri)
{
    constexpr std::string_view kPrefix = "file://";
    if (!uri.starts_with(kPrefix)) {
        return std::unexpected("unsupported URI scheme (expected 'file://'): '" + std::string(uri) + "'");
    }
    std::string_view rest = uri.substr(kPrefix.size());
    if (rest.starts_with("localhost/")) {
        rest.remove_prefix(9);
    }
    if (rest.empty() || rest.front() != '/') {
        return std::unexpected("unsupported file URI authority in '" + std::string(uri) + "'");
    }

    std::string decoded;
    decoded.reserve(rest.size());
    for (size_t i = 0; i < rest.size(); ++i) {
        if (rest[i] == '%') {
            if (i + 2U >= rest.size()) {
                return std::unexpected("truncated percent-escape in URI '" + std::string(uri) + "'");
            }
            const int hi = LspDetail::hexDigitVal(rest[i + 1U]);
            const int lo = LspDetail::hexDigitVal(rest[i + 2U]);
            if (hi < 0 || lo < 0) {
                return std::unexpected("invalid percent-escape in URI '" + std::string(uri) + "'");
            }
            const unsigned char byte = static_cast<unsigned char>((hi << 4) | lo);
            if (byte == 0U) {
                return std::unexpected("embedded NUL byte in URI '" + std::string(uri) + "'");
            }
            decoded.push_back(static_cast<char>(byte));
            i += 2U;
        } else if (rest[i] == '\0') {
            return std::unexpected("embedded NUL byte in URI '" + std::string(uri) + "'");
        } else {
            decoded.push_back(rest[i]);
        }
    }
    return std::filesystem::path(std::move(decoded));
}

std::string encodeFileUri(const std::filesystem::path& path)
{
    const std::string raw = LspDetail::canonicalOrSelf(path).generic_string();
    std::string out = "file://";
    out.reserve(out.size() + raw.size() + 9U);
    if (raw.empty() || raw.front() != '/') {
        out.push_back('/');
    }
    static constexpr char kHex[] = "0123456789ABCDEF";
    for (unsigned char c : raw) {
        const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
            || c == '.' || c == '_' || c == '~' || c == '/';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4U) & 0xFU]);
            out.push_back(kHex[c & 0xFU]);
        }
    }
    return out;
}

int runLspServer(std::istream& in, std::ostream& out)
{
    constexpr size_t kMaxHeadersPerFrame = 64U;
    constexpr size_t kMaxHeaderLineBytes = 8192U;

    LspDetail::LspSession session;
    std::string line;
    bool exceeded = false;

    while (!session.exitRequested()) {
        // Read headers until the blank separator line (\r\n\r\n or \n\n).
        bool haveLen = false;
        size_t contentLen = 0;
        bool badHeader = false;
        bool sawAnyHeader = false;
        bool sawHeaderEnd = false;
        size_t headerCount = 0;

        while (LspDetail::readHeaderLine(in, line, kMaxHeaderLineBytes, exceeded)) {
            if (exceeded) {
                badHeader = true;
            }
            if (line.empty()) {
                if (!sawAnyHeader) {
                    continue;
                }
                sawHeaderEnd = true;
                break;
            }
            sawAnyHeader = true;
            ++headerCount;
            if (headerCount > kMaxHeadersPerFrame) {
                badHeader = true;
                break;
            }
            std::string_view hdr(line);
            while (!hdr.empty() && (hdr.front() == ' ' || hdr.front() == '\t')) {
                hdr.remove_prefix(1);
            }
            if (LspDetail::startsWithCaseInsensitive(hdr, "content-length:")) {
                if (haveLen) {
                    badHeader = true;
                    continue;
                }
                std::string_view val = hdr.substr(15);
                while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                    val.remove_prefix(1);
                }
                while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) {
                    val.remove_suffix(1);
                }
                uint64_t parsed = 0;
                const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), parsed);
                if (ec != std::errc{} || ptr != val.data() + val.size() || parsed > kLspMaxMessageBytes) {
                    badHeader = true;
                    continue;
                }
                contentLen = static_cast<size_t>(parsed);
                haveLen = true;
            }
        }

        if (!sawAnyHeader) {
            break; // Clean EOF between frames.
        }
        if (badHeader) {
            LspDetail::emitLspFrame(
                out, LspDetail::makeJsonRpcError(nullptr, -32700, "Parse error: invalid or oversized Content-Length"));
            break;
        }
        if (!sawHeaderEnd) {
            break;
        }
        if (!haveLen) {
            LspDetail::emitLspFrame(
                out, LspDetail::makeJsonRpcError(nullptr, -32700, "Parse error: missing Content-Length header"));
            break;
        }

        std::string body(contentLen, '\0');
        if (contentLen > 0U) {
            in.read(body.data(), static_cast<std::streamsize>(contentLen));
            if (static_cast<size_t>(in.gcount()) != contentLen) {
                break;
            }
        }

        std::vector<std::string> responses;
        session.handleMessage(body, responses);
        for (const auto& resp : responses) {
            LspDetail::emitLspFrame(out, resp);
        }
    }

    return session.exitRequested() ? session.exitCode() : 0;
}

} // namespace Stria
